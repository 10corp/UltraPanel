// Command panel-api is the UltraPanel control plane (master node only).
//
//	panel-api [serve]                         run the web UI + health endpoints + background workers
//	panel-api create-admin -username U -email E [-if-none]
//	                                          create an administrator and print its generated password once
//
// Configuration comes from the environment (see internal/config).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/10corp/ultrapanel/internal/acme"
	"github.com/10corp/ultrapanel/internal/auth"
	"github.com/10corp/ultrapanel/internal/config"
	"github.com/10corp/ultrapanel/internal/enroll"
	"github.com/10corp/ultrapanel/internal/nav"
	"github.com/10corp/ultrapanel/internal/nodes"
	"github.com/10corp/ultrapanel/internal/oauthdest"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/pki"
	"github.com/10corp/ultrapanel/internal/secretbox"
	"github.com/10corp/ultrapanel/internal/web"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cmd, args := "serve", os.Args[1:]
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(log)
	case "create-admin":
		err = createAdmin(args)
	default:
		err = fmt.Errorf("unknown command %q (want serve or create-admin)", cmd)
	}
	if err != nil {
		log.Error("panel-api "+cmd+" failed", "err", err)
		os.Exit(1)
	}
}

func openDB(ctx context.Context, cfg config.API, migrate bool) (*paneldb.DB, error) {
	db, err := paneldb.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	if migrate {
		if _, err := db.Migrate(ctx); err != nil {
			db.Close()
			return nil, err
		}
	}
	return db, nil
}

func createAdmin(args []string) error {
	fs := flag.NewFlagSet("create-admin", flag.ContinueOnError)
	username := fs.String("username", "", "admin username (3-31 lowercase letters/digits)")
	email := fs.String("email", "", "admin email")
	ifNone := fs.Bool("if-none", false, "do nothing if an admin already exists")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *username == "" || *email == "" {
		return errors.New("-username and -email are required")
	}
	cfg, err := config.LoadAPI()
	if err != nil {
		return err
	}
	ctx := context.Background()
	db, err := openDB(ctx, cfg, cfg.AutoMigrate)
	if err != nil {
		return err
	}
	defer db.Close()

	if *ifNone {
		n, err := db.CountAdmins(ctx)
		if err != nil {
			return err
		}
		if n > 0 {
			fmt.Println("An administrator already exists; nothing to do.")
			return nil
		}
	}
	password := auth.GeneratePassword()
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	id, err := db.CreateAdmin(ctx, *username, *email, hash)
	if err != nil {
		return err
	}
	db.Audit(ctx, paneldb.AuditEntry{Via: "system", Action: "admin.created", TargetKind: "principal", TargetID: id})
	fmt.Printf("Administrator created.\n  username: %s\n  password: %s\nThis password is shown only once.\n", *username, password)
	return nil
}

func serve(log *slog.Logger) error {
	cfg, err := config.LoadAPI()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := openDB(ctx, cfg, cfg.AutoMigrate)
	if err != nil {
		return err
	}
	defer db.Close()

	ca, err := pki.LoadOrCreate(cfg.CADir)
	if err != nil {
		return fmt.Errorf("internal CA (%s): %w", cfg.CADir, err)
	}
	log.Info("internal CA loaded", "dir", cfg.CADir, "fingerprint", ca.Fingerprint())

	secrets, err := secretbox.LoadOrCreateKEK(cfg.KEKFile)
	if err != nil {
		return fmt.Errorf("secret key (%s): %w", cfg.KEKFile, err)
	}
	oauth := map[string]oauthdest.Provider{}
	if cfg.GDriveClientID != "" {
		oauth["gdrive"] = oauthdest.Google(cfg.GDriveClientID, cfg.GDriveClientSecret)
	}
	if cfg.OneDriveClientID != "" {
		oauth["onedrive"] = oauthdest.Microsoft(cfg.OneDriveClientID, cfg.OneDriveClientSecret)
	}
	acmeCfg := &acme.Config{
		Email:        cfg.ACMEEmail,
		DirectoryURL: cfg.ACMEDir,
		Staging:      cfg.ACMEStaging,
		AcceptTOS:    cfg.ACMETOS,
		StateDir:     filepath.Join(cfg.StateDir, "acme"),
	}
	mgr, err := nodes.New(db, ca, log, nodes.Options{Secrets: secrets, OAuth: oauth, ACMEConfig: acmeCfg})
	if err != nil {
		return err
	}
	ui, err := web.New(db, web.Options{
		CookieSecure: cfg.CookieSecure, Logger: log, PublicURL: cfg.PublicURL, UIURL: cfg.UIURL, Secrets: secrets, Nameservers: cfg.Nameservers, OAuth: oauth,
		DefaultWebServer: cfg.DefaultWebServer,
		LockedWebServer:  cfg.LockedWebServer,
		JoinToken:        func(secret string) string { return enroll.FormatToken(secret, ca.Fingerprint()) },
		Webmail:          mgr.WebmailLogin, PurgeCache: mgr.PurgeCache, Files: mgr,
		Studio: mgr, Malware: mgr, IMap: mgr, OneClickBackup: mgr, Ops: mgr, DNS: mgr,
	})
	if err != nil {
		return err
	}
	// Fail closed on boot if server profile / navigation settings cannot be loaded from PostgreSQL.
	if err := ui.ReloadNavRegistry(ctx); err != nil {
		return fmt.Errorf("load server profile: %w", err)
	}
	if !cfg.CookieSecure {
		log.Warn("ULTRAPANEL_COOKIE_SECURE=false: session cookies are sent over plain HTTP; local development only")
	}

	go janitor(ctx, log, db, cfg.JanitorInterval)
	go malwareScheduler(ctx, log, db, mgr)
	go wpCVEScheduler(ctx, log, db, mgr, secrets.Open, ui.NavRegistry)
	go outboundMailScheduler(ctx, log, ui)
	go bandwidthScheduler(ctx, log, ui)
	go mgr.Run(ctx) // heartbeats + outbox dispatcher

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		c, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := db.Pool.Ping(c); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ready"))
	})
	mux.Handle("POST /api/v1/enroll", enroll.Handler(db, ca, log)) // join token is the credential
	mux.Handle("/", ui.Handler())

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("panel-api listening", "addr", cfg.ListenAddr)
		errc <- srv.ListenAndServe()
	}()

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	shCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return srv.Shutdown(shCtx)
}

func janitor(ctx context.Context, log *slog.Logger, db *paneldb.DB, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n, err := db.PurgeExpired(ctx)
			if err != nil {
				log.Warn("janitor", "err", err)
			} else if n > 0 {
				log.Info("janitor purged", "rows", n)
			}
		}
	}
}

func malwareScheduler(ctx context.Context, log *slog.Logger, db *paneldb.DB, mc web.MalwareClient) {
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			web.RunDueMalwareScans(cctx, db, mc)
			cancel()
			_ = log
		}
	}
}

func wpCVEScheduler(ctx context.Context, log *slog.Logger, db *paneldb.DB, ops web.OpsClient, openSecret paneldb.Opener, regFn func() *nav.Registry) {
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			web.RunDueWPCVEScans(cctx, db, ops, openSecret, regFn)
			cancel()
			_ = log
		}
	}
}

func outboundMailScheduler(ctx context.Context, log *slog.Logger, srv *web.Server) {
	t := time.NewTicker(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			total, newSenders, scans := srv.RunOutboundAbuseCycle(cctx)
			cancel()
			if len(newSenders) > 0 || scans > 0 {
				log.Info("automatic outbound mail abuse scan", "quarantined", total, "new_senders", len(newSenders), "php_uid_scans", scans)
			}
		}
	}
}

func bandwidthScheduler(ctx context.Context, log *slog.Logger, srv *web.Server) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			alerts := srv.RunBandwidthQuotaCycle(cctx)
			cancel()
			if alerts > 0 {
				log.Info("monthly bandwidth quota check", "alerts", alerts)
			}
		}
	}
}
