// Command panel-agent runs on every UltraPanel node (web, db, mail, dns roles).
//
//	panel-agent enroll -master https://panel.example.com -token opj1....   (once)
//	panel-agent [serve]                                                     (the service)
//	panel-agent tunnel <move> <host> <command...>                           (rsync's remote shell)
//
// serve runs the mTLS gRPC NodeAgent service. Only the master's control-plane
// certificate may call it, except Pull, which the node an account moves to calls.
// tunnel runs a command on the old node of a move over Pull (ADR-028).
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/acme"
	"github.com/10corp/ultrapanel/internal/agent"
	"github.com/10corp/ultrapanel/internal/config"
	"github.com/10corp/ultrapanel/internal/cronsched"
	perconamysql "github.com/10corp/ultrapanel/internal/datastore/percona_mysql"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/enroll"
	"github.com/10corp/ultrapanel/internal/mtls"
	"github.com/10corp/ultrapanel/internal/version"
	"github.com/10corp/ultrapanel/internal/webstack"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(log)
	case "enroll":
		err = enrollCmd(args)
	case "init-web": // for setup.sh: what Caddy, Nginx, Apache and Vinyl Cache need to start on a new server
		var cfg config.Agent
		if cfg, err = config.LoadAgent(); err == nil {
			err = (&agent.SiteReconciler{Paths: webPaths(cfg, nil), Runner: agent.ExecRunner{}, FS: agent.RealFS{}, Log: log}).Init(context.Background())
		}
	case "init-mail": // for setup.sh: initialize Postfix, Dovecot, Rspamd, Valkey and Roundcube directories
		var cfg config.Agent
		if cfg, err = config.LoadAgent(); err == nil {
			var specs *agent.SpecStore
			if specs, err = agent.OpenSpecStore(filepath.Join(cfg.StateDir, "specs")); err == nil {
				host, _ := os.Hostname()
				err = (&agent.MailReconciler{
					Dir: cfg.MailDir, DKIMDir: cfg.DKIMDir, RspamdDir: cfg.RspamdDir,
					ValkeyConf: cfg.ValkeyConf, RoundcubeDir: cfg.RoundcubeDir, StateDir: cfg.StateDir,
					PostfixDir: "/etc/postfix", DovecotConfDir: "/etc/dovecot/conf.d",
					SieveGlobalDir: "/etc/dovecot/sieve", SnappyMailDir: "/var/lib/snappymail",
					WebmailCaddyFile: "/etc/caddy/conf.d/webmail.caddy",
					Host:             host, Runner: agent.ExecRunner{}, FS: agent.RealFS{}, Specs: specs, DryRun: cfg.DryRun,
				}).Init(context.Background())
			}
		}
	case "init-dns": // for setup.sh: initialize BIND 9 catalog zone & config include
		var cfg config.Agent
		if cfg, err = config.LoadAgent(); err == nil {
			var specs *agent.SpecStore
			if specs, err = agent.OpenSpecStore(filepath.Join(cfg.StateDir, "specs")); err == nil {
				err = (&agent.DNSReconciler{
					Dir: cfg.DNSZoneDir, Conf: cfg.DNSConf,
					Runner: agent.ExecRunner{}, FS: agent.RealFS{}, Specs: specs, DryRun: cfg.DryRun,
				}).Init()
			}
		}
	case "tunnel":
		err = tunnelCmd(args)
	case "fs-worker":
		err = fsWorkerCmd(args)
	case "maildir-write":
		err = maildirWriteCmd(args)
	case "version":
		fmt.Println(version.Version)
	default:
		err = fmt.Errorf("unknown command %q (want serve, enroll, init-web, init-mail, init-dns, tunnel, fs-worker, maildir-write or version)", cmd)
	}
	if err != nil {
		log.Error("panel-agent "+cmd+" failed", "err", err)
		os.Exit(1)
	}
}

func maildirWriteCmd(args []string) error {
	fs := flag.NewFlagSet("maildir-write", flag.ContinueOnError)
	root := fs.String("root", "", "vmail root directory (e.g. /var/vmail)")
	dom := fs.String("domain", "", "destination mail domain")
	local := fs.String("local", "", "destination mailbox local-part")
	file := fs.String("file", "", "maildir message filename")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return agent.RunMaildirWrite(*root, *dom, *local, *file, os.Stdin)
}

func fsWorkerCmd(args []string) error {
	fs := flag.NewFlagSet("fs-worker", flag.ContinueOnError)
	root := fs.String("root", "", "tenant homes root directory (e.g. /srv/tenants)")
	uid := fs.Uint("uid", 0, "pinned tenant unix_uid (>= 100000)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return agent.RunFSWorker(*root, uint32(*uid), os.Stdin, os.Stdout)
}

func enrollCmd(args []string) error {
	cfg, err := config.LoadAgent()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	master := fs.String("master", "", "master URL, e.g. https://panel.example.com")
	token := fs.String("token", "", "join token from the admin panel (opj1....)")
	dir := fs.String("dir", cfg.IdentityDir, "where to store the node key and certificates")
	insecure := fs.Bool("insecure-http", false, "allow an http:// master (local development only)")
	force := fs.Bool("force", false, "replace an existing node identity")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *token == "" {
		*token = os.Getenv("ULTRAPANEL_JOIN_TOKEN") // keeps the token out of shell history if preferred
	}
	if *master == "" || *token == "" {
		return errors.New("-master and -token are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	st, err := enroll.Enroll(ctx, enroll.ClientOptions{
		MasterURL: *master, Token: *token, Dir: *dir, AgentVersion: version.Version,
		AllowHTTP: *insecure, Force: *force,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Enrolled as node %s (%s), roles %v.\nIdentity saved in %s. Start the agent with: panel-agent serve\n",
		st.Hostname, st.NodeID, st.Roles, *dir)
	return nil
}

// dialer opens the agent of another node with this node's identity (account moves).
func dialer(kp *mtls.Reloadable, ca *x509.CertPool) func(nodeID, endpoint string) (agentv1.NodeAgentClient, error) {
	return func(nodeID, endpoint string) (agentv1.NodeAgentClient, error) {
		cc, err := mtls.DialAgentGRPC(endpoint, mtls.ClientConfig(kp, ca, nodeID))
		if err != nil {
			return nil, err
		}
		return agentv1.NewNodeAgentClient(cc), nil
	}
}

// tunnelCmd is rsync's remote shell during a move: "<move> <host> <command...>".
func tunnelCmd(args []string) error {
	if len(args) < 3 {
		return errors.New("usage: panel-agent tunnel <move> <host> <command...>")
	}
	cfg, err := config.LoadAgent()
	if err != nil {
		return err
	}
	kp, err := mtls.NewReloadable(filepath.Join(cfg.IdentityDir, enroll.CertFile), filepath.Join(cfg.IdentityDir, enroll.KeyFile))
	if err != nil {
		return err
	}
	ca, err := mtls.LoadCAPool(filepath.Join(cfg.IdentityDir, enroll.CAFile))
	if err != nil {
		return err
	}
	source, endpoint, err := agent.ReadPullTicket(agent.RealFS{}, filepath.Join(cfg.StateDir, "moves"), args[0])
	if err != nil {
		return err
	}
	cl, err := dialer(kp, ca)(source, endpoint)
	if err != nil {
		return err
	}
	return agent.Tunnel(context.Background(), cl, args[0], args[2:], os.Stdin, os.Stdout)
}

func serve(log *slog.Logger) error {
	cfg, err := config.LoadAgent()
	if err != nil {
		return err
	}
	st, err := enroll.LoadState(cfg.IdentityDir)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("this node is not enrolled yet (no %s): run panel-agent enroll first",
			filepath.Join(cfg.IdentityDir, enroll.StateFile))
	}
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	kp, err := mtls.NewReloadable(filepath.Join(cfg.IdentityDir, enroll.CertFile), filepath.Join(cfg.IdentityDir, enroll.KeyFile))
	if err != nil {
		return err
	}
	ca, err := mtls.LoadCAPool(filepath.Join(cfg.IdentityDir, enroll.CAFile))
	if err != nil {
		return err
	}
	applied, err := agent.OpenAppliedStore(cfg.StateDir)
	if err != nil {
		return err
	}

	specs, err := agent.OpenSpecStore(filepath.Join(cfg.StateDir, "specs"))
	if err != nil {
		return err
	}

	var runner agent.Runner = agent.ExecRunner{}
	var hostFS agent.HostFS = agent.RealFS{}
	if cfg.DryRun {
		log.Warn("DRY-RUN mode: host commands and config writes are logged, not executed")
		runner = &agent.DryRunner{Log: log}
		hostFS = &agent.DryFS{Log: log}
	}
	svc := &agent.Service{
		NodeID: st.NodeID, Hostname: st.Hostname, Roles: st.Roles, Applied: applied, Specs: specs, SpoolDir: filepath.Join(cfg.StateDir, "tmp"), Log: log,
		Tenants: &agent.TenantReconciler{Root: cfg.TenantRoot, KeysDir: "/etc/ultrapanel/sftp/keys", Runner: runner, DryRun: cfg.DryRun, FS: hostFS},
		Watchdog: &agent.NodeWatchdog{
			StateDir:   cfg.StateDir,
			TenantRoot: cfg.TenantRoot,
			Hostname:   st.Hostname,
			NodeID:     st.NodeID,
			DryRun:     cfg.DryRun,
			Log:        log,
		},
	}
	if !cfg.DryRun {
		go svc.Watchdog.RunLoop(ctx)
	}
	if slices.Contains(st.Roles, "web") {
		sites, err := newSites(ctx, cfg, st.Roles, log, runner, hostFS, specs, applied)
		if err != nil {
			return err
		}
		svc.Sites = sites
		sites.Tenants = svc.Tenants
		svc.Tenants.RelayDir = sites.Paths.RelayDir
		svc.Backups = &agent.BackupRunner{Root: cfg.TenantRoot, WorkDir: "/var/lib/ultrapanel/backup", SecretDir: "/run/ultrapanel/backup",
			Host: st.Hostname, MySQLSocket: cfg.MySQLSocket, MySQLUser: cfg.MySQLUser, StateFile: filepath.Join(cfg.StateDir, "jobs.json"),
			DryRun: cfg.DryRun, Runner: runner, FS: hostFS, Log: log}
		if err := svc.Backups.Load(); err != nil {
			return err
		}
		svc.Usage = &agent.UsageCollector{
			Root:               cfg.TenantRoot,
			Cgroup:             "/sys/fs/cgroup/user.slice",
			LogDir:             sites.Paths.LogDir,
			BandwidthStateFile: filepath.Join(cfg.StateDir, "bandwidth-state.json"),
			SiteUIDs:           func() (map[string]uint32, error) { return agent.SiteUIDMap(specs) },
			Runner:             runner,
			FS:                 hostFS,
		}
		self, err := os.Executable()
		if err != nil {
			return err
		}
		svc.Moves = &agent.Mover{Root: cfg.TenantRoot, Dir: filepath.Join(cfg.StateDir, "moves"), Self: self,
			MySQLSocket: cfg.MySQLSocket, MySQLUser: cfg.MySQLUser, CertFiles: sites.Paths.CertFiles,
			Runner: runner, FS: hostFS, Dial: dialer(kp, ca), Log: log}
		svc.Imports = &agent.Importer{Root: cfg.TenantRoot, Dir: filepath.Join(cfg.StateDir, "import"), MySQLSocket: cfg.MySQLSocket, DryRun: cfg.DryRun}
		if err := os.MkdirAll(svc.Imports.Dir, 0o700); err != nil {
			return err
		}
		svc.Files = &agent.FileManager{Root: cfg.TenantRoot, DryRun: cfg.DryRun, DropPrivileges: os.Geteuid() == 0}
		cronSched := cronsched.New()
		if !cfg.DryRun {
			cronSched.Start(ctx)
		}
		svc.Cron = &agent.CronReconciler{UnitDir: "/etc/systemd/system", Root: cfg.TenantRoot, Scheduler: cronSched, Runner: runner, FS: hostFS, Specs: specs, DryRun: cfg.DryRun}
		svc.Malware = &agent.MalwareRunner{
			Root:            cfg.TenantRoot,
			VaultDir:        "/var/lib/ultrapanel/quarantine",
			YaraRulesPath:   "/etc/ultrapanel/yara/webshells.yar",
			ExtraClamDBDirs: []string{"/var/lib/clamav-extra"},
			DropPrivileges:  os.Geteuid() == 0,
			Runner:          runner,
			DryRun:          cfg.DryRun,
		}
	}
	if slices.Contains(st.Roles, "dns") {
		dnsRec := &agent.DNSReconciler{Runner: runner, FS: hostFS, Specs: specs, DryRun: cfg.DryRun}
		if b, rerr := os.ReadFile("/etc/ultrapanel/.pdns.api_key"); rerr == nil && len(strings.TrimSpace(string(b))) > 0 {
			url := os.Getenv("ULTRAPANEL_PDNS_URL")
			if url == "" {
				url = "http://127.0.0.1:8089"
			}
			dnsRec.PowerDNS = &dnszone.PowerDNSClient{
				BaseURL: url,
				APIKey:  strings.TrimSpace(string(b)),
			}
		}
		if _, serr := os.Stat("/etc/named.conf"); serr == nil {
			dnsRec.Dir = cfg.DNSZoneDir
			dnsRec.Conf = cfg.DNSConf
		}
		svc.DNS = dnsRec
		if err := svc.DNS.Init(); err != nil {
			return fmt.Errorf("dns role: %w", err)
		}
	}
	if slices.Contains(st.Roles, "mail") {
		svc.Mail = &agent.MailReconciler{Dir: cfg.MailDir, DKIMDir: cfg.DKIMDir, RspamdDir: cfg.RspamdDir, ValkeyConf: cfg.ValkeyConf,
			RoundcubeDir: cfg.RoundcubeDir, StateDir: cfg.StateDir, VmailDir: "/var/vmail",
			PostfixDir: "/etc/postfix", DovecotConfDir: "/etc/dovecot/conf.d",
			SieveGlobalDir: "/etc/dovecot/sieve", SnappyMailDir: "/var/lib/snappymail",
			WebmailCaddyFile: "/etc/caddy/conf.d/webmail.caddy",
			Host:             st.Hostname, Runner: runner, FS: hostFS, Specs: specs, DryRun: cfg.DryRun}
		if err := svc.Mail.Init(ctx); err != nil {
			return fmt.Errorf("mail role: %w", err)
		}
		var imapMaxMsgs int
		if v := strings.TrimSpace(os.Getenv("ULTRAPANEL_IMAP_MAX_MESSAGES")); v != "" {
			if n, perr := strconv.Atoi(v); perr == nil && n > 0 {
				imapMaxMsgs = n
			}
		}
		var imapMaxBytes int64
		if v := strings.TrimSpace(os.Getenv("ULTRAPANEL_IMAP_MAX_BYTES")); v != "" {
			if n, perr := strconv.ParseInt(v, 10, 64); perr == nil && n > 0 {
				imapMaxBytes = n
			}
		}
		svc.IMap = &agent.IMapMigrator{
			VmailDir:      "/var/vmail",
			DryRun:        cfg.DryRun,
			MaxMessages:   imapMaxMsgs,
			MaxTotalBytes: imapMaxBytes,
		}
	}
	srv := agent.NewServer(mtls.ServerConfig(kp, ca), svc)
	srv.SetServing(false)

	// The DB role is optional on mail/dns-only nodes. Readiness follows the local Percona.
	// The store connects lazily: until Percona answers, database changes fail as transient
	// and the master retries them.
	switch {
	case !slices.Contains(st.Roles, "db"):
		srv.SetServing(true)
	case cfg.DryRun:
		svc.DBs = &agent.DBReconciler{DryRun: true, Engine: agent.DryEngine{Log: log}}
		log.Info("dry run: database changes are validated and logged, no Percona is used")
		srv.SetServing(true)
	default:
		store, err := perconamysql.Open(cfg.MySQLSocket, cfg.MySQLUser)
		if err != nil {
			return err
		}
		defer store.Close()
		svc.DBs = &agent.DBReconciler{Engine: store}
		if svc.Usage != nil {
			svc.Usage.DBSizes = store.DatabaseSizes
			svc.Moves.DB = store
		}
		go watchMySQL(ctx, log, store, srv)
	}

	// SIGHUP reloads the node certificate after rotation (no-op where SIGHUP doesn't exist).
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := kp.Reload(); err != nil {
				log.Error("certificate reload failed", "err", err)
			} else {
				log.Info("certificate reloaded")
			}
		}
	}()

	lis, err := mtls.ListenAgent(cfg.ListenAddr, mtls.UDSOptions{
		GroupName: "ultrapanel",
		OnReject: func(uid uint32, uerr error) {
			log.Warn("rejected UDS peer", "uid", uid, "err", uerr)
		},
	})
	if err != nil {
		return err
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("panel-agent listening", "addr", cfg.ListenAddr, "node_id", st.NodeID, "hostname", st.Hostname, "version", version.Version)
		errc <- srv.GRPC.Serve(lis)
	}()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	srv.SetServing(false)
	done := make(chan struct{})
	go func() { srv.GRPC.GracefulStop(); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		srv.GRPC.Stop()
	}
	return nil
}

func webPaths(cfg config.Agent, roles []string) webstack.Paths {
	paths := webstack.DefaultPaths()
	paths.TenantRoot, paths.PHPRoot, paths.WebRoot, paths.ValkeyRoot = cfg.TenantRoot, cfg.PHPRoot, cfg.WebRoot, cfg.ValkeyRoot
	if slices.Contains(roles, "db") {
		paths.MySQLSocketDir = path.Dir(cfg.MySQLSocket)
	}
	return paths
}

func newSites(ctx context.Context, cfg config.Agent, roles []string, log *slog.Logger, runner agent.Runner, hostFS agent.HostFS,
	specs *agent.SpecStore, applied *agent.AppliedStore) (*agent.SiteReconciler, error) {
	paths := webPaths(cfg, roles)
	certs := &agent.CertManager{
		StateFile: filepath.Join(cfg.StateDir, "certs.json"), CertFiles: paths.CertFiles, FS: hostFS, Log: log,
	}
	switch {
	case cfg.DryRun:
		certs.Disabled = "dry run: ACME not attempted; the site uses a placeholder certificate"
	default:
		iss, err := acme.New(acme.Config{
			StateDir: filepath.Join(cfg.StateDir, "acme"), Email: cfg.ACMEEmail, DirectoryURL: cfg.ACMEDir,
			Staging: cfg.ACMEStaging, Webroot: paths.ACMEWebroot, AcceptTOS: cfg.ACMETOS,
		})
		if err != nil {
			log.Warn("ACME disabled; sites use placeholder certificates", "err", err)
			certs.Disabled = "ACME disabled on this node: " + err.Error()
		} else {
			certs.Issuer = iss
			nodeIPs := acme.ParseNodeIPs(cfg.ACMENodeIPs)
			certs.PreflightWithOptions = func(pctx context.Context, sans []string, skipIPPrecheck, proxiedDNS bool) error {
				opt := acme.PreflightOptions{
					NodeIPs:            nodeIPs,
					ProxiedDNSProvider: proxiedDNS,
				}
				if skipIPPrecheck {
					verifyFalse := false
					opt.VerifyIP = &verifyFalse
				}
				return acme.CheckDNS(pctx, sans, opt)
			}
		}
	}
	if err := certs.Load(); err != nil {
		return nil, err
	}
	sites := &agent.SiteReconciler{
		Paths: paths, Runner: runner, FS: hostFS, Specs: specs, Applied: applied, Certs: certs,
		StateDir: cfg.StateDir, VinylURL: "http://" + webstack.VinylAddr, LockedWebServer: cfg.WebServer,
		DryRun: cfg.DryRun, Log: log, StartWait: 15 * time.Second, Settle: time.Second,
	}
	certs.OnIssued = func() {
		if err := sites.Reload(ctx); err != nil {
			log.Error("reload after certificate issuance", "err", err)
		}
	}
	go certs.Run(ctx)
	go sites.Run(ctx)
	return sites, nil
}

func watchMySQL(ctx context.Context, log *slog.Logger, store *perconamysql.Store, srv *agent.Server) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	last := false
	for {
		c, cancel := context.WithTimeout(ctx, 3*time.Second)
		ok := store.Ping(c) == nil
		cancel()
		if ok != last {
			log.Info("percona readiness changed", "ready", ok)
			srv.SetServing(ok)
			last = ok
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
