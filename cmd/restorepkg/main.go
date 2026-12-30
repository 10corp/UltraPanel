// Command restorepkg is UltraPanel's native Go account importer.
//
// Reads any portable .tar.zst / .tar.gz / .tar pkgacct stream (file, stdin / --stdin,
// remote SSH pull -from ssh://..., remote mTLS pull -from mtls://..., or TLS 1.3 mTLS
// push listener -listen :7445), adapts manifest.json to destination capabilities, atomically
// rebuilds the tenant in Control Panel PostgreSQL 19, extracts confined home files, streams
// sanitized MySQL dumps into Percona Server 9.7 LTS, and validates checksums.json.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/10corp/ultrapanel/internal/config"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/pkgacct"
	"github.com/10corp/ultrapanel/internal/restorepkg"
	"github.com/10corp/ultrapanel/internal/secretbox"
	"github.com/10corp/ultrapanel/internal/transfer"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "restorepkg: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("restorepkg", flag.ContinueOnError)
	filePath := fs.String("file", "", "input archive path (.tar.zst/.tar.gz or '-' for stdin)")
	fromStdin := fs.Bool("stdin", false, "read streamed archive from stdin (equivalent to -file -)")
	fromURI := fs.String("from", "", "pull stream directly from source server without local archive (ssh://user@host[:port] or mtls://host:port)")
	accountRef := fs.String("account", "", "source account username or UUID when pulling via -from")
	listenAddr := fs.String("listen", "", "listen over TLS 1.3 mTLS for pushed .tar.zst streams (e.g. :7445)")

	sshPort := fs.Int("ssh-port", 0, "override SSH source port")
	sshKey := fs.String("ssh-key", "", "SSH private key identity file")
	sshKnownHosts := fs.String("ssh-known-hosts", "", "SSH UserKnownHostsFile path")
	sshStrict := fs.String("ssh-strict", "yes", "SSH StrictHostKeyChecking: yes | accept-new")
	remoteBin := fs.String("remote-bin", "", "remote pkgacct binary path over SSH")

	agentDir := envOr("ULTRAPANEL_AGENT_DIR", "/etc/ultrapanel/agent")
	mtlsCA := fs.String("mtls-ca", filepath.Join(agentDir, "ca.crt"), "mTLS CA certificate path")
	mtlsCert := fs.String("mtls-cert", filepath.Join(agentDir, "node.crt"), "mTLS node client/server certificate path")
	mtlsKey := fs.String("mtls-key", filepath.Join(agentDir, "node.key"), "mTLS node private key path")
	mtlsPeer := fs.String("mtls-spiffe", "", "expected peer SPIFFE URI SAN (spiffe://ultrapanel/...)")

	inspectOnly := fs.Bool("inspect", false, "print manifest.json and exit without touching anything")
	dryRun := fs.Bool("dry-run", false, "validate manifest, test capability adaptation, and verify checksums without writing")
	username := fs.String("username", "", "override restored account username")
	email := fs.String("email", "", "override restored account email")
	planRef := fs.String("plan", "", "destination plan name or UUID (defaults to manifest plan or default)")
	nodeRef := fs.String("node", "", "destination web node hostname or UUID")
	resellerID := fs.String("reseller", "", "optional reseller UUID owning restored account")
	homeRoot := fs.String("home-root", envOr("ULTRAPANEL_TENANT_ROOT", "/srv/tenants"), "destination tenant homes root directory")
	mysqlSocket := fs.String("mysql-socket", envOr("ULTRAPANEL_MYSQL_SOCKET", "/run/mysqld/mysqld.sock"), "Percona MySQL unix socket")
	mysqlUser := fs.String("mysql-user", envOr("ULTRAPANEL_MYSQL_USER", "ultrapanel_agent"), "MySQL restore user")
	chownFiles := fs.Bool("chown", os.Geteuid() == 0, "apply target tenant unix_uid ownership to restored files")
	verifyCS := fs.Bool("verify", true, "verify checksums.json after streaming")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *fromStdin && *filePath == "" {
		*filePath = "-"
	}

	if *inspectOnly {
		if *filePath == "" {
			return fmt.Errorf("-file or --stdin is required with -inspect")
		}
		var r io.Reader = os.Stdin
		if *filePath != "-" {
			f, err := os.Open(*filePath)
			if err != nil {
				return err
			}
			defer f.Close()
			r = f
		}
		m, err := pkgacct.Inspect(r)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(m)
	}

	apiCfg, err := config.LoadAPI()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := paneldb.Open(ctx, apiCfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer db.Close()

	var seal paneldb.Sealer
	if !*dryRun {
		box, berr := secretbox.LoadOrCreateKEK(apiCfg.KEKFile)
		if berr != nil {
			return berr
		}
		seal = box.Seal
	}

	buildOpts := func(ctx context.Context, ro transfer.RemoteRestoreOptions) (restorepkg.Options, error) {
		pRef, nRef := *planRef, *nodeRef
		if ro.Plan != "" {
			pRef = ro.Plan
		}
		if ro.Node != "" {
			nRef = ro.Node
		}
		caps, planID, nodeID, derr := db.DestinationCaps(ctx, pRef, nRef)
		if derr != nil {
			return restorepkg.Options{}, derr
		}
		uname, mail, resID := *username, *email, *resellerID
		if ro.Username != "" {
			uname = ro.Username
		}
		if ro.Email != "" {
			mail = ro.Email
		}
		if ro.Reseller != "" {
			resID = ro.Reseller
		}
		hr, sock, muser := *homeRoot, *mysqlSocket, *mysqlUser
		if ro.HomeRoot != "" {
			hr = ro.HomeRoot
		}
		if ro.MySQLSocket != "" {
			sock = ro.MySQLSocket
		}
		if ro.MySQLUser != "" {
			muser = ro.MySQLUser
		}
		ch, ver, dr := *chownFiles, *verifyCS, *dryRun
		if ro.Chown != nil {
			ch = *ro.Chown
		}
		if ro.VerifyChecksums != nil {
			ver = *ro.VerifyChecksums
		}
		if ro.DryRun {
			dr = true
		}
		return restorepkg.Options{
			HomeRoot:        hr,
			Chown:           ch,
			DryRun:          dr,
			VerifyChecksums: ver,
			Caps:            caps,
			Provisioner: pgProvisioner{
				db: db,
				opts: paneldb.RestoreDBOptions{
					Username:   uname,
					Email:      mail,
					PlanID:     planID,
					NodeID:     nodeID,
					ResellerID: resID,
				},
				seal: seal,
			},
			Loader: restorepkg.MySQLLoader{Socket: sock, User: muser, EnsureDatabase: true},
		}, nil
	}

	// Listen mode: accept TLS 1.3 mTLS pushed .tar.zst streams directly into Destination PG + home + MySQL.
	if *listenAddr != "" {
		var allow []string
		if *mtlsPeer != "" {
			allow = []string{*mtlsPeer}
		}
		srv := &transfer.Server{
			TLS: transfer.MTLSConfig{
				CAFile:         *mtlsCA,
				CertFile:       *mtlsCert,
				KeyFile:        *mtlsKey,
				AllowedPeerIDs: allow,
			},
			OnPush: func(pctx context.Context, req transfer.RemoteRestoreOptions) (restorepkg.Options, error) {
				return buildOpts(pctx, req)
			},
		}
		return srv.ListenAndServe(ctx, *listenAddr)
	}

	opts, err := buildOpts(ctx, transfer.RemoteRestoreOptions{})
	if err != nil {
		return err
	}

	// Remote pull stream mode (-from ssh://... or -from mtls://...) without local archive files.
	if *fromURI != "" {
		if *accountRef == "" {
			return errors.New("-account is required with -from")
		}
		ep, perr := transfer.ParseEndpoint(*fromURI)
		if perr != nil {
			return perr
		}
		var res transfer.Result
		switch ep.Mode {
		case transfer.ModeSSH:
			port := ep.Port
			if *sshPort > 0 {
				port = *sshPort
			}
			res, err = transfer.PullOverSSH(ctx, transfer.SSHConfig{
				Host:                  ep.Host,
				Port:                  port,
				User:                  ep.User,
				IdentityFile:          *sshKey,
				KnownHostsFile:        *sshKnownHosts,
				StrictHostKeyChecking: *sshStrict,
				RemoteBin:             *remoteBin,
			}, *accountRef, transfer.RemoteExportOptions{}, opts)
		case transfer.ModeMTLS:
			res, err = transfer.PullOverMTLS(ctx, ep.Addr, transfer.MTLSConfig{
				CAFile:   *mtlsCA,
				CertFile: *mtlsCert,
				KeyFile:  *mtlsKey,
			}, *mtlsPeer, *accountRef, transfer.RemoteExportOptions{}, opts)
		}
		if err != nil {
			return err
		}
		return printReport(res.Report, *dryRun)
	}

	if *filePath == "" {
		return fmt.Errorf("-file, --stdin, -from, or -listen is required")
	}
	var r io.Reader = os.Stdin
	if *filePath != "-" {
		f, err := os.Open(*filePath)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}

	rep, _, err := transfer.RestorePkg(ctx, r, opts)
	if err != nil {
		return err
	}
	return printReport(rep, *dryRun)
}

func printReport(rep restorepkg.RestoreReport, dry bool) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"username":          rep.Provision.Username,
		"unix_uid":          rep.Provision.NewUID,
		"account_id":        rep.Provision.AccountID,
		"home_files":        rep.HomeFiles,
		"home_bytes":        rep.HomeBytes,
		"databases_loaded":  rep.DatabasesLoaded,
		"db_map":            rep.Provision.DBMap,
		"db_user_passwords": rep.Provision.DBUserPasswords,
		"checksum_ok":       rep.ChecksumOK,
		"warnings":          rep.Warnings,
		"dry_run":           dry,
	})
}

type pgProvisioner struct {
	db   *paneldb.DB
	opts paneldb.RestoreDBOptions
	seal paneldb.Sealer
}

func (p pgProvisioner) Provision(ctx context.Context, m pkgacct.Manifest) (restorepkg.ProvisionResult, error) {
	return p.db.RestoreManifest(ctx, m, p.opts, p.seal)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
