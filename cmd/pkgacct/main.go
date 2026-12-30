// Command pkgacct is UltraPanel's native Go account exporter.
//
// It snapshots one tenant's configuration from Control Panel PostgreSQL (manifest.json),
// streams home files under kernel os.Root confinement, streams per-tenant Percona MySQL
// dumps without CREATE DATABASE/USE headers, and emits a portable .tar.zst stream
// directly to a local file, stdout (--stdout / -out -), SSH pipe (-to ssh://...),
// mTLS pipe (-to mtls://...), or mTLS listener (-listen :7445).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/10corp/ultrapanel/internal/config"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/pkgacct"
	"github.com/10corp/ultrapanel/internal/transfer"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "pkgacct: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("pkgacct", flag.ContinueOnError)
	acctRef := fs.String("account", "", "account username or UUID to export")
	outPath := fs.String("out", "", "output archive path (.tar.zst/.tar.gz or '-' for stdout)")
	toStdout := fs.Bool("stdout", false, "stream .tar.zst archive directly to stdout")
	format := fs.String("format", "zstd", "archive compression format: zstd | gzip | none")
	homeRoot := fs.String("home-root", envOr("ULTRAPANEL_TENANT_ROOT", "/srv/tenants"), "tenant homes root directory")
	mysqlSocket := fs.String("mysql-socket", envOr("ULTRAPANEL_MYSQL_SOCKET", "/run/mysqld/mysqld.sock"), "Percona MySQL unix socket")
	mysqlUser := fs.String("mysql-user", envOr("ULTRAPANEL_MYSQL_USER", "ultrapanel_agent"), "MySQL dump user")
	tmpDir := fs.String("tmp-dir", "", "optional directory for >4 MiB temporary SQL dump spools")
	includeHash := fs.Bool("include-password-hash", true, "include principal password hash in manifest.json")

	toURI := fs.String("to", "", "stream directly to destination server without local archive (ssh://user@host[:port] or mtls://host:port)")
	listenAddr := fs.String("listen", "", "serve pull requests over TLS 1.3 mTLS (e.g. :7445)")
	sshPort := fs.Int("ssh-port", 0, "override SSH destination port")
	sshKey := fs.String("ssh-key", "", "SSH private key identity file")
	sshKnownHosts := fs.String("ssh-known-hosts", "", "SSH UserKnownHostsFile path")
	sshStrict := fs.String("ssh-strict", "yes", "SSH StrictHostKeyChecking: yes | accept-new")
	remoteBin := fs.String("remote-bin", "", "remote restorepkg binary path over SSH")

	agentDir := envOr("ULTRAPANEL_AGENT_DIR", "/etc/ultrapanel/agent")
	mtlsCA := fs.String("mtls-ca", filepath.Join(agentDir, "ca.crt"), "mTLS CA certificate path")
	mtlsCert := fs.String("mtls-cert", filepath.Join(agentDir, "node.crt"), "mTLS node client/server certificate path")
	mtlsKey := fs.String("mtls-key", filepath.Join(agentDir, "node.key"), "mTLS node private key path")
	mtlsPeer := fs.String("mtls-spiffe", "", "expected peer SPIFFE URI SAN (spiffe://ultrapanel/...)")

	destUser := fs.String("dest-username", "", "destination account username override")
	destEmail := fs.String("dest-email", "", "destination account email override")
	destPlan := fs.String("dest-plan", "", "destination plan name or UUID")
	destNode := fs.String("dest-node", "", "destination node hostname or UUID")
	destReseller := fs.String("dest-reseller", "", "destination reseller UUID")
	destHome := fs.String("dest-home-root", "", "destination tenant homes root override")
	destVerify := fs.Bool("dest-verify", true, "verify checksums.json on destination")
	destDryRun := fs.Bool("dest-dry-run", false, "run destination restorepkg in dry-run mode")

	if err := fs.Parse(args); err != nil {
		return err
	}

	comp := pkgacct.Compression(strings.ToLower(strings.TrimSpace(*format)))
	if *outPath != "" && comp == pkgacct.CompressionZstd && (strings.HasSuffix(*outPath, ".tar.gz") || strings.HasSuffix(*outPath, ".tgz")) {
		comp = pkgacct.CompressionGzip
	}
	if comp != pkgacct.CompressionZstd && comp != pkgacct.CompressionGzip && comp != pkgacct.CompressionNone {
		return fmt.Errorf("unsupported -format %q (want zstd, gzip, or none)", *format)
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

	makeExporter := func(hr, sock, user string) *pkgacct.Exporter {
		if hr == "" {
			hr = *homeRoot
		}
		if sock == "" {
			sock = *mysqlSocket
		}
		if user == "" {
			user = *mysqlUser
		}
		return &pkgacct.Exporter{
			HomeRoot:    hr,
			TempDir:     *tmpDir,
			Compression: comp,
			Dumper:      pkgacct.MySQLDumper{Socket: sock, User: user},
		}
	}

	// Listen mode: stream requested tenant exports directly over TLS 1.3 mTLS without writing archives to disk.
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
			Options: transfer.Options{Format: comp},
			OnPull: func(pctx context.Context, reqAcct string, ro transfer.RemoteExportOptions) (*pkgacct.Exporter, pkgacct.Manifest, error) {
				if *acctRef != "" && reqAcct != *acctRef {
					return nil, pkgacct.Manifest{}, fmt.Errorf("listener scoped to account %q", *acctRef)
				}
				inc := *includeHash
				if ro.IncludePasswordHash != nil {
					inc = *ro.IncludePasswordHash
				}
				m, err := db.ExportManifest(pctx, paneldb.AllAccounts, reqAcct, inc)
				if err != nil {
					return nil, pkgacct.Manifest{}, err
				}
				return makeExporter(ro.HomeRoot, ro.MySQLSocket, ro.MySQLUser), m, nil
			},
		}
		return srv.ListenAndServe(ctx, *listenAddr)
	}

	if *acctRef == "" {
		return fmt.Errorf("-account is required")
	}
	manifest, err := db.ExportManifest(ctx, paneldb.AllAccounts, *acctRef, *includeHash)
	if err != nil {
		return err
	}
	exp := makeExporter(*homeRoot, *mysqlSocket, *mysqlUser)

	// Remote pipe streaming mode (-to ssh://... or -to mtls://...): zero archive written to disk.
	if *toURI != "" {
		ep, perr := transfer.ParseEndpoint(*toURI)
		if perr != nil {
			return perr
		}
		verify := *destVerify
		ropts := transfer.RemoteRestoreOptions{
			Username:        *destUser,
			Email:           *destEmail,
			Plan:            *destPlan,
			Node:            *destNode,
			Reseller:        *destReseller,
			HomeRoot:        *destHome,
			VerifyChecksums: &verify,
			DryRun:          *destDryRun,
		}
		var res transfer.Result
		switch ep.Mode {
		case transfer.ModeSSH:
			port := ep.Port
			if *sshPort > 0 {
				port = *sshPort
			}
			res, err = transfer.PushOverSSH(ctx, exp, manifest, transfer.SSHConfig{
				Host:                  ep.Host,
				Port:                  port,
				User:                  ep.User,
				IdentityFile:          *sshKey,
				KnownHostsFile:        *sshKnownHosts,
				StrictHostKeyChecking: *sshStrict,
				RemoteBin:             *remoteBin,
			}, ropts, transfer.Options{Format: comp})
		case transfer.ModeMTLS:
			res, err = transfer.PushOverMTLS(ctx, ep.Addr, transfer.MTLSConfig{
				CAFile:   *mtlsCA,
				CertFile: *mtlsCert,
				KeyFile:  *mtlsKey,
			}, *mtlsPeer, exp, manifest, ropts, transfer.Options{Format: comp})
		}
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(res)
	}

	dest := *outPath
	if *toStdout {
		dest = "-"
	}
	if dest == "" {
		ext := ".tar.zst"
		if comp == pkgacct.CompressionGzip {
			ext = ".tar.gz"
		} else if comp == pkgacct.CompressionNone {
			ext = ".tar"
		}
		dest = fmt.Sprintf("uppkg-%s-%s%s", manifest.Account.Username, time.Now().UTC().Format("20060102-150405"), ext)
	}

	var w io.Writer
	if dest == "-" {
		w = os.Stdout
	} else {
		f, ferr := os.OpenFile(filepath.Clean(dest), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if ferr != nil {
			return ferr
		}
		defer f.Close()
		w = f
	}

	cs, written, err := transfer.PkgAcct(ctx, exp, manifest, w, transfer.Options{Format: comp})
	if err != nil {
		return err
	}
	summary := map[string]any{
		"account":   manifest.Account.Username,
		"format":    comp,
		"sites":     len(manifest.Sites),
		"databases": len(manifest.Databases),
		"files":     cs.FilesCount,
		"homeBytes": cs.HomeBytes,
		"bytes":     written,
		"output":    dest,
	}
	_ = json.NewEncoder(os.Stderr).Encode(summary)
	return nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
