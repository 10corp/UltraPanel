package transfer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/10corp/ultrapanel/internal/mtls"
	"github.com/10corp/ultrapanel/internal/pkgacct"
	"github.com/10corp/ultrapanel/internal/pki"
	"github.com/10corp/ultrapanel/internal/restorepkg"
)

type fakeDumper map[string]string

func (d fakeDumper) StreamDump(_ context.Context, db string, w io.Writer) error {
	_, err := io.WriteString(w, d[db])
	return err
}

type fakeLoader struct{ loaded map[string]string }

func (l *fakeLoader) StreamLoad(_ context.Context, db string, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	l.loaded[db] = string(b)
	return nil
}

type fakeProvisioner struct{ uid int }

func (p fakeProvisioner) Provision(_ context.Context, m pkgacct.Manifest) (restorepkg.ProvisionResult, error) {
	dbMap := map[string]string{}
	for _, d := range m.Databases {
		dbMap[d.Suffix] = fmt.Sprintf("t%d_%s", p.uid, d.Suffix)
	}
	return restorepkg.ProvisionResult{
		NewUID:          p.uid,
		AccountID:       "acct-dest",
		Username:        m.Account.Username,
		DBMap:           dbMap,
		DBUserPasswords: map[string]string{fmt.Sprintf("t%d_u1", p.uid): "pw"},
	}, nil
}

func makeFixture(t *testing.T) (exp *pkgacct.Exporter, manifest pkgacct.Manifest) {
	t.Helper()
	srcRoot := t.TempDir()
	pub := filepath.Join(srcRoot, "100001", "public_html")
	if err := os.MkdirAll(pub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pub, "index.php"), []byte("<?php echo 'zstd-pipe';"), 0o644); err != nil {
		t.Fatal(err)
	}
	sql := "CREATE DATABASE `t100001_wp`;\n" +
		"USE `t100001_wp`;\n" +
		"SET sql_mode='NO_AUTO_CREATE_USER,STRICT_TRANS_TABLES';\n" +
		"CREATE DEFINER=`t100001_u`@`localhost` VIEW v1 AS SELECT 1;\n" +
		"CREATE TABLE posts (id INT PRIMARY KEY, body TEXT);\n"
	exp = &pkgacct.Exporter{
		HomeRoot: srcRoot,
		Dumper:   fakeDumper{"t100001_wp": sql},
	}
	manifest = pkgacct.Manifest{
		Account: pkgacct.AccountSpec{
			Username:  "alice",
			Email:     "alice@example.com",
			OriginUID: 100001,
			WebServer: "apache",
		},
		Sites:     []pkgacct.SiteSpec{{Name: "example.com", Docroot: "public_html", PHPVersion: "8.0", WebServer: "apache"}},
		Databases: []pkgacct.DatabaseSpec{{Name: "t100001_wp", Suffix: "wp"}},
	}
	return exp, manifest
}

func assertDestState(t *testing.T, destRoot string, loader *fakeLoader, rep restorepkg.RestoreReport) {
	t.Helper()
	if !rep.ChecksumOK || rep.HomeFiles != 1 || len(rep.DatabasesLoaded) != 1 || rep.DatabasesLoaded[0] != "t100042_wp" {
		t.Fatalf("unexpected restore report: %+v", rep)
	}
	if rep.Manifest.Sites[0].PHPVersion != "8.3" || rep.Manifest.Sites[0].WebServer != "nginx" {
		t.Fatalf("unexpected adapted site: %+v", rep.Manifest.Sites[0])
	}
	b, err := os.ReadFile(filepath.Join(destRoot, "100042", "public_html", "index.php"))
	if err != nil || string(b) != "<?php echo 'zstd-pipe';" {
		t.Fatalf("dest home file mismatch: %q err=%v", b, err)
	}
	s := loader.loaded["t100042_wp"]
	if strings.Contains(s, "CREATE DATABASE") || strings.Contains(s, "USE `t100001_wp`") ||
		strings.Contains(s, "NO_AUTO_CREATE_USER") || !strings.Contains(s, "DEFINER=CURRENT_USER") {
		t.Fatalf("unsanitized SQL streamed to destination:\n%s", s)
	}
}

func destCaps() restorepkg.DestCaps {
	return restorepkg.DestCaps{
		AllowedPHPVersions: []string{"8.3", "8.4"},
		AllowApache:        false,
		AllowVinyl:         true,
		AllowValkey:        true,
	}
}

func TestStreamPipeZstdEndToEnd(t *testing.T) {
	exp, m := makeFixture(t)
	destRoot := t.TempDir()
	loader := &fakeLoader{loaded: map[string]string{}}

	var maxProg atomic.Int64
	res, err := StreamPipe(context.Background(), exp, m, restorepkg.Options{
		HomeRoot:        destRoot,
		VerifyChecksums: true,
		Caps:            destCaps(),
		Provisioner:     fakeProvisioner{uid: 100042},
		Loader:          loader,
	}, Options{
		Format: pkgacct.CompressionZstd,
		OnProgress: func(n int64) {
			maxProg.Store(n)
		},
	})
	if err != nil {
		t.Fatalf("StreamPipe failed: %v", err)
	}
	if res.Mode != ModePipe || res.Format != pkgacct.CompressionZstd || res.BytesSent == 0 || res.BytesSent != res.BytesReceived || maxProg.Load() != res.BytesSent {
		t.Fatalf("unexpected transfer metrics: %+v progress=%d", res, maxProg.Load())
	}
	assertDestState(t, destRoot, loader, res.Report)
}

func issueTestNodeCert(t *testing.T, ca *pki.CA, nodeUUID string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := ca.SignNodeCSR(csr, nodeUUID)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(signed.DER)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{signed.DER}, PrivateKey: key, Leaf: leaf}
}

func TestPushAndPullOverMTLS(t *testing.T) {
	ca, err := pki.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	foreignCA, err := pki.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	srcNodeID := "11111111-1111-4111-8111-111111111111"
	dstNodeID := "22222222-2222-4222-8222-222222222222"
	srcCert := issueTestNodeCert(t, ca, srcNodeID)
	dstCert := issueTestNodeCert(t, ca, dstNodeID)
	foreignCert := issueTestNodeCert(t, foreignCA, srcNodeID)

	exp, manifest := makeFixture(t)
	pushDestRoot := t.TempDir()
	pushLoader := &fakeLoader{loaded: map[string]string{}}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, cancelSrv := context.WithCancel(context.Background())
	defer cancelSrv()

	srv := &Server{
		TLS: MTLSConfig{
			CAPool:         ca.Pool(),
			Reloadable:     mtls.NewStatic(dstCert),
			AllowedPeerIDs: []string{mtls.NodeID(srcNodeID)},
		},
		OnPush: func(_ context.Context, req RemoteRestoreOptions) (restorepkg.Options, error) {
			return restorepkg.Options{
				HomeRoot:        pushDestRoot,
				VerifyChecksums: true,
				Caps:            destCaps(),
				Provisioner:     fakeProvisioner{uid: 100042},
				Loader:          pushLoader,
			}, nil
		},
		OnPull: func(_ context.Context, acct string, _ RemoteExportOptions) (*pkgacct.Exporter, pkgacct.Manifest, error) {
			if acct != "alice" {
				return nil, pkgacct.Manifest{}, fmt.Errorf("unknown account %s", acct)
			}
			return exp, manifest, nil
		},
	}

	srvErr := make(chan error, 1)
	go func() { srvErr <- srv.Serve(srvCtx, ln) }()

	// 1. PushOverMTLS directly streams .tar.zst over TLS 1.3 mTLS socket into destination OnPush.
	srcTLS := MTLSConfig{CAPool: ca.Pool(), StaticCert: &srcCert}
	pushRes, err := PushOverMTLS(context.Background(), ln.Addr().String(), srcTLS, mtls.NodeID(dstNodeID), exp, manifest, RemoteRestoreOptions{})
	if err != nil {
		t.Fatalf("PushOverMTLS failed: %v", err)
	}
	if pushRes.Mode != ModeMTLS || pushRes.Format != pkgacct.CompressionZstd || pushRes.BytesSent == 0 || pushRes.BytesSent != pushRes.BytesReceived {
		t.Fatalf("unexpected mTLS push metrics: %+v", pushRes)
	}
	assertDestState(t, pushDestRoot, pushLoader, pushRes.Report)

	// 2. PullOverMTLS dials server and streams .tar.zst into local restorepkg.Restore.
	pullDestRoot := t.TempDir()
	pullLoader := &fakeLoader{loaded: map[string]string{}}
	pullRes, err := PullOverMTLS(context.Background(), ln.Addr().String(), srcTLS, mtls.NodeID(dstNodeID), "alice", RemoteExportOptions{}, restorepkg.Options{
		HomeRoot:        pullDestRoot,
		VerifyChecksums: true,
		Caps:            destCaps(),
		Provisioner:     fakeProvisioner{uid: 100042},
		Loader:          pullLoader,
	})
	if err != nil {
		t.Fatalf("PullOverMTLS failed: %v", err)
	}
	if pullRes.Mode != ModeMTLS || pullRes.BytesReceived == 0 {
		t.Fatalf("unexpected mTLS pull metrics: %+v", pullRes)
	}
	assertDestState(t, pullDestRoot, pullLoader, pullRes.Report)

	// 3. Reject mismatched server SPIFFE pinning and foreign CA client certificates.
	if _, err := PushOverMTLS(context.Background(), ln.Addr().String(), srcTLS, mtls.NodeID("33333333-3333-4333-8333-333333333333"), exp, manifest, RemoteRestoreOptions{}); err == nil {
		t.Fatal("expected wrong server SPIFFE identity to fail handshake")
	}
	foreignTLS := MTLSConfig{CAPool: ca.Pool(), StaticCert: &foreignCert}
	if _, err := PullOverMTLS(context.Background(), ln.Addr().String(), foreignTLS, mtls.NodeID(dstNodeID), "alice", RemoteExportOptions{}, restorepkg.Options{DryRun: true}); err == nil {
		t.Fatal("expected foreign CA client certificate to be rejected")
	}

	cancelSrv()
	if err := <-srvErr; err != nil {
		t.Fatalf("Serve exit error: %v", err)
	}
}

func TestPushAndPullOverSSH(t *testing.T) {
	// Reject unsafe SSH hosts/users/binaries before spawning anything.
	if _, err := (SSHConfig{Host: "-oProxyCommand=id", User: "root"}).normalized("restorepkg"); err == nil {
		t.Fatal("expected unsafe host rejection")
	}
	if _, err := (SSHConfig{Host: "dst.example.com", StrictHostKeyChecking: "no"}).normalized("restorepkg"); err == nil {
		t.Fatal("expected unsafe StrictHostKeyChecking=no rejection")
	}

	exp, manifest := makeFixture(t)
	helperDir := t.TempDir()
	// Re-use test binary as mock ssh endpoint streaming stdin<->stdout without touching archive files on disk.
	helperCmd := func(ctx context.Context, _ string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=TestTransferSSHHelperProcess")
		cmd.Env = append(os.Environ(),
			"UP_SSH_HELPER=1",
			"UP_SSH_ARGS="+strings.Join(args, "\n"),
			"UP_HELPER_SRC="+exp.HomeRoot,
			"UP_HELPER_DST="+helperDir,
		)
		return cmd
	}

	verify := true
	pushRes, err := PushOverSSH(context.Background(), exp, manifest, SSHConfig{
		Host:           "dst.example.net",
		Port:           2222,
		User:           "panel",
		KnownHostsFile: "/etc/ultrapanel/known_hosts",
		Command:        helperCmd,
	}, RemoteRestoreOptions{Username: "alice2", VerifyChecksums: &verify})
	if err != nil {
		t.Fatalf("PushOverSSH failed: %v", err)
	}
	if pushRes.Mode != ModeSSH || pushRes.Format != pkgacct.CompressionZstd || pushRes.BytesSent == 0 || !pushRes.Report.ChecksumOK || pushRes.Report.Provision.NewUID != 100042 {
		t.Fatalf("unexpected SSH push result: %+v", pushRes)
	}

	// Verify pull over SSH reads zstd bytes straight from stdout pipe into restorepkg.Restore.
	pullDest := t.TempDir()
	pullLoader := &fakeLoader{loaded: map[string]string{}}
	pullRes, err := PullOverSSH(context.Background(), SSHConfig{
		Host:    "src.example.net",
		Command: helperCmd,
	}, "alice", RemoteExportOptions{}, restorepkg.Options{
		HomeRoot:        pullDest,
		VerifyChecksums: true,
		Caps:            destCaps(),
		Provisioner:     fakeProvisioner{uid: 100042},
		Loader:          pullLoader,
	})
	if err != nil {
		t.Fatalf("PullOverSSH failed: %v", err)
	}
	if pullRes.Mode != ModeSSH || pullRes.Format != pkgacct.CompressionZstd || pullRes.BytesReceived == 0 {
		t.Fatalf("unexpected SSH pull result: %+v", pullRes)
	}
	assertDestState(t, pullDest, pullLoader, pullRes.Report)
}

func TestTransferSSHHelperProcess(t *testing.T) {
	if os.Getenv("UP_SSH_HELPER") != "1" {
		return
	}
	joined := os.Getenv("UP_SSH_ARGS")
	if !strings.Contains(joined, "BatchMode=yes") || !strings.Contains(joined, "StrictHostKeyChecking=yes") {
		fmt.Fprintf(os.Stderr, "missing hardened ssh flags: %q", joined)
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	switch {
	case strings.Contains(joined, "'restorepkg' '-file' '-'"):
		// Verify zstd magic bytes arrive on stdin and restore cleanly.
		loader := &fakeLoader{loaded: map[string]string{}}
		rep, _, err := RestorePkg(ctx, os.Stdin, restorepkg.Options{
			HomeRoot:        os.Getenv("UP_HELPER_DST"),
			VerifyChecksums: true,
			Caps:            destCaps(),
			Provisioner:     fakeProvisioner{uid: 100042},
			Loader:          loader,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "helper restore failed: %v", err)
			os.Exit(1)
		}
		_ = json.NewEncoder(os.Stdout).Encode(cliRestoreSummary{
			Username:        rep.Provision.Username,
			NewUID:          rep.Provision.NewUID,
			AccountID:       rep.Provision.AccountID,
			HomeFiles:       rep.HomeFiles,
			HomeBytes:       rep.HomeBytes,
			DatabasesLoaded: rep.DatabasesLoaded,
			DBMap:           rep.Provision.DBMap,
			DBUserPasswords: rep.Provision.DBUserPasswords,
			ChecksumOK:      rep.ChecksumOK,
			Warnings:        rep.Warnings,
		})
	case strings.Contains(joined, "'pkgacct' '-account' 'alice' '-out' '-' '-format' 'zstd'"):
		srcRoot := os.Getenv("UP_HELPER_SRC")
		sql := "CREATE DATABASE `t100001_wp`;\n" +
			"USE `t100001_wp`;\n" +
			"SET sql_mode='NO_AUTO_CREATE_USER,STRICT_TRANS_TABLES';\n" +
			"CREATE DEFINER=`t100001_u`@`localhost` VIEW v1 AS SELECT 1;\n" +
			"CREATE TABLE posts (id INT PRIMARY KEY, body TEXT);\n"
		exp := &pkgacct.Exporter{
			HomeRoot: srcRoot,
			Dumper:   fakeDumper{"t100001_wp": sql},
		}
		m := pkgacct.Manifest{
			Account:   pkgacct.AccountSpec{Username: "alice", Email: "alice@example.com", OriginUID: 100001, WebServer: "apache"},
			Sites:     []pkgacct.SiteSpec{{Name: "example.com", Docroot: "public_html", PHPVersion: "8.0", WebServer: "apache"}},
			Databases: []pkgacct.DatabaseSpec{{Name: "t100001_wp", Suffix: "wp"}},
		}
		if _, _, err := PkgAcct(ctx, exp, m, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "helper pkgacct failed: %v", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unexpected remote ssh args: %q", joined)
		os.Exit(3)
	}
	os.Exit(0)
}

func TestParseEndpoint(t *testing.T) {
	ep, err := ParseEndpoint("ssh://ops@dst.example.net:2222")
	if err != nil || ep.Mode != ModeSSH || ep.User != "ops" || ep.Host != "dst.example.net" || ep.Port != 2222 {
		t.Fatalf("unexpected ssh endpoint: %+v err=%v", ep, err)
	}
	ep, err = ParseEndpoint("mtls://[fd00::2]:7445")
	if err != nil || ep.Mode != ModeMTLS || ep.Host != "fd00::2" || ep.Port != 7445 || ep.Addr != "[fd00::2]:7445" {
		t.Fatalf("unexpected mtls endpoint: %+v err=%v", ep, err)
	}
	for _, bad := range []string{"http://bad.example.com", "mtls://no-port.example.com", "ssh://"} {
		if _, err := ParseEndpoint(bad); err == nil {
			t.Fatalf("expected error for endpoint %q", bad)
		}
	}
}
