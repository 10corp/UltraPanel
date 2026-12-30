package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSignedReleaseVerifyAndAtomicUpgradeRollback(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	binV1 := []byte("ultrapanel-v1")
	binV2 := []byte("ultrapanel-v2-upgraded")
	sumV2 := sha256.Sum256(binV2)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/panel-api":
			_, _ = w.Write(binV2)
		case "/tampered":
			_, _ = w.Write([]byte("corrupt-bytes"))
		}
	}))
	defer srv.Close()

	m := ReleaseManifest{
		Version: "2.1.0",
		Arch:    "linux/amd64",
		SHA256:  map[string]string{"panel-api": hex.EncodeToString(sumV2[:])},
		URLs:    map[string]string{"panel-api": srv.URL + "/panel-api"},
	}
	payload, _ := m.CanonicalPayload()
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))

	dir := t.TempDir()
	dst := filepath.Join(dir, "panel-api")
	if err := os.WriteFile(dst, binV1, 0o755); err != nil {
		t.Fatal(err)
	}

	res, err := AtomicUpgradeVerified(context.Background(), srv.Client(), m, pub, dir, []string{"panel-api"})
	if err != nil || res["panel-api"] != hex.EncodeToString(sumV2[:]) {
		t.Fatalf("AtomicUpgradeVerified failed: res=%v err=%v", res, err)
	}
	got, _ := os.ReadFile(dst)
	if string(got) != string(binV2) {
		t.Fatalf("binary was not upgraded: %q", got)
	}
	bak, _ := os.ReadFile(dst + ".bak")
	if string(bak) != string(binV1) {
		t.Fatalf("rollback backup missing: %q", bak)
	}

	// Reject wrong signature & SHA-256 tamper without overwriting existing binary.
	mBadSig := m
	mBadSig.Version = "9.9.9"
	if _, err := AtomicUpgradeVerified(context.Background(), srv.Client(), mBadSig, pub, dir, []string{"panel-api"}); err == nil {
		t.Fatal("expected Ed25519 signature rejection")
	}

	mTamper := ReleaseManifest{
		Version: "2.1.1",
		Arch:    "linux/amd64",
		SHA256:  map[string]string{"panel-api": hex.EncodeToString(sumV2[:])},
		URLs:    map[string]string{"panel-api": srv.URL + "/tampered"},
	}
	p2, _ := mTamper.CanonicalPayload()
	mTamper.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, p2))
	if _, err := AtomicUpgradeVerified(context.Background(), srv.Client(), mTamper, pub, dir, []string{"panel-api"}); err == nil {
		t.Fatal("expected SHA-256 checksum mismatch rejection")
	}
	stillV2, _ := os.ReadFile(dst)
	if string(stillV2) != string(binV2) {
		t.Fatalf("existing binary modified despite checksum failure")
	}
}

func TestCLIOpenAPIAndCatalogCommands(t *testing.T) {
	if err := run([]string{"openapi", "-format", "yaml"}); err != nil {
		t.Fatalf("ultracli openapi yaml failed: %v", err)
	}
	if err := run([]string{"--json", "apps", "catalog"}); err != nil {
		t.Fatalf("ultracli apps catalog failed: %v", err)
	}
	if err := run([]string{"--json", "php", "list"}); err != nil {
		t.Fatalf("ultracli php list failed: %v", err)
	}
	if err := run([]string{"php", "install-image", "-version", "5.6"}); err == nil {
		t.Fatal("expected unsupported pre-7.4 PHP version rejected")
	}
	if err := run([]string{"php", "install-image", "-version", "8.4", "-source", "remi"}); err == nil {
		t.Fatal("expected remi PHP source rejected for security")
	}
}

func TestUpdateVerifyPolicyAntiRollbackAndExpiry(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	sign := func(m ReleaseManifest) ReleaseManifest {
		p, err := m.CanonicalPayload()
		if err != nil {
			t.Fatal(err)
		}
		m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, p))
		return m
	}
	arch := runtime.GOOS + "/" + runtime.GOARCH

	valid := sign(ReleaseManifest{
		Version:   "2.2.0",
		Arch:      arch,
		ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339),
	})
	if err := valid.VerifyPolicy(pub, now, "2.1.0"); err != nil {
		t.Fatalf("expected valid upgrade to pass: %v", err)
	}
	// Reject same or lower version (anti-rollback).
	if err := valid.VerifyPolicy(pub, now, "2.2.0"); err == nil {
		t.Fatal("expected equal version rollback to fail")
	}
	if err := valid.VerifyPolicy(pub, now, "2.3.0"); err == nil {
		t.Fatal("expected downgrade rollback to fail")
	}
	// Reject missing expires_at.
	noExp := sign(ReleaseManifest{Version: "2.2.0", Arch: arch})
	if err := noExp.VerifyPolicy(pub, now, "2.1.0"); err == nil {
		t.Fatal("expected missing expires_at to fail")
	}
	// Reject expired manifest.
	expired := sign(ReleaseManifest{
		Version:   "2.2.0",
		Arch:      arch,
		ExpiresAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
	})
	if err := expired.VerifyPolicy(pub, now, "2.1.0"); err == nil {
		t.Fatal("expected expired manifest to fail")
	}
	// Reject wrong architecture.
	badArch := sign(ReleaseManifest{
		Version:   "2.2.0",
		Arch:      "plan9/riscv64",
		ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339),
	})
	if err := badArch.VerifyPolicy(pub, now, "2.1.0"); err == nil {
		t.Fatal("expected arch mismatch to fail")
	}
}

func TestFreshInstallAntiRollbackUsesCompiledVersion(t *testing.T) {
	missingState := filepath.Join(t.TempDir(), "update-state.json")
	installed, err := effectiveInstalledVersion(missingState, "0.2.0-dev")
	if err != nil {
		t.Fatalf("effectiveInstalledVersion: %v", err)
	}
	if installed != "0.2.0-dev" {
		t.Fatalf("got installed=%q, want 0.2.0-dev", installed)
	}

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	arch := runtime.GOOS + "/" + runtime.GOARCH
	sign := func(ver string) ReleaseManifest {
		m := ReleaseManifest{
			Version:   ver,
			Arch:      arch,
			ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339),
			SHA256:    map[string]string{"ultracli": strings.Repeat("a", 64)},
			URLs:      map[string]string{"ultracli": "https://releases.ultrapanel.invalid/ultracli"},
		}
		payload, _ := m.CanonicalPayload()
		m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
		return m
	}

	// Reject downgrade and same-version replay on a fresh node.
	for _, oldVer := range []string{"0.1.9", "0.2.0", "0.2.0-dev"} {
		if err := sign(oldVer).VerifyPolicy(pub, now, installed); err == nil {
			t.Fatalf("expected %s to be rejected against fresh compiled %s", oldVer, installed)
		}
	}
	// Accept newer releases.
	for _, newVer := range []string{"0.2.1", "1.0.0"} {
		if err := sign(newVer).VerifyPolicy(pub, now, installed); err != nil {
			t.Fatalf("expected %s to be accepted on fresh node: %v", newVer, err)
		}
	}
}

func TestResolveMigratorDSNAndPermissions(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "migrator.env")
	if err := os.WriteFile(envPath, []byte("# panel_migrator only\nULTRAPANEL_MIGRATOR_DSN='host=/run/panel-pg user=panel_migrator password=secret dbname=ultrapanel'\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dsn, src, err := resolveMigratorDSN("", envPath)
	if err != nil {
		t.Fatalf("resolveMigratorDSN(0600 file): %v", err)
	}
	if src != envPath || !strings.Contains(dsn, "user=panel_migrator") {
		t.Fatalf("unexpected resolved dsn=%q src=%q", dsn, src)
	}

	// Explicit -dsn flag takes highest precedence.
	dsn, src, err = resolveMigratorDSN("postgres://custom/db", envPath)
	if err != nil || src != "flag:--dsn" || dsn != "postgres://custom/db" {
		t.Fatalf("unexpected flag override result: dsn=%q src=%q err=%v", dsn, src, err)
	}

	// Reject world/group-readable migrator env file (fail closed).
	if err := os.Chmod(envPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveMigratorDSN("", envPath); err == nil {
		t.Fatal("expected resolveMigratorDSN to reject 0640 migrator env file")
	}
	if err := os.Chmod(envPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveMigratorDSN("", envPath); err == nil {
		t.Fatal("expected resolveMigratorDSN to reject 0644 migrator env file")
	}

	// Environment variable fallback works without -env flag.
	t.Setenv("ULTRAPANEL_MIGRATOR_DSN", "host=/run/panel-pg user=panel_migrator dbname=ultrapanel")
	dsn, src, err = resolveMigratorDSN("", "")
	if err != nil || src != "env:ULTRAPANEL_MIGRATOR_DSN" || !strings.Contains(dsn, "panel_migrator") {
		t.Fatalf("env fallback failed: dsn=%q src=%q err=%v", dsn, src, err)
	}
}

func TestOptReleaseSwapRollbackAndRetention(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	pay21 := []byte("bin-2.1.0")
	sum21 := sha256.Sum256(pay21)
	pay22 := []byte("bin-2.2.0")
	sum22 := sha256.Sum256(pay22)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/2.1.0/ultracli", "/2.1.0/panel-agent", "/2.1.0/pkgacct":
			_, _ = w.Write(pay21)
		case "/2.2.0/ultracli", "/2.2.0/panel-agent", "/2.2.0/pkgacct":
			_, _ = w.Write(pay22)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	signManifest := func(ver string, sum [32]byte) ReleaseManifest {
		hexSum := hex.EncodeToString(sum[:])
		m := ReleaseManifest{
			Version:   ver,
			Arch:      runtime.GOOS + "/" + runtime.GOARCH,
			ExpiresAt: time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
			SHA256:    map[string]string{"ultracli": hexSum, "panel-agent": hexSum, "pkgacct": hexSum},
			URLs: map[string]string{
				"ultracli":    srv.URL + "/" + ver + "/ultracli",
				"panel-agent": srv.URL + "/" + ver + "/panel-agent",
				"pkgacct":     srv.URL + "/" + ver + "/pkgacct",
			},
		}
		p, _ := m.CanonicalPayload()
		m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, p))
		return m
	}

	optRoot := filepath.Join(t.TempDir(), "opt-ultrapanel")
	sbinDir := filepath.Join(t.TempDir(), "sbin")
	stateFile := filepath.Join(t.TempDir(), "update-state.json")

	// Pre-populate historical releases 1.0.0, 1.1.0, 1.2.0, 2.0.0 with current -> releases/2.0.0
	for _, v := range []string{"1.0.0", "1.1.0", "1.2.0", "2.0.0"} {
		binDir := filepath.Join(optRoot, "releases", v, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, b := range []string{"ultracli", "panel-agent", "pkgacct"} {
			if err := os.WriteFile(filepath.Join(binDir, b), []byte("old-"+v), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := atomicSwapSymlink(filepath.Join(optRoot, "current"), filepath.Join("releases", "2.0.0")); err != nil {
		t.Fatal(err)
	}

	// Reject path-traversal release version even with valid signature.
	badVer := signManifest("../evil", sum21)
	if _, err := ApplyReleaseUpgrade(context.Background(), ReleaseUpgradeOptions{
		HTTPClient: srv.Client(), Manifest: badVer, PubKey: pub,
		OptRoot: optRoot, SbinDir: sbinDir, Binaries: []string{"ultracli"},
	}); err == nil {
		t.Fatal("expected unsafe release version '../evil' to be rejected")
	}

	// 1. Atomic upgrade 2.0.0 -> 2.1.0 with relabel, sbin symlinks, migrate, restart, healthcheck, and retention=3.
	var steps []string
	res, err := ApplyReleaseUpgrade(context.Background(), ReleaseUpgradeOptions{
		HTTPClient: srv.Client(),
		Manifest:   signManifest("2.1.0", sum21),
		PubKey:     pub,
		OptRoot:    optRoot,
		SbinDir:    sbinDir,
		Binaries:   []string{"ultracli", "panel-agent", "pkgacct"},
		Retain:     3,
		StateFile:  stateFile,
		Relabel: func(dir string) error {
			steps = append(steps, "relabel:"+filepath.Base(dir))
			return nil
		},
		Migrate: func(_ context.Context, cliBin string) error {
			steps = append(steps, "migrate:"+cliBin)
			return nil
		},
		Restart: func(_ context.Context) error {
			steps = append(steps, "restart")
			return nil
		},
		HealthCheck: func(_ context.Context) error {
			steps = append(steps, "health")
			return nil
		},
	})
	if err != nil {
		t.Fatalf("ApplyReleaseUpgrade(2.1.0) failed: %v", err)
	}
	if res.CurrentTarget != filepath.Join("releases", "2.1.0") || !res.Migrated {
		t.Fatalf("unexpected result: %+v", res)
	}
	curLink, err := os.Readlink(filepath.Join(optRoot, "current"))
	if err != nil || curLink != filepath.Join("releases", "2.1.0") {
		t.Fatalf("current symlink = %q (err=%v), want releases/2.1.0", curLink, err)
	}
	sbinTarget, err := os.Readlink(filepath.Join(sbinDir, "pkgacct"))
	if err != nil || sbinTarget != filepath.Join(optRoot, "current", "bin", "pkgacct") {
		t.Fatalf("sbin pkgacct symlink = %q (err=%v)", sbinTarget, err)
	}
	// Verify retain=3 pruned 1.0.0 and 1.1.0, leaving 1.2.0, 2.0.0, 2.1.0.
	for _, gone := range []string{"1.0.0", "1.1.0"} {
		if _, err := os.Stat(filepath.Join(optRoot, "releases", gone)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected old release %s to be pruned, stat err=%v", gone, err)
		}
	}
	for _, kept := range []string{"1.2.0", "2.0.0", "2.1.0"} {
		if _, err := os.Stat(filepath.Join(optRoot, "releases", kept, "bin", "ultracli")); err != nil {
			t.Fatalf("expected retained release %s to exist: %v", kept, err)
		}
	}
	// State recorded and step order preserved.
	if stVer, serr := readUpdateState(stateFile); serr != nil || stVer != "2.1.0" {
		t.Fatalf("state version = %q (err=%v), want 2.1.0", stVer, serr)
	}
	wantMigrate := "migrate:" + filepath.Join(optRoot, "current", "bin", "ultracli")
	joined := strings.Join(steps, " > ")
	if !strings.Contains(joined, "relabel:2.1.0 > relabel:current > "+wantMigrate+" > restart > health") {
		t.Fatalf("unexpected upgrade sequence: %s", joined)
	}

	// 2. Failed health check automatically rolls back current -> releases/2.1.0 and restarts services.
	var restartTargets []string
	resFail, err := ApplyReleaseUpgrade(context.Background(), ReleaseUpgradeOptions{
		HTTPClient: srv.Client(),
		Manifest:   signManifest("2.2.0", sum22),
		PubKey:     pub,
		OptRoot:    optRoot,
		SbinDir:    sbinDir,
		Binaries:   []string{"ultracli", "panel-agent"},
		Retain:     3,
		StateFile:  stateFile,
		Restart: func(_ context.Context) error {
			tlink, _ := os.Readlink(filepath.Join(optRoot, "current"))
			restartTargets = append(restartTargets, tlink)
			return nil
		},
		HealthCheck: func(_ context.Context) error {
			return errors.New("readyz returned 503")
		},
	})
	if err == nil || resFail == nil || !resFail.RolledBack {
		t.Fatalf("expected health failure with RolledBack=true, got res=%+v err=%v", resFail, err)
	}
	curAfterRollback, err := os.Readlink(filepath.Join(optRoot, "current"))
	if err != nil || curAfterRollback != filepath.Join("releases", "2.1.0") {
		t.Fatalf("after rollback current = %q (err=%v), want releases/2.1.0", curAfterRollback, err)
	}
	if len(restartTargets) != 2 || restartTargets[0] != filepath.Join("releases", "2.2.0") || restartTargets[1] != filepath.Join("releases", "2.1.0") {
		t.Fatalf("unexpected restart sequence during rollback: %v", restartTargets)
	}
	// Anti-rollback state must NOT advance to 2.2.0 when rolled back.
	if stVer, serr := readUpdateState(stateFile); serr != nil || stVer != "2.1.0" {
		t.Fatalf("state version after rollback = %q (err=%v), want 2.1.0", stVer, serr)
	}
}

func TestCLIChannelStatusSwitchSignAndDryRunApply(t *testing.T) {
	dir := t.TempDir()
	keyPrefix := filepath.Join(dir, "mirror")
	if err := run([]string{"--json", "update", "sign-channels", "-gen-key", keyPrefix}); err != nil {
		t.Fatalf("sign-channels -gen-key: %v", err)
	}
	pubBytes, err := os.ReadFile(keyPrefix + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := strings.TrimSpace(string(pubBytes))

	rpmName := "ultrapanel-0.3.0~beta.1-1.el10.x86_64.rpm"
	rpmPayload := []byte("rpm-bytes-test")
	var srvURL string
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	channelsPath := filepath.Join(dir, "channels.json")
	channelsBody := `{"generated_at":"2026-12-24T18:00:00Z","channels":{"stable":{"version":"0.2.0","rpm_name":"ultrapanel-0.2.0-1.el10.x86_64.rpm","rpm_url":"` + srvURL + `/stable/rpms/ultrapanel-0.2.0-1.el10.x86_64.rpm","sha512_url":"` + srvURL + `/stable/rpms/ultrapanel-0.2.0-1.el10.x86_64.rpm.sha512","repo_url":"` + srvURL + `/stable/rpms/","released_at":"2026-12-20","notes":"Stable"},"beta":{"version":"0.3.0-beta.1","rpm_name":"` + rpmName + `","rpm_url":"` + srvURL + `/beta/rpms/` + rpmName + `","sha512_url":"` + srvURL + `/beta/rpms/` + rpmName + `.sha512","repo_url":"` + srvURL + `/beta/rpms/","released_at":"2026-12-24","notes":"Beta"}}}`
	if err := os.WriteFile(channelsPath, []byte(channelsBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"update", "sign-channels", "-in", channelsPath, "-key", keyPrefix + ".key"}); err != nil {
		t.Fatalf("sign-channels: %v", err)
	}
	rawJSON, _ := os.ReadFile(channelsPath)
	rawSHA, _ := os.ReadFile(channelsPath + ".sha512")
	rawSig, _ := os.ReadFile(channelsPath + ".sig")

	// Compute sha512 for fake beta rpm via sh/crypto.
	sumCmd := sha512SumHex(rpmPayload)
	mux.HandleFunc("/channels.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rawJSON) })
	mux.HandleFunc("/channels.json.sha512", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rawSHA) })
	mux.HandleFunc("/channels.json.sig", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rawSig) })
	mux.HandleFunc("/beta/rpms/"+rpmName, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rpmPayload) })
	mux.HandleFunc("/beta/rpms/"+rpmName+".sha512", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(sumCmd + "  " + rpmName + "\n"))
	})

	envPath := filepath.Join(dir, "update-channel.env")
	yumPath := filepath.Join(dir, "ultrapanel.repo")
	statePath := filepath.Join(dir, "update-state.json")
	lockPath := filepath.Join(dir, "update.lock")
	logPath := filepath.Join(dir, "update.log")

	if err := run([]string{"update", "channel", "-channel-env", envPath, "-yum-repo", yumPath, "-repo-url", srvURL, "-pubkey", pubB64, "beta"}); err != nil {
		t.Fatalf("update channel beta: %v", err)
	}
	if err := run([]string{"update", "channel", "-channel-env", envPath, "-yum-repo", yumPath, "invalid"}); err == nil {
		t.Fatal("expected invalid channel rejected")
	}
	if err := run([]string{"update", "policy", "-channel-env", envPath, "-dry-run", "security"}); err != nil {
		t.Fatalf("update policy security: %v", err)
	}
	if err := run([]string{"update", "policy", "-channel-env", envPath, "-dry-run", "nightly"}); err == nil {
		t.Fatal("expected nightly policy rejected")
	}
	if err := run([]string{"update", "policy", "-channel-env", envPath, "-dry-run", "manual"}); err != nil {
		t.Fatalf("update policy manual: %v", err)
	}
	if err := run([]string{"--json", "update", "auto-run", "-channel-env", envPath, "-yum-repo", yumPath, "-state", statePath, "-lock", lockPath, "-log", logPath, "-dry-run", "-skip-migrate"}); err != nil {
		t.Fatalf("update auto-run (manual skip): %v", err)
	}
	if err := run([]string{"--json", "update", "status", "-channel-env", envPath, "-state", statePath, "-lock", lockPath}); err != nil {
		t.Fatalf("update status: %v", err)
	}
	if err := run([]string{"update", "apply", "-channel-env", envPath, "-yum-repo", yumPath, "-state", statePath, "-lock", lockPath, "-log", logPath, "-scope", "security", "-dry-run", "-skip-migrate"}); err != nil {
		t.Fatalf("update apply dry-run: %v", err)
	}
	if err := run([]string{"update", "apply", "-channel-env", envPath, "-scope", "nightly", "-dry-run"}); err == nil {
		t.Fatal("expected nightly scope rejected")
	}
}

func sha512SumHex(b []byte) string {
	s := sha512.Sum512(b)
	return hex.EncodeToString(s[:])
}
