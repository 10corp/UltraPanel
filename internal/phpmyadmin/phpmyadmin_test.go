package phpmyadmin

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPhpMyAdminLaunchStatusStopAndIsolation(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var ran [][]string

	mgr := &Manager{
		RunBaseDir:  filepath.Join(tmp, "pma"),
		MySQLSocket: "/run/mysqld/mysqld.sock",
		Now:         func() time.Time { return now },
		Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
			ran = append(ran, append([]string{name}, args...))
			return exec.CommandContext(ctx, "true")
		},
	}

	// Reject foreign tenant database names.
	if _, _, err := mgr.Launch(context.Background(), LaunchRequest{UID: 100001, Database: "t100002_wp"}); err == nil {
		t.Fatal("expected foreign database rejection")
	}

	sess, pw, err := mgr.Launch(context.Background(), LaunchRequest{
		UID:      100001,
		Database: "t100001_shop",
		Host:     "node1.example.net",
		TTL:      30 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if len(pw) < 16 || len(sess.Token) != 43 || !strings.HasPrefix(sess.EphemeralUser, "t100001_pma") {
		t.Fatalf("unexpected session credentials: %+v", sess)
	}
	if !strings.Contains(sess.URL, "ultrapanel_sso="+sess.Token) || sess.ContainerName != "up-pma-100001" {
		t.Fatalf("unexpected session URL/container: %+v", sess)
	}
	if len(ran) != 1 || !slices.Contains(ran[0], "--read-only") || !slices.Contains(ran[0], "--cap-drop=ALL") || !slices.Contains(ran[0], "--rm") {
		t.Fatalf("podman run missing hardening flags: %v", ran)
	}

	// Config & signon files written.
	cfgPath := filepath.Join(tmp, "pma", "t100001-cfg", "config.user.inc.php")
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil || !strings.Contains(string(rawCfg), "'auth_type'] = 'signon'") {
		t.Fatalf("unexpected config.user.inc.php: err=%v body=%s", err, string(rawCfg))
	}

	if _, ok := mgr.Status(100001); !ok {
		t.Fatal("expected session to be active")
	}

	// Advance clock past TTL and verify automatic expiry cleanup.
	now = now.Add(31 * time.Minute)
	dropped := mgr.CleanupExpired(context.Background())
	if len(dropped) != 1 || dropped[0].UID != 100001 || dropped[0].User != sess.EphemeralUser {
		t.Fatalf("unexpected expired cleanup: %+v", dropped)
	}
	if _, ok := mgr.Status(100001); ok {
		t.Fatal("expected session to be stopped after expiry")
	}
	if _, err := os.Stat(filepath.Join(tmp, "pma", "t100001")); !os.IsNotExist(err) {
		t.Fatal("expected tenant token dir removed on stop")
	}

	// Syntax check embedded signon.php if php CLI is available.
	if php, err := exec.LookPath("php"); err == nil {
		p := filepath.Join(tmp, "signon.php")
		if err := os.WriteFile(p, SignonScript, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(php, "-l", p).CombinedOutput(); err != nil {
			t.Fatalf("php -l signon.php failed: %v\n%s", err, string(out))
		}
	}
}
