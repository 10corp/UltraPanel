package webconfig

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testMgr(t *testing.T) (*Manager, string) {
	t.Helper()
	tmp := t.TempDir()
	sitesDir := filepath.Join(tmp, "tenants", "100001", "web", "sites")
	if err := os.MkdirAll(sitesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var seq int64
	m := &Manager{
		SitesBaseDir:   filepath.Join(tmp, "tenants"),
		BackupBaseDir:  filepath.Join(tmp, "backups"),
		LockDir:        filepath.Join(tmp, "locks"),
		SkipChown:      true,
		SkipRestorecon: false,
		HealthProbe:    func(context.Context, uint32) error { return nil },
		Now: func() time.Time {
			seq++
			return time.Date(2026, 12, 24, 15, 0, int(seq), 0, time.UTC)
		},
	}
	return m, sitesDir
}

func TestValidateFilenameAndSymlinkEscape(t *testing.T) {
	m, sitesDir := testMgr(t)
	for _, bad := range []string{"", "../etc/passwd.conf", "a/b.conf", ".hidden.conf", "site.txt", "site.conf.tmp.conf", "foo.conf.bak"} {
		if err := ValidateFilename(bad); !errors.Is(err, ErrInvalidTarget) {
			t.Fatalf("ValidateFilename(%q) = %v, want ErrInvalidTarget", bad, err)
		}
	}
	outside := filepath.Join(t.TempDir(), "secret.conf")
	_ = os.WriteFile(outside, []byte("secret"), 0o644)
	if err := os.Symlink(outside, filepath.Join(sitesDir, "escape.conf")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ReadConfig(100001, "escape.conf"); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("symlink ReadConfig = %v, want ErrInvalidTarget", err)
	}
	if _, err := m.SaveConfig(context.Background(), SaveRequest{
		UID: 100001, Server: "nginx", Filename: "escape.conf", Content: []byte("new"), Actor: "admin",
	}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("symlink SaveConfig = %v, want ErrInvalidTarget", err)
	}
}

func TestSaveWorkflowRestoreconValidationRollbackAndRevision(t *testing.T) {
	m, sitesDir := testMgr(t)
	live := filepath.Join(sitesDir, "example.com.conf")
	orig := []byte("server { listen 8080; server_name example.com; }\n")
	if err := os.WriteFile(live, orig, 0o644); err != nil {
		t.Fatal(err)
	}

	var calls []string
	var restoreconPaths []string
	failReload := false
	baselineBad := false

	m.Command = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		cmdLine := name + " " + strings.Join(args, " ")
		calls = append(calls, cmdLine)
		if name == "restorecon" && len(args) == 2 {
			restoreconPaths = append(restoreconPaths, args[1])
			return exec.CommandContext(ctx, "true")
		}
		if strings.Contains(cmdLine, " -t ") {
			cur, _ := os.ReadFile(live)
			if baselineBad || strings.Contains(string(cur), "broken") {
				return exec.CommandContext(ctx, "sh", "-c", "echo 'nginx: [emerg] unexpected end of file in /etc/ultrapanel/web/sites/example.com.conf:9' >&2; exit 1")
			}
			// Notice we return valid exit 0 WITHOUT printing "syntax is ok" to verify exit-code-only check.
			return exec.CommandContext(ctx, "true")
		}
		if strings.Contains(cmdLine, "kill -s HUP") && failReload {
			return exec.CommandContext(ctx, "sh", "-c", "echo 'permission denied' >&2; exit 1")
		}
		if strings.Contains(cmdLine, "is-active") {
			return exec.CommandContext(ctx, "sh", "-c", "echo active")
		}
		return exec.CommandContext(ctx, "true")
	}

	// 1. Invalid syntax after good baseline: must restore original file, preserve it on disk, skip reload, and surface raw stderr.
	_, err := m.SaveConfig(context.Background(), SaveRequest{
		UID: 100001, Server: "nginx", Filename: "example.com.conf",
		Content: []byte("server { broken"), Actor: "alice",
	})
	if !errors.Is(err, ErrValidationFailed) || !strings.Contains(err.Error(), "example.com.conf:9") {
		t.Fatalf("expected ErrValidationFailed with file/line error, got %v", err)
	}
	got, _ := os.ReadFile(live)
	if string(got) != string(orig) {
		t.Fatalf("original file not restored: %q", string(got))
	}
	for _, c := range calls {
		if strings.Contains(c, "kill -s") {
			t.Fatalf("reload must NOT run on failed -t: %v", calls)
		}
	}
	// Staged writes used same-directory .tmp (never /tmp/) before restorecon.
	for _, rp := range restoreconPaths {
		if !strings.HasPrefix(rp, sitesDir) {
			t.Fatalf("restorecon ran outside sitesDir: %q", rp)
		}
	}
	if matches, _ := filepath.Glob(filepath.Join(sitesDir, "*.tmp*")); len(matches) != 0 {
		t.Fatalf("leftover temp files: %v", matches)
	}

	// 2. Valid syntax + failing reload: must roll back and report ErrReloadFailed.
	failReload = true
	calls = nil
	v2 := []byte("server { listen 8080; server_name example.com; root /srv/v2; }\n")
	if _, err := m.SaveConfig(context.Background(), SaveRequest{
		UID: 100001, Server: "nginx", Filename: "example.com.conf", Content: v2, Actor: "alice",
	}); !errors.Is(err, ErrReloadFailed) {
		t.Fatalf("expected ErrReloadFailed, got %v", err)
	}
	got, _ = os.ReadFile(live)
	if string(got) != string(orig) {
		t.Fatalf("original file not restored on reload failure: %q", string(got))
	}

	// 3. Valid save passes -t + graceful HUP reload + is-active.
	failReload = false
	calls = nil
	res, err := m.SaveConfig(context.Background(), SaveRequest{
		UID: 100001, Server: "nginx", Filename: "example.com.conf", Content: v2, Actor: "alice",
	})
	if err != nil {
		t.Fatalf("valid SaveConfig failed: %v", err)
	}
	if got, _ := os.ReadFile(live); string(got) != string(v2) {
		t.Fatalf("expected v2 saved, got %q", string(got))
	}
	if !strings.Contains(strings.Join(calls, "\n"), "kill -s HUP up-web.service") {
		t.Fatalf("expected graceful HUP reload, got %v", calls)
	}
	// Roll back to pre-v2 revision stored in /var/backups/webconfig/t100001.
	if _, err := m.RollbackRevision(context.Background(), RollbackRequest{
		UID: 100001, Server: "nginx", RevisionID: res.RevisionID, Actor: "admin",
	}); err != nil {
		t.Fatalf("RollbackRevision failed: %v", err)
	}
	if got, _ := os.ReadFile(live); string(got) != string(orig) {
		t.Fatalf("rollback didn't restore original content: %q", string(got))
	}

	// 4. Baseline broken aborts before modifying live file.
	baselineBad = true
	_, err = m.SaveConfig(context.Background(), SaveRequest{
		UID: 100001, Server: "nginx", Filename: "example.com.conf", Content: v2, Actor: "alice",
	})
	if !errors.Is(err, ErrBaselineInvalid) {
		t.Fatalf("expected ErrBaselineInvalid, got %v", err)
	}
}

func TestDeleteRollbackOnIncludeErrorAndLockContention(t *testing.T) {
	m, sitesDir := testMgr(t)
	live := filepath.Join(sitesDir, "inc.conf")
	orig := []byte("# included file\n")
	if err := os.WriteFile(live, orig, 0o644); err != nil {
		t.Fatal(err)
	}

	// Simulate httpd -t failing once inc.conf is removed (broken Include).
	m.Command = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		cmdLine := name + " " + strings.Join(args, " ")
		if strings.Contains(cmdLine, " -t ") {
			if _, err := os.Stat(live); os.IsNotExist(err) {
				return exec.CommandContext(ctx, "sh", "-c", "echo 'AH00526: Include file inc.conf missing' >&2; exit 1")
			}
			return exec.CommandContext(ctx, "true")
		}
		return exec.CommandContext(ctx, "true")
	}

	if _, err := m.DeleteConfig(context.Background(), DeleteRequest{
		UID: 100001, Server: "apache", Filename: "inc.conf", Actor: "admin",
	}); !errors.Is(err, ErrValidationFailed) {
		t.Fatalf("expected ErrValidationFailed when delete breaks Include, got %v", err)
	}
	if got, _ := os.ReadFile(live); string(got) != string(orig) {
		t.Fatalf("deleted referenced file was not restored: %q", string(got))
	}

	// Lock contention: TryLock rejects concurrent caller cleanly with ErrBusy.
	unlock, err := m.acquireLock(100001, true)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	var busyErr error
	go func() {
		defer wg.Done()
		_, busyErr = m.SaveConfig(context.Background(), SaveRequest{
			UID: 100001, Server: "apache", Filename: "inc.conf", Content: []byte("# concurrent"), Actor: "bob", TryLock: true,
		})
	}()
	wg.Wait()
	unlock()
	if !errors.Is(busyErr, ErrBusy) {
		t.Fatalf("expected ErrBusy on concurrent TryLock save, got %v", busyErr)
	}
}
