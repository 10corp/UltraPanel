package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
)

func TestOpenRegularInStageRejectsSymlink(t *testing.T) {
	stage := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret.sql")
	if err := os.WriteFile(secret, []byte("-- Dump completed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(stage, "link.sql")); err != nil {
		t.Fatal(err)
	}
	if _, err := openRegularInStage(stage, "link.sql"); err == nil {
		t.Fatal("expected symlink dump in staging dir to be rejected")
	}
	if err := verifyDumpFile(stage, "link.sql"); err == nil {
		t.Fatal("expected verifyDumpFile to reject symlink")
	}
}

func TestCronSecurityHardening(t *testing.T) {
	got := quoteSystemdArgs([]string{"/usr/bin/php", "script.php", "100%done"})
	if !strings.Contains(got, `"100%%done"`) {
		t.Fatalf("expected %% escaping in quoteSystemdArgs, got %s", got)
	}

	rec := &CronReconciler{Root: "/srv/tenants", DryRun: true, Runner: &DryRunner{}, FS: &DryFS{}}
	// Reject newline injection in argv.
	_, err := rec.Apply(context.Background(), "0190aaaa-0000-7000-8000-000000000001", &agentv1.CronJobSpec{
		UnixUid:    100001,
		OnCalendar: "*/5 * * * *",
		Argv:       []string{"php", "a.php\nExecStartPost=/bin/id"},
		Enabled:    true,
	}, false)
	if err == nil {
		t.Fatal("expected newline in cron argv to be rejected")
	}
}
