package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/webconfig"
	"github.com/10corp/ultrapanel/internal/webstack"
)

func TestServiceManageWebConfigLifecycleAndHostLock(t *testing.T) {
	tmp := t.TempDir()
	sitesBase := filepath.Join(tmp, "tenants")
	sitesDir := filepath.Join(sitesBase, "100001", "web", "sites")
	if err := os.MkdirAll(sitesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sitesDir, "site.conf"), []byte("server { listen 8081; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	mgr := &webconfig.Manager{
		SitesBaseDir:   sitesBase,
		BackupBaseDir:  filepath.Join(tmp, "backups"),
		LockDir:        filepath.Join(tmp, "locks"),
		SkipChown:      true,
		SkipRestorecon: true,
		HealthProbe:    func(context.Context, uint32) error { return nil },
		Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
			return exec.CommandContext(ctx, "sh", "-c", "exit 0")
		},
	}

	svc := &Service{
		Sites: &SiteReconciler{
			LockedWebServer: webstack.Nginx,
		},
		WebConfig: mgr,
	}

	// Host lock rejects mismatched web server engine.
	_, err := svc.ManageWebConfig(context.Background(), &agentv1.ManageWebConfigRequest{
		UnixUid:  100001,
		Action:   "save",
		Filename: "site.conf",
		Content:  []byte("server {}\n"),
		Server:   webstack.Apache,
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition for mismatched engine, got %v", err)
	}

	// List returns current file.
	listResp, err := svc.ManageWebConfig(context.Background(), &agentv1.ManageWebConfigRequest{
		UnixUid: 100001,
		Action:  "list",
	})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(listResp.GetFiles()) != 1 || listResp.GetFiles()[0].GetName() != "site.conf" {
		t.Fatalf("unexpected files: %#v", listResp.GetFiles())
	}

	// Save writes new config and creates revision history.
	saveResp, err := svc.ManageWebConfig(context.Background(), &agentv1.ManageWebConfigRequest{
		UnixUid:  100001,
		Action:   "save",
		Filename: "site.conf",
		Content:  []byte("server { listen 8081; server_name example.com; }\n"),
		Actor:    "admin",
	})
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if saveResp.GetExitCode() != 0 || saveResp.GetRevisionId() == "" || len(saveResp.GetRevisions()) != 1 {
		t.Fatalf("unexpected save resp: %+v", saveResp)
	}

	// Read reflects saved content.
	readResp, err := svc.ManageWebConfig(context.Background(), &agentv1.ManageWebConfigRequest{
		UnixUid:  100001,
		Action:   "read",
		Filename: "site.conf",
	})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(readResp.GetContent()) != "server { listen 8081; server_name example.com; }\n" {
		t.Fatalf("unexpected read content: %q", string(readResp.GetContent()))
	}

	// Rollback restores original file content.
	rbResp, err := svc.ManageWebConfig(context.Background(), &agentv1.ManageWebConfigRequest{
		UnixUid:    100001,
		Action:     "rollback",
		RevisionId: saveResp.GetRevisionId(),
		Actor:      "admin",
	})
	if err != nil || rbResp.GetExitCode() != 0 {
		t.Fatalf("rollback: err=%v resp=%+v", err, rbResp)
	}
	after, err := mgr.ReadConfig(100001, "site.conf")
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != "server { listen 8081; }\n" {
		t.Fatalf("rollback did not restore original content: %q", string(after))
	}
}
