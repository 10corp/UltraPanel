package agent

import (
	"context"
	"os/exec"
	"path/filepath"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	perconamysql "github.com/10corp/ultrapanel/internal/datastore/percona_mysql"
	"github.com/10corp/ultrapanel/internal/phpmyadmin"
)

type recordingDBEngine struct {
	DryEngine
	ensured []perconamysql.UserSpec
	dropped []string
}

func (r *recordingDBEngine) EnsureUser(_ context.Context, u perconamysql.UserSpec) error {
	r.ensured = append(r.ensured, u)
	return nil
}

func (r *recordingDBEngine) DropUser(_ context.Context, user, _ string) error {
	r.dropped = append(r.dropped, user)
	return nil
}

func TestServiceManagePhpMyAdminLifecycleAndTenantIsolation(t *testing.T) {
	eng := &recordingDBEngine{}
	mgr := &phpmyadmin.Manager{
		RunBaseDir: filepath.Join(t.TempDir(), "pma"),
		Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
			return exec.CommandContext(ctx, "true")
		},
	}
	svc := &Service{
		DBs:        &DBReconciler{Engine: eng},
		PhpMyAdmin: mgr,
	}

	// Reject foreign tenant database.
	if _, err := svc.ManagePhpMyAdmin(context.Background(), &agentv1.ManagePhpMyAdminRequest{
		UnixUid:  100001,
		Action:   "launch",
		Database: "t999999_other",
	}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for foreign db, got %v", err)
	}

	// Launch valid ephemeral container + SSO token + ephemeral MySQL user.
	resp, err := svc.ManagePhpMyAdmin(context.Background(), &agentv1.ManagePhpMyAdminRequest{
		UnixUid:   100001,
		Action:    "launch",
		Database:  "t100001_wp",
		Databases: []string{"t100001_wp", "t100001_shop"},
		Host:      "db1.example.net",
	})
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	if !resp.GetRunning() || len(resp.GetToken()) != 43 || resp.GetContainer() != "up-pma-100001" {
		t.Fatalf("unexpected launch resp: %+v", resp)
	}
	if len(eng.ensured) != 1 || eng.ensured[0].Username != resp.GetEphemeralUser() || len(eng.ensured[0].Grants) != 2 {
		t.Fatalf("expected ephemeral MySQL user with 2 tenant grants, got %+v", eng.ensured)
	}

	// Stop cleans up container and drops ephemeral MySQL user.
	stopResp, err := svc.ManagePhpMyAdmin(context.Background(), &agentv1.ManagePhpMyAdminRequest{
		UnixUid: 100001,
		Action:  "stop",
	})
	if err != nil || stopResp.GetRunning() {
		t.Fatalf("stop: err=%v resp=%+v", err, stopResp)
	}
	if len(eng.dropped) != 1 || eng.dropped[0] != resp.GetEphemeralUser() {
		t.Fatalf("expected ephemeral user dropped, got %v", eng.dropped)
	}
}
