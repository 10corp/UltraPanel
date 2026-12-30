package agent

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
)

type fakeWatchdogRunner struct {
	states     map[string]string
	unitStates map[string]string
	restarts   []string
	failUnit   string
	psOutput   string
	userRuns   [][]string
}

func (f *fakeWatchdogRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "ps" {
		return []byte(f.psOutput), nil
	}
	if name == "systemctl" && len(args) >= 2 && args[0] == "show" {
		unit := args[1]
		active := f.states[unit]
		if active == "" {
			return []byte("LoadState=not-found\nUnitFileState=\nActiveState=inactive\nSubState=dead\nMainPID=0\nMemoryCurrent=0\n"), nil
		}
		uf := f.unitStates[unit]
		if uf == "" {
			uf = "enabled"
		}
		sub := "running"
		pid := "4242"
		if active != "active" {
			sub = "dead"
			pid = "0"
		}
		return []byte("LoadState=loaded\nUnitFileState=" + uf + "\nActiveState=" + active + "\nSubState=" + sub + "\nMainPID=" + pid + "\nMemoryCurrent=1048576\n"), nil
	}
	return nil, nil
}

func (f *fakeWatchdogRunner) Run(_ context.Context, name string, args ...string) error {
	if name == "systemctl" && len(args) >= 2 {
		act, unit := args[0], args[1]
		f.restarts = append(f.restarts, act+":"+unit)
		if unit == f.failUnit {
			return errors.New("exit status 1")
		}
		switch act {
		case "start", "restart", "reload":
			f.states[unit] = "active"
		case "stop":
			f.states[unit] = "inactive"
		}
		return nil
	}
	if name == "runuser" {
		f.userRuns = append(f.userRuns, args)
		return nil
	}
	return nil
}

func TestWatchdogAutoRepairsStoppedServicesAndRespectsAdminStop(t *testing.T) {
	dir := t.TempDir()
	runner := &fakeWatchdogRunner{
		states: map[string]string{
			"ultrapanel-api": "active",
			"caddy":          "active",
			"postfix":        "failed",
			"rspamd":         "inactive",
		},
		failUnit: "rspamd",
	}
	w := &NodeWatchdog{
		Runner:     runner,
		StateDir:   dir,
		TenantRoot: dir,
		RootPath:   dir,
		TmpPath:    dir,
		NodeID:     "node-1",
		Hostname:   "web1.example.com",
	}

	resp, err := w.RunCheck(context.Background(), nil, true)
	if err != nil {
		t.Fatalf("RunCheck: %v", err)
	}
	if !slices.Contains(runner.restarts, "restart:postfix") || !slices.Contains(runner.restarts, "restart:rspamd") {
		t.Fatalf("expected restart attempts for postfix and rspamd, got %v", runner.restarts)
	}

	var sawRepaired, sawDown bool
	for _, ev := range resp.GetTriggeredEvents() {
		if ev.GetTarget() == "postfix" && ev.GetAlertType() == "service.repaired" && ev.GetRepaired() {
			sawRepaired = true
		}
		if ev.GetTarget() == "rspamd" && ev.GetAlertType() == "service.down" && !ev.GetRepaired() && ev.GetSeverity() == "critical" {
			sawDown = true
		}
	}
	if !sawRepaired || !sawDown {
		t.Fatalf("expected postfix repaired + rspamd down events, got %+v", resp.GetTriggeredEvents())
	}

	// Intentional stop via ManageService pauses watchdog auto-repair until started again.
	runner.restarts = nil
	st, msg, err := w.ManageService(context.Background(), "caddy", "stop")
	if err != nil || st.GetActiveState() != "inactive" || !strings.Contains(msg, "stop") {
		t.Fatalf("ManageService(stop): st=%+v msg=%q err=%v", st, msg, err)
	}
	_, err = w.RunCheck(context.Background(), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(runner.restarts, "restart:caddy") {
		t.Fatalf("watchdog must not auto-restart manually stopped service caddy: %v", runner.restarts)
	}

	// Persistence: manualStopped survives panel-agent restart.
	wReload := &NodeWatchdog{
		Runner:     runner,
		StateDir:   dir,
		TenantRoot: dir,
		RootPath:   dir,
		TmpPath:    dir,
		NodeID:     "node-1",
		Hostname:   "web1.example.com",
	}
	if _, err := wReload.RunCheck(context.Background(), nil, true); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(runner.restarts, "restart:caddy") {
		t.Fatalf("watchdog must preserve manual stop across agent restart: %v", runner.restarts)
	}

	// Reject stopping critical control-plane / SSH units.
	for _, crit := range []string{"ultrapanel-agent", "ultrapanel-api", "sshd"} {
		if _, _, err := w.ManageService(context.Background(), crit, "stop"); err == nil {
			t.Fatalf("expected stop rejection for critical unit %s", crit)
		}
	}

	// Reject arbitrary non-allowlisted systemd units cleanly.
	if _, _, err := w.ManageService(context.Background(), "systemd-journald", "stop"); err == nil {
		t.Fatal("expected non-allowlisted service rejection")
	}
}

func TestCleanupExpiredTmpPreservesSocketsAndRuntimeDirs(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "ups-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	now := time.Now()
	oldTime := now.Add(-48 * time.Hour)

	oldFile := filepath.Join(tmpDir, "php_stale_upload.tmp")
	freshFile := filepath.Join(tmpDir, "fresh.tmp")
	protDir := filepath.Join(tmpDir, "systemd-private-abc123")
	protFile := filepath.Join(protDir, "keep.dat")
	subOld := filepath.Join(tmpDir, "empty-old-dir")
	sockPath := filepath.Join(tmpDir, "live.sock")

	if err := os.WriteFile(oldFile, []byte("old-garbage-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(oldFile, oldTime, oldTime)

	if err := os.WriteFile(freshFile, []byte("active"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(protDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(protFile, []byte("protected"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(protFile, oldTime, oldTime)
	_ = os.Chtimes(protDir, oldTime, oldTime)

	if err := os.MkdirAll(subOld, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(subOld, oldTime, oldTime)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen unix %s: %v", sockPath, err)
	}
	defer ln.Close()
	_ = os.Chtimes(sockPath, oldTime, oldTime)

	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "host-old.txt")
	if err := os.WriteFile(outsideFile, []byte("keep-outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(outsideFile, oldTime, oldTime)
	if err := os.Symlink(outsideDir, filepath.Join(tmpDir, "escape-link")); err != nil {
		t.Fatal(err)
	}

	removed, freed := cleanupExpiredTmp(tmpDir, 24*time.Hour, now)
	if removed != 1 || freed == 0 {
		t.Fatalf("expected 1 old file removed with freed > 0, got removed=%d freed=%d", removed, freed)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatal("symlinked outside directory must never be traversed or cleaned")
	}
	if _, err := os.Stat(oldFile); !os.IsNotExist(err) {
		t.Fatal("stale regular temp file should have been removed")
	}
	if _, err := os.Stat(freshFile); err != nil {
		t.Fatal("fresh temp file must stay intact")
	}
	if _, err := os.Stat(protFile); err != nil {
		t.Fatal("protected systemd-private entry must never be deleted")
	}
	if _, err := os.Stat(sockPath); err != nil {
		t.Fatal("active unix socket in /tmp must never be deleted")
	}
}

func TestHighLoadPHPPoolMitigation(t *testing.T) {
	qDir := t.TempDir()
	uDir := filepath.Join(qDir, "100001")
	uDir2 := filepath.Join(qDir, "100002")
	if err := os.MkdirAll(uDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(uDir2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uDir, "up-php-fpm-84.container"), []byte("[Container]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uDir2, "up-php-fpm-84.container"), []byte("[Container]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runner := &fakeWatchdogRunner{
		psOutput: "100001 1234 php-fpm 98.5\n100002 5678 php-fpm 0.2\n",
	}
	w := &NodeWatchdog{
		Runner:     runner,
		StateDir:   t.TempDir(),
		QuadletDir: qDir,
	}
	ev := w.handleHighLoad(context.Background(), &agentv1.SystemResourcesSnapshot{
		Load_1M: 12.5, Load_5M: 10.0, Load_15M: 8.2, CpuCores: 2,
	}, 4.0, true, time.Now().UTC())
	if ev == nil || ev.GetAlertType() != "system.load" || !ev.GetRepaired() {
		t.Fatalf("expected repaired system.load event, got %+v", ev)
	}
	if !strings.Contains(ev.GetRepairAction(), "t100001/up-php-fpm-84.service") || strings.Contains(ev.GetRepairAction(), "t100002") {
		t.Fatalf("expected only runaway tenant t100001 restarted, got action %q (runs=%v)", ev.GetRepairAction(), runner.userRuns)
	}
}

func TestWatchdogPolicyIntervalPresetsAndPersistence(t *testing.T) {
	stateDir := t.TempDir()
	w := &NodeWatchdog{StateDir: stateDir}
	if got := w.effectivePolicy().GetCheckIntervalSec(); got != 300 {
		t.Fatalf("default check interval = %d, want 300 (5 min)", got)
	}
	w.SetPolicy(&agentv1.WatchdogPolicy{Enabled: true, AutoRepair: true, CheckIntervalSec: 45})
	if got := w.effectivePolicy().GetCheckIntervalSec(); got != 300 {
		t.Fatalf("invalid interval 45 normalized = %d, want 300", got)
	}
	w.SetPolicy(&agentv1.WatchdogPolicy{Enabled: true, AutoRepair: true, CheckIntervalSec: 900})

	wReload := &NodeWatchdog{StateDir: stateDir}
	if got := wReload.effectivePolicy().GetCheckIntervalSec(); got != 900 {
		t.Fatalf("reloaded persisted check interval = %d, want 900 (15 min)", got)
	}
}
