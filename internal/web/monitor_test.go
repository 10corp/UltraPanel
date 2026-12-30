package web

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/nav"
	"github.com/10corp/ultrapanel/internal/notify"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

type stubMonitorOps struct {
	OpsClient
	svcUnit   string
	svcAction string
	sweepRan  bool
}

func (m *stubMonitorOps) GetNodeMonitor(context.Context, string) (*agentv1.GetMonitorStatusResponse, error) {
	return &agentv1.GetMonitorStatusResponse{
		NodeId:      "11111111-1111-7111-8111-111111111111",
		Hostname:    "web1.example.com",
		CollectedAt: "2026-12-27T09:30:00Z",
		Resources: &agentv1.SystemResourcesSnapshot{
			Load_1M: 0.75, Load_5M: 0.55, Load_15M: 0.45,
			CpuCores: 4, CpuUsedPct: 18.5,
			MemTotalBytes: 8 << 30, MemUsedBytes: 2 << 30, MemUsedPct: 25.0,
			RootTotalBytes: 50 << 30, RootFreeBytes: 38 << 30, RootUsedPct: 24.0,
			TenantTotalBytes: 40 << 30, TenantFreeBytes: 35 << 30, TenantUsedPct: 12.5,
			TmpTotalBytes: 2 << 30, TmpFreeBytes: 1900 << 20, TmpUsedPct: 7.2, TmpInodePct: 2.0,
			UptimeSeconds: 90000,
		},
		Services: []*agentv1.MonitoredServiceStatus{
			{Unit: "caddy", Label: "Caddy Edge & Coraza WAF", Category: "web", Enabled: true, ActiveState: "active", SubState: "running", MainPid: 1122, MemoryBytes: 42 << 20, RepairCount: 1},
			{Unit: "postfix", Label: "Postfix SMTP", Category: "mail", Enabled: true, ActiveState: "failed", SubState: "dead"},
		},
	}, nil
}

func (m *stubMonitorOps) RunNodeWatchdogCheck(context.Context, string, *agentv1.WatchdogPolicy, bool) (*agentv1.RunWatchdogCheckResponse, error) {
	m.sweepRan = true
	st, _ := m.GetNodeMonitor(context.Background(), "")
	return &agentv1.RunWatchdogCheckResponse{
		Status: st,
		TriggeredEvents: []*agentv1.WatchdogEvent{
			{Id: "ev-1", AlertType: "service.repaired", Severity: "warning", Target: "postfix", Summary: "Postfix restarted", Repaired: true},
		},
	}, nil
}

func (m *stubMonitorOps) ManageNodeService(_ context.Context, _ string, unit, action string) (*agentv1.ManageSystemServiceResponse, error) {
	m.svcUnit = unit
	m.svcAction = action
	return &agentv1.ManageSystemServiceResponse{
		Service: &agentv1.MonitoredServiceStatus{Unit: unit, ActiveState: "active"},
		Message: "Restarted " + unit,
	}, nil
}

type fakeMonitorStore struct {
	pol      paneldb.WatchdogSettings
	savedPol bool
	poUser   string
	poToken  string
}

func (f *fakeMonitorStore) EnrolledNodes(context.Context) ([]paneldb.EnrolledNode, error) {
	return []paneldb.EnrolledNode{{ID: "11111111-1111-7111-8111-111111111111", Hostname: "web1.example.com", Status: "ready"}}, nil
}
func (f *fakeMonitorStore) WatchdogSettings(context.Context) (paneldb.WatchdogSettings, error) {
	return f.pol, nil
}
func (f *fakeMonitorStore) SaveWatchdogSettings(_ context.Context, in paneldb.WatchdogSettings, _ string) error {
	switch in.CheckIntervalSec {
	case 300, 600, 900:
	default:
		return context.DeadlineExceeded
	}
	f.savedPol = true
	f.pol = in
	return nil
}
func (f *fakeMonitorStore) ListWatchdogIncidents(context.Context, string, int) ([]paneldb.WatchdogIncident, error) {
	return []paneldb.WatchdogIncident{{
		ID: "inc-1", Hostname: "web1.example.com", AlertType: "service.repaired", Severity: "warning",
		Target: "postfix", Summary: "Postfix was failed and auto-restarted", RepairAction: "systemctl restart postfix", Repaired: true, OccurredAt: time.Now().UTC(),
	}}, nil
}
func (f *fakeMonitorStore) ListNotificationChannels(context.Context, paneldb.Opener) ([]notify.Channel, error) {
	if f.poUser == "" {
		return nil, nil
	}
	return []notify.Channel{{ID: "po-1", Name: "Phone Alerts (Pushover)", Kind: notify.KindPushover, Enabled: true}}, nil
}
func (f *fakeMonitorStore) UpsertPushoverChannel(_ context.Context, userKey, apiToken string, _ paneldb.Sealer, _ string) (notify.Channel, error) {
	if err := notify.ValidateChannel(notify.KindPushover, "Phone Alerts (Pushover)", notify.ChannelConfig{PushoverUser: userKey, PushoverToken: apiToken}); err != nil {
		return notify.Channel{}, err
	}
	f.poUser = userKey
	f.poToken = apiToken
	return notify.Channel{ID: "po-1", Name: "Phone Alerts (Pushover)", Kind: notify.KindPushover, Enabled: true}, nil
}

func TestMonitorTemplatePartialAndHandlers(t *testing.T) {
	pages, err := loadTemplates()
	if err != nil {
		t.Fatalf("loadTemplates: %v", err)
	}
	reg, err := nav.DefaultRegistry(nav.ProfileFullStack, nil)
	if err != nil {
		t.Fatal(err)
	}
	it, ok := reg.Item("admin.monitor")
	if !ok {
		t.Fatal("missing admin.monitor nav item")
	}
	if !reg.AllowItem(nav.Principal{Role: nav.RoleAdmin, RecentSignIn: true, Permissions: map[string]bool{"*": true}}, it, true) {
		t.Fatal("recent admin should access admin.monitor")
	}
	if reg.AllowItem(nav.Principal{Role: nav.RoleReseller, RecentSignIn: true, Permissions: resellerPermissions}, it, true) {
		t.Fatal("reseller must never access admin.monitor")
	}
	if reg.AllowItem(nav.Principal{Role: nav.RoleUser, RecentSignIn: true, Permissions: map[string]bool{"*": true}}, it, true) {
		t.Fatal("end user must never access admin.monitor")
	}

	ops := &stubMonitorOps{}
	store := &fakeMonitorStore{pol: paneldb.WatchdogSettings{
		Enabled: true, AutoRepair: true, CheckIntervalSec: 300, CPUThresholdPct: 90, MemThresholdPct: 90, DiskThresholdPct: 85, TmpThresholdPct: 85, TmpCleanupAgeHours: 24,
	}}
	s := &Server{navReg: reg, pages: pages, opt: Options{Ops: ops, Logger: slog.Default()}}

	freshV := &viewer{Principal: paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"}, SignedInAt: time.Now().UTC(), CSRF: "csrf-1"}
	staleV := &viewer{Principal: paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"}, SignedInAt: time.Now().Add(-30 * time.Minute), CSRF: "csrf-2"}

	// Render full /monitor view cleanly and verify zero inline CSS/JS + Pushover + /tmp + Services widgets + 5/10/15m select.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/monitor", nil).WithContext(context.WithValue(context.Background(), ctxKey{}, freshV))
	s.renderMonitorWithStore(rec, req, store, http.StatusOK, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("monitor render status = %d", rec.Code)
	}
	html := rec.Body.String()
	for _, want := range []string{
		"System Monitor &amp; Self-Healing Watchdog",
		"Temporary Storage (/tmp)",
		"Caddy Edge &amp; Coraza WAF",
		"Postfix SMTP",
		"Phone Alerts (Pushover)",
		`<select name="check_interval_sec">`,
		"Every 5 minutes",
		"Every 10 minutes",
		"Every 15 minutes",
		`action="/monitor/pushover"`,
		`action="/monitor/policy"`,
		`action="/monitor/service"`,
		`hx-get="/monitor/partial?node=`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("monitor HTML missing %q", want)
		}
	}
	if strings.Contains(html, "style=") || strings.Contains(html, "<script>") {
		t.Fatal("monitor HTML must not contain inline style or script")
	}

	// Partial template renders cleanly.
	var pBuf bytes.Buffer
	d, _ := s.buildMonitorData(req, store)
	if err := pages["monitor"].ExecuteTemplate(&pBuf, "monitor_live", d); err != nil {
		t.Fatalf("execute monitor_live partial: %v", err)
	}

	// Step-up gate rejects stale sign-in cleanly.
	recStale := httptest.NewRecorder()
	reqStale := httptest.NewRequest(http.MethodPost, "/monitor/service", strings.NewReader("unit=postfix&action=restart")).
		WithContext(context.WithValue(context.Background(), ctxKey{}, staleV))
	reqStale.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.monitorServiceActionWithStore(recStale, reqStale, store)
	if recStale.Code != http.StatusPreconditionRequired {
		t.Fatalf("stale service restart = %d, want 428", recStale.Code)
	}

	// Fresh admin restarts service + runs manual watchdog sweep + saves 10m policy + saves Pushover 2-field keys.
	recSvc := httptest.NewRecorder()
	reqSvc := httptest.NewRequest(http.MethodPost, "/monitor/service", strings.NewReader("unit=postfix&action=restart")).
		WithContext(context.WithValue(context.Background(), ctxKey{}, freshV))
	reqSvc.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.monitorServiceActionWithStore(recSvc, reqSvc, store)
	if recSvc.Code != http.StatusOK || ops.svcUnit != "postfix" || ops.svcAction != "restart" {
		t.Fatalf("service action failed: code=%d unit=%q action=%q", recSvc.Code, ops.svcUnit, ops.svcAction)
	}

	// Reject arbitrary check interval (only 5m/10m/15m allowed).
	recBadPol := httptest.NewRecorder()
	reqBadPol := httptest.NewRequest(http.MethodPost, "/monitor/policy", strings.NewReader("enabled=on&auto_repair=on&check_interval_sec=45&load_threshold=0&cpu_threshold_pct=90&mem_threshold_pct=90&disk_threshold_pct=85&tmp_threshold_pct=85&tmp_cleanup_age_hours=24")).
		WithContext(context.WithValue(context.Background(), ctxKey{}, freshV))
	reqBadPol.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.monitorSavePolicyWithStore(recBadPol, reqBadPol, store)
	if recBadPol.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected invalid check_interval_sec=45 rejected with 422, got %d", recBadPol.Code)
	}

	ops.sweepRan = false
	recGoodPol := httptest.NewRecorder()
	reqGoodPol := httptest.NewRequest(http.MethodPost, "/monitor/policy", strings.NewReader("enabled=on&auto_repair=on&check_interval_sec=600&load_threshold=0&cpu_threshold_pct=90&mem_threshold_pct=90&disk_threshold_pct=85&tmp_threshold_pct=85&tmp_cleanup_age_hours=24")).
		WithContext(context.WithValue(context.Background(), ctxKey{}, freshV))
	reqGoodPol.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.monitorSavePolicyWithStore(recGoodPol, reqGoodPol, store)
	if recGoodPol.Code != http.StatusOK || store.pol.CheckIntervalSec != 600 || !ops.sweepRan {
		t.Fatalf("save 10m policy failed: code=%d interval=%d synced=%v", recGoodPol.Code, store.pol.CheckIntervalSec, ops.sweepRan)
	}

	ops.sweepRan = false
	recSweep := httptest.NewRecorder()
	reqSweep := httptest.NewRequest(http.MethodPost, "/monitor/check", nil).
		WithContext(context.WithValue(context.Background(), ctxKey{}, freshV))
	s.monitorRunCheckWithStore(recSweep, reqSweep, store)
	if recSweep.Code != http.StatusOK || !ops.sweepRan {
		t.Fatalf("watchdog check failed: code=%d ran=%v", recSweep.Code, ops.sweepRan)
	}

	recPO := httptest.NewRecorder()
	reqPO := httptest.NewRequest(http.MethodPost, "/monitor/pushover", strings.NewReader("pushover_user=uQiRzpo4DXghDmr9QzzfQu27cmVRsG&pushover_token=azGDORePK8gMaC0QOYAMyEEuzJnyUi")).
		WithContext(context.WithValue(context.Background(), ctxKey{}, freshV))
	reqPO.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.monitorSavePushoverWithStore(recPO, reqPO, store)
	if recPO.Code != http.StatusOK || store.poUser == "" || store.poToken == "" {
		t.Fatalf("save pushover failed: code=%d user=%q", recPO.Code, store.poUser)
	}
}
