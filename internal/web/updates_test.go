package web

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/nav"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

func TestServerUpdatesTemplateAndHTMXPartial(t *testing.T) {
	pages, err := loadTemplates()
	if err != nil {
		t.Fatalf("loadTemplates: %v", err)
	}
	adminV := &viewer{
		Principal:  paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"},
		SignedInAt: time.Now().UTC(),
		CSRF:       "csrf-upd-1",
	}

	d := updatePageData{
		InstalledVersion: "0.3.0",
		ActiveChannel:    "stable",
		AutoPolicy:       "security",
		RepoBaseURL:      "https://repo.example.com/el10",
		RepoURL:          "https://repo.example.com/el10/stable/rpms/",
		UpdateRunning:    true,
		LogTail:          "2026-12-27T09:00:00Z Verified ultrapanel-0.3.0-1.el10.x86_64.rpm",
		Recent:           true,
		Stable: &agentv1.ChannelReleaseInfo{
			Version: "0.3.0", RpmName: "ultrapanel-0.3.0-1.el10.x86_64.rpm",
			ReleasedAt: "2026-12-27", Notes: "Hardened PHP + upcp stack refresh", Sha512Verified: true, SignatureVerified: true, UpdateAvailable: true,
		},
	}

	var buf bytes.Buffer
	if err := pages["server_updates"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "System & Updates",
		Active: "server/updates",
		Viewer: adminV,
		Data:   d,
	}); err != nil {
		t.Fatalf("execute server_updates layout: %v", err)
	}
	html := buf.String()
	for _, want := range []string{
		"Stable Release",
		"SHA-512 Verified",
		"Signed",
		"Update Now (Full Stack)",
		"Security Updates Only",
		`action="/server/updates/policy"`,
		`action="/server/updates/apply"`,
		`hx-get="/server/updates/logs"`,
		`hx-trigger="every 2s"`,
		"ultrapanel-0.3.0-1.el10.x86_64.rpm",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("server_updates HTML missing %q", want)
		}
	}
	if strings.Contains(html, "Beta Release") {
		t.Fatal("Beta Release card must not appear in Web UI")
	}
	if strings.Contains(html, "style=") || strings.Contains(html, "<script>") {
		t.Fatal("server_updates HTML contains inline style or script")
	}

	// Idle partial stops polling automatically (no hx-trigger="every 2s").
	d.UpdateRunning = false
	buf.Reset()
	if err := pages["server_updates"].ExecuteTemplate(&buf, "updates_log", d); err != nil {
		t.Fatalf("execute updates_log partial: %v", err)
	}
	if strings.Contains(buf.String(), `hx-trigger="every 2s"`) {
		t.Fatal("idle updates_log partial should stop HTMX polling")
	}
}

func TestUpdateChannelValidationAndStepUpGates(t *testing.T) {
	if _, ch, ok := parseUIUpdateChannel(""); !ok || ch != "stable" {
		t.Fatal("expected blank/stable UI channel valid")
	}
	if _, ch, ok := parseUIUpdateChannel("stable"); !ok || ch != "stable" {
		t.Fatal("expected stable UI channel valid")
	}
	for _, blocked := range []string{"beta", "nightly"} {
		if _, _, ok := parseUIUpdateChannel(blocked); ok {
			t.Fatalf("expected UI channel %q rejected", blocked)
		}
	}

	reg, err := nav.DefaultRegistry(nav.ProfileFullStack, nil)
	if err != nil {
		t.Fatal(err)
	}
	it, ok := reg.Item("admin.updates")
	if !ok {
		t.Fatal("missing admin.updates nav item")
	}
	reseller := nav.Principal{Role: nav.RoleReseller, RecentSignIn: true, Permissions: resellerPermissions}
	if reg.AllowItem(reseller, it, true) {
		t.Fatal("reseller must not access admin.updates")
	}
	staleAdmin := nav.Principal{Role: nav.RoleAdmin, RecentSignIn: false, Permissions: map[string]bool{"*": true}}
	if reg.AllowItem(staleAdmin, it, true) {
		t.Fatal("admin.updates mutation must require RecentSignIn step-up auth")
	}
	freshAdmin := nav.Principal{Role: nav.RoleAdmin, RecentSignIn: true, Permissions: map[string]bool{"*": true}}
	if !reg.AllowItem(freshAdmin, it, true) {
		t.Fatal("recent admin should be permitted for admin.updates")
	}

	// Direct handler defense-in-depth rejects stale sign-in and UI beta attempts cleanly.
	pages, err := loadTemplates()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{navReg: reg, pages: pages}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/server/updates/apply", strings.NewReader("channel=stable"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	staleViewer := &viewer{Principal: paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"}, SignedInAt: time.Now().Add(-30 * time.Minute)}
	req = req.WithContext(context.WithValue(req.Context(), ctxKey{}, staleViewer))
	s.serverUpdatesApply(rec, req)
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("stale sign-in serverUpdatesApply = %d, want 428", rec.Code)
	}

	freshViewer := &viewer{Principal: paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"}, SignedInAt: time.Now().UTC()}
	recBeta := httptest.NewRecorder()
	reqBeta := httptest.NewRequest(http.MethodPost, "/server/updates/apply", strings.NewReader("channel=beta"))
	reqBeta.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBeta = reqBeta.WithContext(context.WithValue(reqBeta.Context(), ctxKey{}, freshViewer))
	s.serverUpdatesApply(recBeta, reqBeta)
	if recBeta.Code != http.StatusUnprocessableEntity {
		t.Fatalf("beta UI serverUpdatesApply = %d, want 422", recBeta.Code)
	}

	updOps := &stubUpdateOps{}
	sWithOps := &Server{navReg: reg, pages: pages, opt: Options{Ops: updOps}}
	recBadPol := httptest.NewRecorder()
	reqBadPol := httptest.NewRequest(http.MethodPost, "/server/updates/policy", strings.NewReader("policy=nightly"))
	reqBadPol.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBadPol = reqBadPol.WithContext(context.WithValue(reqBadPol.Context(), ctxKey{}, freshViewer))
	sWithOps.serverUpdatesSetPolicy(recBadPol, reqBadPol)
	if recBadPol.Code != http.StatusUnprocessableEntity {
		t.Fatalf("nightly UI serverUpdatesSetPolicy = %d, want 422", recBadPol.Code)
	}

	recGoodPol := httptest.NewRecorder()
	reqGoodPol := httptest.NewRequest(http.MethodPost, "/server/updates/policy", strings.NewReader("policy=security"))
	reqGoodPol.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqGoodPol = reqGoodPol.WithContext(context.WithValue(reqGoodPol.Context(), ctxKey{}, freshViewer))
	sWithOps.serverUpdatesSetPolicy(recGoodPol, reqGoodPol)
	if recGoodPol.Code != http.StatusOK || updOps.policy != "security" {
		t.Fatalf("valid serverUpdatesSetPolicy = (%d, %q), want (200, security)", recGoodPol.Code, updOps.policy)
	}
}

type stubUpdateOps struct {
	OpsClient
	policy string
}

func (u *stubUpdateOps) GetUpdateStatus(context.Context) (*agentv1.GetUpdateStatusResponse, error) {
	return &agentv1.GetUpdateStatusResponse{
		InstalledVersion: "0.3.0",
		ActiveChannel:    agentv1.UpdateChannel_UPDATE_CHANNEL_STABLE,
		AutoPolicy:       u.policy,
	}, nil
}

func (u *stubUpdateOps) SetUpdatePolicy(_ context.Context, policy string) (*agentv1.SetUpdatePolicyResponse, error) {
	u.policy = policy
	return &agentv1.SetUpdatePolicyResponse{Policy: policy, Message: "Saved " + policy}, nil
}
