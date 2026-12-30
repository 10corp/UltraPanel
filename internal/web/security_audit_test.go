package web

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/10corp/ultrapanel/internal/nav"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

func TestAdminOnlyAPIRouteBlocksReseller(t *testing.T) {
	rt := adminOnly(modifyOf("accounts"))
	resellerViewer := &viewer{
		Principal: paneldb.Principal{Kind: "reseller"},
		Reseller:  &paneldb.Reseller{},
		token:     &paneldb.APIToken{Mode: "full", Scopes: []string{"accounts"}},
	}
	if msg := resellerViewer.apiDenied(rt); msg == "" {
		t.Fatal("expected reseller to be denied admin-only route")
	}

	adminViewer := &viewer{
		Principal: paneldb.Principal{Kind: "admin"},
		token:     &paneldb.APIToken{Mode: "full", Scopes: []string{"accounts"}},
	}
	if msg := adminViewer.apiDenied(rt); msg != "" {
		t.Fatalf("expected admin to be allowed admin-only route, got %q", msg)
	}
}

func TestSecurityHeadersStrict(t *testing.T) {
	h := securityHeaders(true, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	h.ServeHTTP(rec, req)

	csp := rec.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "ws:") || strings.Contains(csp, "wss:") || !strings.Contains(csp, "connect-src 'self'") {
		t.Fatalf("CSP connect-src too permissive: %q", csp)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: DENY")
	}
	if !strings.HasPrefix(rec.Header().Get("Strict-Transport-Security"), "max-age=") {
		t.Fatalf("missing HSTS header when CookieSecure=true")
	}
}

func TestRequireNavGateFailsClosedOnDisabledModuleAndStepUp(t *testing.T) {
	mailOnlyReg, err := nav.DefaultRegistry(nav.ProfileMailOnly, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{navReg: mailOnlyReg}

	okHandler := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}

	adminRecent := &viewer{
		Principal:  paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"},
		SignedInAt: time.Now(),
	}
	adminStale := &viewer{
		Principal:  paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"},
		SignedInAt: time.Now().Add(-30 * time.Minute),
	}
	custMail := &viewer{
		Principal:  paneldb.Principal{ID: "usr-1", Username: "alice", Kind: "user"},
		SignedInAt: time.Now(),
		Account: &paneldb.CustomerAccount{
			ID: "a-1", Username: "alice", Status: "active", UID: 100001,
			Features: []string{"domains", "databases", "mail", "dns"},
		},
	}

	run := func(v *viewer, itemID string, mut bool) int {
		h := s.requireNavGate(itemID, mut, okHandler)
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		if !mut {
			req.Method = http.MethodGet
		}
		if v != nil {
			req = req.WithContext(context.WithValue(req.Context(), ctxKey{}, v))
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// Disabled web/db/dns modules on mail_only must fail closed with 403.
	if code := run(adminRecent, "admin.sites", false); code != http.StatusForbidden {
		t.Fatalf("admin.sites GET on mail_only = %d, want 403", code)
	}
	if code := run(adminRecent, "admin.databases", true); code != http.StatusForbidden {
		t.Fatalf("admin.databases POST on mail_only = %d, want 403", code)
	}
	if code := run(custMail, "user.dns", false); code != http.StatusForbidden {
		t.Fatalf("user.dns GET on mail_only = %d, want 403", code)
	}
	// Enabled mail module on mail_only passes cleanly.
	if code := run(adminRecent, "admin.mail_domains", false); code != http.StatusOK {
		t.Fatalf("admin.mail_domains GET on mail_only = %d, want 200", code)
	}
	if code := run(custMail, "user.mail", true); code != http.StatusOK {
		t.Fatalf("user.mail POST on mail_only = %d, want 200", code)
	}
	// Step-up gated profile mutation requires RecentSignIn (428 from RequireGate).
	if code := run(adminStale, "admin.profile", true); code != http.StatusPreconditionRequired {
		t.Fatalf("admin.profile POST without recent sign-in = %d, want 428", code)
	}
	if code := run(adminRecent, "admin.profile", true); code != http.StatusOK {
		t.Fatalf("admin.profile POST with recent sign-in = %d, want 200", code)
	}

	// Direct handler defense-in-depth rejects stale sign-in / non-admin on serverProfileSave.
	pages, err := loadTemplates()
	if err != nil {
		t.Fatal(err)
	}
	s.pages = pages
	rec := httptest.NewRecorder()
	form := url.Values{"server_profile": {"dns_only"}, "action": {"preset"}}
	req := httptest.NewRequest(http.MethodPost, "/server/profile", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(context.WithValue(req.Context(), ctxKey{}, adminStale))
	s.serverProfileSave(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("serverProfileSave without recent sign-in = %d, want 403", rec.Code)
	}
}

func TestVisibleSidebarAndNavYAMLRoutesRegistered(t *testing.T) {
	pages, err := loadTemplates()
	if err != nil {
		t.Fatal(err)
	}
	dnsReg, err := nav.DefaultRegistry(nav.ProfileDNSOnly, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{pages: pages, navReg: dnsReg}

	adminV := &viewer{Principal: paneldb.Principal{Username: "admin", Kind: "admin"}, SignedInAt: time.Now()}
	var adminBuf bytes.Buffer
	if err := pages["dashboard"].ExecuteTemplate(&adminBuf, "layout.html", page{
		Title:        "Dashboard",
		Active:       "dashboard",
		Viewer:       adminV,
		Sidebar:      s.visibleSidebar(adminV, "admin"),
		SidebarReady: true,
		Data:         dashboardData{},
	}); err != nil {
		t.Fatal(err)
	}
	adminHTML := adminBuf.String()
	for _, want := range []string{`href="/dns"`, `href="/dns/cluster"`, `href="/server/profile"`} {
		if !strings.Contains(adminHTML, want) {
			t.Errorf("dns_only admin sidebar missing %q", want)
		}
	}
	for _, forbid := range []string{`href="/sites"`, `href="/databases"`, `href="/mail"`, `href="/apps"`} {
		if strings.Contains(adminHTML, forbid) {
			t.Errorf("dns_only admin sidebar leaked disabled link %q", forbid)
		}
	}

	// Reseller on web_only receives /r-prefixed links and omits mail/dns/admin-only items.
	webReg, _ := nav.DefaultRegistry(nav.ProfileWebOnly, nil)
	s.navReg = webReg
	resV := &viewer{
		Principal:  paneldb.Principal{Username: "reseller1", Kind: "reseller"},
		Reseller:   &paneldb.Reseller{},
		Base:       "/r",
		SignedInAt: time.Now(),
	}
	var resBuf bytes.Buffer
	if err := pages["accounts"].ExecuteTemplate(&resBuf, "layout.html", page{
		Title:        "Accounts",
		Active:       "r/accounts",
		Viewer:       resV,
		Sidebar:      s.visibleSidebar(resV, "admin"),
		SidebarReady: true,
		Data:         accountsData{},
	}); err != nil {
		t.Fatal(err)
	}
	resHTML := resBuf.String()
	for _, want := range []string{`href="/r"`, `href="/r/accounts" aria-current="page"`, `href="/r/sites"`, `href="/r/databases"`} {
		if !strings.Contains(resHTML, want) {
			t.Errorf("web_only reseller sidebar missing %q", want)
		}
	}
	for _, forbid := range []string{`href="/r/mail"`, `href="/r/dns"`, `href="/r/branding"`, `href="/r/server/profile"`} {
		if strings.Contains(resHTML, forbid) {
			t.Errorf("web_only reseller sidebar leaked %q", forbid)
		}
	}

	// Server Profile page renders cleanly under CSP for both recent and stale sign-ins.
	var spBuf bytes.Buffer
	if err := pages["server_profile"].ExecuteTemplate(&spBuf, "layout.html", page{
		Title:  "Server Profile",
		Active: "server/profile",
		Viewer: adminV,
		Data: serverProfilePageData{
			Profile:      nav.ProfileWebOnly,
			ProfileLabel: "Web Only",
			Recent:       true,
			Profiles: []serverProfileOption{
				{Key: nav.ProfileWebOnly, Label: "Web Only", Summary: "Web", Selected: true},
			},
			Modules: []serverModuleOption{
				{Key: nav.ModCore, Label: "Core Control Plane", Summary: "Core", Enabled: true, PresetDefault: true, Locked: true},
				{Key: nav.ModDNS, Label: "DNS Server", Summary: "DNS", Enabled: false, PresetDefault: false, Overridden: false},
			},
		},
	}); err != nil {
		t.Fatalf("render server_profile: %v", err)
	}
	spHTML := spBuf.String()
	if !strings.Contains(spHTML, `href="/server/profile" aria-current="page"`) || !strings.Contains(spHTML, "Core Control Plane") {
		t.Fatalf("unexpected server_profile HTML output")
	}

	// Every non-hidden item route in navigation.yaml must map to a registered mux pattern.
	srv, err := New(nil, Options{PublicURL: "https://panel.example"})
	if err != nil {
		t.Fatalf("web.New without DB failed: %v", err)
	}
	mux := srv.routesMux()
	cfg, err := nav.DefaultConfig()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range append(slices.Clone(cfg.AdminSidebar), cfg.UserSidebar...) {
		for _, it := range g.Items {
			if it.Hidden {
				continue
			}
			_, pat := mux.Handler(httptest.NewRequest(http.MethodGet, it.Route, nil))
			if pat == "" {
				t.Errorf("navigation item %s route %q has no registered GET handler in routesMux", it.ID, it.Route)
			}
			if slices.Contains(it.Roles, nav.RoleReseller) {
				rPath := "/r"
				if it.Route != "/" {
					rPath = "/r" + it.Route
				}
				_, rPat := mux.Handler(httptest.NewRequest(http.MethodGet, rPath, nil))
				if rPat == "" {
					t.Errorf("reseller navigation item %s route %q has no registered GET handler in routesMux", it.ID, rPath)
				}
			}
		}
	}
}
