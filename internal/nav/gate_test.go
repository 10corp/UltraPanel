package nav

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNavigationYAMLAndProfileGating(t *testing.T) {
	cfg, err := DefaultConfig()
	if err != nil {
		t.Fatalf("DefaultConfig failed: %v", err)
	}
	if len(cfg.AdminSidebar) == 0 || len(cfg.UserSidebar) == 0 {
		t.Fatalf("expected non-empty sidebars: admin=%d user=%d", len(cfg.AdminSidebar), len(cfg.UserSidebar))
	}

	adminP := Principal{
		Role:         RoleAdmin,
		RecentSignIn: true,
		Permissions:  map[string]bool{"*": true},
	}
	resellerP := Principal{
		Role: RoleReseller,
		Permissions: map[string]bool{
			"admin.dashboard.read":  true,
			"accounts.users.manage": true,
			"web.sites.read":        true,
			"mail.domains.manage":   true,
			"dns.zones.manage":      true,
			"security.ssl.manage":   true,
			"backups.restore.run":   true,
		},
	}
	userP := Principal{
		Role: RoleUser,
		Permissions: map[string]bool{
			"user.dashboard.read": true,
			"user.sites.manage":   true,
			"user.wp.manage":      true,
			"user.mail.manage":    true,
			"user.dns.manage":     true,
			"user.ssl.manage":     true,
			"user.terminal.exec":  true,
		},
		FeatureFlags: map[string]bool{
			"wp_manager":   true,
			"web_terminal": false,
		},
	}

	// dns_only hides web, mail, db, SSL, and transfers; keeps dns + core.
	dnsReg, err := NewRegistry(cfg, ProfileDNSOnly, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"admin.sites", "admin.mail_domains", "admin.databases", "admin.ssl", "admin.migrations", "admin.cve_scanner"} {
		it, _ := dnsReg.Item(id)
		if dnsReg.AllowItem(adminP, it, false) {
			t.Fatalf("dns_only must hide %s", id)
		}
	}
	dnsZones, _ := dnsReg.Item("admin.dns_zones")
	if !dnsReg.AllowItem(adminP, dnsZones, false) {
		t.Fatal("dns_only must allow admin.dns_zones")
	}

	// mail_only keeps mail + ssl_edge + cve_trivy, hides web/db/dns.
	mailReg, err := NewRegistry(cfg, ProfileMailOnly, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !mailReg.ModuleEnabled(ModMail) || !mailReg.ModuleEnabled(ModSSLEdge) || mailReg.ModuleEnabled(ModWeb) || mailReg.ModuleEnabled(ModDNS) {
		t.Fatalf("unexpected mail_only module set")
	}
	sslItem, _ := mailReg.Item("admin.ssl")
	if !mailReg.AllowItem(resellerP, sslItem, false) {
		t.Fatal("mail_only must allow reseller admin.ssl via ssl_edge")
	}

	// Module override cannot disable ModCore.
	fullOverride, err := NewRegistry(cfg, ProfileFullStack, map[Module]bool{ModCore: false, ModDNS: false})
	if err != nil {
		t.Fatal(err)
	}
	if !fullOverride.ModuleEnabled(ModCore) {
		t.Fatal("core module must never be disabled")
	}
	if fullOverride.ModuleEnabled(ModDNS) {
		t.Fatal("expected dns override=false to disable dns")
	}

	// Feature flags gate user items; impersonating admin evaluates as RoleUser.
	wpIt, _ := fullOverride.Item("user.wordpress")
	termIt, _ := fullOverride.Item("user.terminal")
	if !fullOverride.AllowItem(userP, wpIt, false) {
		t.Fatal("expected user with wp_manager flag to access wordpress")
	}
	if fullOverride.AllowItem(userP, termIt, false) {
		t.Fatal("expected user without web_terminal flag to be denied terminal")
	}
	impAdmin := Principal{
		Role:          RoleAdmin,
		Impersonating: true,
		Permissions:   map[string]bool{"*": true},
		FeatureFlags:  map[string]bool{"wp_manager": false},
	}
	if fullOverride.AllowItem(impAdmin, wpIt, false) {
		t.Fatal("impersonating admin must evaluate user feature flag")
	}

	// AccountMoving blocks mutations for User and Reseller (M5).
	resellerMoving := resellerP
	resellerMoving.AccountMoving = true
	usersIt, ok := fullOverride.Item("admin.users")
	if !ok {
		t.Fatal("missing admin.users item")
	}
	if fullOverride.AllowItem(resellerMoving, usersIt, true) {
		t.Fatal("expected moving account to block reseller mutation")
	}
	// Step-up auth middleware returns 428 Precondition Required when RecentSignIn is false (M7).
	mw := fullOverride.RequireGate("admin.firewall", true, func(*http.Request) (Principal, bool) {
		return Principal{Role: RoleAdmin, RecentSignIn: false, Permissions: map[string]bool{"*": true}}, true
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/security/firewall", nil))
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("expected 428 for missing step-up auth, got %d", rec.Code)
	}

	// VisibleSidebar hides admin sidebar from users and denies unknown scopes.
	if got := fullOverride.VisibleSidebar(userP, "admin"); len(got) != 0 {
		t.Fatal("user must never see admin sidebar")
	}
	if got := fullOverride.VisibleSidebar(resellerP, "admin"); len(got) == 0 {
		t.Fatal("expected reseller to see permitted admin sidebar groups")
	}
	if got := fullOverride.VisibleSidebar(adminP, "unknown"); got != nil {
		t.Fatal("unknown scope must fail closed")
	}
}
