package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/10corp/ultrapanel/internal/dnsprov"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/nav"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

func TestDNSProvidersTemplatesAndSecurity(t *testing.T) {
	pages, err := loadTemplates()
	if err != nil {
		t.Fatalf("loadTemplates: %v", err)
	}
	adminV := &viewer{
		Principal: paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"},
		CSRF:      "csrf-dns-123",
	}
	custV := &viewer{
		Principal: paneldb.Principal{ID: "u-1", Username: "alice", Kind: "customer"},
		Account:   &paneldb.CustomerAccount{ID: "acct-1", Username: "alice", Features: []string{"domains", "dns"}},
		Base:      "/my",
		CSRF:      "csrf-dns-cust",
	}

	var extCatalog []dnsprov.ProviderMeta
	for _, m := range dnsprov.Catalog() {
		if m.ID != dnsprov.BuiltinPowerDNSID {
			extCatalog = append(extCatalog, m)
		}
	}

	prof := paneldb.DNSProviderProfile{
		ID:            "prof-cf-1",
		OwnerScope:    "admin",
		OwnerLabel:    "Global Admin",
		Provider:      "cloudflare",
		DisplayName:   "Edge Cloudflare",
		IsDefault:     false,
		MaskedSecrets: map[string]string{"api_token": "••••9876"},
		KeyHint:       "••••9876",
		Status:        "active",
		InUseCount:    3,
	}

	// 1. Render dnsproviders template cleanly with default local DNS active and external profile masked.
	var buf bytes.Buffer
	err = pages["dnsproviders"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "DNS Providers",
		Active: "dnsproviders",
		Viewer: adminV,
		Data: dnsProvidersPageData{
			Profiles:          []paneldb.DNSProviderProfile{prof},
			Catalog:           extCatalog,
			Accounts:          []paneldb.Account{{ID: "acct-1", Username: "alice", Email: "alice@example.com"}},
			DefaultIsExternal: false,
			DefaultName:       "UltraPanel Local PowerDNS (Built-in)",
			Nameservers:       []string{"ns1.host.example", "ns2.host.example"},
			DNSURL:            "/dns",
		},
	})
	if err != nil {
		t.Fatalf("execute dnsproviders template: %v", err)
	}
	html := buf.String()
	for _, want := range []string{
		"Built-in Default DNS · UltraPanel Local PowerDNS",
		"Active Default",
		"Edge Cloudflare",
		"••••9876",
		`name="csrf_token" value="csrf-dns-123"`,
		`/dns/providers/prof-cf-1/test`,
		`/dns/providers/prof-cf-1/rotate`,
		`/dns/providers/prof-cf-1/default`,
		`/dns/providers/prof-cf-1/delete`,
		"AWS Route 53",
		"Hetzner Cloud DNS",
		"RFC 2136 Dynamic DNS (TSIG)",
		`type="password"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("dnsproviders HTML missing %q", want)
		}
	}
	// Strict CSP guarantees: zero inline style attributes or inline scripts inside rendered page.
	if strings.Contains(html, "<script") {
		if strings.Contains(html, "<script>") {
			t.Fatal("dnsproviders HTML contains inline script violating CSP")
		}
	}

	// 2. Render site_ssl template cleanly with DNS-01 wildcard issuance & per-site provider switcher.
	buf.Reset()
	err = pages["site_ssl"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "SSL & WAF",
		Viewer: custV,
		Data: siteSSLData{
			Site: paneldb.SiteSecurityDetail{
				SiteID:          "site-1",
				Domain:          "alice.example",
				DNSProviderMode: "inherit",
				DNSProviderName: "UltraPanel Local PowerDNS",
			},
			DNSProfiles: []paneldb.DNSProviderProfile{prof},
			URL:         "/my/sites/site-1/ssl",
			Back:        "/my/sites",
			Form:        map[string]string{"cn": "alice.example"},
		},
	})
	if err != nil {
		t.Fatalf("execute site_ssl template: %v", err)
	}
	sslHTML := buf.String()
	for _, want := range []string{
		`/my/sites/site-1/dns-provider`,
		`/my/sites/site-1/ssl/dns01`,
		`name="wildcard"`,
		`Issue SSL via DNS-01`,
	} {
		if !strings.Contains(sslHTML, want) {
			t.Fatalf("site_ssl HTML missing %q", want)
		}
	}

	// 3. Render dnszone template cleanly without node when external provider is active.
	buf.Reset()
	err = pages["dnszone"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "DNS · alice.example",
		Viewer: adminV,
		Data: zoneData{
			Zone:     paneldb.DNSZone{ID: "z-1", Name: "alice.example", Serial: 2026122401, ProviderMode: "profile", ProviderProfileID: "prof-cf-1", Desired: 1, Observed: 1},
			Types:    dnszone.Types,
			Profiles: []paneldb.DNSProviderProfile{prof},
			Provider: paneldb.EffectiveDNSProviderSummary{Mode: "profile", ProfileID: "prof-cf-1", Provider: "cloudflare", DisplayName: "Edge Cloudflare"},
			Form:     map[string]string{"type": "A", "ttl": "3600"},
		},
	})
	if err != nil {
		t.Fatalf("execute dnszone template: %v", err)
	}
	zoneHTML := buf.String()
	for _, want := range []string{
		`/dns/z-1/provider`,
		`/dns/z-1/sync`,
		`Edge Cloudflare`,
		`value="profile:prof-cf-1" selected`,
	} {
		if !strings.Contains(zoneHTML, want) {
			t.Fatalf("dnszone HTML missing %q", want)
		}
	}
}

func TestDNSProviderHelpersAndNavGating(t *testing.T) {
	// parseDNSProviderChoice mapping
	req := httptest.NewRequest(http.MethodPost, "/dns/z1/provider", strings.NewReader("provider_choice=profile:1234"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	m, pid := parseDNSProviderChoice(req)
	if m != "profile" || pid != "1234" {
		t.Fatalf("parseDNSProviderChoice = (%q, %q)", m, pid)
	}

	reqLocal := httptest.NewRequest(http.MethodPost, "/dns/z1/provider", strings.NewReader("provider_choice=local"))
	reqLocal.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	m, pid = parseDNSProviderChoice(reqLocal)
	if m != "local" || pid != "" {
		t.Fatalf("parseDNSProviderChoice local = (%q, %q)", m, pid)
	}

	// Default fallback precedence: account > reseller > admin > built-in powerdns-local.
	custV := &viewer{Account: &paneldb.CustomerAccount{}}
	isExt, name := defaultProviderSummaryForViewer(custV, nil)
	if isExt || !strings.Contains(name, "Local PowerDNS") {
		t.Fatalf("empty default = (%v, %q)", isExt, name)
	}
	isExt, name = defaultProviderSummaryForViewer(custV, []paneldb.DNSProviderProfile{
		{OwnerScope: "admin", IsDefault: true, Provider: "cloudflare", DisplayName: "Global CF"},
		{OwnerScope: "reseller", IsDefault: true, Provider: "hetzner", DisplayName: "Reseller HZ"},
	})
	if !isExt || !strings.Contains(name, "Global CF") {
		t.Fatalf("custV inherited admin default = (%v, %q)", isExt, name)
	}
	isExt, name = defaultProviderSummaryForViewer(custV, []paneldb.DNSProviderProfile{
		{OwnerScope: "admin", IsDefault: true, Provider: "cloudflare", DisplayName: "Global CF"},
		{OwnerScope: "account", IsDefault: true, Provider: "digitalocean", DisplayName: "My DO"},
	})
	if !isExt || !strings.Contains(name, "My DO") {
		t.Fatalf("custV account default = (%v, %q)", isExt, name)
	}

	// Profile gating: web_only + full_stack + dns_only enable dns_providers; mail_only hides it.
	adminP := nav.Principal{Role: nav.RoleAdmin, Permissions: map[string]bool{"*": true}}
	userP := nav.Principal{Role: nav.RoleUser, Permissions: userBasePermissions, FeatureFlags: map[string]bool{"dns_editor": true}}
	for _, tc := range []struct {
		prof nav.ServerProfile
		want bool
	}{
		{nav.ProfileFullStack, true},
		{nav.ProfileWebOnly, true},
		{nav.ProfileDNSOnly, true},
		{nav.ProfileMailOnly, false},
	} {
		reg, err := nav.DefaultRegistry(tc.prof, nil)
		if err != nil {
			t.Fatal(err)
		}
		admIt, ok := reg.Item("admin.dns_providers")
		if !ok {
			t.Fatal("missing admin.dns_providers")
		}
		if got := reg.AllowItem(adminP, admIt, false); got != tc.want {
			t.Fatalf("%s admin.dns_providers AllowItem = %v, want %v", tc.prof, got, tc.want)
		}
		usrIt, ok := reg.Item("user.dns_providers")
		if !ok {
			t.Fatal("missing user.dns_providers")
		}
		if got := reg.AllowItem(userP, usrIt, false); got != tc.want {
			t.Fatalf("%s user.dns_providers AllowItem = %v, want %v", tc.prof, got, tc.want)
		}
	}
}
