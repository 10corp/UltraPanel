package web

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/10corp/ultrapanel/internal/nav"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

func TestSSLStatusAndSiteSSLTemplates(t *testing.T) {
	pages, err := loadTemplates()
	if err != nil {
		t.Fatalf("loadTemplates: %v", err)
	}
	exp := time.Date(2027, 3, 15, 12, 0, 0, 0, time.UTC)
	v := &viewer{
		Base: "/my",
		CSRF: "csrf-tok",
		Principal: paneldb.Principal{
			Kind: "customer",
		},
	}

	var buf bytes.Buffer
	err = pages["ssl_status"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "SSL / TLS Status",
		Active: "ssl",
		Viewer: v,
		Data: sslStatusData{
			Active:     1,
			PendingDNS: 1,
			Failed:     1,
			Custom:     1,
			Excluded:   1,
			Rows: []paneldb.SSLStatusRow{
				{SiteID: "1", Domain: "active.example", Badge: "Active", Issuer: "letsencrypt", SANs: []string{"active.example"}, NotAfter: exp},
				{SiteID: "2", Domain: "pending.example", Badge: "Pending DNS", Issuer: "letsencrypt", LastError: "wrong IP"},
				{SiteID: "3", Domain: "failed.example", Badge: "Failed", Issuer: "letsencrypt", LastError: "rate limited"},
				{SiteID: "4", Domain: "custom.example", Badge: "Custom", Issuer: "DigiCert", IsCustom: true, IsEV: true, NotAfter: exp},
				{SiteID: "5", Domain: "excl.example", Badge: "Excluded", AutoSSLExcluded: true},
			},
		},
	})
	if err != nil {
		t.Fatalf("execute ssl_status template: %v", err)
	}
	html := buf.String()
	for _, want := range []string{
		"active.example", "Pending DNS", "Failed", "Custom (EV)", "Excluded",
		"Run AutoSSL Now", "Include", "Exclude", "wrong IP", "2027-03-15",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("ssl_status HTML missing %q", want)
		}
	}

	// Render site_ssl with custom cert: verify Revert to AutoSSL, HSTS, CA Bundle, and NO private key leak.
	buf.Reset()
	err = pages["site_ssl"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "SSL · custom.example",
		Active: "sites",
		Viewer: v,
		Data: siteSSLData{
			URL:  "/my/sites/4/ssl",
			Back: "/my/sites",
			Site: paneldb.SiteSecurityDetail{
				SiteID:         "4",
				Domain:         "custom.example",
				ForceHTTPS:     true,
				HSTS:           true,
				MinTLSVersion:  "1.3",
				ACMEVerifyIP:   false,
				ACMEProxiedDNS: true,
				CustomCert: &paneldb.CustomCertRecord{
					Issuer:   "DigiCert",
					Serial:   "AABBCC",
					NotAfter: exp,
					IsEV:     true,
					EVOrg:    "Acme Corp",
				},
			},
			Form: map[string]string{"cn": "custom.example", "key_algo": "ECDSA-P256"},
		},
	})
	if err != nil {
		t.Fatalf("execute site_ssl template: %v", err)
	}
	siteHTML := buf.String()
	for _, want := range []string{
		"Revert to AutoSSL",
		`name="hsts"`,
		`name="force_https"`,
		`name="ca_bundle_pem"`,
		"never displayed after saving",
	} {
		if !strings.Contains(siteHTML, want) {
			t.Fatalf("site_ssl HTML missing %q", want)
		}
	}

	// Render site_ssl without custom cert to check Cloudflare / $verify_ip toggle badges & action.
	buf.Reset()
	err = pages["site_ssl"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "SSL · proxy.example",
		Active: "sites",
		Viewer: v,
		Data: siteSSLData{
			URL:  "/my/sites/5/ssl",
			Back: "/my/sites",
			Site: paneldb.SiteSecurityDetail{
				SiteID: "5", Domain: "proxy.example", ACMEVerifyIP: true, ACMEProxiedDNS: true,
			},
			Form: map[string]string{"cn": "proxy.example", "key_algo": "ECDSA-P256"},
		},
	})
	if err != nil {
		t.Fatalf("execute site_ssl proxy template: %v", err)
	}
	for _, want := range []string{
		`/my/sites/5/ssl/verify-ip`,
		`Proxied DNS (Cloudflare): IP pre-check auto-bypassed ($verify_ip = false)`,
		`Skip IP Pre-check ($verify_ip = false)`,
	} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("site_ssl proxy HTML missing %q", want)
		}
	}

	// Verify /ssl and /my/ssl are exposed directly in VisibleSidebar (not hidden).
	reg, err := nav.DefaultRegistry(nav.ProfileFullStack, nil)
	if err != nil {
		t.Fatal(err)
	}
	adminGroups := reg.VisibleSidebar(nav.Principal{Role: nav.RoleAdmin, Permissions: map[string]bool{"*": true}}, "admin")
	foundAdminSSL := false
	for _, g := range adminGroups {
		for _, it := range g.Items {
			if it.ID == "admin.ssl" && it.Route == "/ssl" {
				foundAdminSSL = true
			}
		}
	}
	if !foundAdminSSL {
		t.Fatal("expected admin.ssl route=/ssl to appear in visible admin sidebar")
	}
	userGroups := reg.VisibleSidebar(nav.Principal{
		Role:         nav.RoleUser,
		Permissions:  map[string]bool{"user.ssl.manage": true},
		FeatureFlags: map[string]bool{},
	}, "user")
	foundUserSSL := false
	for _, g := range userGroups {
		for _, it := range g.Items {
			if it.ID == "user.ssl" && it.Route == "/my/ssl" {
				foundUserSSL = true
			}
		}
	}
	if !foundUserSSL {
		t.Fatal("expected user.ssl route=/my/ssl to appear in visible user sidebar")
	}

	// Render sites template verifying per-site suspend/unsuspend and provider lock for customers.
	buf.Reset()
	custV := &viewer{
		Base: "/my",
		CSRF: "csrf-sites",
		Principal: paneldb.Principal{
			Kind: "user",
		},
		Account: &paneldb.CustomerAccount{
			ID:       "acct-1",
			Status:   "active",
			Features: []string{"domains", "ssl", "waf", "vinyl"},
		},
	}
	err = pages["sites"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "Sites",
		Active: "my/sites",
		Viewer: custV,
		Data: sitesData{
			Sites: []paneldb.Site{
				{ID: "s-1", Name: "live.example", Docroot: "public_html", PHPVersion: "8.4", WebServer: "nginx"},
				{ID: "s-2", Name: "selfsus.example", Docroot: "sites/self", PHPVersion: "8.4", WebServer: "nginx", Suspended: true, SuspendedBy: "customer", SuspendedReason: "Maintenance"},
				{ID: "s-3", Name: "abusesus.example", Docroot: "sites/abuse", PHPVersion: "8.4", WebServer: "nginx", Suspended: true, SuspendedBy: "provider", SuspendedReason: "Phishing"},
			},
			PHP:  []string{"8.4"},
			Form: map[string]string{"php": "8.4", "www": "on"},
		},
	})
	if err != nil {
		t.Fatalf("execute sites template: %v", err)
	}
	sitesHTML := buf.String()
	for _, want := range []string{
		"/my/sites/s-1/suspend",
		"/my/sites/s-2/unsuspend",
		"Provider locked",
		"suspended · provider",
	} {
		if !strings.Contains(sitesHTML, want) {
			t.Fatalf("sites HTML missing %q", want)
		}
	}
	if strings.Contains(sitesHTML, "/my/sites/s-3/unsuspend") {
		t.Fatal("customer sites HTML must not offer unsuspend form for provider-suspended site")
	}

	// Render customer dashboard verifying /my/ssl quick tile exists.
	buf.Reset()
	err = pages["my"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "Overview",
		Active: "my",
		Viewer: custV,
		Data:   overviewData{A: custV.Account},
	})
	if err != nil {
		t.Fatalf("execute my template: %v", err)
	}
	if !strings.Contains(buf.String(), `href="/my/ssl"`) {
		t.Fatal("customer dashboard missing /my/ssl quick tile")
	}
}
