package web

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/webstack"
)

func TestAPIDenied(t *testing.T) {
	full := []string{"domains", "databases", "api"}
	cust := func(mode, status string, scopes, features []string) *viewer {
		return &viewer{token: &paneldb.APIToken{Mode: mode, Scopes: scopes},
			Account: &paneldb.CustomerAccount{Status: status, Features: features}}
	}
	admin := func(mode string, scopes ...string) *viewer {
		return &viewer{token: &paneldb.APIToken{Mode: mode, Scopes: scopes}}
	}
	cases := []struct {
		name  string
		v     *viewer
		rt    apiRoute
		allow bool
	}{
		{"admin read me", admin("read", "plans"), readOf(""), true},
		{"admin read accounts", admin("read", "accounts"), readOf("accounts"), true},
		{"admin read token can't modify", admin("read", "accounts"), modifyOf("accounts"), false},
		{"admin modify can't terminate", admin("modify", "accounts"), fullOf("accounts"), false},
		{"admin full terminates", admin("full", "accounts"), fullOf("accounts"), true},
		{"admin without scope", admin("full", "domains"), readOf("accounts"), false},
		{"customer sites", cust("modify", "active", []string{"domains"}, full), modifyOf("domains"), true},
		{"customer without api feature", cust("read", "active", []string{"domains"}, []string{"domains"}), readOf("domains"), false},
		{"customer me without api feature", cust("read", "active", []string{"domains"}, []string{"domains"}), readOf(""), false},
		{"customer plan lacks databases", cust("read", "active", []string{"databases"}, []string{"domains", "api"}), readOf("databases"), false},
		{"customer holding an admin scope", cust("full", "active", []string{"accounts"}, full), readOf("accounts"), false},
		{"suspended customer reads", cust("full", "suspended", []string{"domains"}, full), readOf("domains"), true},
		{"suspended customer can't change", cust("full", "suspended", []string{"domains"}, full), modifyOf("domains"), false},
		{"suspended customer can't delete", cust("full", "suspended", []string{"domains"}, full), fullOf("domains"), false},
	}
	for _, c := range cases {
		if got := c.v.apiDenied(c.rt) == ""; got != c.allow {
			t.Errorf("%s: allowed=%v, want %v (%q)", c.name, got, c.allow, c.v.apiDenied(c.rt))
		}
	}
}

func TestTokenScopesFor(t *testing.T) {
	if got := tokenScopesFor(&viewer{}); len(got) != len(paneldb.TokenScopes) {
		t.Fatalf("admin scopes %v", got)
	}
	v := &viewer{Account: &paneldb.CustomerAccount{Features: []string{"domains", "accounts", "plans", "api"}}}
	if got := tokenScopesFor(v); len(got) != 1 || got[0] != "domains" {
		t.Fatalf("customer scopes %v: want only domains (admin-only scopes never, databases not in plan)", got)
	}
}

func TestAPIDecodeError(t *testing.T) {
	for body, want := range map[string]string{
		`{"name":"x","admin":true}`: `Unknown field "admin".`,
		`{"name":5}`:                "Field name has the wrong type.",
		`{"name":`:                  "The request body isn't valid JSON.",
		`nope`:                      "The request body isn't valid JSON.",
	} {
		var v struct {
			Name string `json:"name"`
		}
		dec := json.NewDecoder(strings.NewReader(body))
		dec.DisallowUnknownFields()
		if got := apiDecodeError(dec.Decode(&v)); got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}

func TestTemplatesRender(t *testing.T) {
	pages, err := loadTemplates()
	if err != nil {
		t.Fatal(err)
	}
	v := &viewer{CSRF: "tok", Account: &paneldb.CustomerAccount{ID: "acct-1", Username: "alice", Features: paneldb.Features}}
	cases := map[string]page{
		"web": {Title: "Web server", Viewer: v, Data: webData{
			URL: "/my/web", Socket: webstack.ValkeySocket, MinTTL: webstack.MinVinylTTL, MaxTTL: webstack.MaxVinylTTL, MinValkey: minValkeyMB,
			W: paneldb.WebSettings{WebServer: "nginx", ValkeyMaxMB: 256,
				Vinyl: paneldb.VinylPayload{Enabled: true, Preset: "wordpress", TTL: 300}, Valkey: paneldb.ValkeyPayload{Enabled: true, MemoryMB: 128}},
			Sites:    []paneldb.Site{{ID: "s1", Name: "example.com", Vinyl: true, WebServer: "apache", OwnWebServer: "apache"}},
			Snippets: []valkeySnippet{{Site: "example.com", Slug: "example_com", WordPress: "define('WP_REDIS_SCHEME','unix');", Drupal: "$settings['redis'] = [];"}},
			Form:     map[string]string{"vinyl": "on", "valkey": "on", "preset": "wordpress", "ttl": "300", "memory": "128", "kind": "url"},
		}},
		"sites": {Title: "Sites", Viewer: v, Data: sitesData{
			Sites: []paneldb.Site{{ID: "s1", Name: "example.com", Docroot: "public_html", PHPVersion: "8.4", Vinyl: true, WAF: "on", WebServer: "apache", OwnWebServer: "apache"}},
			PHP:   []string{"8.4"}, Form: map[string]string{},
		}},
		"rules": {Title: "Rules", Viewer: v, Data: rulesData{
			Site: paneldb.SiteRules{ID: "s1", Name: "example.com", AccountID: "acct-1", WebServer: "apache"}, WebURL: "/my/web",
		}},
		"plans": {Title: "Plans", Viewer: &viewer{CSRF: "tok"}, Data: plansData{
			Features: paneldb.Features, PHP: phpChoices, Form: map[string]string{"valkey_max_mb": "256"},
		}},
	}
	for name, p := range cases {
		var buf bytes.Buffer
		if err := pages[name].Execute(&buf, p); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		out := buf.String()
		if name == "web" && (!strings.Contains(out, webstack.ValkeySocket) || !strings.Contains(out, "Vinyl Cache")) {
			t.Errorf("web template missing Valkey/Vinyl text")
		}
	}
}
