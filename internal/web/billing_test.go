package web

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/10corp/ultrapanel/internal/paneldb"
)

func TestParseAllowedIPs(t *testing.T) {
	got, msg := parseAllowedIPs("203.0.113.7, 2001:db8::1\n10.1.2.3/8 203.0.113.7 ::ffff:192.0.2.1")
	if msg != "" {
		t.Fatal(msg)
	}
	want := []string{"203.0.113.7/32", "2001:db8::1/128", "10.0.0.0/8", "192.0.2.1/32"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i, p := range got {
		if p.String() != want[i] {
			t.Errorf("%d: %s, want %s", i, p, want[i])
		}
	}
	for _, bad := range []string{"example.com", "10.0.0.0/33", "1.2.3"} {
		if _, msg := parseAllowedIPs(bad); msg == "" {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, msg := parseAllowedIPs(strings.Repeat("10.0.0.1/32 10.0.0.2/32 ", 26)); msg != "" {
		t.Error("duplicates counted against the limit")
	}
	if got, _ := parseAllowedIPs("  "); len(got) != 0 {
		t.Error("blank should allow any address")
	}
}

func TestCheckPassword(t *testing.T) {
	for p, ok := range map[string]bool{
		"Billing-Pass-123": true, "12345678": true, "1234567": false, "with\nnewline1": false,
		"null\x00byte123": false, strings.Repeat("a", 257): false, "\xff\xfe invalid utf8": false,
	} {
		if got := checkPassword(p) == ""; got != ok {
			t.Errorf("%q: ok=%v, want %v", p, got, ok)
		}
	}
}

func TestServerSettings(t *testing.T) {
	got := serverSettings("https://panel.example.com:8443", "id1", "opbk_x")
	for _, want := range []string{"Hostname: panel.example.com\n", "Port: 8443\n", "Use secure connection: yes\n", "Username (integration id): id1\n", "Access hash (key): opbk_x"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if got := serverSettings("https://panel.example.com", "i", "k"); strings.Contains(got, "Port:") {
		t.Errorf("port shown without one:\n%s", got)
	}
}

func TestBillingKindsAndTemplates(t *testing.T) {
	if !slices.Equal(paneldb.BillingKinds, []string{"whmcs", "blesta", "custom"}) {
		t.Fatalf("BillingKinds = %v, want [whmcs blesta custom]", paneldb.BillingKinds)
	}
	if slices.Contains(paneldb.BillingKinds, "fossbilling") {
		t.Fatal("fossbilling must not remain in BillingKinds")
	}

	pages, err := loadTemplates()
	if err != nil {
		t.Fatalf("loadTemplates: %v", err)
	}
	v := &viewer{CSRF: "csrf-1", Principal: paneldb.Principal{Kind: "admin"}}

	var buf bytes.Buffer
	err = pages["billing"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "Billing",
		Active: "billing",
		Viewer: v,
		Data: billingData{
			Kinds:   paneldb.BillingKinds,
			Form:    map[string]string{"kind": "whmcs"},
			Recent:  true,
			APIBase: "https://panel.example.com/api/v1/provisioning",
		},
	})
	if err != nil {
		t.Fatalf("execute billing template: %v", err)
	}
	html := buf.String()
	for _, want := range []string{"WHMCS", "Blesta", "integrations/whmcs/ultrapanel/", "integrations/blesta/ultrapanel/"} {
		if !strings.Contains(html, want) {
			t.Fatalf("billing HTML missing %q", want)
		}
	}
	if strings.Contains(strings.ToLower(html), "fossbilling") {
		t.Fatalf("billing HTML still mentions fossbilling:\n%s", html)
	}

	buf.Reset()
	err = pages["loginlink"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "Sign in",
		Viewer: v,
		Data:   struct{ Token string }{Token: "tok"},
	})
	if err != nil {
		t.Fatalf("execute loginlink template: %v", err)
	}
	if ll := buf.String(); strings.Contains(strings.ToLower(ll), "fossbilling") || !strings.Contains(ll, "WHMCS or Blesta") {
		t.Fatalf("unexpected loginlink HTML: %s", ll)
	}

	// Render admin sandbox billing view with Reseller Sandbox selector and terminate guard.
	buf.Reset()
	if err := pages["billing"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "Billing API",
		Active: "billing",
		Viewer: v,
		Data: billingData{
			Kinds:   paneldb.BillingKinds,
			Form:    map[string]string{"kind": "whmcs", "reseller_id": "r-1"},
			APIBase: "https://panel.example.com/api/v1/provisioning",
			Resellers: []paneldb.Reseller{{
				ID: "r-1", Username: "res1", Status: "active", Package: "Agency",
			}},
			Plans: []paneldb.Plan{{
				ID: "pl-1", Name: "Starter", DiskMB: 2048,
			}},
			Integrations: []paneldb.BillingIntegration{{
				ID: "bi-1", Kind: "whmcs", Name: "WHMCS Sandbox",
				ResellerID: "r-1", ResellerUsername: "res1",
				AllowTerminate: false, MaxAccounts: 10, Enabled: true,
			}},
			Allowed: true,
		},
	}); err != nil {
		t.Fatalf("render admin sandbox billing: %v", err)
	}
	adminOut := buf.String()
	for _, want := range []string{"WHMCS Sandbox", "res1", `name="reseller_id"`, `name="allow_terminate"`, `name="max_accounts"`} {
		if !strings.Contains(adminOut, want) {
			t.Fatalf("admin sandbox billing HTML missing %q", want)
		}
	}

	// Render self-service reseller billing view when disabled (Allowed=false) vs enabled.
	resViewer := &viewer{
		Principal: paneldb.Principal{ID: "r-1", Username: "res1", Kind: "reseller"},
		CSRF:      "csrf-tok",
		Base:      "/r",
		Reseller:  &paneldb.Reseller{ID: "r-1", Username: "res1", AllowBillingAPI: false},
	}
	buf.Reset()
	if err := pages["billing"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "Billing API",
		Active: "r/billing",
		Viewer: resViewer,
		Data: billingData{
			Kinds:      paneldb.BillingKinds,
			Form:       map[string]string{"kind": "blesta"},
			APIBase:    "https://panel.example.com/api/v1/provisioning",
			IsReseller: true,
			Allowed:    false,
		},
	}); err != nil {
		t.Fatalf("render reseller locked billing: %v", err)
	}
	if lockedOut := buf.String(); strings.Contains(lockedOut, `action="/r/billing"`) && strings.Contains(lockedOut, "Create key") {
		t.Fatalf("expected locked reseller billing page not to show active create form: %s", lockedOut)
	}

	resViewer.Reseller.AllowBillingAPI = true
	buf.Reset()
	if err := pages["billing"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "Billing API",
		Active: "r/billing",
		Viewer: resViewer,
		Data: billingData{
			Kinds:      paneldb.BillingKinds,
			Form:       map[string]string{"kind": "blesta"},
			APIBase:    "https://panel.example.com/api/v1/provisioning",
			IsReseller: true,
			Allowed:    true,
			Plans:      []paneldb.Plan{{ID: "pl-1", Name: "Starter"}},
		},
	}); err != nil {
		t.Fatalf("render reseller enabled billing: %v", err)
	}
	if resOut := buf.String(); !strings.Contains(resOut, "/r/billing") {
		t.Fatalf("reseller billing HTML missing /r/billing form action")
	}
}

func TestBillingSandboxScopeHelpers(t *testing.T) {
	if s := biScope(&paneldb.BillingIntegration{}); !s.IsAll() || s.Reseller() != "" {
		t.Fatalf("expected admin ScopeAll for empty ResellerID, got %+v", s)
	}
	if s := biScope(&paneldb.BillingIntegration{ResellerID: "r-1"}); s.IsAll() || s.Reseller() != "r-1" {
		t.Fatalf("expected reseller scope for ResellerID=r-1, got %+v", s)
	}
	choices := []paneldb.Plan{{ID: "pl-1"}, {ID: "pl-2"}}
	ids, ok := parseBillingPlanIDs([]string{" pl-1 ", "pl-2", "pl-1"}, choices)
	if !ok || len(ids) != 2 || ids[0] != "pl-1" || ids[1] != "pl-2" {
		t.Fatalf("parseBillingPlanIDs valid = (%#v, %v)", ids, ok)
	}
	if _, ok := parseBillingPlanIDs([]string{"pl-1", "unknown-plan"}, choices); ok {
		t.Fatalf("expected parseBillingPlanIDs to reject unknown plan ID")
	}
}
