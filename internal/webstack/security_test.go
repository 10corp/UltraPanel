package webstack

import (
	"strings"
	"testing"
)

func TestValidAppPortBlocksReservedPorts(t *testing.T) {
	blocked := []uint32{
		80, 443, 1024, 2019, 2082, 2083, 2086, 2087, 2095, 2096,
		3306, 3307, 5432, 6081, 6082, 6083, 6379, 7422, 7443,
		8080, 8081, 8082, 8089, 8090, 9000, 9100, 10000, 29999, 30000, 31999, 40000, 65535,
	}
	for _, p := range blocked {
		if ValidAppPort(p) {
			t.Fatalf("expected reserved/host port %d to be rejected", p)
		}
	}
	for _, p := range []uint32{3000, 3001, 4000, 5000, 7000} {
		if !ValidAppPort(p) {
			t.Fatalf("expected safe runtime port %d to be allowed", p)
		}
	}
}

func TestNoForceHTTPSRetainsSecurityPipeline(t *testing.T) {
	p := DefaultPaths()
	s := Site{
		ID:                "0190aaaa-0000-7000-8000-000000000001",
		UID:               100001,
		Name:              "example.test",
		Docroot:           "public_html",
		NoForceHTTPS:      true,
		WAF:               "on",
		BlockedUserAgents: []string{"BadBot"},
	}
	a := Account{ID: "0190aaaa-0000-7000-8000-000000000002", UID: 100001, WebServer: Nginx}
	out, err := p.RenderEdge(s, a, false)
	if err != nil {
		t.Fatalf("RenderEdge: %v", err)
	}
	cfg := string(out)
	httpIdx := strings.Index(cfg, "http://example.test")
	httpsIdx := strings.Index(cfg, "https://example.test")
	if httpIdx < 0 || httpsIdx < 0 || httpIdx >= httpsIdx {
		t.Fatalf("unexpected block ordering:\n%s", cfg)
	}
	httpBlock := cfg[httpIdx:httpsIdx]
	for _, want := range []string{"crowdsec", "coraza_waf", "request_body", "header_up -X-UltraPanel-Purge", "header_up -X-Forwarded-Host", "respond @blocked_ua 403"} {
		if !strings.Contains(httpBlock, want) {
			t.Fatalf("NoForceHTTPS HTTP block missing %q:\n%s", want, httpBlock)
		}
	}
}
