package dnszone

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTLSAAndComments(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mail.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	tlsaVal, err := ComputeTLSA(pemBytes, 3, 1, 1)
	if err != nil {
		t.Fatalf("ComputeTLSA: %v", err)
	}
	norm, err := Normalize("example.com", Record{
		Name: "_465._tcp.mail", Type: "TLSA", TTL: 3600, Content: tlsaVal, Comment: "Mail DANE",
	})
	if err != nil || norm.Content != tlsaVal || norm.Comment != "Mail DANE" {
		t.Fatalf("Normalize TLSA: rec=%+v err=%v", norm, err)
	}
	rendered := string(Render("example.com", 2026122401, []Record{
		{Name: "@", Type: "NS", TTL: 3600, Content: "ns1.example.net"},
		norm,
	}))
	if !strings.Contains(rendered, "_465._tcp.mail 3600 IN TLSA 3 1 1 ") || !strings.Contains(rendered, " ; Mail DANE\n") {
		t.Fatalf("Render TLSA + comment:\n%s", rendered)
	}
}

func TestParseBINDZoneCompatibility(t *testing.T) {
	raw := `
$ORIGIN example.com.
$TTL 3600
@ IN NS ns1.example.net. ; Primary NS
@ IN A 203.0.113.10 ; Web apex
home 300 IN A 203.0.113.55 ; DDNS router
dkim._domainkey IN TXT ( "v=DKIM1; k=rsa; "
    "p=ABCDEF123456" ) ; DKIM split line
_443._tcp IN TLSA 3 1 1 ` + strings.Repeat("ab", 32) + ` ; HTTPS DANE
`
	recs, err := ParseBINDZone("example.com", raw)
	if err != nil {
		t.Fatalf("ParseBINDZone: %v", err)
	}
	if len(recs) != 5 {
		t.Fatalf("expected 5 records, got %d: %+v", len(recs), recs)
	}
	if recs[2].Name != "home" || recs[2].TTL != 300 || recs[2].Comment != "DDNS router" {
		t.Fatalf("unexpected DDNS record: %+v", recs[2])
	}
	if recs[3].Content != "v=DKIM1; k=rsa; p=ABCDEF123456" {
		t.Fatalf("multiline TXT mismatch: %q", recs[3].Content)
	}

	if _, err := ParseBINDZone("example.com", "$INCLUDE /etc/shadow\n@ IN NS ns1.example.net.\n"); err == nil {
		t.Fatal("expected rejection of $INCLUDE directive")
	}
}

func TestPowerDNSClientAndConfigRender(t *testing.T) {
	var created, patched bool
	var patchBody PowerDNSZone
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "pdns-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com." && !created:
			http.NotFound(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/servers/localhost/zones":
			created = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"example.com."}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			_ = json.NewEncoder(w).Encode(PowerDNSZone{
				Name: "example.com.",
				RRSets: []PowerDNSRRSet{
					{Name: "example.com.", Type: "SOA"},
					{Name: "stale.example.com.", Type: "A"},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/servers/localhost/zones/example.com.":
			patched = true
			_ = json.NewDecoder(r.Body).Decode(&patchBody)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/servers/localhost/zones/example.com./notify":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cl := &PowerDNSClient{BaseURL: srv.URL, APIKey: "pdns-secret"}
	rs := []Record{
		{Name: "@", Type: "NS", TTL: 3600, Content: "ns1.host.net"},
		{Name: "home", Type: "A", TTL: 120, Content: "198.51.100.7", Comment: "DDNS"},
	}
	if err := cl.ApplyZone(context.Background(), "example.com", 2026122401, rs); err != nil {
		t.Fatalf("create ApplyZone: %v", err)
	}
	if !created {
		t.Fatal("expected initial POST create")
	}
	if err := cl.ApplyZone(context.Background(), "example.com", 2026122402, rs); err != nil {
		t.Fatalf("patch ApplyZone: %v", err)
	}
	if !patched {
		t.Fatal("expected PATCH update")
	}
	var sawDeleteStale, sawHomeComment bool
	for _, rr := range patchBody.RRSets {
		if rr.Name == "stale.example.com." && rr.ChangeType == "DELETE" {
			sawDeleteStale = true
		}
		if rr.Name == "home.example.com." && len(rr.Comments) == 1 && rr.Comments[0].Content == "DDNS" {
			sawHomeComment = true
		}
	}
	if !sawDeleteStale || !sawHomeComment {
		t.Fatalf("unexpected PATCH rrsets: %+v", patchBody.RRSets)
	}

	conf, err := RenderPowerDNSConf("/run/panel-pg", "pdns", "pdns", "pw", "api-k", []ClusterPeer{
		{Name: "ns2", IPv4: "203.0.113.2", Port: 53, Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(conf)
	for _, want := range []string{"launch=gpgsql", "gpgsql-dbname=pdns", "allow-axfr-ips=203.0.113.2/32", "also-notify=203.0.113.2:53", "webserver-port=8089"} {
		if !strings.Contains(s, want) {
			t.Fatalf("pdns.conf missing %q:\n%s", want, s)
		}
	}
}
