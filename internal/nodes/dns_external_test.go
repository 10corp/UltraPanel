package nodes

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/10corp/ultrapanel/internal/dnsprov"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/secretbox"
)

func testKEKBox(t *testing.T) *secretbox.Box {
	t.Helper()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	box, err := secretbox.New(key[:])
	if err != nil {
		t.Fatal(err)
	}
	return box
}

func TestDNS01HelpersAndSecretRedaction(t *testing.T) {
	secrets := map[string]string{
		"api_token": "super-secret-cf-token-987654321",
		"tiny":      "abc", // shorter than 4 chars shouldn't rewrite random words
	}
	got := redactSecrets("upstream 403 for token super-secret-cf-token-987654321 while updating abc", secrets)
	if strings.Contains(got, "super-secret-cf-token-987654321") {
		t.Fatalf("secret leaked in redacted message: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] placeholder, got %q", got)
	}

	if ns := extractNameservers([]dnszone.Record{
		{Name: "@", Type: "A", Content: "203.0.113.10"},
		{Name: "@", Type: "NS", Content: "ns1.custom.example"},
		{Name: "@", Type: "NS", Content: "ns2.custom.example"},
	}, []string{"fallback.example"}); !reflect.DeepEqual(ns, []string{"ns1.custom.example", "ns2.custom.example"}) {
		t.Fatalf("extractNameservers = %v", ns)
	}
	if ns := extractNameservers(nil, []string{"ns1.do.com"}); !reflect.DeepEqual(ns, []string{"ns1.do.com"}) {
		t.Fatalf("extractNameservers fallback = %v", ns)
	}

	if sans := buildDNS01SANs("example.com", []string{"www.example.com", "WWW.EXAMPLE.COM.", "api.example.com"}, false); !reflect.DeepEqual(sans, []string{"example.com", "www.example.com", "api.example.com"}) {
		t.Fatalf("non-wildcard SANs = %v", sans)
	}
	if sans := buildDNS01SANs("example.com", []string{"www.example.com", "api.example.com"}, true); !reflect.DeepEqual(sans, []string{"example.com", "*.example.com"}) {
		t.Fatalf("wildcard SANs = %v", sans)
	}
}

func TestBuildDNSProviderOpensSealedCredsAndRejectsTamper(t *testing.T) {
	box := testKEKBox(t)
	mgr := &Manager{opt: Options{Secrets: box, AllowPrivateDNSEndpoints: true}}

	// Built-in powerdns-local works without any secret ciphertext.
	localRes := paneldb.ResolvedDNSProvider{
		Provider: dnsprov.BuiltinPowerDNSID,
	}
	prov, opened, err := mgr.buildDNSProvider(localRes)
	if err != nil {
		t.Fatalf("powerdns-local build failed: %v", err)
	}
	if prov.Meta().ID != dnsprov.BuiltinPowerDNSID || len(opened) != 0 {
		t.Fatalf("unexpected local provider/secrets: %s %v", prov.Meta().ID, opened)
	}

	// External PowerDNS over httptest TLS loopback verifies HTTPS enforcement, sealed AAD binding & full SyncZone.
	var syncedZone string
	created := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones":
			if created {
				_, _ = w.Write([]byte(`[{"id":"example.com."}]`))
			} else {
				_, _ = w.Write([]byte("[]"))
			}
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/servers/localhost/zones/"):
			if !created {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"id":"example.com.","rrsets":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/servers/localhost/zones":
			created = true
			syncedZone = r.URL.Path
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"example.com."}`))
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/api/v1/servers/localhost/zones/"):
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	mgr.opt.DNSProviderOpts.HTTPClient = srv.Client()
	mgr.opt.DNSProviderOpts.BaseURL = srv.URL

	profileID := "11111111-1111-7111-8111-111111111111"
	secretToken := "pdns-secret-token-xyz-9988"
	plainSec, _ := json.Marshal(map[string]string{"api_key": secretToken})
	sealed, err := box.Seal(plainSec, paneldb.DNSProviderSecretAAD(profileID))
	if err != nil {
		t.Fatal(err)
	}

	extRes := paneldb.ResolvedDNSProvider{
		ProfileID: profileID,
		Provider:  "powerdns-external",
		Config:    map[string]string{"api_url": "https://dns.example.net", "server_id": "localhost"},
		SecretEnc: sealed,
	}
	extProv, opened, err := mgr.buildDNSProvider(extRes)
	if err != nil {
		t.Fatalf("external powerdns build: %v", err)
	}
	if opened["api_key"] != secretToken {
		t.Fatalf("opened api_key mismatch")
	}
	if err := dnsprov.SyncZone(context.Background(), extProv, "example.com", []string{"ns1.example.net", "ns2.example.net"}, []dnszone.Record{
		{Name: "@", Type: "NS", TTL: 3600, Content: "ns1.example.net"},
		{Name: "@", Type: "A", TTL: 300, Content: "203.0.113.10"},
	}); err != nil {
		t.Fatalf("SyncZone via loopback external powerdns: %v", err)
	}
	if syncedZone == "" {
		t.Fatal("expected SyncZone to create zone against loopback PowerDNS API")
	}

	// Tampered profileID AAD must fail closed.
	badRes := extRes
	badRes.ProfileID = "22222222-2222-7222-8222-222222222222"
	if _, _, err := mgr.buildDNSProvider(badRes); err == nil {
		t.Fatal("expected AAD mismatch decryption failure")
	}
}
