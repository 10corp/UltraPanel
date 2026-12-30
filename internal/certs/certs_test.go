package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGenerateCSRAndValidateEVBundle(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	for _, alg := range []string{KeyECDSAP256, KeyRSA2048} {
		bundle, err := GenerateCSR(CSRRequest{
			CommonName:   "shop.example.com",
			DNSNames:     []string{"www.shop.example.com"},
			Organization: "UltraPanel Corp",
			Country:      "US",
			KeyAlgorithm: alg,
		})
		if err != nil {
			t.Fatalf("GenerateCSR(%s): %v", alg, err)
		}
		if bundle.PublicKeySHA256 == "" || len(bundle.CSRPEM) == 0 || len(bundle.PrivateKeyPEM) == 0 {
			t.Fatalf("incomplete bundle for %s", alg)
		}
	}

	// Build a local CA + EV leaf signed using a generated ECDSA CSR, verifying EV + chain + SAN + keypair match.
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	csrBundle, err := GenerateCSR(CSRRequest{
		CommonName:   "shop.example.com",
		DNSNames:     []string{"www.shop.example.com"},
		Organization: "UltraPanel Inc.",
		Country:      "US",
	})
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(csrBundle.CSRPEM)
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	evOID, _ := x509.ParseOID("2.23.140.1.1")
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0xabcdef),
		Subject:      pkix.Name{CommonName: "shop.example.com", Organization: []string{"UltraPanel Inc."}, SerialNumber: "12345678"},
		DNSNames:     csr.DNSNames,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(10 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		Policies:     []x509.OID{evOID},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	fullchain := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...,
	)

	info, err := ValidateCustomBundle(fullchain, csrBundle.PrivateKeyPEM, []string{"shop.example.com", "www.shop.example.com"}, roots, now)
	if err != nil {
		t.Fatalf("ValidateCustomBundle: %v", err)
	}
	if !info.IsEV || info.EVOrg != "UltraPanel Inc." || info.EVSerial != "12345678" || !info.ChainVerified {
		t.Fatalf("EV detection failed: %+v", info)
	}
	if info.PublicKeySHA256 != csrBundle.PublicKeySHA256 {
		t.Fatalf("pending CSR key fingerprint mismatch: %s != %s", info.PublicKeySHA256, csrBundle.PublicKeySHA256)
	}
	if got := ExpiryAlertStage(info.NotAfter, now); got != 14 {
		t.Fatalf("expected 14-day expiry threshold stage for 10 days left, got %d", got)
	}
	if got := ExpiryAlertStage(now.Add(5*24*time.Hour), now); got != 7 {
		t.Fatalf("expected 7-day stage, got %d", got)
	}
	if got := ExpiryAlertStage(now.Add(25*24*time.Hour), now); got != 30 {
		t.Fatalf("expected 30-day stage, got %d", got)
	}
	if got := ExpiryAlertStage(now.Add(45*24*time.Hour), now); got != 0 {
		t.Fatalf("expected 0 stage, got %d", got)
	}

	// Reject SAN mismatch and keypair mismatch.
	if _, err := ValidateCustomBundle(fullchain, csrBundle.PrivateKeyPEM, []string{"other.example.com"}, roots, now); err == nil {
		t.Fatal("expected missing domain SAN rejection")
	}
	otherCSR, _ := GenerateCSR(CSRRequest{CommonName: "shop.example.com"})
	if _, err := ValidateCustomBundle(fullchain, otherCSR.PrivateKeyPEM, []string{"shop.example.com"}, roots, now); err == nil {
		t.Fatal("expected private key mismatch rejection")
	}
}

func TestDNS01WildcardProviders(t *testing.T) {
	var mu sync.Mutex
	var events []string
	internal := InternalDNSProvider{
		SetTXT: func(_ context.Context, fqdn, val string, remove bool) error {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, fqdn+":"+val+":"+map[bool]string{true: "del", false: "add"}[remove])
			return nil
		},
	}
	if err := internal.Present("*.example.com", "tok", "keyauth"); err != nil {
		t.Fatal(err)
	}
	if err := internal.CleanUp("*.example.com", "tok", "keyauth"); err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || !strings.HasPrefix(events[0], "_acme-challenge.example.com.:") {
		t.Fatalf("unexpected internal DNS-01 events: %v", events)
	}

	// Test Cloudflare DNS-01 API calls against mock server.
	var cfCreatedID string
	var cfTXT string
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/zones") && !strings.Contains(r.URL.Path, "dns_records"):
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []map[string]string{{"id": "z123"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/z123/dns_records":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			cfTXT, _ = body["content"].(string)
			cfCreatedID = "rec999"
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"id": cfCreatedID}})
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z123/dns_records":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []map[string]string{{"id": cfCreatedID, "content": cfTXT}}})
		case r.Method == http.MethodDelete && r.URL.Path == "/zones/z123/dns_records/rec999":
			cfCreatedID = ""
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cfSrv.Close()

	cf := CloudflareProvider{APIToken: "cf-tok", BaseURL: cfSrv.URL}
	if err := cf.Present("*.example.com", "t", "ka"); err != nil {
		t.Fatal(err)
	}
	if cfCreatedID != "rec999" || cfTXT == "" {
		t.Fatalf("cloudflare Present failed: id=%s txt=%s", cfCreatedID, cfTXT)
	}
	if err := cf.CleanUp("*.example.com", "t", "ka"); err != nil {
		t.Fatal(err)
	}
	if cfCreatedID != "" {
		t.Fatal("cloudflare CleanUp did not delete TXT record")
	}

	// Test Route53 SigV4 signing & UPSERT/DELETE XML payload against mock server.
	var r53Auth, r53Body string
	r53Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r53Auth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		r53Body = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer r53Srv.Close()

	r53 := Route53Provider{
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "secret",
		HostedZoneID:    "Z12345",
		Endpoint:        r53Srv.URL,
	}
	if err := r53.Present("*.example.com", "t", "ka"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(r53Auth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/") || !strings.Contains(r53Body, "<Action>UPSERT</Action>") {
		t.Fatalf("route53 Present invalid: auth=%q body=%q", r53Auth, r53Body)
	}
	if err := r53.CleanUp("*.example.com", "t", "ka"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r53Body, "<Action>DELETE</Action>") {
		t.Fatalf("route53 CleanUp missing DELETE: %s", r53Body)
	}
}
