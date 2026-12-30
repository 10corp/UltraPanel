package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/registration"
)

type stubChallenge struct{}

func (stubChallenge) Present(_, _, _ string) error { return nil }
func (stubChallenge) CleanUp(_, _, _ string) error { return nil }

var _ challenge.Provider = stubChallenge{}

func TestControlPlaneDNS01Validation(t *testing.T) {
	if _, err := NewControlPlane(Config{StateDir: t.TempDir(), AcceptTOS: false}); err == nil {
		t.Fatal("expected AcceptTOS=false to fail closed")
	}

	var dirSrv *httptest.Server
	dirSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   dirSrv.URL + "/nonce",
			"newAccount": dirSrv.URL + "/acct",
			"newOrder":   dirSrv.URL + "/order",
		})
	}))
	defer dirSrv.Close()

	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	if err := os.WriteFile(filepath.Join(dir, "account.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	regRaw, _ := json.Marshal(registration.Resource{URI: dirSrv.URL + "/acct/1", Body: acme.Account{Status: "valid"}})
	if err := os.WriteFile(filepath.Join(dir, "registration.json"), regRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	iss, err := NewControlPlane(Config{StateDir: dir, DirectoryURL: dirSrv.URL + "/dir", AcceptTOS: true, HTTPClient: dirSrv.Client()})
	if err != nil {
		t.Fatalf("NewControlPlane failed without webroot: %v", err)
	}
	if _, _, err := iss.ObtainWithDNS01(context.Background(), nil, stubChallenge{}); err == nil {
		t.Fatal("expected empty SANs to fail closed")
	}
	if _, _, err := iss.ObtainWithDNS01(context.Background(), []string{"example.com"}, nil); err == nil {
		t.Fatal("expected nil DNS-01 provider to fail closed")
	}
}
