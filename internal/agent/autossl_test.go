package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/10corp/ultrapanel/internal/acme"
	"github.com/10corp/ultrapanel/internal/webstack"
)

type countingIssuer struct {
	calls int
}

func (*countingIssuer) Name() string { return "letsencrypt" }
func (c *countingIssuer) Obtain(_ context.Context, sans []string) ([]byte, []byte, error) {
	c.calls++
	return selfSigned(sans)
}

func TestAutoSSLPreflightBackoffExclusionAndKeyMatch(t *testing.T) {
	ctx := context.Background()
	fs := &DryFS{}
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	iss := &countingIssuer{}
	dnsReady := false

	m := &CertManager{
		StateFile: filepath.Join(t.TempDir(), "certs.json"),
		CertFiles: webstack.DefaultPaths().CertFiles,
		FS:        fs,
		Issuer:    iss,
		Preflight: func(_ context.Context, _ []string) error {
			if !dnsReady {
				return fmt.Errorf("%w: example.com points to wrong IP", acme.ErrDNSNotReady)
			}
			return nil
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return now },
	}
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}

	// 1. Want creates placeholder cert and schedules issuance.
	if err := m.Want("dom-1", "example.com", []string{"example.com", "www.example.com"}); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := m.CertFiles("example.com")
	if !fs.Exists(certFile) || !fs.Exists(keyFile) {
		t.Fatal("expected placeholder cert and key files to exist immediately")
	}

	// 2. DNS not ready -> state pending_dns, LE Obtain NOT called, backoff applied.
	m.RunOnce(ctx)
	if iss.calls != 0 {
		t.Fatalf("expected 0 LE calls when DNS not ready, got %d", iss.calls)
	}
	list := m.List()
	if len(list) != 1 || list[0].GetState() != "pending_dns" {
		t.Fatalf("expected pending_dns state, got %+v", list)
	}
	firstNext := list[0].GetNextAttempt().AsTime()
	if firstNext.Sub(now) != firstBackoff {
		t.Fatalf("expected first backoff %v, got %v", firstBackoff, firstNext.Sub(now))
	}

	// 3. Second failure doubles exponential backoff.
	now = firstNext
	m.RunOnce(ctx)
	secondNext := m.List()[0].GetNextAttempt().AsTime()
	if secondNext.Sub(now) != 2*firstBackoff {
		t.Fatalf("expected doubled backoff %v, got %v", 2*firstBackoff, secondNext.Sub(now))
	}

	// 4. Exclusion skips issuance even when DNS becomes ready.
	dnsReady = true
	if err := m.SetExcluded("dom-1", "example.com", []string{"example.com", "www.example.com"}, true); err != nil {
		t.Fatal(err)
	}
	now = secondNext.Add(time.Hour)
	m.RunOnce(ctx)
	if iss.calls != 0 || m.List()[0].GetState() != "excluded" {
		t.Fatalf("expected excluded domain to skip LE, calls=%d state=%s", iss.calls, m.List()[0].GetState())
	}

	// 5. Re-including + TriggerNow issues immediately.
	if err := m.SetExcluded("dom-1", "example.com", []string{"example.com", "www.example.com"}, false); err != nil {
		t.Fatal(err)
	}
	if err := m.TriggerNow("dom-1"); err != nil {
		t.Fatal(err)
	}
	m.RunOnce(ctx)
	if iss.calls != 1 || m.List()[0].GetState() != "issued" {
		t.Fatalf("expected issued state after re-include, calls=%d state=%s", iss.calls, m.List()[0].GetState())
	}

	// 6. install rejects mismatched private key / leaf certificate.
	chain, _, err := selfSigned([]string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(wrongKey)
	if err != nil {
		t.Fatal(err)
	}
	wrongKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
	if _, _, err := m.install("example.com", []string{"example.com"}, chain, wrongKeyPEM); err == nil {
		t.Fatal("expected install to reject mismatched keypair")
	}

	// 7. WantWithOptions updates SkipIPPrecheck & ProxiedDNS and invokes PreflightWithOptions.
	var sawSkip, sawProxied bool
	m2 := &CertManager{
		StateFile: filepath.Join(t.TempDir(), "certs2.json"),
		CertFiles: webstack.DefaultPaths().CertFiles,
		FS:        &DryFS{},
		Issuer:    &countingIssuer{},
		PreflightWithOptions: func(_ context.Context, _ []string, skipIP, proxied bool) error {
			sawSkip, sawProxied = skipIP, proxied
			return nil
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return now },
	}
	if err := m2.Load(); err != nil {
		t.Fatal(err)
	}
	if err := m2.WantWithOptions("dom-2", "cf.example.com", []string{"cf.example.com"}, CertWantOptions{SkipIPPrecheck: true, ProxiedDNS: true}); err != nil {
		t.Fatal(err)
	}
	m2.RunOnce(ctx)
	if !sawSkip || !sawProxied || m2.List()[0].GetState() != "issued" {
		t.Fatalf("expected SkipIPPrecheck & ProxiedDNS flags passed to PreflightWithOptions, saw=(%v,%v) state=%s",
			sawSkip, sawProxied, m2.List()[0].GetState())
	}
}
