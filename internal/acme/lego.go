// Package acme obtains certificates from an ACME CA (Let's Encrypt by default) with
// the lego library, answering HTTP-01 challenges from a webroot that every
// edge Nginx serves at /.well-known/acme-challenge/ (ADR-008).
package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/http/webroot"
	"github.com/go-acme/lego/v4/registration"
)

const (
	LetsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

type Config struct {
	StateDir     string // account key + registration (0700)
	Email        string // optional contact for expiry notices
	DirectoryURL string // default Let's Encrypt production (or staging when Staging is true)
	Staging      bool   // use Let's Encrypt staging CA when DirectoryURL is empty
	Webroot      string // the directory that holds .well-known/acme-challenge/ (HTTP-01 only)
	// AcceptTOS must be true: the operator agrees to the CA's subscriber agreement.
	AcceptTOS  bool
	HTTPClient *http.Client // optional custom HTTP client (e.g. for local/staging CAs)
}

type Issuer struct {
	mu     sync.Mutex // lego clients are not safe for concurrent Obtain calls
	cfg    Config
	user   *user
	client *lego.Client
}

type user struct {
	email string
	key   crypto.PrivateKey
	reg   *registration.Resource
}

func (u *user) GetEmail() string                        { return u.email }
func (u *user) GetRegistration() *registration.Resource { return u.reg }
func (u *user) GetPrivateKey() crypto.PrivateKey        { return u.key }

// New loads (or creates and registers) the ACME account for HTTP-01 webroot challenges.
func New(cfg Config) (*Issuer, error) {
	return newIssuer(cfg, true)
}

// NewControlPlane initializes an ACME Issuer without requiring a webroot directory (used for DNS-01).
func NewControlPlane(cfg Config) (*Issuer, error) {
	return newIssuer(cfg, false)
}

func newIssuer(cfg Config, httpWebroot bool) (*Issuer, error) {
	if !cfg.AcceptTOS {
		return nil, errors.New("acme: set ULTRAPANEL_ACME_ACCEPT_TOS=true after reading the CA's subscriber agreement")
	}
	if cfg.DirectoryURL == "" {
		if cfg.Staging {
			cfg.DirectoryURL = LetsEncryptStaging
		} else {
			cfg.DirectoryURL = LetsEncrypt
		}
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	if httpWebroot {
		if err := os.MkdirAll(filepath.Join(cfg.Webroot, ".well-known", "acme-challenge"), 0o755); err != nil {
			return nil, err
		}
	}
	key, err := loadOrCreateKey(filepath.Join(cfg.StateDir, "account.key"))
	if err != nil {
		return nil, err
	}
	u := &user{email: cfg.Email, key: key}
	regFile := filepath.Join(cfg.StateDir, "registration.json")
	if b, err := os.ReadFile(regFile); err == nil {
		var reg registration.Resource
		if json.Unmarshal(b, &reg) == nil {
			u.reg = &reg
		}
	}
	lc := lego.NewConfig(u)
	lc.CADirURL = cfg.DirectoryURL
	lc.Certificate.KeyType = certcrypto.EC256
	if cfg.HTTPClient != nil {
		lc.HTTPClient = cfg.HTTPClient
	}
	client, err := lego.NewClient(lc)
	if err != nil {
		return nil, err
	}
	if httpWebroot {
		provider, err := webroot.NewHTTPProvider(cfg.Webroot)
		if err != nil {
			return nil, err
		}
		if err := client.Challenge.SetHTTP01Provider(provider); err != nil {
			return nil, err
		}
	}
	if u.reg == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, err
		}
		u.reg = reg
		b, _ := json.Marshal(reg)
		if err := os.WriteFile(regFile, b, 0o600); err != nil {
			return nil, err
		}
	}
	return &Issuer{cfg: cfg, user: u, client: client}, nil
}

func (*Issuer) Name() string { return "letsencrypt" }

// Obtain requests a certificate for sans (HTTP-01). lego has no context support for
// Obtain; the caller's timeout bounds how long we wait for the result.
func (i *Issuer) Obtain(ctx context.Context, sans []string) ([]byte, []byte, error) {
	if i == nil || i.client == nil {
		return nil, nil, errors.New("acme: issuer not initialized")
	}
	return i.runObtain(ctx, i.client, sans)
}

// ObtainWithDNS01 requests a certificate (including wildcard SANs) using DNS-01 TXT records
// managed by dnsProv (e.g., wrapped from internal/dnsprov.AsLegoProvider).
func (i *Issuer) ObtainWithDNS01(ctx context.Context, sans []string, dnsProv challenge.Provider, opts ...dns01.ChallengeOption) ([]byte, []byte, error) {
	if i == nil || i.user == nil {
		return nil, nil, errors.New("acme: issuer not initialized")
	}
	if len(sans) == 0 {
		return nil, nil, errors.New("acme: at least one domain SAN is required")
	}
	if dnsProv == nil {
		return nil, nil, errors.New("acme: nil DNS-01 challenge provider")
	}
	lc := lego.NewConfig(i.user)
	lc.CADirURL = i.cfg.DirectoryURL
	lc.Certificate.KeyType = certcrypto.EC256
	if i.cfg.HTTPClient != nil {
		lc.HTTPClient = i.cfg.HTTPClient
	}
	client, err := lego.NewClient(lc)
	if err != nil {
		return nil, nil, err
	}
	if err := client.Challenge.SetDNS01Provider(dnsProv, opts...); err != nil {
		return nil, nil, err
	}
	return i.runObtain(ctx, client, sans)
}

func (i *Issuer) runObtain(ctx context.Context, cl *lego.Client, sans []string) ([]byte, []byte, error) {
	type result struct {
		res *certificate.Resource
		err error
	}
	done := make(chan result, 1)
	go func() {
		i.mu.Lock()
		defer i.mu.Unlock()
		res, err := cl.Certificate.Obtain(certificate.ObtainRequest{Domains: sans, Bundle: true})
		done <- result{res, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			return nil, nil, r.err
		}
		return r.res.Certificate, r.res.PrivateKey, nil
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

func loadOrCreateKey(path string) (crypto.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, errors.New("acme: account key is not PEM")
		}
		return x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}
