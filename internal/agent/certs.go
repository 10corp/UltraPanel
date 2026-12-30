package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path"
	"slices"
	"sort"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/acme"
	"github.com/10corp/ultrapanel/internal/certs"
)

// Issuer obtains a certificate for the given names (first = primary). It returns the
// PEM chain (leaf first) and the PEM private key.
type Issuer interface {
	Name() string // "letsencrypt"
	Obtain(ctx context.Context, sans []string) (chainPEM, keyPEM []byte, err error)
}

// CertState is the persisted state of one domain's certificate.
type CertState struct {
	DomainID       string    `json:"domain_id"`
	Name           string    `json:"name"`
	SANs           []string  `json:"sans"`
	State          string    `json:"state"` // pending | pending_dns | issued | failed | excluded
	Issuer         string    `json:"issuer,omitempty"`
	Custom         bool      `json:"custom,omitempty"`
	Excluded       bool      `json:"excluded,omitempty"`
	SkipIPPrecheck bool      `json:"skip_ip_precheck,omitempty"`
	ProxiedDNS     bool      `json:"proxied_dns,omitempty"`
	NotBefore      time.Time `json:"not_before,omitzero"`
	NotAfter       time.Time `json:"not_after,omitzero"`
	LastError      string    `json:"last_error,omitempty"`
	Attempts       int       `json:"attempts,omitempty"`
	NextAttempt    time.Time `json:"next_attempt"`
}

// CertWantOptions conveys per-site ACME preflight hints such as $verify_ip bypass or proxied DNS.
type CertWantOptions struct {
	SkipIPPrecheck bool
	ProxiedDNS     bool
}

const (
	renewBefore  = 30 * 24 * time.Hour
	firstBackoff = 5 * time.Minute
	maxBackoff   = 6 * time.Hour
)

// CertManager issues and renews site certificates in the background. Until a real
// certificate exists, each site uses a self-signed placeholder, so Nginx can always load
// the vhost and answer the ACME HTTP-01 challenge on :80.
type CertManager struct {
	StateFile            string                               // JSON file in the agent state dir
	CertFiles            func(domain string) (string, string) // fullchain, privkey paths
	FS                   HostFS
	Issuer               Issuer // nil: ACME disabled (dry run, or terms not accepted)
	Preflight            func(ctx context.Context, sans []string) error
	PreflightWithOptions func(ctx context.Context, sans []string, skipIPPrecheck, proxiedDNS bool) error
	Disabled             string // why Issuer is nil, reported as last_error
	OnIssued             func() // called after new files are written (reload Nginx)
	Log                  *slog.Logger
	Now                  func() time.Time

	mu    sync.Mutex
	certs map[string]*CertState
	wake  chan struct{}
}

func (m *CertManager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Load reads persisted state. Call once before Run.
func (m *CertManager) Load() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.certs = map[string]*CertState{}
	m.wake = make(chan struct{}, 1)
	b, err := os.ReadFile(m.StateFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, &m.certs)
}

func (m *CertManager) saveLocked() error {
	b, err := json.MarshalIndent(m.certs, "", " ")
	if err != nil {
		return err
	}
	return writeState(m.StateFile, b)
}

func (m *CertManager) kick() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Want makes sure the domain has certificate files (a placeholder if needed) and
// schedules ACME issuance when the names changed or no real certificate exists.
func (m *CertManager) Want(domainID, name string, sans []string) error {
	return m.WantWithOptions(domainID, name, sans, CertWantOptions{})
}

// WantWithOptions registers certificate names along with per-site proxy/verify_ip hints.
func (m *CertManager) WantWithOptions(domainID, name string, sans []string, opts CertWantOptions) error {
	cert, key := m.CertFiles(name)
	if !m.FS.Exists(cert) || !m.FS.Exists(key) {
		chain, k, err := selfSigned(sans)
		if err != nil {
			return err
		}
		if err := m.FS.WriteFile(key, k, 0o600); err != nil {
			return err
		}
		if err := m.FS.WriteFile(cert, chain, 0o644); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.certs[domainID]
	if ok && !cur.Custom && cur.Name == name && slices.Equal(cur.SANs, sans) {
		if cur.SkipIPPrecheck == opts.SkipIPPrecheck && cur.ProxiedDNS == opts.ProxiedDNS {
			return nil // nothing changed; the renewal loop keeps it current
		}
		cur.SkipIPPrecheck = opts.SkipIPPrecheck
		cur.ProxiedDNS = opts.ProxiedDNS
		if cur.State != "issued" && !cur.Excluded {
			cur.Attempts = 0
			cur.NextAttempt = m.now()
			cur.State = "pending"
			m.kick()
		}
		return m.saveLocked()
	}
	st := &CertState{
		DomainID:       domainID,
		Name:           name,
		SANs:           slices.Clone(sans),
		State:          "pending",
		SkipIPPrecheck: opts.SkipIPPrecheck,
		ProxiedDNS:     opts.ProxiedDNS,
		NextAttempt:    m.now(),
	}
	if m.Issuer == nil {
		st.LastError = m.Disabled
	}
	m.certs[domainID] = st
	if err := m.saveLocked(); err != nil {
		return err
	}
	m.kick()
	return nil
}

// InstallCustom deploys an administrator- or customer-supplied Custom/EV certificate directly
// without ACME issuance and pauses automated ACME renewals for that domain.
func (m *CertManager) InstallCustom(domainID, name string, sans []string, chainPEM, keyPEM []byte) error {
	if len(chainPEM) == 0 {
		return nil
	}
	var nb, na time.Time
	var err error
	if len(keyPEM) > 0 {
		nb, na, err = m.install(name, sans, chainPEM, keyPEM)
	} else {
		block, _ := pem.Decode(chainPEM)
		if block == nil {
			return errors.New("custom certificate contains no PEM certificate")
		}
		leaf, perr := x509.ParseCertificate(block.Bytes)
		if perr != nil {
			return perr
		}
		nb, na = leaf.NotBefore, leaf.NotAfter
		certFile, _ := m.CertFiles(name)
		err = m.FS.WriteFile(certFile, chainPEM, 0o644)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.certs[domainID] = &CertState{
		DomainID:    domainID,
		Name:        name,
		SANs:        slices.Clone(sans),
		State:       "issued",
		Issuer:      "custom",
		Custom:      true,
		NotBefore:   nb,
		NotAfter:    na,
		NextAttempt: na,
	}
	return m.saveLocked()
}

// SetExcluded excludes or re-enables AutoSSL for a domain. When excluded, the domain keeps
// its existing/placeholder certificate and the background ACME loop skips issuance/renewal.
func (m *CertManager) SetExcluded(domainID, name string, sans []string, excluded bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.certs[domainID]
	if !ok {
		cur = &CertState{DomainID: domainID, Name: name, SANs: slices.Clone(sans)}
		m.certs[domainID] = cur
	}
	cur.Excluded = excluded
	if excluded {
		if !cur.Custom {
			cur.State = "excluded"
			cur.LastError = "AutoSSL excluded by user or administrator"
		}
	} else if !cur.Custom {
		cur.State = "pending"
		cur.LastError = ""
		cur.Attempts = 0
		cur.NextAttempt = m.now()
		m.kick()
	}
	return m.saveLocked()
}

// TriggerNow schedules an immediate AutoSSL retry for domainID (ignoring backoff).
func (m *CertManager) TriggerNow(domainID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.certs[domainID]
	if !ok || cur.Custom || cur.Excluded {
		return nil
	}
	cur.Attempts = 0
	cur.NextAttempt = m.now()
	if cur.State != "issued" {
		cur.State = "pending"
	}
	if err := m.saveLocked(); err != nil {
		return err
	}
	m.kick()
	return nil
}

// Forget drops a domain's certificate state and files.
func (m *CertManager) Forget(domainID, name string) error {
	m.mu.Lock()
	if c := m.certs[domainID]; c != nil && c.Name == name { // not after a rename: the state is the new name's
		delete(m.certs, domainID)
	}
	err := m.saveLocked()
	m.mu.Unlock()
	if err != nil {
		return err
	}
	cert, _ := m.CertFiles(name)
	return m.FS.RemoveAll(path.Dir(cert))
}

// List reports all certificate states, sorted by domain.
func (m *CertManager) List() []*agentv1.CertificateStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*agentv1.CertificateStatus, 0, len(m.certs))
	for _, c := range m.certs {
		cs := &agentv1.CertificateStatus{
			DomainResourceId: c.DomainID, Name: c.Name, Sans: c.SANs, State: c.State, Issuer: c.Issuer,
			LastError: c.LastError, NextAttempt: timestamppb.New(c.NextAttempt),
		}
		if !c.NotBefore.IsZero() {
			cs.NotBefore, cs.NotAfter = timestamppb.New(c.NotBefore), timestamppb.New(c.NotAfter)
		}
		out = append(out, cs)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Run issues due certificates until ctx is cancelled.
func (m *CertManager) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		m.RunOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-t.C:
		}
	}
}

// RunOnce processes every certificate that is due now.
func (m *CertManager) RunOnce(ctx context.Context) {
	if m.Issuer == nil {
		return
	}
	m.mu.Lock()
	var due []CertState
	for _, c := range m.certs {
		if !c.Custom && !c.Excluded && !m.now().Before(c.NextAttempt) {
			due = append(due, *c)
		}
	}
	m.mu.Unlock()

	issued := false
	for _, c := range due {
		if ctx.Err() != nil {
			return
		}
		var (
			chain, key []byte
			nb, na     time.Time
			err        error
		)
		if m.PreflightWithOptions != nil {
			pctx, pcancel := context.WithTimeout(ctx, 15*time.Second)
			err = m.PreflightWithOptions(pctx, c.SANs, c.SkipIPPrecheck, c.ProxiedDNS)
			pcancel()
		} else if m.Preflight != nil {
			pctx, pcancel := context.WithTimeout(ctx, 15*time.Second)
			err = m.Preflight(pctx, c.SANs)
			pcancel()
		}
		if err == nil {
			octx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			chain, key, err = m.Issuer.Obtain(octx, c.SANs)
			cancel()
		}
		if err == nil {
			nb, na, err = m.install(c.Name, c.SANs, chain, key)
		}
		m.mu.Lock()
		cur, ok := m.certs[c.DomainID]
		if !ok || !slices.Equal(cur.SANs, c.SANs) || cur.Custom || cur.Excluded {
			m.mu.Unlock()
			continue // removed, excluded, or changed while we were issuing; the next round handles it
		}
		if err != nil {
			cur.Attempts++
			cur.LastError = truncateErr(err)
			if cur.State != "issued" { // a failed renewal keeps the still-valid certificate
				if errors.Is(err, acme.ErrDNSNotReady) {
					cur.State = "pending_dns"
				} else {
					cur.State = "failed"
				}
			}
			cur.NextAttempt = m.now().Add(backoff(cur.Attempts))
			if m.Log != nil {
				m.Log.Warn("certificate issuance deferred or failed", "domain", c.Name, "state", cur.State, "attempt", cur.Attempts, "err", err)
			}
		} else {
			cur.State, cur.Issuer, cur.NotBefore, cur.NotAfter = "issued", m.Issuer.Name(), nb, na
			cur.LastError, cur.Attempts = "", 0
			cur.NextAttempt = na.Add(-renewBefore)
			issued = true
			if m.Log != nil {
				m.Log.Info("certificate issued", "domain", c.Name, "not_after", na)
			}
		}
		if serr := m.saveLocked(); serr != nil && m.Log != nil {
			m.Log.Warn("persist certificate state failed", "domain", c.Name, "err", serr)
		}
		m.mu.Unlock()
	}
	if issued && m.OnIssued != nil {
		m.OnIssued()
	}
}

func backoff(attempts int) time.Duration {
	d := firstBackoff << min(attempts-1, 10)
	return min(d, maxBackoff)
}

func truncateErr(err error) string {
	s := err.Error()
	if len(s) > 500 {
		s = s[:500] + "…"
	}
	return s
}

// install checks the issued chain covers the names and matches the private key, then writes it.
func (m *CertManager) install(name string, sans []string, chainPEM, keyPEM []byte) (time.Time, time.Time, error) {
	leaf, _, err := certs.ParseCertificates(chainPEM)
	if err != nil {
		return time.Time{}, time.Time{}, errors.New("issuer returned no valid certificate")
	}
	priv, err := certs.ParsePrivateKey(keyPEM)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	leafPubDER, err1 := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	keyPubDER, err2 := x509.MarshalPKIXPublicKey(priv.Public())
	if err1 != nil || err2 != nil || !bytes.Equal(leafPubDER, keyPubDER) {
		return time.Time{}, time.Time{}, errors.New("certificate public key does not match private key")
	}
	for _, n := range sans {
		if err := leaf.VerifyHostname(n); err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("issued certificate does not cover %s", n)
		}
	}
	cert, key := m.CertFiles(name)
	if err := m.FS.WriteFile(key, keyPEM, 0o600); err != nil {
		return time.Time{}, time.Time{}, err
	}
	if err := m.FS.WriteFile(cert, chainPEM, 0o644); err != nil {
		return time.Time{}, time.Time{}, err
	}
	return leaf.NotBefore, leaf.NotAfter, nil
}

// selfSigned makes a 30-day placeholder certificate for the names.
func selfSigned(sans []string) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	cn := "ultrapanel-placeholder"
	if len(sans) > 0 {
		cn = sans[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn, Organization: []string{"UltraPanel placeholder"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: sans,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), nil
}
