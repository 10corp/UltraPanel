// Package certs implements UltraPanel's native Go X.509 / SSL / TLS lifecycle:
// Custom & EV SSL chain/SAN/keypair validation, CSR & key generation, EV inspection,
// expiry alerting stages (30/14/7 days), and pure-Go DNS-01 providers for wildcard ACME.
package certs

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Common CA/B Forum and major CA Extended Validation (EV) policy OIDs.
var knownEVPolicyOIDs = map[string]bool{
	"2.23.140.1.1":               true, // CA/Browser Forum EV Guidelines
	"2.16.840.1.114412.2.1":      true, // DigiCert EV
	"2.16.840.1.114413.1.7.23":   true, // DigiCert CyberTrust EV
	"1.3.6.1.4.1.6449.1.2.1.5":   true, // Sectigo / Comodo EV
	"1.3.6.1.4.1.4146.1.1":       true, // GlobalSign EV
	"2.16.840.1.114028.10.1.2":   true, // Entrust EV
	"2.16.840.1.114414.1.7.23":   true, // Starfield EV
	"2.16.840.1.114413.1.7.23.3": true, // GoDaddy EV
	"2.16.756.1.89.1.2.1.1":      true, // SwissSign EV
}

// Known key algorithms supported by GenerateCSR.
const (
	KeyECDSAP256 = "ecdsa-p256"
	KeyRSA2048   = "rsa-2048"
	KeyRSA4096   = "rsa-4096"
)

type CSRRequest struct {
	CommonName   string
	DNSNames     []string
	Organization string
	Country      string
	State        string
	Locality     string
	KeyAlgorithm string // ecdsa-p256 (default), rsa-2048, rsa-4096
}

type CSRBundle struct {
	KeyAlgorithm    string
	CSRPEM          []byte
	PrivateKeyPEM   []byte
	PublicKeySHA256 string
}

type CertInfo struct {
	SubjectCN       string
	SANs            []string
	Issuer          string
	Serial          string
	NotBefore       time.Time
	NotAfter        time.Time
	IsEV            bool
	EVOrg           string
	EVSerial        string
	PublicKeySHA256 string
	ChainVerified   bool
}

// GenerateCSR creates a fresh private key + PKCS#10 CSR in pure Go without openssl CLI.
func GenerateCSR(req CSRRequest) (CSRBundle, error) {
	cn := strings.TrimSpace(strings.ToLower(req.CommonName))
	if cn == "" || strings.ContainsAny(cn, " \r\n\x00") {
		return CSRBundle{}, errors.New("certs: valid CommonName is required")
	}
	sans := make([]string, 0, 1+len(req.DNSNames))
	sans = append(sans, cn)
	for _, s := range req.DNSNames {
		s = strings.TrimSpace(strings.ToLower(s))
		if s != "" && !slices.Contains(sans, s) {
			sans = append(sans, s)
		}
	}

	alg := strings.ToLower(strings.TrimSpace(req.KeyAlgorithm))
	if alg == "" {
		alg = KeyECDSAP256
	}
	var (
		priv crypto.Signer
		err  error
	)
	switch alg {
	case KeyECDSAP256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case KeyRSA2048:
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	case KeyRSA4096:
		priv, err = rsa.GenerateKey(rand.Reader, 4096)
	default:
		return CSRBundle{}, fmt.Errorf("certs: unsupported key algorithm %q", req.KeyAlgorithm)
	}
	if err != nil {
		return CSRBundle{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return CSRBundle{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	subj := pkix.Name{CommonName: cn}
	if req.Organization != "" {
		subj.Organization = []string{req.Organization}
	}
	if req.Country != "" {
		subj.Country = []string{strings.ToUpper(req.Country)}
	}
	if req.State != "" {
		subj.Province = []string{req.State}
	}
	if req.Locality != "" {
		subj.Locality = []string{req.Locality}
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  subj,
		DNSNames: sans,
	}, priv)
	if err != nil {
		return CSRBundle{}, fmt.Errorf("certs: create CSR: %w", err)
	}
	pubFP, err := PublicKeyFingerprint(priv.Public())
	if err != nil {
		return CSRBundle{}, err
	}
	return CSRBundle{
		KeyAlgorithm:    alg,
		CSRPEM:          pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}),
		PrivateKeyPEM:   keyPEM,
		PublicKeySHA256: pubFP,
	}, nil
}

// PublicKeyFingerprint computes SHA-256 of SubjectPublicKeyInfo DER so signed EV certs can
// automatically match stored pending CSRs without exposing private keys.
func PublicKeyFingerprint(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// ParsePrivateKey parses PKCS#8, PKCS#1 RSA, or SEC1 EC PEM private keys.
func ParsePrivateKey(keyPEM []byte) (crypto.Signer, error) {
	for len(keyPEM) > 0 {
		var blk *pem.Block
		blk, keyPEM = pem.Decode(keyPEM)
		if blk == nil {
			break
		}
		if !strings.Contains(blk.Type, "PRIVATE KEY") {
			continue
		}
		if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
			if s, ok := k.(crypto.Signer); ok {
				return s, nil
			}
		}
		if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
			return k, nil
		}
		if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
			return k, nil
		}
		return nil, errors.New("certs: unrecognized private key format")
	}
	return nil, errors.New("certs: private key PEM block not found")
}

// ParseCertificates extracts the leaf certificate (first block) and any intermediates.
func ParseCertificates(chainPEM []byte) (*x509.Certificate, []*x509.Certificate, error) {
	var certs []*x509.Certificate
	for len(chainPEM) > 0 {
		var blk *pem.Block
		blk, chainPEM = pem.Decode(chainPEM)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("certs: parse certificate: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, nil, errors.New("certs: no CERTIFICATE PEM blocks found")
	}
	return certs[0], certs[1:], nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	da, err1 := x509.MarshalPKIXPublicKey(a)
	db, err2 := x509.MarshalPKIXPublicKey(b)
	return err1 == nil && err2 == nil && bytes.Equal(da, db)
}

// ValidateCustomBundle validates a pasted fullchain PEM + private key against required domains,
// keypair equality, time validity, intermediate chain linkage, and EV metadata.
// If roots == nil, uses provided intermediates (if self-contained chain) or system roots.
func ValidateCustomBundle(fullchainPEM, privKeyPEM []byte, requiredDomains []string, roots *x509.CertPool, now time.Time) (CertInfo, error) {
	if now.IsZero() {
		now = time.Now()
	}
	leaf, inters, err := ParseCertificates(fullchainPEM)
	if err != nil {
		return CertInfo{}, err
	}
	key, err := ParsePrivateKey(privKeyPEM)
	if err != nil {
		return CertInfo{}, err
	}
	if !publicKeysEqual(leaf.PublicKey, key.Public()) {
		return CertInfo{}, errors.New("certs: private key does not match leaf certificate public key")
	}
	if now.Before(leaf.NotBefore) {
		return CertInfo{}, fmt.Errorf("certs: certificate not valid until %s", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return CertInfo{}, fmt.Errorf("certs: certificate expired on %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}

	for _, host := range requiredDomains {
		host = strings.TrimSpace(strings.ToLower(host))
		if host == "" {
			continue
		}
		if err := leaf.VerifyHostname(host); err != nil {
			return CertInfo{}, fmt.Errorf("certs: certificate does not cover domain %q: %w", host, err)
		}
	}

	chainVerified := false
	interPool := x509.NewCertPool()
	for _, ic := range inters {
		interPool.AddCert(ic)
	}
	verifyRoots := roots
	if verifyRoots == nil {
		sysPool, poolErr := x509.SystemCertPool()
		if poolErr != nil || sysPool == nil {
			return CertInfo{}, fmt.Errorf("certs: load system root pool: %w", poolErr)
		}
		verifyRoots = sysPool
	}
	verifyOpts := x509.VerifyOptions{
		Roots:         verifyRoots,
		Intermediates: interPool,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if _, err := leaf.Verify(verifyOpts); err != nil {
		return CertInfo{}, fmt.Errorf("certs: certificate chain verification failed: %w", err)
	}
	chainVerified = true

	var isEV bool
	var evOrg, evSerial string
	if chainVerified {
		isEV, evOrg, evSerial = inspectEV(leaf)
	}
	fp, _ := PublicKeyFingerprint(leaf.PublicKey)
	sans := slices.Clone(leaf.DNSNames)
	if len(sans) == 0 && leaf.Subject.CommonName != "" {
		sans = []string{leaf.Subject.CommonName}
	}
	return CertInfo{
		SubjectCN:       leaf.Subject.CommonName,
		SANs:            sans,
		Issuer:          leaf.Issuer.CommonName,
		Serial:          leaf.SerialNumber.Text(16),
		NotBefore:       leaf.NotBefore.UTC(),
		NotAfter:        leaf.NotAfter.UTC(),
		IsEV:            isEV,
		EVOrg:           evOrg,
		EVSerial:        evSerial,
		PublicKeySHA256: fp,
		ChainVerified:   chainVerified,
	}, nil
}

var oidJurisdictionCountry = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 3}

func inspectEV(cert *x509.Certificate) (isEV bool, org string, serial string) {
	hasOID := false
	for _, oid := range cert.Policies {
		if knownEVPolicyOIDs[oid.String()] {
			hasOID = true
			break
		}
	}
	if !hasOID {
		for _, oid := range cert.PolicyIdentifiers {
			if knownEVPolicyOIDs[oid.String()] {
				hasOID = true
				break
			}
		}
	}
	hasJurisdiction := false
	for _, atv := range cert.Subject.Names {
		if atv.Type.Equal(oidJurisdictionCountry) {
			hasJurisdiction = true
			break
		}
	}
	if len(cert.Subject.Organization) > 0 {
		org = cert.Subject.Organization[0]
	}
	serial = cert.Subject.SerialNumber
	isEV = (hasOID || hasJurisdiction) && org != "" && serial != ""
	return isEV, org, serial
}

// ExpiryAlertStage returns 7, 14, or 30 when a certificate crosses an expiry threshold,
// or 0 if it still has more than 30 days remaining.
func ExpiryAlertStage(notAfter, now time.Time) int {
	rem := notAfter.Sub(now)
	switch {
	case rem <= 7*24*time.Hour:
		return 7
	case rem <= 14*24*time.Hour:
		return 14
	case rem <= 30*24*time.Hour:
		return 30
	default:
		return 0
	}
}

// ValidateMinTLS checks allowed site TLS minimums ("1.2" or "1.3", or "" default).
func ValidateMinTLS(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "1.2", nil
	}
	if v != "1.2" && v != "1.3" {
		return "", fmt.Errorf("certs: min TLS version must be '1.2' or '1.3' (got %q)", v)
	}
	return v, nil
}

var _ = ed25519.PublicKeySize
