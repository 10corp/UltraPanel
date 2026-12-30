//go:build integration

package paneldb

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/10corp/ultrapanel/internal/certs"
	"github.com/10corp/ultrapanel/internal/firewall"
	"github.com/10corp/ultrapanel/internal/hooks"
	"github.com/10corp/ultrapanel/internal/mailcfg"
	"github.com/10corp/ultrapanel/internal/notify"
	"github.com/10corp/ultrapanel/internal/secretbox"
	"github.com/10corp/ultrapanel/internal/webstack"
)

func TestIntegrationExtendedFeaturesV2(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := db.Migrate(ctx)
	must(err)
	box, err := secretbox.New(make([]byte, 32))
	must(err)

	var fs string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fs))
	plan, err := db.CreatePlan(ctx, PlanInput{Name: "P2", FeatureSetID: fs, MaxDomains: 5, MaxDatabases: 5, MaxMailboxes: 5})
	must(err)
	admin, err := db.CreateAdmin(ctx, "root", "root@example.net", "x")
	must(err)
	node, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web", "mail"}, admin, 0)
	must(err)
	_, err = db.Pool.Exec(ctx, `UPDATE nodes SET status = 'ready' WHERE id = $1`, node)
	must(err)

	acctID, _, err := db.CreateAccount(ctx, AccountInput{Username: "alice", Email: "alice@example.net", PasswordHash: "x", PlanID: plan, NodeID: node})
	must(err)
	domID, err := db.CreateSite(ctx, AllAccounts, SiteInput{AccountID: acctID, Name: "example.com"})
	must(err)

	// 1. CSR generation -> auto-paired Custom/EV certificate install -> expiring cert query
	csrRec, err := db.GeneratePendingCSR(ctx, OnlyAccount(acctID), domID, certs.CSRRequest{Organization: "ACME Inc"}, box.Seal, admin)
	must(err)
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	blk, _ := pem.Decode([]byte(csrRec.CSRPEM))
	csrParsed, _ := x509.ParseCertificateRequest(blk.Bytes)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "example.com"}, DNSNames: csrParsed.DNSNames,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csrParsed.PublicKey, caKey)
	fullchain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)

	certRec, err := db.InstallCustomCertificate(ctx, OnlyAccount(acctID), domID, fullchain, nil, roots, box.Seal, box.Open, admin)
	must(err)
	due, err := db.ListExpiringCustomCerts(ctx, time.Now())
	must(err)
	if len(due) != 1 || due[0].ID != certRec.ID || due[0].LastExpiryAlertDays != 14 {
		t.Fatalf("unexpected expiring cert alert: %+v", due)
	}
	must(db.MarkCustomCertAlertSent(ctx, certRec.ID, 14))

	// 2. TLS controls + WAF paranoia/UA/BasicAuth
	_, err = db.SetSiteTLS(ctx, OnlyAccount(acctID), domID, true, "1.3", admin)
	must(err)
	_, err = db.SetSiteWAFAdvanced(ctx, OnlyAccount(acctID), domID, "on", 3, []int32{942100}, []string{"GPTBot"}, []webstack.BasicAuthUser{
		{Username: "ops", BcryptHash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"},
	}, admin)
	must(err)

	// 3. Firewall, Event Hooks, Notification Channels
	fr, err := db.CreateFirewallRule(ctx, firewall.Rule{Comment: "web", Direction: "in", Action: "allow", Proto: "tcp", PortSpec: "443", Enabled: true}, admin)
	must(err)
	fList, err := db.ListFirewallRules(ctx)
	must(err)
	if len(fList) != 1 || fList[0].ID != fr.ID {
		t.Fatalf("firewall rule mismatch: %+v", fList)
	}

	_, err = db.CreateEventHook(ctx, hooks.Hook{Name: "billing", Event: "user.create", Phase: "post", TargetType: "webhook", Target: "https://hooks.example/cb", Secret: "sec", Enabled: true}, box.Seal, admin)
	must(err)
	hList, err := db.ListEventHooks(ctx, box.Open)
	must(err)
	if len(hList) != 1 || hList[0].Secret != "sec" {
		t.Fatalf("event hook secret roundtrip failed: %+v", hList)
	}

	_, err = db.CreateNotificationChannel(ctx, notify.Channel{Name: "slack", Kind: "slack", Events: []string{"ssl.expiry"}, Enabled: true, Config: notify.ChannelConfig{URL: "https://hooks.slack.com/services/a/b/c"}}, box.Seal, admin)
	must(err)
	nList, err := db.ListNotificationChannels(ctx, box.Open)
	must(err)
	if len(nList) != 1 || nList[0].Config.URL != "https://hooks.slack.com/services/a/b/c" {
		t.Fatalf("notification channel roundtrip failed: %+v", nList)
	}

	// 4. Mail Autoresponder + MySQL remote host + Branding + Captcha
	mdID, _, err := db.CreateMailDomain(ctx, AllAccounts, domID, box.Seal)
	must(err)
	mbID, _, err := db.CreateMailbox(ctx, AllAccounts, mdID, "info", "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA", 256)
	must(err)
	must(db.SetMailAutoresponder(ctx, OnlyAccount(acctID), mdID, mbID, mailcfg.Autoresponder{Enabled: true, Address: "info@example.com", Subject: "OOO", Body: "Away", Days: 7}, admin))

	dbID, _, err := db.CreateDatabase(ctx, AllAccounts, DatabaseInput{AccountID: acctID, Suffix: "wp"})
	must(err)
	duID, _, err := db.CreateDatabaseUser(ctx, AllAccounts, DatabaseUserInput{AccountID: acctID, Suffix: "wp", Password: "secret123", DatabaseIDs: []string{dbID}}, box.Seal)
	must(err)
	normHost, err := db.AddDatabaseRemoteHost(ctx, OnlyAccount(acctID), duID, "198.51.100.12/24", admin)
	must(err)
	if normHost != "198.51.100.0/255.255.255.0" {
		t.Fatalf("unexpected remote host norm: %s", normHost)
	}

	must(db.SaveBranding(ctx, BrandingSettings{BrandName: "MyHostPanel", DefaultLocale: "en"}, admin))
	br, err := db.Branding(ctx)
	must(err)
	if br.BrandName != "MyHostPanel" {
		t.Fatalf("branding mismatch: %+v", br)
	}
	must(db.SaveCaptcha(ctx, CaptchaSettings{Provider: "turnstile", SiteKey: "pk", Secret: "sk"}, box.Seal, admin))
	capCfg, err := db.Captcha(ctx, box.Open)
	must(err)
	if capCfg.Provider != "turnstile" || capCfg.Secret != "sk" {
		t.Fatalf("captcha mismatch: %+v", capCfg)
	}
}
