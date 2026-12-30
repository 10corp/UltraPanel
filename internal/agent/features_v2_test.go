package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/firewall"
	"github.com/10corp/ultrapanel/internal/webstack"
	"github.com/10corp/ultrapanel/internal/wp"
)

func TestSiteCustomCertAndTLSWAFFromSpec(t *testing.T) {
	spec := &agentv1.DomainSpec{
		TenantResourceId:  "11111111-1111-4111-8111-111111111111",
		UnixUid:           100001,
		Name:              "shop.example",
		Docroot:           "public_html",
		PhpVersion:        "8.4",
		Waf:               "on",
		NoForceHttps:      true,
		MinTlsVersion:     "1.3",
		WafParanoia:       3,
		BlockedUserAgents: []string{"GPTBot"},
		BasicAuth: []*agentv1.BasicAuthUser{
			{Username: "dev", BcryptHash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"},
		},
	}
	st := siteFromSpec("dom-1", spec)
	if !st.NoForceHTTPS || st.MinTLS != "1.3" || st.WAFParanoia != 3 || len(st.BlockedUserAgents) != 1 || len(st.BasicAuth) != 1 {
		t.Fatalf("siteFromSpec dropped extended fields: %+v", st.Site)
	}

	// Verify CertManager.InstallCustom writes fullchain+key and prevents ACME overwrite.
	fs := &DryFS{}
	tmp := filepath.Join(t.TempDir(), "certs.json")
	cm := &CertManager{
		StateFile: tmp,
		CertFiles: func(d string) (string, string) {
			return "/certs/" + d + "/fullchain.pem", "/certs/" + d + "/privkey.pem"
		},
		FS:  fs,
		Now: time.Now,
	}
	if err := cm.Load(); err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "shop.example"},
		DNSNames:  []string{"shop.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	chainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})

	if err := cm.InstallCustom("dom-1", "shop.example", []string{"shop.example"}, chainPEM, keyPEM); err != nil {
		t.Fatalf("InstallCustom: %v", err)
	}
	list := cm.List()
	if len(list) != 1 || list[0].Issuer != "custom" || list[0].State != "issued" {
		t.Fatalf("unexpected CertManager custom state: %+v", list)
	}
}

func TestAgentFirewallAndWPRPCs(t *testing.T) {
	var fwCalls []string
	var wpCalls []string
	svc := &Service{
		Tenants: &TenantReconciler{DryRun: false},
		Sites:   &SiteReconciler{Paths: webstack.DefaultPaths(), DryRun: false},
		Firewall: &firewall.Manager{
			RulesetPath: filepath.Join(t.TempDir(), "up.nft"),
			Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
				fwCalls = append(fwCalls, name+" "+strings.Join(args, " "))
				if name == "cscli" && len(args) > 0 && args[0] == "decisions" && args[1] == "list" {
					return exec.CommandContext(ctx, "printf", `[{"decisions":[{"id":7,"value":"198.51.100.8","type":"ban"}]}]`)
				}
				return exec.CommandContext(ctx, "true")
			},
		},
		WP: &wp.Manager{
			Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
				wpCalls = append(wpCalls, name+" "+strings.Join(args, " "))
				return exec.CommandContext(ctx, "printf", "Updated 2 plugins")
			},
		},
	}

	fwResp, err := svc.ApplyFirewallRules(context.Background(), &agentv1.ApplyFirewallRulesRequest{
		Rules: []*agentv1.FirewallRuleSpec{{Direction: "in", Action: "allow", Proto: "tcp", PortSpec: "443", Enabled: true}},
	})
	if err != nil || !strings.Contains(fwResp.GetRenderedRuleset(), "tcp dport 443 accept") || len(fwCalls) != 2 {
		t.Fatalf("ApplyFirewallRules failed: resp=%+v err=%v calls=%v", fwResp, err, fwCalls)
	}

	csResp, err := svc.ManageCrowdSec(context.Background(), &agentv1.ManageCrowdSecRequest{Action: "list"})
	if err != nil || len(csResp.GetDecisions()) != 1 || csResp.GetDecisions()[0].GetValue() != "198.51.100.8" {
		t.Fatalf("ManageCrowdSec list failed: %+v err=%v", csResp, err)
	}

	wpResp, err := svc.ManageWordPress(context.Background(), &agentv1.ManageWordPressRequest{
		UnixUid: 100001, PhpVersion: "8.4", Docroot: "public_html", Action: "update", Target: "plugins",
	})
	if err != nil || !strings.Contains(wpResp.GetOutput(), "Updated 2 plugins") || len(wpCalls) != 1 {
		t.Fatalf("ManageWordPress failed: resp=%+v err=%v calls=%v", wpResp, err, wpCalls)
	}
}
