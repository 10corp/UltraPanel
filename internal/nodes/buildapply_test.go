package nodes

import (
	"encoding/json"
	"testing"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/secretbox"
)

// The panel's zone payload must arrive as the agent's DNSZoneSpec, field by field.
func TestBuildApplyDNSZone(t *testing.T) {
	payload, _ := json.Marshal(paneldb.DNSZonePayload{Origin: "example.com.", Serial: 2026122105, Records: []dnszone.Record{
		{Name: "@", Type: "NS", TTL: 3600, Content: "ns1.host.net"},
		{Name: "@", Type: "MX", TTL: 300, Priority: 10, Content: "mail.example.com"},
	}, Deleted: true})
	req, err := BuildApply(paneldb.OutboxItem{ID: 9, Kind: paneldb.KindDNSZone, ResourceID: "z1", Generation: 3, Payload: payload}, nil)
	if err != nil {
		t.Fatal(err)
	}
	z := req.GetDnsZone()
	if req.GetKind() != agentv1.ResourceKind_RESOURCE_KIND_DNS_ZONE || !req.GetDeleted() || req.GetGeneration() != 3 ||
		z.GetOrigin() != "example.com." || z.GetSerial() != 2026122105 || len(z.GetRecords()) != 2 {
		t.Fatalf("request: %v", req)
	}
	mx := z.GetRecords()[1]
	if mx.GetName() != "@" || mx.GetType() != "MX" || mx.GetTtl() != 300 || mx.GetPriority() != 10 || mx.GetContent() != "mail.example.com" {
		t.Fatalf("record: %v", mx)
	}
}

// Mail payloads arrive as the agent's specs: the hash and byte quota intact, tombstones marked.
func TestBuildApplyMail(t *testing.T) {
	const hash = "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"
	for _, tc := range []struct {
		kind    paneldb.Kind
		payload any
		check   func(*agentv1.ApplyRequest) bool
	}{
		{paneldb.KindMailDomain, paneldb.MailDomainPayload{Domain: "example.com", DKIMSelector: "op1"}, func(r *agentv1.ApplyRequest) bool {
			return r.GetKind() == agentv1.ResourceKind_RESOURCE_KIND_MAIL_DOMAIN && r.GetMailDomain().GetDkimSelector() == "op1" && !r.GetDeleted()
		}},
		{paneldb.KindMailbox, paneldb.MailboxPayload{Address: "a@example.com", PasswordHash: hash, QuotaBytes: 5 << 30, Deleted: true}, func(r *agentv1.ApplyRequest) bool {
			return r.GetKind() == agentv1.ResourceKind_RESOURCE_KIND_MAILBOX && r.GetMailbox().GetPasswordHash() == hash &&
				r.GetMailbox().GetQuotaBytes() == 5<<30 && r.GetDeleted()
		}},
		{paneldb.KindMailAlias, paneldb.MailAliasPayload{Source: "*@example.com", Destinations: []string{"a@x.org", "b@y.org"}}, func(r *agentv1.ApplyRequest) bool {
			return r.GetKind() == agentv1.ResourceKind_RESOURCE_KIND_MAIL_ALIAS && r.GetMailAlias().GetSource() == "*@example.com" && len(r.GetMailAlias().GetDestinations()) == 2
		}},
	} {
		payload, _ := json.Marshal(tc.payload)
		req, err := BuildApply(paneldb.OutboxItem{ID: 1, Kind: tc.kind, ResourceID: "x", Generation: 1, Payload: payload}, nil)
		if err != nil || !tc.check(req) {
			t.Errorf("%s: %v %v", tc.kind, req, err)
		}
	}
}

// A tenant's new relay password travels sealed beside the payload and reaches the web
// node only in the spec; mail domains carry the relay login and hash.
func TestBuildApplyRelay(t *testing.T) {
	box, err := secretbox.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	const id = "0190cccc-0000-7000-8000-0000000000c1"
	payload, _ := json.Marshal(paneldb.TenantPayload{UnixUID: 100001, Username: "t100001", Limits: map[string]any{}, PHPVersions: []string{},
		MailRelayHost: "mail1.example.net", MailRelayUser: "t100001@relay.invalid"})
	sealed, _ := box.Seal([]byte("relay-secret"), paneldb.SecretAAD(paneldb.KindTenant, id, 4))
	it := paneldb.OutboxItem{Kind: paneldb.KindTenant, ResourceID: id, Generation: 4, Payload: payload, SecretEnc: sealed}
	req, err := BuildApply(it, box)
	if s := req.GetTenant(); err != nil || s.GetMailRelayHost() != "mail1.example.net" || s.GetMailRelayUser() != "t100001@relay.invalid" || s.GetMailRelayPassword() != "relay-secret" {
		t.Fatalf("%v %v", req, err)
	}
	it.SecretEnc = nil
	if req, err := BuildApply(it, box); err != nil || req.GetTenant().MailRelayPassword != nil {
		t.Fatalf("no secret: %v %v", req, err)
	}
	it.SecretEnc, it.Generation = sealed, 5 // sealed for another generation
	if _, err := BuildApply(it, box); err == nil {
		t.Fatal("a secret sealed for another row must not open")
	}
	payload, _ = json.Marshal(paneldb.MailDomainPayload{Domain: "example.com", DKIMSelector: "op1", RelayUser: "t100001@relay.invalid", RelayPasswordHash: "{ARGON2ID}x"})
	req, err = BuildApply(paneldb.OutboxItem{Kind: paneldb.KindMailDomain, ResourceID: id, Generation: 1, Payload: payload}, nil)
	if d := req.GetMailDomain(); err != nil || d.GetRelayUser() != "t100001@relay.invalid" || d.GetRelayPasswordHash() != "{ARGON2ID}x" {
		t.Fatalf("mail domain: %v %v", req, err)
	}
}

func TestBuildApplyExtraFeatures(t *testing.T) {
	box, err := secretbox.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	const tid = "0190cccc-0000-7000-8000-0000000000d2"
	tPayload, _ := json.Marshal(paneldb.TenantPayload{
		UnixUID:       100002,
		Username:      "t100002",
		Limits:        map[string]any{},
		PHPVersions:   []string{"7.4", "8.4"},
		SFTPEnabled:   true,
		SSHPublicKeys: []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialHere123456 u@h"},
		PHP: paneldb.PHPPayload{
			MaxChildren:      12,
			UploadMB:         64,
			MemoryLimitMB:    256,
			MaxExecutionTime: 180,
			MaxInputVars:     5000,
			DisplayErrors:    true,
			Timezone:         "UTC",
			AllowURLFopen:    false,
			EnableExec:       true,
		},
	})
	secBytes, _ := json.Marshal(map[string]string{"sftp_password": "SftpPass#99"})
	sealed, _ := box.Seal(secBytes, paneldb.SecretAAD(paneldb.KindTenant, tid, 2))
	req, err := BuildApply(paneldb.OutboxItem{
		ID: 7, Kind: paneldb.KindTenant, ResourceID: tid, Generation: 2, Payload: tPayload, SecretEnc: sealed,
	}, box)
	if err != nil {
		t.Fatalf("tenant build: %v", err)
	}
	ten := req.GetTenant()
	if !ten.GetSftpEnabled() || ten.GetSftpPassword() != "SftpPass#99" || len(ten.GetSshPublicKeys()) != 1 {
		t.Fatalf("unexpected sftp fields: %+v", ten)
	}
	if ten.GetPhp().GetMemoryLimitMb() != 256 || ten.GetPhp().GetMaxExecutionTime() != 180 ||
		ten.GetPhp().GetAllowUrlFopen() || !ten.GetPhp().GetEnableExec() || ten.GetPhp().GetTimezone() != "UTC" {
		t.Fatalf("unexpected php spec: %+v", ten.GetPhp())
	}

	cPayload, _ := json.Marshal(paneldb.CronJobPayload{
		UnixUID:    100002,
		OnCalendar: "*-*-* *:00/15:00",
		Argv:       []string{"php", "public_html/wp-cron.php"},
		Enabled:    true,
		PHPVersion: "8.4",
	})
	creq, err := BuildApply(paneldb.OutboxItem{
		ID: 8, Kind: paneldb.KindCronJob, ResourceID: "cron-1", Generation: 1, Payload: cPayload,
	}, box)
	if err != nil {
		t.Fatalf("cron build: %v", err)
	}
	if creq.GetKind() != agentv1.ResourceKind_RESOURCE_KIND_CRON_JOB ||
		creq.GetCronJob().GetPhpVersion() != "8.4" ||
		len(creq.GetCronJob().GetArgv()) != 2 {
		t.Fatalf("unexpected cron req: %+v", creq)
	}

	mPayload, _ := json.Marshal(paneldb.MailboxPayload{
		Address:      "sales@example.com",
		PasswordHash: "{ARGON2ID}h",
		QuotaBytes:   1 << 30,
		SieveScript:  `require ["fileinto"]; if header :contains "Subject" "Invoice" { fileinto "Invoices"; stop; }`,
	})
	mreq, err := BuildApply(paneldb.OutboxItem{
		ID: 9, Kind: paneldb.KindMailbox, ResourceID: "mb-1", Generation: 1, Payload: mPayload,
	}, nil)
	if err != nil || len(mreq.GetMailbox().GetSieveScript()) == 0 {
		t.Fatalf("mailbox sieve build failed: %v %+v", err, mreq)
	}
}
