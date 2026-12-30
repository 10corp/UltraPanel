package agent

import (
	"context"
	"strings"
	"testing"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/auth"
)

func TestMailSecurityQuarantineDovecotAndWebmailToggle(t *testing.T) {
	ctx := context.Background()
	specs, _ := OpenSpecStore(t.TempDir())
	fs := &DryFS{}
	run := &scriptRunner{fail: map[string]error{}}

	r := &MailReconciler{
		Dir: "/m", DKIMDir: "/k", RspamdDir: "/r", ValkeyConf: "/v/valkey.conf",
		RoundcubeDir: "/rc", SnappyMailDir: "/sm", StateDir: "/s",
		PostfixDir: "/etc/postfix", DovecotConfDir: "/etc/dovecot/conf.d",
		SieveGlobalDir: "/etc/dovecot/sieve", WebmailCaddyFile: "/etc/caddy/conf.d/webmail.caddy",
		Host: "mail1.example.net", Runner: run, FS: fs, Specs: specs,
	}
	if err := r.Init(ctx); err != nil {
		t.Fatalf("Init: %v", err)
	}

	read := func(p string) string {
		b, _ := fs.ReadFile(p)
		return string(b)
	}

	// Verify dual-direction headers, Dovecot imapsieve, SnappyMail SSO, and Rspamd settings.conf.
	if !strings.Contains(read("/etc/postfix/ultrapanel_outbound_headers.pcre"), "Settings-ID: ultrapanel_outbound") {
		t.Fatal("missing outbound Settings-ID header check")
	}
	if !strings.Contains(read("/etc/dovecot/conf.d/99-ultrapanel-imapsieve.conf"), "imap_sieve") {
		t.Fatal("missing Dovecot imapsieve config")
	}
	if !strings.Contains(read("/etc/dovecot/sieve/report-ham.sieve"), `"Trash"`) {
		t.Fatal("missing Trash exclusion in report-ham.sieve")
	}
	if !strings.Contains(read("/sm/ultrapanel_sso_config.php"), "master_user") {
		t.Fatal("missing SnappyMail SSO config")
	}
	if !strings.Contains(read("/r/settings.conf"), "ultrapanel_outbound_header") ||
		!strings.Contains(read("/r/antivirus.conf"), "clamav") ||
		!strings.Contains(read("/r/arc.conf"), "sign_authenticated = true") {
		t.Fatal("missing Rspamd security config files")
	}

	pwHash, err := auth.HashMailPassword("StrongMailPass123!")
	if err != nil {
		t.Fatal(err)
	}
	const domID = "0190dddd-0000-7000-8000-000000000001"
	const boxID = "0190dddd-0000-7000-8000-000000000002"
	if _, err := r.ApplyDomain(ctx, domID, &agentv1.MailDomainSpec{
		Domain: "example.com", DkimSelector: "op1", MaxHourlyEmail: 50,
		SpamSubjectScore: 5.0, SpamRejectScore: 12.0,
	}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ApplyMailbox(ctx, boxID, &agentv1.MailboxSpec{
		Address: "alice@example.com", PasswordHash: pwHash, QuotaBytes: 256 << 20,
	}, false); err != nil {
		t.Fatal(err)
	}

	// Outbound log scan quarantines compromised mailbox and marks passwd nologin=y.
	logs := `2026-12-24 12:00:01 #12(normal) <abc>; task; rspamd_task_write_log: settings_id: ultrapanel_outbound_auth, user:<alice@example.com>, (reject: [11.20/7.00] [BAYES_SPAM,URIBL_BLACK]), subject:"Buy cheap"`
	added, err := r.ScanAndQuarantineOutboundAbuse(ctx, strings.NewReader(logs), 7.0)
	if err != nil || len(added) != 1 || added[0].Sender != "alice@example.com" {
		t.Fatalf("ScanAndQuarantineOutboundAbuse: added=%+v err=%v", added, err)
	}
	if !strings.Contains(read("/m/passwd"), "alice@example.com:"+pwHash+"::::::userdb_quota_rule=*:storage=256M nologin=y reason=Account_suspended") {
		t.Fatalf("quarantined sender should have nologin=y in passwd:\n%s", read("/m/passwd"))
	}

	svc := &Service{Roles: []string{"mail"}, Mail: r}
	relResp, err := svc.ManageMailSecurity(ctx, &agentv1.ManageMailSecurityRequest{
		Action: "release", Sender: "alice@example.com",
	})
	if err != nil || len(relResp.GetQuarantined()) != 0 {
		t.Fatalf("release failed: resp=%+v err=%v", relResp, err)
	}
	if strings.Contains(read("/m/passwd"), "nologin=y") {
		t.Fatalf("released sender should clear nologin=y:\n%s", read("/m/passwd"))
	}

	// Webmail toggle updates Caddy upstream routing cleanly.
	togResp, err := svc.ManageMailSecurity(ctx, &agentv1.ManageMailSecurityRequest{
		Action: "set_webmail", WebmailClient: "snappymail",
	})
	if err != nil || togResp.GetActiveWebmailClient() != "snappymail" {
		t.Fatalf("set_webmail failed: resp=%+v err=%v", togResp, err)
	}
	if !strings.Contains(read("/etc/caddy/conf.d/webmail.caddy"), "reverse_proxy 127.0.0.1:2098") {
		t.Fatalf("webmail caddy did not switch to 2098:\n%s", read("/etc/caddy/conf.d/webmail.caddy"))
	}
}
