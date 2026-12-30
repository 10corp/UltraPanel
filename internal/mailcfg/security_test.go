package mailcfg

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderPostfixAndRspamdSecurity(t *testing.T) {
	inHdr := string(RenderPostfixInboundHeaders())
	if !strings.Contains(inHdr, `/^Settings-ID:/i IGNORE`) || !strings.Contains(inHdr, `/^X-Rspamd-/i IGNORE`) {
		t.Fatalf("unexpected inbound headers:\n%s", inHdr)
	}
	outHdr := string(RenderPostfixOutboundHeaders())
	if !strings.Contains(outHdr, `/^From:/i PREPEND Settings-ID: ultrapanel_outbound`) {
		t.Fatalf("unexpected outbound headers:\n%s", outHdr)
	}

	settings := string(RenderRspamdSettings([]DomainSpamRule{
		{Domain: "b.example.com", SubjectScore: 5.5, RejectScore: 12.0},
		{Domain: "a.example.com", SubjectScore: 4.5, RejectScore: 10.0},
		{Domain: "bad domain", SubjectScore: 5.0, RejectScore: 10.0},
	}, 7.0))
	for _, want := range []string{
		`ultrapanel_outbound_header`,
		`"Settings-ID" = "^ultrapanel_outbound$"`,
		`ultrapanel_outbound_auth`,
		`authenticated = yes;`,
		`"bayes", "fuzzy", "neural", "surbl", "rbl", "antivirus", "phishing", "dkim_signing", "arc", "ratelimit"`,
		`reject = 7.0;`,
		`rcpt = "@a.example.com";`,
		`rewrite_subject = 4.5;`,
	} {
		if !strings.Contains(settings, want) {
			t.Fatalf("settings.conf missing %q:\n%s", want, settings)
		}
	}
	if strings.Contains(settings, "bad domain") {
		t.Fatalf("invalid domain leaked into settings.conf:\n%s", settings)
	}

	av := string(RenderAntivirusConf())
	if !strings.Contains(av, `type = "clamav";`) || !strings.Contains(av, `action = "reject";`) ||
		!strings.Contains(av, `max_size = 20971520;`) || !strings.Contains(av, `scan_timeout = 10.0;`) {
		t.Fatalf("unexpected antivirus.conf:\n%s", av)
	}
	egHdr := string(RenderPostfixEgressHeaders())
	for _, want := range []string{`/^Settings-ID:/i IGNORE`, `/^X-Rspamd-/i IGNORE`, `/^X-Spamd-/i IGNORE`} {
		if !strings.Contains(egHdr, want) {
			t.Fatalf("egress headers missing %q:\n%s", want, egHdr)
		}
	}
	if rdr := string(RenderURLRedirectorConf()); !strings.Contains(rdr, `check_ssl = true;`) || !strings.Contains(rdr, `nested_limit = 3;`) {
		t.Fatalf("unexpected url_redirector.conf:\n%s", rdr)
	}
	mm, err := RenderMultimapConf("/etc/rspamd/local.d")
	if err != nil || !strings.Contains(string(mm), `ULTRAPANEL_BLOCKED_DOMAINS`) || !strings.Contains(string(mm), `ULTRAPANEL_BLOCKED_SENDERS`) {
		t.Fatalf("unexpected multimap.conf: err=%v\n%s", err, mm)
	}
	if _, err := RenderMultimapConf("/etc/rspamd\ninclude"); err == nil {
		t.Fatal("expected control char in mapsDir to be rejected")
	}
	if dm := string(RenderDMARCConf()); !strings.Contains(dm, `use_redis = true;`) || !strings.Contains(dm, `reject = "reject";`) {
		t.Fatalf("unexpected dmarc.conf:\n%s", dm)
	}
	if gl := string(RenderGreylistConf()); !strings.Contains(gl, `ipv4_mask = 24;`) || !strings.Contains(gl, `timeout = 5min;`) {
		t.Fatalf("unexpected greylist.conf:\n%s", gl)
	}
	arc := string(RenderARCConf("/etc/dkim", "/etc/rspamd/local.d/ultrapanel_selectors.map"))
	if !strings.Contains(arc, `sign_authenticated = true;`) || !strings.Contains(arc, `sign_local = true;`) {
		t.Fatalf("unexpected arc.conf:\n%s", arc)
	}
	bayes := string(RenderClassifierBayesConf())
	if !strings.Contains(bayes, `backend = "redis";`) || !strings.Contains(bayes, `per_user = true;`) {
		t.Fatalf("unexpected classifier-bayes.conf:\n%s", bayes)
	}
	if !strings.Contains(string(RenderNeuralConf()), `enabled = true;`) {
		t.Fatalf("unexpected neural.conf")
	}
}

func TestScanRspamdAbuseLogs(t *testing.T) {
	logs := strings.Join([]string{
		`2026-12-24 12:00:01 #123(normal) <abc>; task; rspamd_task_write_log: id: <1>, settings_id: ultrapanel_outbound_auth, user:<t100001@relay.invalid>, from:<wp@example.com>, (reject: [9.40/7.00] [BAYES_SPAM,URIBL_BLACK]), subject:"Win a prize"`,
		`2026-12-24 12:00:05 #123(normal) <def>; task; rspamd_task_write_log: id: <2>, settings_id: ultrapanel_outbound_auth, user:<spammer@example.com>, (soft reject: [0.00/7.00] [RATELIMIT(ultrapanel_100):101/100])`,
		`2026-12-24 12:00:07 #123(normal) <ghi>; task; rspamd_task_write_log: id: <3>, settings_id: ultrapanel_inbound_0, from:<ext@gmail.com>, (reject: [18.0/15.0])`,
	}, "\n")

	events := ScanRspamdAbuseLogs(strings.NewReader(logs), 7.0)
	if len(events) != 2 {
		t.Fatalf("expected 2 outbound abuse events (inbound ignored), got %d: %+v", len(events), events)
	}
	if events[0].Sender != "spammer@example.com" || !strings.Contains(events[0].Reason, "rate limit") {
		t.Fatalf("unexpected first event: %+v", events[0])
	}
	if events[1].Sender != "t100001@relay.invalid" || events[1].Score != 9.4 || events[1].Subject != "Win a prize" {
		t.Fatalf("unexpected second event: %+v", events[1])
	}
}

func TestDovecotIMAPSieveAndWebmailToggle(t *testing.T) {
	dc := string(RenderDovecotIMAPSieveConf())
	for _, want := range []string{"imap_sieve", "sieve_imapsieve", "report-spam.sieve", "report-ham.sieve"} {
		if !strings.Contains(dc, want) {
			t.Fatalf("dovecot config missing %q:\n%s", want, dc)
		}
	}
	ham := string(RenderReportHamSieve())
	for _, folder := range []string{`"Trash"`, `"Deleted"`, `"Deleted Items"`} {
		if !strings.Contains(ham, folder) {
			t.Fatalf("report-ham.sieve must exclude %s:\n%s", folder, ham)
		}
	}
	if _, err := RenderLearnPipeScript("learn_spam"); err != nil {
		t.Fatal(err)
	}
	if _, err := RenderLearnPipeScript("rm -rf"); err == nil {
		t.Fatal("expected error for invalid subcommand")
	}

	if u := WebmailRedirectURL("mail.example.com", "roundcube", "roundcube", "tok"); u != "https://mail.example.com:2096/?_task=login&ultrapanel_sso=tok" {
		t.Fatalf("unexpected roundcube url: %s", u)
	}
	if u := WebmailRedirectURL("mail.example.com", "snappymail", "roundcube", "tok"); u != "https://mail.example.com:2096/snappymail/?ultrapanel_sso=tok" {
		t.Fatalf("unexpected snappymail subpath url: %s", u)
	}
	if u := WebmailRedirectURL("mail.example.com", "snappymail", "snappymail", "tok"); u != "https://mail.example.com:2096/?ultrapanel_sso=tok" {
		t.Fatalf("unexpected snappymail root url: %s", u)
	}
	caddy := string(RenderWebmailCaddy("snappymail"))
	if !strings.Contains(caddy, "reverse_proxy 127.0.0.1:2098") || !strings.Contains(caddy, "/roundcube/*") {
		t.Fatalf("unexpected webmail caddy:\n%s", caddy)
	}

	if php, err := exec.LookPath("php"); err == nil {
		dir := t.TempDir()
		sso := filepath.Join(dir, "ultrapanel_snappymail_sso.php")
		if err := os.WriteFile(sso, SnappyMailSSOPlugin, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(php, "-l", sso).CombinedOutput(); err != nil {
			t.Fatalf("php -l failed: %v\n%s", err, string(out))
		}
	}
}
