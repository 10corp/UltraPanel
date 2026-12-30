package web

import (
	"bytes"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/apigen"
	"github.com/10corp/ultrapanel/internal/appinstall"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/firewall"
	"github.com/10corp/ultrapanel/internal/hooks"
	"github.com/10corp/ultrapanel/internal/mailcfg"
	"github.com/10corp/ultrapanel/internal/notify"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/webstack"
)

func TestAllTemplatesCSPSafeAndRenderFeaturePages(t *testing.T) {
	pages, err := loadTemplates()
	if err != nil {
		t.Fatalf("loadTemplates: %v", err)
	}
	entries, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	reScriptTag := regexp.MustCompile(`(?is)<script\b([^>]*)>`)
	reSrcAttr := regexp.MustCompile(`(?i)\bsrc\s*=`)
	for _, e := range entries {
		raw, err := templateFS.ReadFile(e)
		if err != nil {
			t.Fatal(err)
		}
		txt := string(raw)
		if strings.Contains(strings.ToLower(txt), " style=") {
			t.Errorf("%s contains inline style attribute forbidden under CSP", e)
		}
		for _, m := range reScriptTag.FindAllStringSubmatch(txt, -1) {
			if !reSrcAttr.MatchString(m[1]) {
				t.Errorf("%s contains inline <script> tag forbidden under CSP", e)
			}
		}
	}

	if !slices.Equal(phpChoices, webstack.SupportedPHPVersions) || phpChoices[0] != "7.4" || phpChoices[len(phpChoices)-1] != "8.6" {
		t.Fatalf("phpChoices = %v", phpChoices)
	}

	cust := &viewer{
		Principal: paneldb.Principal{ID: "p-1", Username: "alice", Kind: "user", TOTPEnabled: true},
		CSRF:      "csrf-tok",
		Base:      "/my",
		Account: &paneldb.CustomerAccount{
			ID: "a-1", Username: "alice", Status: "active", Node: "web1", UID: 100001,
			Features:    []string{"domains", "filemanager", "databases", "mail", "sftp", "cron", "php"},
			PHPVersions: []string{"7.4", "8.4", "8.6"},
		},
	}

	cases := []struct {
		name  string
		p     page
		wants []string
	}{
		{
			name:  "login_totp",
			p:     page{Title: "2FA", Data: totpLoginData{Token: "tok123", Username: "alice"}},
			wants: []string{`/login/totp`, `name="token"`, `123456 or XXXX-XXXX`},
		},
		{
			name: "databases",
			p: page{
				Title: "Databases", Active: "my/databases", Viewer: cust,
				Data: databasesData{
					Databases: []paneldb.DatabaseRow{{ID: "d-1", Name: "t100001_wp", Desired: 1, Observed: 1}},
					Form:      map[string]string{},
				},
			},
			wants: []string{`/my/databases/d-1/studio`, `/my/databases/d-1/phpmyadmin`, `/my/databases/d-1/phpmyadmin/stop`, `phpMyAdmin SSO`},
		},
		{
			name: "dbstudio",
			p: page{
				Title: "SQL Studio", Active: "my/databases", Viewer: cust,
				Data: dbStudioData{
					DB:      paneldb.DatabaseTarget{ID: "d-1", Name: "t100001_wp", Status: "active"},
					BaseURL: "/my/databases/d-1/studio", BackURL: "/my/databases",
					Tables: []*agentv1.DatabaseTable{{Name: "wp_options", Engine: "InnoDB", Rows: 42, SizeBytes: 16384}},
					SQL:    "SHOW TABLES;",
					Result: toStudioResultView(&agentv1.RunDatabaseQueryResponse{
						Columns: []string{"col1", "col2"},
						Rows:    []*agentv1.QueryRow{{Values: []string{"val1", ""}, IsNull: []bool{false, true}}},
					}, 12*time.Millisecond),
				},
			},
			wants: []string{`wp_options`, `NULL`, `/my/databases/d-1/studio/import`, `/my/databases/d-1/studio/export`},
		},
		{
			name: "sftp",
			p: page{
				Title: "SFTP", Active: "my/sftp", Viewer: cust,
				Data: sftpData{
					S:   paneldb.SFTPInfo{Username: "alice", Hostname: "web1", UID: 100001, Enabled: true, Keys: []paneldb.SFTPKey{{ID: "k-1", Label: "laptop", Fingerprint: "SHA256:abc", CreatedAt: time.Now()}}},
					URL: "/my/sftp", BackURL: "/my",
				},
			},
			wants: []string{`t100001`, `SHA256:abc`, `/my/sftp/toggle`, `/my/sftp/password`},
		},
		{
			name: "cron",
			p: page{
				Title: "Cron", Active: "my/cron", Viewer: cust,
				Data: cronData{
					A:   *cust.Account,
					URL: "/my/cron", BackURL: "/my", PHP: cust.Account.PHPVersions,
					Jobs: []paneldb.CronJob{{ID: "c-1", Description: "WP Cron", CronExpr: "*/15 * * * *", Schedule: "*-*-* *:00/15:00", Command: "php public_html/wp-cron.php", PHPVersion: "8.4", Enabled: true}},
					Form: map[string]string{"cron_expr": "*/15 * * * *"},
				},
			},
			wants: []string{`wp-cron.php`, `PHP 8.4`, `/my/cron/c-1/toggle`},
		},
		{
			name: "malware",
			p: page{
				Title: "Malware", Active: "my/malware", Viewer: cust,
				Data: malwareData{
					URL: "/my/malware", BackURL: "/my", FilesURL: "/my/files",
					M: paneldb.MalwareDashboard{
						Schedule: "daily",
						Scans:    []paneldb.MalwareScan{{ID: "s-1", Engine: "clamav", Status: "succeeded", ScannedFiles: 100, InfectedCount: 1, Summary: "1 found", StartedAt: time.Now()}},
						Findings: []paneldb.MalwareFinding{{ID: "f-1", Path: "public_html/bad.php", Signature: "PHP.Shell", Action: "detected", UpdatedAt: time.Now()}},
					},
				},
			},
			wants: []string{`PHP.Shell`, `/my/malware/findings/f-1`, `/my/malware/scan`, `value="daily" selected`},
		},
		{
			name: "sieve",
			p: page{
				Title: "Filters", Active: "my/mail", Viewer: cust,
				Data: sieveData{
					Domain:  paneldb.MailDomain{ID: "md-1", Name: "example.com"},
					Mailbox: paneldb.MailboxInfo{ID: "mb-1", Address: "hi@example.com"},
					URL:     "/my/mail/md-1/mailboxes/mb-1/sieve", BackURL: "/my/mail/md-1",
					Rules: []paneldb.SieveRuleRow{{ID: "r-1", Name: "Billing", Priority: 10, Enabled: true, MatchField: "subject", MatchOp: "contains", MatchValue: "Invoice", Action: "fileinto", ActionValue: "Invoices"}},
					Form:  map[string]string{"priority": "100", "match_field": "subject", "match_op": "contains", "action": "fileinto"},
				},
			},
			wants: []string{`hi@example.com`, `Billing`, `fileinto`, `Invoices`},
		},
		{
			name: "security",
			p: page{
				Title: "Security", Active: "my/security", Viewer: cust,
				Data: securityData{
					Recent: true, HasPassword: true, TOTPEnabled: false,
					TOTPSetupSecret: "JBSWY3DPEHPK3PXP", TOTPSetupURI: "otpauth://totp/UltraPanel:alice?secret=JBSWY3DPEHPK3PXP", TOTPSetupToken: "setuptok",
					TokenScopes: []string{"domains"}, TokenModes: paneldb.TokenModes, Lifetimes: tokenLifetimes,
				},
			},
			wants: []string{`JBSWY3DPEHPK3PXP`, `/my/security/totp/confirm`},
		},
		{
			name: "backups",
			p: page{
				Title: "Backups", Active: "my/backups", Viewer: cust,
				Data: backupsData{Form: map[string]string{}},
			},
			wants: []string{`One-click backup`, `/my/backups/download`, `/my/backups/one-click`},
		},
		{
			name: "my",
			p: page{
				Title: "Overview", Active: "my",
				Viewer: &viewer{
					Principal: paneldb.Principal{ID: "p-1", Username: "alice", Kind: "user"},
					CSRF:      "csrf-tok", Base: "/my",
					Account: &paneldb.CustomerAccount{ID: "a-1", Username: "alice", Status: "active", Node: "web1", UID: 100001, Features: []string{"backups"}},
				},
				Data: overviewData{A: &paneldb.CustomerAccount{ID: "a-1", Username: "alice", Status: "active", Node: "web1", UID: 100001, Features: []string{"backups"}}},
			},
			wants: []string{`One-click backup`, `/my/backups/download`, `/my/backups/one-click`},
		},
		{
			name: "account",
			p: page{
				Title: "Account alice", Active: "accounts",
				Viewer: &viewer{Principal: paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"}, CSRF: "csrf-tok", Base: ""},
				Data:   accountData{A: paneldb.CustomerAccount{ID: "a-1", Username: "alice", Status: "active", Node: "web1", UID: 100001}},
			},
			wants: []string{`One-click backup`, `/accounts/a-1/backup`, `/accounts/a-1/backup/download`, `/accounts/a-1/terminal`},
		},
		{
			name: "site_ssl",
			p: page{
				Title: "SSL & WAF · example.com", Active: "my/sites", Viewer: cust,
				Data: siteSSLData{
					URL: "/my/sites/s-1/ssl", Back: "/my/sites",
					Site: paneldb.SiteSecurityDetail{
						SiteID: "s-1", Domain: "example.com", ForceHTTPS: true, MinTLSVersion: "1.3",
						WAFMode: "on", WAFParanoia: 2, WAFExceptions: []int32{942100},
						BlockedUserAgents: []string{"GPTBot"}, BasicAuthUsers: []string{"admin"},
						CustomCert: &paneldb.CustomCertRecord{
							IsEV: true, EVOrg: "Acme Inc.", EVSerial: "US-1234", Issuer: "DigiCert EV",
							Serial: "AA11", NotAfter: time.Now().Add(60 * 24 * time.Hour),
						},
						PendingCSRs: []paneldb.PendingCSRRecord{{
							ID: "csr-1", KeyAlgorithm: "ECDSA-P256", PublicKeySHA256: "abcdef0123456789abcdef",
							CSRPEM: "-----BEGIN CERTIFICATE REQUEST-----", CreatedAt: time.Now(),
						}},
					},
					Form: map[string]string{"cn": "example.com", "waf_except": "942100", "blocked_ua": "GPTBot"},
				},
			},
			wants: []string{`EV SSL`, `Acme Inc.`, `GPTBot`, `/my/sites/s-1/ssl/csr`, `/my/sites/s-1/ssl/custom`, `/my/sites/s-1/tls`, `/my/sites/s-1/waf`},
		},
		{
			name: "wordpress",
			p: page{
				Title: "WordPress Manager", Active: "my/wordpress", Viewer: cust,
				Data: wpData{
					Sites:      []paneldb.Site{{ID: "s-1", Name: "example.com", PHPVersion: "8.4"}},
					CVEEnabled: true,
					CVEFeed:    paneldb.WPVulnSyncState{Status: "ok", AdvisoryCount: 1500},
					CVEDashboards: []paneldb.WPVulnDashboardData{{
						AccountID: "acct-1", Username: "alice", Schedule: "daily",
						Findings: []paneldb.WPVulnFinding{{
							ID: "vf-1", AccountID: "acct-1", DomainName: "example.com", Docroot: "public_html",
							SoftwareKind: "plugin", Slug: "contact-form-7", SoftwareName: "Contact Form 7",
							InstalledVersion: "5.8.1", FixedIn: "5.8.4", CVEID: "CVE-2026-1001",
							Severity: "critical", CVSSScore: 9.8, Title: "Arbitrary File Upload", Status: "open",
						}},
					}},
					Output:       "WordPress 6.8 updated.",
					AutoLoginURL: "https://example.com/wp-login.php?up_wp_sso=tok",
					Form:         map[string]string{"admin_user": "wpadmin", "title": "Blog"},
				},
			},
			wants: []string{
				`/my/wordpress/install`, `/my/wordpress/autologin`, `WordPress 6.8 updated.`, `Open WP-Admin now`, `name="auto_db"`,
				`WordPress Vulnerability Scanner (CVE)`, `CVE-2026-1001`, `/my/wordpress/cve/scan`, `/my/wordpress/cve/schedule`,
				`/my/wordpress/cve/findings/vf-1`, `5.8.4`,
			},
		},
		{
			name: "terminal",
			p: page{
				Title: "Web Terminal · alice", Active: "my/terminal", Viewer: cust,
				Data: terminalData{
					A: *cust.Account, PHPVersion: "8.4", WSURL: "/my/terminal/ws?php=8.4", BackURL: "/my",
				},
			},
			wants: []string{`data-ws-url="/my/terminal/ws?php=8.4"`, `up-php-fpm-8.4-100001`, `/static/terminal.js`},
		},
		{
			name: "mail",
			p: page{
				Title: "Mail", Active: "mail",
				Viewer: &viewer{Principal: paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"}, CSRF: "csrf-tok"},
				Data: mailData{
					Domains:          []paneldb.MailDomain{{ID: "md-1", Name: "example.com", Username: "alice", Desired: 1, Observed: 1}},
					SecuritySettings: paneldb.MailSecuritySettings{DefaultWebmailClient: "snappymail", OutboundQuarantineScore: 7.0, OutboundRatelimitQuarantine: true},
					Quarantines:      []paneldb.MailQuarantineEntry{{ID: "q-1", Sender: "spammer@example.com", Reason: "Rate limit exceeded", Score: 9.5, Status: "quarantined"}},
				},
			},
			wants: []string{`/mail/security`, `/mail/scan-abuse`, `/mail/quarantine/q-1/release`, `spammer@example.com`, `Settings-ID: ultrapanel_outbound`, `imap_sieve`},
		},
		{
			name: "maildomain",
			p: page{
				Title: "Mail · example.com", Active: "my/mail", Viewer: cust,
				Data: mailDomainData{
					Domain:           paneldb.MailDomain{ID: "md-1", Name: "example.com", Node: "mail1.example.net", Desired: 1, Observed: 1},
					WebmailEffective: "snappymail", WebmailDefault: "roundcube",
					Form: map[string]string{"mig_port": "993"},
				},
			},
			wants: []string{`/my/mail/md-1/webmail-client`, `snappymail`, `Dovecot IMAP Spam/Ham auto-learning`},
		},
		{
			name: "dnszone",
			p: page{
				Title: "DNS · example.com", Active: "my/dns", Viewer: cust,
				Data: zoneData{
					Zone:       paneldb.DNSZone{ID: "z-1", Name: "example.com", Serial: 2026122401, Desired: 1, Observed: 1},
					Types:      dnszone.Types,
					RawBIND:    "$ORIGIN example.com.\n@ IN NS ns1.host.net.\n",
					Records:    []paneldb.DNSRecord{{ID: "r-1", Record: dnszone.Record{Name: "home", Type: "A", TTL: 60, Content: "198.51.100.7", Comment: "DDNS"}}},
					DDNSTokens: []paneldb.DDNSToken{{ID: "d-1", Hostname: "home", RecordType: "A", TokenPrefix: "upddns_abc", LastIP: "198.51.100.7"}},
					Form:       map[string]string{"type": "TLSA", "ttl": "3600"},
				},
			},
			wants: []string{`/my/dns/z-1/export`, `/my/dns/z-1/export.csv`, `/my/dns/z-1/export.json`, `/my/dns/z-1/import`, `/my/dns/z-1/reset`, `/my/dns/z-1/tlsa`, `/my/dns/z-1/ddns`, `PowerDNS (PostgreSQL gpgsql + REST API)`, `name="mode"`, `Merge new records`},
		},
		{
			name: "webconfigs",
			p: page{
				Title: "Safe Web Configs · alice", Active: "my/web", Viewer: cust,
				Data: webConfigData{
					Account: *cust.Account, BaseURL: "/my/web/configs", BackURL: "/my/web",
					LockedWebServer: "nginx", SelectedFile: "site.conf", Content: "server { listen 8081; }\n",
					Files: []*agentv1.WebConfigFileSpec{{Name: "site.conf", SizeBytes: 24, Sha256: "abc123"}},
					Revisions: []*agentv1.WebConfigRevisionSpec{{
						Id: "rev-1", Timestamp: "2026-12-24T00:00:00Z", Actor: "alice",
						TargetFile: "site.conf", Action: "save", Result: "ok", BackupPath: "/var/backups/webconfig/t100001/site.conf.bak",
					}},
				},
			},
			wants: []string{`/my/web/configs/save`, `/my/web/configs/delete`, `/my/web/configs/rollback`, `/var/backups/webconfig/t100001/`, `site.conf`},
		},
		{
			name: "firewall",
			p: page{
				Title: "Firewall & CrowdSec", Active: "firewall",
				Viewer: &viewer{Principal: paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"}, CSRF: "csrf-tok"},
				Data: firewallPageData{
					Rules:     []firewall.Rule{{ID: "r-1", Comment: "Allow SSH", Direction: "in", Action: "allow", Proto: "tcp", PortSpec: "22", Enabled: true}},
					Rendered:  "table inet ultrapanel {}",
					NodeID:    "n-1",
					Nodes:     []paneldb.Node{{ID: "n-1", Hostname: "web1.example.com", Status: "ready"}},
					Decisions: []*agentv1.CrowdSecDecisionSpec{{Id: 99, Scope: "Ip", Value: "198.51.100.7", Origin: "crowdsec", Scenario: "ssh-bf", Duration: "4h"}},
					Form:      map[string]string{"direction": "in"},
				},
			},
			wants: []string{`Allow SSH`, `table inet ultrapanel`, `198.51.100.7`, `/firewall/crowdsec`},
		},
		{
			name: "integrations",
			p: page{
				Title: "Hooks & Alert Notifications", Active: "integrations",
				Viewer: &viewer{Principal: paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"}, CSRF: "csrf-tok"},
				Data: integrationsData{
					Hooks:        []hooks.Hook{{ID: "h-1", Name: "CRM Sync", Event: "user.create", Phase: "post", TargetType: "webhook", Target: "https://crm.example.com/hook"}},
					Channels:     []notify.Channel{{ID: "c-1", Name: "Ops Slack", Kind: "slack", Events: []string{"ssl.expiry"}}},
					Events:       hooks.CanonicalEvents,
					AlertTypes:   notify.CanonicalAlertTypes,
					ChannelKinds: []string{notify.KindWebhook, notify.KindSlack},
					HookForm:     map[string]string{}, NotifyForm: map[string]string{},
				},
			},
			wants: []string{`CRM Sync`, `Ops Slack`, `/integrations/hooks`, `/integrations/notifications`},
		},
		{
			name: "branding",
			p: page{
				Title: "Branding, Captcha & System", Active: "branding",
				Viewer: &viewer{Principal: paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"}, CSRF: "csrf-tok"},
				Brand:  paneldb.BrandingSettings{BrandName: "MyHost Cloud", DefaultLocale: "en"},
				Data: brandingPageData{
					Brand:    paneldb.BrandingSettings{BrandName: "MyHost Cloud", DefaultLocale: "en"},
					Captcha:  paneldb.CaptchaSettings{Provider: "turnstile", SiteKey: "0x4AAA"},
					Services: []serviceStateView{{Unit: "ultrapanel-api", State: "active"}},
				},
			},
			wants: []string{`MyHost Cloud`, `0x4AAA`, `ultrapanel-api`, `/branding/brand`, `/branding/captcha`},
		},
		{
			name: "maildomain",
			p: page{
				Title: "Mail · example.com", Active: "my/mail", Viewer: cust,
				Data: mailDomainData{
					Domain:    paneldb.MailDomain{ID: "md-1", Name: "example.com", Node: "mail1", Username: "alice"},
					Mailboxes: []paneldb.Mailbox{{ID: "mb-1", Address: "hi@example.com"}},
					Report:    &mailcfg.DeliverabilityReport{Domain: "example.com", MXOK: true, MXHosts: []string{"mail1.example.com"}, SPFOK: true, SPF: "v=spf1 mx -all"},
					Form:      map[string]string{"mig_port": "993"},
				},
			},
			wants: []string{`Autoresponder`, `/mailboxes/mb-1/autoresponder`, `/deliverability`, `v=spf1 mx -all`},
		},
		{
			name: "databases",
			p: page{
				Title: "Databases", Active: "my/databases", Viewer: cust,
				Data: databasesData{
					Databases:      []paneldb.DatabaseRow{{ID: "d-1", Name: "t100001_shop", Users: []string{"t100001_app"}}},
					Users:          []paneldb.DatabaseUserRow{{ID: "u-1", Name: "t100001_app", Host: "localhost", Databases: []string{"t100001_shop"}}},
					Processes:      []*agentv1.DatabaseProcessSpec{{Id: 42, User: "t100001_app", Db: "t100001_shop", Command: "Query", TimeSec: 3, Info: "SELECT 1"}},
					ProcessAccount: "a-1",
					Form:           map[string]string{},
				},
			},
			wants: []string{`/my/databases/users/u-1/remote-hosts`, `/my/databases/processes`, `SELECT 1`, `Remote host`},
		},
		{
			name: "login",
			p: page{
				Title: "Sign in",
				Brand: paneldb.BrandingSettings{BrandName: "AcmePanel", DefaultLocale: "en"},
				Data:  loginData{CaptchaProvider: "turnstile", CaptchaSiteKey: "site-key-123"},
			},
			wants: []string{`AcmePanel`, `name="captcha_token"`, `site-key-123`},
		},
		{
			name: "apps",
			p: page{
				Title: "Applications & Runtimes", Active: "my/apps", Viewer: cust,
				Data: appsPageData{
					Catalog: appinstall.Catalog(),
					Sites:   []paneldb.Site{{ID: "s-1", Name: "example.com", PHPVersion: "8.4"}},
					Deployments: []paneldb.AppDeployment{{
						ID: "ap-1", Kind: "nodejs", Name: "api-svc", RuntimeVersion: "22", Docroot: "sites/api", Port: 3000, Status: "active",
					}},
					Runtimes: appinstall.SupportedRuntimes,
				},
			},
			wants: []string{
				`/my/apps/cms`, `/my/apps/runtime`, `/my/apps/scan`, `/my/apps/ap-1/restart`, `/my/apps/ap-1/stop`,
				`Drupal`, `api-svc`, `127.0.0.1:3000`,
				`data-app-search`, `data-app-cat`, `name="subdir"`, `name="auto_db"`, `name="install_deps"`,
			},
		},
		{
			name: "git",
			p: page{
				Title: "Git Deployments", Active: "my/git", Viewer: cust,
				Data: gitPageData{
					Sites: []paneldb.Site{{ID: "s-1", Name: "example.com", Docroot: "public_html"}},
					Repos: []paneldb.GitRepository{{
						ID: "g-1", Name: "landing", RepoURL: "https://github.com/org/repo.git", Branch: "main", DeployDir: "public_html", DeployMode: "auto", LastCommit: "abc1234",
					}},
				},
			},
			wants: []string{`landing`, `abc1234`, `/my/git/g-1/deploy`},
		},
		{
			name: "sitelogs",
			p: page{
				Title: "Logs · example.com", Active: "my/sites", Viewer: cust,
				Data: siteLogsData{
					Site: paneldb.SiteSecurityDetail{SiteID: "s-1", Domain: "example.com"},
					Kind: "access", URL: "/my/sites/s-1/logs", BackURL: "/my/sites",
					Entries: []*agentv1.SiteLogEntrySpec{{ClientIp: "203.0.113.5", Method: "GET", Uri: "/wp-login.php", Status: 200, Size: 1024, DurationS: 0.015}},
				},
			},
			wants: []string{`203.0.113.5`, `/wp-login.php`, `0.015`},
		},
		{
			name: "mailqueue",
			p: page{
				Title: "Postfix Mail Queue", Active: "mailqueue",
				Viewer: &viewer{Principal: paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"}, CSRF: "csrf-tok"},
				Data: adminQueueData{
					IsAdminQueue: true, NodeID: "n-1",
					Nodes: []paneldb.Node{{ID: "n-1", Hostname: "mail1.example.com", Status: "ready"}},
					Queue: []*agentv1.MailQueueItemSpec{{QueueId: "ABCD1234EF", QueueName: "deferred", Sender: "a@example.com", Recipients: []string{"b@gmail.com"}, Reason: "timeout"}},
				},
			},
			wants: []string{`ABCD1234EF`, `timeout`, `/mail/queue/action`},
		},
		{
			name: "dnscluster",
			p: page{
				Title: "DNS Cluster & Zone Templates", Active: "dnscluster",
				Viewer: &viewer{Principal: paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"}, CSRF: "csrf-tok"},
				Data: dnsClusterData{
					Peers:     []dnszone.ClusterPeer{{ID: "p-1", Name: "ns2", IPv4: "198.51.100.20", Port: 53, TSIGName: "axfr-ns2", TSIGAlgo: "hmac-sha256", Enabled: true}},
					Templates: []paneldb.DNSZoneTemplate{{ID: "t-1", Name: "Standard Web & Mail"}},
					Conf:      "acl \"ultrapanel-secondaries\" { 198.51.100.20; };",
				},
			},
			wants: []string{`198.51.100.20:53`, `Standard Web &amp; Mail`, `/dns/cluster/sync`},
		},
		{
			name: "apidocs",
			p: page{
				Title: "REST API & OpenAPI", Active: "my/api-docs", Viewer: cust,
				Data: apiDocsData{
					PublicURL: "https://panel.test",
					Endpoints: apigen.Catalog()[:2],
					Groups:    map[string][]apigen.EndpointDoc{"Auth": apigen.Catalog()[:2]},
					TagOrder:  []string{"Auth"},
				},
			},
			wants: []string{`/api/v1/openapi.json`, `/api/v1/openapi.yaml`, `/api/v1/me`},
		},
		{
			name: "dnszone",
			p: page{
				Title: "DNS · example.com", Active: "my/dns", Viewer: cust,
				Data: zoneData{
					Zone:      paneldb.DNSZone{ID: "z-1", Name: "example.com"},
					Types:     dnszone.Types,
					Templates: []paneldb.DNSZoneTemplate{{ID: "t-1", Name: "Standard Web & Mail"}},
					Form:      map[string]string{"type": "A", "ttl": "3600"},
				},
			},
			wants: []string{`/my/dns/z-1/apply-template`, `Standard Web &amp; Mail`},
		},
		{
			name: "web",
			p: page{
				Title: "Web server", Active: "my/web", Viewer: cust,
				Data: webData{
					LockedWebServer: "apache",
					URL:             "/my/web",
					W:               paneldb.WebSettings{WebServer: "apache", Desired: 1, Observed: 1},
					SitePHPView:     []sitePHPViewItem{{ID: "s-1", Name: "example.com", Docroot: "public_html", PHPVersion: "8.4", DirectivesText: "upload_max_filesize = 128M\n"}},
					PHPCatalog:      webstack.SafeDirectiveCatalog(),
					Form:            map[string]string{"php_directives": "short_open_tag = On", "php_cli_directives": "max_execution_time = 0", "php_site_id": "s-1", "php_site_directives": "upload_max_filesize = 128M"},
					MinTTL:          10, MaxTTL: 604800, MinValkey: 32,
				},
			},
			wants: []string{
				`Host locked · rootless container`, `Apache (mpm_event)`, `up-web`,
				`Multi-Scope PHP Configuration`, `/my/web/php`, `/my/web/php/site`, `/my/web/php/cli`,
				`1. Global Scope (Web + CLI)`, `2. Website-Specific Scope`, `3. CLI Scope`,
			},
		},
		{
			name: "server_profile",
			p: page{
				Title: "Server Profile", Active: "server/profile",
				Viewer: &viewer{Principal: paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"}, CSRF: "csrf-tok"},
				Data: serverProfilePageData{
					ProfileLabel: "Full Stack", Recent: true,
					PlatformPHPGlobal: "date.timezone = UTC\n", PlatformPHPCLI: "opcache.enable_cli = On\n",
				},
			},
			wants: []string{`/server/php`, `platform_global_directives`, `platform_cli_directives`},
		},
		{
			name: "sites",
			p: page{
				Title: "Sites", Active: "my/sites", Viewer: cust,
				Data: sitesData{
					LockedWebServer: "nginx",
					Sites:           []paneldb.Site{{ID: "s-1", Name: "example.com", Docroot: "public_html", PHPVersion: "8.4", WebServer: "nginx"}},
					PHP:             []string{"8.4"},
					Form:            map[string]string{"php": "8.4"},
				},
			},
			wants: []string{`example.com`, `Nginx`},
		},
		{
			name: "files",
			p: page{
				Title: "Files", Active: "my/files", Viewer: cust,
				Data: filesData{
					A:         *cust.Account,
					TargetUID: 100001,
					BaseURL:   "/my/files",
					Dir:       "public_html",
					ParentDir: ".",
					HasParent: true,
					Writable:  true,
					ChmodPath: "public_html/index.php",
					Clip: &fileClipboard{
						Op:        "copy",
						AccountID: "a-1",
						TargetUID: 100001,
						Paths:     []string{"public_html/index.php"},
					},
					Entries: []fileEntryView{
						{Name: "index.php", Path: "public_html/index.php", Size: 64, Mode: 0o644},
						{Name: "backup.sql.gz", Path: "public_html/backup.sql.gz", IsArchive: true, Size: 512, Mode: 0o644},
					},
				},
			},
			wants: []string{
				`/my/files/paste`,
				`/my/files/clipboard`,
				`data-dropzone`,
				`data-chmod-editor`,
				`data-chmod-bit="400"`,
				`Copy selected`,
				`Cut selected`,
				`Extract`,
			},
		},
		{
			name: "fileview",
			p: page{
				Title: "index.php", Active: "my/files", Viewer: cust,
				Data: fileViewData{
					A:         *cust.Account,
					TargetUID: 100001,
					BaseURL:   "/my/files",
					Dir:       "public_html",
					FilePath:  "public_html/index.php",
					FileName:  "index.php",
					Lang:      "php",
					Content:   "<?php\necho 'ok';\n",
					Size:      18,
					Mode:      0o644,
					Writable:  true,
				},
			},
			wants: []string{
				`data-code-editor`,
				`data-lang="php"`,
				`data-editor-highlight`,
				`data-editor-gutter`,
				`/my/files/save`,
			},
		},
		{
			name: "plans",
			p: page{
				Title:  "Packages & features",
				Active: "r/plans",
				Viewer: &viewer{
					Principal: paneldb.Principal{ID: "r-1", Username: "res1", Kind: "reseller"},
					CSRF:      "csrf-tok",
					Base:      "/r",
					Reseller: &paneldb.Reseller{
						ID: "r-1", Username: "res1", Status: "active", Package: "Reseller Pro",
						MaxAccounts: 25, MaxDiskMB: 51200, MaxBandwidthMB: 204800,
						AllowCustomPlans: true, AllowBillingAPI: true,
					},
				},
				Data: plansData{
					Plans: []paneldb.Plan{{
						ID: "pl-1", Name: "Reseller Gold", FeatureSet: "Custom FS",
						OwnerResellerID: "r-1", OwnerReseller: "res1",
						DiskMB: 5120, MaxBandwidthMB: 102400, BandwidthSuspend: true,
						MaxDomains: 5, MaxSubdomains: 20, MaxDatabases: 10, MaxMailboxes: 25,
					}},
					SharedPlans: []paneldb.Plan{{
						ID: "pl-0", Name: "Provider Starter", FeatureSet: "Default",
						DiskMB: 2048, MaxBandwidthMB: 51200,
					}},
					FeatureSets: []paneldb.FeatureSet{{
						ID: "fs-1", Name: "Custom FS", OwnerResellerID: "r-1", OwnerReseller: "res1",
						Features: []string{"domains", "filemanager", "wordpress"}, Plans: 1,
					}},
					Features:         paneldb.Features,
					PHP:              []string{"8.2", "8.3", "8.4"},
					Form:             map[string]string{"max_bandwidth_gb": "100", "max_subdomains": "20"},
					FSForm:           map[string]string{},
					AllowCustomPlans: true,
					MaxDiskMB:        51200,
					MaxBandwidthMB:   204800,
				},
			},
			wants: []string{
				"Reseller Gold",
				"Custom FS",
				"Provider Starter",
				`name="max_bandwidth_gb"`,
				`name="max_subdomains"`,
				`name="bandwidth_suspend"`,
			},
		},
		{
			name: "rhome",
			p: page{
				Title:  "Reseller dashboard",
				Active: "r",
				Viewer: &viewer{
					Principal: paneldb.Principal{ID: "r-1", Username: "res1", Kind: "reseller"},
					CSRF:      "csrf-tok",
					Base:      "/r",
					Reseller: &paneldb.Reseller{
						ID: "r-1", Username: "res1", Status: "active", Package: "Reseller Pro",
						MaxAccounts: 25, MaxDiskMB: 51200, MaxBandwidthMB: 204800,
						AllowCustomPlans: true, AllowBillingAPI: true,
						Accounts: 2, DiskMB: 10240, DiskUsedBytes: 2048 << 20,
						BandwidthAllocatedMB: 20480, BandwidthUsedBytes: 512 << 20,
					},
				},
				Data: resellerHomeData{
					R: &paneldb.Reseller{
						ID: "r-1", Username: "res1", Status: "active", Package: "Reseller Pro",
						MaxAccounts: 25, MaxDiskMB: 51200, MaxBandwidthMB: 204800,
						AllowCustomPlans: true, AllowBillingAPI: true,
						Accounts: 2, DiskMB: 10240, DiskUsedBytes: 2048 << 20,
						BandwidthAllocatedMB: 20480, BandwidthUsedBytes: 512 << 20,
					},
					Plans: []paneldb.Plan{{
						ID: "pl-1", Name: "Reseller Gold", FeatureSet: "Custom FS",
						DiskMB: 5120, MaxBandwidthMB: 102400,
					}},
					Accounts: []paneldb.Account{{
						ID: "a-1", Username: "alice", Email: "alice@example.com",
						Plan: "Reseller Gold", Node: "web1", Status: "active", UID: 100001,
					}},
					Usage: map[string]paneldb.AccountUsageSummary{
						"a-1": {
							AccountID: "a-1", DiskBytes: 512 << 20, DiskQuotaMB: 5120,
							BandwidthMonthBytes: 256 << 20, BandwidthQuotaMB: 102400,
						},
					},
					DiskLeftMB: 40960,
					BWLeftMB:   184320,
				},
			},
			wants: []string{
				"Reseller Pro",
				"alice",
				"Reseller Gold",
			},
		},
		{
			name: "resellers",
			p: page{
				Title:  "Resellers",
				Active: "resellers",
				Viewer: &viewer{
					Principal: paneldb.Principal{ID: "admin-1", Username: "admin", Kind: "admin"},
					CSRF:      "csrf-tok",
				},
				Data: resellersData{
					Resellers: []paneldb.Reseller{{
						ID: "r-1", Username: "res1", Status: "active", Package: "Reseller Pro",
						MaxAccounts: 25, MaxDiskMB: 51200, MaxBandwidthMB: 204800,
						AllowCustomPlans: true, AllowBillingAPI: true,
					}},
					Packages: []paneldb.ResellerPackage{{
						ID: "rp-1", Name: "Agency", MaxAccounts: 25, MaxDiskMB: 51200, MaxBandwidthMB: 204800,
						AllowCustomPlans: true, AllowBillingAPI: true, Plans: []string{"Starter"},
					}},
					Features:        paneldb.Features,
					PackageForm:     map[string]string{"allow_custom_plans": "on", "allow_billing_api": "on", "bandwidth_gb": "200"},
					PackageFeatures: paneldb.Features,
				},
			},
			wants: []string{
				"res1",
				"Agency",
				`name="allow_custom_plans"`,
				`name="allow_billing_api"`,
				`name="bandwidth_gb"`,
			},
		},
		{
			name: "account",
			p: page{
				Title:  "alice",
				Active: "accounts",
				Viewer: &viewer{
					Principal: paneldb.Principal{ID: "r-1", Username: "res1", Kind: "reseller"},
					CSRF:      "csrf-tok",
					Base:      "/r",
					Reseller:  &paneldb.Reseller{ID: "r-1", Username: "res1", Status: "active"},
				},
				Data: accountData{
					A: paneldb.CustomerAccount{
						ID: "a-1", Username: "alice", Email: "alice@example.com", Status: "active",
						Plan: "Reseller Gold", Node: "web1", PlanID: "pl-1", UID: 100001,
						DiskMB: 5120, MaxBandwidthMB: 102400, BandwidthSuspend: true,
						MaxDomains: 5, MaxSubdomains: 20, MaxDatabases: 10, MaxMailboxes: 25,
						Features: []string{"domains", "filemanager", "wordpress"},
					},
					Plans: []paneldb.Plan{{ID: "pl-1", Name: "Reseller Gold", DiskMB: 5120, MaxBandwidthMB: 102400}},
					Usage: &paneldb.Usage{
						DiskBytes:           512 << 20,
						BandwidthInBytes:    64 << 20,
						BandwidthOutBytes:   192 << 20,
						BandwidthMonthBytes: 256 << 20,
					},
				},
			},
			wants: []string{
				"alice",
				"alice@example.com",
				`/r/accounts/a-1/identity`,
				`name="username"`,
				`name="email"`,
			},
		},
		{
			name: "sites",
			p: page{
				Title:  "Sites",
				Active: "sites",
				Viewer: &viewer{
					Principal: paneldb.Principal{ID: "r-1", Username: "res1", Kind: "reseller"},
					CSRF:      "csrf-tok",
					Base:      "/r",
					Reseller:  &paneldb.Reseller{ID: "r-1", Username: "res1", Status: "active"},
				},
				Data: sitesData{
					Sites: []paneldb.Site{
						{
							ID: "s-1", Name: "alice.example.com", Kind: "primary",
							Docroot: "public_html", PHPVersion: "8.3", AccountID: "a-1", Username: "alice",
							Node: "web1", UID: 100001, WebServer: "nginx",
						},
						{
							ID: "s-2", Name: "blog.alice.example.com", Kind: "subdomain",
							ParentDomainID: "s-1", ParentDomainName: "alice.example.com",
							Docroot: "public_html/blog", PHPVersion: "8.3", AccountID: "a-1", Username: "alice",
							Node: "web1", UID: 100001, WebServer: "nginx",
						},
					},
					Accounts: []paneldb.Account{{
						ID: "a-1", Username: "alice", Email: "alice@example.com",
						Plan: "Reseller Gold", Node: "web1", Status: "active", UID: 100001,
					}},
					PHP: []string{"8.2", "8.3", "8.4"},
				},
			},
			wants: []string{
				"alice.example.com",
				"blog.alice.example.com",
				`/r/sites/subdomains`,
				`/r/sites/s-1/rename`,
			},
		},
	}

	var buf bytes.Buffer
	for _, tc := range cases {
		buf.Reset()
		if err := pages[tc.name].ExecuteTemplate(&buf, "layout.html", tc.p); err != nil {
			t.Fatalf("render %s: %v", tc.name, err)
		}
		out := buf.String()
		for _, want := range tc.wants {
			if !strings.Contains(out, want) {
				t.Errorf("%s HTML missing %q", tc.name, want)
			}
		}
	}

	// Smoke-check routing and unauthenticated redirects / GET /login/totp behavior cleanly.
	s, err := New(nil, Options{PublicURL: "https://panel.test"})
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	req := httptest.NewRequest(http.MethodGet, "/login/totp", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("GET /login/totp = %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestResellerPackagesFeatureGatingAndModifiers(t *testing.T) {
	// 1. Verify granular Feature Manager gates in navPrincipal alongside custom/billing permissions.
	custViewer := &viewer{
		Principal: paneldb.Principal{ID: "u-1", Username: "alice", Kind: "customer"},
	}
	acct := &paneldb.CustomerAccount{
		ID:       "a-1",
		Username: "alice",
		Status:   "active",
		Features: []string{"domains", "wordpress", "terminal"},
	}
	np := navPrincipal(custViewer, acct)
	for _, on := range []string{"domains", "wp_manager", "web_terminal"} {
		if !np.FeatureFlags[on] {
			t.Errorf("expected feature flag %q enabled", on)
		}
	}
	for _, off := range []string{"git_deploy", "custom_mycnf", "filemanager", "sftp"} {
		if np.FeatureFlags[off] {
			t.Errorf("expected feature flag %q disabled", off)
		}
	}

	resLocked := &viewer{
		Principal: paneldb.Principal{ID: "r-1", Username: "res1", Kind: "reseller"},
		Reseller:  &paneldb.Reseller{ID: "r-1", AllowCustomPlans: false, AllowBillingAPI: false},
	}
	npLocked := navPrincipal(resLocked, nil)
	if npLocked.Permissions["accounts.packages.manage"] || npLocked.Permissions["panel.billing.manage"] {
		t.Fatalf("expected custom packages and billing API disabled, got %+v", npLocked.Permissions)
	}
	resEnabled := &viewer{
		Principal: paneldb.Principal{ID: "r-1", Username: "res1", Kind: "reseller"},
		Reseller:  &paneldb.Reseller{ID: "r-1", AllowCustomPlans: true, AllowBillingAPI: true},
	}
	npEnabled := navPrincipal(resEnabled, nil)
	if !npEnabled.Permissions["accounts.packages.manage"] || !npEnabled.Permissions["panel.billing.manage"] {
		t.Fatalf("expected custom packages and billing API enabled, got %+v", npEnabled.Permissions)
	}

	// 2. Verify parsePackageForm legacy defaults vs pkg_options=1 UI toggles.
	postForm := func(body string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}
	planUUID := "00000000-0000-0000-0000-000000000001"
	_, _, legacyIn, msg := parsePackageForm(postForm("name=Legacy&max_accounts=10&disk_gb=20&plan=" + planUUID))
	if msg != "" {
		t.Fatalf("parsePackageForm legacy error: %s", msg)
	}
	if legacyIn.AllowCustomPlans || !legacyIn.AllowBillingAPI || legacyIn.AllowOverselling {
		t.Fatalf("unexpected legacy pkg options: %+v", legacyIn)
	}

	_, _, _, noFeatMsg := parsePackageForm(postForm("name=NeedFeats&max_accounts=10&disk_gb=20&pkg_options=1&allow_custom_plans=on"))
	if noFeatMsg == "" {
		t.Fatalf("expected validation error when allow_custom_plans=on with zero selected features")
	}

	_, _, uiIn, msg := parsePackageForm(postForm("name=Strict&max_accounts=10&disk_gb=20&bandwidth_gb=250&plan=" + planUUID + "&pkg_options=1&allow_overselling=on&feature=domains&feature=wordpress"))
	if msg != "" {
		t.Fatalf("parsePackageForm UI error: %s", msg)
	}
	if uiIn.AllowCustomPlans || uiIn.AllowBillingAPI || !uiIn.AllowOverselling {
		t.Fatalf("unexpected pkg_options=1 booleans: %+v", uiIn)
	}
	if uiIn.MaxBandwidthMB != 250*1024 || len(uiIn.AllowedFeatures) != 2 {
		t.Fatalf("unexpected pkg_options=1 limits/features: %+v", uiIn)
	}

	// 3. Verify parsePlanForm parses bandwidth, subdomains, and bandwidth_suspend cleanly.
	fsUUID := "00000000-0000-0000-0000-000000000002"
	_, _, planIn, msg := parsePlanForm(postForm("name=Tier1&feature_set=" + fsUUID + "&disk_gb=10&inodes=100000&cpu=2&memory_gb=2&max_bandwidth_gb=100&bandwidth_suspend=on&max_domains=2&max_subdomains=15&max_databases=4&max_mailboxes=10&max_db_connections=20"))
	if msg != "" {
		t.Fatalf("parsePlanForm error: %s", msg)
	}
	if planIn.MaxBandwidthMB != 100*1024 || !planIn.BandwidthSuspend || planIn.MaxSubdomains != 15 {
		t.Fatalf("unexpected PlanInput: %+v", planIn)
	}

	// 4. Verify resellerLimit HTTP status mappings for all new limits.
	limitErrs := []struct {
		err  error
		code int
	}{
		{paneldb.ErrResellerBandwidth, http.StatusConflict},
		{paneldb.ErrResellerCustomPlansOff, http.StatusForbidden},
		{paneldb.ErrFeatureNotAllowed, http.StatusForbidden},
	}
	for _, tc := range limitErrs {
		code, detail, ok := resellerLimit(tc.err)
		if !ok || code != tc.code || detail == "" {
			t.Errorf("resellerLimit(%v) = (%d, %q, %v), want code %d", tc.err, code, detail, ok, tc.code)
		}
	}
}
