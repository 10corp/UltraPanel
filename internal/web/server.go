// Package web is panel-api's server-rendered UI (Go html/template + HTMX, ADR-005).
//
// Security model for this package:
//   - Sessions: opaque random token in an HttpOnly, SameSite=Strict cookie; only its
//     SHA-256 is stored (UNLOGGED sessions table).
//   - CSRF, two layers: net/http CrossOriginProtection (Sec-Fetch-Site / Origin) on every
//     request, and a per-session synchronizer token on every authenticated POST.
//   - Output: html/template contextual auto-escaping; strict CSP; no inline scripts.
//   - Login: Argon2id, per-IP and per-username fixed-window rate limits, timing-equalized
//     for unknown usernames, generic error message. Or a passkey (see passkeys.go).
package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/10corp/ultrapanel/internal/nav"
	"github.com/10corp/ultrapanel/internal/notify"
	"github.com/10corp/ultrapanel/internal/oauthdest"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/secretbox"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

type DNSOps interface {
	TestDNSProviderProfile(ctx context.Context, sc paneldb.Scope, profileID string) error
	SyncDNSZoneNow(ctx context.Context, sc paneldb.Scope, zoneID string) error
	IssueSiteCertDNS01(ctx context.Context, sc paneldb.Scope, domainID string, wildcard bool, actorID string) (paneldb.CustomCertRecord, error)
}

type Options struct {
	// JoinToken wraps a join-token secret with the CA fingerprint (enroll.FormatToken).
	JoinToken func(secret string) string
	// PublicURL is how nodes reach this master; shown in the enroll command.
	PublicURL string
	// UIURL is the address admins open; passkeys are bound to its host name.
	UIURL string
	// Secrets seals database passwords on their way to a node.
	Secrets *secretbox.Box
	// DNS runs provider credential validation, immediate external zone sync, and ACME DNS-01 issuance.
	DNS DNSOps
	// Webmail asks a mail node for a one-time webmail sign-in (nodes.Manager.WebmailLogin).
	Webmail func(ctx context.Context, nodeID, address string) (token string, err error)
	// PurgeCache clears cached pages of an account on its node (nodes.Manager.PurgeCache).
	PurgeCache purgeFunc
	// Files runs File Manager operations on tenant homes via the node agent (nodes.Manager).
	Files FileClient
	// Studio runs browser SQL Studio operations via the node agent (nodes.Manager).
	Studio StudioClient
	// Malware runs on-demand scans and quarantine operations via the node agent.
	Malware MalwareClient
	// IMap starts and tracks asynchronous IMAP migration jobs via the node agent.
	IMap IMapClient
	// OneClickBackup streams instant .tar.gz full-account backup archives via the node agent.
	OneClickBackup OneClickBackupClient
	// Ops drives live node firewall/CrowdSec, WordPress, terminal, and database processlist calls.
	Ops OpsClient
	// DefaultWebServer is the default origin for new accounts ("nginx" or "apache").
	DefaultWebServer string
	// LockedWebServer enforces mutually exclusive host web engine ("nginx" or "apache") when set.
	LockedWebServer string
	// OAuth are the Google Drive and OneDrive clients for backup destinations, by id.
	OAuth map[string]oauthdest.Provider
	// Nav optionally supplies the declarative navigation/RBAC/module gate registry.
	// When nil, defaults to full_stack loaded from embedded internal/nav/navigation.yaml.
	Nav *nav.Registry
	// Nameservers are the NS records of new DNS zones (ULTRAPANEL_NAMESERVERS).
	Nameservers     []string
	CookieSecure    bool
	SessionIdle     time.Duration
	SessionAbsolute time.Duration
	Logger          *slog.Logger
}

type Server struct {
	db    *paneldb.DB
	opt   Options
	pages map[string]*template.Template
	// wa is nil when passkeys can't work at UIURL; passkeysOff then says why.
	wa                *webauthn.WebAuthn
	passkeysOff       string
	navReg            *nav.Registry
	outboundTestStore outboundScanStore
	outboundNotifyFn  func(context.Context, []notify.Channel, notify.Alert)
	appTestStore      appDeployStore
}

func New(db *paneldb.DB, opt Options) (*Server, error) {
	if opt.SessionIdle == 0 {
		opt.SessionIdle = 30 * time.Minute
	}
	if opt.SessionAbsolute == 0 {
		opt.SessionAbsolute = 12 * time.Hour
	}
	if opt.LockedWebServer != "" {
		opt.DefaultWebServer = opt.LockedWebServer
	} else if opt.DefaultWebServer == "" {
		opt.DefaultWebServer = "nginx"
	}
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	if opt.JoinToken == nil {
		opt.JoinToken = func(s string) string { return s }
	}
	pages, err := loadTemplates()
	if err != nil {
		return nil, err
	}
	if opt.UIURL == "" {
		opt.UIURL = opt.PublicURL
	}
	wa, off, err := newRelyingParty(opt.UIURL)
	if err != nil {
		return nil, err
	}
	if off != "" {
		opt.Logger.Warn("passkey sign-in is off", "reason", off)
	}
	navReg := opt.Nav
	if navReg == nil {
		navReg, err = nav.DefaultRegistry(nav.ProfileFullStack, nil)
		if err != nil {
			return nil, err
		}
	}
	return &Server{db: db, opt: opt, pages: pages, wa: wa, passkeysOff: off, navReg: navReg}, nil
}

// Handler returns the UI routes wrapped in cross-origin protection. Mount it at "/".
func (s *Server) Handler() http.Handler {
	return securityHeaders(s.opt.CookieSecure, http.NewCrossOriginProtection().Handler(s.routesMux()))
}

func (s *Server) routesMux() *http.ServeMux {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(http.FileServerFS(static))))

	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginSubmit)
	mux.HandleFunc("GET /login/totp", s.totpLoginPage)
	mux.HandleFunc("POST /login/totp", s.totpLoginSubmit)
	mux.HandleFunc("GET /login/link/{token}", s.loginLinkPage)
	mux.HandleFunc("POST /login/link", s.loginLinkSubmit)
	mux.HandleFunc("POST /login/passkey/options", s.passkeyLoginOptions)
	mux.HandleFunc("POST /login/passkey", s.passkeyLogin)
	mux.Handle("POST /logout", s.signedIn(s.logout))
	mux.HandleFunc("GET /backups/oauth/callback", s.oauthCallback) // public: see oauth.go
	mux.HandleFunc("GET /ddns/update", s.dnsDDNSUpdate)            // public token-scoped router webcall
	mux.HandleFunc("GET /api/v1/ddns/update", s.dnsDDNSUpdate)

	adminG := func(id string, mut bool, h http.HandlerFunc) http.Handler {
		return s.admin(s.requireNavGate(id, mut, h))
	}
	resellerG := func(id string, mut bool, h http.HandlerFunc) http.Handler {
		return s.reseller(s.requireNavGate(id, mut, h))
	}
	custG := func(g gate, id string, mut bool, h http.HandlerFunc) http.Handler {
		return s.customer(g, s.requireNavGate(id, mut, h))
	}

	mux.Handle("GET /{$}", adminG("admin.dashboard", false, s.dashboard))
	mux.Handle("GET /nodes", adminG("admin.nodes", false, s.nodesPage))
	mux.Handle("POST /nodes", adminG("admin.nodes", true, s.nodesCreate))
	mux.Handle("POST /nodes/addresses", adminG("admin.nodes", true, s.nodesAddresses))
	mux.Handle("GET /plans", adminG("admin.plans", false, s.plansPage))
	mux.Handle("POST /plans", adminG("admin.plans", true, s.plansCreate))
	mux.Handle("GET /plans/{id}", adminG("admin.plans", false, s.planPage))
	mux.Handle("POST /plans/{id}", adminG("admin.plans", true, s.planUpdate))
	mux.Handle("POST /plans/{id}/delete", adminG("admin.plans", true, s.planDelete))
	mux.Handle("POST /feature-sets", adminG("admin.plans", true, s.featureSetsCreate))
	mux.Handle("GET /feature-sets/{id}", adminG("admin.plans", false, s.featureSetPage))
	mux.Handle("POST /feature-sets/{id}", adminG("admin.plans", true, s.featureSetUpdate))
	mux.Handle("POST /feature-sets/{id}/delete", adminG("admin.plans", true, s.featureSetDelete))
	mux.Handle("GET /accounts", adminG("admin.users", false, s.accountsPage))
	mux.Handle("POST /accounts", adminG("admin.users", true, s.accountsCreate))
	mux.Handle("GET /accounts/{id}", adminG("admin.users", false, s.accountPage))
	mux.Handle("POST /accounts/{id}/identity", adminG("admin.users", true, s.accountIdentity))
	mux.Handle("POST /accounts/{id}/suspend", adminG("admin.users", true, s.accountSuspend))
	mux.Handle("POST /accounts/{id}/unsuspend", adminG("admin.users", true, s.accountUnsuspend))
	mux.Handle("POST /accounts/{id}/plan", adminG("admin.users", true, s.accountPlan))
	mux.Handle("POST /accounts/{id}/password", adminG("admin.users", true, s.accountPassword))
	mux.Handle("POST /accounts/{id}/terminate", adminG("admin.users", true, s.accountTerminate))
	mux.Handle("POST /accounts/{id}/move", adminG("admin.migrations", true, s.accountMove))
	mux.Handle("POST /accounts/{id}/imports", adminG("admin.migrations", true, s.importStart))
	mux.Handle("POST /accounts/{id}/imports/{import}/confirm", adminG("admin.migrations", true, s.importConfirm))
	mux.Handle("POST /accounts/{id}/imports/{import}/retry", adminG("admin.migrations", true, s.importRetry))
	mux.Handle("POST /accounts/{id}/imports/{import}/discard", adminG("admin.migrations", true, s.importDiscard))
	mux.Handle("GET /audit", adminG("admin.logs", false, s.auditPage))
	mux.Handle("GET /sites", adminG("admin.sites", false, s.sitesPage))
	mux.Handle("POST /sites", adminG("admin.sites", true, s.sitesCreate))
	mux.Handle("POST /sites/subdomains", adminG("admin.sites", true, s.sitesCreateSubdomain))
	mux.Handle("POST /sites/{id}/rename", adminG("admin.sites", true, s.sitesRename))
	mux.Handle("POST /sites/{id}/delete", adminG("admin.sites", true, s.sitesDelete))
	mux.Handle("POST /sites/{id}/cache", adminG("admin.sites", true, s.siteCache))
	mux.Handle("POST /sites/{id}/firewall", adminG("admin.sites", true, s.siteFirewall))
	mux.Handle("POST /sites/{id}/webserver", adminG("admin.sites", true, s.siteWebServer))
	mux.Handle("GET /sites/{id}/rules", adminG("admin.sites", false, s.rulesPage))
	mux.Handle("POST /sites/{id}/rules", adminG("admin.sites", true, s.rulesSave))
	mux.Handle("GET /accounts/{id}/web", adminG("admin.web", false, s.webPage))
	mux.Handle("POST /accounts/{id}/web/server", adminG("admin.web", true, s.webServer))
	mux.Handle("POST /accounts/{id}/web/vinyl", adminG("admin.web", true, s.webVinyl))
	mux.Handle("POST /accounts/{id}/web/valkey", adminG("admin.web", true, s.webValkey))
	mux.Handle("POST /accounts/{id}/web/purge", adminG("admin.web", true, s.webPurge))
	mux.Handle("GET /accounts/{id}/web/configs", adminG("admin.web", false, s.webConfigsPage))
	mux.Handle("POST /accounts/{id}/web/configs/save", adminG("admin.web", true, s.webConfigsSave))
	mux.Handle("POST /accounts/{id}/web/configs/delete", adminG("admin.web", true, s.webConfigsDelete))
	mux.Handle("POST /accounts/{id}/web/configs/rollback", adminG("admin.web", true, s.webConfigsRollback))
	mux.Handle("GET /accounts/{id}/files", adminG("admin.files", false, s.filesPage))
	mux.Handle("GET /accounts/{id}/files/view", adminG("admin.files", false, s.filesView))
	mux.Handle("POST /accounts/{id}/files/save", adminG("admin.files", true, s.filesSave))
	mux.Handle("GET /accounts/{id}/files/download", adminG("admin.files", false, s.filesDownload))
	mux.Handle("POST /accounts/{id}/files/upload", adminG("admin.files", true, s.filesUpload))
	mux.Handle("POST /accounts/{id}/files/create", adminG("admin.files", true, s.filesCreate))
	mux.Handle("POST /accounts/{id}/files/rename", adminG("admin.files", true, s.filesRename))
	mux.Handle("POST /accounts/{id}/files/chmod", adminG("admin.files", true, s.filesChmod))
	mux.Handle("POST /accounts/{id}/files/delete", adminG("admin.files", true, s.filesDelete))
	mux.Handle("POST /accounts/{id}/files/extract", adminG("admin.files", true, s.filesExtract))
	mux.Handle("POST /accounts/{id}/files/compress", adminG("admin.files", true, s.filesCompress))
	mux.Handle("GET /databases", adminG("admin.databases", false, s.databasesPage))
	mux.Handle("POST /databases", adminG("admin.databases", true, s.databasesCreate))
	mux.Handle("POST /databases/{id}/delete", adminG("admin.databases", true, s.databasesDelete))
	mux.Handle("POST /databases/users", adminG("admin.databases", true, s.databaseUsersCreate))
	mux.Handle("POST /databases/users/{id}/password", adminG("admin.databases", true, s.databaseUsersPassword))
	mux.Handle("POST /databases/users/{id}/delete", adminG("admin.databases", true, s.databaseUsersDelete))
	mux.Handle("GET /dns", adminG("admin.dns_zones", false, s.dnsPage))
	mux.Handle("POST /dns", adminG("admin.dns_zones", true, s.dnsCreate))
	mux.Handle("GET /dns/{id}", adminG("admin.dns_zones", false, s.dnsZonePage))
	mux.Handle("POST /dns/{id}/delete", adminG("admin.dns_zones", true, s.dnsZoneDelete))
	mux.Handle("POST /dns/{id}/records", adminG("admin.dns_zones", true, s.dnsRecordCreate))
	mux.Handle("POST /dns/{id}/records/{rid}/delete", adminG("admin.dns_zones", true, s.dnsRecordDelete))
	mux.Handle("GET /backups", adminG("admin.backups", false, s.backupsPage))
	mux.Handle("POST /backups/destinations", adminG("admin.backups", true, s.destinationCreate))
	mux.Handle("POST /backups/destinations/{id}/delete", adminG("admin.backups", true, s.destinationDelete))
	mux.Handle("POST /backups/policy", adminG("admin.backups", true, s.backupPolicySave))
	mux.Handle("POST /backups/run", adminG("admin.backups", true, s.backupNow))
	mux.Handle("POST /backups/oauth/start", adminG("admin.backups", true, s.oauthStart))
	mux.Handle("GET /backups/oauth/finish", s.signedIn(s.oauthFinish)) // admins and customers: see oauth.go
	mux.Handle("GET /backups/runs/{id}/restore", adminG("admin.backups_restore", false, s.restorePage))
	mux.Handle("POST /backups/runs/{id}/restore", adminG("admin.backups_restore", true, s.restoreRequest))
	mux.Handle("GET /mail", adminG("admin.mail_domains", false, s.mailPage))
	mux.Handle("POST /mail", adminG("admin.mail_domains", true, s.mailCreate))
	mux.Handle("GET /mail/{id}", adminG("admin.mail_domains", false, s.mailDomainPage))
	mux.Handle("POST /mail/{id}/delete", adminG("admin.mail_domains", true, s.mailDomainDelete))
	mux.Handle("POST /mail/{id}/mailboxes", adminG("admin.mail_domains", true, s.mailboxCreate))
	mux.Handle("POST /mail/{id}/mailboxes/{mid}/password", adminG("admin.mail_domains", true, s.mailboxPassword))
	mux.Handle("POST /mail/{id}/mailboxes/{mid}/webmail", adminG("admin.mail_domains", true, s.mailboxWebmail))
	mux.Handle("POST /mail/{id}/mailboxes/{mid}/delete", adminG("admin.mail_domains", true, s.mailboxDelete))
	mux.Handle("POST /mail/{id}/aliases", adminG("admin.mail_domains", true, s.aliasCreate))
	mux.Handle("POST /mail/{id}/aliases/{aid}/delete", adminG("admin.mail_domains", true, s.aliasDelete))
	mux.Handle("GET /security", adminG("admin.security", false, s.securityPage))
	mux.Handle("POST /security/passkeys/options", adminG("admin.security", true, s.passkeyRegisterOptions))
	mux.Handle("POST /security/passkeys", adminG("admin.security", true, s.passkeyRegister))
	mux.Handle("POST /security/passkeys/{id}/delete", adminG("admin.security", true, s.passkeyDelete))
	mux.Handle("POST /security/password/disable", adminG("admin.security", true, s.passwordDisable))
	mux.Handle("POST /security/password", adminG("admin.security", true, s.passwordReset))
	mux.Handle("GET /billing", adminG("admin.billing", false, s.billingPage))
	mux.Handle("POST /billing", adminG("admin.billing", true, s.billingCreate))
	mux.Handle("POST /billing/{id}", adminG("admin.billing", true, s.billingUpdate))
	mux.Handle("POST /billing/{id}/rotate", adminG("admin.billing", true, s.billingRotate))
	mux.Handle("POST /security/tokens", adminG("admin.security", true, s.tokensCreate))
	mux.Handle("POST /security/tokens/{id}/revoke", adminG("admin.security", true, s.tokenRevoke))
	mux.Handle("GET /resellers", adminG("admin.resellers", false, s.resellersPage))
	mux.Handle("POST /resellers", adminG("admin.resellers", true, s.resellersCreate))
	mux.Handle("GET /resellers/{id}", adminG("admin.resellers", false, s.resellerPage))
	mux.Handle("POST /resellers/{id}/package", adminG("admin.resellers", true, s.resellerSetPackage))
	mux.Handle("POST /resellers/{id}/status", adminG("admin.resellers", true, s.resellerSetStatus))
	mux.Handle("POST /resellers/{id}/password", adminG("admin.resellers", true, s.resellerPassword))
	mux.Handle("POST /reseller-packages", adminG("admin.resellers", true, s.packagesCreate))
	mux.Handle("GET /reseller-packages/{id}", adminG("admin.resellers", false, s.packagePage))
	mux.Handle("POST /reseller-packages/{id}", adminG("admin.resellers", true, s.packageUpdate))

	// Reseller area: the admin's account, site and database pages, limited to the
	// reseller's own accounts (OnlyReseller) and their package.
	mux.Handle("GET /r", resellerG("admin.dashboard", false, s.resellerHome))
	mux.Handle("GET /r/plans", resellerG("admin.plans", false, s.plansPage))
	mux.Handle("POST /r/plans", resellerG("admin.plans", true, s.plansCreate))
	mux.Handle("GET /r/plans/{id}", resellerG("admin.plans", false, s.planPage))
	mux.Handle("POST /r/plans/{id}", resellerG("admin.plans", true, s.planUpdate))
	mux.Handle("POST /r/plans/{id}/delete", resellerG("admin.plans", true, s.planDelete))
	mux.Handle("POST /r/feature-sets", resellerG("admin.plans", true, s.featureSetsCreate))
	mux.Handle("GET /r/feature-sets/{id}", resellerG("admin.plans", false, s.featureSetPage))
	mux.Handle("POST /r/feature-sets/{id}", resellerG("admin.plans", true, s.featureSetUpdate))
	mux.Handle("POST /r/feature-sets/{id}/delete", resellerG("admin.plans", true, s.featureSetDelete))
	mux.Handle("GET /r/billing", resellerG("admin.billing", false, s.billingPage))
	mux.Handle("POST /r/billing", resellerG("admin.billing", true, s.billingCreate))
	mux.Handle("POST /r/billing/{id}", resellerG("admin.billing", true, s.billingUpdate))
	mux.Handle("POST /r/billing/{id}/rotate", resellerG("admin.billing", true, s.billingRotate))
	mux.Handle("GET /r/accounts", resellerG("admin.users", false, s.accountsPage))
	mux.Handle("POST /r/accounts", resellerG("admin.users", true, s.accountsCreate))
	mux.Handle("GET /r/accounts/{id}", resellerG("admin.users", false, s.accountPage))
	mux.Handle("POST /r/accounts/{id}/identity", resellerG("admin.users", true, s.accountIdentity))
	mux.Handle("POST /r/accounts/{id}/suspend", resellerG("admin.users", true, s.accountSuspend))
	mux.Handle("POST /r/accounts/{id}/unsuspend", resellerG("admin.users", true, s.accountUnsuspend))
	mux.Handle("POST /r/accounts/{id}/plan", resellerG("admin.users", true, s.accountPlan))
	mux.Handle("POST /r/accounts/{id}/password", resellerG("admin.users", true, s.accountPassword))
	mux.Handle("POST /r/accounts/{id}/terminate", resellerG("admin.users", true, s.accountTerminate))
	mux.Handle("GET /r/sites", resellerG("admin.sites", false, s.sitesPage))
	mux.Handle("POST /r/sites", resellerG("admin.sites", true, s.sitesCreate))
	mux.Handle("POST /r/sites/subdomains", resellerG("admin.sites", true, s.sitesCreateSubdomain))
	mux.Handle("POST /r/sites/{id}/rename", resellerG("admin.sites", true, s.sitesRename))
	mux.Handle("POST /r/sites/{id}/delete", resellerG("admin.sites", true, s.sitesDelete))
	mux.Handle("POST /r/sites/{id}/cache", resellerG("admin.sites", true, s.siteCache))
	mux.Handle("POST /r/sites/{id}/firewall", resellerG("admin.sites", true, s.siteFirewall))
	mux.Handle("POST /r/sites/{id}/webserver", resellerG("admin.sites", true, s.siteWebServer))
	mux.Handle("GET /r/sites/{id}/rules", resellerG("admin.sites", false, s.rulesPage))
	mux.Handle("POST /r/sites/{id}/rules", resellerG("admin.sites", true, s.rulesSave))
	mux.Handle("GET /r/accounts/{id}/web", resellerG("admin.web", false, s.webPage))
	mux.Handle("POST /r/accounts/{id}/web/server", resellerG("admin.web", true, s.webServer))
	mux.Handle("POST /r/accounts/{id}/web/vinyl", resellerG("admin.web", true, s.webVinyl))
	mux.Handle("POST /r/accounts/{id}/web/valkey", resellerG("admin.web", true, s.webValkey))
	mux.Handle("POST /r/accounts/{id}/web/purge", resellerG("admin.web", true, s.webPurge))
	mux.Handle("GET /r/accounts/{id}/web/configs", resellerG("admin.web", false, s.webConfigsPage))
	mux.Handle("POST /r/accounts/{id}/web/configs/save", resellerG("admin.web", true, s.webConfigsSave))
	mux.Handle("POST /r/accounts/{id}/web/configs/delete", resellerG("admin.web", true, s.webConfigsDelete))
	mux.Handle("POST /r/accounts/{id}/web/configs/rollback", resellerG("admin.web", true, s.webConfigsRollback))
	mux.Handle("GET /r/accounts/{id}/files", resellerG("admin.files", false, s.filesPage))
	mux.Handle("GET /r/accounts/{id}/files/view", resellerG("admin.files", false, s.filesView))
	mux.Handle("POST /r/accounts/{id}/files/save", resellerG("admin.files", true, s.filesSave))
	mux.Handle("GET /r/accounts/{id}/files/download", resellerG("admin.files", false, s.filesDownload))
	mux.Handle("POST /r/accounts/{id}/files/upload", resellerG("admin.files", true, s.filesUpload))
	mux.Handle("POST /r/accounts/{id}/files/create", resellerG("admin.files", true, s.filesCreate))
	mux.Handle("POST /r/accounts/{id}/files/rename", resellerG("admin.files", true, s.filesRename))
	mux.Handle("POST /r/accounts/{id}/files/chmod", resellerG("admin.files", true, s.filesChmod))
	mux.Handle("POST /r/accounts/{id}/files/delete", resellerG("admin.files", true, s.filesDelete))
	mux.Handle("POST /r/accounts/{id}/files/extract", resellerG("admin.files", true, s.filesExtract))
	mux.Handle("POST /r/accounts/{id}/files/compress", resellerG("admin.files", true, s.filesCompress))
	mux.Handle("GET /r/databases", resellerG("admin.databases", false, s.databasesPage))
	mux.Handle("POST /r/databases", resellerG("admin.databases", true, s.databasesCreate))
	mux.Handle("POST /r/databases/{id}/delete", resellerG("admin.databases", true, s.databasesDelete))
	mux.Handle("POST /r/databases/users", resellerG("admin.databases", true, s.databaseUsersCreate))
	mux.Handle("POST /r/databases/users/{id}/password", resellerG("admin.databases", true, s.databaseUsersPassword))
	mux.Handle("POST /r/databases/users/{id}/delete", resellerG("admin.databases", true, s.databaseUsersDelete))
	mux.Handle("GET /r/dns", resellerG("admin.dns_zones", false, s.dnsPage))
	mux.Handle("POST /r/dns", resellerG("admin.dns_zones", true, s.dnsCreate))
	mux.Handle("GET /r/dns/{id}", resellerG("admin.dns_zones", false, s.dnsZonePage))
	mux.Handle("POST /r/dns/{id}/delete", resellerG("admin.dns_zones", true, s.dnsZoneDelete))
	mux.Handle("POST /r/dns/{id}/records", resellerG("admin.dns_zones", true, s.dnsRecordCreate))
	mux.Handle("POST /r/dns/{id}/records/{rid}/delete", resellerG("admin.dns_zones", true, s.dnsRecordDelete))
	mux.Handle("GET /r/mail", resellerG("admin.mail_domains", false, s.mailPage))
	mux.Handle("POST /r/mail", resellerG("admin.mail_domains", true, s.mailCreate))
	mux.Handle("GET /r/mail/{id}", resellerG("admin.mail_domains", false, s.mailDomainPage))
	mux.Handle("POST /r/mail/{id}/delete", resellerG("admin.mail_domains", true, s.mailDomainDelete))
	mux.Handle("POST /r/mail/{id}/mailboxes", resellerG("admin.mail_domains", true, s.mailboxCreate))
	mux.Handle("POST /r/mail/{id}/mailboxes/{mid}/password", resellerG("admin.mail_domains", true, s.mailboxPassword))
	mux.Handle("POST /r/mail/{id}/mailboxes/{mid}/webmail", resellerG("admin.mail_domains", true, s.mailboxWebmail))
	mux.Handle("POST /r/mail/{id}/mailboxes/{mid}/delete", resellerG("admin.mail_domains", true, s.mailboxDelete))
	mux.Handle("POST /r/mail/{id}/aliases", resellerG("admin.mail_domains", true, s.aliasCreate))
	mux.Handle("POST /r/mail/{id}/aliases/{aid}/delete", resellerG("admin.mail_domains", true, s.aliasDelete))
	mux.Handle("GET /r/security", resellerG("admin.security", false, s.securityPage))
	mux.Handle("POST /r/security/passkeys/options", resellerG("admin.security", true, s.passkeyRegisterOptions))
	mux.Handle("POST /r/security/passkeys", resellerG("admin.security", true, s.passkeyRegister))
	mux.Handle("POST /r/security/passkeys/{id}/delete", resellerG("admin.security", true, s.passkeyDelete))
	mux.Handle("POST /r/security/password/disable", resellerG("admin.security", true, s.passwordDisable))
	mux.Handle("POST /r/security/password", resellerG("admin.security", true, s.passwordReset))
	mux.Handle("POST /r/security/tokens", resellerG("admin.security", true, s.tokensCreate))
	mux.Handle("POST /r/security/tokens/{id}/revoke", resellerG("admin.security", true, s.tokenRevoke))

	// Customer area: the same handlers, limited to the customer's own account.
	sites, dbs, passkeys := gate{feature: "domains", changes: true}, gate{feature: "databases", changes: true}, gate{feature: "passkeys"}
	mux.Handle("GET /my", custG(gate{}, "user.dashboard", false, s.myOverview))
	mux.Handle("GET /my/sites", custG(sites, "user.sites", false, s.sitesPage))
	mux.Handle("POST /my/sites", custG(sites, "user.sites", true, s.sitesCreate))
	mux.Handle("POST /my/sites/subdomains", custG(sites, "user.sites", true, s.sitesCreateSubdomain))
	mux.Handle("POST /my/sites/{id}/rename", custG(sites, "user.sites", true, s.sitesRename))
	mux.Handle("POST /my/sites/{id}/delete", custG(sites, "user.sites", true, s.sitesDelete))
	mux.Handle("POST /my/sites/{id}/cache", custG(sites, "user.sites", true, s.siteCache))
	mux.Handle("POST /my/sites/{id}/firewall", custG(sites, "user.sites", true, s.siteFirewall))
	mux.Handle("POST /my/sites/{id}/webserver", custG(sites, "user.sites", true, s.siteWebServer))
	mux.Handle("GET /my/sites/{id}/rules", custG(sites, "user.sites", false, s.rulesPage))
	mux.Handle("POST /my/sites/{id}/rules", custG(sites, "user.sites", true, s.rulesSave))
	mux.Handle("GET /my/web", custG(sites, "user.web", false, s.webPage))
	mux.Handle("POST /my/web/server", custG(sites, "user.web", true, s.webServer))
	mux.Handle("POST /my/web/vinyl", custG(sites, "user.web", true, s.webVinyl))
	mux.Handle("POST /my/web/valkey", custG(sites, "user.web", true, s.webValkey))
	mux.Handle("POST /my/web/purge", custG(sites, "user.web", true, s.webPurge))
	mux.Handle("GET /my/web/configs", custG(sites, "user.web", false, s.webConfigsPage))
	mux.Handle("POST /my/web/configs/save", custG(sites, "user.web", true, s.webConfigsSave))
	mux.Handle("POST /my/web/configs/delete", custG(sites, "user.web", true, s.webConfigsDelete))
	mux.Handle("POST /my/web/configs/rollback", custG(sites, "user.web", true, s.webConfigsRollback))
	filesRead := gate{feature: "filemanager"}
	filesWrite := gate{feature: "filemanager", changes: true}
	mux.Handle("GET /my/files", custG(filesRead, "user.files", false, s.filesPage))
	mux.Handle("GET /my/files/view", custG(filesRead, "user.files", false, s.filesView))
	mux.Handle("POST /my/files/save", custG(filesWrite, "user.files", true, s.filesSave))
	mux.Handle("GET /my/files/download", custG(filesRead, "user.files", false, s.filesDownload))
	mux.Handle("POST /my/files/upload", custG(filesWrite, "user.files", true, s.filesUpload))
	mux.Handle("POST /my/files/create", custG(filesWrite, "user.files", true, s.filesCreate))
	mux.Handle("POST /my/files/rename", custG(filesWrite, "user.files", true, s.filesRename))
	mux.Handle("POST /my/files/chmod", custG(filesWrite, "user.files", true, s.filesChmod))
	mux.Handle("POST /my/files/delete", custG(filesWrite, "user.files", true, s.filesDelete))
	mux.Handle("POST /my/files/extract", custG(filesWrite, "user.files", true, s.filesExtract))
	mux.Handle("POST /my/files/compress", custG(filesWrite, "user.files", true, s.filesCompress))
	mux.Handle("GET /my/databases", custG(dbs, "user.databases", false, s.databasesPage))
	mux.Handle("POST /my/databases", custG(dbs, "user.databases", true, s.databasesCreate))
	mux.Handle("POST /my/databases/{id}/delete", custG(dbs, "user.databases", true, s.databasesDelete))
	mux.Handle("POST /my/databases/users", custG(dbs, "user.databases", true, s.databaseUsersCreate))
	mux.Handle("POST /my/databases/users/{id}/password", custG(dbs, "user.databases", true, s.databaseUsersPassword))
	mux.Handle("POST /my/databases/users/{id}/delete", custG(dbs, "user.databases", true, s.databaseUsersDelete))
	dns := gate{feature: "dns", changes: true}
	mux.Handle("GET /my/dns", custG(dns, "user.dns", false, s.dnsPage))
	mux.Handle("POST /my/dns", custG(dns, "user.dns", true, s.dnsCreate))
	mux.Handle("GET /my/dns/{id}", custG(dns, "user.dns", false, s.dnsZonePage))
	mux.Handle("POST /my/dns/{id}/delete", custG(dns, "user.dns", true, s.dnsZoneDelete))
	mux.Handle("POST /my/dns/{id}/records", custG(dns, "user.dns", true, s.dnsRecordCreate))
	mux.Handle("POST /my/dns/{id}/records/{rid}/delete", custG(dns, "user.dns", true, s.dnsRecordDelete))
	bk := gate{feature: "backups", changes: true}
	mux.Handle("GET /my/backups", custG(bk, "user.backups", false, s.backupsPage))
	mux.Handle("POST /my/backups/destinations/{id}/delete", custG(bk, "user.backups", true, s.destinationDelete))
	mux.Handle("POST /my/backups/policy", custG(bk, "user.backups", true, s.backupPolicySave))
	mux.Handle("POST /my/backups/run", custG(bk, "user.backups", true, s.backupNow))
	mux.Handle("POST /my/backups/oauth/start", custG(bk, "user.backups", true, s.oauthStart))
	mux.Handle("GET /my/backups/runs/{id}/restore", custG(bk, "user.backups", false, s.restorePage))
	mux.Handle("POST /my/backups/runs/{id}/restore", custG(bk, "user.backups", true, s.restoreRequest))
	mail := gate{feature: "mail", changes: true}
	mux.Handle("GET /my/mail", custG(mail, "user.mail", false, s.mailPage))
	mux.Handle("POST /my/mail", custG(mail, "user.mail", true, s.mailCreate))
	mux.Handle("GET /my/mail/{id}", custG(mail, "user.mail", false, s.mailDomainPage))
	mux.Handle("POST /my/mail/{id}/delete", custG(mail, "user.mail", true, s.mailDomainDelete))
	mux.Handle("POST /my/mail/{id}/mailboxes", custG(mail, "user.mail", true, s.mailboxCreate))
	mux.Handle("POST /my/mail/{id}/mailboxes/{mid}/password", custG(mail, "user.mail", true, s.mailboxPassword))
	mux.Handle("POST /my/mail/{id}/mailboxes/{mid}/webmail", custG(mail, "user.mail", true, s.mailboxWebmail))
	mux.Handle("POST /my/mail/{id}/mailboxes/{mid}/delete", custG(mail, "user.mail", true, s.mailboxDelete))
	mux.Handle("POST /my/mail/{id}/aliases", custG(mail, "user.mail", true, s.aliasCreate))
	mux.Handle("POST /my/mail/{id}/aliases/{aid}/delete", custG(mail, "user.mail", true, s.aliasDelete))
	mux.Handle("GET /my/security", custG(gate{}, "user.security", false, s.securityPage))
	mux.Handle("POST /my/security/passkeys/options", custG(passkeys, "user.security", true, s.passkeyRegisterOptions))
	mux.Handle("POST /my/security/passkeys", custG(passkeys, "user.security", true, s.passkeyRegister))
	mux.Handle("POST /my/security/passkeys/{id}/delete", custG(gate{}, "user.security", true, s.passkeyDelete))
	mux.Handle("POST /my/security/password/disable", custG(passkeys, "user.security", true, s.passwordDisable))
	mux.Handle("POST /my/security/password", custG(gate{}, "user.security", true, s.passwordReset))
	mux.Handle("POST /my/security/tokens", custG(gate{feature: "api"}, "user.security", true, s.tokensCreate))
	mux.Handle("POST /my/security/tokens/{id}/revoke", custG(gate{}, "user.security", true, s.tokenRevoke))

	// Admin Security Center, Event Hooks/Alerts, White-Label Branding & Login Captcha
	mux.Handle("GET /firewall", adminG("admin.firewall", false, s.firewallPage))
	mux.Handle("POST /firewall/rules", adminG("admin.firewall", true, s.firewallRuleCreate))
	mux.Handle("POST /firewall/rules/{id}/delete", adminG("admin.firewall", true, s.firewallRuleDelete))
	mux.Handle("POST /firewall/sync", adminG("admin.firewall", true, s.firewallSync))
	mux.Handle("POST /firewall/crowdsec", adminG("admin.firewall", true, s.crowdsecAction))
	mux.Handle("GET /integrations", adminG("admin.integrations", false, s.integrationsPage))
	mux.Handle("POST /integrations/hooks", adminG("admin.integrations", true, s.hookCreate))
	mux.Handle("POST /integrations/hooks/{id}/delete", adminG("admin.integrations", true, s.hookDelete))
	mux.Handle("POST /integrations/hooks/{id}/test", adminG("admin.integrations", true, s.hookTest))
	mux.Handle("POST /integrations/notifications", adminG("admin.integrations", true, s.notificationCreate))
	mux.Handle("POST /integrations/notifications/{id}/delete", adminG("admin.integrations", true, s.notificationDelete))
	mux.Handle("POST /integrations/notifications/{id}/test", adminG("admin.integrations", true, s.notificationTest))
	mux.Handle("GET /branding", adminG("admin.branding", false, s.brandingPage))
	mux.Handle("POST /branding/brand", adminG("admin.branding", true, s.brandingSave))
	mux.Handle("POST /branding/captcha", adminG("admin.branding", true, s.captchaSave))
	mux.Handle("GET /server/profile", adminG("admin.profile", false, s.serverProfilePage))
	mux.Handle("POST /server/profile", adminG("admin.profile", true, s.serverProfileSave))
	mux.Handle("POST /server/php", adminG("admin.profile", true, s.serverPHPSave))
	mux.Handle("POST /wordpress/cve/sync", adminG("admin.wordpress", true, s.adminSyncWPVulnFeed))
	mux.Handle("GET /server/updates", adminG("admin.updates", false, s.serverUpdatesPage))
	mux.Handle("GET /server/updates/logs", adminG("admin.updates", false, s.serverUpdatesLogs))
	mux.Handle("POST /server/updates/channel", adminG("admin.updates", true, s.serverUpdatesSetChannel))
	mux.Handle("POST /server/updates/policy", adminG("admin.updates", true, s.serverUpdatesSetPolicy))
	mux.Handle("POST /server/updates/apply", adminG("admin.updates", true, s.serverUpdatesApply))
	mux.Handle("GET /monitor", adminG("admin.monitor", false, s.monitorPage))
	mux.Handle("GET /monitor/partial", adminG("admin.monitor", false, s.monitorPartial))
	mux.Handle("POST /monitor/service", adminG("admin.monitor", true, s.monitorServiceAction))
	mux.Handle("POST /monitor/check", adminG("admin.monitor", true, s.monitorRunCheck))
	mux.Handle("POST /monitor/policy", adminG("admin.monitor", true, s.monitorSavePolicy))
	mux.Handle("POST /monitor/pushover", adminG("admin.monitor", true, s.monitorSavePushover))
	mux.Handle("GET /mail/queue", adminG("admin.mail_queue", false, s.mailQueuePage))
	mux.Handle("POST /mail/queue/action", adminG("admin.mail_queue", true, s.mailQueueAction))
	mux.Handle("GET /dns/cluster", adminG("admin.dns_cluster", false, s.dnsClusterPage))
	mux.Handle("POST /dns/cluster", adminG("admin.dns_cluster", true, s.dnsClusterAdd))
	mux.Handle("POST /dns/cluster/{id}/delete", adminG("admin.dns_cluster", true, s.dnsClusterDelete))
	mux.Handle("POST /dns/cluster/sync", adminG("admin.dns_cluster", true, s.dnsClusterSync))
	mux.HandleFunc("POST /webhooks/git/{id}/{token}", s.gitWebhookPush)

	// Register feature routes consistently across admin, reseller, and customer areas.
	registerSharedExtras := func(prefix string, isUser bool, sitesR, sitesW, dbR, dbW, dnsR, dnsW, mailW, secW func(http.HandlerFunc) http.Handler) {
		pick := func(adminID, userID string) string {
			if isUser {
				return userID
			}
			return adminID
		}
		mux.Handle("GET "+prefix+"/ssl", sitesR(s.requireNavGate(pick("admin.ssl", "user.ssl"), false, s.sslStatusPage)))
		mux.Handle("GET "+prefix+"/sites/{id}/ssl", sitesR(s.requireNavGate(pick("admin.ssl", "user.ssl"), false, s.siteSSLPage)))
		mux.Handle("POST "+prefix+"/sites/{id}/ssl/csr", sitesW(s.requireNavGate(pick("admin.ssl", "user.ssl"), true, s.siteSSLCSR)))
		mux.Handle("POST "+prefix+"/sites/{id}/ssl/custom", sitesW(s.requireNavGate(pick("admin.ssl", "user.ssl"), true, s.siteSSLCustom)))
		mux.Handle("POST "+prefix+"/sites/{id}/ssl/dns01", sitesW(s.requireNavGate(pick("admin.ssl", "user.ssl"), true, s.siteSSLDNS01)))
		mux.Handle("POST "+prefix+"/sites/{id}/ssl/autossl", sitesW(s.requireNavGate(pick("admin.ssl", "user.ssl"), true, s.siteSSLRunAutoSSL)))
		mux.Handle("POST "+prefix+"/sites/{id}/ssl/exclude", sitesW(s.requireNavGate(pick("admin.ssl", "user.ssl"), true, s.siteSSLExcludeToggle)))
		mux.Handle("POST "+prefix+"/sites/{id}/ssl/revert", sitesW(s.requireNavGate(pick("admin.ssl", "user.ssl"), true, s.siteSSLRevert)))
		mux.Handle("POST "+prefix+"/sites/{id}/ssl/verify-ip", sitesW(s.requireNavGate(pick("admin.ssl", "user.ssl"), true, s.siteSSLVerifyIPToggle)))
		mux.Handle("POST "+prefix+"/sites/{id}/dns-provider", sitesW(s.requireNavGate(pick("admin.sites", "user.sites"), true, s.siteSetDNSProvider)))
		mux.Handle("POST "+prefix+"/sites/{id}/tls", sitesW(s.requireNavGate(pick("admin.ssl", "user.ssl"), true, s.siteTLSUpdate)))
		mux.Handle("POST "+prefix+"/sites/{id}/suspend", sitesW(s.requireNavGate(pick("admin.sites", "user.sites"), true, s.sitesSuspend(true))))
		mux.Handle("POST "+prefix+"/sites/{id}/unsuspend", sitesW(s.requireNavGate(pick("admin.sites", "user.sites"), true, s.sitesSuspend(false))))
		mux.Handle("POST "+prefix+"/sites/{id}/waf", sitesW(s.requireNavGate(pick("admin.sites", "user.sites"), true, s.siteWAFAdvancedSave)))
		mux.Handle("POST "+prefix+"/sites/{id}/redirect", sitesW(s.requireNavGate(pick("admin.sites", "user.sites"), true, s.siteRedirectSave)))
		mux.Handle("POST "+prefix+"/sites/{id}/preview", sitesW(s.requireNavGate(pick("admin.sites", "user.sites"), true, s.sitePreviewAdd)))
		mux.Handle("GET "+prefix+"/sites/{id}/logs", sitesR(s.requireNavGate(pick("admin.sites", "user.sites"), false, s.siteLogsPage)))

		mux.Handle("GET "+prefix+"/apps", sitesR(s.requireNavGate(pick("admin.app_runtimes", "user.apps"), false, s.appsPage)))
		mux.Handle("POST "+prefix+"/apps/cms", sitesW(s.requireNavGate(pick("admin.app_runtimes", "user.apps"), true, s.appInstallCMS)))
		mux.Handle("POST "+prefix+"/apps/runtime", sitesW(s.requireNavGate(pick("admin.app_runtimes", "user.apps"), true, s.appCreateRuntime)))
		mux.Handle("POST "+prefix+"/apps/scan", sitesW(s.requireNavGate(pick("admin.app_runtimes", "user.apps"), true, s.appsScan)))
		mux.Handle("POST "+prefix+"/apps/{id}/start", sitesW(s.requireNavGate(pick("admin.app_runtimes", "user.apps"), true, s.appRuntimeAction("start_runtime", "active"))))
		mux.Handle("POST "+prefix+"/apps/{id}/stop", sitesW(s.requireNavGate(pick("admin.app_runtimes", "user.apps"), true, s.appRuntimeAction("stop_runtime", "stopped"))))
		mux.Handle("POST "+prefix+"/apps/{id}/restart", sitesW(s.requireNavGate(pick("admin.app_runtimes", "user.apps"), true, s.appRuntimeAction("restart_runtime", "active"))))
		mux.Handle("POST "+prefix+"/apps/{id}/delete", sitesW(s.requireNavGate(pick("admin.app_runtimes", "user.apps"), true, s.appDelete)))

		mux.Handle("GET "+prefix+"/git", sitesR(s.requireNavGate(pick("admin.git", "user.git"), false, s.gitPage)))
		mux.Handle("POST "+prefix+"/git", sitesW(s.requireNavGate(pick("admin.git", "user.git"), true, s.gitRepoCreate)))
		mux.Handle("POST "+prefix+"/git/{id}/deploy", sitesW(s.requireNavGate(pick("admin.git", "user.git"), true, s.gitRepoDeploy)))
		mux.Handle("POST "+prefix+"/git/{id}/delete", sitesW(s.requireNavGate(pick("admin.git", "user.git"), true, s.gitRepoDelete)))

		mux.Handle("GET "+prefix+"/wordpress", sitesR(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), false, s.wordpressPage)))
		mux.Handle("POST "+prefix+"/wordpress/install", sitesW(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), true, s.wordpressInstall)))
		mux.Handle("POST "+prefix+"/wordpress/update", sitesW(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), true, s.wordpressUpdate)))
		mux.Handle("POST "+prefix+"/wordpress/clone", sitesW(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), true, s.wordpressClone)))
		mux.Handle("POST "+prefix+"/wordpress/wpcli", sitesW(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), true, s.wordpressCLI)))
		mux.Handle("POST "+prefix+"/wordpress/autologin", sitesW(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), true, s.wordpressAutoLogin)))
		mux.Handle("POST "+prefix+"/wordpress/scan", sitesR(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), true, s.wordpressScan)))
		mux.Handle("POST "+prefix+"/wordpress/flag", sitesW(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), true, s.wordpressToggleFlag)))
		mux.Handle("POST "+prefix+"/wordpress/push-staging", sitesW(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), true, s.wordpressPushStaging)))
		mux.Handle("POST "+prefix+"/wordpress/presets", sitesW(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), true, s.wordpressPresetSave)))
		mux.Handle("POST "+prefix+"/wordpress/presets/apply", sitesW(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), true, s.wordpressPresetApply)))
		mux.Handle("POST "+prefix+"/wordpress/presets/{id}/delete", sitesW(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), true, s.wordpressPresetDelete)))
		mux.Handle("POST "+prefix+"/wordpress/cve/scan", sitesW(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), true, s.wordpressCVEScanNow)))
		mux.Handle("POST "+prefix+"/wordpress/cve/schedule", sitesW(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), true, s.wordpressCVESchedule)))
		mux.Handle("POST "+prefix+"/wordpress/cve/findings/{fid}", sitesW(s.requireNavGate(pick("admin.wordpress", "user.wordpress"), true, s.wordpressCVEFindingAction)))

		mux.Handle("GET "+prefix+"/databases/{id}/studio", dbR(s.requireNavGate(pick("admin.databases", "user.databases"), false, s.dbStudioPage)))
		mux.Handle("POST "+prefix+"/databases/{id}/studio/query", dbW(s.requireNavGate(pick("admin.databases", "user.databases"), true, s.dbStudioQuery)))
		mux.Handle("POST "+prefix+"/databases/{id}/studio/import", dbW(s.requireNavGate(pick("admin.databases", "user.databases"), true, s.dbStudioImport)))
		mux.Handle("GET "+prefix+"/databases/{id}/studio/export", dbR(s.requireNavGate(pick("admin.databases", "user.databases"), false, s.dbStudioExport)))
		mux.Handle("POST "+prefix+"/databases/{id}/phpmyadmin", dbW(s.requireNavGate(pick("admin.databases", "user.databases"), true, s.databasePhpMyAdminLaunch)))
		mux.Handle("POST "+prefix+"/databases/{id}/phpmyadmin/stop", dbW(s.requireNavGate(pick("admin.databases", "user.databases"), true, s.databasePhpMyAdminStop)))
		mux.Handle("POST "+prefix+"/databases/users/{id}/remote-hosts", dbW(s.requireNavGate(pick("admin.databases", "user.databases"), true, s.databaseRemoteHostAdd)))
		mux.Handle("GET "+prefix+"/databases/processes", dbR(s.requireNavGate(pick("admin.databases", "user.databases"), false, s.databaseProcessesLoad)))
		mux.Handle("POST "+prefix+"/databases/processes", dbW(s.requireNavGate(pick("admin.databases", "user.databases"), true, s.databaseProcessesLoad)))

		mux.Handle("GET "+prefix+"/dns/providers", dnsR(s.requireNavGate(pick("admin.dns_providers", "user.dns_providers"), false, s.dnsProvidersPage)))
		mux.Handle("POST "+prefix+"/dns/providers", dnsW(s.requireNavGate(pick("admin.dns_providers", "user.dns_providers"), true, s.dnsProviderCreate)))
		mux.Handle("POST "+prefix+"/dns/providers/{id}/test", dnsW(s.requireNavGate(pick("admin.dns_providers", "user.dns_providers"), true, s.dnsProviderTest)))
		mux.Handle("POST "+prefix+"/dns/providers/{id}/rotate", dnsW(s.requireNavGate(pick("admin.dns_providers", "user.dns_providers"), true, s.dnsProviderRotate)))
		mux.Handle("POST "+prefix+"/dns/providers/{id}/default", dnsW(s.requireNavGate(pick("admin.dns_providers", "user.dns_providers"), true, s.dnsProviderSetDefault)))
		mux.Handle("POST "+prefix+"/dns/providers/{id}/delete", dnsW(s.requireNavGate(pick("admin.dns_providers", "user.dns_providers"), true, s.dnsProviderDelete)))
		mux.Handle("POST "+prefix+"/dns/{id}/provider", dnsW(s.requireNavGate(pick("admin.dns_zones", "user.dns"), true, s.dnsZoneSetProvider)))
		mux.Handle("POST "+prefix+"/dns/{id}/sync", dnsW(s.requireNavGate(pick("admin.dns_zones", "user.dns"), true, s.dnsZoneSyncNow)))
		mux.Handle("POST "+prefix+"/dns/{id}/apply-template", dnsW(s.requireNavGate(pick("admin.dns_zones", "user.dns"), true, s.dnsTemplateApply)))
		mux.Handle("GET "+prefix+"/dns/{id}/export", dnsW(s.requireNavGate(pick("admin.dns_zones", "user.dns"), false, s.dnsZoneExport)))
		mux.Handle("GET "+prefix+"/dns/{id}/export.csv", dnsW(s.requireNavGate(pick("admin.dns_zones", "user.dns"), false, s.dnsZoneExportCSV)))
		mux.Handle("GET "+prefix+"/dns/{id}/export.json", dnsW(s.requireNavGate(pick("admin.dns_zones", "user.dns"), false, s.dnsZoneExportJSON)))
		mux.Handle("POST "+prefix+"/dns/{id}/import", dnsW(s.requireNavGate(pick("admin.dns_zones", "user.dns"), true, s.dnsZoneImport)))
		mux.Handle("POST "+prefix+"/dns/{id}/reset", dnsW(s.requireNavGate(pick("admin.dns_zones", "user.dns"), true, s.dnsZoneReset)))
		mux.Handle("POST "+prefix+"/dns/{id}/tlsa", dnsW(s.requireNavGate(pick("admin.dns_zones", "user.dns"), true, s.dnsRecordTLSA)))
		mux.Handle("POST "+prefix+"/dns/{id}/ddns", dnsW(s.requireNavGate(pick("admin.dns_zones", "user.dns"), true, s.dnsDDNSCreate)))
		mux.Handle("POST "+prefix+"/dns/{id}/ddns/{tid}/delete", dnsW(s.requireNavGate(pick("admin.dns_zones", "user.dns"), true, s.dnsDDNSDelete)))

		mux.Handle("POST "+prefix+"/mail/{id}/catchall", mailW(s.requireNavGate(pick("admin.mail_domains", "user.mail"), true, s.mailCatchAll)))
		mux.Handle("POST "+prefix+"/mail/{id}/deliverability", mailW(s.requireNavGate(pick("admin.mail_domains", "user.mail"), true, s.mailDeliverabilityCheck)))
		mux.Handle("GET "+prefix+"/mail/{id}/tracking", mailW(s.requireNavGate(pick("admin.mail_domains", "user.mail"), false, s.mailTrackingPage)))
		mux.Handle("POST "+prefix+"/mail/{id}/spam", mailW(s.requireNavGate(pick("admin.mail_domains", "user.mail"), true, s.mailSpamSave)))
		mux.Handle("POST "+prefix+"/mail/{id}/webmail-client", mailW(s.requireNavGate(pick("admin.mail_domains", "user.mail"), true, s.mailDomainWebmailSave)))
		mux.Handle("POST "+prefix+"/mail/{id}/mailboxes/{mid}/autoresponder", mailW(s.requireNavGate(pick("admin.mail_domains", "user.mail"), true, s.mailAutoresponderSave)))
		mux.Handle("GET "+prefix+"/mail/{id}/mailboxes/{mid}/sieve", mailW(s.requireNavGate(pick("admin.mail_domains", "user.mail"), false, s.mailboxSievePage)))
		mux.Handle("POST "+prefix+"/mail/{id}/mailboxes/{mid}/sieve", mailW(s.requireNavGate(pick("admin.mail_domains", "user.mail"), true, s.mailboxSieveCreate)))
		mux.Handle("POST "+prefix+"/mail/{id}/mailboxes/{mid}/sieve/{sid}/toggle", mailW(s.requireNavGate(pick("admin.mail_domains", "user.mail"), true, s.mailboxSieveToggle)))
		mux.Handle("POST "+prefix+"/mail/{id}/mailboxes/{mid}/sieve/{sid}/delete", mailW(s.requireNavGate(pick("admin.mail_domains", "user.mail"), true, s.mailboxSieveDelete)))
		mux.Handle("POST "+prefix+"/mail/{id}/migrate", mailW(s.requireNavGate(pick("admin.mail_domains", "user.mail"), true, s.mailMigrateStart)))

		mux.Handle("GET "+prefix+"/api-docs", secW(s.requireNavGate(pick("admin.api_docs", "user.api_docs"), false, s.apiDocsPage)))
		mux.Handle("POST "+prefix+"/security/totp/begin", secW(s.requireNavGate(pick("admin.security", "user.security"), true, s.totpBegin)))
		mux.Handle("POST "+prefix+"/security/totp/confirm", secW(s.requireNavGate(pick("admin.security", "user.security"), true, s.totpConfirm)))
		mux.Handle("POST "+prefix+"/security/totp/disable", secW(s.requireNavGate(pick("admin.security", "user.security"), true, s.totpDisable)))
	}
	registerAccountExtras := func(base string, isUser bool, webW, filesW, sftpR, sftpW, cronR, cronW, malR, malW func(http.HandlerFunc) http.Handler) {
		pick := func(adminID, userID string) string {
			if isUser {
				return userID
			}
			return adminID
		}
		mux.Handle("POST "+base+"/web/php", webW(s.requireNavGate(pick("admin.web", "user.web"), true, s.webPHPIni)))
		mux.Handle("POST "+base+"/web/php/site", webW(s.requireNavGate(pick("admin.web", "user.web"), true, s.webPHPSite)))
		mux.Handle("POST "+base+"/web/php/cli", webW(s.requireNavGate(pick("admin.web", "user.web"), true, s.webPHPCLI)))
		mux.Handle("POST "+base+"/files/repair", filesW(s.requireNavGate(pick("admin.files", "user.files"), true, s.filesRepair)))
		mux.Handle("POST "+base+"/files/clipboard", filesW(s.requireNavGate(pick("admin.files", "user.files"), true, s.filesClipboard)))
		mux.Handle("POST "+base+"/files/paste", filesW(s.requireNavGate(pick("admin.files", "user.files"), true, s.filesPaste)))

		mux.Handle("GET "+base+"/sftp", sftpR(s.requireNavGate(pick("admin.sftp", "user.sftp"), false, s.sftpPage)))
		mux.Handle("POST "+base+"/sftp/toggle", sftpW(s.requireNavGate(pick("admin.sftp", "user.sftp"), true, s.sftpToggle)))
		mux.Handle("POST "+base+"/sftp/password", sftpW(s.requireNavGate(pick("admin.sftp", "user.sftp"), true, s.sftpPassword)))
		mux.Handle("POST "+base+"/sftp/keys", sftpW(s.requireNavGate(pick("admin.sftp", "user.sftp"), true, s.sftpKeyAdd)))
		mux.Handle("POST "+base+"/sftp/keys/{kid}/delete", sftpW(s.requireNavGate(pick("admin.sftp", "user.sftp"), true, s.sftpKeyDelete)))

		mux.Handle("GET "+base+"/terminal", sftpR(s.requireNavGate(pick("admin.terminal", "user.terminal"), false, s.terminalPage)))
		mux.Handle("GET "+base+"/terminal/ws", sftpW(s.requireNavGate(pick("admin.terminal", "user.terminal"), true, s.terminalWS)))

		mux.Handle("GET "+base+"/cron", cronR(s.requireNavGate(pick("admin.cron", "user.cron"), false, s.cronPage)))
		mux.Handle("POST "+base+"/cron", cronW(s.requireNavGate(pick("admin.cron", "user.cron"), true, s.cronCreate)))
		mux.Handle("POST "+base+"/cron/{cid}/toggle", cronW(s.requireNavGate(pick("admin.cron", "user.cron"), true, s.cronToggle)))
		mux.Handle("POST "+base+"/cron/{cid}/delete", cronW(s.requireNavGate(pick("admin.cron", "user.cron"), true, s.cronDelete)))

		mux.Handle("GET "+base+"/malware", malR(s.requireNavGate(pick("admin.cve_scanner", "user.malware"), false, s.malwarePage)))
		mux.Handle("POST "+base+"/malware/scan", malW(s.requireNavGate(pick("admin.cve_scanner", "user.malware"), true, s.malwareScanNow)))
		mux.Handle("POST "+base+"/malware/schedule", malW(s.requireNavGate(pick("admin.cve_scanner", "user.malware"), true, s.malwareSchedule)))
		mux.Handle("POST "+base+"/malware/findings/{fid}", malW(s.requireNavGate(pick("admin.cve_scanner", "user.malware"), true, s.malwareFindingAction)))
	}

	registerSharedExtras("", false, s.admin, s.admin, s.admin, s.admin, s.admin, s.admin, s.admin, s.admin)
	registerAccountExtras("/accounts/{id}", false, s.admin, s.admin, s.admin, s.admin, s.admin, s.admin, s.admin, s.admin)
	registerSharedExtras("/r", false, s.reseller, s.reseller, s.reseller, s.reseller, s.reseller, s.reseller, s.reseller, s.reseller)
	registerAccountExtras("/r/accounts/{id}", false, s.reseller, s.reseller, s.reseller, s.reseller, s.reseller, s.reseller, s.reseller, s.reseller)

	wrap := func(g gate) func(http.HandlerFunc) http.Handler {
		return func(h http.HandlerFunc) http.Handler { return s.customer(g, h) }
	}
	registerSharedExtras("/my", true, wrap(gate{feature: "domains"}), wrap(sites), wrap(gate{feature: "databases"}), wrap(dbs), wrap(gate{feature: "dns"}), wrap(dns), wrap(mail), wrap(gate{}))
	registerAccountExtras("/my", true,
		wrap(sites), wrap(filesWrite),
		wrap(gate{feature: "sftp"}), wrap(gate{feature: "sftp", changes: true}),
		wrap(gate{feature: "cron"}), wrap(gate{feature: "cron", changes: true}),
		wrap(gate{}), wrap(gate{changes: true}),
	)

	mux.Handle("POST /mail/security", adminG("admin.mail_domains", true, s.mailSecuritySave))
	mux.Handle("POST /mail/scan-abuse", adminG("admin.mail_domains", true, s.mailScanAbuse))
	mux.Handle("POST /mail/quarantine/{qid}/release", adminG("admin.mail_domains", true, s.mailQuarantineRelease))
	mux.Handle("POST /mail/incidents/{id}/rescan", adminG("admin.mail_domains", true, s.mailIncidentRescan))
	mux.Handle("POST /mail/incidents/{id}/findings/{fid}/quarantine", adminG("admin.mail_domains", true, s.mailIncidentQuarantine))
	mux.Handle("POST /r/mail/incidents/{id}/rescan", resellerG("admin.mail_domains", true, s.mailIncidentRescan))
	mux.Handle("POST /r/mail/incidents/{id}/findings/{fid}/quarantine", resellerG("admin.mail_domains", true, s.mailIncidentQuarantine))

	// One-click backup endpoints (instant remote snapshot + streaming .tar.gz archive download).
	mux.Handle("POST /accounts/{id}/backup", adminG("admin.backups_restore", true, s.backupAccountOneClick))
	mux.Handle("POST /accounts/{id}/backup/download", adminG("admin.backups_restore", true, s.backupAccountDownload))
	mux.Handle("POST /backups/one-click", adminG("admin.backups_restore", true, s.backupAccountOneClick))
	mux.Handle("POST /backups/download", adminG("admin.backups_restore", true, s.backupAccountDownload))
	mux.Handle("POST /r/accounts/{id}/backup", resellerG("admin.backups_restore", true, s.backupAccountOneClick))
	mux.Handle("POST /r/accounts/{id}/backup/download", resellerG("admin.backups_restore", true, s.backupAccountDownload))
	mux.Handle("POST /my/backups/one-click", custG(bk, "user.backups", true, s.backupAccountOneClick))
	mux.Handle("POST /my/backups/download", custG(gate{feature: "backups"}, "user.backups", false, s.backupAccountDownload))

	// JSON API: bearer tokens only (see api.go).
	mux.Handle("GET /api/v1/me", s.api(readOf(""), s.apiMe))
	mux.HandleFunc("GET /api/v1/openapi.json", s.apiOpenAPIJSON)
	mux.HandleFunc("GET /api/v1/openapi.yaml", s.apiOpenAPIYAML)
	mux.Handle("GET /api/v1/sites", s.api(readOf("domains"), s.apiSites))
	mux.Handle("POST /api/v1/sites", s.api(modifyOf("domains"), s.apiSiteCreate))
	mux.Handle("POST /api/v1/sites/{id}/cache", s.api(modifyOf("domains"), s.apiSiteCache))
	mux.Handle("POST /api/v1/sites/{id}/firewall", s.api(modifyOf("domains"), s.apiSiteFirewall))
	mux.Handle("POST /api/v1/sites/{id}/waf", s.api(modifyOf("domains"), s.apiSiteWAFAdvanced))
	mux.Handle("POST /api/v1/sites/{id}/tls", s.api(modifyOf("domains"), s.apiSiteTLS))
	mux.Handle("POST /api/v1/sites/{id}/redirect", s.api(modifyOf("domains"), s.apiSiteRedirect))
	mux.Handle("POST /api/v1/sites/{id}/ssl/csr", s.api(modifyOf("domains"), s.apiSiteCSRGenerate))
	mux.Handle("POST /api/v1/sites/{id}/ssl/custom", s.api(modifyOf("domains"), s.apiSiteCustomSSL))
	mux.Handle("POST /api/v1/sites/{id}/webserver", s.api(modifyOf("domains"), s.apiSiteWebServer))
	mux.Handle("POST /api/v1/sites/{id}/suspend", s.api(modifyOf("domains"), s.apiSiteSuspend(true)))
	mux.Handle("POST /api/v1/sites/{id}/unsuspend", s.api(modifyOf("domains"), s.apiSiteSuspend(false)))
	mux.Handle("GET /api/v1/sites/{id}/logs", s.api(readOf("domains"), s.apiSiteLogs))
	mux.Handle("DELETE /api/v1/sites/{id}", s.api(fullOf("domains"), s.apiSiteDelete))
	mux.Handle("GET /api/v1/apps/catalog", s.api(readOf("domains"), s.apiAppsCatalog))
	mux.Handle("GET /api/v1/apps", s.api(readOf("domains"), s.apiAppsList))
	mux.Handle("POST /api/v1/apps", s.api(modifyOf("domains"), s.apiAppCreate))
	mux.Handle("POST /api/v1/apps/scan", s.api(modifyOf("domains"), s.apiAppsScan))
	mux.Handle("POST /api/v1/apps/{id}/start", s.api(modifyOf("domains"), s.apiAppRuntimeAction("start_runtime", "active")))
	mux.Handle("POST /api/v1/apps/{id}/stop", s.api(modifyOf("domains"), s.apiAppRuntimeAction("stop_runtime", "stopped")))
	mux.Handle("POST /api/v1/apps/{id}/restart", s.api(modifyOf("domains"), s.apiAppRuntimeAction("restart_runtime", "active")))
	mux.Handle("DELETE /api/v1/apps/{id}", s.api(fullOf("domains"), s.apiAppDelete))
	mux.Handle("GET /api/v1/git", s.api(readOf("domains"), s.apiGitList))
	mux.Handle("POST /api/v1/git", s.api(modifyOf("domains"), s.apiGitCreate))
	mux.Handle("POST /api/v1/git/{id}/deploy", s.api(modifyOf("domains"), s.apiGitDeploy))
	mux.Handle("DELETE /api/v1/git/{id}", s.api(fullOf("domains"), s.apiGitDelete))
	mux.Handle("POST /api/v1/wordpress/scan", s.api(readOf("domains"), s.apiWPScan))
	mux.Handle("POST /api/v1/wordpress/debug", s.api(modifyOf("domains"), s.apiWPFlag("debug")))
	mux.Handle("POST /api/v1/wordpress/maintenance", s.api(modifyOf("domains"), s.apiWPFlag("maintenance")))
	mux.Handle("GET /api/v1/mail", s.api(readOf("mail"), s.apiMailList))
	mux.Handle("GET /api/v1/mail/{id}/deliverability", s.api(readOf("mail"), s.apiMailDeliverability))
	mux.Handle("GET /api/v1/mail/{id}/tracking", s.api(readOf("mail"), s.apiMailTracking))
	mux.Handle("GET /api/v1/mail/queue", s.api(adminOnly(readOf("accounts")), s.apiMailQueueList))
	mux.Handle("POST /api/v1/mail/queue", s.api(adminOnly(modifyOf("accounts")), s.apiMailQueueAction))
	mux.Handle("GET /api/v1/dns/zones", s.api(readOf("dns"), s.apiDNSZonesList))
	mux.Handle("POST /api/v1/dns/zones", s.api(modifyOf("dns"), s.apiDNSZoneCreate))
	mux.Handle("GET /api/v1/dns/cluster", s.api(adminOnly(readOf("accounts")), s.apiDNSClusterList))
	mux.Handle("POST /api/v1/dns/cluster", s.api(adminOnly(modifyOf("accounts")), s.apiDNSClusterAdd))
	mux.Handle("DELETE /api/v1/dns/cluster/{id}", s.api(adminOnly(fullOf("accounts")), s.apiDNSClusterDelete))
	mux.Handle("GET /api/v1/cron", s.api(readOf("cron"), s.apiCronList))
	mux.Handle("POST /api/v1/cron", s.api(modifyOf("cron"), s.apiCronCreate))
	mux.Handle("GET /api/v1/backups/runs", s.api(readOf("backups"), s.apiBackupRunsList))
	mux.Handle("GET /api/v1/databases", s.api(readOf("databases"), s.apiDatabases))
	mux.Handle("POST /api/v1/databases", s.api(modifyOf("databases"), s.apiDatabaseCreate))
	mux.Handle("DELETE /api/v1/databases/{id}", s.api(fullOf("databases"), s.apiDatabaseDelete))
	mux.Handle("GET /api/v1/database-users", s.api(readOf("databases"), s.apiDatabaseUsers))
	mux.Handle("POST /api/v1/database-users", s.api(modifyOf("databases"), s.apiDatabaseUserCreate))
	mux.Handle("POST /api/v1/database-users/{id}/remote-hosts", s.api(modifyOf("databases"), s.apiDBRemoteHostAdd))
	mux.Handle("POST /api/v1/database-users/{id}/password", s.api(fullOf("databases"), s.apiDatabaseUserPassword))
	mux.Handle("DELETE /api/v1/database-users/{id}", s.api(fullOf("databases"), s.apiDatabaseUserDelete))
	mux.Handle("GET /api/v1/accounts", s.api(readOf("accounts"), s.apiAccounts))
	mux.Handle("POST /api/v1/accounts", s.api(modifyOf("accounts"), s.apiAccountCreate))
	mux.Handle("GET /api/v1/accounts/{id}", s.api(readOf("accounts"), s.apiAccount))
	mux.Handle("POST /api/v1/accounts/{id}/suspend", s.api(modifyOf("accounts"), s.apiAccountSuspend))
	mux.Handle("POST /api/v1/accounts/{id}/unsuspend", s.api(modifyOf("accounts"), s.apiAccountUnsuspend))
	mux.Handle("POST /api/v1/accounts/{id}/plan", s.api(modifyOf("accounts"), s.apiAccountPlan))
	mux.Handle("POST /api/v1/accounts/{id}/password", s.api(fullOf("accounts"), s.apiAccountPassword))
	mux.Handle("DELETE /api/v1/accounts/{id}", s.api(fullOf("accounts"), s.apiAccountTerminate))
	mux.Handle("GET /api/v1/firewall/rules", s.api(adminOnly(readOf("accounts")), s.apiFirewallRules))
	mux.Handle("POST /api/v1/firewall/rules", s.api(adminOnly(modifyOf("accounts")), s.apiFirewallRuleCreate))
	mux.Handle("DELETE /api/v1/firewall/rules/{id}", s.api(adminOnly(fullOf("accounts")), s.apiFirewallRuleDelete))
	mux.Handle("GET /api/v1/hooks", s.api(adminOnly(readOf("accounts")), s.apiHooksList))
	mux.Handle("POST /api/v1/hooks", s.api(adminOnly(modifyOf("accounts")), s.apiHookCreate))
	mux.Handle("POST /api/v1/hooks/{id}/test", s.api(adminOnly(modifyOf("accounts")), s.apiHookTest))
	mux.Handle("DELETE /api/v1/hooks/{id}", s.api(adminOnly(fullOf("accounts")), s.apiHookDelete))
	mux.Handle("GET /api/v1/notifications", s.api(adminOnly(readOf("accounts")), s.apiNotificationsList))
	mux.Handle("POST /api/v1/notifications", s.api(adminOnly(modifyOf("accounts")), s.apiNotificationCreate))
	mux.Handle("POST /api/v1/notifications/{id}/test", s.api(adminOnly(modifyOf("accounts")), s.apiNotificationTest))
	mux.Handle("DELETE /api/v1/notifications/{id}", s.api(adminOnly(fullOf("accounts")), s.apiNotificationDelete))
	mux.Handle("GET /api/v1/branding", s.api(adminOnly(readOf("accounts")), s.apiBrandingGet))
	mux.Handle("PUT /api/v1/branding", s.api(adminOnly(modifyOf("accounts")), s.apiBrandingSave))
	mux.Handle("GET /api/v1/security/captcha", s.api(adminOnly(readOf("accounts")), s.apiCaptchaGet))
	mux.Handle("PUT /api/v1/security/captcha", s.api(adminOnly(modifyOf("accounts")), s.apiCaptchaSave))
	mux.Handle("GET /api/v1/system/services", s.api(adminOnly(readOf("accounts")), s.apiSystemServices))
	mux.Handle("GET /api/v1/plans", s.api(readOf("plans"), s.apiPlans))
	// Billing provisioning API: HMAC-signed by a billing integration (see provisioning.go).
	mux.Handle("GET /api/v1/provisioning/ping", s.billing(s.provPing))
	mux.Handle("POST /api/v1/provisioning/accounts", s.billing(s.provCreate))
	mux.Handle("GET /api/v1/provisioning/accounts/{external_id}", s.billing(s.provGet))
	mux.Handle("POST /api/v1/provisioning/accounts/{external_id}/suspend", s.billing(s.provSuspend))
	mux.Handle("POST /api/v1/provisioning/accounts/{external_id}/unsuspend", s.billing(s.provUnsuspend))
	mux.Handle("PUT /api/v1/provisioning/accounts/{external_id}/plan", s.billing(s.provPlan))
	mux.Handle("PUT /api/v1/provisioning/accounts/{external_id}/password", s.billing(s.provPassword))
	mux.Handle("PUT /api/v1/provisioning/accounts/{external_id}/identity", s.billing(s.provUpdateAccount))
	mux.Handle("POST /api/v1/provisioning/accounts/{external_id}/login-link", s.billing(s.provLoginLink))
	mux.Handle("DELETE /api/v1/provisioning/accounts/{external_id}", s.billing(s.provTerminate))
	mux.Handle("/api/v1/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonError(w, http.StatusNotFound, "No such API endpoint.")
	}))

	return mux
}

func securityHeaders(secure bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "+
			"frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if secure {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func cacheStatic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache") // TODO: content-hashed asset URLs + long max-age
		next.ServeHTTP(w, r)
	})
}

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ sessions

func (s *Server) cookieName() string {
	if s.opt.CookieSecure {
		return "__Host-op_session" // requires Secure + Path=/ + no Domain
	}
	return "op_session"
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: token, Path: "/",
		HttpOnly: true, Secure: s.opt.CookieSecure, SameSite: http.SameSiteStrictMode,
		MaxAge: int(s.opt.SessionAbsolute.Seconds()),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.opt.CookieSecure, SameSite: http.SameSiteStrictMode,
	})
}

// csrfToken is derived from the secret session token: unforgeable without the cookie,
// and needs no server-side storage.
func csrfToken(sessionToken string) string {
	sum := sha256.Sum256([]byte("ultrapanel-csrf:" + sessionToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type viewer struct {
	Principal  paneldb.Principal
	session    string
	CSRF       string
	SignedInAt time.Time
	// ViaLink: the session came from a billing login link.
	ViaLink bool
	// Account is set for customers: their own account, plan and usage.
	Account *paneldb.CustomerAccount
	// Reseller is set for resellers: their package and usage.
	Reseller *paneldb.Reseller
	// Base is the URL prefix of the viewer's area: "" for admins, "/my" for customers,
	// "/r" for resellers.
	Base string
	// via is how the request came in, for the audit log: "ui" (session) or "api" (token).
	via string
	// token is the API token of an API request.
	token *paneldb.APIToken
	// billing is the billing integration of a provisioning request.
	billing *paneldb.BillingIntegration
}

// nav is the page key for a page of the viewer's area ("sites" or "my/sites").
// render turns it back into the page's URL.
func (v *viewer) nav(name string) string {
	return strings.TrimPrefix(v.Base+"/"+name, "/")
}

// scope is the set of accounts the viewer may see and change.
func (v *viewer) scope() paneldb.Scope {
	switch {
	case v.Account != nil:
		return paneldb.OnlyAccount(v.Account.ID)
	case v.Reseller != nil:
		return paneldb.OnlyReseller(v.Reseller.ID)
	case v.Principal.Kind == "admin":
		return paneldb.AllAccounts
	}
	return paneldb.Scope{} // matches nothing
}

// IsAdmin: the viewer is an administrator (the provider).
func (v *viewer) IsAdmin() bool { return v.Principal.Kind == "admin" }

type ctxKey struct{}

func viewerFrom(ctx context.Context) *viewer {
	v, _ := ctx.Value(ctxKey{}).(*viewer)
	return v
}

// homeOf is where a principal of this kind lands after signing in.
func homeOf(kind string) string {
	switch kind {
	case "user":
		return "/my"
	case "reseller":
		return "/r"
	}
	return "/"
}

// admin requires an active admin session and, for unsafe methods, a valid CSRF token.
func (s *Server) admin(h http.HandlerFunc) http.Handler { return s.area("admin", gate{}, h) }

// signedIn accepts anyone signed in (sign-out).
func (s *Server) signedIn(h http.HandlerFunc) http.Handler { return s.area("", gate{}, h) }

// customer requires an active customer session with an account. The gate adds a plan
// feature the route needs and whether it changes hosting resources (refused while the
// account is suspended, moving or terminating).
func (s *Server) customer(g gate, h http.HandlerFunc) http.Handler { return s.area("user", g, h) }

// reseller requires an active reseller session.
func (s *Server) reseller(h http.HandlerFunc) http.Handler { return s.area("reseller", gate{}, h) }

type gate struct {
	feature string // must be in the plan's feature set ("" = none)
	changes bool   // changes hosting resources
}

// area loads the session's principal and checks it may use this part of the panel.
// kind is "admin", "user", "reseller", or "" for any of them.
func (s *Server) area(kind string, g gate, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		c, err := r.Cookie(s.cookieName())
		if err != nil || c.Value == "" {
			s.toLogin(w, r)
			return
		}
		sess, err := s.db.TouchSession(ctx, c.Value, s.opt.SessionIdle)
		if err != nil {
			if !errors.Is(err, paneldb.ErrNotFound) {
				s.serverError(w, r, err)
				return
			}
			s.clearSessionCookie(w)
			s.toLogin(w, r)
			return
		}
		endSession := func() {
			s.db.DeleteSession(ctx, c.Value)
			s.clearSessionCookie(w)
			s.toLogin(w, r)
		}
		p, err := s.db.PrincipalByID(ctx, sess.PrincipalID)
		if err != nil || !canSignIn(p) {
			endSession()
			return
		}
		if kind != "" && p.Kind != kind {
			// Signed in, but this is the other area: send them home, keep the session.
			s.redirect(w, r, homeOf(p.Kind))
			return
		}
		v := &viewer{Principal: p, session: c.Value, CSRF: csrfToken(c.Value), SignedInAt: sess.CreatedAt, ViaLink: sess.ViaLink}
		if sess.ViaLink {
			v.SignedInAt = time.Time{} // a login link never counts as a recent sign-in
		}
		if p.Kind == "user" {
			acct, err := s.db.AccountOfPrincipal(ctx, p.ID)
			if errors.Is(err, paneldb.ErrNotFound) {
				endSession() // the account is gone
				return
			}
			if err != nil {
				s.serverError(w, r, err)
				return
			}
			v.Account, v.Base = &acct, "/my"
		}
		if p.Kind == "reseller" {
			rs, err := s.db.ResellerByID(ctx, p.ID)
			if errors.Is(err, paneldb.ErrNotFound) {
				endSession()
				return
			}
			if err != nil {
				s.serverError(w, r, err)
				return
			}
			v.Reseller, v.Base = &rs, "/r"
		}
		unsafe := r.Method != http.MethodGet && r.Method != http.MethodHead
		if unsafe {
			got := r.Header.Get("X-CSRF-Token")
			if got == "" && strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
				r.Body = http.MaxBytesReader(w, r.Body, 34<<20)
				_ = r.ParseMultipartForm(4 << 20)
				got = r.FormValue("csrf_token")
			} else if got == "" {
				got = r.PostFormValue("csrf_token")
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(v.CSRF)) != 1 {
				http.Error(w, "invalid CSRF token", http.StatusForbidden)
				return
			}
		}
		r = r.WithContext(context.WithValue(ctx, ctxKey{}, v))
		if a := v.Account; a != nil {
			if g.feature != "" && !a.Has(g.feature) {
				s.blocked(w, r, "Your plan doesn't include this. Ask your hosting provider if you need it.")
				return
			}
			if g.changes && unsafe && !a.Writable() {
				s.blocked(w, r, "Your account is "+a.Status+", so changes are paused. Contact your hosting provider.")
				return
			}
		}
		h(w, r)
	})
}

// blocked tells a customer why a page or change isn't available to them.
func (s *Server) blocked(w http.ResponseWriter, r *http.Request, msg string) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		jsonError(w, http.StatusForbidden, msg)
		return
	}
	s.render(w, r, http.StatusForbidden, "blocked", page{Title: "Not available", Error: msg})
}

// redirect sends the browser elsewhere, also from an htmx request.
func (s *Server) redirect(w http.ResponseWriter, r *http.Request, to string) {
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", to)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) toLogin(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", "/login")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	s.opt.Logger.Error("request failed", "path", r.URL.Path, "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

// clientIP uses the socket peer. Phase 2 slice 1 trusts no proxy headers.
func clientIP(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func (s *Server) audit(r *http.Request, action, targetKind, targetID string, details any) {
	if s.db == nil {
		return
	}
	actor, via := "", "ui"
	if v := viewerFrom(r.Context()); v != nil {
		actor = v.Principal.ID
		if v.via != "" {
			via = v.via
		}
		// Which token or billing integration made the change.
		switch {
		case v.token != nil:
			details = withDetail(details, "token", v.token.ID)
		case v.billing != nil:
			details = withDetail(details, "integration", v.billing.Name)
		}
	}
	if err := s.db.Audit(r.Context(), paneldb.AuditEntry{
		ActorID: actor, Via: via, IP: clientIP(r), Action: action,
		TargetKind: targetKind, TargetID: targetID, Details: details,
	}); err != nil {
		s.opt.Logger.Error("audit write failed", "action", action, "err", err)
	}
}

// withDetail adds key to an audit details map (or makes one).
func withDetail(details any, key, value string) any {
	switch m := details.(type) {
	case map[string]any:
		m[key] = value
	case map[string]string:
		m[key] = value
	case nil:
		return map[string]string{key: value}
	}
	return details
}
