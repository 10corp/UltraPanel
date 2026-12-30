// Package webstack renders the web-node configuration:
//
//   - the edge: Caddy with Coraza WAF (OWASP CRS) and CrowdSec HTTP Bouncer (caddy.go)
//   - the origin: per site an Nginx or Apache (mpm_event + live .htaccess) vhost on loopback (nginx.go, apache.go)
//   - Vinyl Cache 9.1.1 LTS between the two, for accounts and sites that enable it (vinyl.go)
//   - rootless Podman Quadlet units per tenant: PHP-FPM and Valkey 9.0.9 (quadlet.go)
//
// Everything here is pure (values in, text out). Every value that reaches a config file is
// first checked against a strict charset, so a spec can't inject directives.
package webstack

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Who listens where. Only Caddy (:80/:443) is public. panel-api uses 8090, CrowdSec LAPI 8080, panel-agent 7443.
const (
	CaddyAdminAddr     = "127.0.0.1:2019"
	CrowdSecLAPIAddr   = "127.0.0.1:8080"
	CrowdSecAppSecAddr = "127.0.0.1:7422"

	VinylAddr      = "127.0.0.1:6081" // Caddy sends cached sites here
	VinylAdminAddr = "127.0.0.1:6082"
	// VinylPurgeAddr accepts PURGE and BAN only. PHP containers reach it, as their own
	// 127.0.0.1:6081, and nothing else on this server's loopback.
	VinylPurgeAddr = "127.0.0.1:6083"

	OriginNginxAddr  = "127.0.0.1:8081"
	OriginApacheAddr = "127.0.0.1:8082"

	// TenantWebBasePort..TenantWebBasePort+TenantWebPortSpan-1 is the per-tenant loopback
	// port range mapped into each tenant's rootless up-web container (below Linux's
	// ephemeral ip_local_port_range 32768..60999 and above privileged ports < 1024).
	TenantWebBasePort = 10000
	TenantWebPortSpan = 20000

	HealthPath = "/__ultrapanel_healthz" // answered with 204 by both origins and edge
)

// ValidAppPort reports whether port is allowed for a tenant's reverse-proxied runtime app.
// Control-plane, edge, caching, DB, mail, DNS, CrowdSec, up-web (10000..29999), and
// phpMyAdmin (30000..31999) ports are strictly forbidden to prevent host loopback SSRF.
func ValidAppPort(port uint32) bool {
	if port < 3000 || port > 9999 {
		return false
	}
	switch {
	case port == 3306, port == 3307, // MySQL / Percona
		port == 5432, port == 5433, // PostgreSQL
		port == 5672,                 // AMQP
		port >= 6000 && port <= 6100, // X11 / Vinyl Cache admin & purge (6081..6083)
		port == 6379, port == 6380,   // Valkey / Redis
		port >= 7420 && port <= 7450, // CrowdSec AppSec (7422) / panel-agent (7443)
		port >= 8000 && port <= 8100, // CrowdSec LAPI (8080) / Nginx / Apache / PDNS (8089) / panel-api (8090)
		port >= 9000 && port <= 9500: // PHP-FPM / Prometheus / MinIO
		return false
	}
	return true
}

// TenantWebPort returns the deterministic host loopback port for a tenant's rootless
// Nginx/Apache container.
func TenantWebPort(uid uint32) int {
	if uid < MinUID {
		return TenantWebBasePort
	}
	return TenantWebBasePort + int((uid-MinUID)%TenantWebPortSpan)
}

// TenantOriginAddr returns 127.0.0.1:<TenantWebPort(uid)> where Caddy and Vinyl Cache
// reach that tenant's rootless web server container.
func TenantOriginAddr(uid uint32) string {
	return fmt.Sprintf("127.0.0.1:%d", TenantWebPort(uid))
}

// Web servers a site or account can choose for its origin.
const (
	Nginx  = "nginx"
	Apache = "apache"
)

// MinUID is the first tenant's user id. Tenants' SELinux categories count from it.
const MinUID = 100000

// Paths are the host locations the renderers use. Defaults suit EL10's packages.
type Paths struct {
	TenantRoot    string // /srv/tenants
	CertDir       string // /etc/ultrapanel/certs
	ACMEWebroot   string // /var/lib/ultrapanel/acme-webroot (served at /.well-known/acme-challenge/)
	CaddyDir      string // /etc/caddy/ultrapanel, imported by /etc/caddy/Caddyfile
	NginxDir      string // /etc/nginx/ultrapanel, included by nginx.conf
	ApacheDir     string // /etc/httpd/ultrapanel, included by httpd.conf
	VinylDir      string // /etc/vinyl
	TenantConfDir string // /etc/ultrapanel/tenants: one folder per tenant (root's, readable by the tenant)
	TenantRunDir  string // /run/tenants: one folder per tenant (t<uid>) with its sockets
	QuadletDir    string // /etc/containers/systemd/users (root's; rootless units per uid)
	LogDir        string // /var/log/ultrapanel/web (includes Coraza WAF JSON logs for CrowdSec)
	SuspendedDir  string // static page served for suspended sites
	WebRoot       string // root folder of the rootless web server containers; "{server}" is replaced with "nginx" or "apache"
	PHPRoot       string // root folder of the PHP containers; "{version}" is replaced with e.g. "8.4"
	ValkeyRoot    string // root folder of the Valkey 9 containers
	// RelayDir holds one folder per tenant with its msmtp file for PHP mail, mounted
	// read-only at /etc/ultrapanel/relay in the tenant's PHP containers.
	RelayDir string
	// MySQLSocketDir, when set (nodes with the db role), is mounted read-only at the same
	// path in every PHP container, so PHP reaches the local Percona MySQL 9.7 over its unix socket.
	// Use a directory that holds only the socket, e.g. /run/mysqld.
	MySQLSocketDir string
	// Coraza WAF OWASP Core Rule Set files, used by Caddy edge.
	CRSSetup, CRSRules string
}

func DefaultPaths() Paths {
	return Paths{
		TenantRoot: "/srv/tenants", CertDir: "/etc/ultrapanel/certs", ACMEWebroot: "/var/lib/ultrapanel/acme-webroot",
		CaddyDir: "/etc/caddy/ultrapanel", NginxDir: "/etc/nginx/ultrapanel", ApacheDir: "/etc/httpd/ultrapanel",
		VinylDir: "/etc/vinyl", TenantConfDir: "/etc/ultrapanel/tenants", TenantRunDir: "/run/tenants",
		QuadletDir: "/etc/containers/systemd/users", LogDir: "/var/log/ultrapanel/web",
		SuspendedDir: "/var/lib/ultrapanel/suspended", WebRoot: "/var/lib/ultrapanel/web/{server}",
		PHPRoot:    "/var/lib/ultrapanel/php-fpm/{version}",
		ValkeyRoot: "/var/lib/ultrapanel/valkey/current", RelayDir: "/etc/ultrapanel/relay",
		CRSSetup: "/etc/caddy/coraza/crs-setup.conf", CRSRules: "/usr/share/coraza-crs/rules",
	}
}

func (p Paths) Home(uid uint32) string { return path.Join(p.TenantRoot, fmt.Sprint(uid)) }

// Docroot is the site's folder on this server.
func (p Paths) Docroot(s Site) string { return path.Join(p.Home(s.UID), s.Docroot) }

func (p Paths) EdgeFile(domain string) string { return path.Join(p.CaddyDir, "sites", domain+".caddy") }

// OriginFile is the site's vhost behind the edge, for one of the web servers.
func (p Paths) OriginFile(server, domain string) string {
	if server == Nginx {
		return path.Join(p.NginxDir, "origin", domain+".conf")
	}
	return path.Join(p.ApacheDir, "sites", domain+".conf")
}

func (p Paths) CertFiles(domain string) (cert, key string) {
	d := path.Join(p.CertDir, domain)
	return path.Join(d, "fullchain.pem"), path.Join(d, "privkey.pem")
}

func (p Paths) RelayTenantDir(uid uint32) string    { return path.Join(p.RelayDir, fmt.Sprint(uid)) }
func (p Paths) TenantConf(uid uint32) string        { return path.Join(p.TenantConfDir, fmt.Sprint(uid)) }
func (p Paths) TenantWebDir(uid uint32) string      { return path.Join(p.TenantConf(uid), "web") }
func (p Paths) TenantWebSitesDir(uid uint32) string { return path.Join(p.TenantWebDir(uid), "sites") }
func (p Paths) TenantWebMainConf(uid uint32) string {
	return path.Join(p.TenantWebDir(uid), "main.conf")
}
func (p Paths) TenantWebFastCGI(uid uint32) string {
	return path.Join(p.TenantWebDir(uid), "fastcgi.conf")
}
func (p Paths) TenantOriginFile(uid uint32, domain string) string {
	return path.Join(p.TenantWebSitesDir(uid), domain+".conf")
}
func (p Paths) TenantRun(uid uint32) string {
	return path.Join(p.TenantRunDir, fmt.Sprintf("t%d", uid))
}

// PHPSocket is where the web server reaches a tenant's PHP.
func (p Paths) PHPSocket(uid uint32, version string) string {
	return path.Join(p.TenantRun(uid), "php-fpm", "php"+PHPTag(version)+".sock")
}

// PHPINIDir returns the per-container mounted php-ini directory holding php-fpm.ini and php-cli.ini.
func (p Paths) PHPINIDir(uid uint32, version string) string {
	return path.Join(p.TenantConf(uid), "php-ini-"+PHPTag(version))
}

// WAFFiles are what Coraza WAF needs on the server (OWASP Core Rule Set). All must be there.
func (p Paths) WAFFiles() []string {
	return []string{p.CRSSetup, path.Join(p.CRSRules, "REQUEST-901-INITIALIZATION.conf"),
		path.Join(p.CRSRules, "REQUEST-949-BLOCKING-EVALUATION.conf")}
}

// WAFLog is where a site's matched requests are logged in JSON for CrowdSec ingestion.
func (p Paths) WAFLog(domain string) string { return path.Join(p.LogDir, domain+".firewall.log") }

// BasicAuthUser configures Caddy HTTP Basic Authentication for a site.
type BasicAuthUser struct {
	Username   string
	BcryptHash string
}

// Site is the validated subset of a DomainSpec the renderers need.
type Site struct {
	ID                string
	AccountID         string
	UID               uint32
	Name              string
	Aliases           []string
	Docroot           string // relative to the tenant home
	PHPVersion        string // "" = static
	HSTS              bool
	NoForceHTTPS      bool   // false (default): HTTP->HTTPS 301 redirect; true: allow plain HTTP
	MinTLS            string // "" or "1.2" (default), or "1.3"
	RedirectTo        string
	Suspended         bool
	Vinyl             bool     // use the account's Vinyl Cache
	WAF               string   // "" or "off", "detect", "on" (Coraza WAF at Caddy edge)
	WAFParanoia       int      // 0 or 1 (default), up to 4 (OWASP CRS paranoia level)
	WAFExcept         []uint32 // Core Rule Set rules left out
	BlockedUserAgents []string // substrings matched case-insensitively in User-Agent
	BasicAuth         []BasicAuthUser
	NginxRules        string      // the customer's own rules, as typed; only for Nginx origins
	WebServer         string      // "" = inherit Account.WebServer, or "nginx" / "apache"
	AppPort           uint32      // 0 = standard PHP/static origin; 1024..65535 = loopback runtime app container
	PHPIni            PHPSettings // Website-specific PHP directives (overrides account & platform global)
}

// EffectiveWebServer returns the origin web server serving this site.
func (s Site) EffectiveWebServer(a Account) string {
	if s.WebServer != "" {
		return s.WebServer
	}
	return a.withDefaults().WebServer
}

// Account is what the renderers need to know about a site's account.
type Account struct {
	ID        string
	UID       uint32
	WebServer string // Nginx (default) or Apache
	MailHost  string // optional local mail server hostname mapped via pasta/AddHost for PHP SMTP/IMAP TLS
	Suspended bool
	Vinyl     VinylSettings
	ValkeyMB  int // 0: off
	// PHP and limits, from the plan. 0 means the default (PHP) or no limit (the others).
	PHPChildren, UploadMB   int
	MemoryMB, CPUMillicores int
	TasksMax, IOPSLimit     int // cgroups v2 PIDs & IOPS limits (0 = default/unlimited)
	PHPIni                  PHPSettings
	PHPCLISettings          PHPSettings
	PlatformPHPGlobal       map[string]string
	PlatformPHPCLI          map[string]string
}

// Names are all host names of the site, the primary one first.
func (s Site) Names() []string { return append([]string{s.Name}, s.Aliases...) }

// Served reports whether the site has content of its own. The suspended page and a redirect
// come from the edge alone.
func (s Site) Served() bool { return !s.Suspended && s.RedirectTo == "" }

// Firewalled reports whether requests to the site need Coraza WAF inspection at the edge.
func (s Site) Firewalled() bool { return (s.WAF == "detect" || s.WAF == "on") && s.Served() }

// ValidWAFException: rules that look at requests. Leaving out the set-up rules (901) or the
// one that blocks (949) would quietly turn the firewall off.
func ValidWAFException(id uint32) bool { return id >= 911000 && id <= 948999 }

var (
	reDomain   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	reSegment  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`) // no leading dot: no "..", no hidden dirs
	reRedirect = regexp.MustCompile(`^https://[a-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/%-]*)?$`)
	rePHP      = regexp.MustCompile(`^(7\.4|8\.[0-6])$`)
	reID       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reHostPath = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)
	reSafeUA   = regexp.MustCompile(`^[A-Za-z0-9._/+ -]{2,64}$`)
	reAuthUser = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
	reBcrypt   = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$`)
)

// ErrInvalid wraps every validation failure.
var ErrInvalid = errors.New("webstack: invalid")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// ValidDomain reports whether name is a lowercase FQDN we accept.
func ValidDomain(name string) bool { return len(name) <= 253 && reDomain.MatchString(name) }

// ValidDocroot reports whether p is a safe path relative to the tenant home.
func ValidDocroot(p string) bool {
	if p == "" || len(p) > 255 || strings.HasPrefix(p, "/") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if !reSegment.MatchString(seg) {
			return false
		}
	}
	return true
}

// ValidPHP reports whether v looks like a PHP version we can run ("8.4").
func ValidPHP(v string) bool { return rePHP.MatchString(v) }

// ValidRedirect reports whether u is an absolute https URL with a plain charset.
func ValidRedirect(u string) bool {
	if len(u) > 500 || !reRedirect.MatchString(u) {
		return false
	}
	p, err := url.Parse(u)
	return err == nil && ValidDomain(p.Hostname())
}

// validHostPath: panel-owned paths come from the agent's settings; they end up in many
// files, so they are held to plain names.
func validHostPath(p string) bool { return reHostPath.MatchString(p) && path.Clean(p) == p }

// Validate checks a site before anything is rendered. Its Nginx rules are checked when
// they are rendered.
func (s Site) Validate() error {
	switch {
	case !reID.MatchString(s.ID):
		return invalid("resource id")
	case s.UID < MinUID:
		return invalid("unix_uid %d below the tenant range", s.UID)
	case !ValidDomain(s.Name):
		return invalid("domain %q", s.Name)
	case !ValidDocroot(s.Docroot):
		return invalid("docroot %q", s.Docroot)
	case s.PHPVersion != "" && !ValidPHP(s.PHPVersion):
		return invalid("php_version %q", s.PHPVersion)
	case s.RedirectTo != "" && !ValidRedirect(s.RedirectTo):
		return invalid("redirect_to %q", s.RedirectTo)
	case len(s.Aliases) > 50:
		return invalid("too many aliases")
	case !slices.Contains([]string{"", "off", "detect", "on"}, s.WAF):
		return invalid("waf %q", s.WAF)
	case len(s.WAFExcept) > 50 || slices.ContainsFunc(s.WAFExcept, func(id uint32) bool { return !ValidWAFException(id) }):
		return invalid("waf_exceptions %v", s.WAFExcept)
	case s.MinTLS != "" && s.MinTLS != "1.2" && s.MinTLS != "1.3":
		return invalid("min_tls %q", s.MinTLS)
	case s.WAFParanoia < 0 || s.WAFParanoia > 4:
		return invalid("waf_paranoia %d", s.WAFParanoia)
	case len(s.BlockedUserAgents) > 50:
		return invalid("too many blocked user agents")
	case len(s.BasicAuth) > 20:
		return invalid("too many basic_auth users")
	case s.WebServer != "" && s.WebServer != Nginx && s.WebServer != Apache:
		return invalid("web_server %q", s.WebServer)
	case s.AppPort != 0 && !ValidAppPort(s.AppPort):
		return invalid("app_port %d is reserved or out of allowed runtime range", s.AppPort)
	}
	for _, ua := range s.BlockedUserAgents {
		if !reSafeUA.MatchString(ua) {
			return invalid("blocked user agent %q", ua)
		}
	}
	for _, ba := range s.BasicAuth {
		if !reAuthUser.MatchString(ba.Username) || !reBcrypt.MatchString(ba.BcryptHash) {
			return invalid("basic_auth credentials for %q", ba.Username)
		}
	}
	for _, a := range s.Aliases {
		if !ValidDomain(a) || a == s.Name {
			return invalid("alias %q", a)
		}
	}
	if err := s.PHPIni.ValidateForScope(PHPScopeSite, 0, true); err != nil {
		return err
	}
	return nil
}

// Limits of what an account may be set to.
const (
	MinValkeyMB, MaxValkeyMB = 32, 4096
	MaxPHPChildren           = 200
	MaxUploadMB              = 128

	defaultPHPChildren = 10
	defaultUploadMB    = 64
	defaultValkeyMB    = 128
)

// withDefaults fills in defaults when omitted.
func (a Account) withDefaults() Account {
	if a.WebServer == "" {
		a.WebServer = Nginx
	}
	if a.PHPChildren == 0 {
		a.PHPChildren = defaultPHPChildren
	}
	if a.UploadMB == 0 {
		a.UploadMB = defaultUploadMB
	}
	return a
}

// Validate checks an account before anything is rendered.
func (a Account) Validate() error {
	a = a.withDefaults()
	switch {
	case !reID.MatchString(a.ID):
		return invalid("account id")
	case a.UID < MinUID:
		return invalid("unix_uid %d below the tenant range", a.UID)
	case a.WebServer != Nginx && a.WebServer != Apache:
		return invalid("web_server %q", a.WebServer)
	case a.MailHost != "" && !ValidDomain(a.MailHost):
		return invalid("mail_host %q", a.MailHost)
	case a.ValkeyMB != 0 && (a.ValkeyMB < MinValkeyMB || a.ValkeyMB > MaxValkeyMB):
		return invalid("valkey max_memory_mb %d", a.ValkeyMB)
	case a.PHPChildren < 1 || a.PHPChildren > MaxPHPChildren:
		return invalid("php max_children %d", a.PHPChildren)
	case a.UploadMB < 1 || a.UploadMB > MaxUploadMB:
		return invalid("php max_upload_mb %d", a.UploadMB)
	case a.MemoryMB < 0 || a.CPUMillicores < 0:
		return invalid("limits")
	}
	if _, err := MCSLevel(a.UID); err != nil {
		return err
	}
	if err := a.PHPIni.ValidateForScope(PHPScopeGlobal, a.MemoryMB, false); err != nil {
		return err
	}
	if err := a.PHPCLISettings.ValidateForScope(PHPScopeCLI, a.MemoryMB, false); err != nil {
		return err
	}
	if len(a.PlatformPHPGlobal) > 0 {
		if _, err := ValidateDirectives(a.PlatformPHPGlobal, PHPScopeGlobal, 0, true); err != nil {
			return err
		}
	}
	if len(a.PlatformPHPCLI) > 0 {
		if _, err := ValidateDirectives(a.PlatformPHPCLI, PHPScopeCLI, 0, true); err != nil {
			return err
		}
	}
	return a.Vinyl.Validate()
}

// PHPTag turns "8.4" into "84".
func PHPTag(v string) string { return strings.ReplaceAll(v, ".", "") }

var reRelayPassword = regexp.MustCompile(`^[A-Za-z0-9_-]{24,128}$`)

// ValidRelayPassword: the panel makes them; nothing that could break the msmtp file.
func ValidRelayPassword(s string) bool { return reRelayPassword.MatchString(s) }

// RenderMSMTP is a tenant's msmtp file: PHP mail goes to the mail node's submission port
// over STARTTLS with the account's relay login. The caller validates host and user.
func RenderMSMTP(host, user, password string) ([]byte, error) {
	if !ValidDomain(host) || strings.ContainsAny(user, " \t\r\n") || !ValidRelayPassword(password) {
		return nil, invalid("msmtp relay %q %q", host, user)
	}
	return fmt.Appendf(nil, `# Managed by panel-agent. Local edits are overwritten.
account relay
host %s
port 587
tls on
tls_starttls on
tls_trust_file system
auth on
user %s
password %s
account default : relay
`, host, user, password), nil
}

const managed = "# Managed by panel-agent. Local edits are overwritten.\n"
