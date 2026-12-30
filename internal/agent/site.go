package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/webstack"
)

const (
	kindDomain = "domain"

	skelIndex = `<!doctype html>
<meta charset="utf-8">
<title>Site ready</title>
<style>body{font:16px system-ui,sans-serif;max-width:36rem;margin:15vh auto;padding:0 1rem;color:#333}</style>
<h1>This site is ready</h1>
<p>Upload your files to replace this page.</p>
`
	suspendedIndex = `<!doctype html>
<meta charset="utf-8">
<title>Site unavailable</title>
<style>body{font:16px system-ui,sans-serif;max-width:36rem;margin:15vh auto;padding:0 1rem;color:#333}</style>
<h1>This site is unavailable</h1>
<p>Please try again in a little while.</p>
`

	// The servers open their logs as root before they drop to their own users, so a reload
	// (and not nginx's reopen signal, which does it as the user) gets them new ones.
	logRotate = `%s/*.log {
	daily
	rotate 14
	maxsize 200M
	compress
	delaycompress
	missingok
	notifempty
	create 0640 root root
	sharedscripts
	postrotate
		/usr/bin/systemctl reload caddy.service >/dev/null 2>&1 || true
	endscript
}
`
)

// errTenantPending is transient: the master retries until the tenant has been applied.
var errTenantPending = errors.New("the site's tenant has not been set up on this node yet")

// SiteReconciler converges what this node serves (ADR-033): per site an edge vhost in Caddy
// (with Coraza WAF and CrowdSec HTTP Bouncer) and an origin vhost in Nginx or Apache, per
// account its rootless Podman containers (PHP-FPM, Valkey 9) and its routes in Vinyl Cache,
// and the certificates.
//
// A change is rendered and checked as a whole first. Then the files are replaced in an order
// in which every step works with the one before it, and each server tests its configuration
// before it loads it. If anything fails, all files go back to what they were.
type SiteReconciler struct {
	Paths    webstack.Paths
	Runner   Runner
	FS       HostFS
	Specs    *SpecStore
	Applied  *AppliedStore
	Certs    *CertManager
	Tenants  *TenantReconciler
	StateDir string // for units.json
	VinylURL string // "http://" + webstack.VinylAddr
	// LockedWebServer enforces mutually exclusive host web engine ("nginx" or "apache").
	LockedWebServer string
	DryRun          bool
	Log             *slog.Logger
	// StartWait is how long a container may take to open its socket; Settle how long a
	// reloaded web server gets before requests are sent to its new vhosts. 0 in tests.
	StartWait, Settle time.Duration
	// OriginAvailable overrides binary availability checks for Nginx and Apache (nil uses ExecRunner lookPath).
	OriginAvailable func(server string) bool

	// ponytail: one change at a time on the whole node. The servers' configuration is shared
	// anyway; only starting containers could run side by side, with a lock per tenant.
	mu sync.Mutex
}

// site is a stored site and the tenant it belongs to.
type site struct {
	webstack.Site
	tenant             string
	acmeSkipIPPrecheck bool
	acmeProxiedDNS     bool
	tlsCustom          bool
}

func (r *SiteReconciler) skelFile() string {
	return path.Join(path.Dir(r.Paths.SuspendedDir), "skel", "index.html")
}

// Init writes what doesn't depend on any site: Caddy, Nginx, Apache, and Vinyl Cache shared files,
// the default page, the suspended page and log rotation. It tests and reloads nothing: it
// is for setup.sh, before the servers start for the first time (panel-agent init-web).
// After that, ConvergeAll keeps these files current.
func (r *SiteReconciler) Init(ctx context.Context) error {
	if err := r.basics(ctx); err != nil {
		return err
	}
	for f, b := range r.shared() {
		if err := r.FS.WriteFile(f, b, 0o644); err != nil {
			return err
		}
	}
	if err := r.FS.WriteFile(r.Paths.VCLFile(), webstack.VCL, 0o644); err != nil {
		return err
	}
	if r.FS.Exists(r.Paths.RoutesVCLFile()) {
		return nil
	}
	b, err := webstack.RenderRoutesVCL(nil)
	if err != nil {
		return err
	}
	if err := r.FS.WriteFile(r.Paths.RoutesVCLFile(), b, 0o640); err != nil {
		return err
	}
	if _, ok := r.Runner.(ExecRunner); ok && !r.DryRun {
		if _, lerr := exec.LookPath("vinyld"); lerr != nil {
			return nil // Vinyl Cache was deselected at install time
		}
	}
	return r.run(ctx, "chgrp", "vinyl", r.Paths.RoutesVCLFile())
}

func (r *SiteReconciler) originAvailable(server string) bool {
	if r.OriginAvailable != nil {
		return r.OriginAvailable(server)
	}
	if r.LockedWebServer != "" && server != r.LockedWebServer {
		return false
	}
	if r.DryRun {
		return true
	}
	if _, ok := r.Runner.(ExecRunner); !ok {
		return true
	}
	return r.FS.Exists(strings.ReplaceAll(r.Paths.WebRoot, "{server}", server))
}

// basics writes the pages and log settings that no server has to load.
func (r *SiteReconciler) basics(ctx context.Context) error {
	for f, b := range map[string][]byte{
		r.skelFile(): []byte(skelIndex),
		path.Join(r.Paths.SuspendedDir, "index.html"): []byte(suspendedIndex),
		"/etc/logrotate.d/ultrapanel-web":             fmt.Appendf(nil, logRotate, r.Paths.LogDir),
	} {
		if old, err := r.FS.ReadFile(f); err == nil && bytes.Equal(old, b) {
			continue
		}
		if err := r.FS.WriteFile(f, b, 0o644); err != nil {
			return err
		}
	}
	return r.run(ctx, "install", "-d", "-m", "0750", "-o", "root", "-g", "root", r.Paths.LogDir)
}

func (r *SiteReconciler) shared() map[string][]byte {
	return r.Paths.CaddyShared()
}

// output runs a short command and returns what it says; "" in a dry run.
func (r *SiteReconciler) output(ctx context.Context, argv ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := r.Runner.Run(ctx, argv)
	if errors.Is(err, ErrDryRun) {
		return "", nil
	}
	return out, err
}

func (r *SiteReconciler) run(ctx context.Context, argv ...string) error {
	_, err := r.output(ctx, argv...)
	return err
}

// undoContext is for putting things back, which must also work when ctx has just ended.
func undoContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
}

// wafInstalled: Coraza OWASP CRS files on disk so Caddy doesn't fail on a missing @include.
func (r *SiteReconciler) wafInstalled() bool {
	return r.DryRun || !slices.ContainsFunc(r.Paths.WAFFiles(), func(f string) bool { return !r.FS.Exists(f) })
}

// ── what this node should serve

func phpSettingsFromProto(phpSpec *agentv1.PHPSpec, directives map[string]string) webstack.PHPSettings {
	if phpSpec == nil && len(directives) == 0 {
		return webstack.PHPSettings{}
	}
	allowFopen := phpSpec.GetAllowUrlFopen()
	res := webstack.PHPSettings{
		MemoryLimitMB:    int(phpSpec.GetMemoryLimitMb()),
		MaxExecutionTime: int(phpSpec.GetMaxExecutionTime()),
		MaxInputVars:     int(phpSpec.GetMaxInputVars()),
		DisplayErrors:    phpSpec.GetDisplayErrors(),
		Timezone:         phpSpec.GetTimezone(),
		EnableExec:       phpSpec.GetEnableExec(),
		Directives:       webstack.MergePHPDirectives(directives),
	}
	if phpSpec != nil && (phpSpec.GetMemoryLimitMb() > 0 || phpSpec.GetMaxExecutionTime() > 0 || phpSpec.GetMaxInputVars() > 0 || phpSpec.GetTimezone() != "") {
		res.AllowURLFopen = &allowFopen
	}
	return res
}

func siteFromSpec(id string, s *agentv1.DomainSpec) site {
	var bas []webstack.BasicAuthUser
	for _, u := range s.GetBasicAuth() {
		bas = append(bas, webstack.BasicAuthUser{Username: u.GetUsername(), BcryptHash: u.GetBcryptHash()})
	}
	sitePHP := s.GetSitePhp()
	return site{
		tenant:             s.GetTenantResourceId(),
		acmeSkipIPPrecheck: s.GetAcmeSkipIpPrecheck(),
		acmeProxiedDNS:     s.GetAcmeProxiedDns(),
		tlsCustom:          s.GetTls() == agentv1.TLSMode_TLS_MODE_CUSTOM,
		Site: webstack.Site{
			ID: id, AccountID: s.GetTenantResourceId(), UID: s.GetUnixUid(), Name: s.GetName(), Aliases: s.GetAliases(), Docroot: s.GetDocroot(),
			PHPVersion: s.GetPhpVersion(), HSTS: s.GetHsts(), NoForceHTTPS: s.GetNoForceHttps(),
			MinTLS: s.GetMinTlsVersion(), RedirectTo: s.GetRedirectTo(), Suspended: s.GetSuspended(),
			Vinyl: s.GetVinyl(), WebServer: s.GetWebServer(), WAF: s.GetWaf(),
			WAFParanoia: int(s.GetWafParanoia()), WAFExcept: s.GetWafExceptions(),
			BlockedUserAgents: s.GetBlockedUserAgents(), BasicAuth: bas, NginxRules: s.GetNginxRules(), AppPort: s.GetAppPort(),
			PHPIni: phpSettingsFromProto(sitePHP, sitePHP.GetGlobalDirectives()),
		},
	}
}

func (r *SiteReconciler) accountFromSpec(id string, s *agentv1.TenantSpec) webstack.Account {
	phpSpec := s.GetPhp()
	a := webstack.Account{ID: id, UID: s.GetUnixUid(), WebServer: s.GetWebServer(), MailHost: s.GetMailRelayHost(), Suspended: s.GetSuspended(),
		PHPChildren: int(phpSpec.GetMaxChildren()), UploadMB: int(phpSpec.GetMaxUploadMb()),
		MemoryMB: int(s.GetLimits().GetMemoryBytes() >> 20), CPUMillicores: int(s.GetLimits().GetCpuMillicores()),
		TasksMax: int(s.GetLimits().GetTasksMax()), IOPSLimit: int(s.GetLimits().GetIopsLimit()),
		PHPIni:            phpSettingsFromProto(phpSpec, phpSpec.GetGlobalDirectives()),
		PHPCLISettings:    webstack.PHPSettings{Directives: webstack.MergePHPDirectives(phpSpec.GetCliDirectives())},
		PlatformPHPGlobal: webstack.MergePHPDirectives(phpSpec.GetPlatformGlobalDirectives()),
		PlatformPHPCLI:    webstack.MergePHPDirectives(phpSpec.GetPlatformCliDirectives()),
	}
	if a.WebServer == "" {
		if r.LockedWebServer != "" {
			a.WebServer = r.LockedWebServer
		} else {
			a.WebServer = webstack.Nginx
		}
	}
	if v := s.GetVinyl(); v != nil {
		a.Vinyl = webstack.VinylSettings{Enabled: v.GetEnabled(), DefaultTTLSeconds: int(v.GetDefaultTtlSeconds()),
			Preset: webstack.VinylPreset(v.GetPreset()), PurgeToken: v.GetPurgeToken(),
			CustomBypassPaths: v.GetBypassPaths(), CustomBypassCookies: v.GetBypassCookies()}
	}
	if s.GetValkey().GetEnabled() {
		a.ValkeyMB = int(s.GetValkey().GetMaxMemoryMb())
		if a.ValkeyMB == 0 {
			a.ValkeyMB = webstack.MinValkeyMB
		}
	}
	return a
}

// world is everything this node should serve.
type world struct {
	accounts map[string]webstack.Account // by tenant resource id
	sites    map[string]site             // by domain resource id
}

// of returns a site as its account's state makes it, and the account bound to the site's UID.
func (w *world) of(id string) (webstack.Site, webstack.Account) {
	s, a := w.sites[id], w.accounts[w.sites[id].tenant]
	s.Suspended = s.Suspended || a.Suspended
	if s.UID >= webstack.MinUID {
		a.UID = s.UID
	}
	return s.Site, a
}

func (w *world) uidsOf(tenant string, baseUID uint32) []uint32 {
	seen := map[uint32]bool{}
	var out []uint32
	add := func(u uint32) {
		if u >= webstack.MinUID && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	add(baseUID)
	for _, sid := range w.sitesOf(tenant) {
		add(w.sites[sid].UID)
	}
	slices.Sort(out)
	return out
}

func (w *world) hasServedOnUID(tenant string, uid uint32) bool {
	for _, sid := range w.sitesOf(tenant) {
		s := w.sites[sid]
		if s.UID == uid && s.Served() {
			return true
		}
	}
	return false
}

func (w *world) hasAnyOnUID(tenant string, uid uint32) bool {
	for _, sid := range w.sitesOf(tenant) {
		if w.sites[sid].UID == uid {
			return true
		}
	}
	return false
}

func (w *world) uidAllSuspended(tenant string, uid uint32) bool {
	hasSite := false
	for _, sid := range w.sitesOf(tenant) {
		s := w.sites[sid]
		if s.UID == uid {
			hasSite = true
			if !s.Suspended {
				return false
			}
		}
	}
	return hasSite
}

func (w *world) sitesOf(tenant string) (ids []string) {
	for id, s := range w.sites {
		if s.tenant == tenant {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

func (r *SiteReconciler) loadSites() (map[string]site, error) {
	ids, err := r.Specs.IDs(kindDomain)
	if err != nil {
		return nil, err
	}
	out := map[string]site{}
	for _, id := range ids {
		var s agentv1.DomainSpec
		if ok, err := r.Specs.Get(kindDomain, id, &s); err != nil || !ok {
			return nil, fmt.Errorf("read stored site %s: %v", id, err)
		}
		out[id] = siteFromSpec(id, &s)
	}
	return out, nil
}

// load reads the stored specs of all tenants that weren't removed, and of all sites.
func (r *SiteReconciler) load() (*world, error) {
	sites, err := r.loadSites()
	if err != nil {
		return nil, err
	}
	ids, err := r.Specs.IDs(kindTenant)
	if err != nil {
		return nil, err
	}
	w := &world{accounts: map[string]webstack.Account{}, sites: sites}
	for _, id := range ids {
		if a, _ := r.Applied.Get(kindTenant, id); a.Deleted {
			continue
		}
		var s agentv1.TenantSpec
		if ok, err := r.Specs.Get(kindTenant, id, &s); err != nil || !ok {
			return nil, fmt.Errorf("read stored tenant %s: %v", id, err)
		}
		w.accounts[id] = r.accountFromSpec(id, &s)
	}
	return w, nil
}

// ── rendering one site

type rendered struct {
	edge, origin []byte // origin is nil for a site that the edge answers alone
	server       string // the origin's web server
	cached       bool
	conds        []*agentv1.Condition
}

// render makes the files of one site. noVinyl says why sites can't be cached, if they can't.
func (r *SiteReconciler) render(w *world, id string, noVinyl error) (rendered, error) {
	s, a := w.of(id)
	out := rendered{server: s.EffectiveWebServer(a)}
	note := func(typ, reason, msg string) { out.conds = append(out.conds, cond(typ, false, reason, msg)) }

	if s.Vinyl && a.Vinyl.Enabled && s.Served() {
		switch {
		case noVinyl != nil:
			note("Cache", "Unavailable", "Vinyl Cache isn't running on this server, so the site is served without the cache")
		case s.LimitsByAddress(a):
			note("Cache", "LimitsByAddress", "The site's Nginx rules let only some addresses in, so it is served without the cache")
		default:
			out.cached = true
		}
	}
	if s.Firewalled() && !r.wafInstalled() {
		note("Firewall", "NotInstalled", "Coraza WAF rules aren't installed on this server, so the site is not protected")
		s.WAF = ""
	}
	var err error
	if s.Served() {
		if !r.originAvailable(out.server) {
			return out, fmt.Errorf("%w: %s is not installed on this node", ErrInvalidSpec, out.server)
		}
		if out.origin, err = r.Paths.RenderOrigin(s, a); err != nil {
			return out, invalidSite(s.Name, err)
		}
	}
	if out.edge, err = r.Paths.RenderEdge(s, a, out.cached); err != nil {
		return out, invalidSite(s.Name, err)
	}
	return out, nil
}

func invalidSite(name string, err error) error {
	if errors.Is(err, webstack.ErrRules) {
		return fmt.Errorf("%w: the Nginx rules of %s: %v", ErrInvalidSpec, name, strings.TrimPrefix(err.Error(), webstack.ErrRules.Error()+": "))
	}
	return fmt.Errorf("%w: %s: %v", ErrInvalidSpec, name, err)
}

// ── switching over

type file struct {
	path string
	data []byte
}

type goneSite struct {
	name string
	uid  uint32
}

// serve makes Caddy, each tenant's rootless up-web container, and Vinyl Cache serve these
// sites, and no longer serve the names in gone. On an error nothing has changed.
func (r *SiteReconciler) serve(ctx context.Context, w *world, ids []string, gone []goneSite, shared bool) (map[string]rendered, error) {
	noVinyl := r.vinylUsable(ctx)
	if noVinyl != nil {
		r.Log.Warn("Vinyl Cache isn't usable; sites are served without it", "err", noVinyl)
	}
	out := map[string]rendered{}
	var origins, edges, none []file
	var oldEdges, oldOrigins []string
	if shared {
		for f, b := range r.shared() {
			edges = append(edges, file{f, b})
		}
	}
	for _, id := range ids {
		v, err := r.render(w, id, noVinyl)
		if err != nil {
			return nil, err
		}
		out[id] = v
		s := w.sites[id]
		edges = append(edges, file{r.Paths.EdgeFile(s.Name), v.edge})
		f := r.Paths.TenantOriginFile(s.UID, s.Name)
		if v.origin != nil {
			origins = append(origins, file{f, v.origin})
		} else {
			oldOrigins = append(oldOrigins, f)
		}
	}
	for _, g := range gone {
		oldEdges = append(oldEdges, r.Paths.EdgeFile(g.name))
		if g.uid >= webstack.MinUID {
			oldOrigins = append(oldOrigins, r.Paths.TenantOriginFile(g.uid, g.name))
		}
	}

	c := &change{fs: r.FS}
	touched := false
	err := func() error {
		// 1. Write new per-tenant site vhosts inside /etc/ultrapanel/tenants/<uid>/web/sites and validate+restart affected up-web containers.
		changed, err := r.replace(ctx, c, w, origins, nil, true)
		touched = touched || changed
		if err != nil {
			return err
		}
		if changed && r.Settle > 0 {
			time.Sleep(r.Settle)
		}
		// 2. Vinyl Cache, routing each account to its tenant's rootless up-web container.
		if noVinyl == nil {
			if err := r.activateVCL(ctx, c, r.vinylAccounts(w)); err != nil {
				return err
			}
			touched = true
		}
		// 3. The Caddy edge.
		changed, err = r.replace(ctx, c, w, edges, oldEdges, true)
		touched = touched || changed
		if err != nil {
			return err
		}
		// 4. Remove site vhosts no longer in use and gently reload affected up-web containers.
		_, err = r.replace(ctx, c, w, none, oldOrigins, false)
		return err
	}()
	if err == nil {
		return out, nil
	}
	if uerr := r.putBack(ctx, c, w, touched, noVinyl == nil); uerr != nil {
		r.Log.Error("putting the web servers' configuration back", "err", uerr)
	}
	return nil, err
}

// replace writes and removes files, then tests and reloads affected Caddy or tenant up-web containers.
func (r *SiteReconciler) replace(ctx context.Context, c *change, w *world, files []file, old []string, strict bool) (changed bool, err error) {
	caddyDirty := false
	tenantWebs := map[uint32]bool{}
	note := func(f string, did bool) {
		if !did {
			return
		}
		if uid, ok := r.tenantUIDOfOrigin(f); ok {
			tenantWebs[uid] = true
		} else if strings.HasPrefix(f, r.Paths.CaddyDir+"/") {
			caddyDirty = true
		}
	}
	for _, f := range files {
		did, err := c.write(f.path, f.data, 0o644)
		if err != nil {
			return true, err
		}
		note(f.path, did)
	}
	for _, f := range old {
		did, err := c.remove(f, 0o644)
		if err != nil {
			return true, err
		}
		note(f, did)
	}
	return caddyDirty || len(tenantWebs) > 0, r.loadConfig(ctx, w, caddyDirty, tenantWebs, strict)
}

func (r *SiteReconciler) caddyFile() string {
	return path.Join(path.Dir(r.Paths.CaddyDir), "Caddyfile")
}

func (r *SiteReconciler) tenantUIDOfOrigin(file string) (uint32, bool) {
	prefix := strings.TrimSuffix(r.Paths.TenantConfDir, "/") + "/"
	if !strings.HasPrefix(file, prefix) {
		return 0, false
	}
	rest := strings.TrimPrefix(file, prefix)
	uidStr, _, ok := strings.Cut(rest, "/")
	if !ok {
		return 0, false
	}
	u, err := strconv.ParseUint(uidStr, 10, 32)
	if err != nil || u < webstack.MinUID {
		return 0, false
	}
	return uint32(u), true
}

// putBack restores the files and reloads affected containers and Caddy.
func (r *SiteReconciler) putBack(ctx context.Context, c *change, w *world, touched, vinyl bool) error {
	ctx, cancel := undoContext(ctx)
	defer cancel()
	caddyDirty := false
	tenantWebs := map[uint32]bool{}
	for _, f := range c.done {
		if strings.HasPrefix(f.path, r.Paths.VinylDir+"/") {
			continue
		}
		if uid, ok := r.tenantUIDOfOrigin(f.path); ok {
			tenantWebs[uid] = true
		} else if strings.HasPrefix(f.path, r.Paths.CaddyDir+"/") {
			caddyDirty = true
		}
	}
	err := c.undo()
	if !touched {
		return err
	}
	if vinyl {
		if routes, rerr := r.FS.ReadFile(r.Paths.RoutesVCLFile()); rerr == nil {
			err = errors.Join(err, hideTokens(r.useVCL(ctx, webstack.VCLName(routes))))
		}
	}
	return errors.Join(err, r.loadConfig(ctx, w, caddyDirty, tenantWebs, false))
}

var reNginxAt = regexp.MustCompile(` in \S*/(?:sites|origin)/([a-z0-9.-]+)\.conf:([0-9]+)`)

func (r *SiteReconciler) engineForUID(w *world, uid uint32) string {
	if r.LockedWebServer != "" {
		return r.LockedWebServer
	}
	if w != nil {
		for _, s := range w.sites {
			if s.UID == uid {
				if a, ok := w.accounts[s.tenant]; ok {
					return s.EffectiveWebServer(a)
				}
				if s.WebServer != "" {
					return s.WebServer
				}
			}
		}
		for _, a := range w.accounts {
			if a.UID == uid && a.WebServer != "" {
				return a.WebServer
			}
		}
	}
	return webstack.Nginx
}

func (r *SiteReconciler) podmanExec(uid uint32, args ...string) []string {
	user := fmt.Sprintf("t%d", uid)
	base := []string{
		"runuser", "-u", user, "--", "env",
		fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", uid),
		"podman", "exec", fmt.Sprintf("%s-%d", webstack.WebUnit, uid),
	}
	return append(base, args...)
}

// loadConfig validates modified tenant up-web configs & Caddy, then reloads/restarts affected units.
func (r *SiteReconciler) loadConfig(ctx context.Context, w *world, caddyDirty bool, tenantWebs map[uint32]bool, strict bool) error {
	var uids []uint32
	for uid := range tenantWebs {
		uids = append(uids, uid)
	}
	slices.Sort(uids)
	if strict {
		for _, uid := range uids {
			srv := r.engineForUID(w, uid)
			if srv == webstack.Nginx {
				if err := r.run(ctx, r.podmanExec(uid, "/usr/sbin/nginx", "-t", "-c", "/etc/ultrapanel/web/main.conf")...); err != nil {
					return fmt.Errorf("Nginx refused its configuration: %w", err)
				}
			} else {
				if err := r.run(ctx, r.podmanExec(uid, "/usr/sbin/httpd", "-t", "-f", "/etc/ultrapanel/web/main.conf")...); err != nil {
					return fmt.Errorf("Apache refused its configuration: %w", err)
				}
			}
		}
	}
	if caddyDirty {
		if err := r.run(ctx, "caddy", "validate", "--config", r.caddyFile()); err != nil {
			return fmt.Errorf("Caddy refused its configuration: %w", err)
		}
	}
	for _, uid := range uids {
		verb := "restart"
		if !strict {
			verb = "try-restart"
		}
		if err := r.systemctl(ctx, uid, verb, webstack.WebUnit+".service"); err != nil {
			return err
		}
	}
	if caddyDirty {
		if err := r.run(ctx, "systemctl", "reload-or-restart", "caddy.service"); err != nil {
			return err
		}
	}
	return nil
}

// Reload has Caddy load renewed certificates.
func (r *SiteReconciler) Reload(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.loadConfig(ctx, nil, true, nil, true)
}

// vinylAccounts are all accounts with sites, also those that don't use the cache: then
// Vinyl Cache already knows where an account's sites are when the edge starts or stops
// sending them there.
func (r *SiteReconciler) vinylAccounts(w *world) []webstack.AccountVinylConfig {
	var out []webstack.AccountVinylConfig
	for id, a := range w.accounts {
		sids := w.sitesOf(id)
		if len(sids) == 0 {
			continue
		}
		if err := a.Validate(); err != nil {
			r.Log.Error("an account Vinyl Cache can't route", "account", id, "err", err)
			continue
		}
		var targets []webstack.SiteVinylTarget
		for _, sid := range sids {
			s := w.sites[sid]
			if s.Served() && s.UID >= webstack.MinUID {
				targets = append(targets, webstack.SiteVinylTarget{SiteID: sid, UID: s.UID})
			}
		}
		out = append(out, webstack.AccountVinylConfig{
			AccountID:     id,
			UID:           a.UID,
			WebServer:     a.WebServer,
			VinylSettings: a.Vinyl,
			Targets:       targets,
		})
	}
	return out
}

// ── one site

func (r *SiteReconciler) validate(id string, s *agentv1.DomainSpec, w *world, deleted bool) (site, error) {
	site := siteFromSpec(id, s)
	if err := site.Validate(); err != nil {
		return site, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	switch s.GetTls() {
	case agentv1.TLSMode_TLS_MODE_ACME_HTTP01, agentv1.TLSMode_TLS_MODE_CUSTOM, agentv1.TLSMode_TLS_MODE_UNSPECIFIED:
	default:
		return site, fmt.Errorf("%w: this agent supports HTTP-01 or custom SSL certificates", ErrInvalidSpec)
	}
	if deleted {
		return site, nil
	}
	if a, _ := r.Applied.Get(kindTenant, site.tenant); a.Deleted {
		return site, fmt.Errorf("%w: the tenant was removed", ErrInvalidSpec)
	}
	_, ok := w.accounts[site.tenant]
	if !ok {
		return site, errTenantPending
	}
	for tid, oa := range w.accounts {
		if tid != site.tenant && oa.UID == site.UID {
			return site, fmt.Errorf("%w: unix_uid %d belongs to another account", ErrInvalidSpec, site.UID)
		}
	}
	// Another site on this node must not share another account's UID or serve the same names.
	for oid, o := range w.sites {
		if oid == id {
			continue
		}
		if o.tenant != site.tenant && o.UID == site.UID {
			return site, fmt.Errorf("%w: unix_uid %d is already used by another account's site", ErrInvalidSpec, site.UID)
		}
		for _, n := range o.Names() {
			if slices.Contains(site.Names(), n) {
				return site, fmt.Errorf("%w: %s is already served by another site on this node", ErrInvalidSpec, n)
			}
		}
	}
	return site, nil
}

func (r *SiteReconciler) ensureSiteUser(ctx context.Context, tenantID string, siteUID uint32, suspended, deleted bool) error {
	if r.Tenants == nil || r.Specs == nil || siteUID < webstack.MinUID {
		return nil
	}
	var tSpec agentv1.TenantSpec
	ok, err := r.Specs.Get(kindTenant, tenantID, &tSpec)
	if err != nil || !ok || siteUID == tSpec.GetUnixUid() {
		return err
	}
	return r.Tenants.ApplySiteUser(ctx, &tSpec, siteUID, suspended, deleted)
}

// SetSiteUsersSFTPPassword updates the one-shot chpasswd SFTP password on every dedicated site UID of tenantID.
func (r *SiteReconciler) SetSiteUsersSFTPPassword(ctx context.Context, tenantID, password string) error {
	if r.Tenants == nil || r.Specs == nil || password == "" {
		return nil
	}
	w, err := r.load()
	if err != nil {
		return err
	}
	a, ok := w.accounts[tenantID]
	if !ok {
		return nil
	}
	var tSpec agentv1.TenantSpec
	okSpec, err := r.Specs.Get(kindTenant, tenantID, &tSpec)
	if err != nil || !okSpec {
		return err
	}
	tSpec.SftpPassword = proto.String(password)
	for _, uid := range w.uidsOf(tenantID, a.UID) {
		if uid == a.UID {
			continue
		}
		if err := r.Tenants.ApplySiteUser(ctx, &tSpec, uid, w.uidAllSuspended(tenantID, uid), false); err != nil {
			return err
		}
	}
	return nil
}

// Apply converges one site and returns its conditions.
func (r *SiteReconciler) Apply(ctx context.Context, id string, spec *agentv1.DomainSpec, deleted bool) ([]*agentv1.Condition, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// A change that has begun is finished or taken back, also if the panel stops waiting.
	ctx = context.WithoutCancel(ctx)

	w, err := r.load()
	if err != nil {
		return nil, err
	}
	site, err := r.validate(id, spec, w, deleted)
	if err != nil {
		return nil, err
	}
	prev, hadPrev := w.sites[id]
	if deleted {
		return r.removeSite(ctx, w, id, site)
	}
	w.sites[id] = site
	account := w.accounts[site.tenant]
	if _, err := r.render(w, id, nil); err != nil { // before anything is touched
		return nil, err
	}
	units, err := r.wantUnitsForUID(account, site.UID, w.sites)
	if err != nil {
		return nil, err
	}
	if err := r.ensureSiteUser(ctx, site.tenant, site.UID, account.Suspended || site.Suspended, false); err != nil {
		return nil, err
	}

	if err := r.prepareTenant(ctx, site.UID); err != nil {
		return nil, err
	}
	user, docroot := fmt.Sprintf("t%d", site.UID), r.Paths.Docroot(site.Site)
	// As the tenant: a symlink planted in the home can't make root write elsewhere.
	if err := r.run(ctx, "runuser", "-u", user, "--", "mkdir", "-p", "--", docroot); err != nil {
		return nil, err
	}
	if err := r.run(ctx, "runuser", "-u", user, "--", "find", docroot, "-maxdepth", "0", "-type", "d", "-empty",
		"-exec", "cp", "-n", "--", r.skelFile(), path.Join(docroot, "index.html"), ";"); err != nil {
		r.Log.Warn("could not place the default index page", "domain", site.Name, "err", err)
	}
	if spec.GetTls() == agentv1.TLSMode_TLS_MODE_CUSTOM && spec.GetCustomCert() != nil {
		if err := r.Certs.InstallCustom(id, site.Name, site.Names(), spec.GetCustomCert().GetFullchainPem(), spec.GetCustomCert().GetPrivkeyPem()); err != nil {
			return nil, err
		}
	} else {
		if err := r.Certs.WantWithOptions(id, site.Name, site.Names(), CertWantOptions{
			SkipIPPrecheck: site.acmeSkipIPPrecheck,
			ProxiedDNS:     site.acmeProxiedDNS,
		}); err != nil {
			return nil, err
		}
	}

	if _, err := r.startUnits(ctx, site.UID, units); err != nil { // Valkey is reported with the account
		return nil, err
	}
	var gone []goneSite
	if hadPrev && prev.Name != site.Name {
		gone = []goneSite{{name: prev.Name, uid: prev.UID}}
	}
	out, err := r.serve(ctx, w, []string{id}, gone, false)
	if err != nil {
		err = blameRules(err, site.Site)
		if !hadPrev { // no certificate for a site that isn't there
			err = errors.Join(err, r.Certs.Forget(id, site.Name))
		} else if !slices.Equal(prev.Names(), site.Names()) {
			err = errors.Join(err, r.Certs.Want(id, prev.Name, prev.Names()))
		}
		return nil, err
	}
	stored := proto.CloneOf(spec)
	if stored.CustomCert != nil {
		// Never store private keys inside SpecStore snapshots on disk; privkey lives in 0600 certs dir.
		stored.CustomCert = proto.CloneOf(stored.CustomCert)
		stored.CustomCert.PrivkeyPem = nil
	}
	if err := r.Specs.Put(kindDomain, id, stored); err != nil {
		return nil, err
	}
	for _, g := range gone {
		if err := r.Certs.Forget(id, g.name); err != nil {
			return nil, err
		}
	}
	if err := r.dropUnits(ctx, site.UID, units); err != nil {
		return nil, err
	}
	if hadPrev && prev.UID != site.UID {
		prevUnits, _ := r.wantUnitsForUID(account, prev.UID, w.sites)
		if err := r.dropUnits(ctx, prev.UID, prevUnits); err != nil {
			return nil, err
		}
	}
	if out[id].cached {
		// Pages from before the change.
		if err := r.clearCache(ctx, site.tenant, site.Names()...); err != nil {
			return nil, err
		}
	}

	ready := r.ready("Applied", "")
	if s, _ := w.of(id); s.Suspended {
		ready = r.ready("Suspended", "serving the suspended page")
	}
	return append([]*agentv1.Condition{ready}, out[id].conds...), nil
}

// blameRules tells apart what the customer has to fix from what a retry may: Nginx itself
// refused something in the rules that the panel's own check let through.
func blameRules(err error, s webstack.Site) error {
	m := reNginxAt.FindStringSubmatch(err.Error())
	if m == nil || m[1] != s.Name || s.NginxRules == "" {
		return err
	}
	msg := reNginxAt.ReplaceAllString(err.Error(), "")
	return fmt.Errorf("%w: the Nginx rules of %s: %s", ErrInvalidSpec, s.Name, msg)
}

func (r *SiteReconciler) removeSite(ctx context.Context, w *world, id string, site site) ([]*agentv1.Condition, error) {
	if prev, ok := w.sites[id]; ok {
		site = prev
	}
	delete(w.sites, id)
	if _, err := r.serve(ctx, w, nil, []goneSite{{name: site.Name, uid: site.UID}}, false); err != nil {
		return nil, err
	}
	if err := r.Certs.Forget(id, site.Name); err != nil {
		return nil, err
	}
	if err := r.Specs.Delete(kindDomain, id); err != nil {
		return nil, err
	}
	var units []unit
	var baseUID uint32
	if a, ok := w.accounts[site.tenant]; ok {
		baseUID = a.UID
		var err error
		if units, err = r.wantUnitsForUID(a, site.UID, w.sites); err != nil {
			return nil, err
		}
	}
	if err := r.dropUnits(ctx, site.UID, units); err != nil {
		return nil, err
	}
	if site.UID != baseUID && !w.hasAnyOnUID(site.tenant, site.UID) {
		if err := r.ensureSiteUser(ctx, site.tenant, site.UID, false, true); err != nil {
			return nil, err
		}
		if err := r.FS.RemoveAll(r.Paths.TenantConf(site.UID)); err != nil {
			return nil, err
		}
	}
	return []*agentv1.Condition{r.ready("Removed", "web server config removed; files in the tenant home are kept")}, nil
}

func (r *SiteReconciler) ready(reason, msg string) *agentv1.Condition {
	if r.DryRun {
		return cond("Ready", true, "DryRun", strings.TrimSpace("config rendered and logged; nothing was changed on this machine. "+msg))
	}
	return cond("Ready", true, reason, msg)
}

// ── one account

// ApplyTenant converges what an account's own settings change: its containers, its web
// server and its cache, for all of its sites. It stores the spec once it is in effect.
func (r *SiteReconciler) ApplyTenant(ctx context.Context, id string, spec *agentv1.TenantSpec, deleted bool) ([]*agentv1.Condition, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ctx = context.WithoutCancel(ctx)

	w, err := r.load()
	if err != nil {
		return nil, err
	}
	a := r.accountFromSpec(id, spec)
	uids := w.uidsOf(id, a.UID)
	if deleted {
		for _, uid := range uids {
			if err := r.dropUnits(ctx, uid, nil); err != nil {
				return nil, err
			}
			if uid != a.UID && r.Tenants != nil {
				if err := r.Tenants.ApplySiteUser(ctx, spec, uid, false, true); err != nil {
					return nil, err
				}
			}
			if err := r.FS.RemoveAll(r.Paths.TenantConf(uid)); err != nil {
				return nil, err
			}
		}
		return nil, r.Specs.Put(kindTenant, id, spec)
	}
	if !a.Suspended && r.LockedWebServer != "" && spec.GetWebServer() != "" && spec.GetWebServer() != r.LockedWebServer {
		return nil, fmt.Errorf("%w: %s is not installed on this node", ErrInvalidSpec, spec.GetWebServer())
	}
	if err := a.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	w.accounts[id] = a
	ids := w.sitesOf(id)
	for _, sid := range ids { // before anything is touched
		if _, err := r.render(w, sid, nil); err != nil {
			return nil, err
		}
	}
	unitsByUID := make(map[uint32][]unit, len(uids))
	var valkey error
	for _, uid := range uids {
		if uid != a.UID && r.Tenants != nil {
			if err := r.Tenants.ApplySiteUser(ctx, spec, uid, w.uidAllSuspended(id, uid), false); err != nil {
				return nil, err
			}
		}
		units, err := r.wantUnitsForUID(a, uid, w.sites)
		if err != nil {
			return nil, err
		}
		unitsByUID[uid] = units
		if !a.Suspended && (uid == a.UID || w.hasAnyOnUID(id, uid)) {
			if err := r.prepareTenant(ctx, uid); err != nil {
				return nil, err
			}
		}
		if vErr, err := r.startUnits(ctx, uid, units); err != nil {
			return nil, err
		} else if vErr != nil {
			valkey = vErr
		}
	}
	var out map[string]rendered
	if len(ids) > 0 {
		if out, err = r.serve(ctx, w, ids, nil, false); err != nil {
			return nil, err
		}
	}
	if err := r.Specs.Put(kindTenant, id, spec); err != nil {
		return nil, err
	}
	for _, uid := range uids {
		if err := r.dropUnits(ctx, uid, unitsByUID[uid]); err != nil {
			return nil, err
		}
	}

	var conds []*agentv1.Condition
	cached := false
	for _, v := range out {
		cached = cached || v.cached
	}
	if cached {
		if err := r.clearCache(ctx, id); err != nil {
			return nil, err
		}
	}
	if a.Vinyl.Enabled && len(ids) > 0 && !cached && !a.Suspended {
		msg := "None of the account's sites uses the cache"
		if err := r.vinylUsable(ctx); err != nil {
			msg = "Vinyl Cache isn't running on this server, so the sites are served without the cache"
		}
		conds = append(conds, cond("Cache", false, "NotInUse", msg))
	}
	switch {
	case valkey != nil:
		conds = append(conds, cond("Valkey", false, "NotRunning", "Valkey didn't start: "+valkey.Error()))
	case a.ValkeyMB > 0 && !a.Suspended:
		conds = append(conds, cond("Valkey", true, "Running", ""))
	}
	return conds, nil
}

// ── the whole node

// ConvergeAll brings the whole node to its stored state. It runs when the agent starts, which
// is also what moves a server from the web stack of an older agent to this one, and every
// hour. A tenant with a problem keeps what it had and doesn't hold up the others.
func (r *SiteReconciler) ConvergeAll(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	w, err := r.load()
	if err != nil {
		return err
	}
	if err := r.checkRecords(w); err != nil {
		return err
	}
	if err := r.basics(ctx); err != nil {
		return err
	}
	var errs error
	fail := func(tenant string, err error) {
		r.Log.Error("bringing a tenant to its stored state", "tenant", tenant, "err", err)
		errs = errors.Join(errs, fmt.Errorf("tenant %s: %w", tenant, err))
	}
	var good, ids []string
	units := map[string]map[uint32][]unit{}
	for _, id := range slices.Sorted(maps.Keys(w.accounts)) {
		err := func() error {
			a := w.accounts[id]
			if err := a.Validate(); err != nil {
				return err
			}
			for _, sid := range w.sitesOf(id) {
				if _, err := r.render(w, sid, nil); err != nil {
					return err
				}
				s := w.sites[sid]
				if !s.tlsCustom {
					if err := r.Certs.WantWithOptions(sid, s.Name, s.Names(), CertWantOptions{
						SkipIPPrecheck: s.acmeSkipIPPrecheck,
						ProxiedDNS:     s.acmeProxiedDNS,
					}); err != nil { // Nginx won't load a vhost without one
						return err
					}
				}
			}
			uids := w.uidsOf(id, a.UID)
			byUID := make(map[uint32][]unit, len(uids))
			var tSpec agentv1.TenantSpec
			hasTSpec := false
			if r.Tenants != nil && r.Specs != nil {
				hasTSpec, _ = r.Specs.Get(kindTenant, id, &tSpec)
			}
			for _, uid := range uids {
				if uid != a.UID && r.Tenants != nil && hasTSpec {
					if err := r.Tenants.ApplySiteUser(ctx, &tSpec, uid, w.uidAllSuspended(id, uid), false); err != nil {
						return err
					}
				}
				want, err := r.wantUnitsForUID(a, uid, w.sites)
				if err != nil {
					return err
				}
				if !a.Suspended && w.hasAnyOnUID(id, uid) {
					if err := r.prepareTenant(ctx, uid); err != nil {
						return err
					}
				}
				byUID[uid] = want
				if _, err := r.startUnits(ctx, uid, want); err != nil {
					return err
				}
			}
			units[id] = byUID
			return nil
		}()
		if err != nil {
			fail(id, err)
			continue
		}
		good = append(good, id)
		ids = append(ids, w.sitesOf(id)...)
	}
	if _, err := r.serve(ctx, w, ids, nil, true); err != nil {
		// One of them is in the way of all: find out which, by doing them one at a time.
		r.Log.Warn("converging all sites at once failed; trying tenant by tenant", "err", err)
		if _, err := r.serve(ctx, w, nil, nil, true); err != nil {
			return errors.Join(errs, err)
		}
		good = slices.DeleteFunc(good, func(id string) bool {
			_, err := r.serve(ctx, w, w.sitesOf(id), nil, false)
			if err != nil {
				fail(id, err)
			}
			return err != nil
		})
	}
	for _, id := range good {
		for uid, uList := range units[id] {
			if err := r.dropUnits(ctx, uid, uList); err != nil {
				fail(id, err)
			}
		}
	}
	return errors.Join(errs, r.tidy())
}

// checkRecords fails if the node serves sites it has no record of. A removed site leaves no
// file behind, as its record goes last. So records are missing, from a damaged disk say, and
// going on would take those sites down.
func (r *SiteReconciler) checkRecords(w *world) error {
	known := map[string]bool{}
	for _, s := range w.sites {
		known[s.Name] = true
	}
	for _, pattern := range r.vhostPatterns() {
		files, err := r.FS.Glob(pattern)
		if err != nil {
			return err
		}
		for _, f := range files {
			b, err := r.FS.ReadFile(f)
			name := strings.TrimSuffix(strings.TrimSuffix(path.Base(f), ".conf"), ".caddy")
			if err == nil && !known[name] && bytes.HasPrefix(b, []byte("# Managed by panel-agent.")) {
				return fmt.Errorf("%s is served, but this node has no record of the site; nothing was changed. Save its account's settings in the panel, or delete the file if the site is gone", f)
			}
		}
	}
	return nil
}

func (r *SiteReconciler) vhostPatterns() []string {
	return []string{r.Paths.EdgeFile("*"), path.Join(r.Paths.TenantConfDir, "*", "web", "sites", "*.conf")}
}

// tidy removes temporary files a crash left behind.
func (r *SiteReconciler) tidy() error {
	for _, pattern := range r.vhostPatterns() {
		tmp, err := r.FS.Glob(path.Join(path.Dir(pattern), tmpPrefix+"*"))
		if err != nil {
			return err
		}
		for _, f := range tmp { // nothing else writes here while r.mu is held
			if err := r.FS.RemoveAll(f); err != nil {
				return err
			}
		}
	}
	return nil
}

// Run converges the node now and then every hour, until ctx ends.
func (r *SiteReconciler) Run(ctx context.Context) {
	for {
		if err := r.ConvergeAll(ctx); err != nil && ctx.Err() == nil {
			r.Log.Error("converging the web stack", "err", err)
		} else if err == nil {
			r.Log.Info("the web stack is up to date") // setup.sh waits for one of the two
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}
