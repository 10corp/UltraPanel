package web

import (
	"context"
	"html/template"
	"maps"
	"net/http"
	"strings"
	"sync"

	"github.com/10corp/ultrapanel/internal/nav"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/webstack"
)

var (
	resellerPermissions = map[string]bool{
		"admin.dashboard.read":      true,
		"accounts.users.manage":     true,
		"web.sites.read":            true,
		"db.list.read":              true,
		"mail.domains.manage":       true,
		"dns.zones.manage":          true,
		"dns.providers.manage":      true,
		"security.ssl.manage":       true,
		"security.scanner.manage":   true,
		"backups.restore.run":       true,
		"panel.integrations.manage": true,
	}
	userBasePermissions = map[string]bool{
		"user.dashboard.read":      true,
		"user.sites.manage":        true,
		"user.wp.manage":           true,
		"user.git.manage":          true,
		"user.cache.manage":        true,
		"user.webconfigs.write":    true,
		"user.files.manage":        true,
		"user.ftp.manage":          true,
		"user.backups.restore":     true,
		"user.db.manage":           true,
		"user.db.pma":              true,
		"user.db.mycnf":            true,
		"user.mail.manage":         true,
		"user.mail.filters":        true,
		"user.mail.deliverability": true,
		"user.mail.track":          true,
		"user.mail.import":         true,
		"user.dns.manage":          true,
		"user.ssl.manage":          true,
		"user.security.auth":       true,
		"user.security.waf":        true,
		"user.security.alerts":     true,
		"user.php.write":           true,
		"user.cron.manage":         true,
		"user.terminal.exec":       true,
		"user.logs.read":           true,
	}
	defaultFallbackNavReg, _ = nav.DefaultRegistry(nav.ProfileFullStack, nil)
	defaultNavConfig, _      = nav.DefaultConfig()
)

var navMu sync.RWMutex

// NavRegistry returns the active immutable navigation/gating registry.
func (s *Server) NavRegistry() *nav.Registry {
	navMu.RLock()
	defer navMu.RUnlock()
	if s == nil || s.navReg == nil {
		return defaultFallbackNavReg
	}
	return s.navReg
}

// ReloadNavRegistry loads server_profile + module_overrides from PostgreSQL and swaps s.navReg atomically.
func (s *Server) ReloadNavRegistry(ctx context.Context) error {
	settings, err := s.db.ServerProfile(ctx)
	if err != nil {
		return err
	}
	reg, err := nav.DefaultRegistry(settings.Profile, settings.Overrides)
	if err != nil {
		return err
	}
	navMu.Lock()
	s.navReg = reg
	navMu.Unlock()
	return nil
}

// navPrincipal converts an authenticated web viewer (and optional target account) into a nav.Principal.
// Handlers must still enforce tenant/reseller ownership checks (v.scope(), acctWritableFor).
func navPrincipal(v *viewer, acct *paneldb.CustomerAccount) nav.Principal {
	if v == nil {
		return nav.Principal{}
	}
	p := nav.Principal{
		RecentSignIn: v.RecentSignIn(),
		Permissions:  map[string]bool{},
		FeatureFlags: map[string]bool{},
	}
	switch {
	case v.IsAdmin():
		p.Role = nav.RoleAdmin
		p.Permissions["*"] = true
	case v.Reseller != nil:
		p.Role = nav.RoleReseller
		p.Permissions = maps.Clone(resellerPermissions)
		if v.Reseller.AllowCustomPlans {
			p.Permissions["accounts.packages.manage"] = true
		}
		if v.Reseller.AllowBillingAPI {
			p.Permissions["panel.billing.manage"] = true
		}
	default:
		p.Role = nav.RoleUser
		p.Permissions = userBasePermissions
	}
	if acct != nil {
		p.AccountMoving = acct.Status == "moving"
		// Map UltraPanel package feature_sets keys to both canonical and nav YAML feature_flag keys.
		flagMap := map[string][]string{
			"domains":     {"domains", "custom_vhosts"},
			"wordpress":   {"wp_manager"},
			"git":         {"git_deploy"},
			"vinyl":       {"vinyl", "cache_manager"},
			"valkey":      {"valkey"},
			"sftp":        {"sftp", "ftp_access"},
			"filemanager": {"filemanager"},
			"backups":     {"backups", "self_service_backups"},
			"databases":   {"databases", "phpmyadmin"},
			"mycnf":       {"custom_mycnf"},
			"mail":        {"mail", "imap_import"},
			"dns":         {"dns", "dns_editor"},
			"waf":         {"waf", "waf_controls"},
			"php":         {"php", "custom_phpini"},
			"cron":        {"cron", "cron_jobs"},
			"terminal":    {"web_terminal"},
			"api":         {"api"},
			"ssl":         {"ssl"},
		}
		for pkgFeat, navFlags := range flagMap {
			if acct.Has(pkgFeat) {
				for _, nf := range navFlags {
					p.FeatureFlags[nf] = true
				}
			}
		}
	}
	return p
}

func navScopeForViewer(v *viewer) string {
	if v == nil {
		return ""
	}
	if v.Account != nil {
		return "user"
	}
	if v.IsAdmin() || v.Reseller != nil {
		return "admin"
	}
	return ""
}

// visibleSidebar returns the role-, module-, and feature-filtered sidebar groups for v.
func (s *Server) visibleSidebar(v *viewer, scope string) []nav.Group {
	return s.NavRegistry().VisibleSidebar(navPrincipal(v, v.Account), scope)
}

func sidebarForPage(p page) []nav.Group {
	if p.SidebarReady {
		return p.Sidebar
	}
	if p.Viewer == nil {
		return nil
	}
	return defaultFallbackNavReg.VisibleSidebar(navPrincipal(p.Viewer, p.Viewer.Account), navScopeForViewer(p.Viewer))
}

func navHref(v *viewer, route string) string {
	if v != nil && v.Reseller != nil {
		if route == "/" {
			return "/r"
		}
		return "/r" + route
	}
	return route
}

func navActiveKey(v *viewer, route string) string {
	href := navHref(v, route)
	switch href {
	case "/":
		return "dashboard"
	case "/dns/cluster":
		return "dnscluster"
	case "/dns/providers":
		return "dnsproviders"
	case "/r/dns/providers":
		return "dnsproviders"
	case "/my/dns/providers":
		return "dnsproviders"
	case "/mail/queue":
		return "mailqueue"
	default:
		return strings.TrimPrefix(href, "/")
	}
}

func navActive(v *viewer, active, route string) bool {
	return active != "" && active == navActiveKey(v, route)
}

func navIcon(id string) template.HTML {
	// Static safe inline SVG paths only; never accepts user input.
	var body string
	switch id {
	case "admin.dashboard", "user.dashboard":
		body = `<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>`
	case "admin.nodes":
		body = `<rect x="2" y="3" width="20" height="7" rx="1.5"/><rect x="2" y="14" width="20" height="7" rx="1.5"/><circle cx="6" cy="6.5" r="1"/><circle cx="6" cy="17.5" r="1"/>`
	case "admin.plans":
		body = `<path d="M20 7h-9M14 17H5"/><circle cx="17" cy="17" r="3"/><circle cx="7" cy="7" r="3"/>`
	case "admin.users":
		body = `<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/>`
	case "admin.resellers":
		body = `<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><polyline points="16 11 18 13 22 9"/>`
	case "admin.sites", "user.sites":
		body = `<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>`
	case "admin.ssl", "user.ssl":
		body = `<rect x="4" y="11" width="16" height="9" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>`
	case "admin.app_runtimes", "user.apps":
		body = `<path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/>`
	case "admin.git", "user.git":
		body = `<circle cx="6" cy="6" r="3"/><circle cx="18" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M6 9v6M18 9a9 9 0 0 1-9 9"/>`
	case "admin.wordpress", "user.wordpress":
		body = `<circle cx="12" cy="12" r="9"/><path d="M7.5 8.5l3 8 2-5.5 2 5.5 3-8"/>`
	case "user.web":
		body = `<rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><circle cx="7" cy="7" r="1"/><circle cx="7" cy="17" r="1"/>`
	case "user.files":
		body = `<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/>`
	case "user.sftp":
		body = `<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>`
	case "user.terminal":
		body = `<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>`
	case "admin.databases", "user.databases":
		body = `<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v6c0 1.66 3.58 3 8 3s8-1.34 8-3V5M4 11v6c0 1.66 3.58 3 8 3s8-1.34 8-3v-6"/>`
	case "admin.dns_zones", "admin.dns_cluster", "admin.dns_providers", "user.dns", "user.dns_providers":
		body = `<path d="M4 6h16M4 12h16M4 18h10"/><circle cx="19" cy="18" r="2"/>`
	case "admin.mail_domains", "admin.mail_queue", "user.mail":
		body = `<rect x="3" y="5" width="18" height="14" rx="2"/><polyline points="3 7 12 13 21 7"/>`
	case "user.cron":
		body = `<circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 15"/>`
	case "admin.backups", "user.backups":
		body = `<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/>`
	case "user.malware", "admin.firewall":
		body = `<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>`
	case "admin.api_docs", "user.api_docs":
		body = `<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>`
	case "admin.security", "user.security":
		body = `<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>`
	case "admin.profile", "admin.branding":
		body = `<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>`
	case "admin.updates":
		body = `<polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>`
	case "admin.monitor":
		body = `<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>`
	case "admin.integrations", "admin.billing":
		body = `<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>`
	case "admin.logs":
		body = `<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>`
	default:
		return ""
	}
	return template.HTML(`<svg class="nav-ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">` + body + `</svg>`)
}

// requireNavGate enforces the exact declarative navigation item gate on a backend handler.
func (s *Server) requireNavGate(itemID string, isMutation bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		handler := s.NavRegistry().RequireGate(itemID, isMutation, func(req *http.Request) (nav.Principal, bool) {
			v := viewerFrom(req.Context())
			if v == nil {
				return nav.Principal{}, false
			}
			return navPrincipal(v, v.Account), true
		})(next)
		handler.ServeHTTP(w, r)
	}
}

type serverProfileOption struct {
	Key      nav.ServerProfile
	Label    string
	Summary  string
	Selected bool
}

type serverModuleOption struct {
	Key           nav.Module
	Label         string
	Summary       string
	Enabled       bool
	PresetDefault bool
	Overridden    bool
	Locked        bool
}

type serverProfilePageData struct {
	Profile           nav.ServerProfile
	ProfileLabel      string
	Recent            bool
	Profiles          []serverProfileOption
	Modules           []serverModuleOption
	PlatformPHPGlobal string
	PlatformPHPCLI    string
}

var (
	profileMeta = []struct {
		Key     nav.ServerProfile
		Label   string
		Summary string
	}{
		{nav.ProfileFullStack, "Full Stack", "Web stack, databases, mail stack, DNS, and CVE/malware scanners."},
		{nav.ProfileWebOnly, "Web Only", "Web servers, PHP/runtimes, databases, and CVE/malware scanners (mail & DNS off)."},
		{nav.ProfileMailOnly, "Mail Only", "Postfix/Dovecot/Rspamd/Webmail + Caddy SSL edge + container CVE scan (web/DB/DNS off)."},
		{nav.ProfileDNSOnly, "DNS Only", "PowerDNS authoritative zones & DNS cluster only (web/DB/mail/SSL off)."},
	}
	moduleMeta = map[nav.Module]struct {
		Label   string
		Summary string
	}{
		nav.ModCore:     {"Core Control Plane", "Dashboard, nodes, plans, accounts, resellers, firewall, branding, billing, and API."},
		nav.ModWeb:      {"Web Stack", "Sites, Nginx/Apache configs, apps/runtimes, Git deploy, Vinyl/Valkey, file manager, SFTP, terminal, cron."},
		nav.ModDB:       {"Databases", "Percona MySQL, database users, SQL Studio, phpMyAdmin SSO, and WordPress."},
		nav.ModMail:     {"Mail Stack", "Mail domains, mailboxes, webmail SSO, Rspamd quarantine, queue manager, IMAP sync."},
		nav.ModDNS:      {"DNS Server", "PowerDNS zones, templates, DNSSEC, DDNS, and DNS cluster management."},
		nav.ModSSLEdge:  {"SSL Edge (Caddy)", "AutoSSL / Let's Encrypt edge termination and custom SSL certificate management."},
		nav.ModCVETrivy: {"Container & Malware Scan", "Trivy image vulnerability scan + YARA/ClamAV malware scanner."},
		nav.ModCVEWP:    {"WordPress CVE Alerts", "WordPress core, plugin, and theme vulnerability alerting."},
	}
)

func (s *Server) renderServerProfile(w http.ResponseWriter, r *http.Request, status int, notice, errMsg string) {
	v := viewerFrom(r.Context())
	reg := s.NavRegistry()
	settings := paneldb.ServerProfileSettings{
		Profile:   reg.Profile(),
		Overrides: map[nav.Module]bool{},
	}
	if s.db != nil {
		if dbSet, err := s.db.ServerProfile(r.Context()); err == nil {
			settings = dbSet
		}
	}
	presetDefaults := defaultNavConfig.ProfileModules(settings.Profile)

	profiles := make([]serverProfileOption, 0, len(profileMeta))
	profLabel := string(settings.Profile)
	for _, pm := range profileMeta {
		sel := pm.Key == settings.Profile
		if sel {
			profLabel = pm.Label
		}
		profiles = append(profiles, serverProfileOption{
			Key: pm.Key, Label: pm.Label, Summary: pm.Summary, Selected: sel,
		})
	}

	modules := make([]serverModuleOption, 0, len(nav.AllModules()))
	for _, m := range nav.AllModules() {
		meta := moduleMeta[m]
		_, overridden := settings.Overrides[m]
		modules = append(modules, serverModuleOption{
			Key:           m,
			Label:         meta.Label,
			Summary:       meta.Summary,
			Enabled:       reg.ModuleEnabled(m),
			PresetDefault: presetDefaults[m],
			Overridden:    overridden && m != nav.ModCore,
			Locked:        m == nav.ModCore,
		})
	}

	var platGlobal, platCLI string
	if s.db != nil {
		if pPHP, err := s.db.PlatformPHP(r.Context()); err == nil {
			platGlobal = webstack.FormatDirectives(pPHP.GlobalDirectives)
			platCLI = webstack.FormatDirectives(pPHP.CLIDirectives)
		}
	}

	s.render(w, r, status, "server_profile", page{
		Title:  "Server Profile & Modules",
		Active: "server/profile",
		URL:    "/server/profile",
		Notice: notice,
		Error:  errMsg,
		Data: serverProfilePageData{
			Profile:           settings.Profile,
			ProfileLabel:      profLabel,
			Recent:            v != nil && v.RecentSignIn(),
			Profiles:          profiles,
			Modules:           modules,
			PlatformPHPGlobal: platGlobal,
			PlatformPHPCLI:    platCLI,
		},
	})
}

func (s *Server) serverProfilePage(w http.ResponseWriter, r *http.Request) {
	s.renderServerProfile(w, r, http.StatusOK, "", "")
}

func (s *Server) serverProfileSave(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if v == nil || !v.IsAdmin() || !v.RecentSignIn() {
		s.renderServerProfile(w, r, http.StatusForbidden, "", needRecent)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderServerProfile(w, r, http.StatusUnprocessableEntity, "", "Could not parse form submission.")
		return
	}
	prof := nav.ServerProfile(strings.TrimSpace(r.FormValue("server_profile")))
	if !nav.ValidProfile(prof) {
		s.renderServerProfile(w, r, http.StatusUnprocessableEntity, "", "Choose a valid server profile preset.")
		return
	}

	overrides := map[nav.Module]bool{}
	action := strings.TrimSpace(r.FormValue("action"))
	if action != "preset" {
		presetDefaults := defaultNavConfig.ProfileModules(prof)
		for _, m := range nav.AllModules() {
			if m == nav.ModCore {
				continue // core is never disableable
			}
			want := r.FormValue("mod_"+string(m)) == "1"
			if want != presetDefaults[m] {
				overrides[m] = want
			}
		}
	}

	if err := s.db.SaveServerProfile(r.Context(), paneldb.ServerProfileSettings{
		Profile:   prof,
		Overrides: overrides,
	}, v.Principal.ID); err != nil {
		s.renderServerProfile(w, r, http.StatusUnprocessableEntity, "", "Could not save server profile settings.")
		return
	}
	if err := s.ReloadNavRegistry(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "server.profile_updated", "server", "", map[string]any{
		"server_profile":   prof,
		"module_overrides": overrides,
	})
	s.renderServerProfile(w, r, http.StatusOK, "Server profile and module gates updated.", "")
}

func (s *Server) serverPHPSave(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if v == nil || !v.IsAdmin() || !v.RecentSignIn() {
		s.renderServerProfile(w, r, http.StatusForbidden, "", needRecent)
		return
	}
	gRaw := r.PostFormValue("platform_global_directives")
	cRaw := r.PostFormValue("platform_cli_directives")
	globalDir, err := webstack.ParseDirectivesText(gRaw, webstack.PHPScopeGlobal, 0, true)
	if err != nil {
		s.renderServerProfile(w, r, http.StatusUnprocessableEntity, "", err.Error())
		return
	}
	cliDir, err := webstack.ParseDirectivesText(cRaw, webstack.PHPScopeCLI, 0, true)
	if err != nil {
		s.renderServerProfile(w, r, http.StatusUnprocessableEntity, "", err.Error())
		return
	}
	if err := s.db.SetPlatformPHP(r.Context(), v.scope(), v.Principal.ID, globalDir, cliDir); err != nil {
		s.renderServerProfile(w, r, http.StatusUnprocessableEntity, "", err.Error())
		return
	}
	s.audit(r, "server.platform_php_updated", "server", "", map[string]any{"scope": "platform", "global_count": len(globalDir), "cli_count": len(cliDir)})
	s.renderServerProfile(w, r, http.StatusOK, "Server-wide php.ini defaults saved and queued across accounts.", "")
}
