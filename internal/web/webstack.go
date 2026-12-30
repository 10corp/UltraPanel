package web

// An account's web stack (ADR-033): which origin web server runs its sites (Nginx or Apache mpm_event),
// Vinyl Cache full-page cache, Valkey 9 object cache, and each site's own Nginx rules.
// Everything is checked here for a quick answer and once more on the server that applies it.
// The cache's purge token is never read here.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/webstack"
	"github.com/10corp/ultrapanel/internal/webstack/nginxval"
)

const (
	valkeyNotInPlan = "The plan doesn't include Valkey."
	minValkeyMB     = 32
)

type webData struct {
	W               paneldb.WebSettings
	LockedWebServer string
	URL             string // of this page; the forms' addresses start with it
	Sites           []paneldb.Site
	Form            map[string]string // the Vinyl Cache and Valkey forms, and the last clear request
	Snippets        []valkeySnippet
	PHPCatalog      []webstack.PHPDirectiveMeta
	SitePHPView     []sitePHPViewItem
	Socket          string
	MinTTL          int
	MaxTTL          int
	MinValkey       int
}

type sitePHPViewItem struct {
	ID, Name, Docroot, PHPVersion, DirectivesText string
}

type valkeySnippet struct{ Site, Slug, WordPress, Drupal string }

// webAccount is the account a web stack request is about: a customer's own, always.
func webAccount(r *http.Request) string { return actingAccount(r, r.PathValue("id")) }

func (s *Server) webPage(w http.ResponseWriter, r *http.Request) {
	s.renderWeb(w, r, http.StatusOK, page{}, nil)
}

func (s *Server) renderWeb(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string) {
	v, id := viewerFrom(r.Context()), webAccount(r)
	set, err := s.db.WebSettings(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	var sites []paneldb.Site
	if err == nil {
		sites, err = s.db.ListSites(r.Context(), paneldb.OnlyAccount(id)) // the scope allowed id just above
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := webData{W: set, LockedWebServer: s.opt.LockedWebServer, URL: v.Base + "/accounts/" + id + "/web", Sites: sites,
		PHPCatalog: webstack.SafeDirectiveCatalog(), Socket: webstack.ValkeySocket,
		MinTTL: webstack.MinVinylTTL, MaxTTL: webstack.MaxVinylTTL, MinValkey: minValkeyMB}
	p.Title, p.Active = "Web server of "+set.Username, v.nav("accounts")
	if v.Account != nil {
		d.URL, p.Title, p.Active = "/my/web", "Web server", "my/web"
	}
	memDef := set.PHPIni.MemoryLimitMB
	if memDef == 0 {
		memDef = max(64, min(256, set.PlanMemoryMB/2))
		if set.PlanMemoryMB == 0 {
			memDef = 256
		}
	}
	execDef := set.PHPIni.MaxExecutionTime
	if execDef == 0 {
		execDef = 120
	}
	varsDef := set.PHPIni.MaxInputVars
	if varsDef == 0 {
		varsDef = 3000
	}
	tzDef := set.PHPIni.Timezone
	if tzDef == "" {
		tzDef = "UTC"
	}
	fopenOn := set.PHPIni.AllowURLFopen == nil || *set.PHPIni.AllowURLFopen
	selectedSiteID := strings.TrimSpace(r.URL.Query().Get("php_site"))
	if form != nil && form["php_site_id"] != "" {
		selectedSiteID = form["php_site_id"]
	}
	siteDirectivesText := ""
	for _, sp := range set.SitesPHP {
		txt := webstack.FormatDirectives(sp.PHPIni.Directives)
		d.SitePHPView = append(d.SitePHPView, sitePHPViewItem{
			ID: sp.ID, Name: sp.Name, Docroot: sp.Docroot, PHPVersion: sp.PHPVersion, DirectivesText: txt,
		})
		if selectedSiteID == "" || selectedSiteID == sp.ID {
			if selectedSiteID == "" {
				selectedSiteID = sp.ID
				siteDirectivesText = txt
			} else if selectedSiteID == sp.ID {
				siteDirectivesText = txt
			}
		}
	}
	d.Form = map[string]string{"vinyl": onOff(set.Vinyl.Enabled), "preset": set.Vinyl.Preset, "ttl": strconv.Itoa(set.Vinyl.TTL),
		"paths": strings.Join(set.Vinyl.BypassPaths, "\n"), "cookies": strings.Join(set.Vinyl.BypassCookies, "\n"),
		"valkey": onOff(set.Valkey.Enabled), "memory": strconv.Itoa(set.Valkey.MemoryMB), "kind": "url",
		"php_memory": strconv.Itoa(memDef), "php_exec_time": strconv.Itoa(execDef), "php_input_vars": strconv.Itoa(varsDef),
		"php_timezone": tzDef, "php_display_errors": onOff(set.PHPIni.DisplayErrors), "php_allow_fopen": onOff(fopenOn),
		"php_enable_exec":            onOff(set.PHPIni.EnableExec),
		"php_directives":             webstack.FormatDirectives(set.PHPIni.Directives),
		"php_site_id":                selectedSiteID,
		"php_site_directives":        siteDirectivesText,
		"php_cli_directives":         webstack.FormatDirectives(set.PHPCLI.Directives),
		"platform_global_directives": webstack.FormatDirectives(set.PlatformPHP.GlobalDirectives),
		"platform_cli_directives":    webstack.FormatDirectives(set.PlatformPHP.CLIDirectives),
	}
	for k, val := range form {
		d.Form[k] = val
	}
	if set.Valkey.Enabled {
		for _, site := range sites {
			if site.PHPVersion != "" {
				d.Snippets = append(d.Snippets, valkeySnippet{site.Name, webstack.SiteSlug(site.Name), webstack.WordPressValkey(site.Name), webstack.DrupalValkey(site.Name)})
			}
		}
	}
	p.URL, p.Data = d.URL, d
	s.render(w, r, status, "web", p)
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return ""
}

// webSaved answers a change of an account's web stack.
func (s *Server) webSaved(w http.ResponseWriter, r *http.Request, err error, action, notice string, detail map[string]any, form map[string]string) {
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
	case errors.Is(err, paneldb.ErrPlanLimit):
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: "That is more memory than the plan allows."}, form)
	case frozen(err):
		s.renderWeb(w, r, http.StatusConflict, page{Error: frozenText(err)}, form)
	case err != nil:
		s.serverError(w, r, err)
	default:
		s.audit(r, action, "account", webAccount(r), detail)
		s.renderWeb(w, r, http.StatusOK, page{Notice: notice}, nil)
	}
}

func (s *Server) webServer(w http.ResponseWriter, r *http.Request) {
	server := r.PostFormValue("server")
	if server != "apache" && server != "nginx" {
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: "Choose Apache or Nginx."}, nil)
		return
	}
	if s.opt.LockedWebServer != "" && server != s.opt.LockedWebServer {
		label := map[string]string{"apache": "Apache", "nginx": "Nginx"}[s.opt.LockedWebServer]
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: "This server host is locked to " + label + "; Nginx and Apache cannot be mixed on the same node."}, nil)
		return
	}
	err := s.db.SetWebServer(r.Context(), viewerFrom(r.Context()).scope(), webAccount(r), server)
	s.webSaved(w, r, err, "account.web_server_changed", "The sites are moving to "+map[string]string{"apache": "Apache", "nginx": "Nginx"}[server]+". They stay online meanwhile.",
		map[string]any{"web_server": server}, nil)
}

// parseVinyl reads and checks the cache form. msg says what is wrong with it.
func parseVinyl(r *http.Request) (v paneldb.VinylPayload, form map[string]string, msg string) {
	form = map[string]string{"vinyl": r.PostFormValue("vinyl"), "preset": r.PostFormValue("preset"), "ttl": strings.TrimSpace(r.PostFormValue("ttl")),
		"paths": r.PostFormValue("paths"), "cookies": r.PostFormValue("cookies")}
	ttl, err := strconv.Atoi(form["ttl"])
	v = paneldb.VinylPayload{Enabled: form["vinyl"] == "on", Preset: form["preset"], TTL: ttl,
		BypassPaths: strings.Fields(form["paths"]), BypassCookies: strings.Fields(form["cookies"])}
	switch {
	case !slices.Contains([]string{"none", "wordpress", "drupal11"}, v.Preset):
		return v, form, "Choose what the sites run."
	case err != nil || ttl < webstack.MinVinylTTL || ttl > webstack.MaxVinylTTL:
		return v, form, "Pages are kept for 10 to 604800 seconds (a week)."
	case len(v.BypassPaths) > webstack.MaxBypass || len(v.BypassCookies) > webstack.MaxBypass:
		return v, form, "At most 20 folders and 20 cookies can be left out."
	}
	for _, p := range v.BypassPaths {
		if !webstack.ValidBypassPath(p) {
			return v, form, "“" + p + "” can't be left out of the cache. Write a folder that starts with /, like /shop, with letters, digits and . _ ~ - only."
		}
	}
	for _, c := range v.BypassCookies {
		if !webstack.ValidBypassCookie(c) {
			return v, form, "“" + c + "” isn't the name of a cookie. Use letters, digits and . _ - only."
		}
	}
	return v, form, ""
}

func (s *Server) webVinyl(w http.ResponseWriter, r *http.Request) {
	v, form, msg := parseVinyl(r)
	if msg != "" {
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: msg}, form)
		return
	}
	// Turning it off always works, so a plan change never leaves an account stuck with it.
	if v.Enabled && !mayCache(r, "on") {
		s.renderWeb(w, r, http.StatusForbidden, page{Error: cacheNotInPlan}, nil)
		return
	}
	err := s.db.SetVinyl(r.Context(), viewerFrom(r.Context()).scope(), webAccount(r), v)
	s.webSaved(w, r, err, "account.vinyl_changed", "The cache settings are being applied.",
		map[string]any{"enabled": v.Enabled, "preset": v.Preset, "ttl": v.TTL, "paths": v.BypassPaths, "cookies": v.BypassCookies}, form)
}

func mayValkey(r *http.Request) bool {
	a := viewerFrom(r.Context()).Account
	return a == nil || a.Has("valkey")
}

func (s *Server) webValkey(w http.ResponseWriter, r *http.Request) {
	form := map[string]string{"valkey": r.PostFormValue("valkey"), "memory": strings.TrimSpace(r.PostFormValue("memory"))}
	on := form["valkey"] == "on"
	if on && !mayValkey(r) {
		s.renderWeb(w, r, http.StatusForbidden, page{Error: valkeyNotInPlan}, nil)
		return
	}
	mb, err := strconv.Atoi(form["memory"])
	if err != nil || mb < minValkeyMB || mb > 4096 {
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: "Valkey memory is a whole number of at least 32 MB."}, form)
		return
	}
	err = s.db.SetValkey(r.Context(), viewerFrom(r.Context()).scope(), webAccount(r), paneldb.ValkeyPayload{Enabled: on, MemoryMB: mb})
	notice := "Valkey is being turned off. What it held is gone; the sites work without it."
	if on {
		notice = "Valkey is being set up."
	}
	s.webSaved(w, r, err, "account.valkey_changed", notice, map[string]any{"enabled": on, "memory_mb": mb}, form)
}

func (s *Server) webPHPIni(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if v.Account != nil && !v.Account.Has("php") {
		s.renderWeb(w, r, http.StatusForbidden, page{Error: "Your plan doesn't include PHP configuration."}, nil)
		return
	}
	form := map[string]string{
		"php_memory":         strings.TrimSpace(r.PostFormValue("php_memory")),
		"php_exec_time":      strings.TrimSpace(r.PostFormValue("php_exec_time")),
		"php_input_vars":     strings.TrimSpace(r.PostFormValue("php_input_vars")),
		"php_timezone":       strings.TrimSpace(r.PostFormValue("php_timezone")),
		"php_display_errors": r.PostFormValue("php_display_errors"),
		"php_allow_fopen":    r.PostFormValue("php_allow_fopen"),
		"php_enable_exec":    r.PostFormValue("php_enable_exec"),
		"php_directives":     r.PostFormValue("php_directives"),
	}
	mem, err1 := strconv.Atoi(form["php_memory"])
	execT, err2 := strconv.Atoi(form["php_exec_time"])
	vars, err3 := strconv.Atoi(form["php_input_vars"])
	if err1 != nil || err2 != nil || err3 != nil {
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: "Memory limit, execution time, and max input vars must be numbers."}, form)
		return
	}
	extraDir, derr := webstack.ParseDirectivesText(form["php_directives"], webstack.PHPScopeGlobal, 0, v.IsAdmin())
	if derr != nil {
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: derr.Error()}, form)
		return
	}
	fopen := form["php_allow_fopen"] == "on"
	ini := webstack.PHPSettings{
		MemoryLimitMB:    mem,
		MaxExecutionTime: execT,
		MaxInputVars:     vars,
		DisplayErrors:    form["php_display_errors"] == "on",
		Timezone:         form["php_timezone"],
		AllowURLFopen:    &fopen,
		EnableExec:       form["php_enable_exec"] == "on",
		Directives:       extraDir,
	}
	err := s.db.SetPHPIni(r.Context(), v.scope(), webAccount(r), ini)
	if errors.Is(err, webstack.ErrInvalid) {
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, form)
		return
	}
	s.webSaved(w, r, err, "account.php_ini_changed", "Global PHP (Web + CLI) configuration is being applied across containers.",
		map[string]any{"scope": "global", "memory_limit_mb": mem, "max_execution_time": execT, "max_input_vars": vars, "timezone": ini.Timezone, "directives_count": len(extraDir)}, form)
}

func (s *Server) webPHPSite(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if v.Account != nil && !v.Account.Has("php") {
		s.renderWeb(w, r, http.StatusForbidden, page{Error: "Your plan doesn't include PHP configuration."}, nil)
		return
	}
	siteID := strings.TrimSpace(r.PostFormValue("site_id"))
	raw := r.PostFormValue("php_site_directives")
	form := map[string]string{"php_site_id": siteID, "php_site_directives": raw}
	dirs, err := webstack.ParseDirectivesText(raw, webstack.PHPScopeSite, 0, v.IsAdmin())
	if err != nil {
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, form)
		return
	}
	siteName, err := s.db.SetSitePHPIni(r.Context(), v.scope(), siteID, webstack.PHPSettings{Directives: dirs})
	if errors.Is(err, webstack.ErrInvalid) {
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, form)
		return
	}
	s.webSaved(w, r, err, "site.php_ini_changed", "Website-specific php.ini directives are being applied to "+siteName+" and its container assets.",
		map[string]any{"scope": "site", "site_id": siteID, "domain": siteName, "directives_count": len(dirs)}, form)
}

func (s *Server) webPHPCLI(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if v.Account != nil && !v.Account.Has("php") {
		s.renderWeb(w, r, http.StatusForbidden, page{Error: "Your plan doesn't include PHP configuration."}, nil)
		return
	}
	raw := r.PostFormValue("php_cli_directives")
	form := map[string]string{"php_cli_directives": raw}
	dirs, err := webstack.ParseDirectivesText(raw, webstack.PHPScopeCLI, 0, v.IsAdmin())
	if err != nil {
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, form)
		return
	}
	err = s.db.SetPHPCLIIni(r.Context(), v.scope(), webAccount(r), webstack.PHPSettings{Directives: dirs})
	if errors.Is(err, webstack.ErrInvalid) {
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, form)
		return
	}
	s.webSaved(w, r, err, "account.php_cli_ini_changed", "CLI-only php-cli.ini directives are being applied strictly to CLI/Cron/WP-CLI usage.",
		map[string]any{"scope": "cli", "directives_count": len(dirs)}, form)
}

// purgeRequest turns the clear form into a request, or says what is wrong with it. sites
// are the account's own.
func purgeRequest(accountID, kind, siteID, value string, sites []paneldb.Site) (req *agentv1.PurgeCacheRequest, msg string) {
	req, value = &agentv1.PurgeCacheRequest{TenantResourceId: accountID}, strings.TrimSpace(value)
	switch kind {
	case "all":
		req.Target = &agentv1.PurgeCacheRequest_Everything{Everything: true}
		return req, ""
	case "tags":
		tags := strings.FieldsFunc(value, func(c rune) bool { return c == ',' || unicode.IsSpace(c) })
		if !webstack.ValidCacheTags(tags) {
			return nil, "Write 1 to 100 cache tags like node:12 or config:system.site, with spaces or commas between them."
		}
		req.Target = &agentv1.PurgeCacheRequest_Tags{Tags: &agentv1.CacheTags{Tags: tags}}
		return req, ""
	case "url", "prefix", "pattern":
	default:
		return nil, "Choose what to clear."
	}
	i := slices.IndexFunc(sites, func(x paneldb.Site) bool { return x.ID == siteID })
	if i < 0 {
		return nil, "Choose one of the account's sites."
	}
	req.Host = sites[i].Name
	if kind == "pattern" {
		if !webstack.ValidPurgePattern(value) {
			return nil, "A pattern is a regular expression that starts with ^/ and has no spaces, like ^/blog/[0-9]+."
		}
		req.Target = &agentv1.PurgeCacheRequest_UrlPattern{UrlPattern: value}
		return req, ""
	}
	// People paste whole addresses. Only the chosen site's are taken.
	if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
		u, err := url.Parse(value)
		if err != nil || !slices.Contains(append([]string{sites[i].Name}, sites[i].Aliases...), strings.ToLower(u.Hostname())) {
			return nil, "That address isn't on " + sites[i].Name + "."
		}
		if value = u.EscapedPath(); value == "" {
			value = "/"
		}
		if u.RawQuery != "" {
			value += "?" + u.RawQuery
		}
	}
	if !webstack.ValidPurgeURL(value) {
		return nil, "Write an address of the site like /blog/first-post."
	}
	if kind == "url" {
		req.Target = &agentv1.PurgeCacheRequest_Url{Url: value}
		return req, ""
	}
	p := webstack.PurgePrefix(value)
	if !webstack.ValidPurgePattern(p) {
		return nil, "That address is too long to clear everything below it."
	}
	req.Target = &agentv1.PurgeCacheRequest_UrlPattern{UrlPattern: p}
	return req, ""
}

// webPurge clears cached pages now, on the account's server. It isn't desired state:
// nothing is stored but the audit entry.
func (s *Server) webPurge(w http.ResponseWriter, r *http.Request) {
	id, v := webAccount(r), viewerFrom(r.Context())
	set, err := s.db.WebSettings(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	var sites []paneldb.Site
	if err == nil {
		sites, err = s.db.ListSites(r.Context(), paneldb.OnlyAccount(id))
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	kind := r.PostFormValue("kind")
	form := map[string]string{"kind": kind, "site": r.PostFormValue("site"), "value": r.PostFormValue("value")}
	req, msg := purgeRequest(id, kind, form["site"], form["value"], sites)
	code := http.StatusUnprocessableEntity
	switch {
	case !set.Vinyl.Enabled:
		code, msg = http.StatusConflict, "The cache is off, so there is nothing to clear."
	case msg != "":
	case s.opt.PurgeCache == nil:
		code, msg = http.StatusServiceUnavailable, "This panel can't reach its servers."
	default:
		if err := s.opt.PurgeCache(r.Context(), set.NodeID, req); err != nil {
			code, msg = http.StatusBadGateway, "The cache couldn't be cleared: "+err.Error()
		}
	}
	if msg != "" {
		s.renderWeb(w, r, code, page{Error: msg}, form)
		return
	}
	s.audit(r, "account.cache_cleared", "account", id, map[string]any{"kind": kind, "site": req.Host, "value": strings.TrimSpace(form["value"])})
	notice := "Cleared. Visitors get fresh pages from now on."
	if kind == "all" {
		notice = "The whole cache is cleared. Pages are a little slower until it has filled up again."
	}
	s.renderWeb(w, r, http.StatusOK, page{Notice: notice}, map[string]string{"kind": kind, "site": form["site"]})
}

// ───────────────────────────── a site's own Nginx rules

type rulesData struct {
	Site       paneldb.SiteRules
	Rules      string // what is in the text box
	Checked    bool   // Preview or Errors are about Rules
	Preview    string
	Errors     []ruleError
	Directives []string
	MaxBytes   int
	WordPress  string
	Drupal     string
	WebURL     string
}

// ruleError is one refused line, with its text so that nobody has to count lines.
type ruleError struct {
	Line      int
	Text, Msg string
}

// checkRules checks a site's rules as the server will, and renders them.
func checkRules(raw string, uploadMB int) (preview string, bad []ruleError) {
	preview, err := webstack.PreviewRules(raw, uploadMB)
	if err == nil {
		return preview, nil
	}
	var errs nginxval.Errors
	if !errors.As(err, &errs) {
		return "", []ruleError{{Msg: err.Error()}}
	}
	lines := strings.Split(raw, "\n")
	for _, e := range errs {
		x := ruleError{Line: e.Line, Msg: e.Msg}
		if e.Line >= 1 && e.Line <= len(lines) {
			x.Text = strings.TrimSpace(lines[e.Line-1])
		}
		bad = append(bad, x)
	}
	return "", bad
}

func (s *Server) rulesPage(w http.ResponseWriter, r *http.Request) {
	s.renderRules(w, r, http.StatusOK, page{}, nil)
}

// renderRules shows the rules page: the stored rules, or d's when it isn't nil.
func (s *Server) renderRules(w http.ResponseWriter, r *http.Request, status int, p page, d *rulesData) {
	v := viewerFrom(r.Context())
	site, err := s.db.SiteRules(r.Context(), v.scope(), r.PathValue("id"))
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if d == nil {
		d = &rulesData{Rules: site.Rules}
	}
	d.Site, d.Directives, d.MaxBytes = site, nginxval.Directives(), nginxval.MaxBytes
	d.WordPress, d.Drupal = webstack.WordPressRules, webstack.DrupalRules
	d.WebURL = v.Base + "/accounts/" + site.AccountID + "/web"
	if v.Account != nil {
		d.WebURL = "/my/web"
	}
	p.Title, p.Active, p.URL, p.Data = "Nginx rules of "+site.Name, v.nav("sites"), v.Base+"/sites/"+site.ID+"/rules", d
	s.render(w, r, status, "rules", p)
}

// rulesSave checks the rules, and stores them when asked to and nothing is wrong.
func (s *Server) rulesSave(w http.ResponseWriter, r *http.Request) {
	scope, id := viewerFrom(r.Context()).scope(), r.PathValue("id")
	site, err := s.db.SiteRules(r.Context(), scope, id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	raw := strings.TrimSpace(strings.ReplaceAll(r.PostFormValue("rules"), "\r\n", "\n"))
	if raw != "" {
		raw += "\n"
	}
	d := &rulesData{Rules: raw, Checked: true}
	if d.Preview, d.Errors = checkRules(raw, site.UploadMB); len(d.Errors) > 0 {
		s.renderRules(w, r, http.StatusUnprocessableEntity, page{Error: "The rules weren't saved: see what to change below."}, d)
		return
	}
	if r.PostFormValue("action") == "check" {
		s.renderRules(w, r, http.StatusOK, page{Notice: "The rules are fine. They aren't saved yet."}, d)
		return
	}
	name, err := s.db.SetSiteRules(r.Context(), scope, id, raw)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
	case frozen(err):
		s.renderRules(w, r, http.StatusConflict, page{Error: frozenText(err)}, d)
	case err != nil:
		s.serverError(w, r, err)
	default:
		s.audit(r, "site.rules_changed", "domain", id, map[string]any{"domain": name, "bytes": len(raw)})
		notice := "Saved. The rules of " + name + " are being applied."
		if site.WebServer != "nginx" {
			notice = "Saved. The rules start working when the site runs on Nginx."
		}
		s.renderRules(w, r, http.StatusOK, page{Notice: notice}, d)
	}
}

// purgeFunc is nodes.Manager.PurgeCache.
type purgeFunc = func(ctx context.Context, nodeID string, req *agentv1.PurgeCacheRequest) error
