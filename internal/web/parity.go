package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/apigen"
	"github.com/10corp/ultrapanel/internal/appinstall"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

// ───────────────────────────── OpenAPI 3.1 Spec & Interactive API Explorer

func (s *Server) brandTitle(r *http.Request) string {
	if s.db != nil {
		if b, err := s.db.Branding(r.Context()); err == nil && b.BrandName != "" {
			return b.BrandName
		}
	}
	return "UltraPanel"
}

func (s *Server) apiOpenAPIJSON(w http.ResponseWriter, r *http.Request) {
	raw, err := apigen.SpecJSON(s.opt.PublicURL, s.brandTitle(r))
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) apiOpenAPIYAML(w http.ResponseWriter, r *http.Request) {
	raw := apigen.SpecYAML(s.opt.PublicURL, s.brandTitle(r))
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

type apiDocsData struct {
	PublicURL string
	Endpoints []apigen.EndpointDoc
	Groups    map[string][]apigen.EndpointDoc
	TagOrder  []string
}

func (s *Server) apiDocsPage(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	eps := apigen.Catalog()
	groups := map[string][]apigen.EndpointDoc{}
	var order []string
	for _, ep := range eps {
		if _, ok := groups[ep.Tag]; !ok {
			order = append(order, ep.Tag)
		}
		groups[ep.Tag] = append(groups[ep.Tag], ep)
	}
	pub := s.opt.PublicURL
	if pub == "" {
		pub = "https://" + r.Host
	}
	s.render(w, r, http.StatusOK, "apidocs", page{
		Title: "REST API & OpenAPI", Active: v.nav("api-docs"), URL: v.Base + "/api-docs",
		Data: apiDocsData{PublicURL: pub, Endpoints: eps, Groups: groups, TagOrder: order},
	})
}

// ───────────────────────────── Domain Redirect, Preview Alias & Site Logs

func (s *Server) siteRedirectSave(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	target := strings.TrimSpace(r.PostFormValue("redirect_to"))
	name, err := s.db.SetSiteRedirect(r.Context(), v.scope(), id, target, v.Principal.ID)
	if err != nil {
		if errors.Is(err, paneldb.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		code := http.StatusUnprocessableEntity
		if frozen(err) {
			code = http.StatusConflict
		}
		s.renderSiteSSL(w, r, id, code, page{Error: err.Error()}, nil)
		return
	}
	s.audit(r, "site.redirect_updated", "domain", id, map[string]any{"domain": name, "redirect_to": target})
	msg := "Domain redirect removed for " + name + "."
	if target != "" {
		msg = "Traffic to " + name + " now redirects (301) to " + target + "."
	}
	s.renderSiteSSL(w, r, id, http.StatusOK, page{Notice: msg}, nil)
}

func (s *Server) sitePreviewAdd(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	base := strings.TrimSpace(r.PostFormValue("preview_base"))
	alias, err := s.db.AddSitePreviewAlias(r.Context(), v.scope(), id, base, v.Principal.ID)
	if err != nil {
		if errors.Is(err, paneldb.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		s.renderSiteSSL(w, r, id, http.StatusUnprocessableEntity, page{Error: err.Error()}, nil)
		return
	}
	s.audit(r, "site.preview_added", "domain", id, map[string]any{"alias": alias})
	s.renderSiteSSL(w, r, id, http.StatusOK, page{Notice: "Temporary preview alias added: https://" + alias}, nil)
}

type siteLogsData struct {
	Site        paneldb.SiteSecurityDetail
	Kind        string
	StatusClass string
	Query       string
	Entries     []*agentv1.SiteLogEntrySpec
	URL         string
	BackURL     string
}

func (s *Server) siteLogsPage(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	sec, err := s.db.SiteSecurityByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderSites(w, r, http.StatusNotFound, page{Error: "That site no longer exists."}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if kind != "error" {
		kind = "access"
	}
	sc := strings.TrimSpace(r.URL.Query().Get("status"))
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	var entries []*agentv1.SiteLogEntrySpec
	var notice, errMsg string
	if s.opt.Ops != nil {
		entries, err = s.opt.Ops.TailSiteLogs(r.Context(), sec.NodeID, &agentv1.TailSiteLogsRequest{
			Domain: sec.Domain, Kind: kind, StatusClass: sc, Query: q, Limit: 250,
		})
		if err != nil {
			errMsg = "Could not fetch logs from node: " + err.Error()
		}
	} else {
		notice = "Node agent log tailing is unavailable."
	}
	u := v.Base + "/sites/" + id + "/logs"
	s.render(w, r, http.StatusOK, "sitelogs", page{
		Title: "Logs · " + sec.Domain, Active: v.nav("sites"), URL: u, Notice: notice, Error: errMsg,
		Data: siteLogsData{Site: sec, Kind: kind, StatusClass: sc, Query: q, Entries: entries, URL: u, BackURL: v.Base + "/sites"},
	})
}

func (s *Server) apiSiteRedirect(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	var req struct {
		RedirectTo string `json:"redirect_to"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	name, err := s.db.SetSiteRedirect(r.Context(), v.scope(), r.PathValue("id"), req.RedirectTo, v.Principal.ID)
	if err != nil {
		s.apiStoreError(w, r, err, "Site not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"site": name, "redirect_to": req.RedirectTo})
}

func (s *Server) apiSiteLogs(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		jsonError(w, http.StatusServiceUnavailable, "Node manager unavailable.")
		return
	}
	v := viewerFrom(r.Context())
	sec, err := s.db.SiteSecurityByID(r.Context(), v.scope(), r.PathValue("id"))
	if err != nil {
		s.apiStoreError(w, r, err, "Site not found.")
		return
	}
	entries, err := s.opt.Ops.TailSiteLogs(r.Context(), sec.NodeID, &agentv1.TailSiteLogsRequest{
		Domain:      sec.Domain,
		Kind:        r.URL.Query().Get("kind"),
		StatusClass: r.URL.Query().Get("status"),
		Query:       r.URL.Query().Get("q"),
		Limit:       250,
	})
	if err != nil {
		jsonError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"domain": sec.Domain, "entries": entries})
}

// ───────────────────────────── 1-Click CMS Apps & Node.js Runtimes UI & API

type appsPageData struct {
	Catalog     []appinstall.AppSpec
	Deployments []paneldb.AppDeployment
	Sites       []paneldb.Site
	Accounts    []paneldb.Account
	Runtimes    map[string][]string
}

type cmsDBCreds struct {
	Name string `json:"name"`
	User string `json:"user"`
	Pass string `json:"password"`
	Host string `json:"host"`
}

type appDeployStore interface {
	CreateDatabase(ctx context.Context, sc paneldb.Scope, in paneldb.DatabaseInput) (string, string, error)
	CreateDatabaseUser(ctx context.Context, sc paneldb.Scope, in paneldb.DatabaseUserInput, seal paneldb.Sealer) (string, string, error)
	SiteSecurityByID(ctx context.Context, sc paneldb.Scope, siteID string) (paneldb.SiteSecurityDetail, error)
	ListAppDeployments(ctx context.Context, sc paneldb.Scope) ([]paneldb.AppDeployment, error)
	CreateAppDeployment(ctx context.Context, sc paneldb.Scope, in paneldb.AppDeployment, actorID string) (paneldb.AppDeployment, error)
	GetAppDeployment(ctx context.Context, sc paneldb.Scope, id string) (paneldb.AppDeployment, error)
	SetAppDeploymentStatus(ctx context.Context, sc paneldb.Scope, id, status, actorID string) error
	UpsertScannedAppDeployment(ctx context.Context, sc paneldb.Scope, in paneldb.AppDeployment, actorID string) (paneldb.AppDeployment, bool, error)
	DeleteAppDeployment(ctx context.Context, sc paneldb.Scope, id, actorID string) (paneldb.AppDeployment, error)
	AccountByID(ctx context.Context, sc paneldb.Scope, id string) (paneldb.CustomerAccount, error)
	ListAccounts(ctx context.Context, sc paneldb.Scope) ([]paneldb.Account, error)
	ListSites(ctx context.Context, sc paneldb.Scope) ([]paneldb.Site, error)
}

var _ appDeployStore = (*paneldb.DB)(nil)

func (s *Server) appsDB() appDeployStore {
	if s.appTestStore != nil {
		return s.appTestStore
	}
	return s.db
}

func sanitizeAppDBSlug(slug string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(slug) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
		if b.Len() >= 10 {
			break
		}
	}
	if b.Len() == 0 {
		return "app"
	}
	return b.String()
}

func (s *Server) autoProvisionAppDB(ctx context.Context, sc paneldb.Scope, accountID, slug string) (cmsDBCreds, error) {
	if s.opt.Secrets == nil {
		return cmsDBCreds{}, errors.New("database auto-provisioning requires ULTRAPANEL_KEK_FILE")
	}
	var rnd [3]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return cmsDBCreds{}, err
	}
	suffix := sanitizeAppDBSlug(slug) + "_" + hex.EncodeToString(rnd[:])
	dbID, dbName, err := s.appsDB().CreateDatabase(ctx, sc, paneldb.DatabaseInput{
		AccountID: accountID,
		Suffix:    suffix,
	})
	if err != nil {
		return cmsDBCreds{}, err
	}
	pass := dbPassword()
	_, dbUser, err := s.appsDB().CreateDatabaseUser(ctx, sc, paneldb.DatabaseUserInput{
		AccountID:   accountID,
		Suffix:      suffix,
		Password:    pass,
		DatabaseIDs: []string{dbID},
	}, s.seal)
	if err != nil {
		return cmsDBCreds{}, err
	}
	return cmsDBCreds{
		Name: dbName,
		User: dbUser,
		Pass: pass,
		Host: "localhost:/run/mysqld/mysqld.sock",
	}, nil
}

func presetResources(preset string) (cpu, mem, tasks uint32) {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "small":
		return 250, 256, 100
	case "large":
		return 1000, 2048, 800
	default:
		return 500, 1024, 300
	}
}

func clampRuntimeResources(preset string, acct *paneldb.CustomerAccount) (cpu, mem, tasks, iops uint32) {
	cpu, mem, tasks = presetResources(preset)
	if acct == nil {
		return cpu, mem, tasks, 0
	}
	if acct.CPUMillicores > 0 && cpu > uint32(acct.CPUMillicores) {
		cpu = uint32(acct.CPUMillicores)
	}
	if acct.MemoryMB > 0 && mem > uint32(acct.MemoryMB) {
		mem = uint32(acct.MemoryMB)
	}
	if acct.TasksMax > 0 && tasks > uint32(acct.TasksMax) {
		tasks = uint32(acct.TasksMax)
	}
	if acct.IOPSLimit > 0 {
		iops = uint32(acct.IOPSLimit)
	}
	return cpu, mem, tasks, iops
}

func (s *Server) installCMSCore(ctx context.Context, v *viewer, siteID, slug, explicitDocroot, subdir string, autoDB bool) (paneldb.AppDeployment, *cmsDBCreds, string, int, error) {
	sec, err := s.appsDB().SiteSecurityByID(ctx, v.scope(), siteID)
	if err != nil {
		return paneldb.AppDeployment{}, nil, "", http.StatusUnprocessableEntity, errors.New("Select a valid target website.")
	}
	spec, ok := appinstall.LookupApp(slug)
	if !ok {
		return paneldb.AppDeployment{}, nil, "", http.StatusUnprocessableEntity, errors.New("Unsupported application slug.")
	}
	if err := appinstall.CheckMinPHP(sec.PHPVersion, spec.MinPHP); err != nil {
		return paneldb.AppDeployment{}, nil, "", http.StatusUnprocessableEntity, err
	}
	targetDocroot := strings.TrimSpace(explicitDocroot)
	if targetDocroot == "" {
		var derr error
		targetDocroot, derr = appinstall.ResolveInstallDocroot(sec.Docroot, subdir)
		if derr != nil {
			return paneldb.AppDeployment{}, nil, "", http.StatusUnprocessableEntity, derr
		}
	}

	var creds *cmsDBCreds
	if autoDB && spec.NeedsDB {
		if v.Account != nil && !v.Account.Has("databases") {
			return paneldb.AppDeployment{}, nil, "", http.StatusForbidden, errors.New("Your hosting plan does not include MySQL databases.")
		}
		c, derr := s.autoProvisionAppDB(ctx, v.scope(), sec.AccountID, spec.Slug)
		if derr != nil {
			return paneldb.AppDeployment{}, nil, "", http.StatusUnprocessableEntity, fmt.Errorf("auto-create MySQL database failed: %w", derr)
		}
		creds = &c
	}

	dep, err := s.appsDB().CreateAppDeployment(ctx, v.scope(), paneldb.AppDeployment{
		AccountID: sec.AccountID, DomainID: sec.SiteID, Kind: "cms",
		AppSlug: spec.Slug, Name: spec.Name, RuntimeVersion: spec.Version, Docroot: targetDocroot,
	}, v.Principal.ID)
	if err != nil {
		return paneldb.AppDeployment{}, creds, "", http.StatusUnprocessableEntity, err
	}
	msg := "Registered " + spec.Name + " deployment."
	if s.opt.Ops != nil {
		siteURL := "https://" + sec.Domain
		if sub := strings.Trim(strings.TrimSpace(subdir), "/"); sub != "" {
			siteURL += "/" + sub
		}
		req := &agentv1.ManageAppRequest{
			UnixUid: uint32(dep.UID),
			Action:  "install_cms",
			AppSlug: spec.Slug,
			Docroot: targetDocroot,
			SiteUrl: siteURL,
		}
		if creds != nil {
			req.DbName = creds.Name
			req.DbUser = creds.User
			req.DbPassword = creds.Pass
			req.DbHost = creds.Host
		}
		resp, aerr := s.opt.Ops.ManageApp(ctx, dep.NodeID, req)
		if aerr != nil {
			_ = s.appsDB().SetAppDeploymentStatus(ctx, v.scope(), dep.ID, "failed", v.Principal.ID)
			return dep, creds, "", http.StatusBadGateway, fmt.Errorf("App extract failed: %w", aerr)
		}
		msg = resp.GetMessage() + " (" + spec.InstallHints + ")"
	}
	return dep, creds, msg, http.StatusOK, nil
}

func (s *Server) createRuntimeCore(ctx context.Context, v *viewer, in paneldb.AppDeployment, preset string, installDeps bool) (paneldb.AppDeployment, string, int, error) {
	dep, err := s.appsDB().CreateAppDeployment(ctx, v.scope(), in, v.Principal.ID)
	if err != nil {
		code := http.StatusUnprocessableEntity
		if errors.Is(err, paneldb.ErrConflict) {
			code = http.StatusConflict
		} else if errors.Is(err, paneldb.ErrNotFound) {
			code = http.StatusNotFound
		}
		return dep, "", code, err
	}
	var acct *paneldb.CustomerAccount
	if v.Account != nil && (v.Account.ID == dep.AccountID || dep.AccountID == "") {
		acct = v.Account
	} else if dep.AccountID != "" {
		if a, aerr := s.appsDB().AccountByID(ctx, v.scope(), dep.AccountID); aerr == nil {
			acct = &a
		}
	}
	cpu, mem, tasks, iops := clampRuntimeResources(preset, acct)
	notice := "Created rootless runtime container " + dep.Name + "."
	if s.opt.Ops != nil {
		resp, aerr := s.opt.Ops.ManageApp(ctx, dep.NodeID, &agentv1.ManageAppRequest{
			UnixUid: uint32(dep.UID), Action: "create_runtime", Name: dep.Name, Runtime: dep.Kind,
			Version: dep.RuntimeVersion, Docroot: dep.Docroot, Port: uint32(dep.Port), StartupCmd: dep.StartupCmd,
			CpuMillicores: cpu, MemoryMb: mem, TasksMax: tasks, IopsLimit: iops, InstallDeps: installDeps,
		})
		if aerr != nil {
			notice = "Runtime saved in panel, node start warning: " + aerr.Error()
		} else if resp.GetMessage() != "" {
			notice = resp.GetMessage()
		}
	}
	return dep, notice, http.StatusOK, nil
}

func (s *Server) renderApps(w http.ResponseWriter, r *http.Request, status int, p page) {
	v := viewerFrom(r.Context())
	deps, err := s.db.ListAppDeployments(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	sites, err := s.db.ListSites(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	accts, err := s.accountChoices(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p.Title, p.Active, p.URL = "Applications & Runtimes", v.nav("apps"), v.Base+"/apps"
	p.Data = appsPageData{
		Catalog:     appinstall.Catalog(),
		Deployments: deps,
		Sites:       sites,
		Accounts:    accts,
		Runtimes:    appinstall.SupportedRuntimes,
	}
	s.render(w, r, status, "apps", p)
}

func (s *Server) appsPage(w http.ResponseWriter, r *http.Request) {
	s.renderApps(w, r, http.StatusOK, page{})
}

func (s *Server) appInstallCMS(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	slug := strings.TrimSpace(r.PostFormValue("app_slug"))
	siteID := strings.TrimSpace(r.PostFormValue("site_id"))
	docroot := strings.TrimSpace(r.PostFormValue("docroot"))
	subdir := strings.TrimSpace(r.PostFormValue("subdir"))
	autoDB := r.PostFormValue("auto_db") == "on"

	dep, creds, msg, code, err := s.installCMSCore(r.Context(), v, siteID, slug, docroot, subdir, autoDB)
	if err != nil {
		s.renderApps(w, r, code, page{Error: err.Error()})
		return
	}
	p := page{Notice: msg}
	if creds != nil {
		p.Secret = &secret{
			Label: "MySQL Database Credentials (" + dep.Name + ")",
			Value: fmt.Sprintf("Database: %s\nUsername: %s\nPassword: %s\nHost: localhost (socket /run/mysqld/mysqld.sock)", creds.Name, creds.User, creds.Pass),
			Hint:  "Save this password now — it is not stored in plain text after leaving this page.",
		}
	}
	s.audit(r, "app.cms.install", "domain", dep.DomainID, map[string]any{"slug": dep.AppSlug, "docroot": dep.Docroot, "auto_db": creds != nil})
	s.renderApps(w, r, http.StatusOK, p)
}

func (s *Server) appCreateRuntime(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	acctID := actingAccount(r, r.PostFormValue("account"))
	siteID := strings.TrimSpace(r.PostFormValue("site_id"))
	if acctID == "" && siteID != "" {
		if sec, err := s.db.SiteSecurityByID(r.Context(), v.scope(), siteID); err == nil {
			acctID = sec.AccountID
		}
	}
	port, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("port")))
	preset := strings.TrimSpace(r.PostFormValue("preset"))
	installDeps := r.PostFormValue("install_deps") == "on"

	dep, notice, code, err := s.createRuntimeCore(r.Context(), v, paneldb.AppDeployment{
		AccountID:      acctID,
		DomainID:       siteID,
		Kind:           strings.TrimSpace(r.PostFormValue("runtime")),
		AppSlug:        strings.TrimSpace(r.PostFormValue("runtime")),
		Name:           strings.TrimSpace(r.PostFormValue("name")),
		RuntimeVersion: strings.TrimSpace(r.PostFormValue("version")),
		Docroot:        strings.TrimSpace(r.PostFormValue("docroot")),
		Port:           port,
		StartupCmd:     strings.TrimSpace(r.PostFormValue("startup_cmd")),
	}, preset, installDeps)
	if err != nil {
		s.renderApps(w, r, code, page{Error: err.Error()})
		return
	}
	s.audit(r, "app.runtime.created", "account", dep.AccountID, map[string]any{"name": dep.Name, "runtime": dep.Kind, "port": dep.Port})
	s.renderApps(w, r, http.StatusOK, page{Notice: notice})
}

func (s *Server) appRuntimeActionCore(ctx context.Context, v *viewer, id, action, targetStatus string) (paneldb.AppDeployment, string, int, error) {
	dep, err := s.appsDB().GetAppDeployment(ctx, v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		return dep, "", http.StatusNotFound, errors.New("App deployment not found.")
	}
	if err != nil {
		return dep, "", http.StatusInternalServerError, err
	}
	if dep.Kind == "cms" {
		return dep, "", http.StatusUnprocessableEntity, errors.New("Start/stop actions apply only to Node.js runtime containers.")
	}
	msg := "Updated runtime status to " + targetStatus + "."
	if s.opt.Ops != nil {
		resp, aerr := s.opt.Ops.ManageApp(ctx, dep.NodeID, &agentv1.ManageAppRequest{
			UnixUid: uint32(dep.UID), Action: action, Name: dep.Name, Runtime: dep.Kind,
			Version: dep.RuntimeVersion, Docroot: dep.Docroot, Port: uint32(dep.Port), StartupCmd: dep.StartupCmd,
		})
		if aerr != nil {
			return dep, "", http.StatusBadGateway, aerr
		}
		if resp.GetMessage() != "" {
			msg = resp.GetMessage()
		}
	}
	if serr := s.appsDB().SetAppDeploymentStatus(ctx, v.scope(), dep.ID, targetStatus, v.Principal.ID); serr != nil {
		return dep, "", http.StatusInternalServerError, serr
	}
	return dep, msg, http.StatusOK, nil
}

func (s *Server) appRuntimeAction(action, targetStatus string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, id := viewerFrom(r.Context()), r.PathValue("id")
		dep, msg, code, err := s.appRuntimeActionCore(r.Context(), v, id, action, targetStatus)
		if err != nil {
			if code >= 500 && code != http.StatusBadGateway {
				s.serverError(w, r, err)
				return
			}
			s.renderApps(w, r, code, page{Error: err.Error()})
			return
		}
		s.audit(r, "app."+action, "app", dep.ID, map[string]any{"name": dep.Name, "status": targetStatus})
		s.renderApps(w, r, http.StatusOK, page{Notice: msg})
	}
}

func (s *Server) scanAppsCore(ctx context.Context, v *viewer, accountID string) (discovered, imported int, results []paneldb.AppDeployment, err error) {
	if s.opt.Ops == nil {
		return 0, 0, nil, errors.New("node manager unavailable")
	}
	type targetAcct struct {
		ID     string
		NodeID string
		UID    int
	}
	var targets []targetAcct
	if v.Account != nil {
		targets = append(targets, targetAcct{ID: v.Account.ID, NodeID: v.Account.NodeID, UID: v.Account.UID})
	} else if accountID != "" {
		acct, aerr := s.appsDB().AccountByID(ctx, v.scope(), accountID)
		if aerr != nil {
			return 0, 0, nil, aerr
		}
		targets = append(targets, targetAcct{ID: acct.ID, NodeID: acct.NodeID, UID: acct.UID})
	} else {
		accts, aerr := s.appsDB().ListAccounts(ctx, v.scope())
		if aerr != nil {
			return 0, 0, nil, aerr
		}
		for _, a := range accts {
			if a.Status == "active" || a.Status == "provisioning" {
				if acct, cerr := s.appsDB().AccountByID(ctx, v.scope(), a.ID); cerr == nil {
					targets = append(targets, targetAcct{ID: acct.ID, NodeID: acct.NodeID, UID: acct.UID})
				}
			}
		}
	}
	type scanUIDTarget struct {
		UID      int
		DomainID string
	}
	for _, t := range targets {
		if t.NodeID == "" {
			continue
		}
		var scanUIDs []scanUIDTarget
		seenUID := make(map[int]bool)
		if sites, serr := s.appsDB().ListSites(ctx, paneldb.OnlyAccount(t.ID)); serr == nil {
			for _, st := range sites {
				if st.UID >= 1000 && !seenUID[st.UID] {
					seenUID[st.UID] = true
					scanUIDs = append(scanUIDs, scanUIDTarget{UID: st.UID, DomainID: st.ID})
				}
			}
		}
		if t.UID >= 1000 && !seenUID[t.UID] {
			scanUIDs = append(scanUIDs, scanUIDTarget{UID: t.UID})
		}
		for _, su := range scanUIDs {
			resp, merr := s.opt.Ops.ManageApp(ctx, t.NodeID, &agentv1.ManageAppRequest{
				UnixUid: uint32(su.UID),
				Action:  "scan_apps",
			})
			if merr != nil {
				continue
			}
			for _, d := range resp.GetDetected() {
				discovered++
				dep, ins, uerr := s.appsDB().UpsertScannedAppDeployment(ctx, v.scope(), paneldb.AppDeployment{
					AccountID:      t.ID,
					DomainID:       su.DomainID,
					UID:            su.UID,
					Kind:           d.GetKind(),
					AppSlug:        d.GetAppSlug(),
					Name:           d.GetName(),
					RuntimeVersion: d.GetVersion(),
					Docroot:        d.GetDocroot(),
				}, v.Principal.ID)
				if uerr == nil {
					if ins {
						imported++
					}
					results = append(results, dep)
				}
			}
		}
	}
	return discovered, imported, results, nil
}

func (s *Server) appsScan(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	acctID := actingAccount(r, r.PostFormValue("account"))
	discovered, imported, _, err := s.scanAppsCore(r.Context(), v, acctID)
	if err != nil {
		s.renderApps(w, r, http.StatusServiceUnavailable, page{Error: "App scan failed: " + err.Error()})
		return
	}
	s.audit(r, "app.scanned", "account", acctID, map[string]any{"discovered": discovered, "imported": imported})
	s.renderApps(w, r, http.StatusOK, page{
		Notice: fmt.Sprintf("Scanned tenant document roots: detected %d application(s), imported %d new entry(ies).", discovered, imported),
	})
}

func (s *Server) deleteAppCore(ctx context.Context, v *viewer, id string) (paneldb.AppDeployment, error) {
	dep, err := s.appsDB().DeleteAppDeployment(ctx, v.scope(), id, v.Principal.ID)
	if err != nil {
		return dep, err
	}
	if dep.Kind != "cms" && s.opt.Ops != nil {
		_, _ = s.opt.Ops.ManageApp(ctx, dep.NodeID, &agentv1.ManageAppRequest{
			UnixUid: uint32(dep.UID), Action: "delete_runtime", Name: dep.Name, Runtime: dep.Kind,
			Version: dep.RuntimeVersion, Docroot: dep.Docroot, Port: uint32(dep.Port),
		})
	}
	return dep, nil
}

func (s *Server) appDelete(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	dep, err := s.deleteAppCore(r.Context(), v, id)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderApps(w, r, http.StatusNotFound, page{Error: "App deployment not found."})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "app.deleted", "app", id, map[string]any{"name": dep.Name})
	s.renderApps(w, r, http.StatusOK, page{Notice: "Removed app " + dep.Name + "."})
}

func (s *Server) apiAppsCatalog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"catalog": appinstall.Catalog(), "runtimes": appinstall.SupportedRuntimes})
}

func (s *Server) apiAppsList(w http.ResponseWriter, r *http.Request) {
	deps, err := s.appsDB().ListAppDeployments(r.Context(), viewerFrom(r.Context()).scope())
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"apps": deps})
}

func (s *Server) apiAppCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	var req struct {
		paneldb.AppDeployment
		Subdir      string `json:"subdir"`
		AutoDB      bool   `json:"auto_db"`
		Preset      string `json:"preset"`
		InstallDeps bool   `json:"install_deps"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.AccountID = actingAccount(r, req.AccountID)
	if req.Kind == "" {
		req.Kind = "cms"
	}
	if req.Kind == "cms" {
		if req.DomainID != "" {
			dep, creds, msg, code, err := s.installCMSCore(r.Context(), v, req.DomainID, req.AppSlug, req.Docroot, req.Subdir, req.AutoDB)
			if err != nil {
				jsonError(w, code, err.Error())
				return
			}
			out := map[string]any{"app": dep, "message": msg}
			if creds != nil {
				out["database"] = creds
			}
			writeJSON(w, http.StatusCreated, out)
			return
		}
		dep, err := s.appsDB().CreateAppDeployment(r.Context(), v.scope(), req.AppDeployment, v.Principal.ID)
		if err != nil {
			s.apiStoreError(w, r, err, "Invalid app deployment.")
			return
		}
		if s.opt.Ops != nil {
			if _, aerr := s.opt.Ops.ManageApp(r.Context(), dep.NodeID, &agentv1.ManageAppRequest{
				UnixUid: uint32(dep.UID), Action: "install_cms", AppSlug: dep.AppSlug, Docroot: dep.Docroot,
			}); aerr != nil {
				_ = s.appsDB().SetAppDeploymentStatus(r.Context(), v.scope(), dep.ID, "failed", v.Principal.ID)
				jsonError(w, http.StatusBadGateway, aerr.Error())
				return
			}
		}
		writeJSON(w, http.StatusCreated, dep)
		return
	}

	dep, notice, code, err := s.createRuntimeCore(r.Context(), v, req.AppDeployment, req.Preset, req.InstallDeps)
	if err != nil {
		jsonError(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"app": dep, "message": notice})
}

func (s *Server) apiAppRuntimeAction(action, targetStatus string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := viewerFrom(r.Context())
		dep, msg, code, err := s.appRuntimeActionCore(r.Context(), v, r.PathValue("id"), action, targetStatus)
		if err != nil {
			jsonError(w, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": dep.ID, "status": targetStatus, "message": msg})
	}
}

func (s *Server) apiAppsScan(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	var q struct {
		AccountID string `json:"account_id"`
	}
	if r.ContentLength > 0 {
		if !readJSON(w, r, &q) {
			return
		}
	}
	acctID := actingAccount(r, q.AccountID)
	discovered, imported, apps, err := s.scanAppsCore(r.Context(), v, acctID)
	if err != nil {
		jsonError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"discovered": discovered,
		"imported":   imported,
		"apps":       apps,
	})
}

func (s *Server) apiAppDelete(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if _, err := s.deleteAppCore(r.Context(), v, r.PathValue("id")); err != nil {
		s.apiStoreError(w, r, err, "App deployment not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// ───────────────────────────── Git Repositories & Push Webhook

type gitPageData struct {
	Repos     []paneldb.GitRepository
	Sites     []paneldb.Site
	Accounts  []paneldb.Account
	PublicURL string
}

func (s *Server) renderGit(w http.ResponseWriter, r *http.Request, status int, p page) {
	v := viewerFrom(r.Context())
	repos, err := s.db.ListGitRepos(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	sites, err := s.db.ListSites(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	accts, err := s.accountChoices(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	pub := s.opt.PublicURL
	if pub == "" {
		pub = "https://" + r.Host
	}
	p.Title, p.Active, p.URL = "Git Deployments", v.nav("git"), v.Base+"/git"
	p.Data = gitPageData{Repos: repos, Sites: sites, Accounts: accts, PublicURL: pub}
	s.render(w, r, status, "git", p)
}

func (s *Server) gitPage(w http.ResponseWriter, r *http.Request) {
	s.renderGit(w, r, http.StatusOK, page{})
}

func (s *Server) gitRepoCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	acctID := actingAccount(r, r.PostFormValue("account"))
	siteID := strings.TrimSpace(r.PostFormValue("site_id"))
	deployDir := strings.TrimSpace(r.PostFormValue("deploy_dir"))
	if siteID != "" {
		if sec, err := s.db.SiteSecurityByID(r.Context(), v.scope(), siteID); err == nil {
			acctID = sec.AccountID
			if deployDir == "" {
				deployDir = sec.Docroot
			}
		}
	}
	created, err := s.db.CreateGitRepo(r.Context(), v.scope(), paneldb.GitRepository{
		AccountID:  acctID,
		DomainID:   siteID,
		Name:       strings.TrimSpace(r.PostFormValue("name")),
		RepoURL:    strings.TrimSpace(r.PostFormValue("repo_url")),
		Branch:     strings.TrimSpace(r.PostFormValue("branch")),
		DeployDir:  deployDir,
		DeployMode: strings.TrimSpace(r.PostFormValue("deploy_mode")),
	}, v.Principal.ID)
	if err != nil {
		s.renderGit(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()})
		return
	}
	pub := s.opt.PublicURL
	if pub == "" {
		pub = "https://" + r.Host
	}
	hookURL := fmt.Sprintf("%s/webhooks/git/%s/%s", strings.TrimRight(pub, "/"), created.ID, created.WebhookSecret)
	s.audit(r, "git.repo.created", "account", created.AccountID, map[string]any{"name": created.Name})
	s.renderGit(w, r, http.StatusOK, page{
		Notice: "Git repository " + created.Name + " configured.",
		Secret: &secret{
			Label: "Push Webhook URL (shown once)",
			Value: hookURL,
			Hint:  "Add this POST URL as a webhook on GitHub/GitLab/Bitbucket to trigger automatic deployments on push.",
		},
	})
}

func (s *Server) gitRepoDeploy(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if s.opt.Ops == nil {
		s.renderGit(w, r, http.StatusServiceUnavailable, page{Error: "Node manager unavailable."})
		return
	}
	repo, err := s.db.GitRepoByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderGit(w, r, http.StatusNotFound, page{Error: "Git repository not found."})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	resp, derr := s.opt.Ops.ManageGit(r.Context(), repo.NodeID, &agentv1.ManageGitRequest{
		UnixUid: uint32(repo.UID), Action: "deploy", Name: repo.Name,
		RepoUrl: repo.RepoURL, Branch: repo.Branch, DeployDir: repo.DeployDir,
	})
	if derr != nil {
		_ = s.db.RecordGitDeploy(r.Context(), id, repo.LastCommit, "failed: "+derr.Error())
		s.renderGit(w, r, http.StatusBadGateway, page{Error: "Git deploy failed: " + derr.Error()})
		return
	}
	_ = s.db.RecordGitDeploy(r.Context(), id, resp.GetCommit(), "succeeded")
	s.audit(r, "git.repo.deployed", "git_repo", id, map[string]any{"commit": resp.GetCommit()})
	s.renderGit(w, r, http.StatusOK, page{Notice: fmt.Sprintf("Deployed %s (%s) into ~/%s.", repo.Name, resp.GetCommit(), repo.DeployDir)})
}

func (s *Server) gitRepoDelete(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if err := s.db.DeleteGitRepo(r.Context(), v.scope(), id, v.Principal.ID); err != nil {
		s.renderGit(w, r, http.StatusNotFound, page{Error: "Git repository not found."})
		return
	}
	s.audit(r, "git.repo.deleted", "git_repo", id, nil)
	s.renderGit(w, r, http.StatusOK, page{Notice: "Git repository deleted (deployed files preserved)."})
}

func (s *Server) gitWebhookPush(w http.ResponseWriter, r *http.Request) {
	okRate, rerr := s.db.RateLimitHit(r.Context(), "gitwh:ip:"+clientIP(r).String(), 60, time.Minute)
	if rerr != nil {
		s.apiServerError(w, r, rerr)
		return
	}
	if !okRate {
		jsonError(w, http.StatusTooManyRequests, "Too many webhook requests.")
		return
	}
	repo, ok, err := s.db.VerifyGitWebhook(r.Context(), r.PathValue("id"), r.PathValue("token"))
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	if !ok {
		jsonError(w, http.StatusUnauthorized, "Invalid webhook token.")
		return
	}
	if s.opt.Ops == nil {
		jsonError(w, http.StatusServiceUnavailable, "Node manager unavailable.")
		return
	}
	resp, derr := s.opt.Ops.ManageGit(r.Context(), repo.NodeID, &agentv1.ManageGitRequest{
		UnixUid: uint32(repo.UID), Action: "deploy", Name: repo.Name,
		RepoUrl: repo.RepoURL, Branch: repo.Branch, DeployDir: repo.DeployDir,
	})
	if derr != nil {
		s.opt.Logger.Error("git webhook deploy failed", "repo", repo.ID, "err", derr)
		_ = s.db.RecordGitDeploy(r.Context(), repo.ID, repo.LastCommit, "failed")
		jsonError(w, http.StatusBadGateway, "Git deployment failed.")
		return
	}
	_ = s.db.RecordGitDeploy(r.Context(), repo.ID, resp.GetCommit(), "succeeded")
	writeJSON(w, http.StatusOK, map[string]string{"status": "deployed", "commit": resp.GetCommit()})
}

func (s *Server) apiGitList(w http.ResponseWriter, r *http.Request) {
	list, err := s.db.ListGitRepos(r.Context(), viewerFrom(r.Context()).scope())
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"repositories": list})
}

func (s *Server) apiGitCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	var req paneldb.GitRepository
	if !readJSON(w, r, &req) {
		return
	}
	req.AccountID = actingAccount(r, req.AccountID)
	created, err := s.db.CreateGitRepo(r.Context(), v.scope(), req, v.Principal.ID)
	if err != nil {
		s.apiStoreError(w, r, err, "Invalid repository settings.")
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) apiGitDeploy(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		jsonError(w, http.StatusServiceUnavailable, "Node manager unavailable.")
		return
	}
	repo, err := s.db.GitRepoByID(r.Context(), viewerFrom(r.Context()).scope(), r.PathValue("id"))
	if err != nil {
		s.apiStoreError(w, r, err, "Git repository not found.")
		return
	}
	resp, derr := s.opt.Ops.ManageGit(r.Context(), repo.NodeID, &agentv1.ManageGitRequest{
		UnixUid: uint32(repo.UID), Action: "deploy", Name: repo.Name,
		RepoUrl: repo.RepoURL, Branch: repo.Branch, DeployDir: repo.DeployDir,
	})
	if derr != nil {
		jsonError(w, http.StatusBadGateway, derr.Error())
		return
	}
	_ = s.db.RecordGitDeploy(r.Context(), repo.ID, resp.GetCommit(), "succeeded")
	writeJSON(w, http.StatusOK, map[string]string{"commit": resp.GetCommit(), "output": resp.GetOutput()})
}

func (s *Server) apiGitDelete(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if err := s.db.DeleteGitRepo(r.Context(), v.scope(), r.PathValue("id"), v.Principal.ID); err != nil {
		s.apiStoreError(w, r, err, "Git repository not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// ───────────────────────────── WordPress Extras (Scan, Debug, Maintenance, Presets, Staging Push)

func (s *Server) wordpressScan(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		s.renderWordPress(w, r, http.StatusServiceUnavailable, page{Error: "Node manager unavailable."}, "", "", nil)
		return
	}
	sec, ok := s.wpSiteContext(w, r)
	if !ok {
		return
	}
	resp, err := s.opt.Ops.ManageWordPress(r.Context(), sec.NodeID, &agentv1.ManageWordPressRequest{
		UnixUid: uint32(sec.UID), PhpVersion: sec.PHPVersion, Docroot: sec.Docroot, Action: "scan",
	})
	if err != nil {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, "", "", nil)
		return
	}
	var lines []string
	for _, item := range resp.GetScanned() {
		lines = append(lines, fmt.Sprintf("~/%s  (WordPress %s)", item.GetDocroot(), item.GetVersion()))
	}
	out := "No wp-config.php installations found inside tenant home."
	if len(lines) > 0 {
		out = strings.Join(lines, "\n")
	}
	s.renderWordPress(w, r, http.StatusOK, page{Notice: fmt.Sprintf("Scanned tenant home: found %d WordPress install(s).", len(lines))}, out, "", nil)
}

func (s *Server) wordpressToggleFlag(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		s.renderWordPress(w, r, http.StatusServiceUnavailable, page{Error: "Node manager unavailable."}, "", "", nil)
		return
	}
	sec, ok := s.wpSiteContext(w, r)
	if !ok {
		return
	}
	action := strings.TrimSpace(r.PostFormValue("wp_action")) // debug | maintenance
	enabled := r.PostFormValue("enabled") == "on"
	req := &agentv1.ManageWordPressRequest{
		UnixUid: uint32(sec.UID), PhpVersion: sec.PHPVersion, Docroot: sec.Docroot, Action: action,
		DebugEnabled: enabled, MaintenanceEnabled: enabled,
	}
	resp, err := s.opt.Ops.ManageWordPress(r.Context(), sec.NodeID, req)
	if err != nil {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, "", "", nil)
		return
	}
	s.audit(r, "wordpress."+action, "domain", sec.SiteID, map[string]any{"enabled": enabled})
	s.renderWordPress(w, r, http.StatusOK, page{Notice: fmt.Sprintf("Updated WordPress %s = %v on %s.", action, enabled, sec.Domain)}, resp.GetOutput(), "", nil)
}

func (s *Server) wordpressPushStaging(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		s.renderWordPress(w, r, http.StatusServiceUnavailable, page{Error: "Node manager unavailable."}, "", "", nil)
		return
	}
	sec, ok := s.wpSiteContext(w, r)
	if !ok {
		return
	}
	resp, err := s.opt.Ops.ManageWordPress(r.Context(), sec.NodeID, &agentv1.ManageWordPressRequest{
		UnixUid: uint32(sec.UID), PhpVersion: sec.PHPVersion, Docroot: sec.Docroot, Action: "push-staging",
		StagingDocroot: strings.TrimSpace(r.PostFormValue("staging_docroot")),
		StagingUrl:     strings.TrimSpace(r.PostFormValue("staging_url")),
		SiteUrl:        "https://" + sec.Domain,
	})
	if err != nil {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, "", "", nil)
		return
	}
	s.audit(r, "wordpress.push_staging", "domain", sec.SiteID, nil)
	s.renderWordPress(w, r, http.StatusOK, page{Notice: "Staging files and URLs pushed live to " + sec.Domain + "."}, resp.GetOutput(), "", nil)
}

func (s *Server) wordpressPresetSave(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if v.Account == nil && !v.IsAdmin() {
		s.renderWordPress(w, r, http.StatusForbidden, page{Error: "Only administrators can create global presets."}, "", "", nil)
		return
	}
	split := func(s string) []string {
		var out []string
		for _, part := range strings.FieldsFunc(s, func(c rune) bool { return c == ',' || c == '\n' || c == ' ' }) {
			if t := strings.TrimSpace(part); t != "" {
				out = append(out, t)
			}
		}
		return out
	}
	acctID := ""
	if v.Account != nil {
		acctID = v.Account.ID
	}
	_, err := s.db.CreateWPPreset(r.Context(), paneldb.WPPresetBundle{
		AccountID: acctID,
		Name:      strings.TrimSpace(r.PostFormValue("name")),
		Plugins:   split(r.PostFormValue("plugins")),
		Themes:    split(r.PostFormValue("themes")),
	}, v.Principal.ID)
	if err != nil {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, "", "", nil)
		return
	}
	s.renderWordPress(w, r, http.StatusOK, page{Notice: "Saved WordPress plugin & theme preset."}, "", "", nil)
}

func (s *Server) wordpressPresetApply(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		s.renderWordPress(w, r, http.StatusServiceUnavailable, page{Error: "Node manager unavailable."}, "", "", nil)
		return
	}
	v := viewerFrom(r.Context())
	sec, ok := s.wpSiteContext(w, r)
	if !ok {
		return
	}
	presetID := strings.TrimSpace(r.PostFormValue("preset_id"))
	presets, err := s.db.ListWPPresets(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var chosen *paneldb.WPPresetBundle
	for i := range presets {
		if presets[i].ID == presetID {
			chosen = &presets[i]
			break
		}
	}
	if chosen == nil {
		s.renderWordPress(w, r, http.StatusNotFound, page{Error: "Preset not found."}, "", "", nil)
		return
	}
	resp, err := s.opt.Ops.ManageWordPress(r.Context(), sec.NodeID, &agentv1.ManageWordPressRequest{
		UnixUid: uint32(sec.UID), PhpVersion: sec.PHPVersion, Docroot: sec.Docroot, Action: "preset",
		PresetPlugins: chosen.Plugins, PresetThemes: chosen.Themes,
	})
	if err != nil {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, "", "", nil)
		return
	}
	s.renderWordPress(w, r, http.StatusOK, page{Notice: "Applied preset " + chosen.Name + " to " + sec.Domain + "."}, resp.GetOutput(), "", nil)
}

func (s *Server) wordpressPresetDelete(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if err := s.db.DeleteWPPreset(r.Context(), v.scope(), r.PathValue("id"), v.Principal.ID); err != nil {
		s.renderWordPress(w, r, http.StatusNotFound, page{Error: "Preset not found."}, "", "", nil)
		return
	}
	s.renderWordPress(w, r, http.StatusOK, page{Notice: "Preset deleted."}, "", "", nil)
}

func (s *Server) apiWPScan(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		jsonError(w, http.StatusServiceUnavailable, "Node manager unavailable.")
		return
	}
	var req struct {
		SiteID string `json:"site_id"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	sec, err := s.db.SiteSecurityByID(r.Context(), viewerFrom(r.Context()).scope(), req.SiteID)
	if err != nil {
		s.apiStoreError(w, r, err, "Site not found.")
		return
	}
	resp, err := s.opt.Ops.ManageWordPress(r.Context(), sec.NodeID, &agentv1.ManageWordPressRequest{
		UnixUid: uint32(sec.UID), PhpVersion: sec.PHPVersion, Docroot: sec.Docroot, Action: "scan",
	})
	if err != nil {
		jsonError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"installations": resp.GetScanned()})
}

func (s *Server) apiWPFlag(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.opt.Ops == nil {
			jsonError(w, http.StatusServiceUnavailable, "Node manager unavailable.")
			return
		}
		var req struct {
			SiteID  string `json:"site_id"`
			Enabled bool   `json:"enabled"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		sec, err := s.db.SiteSecurityByID(r.Context(), viewerFrom(r.Context()).scope(), req.SiteID)
		if err != nil {
			s.apiStoreError(w, r, err, "Site not found.")
			return
		}
		resp, err := s.opt.Ops.ManageWordPress(r.Context(), sec.NodeID, &agentv1.ManageWordPressRequest{
			UnixUid: uint32(sec.UID), PhpVersion: sec.PHPVersion, Docroot: sec.Docroot, Action: action,
			DebugEnabled: req.Enabled, MaintenanceEnabled: req.Enabled,
		})
		if err != nil {
			jsonError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"action": action, "enabled": req.Enabled, "output": resp.GetOutput()})
	}
}

// ───────────────────────────── Mail Delivery Tracking, Spam Tuning & Postfix Queue

type mailTrackingData struct {
	Domain  paneldb.MailDomain
	Events  []*agentv1.MailDeliveryEventSpec
	Status  string
	BackURL string
	URL     string
}

func (s *Server) mailTrackingPage(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	d, _, _, err := s.db.MailDomainByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	st := strings.TrimSpace(r.URL.Query().Get("status"))
	var events []*agentv1.MailDeliveryEventSpec
	var errMsg string
	if s.opt.Ops != nil {
		resp, merr := s.opt.Ops.ManageMailQueue(r.Context(), d.NodeID, &agentv1.ManageMailQueueRequest{
			Action: "track", FilterDomain: d.Name, StatusFilter: st, Limit: 200,
		})
		if merr != nil {
			errMsg = merr.Error()
		} else {
			events = resp.GetTracking()
		}
	}
	u := v.Base + "/mail/" + id + "/tracking"
	s.render(w, r, http.StatusOK, "mailqueue", page{
		Title: "Track Delivery · " + d.Name, Active: v.nav("mail"), URL: u, Error: errMsg,
		Data: mailTrackingData{Domain: d, Events: events, Status: st, BackURL: v.Base + "/mail/" + id, URL: u},
	})
}

func (s *Server) mailSpamSave(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	subj, _ := strconv.ParseFloat(strings.TrimSpace(r.PostFormValue("spam_subject_score")), 64)
	rej, _ := strconv.ParseFloat(strings.TrimSpace(r.PostFormValue("spam_reject_score")), 64)
	if err := s.db.SetMailDomainSpamScores(r.Context(), v.scope(), id, subj, rej, v.Principal.ID); err != nil {
		s.renderMailDomain(w, r, http.StatusUnprocessableEntity, id, page{Error: err.Error()}, nil)
		return
	}
	s.renderMailDomain(w, r, http.StatusOK, id, page{Notice: fmt.Sprintf("Spam filter thresholds updated (tag at %.1f, reject at %.1f).", subj, rej)}, nil)
}

type adminQueueData struct {
	IsAdminQueue bool
	Nodes        []paneldb.Node
	NodeID       string
	Queue        []*agentv1.MailQueueItemSpec
}

func (s *Server) renderMailQueue(w http.ResponseWriter, r *http.Request, status int, p page, nodeID string) {
	nodesList, err := s.db.ListNodes(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var mailNodes []paneldb.Node
	for _, n := range nodesList {
		if n.Status == "ready" && slices.Contains(n.Roles, "mail") {
			mailNodes = append(mailNodes, n)
			if nodeID == "" {
				nodeID = n.ID
			}
		}
	}
	var queue []*agentv1.MailQueueItemSpec
	if nodeID != "" && s.opt.Ops != nil {
		if resp, qerr := s.opt.Ops.ManageMailQueue(r.Context(), nodeID, &agentv1.ManageMailQueueRequest{Action: "list"}); qerr == nil {
			queue = resp.GetQueue()
		}
	}
	p.Title, p.Active, p.URL = "Postfix Mail Queue", "mailqueue", "/mail/queue"
	p.Data = adminQueueData{IsAdminQueue: true, Nodes: mailNodes, NodeID: nodeID, Queue: queue}
	s.render(w, r, status, "mailqueue", p)
}

func (s *Server) mailQueuePage(w http.ResponseWriter, r *http.Request) {
	s.renderMailQueue(w, r, http.StatusOK, page{}, strings.TrimSpace(r.URL.Query().Get("node")))
}

func (s *Server) mailQueueAction(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PostFormValue("node"))
	action := strings.TrimSpace(r.PostFormValue("queue_action"))
	qid := strings.TrimSpace(r.PostFormValue("queue_id"))
	if s.opt.Ops == nil {
		s.renderMailQueue(w, r, http.StatusServiceUnavailable, page{Error: "Node manager unavailable."}, nodeID)
		return
	}
	resp, err := s.opt.Ops.ManageMailQueue(r.Context(), nodeID, &agentv1.ManageMailQueueRequest{Action: action, QueueId: qid})
	if err != nil {
		s.renderMailQueue(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, nodeID)
		return
	}
	s.audit(r, "mail.queue."+action, "node", nodeID, map[string]any{"queue_id": qid})
	s.renderMailQueue(w, r, http.StatusOK, page{Notice: resp.GetMessage()}, nodeID)
}

func (s *Server) apiMailList(w http.ResponseWriter, r *http.Request) {
	doms, err := s.db.ListMailDomains(r.Context(), viewerFrom(r.Context()).scope())
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mail_domains": doms})
}

func (s *Server) apiMailTracking(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		jsonError(w, http.StatusServiceUnavailable, "Node manager unavailable.")
		return
	}
	d, _, _, err := s.db.MailDomainByID(r.Context(), viewerFrom(r.Context()).scope(), r.PathValue("id"))
	if err != nil {
		s.apiStoreError(w, r, err, "Mail domain not found.")
		return
	}
	resp, err := s.opt.Ops.ManageMailQueue(r.Context(), d.NodeID, &agentv1.ManageMailQueueRequest{
		Action: "track", FilterDomain: d.Name, StatusFilter: r.URL.Query().Get("status"), Limit: 200,
	})
	if err != nil {
		jsonError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"domain": d.Name, "events": resp.GetTracking()})
}

func (s *Server) apiMailQueueList(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		jsonError(w, http.StatusServiceUnavailable, "Node manager unavailable.")
		return
	}
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	if nodeID == "" {
		if nodesList, err := s.db.ListNodes(r.Context()); err == nil {
			for _, n := range nodesList {
				if n.Status == "ready" && slices.Contains(n.Roles, "mail") {
					nodeID = n.ID
					break
				}
			}
		}
	}
	if nodeID == "" {
		writeJSON(w, http.StatusOK, map[string]any{"queue": []any{}})
		return
	}
	resp, err := s.opt.Ops.ManageMailQueue(r.Context(), nodeID, &agentv1.ManageMailQueueRequest{Action: "list"})
	if err != nil {
		jsonError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"node_id": nodeID, "queue": resp.GetQueue()})
}

func (s *Server) apiMailQueueAction(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		jsonError(w, http.StatusServiceUnavailable, "Node manager unavailable.")
		return
	}
	var req struct {
		NodeID  string `json:"node_id"`
		Action  string `json:"action"`
		QueueID string `json:"queue_id"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	resp, err := s.opt.Ops.ManageMailQueue(r.Context(), req.NodeID, &agentv1.ManageMailQueueRequest{
		Action: req.Action, QueueId: req.QueueID,
	})
	if err != nil {
		jsonError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": resp.GetMessage()})
}

// ───────────────────────────── DNS Cluster, Templates & Remaining REST API Parity

type dnsClusterData struct {
	Peers     []dnszone.ClusterPeer
	Templates []paneldb.DNSZoneTemplate
	Conf      string
}

func (s *Server) renderDNSCluster(w http.ResponseWriter, r *http.Request, status int, p page) {
	peers, err := s.db.ListDNSClusterPeers(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	tmpls, err := s.db.ListDNSZoneTemplates(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p.Title, p.Active, p.URL = "DNS Cluster & Zone Templates", "dnscluster", "/dns/cluster"
	p.Data = dnsClusterData{Peers: peers, Templates: tmpls, Conf: string(dnszone.RenderClusterConf(peers))}
	s.render(w, r, status, "dnscluster", p)
}

func (s *Server) dnsClusterPage(w http.ResponseWriter, r *http.Request) {
	s.renderDNSCluster(w, r, http.StatusOK, page{})
}

func (s *Server) dnsClusterAdd(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	port, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("port")))
	_, err := s.db.CreateDNSClusterPeer(r.Context(), dnszone.ClusterPeer{
		Name:       strings.TrimSpace(r.PostFormValue("name")),
		IPv4:       strings.TrimSpace(r.PostFormValue("ipv4")),
		Port:       port,
		TSIGName:   strings.TrimSpace(r.PostFormValue("tsig_key_name")),
		TSIGAlgo:   strings.TrimSpace(r.PostFormValue("tsig_algo")),
		TSIGSecret: r.PostFormValue("tsig_secret"),
	}, s.seal, v.Principal.ID)
	if err != nil {
		s.renderDNSCluster(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()})
		return
	}
	if s.opt.Ops != nil {
		if peers, err := s.db.ListDNSClusterPeers(r.Context()); err == nil {
			origins, _ := s.db.ListAllDNSZoneOrigins(r.Context())
			_, _ = s.opt.Ops.SyncDNSCluster(r.Context(), peers, origins)
		}
	}
	s.renderDNSCluster(w, r, http.StatusOK, page{Notice: "Added secondary DNS cluster peer and synced zone transfer ACL."})
}

func (s *Server) dnsClusterDelete(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if err := s.db.DeleteDNSClusterPeer(r.Context(), r.PathValue("id"), v.Principal.ID); err != nil {
		s.renderDNSCluster(w, r, http.StatusNotFound, page{Error: "DNS peer not found."})
		return
	}
	if s.opt.Ops != nil {
		if peers, err := s.db.ListDNSClusterPeers(r.Context()); err == nil {
			origins, _ := s.db.ListAllDNSZoneOrigins(r.Context())
			_, _ = s.opt.Ops.SyncDNSCluster(r.Context(), peers, origins)
		}
	}
	s.renderDNSCluster(w, r, http.StatusOK, page{Notice: "Removed secondary DNS peer."})
}

func (s *Server) dnsClusterSync(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		s.renderDNSCluster(w, r, http.StatusServiceUnavailable, page{Error: "Node manager unavailable."})
		return
	}
	peers, err := s.db.ListDNSClusterPeers(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	origins, err := s.db.ListAllDNSZoneOrigins(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if _, err := s.opt.Ops.SyncDNSCluster(r.Context(), peers, origins); err != nil {
		s.renderDNSCluster(w, r, http.StatusBadGateway, page{Error: "Sync failed: " + err.Error()})
		return
	}
	s.renderDNSCluster(w, r, http.StatusOK, page{Notice: fmt.Sprintf("Synced %d zone(s) across %d secondary DNS peer(s).", len(origins), len(peers))})
}

func (s *Server) dnsTemplateApply(w http.ResponseWriter, r *http.Request) {
	v, zoneID := viewerFrom(r.Context()), r.PathValue("id")
	tmplID := strings.TrimSpace(r.PostFormValue("template_id"))
	var ns [4]string
	for i, name := range s.opt.Nameservers {
		if i < 4 {
			ns[i] = name
		}
	}
	added, err := s.db.ApplyDNSZoneTemplate(r.Context(), v.scope(), zoneID, tmplID, dnszone.TemplateVars{
		Nameserver: ns,
		IPv4:       strings.TrimSpace(r.PostFormValue("server_ip")),
		IPv6:       strings.TrimSpace(r.PostFormValue("server_ipv6")),
	}, v.Principal.ID)
	if err != nil {
		s.renderDNS(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()})
		return
	}
	s.renderDNS(w, r, http.StatusOK, page{Notice: fmt.Sprintf("Applied zone template (%d record(s) added).", added)})
}

func (s *Server) apiDNSZonesList(w http.ResponseWriter, r *http.Request) {
	zones, err := s.db.ListDNSZones(r.Context(), viewerFrom(r.Context()).scope())
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"zones": zones})
}

func (s *Server) apiDNSZoneCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DomainID string `json:"domain_id"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	id, name, err := s.db.CreateDNSZone(r.Context(), viewerFrom(r.Context()).scope(), req.DomainID, s.opt.Nameservers)
	if err != nil {
		s.apiStoreError(w, r, err, "Domain not found.")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "domain": name})
}

func (s *Server) apiDNSClusterList(w http.ResponseWriter, r *http.Request) {
	peers, err := s.db.ListDNSClusterPeers(r.Context())
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"peers": peers})
}

func (s *Server) apiDNSClusterAdd(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	var req dnszone.ClusterPeer
	if !readJSON(w, r, &req) {
		return
	}
	created, err := s.db.CreateDNSClusterPeer(r.Context(), req, s.seal, v.Principal.ID)
	if err != nil {
		s.apiStoreError(w, r, err, "Invalid DNS cluster peer.")
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) apiDNSClusterDelete(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if err := s.db.DeleteDNSClusterPeer(r.Context(), r.PathValue("id"), v.Principal.ID); err != nil {
		s.apiStoreError(w, r, err, "DNS peer not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) apiCronList(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	acctID := actingAccount(r, r.URL.Query().Get("account_id"))
	jobs, err := s.db.ListCronJobs(r.Context(), v.scope(), acctID)
	if err != nil {
		s.apiStoreError(w, r, err, "Account not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cron_jobs": jobs})
}

func (s *Server) apiCronCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	var req paneldb.CronJobInput
	if !readJSON(w, r, &req) {
		return
	}
	req.AccountID = actingAccount(r, req.AccountID)
	id, err := s.db.CreateCronJob(r.Context(), v.scope(), req)
	if err != nil {
		s.apiStoreError(w, r, err, "Invalid cron job.")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (s *Server) apiBackupRunsList(w http.ResponseWriter, r *http.Request) {
	runs, err := s.db.ListBackupRuns(r.Context(), viewerFrom(r.Context()).scope(), 50)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}
