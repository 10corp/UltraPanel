package web

import (
	"errors"
	"net/http"
	"strings"

	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/webstack"
)

type cronData struct {
	A       paneldb.CustomerAccount
	Jobs    []paneldb.CronJob
	Sites   []paneldb.Site
	URL     string
	BackURL string
	PHP     []string
	Form    map[string]string
}

func cronAccountID(r *http.Request) string { return actingAccount(r, r.PathValue("id")) }

func (s *Server) renderCron(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string) {
	v, id := viewerFrom(r.Context()), cronAccountID(r)
	acct, err := s.db.AccountByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	jobs, err := s.db.ListCronJobs(r.Context(), v.scope(), id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	rawSites, _ := s.db.ListSites(r.Context(), paneldb.OnlyAccount(acct.ID))
	sites := make([]paneldb.Site, len(rawSites))
	for i := range rawSites {
		sites[i] = rawSites[len(rawSites)-1-i]
	}
	urlPath, active, backURL := v.Base+"/accounts/"+id+"/cron", v.nav("accounts"), v.Base+"/accounts/"+id
	title := "Cron jobs · " + acct.Username
	if v.Account != nil {
		urlPath, active, backURL, title = "/my/cron", "my/cron", "/my", "Cron jobs"
	}
	if form == nil {
		form = map[string]string{"cron_expr": "*/15 * * * *"}
	}
	p.Title, p.Active, p.URL = title, active, urlPath
	p.Data = cronData{A: acct, Jobs: jobs, Sites: sites, URL: urlPath, BackURL: backURL, PHP: acct.PHPVersions, Form: form}
	s.render(w, r, status, "cron", p)
}

func (s *Server) cronPage(w http.ResponseWriter, r *http.Request) {
	s.renderCron(w, r, http.StatusOK, page{}, nil)
}

func (s *Server) cronCreate(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), cronAccountID(r)
	form := map[string]string{
		"description": strings.TrimSpace(r.PostFormValue("description")),
		"cron_expr":   strings.TrimSpace(r.PostFormValue("cron_expr")),
		"command":     strings.TrimSpace(r.PostFormValue("command")),
		"php_version": strings.TrimSpace(r.PostFormValue("php_version")),
		"domain_id":   strings.TrimSpace(r.PostFormValue("domain_id")),
	}
	cid, err := s.db.CreateCronJob(r.Context(), v.scope(), paneldb.CronJobInput{
		AccountID:   id,
		DomainID:    form["domain_id"],
		Description: form["description"],
		CronExpr:    form["cron_expr"],
		Command:     form["command"],
		PHPVersion:  form["php_version"],
	})
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
	case errors.Is(err, paneldb.ErrPlanLimit):
		s.renderCron(w, r, http.StatusUnprocessableEntity, page{Error: "Maximum scheduled cron jobs reached for this account."}, form)
	case errors.Is(err, paneldb.ErrNotInPlan):
		s.renderCron(w, r, http.StatusUnprocessableEntity, page{Error: "Selected PHP version is not enabled in this plan."}, form)
	case errors.Is(err, webstack.ErrInvalid):
		s.renderCron(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, form)
	case frozen(err):
		s.renderCron(w, r, http.StatusConflict, page{Error: frozenText(err)}, form)
	case err != nil:
		s.renderCron(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, form)
	default:
		s.audit(r, "cron.created", "account", id, map[string]any{"cron_id": cid, "expr": form["cron_expr"]})
		s.renderCron(w, r, http.StatusOK, page{Notice: "Scheduled cron job registered with the native Go scheduler (isolated per tenant, no-overlap lock enabled)."}, nil)
	}
}

func (s *Server) cronToggle(w http.ResponseWriter, r *http.Request) {
	v, id, cid := viewerFrom(r.Context()), cronAccountID(r), r.PathValue("cid")
	enabled, err := s.db.ToggleCronJob(r.Context(), v.scope(), id, cid)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
	case frozen(err):
		s.renderCron(w, r, http.StatusConflict, page{Error: frozenText(err)}, nil)
	case err != nil:
		s.serverError(w, r, err)
	default:
		s.audit(r, "cron.toggled", "account", id, map[string]any{"cron_id": cid, "enabled": enabled})
		msg := "Cron job paused."
		if enabled {
			msg = "Cron job enabled."
		}
		s.renderCron(w, r, http.StatusOK, page{Notice: msg}, nil)
	}
}

func (s *Server) cronDelete(w http.ResponseWriter, r *http.Request) {
	v, id, cid := viewerFrom(r.Context()), cronAccountID(r), r.PathValue("cid")
	err := s.db.DeleteCronJob(r.Context(), v.scope(), id, cid)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
	case frozen(err):
		s.renderCron(w, r, http.StatusConflict, page{Error: frozenText(err)}, nil)
	case err != nil:
		s.serverError(w, r, err)
	default:
		s.audit(r, "cron.deleted", "account", id, map[string]any{"cron_id": cid})
		s.renderCron(w, r, http.StatusOK, page{Notice: "Cron job deleted and timer removed."}, nil)
	}
}
