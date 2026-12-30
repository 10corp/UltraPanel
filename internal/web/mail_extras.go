package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

// IMapClient is the subset of nodes.Manager used for asynchronous IMAP migrations.
type IMapClient interface {
	StartIMapMigration(ctx context.Context, nodeID, jobID, host string, port int, useTLS bool, srcUser, password, destAddr string) error
	GetIMapMigrationJob(ctx context.Context, nodeID, jobID string) (*agentv1.JobProgress, error)
}

type sieveData struct {
	Domain  paneldb.MailDomain
	Mailbox paneldb.MailboxInfo
	Rules   []paneldb.SieveRuleRow
	URL     string
	BackURL string
	Form    map[string]string
}

func (s *Server) mailCatchAll(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	dest := strings.TrimSpace(r.PostFormValue("catchall_destination"))
	src, err := s.db.SetCatchAllAlias(r.Context(), viewerFrom(r.Context()).scope(), id, dest)
	if !s.mailItemResult(w, r, id, err, "Catch-all alias conflict.", map[string]string{"catchall_destination": dest}) {
		return
	}
	notice := "Catch-all address removed."
	if dest != "" {
		notice = "Catch-all (" + src + ") now forwards to " + dest + "."
	}
	s.audit(r, "mail.catchall_updated", "mail_domain", id, map[string]any{"destination": dest})
	s.renderMailDomain(w, r, http.StatusOK, id, page{Notice: notice}, nil)
}

func (s *Server) renderSieve(w http.ResponseWriter, r *http.Request, id, mid string, status int, p page, form map[string]string) {
	v := viewerFrom(r.Context())
	d, _, _, err := s.db.MailDomainByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	box, rules, err := s.db.ListSieveRules(r.Context(), v.scope(), id, mid)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if form == nil {
		form = map[string]string{"priority": "100", "match_field": "subject", "match_op": "contains", "action": "fileinto"}
	}
	urlPath := v.Base + "/mail/" + id + "/mailboxes/" + mid + "/sieve"
	p.Title, p.Active, p.URL = "Filters · "+box.Address, v.nav("mail"), urlPath
	p.Data = sieveData{
		Domain:  d,
		Mailbox: box,
		Rules:   rules,
		URL:     urlPath,
		BackURL: v.Base + "/mail/" + id,
		Form:    form,
	}
	s.render(w, r, status, "sieve", p)
}

func (s *Server) mailboxSievePage(w http.ResponseWriter, r *http.Request) {
	s.renderSieve(w, r, r.PathValue("id"), r.PathValue("mid"), http.StatusOK, page{}, nil)
}

func (s *Server) mailboxSieveCreate(w http.ResponseWriter, r *http.Request) {
	id, mid := r.PathValue("id"), r.PathValue("mid")
	form := map[string]string{
		"name":         strings.TrimSpace(r.PostFormValue("name")),
		"priority":     strings.TrimSpace(r.PostFormValue("priority")),
		"match_field":  strings.TrimSpace(r.PostFormValue("match_field")),
		"match_op":     strings.TrimSpace(r.PostFormValue("match_op")),
		"match_value":  strings.TrimSpace(r.PostFormValue("match_value")),
		"action":       strings.TrimSpace(r.PostFormValue("action")),
		"action_value": strings.TrimSpace(r.PostFormValue("action_value")),
	}
	prio := 100
	if form["priority"] != "" {
		n, err := strconv.Atoi(form["priority"])
		if err != nil || n < 1 || n > 9999 {
			s.renderSieve(w, r, id, mid, http.StatusUnprocessableEntity, page{Error: "Priority must be between 1 and 9999."}, form)
			return
		}
		prio = n
	}
	rid, err := s.db.CreateSieveRule(r.Context(), viewerFrom(r.Context()).scope(), id, mid, paneldb.SieveRuleRow{
		Name:        form["name"],
		Priority:    prio,
		MatchField:  form["match_field"],
		MatchOp:     form["match_op"],
		MatchValue:  form["match_value"],
		Action:      form["action"],
		ActionValue: form["action_value"],
	})
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if code, msg, ok := mailError(r, err, "A filter rule with that name already exists on this mailbox."); ok {
		s.renderSieve(w, r, id, mid, code, page{Error: msg}, form)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "mailbox.sieve_created", "mail_domain", id, map[string]any{"mailbox": mid, "rule_id": rid, "name": form["name"]})
	s.renderSieve(w, r, id, mid, http.StatusOK, page{Notice: "Filter rule " + form["name"] + " added and queued for Dovecot Sieve."}, nil)
}

func (s *Server) mailboxSieveToggle(w http.ResponseWriter, r *http.Request) {
	id, mid, sid := r.PathValue("id"), r.PathValue("mid"), r.PathValue("sid")
	enabled, err := s.db.ToggleSieveRule(r.Context(), viewerFrom(r.Context()).scope(), id, mid, sid)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if code, msg, ok := mailError(r, err, ""); ok {
		s.renderSieve(w, r, id, mid, code, page{Error: msg}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "mailbox.sieve_toggled", "mail_domain", id, map[string]any{"mailbox": mid, "rule_id": sid, "enabled": enabled})
	msg := "Filter rule paused."
	if enabled {
		msg = "Filter rule enabled."
	}
	s.renderSieve(w, r, id, mid, http.StatusOK, page{Notice: msg}, nil)
}

func (s *Server) mailboxSieveDelete(w http.ResponseWriter, r *http.Request) {
	id, mid, sid := r.PathValue("id"), r.PathValue("mid"), r.PathValue("sid")
	name, err := s.db.DeleteSieveRule(r.Context(), viewerFrom(r.Context()).scope(), id, mid, sid)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if code, msg, ok := mailError(r, err, ""); ok {
		s.renderSieve(w, r, id, mid, code, page{Error: msg}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "mailbox.sieve_deleted", "mail_domain", id, map[string]any{"mailbox": mid, "rule_id": sid, "name": name})
	s.renderSieve(w, r, id, mid, http.StatusOK, page{Notice: "Removed filter rule " + name + "."}, nil)
}

func (s *Server) mailMigrateStart(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	form := map[string]string{
		"mig_mailbox": strings.TrimSpace(r.PostFormValue("mailbox")),
		"mig_host":    strings.TrimSpace(strings.ToLower(r.PostFormValue("source_host"))),
		"mig_port":    strings.TrimSpace(r.PostFormValue("source_port")),
		"mig_tls":     r.PostFormValue("source_tls"),
		"mig_user":    strings.TrimSpace(r.PostFormValue("source_user")),
	}
	if s.opt.IMap == nil {
		s.renderMailDomain(w, r, http.StatusServiceUnavailable, id, page{Error: "IMAP migration agent client is not configured."}, form)
		return
	}
	port := 993
	if form["mig_port"] != "" {
		n, err := strconv.Atoi(form["mig_port"])
		if err != nil || n < 1 || n > 65535 {
			s.renderMailDomain(w, r, http.StatusUnprocessableEntity, id, page{Error: "IMAP port must be between 1 and 65535."}, form)
			return
		}
		port = n
	}
	useTLS := form["mig_tls"] != "off"
	password := r.PostFormValue("source_password")
	if password == "" {
		s.renderMailDomain(w, r, http.StatusUnprocessableEntity, id, page{Error: "Enter the remote IMAP password."}, form)
		return
	}
	jobID, nodeID, destAddr, err := s.db.CreateMailMigration(r.Context(), viewerFrom(r.Context()).scope(),
		id, form["mig_mailbox"], form["mig_host"], port, useTLS, form["mig_user"])
	if !s.mailItemResult(w, r, id, err, "", form) {
		return
	}
	if err := s.opt.IMap.StartIMapMigration(r.Context(), nodeID, jobID, form["mig_host"], port, useTLS, form["mig_user"], password, destAddr); err != nil {
		_ = s.db.UpdateMailMigration(r.Context(), jobID, "failed", 0, err.Error())
		s.renderMailDomain(w, r, http.StatusBadGateway, id, page{Error: "Could not start IMAP migration on mail node: " + err.Error()}, form)
		return
	}
	s.audit(r, "mailbox.imap_migration_started", "mail_domain", id, map[string]any{
		"job_id": jobID, "mailbox": destAddr, "source_host": form["mig_host"],
	})
	s.renderMailDomain(w, r, http.StatusOK, id, page{
		Notice: "IMAP migration started for " + destAddr + " from " + form["mig_host"] + ".",
	}, nil)
}
