package web

import (
	"errors"
	"net/http"
	"net/url"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

func (s *Server) databasePhpMyAdminLaunch(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	id := r.PathValue("id")
	dbTarget, err := s.db.DatabaseByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !dbTarget.Writable() {
		s.renderDatabases(w, r, http.StatusConflict, page{Error: "This account is " + dbTarget.Status + ", so phpMyAdmin SSO is paused."}, nil)
		return
	}
	if s.opt.Ops == nil {
		s.renderDatabases(w, r, http.StatusServiceUnavailable, page{Error: "Worker node agent RPC client is not configured."}, nil)
		return
	}

	// Scope the ephemeral phpMyAdmin MySQL user strictly to this tenant's own databases.
	tenantDBs, err := s.db.ListDatabases(r.Context(), paneldb.OnlyAccount(dbTarget.AccountID))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	dbNames := make([]string, 0, len(tenantDBs))
	for _, row := range tenantDBs {
		dbNames = append(dbNames, row.Name)
	}

	var host string
	if u, parseErr := url.Parse(s.uiBase()); parseErr == nil && u.Hostname() != "" {
		host = u.Hostname()
	} else {
		s.serverError(w, r, errors.New("configured UI base URL lacks a valid hostname"))
		return
	}
	resp, err := s.opt.Ops.ManagePhpMyAdmin(r.Context(), dbTarget.NodeID, &agentv1.ManagePhpMyAdminRequest{
		UnixUid:    uint32(dbTarget.UID),
		Action:     "launch",
		Database:   dbTarget.Name,
		Databases:  dbNames,
		Host:       host,
		TtlMinutes: 30,
	})
	if err != nil {
		s.opt.Logger.Error("launch phpmyadmin failed", "account", dbTarget.AccountID, "err", err)
		s.renderDatabases(w, r, http.StatusBadGateway, page{Error: "Could not start ephemeral phpMyAdmin."}, nil)
		return
	}

	s.audit(r, "database.phpmyadmin_launched", "database", dbTarget.ID, map[string]any{
		"database":       dbTarget.Name,
		"container":      resp.GetContainer(),
		"ephemeral_user": resp.GetEphemeralUser(),
		"expires_at":     resp.GetExpiresAt(),
	})

	if resp.GetUrl() != "" {
		http.Redirect(w, r, resp.GetUrl(), http.StatusSeeOther)
		return
	}
	s.renderDatabases(w, r, http.StatusOK, page{
		Notice: "Started ephemeral container " + resp.GetContainer() + " (expires " + resp.GetExpiresAt() + ").",
	}, nil)
}

func (s *Server) databasePhpMyAdminStop(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	id := r.PathValue("id")
	dbTarget, err := s.db.DatabaseByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if s.opt.Ops == nil {
		s.renderDatabases(w, r, http.StatusServiceUnavailable, page{Error: "Worker node agent RPC client is not configured."}, nil)
		return
	}
	if _, err := s.opt.Ops.ManagePhpMyAdmin(r.Context(), dbTarget.NodeID, &agentv1.ManagePhpMyAdminRequest{
		UnixUid: uint32(dbTarget.UID),
		Action:  "stop",
	}); err != nil {
		s.renderDatabases(w, r, http.StatusBadGateway, page{Error: "Could not stop ephemeral phpMyAdmin: " + err.Error()}, nil)
		return
	}
	s.audit(r, "database.phpmyadmin_stopped", "database", dbTarget.ID, map[string]any{"database": dbTarget.Name})
	s.renderDatabases(w, r, http.StatusOK, page{Notice: "Stopped ephemeral phpMyAdmin container and removed its temporary MySQL user."}, nil)
}

func splitHostPortSafe(hostport string) (host, port string, err error) {
	for i := len(hostport) - 1; i >= 0; i-- {
		if hostport[i] == ':' {
			return hostport[:i], hostport[i+1:], nil
		}
		if hostport[i] == ']' {
			break
		}
	}
	return hostport, "", nil
}
