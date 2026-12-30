package web

import (
	"errors"
	"net/http"
	"strings"

	"github.com/10corp/ultrapanel/internal/auth"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

type sftpData struct {
	S       paneldb.SFTPInfo
	URL     string
	BackURL string
}

func sftpAccountID(r *http.Request) string { return actingAccount(r, r.PathValue("id")) }

func (s *Server) renderSFTP(w http.ResponseWriter, r *http.Request, status int, p page) {
	v, id := viewerFrom(r.Context()), sftpAccountID(r)
	info, err := s.db.SFTPByAccount(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	urlPath, active, backURL := v.Base+"/accounts/"+id+"/sftp", v.nav("accounts"), v.Base+"/accounts/"+id
	title := "SFTP & SSH keys · " + info.Username
	if v.Account != nil {
		urlPath, active, backURL, title = "/my/sftp", "my/sftp", "/my", "SFTP & SSH keys"
	}
	p.Title, p.Active, p.URL = title, active, urlPath
	p.Data = sftpData{S: info, URL: urlPath, BackURL: backURL}
	s.render(w, r, status, "sftp", p)
}

func (s *Server) sftpPage(w http.ResponseWriter, r *http.Request) {
	s.renderSFTP(w, r, http.StatusOK, page{})
}

func (s *Server) sftpToggle(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), sftpAccountID(r)
	enable := r.PostFormValue("enabled") == "on" || r.PostFormValue("enabled") == "true"
	err := s.db.SetSFTPEnabled(r.Context(), v.scope(), id, enable)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
	case frozen(err):
		s.renderSFTP(w, r, http.StatusConflict, page{Error: frozenText(err)})
	case err != nil:
		s.serverError(w, r, err)
	default:
		s.audit(r, "sftp.toggled", "account", id, map[string]any{"enabled": enable})
		msg := "Isolated SFTP access is enabled."
		if !enable {
			msg = "Isolated SFTP access is turned off for this account."
		}
		s.renderSFTP(w, r, http.StatusOK, page{Notice: msg})
	}
}

func (s *Server) sftpPassword(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), sftpAccountID(r)
	password := r.PostFormValue("password")
	generated := false
	if strings.TrimSpace(password) == "" {
		password = auth.GeneratePassword()
		generated = true
	}
	err := s.db.SetSFTPPassword(r.Context(), v.scope(), id, password, s.seal)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
	case frozen(err):
		s.renderSFTP(w, r, http.StatusConflict, page{Error: frozenText(err)})
	case err != nil:
		s.renderSFTP(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()})
	default:
		s.audit(r, "sftp.password_changed", "account", id, nil)
		p := page{Notice: "SFTP password queued for the node (chrooted internal-sftp only)."}
		if generated {
			p.Secret = &secret{
				Label: "One-time SFTP password",
				Value: password,
				Hint:  "Shown only once; it is sealed in memory and never kept on the panel.",
			}
		}
		s.renderSFTP(w, r, http.StatusOK, p)
	}
}

func (s *Server) sftpKeyAdd(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), sftpAccountID(r)
	label := strings.TrimSpace(r.PostFormValue("label"))
	pubKey := strings.TrimSpace(r.PostFormValue("public_key"))
	kid, err := s.db.AddSFTPKey(r.Context(), v.scope(), id, label, pubKey)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
	case errors.Is(err, paneldb.ErrConflict):
		s.renderSFTP(w, r, http.StatusConflict, page{Error: "That key label or SSH key is already added to this account."})
	case frozen(err):
		s.renderSFTP(w, r, http.StatusConflict, page{Error: frozenText(err)})
	case err != nil:
		s.renderSFTP(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()})
	default:
		s.audit(r, "sftp.key_added", "account", id, map[string]any{"key_id": kid, "label": label})
		s.renderSFTP(w, r, http.StatusOK, page{Notice: "SSH key " + label + " added and queued for authorized_keys."})
	}
}

func (s *Server) sftpKeyDelete(w http.ResponseWriter, r *http.Request) {
	v, id, kid := viewerFrom(r.Context()), sftpAccountID(r), r.PathValue("kid")
	label, err := s.db.DeleteSFTPKey(r.Context(), v.scope(), id, kid)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
	case frozen(err):
		s.renderSFTP(w, r, http.StatusConflict, page{Error: frozenText(err)})
	case err != nil:
		s.serverError(w, r, err)
	default:
		s.audit(r, "sftp.key_deleted", "account", id, map[string]any{"key_id": kid, "label": label})
		s.renderSFTP(w, r, http.StatusOK, page{Notice: "Removed SSH key " + label + "."})
	}
}
