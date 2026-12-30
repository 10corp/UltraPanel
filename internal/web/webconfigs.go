package web

import (
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

type webConfigData struct {
	Account            paneldb.CustomerAccount
	TargetUID          int
	SiteID             string
	SiteName           string
	Sites              []paneldb.Site
	BaseURL            string
	BackURL            string
	LockedWebServer    string
	Files              []*agentv1.WebConfigFileSpec
	Revisions          []*agentv1.WebConfigRevisionSpec
	SelectedFile       string
	Content            string
	ValidationOutput   string
	ValidationExitCode int
	ValidationFailed   bool
	Restored           bool
	BackupPath         string
}

func (s *Server) webConfigURLs(v *viewer, acctID string) (baseURL, backURL, active string) {
	if v.Account != nil {
		return "/my/web/configs", "/my/web", "my/web"
	}
	return v.Base + "/accounts/" + acctID + "/web/configs", v.Base + "/accounts/" + acctID + "/web", v.nav("accounts")
}

func (s *Server) webConfigsPage(w http.ResponseWriter, r *http.Request) {
	acct, v, err := s.resolveTerminalAccount(r)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	sites, selSite, uid, err := s.resolveSiteTarget(r.Context(), r, acct)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}

	baseURL, backURL, active := s.webConfigURLs(v, acct.ID)
	data := webConfigData{
		Account:         acct,
		TargetUID:       uid,
		Sites:           sites,
		BaseURL:         baseURL,
		BackURL:         backURL,
		LockedWebServer: s.opt.LockedWebServer,
	}
	if selSite != nil {
		data.SiteID = selSite.ID
		data.SiteName = selSite.Name
	}

	p := page{
		Title:  "Safe Web Configs · " + acct.Username,
		Active: active,
		URL:    baseURL,
	}
	if s.opt.Ops == nil {
		p.Error = "Worker node agent RPC client is not configured."
		p.Data = data
		s.render(w, r, http.StatusOK, "webconfigs", p)
		return
	}

	listResp, err := s.opt.Ops.ManageWebConfig(r.Context(), acct.NodeID, &agentv1.ManageWebConfigRequest{
		UnixUid: uint32(uid),
		Action:  "list",
	})
	if err != nil {
		p.Error = "Could not load container config files: " + err.Error()
		p.Data = data
		s.render(w, r, http.StatusOK, "webconfigs", p)
		return
	}
	data.Files = listResp.GetFiles()
	data.Revisions = listResp.GetRevisions()

	selected := strings.TrimSpace(r.URL.Query().Get("file"))
	if selected == "" && len(data.Files) > 0 {
		selected = data.Files[0].GetName()
	}
	if selected != "" {
		selected = path.Base(selected)
		readResp, rerr := s.opt.Ops.ManageWebConfig(r.Context(), acct.NodeID, &agentv1.ManageWebConfigRequest{
			UnixUid:  uint32(uid),
			Action:   "read",
			Filename: selected,
		})
		if rerr != nil {
			p.Error = "Could not read " + selected + ": " + rerr.Error()
		} else {
			data.SelectedFile = selected
			data.Content = string(readResp.GetContent())
		}
	}

	p.Data = data
	s.render(w, r, http.StatusOK, "webconfigs", p)
}

func (s *Server) webConfigsSave(w http.ResponseWriter, r *http.Request) {
	s.handleWebConfigMutation(w, r, "save")
}

func (s *Server) webConfigsDelete(w http.ResponseWriter, r *http.Request) {
	s.handleWebConfigMutation(w, r, "delete")
}

func (s *Server) webConfigsRollback(w http.ResponseWriter, r *http.Request) {
	s.handleWebConfigMutation(w, r, "rollback")
}

func (s *Server) handleWebConfigMutation(w http.ResponseWriter, r *http.Request, action string) {
	acct, v, err := s.resolveTerminalAccount(r)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !acctWritableFor(v, acct) || (v.Account == nil && !v.IsAdmin() && acct.Status == "moving") {
		http.Error(w, "account suspended or moving", http.StatusConflict)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form submission", http.StatusBadRequest)
		return
	}
	sites, selSite, uid, err := s.resolveSiteTarget(r.Context(), r, acct)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	siteID, siteName := "", ""
	if selSite != nil {
		siteID = selSite.ID
		siteName = selSite.Name
	}

	baseURL, backURL, active := s.webConfigURLs(v, acct.ID)
	filename := strings.TrimSpace(r.PostFormValue("filename"))
	content := r.PostFormValue("content")
	revID := strings.TrimSpace(r.PostFormValue("revision_id"))

	if s.opt.Ops == nil {
		s.render(w, r, http.StatusServiceUnavailable, "webconfigs", page{
			Title:  "Safe Web Configs · " + acct.Username,
			Active: active,
			URL:    baseURL,
			Error:  "Worker node agent RPC client is not configured.",
			Data: webConfigData{
				Account:         acct,
				TargetUID:       uid,
				SiteID:          siteID,
				SiteName:        siteName,
				Sites:           sites,
				BaseURL:         baseURL,
				BackURL:         backURL,
				LockedWebServer: s.opt.LockedWebServer,
				SelectedFile:    filename,
				Content:         content,
			},
		})
		return
	}

	req := &agentv1.ManageWebConfigRequest{
		UnixUid:    uint32(uid),
		Action:     action,
		Filename:   filename,
		Content:    []byte(content),
		Actor:      v.Principal.Username,
		RevisionId: revID,
		Server:     s.opt.LockedWebServer,
	}

	resp, err := s.opt.Ops.ManageWebConfig(r.Context(), acct.NodeID, req)
	if err != nil {
		data := webConfigData{
			Account:         acct,
			TargetUID:       uid,
			SiteID:          siteID,
			SiteName:        siteName,
			Sites:           sites,
			BaseURL:         baseURL,
			BackURL:         backURL,
			LockedWebServer: s.opt.LockedWebServer,
			SelectedFile:    filename,
			Content:         content,
		}
		if listResp, lerr := s.opt.Ops.ManageWebConfig(r.Context(), acct.NodeID, &agentv1.ManageWebConfigRequest{
			UnixUid: uint32(uid),
			Action:  "list",
		}); lerr == nil {
			data.Files = listResp.GetFiles()
			data.Revisions = listResp.GetRevisions()
		}
		s.audit(r, "webconfig."+action+"_error", "account", acct.ID, map[string]any{
			"file":        filename,
			"revision_id": revID,
			"unix_uid":    uid,
			"error":       err.Error(),
		})
		s.render(w, r, http.StatusBadRequest, "webconfigs", page{
			Title:  "Safe Web Configs · " + acct.Username,
			Active: active,
			URL:    baseURL,
			Error:  err.Error(),
			Data:   data,
		})
		return
	}

	s.audit(r, "webconfig."+action, "account", acct.ID, map[string]any{
		"file":        filename,
		"revision_id": resp.GetRevisionId(),
		"exit_code":   resp.GetExitCode(),
		"restored":    resp.GetRestored(),
		"backup_path": resp.GetBackupPath(),
		"unix_uid":    uid,
	})

	if resp.GetExitCode() != 0 {
		msg := fmt.Sprintf("Validation/reload failed (exit code %d) — previous working config restored.", resp.GetExitCode())
		if !resp.GetRestored() {
			msg = fmt.Sprintf("Baseline config check failed (exit code %d) — aborted without modifying files.", resp.GetExitCode())
		}
		s.render(w, r, http.StatusUnprocessableEntity, "webconfigs", page{
			Title:  "Safe Web Configs · " + acct.Username,
			Active: active,
			URL:    baseURL,
			Error:  msg,
			Data: webConfigData{
				Account:            acct,
				TargetUID:          uid,
				SiteID:             siteID,
				SiteName:           siteName,
				Sites:              sites,
				BaseURL:            baseURL,
				BackURL:            backURL,
				LockedWebServer:    s.opt.LockedWebServer,
				Files:              resp.GetFiles(),
				Revisions:          resp.GetRevisions(),
				SelectedFile:       filename,
				Content:            content,
				ValidationOutput:   resp.GetOutput(),
				ValidationExitCode: int(resp.GetExitCode()),
				ValidationFailed:   true,
				Restored:           resp.GetRestored(),
				BackupPath:         resp.GetBackupPath(),
			},
		})
		return
	}

	notice := "Saved, validated, and gracefully reloaded " + filename
	selected := filename
	editorContent := content
	if action == "delete" {
		notice = "Removed " + filename + " after full config validation (backup stored in " + resp.GetBackupPath() + ")"
		selected = ""
		editorContent = ""
	} else if action == "rollback" {
		notice = "Rolled back revision " + revID + " and gracefully reloaded web server"
		if selected != "" {
			if readResp, rerr := s.opt.Ops.ManageWebConfig(r.Context(), acct.NodeID, &agentv1.ManageWebConfigRequest{
				UnixUid:  uint32(uid),
				Action:   "read",
				Filename: selected,
			}); rerr == nil {
				editorContent = string(readResp.GetContent())
			}
		}
	} else if resp.GetBackupPath() != "" {
		notice += " (backup " + resp.GetBackupPath() + ")"
	}
	s.render(w, r, http.StatusOK, "webconfigs", page{
		Title:  "Safe Web Configs · " + acct.Username,
		Active: active,
		URL:    baseURL,
		Notice: notice,
		Data: webConfigData{
			Account:         acct,
			TargetUID:       uid,
			SiteID:          siteID,
			SiteName:        siteName,
			Sites:           sites,
			BaseURL:         baseURL,
			BackURL:         backURL,
			LockedWebServer: s.opt.LockedWebServer,
			Files:           resp.GetFiles(),
			Revisions:       resp.GetRevisions(),
			SelectedFile:    selected,
			Content:         editorContent,
		},
	})
}
