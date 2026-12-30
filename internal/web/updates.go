package web

import (
	"net/http"
	"strings"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/updater"
	"github.com/10corp/ultrapanel/internal/version"
)

type updatePageData struct {
	InstalledVersion string
	ActiveChannel    string // UI always targets "stable"; CLI staging may show read-only notice if active on beta
	AutoPolicy       string // "manual" | "security" | "automatic"
	RepoBaseURL      string
	RepoURL          string
	UpdateRunning    bool
	LastResult       string
	ManifestError    string
	LogTail          string
	Recent           bool
	Stable           *agentv1.ChannelReleaseInfo
}

func (s *Server) buildUpdatePageData(r *http.Request) (updatePageData, string) {
	v := viewerFrom(r.Context())
	d := updatePageData{
		InstalledVersion: version.Version,
		ActiveChannel:    updater.ChannelStable,
		AutoPolicy:       updater.PolicyManual,
		Recent:           v != nil && v.RecentSignIn(),
	}
	if s.opt.Ops == nil {
		return d, "Update agent is not attached in this panel mode."
	}
	st, err := s.opt.Ops.GetUpdateStatus(r.Context())
	if err != nil {
		return d, err.Error()
	}
	if st.GetInstalledVersion() != "" {
		d.InstalledVersion = st.GetInstalledVersion()
	}
	switch st.GetActiveChannel() {
	case agentv1.UpdateChannel_UPDATE_CHANNEL_BETA:
		d.ActiveChannel = updater.ChannelBeta
	default:
		d.ActiveChannel = updater.ChannelStable
	}
	if pol, perr := updater.NormalizeAutoPolicy(st.GetAutoPolicy()); perr == nil {
		d.AutoPolicy = pol
	}
	d.RepoBaseURL = st.GetRepoBaseUrl()
	if d.RepoBaseURL != "" {
		d.RepoURL = strings.TrimRight(d.RepoBaseURL, "/") + "/stable/rpms/"
	}
	d.UpdateRunning = st.GetUpdateRunning()
	d.LastResult = st.GetLastResult()
	d.ManifestError = st.GetManifestError()
	d.LogTail = st.GetLogTail()
	d.Stable = st.GetStable()
	return d, ""
}

func (s *Server) renderServerUpdates(w http.ResponseWriter, r *http.Request, status int, notice, errMsg string) {
	d, fetchErr := s.buildUpdatePageData(r)
	if errMsg == "" && fetchErr != "" {
		errMsg = fetchErr
	}
	s.render(w, r, status, "server_updates", page{
		Title:  "System & Updates",
		Active: "server/updates",
		URL:    "/server/updates",
		Notice: notice,
		Error:  errMsg,
		Data:   d,
	})
}

func (s *Server) serverUpdatesPage(w http.ResponseWriter, r *http.Request) {
	s.renderServerUpdates(w, r, http.StatusOK, "", "")
}

func (s *Server) serverUpdatesLogs(w http.ResponseWriter, r *http.Request) {
	d, _ := s.buildUpdatePageData(r)
	t, ok := s.pages["server_updates"]
	if !ok {
		http.Error(w, "template missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, "updates_log", d); err != nil {
		s.serverError(w, r, err)
	}
}

func parseUIUpdateChannel(raw string) (agentv1.UpdateChannel, string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "stable":
		return agentv1.UpdateChannel_UPDATE_CHANNEL_STABLE, updater.ChannelStable, true
	default:
		return agentv1.UpdateChannel_UPDATE_CHANNEL_UNSPECIFIED, "", false
	}
}

func (s *Server) serverUpdatesSetChannel(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if v == nil || !v.IsAdmin() || !v.RecentSignIn() {
		s.renderServerUpdates(w, r, http.StatusPreconditionRequired, "", needRecent)
		return
	}
	chEnum, chStr, ok := parseUIUpdateChannel(r.PostFormValue("channel"))
	if !ok {
		s.renderServerUpdates(w, r, http.StatusUnprocessableEntity, "", "Web UI stays strictly on Stable; use ultracli update channel for CLI staging tests.")
		return
	}
	if s.opt.Ops == nil {
		s.renderServerUpdates(w, r, http.StatusServiceUnavailable, "", "Agent connection is not available.")
		return
	}
	resp, err := s.opt.Ops.SetUpdateChannel(r.Context(), chEnum)
	if err != nil {
		s.renderServerUpdates(w, r, http.StatusUnprocessableEntity, "", err.Error())
		return
	}
	s.audit(r, "server.update_channel_changed", "server", chStr, map[string]any{
		"channel":  chStr,
		"repo_url": resp.GetRepoUrl(),
	})
	s.renderServerUpdates(w, r, http.StatusOK, "Release track set to Stable.", "")
}

func (s *Server) serverUpdatesSetPolicy(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if v == nil || !v.IsAdmin() || !v.RecentSignIn() {
		s.renderServerUpdates(w, r, http.StatusPreconditionRequired, "", needRecent)
		return
	}
	policy, err := updater.NormalizeAutoPolicy(r.PostFormValue("policy"))
	if err != nil {
		s.renderServerUpdates(w, r, http.StatusUnprocessableEntity, "", "Update policy must be manual, security, or automatic.")
		return
	}
	if s.opt.Ops == nil {
		s.renderServerUpdates(w, r, http.StatusServiceUnavailable, "", "Agent connection is not available.")
		return
	}
	resp, err := s.opt.Ops.SetUpdatePolicy(r.Context(), policy)
	if err != nil {
		s.renderServerUpdates(w, r, http.StatusUnprocessableEntity, "", err.Error())
		return
	}
	s.audit(r, "server.update_policy_changed", "server", policy, map[string]any{"policy": policy})
	msg := resp.GetMessage()
	if msg == "" {
		msg = "Automatic update policy updated (" + policy + ")."
	}
	s.renderServerUpdates(w, r, http.StatusOK, msg, "")
}

func (s *Server) serverUpdatesApply(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if v == nil || !v.IsAdmin() || !v.RecentSignIn() {
		s.renderServerUpdates(w, r, http.StatusPreconditionRequired, "", needRecent)
		return
	}
	chEnum, chStr, ok := parseUIUpdateChannel(r.PostFormValue("channel"))
	if !ok {
		s.renderServerUpdates(w, r, http.StatusUnprocessableEntity, "", "Web UI applies verified Stable updates only; use ultracli update for CLI staging channels.")
		return
	}
	scope, err := updater.NormalizeUpdateScope(r.PostFormValue("scope"))
	if err != nil {
		s.renderServerUpdates(w, r, http.StatusUnprocessableEntity, "", "Update scope must be full, security, or panel.")
		return
	}
	if s.opt.Ops == nil {
		s.renderServerUpdates(w, r, http.StatusServiceUnavailable, "", "Agent connection is not available.")
		return
	}
	resp, err := s.opt.Ops.ApplySystemUpdate(r.Context(), chEnum, scope)
	if err != nil {
		s.renderServerUpdates(w, r, http.StatusConflict, "", "Could not start update: "+err.Error())
		return
	}
	s.audit(r, "server.update_started", "server", chStr, map[string]any{
		"channel":        chStr,
		"scope":          scope,
		"target_version": resp.GetTargetVersion(),
		"completed":      resp.GetCompleted(),
	})
	msg := resp.GetMessage()
	if msg == "" {
		msg = "Verified Stable update started (" + scope + ")."
	}
	s.renderServerUpdates(w, r, http.StatusOK, msg, "")
}
