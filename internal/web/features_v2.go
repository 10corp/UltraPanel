package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/certs"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/firewall"
	"github.com/10corp/ultrapanel/internal/hooks"
	"github.com/10corp/ultrapanel/internal/mailcfg"
	"github.com/10corp/ultrapanel/internal/notify"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/webstack"
)

// OpsClient drives live node operations for firewall/CrowdSec, WordPress, container terminal, and MySQL processlist.
type OpsClient interface {
	SyncFirewall(ctx context.Context, rules []firewall.Rule) error
	ManageCrowdSec(ctx context.Context, nodeID string, req *agentv1.ManageCrowdSecRequest) (*agentv1.ManageCrowdSecResponse, error)
	ManageWordPress(ctx context.Context, nodeID string, req *agentv1.ManageWordPressRequest) (*agentv1.ManageWordPressResponse, error)
	OpenContainerTerminal(ctx context.Context, nodeID string) (agentv1.NodeAgent_ContainerTerminalClient, error)
	ListDatabaseProcesses(ctx context.Context, nodeID string, uid uint32, killID int64) ([]*agentv1.DatabaseProcessSpec, error)
	ManageApp(ctx context.Context, nodeID string, req *agentv1.ManageAppRequest) (*agentv1.ManageAppResponse, error)
	ManageGit(ctx context.Context, nodeID string, req *agentv1.ManageGitRequest) (*agentv1.ManageGitResponse, error)
	TailSiteLogs(ctx context.Context, nodeID string, req *agentv1.TailSiteLogsRequest) ([]*agentv1.SiteLogEntrySpec, error)
	ManageMailQueue(ctx context.Context, nodeID string, req *agentv1.ManageMailQueueRequest) (*agentv1.ManageMailQueueResponse, error)
	ManageMailSecurity(ctx context.Context, nodeID string, req *agentv1.ManageMailSecurityRequest) (*agentv1.ManageMailSecurityResponse, error)
	ManagePhpMyAdmin(ctx context.Context, nodeID string, req *agentv1.ManagePhpMyAdminRequest) (*agentv1.ManagePhpMyAdminResponse, error)
	SyncDNSCluster(ctx context.Context, peers []dnszone.ClusterPeer, origins []string) (string, error)
	ManageWebConfig(ctx context.Context, nodeID string, req *agentv1.ManageWebConfigRequest) (*agentv1.ManageWebConfigResponse, error)
	GetUpdateStatus(ctx context.Context) (*agentv1.GetUpdateStatusResponse, error)
	SetUpdateChannel(ctx context.Context, channel agentv1.UpdateChannel) (*agentv1.SetUpdateChannelResponse, error)
	SetUpdatePolicy(ctx context.Context, policy string) (*agentv1.SetUpdatePolicyResponse, error)
	ApplySystemUpdate(ctx context.Context, channel agentv1.UpdateChannel, scope string) (*agentv1.ApplySystemUpdateResponse, error)
	GetNodeMonitor(ctx context.Context, nodeID string) (*agentv1.GetMonitorStatusResponse, error)
	RunNodeWatchdogCheck(ctx context.Context, nodeID string, policy *agentv1.WatchdogPolicy, repair bool) (*agentv1.RunWatchdogCheckResponse, error)
	ManageNodeService(ctx context.Context, nodeID, unit, action string) (*agentv1.ManageSystemServiceResponse, error)
}

func (s *Server) open(ciphertext, aad []byte) ([]byte, error) {
	if s.opt.Secrets == nil {
		return nil, errors.New("no secret key configured (ULTRAPANEL_KEK_FILE)")
	}
	return s.opt.Secrets.Open(ciphertext, aad)
}

// VerifyCaptcha validates a Cloudflare Turnstile or Google reCAPTCHA token via siteverify.
func VerifyCaptcha(ctx context.Context, cl *http.Client, provider, secret, token, remoteIP string) (bool, error) {
	token = strings.TrimSpace(token)
	if token == "" || secret == "" {
		return false, nil
	}
	var endpoint string
	switch provider {
	case "turnstile":
		endpoint = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	case "recaptcha":
		endpoint = "https://www.google.com/recaptcha/api/siteverify"
	default:
		return false, errors.New("unsupported captcha provider")
	}
	form := url.Values{"secret": {secret}, "response": {token}}
	if remoteIP != "" {
		form.Set("remoteip", remoteIP)
	}
	if cl == nil {
		cl = &http.Client{Timeout: 8 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := cl.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	var res struct {
		Success bool `json:"success"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return false, err
	}
	return res.Success, nil
}

// ───────────────────────────── SSL / TLS & Advanced WAF REST Endpoints

func (s *Server) apiSiteTLS(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	id := r.PathValue("id")
	var req struct {
		ForceHTTPS    *bool  `json:"force_https"`
		MinTLSVersion string `json:"min_tls_version"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	force := true
	if req.ForceHTTPS != nil {
		force = *req.ForceHTTPS
	}
	name, err := s.db.SetSiteTLS(r.Context(), v.scope(), id, force, req.MinTLSVersion, v.Principal.ID)
	if err != nil {
		if strings.Contains(err.Error(), "min TLS") {
			jsonError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.apiStoreError(w, r, err, "Site not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"site": name, "force_https": force, "min_tls_version": req.MinTLSVersion})
}

func (s *Server) apiSiteWAFAdvanced(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	id := r.PathValue("id")
	if !mayFirewall(r) {
		jsonError(w, http.StatusForbidden, wafNotInPlan)
		return
	}
	var req struct {
		Mode              string   `json:"mode"`
		Paranoia          int      `json:"paranoia"`
		Exceptions        []int32  `json:"exceptions"`
		BlockedUserAgents []string `json:"blocked_user_agents"`
		BasicAuth         []struct {
			Username string `json:"username"`
			Password string `json:"password"`
			Hash     string `json:"bcrypt_hash"`
		} `json:"basic_auth"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Paranoia == 0 {
		req.Paranoia = 1
	}
	var bas []webstack.BasicAuthUser
	for _, b := range req.BasicAuth {
		h := b.Hash
		if h == "" && b.Password != "" {
			hashed, err := bcrypt.GenerateFromPassword([]byte(b.Password), bcrypt.DefaultCost)
			if err != nil {
				jsonError(w, http.StatusBadRequest, "Invalid basic auth password.")
				return
			}
			h = string(hashed)
		}
		bas = append(bas, webstack.BasicAuthUser{Username: b.Username, BcryptHash: h})
	}
	name, err := s.db.SetSiteWAFAdvanced(r.Context(), v.scope(), id, req.Mode, req.Paranoia, req.Exceptions, req.BlockedUserAgents, bas, v.Principal.ID)
	if err != nil {
		s.apiStoreError(w, r, err, "Site not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"site": name, "mode": req.Mode, "paranoia": req.Paranoia})
}

func (s *Server) apiSiteCSRGenerate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	id := r.PathValue("id")
	var req certs.CSRRequest
	if !readBody(w, r, &req) {
		return
	}
	rec, err := s.db.GeneratePendingCSR(r.Context(), v.scope(), id, req, s.seal, v.Principal.ID)
	if err != nil {
		s.apiStoreError(w, r, err, "Site not found.")
		return
	}
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) apiSiteCustomSSL(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	id := r.PathValue("id")
	var req struct {
		FullchainPEM string `json:"fullchain_pem"`
		PrivateKey   string `json:"private_key_pem"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.FullchainPEM) == "" {
		jsonError(w, http.StatusBadRequest, "fullchain_pem is required.")
		return
	}
	rec, err := s.db.InstallCustomCertificate(r.Context(), v.scope(), id, []byte(req.FullchainPEM), []byte(req.PrivateKey), nil, s.seal, s.open, v.Principal.ID)
	if err != nil {
		if strings.HasPrefix(err.Error(), "certs:") || strings.HasPrefix(err.Error(), "ssl:") {
			jsonError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.apiStoreError(w, r, err, "Site not found.")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// ───────────────────────────── Firewall & CrowdSec Endpoints (Admin)

func (s *Server) apiFirewallRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.db.ListFirewallRules(r.Context())
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	rendered, _ := firewall.RenderNftables(rules)
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules, "nftables": rendered})
}

func (s *Server) apiFirewallRuleCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	var rule firewall.Rule
	if !readJSON(w, r, &rule) {
		return
	}
	created, err := s.db.CreateFirewallRule(r.Context(), rule, v.Principal.ID)
	if err != nil {
		if strings.HasPrefix(err.Error(), "firewall:") {
			jsonError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) apiFirewallRuleDelete(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if err := s.db.DeleteFirewallRule(r.Context(), r.PathValue("id"), v.Principal.ID); err != nil {
		s.apiStoreError(w, r, err, "Firewall rule not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// ───────────────────────────── Event Hooks Endpoints (Admin)

func (s *Server) apiHooksList(w http.ResponseWriter, r *http.Request) {
	list, err := s.db.ListEventHooks(r.Context(), nil) // omit secret in list responses
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hooks": list})
}

func (s *Server) apiHookCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	var h hooks.Hook
	if !readJSON(w, r, &h) {
		return
	}
	created, err := s.db.CreateEventHook(r.Context(), h, s.seal, v.Principal.ID)
	if err != nil {
		if strings.HasPrefix(err.Error(), "hooks:") {
			jsonError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) apiHookDelete(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if err := s.db.DeleteEventHook(r.Context(), r.PathValue("id"), v.Principal.ID); err != nil {
		s.apiStoreError(w, r, err, "Hook not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) apiHookTest(w http.ResponseWriter, r *http.Request) {
	res, found, err := s.fireHookByID(r.Context(), r.PathValue("id"))
	if !found {
		if err != nil {
			s.apiServerError(w, r, err)
			return
		}
		jsonError(w, http.StatusNotFound, "Hook not found.")
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error(), "results": res})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": len(res) > 0 && res[0].OK, "results": res})
}

// ───────────────────────────── Notification Channels Endpoints (Admin)

func (s *Server) apiNotificationsList(w http.ResponseWriter, r *http.Request) {
	list, err := s.db.ListNotificationChannels(r.Context(), nil) // omit decrypted secrets in list
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": list})
}

func (s *Server) apiNotificationCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	var ch notify.Channel
	if !readJSON(w, r, &ch) {
		return
	}
	created, err := s.db.CreateNotificationChannel(r.Context(), ch, s.seal, v.Principal.ID)
	if err != nil {
		if strings.HasPrefix(err.Error(), "notify:") {
			jsonError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) apiNotificationDelete(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if err := s.db.DeleteNotificationChannel(r.Context(), r.PathValue("id"), v.Principal.ID); err != nil {
		s.apiStoreError(w, r, err, "Notification channel not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) apiNotificationTest(w http.ResponseWriter, r *http.Request) {
	found, err := s.sendNotifyTestByID(r.Context(), r.PathValue("id"))
	if !found {
		if err != nil {
			s.apiServerError(w, r, err)
			return
		}
		jsonError(w, http.StatusNotFound, "Notification channel not found.")
		return
	}
	if err != nil {
		jsonError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ───────────────────────────── Branding, Captcha, Mail Deliverability, Remote DB Host, System Services

func (s *Server) apiBrandingGet(w http.ResponseWriter, r *http.Request) {
	b, err := s.db.Branding(r.Context())
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) apiBrandingSave(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	var b paneldb.BrandingSettings
	if !readJSON(w, r, &b) {
		return
	}
	if err := s.db.SaveBranding(r.Context(), b, v.Principal.ID); err != nil {
		if strings.HasPrefix(err.Error(), "branding:") {
			jsonError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) apiCaptchaGet(w http.ResponseWriter, r *http.Request) {
	c, err := s.db.Captcha(r.Context(), nil)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) apiCaptchaSave(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	var req struct {
		Provider string `json:"provider"`
		SiteKey  string `json:"site_key"`
		Secret   string `json:"secret"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	c := paneldb.CaptchaSettings{Provider: req.Provider, SiteKey: req.SiteKey, Secret: req.Secret}
	if err := s.db.SaveCaptcha(r.Context(), c, s.seal, v.Principal.ID); err != nil {
		if strings.HasPrefix(err.Error(), "captcha:") {
			jsonError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"provider": req.Provider, "site_key": req.SiteKey})
}

func (s *Server) apiMailDeliverability(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	md, _, _, err := s.db.MailDomainByID(r.Context(), v.scope(), r.PathValue("id"))
	if err != nil {
		s.apiStoreError(w, r, err, "Mail domain not found.")
		return
	}
	rep := mailcfg.CheckDeliverability(r.Context(), nil, md.Name, md.Selector)
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) apiDBRemoteHostAdd(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	var req struct {
		Host string `json:"host"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	norm, err := s.db.AddDatabaseRemoteHost(r.Context(), v.scope(), r.PathValue("id"), req.Host, v.Principal.ID)
	if err != nil {
		if strings.Contains(err.Error(), "remote host") {
			jsonError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.apiStoreError(w, r, err, "Database user not found.")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"host_pattern": norm})
}

func (s *Server) apiSystemServices(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"services": collectSystemServices(r.Context())})
}
