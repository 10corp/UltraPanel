package web

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/bcrypt"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/certs"
	"github.com/10corp/ultrapanel/internal/firewall"
	"github.com/10corp/ultrapanel/internal/hooks"
	"github.com/10corp/ultrapanel/internal/mailcfg"
	"github.com/10corp/ultrapanel/internal/nav"
	"github.com/10corp/ultrapanel/internal/notify"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/terminal"
	"github.com/10corp/ultrapanel/internal/webstack"
	"github.com/10corp/ultrapanel/internal/wp"
)

// ───────────────────────────── Per-Site SSL, CSR & Advanced WAF UI

type siteSSLData struct {
	Site        paneldb.SiteSecurityDetail
	DNSProfiles []paneldb.DNSProviderProfile
	URL         string
	Back        string
	Form        map[string]string
}

func (s *Server) renderSiteSSL(w http.ResponseWriter, r *http.Request, id string, status int, p page, form map[string]string) {
	v := viewerFrom(r.Context())
	sec, err := s.db.SiteSecurityByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderSites(w, r, http.StatusNotFound, page{Error: "That site no longer exists."}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if form == nil {
		var ex []string
		for _, n := range sec.WAFExceptions {
			ex = append(ex, strconv.FormatInt(int64(n), 10))
		}
		form = map[string]string{
			"cn":         sec.Domain,
			"key_algo":   "ECDSA-P256",
			"paranoia":   strconv.Itoa(max(sec.WAFParanoia, 1)),
			"waf_except": strings.Join(ex, ", "),
			"blocked_ua": strings.Join(sec.BlockedUserAgents, "\n"),
		}
	}
	dnsProfiles, _ := s.db.ListDNSProviderProfiles(r.Context(), v.scope())
	u := v.Base + "/sites/" + id + "/ssl"
	p.Title, p.Active, p.URL = "SSL & WAF · "+sec.Domain, v.nav("sites"), u
	p.Data = siteSSLData{Site: sec, DNSProfiles: dnsProfiles, URL: u, Back: v.Base + "/sites", Form: form}
	s.render(w, r, status, "site_ssl", p)
}

type sslStatusData struct {
	Rows                                         []paneldb.SSLStatusRow
	Active, PendingDNS, Failed, Custom, Excluded int
}

func (s *Server) renderSSLStatus(w http.ResponseWriter, r *http.Request, status int, p page) {
	v := viewerFrom(r.Context())
	rows, err := s.db.ListSSLStatuses(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := sslStatusData{Rows: rows}
	for _, row := range rows {
		switch row.Badge {
		case "Active":
			d.Active++
		case "Pending DNS":
			d.PendingDNS++
		case "Failed":
			d.Failed++
		case "Custom":
			d.Custom++
		case "Excluded":
			d.Excluded++
		}
	}
	p.Title, p.Active, p.URL = "SSL / TLS Status", v.nav("ssl"), v.Base+"/ssl"
	p.Data = d
	s.render(w, r, status, "ssl_status", p)
}

func (s *Server) sslStatusPage(w http.ResponseWriter, r *http.Request) {
	s.renderSSLStatus(w, r, http.StatusOK, page{})
}

func (s *Server) siteSSLRunAutoSSL(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	returnTo := r.PostFormValue("return_to")
	name, err := s.db.TriggerAutoSSL(r.Context(), v.scope(), id, v.Principal.ID)
	if err != nil {
		if errors.Is(err, paneldb.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		code := http.StatusUnprocessableEntity
		if frozen(err) {
			code = http.StatusConflict
		}
		if returnTo == "list" {
			s.renderSSLStatus(w, r, code, page{Error: err.Error()})
			return
		}
		s.renderSiteSSL(w, r, id, code, page{Error: err.Error()}, nil)
		return
	}
	s.audit(r, "ssl.autossl_triggered", "domain", id, map[string]any{"domain": name})
	msg := "AutoSSL check queued for " + name + ". DNS pre-flight will verify before calling Let's Encrypt."
	if returnTo == "list" {
		s.renderSSLStatus(w, r, http.StatusOK, page{Notice: msg})
		return
	}
	s.renderSiteSSL(w, r, id, http.StatusOK, page{Notice: msg}, nil)
}

func (s *Server) siteSSLExcludeToggle(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	excluded := r.PostFormValue("excluded") == "true" || r.PostFormValue("excluded") == "1" || r.PostFormValue("excluded") == "on"
	returnTo := r.PostFormValue("return_to")
	name, err := s.db.SetAutoSSLExcluded(r.Context(), v.scope(), id, excluded, v.Principal.ID)
	if err != nil {
		if errors.Is(err, paneldb.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		code := http.StatusUnprocessableEntity
		if frozen(err) {
			code = http.StatusConflict
		}
		if returnTo == "list" {
			s.renderSSLStatus(w, r, code, page{Error: err.Error()})
			return
		}
		s.renderSiteSSL(w, r, id, code, page{Error: err.Error()}, nil)
		return
	}
	msg := "AutoSSL re-enabled for " + name + "."
	if excluded {
		msg = "AutoSSL excluded for " + name + "."
	}
	s.audit(r, "ssl.autossl_excluded", "domain", id, map[string]any{"domain": name, "excluded": excluded})
	if returnTo == "list" {
		s.renderSSLStatus(w, r, http.StatusOK, page{Notice: msg})
		return
	}
	s.renderSiteSSL(w, r, id, http.StatusOK, page{Notice: msg}, nil)
}

func (s *Server) siteSSLRevert(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	name, err := s.db.RevertCustomCertificate(r.Context(), v.scope(), id, v.Principal.ID)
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
	s.audit(r, "ssl.custom_reverted", "domain", id, map[string]any{"domain": name})
	s.renderSiteSSL(w, r, id, http.StatusOK, page{Notice: "Custom certificate removed for " + name + ". Reverted to AutoSSL."}, nil)
}

func (s *Server) siteSSLVerifyIPToggle(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	verifyIP := r.PostFormValue("verify_ip") == "true" || r.PostFormValue("verify_ip") == "1" || r.PostFormValue("verify_ip") == "on"
	name, err := s.db.SetDomainACMEVerifyIP(r.Context(), v.scope(), id, verifyIP, v.Principal.ID)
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
	msg := "ACME IP pre-check enabled ($verify_ip = true) for " + name + "."
	if !verifyIP {
		msg = "ACME IP pre-check skipped ($verify_ip = false) for " + name + " (proxied/CDN & internal proxy compatible)."
	}
	s.audit(r, "ssl.verify_ip_changed", "domain", id, map[string]any{"domain": name, "verify_ip": verifyIP})
	s.renderSiteSSL(w, r, id, http.StatusOK, page{Notice: msg}, nil)
}

func (s *Server) siteSSLPage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.renderSiteSSL(w, r, id, http.StatusOK, page{}, nil)
}

func (s *Server) siteSSLCSR(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	req := certs.CSRRequest{
		CommonName:   strings.TrimSpace(r.PostFormValue("cn")),
		Organization: strings.TrimSpace(r.PostFormValue("org")),
		Country:      strings.TrimSpace(r.PostFormValue("country")),
		KeyAlgorithm: strings.TrimSpace(r.PostFormValue("key_algo")),
	}
	rec, err := s.db.GeneratePendingCSR(r.Context(), v.scope(), id, req, s.seal, v.Principal.ID)
	if err != nil {
		if errors.Is(err, paneldb.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if frozen(err) {
			s.renderSiteSSL(w, r, id, http.StatusConflict, page{Error: frozenText(err)}, nil)
			return
		}
		s.renderSiteSSL(w, r, id, http.StatusUnprocessableEntity, page{Error: err.Error()}, nil)
		return
	}
	s.audit(r, "ssl.csr_generated", "domain", id, map[string]any{"algo": rec.KeyAlgorithm, "fp": rec.PublicKeySHA256})
	s.renderSiteSSL(w, r, id, http.StatusOK, page{
		Notice: "CSR generated and private key encrypted inside UltraPanel.",
		Secret: &secret{
			Label: "Certificate Signing Request (" + rec.KeyAlgorithm + ")",
			Value: rec.CSRPEM,
			Hint:  "Submit this CSR to your CA. When the certificate arrives, paste the full chain below and leave the private key blank to pair it automatically.",
		},
	}, nil)
}

func (s *Server) siteSSLCustom(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	chain := strings.TrimSpace(r.PostFormValue("fullchain_pem"))
	caBundle := strings.TrimSpace(r.PostFormValue("ca_bundle_pem"))
	priv := strings.TrimSpace(r.PostFormValue("private_key_pem"))
	if chain == "" {
		s.renderSiteSSL(w, r, id, http.StatusUnprocessableEntity, page{Error: "Certificate / fullchain PEM is required."}, nil)
		return
	}
	if caBundle != "" {
		chain = chain + "\n" + caBundle
	}
	rec, err := s.db.InstallCustomCertificate(r.Context(), v.scope(), id, []byte(chain), []byte(priv), nil, s.seal, s.open, v.Principal.ID)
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
	msg := "Custom certificate installed for " + rec.DomainName + "."
	if rec.IsEV {
		msg = "Extended Validation (EV) certificate installed for " + rec.DomainName + " (" + rec.EVOrg + ")."
	}
	s.audit(r, "ssl.custom_installed", "domain", id, map[string]any{"domain": rec.DomainName, "is_ev": rec.IsEV})
	s.renderSiteSSL(w, r, id, http.StatusOK, page{Notice: msg}, nil)
}

func (s *Server) siteTLSUpdate(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	force := r.PostFormValue("force_https") == "on"
	hsts := r.PostFormValue("hsts") == "on"
	minTLS := strings.TrimSpace(r.PostFormValue("min_tls_version"))
	name, err := s.db.SetSiteTLSWithHSTS(r.Context(), v.scope(), id, force, hsts, minTLS, v.Principal.ID)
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
	s.audit(r, "site.tls_updated", "domain", id, map[string]any{"domain": name, "force_https": force, "hsts": hsts, "min_tls": minTLS})
	s.renderSiteSSL(w, r, id, http.StatusOK, page{Notice: "TLS settings updated for " + name + "."}, nil)
}

func (s *Server) siteWAFAdvancedSave(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !mayFirewall(r) {
		s.renderSiteSSL(w, r, id, http.StatusForbidden, page{Error: wafNotInPlan}, nil)
		return
	}
	mode := strings.TrimSpace(r.PostFormValue("mode"))
	paranoia, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("paranoia")))
	if err != nil || paranoia < 1 || paranoia > 4 {
		paranoia = 1
	}
	var except []int32
	for _, f := range strings.FieldsFunc(r.PostFormValue("except"), func(c rune) bool { return c == ',' || unicode.IsSpace(c) }) {
		n, perr := strconv.ParseInt(f, 10, 32)
		if perr != nil {
			n = -1
		}
		except = append(except, int32(n))
	}
	var blockedUA []string
	for _, line := range strings.Split(r.PostFormValue("blocked_ua"), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			blockedUA = append(blockedUA, t)
		}
	}
	var bas []webstack.BasicAuthUser
	bu := strings.TrimSpace(r.PostFormValue("basic_user"))
	bp := r.PostFormValue("basic_pass")
	if bu != "" || bp != "" {
		if bu == "" || bp == "" {
			s.renderSiteSSL(w, r, id, http.StatusUnprocessableEntity, page{Error: "Enter both basic auth username and password."}, nil)
			return
		}
		hashed, herr := bcrypt.GenerateFromPassword([]byte(bp), bcrypt.DefaultCost)
		if herr != nil {
			s.renderSiteSSL(w, r, id, http.StatusUnprocessableEntity, page{Error: "Invalid basic auth password."}, nil)
			return
		}
		bas = append(bas, webstack.BasicAuthUser{Username: bu, BcryptHash: string(hashed)})
	}
	name, err := s.db.SetSiteWAFAdvanced(r.Context(), v.scope(), id, mode, paranoia, except, blockedUA, bas, v.Principal.ID)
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
	s.audit(r, "site.waf_advanced_updated", "domain", id, map[string]any{"domain": name, "mode": mode, "paranoia": paranoia})
	s.renderSiteSSL(w, r, id, http.StatusOK, page{Notice: "Advanced WAF, bot blocking, and basic auth saved for " + name + "."}, nil)
}

// ───────────────────────────── WordPress Manager UI

type wpData struct {
	Sites         []paneldb.Site
	Databases     []paneldb.DatabaseRow
	DBUsers       []paneldb.DatabaseUserRow
	Presets       []paneldb.WPPresetBundle
	CVEEnabled    bool
	CVEFeed       paneldb.WPVulnSyncState
	CVEDashboards []paneldb.WPVulnDashboardData
	Output        string
	AutoLoginURL  string
	Form          map[string]string
}

func (s *Server) renderWordPress(w http.ResponseWriter, r *http.Request, status int, p page, output, autoURL string, form map[string]string) {
	v := viewerFrom(r.Context())
	sites, err := s.db.ListSites(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var phpSites []paneldb.Site
	for _, st := range sites {
		if st.PHPVersion != "" {
			phpSites = append(phpSites, st)
		}
	}
	dbs, err := s.db.ListDatabases(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	users, err := s.db.ListDatabaseUsers(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	presets, _ := s.db.ListWPPresets(r.Context(), v.scope())
	cveEnabled := s.NavRegistry().ModuleEnabled(nav.ModCVEWP)
	var cveFeed paneldb.WPVulnSyncState
	var cveDashboards []paneldb.WPVulnDashboardData
	if cveEnabled {
		cveFeed, _ = s.db.WPVulnSyncStatus(r.Context())
		seenAccts := map[string]bool{}
		if v.Account != nil {
			if dash, derr := s.db.WPVulnOverview(r.Context(), v.scope(), v.Account.ID); derr == nil {
				cveDashboards = append(cveDashboards, dash)
			}
			seenAccts[v.Account.ID] = true
		}
		for _, st := range phpSites {
			if seenAccts[st.AccountID] {
				continue
			}
			seenAccts[st.AccountID] = true
			if dash, derr := s.db.WPVulnOverview(r.Context(), v.scope(), st.AccountID); derr == nil {
				cveDashboards = append(cveDashboards, dash)
			}
		}
	}
	if form == nil {
		form = map[string]string{"admin_user": "wpadmin", "title": "My WordPress Site"}
	}
	p.Title, p.Active, p.URL = "WordPress Manager", v.nav("wordpress"), v.Base+"/wordpress"
	p.Data = wpData{
		Sites: phpSites, Databases: dbs, DBUsers: users, Presets: presets,
		CVEEnabled: cveEnabled, CVEFeed: cveFeed, CVEDashboards: cveDashboards,
		Output: output, AutoLoginURL: autoURL, Form: form,
	}
	s.render(w, r, status, "wordpress", p)
}

func (s *Server) wordpressPage(w http.ResponseWriter, r *http.Request) {
	s.renderWordPress(w, r, http.StatusOK, page{}, "", "", nil)
}

func (s *Server) wpSiteContext(w http.ResponseWriter, r *http.Request) (paneldb.SiteSecurityDetail, bool) {
	v := viewerFrom(r.Context())
	siteID := strings.TrimSpace(r.PostFormValue("site_id"))
	sec, err := s.db.SiteSecurityByID(r.Context(), v.scope(), siteID)
	if err != nil {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: "Select a valid PHP site."}, "", "", nil)
		return sec, false
	}
	if sec.PHPVersion == "" {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: "WordPress requires PHP enabled on " + sec.Domain + "."}, "", "", nil)
		return sec, false
	}
	return sec, true
}

func (s *Server) wordpressInstall(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		s.renderWordPress(w, r, http.StatusServiceUnavailable, page{Error: "Node manager is not available."}, "", "", nil)
		return
	}
	v := viewerFrom(r.Context())
	sec, ok := s.wpSiteContext(w, r)
	if !ok {
		return
	}
	adminPass := r.PostFormValue("admin_password")
	generated := false
	if adminPass == "" {
		adminPass = dbPassword()
		generated = true
	}
	dbName := strings.TrimSpace(r.PostFormValue("db_name"))
	dbUser := strings.TrimSpace(r.PostFormValue("db_user"))
	dbPass := r.PostFormValue("db_password")
	var autoCreds *cmsDBCreds
	if r.PostFormValue("auto_db") == "on" || (dbName == "" && dbUser == "" && dbPass == "") {
		if v.Account != nil && !v.Account.Has("databases") {
			s.renderWordPress(w, r, http.StatusForbidden, page{Error: "Your hosting plan does not include MySQL databases."}, "", "", nil)
			return
		}
		creds, derr := s.autoProvisionAppDB(r.Context(), v.scope(), sec.AccountID, "wp")
		if derr != nil {
			s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: "Could not auto-create database: " + derr.Error()}, "", "", nil)
			return
		}
		dbName, dbUser, dbPass = creds.Name, creds.User, creds.Pass
		autoCreds = &creds
	}
	req := &agentv1.ManageWordPressRequest{
		UnixUid:       uint32(sec.UID),
		PhpVersion:    sec.PHPVersion,
		Docroot:       sec.Docroot,
		Action:        "install",
		SiteUrl:       "https://" + sec.Domain,
		Title:         strings.TrimSpace(r.PostFormValue("title")),
		AdminUser:     strings.TrimSpace(r.PostFormValue("admin_user")),
		AdminPassword: adminPass,
		AdminEmail:    strings.TrimSpace(r.PostFormValue("admin_email")),
		DbName:        dbName,
		DbUser:        dbUser,
		DbPassword:    dbPass,
	}
	resp, err := s.opt.Ops.ManageWordPress(r.Context(), sec.NodeID, req)
	if err != nil {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: "WordPress install failed: " + err.Error()}, "", "", nil)
		return
	}
	p := page{Notice: "WordPress installed on " + sec.Domain + "."}
	if generated || autoCreds != nil {
		var lines []string
		if generated {
			lines = append(lines, fmt.Sprintf("WP Admin (%s): %s", req.AdminUser, adminPass))
		}
		if autoCreds != nil {
			lines = append(lines, fmt.Sprintf("MySQL DB: %s\nMySQL User: %s\nMySQL Password: %s", autoCreds.Name, autoCreds.User, autoCreds.Pass))
		}
		p.Secret = &secret{Label: "WordPress & Database Credentials", Value: strings.Join(lines, "\n"), Hint: "Save these credentials now; passwords are not stored in plain text in UltraPanel."}
	}
	s.audit(r, "wordpress.install", "domain", sec.SiteID, map[string]any{"domain": sec.Domain, "auto_db": autoCreds != nil})
	s.renderWordPress(w, r, http.StatusOK, p, resp.GetOutput(), "", nil)
}

func (s *Server) wordpressUpdate(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		s.renderWordPress(w, r, http.StatusServiceUnavailable, page{Error: "Node manager is not available."}, "", "", nil)
		return
	}
	sec, ok := s.wpSiteContext(w, r)
	if !ok {
		return
	}
	target := strings.TrimSpace(r.PostFormValue("target"))
	resp, err := s.opt.Ops.ManageWordPress(r.Context(), sec.NodeID, &agentv1.ManageWordPressRequest{
		UnixUid:    uint32(sec.UID),
		PhpVersion: sec.PHPVersion,
		Docroot:    sec.Docroot,
		Action:     "update",
		Target:     target,
	})
	if err != nil {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: "WordPress update failed: " + err.Error()}, "", "", nil)
		return
	}
	s.audit(r, "wordpress.update", "domain", sec.SiteID, map[string]any{"domain": sec.Domain, "target": target})
	s.renderWordPress(w, r, http.StatusOK, page{Notice: "Updated WordPress (" + target + ") on " + sec.Domain + "."}, resp.GetOutput(), "", nil)
}

func (s *Server) wordpressClone(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		s.renderWordPress(w, r, http.StatusServiceUnavailable, page{Error: "Node manager is not available."}, "", "", nil)
		return
	}
	sec, ok := s.wpSiteContext(w, r)
	if !ok {
		return
	}
	dstDoc := strings.TrimSpace(r.PostFormValue("staging_docroot"))
	dstURL := strings.TrimSpace(r.PostFormValue("staging_url"))
	resp, err := s.opt.Ops.ManageWordPress(r.Context(), sec.NodeID, &agentv1.ManageWordPressRequest{
		UnixUid:        uint32(sec.UID),
		PhpVersion:     sec.PHPVersion,
		Docroot:        sec.Docroot,
		Action:         "clone",
		SiteUrl:        "https://" + sec.Domain,
		StagingDocroot: dstDoc,
		StagingUrl:     dstURL,
	})
	if err != nil {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: "Staging clone failed: " + err.Error()}, "", "", nil)
		return
	}
	s.audit(r, "wordpress.clone", "domain", sec.SiteID, map[string]any{"domain": sec.Domain, "staging_docroot": dstDoc})
	s.renderWordPress(w, r, http.StatusOK, page{Notice: "Cloned " + sec.Domain + " to ~/" + dstDoc + "."}, resp.GetOutput(), "", nil)
}

func (s *Server) wordpressCLI(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		s.renderWordPress(w, r, http.StatusServiceUnavailable, page{Error: "Node manager is not available."}, "", "", nil)
		return
	}
	sec, ok := s.wpSiteContext(w, r)
	if !ok {
		return
	}
	args := strings.Fields(strings.TrimSpace(r.PostFormValue("command")))
	if len(args) == 0 {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: "Enter a WP-CLI command (e.g. plugin list)."}, "", "", nil)
		return
	}
	resp, err := s.opt.Ops.ManageWordPress(r.Context(), sec.NodeID, &agentv1.ManageWordPressRequest{
		UnixUid:    uint32(sec.UID),
		PhpVersion: sec.PHPVersion,
		Docroot:    sec.Docroot,
		Action:     "wpcli",
		WpArgs:     args,
	})
	if err != nil {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: "WP-CLI failed: " + err.Error()}, "", "", nil)
		return
	}
	s.audit(r, "wordpress.wpcli", "domain", sec.SiteID, map[string]any{"subcmd": args[0]})
	s.renderWordPress(w, r, http.StatusOK, page{Notice: "WP-CLI command finished."}, resp.GetOutput(), "", nil)
}

func (s *Server) wordpressAutoLogin(w http.ResponseWriter, r *http.Request) {
	if s.opt.Files == nil {
		s.renderWordPress(w, r, http.StatusServiceUnavailable, page{Error: "Node file agent is not available."}, "", "", nil)
		return
	}
	sec, ok := s.wpSiteContext(w, r)
	if !ok {
		return
	}
	adminUser := strings.TrimSpace(r.PostFormValue("admin_user"))
	if adminUser == "" {
		adminUser = "wpadmin"
	}
	var hmacKey [32]byte
	if _, err := rand.Read(hmacKey[:]); err != nil {
		s.serverError(w, r, err)
		return
	}
	tok, err := wp.CreateAutoLogin("https://"+sec.Domain, adminUser, hmacKey[:], 2*time.Minute, time.Now())
	if err != nil {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, "", "", nil)
		return
	}
	muDir := sec.Docroot + "/wp-content/mu-plugins"
	_, _ = s.opt.Files.CreateFileEntry(r.Context(), sec.NodeID, &agentv1.CreateFileEntryRequest{
		UnixUid: uint32(sec.UID), Path: muDir, IsDir: true,
	})
	if _, err := s.opt.Files.WriteFile(r.Context(), sec.NodeID, &agentv1.WriteFileRequest{
		UnixUid: uint32(sec.UID),
		Path:    muDir + "/ultrapanel-sso.php",
		Content: []byte(tok.MUPlugin),
	}); err != nil {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: "Could not deploy SSO plugin: " + err.Error()}, "", "", nil)
		return
	}
	s.audit(r, "wordpress.autologin", "domain", sec.SiteID, map[string]any{"domain": sec.Domain, "user": adminUser})
	s.renderWordPress(w, r, http.StatusOK, page{
		Notice: "One-time WP-Admin SSO link ready (expires in 2 minutes and deletes itself after use).",
	}, "", tok.URL, nil)
}

// ───────────────────────────── Web Container Terminal (HTML + WebSocket <-> mTLS gRPC)

type terminalData struct {
	A          paneldb.CustomerAccount
	TargetUID  int
	SiteID     string
	SiteName   string
	Sites      []paneldb.Site
	PHPVersion string
	PHPChoices []string
	WSURL      string
	SelfURL    string
	BackURL    string
}

func (s *Server) resolveTerminalAccount(r *http.Request) (paneldb.CustomerAccount, *viewer, error) {
	v := viewerFrom(r.Context())
	id := actingAccount(r, r.PathValue("id"))
	if !reUUID.MatchString(id) {
		return paneldb.CustomerAccount{}, v, paneldb.ErrNotFound
	}
	acct, err := s.db.AccountByID(r.Context(), v.scope(), id)
	return acct, v, err
}

func pickTerminalPHP(acct paneldb.CustomerAccount, requested string) string {
	req := strings.TrimSpace(requested)
	if req != "" && webstack.ValidPHP(req) {
		for _, p := range acct.PHPVersions {
			if p == req {
				return req
			}
		}
	}
	if len(acct.PHPVersions) > 0 {
		return acct.PHPVersions[len(acct.PHPVersions)-1]
	}
	return "8.4"
}

func (s *Server) terminalPage(w http.ResponseWriter, r *http.Request) {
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
	reqPHP := r.URL.Query().Get("php")
	if reqPHP == "" && selSite != nil && selSite.PHPVersion != "" {
		reqPHP = selSite.PHPVersion
	}
	phpVer := pickTerminalPHP(acct, reqPHP)
	active := v.nav("accounts")
	wsBase := v.Base + "/accounts/" + acct.ID + "/terminal/ws"
	backURL := v.Base + "/accounts/" + acct.ID
	selfURL := v.Base + "/accounts/" + acct.ID + "/terminal"
	if v.Account != nil {
		active = "my/terminal"
		wsBase = "/my/terminal/ws"
		backURL = "/my"
		selfURL = "/my/terminal"
	}
	q := url.Values{}
	q.Set("php", phpVer)
	siteID, siteName := "", ""
	if selSite != nil {
		siteID = selSite.ID
		siteName = selSite.Name
		q.Set("site", siteID)
	}
	wsURL := wsBase + "?" + q.Encode()
	s.render(w, r, http.StatusOK, "terminal", page{
		Title:  "Web Terminal · " + acct.Username,
		Active: active,
		URL:    selfURL,
		Data: terminalData{
			A: acct, TargetUID: uid, SiteID: siteID, SiteName: siteName, Sites: sites,
			PHPVersion: phpVer, PHPChoices: acct.PHPVersions, WSURL: wsURL, SelfURL: selfURL, BackURL: backURL,
		},
	})
}

func sameOriginWS(r *http.Request, opt Options) bool {
	orig := strings.TrimSpace(r.Header.Get("Origin"))
	if orig == "" {
		return true
	}
	u, err := url.Parse(orig)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	for _, base := range []string{opt.PublicURL, opt.UIURL} {
		if bu, err := url.Parse(base); err == nil && bu.Host != "" && strings.EqualFold(u.Host, bu.Host) {
			return true
		}
	}
	return false
}

func (s *Server) terminalWS(w http.ResponseWriter, r *http.Request) {
	if !sameOriginWS(r, s.opt) {
		http.Error(w, "cross-origin websocket rejected", http.StatusForbidden)
		return
	}
	if s.opt.Ops == nil {
		http.Error(w, "terminal backend unavailable", http.StatusServiceUnavailable)
		return
	}
	acct, v, err := s.resolveTerminalAccount(r)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "account lookup failed", http.StatusInternalServerError)
		return
	}
	if !acctWritableFor(v, acct) || (v.Account == nil && !v.IsAdmin() && acct.Status == "moving") {
		http.Error(w, "account suspended or moving", http.StatusConflict)
		return
	}
	_, selSite, uid, err := s.resolveSiteTarget(r.Context(), r, acct)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "site lookup failed", http.StatusInternalServerError)
		return
	}
	if v.Account != nil && selSite != nil && selSite.Suspended {
		http.Error(w, "site suspended", http.StatusConflict)
		return
	}
	reqPHP := r.URL.Query().Get("php")
	if reqPHP == "" && selSite != nil && selSite.PHPVersion != "" {
		reqPHP = selSite.PHPVersion
	}
	phpVer := pickTerminalPHP(acct, reqPHP)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	grpcStream, err := s.opt.Ops.OpenContainerTerminal(ctx, acct.NodeID)
	if err != nil {
		http.Error(w, "failed to reach node terminal: "+err.Error(), http.StatusBadGateway)
		return
	}
	if err := grpcStream.Send(&agentv1.TerminalChunk{
		UnixUid:    uint32(uid),
		PhpVersion: phpVer,
	}); err != nil {
		http.Error(w, "failed to open container shell: "+err.Error(), http.StatusBadGateway)
		return
	}

	ws, err := terminal.Upgrade(w, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer ws.Close()
	auditDetails := map[string]any{"php": phpVer, "unix_uid": uid}
	if selSite != nil {
		auditDetails["site"] = selSite.Name
	}
	s.audit(r, "terminal.opened", "account", acct.ID, auditDetails)

	var wg sync.WaitGroup
	wg.Add(2)

	// Browser WebSocket -> gRPC ContainerTerminal
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			op, payload, rerr := ws.ReadFrame()
			if rerr != nil || op == terminal.OpClose {
				_ = grpcStream.Send(&agentv1.TerminalChunk{Eof: true})
				_ = grpcStream.CloseSend()
				return
			}
			switch op {
			case terminal.OpPing:
				_ = ws.WriteFrame(terminal.OpPong, payload)
			case terminal.OpText, terminal.OpBinary:
				if serr := grpcStream.Send(&agentv1.TerminalChunk{Data: payload}); serr != nil {
					return
				}
			}
		}
	}()

	// gRPC ContainerTerminal -> Browser WebSocket
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			ch, rerr := grpcStream.Recv()
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					_ = ws.WriteFrame(terminal.OpText, []byte("\r\n[session closed: "+rerr.Error()+"]\r\n"))
				}
				return
			}
			if len(ch.GetData()) > 0 {
				if werr := ws.WriteFrame(terminal.OpText, ch.GetData()); werr != nil {
					return
				}
			}
			if ch.GetEof() {
				_ = ws.WriteFrame(terminal.OpText, []byte("\r\n[shell exited]\r\n"))
				return
			}
		}
	}()

	wg.Wait()
}

// ───────────────────────────── Database Remote Hosts & Processlist UI

func (s *Server) databaseRemoteHostAdd(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	host := strings.TrimSpace(r.PostFormValue("host"))
	norm, err := s.db.AddDatabaseRemoteHost(r.Context(), v.scope(), id, host, v.Principal.ID)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderDatabases(w, r, http.StatusNotFound, page{Error: "Database user not found."}, nil)
		return
	}
	if err != nil {
		s.renderDatabases(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, nil)
		return
	}
	s.audit(r, "database.remote_host.added", "database_user", id, map[string]any{"host": norm})
	s.renderDatabases(w, r, http.StatusOK, page{Notice: "Allowed MySQL remote host " + norm + "."}, nil)
}

func (s *Server) databaseProcessesLoad(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		s.renderDatabases(w, r, http.StatusServiceUnavailable, page{Error: "Node manager is not available."}, nil)
		return
	}
	v := viewerFrom(r.Context())
	acctID := actingAccount(r, r.URL.Query().Get("account"))
	if acctID == "" {
		acctID = actingAccount(r, r.PostFormValue("account"))
	}
	if !reUUID.MatchString(acctID) {
		s.renderDatabases(w, r, http.StatusUnprocessableEntity, page{Error: "Choose an account to inspect MySQL processes."}, nil)
		return
	}
	acct, err := s.db.AccountByID(r.Context(), v.scope(), acctID)
	if err != nil {
		s.renderDatabases(w, r, http.StatusNotFound, page{Error: "Account not found."}, nil)
		return
	}
	var killID int64
	notice := "Loaded live MySQL processlist for " + acct.Username + "."
	if rawKill := strings.TrimSpace(r.PostFormValue("kill_id")); rawKill != "" {
		k, perr := strconv.ParseInt(rawKill, 10, 64)
		if perr != nil || k <= 0 {
			s.renderDatabases(w, r, http.StatusUnprocessableEntity, page{Error: "Invalid process ID."}, nil)
			return
		}
		killID = k
		notice = fmt.Sprintf("Terminated MySQL query thread %d for %s.", killID, acct.Username)
	}
	procs, err := s.opt.Ops.ListDatabaseProcesses(r.Context(), acct.NodeID, uint32(acct.UID), killID)
	if err != nil {
		s.renderDatabases(w, r, http.StatusUnprocessableEntity, page{Error: "Processlist error: " + err.Error()}, nil)
		return
	}
	if killID > 0 {
		s.audit(r, "database.process_killed", "account", acct.ID, map[string]any{"thread_id": killID})
	}
	s.renderDatabasesWithProcs(w, r, http.StatusOK, page{Notice: notice}, map[string]string{"proc_account": acct.ID}, procs, acct.ID)
}

// ───────────────────────────── Mail Autoresponder & Deliverability UI

func (s *Server) mailAutoresponderSave(w http.ResponseWriter, r *http.Request) {
	v, id, mid := viewerFrom(r.Context()), r.PathValue("id"), r.PathValue("mid")
	if !reUUID.MatchString(id) || !reUUID.MatchString(mid) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	d, boxes, _, err := s.db.MailDomainByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var addr string
	for _, b := range boxes {
		if b.ID == mid {
			addr = b.Address
			break
		}
	}
	if addr == "" {
		s.renderMailDomain(w, r, http.StatusNotFound, id, page{Error: "Mailbox not found."}, nil)
		return
	}
	days, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("days")))
	ar := mailcfg.Autoresponder{
		Enabled: r.PostFormValue("enabled") == "on",
		Address: addr,
		Subject: strings.TrimSpace(r.PostFormValue("subject")),
		Body:    strings.TrimSpace(r.PostFormValue("body")),
		Days:    days,
	}
	if err := s.db.SetMailAutoresponder(r.Context(), v.scope(), id, mid, ar, v.Principal.ID); err != nil {
		s.renderMailDomain(w, r, http.StatusUnprocessableEntity, id, page{Error: err.Error()}, nil)
		return
	}
	state := "disabled"
	if ar.Enabled {
		state = "enabled"
	}
	s.audit(r, "mail.autoresponder_saved", "mailbox", mid, map[string]any{"domain": d.Name, "enabled": ar.Enabled})
	s.renderMailDomain(w, r, http.StatusOK, id, page{Notice: "Autoresponder " + state + " for " + addr + "."}, nil)
}

func (s *Server) mailDeliverabilityCheck(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	d, _, _, err := s.db.MailDomainByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	rep := mailcfg.CheckDeliverability(r.Context(), nil, d.Name, d.Selector)
	s.renderMailDomainWithReport(w, r, http.StatusOK, id, page{Notice: "Live DNS deliverability check completed for " + d.Name + "."}, nil, &rep)
}

// ───────────────────────────── Admin Security Center: nftables & CrowdSec UI

type firewallPageData struct {
	Rules     []firewall.Rule
	Rendered  string
	Nodes     []paneldb.Node
	NodeID    string
	Decisions []*agentv1.CrowdSecDecisionSpec
	Form      map[string]string
}

func (s *Server) renderFirewall(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string) {
	rules, err := s.db.ListFirewallRules(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	rendered, _ := firewall.RenderNftables(rules)
	nodes, err := s.db.ListNodes(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	nodeID := strings.TrimSpace(r.URL.Query().Get("node"))
	if nodeID == "" && form != nil {
		nodeID = form["node"]
	}
	var readyNodes []paneldb.Node
	for _, n := range nodes {
		if n.Status == "ready" {
			readyNodes = append(readyNodes, n)
			if nodeID == "" {
				nodeID = n.ID
			}
		}
	}
	var decs []*agentv1.CrowdSecDecisionSpec
	if nodeID != "" && s.opt.Ops != nil {
		if resp, cerr := s.opt.Ops.ManageCrowdSec(r.Context(), nodeID, &agentv1.ManageCrowdSecRequest{Action: "list"}); cerr == nil {
			decs = resp.GetDecisions()
		}
	}
	if form == nil {
		form = map[string]string{"direction": "in", "action": "allow", "proto": "tcp", "duration": "4h"}
	}
	p.Title, p.Active, p.URL = "Firewall & CrowdSec", "firewall", "/firewall"
	p.Data = firewallPageData{Rules: rules, Rendered: rendered, Nodes: readyNodes, NodeID: nodeID, Decisions: decs, Form: form}
	s.render(w, r, status, "firewall", p)
}

func (s *Server) firewallPage(w http.ResponseWriter, r *http.Request) {
	s.renderFirewall(w, r, http.StatusOK, page{}, nil)
}

func (s *Server) firewallRuleCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	rule := firewall.Rule{
		Comment:   strings.TrimSpace(r.PostFormValue("comment")),
		Direction: strings.TrimSpace(r.PostFormValue("direction")),
		Action:    strings.TrimSpace(r.PostFormValue("action")),
		Proto:     strings.TrimSpace(r.PostFormValue("proto")),
		PortSpec:  strings.TrimSpace(r.PostFormValue("port_spec")),
		CIDR:      strings.TrimSpace(r.PostFormValue("cidr")),
		RateLimit: strings.TrimSpace(r.PostFormValue("rate_limit")),
		Enabled:   true,
	}
	if _, err := s.db.CreateFirewallRule(r.Context(), rule, v.Principal.ID); err != nil {
		s.renderFirewall(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, map[string]string{
			"comment": rule.Comment, "direction": rule.Direction, "action": rule.Action,
			"proto": rule.Proto, "port_spec": rule.PortSpec, "cidr": rule.CIDR, "rate_limit": rule.RateLimit,
		})
		return
	}
	notice := "Firewall rule saved."
	if s.opt.Ops != nil {
		if rules, err := s.db.ListFirewallRules(r.Context()); err == nil {
			if serr := s.opt.Ops.SyncFirewall(r.Context(), rules); serr != nil {
				notice = "Rule saved, but node sync reported: " + serr.Error()
			} else {
				notice = "Firewall rule saved and pushed to ready nodes."
			}
		}
	}
	s.audit(r, "firewall.rule_created", "", "", map[string]any{"comment": rule.Comment, "action": rule.Action})
	s.renderFirewall(w, r, http.StatusOK, page{Notice: notice}, nil)
}

func (s *Server) firewallRuleDelete(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err := s.db.DeleteFirewallRule(r.Context(), id, v.Principal.ID); err != nil {
		s.renderFirewall(w, r, http.StatusNotFound, page{Error: "Firewall rule not found."}, nil)
		return
	}
	if s.opt.Ops != nil {
		if rules, err := s.db.ListFirewallRules(r.Context()); err == nil {
			_ = s.opt.Ops.SyncFirewall(r.Context(), rules)
		}
	}
	s.audit(r, "firewall.rule_deleted", "firewall_rule", id, nil)
	s.renderFirewall(w, r, http.StatusOK, page{Notice: "Firewall rule removed."}, nil)
}

func (s *Server) firewallSync(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		s.renderFirewall(w, r, http.StatusServiceUnavailable, page{Error: "Node manager is not available."}, nil)
		return
	}
	rules, err := s.db.ListFirewallRules(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.opt.Ops.SyncFirewall(r.Context(), rules); err != nil {
		s.renderFirewall(w, r, http.StatusBadGateway, page{Error: "Sync failed: " + err.Error()}, nil)
		return
	}
	s.audit(r, "firewall.synced", "", "", map[string]any{"rules": len(rules)})
	s.renderFirewall(w, r, http.StatusOK, page{Notice: "Synced nftables ruleset to all ready nodes."}, nil)
}

func (s *Server) crowdsecAction(w http.ResponseWriter, r *http.Request) {
	if s.opt.Ops == nil {
		s.renderFirewall(w, r, http.StatusServiceUnavailable, page{Error: "Node manager is not available."}, nil)
		return
	}
	nodeID := strings.TrimSpace(r.PostFormValue("node"))
	action := strings.TrimSpace(r.PostFormValue("cs_action"))
	form := map[string]string{"node": nodeID}
	req := &agentv1.ManageCrowdSecRequest{Action: action}
	var notice string
	switch action {
	case "ban":
		ip := strings.TrimSpace(r.PostFormValue("ip"))
		if _, _, err := net.ParseCIDR(ip); err != nil && net.ParseIP(ip) == nil {
			s.renderFirewall(w, r, http.StatusUnprocessableEntity, page{Error: "Enter a valid IP address or CIDR."}, form)
			return
		}
		req.Ip = ip
		req.Duration = strings.TrimSpace(r.PostFormValue("duration"))
		req.Reason = strings.TrimSpace(r.PostFormValue("reason"))
		notice = "Added CrowdSec ban for " + ip + "."
	case "unban":
		did, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("decision_id")), 10, 64)
		if err != nil || did <= 0 {
			s.renderFirewall(w, r, http.StatusUnprocessableEntity, page{Error: "Invalid CrowdSec decision ID."}, form)
			return
		}
		req.DecisionId = did
		notice = fmt.Sprintf("Removed CrowdSec decision #%d.", did)
	default:
		s.renderFirewall(w, r, http.StatusBadRequest, page{Error: "Unsupported CrowdSec action."}, form)
		return
	}
	if _, err := s.opt.Ops.ManageCrowdSec(r.Context(), nodeID, req); err != nil {
		s.renderFirewall(w, r, http.StatusUnprocessableEntity, page{Error: "CrowdSec error: " + err.Error()}, form)
		return
	}
	s.audit(r, "firewall.crowdsec."+action, "node", nodeID, map[string]any{"ip": req.Ip, "decision_id": req.DecisionId})
	s.renderFirewall(w, r, http.StatusOK, page{Notice: notice}, form)
}

// ───────────────────────────── Admin Event Hooks & Alert Notifications UI

type integrationsData struct {
	Hooks        []hooks.Hook
	Channels     []notify.Channel
	Events       []string
	AlertTypes   []string
	ChannelKinds []string
	HookForm     map[string]string
	NotifyForm   map[string]string
}

func (s *Server) renderIntegrations(w http.ResponseWriter, r *http.Request, status int, p page, hookForm, notifyForm map[string]string) {
	hk, err := s.db.ListEventHooks(r.Context(), nil)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	chs, err := s.db.ListNotificationChannels(r.Context(), nil)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if hookForm == nil {
		hookForm = map[string]string{"phase": hooks.PhasePost, "target_type": hooks.TargetWebhook}
	}
	if notifyForm == nil {
		notifyForm = map[string]string{"kind": notify.KindWebhook, "smtp_port": "587"}
	}
	p.Title, p.Active, p.URL = "Hooks & Alert Notifications", "integrations", "/integrations"
	p.Data = integrationsData{
		Hooks: hk, Channels: chs, Events: hooks.CanonicalEvents, AlertTypes: notify.CanonicalAlertTypes,
		ChannelKinds: []string{notify.KindPushover, notify.KindWebhook, notify.KindSlack, notify.KindTelegram, notify.KindSMTP},
		HookForm:     hookForm, NotifyForm: notifyForm,
	}
	s.render(w, r, status, "integrations", p)
}

func (s *Server) integrationsPage(w http.ResponseWriter, r *http.Request) {
	s.renderIntegrations(w, r, http.StatusOK, page{}, nil, nil)
}

func (s *Server) hookCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	h := hooks.Hook{
		Name:       strings.TrimSpace(r.PostFormValue("name")),
		Event:      strings.TrimSpace(r.PostFormValue("event")),
		Phase:      strings.TrimSpace(r.PostFormValue("phase")),
		TargetType: strings.TrimSpace(r.PostFormValue("target_type")),
		Target:     strings.TrimSpace(r.PostFormValue("target")),
		Secret:     strings.TrimSpace(r.PostFormValue("secret")),
		Enabled:    true,
	}
	if _, err := s.db.CreateEventHook(r.Context(), h, s.seal, v.Principal.ID); err != nil {
		s.renderIntegrations(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, map[string]string{
			"name": h.Name, "event": h.Event, "phase": h.Phase, "target_type": h.TargetType, "target": h.Target,
		}, nil)
		return
	}
	s.audit(r, "hook.created", "", "", map[string]any{"name": h.Name, "event": h.Event})
	s.renderIntegrations(w, r, http.StatusOK, page{Notice: "Event hook " + h.Name + " saved."}, nil, nil)
}

func (s *Server) hookDelete(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err := s.db.DeleteEventHook(r.Context(), id, v.Principal.ID); err != nil {
		s.renderIntegrations(w, r, http.StatusNotFound, page{Error: "Hook not found."}, nil, nil)
		return
	}
	s.audit(r, "hook.deleted", "event_hook", id, nil)
	s.renderIntegrations(w, r, http.StatusOK, page{Notice: "Event hook removed."}, nil, nil)
}

func (s *Server) fireHookByID(ctx context.Context, id string) ([]hooks.DispatchResult, bool, error) {
	list, err := s.db.ListEventHooks(ctx, s.open)
	if err != nil {
		return nil, false, err
	}
	for _, h := range list {
		if h.ID == id {
			h.Enabled = true
			d := hooks.Dispatcher{HookRoot: "/etc/ultrapanel/hooks"}
			res, derr := d.Fire(ctx, []hooks.Hook{h}, h.Event, h.Phase, "test", id, map[string]string{"test": "true"})
			return res, true, derr
		}
	}
	return nil, false, nil
}

func (s *Server) hookTest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, found, err := s.fireHookByID(r.Context(), id)
	if !found {
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		s.renderIntegrations(w, r, http.StatusNotFound, page{Error: "Hook not found."}, nil, nil)
		return
	}
	if err != nil {
		s.renderIntegrations(w, r, http.StatusBadGateway, page{Error: "Test delivery failed: " + err.Error()}, nil, nil)
		return
	}
	_ = res
	s.renderIntegrations(w, r, http.StatusOK, page{Notice: "Test event delivered successfully."}, nil, nil)
}

func (s *Server) notificationCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	port, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("smtp_port")))
	ch := notify.Channel{
		Name:    strings.TrimSpace(r.PostFormValue("name")),
		Kind:    strings.TrimSpace(r.PostFormValue("kind")),
		Events:  r.PostForm["events"],
		Enabled: true,
		Config: notify.ChannelConfig{
			URL:           strings.TrimSpace(r.PostFormValue("url")),
			Secret:        strings.TrimSpace(r.PostFormValue("secret")),
			BotToken:      strings.TrimSpace(r.PostFormValue("bot_token")),
			ChatID:        strings.TrimSpace(r.PostFormValue("chat_id")),
			PushoverUser:  strings.TrimSpace(r.PostFormValue("pushover_user")),
			PushoverToken: strings.TrimSpace(r.PostFormValue("pushover_token")),
			SMTPHost:      strings.TrimSpace(r.PostFormValue("smtp_host")),
			SMTPPort:      port,
			SMTPUser:      strings.TrimSpace(r.PostFormValue("smtp_user")),
			SMTPPassword:  r.PostFormValue("smtp_password"),
			SMTPFrom:      strings.TrimSpace(r.PostFormValue("smtp_from")),
			SMTPTo:        strings.TrimSpace(r.PostFormValue("smtp_to")),
			SMTPUseTLS:    r.PostFormValue("smtp_tls") == "on",
		},
	}
	if _, err := s.db.CreateNotificationChannel(r.Context(), ch, s.seal, v.Principal.ID); err != nil {
		s.renderIntegrations(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, nil, map[string]string{
			"name": ch.Name, "kind": ch.Kind, "url": ch.Config.URL, "chat_id": ch.Config.ChatID,
			"pushover_user": ch.Config.PushoverUser,
			"smtp_host":     ch.Config.SMTPHost, "smtp_port": strconv.Itoa(port), "smtp_from": ch.Config.SMTPFrom, "smtp_to": ch.Config.SMTPTo,
		})
		return
	}
	s.audit(r, "notify.channel_created", "", "", map[string]any{"name": ch.Name, "kind": ch.Kind})
	s.renderIntegrations(w, r, http.StatusOK, page{Notice: "Notification channel " + ch.Name + " saved."}, nil, nil)
}

func (s *Server) notificationDelete(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err := s.db.DeleteNotificationChannel(r.Context(), id, v.Principal.ID); err != nil {
		s.renderIntegrations(w, r, http.StatusNotFound, page{Error: "Notification channel not found."}, nil, nil)
		return
	}
	s.audit(r, "notify.channel_deleted", "notification_channel", id, nil)
	s.renderIntegrations(w, r, http.StatusOK, page{Notice: "Notification channel removed."}, nil, nil)
}

func (s *Server) sendNotifyTestByID(ctx context.Context, id string) (found bool, err error) {
	list, err := s.db.ListNotificationChannels(ctx, s.open)
	if err != nil {
		return false, err
	}
	for _, ch := range list {
		if ch.ID == id {
			ch.Enabled = true
			errs := notify.Dispatcher{}.Send(ctx, []notify.Channel{ch}, notify.Alert{
				Type: "test", Severity: "info", Title: "UltraPanel test alert", Message: "Notification delivery verified.",
			})
			if len(errs) > 0 {
				return true, errs[0]
			}
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) notificationTest(w http.ResponseWriter, r *http.Request) {
	found, err := s.sendNotifyTestByID(r.Context(), r.PathValue("id"))
	if !found {
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		s.renderIntegrations(w, r, http.StatusNotFound, page{Error: "Notification channel not found."}, nil, nil)
		return
	}
	if err != nil {
		s.renderIntegrations(w, r, http.StatusBadGateway, page{Error: "Alert delivery failed: " + err.Error()}, nil, nil)
		return
	}
	s.renderIntegrations(w, r, http.StatusOK, page{Notice: "Test notification delivered."}, nil, nil)
}

// ───────────────────────────── Admin White-Label Branding, Login Captcha & System Services UI

type serviceStateView struct {
	Unit  string `json:"unit"`
	State string `json:"state"`
}

func collectSystemServices(ctx context.Context) []serviceStateView {
	units := []string{
		"ultrapanel-api", "ultrapanel-agent",
		"caddy", "vinyl", "nginx", "httpd",
		"postgresql-19", "mysqld", "valkey",
		"postfix", "dovecot", "rspamd", "clamd@scan",
		"pdns", "crowdsec", "sshd",
	}
	out := make([]serviceStateView, 0, len(units))
	for _, u := range units {
		st := "unknown"
		if runtime.GOOS == "linux" {
			cctx, cancel := context.WithTimeout(ctx, time.Second)
			raw, err := exec.CommandContext(cctx, "systemctl", "is-active", u).Output()
			cancel()
			if err == nil || len(raw) > 0 {
				st = strings.TrimSpace(string(raw))
			} else {
				st = "inactive"
			}
		}
		out = append(out, serviceStateView{Unit: u, State: st})
	}
	return out
}

type brandingPageData struct {
	Brand    paneldb.BrandingSettings
	Captcha  paneldb.CaptchaSettings
	Services []serviceStateView
}

func (s *Server) renderBranding(w http.ResponseWriter, r *http.Request, status int, p page) {
	b, err := s.db.Branding(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	c, err := s.db.Captcha(r.Context(), nil)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p.Title, p.Active, p.URL = "Branding, Captcha & System", "branding", "/branding"
	p.Data = brandingPageData{
		Brand:    b,
		Captcha:  c,
		Services: collectSystemServices(r.Context()),
	}
	s.render(w, r, status, "branding", p)
}

func (s *Server) brandingPage(w http.ResponseWriter, r *http.Request) {
	s.renderBranding(w, r, http.StatusOK, page{})
}

func (s *Server) brandingSave(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if !v.RecentSignIn() {
		s.renderBranding(w, r, http.StatusForbidden, page{Error: needRecent})
		return
	}
	b := paneldb.BrandingSettings{
		BrandName:     strings.TrimSpace(r.PostFormValue("brand_name")),
		LightLogoURL:  strings.TrimSpace(r.PostFormValue("light_logo_url")),
		DarkLogoURL:   strings.TrimSpace(r.PostFormValue("dark_logo_url")),
		FaviconURL:    strings.TrimSpace(r.PostFormValue("favicon_url")),
		LogoutURL:     strings.TrimSpace(r.PostFormValue("logout_url")),
		DefaultLocale: strings.TrimSpace(r.PostFormValue("default_locale")),
	}
	if err := s.db.SaveBranding(r.Context(), b, v.Principal.ID); err != nil {
		s.renderBranding(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()})
		return
	}
	s.audit(r, "system.branding_saved", "", "", map[string]any{"brand_name": b.BrandName})
	s.renderBranding(w, r, http.StatusOK, page{Notice: "White-label branding updated."})
}

func (s *Server) captchaSave(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if !v.RecentSignIn() {
		s.renderBranding(w, r, http.StatusForbidden, page{Error: needRecent})
		return
	}
	c := paneldb.CaptchaSettings{
		Provider: strings.TrimSpace(r.PostFormValue("provider")),
		SiteKey:  strings.TrimSpace(r.PostFormValue("site_key")),
		Secret:   strings.TrimSpace(r.PostFormValue("secret")),
	}
	if err := s.db.SaveCaptcha(r.Context(), c, s.seal, v.Principal.ID); err != nil {
		s.renderBranding(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()})
		return
	}
	s.audit(r, "security.captcha_saved", "", "", map[string]any{"provider": c.Provider})
	s.renderBranding(w, r, http.StatusOK, page{Notice: "Login captcha settings updated."})
}
