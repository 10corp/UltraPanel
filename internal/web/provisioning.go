package web

// The billing provisioning API (/api/v1/provisioning). A billing system signs every request
// with its integration key (package billingsig) and acts only on accounts it created, which
// it names by its own service id. Every call is idempotent, so the billing system can retry
// after a timeout: creating again returns the same account, suspending a suspended account
// or terminating a terminated one succeeds.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/10corp/ultrapanel/internal/auth"
	"github.com/10corp/ultrapanel/internal/billingsig"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

const (
	billingPerMinute = 600
	billingMaxBody   = 64 << 10
	loginLinkTTL     = 15 * time.Minute
)

var reExternalID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// billing authenticates a signed request from a billing integration.
func (s *Server) billing(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		w.Header().Set("Cache-Control", "no-store")
		fail := func(msg string) {
			ok, err := s.db.RateLimitHit(ctx, "billing-fail:ip:"+clientIP(r).String(), apiFailures, apiFailWindow)
			if err != nil {
				s.apiServerError(w, r, err)
				return
			}
			if !ok {
				w.Header().Set("Retry-After", strconv.Itoa(int(apiFailWindow.Seconds())))
				jsonError(w, http.StatusTooManyRequests, "Too many failed attempts. Try again later.")
				return
			}
			jsonError(w, http.StatusUnauthorized, msg)
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, billingMaxBody))
		if err != nil {
			jsonError(w, http.StatusRequestEntityTooLarge, "The request body is too large.")
			return
		}
		bi, sealed, err := s.db.BillingIntegrationKey(ctx, r.Header.Get(billingsig.HeaderIntegration))
		if errors.Is(err, paneldb.ErrNotFound) {
			fail("Unknown billing integration.")
			return
		}
		if err != nil {
			s.apiServerError(w, r, err)
			return
		}
		key, err := s.opt.Secrets.Open(sealed, paneldb.BillingKeyAAD(bi.ID))
		if err != nil {
			s.apiServerError(w, r, err)
			return
		}
		nonce, err := billingsig.Verify(key, r.Header.Get(billingsig.HeaderSignature), time.Now(), r.Method, r.URL.RequestURI(), body)
		switch {
		case errors.Is(err, billingsig.ErrStale):
			fail("The request time is more than 5 minutes from the panel's clock. Check the billing server's clock.")
			return
		case err != nil:
			fail("Bad signature. Check the integration id and key.")
			return
		}
		// Checked after the signature, so these answers don't reveal anything to strangers.
		if !bi.Enabled {
			jsonError(w, http.StatusForbidden, "This billing integration is turned off.")
			return
		}
		if bi.ResellerID != "" {
			if bi.ResellerStatus != "active" {
				jsonError(w, http.StatusForbidden, "This reseller account is disabled.")
				return
			}
			if !bi.ResellerAllowBillingAPI {
				jsonError(w, http.StatusForbidden, "Billing API access is disabled on this reseller's package.")
				return
			}
		}
		if !bi.AllowsIP(clientIP(r)) {
			jsonError(w, http.StatusForbidden, "Requests from this address aren't allowed for this integration.")
			return
		}
		if fresh, err := s.db.UseNonce(ctx, []byte(bi.ID+"/"+nonce), 2*billingsig.MaxSkew); err != nil {
			s.apiServerError(w, r, err)
			return
		} else if !fresh {
			jsonError(w, http.StatusConflict, "This exact request was already received. Sign each request anew.")
			return
		}
		if ok, err := s.db.RateLimitHit(ctx, "billing:"+bi.ID, billingPerMinute, time.Minute); err != nil {
			s.apiServerError(w, r, err)
			return
		} else if !ok {
			w.Header().Set("Retry-After", "60")
			jsonError(w, http.StatusTooManyRequests, "Too many requests from this integration. Slow down.")
			return
		}
		if err := s.db.TouchBillingIntegration(ctx, bi.ID); err != nil {
			s.opt.Logger.Warn("billing last-used update failed", "err", err)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		v := &viewer{via: "billing", billing: &bi}
		h(w, r.WithContext(context.WithValue(ctx, ctxKey{}, v)))
	})
}

// provAccount is an account as the billing API shows it.
type provAccount struct {
	ID                  string `json:"id"`
	ExternalID          string `json:"external_id"`
	Username            string `json:"username"`
	Email               string `json:"email,omitempty"`
	Status              string `json:"status"`
	SuspendedReason     string `json:"suspended_reason,omitempty"`
	Plan                string `json:"plan,omitempty"`
	Node                string `json:"node,omitempty"`
	UnixUser            string `json:"unix_user,omitempty"`
	DiskMB              int64  `json:"disk_quota_mb"`
	MaxBandwidthMB      int64  `json:"max_bandwidth_mb"`
	DiskUsedBytes       int64  `json:"disk_used_bytes,omitempty"`
	BandwidthMonthBytes int64  `json:"bandwidth_month_bytes,omitempty"`
}

func toProvAccount(a *paneldb.CustomerAccount, ext string) provAccount {
	p := provAccount{ID: a.ID, ExternalID: ext, Username: a.Username, Email: a.Email, Status: a.Status,
		SuspendedReason: a.SuspendedReason, Plan: a.Plan, Node: a.Node,
		DiskMB: a.DiskMB, MaxBandwidthMB: a.MaxBandwidthMB}
	if a.UID > 0 {
		p.UnixUser = "t" + strconv.Itoa(a.UID)
	}
	return p
}

type provReseller struct {
	ID          string `json:"id"`
	ExternalID  string `json:"external_id"`
	Username    string `json:"username"`
	Email       string `json:"email,omitempty"`
	Status      string `json:"status"`
	Package     string `json:"package,omitempty"`
	Accounts    int    `json:"accounts"`
	MaxAccounts int    `json:"max_accounts"`
	DiskMB      int64  `json:"disk_mb"`
	MaxDiskMB   int64  `json:"max_disk_mb"`
}

func toProvReseller(r *paneldb.Reseller, ext string) provReseller {
	st := r.Status
	if st == "disabled" {
		st = "suspended"
	}
	return provReseller{
		ID: r.ID, ExternalID: ext, Username: r.Username, Email: r.Email, Status: st,
		Package: r.Package, Accounts: r.Accounts, MaxAccounts: r.MaxAccounts,
		DiskMB: r.DiskMB, MaxDiskMB: r.MaxDiskMB,
	}
}

// biScope restricts every billing operation to the integration's bound reseller sandbox,
// or AllAccounts when it is a global Admin integration.
func biScope(bi *paneldb.BillingIntegration) paneldb.Scope {
	if bi != nil && bi.ResellerID != "" {
		return paneldb.OnlyReseller(bi.ResellerID)
	}
	return paneldb.AllAccounts
}

// serviceTarget loads the provisioned account or reseller behind {external_id}.
func (s *Server) serviceTarget(w http.ResponseWriter, r *http.Request, okTerminated bool) (paneldb.BillingTarget, string, bool) {
	ext := r.PathValue("external_id")
	if !reExternalID.MatchString(ext) {
		jsonError(w, http.StatusNotFound, "No such service.")
		return paneldb.BillingTarget{}, "", false
	}
	bi := viewerFrom(r.Context()).billing
	t, err := s.db.BillingLookupScoped(r.Context(), bi.ID, ext, biScope(bi))
	switch {
	case errors.Is(err, paneldb.ErrTerminated) && okTerminated:
		return t, ext, true
	case errors.Is(err, paneldb.ErrTerminated):
		jsonError(w, http.StatusGone, "This service's account was terminated.")
		return paneldb.BillingTarget{}, "", false
	case errors.Is(err, paneldb.ErrNotFound):
		jsonError(w, http.StatusNotFound, "No such service. This integration didn't create it.")
		return paneldb.BillingTarget{}, "", false
	case err != nil:
		s.apiServerError(w, r, err)
		return paneldb.BillingTarget{}, "", false
	}
	return t, ext, true
}

// checkPassword validates a password a billing system chose for its customer.
func checkPassword(p string) string {
	switch n := utf8.RuneCountInString(p); {
	case !utf8.ValidString(p) || strings.ContainsAny(p, "\x00\r\n"):
		return "The password has characters that aren't allowed."
	case n < 8:
		return "The password needs at least 8 characters."
	case len(p) > 256:
		return "The password is too long."
	}
	return ""
}

func (s *Server) provPing(w http.ResponseWriter, r *http.Request) {
	bi := viewerFrom(r.Context()).billing
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "integration": bi.Name, "kind": bi.Kind})
}

func (s *Server) provCreate(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Type       string `json:"type"` // "account" (default) or "reseller"
		ExternalID string `json:"external_id"`
		Username   string `json:"username"`
		Email      string `json:"email"`
		Password   string `json:"password"`
		Plan       string `json:"plan"`
		Node       string `json:"node"`
		Domain     string `json:"domain"`
	}
	if !readJSON(w, r, &q) {
		return
	}
	bi := viewerFrom(r.Context()).billing
	q.Type = strings.ToLower(strings.TrimSpace(q.Type))
	if q.Type == "" {
		q.Type = "account"
	}
	q.Username, q.Email = strings.ToLower(strings.TrimSpace(q.Username)), strings.TrimSpace(q.Email)
	q.Plan, q.Node = strings.TrimSpace(q.Plan), strings.TrimSpace(q.Node)
	bad := func(msg string) { jsonError(w, http.StatusUnprocessableEntity, msg) }
	switch {
	case q.Type != "account" && q.Type != "reseller":
		bad(`type must be "account" or "reseller".`)
		return
	case !reExternalID.MatchString(q.ExternalID):
		bad("external_id: 1–64 letters, digits, dots, dashes or underscores.")
		return
	case !reUsername.MatchString(q.Username):
		bad("Username: 3–31 characters, lowercase letters and digits, starting with a letter.")
		return
	case !reEmail.MatchString(q.Email):
		bad("Enter a valid email address.")
		return
	case q.Plan == "" || len(q.Plan) > 64:
		bad("Name the plan or reseller package (its name in UltraPanel, or its id).")
		return
	case len(q.Node) > 255:
		bad("node is too long.")
		return
	}
	generated := ""
	if q.Password == "" {
		generated = auth.GeneratePassword()
		q.Password = generated
	} else if msg := checkPassword(q.Password); msg != "" {
		bad(msg)
		return
	}
	hash, err := auth.HashPassword(q.Password)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}

	if q.Type == "reseller" {
		if !bi.AllowResellers || bi.ResellerID != "" {
			jsonError(w, http.StatusForbidden, "This billing integration is restricted to client hosting accounts only.")
			return
		}
		id, created, err := s.db.ProvisionReseller(r.Context(), paneldb.ProvisionInput{
			IntegrationID: bi.ID, ExternalID: q.ExternalID, Username: q.Username,
			Email: q.Email, PasswordHash: hash, Plan: q.Plan,
		})
		switch {
		case errors.Is(err, paneldb.ErrTerminated):
			jsonError(w, http.StatusGone, "This service's reseller account was terminated; its username stays reserved. Use a new service.")
			return
		case errors.Is(err, paneldb.ErrNoSuchPlan):
			bad("No reseller package named " + strconvQuote(q.Plan) + " in UltraPanel.")
			return
		case errors.Is(err, paneldb.ErrConflict):
			jsonError(w, http.StatusConflict, "The username "+q.Username+" is already taken.")
			return
		case err != nil:
			s.apiServerError(w, r, err)
			return
		}
		rs, err := s.db.ResellerByID(r.Context(), id)
		if err != nil {
			s.apiServerError(w, r, err)
			return
		}
		if !created && rs.Username != q.Username {
			jsonError(w, http.StatusConflict, "This service already has the reseller "+rs.Username+".")
			return
		}
		out := map[string]any{"type": "reseller", "reseller": toProvReseller(&rs, q.ExternalID), "created": created}
		if !created {
			writeJSON(w, http.StatusOK, out)
			return
		}
		s.audit(r, "reseller.created", "reseller", id, map[string]any{"username": rs.Username, "package": rs.Package, "external_id": q.ExternalID})
		if generated != "" {
			out["password"] = generated
		}
		writeJSON(w, http.StatusCreated, out)
		return
	}

	id, created, err := s.db.ProvisionAccount(r.Context(), paneldb.ProvisionInput{
		IntegrationID: bi.ID, ExternalID: q.ExternalID,
		ResellerID: bi.ResellerID, AllowedPlanIDs: bi.AllowedPlanIDs, MaxAccounts: bi.MaxAccounts,
		Username: q.Username, Email: q.Email, PasswordHash: hash, Plan: q.Plan, Node: q.Node, WebServer: s.opt.DefaultWebServer,
	})
	switch {
	case errors.Is(err, paneldb.ErrTerminated):
		jsonError(w, http.StatusGone, "This service's account was terminated; its username stays reserved. Use a new service.")
		return
	case errors.Is(err, paneldb.ErrBillingAccountCap):
		jsonError(w, http.StatusConflict, "This billing integration reached its maximum account cap.")
		return
	case errors.Is(err, paneldb.ErrNoSuchPlan):
		bad("No plan named " + strconvQuote(q.Plan) + " in UltraPanel.")
		return
	case errors.Is(err, paneldb.ErrPlanNotAllowed):
		bad("The requested plan is not enabled for this billing integration or reseller package.")
		return
	case errors.Is(err, paneldb.ErrResellerAccounts), errors.Is(err, paneldb.ErrResellerDisk), errors.Is(err, paneldb.ErrResellerBandwidth), errors.Is(err, paneldb.ErrResellerOff):
		code, msg, _ := resellerLimit(err)
		jsonError(w, code, msg)
		return
	case errors.Is(err, paneldb.ErrNoNode):
		if q.Node != "" {
			bad("No ready web server named " + strconvQuote(q.Node) + ".")
		} else {
			jsonError(w, http.StatusServiceUnavailable, "No web server is ready for new accounts.")
		}
		return
	case errors.Is(err, paneldb.ErrConflict):
		jsonError(w, http.StatusConflict, "The username "+q.Username+" is already taken.")
		return
	case err != nil:
		s.apiServerError(w, r, err)
		return
	}
	a, err := s.db.AccountByID(r.Context(), biScope(bi), id)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := map[string]any{"account": toProvAccount(&a, q.ExternalID), "created": created}
	if !created && a.Username != q.Username {
		jsonError(w, http.StatusConflict, "This service already has the account "+a.Username+".")
		return
	}
	if !created {
		// A retry: report the account as it is and change nothing.
		writeJSON(w, http.StatusOK, out)
		return
	}
	s.audit(r, "account.created", "account", id, map[string]any{"username": a.Username, "unix_uid": a.UID,
		"external_id": q.ExternalID})
	if generated != "" {
		out["password"] = generated
	}
	out["site"] = s.provSite(r, &a, q.ExternalID, q.Domain)
	writeJSON(w, http.StatusCreated, out)
}

func strconvQuote(s string) string { return strconv.Quote(s) }

// provSite adds the order's domain as the account's first site. The account exists either
// way; a domain that can't be added is reported, not an error, so billing doesn't retry.
func (s *Server) provSite(r *http.Request, a *paneldb.CustomerAccount, ext, domain string) map[string]string {
	if strings.TrimSpace(domain) == "" {
		return map[string]string{"status": "none"}
	}
	if !a.Has("domains") {
		return map[string]string{"status": "skipped", "reason": "The plan doesn't include sites."}
	}
	php := ""
	if a.Has("php") && len(a.PHPVersions) > 0 {
		php = a.PHPVersions[len(a.PHPVersions)-1]
	}
	q := siteRequest{Account: a.ID, Domain: domain, PHP: php, WWW: true}
	in, msg := q.check()
	if msg != "" {
		return map[string]string{"status": "skipped", "reason": msg}
	}
	sc := biScope(viewerFrom(r.Context()).billing)
	id, err := s.db.CreateSite(r.Context(), sc, in)
	if _, msg, ok := siteError(err, php); ok {
		return map[string]string{"status": "skipped", "reason": msg}
	} else if err != nil {
		s.opt.Logger.Error("billing site", "err", err)
		return map[string]string{"status": "skipped", "reason": "Internal error."}
	}
	s.audit(r, "site.created", "domain", id, map[string]any{"domain": in.Name, "aliases": in.Aliases, "php": php, "external_id": ext})
	return map[string]string{"status": "created", "id": id, "domain": in.Name}
}

func (s *Server) provGet(w http.ResponseWriter, r *http.Request) {
	t, ext, ok := s.serviceTarget(w, r, true)
	if !ok {
		return
	}
	if t.Reseller != nil {
		st := t.Reseller.Status
		if t.Terminated {
			st = "terminated"
		}
		out := toProvReseller(t.Reseller, ext)
		out.Status = st
		writeJSON(w, http.StatusOK, map[string]any{"type": "reseller", "reseller": out})
		return
	}
	acctOut := toProvAccount(t.Account, ext)
	if !t.Terminated {
		if u, err := s.db.AccountUsage(r.Context(), biScope(viewerFrom(r.Context()).billing), t.Account.ID); err == nil && u != nil {
			acctOut.DiskUsedBytes = u.DiskBytes
			acctOut.BandwidthMonthBytes = u.BandwidthMonthBytes
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"account": acctOut})
}

func (s *Server) provSuspend(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Reason string `json:"reason"`
	}
	if !readBody(w, r, &q) {
		return
	}
	t, ext, ok := s.serviceTarget(w, r, false)
	if !ok {
		return
	}
	bi := viewerFrom(r.Context()).billing
	if t.Reseller != nil {
		err := s.db.SetResellerEnabled(r.Context(), t.Reseller.ID, false)
		if err == nil && t.Reseller.Status == "active" {
			s.audit(r, "reseller.disabled", "reseller", t.Reseller.ID, map[string]string{"external_id": ext})
		}
		s.provResellerAfter(w, r, err, t.Reseller.ID, ext)
		return
	}
	a := t.Account
	reason := cleanReason(q.Reason)
	if reason == "" {
		reason = "Suspended by billing."
	}
	err := s.db.SuspendAccount(r.Context(), biScope(bi), a.ID, reason)
	if errors.Is(err, paneldb.ErrState) && a.Status == "suspended" {
		err = nil // already suspended: done
	} else if err == nil {
		s.audit(r, "account.suspended", "account", a.ID, map[string]string{"reason": reason, "external_id": ext})
	}
	s.provAfter(w, r, err, a.ID, ext)
}

func (s *Server) provUnsuspend(w http.ResponseWriter, r *http.Request) {
	t, ext, ok := s.serviceTarget(w, r, false)
	if !ok {
		return
	}
	bi := viewerFrom(r.Context()).billing
	if t.Reseller != nil {
		err := s.db.SetResellerEnabled(r.Context(), t.Reseller.ID, true)
		if err == nil && t.Reseller.Status != "active" {
			s.audit(r, "reseller.enabled", "reseller", t.Reseller.ID, map[string]string{"external_id": ext})
		}
		s.provResellerAfter(w, r, err, t.Reseller.ID, ext)
		return
	}
	a := t.Account
	err := s.db.UnsuspendAccount(r.Context(), biScope(bi), a.ID)
	if errors.Is(err, paneldb.ErrState) && (a.Status == "active" || a.Status == "provisioning") {
		err = nil // not suspended: done
	} else if err == nil {
		s.audit(r, "account.unsuspended", "account", a.ID, map[string]string{"external_id": ext})
	}
	s.provAfter(w, r, err, a.ID, ext)
}

func (s *Server) provPlan(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Plan string `json:"plan"`
	}
	if !readJSON(w, r, &q) {
		return
	}
	t, ext, ok := s.serviceTarget(w, r, false)
	if !ok {
		return
	}
	bi := viewerFrom(r.Context()).billing
	if t.Reseller != nil {
		pkgID, err := s.db.ResellerPackageByName(r.Context(), strings.TrimSpace(q.Plan))
		if errors.Is(err, paneldb.ErrNotFound) {
			jsonError(w, http.StatusUnprocessableEntity, "No reseller package named "+strconvQuote(q.Plan)+" in UltraPanel.")
			return
		} else if err != nil {
			s.apiServerError(w, r, err)
			return
		}
		err = s.db.SetResellerPackage(r.Context(), t.Reseller.ID, pkgID)
		if err == nil && t.Reseller.PackageID != pkgID {
			s.audit(r, "reseller.package_changed", "reseller", t.Reseller.ID, map[string]string{"to": q.Plan, "external_id": ext})
		}
		s.provResellerAfter(w, r, err, t.Reseller.ID, ext)
		return
	}
	a := t.Account
	plan, err := s.db.PlanByNameForReseller(r.Context(), strings.TrimSpace(q.Plan), bi.ResellerID)
	if errors.Is(err, paneldb.ErrNotFound) {
		jsonError(w, http.StatusUnprocessableEntity, "No plan named "+strconvQuote(q.Plan)+" in UltraPanel.")
		return
	} else if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	if !bi.AllowsPlan(plan) {
		jsonError(w, http.StatusUnprocessableEntity, "That plan is not whitelisted for this billing integration.")
		return
	}
	from, to, err := s.db.ChangeAccountPlan(r.Context(), biScope(bi), a.ID, plan)
	if err == nil && from != to {
		s.audit(r, "account.plan_changed", "account", a.ID, map[string]string{"from": from, "to": to, "external_id": ext})
	}
	s.provAfter(w, r, err, a.ID, ext)
}

func (s *Server) provPassword(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &q) {
		return
	}
	if msg := checkPassword(q.Password); msg != "" {
		jsonError(w, http.StatusUnprocessableEntity, msg)
		return
	}
	t, ext, ok := s.serviceTarget(w, r, false)
	if !ok {
		return
	}
	bi := viewerFrom(r.Context()).billing
	hash, err := auth.HashPassword(q.Password)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	if t.Reseller != nil {
		if err = s.db.ResetResellerPassword(r.Context(), t.Reseller.ID, hash); err == nil {
			s.audit(r, "reseller.password_reset", "reseller", t.Reseller.ID, map[string]string{"username": t.Reseller.Username, "external_id": ext})
		}
		s.provResellerAfter(w, r, err, t.Reseller.ID, ext)
		return
	}
	a := t.Account
	if _, err = s.db.ResetAccountPassword(r.Context(), biScope(bi), a.ID, hash); err == nil {
		s.audit(r, "account.password_reset", "account", a.ID, map[string]string{"username": a.Username, "external_id": ext})
	}
	s.provAfter(w, r, err, a.ID, ext)
}

// provUpdateAccount lets WHMCS/Blesta modify email and username on a provisioned account inside biScope.
func (s *Server) provUpdateAccount(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Username string `json:"username"`
		Email    string `json:"email"`
	}
	if !readJSON(w, r, &q) {
		return
	}
	t, ext, ok := s.serviceTarget(w, r, false)
	if !ok {
		return
	}
	if t.Reseller != nil || t.Account == nil {
		jsonError(w, http.StatusUnprocessableEntity, "Only hosting accounts support identity modification.")
		return
	}
	username := strings.ToLower(strings.TrimSpace(q.Username))
	if username == "" {
		username = t.Account.Username
	}
	email := strings.TrimSpace(q.Email)
	if email == "" {
		email = t.Account.Email
	}
	if !reUsername.MatchString(username) {
		jsonError(w, http.StatusUnprocessableEntity, "Username: 3–31 characters, lowercase letters and digits, starting with a letter.")
		return
	}
	if !reEmail.MatchString(email) {
		jsonError(w, http.StatusUnprocessableEntity, "Enter a valid email address.")
		return
	}
	bi := viewerFrom(r.Context()).billing
	oldUser, err := s.db.UpdateAccountIdentity(r.Context(), biScope(bi), t.Account.ID, username, email)
	if err != nil {
		s.apiStoreError(w, r, err, "No such service.")
		return
	}
	s.audit(r, "account.identity_updated", "account", t.Account.ID, map[string]string{
		"old_username": oldUser, "username": username, "email": email, "external_id": ext,
	})
	s.provAfter(w, r, nil, t.Account.ID, ext)
}

func (s *Server) provTerminate(w http.ResponseWriter, r *http.Request) {
	bi := viewerFrom(r.Context()).billing
	if !bi.AllowTerminate {
		jsonError(w, http.StatusForbidden, "Automated termination is disabled for this billing integration; use suspend instead.")
		return
	}
	t, ext, ok := s.serviceTarget(w, r, true)
	if !ok {
		return
	}
	if t.Reseller != nil {
		if t.Terminated {
			writeJSON(w, http.StatusOK, map[string]any{"type": "reseller",
				"reseller": provReseller{ID: t.Reseller.ID, ExternalID: ext, Username: t.Reseller.Username, Status: "terminated"}})
			return
		}
		username, err := s.db.TerminateBillingReseller(r.Context(), bi.ID, ext)
		if err != nil {
			s.apiStoreError(w, r, err, "No such service.")
			return
		}
		s.audit(r, "reseller.terminated", "reseller", t.Reseller.ID, map[string]string{"username": username, "external_id": ext})
		writeJSON(w, http.StatusOK, map[string]any{"type": "reseller",
			"reseller": provReseller{ID: t.Reseller.ID, ExternalID: ext, Username: username, Status: "terminated"}})
		return
	}
	a := t.Account
	if a.Status == "terminated" {
		writeJSON(w, http.StatusOK, map[string]any{"account": toProvAccount(a, ext)})
		return
	}
	username, err := s.db.TerminateAccount(r.Context(), biScope(bi), a.ID)
	if err != nil {
		s.apiStoreError(w, r, err, "No such service.")
		return
	}
	s.audit(r, "account.terminated", "account", a.ID, map[string]string{"username": username, "external_id": ext})
	writeJSON(w, http.StatusOK, map[string]any{"account": provAccount{ID: a.ID, ExternalID: ext, Username: username, Status: "terminated"}})
}

// provLoginLink makes a single-use link that signs the customer or reseller in to their panel.
func (s *Server) provLoginLink(w http.ResponseWriter, r *http.Request) {
	t, ext, ok := s.serviceTarget(w, r, false)
	if !ok {
		return
	}
	if t.Reseller != nil {
		token, err := s.db.CreateTempLink(r.Context(), "sso", t.Reseller.ID, map[string]string{"reseller": t.Reseller.ID}, loginLinkTTL)
		if err != nil {
			s.apiServerError(w, r, err)
			return
		}
		s.audit(r, "reseller.login_link", "reseller", t.Reseller.ID, map[string]string{"external_id": ext})
		writeJSON(w, http.StatusOK, map[string]any{"url": s.uiBase() + "/login/link/" + token,
			"expires_at": time.Now().Add(loginLinkTTL).UTC().Truncate(time.Second)})
		return
	}
	a := t.Account
	token, err := s.db.CreateTempLink(r.Context(), "sso", a.PrincipalID, map[string]string{"account": a.ID}, loginLinkTTL)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	s.audit(r, "account.login_link", "account", a.ID, map[string]string{"external_id": ext})
	writeJSON(w, http.StatusOK, map[string]any{"url": s.uiBase() + "/login/link/" + token,
		"expires_at": time.Now().Add(loginLinkTTL).UTC().Truncate(time.Second)})
}

func (s *Server) provResellerAfter(w http.ResponseWriter, r *http.Request, err error, id, ext string) {
	if err != nil {
		s.apiStoreError(w, r, err, "No such service.")
		return
	}
	rs, err := s.db.ResellerByID(r.Context(), id)
	if err != nil {
		s.apiStoreError(w, r, err, "No such service.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"type": "reseller", "reseller": toProvReseller(&rs, ext)})
}

// provAfter answers a lifecycle call with the account's new state.
func (s *Server) provAfter(w http.ResponseWriter, r *http.Request, err error, id, ext string) {
	if err != nil {
		s.apiStoreError(w, r, err, "No such service.")
		return
	}
	a, err := s.db.AccountByID(r.Context(), biScope(viewerFrom(r.Context()).billing), id)
	if err != nil {
		s.apiStoreError(w, r, err, "No such service.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"account": toProvAccount(&a, ext)})
}

// uiBase is the address people open the panel at.
func (s *Server) uiBase() string {
	base := s.opt.UIURL
	if base == "" {
		base = s.opt.PublicURL
	}
	return strings.TrimSuffix(base, "/")
}
