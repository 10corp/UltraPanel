package web

// The Billing page: billing integrations (WHMCS & Blesta) for Admins (/billing) and Resellers (/r/billing).
// Binding an integration to a Reseller sandbox confines Blesta/WHMCS inside that reseller's
// RLS boundary, plan/account/disk/bandwidth quotas, and optional terminate-protection guard.

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/10corp/ultrapanel/internal/paneldb"
)

const maxAllowedIPs = 50

type billingData struct {
	Integrations []paneldb.BillingIntegration
	Resellers    []paneldb.Reseller
	Plans        []paneldb.Plan
	Kinds        []string
	Form         map[string]string
	FormPlans    []string
	Recent       bool
	APIBase      string
	IsReseller   bool
	Allowed      bool
}

func (s *Server) renderBilling(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string, formPlans ...string) {
	v := viewerFrom(r.Context())
	sc := v.scope()
	if v.Reseller != nil && !v.Reseller.AllowBillingAPI {
		p.Title, p.Active, p.URL = "Billing API", v.nav("billing"), v.Base+"/billing"
		p.Data = billingData{Kinds: paneldb.BillingKinds, IsReseller: true, Allowed: false}
		s.render(w, r, http.StatusForbidden, "billing", p)
		return
	}
	list, err := s.db.ListBillingIntegrationsForScope(r.Context(), sc)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	plans, err := s.db.ListPlansForScope(r.Context(), sc)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var resellers []paneldb.Reseller
	if v.IsAdmin() {
		resellers, err = s.db.ListResellers(r.Context())
		if err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	if form == nil {
		defReseller := ""
		if v.Reseller != nil {
			defReseller = v.Reseller.ID
		} else if len(resellers) > 0 {
			defReseller = resellers[0].ID
		}
		form = map[string]string{"kind": "whmcs", "reseller_id": defReseller, "max_accounts": "0"}
	}
	p.Title, p.Active, p.URL = "Billing API", v.nav("billing"), v.Base+"/billing"
	p.Data = billingData{
		Integrations: list,
		Resellers:    resellers,
		Plans:        plans,
		Kinds:        paneldb.BillingKinds,
		Form:         form,
		FormPlans:    formPlans,
		Recent:       v.RecentSignIn(),
		APIBase:      s.apiBase() + "/provisioning",
		IsReseller:   v.Reseller != nil,
		Allowed:      true,
	}
	s.render(w, r, status, "billing", p)
}

func (s *Server) billingPage(w http.ResponseWriter, r *http.Request) {
	s.renderBilling(w, r, http.StatusOK, page{}, nil)
}

// parseAllowedIPs reads addresses and networks separated by commas, spaces or new lines.
func parseAllowedIPs(in string) ([]netip.Prefix, string) {
	out := []netip.Prefix{}
	for _, f := range strings.FieldsFunc(in, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		var p netip.Prefix
		if strings.Contains(f, "/") {
			pp, err := netip.ParsePrefix(f)
			if err != nil {
				return nil, "Not an address or network: " + f
			}
			p = pp.Masked()
		} else {
			a, err := netip.ParseAddr(f)
			if err != nil {
				return nil, "Not an address or network: " + f
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	if len(out) > maxAllowedIPs {
		return nil, "At most 50 addresses or networks."
	}
	return out, ""
}

func newBillingKey() string {
	secret, _ := paneldb.NewTokenSecret()
	return "opbk_" + secret
}

// billingSecret shows a key once, with what to enter in the billing system.
func (s *Server) billingSecret(id, key, kind string) *secret {
	label := "In your billing system, configure:"
	switch kind {
	case "whmcs":
		label = "In WHMCS (System Settings → Servers → Add New Server → UltraPanel), configure:"
	case "blesta":
		label = "In Blesta (Settings → Company → Modules → UltraPanel), add a server row with these settings:"
	}
	return &secret{
		Label:        "Billing key",
		Value:        key,
		CommandLabel: label,
		Command:      serverSettings(s.uiBase(), id, key),
		Hint:         "Copy the key now: it can't be shown again. Rotate it if it leaks.",
	}
}

// serverSettings lists the connection fields needed by WHMCS and Blesta server setup forms.
func serverSettings(base, id, key string) string {
	u, err := url.Parse(base)
	if err != nil {
		return "Username (integration id): " + id + "\nAccess hash (key): " + key
	}
	out := "Hostname: " + u.Hostname()
	if p := u.Port(); p != "" {
		out += "\nPort: " + p
	}
	return out + "\nUse secure connection: " + yesNo(u.Scheme == "https") +
		"\nUsername (integration id): " + id + "\nAccess hash (key): " + key
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func parseBillingPlanIDs(vals []string, allowedChoices []paneldb.Plan) ([]string, bool) {
	if len(vals) == 0 {
		return nil, true
	}
	valid := map[string]bool{}
	for _, pl := range allowedChoices {
		valid[pl.ID] = true
	}
	var out []string
	for _, id := range vals {
		id = strings.TrimSpace(id)
		if !valid[id] {
			return nil, false
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, true
}

func (s *Server) billingCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if v.Reseller != nil && !v.Reseller.AllowBillingAPI {
		s.renderBilling(w, r, http.StatusForbidden, page{Error: "Your reseller package does not allow Billing API integrations."}, nil)
		return
	}
	_ = r.ParseForm()
	isPolicyForm := r.PostFormValue("policy_form") == "1"
	allowResellers := true
	allowTerminate := true
	if isPolicyForm {
		allowResellers = r.PostFormValue("allow_resellers") == "on"
		allowTerminate = r.PostFormValue("allow_terminate") == "on"
	}
	resellerID := strings.TrimSpace(r.PostFormValue("reseller_id"))
	if v.Reseller != nil {
		resellerID = v.Reseller.ID
		allowResellers = false
	}
	maxAccts := 0
	if rawMax := strings.TrimSpace(r.PostFormValue("max_accounts")); rawMax != "" {
		n, err := strconv.Atoi(rawMax)
		if err != nil || n < 0 || n > 1000000 {
			s.renderBilling(w, r, http.StatusUnprocessableEntity, page{Error: "Max accounts must be 0 (unlimited) or a positive whole number."}, nil)
			return
		}
		maxAccts = n
	}

	form := map[string]string{
		"name":            strings.TrimSpace(r.PostFormValue("name")),
		"kind":            r.PostFormValue("kind"),
		"reseller_id":     resellerID,
		"allowed_ips":     strings.TrimSpace(r.PostFormValue("allowed_ips")),
		"max_accounts":    strconv.Itoa(maxAccts),
		"allow_resellers": r.PostFormValue("allow_resellers"),
		"allow_terminate": r.PostFormValue("allow_terminate"),
	}
	planIDs := r.PostForm["allowed_plan"]
	bad := func(code int, msg string) { s.renderBilling(w, r, code, page{Error: msg}, form, planIDs...) }
	if !v.RecentSignIn() {
		bad(http.StatusForbidden, "To create a billing key, sign out and sign in again first (your sign-in is older than 15 minutes).")
		return
	}
	name := cleanReason(form["name"])
	if name == "" || len([]rune(name)) > 64 {
		bad(http.StatusUnprocessableEntity, "Give the integration a name (up to 64 characters), like WHMCS or Blesta.")
		return
	}
	if !slices.Contains(paneldb.BillingKinds, form["kind"]) {
		bad(http.StatusUnprocessableEntity, "Choose the billing system.")
		return
	}
	if resellerID != "" && !reUUID.MatchString(resellerID) {
		bad(http.StatusUnprocessableEntity, "Choose a valid reseller sandbox.")
		return
	}
	allowed, msg := parseAllowedIPs(form["allowed_ips"])
	if msg != "" {
		bad(http.StatusUnprocessableEntity, msg)
		return
	}
	var planChoices []paneldb.Plan
	var err error
	if resellerID != "" {
		planChoices, err = s.db.ListPlansForScope(r.Context(), paneldb.OnlyReseller(resellerID))
	} else {
		planChoices, err = s.db.ListPlansForScope(r.Context(), v.scope())
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	allowedPlans, ok := parseBillingPlanIDs(planIDs, planChoices)
	if !ok {
		bad(http.StatusUnprocessableEntity, "One or more selected plans do not belong to the chosen sandbox scope.")
		return
	}
	if resellerID != "" {
		allowResellers = false
	}

	key := newBillingKey()
	id, err := s.db.CreateBillingIntegrationWithOptions(r.Context(), paneldb.BillingIntegrationInput{
		Kind:           form["kind"],
		Name:           name,
		ResellerID:     resellerID,
		AllowedIPs:     allowed,
		AllowedPlanIDs: allowedPlans,
		AllowResellers: allowResellers,
		AllowTerminate: allowTerminate,
		MaxAccounts:    maxAccts,
	}, []byte(key), s.seal)
	if errors.Is(err, paneldb.ErrConflict) {
		bad(http.StatusConflict, "An integration with that name already exists.")
		return
	}
	if errors.Is(err, paneldb.ErrNoRef) || errors.Is(err, paneldb.ErrNoSuchPlan) {
		bad(http.StatusUnprocessableEntity, "The chosen reseller or plan does not exist.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "billing.created", "billing_integration", id, map[string]any{
		"name": name, "kind": form["kind"], "reseller_id": resellerID, "allowed_ips": len(allowed),
		"allowed_plans": len(allowedPlans), "allow_terminate": allowTerminate, "allow_resellers": allowResellers,
	})
	s.renderBilling(w, r, http.StatusOK, page{Notice: "Integration " + name + " created.", Secret: s.billingSecret(id, key, form["kind"])}, nil)
}

func (s *Server) billingRotate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if v.Reseller != nil && !v.Reseller.AllowBillingAPI {
		s.renderBilling(w, r, http.StatusForbidden, page{Error: "Your reseller package does not allow Billing API integrations."}, nil)
		return
	}
	id := r.PathValue("id")
	if !v.RecentSignIn() {
		s.renderBilling(w, r, http.StatusForbidden, page{Error: "To rotate a billing key, sign out and sign in again first (your sign-in is older than 15 minutes)."}, nil)
		return
	}
	key := newBillingKey()
	err := s.db.RotateBillingKey(r.Context(), v.scope(), id, []byte(key), s.seal)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderBilling(w, r, http.StatusNotFound, page{Error: "That integration doesn't exist."}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "billing.key_rotated", "billing_integration", id, nil)
	b, _, _ := s.db.BillingIntegrationKey(r.Context(), id)
	s.renderBilling(w, r, http.StatusOK, page{Notice: "New key made. The old key stopped working; enter the new one in the billing system.",
		Secret: s.billingSecret(id, key, b.Kind)}, nil)
}

func (s *Server) billingUpdate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if v.Reseller != nil && !v.Reseller.AllowBillingAPI {
		s.renderBilling(w, r, http.StatusForbidden, page{Error: "Your reseller package does not allow Billing API integrations."}, nil)
		return
	}
	if !v.RecentSignIn() {
		s.renderBilling(w, r, http.StatusForbidden, page{Error: needRecent}, nil)
		return
	}
	id := r.PathValue("id")
	_ = r.ParseForm()
	allowed, msg := parseAllowedIPs(r.PostFormValue("allowed_ips"))
	if msg != "" {
		s.renderBilling(w, r, http.StatusUnprocessableEntity, page{Error: msg}, nil)
		return
	}
	enabled := r.PostFormValue("enabled") == "on"
	if r.PostFormValue("policy_form") != "1" {
		err := s.db.UpdateBillingIntegration(r.Context(), v.scope(), id, enabled, allowed)
		if errors.Is(err, paneldb.ErrNotFound) {
			s.renderBilling(w, r, http.StatusNotFound, page{Error: "That integration doesn't exist."}, nil)
			return
		}
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "billing.updated", "billing_integration", id, map[string]any{"enabled": enabled, "allowed_ips": len(allowed)})
		s.renderBilling(w, r, http.StatusOK, page{Notice: "Integration saved."}, nil)
		return
	}

	cur, _, err := s.db.BillingIntegrationKey(r.Context(), id)
	if errors.Is(err, paneldb.ErrNotFound) || (v.Reseller != nil && cur.ResellerID != v.Reseller.ID) {
		s.renderBilling(w, r, http.StatusNotFound, page{Error: "That integration doesn't exist."}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	maxAccts := 0
	if raw := strings.TrimSpace(r.PostFormValue("max_accounts")); raw != "" {
		n, perr := strconv.Atoi(raw)
		if perr != nil || n < 0 || n > 1000000 {
			s.renderBilling(w, r, http.StatusUnprocessableEntity, page{Error: "Max accounts must be 0 or higher."}, nil)
			return
		}
		maxAccts = n
	}
	scopeForPlans := v.scope()
	if cur.ResellerID != "" {
		scopeForPlans = paneldb.OnlyReseller(cur.ResellerID)
	}
	planChoices, err := s.db.ListPlansForScope(r.Context(), scopeForPlans)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	allowedPlans, ok := parseBillingPlanIDs(r.PostForm["allowed_plan"], planChoices)
	if !ok {
		s.renderBilling(w, r, http.StatusUnprocessableEntity, page{Error: "Invalid plan whitelist."}, nil)
		return
	}
	allowResellers := r.PostFormValue("allow_resellers") == "on" && v.IsAdmin() && cur.ResellerID == ""
	allowTerminate := r.PostFormValue("allow_terminate") == "on"
	if err := s.db.UpdateBillingIntegrationPolicy(r.Context(), v.scope(), id, enabled, allowed, allowedPlans, allowResellers, allowTerminate, maxAccts); err != nil {
		if errors.Is(err, paneldb.ErrNotFound) {
			s.renderBilling(w, r, http.StatusNotFound, page{Error: "That integration doesn't exist."}, nil)
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "billing.updated", "billing_integration", id, map[string]any{
		"enabled": enabled, "allowed_ips": len(allowed), "allowed_plans": len(allowedPlans),
		"allow_terminate": allowTerminate, "allow_resellers": allowResellers, "max_accounts": maxAccts,
	})
	s.renderBilling(w, r, http.StatusOK, page{Notice: "Integration policy saved."}, nil)
}
