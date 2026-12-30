package web

import (
	"errors"
	"net/http"
	"strings"

	"github.com/10corp/ultrapanel/internal/dnsprov"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

type dnsProvidersPageData struct {
	Profiles          []paneldb.DNSProviderProfile
	Catalog           []dnsprov.ProviderMeta
	Accounts          []paneldb.Account
	DefaultIsExternal bool
	DefaultName       string
	Nameservers       []string
	DNSURL            string
}

func (s *Server) renderDNSProviders(w http.ResponseWriter, r *http.Request, status int, p page) {
	v := viewerFrom(r.Context())
	profiles, err := s.db.ListDNSProviderProfiles(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	accts, err := s.accountChoices(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}

	var extCatalog []dnsprov.ProviderMeta
	for _, m := range dnsprov.Catalog() {
		if m.ID == dnsprov.BuiltinPowerDNSID {
			continue
		}
		extCatalog = append(extCatalog, m)
	}

	defaultExt, defaultName := defaultProviderSummaryForViewer(v, profiles)

	p.Title = "DNS Providers"
	p.Active = "dnsproviders"
	if p.URL == "" {
		p.URL = v.Base + "/dns/providers"
	}
	p.Data = dnsProvidersPageData{
		Profiles:          profiles,
		Catalog:           extCatalog,
		Accounts:          accts,
		DefaultIsExternal: defaultExt,
		DefaultName:       defaultName,
		Nameservers:       s.opt.Nameservers,
		DNSURL:            v.Base + "/dns",
	}
	s.render(w, r, status, "dnsproviders", p)
}

func (s *Server) dnsProvidersPage(w http.ResponseWriter, r *http.Request) {
	s.renderDNSProviders(w, r, http.StatusOK, page{})
}

func (s *Server) dnsProviderCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	provID := strings.TrimSpace(r.PostFormValue("provider"))
	meta, ok := dnsprov.Get(provID)
	if !ok || provID == dnsprov.BuiltinPowerDNSID {
		s.renderDNSProviders(w, r, http.StatusUnprocessableEntity, page{Error: "Select a supported external DNS provider."})
		return
	}

	creds := map[string]string{}
	for _, f := range meta.Fields {
		val := strings.TrimSpace(r.PostFormValue("field_" + f.Name))
		if val != "" {
			creds[f.Name] = val
		}
	}

	in := paneldb.DNSProviderProfileInput{
		Provider:    provID,
		DisplayName: strings.TrimSpace(r.PostFormValue("display_name")),
		IsDefault:   r.PostFormValue("is_default") == "on" || r.PostFormValue("is_default") == "true",
		Credentials: creds,
	}
	rawScope := strings.TrimSpace(r.PostFormValue("owner_scope"))
	rawAcct := strings.TrimSpace(r.PostFormValue("account_id"))
	switch {
	case v.IsAdmin():
		if rawScope == "account" && rawAcct != "" {
			in.OwnerScope = "account"
			in.AccountID = rawAcct
		} else {
			in.OwnerScope = "admin"
		}
	case v.Reseller != nil:
		if rawScope == "account" && rawAcct != "" {
			in.OwnerScope = "account"
			in.AccountID = rawAcct
		} else {
			in.OwnerScope = "reseller"
			in.ResellerID = v.Principal.ID
		}
	case v.Account != nil:
		in.OwnerScope = "account"
		in.AccountID = v.Account.ID
	}

	prof, err := s.db.CreateDNSProviderProfile(r.Context(), v.scope(), in, s.seal)
	for k := range creds {
		creds[k] = ""
	}
	if err != nil {
		if code, msg, handled := dnsProviderHTTPError(err); handled {
			s.renderDNSProviders(w, r, code, page{Error: msg})
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "dns_provider.created", "dns_provider_profile", prof.ID, map[string]any{
		"provider": prof.Provider, "scope": prof.OwnerScope, "default": prof.IsDefault,
	})
	s.renderDNSProviders(w, r, http.StatusOK, page{
		Notice: "DNS provider profile " + prof.DisplayName + " saved with AES-256-GCM encrypted credentials.",
	})
}

func (s *Server) dnsProviderTest(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if s.opt.DNS == nil {
		s.renderDNSProviders(w, r, http.StatusServiceUnavailable, page{Error: "Live DNS provider testing is not configured in this mode."})
		return
	}
	if err := s.opt.DNS.TestDNSProviderProfile(r.Context(), v.scope(), id); err != nil {
		if errors.Is(err, paneldb.ErrNotFound) {
			s.renderDNSProviders(w, r, http.StatusNotFound, page{Error: "DNS provider profile not found."})
			return
		}
		s.renderDNSProviders(w, r, http.StatusUnprocessableEntity, page{Error: "Connection check failed: " + err.Error()})
		return
	}
	s.audit(r, "dns_provider.tested", "dns_provider_profile", id, nil)
	s.renderDNSProviders(w, r, http.StatusOK, page{Notice: "Connection check succeeded — credentials are active."})
}

func (s *Server) dnsProviderRotate(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	profiles, err := s.db.ListDNSProviderProfiles(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var target *paneldb.DNSProviderProfile
	for i := range profiles {
		if profiles[i].ID == id {
			target = &profiles[i]
			break
		}
	}
	if target == nil {
		s.renderDNSProviders(w, r, http.StatusNotFound, page{Error: "DNS provider profile not found."})
		return
	}
	meta, ok := dnsprov.Get(target.Provider)
	if !ok {
		s.renderDNSProviders(w, r, http.StatusUnprocessableEntity, page{Error: "Unknown DNS provider type."})
		return
	}
	updates := map[string]string{}
	for _, f := range meta.Fields {
		formVal := strings.TrimSpace(r.PostFormValue("field_" + f.Name))
		if f.Kind == "secret" {
			// Blank secret leaves existing encrypted token unchanged.
			if formVal != "" {
				updates[f.Name] = formVal
			}
			continue
		}
		updates[f.Name] = formVal
	}
	prof, err := s.db.RotateDNSProviderProfile(r.Context(), v.scope(), id, strings.TrimSpace(r.PostFormValue("display_name")), updates, s.seal, s.open)
	for k := range updates {
		updates[k] = ""
	}
	if err != nil {
		if code, msg, handled := dnsProviderHTTPError(err); handled {
			s.renderDNSProviders(w, r, code, page{Error: msg})
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "dns_provider.rotated", "dns_provider_profile", prof.ID, map[string]any{"provider": prof.Provider})
	s.renderDNSProviders(w, r, http.StatusOK, page{Notice: "Credentials and settings updated for " + prof.DisplayName + "."})
}

func (s *Server) dnsProviderSetDefault(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if err := s.db.SetDefaultDNSProviderProfile(r.Context(), v.scope(), id); err != nil {
		if code, msg, handled := dnsProviderHTTPError(err); handled {
			s.renderDNSProviders(w, r, code, page{Error: msg})
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "dns_provider.set_default", "dns_provider_profile", id, nil)
	s.renderDNSProviders(w, r, http.StatusOK, page{Notice: "Default DNS provider updated for new inherited domains."})
}

func (s *Server) dnsProviderDelete(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if err := s.db.DeleteDNSProviderProfile(r.Context(), v.scope(), id); err != nil {
		if code, msg, handled := dnsProviderHTTPError(err); handled {
			s.renderDNSProviders(w, r, code, page{Error: msg})
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "dns_provider.deleted", "dns_provider_profile", id, nil)
	s.renderDNSProviders(w, r, http.StatusOK, page{Notice: "DNS provider profile removed; any linked sites fell back cleanly to the active default DNS."})
}

func parseDNSProviderChoice(r *http.Request) (mode, profileID string) {
	choice := strings.TrimSpace(r.PostFormValue("provider_choice"))
	switch {
	case choice == "inherit":
		return "inherit", ""
	case choice == "local":
		return "local", ""
	case strings.HasPrefix(choice, "profile:"):
		return "profile", strings.TrimPrefix(choice, "profile:")
	}
	return strings.TrimSpace(r.PostFormValue("mode")), strings.TrimSpace(r.PostFormValue("profile_id"))
}

func (s *Server) dnsZoneSetProvider(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	mode, profID := parseDNSProviderChoice(r)
	if err := s.db.SetZoneDNSProvider(r.Context(), v.scope(), id, mode, profID); err != nil {
		if code, msg, ok := dnsError(r, err); ok {
			s.renderZone(w, r, code, id, page{Error: msg}, nil)
			return
		}
		if code, msg, handled := dnsProviderHTTPError(err); handled {
			s.renderZone(w, r, code, id, page{Error: msg}, nil)
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "dns_zone.provider_changed", "dns_zone", id, map[string]any{"mode": mode, "profile_id": profID})
	s.renderZone(w, r, http.StatusOK, id, page{Notice: "DNS provider assignment updated and queued for synchronization."}, nil)
}

func (s *Server) dnsZoneSyncNow(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if s.opt.DNS == nil {
		s.renderZone(w, r, http.StatusServiceUnavailable, id, page{Error: "Live DNS sync worker is unavailable in this mode."}, nil)
		return
	}
	if err := s.opt.DNS.SyncDNSZoneNow(r.Context(), v.scope(), id); err != nil {
		if code, msg, ok := dnsError(r, err); ok {
			s.renderZone(w, r, code, id, page{Error: msg}, nil)
			return
		}
		if code, msg, handled := dnsProviderHTTPError(err); handled {
			s.renderZone(w, r, code, id, page{Error: msg}, nil)
			return
		}
		s.renderZone(w, r, http.StatusUnprocessableEntity, id, page{Error: "Zone synchronization failed: " + err.Error()}, nil)
		return
	}
	s.audit(r, "dns_zone.synced", "dns_zone", id, nil)
	s.renderZone(w, r, http.StatusOK, id, page{Notice: "DNS zone synchronized with the active provider."}, nil)
}

func (s *Server) siteSetDNSProvider(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	mode, profID := parseDNSProviderChoice(r)
	returnTo := strings.TrimSpace(r.PostFormValue("return_to"))

	err := s.db.SetDomainDNSProvider(r.Context(), v.scope(), id, mode, profID)
	if err != nil {
		if code, msg, ok := dnsError(r, err); ok {
			if returnTo == "ssl" {
				s.renderSiteSSL(w, r, id, code, page{Error: msg}, nil)
			} else {
				s.renderSites(w, r, code, page{Error: msg}, nil)
			}
			return
		}
		if code, msg, handled := dnsProviderHTTPError(err); handled {
			if errors.Is(err, paneldb.ErrNotFound) {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			if returnTo == "ssl" {
				s.renderSiteSSL(w, r, id, code, page{Error: msg}, nil)
			} else {
				s.renderSites(w, r, code, page{Error: msg}, nil)
			}
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "site.dns_provider_changed", "domain", id, map[string]any{"mode": mode, "profile_id": profID})
	msg := "Site DNS provider updated."
	if returnTo == "ssl" {
		s.renderSiteSSL(w, r, id, http.StatusOK, page{Notice: msg}, nil)
		return
	}
	s.renderSites(w, r, http.StatusOK, page{Notice: msg}, nil)
}

func (s *Server) siteSSLDNS01(w http.ResponseWriter, r *http.Request) {
	v, id := viewerFrom(r.Context()), r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if s.opt.DNS == nil {
		s.renderSiteSSL(w, r, id, http.StatusServiceUnavailable, page{Error: "ACME DNS-01 control-plane issuer is not available in this mode."}, nil)
		return
	}
	wildcard := r.PostFormValue("wildcard") == "on" || r.PostFormValue("wildcard") == "true"
	rec, err := s.opt.DNS.IssueSiteCertDNS01(r.Context(), v.scope(), id, wildcard, v.Principal.ID)
	if err != nil {
		if errors.Is(err, paneldb.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		code := http.StatusUnprocessableEntity
		if frozen(err) {
			code = http.StatusConflict
		}
		s.renderSiteSSL(w, r, id, code, page{Error: "DNS-01 certificate issuance failed: " + err.Error()}, nil)
		return
	}
	s.audit(r, "ssl.dns01_issued", "domain", id, map[string]any{
		"domain": rec.DomainName, "wildcard": wildcard, "serial": rec.Serial,
	})
	s.renderSiteSSL(w, r, id, http.StatusOK, page{
		Notice: "DNS-01 SSL certificate issued and installed for " + rec.DomainName + " (issuer: " + rec.Issuer + ").",
	}, nil)
}

func defaultProviderSummaryForViewer(v *viewer, profiles []paneldb.DNSProviderProfile) (isExternal bool, name string) {
	// Evaluate inheritance priority for the active scope: account -> reseller -> admin -> built-in local PowerDNS.
	pick := func(scopeName string) (string, bool) {
		for _, prof := range profiles {
			if prof.IsDefault && prof.OwnerScope == scopeName {
				return prof.DisplayName + " (" + prof.Provider + ")", true
			}
		}
		return "", false
	}
	if v != nil && v.Account != nil {
		if s, ok := pick("account"); ok {
			return true, s
		}
	}
	if v != nil && v.Reseller != nil {
		if s, ok := pick("reseller"); ok {
			return true, s
		}
	}
	if s, ok := pick("admin"); ok {
		return true, s
	}
	return false, "UltraPanel Local PowerDNS (Built-in)"
}

func dnsProviderHTTPError(err error) (int, string, bool) {
	var pe paneldb.DNSProviderError
	switch {
	case errors.As(err, &pe):
		return http.StatusUnprocessableEntity, string(pe), true
	case errors.Is(err, paneldb.ErrNotFound):
		return http.StatusNotFound, "DNS provider profile not found.", true
	case errors.Is(err, paneldb.ErrConflict):
		return http.StatusConflict, "A default DNS provider conflict occurred; retry.", true
	case frozen(err):
		return http.StatusConflict, frozenText(err), true
	}
	return 0, "", false
}
