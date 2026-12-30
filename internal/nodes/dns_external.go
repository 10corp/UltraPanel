package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/challenge/dns01"

	"github.com/10corp/ultrapanel/internal/acme"
	"github.com/10corp/ultrapanel/internal/dnsprov"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

func (m *Manager) open(sealed, aad []byte) ([]byte, error) {
	if m.opt.Secrets == nil {
		return nil, errors.New("secrets key (KEK) is not configured")
	}
	return m.opt.Secrets.Open(sealed, aad)
}

func redactSecrets(msg string, secrets map[string]string) string {
	for _, v := range secrets {
		if len(v) >= 4 {
			msg = strings.ReplaceAll(msg, v, "[REDACTED]")
		}
	}
	return truncate(msg, 300)
}

func (m *Manager) buildDNSProvider(res paneldb.ResolvedDNSProvider, extraOpts ...func(*dnsprov.Options)) (dnsprov.Provider, map[string]string, error) {
	creds := make(map[string]string, len(res.Config)+2)
	maps.Copy(creds, res.Config)
	openedSecrets := map[string]string{}
	if res.IsExternal() {
		if len(res.SecretEnc) > 0 {
			raw, err := m.open(res.SecretEnc, paneldb.DNSProviderSecretAAD(res.ProfileID))
			if err != nil {
				return nil, nil, fmt.Errorf("decrypt dns provider credentials: %w", err)
			}
			if err := json.Unmarshal(raw, &openedSecrets); err != nil {
				return nil, nil, fmt.Errorf("decode dns provider credentials: %w", err)
			}
			maps.Copy(creds, openedSecrets)
		}
	}
	opts := m.dnsProviderOptions()
	for _, fn := range extraOpts {
		fn(&opts)
	}
	prov, err := dnsprov.Build(res.Provider, creds, opts)
	if err != nil {
		return nil, openedSecrets, errors.New(redactSecrets(err.Error(), openedSecrets))
	}
	return prov, openedSecrets, nil
}

func (m *Manager) dnsProviderOptions() dnsprov.Options {
	opts := m.opt.DNSProviderOpts
	if m.opt.AllowPrivateDNSEndpoints {
		opts.AllowPrivateIP = true
	}
	return opts
}

// dispatchExternalDNS converges pending KindDNSZone outbox items assigned to cloud/RFC2136 providers.
func (m *Manager) dispatchExternalDNS(ctx context.Context) {
	items, err := m.db.PendingExternalDNSOutbox(ctx, m.opt.BatchSize)
	if err != nil {
		if ctx.Err() == nil {
			m.log.Warn("dispatch external dns: list pending", "err", err)
		}
		return
	}
	for _, it := range items {
		if ctx.Err() != nil {
			return
		}
		m.syncExternalDNSItem(ctx, it)
	}
}

func (m *Manager) syncExternalDNSItem(ctx context.Context, it paneldb.OutboxItem) {
	res, err := m.db.ResolveDNSZoneProvider(ctx, it.ResourceID)
	if err != nil {
		if errors.Is(err, paneldb.ErrNotFound) {
			_ = m.db.MarkExternalDNSOutboxResult(ctx, it.ID, it.Attempts, nil)
			return
		}
		m.log.Warn("dispatch external dns: resolve provider", "zone_id", it.ResourceID, "err", err)
		_ = m.db.MarkExternalDNSOutboxResult(ctx, it.ID, it.Attempts, err)
		return
	}
	if !res.IsExternal() {
		// Switched back to local PowerDNS; clear this stale external candidate cleanly.
		_ = m.db.MarkExternalDNSOutboxResult(ctx, it.ID, it.Attempts, nil)
		return
	}

	prov, openedSecrets, err := m.buildDNSProvider(res)
	if err != nil {
		safeErr := errors.New(redactSecrets(err.Error(), openedSecrets))
		m.recordExternalDNSFailure(ctx, res.ProfileID, it, safeErr)
		return
	}

	origin, _, deleted, recs, err := m.db.ListZoneDesiredRecords(ctx, it.ResourceID)
	if err != nil {
		if errors.Is(err, paneldb.ErrNotFound) {
			_ = m.db.MarkExternalDNSOutboxResult(ctx, it.ID, it.Attempts, nil)
			return
		}
		m.recordExternalDNSFailure(ctx, res.ProfileID, it, errors.New(redactSecrets(err.Error(), openedSecrets)))
		return
	}

	var payload struct {
		Deleted bool `json:"deleted"`
	}
	_ = json.Unmarshal(it.Payload, &payload)

	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	var syncErr error
	if deleted || payload.Deleted {
		syncErr = prov.DeleteZone(cctx, origin)
		if errors.Is(syncErr, dnsprov.ErrNotSupported) || errors.Is(syncErr, dnsprov.ErrZoneNotFound) {
			syncErr = nil
		}
	} else {
		ns := extractNameservers(recs, res.Nameservers)
		syncErr = dnsprov.SyncZone(cctx, prov, origin, ns, recs)
	}
	if syncErr != nil {
		safeErr := errors.New(redactSecrets(syncErr.Error(), openedSecrets))
		m.recordExternalDNSFailure(ctx, res.ProfileID, it, safeErr)
		return
	}

	cond, _ := json.Marshal([]condJSON{{
		Type:    "Ready",
		Status:  true,
		Reason:  "Synced",
		Message: "Synchronized via " + res.Provider,
		At:      time.Now().UTC(),
	}})
	if _, err := m.db.Observe(ctx, paneldb.KindDNSZone, it.ResourceID, it.Generation, cond); err != nil {
		m.log.Warn("external dns observe", "zone_id", it.ResourceID, "err", err)
		return
	}
	if res.ProfileID != "" {
		_ = m.db.UpdateDNSProviderStatus(ctx, res.ProfileID, nil)
	}
	_ = m.db.MarkExternalDNSOutboxResult(ctx, it.ID, it.Attempts, nil)
	m.log.Info("external dns synced", "zone", origin, "provider", res.Provider, "gen", it.Generation)
}

func (m *Manager) recordExternalDNSFailure(ctx context.Context, profileID string, it paneldb.OutboxItem, safeErr error) {
	if profileID != "" {
		_ = m.db.UpdateDNSProviderStatus(ctx, profileID, safeErr)
	}
	cond, _ := json.Marshal([]condJSON{{
		Type:    "Ready",
		Status:  false,
		Reason:  "ProviderError",
		Message: truncate(safeErr.Error(), 300),
		At:      time.Now().UTC(),
	}})
	_ = m.db.SetConditions(ctx, paneldb.KindDNSZone, it.ResourceID, cond)
	_ = m.db.MarkExternalDNSOutboxResult(ctx, it.ID, it.Attempts, safeErr)
	m.log.Warn("external dns sync failed", "zone_id", it.ResourceID, "err", safeErr.Error())
}

func extractNameservers(recs []dnszone.Record, fallback []string) []string {
	var out []string
	for _, r := range recs {
		if r.Type == "NS" && r.Name == "@" && r.Content != "" {
			out = append(out, r.Content)
		}
	}
	if len(out) > 0 {
		return out
	}
	return fallback
}

// TestDNSProviderProfile validates stored credentials for a scoped profile against the provider API.
func (m *Manager) TestDNSProviderProfile(ctx context.Context, sc paneldb.Scope, profileID string) error {
	prof, creds, err := m.db.GetDNSProviderCredentials(ctx, sc, profileID, m.open)
	if err != nil {
		return err
	}
	secrets := map[string]string{}
	if meta, ok := dnsprov.Get(prof.Provider); ok {
		for _, f := range meta.Fields {
			if f.Kind == "secret" && creds[f.Name] != "" {
				secrets[f.Name] = creds[f.Name]
			}
		}
	}

	opts := m.dnsProviderOptions()
	prov, err := dnsprov.Build(prof.Provider, creds, opts)
	if err != nil {
		safeErr := errors.New(redactSecrets(err.Error(), secrets))
		_ = m.db.UpdateDNSProviderStatus(ctx, profileID, safeErr)
		return safeErr
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	valErr := prov.Validate(cctx)
	if valErr != nil {
		valErr = errors.New(redactSecrets(valErr.Error(), secrets))
	}
	_ = m.db.UpdateDNSProviderStatus(ctx, profileID, valErr)
	return valErr
}

// SyncDNSZoneNow pushes a zone's current records immediately to an external provider (or kicks local PowerDNS dispatch).
func (m *Manager) SyncDNSZoneNow(ctx context.Context, sc paneldb.Scope, zoneID string) error {
	if _, _, err := m.db.DNSZoneByID(ctx, sc, zoneID); err != nil {
		return err
	}
	res, err := m.db.ResolveDNSZoneProvider(ctx, zoneID)
	if err != nil {
		return err
	}
	if !res.IsExternal() {
		m.Kick()
		return nil
	}
	origin, _, deleted, recs, err := m.db.ListZoneDesiredRecords(ctx, zoneID)
	if err != nil {
		return err
	}
	if deleted {
		return paneldb.ErrNotFound
	}
	prov, openedSecrets, err := m.buildDNSProvider(res)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := dnsprov.SyncZone(cctx, prov, origin, extractNameservers(recs, res.Nameservers), recs); err != nil {
		safeErr := errors.New(redactSecrets(err.Error(), openedSecrets))
		if res.ProfileID != "" {
			_ = m.db.UpdateDNSProviderStatus(ctx, res.ProfileID, safeErr)
		}
		return safeErr
	}
	if res.ProfileID != "" {
		_ = m.db.UpdateDNSProviderStatus(ctx, res.ProfileID, nil)
	}
	cond, _ := json.Marshal([]condJSON{{
		Type:    "Ready",
		Status:  true,
		Reason:  "Synced",
		Message: "Synchronized via " + res.Provider,
		At:      time.Now().UTC(),
	}})
	_ = m.db.SetConditions(ctx, paneldb.KindDNSZone, zoneID, cond)
	return nil
}

func (m *Manager) ensureACMEIssuer() (*acme.Issuer, error) {
	if m.opt.ACME != nil {
		return m.opt.ACME, nil
	}
	m.acmeMu.Lock()
	defer m.acmeMu.Unlock()
	if m.acmeIssuer != nil {
		return m.acmeIssuer, nil
	}
	if m.opt.ACMEConfig == nil || !m.opt.ACMEConfig.AcceptTOS {
		return nil, errors.New("ACME DNS-01 requires ULTRAPANEL_ACME_ACCEPT_TOS=true in /etc/ultrapanel/api.env")
	}
	iss, err := acme.NewControlPlane(*m.opt.ACMEConfig)
	if err != nil {
		return nil, err
	}
	m.acmeIssuer = iss
	return iss, nil
}

// IssueSiteCertDNS01 solves ACME DNS-01 via the domain's active DNS provider (external or built-in powerdns-local),
// stores the resulting certificate + private key encrypted in custom_certificates, and pushes the web node.
func (m *Manager) IssueSiteCertDNS01(ctx context.Context, sc paneldb.Scope, domainID string, wildcard bool, actorID string) (paneldb.CustomCertRecord, error) {
	var rec paneldb.CustomCertRecord
	site, err := m.db.SiteSecurityByID(ctx, sc, domainID)
	if err != nil {
		return rec, err
	}
	issuer, err := m.ensureACMEIssuer()
	if err != nil {
		return rec, err
	}
	origin, res, err := m.db.ResolveDomainDNSProvider(ctx, domainID)
	if err != nil {
		return rec, err
	}
	if !res.IsExternal() && site.DNSZoneID == "" {
		return rec, paneldb.DNSProviderError("Create a local DNS zone for this domain or attach an external DNS provider before requesting DNS-01 SSL.")
	}

	prov, openedSecrets, err := m.buildDNSProvider(res, func(o *dnsprov.Options) {
		if !res.IsExternal() {
			o.LocalBackend = m.db.LocalDNS01Backend(domainID)
		}
	})
	if err != nil {
		return rec, err
	}

	for _, a := range site.Aliases {
		a = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(a), "."))
		if a != "" && a != origin && !strings.HasSuffix(a, "."+origin) {
			return rec, paneldb.DNSProviderError(fmt.Sprintf("Alias domain %q is outside zone %q and cannot be proven by %s's DNS provider.", a, origin, origin))
		}
	}
	sans := buildDNS01SANs(origin, site.Aliases, wildcard)

	var dnsOpts []dns01.ChallengeOption
	if m.opt.AllowPrivateDNSEndpoints {
		dnsOpts = append(dnsOpts, dns01.DisableAuthoritativeNssPropagationRequirement())
	}

	legoProv, err := dnsprov.AsLegoProvider(prov, origin)
	if err != nil {
		return rec, err
	}

	cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	certPEM, keyPEM, err := issuer.ObtainWithDNS01(cctx, sans, legoProv, dnsOpts...)
	if err != nil {
		return rec, errors.New(redactSecrets(err.Error(), openedSecrets))
	}

	rec, err = m.db.InstallCustomCertificate(ctx, sc, domainID, certPEM, keyPEM, m.opt.ACMERoots, m.seal, m.open, actorID)
	if err != nil {
		return rec, err
	}
	_ = m.db.SetSiteACMEMode(ctx, sc, domainID, "dns01")
	m.Kick()
	return rec, nil
}

func buildDNS01SANs(origin string, aliases []string, wildcard bool) []string {
	if wildcard {
		return []string{origin, "*." + origin}
	}
	sans := []string{origin}
	for _, a := range aliases {
		a = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(a), "."))
		if a == "" || slices.Contains(sans, a) {
			continue
		}
		if a == origin || strings.HasSuffix(a, "."+origin) {
			sans = append(sans, a)
		}
	}
	return sans
}
