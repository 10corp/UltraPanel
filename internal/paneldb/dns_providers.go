package paneldb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/dnsprov"
	"github.com/10corp/ultrapanel/internal/dnszone"
)

// DNSProviderError is a user-facing validation or policy error for DNS providers.
type DNSProviderError string

func (e DNSProviderError) Error() string { return string(e) }

// DNSProviderSecretAAD returns the AES-256-GCM AAD context binding sealed credentials to one profile UUID.
func DNSProviderSecretAAD(profileID string) []byte {
	return fmt.Appendf(nil, "dns_provider_profile:%s", profileID)
}

// DNSProviderProfile represents one persisted DNS provider credential profile with masked secrets.
type DNSProviderProfile struct {
	ID            string            `json:"id"`
	OwnerScope    string            `json:"owner_scope"` // admin | reseller | account
	ResellerID    string            `json:"reseller_id,omitempty"`
	AccountID     string            `json:"account_id,omitempty"`
	OwnerLabel    string            `json:"owner_label,omitempty"`
	Provider      string            `json:"provider"`
	DisplayName   string            `json:"display_name"`
	IsDefault     bool              `json:"is_default"`
	Config        map[string]string `json:"config"`
	MaskedSecrets map[string]string `json:"masked_secrets"`
	KeyHint       string            `json:"key_hint"`
	Status        string            `json:"status"`
	LastError     string            `json:"last_error,omitempty"`
	LastCheckedAt *time.Time        `json:"last_checked_at,omitempty"`
	InUseCount    int               `json:"in_use_count"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

// DNSProviderProfileInput defines parameters for creating a DNS provider profile.
type DNSProviderProfileInput struct {
	OwnerScope  string // "" infers from caller Scope
	ResellerID  string
	AccountID   string
	Provider    string
	DisplayName string
	IsDefault   bool
	Credentials map[string]string // mixed secret + non-secret inputs; split & encrypted before INSERT
}

// ResolvedDNSProvider describes the effective active DNS backend resolved for a zone/domain.
type ResolvedDNSProvider struct {
	Source      string // zone_profile | domain_profile | account_default | reseller_default | admin_default | local_override | builtin
	Mode        string // inherit | profile | local
	ProfileID   string // empty when powerdns-local
	Provider    string // e.g. "cloudflare", "route53", or "powerdns-local"
	DisplayName string
	Config      map[string]string
	SecretEnc   []byte
	Nameservers []string
}

// EffectiveDNSProviderSummary is safe to display to site/zone owners without revealing external account secrets.
type EffectiveDNSProviderSummary struct {
	Mode          string
	ProfileID     string
	Provider      string
	DisplayName   string
	InheritedFrom string // "" if explicit override
}

func resolveOwnerForCreate(ctx context.Context, tx pgx.Tx, sc Scope, in *DNSProviderProfileInput) (scopeName string, resID, acctID *string, err error) {
	scopeName = strings.TrimSpace(in.OwnerScope)
	switch {
	case sc.IsAll():
		if scopeName == "" {
			scopeName = "admin"
		}
	case sc.reseller != "":
		if scopeName == "" {
			scopeName = "reseller"
		}
	case sc.account != "":
		scopeName = "account"
	default:
		return "", nil, nil, ErrNotFound
	}

	switch scopeName {
	case "admin":
		if !sc.IsAll() {
			return "", nil, nil, DNSProviderError("Only server administrators can create global DNS provider profiles.")
		}
		return "admin", nil, nil, nil
	case "reseller":
		rid := strings.TrimSpace(in.ResellerID)
		if rid == "" {
			rid = sc.reseller
		}
		if !reUUID.MatchString(rid) || (!sc.IsAll() && rid != sc.reseller) {
			return "", nil, nil, ErrNotFound
		}
		return "reseller", &rid, nil, nil
	case "account":
		aid := strings.TrimSpace(in.AccountID)
		if aid == "" {
			aid = sc.account
		}
		if !reUUID.MatchString(aid) {
			return "", nil, nil, ErrNotFound
		}
		if _, _, err := lockAccount(ctx, tx, sc, aid); err != nil {
			return "", nil, nil, err
		}
		return "account", nil, &aid, nil
	default:
		return "", nil, nil, DNSProviderError("Invalid owner scope.")
	}
}

func buildMaskedProfileSecrets(providerID string, cfg map[string]string, keyHint string) map[string]string {
	meta, ok := dnsprov.Get(providerID)
	if !ok {
		return nil
	}
	masked := map[string]string{}
	for _, f := range meta.Fields {
		if f.Kind == "secret" {
			if keyHint != "" {
				masked[f.Name] = keyHint
			}
		} else if v, exists := cfg[f.Name]; exists && v != "" {
			masked[f.Name] = v
		}
	}
	return masked
}

// CreateDNSProviderProfile validates, envelope-encrypts, and persists a DNS provider profile.
func (db *DB) CreateDNSProviderProfile(ctx context.Context, sc Scope, in DNSProviderProfileInput, seal Sealer) (DNSProviderProfile, error) {
	var out DNSProviderProfile
	if seal == nil {
		return out, errors.New("paneldb: missing KEK sealer")
	}
	display := strings.TrimSpace(in.DisplayName)
	if display == "" || len(display) > 80 || strings.ContainsAny(display, "\r\n\x00") {
		return out, DNSProviderError("Profile name must be 1 to 80 characters.")
	}
	provID := strings.ToLower(strings.TrimSpace(in.Provider))
	if provID == "" || provID == dnsprov.BuiltinPowerDNSID {
		return out, DNSProviderError("Select an external DNS provider.")
	}
	nonSec, secMap, hint, err := dnsprov.SplitAndValidateCredentials(provID, in.Credentials, dnsprov.Options{})
	if err != nil {
		return out, DNSProviderError(err.Error())
	}

	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		ownerScope, resID, acctID, err := resolveOwnerForCreate(ctx, tx, sc, &in)
		if err != nil {
			return err
		}
		var profileUUID string
		if err := tx.QueryRow(ctx, `SELECT uuidv7()::text`).Scan(&profileUUID); err != nil {
			return err
		}
		secJSON, _ := json.Marshal(secMap)
		sealed, serr := seal(secJSON, DNSProviderSecretAAD(profileUUID))
		clear(secJSON)
		for k := range secMap {
			secMap[k] = ""
		}
		if serr != nil {
			return serr
		}
		cfgJSON, _ := json.Marshal(nonSec)

		if in.IsDefault {
			if err := clearDefaultProfileTx(ctx, tx, ownerScope, resID, acctID); err != nil {
				return err
			}
		}

		var resScan, acctScan *string
		err = tx.QueryRow(ctx, `
			INSERT INTO public.dns_provider_profiles
			       (id, owner_scope, reseller_id, account_id, provider, display_name, is_default, config, secret_enc, key_hint)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			RETURNING id::text, owner_scope, reseller_id::text, account_id::text, provider, display_name,
			          is_default, status, last_error, last_checked_at, created_at, updated_at`,
			profileUUID, ownerScope, resID, acctID, provID, display, in.IsDefault, cfgJSON, sealed, hint).
			Scan(&out.ID, &out.OwnerScope, &resScan, &acctScan, &out.Provider, &out.DisplayName,
				&out.IsDefault, &out.Status, &out.LastError, &out.LastCheckedAt, &out.CreatedAt, &out.UpdatedAt)
		if err != nil {
			return mapConflict(err)
		}
		out.ResellerID = deref(resScan)
		out.AccountID = deref(acctScan)
		out.Config = nonSec
		out.KeyHint = hint
		out.MaskedSecrets = buildMaskedProfileSecrets(provID, nonSec, hint)
		return nil
	})
	return out, err
}

func clearDefaultProfileTx(ctx context.Context, tx pgx.Tx, ownerScope string, resID, acctID *string) error {
	switch ownerScope {
	case "admin":
		_, err := tx.Exec(ctx, `
			UPDATE public.dns_provider_profiles
			   SET is_default = false, updated_at = now()
			 WHERE owner_scope = 'admin' AND is_default AND deleted_at IS NULL`)
		return err
	case "reseller":
		_, err := tx.Exec(ctx, `
			UPDATE public.dns_provider_profiles
			   SET is_default = false, updated_at = now()
			 WHERE owner_scope = 'reseller' AND reseller_id = $1 AND is_default AND deleted_at IS NULL`, *resID)
		return err
	case "account":
		_, err := tx.Exec(ctx, `
			UPDATE public.dns_provider_profiles
			   SET is_default = false, updated_at = now()
			 WHERE owner_scope = 'account' AND account_id = $1 AND is_default AND deleted_at IS NULL`, *acctID)
		return err
	}
	return nil
}

// ListDNSProviderProfiles returns all provider profiles visible under sc with masked secret hints.
func (db *DB) ListDNSProviderProfiles(ctx context.Context, sc Scope) ([]DNSProviderProfile, error) {
	var out []DNSProviderProfile
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT dp.id::text, dp.owner_scope, coalesce(dp.reseller_id::text, ''), coalesce(dp.account_id::text, ''),
			       CASE
			         WHEN dp.owner_scope = 'admin' THEN 'Global / Admin'
			         WHEN dp.owner_scope = 'reseller' THEN coalesce(rp.username, 'Reseller')
			         ELSE coalesce(ap.username, 'Account')
			       END,
			       dp.provider, dp.display_name, dp.is_default, dp.config, dp.key_hint,
			       dp.status, dp.last_error, dp.last_checked_at,
			       (SELECT count(*) FROM public.dns_zones z WHERE z.provider_profile_id = dp.id AND z.deleted_at IS NULL),
			       dp.created_at, dp.updated_at
			  FROM public.dns_provider_profiles dp
			  LEFT JOIN public.principals rp ON rp.id = dp.reseller_id
			  LEFT JOIN public.accounts a ON a.id = dp.account_id
			  LEFT JOIN public.principals ap ON ap.id = a.principal_id
			 WHERE dp.deleted_at IS NULL
			 ORDER BY dp.owner_scope, dp.is_default DESC, dp.display_name`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (DNSProviderProfile, error) {
			var p DNSProviderProfile
			var rawCfg []byte
			if err := r.Scan(&p.ID, &p.OwnerScope, &p.ResellerID, &p.AccountID, &p.OwnerLabel,
				&p.Provider, &p.DisplayName, &p.IsDefault, &rawCfg, &p.KeyHint,
				&p.Status, &p.LastError, &p.LastCheckedAt, &p.InUseCount,
				&p.CreatedAt, &p.UpdatedAt); err != nil {
				return p, err
			}
			_ = json.Unmarshal(rawCfg, &p.Config)
			if p.Config == nil {
				p.Config = map[string]string{}
			}
			p.MaskedSecrets = buildMaskedProfileSecrets(p.Provider, p.Config, p.KeyHint)
			return p, nil
		})
		return err
	})
	return out, err
}

// GetDNSProviderCredentials loads and decrypts one provider profile strictly within sc.
func (db *DB) GetDNSProviderCredentials(ctx context.Context, sc Scope, profileID string, open Opener) (DNSProviderProfile, map[string]string, error) {
	var prof DNSProviderProfile
	var creds map[string]string
	if !reUUID.MatchString(profileID) {
		return prof, nil, ErrNotFound
	}
	if open == nil {
		return prof, nil, errors.New("paneldb: missing KEK opener")
	}
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		var rawCfg, sealed []byte
		err := tx.QueryRow(ctx, `
			SELECT id::text, owner_scope, coalesce(reseller_id::text, ''), coalesce(account_id::text, ''),
			       provider, display_name, is_default, config, secret_enc, key_hint,
			       status, last_error, last_checked_at, created_at, updated_at
			  FROM public.dns_provider_profiles
			 WHERE id = $1 AND deleted_at IS NULL`, profileID).
			Scan(&prof.ID, &prof.OwnerScope, &prof.ResellerID, &prof.AccountID,
				&prof.Provider, &prof.DisplayName, &prof.IsDefault, &rawCfg, &sealed, &prof.KeyHint,
				&prof.Status, &prof.LastError, &prof.LastCheckedAt, &prof.CreatedAt, &prof.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_ = json.Unmarshal(rawCfg, &prof.Config)
		if prof.Config == nil {
			prof.Config = map[string]string{}
		}
		plain, oerr := open(sealed, DNSProviderSecretAAD(prof.ID))
		if oerr != nil {
			return oerr
		}
		defer clear(plain)
		sec := map[string]string{}
		if jerr := json.Unmarshal(plain, &sec); jerr != nil {
			return jerr
		}
		creds = make(map[string]string, len(prof.Config)+len(sec))
		for k, v := range prof.Config {
			creds[k] = v
		}
		for k, v := range sec {
			creds[k] = v
			sec[k] = ""
		}
		prof.MaskedSecrets = buildMaskedProfileSecrets(prof.Provider, prof.Config, prof.KeyHint)
		return nil
	})
	return prof, creds, err
}

// RotateDNSProviderProfile updates non-secret config fields and optionally rotates secret fields,
// re-sealing the entire secret envelope with a fresh DEK and nonce.
func (db *DB) RotateDNSProviderProfile(ctx context.Context, sc Scope, profileID, displayName string, updates map[string]string, seal Sealer, open Opener) (DNSProviderProfile, error) {
	var out DNSProviderProfile
	if !reUUID.MatchString(profileID) {
		return out, ErrNotFound
	}
	if seal == nil || open == nil {
		return out, errors.New("paneldb: missing KEK sealer/opener")
	}
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var ownerScope, resID, acctID, provID, curDisplay, curHint string
		var rawCfg, sealed []byte
		err := tx.QueryRow(ctx, `
			SELECT owner_scope, coalesce(reseller_id::text, ''), coalesce(account_id::text, ''),
			       provider, display_name, config, secret_enc, key_hint
			  FROM public.dns_provider_profiles
			 WHERE id = $1 AND deleted_at IS NULL FOR UPDATE`, profileID).
			Scan(&ownerScope, &resID, &acctID, &provID, &curDisplay, &rawCfg, &sealed, &curHint)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !profileWritableBy(sc, ownerScope, resID) {
			return ErrNotFound
		}
		if displayName = strings.TrimSpace(displayName); displayName == "" {
			displayName = curDisplay
		}
		if len(displayName) > 80 || strings.ContainsAny(displayName, "\r\n\x00") {
			return DNSProviderError("Profile name must be 1 to 80 characters.")
		}

		curCfg := map[string]string{}
		_ = json.Unmarshal(rawCfg, &curCfg)
		plain, oerr := open(sealed, DNSProviderSecretAAD(profileID))
		if oerr != nil {
			return oerr
		}
		defer clear(plain)
		curSec := map[string]string{}
		_ = json.Unmarshal(plain, &curSec)

		merged := map[string]string{}
		for k, v := range curCfg {
			merged[k] = v
		}
		for k, v := range curSec {
			merged[k] = v
		}
		meta, ok := dnsprov.Get(provID)
		if !ok {
			return DNSProviderError("Unknown provider.")
		}
		isSecret := map[string]bool{}
		for _, f := range meta.Fields {
			isSecret[f.Name] = f.Kind == "secret"
		}
		for k, v := range updates {
			val := strings.TrimSpace(v)
			// Leaving a secret field blank preserves existing secret unless replaced.
			if isSecret[k] && val == "" {
				continue
			}
			merged[k] = val
		}

		nonSec, secMap, hint, verr := dnsprov.SplitAndValidateCredentials(provID, merged, dnsprov.Options{})
		for k := range merged {
			merged[k] = ""
		}
		for k := range curSec {
			curSec[k] = ""
		}
		if verr != nil {
			return DNSProviderError(verr.Error())
		}

		secJSON, _ := json.Marshal(secMap)
		newSealed, serr := seal(secJSON, DNSProviderSecretAAD(profileID))
		clear(secJSON)
		for k := range secMap {
			secMap[k] = ""
		}
		if serr != nil {
			return serr
		}
		newCfgJSON, _ := json.Marshal(nonSec)

		err = tx.QueryRow(ctx, `
			UPDATE public.dns_provider_profiles
			   SET display_name = $2, config = $3, secret_enc = $4, key_hint = $5,
			       status = 'active', last_error = '', updated_at = now()
			 WHERE id = $1
			RETURNING id::text, owner_scope, coalesce(reseller_id::text, ''), coalesce(account_id::text, ''),
			          provider, display_name, is_default, status, last_error, last_checked_at, created_at, updated_at`,
			profileID, displayName, newCfgJSON, newSealed, hint).
			Scan(&out.ID, &out.OwnerScope, &out.ResellerID, &out.AccountID,
				&out.Provider, &out.DisplayName, &out.IsDefault, &out.Status, &out.LastError,
				&out.LastCheckedAt, &out.CreatedAt, &out.UpdatedAt)
		if err != nil {
			return mapConflict(err)
		}
		out.Config = nonSec
		out.KeyHint = hint
		out.MaskedSecrets = buildMaskedProfileSecrets(provID, nonSec, hint)
		return nil
	})
	return out, err
}

func profileWritableBy(sc Scope, ownerScope, resID string) bool {
	if sc.IsAll() {
		return true
	}
	if sc.reseller != "" {
		return ownerScope == "account" || (ownerScope == "reseller" && resID == sc.reseller)
	}
	return ownerScope == "account"
}

// SetDefaultDNSProviderProfile promotes profileID as default for its owner scope and re-queues inheriting zones.
func (db *DB) SetDefaultDNSProviderProfile(ctx context.Context, sc Scope, profileID string) error {
	if !reUUID.MatchString(profileID) {
		return ErrNotFound
	}
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var ownerScope, resID, acctID string
		err := tx.QueryRow(ctx, `
			SELECT owner_scope, coalesce(reseller_id::text, ''), coalesce(account_id::text, '')
			  FROM public.dns_provider_profiles
			 WHERE id = $1 AND deleted_at IS NULL FOR UPDATE`, profileID).
			Scan(&ownerScope, &resID, &acctID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !profileWritableBy(sc, ownerScope, resID) {
			return ErrNotFound
		}
		var rp, ap *string
		if resID != "" {
			rp = &resID
		}
		if acctID != "" {
			ap = &acctID
		}
		if err := clearDefaultProfileTx(ctx, tx, ownerScope, rp, ap); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE public.dns_provider_profiles SET is_default = true, updated_at = now() WHERE id = $1`, profileID); err != nil {
			return err
		}
		return bumpZonesForDefaultChangeTx(ctx, tx, ownerScope, resID, acctID)
	})
}

func bumpZonesForDefaultChangeTx(ctx context.Context, tx pgx.Tx, ownerScope, resID, acctID string) error {
	var q string
	var args []any
	switch ownerScope {
	case "admin":
		q = `SELECT z.id::text FROM public.dns_zones z WHERE z.deleted_at IS NULL AND z.provider_mode = 'inherit'`
	case "reseller":
		q = `SELECT z.id::text FROM public.dns_zones z JOIN public.accounts a ON a.id = z.account_id WHERE z.deleted_at IS NULL AND z.provider_mode = 'inherit' AND a.reseller_id = $1`
		args = append(args, resID)
	case "account":
		q = `SELECT z.id::text FROM public.dns_zones z WHERE z.deleted_at IS NULL AND z.provider_mode = 'inherit' AND z.account_id = $1`
		args = append(args, acctID)
	}
	rows, err := tx.Query(ctx, q, args...)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, zid := range ids {
		c, cerr := zoneChange(ctx, tx, zid)
		if cerr != nil {
			continue
		}
		if _, berr := Bump(ctx, tx, c); berr != nil {
			return berr
		}
	}
	return nil
}

// DeleteDNSProviderProfile wipes encrypted credentials, soft-deletes the profile,
// and reverts attached zones/domains back to inherit mode cleanly.
func (db *DB) DeleteDNSProviderProfile(ctx context.Context, sc Scope, profileID string) error {
	if !reUUID.MatchString(profileID) {
		return ErrNotFound
	}
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var ownerScope, resID string
		err := tx.QueryRow(ctx, `
			SELECT owner_scope, coalesce(reseller_id::text, '')
			  FROM public.dns_provider_profiles
			 WHERE id = $1 AND deleted_at IS NULL FOR UPDATE`, profileID).Scan(&ownerScope, &resID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !profileWritableBy(sc, ownerScope, resID) {
			return ErrNotFound
		}

		// Identify zones directly bound to this profile before clearing it.
		rows, err := tx.Query(ctx, `SELECT id::text FROM public.dns_zones WHERE provider_profile_id = $1 AND deleted_at IS NULL`, profileID)
		if err != nil {
			return err
		}
		zoneIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}

		if _, err := tx.Exec(ctx, `
			UPDATE public.domains
			   SET dns_provider_mode = 'inherit', dns_provider_profile_id = NULL
			 WHERE dns_provider_profile_id = $1`, profileID); err != nil {
			return err
		}
		for _, zid := range zoneIDs {
			var fallbackNode string
			if err := findReadyDNSNodeTx(ctx, tx, &fallbackNode); err == nil && fallbackNode != "" {
				_, _ = tx.Exec(ctx, `
					UPDATE public.dns_zones
					   SET provider_mode = 'inherit', provider_profile_id = NULL, node_id = coalesce(node_id, $2::uuid)
					 WHERE id = $1`, zid, fallbackNode)
			} else {
				_, _ = tx.Exec(ctx, `
					UPDATE public.dns_zones
					   SET provider_mode = 'inherit', provider_profile_id = NULL
					 WHERE id = $1`, zid)
			}
			if c, cerr := zoneChange(ctx, tx, zid); cerr == nil {
				_, _ = Bump(ctx, tx, c)
			}
		}

		_, err = tx.Exec(ctx, `
			UPDATE public.dns_provider_profiles
			   SET deleted_at = now(), is_default = false, secret_enc = '\x'::bytea, key_hint = '', updated_at = now()
			 WHERE id = $1`, profileID)
		return err
	})
}

func findReadyDNSNodeTx(ctx context.Context, tx pgx.Tx, nodeID *string) error {
	return tx.QueryRow(ctx, `
		(SELECT node_id::text, 0 FROM public.dns_zones WHERE deleted_at IS NULL AND node_id IS NOT NULL ORDER BY created_at DESC LIMIT 1)
		UNION ALL
		(SELECT id::text, 1 FROM public.nodes WHERE 'dns' = ANY(roles) AND status = 'ready' ORDER BY created_at LIMIT 1)
		ORDER BY 2 LIMIT 1`).Scan(nodeID, new(int))
}

// UpdateDNSProviderStatus records the outcome of credential validation or sync without exposing secrets.
func (db *DB) UpdateDNSProviderStatus(ctx context.Context, profileID string, syncErr error) error {
	if !reUUID.MatchString(profileID) {
		return nil
	}
	status, msg := "active", ""
	if syncErr != nil {
		status = "error"
		msg = syncErr.Error()
		if len(msg) > 300 {
			msg = msg[:300]
		}
	}
	return db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE public.dns_provider_profiles
			   SET status = $2, last_error = $3, last_checked_at = now(), updated_at = now()
			 WHERE id = $1 AND deleted_at IS NULL`, profileID, status, msg)
		return err
	})
}

// SetZoneDNSProvider sets a per-zone / per-domain DNS provider override:
// mode = "inherit" (use inheritance chain), "local" (pin built-in PowerDNS), or "profile" (use profileID).
func (db *DB) SetZoneDNSProvider(ctx context.Context, sc Scope, zoneID, mode, profileID string) error {
	if !reUUID.MatchString(zoneID) {
		return ErrNotFound
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "inherit" && mode != "local" && mode != "profile" {
		return DNSProviderError("Select Inherit Default, Built-in PowerDNS, or an external provider profile.")
	}
	if mode == "profile" && !reUUID.MatchString(profileID) {
		return DNSProviderError("Select a valid DNS provider profile.")
	}
	if mode != "profile" {
		profileID = ""
	}

	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if _, err := lockZone(ctx, tx, sc, zoneID); err != nil {
			return err
		}
		var domainID, acctID string
		var resID *string
		var curNodeID *string
		if err := tx.QueryRow(ctx, `
			SELECT z.domain_id::text, z.account_id::text, a.reseller_id::text, z.node_id::text
			  FROM public.dns_zones z JOIN public.accounts a ON a.id = z.account_id
			 WHERE z.id = $1`, zoneID).Scan(&domainID, &acctID, &resID, &curNodeID); err != nil {
			return err
		}

		var profArg *string
		if mode == "profile" {
			if err := verifyAssignableProfileTx(ctx, tx, sc, profileID, acctID, deref(resID)); err != nil {
				return err
			}
			profArg = &profileID
		}

		if err := assignZoneProviderTx(ctx, tx, zoneID, acctID, deref(resID), mode, profArg, curNodeID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE public.domains
			   SET dns_provider_mode = $2, dns_provider_profile_id = $3
			 WHERE id = $1`, domainID, mode, profArg); err != nil {
			return err
		}
		return nil
	})
}

func assignZoneProviderTx(ctx context.Context, tx pgx.Tx, zoneID, acctID, resID, mode string, profArg, curNodeID *string) error {
	effectiveProvider := dnsprov.BuiltinPowerDNSID
	if mode == "profile" {
		effectiveProvider = "external"
	} else if mode == "inherit" {
		res, err := resolveInheritanceTx(ctx, tx, acctID, resID, "inherit", "")
		if err != nil {
			return err
		}
		effectiveProvider = res.Provider
	}
	nextNodeID := curNodeID
	if effectiveProvider == dnsprov.BuiltinPowerDNSID {
		if nextNodeID == nil || *nextNodeID == "" {
			var found string
			if err := findReadyDNSNodeTx(ctx, tx, &found); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNoDNSNode
				}
				return err
			}
			nextNodeID = &found
		}
	} else {
		nextNodeID = nil
	}
	if _, err := tx.Exec(ctx, `
		UPDATE public.dns_zones
		   SET provider_mode = $2, provider_profile_id = $3, node_id = $4
		 WHERE id = $1`, zoneID, mode, profArg, nextNodeID); err != nil {
		return err
	}
	c, err := zoneChange(ctx, tx, zoneID)
	if err != nil {
		return err
	}
	_, err = Bump(ctx, tx, c)
	return err
}

func verifyAssignableProfileTx(ctx context.Context, tx pgx.Tx, sc Scope, profileID, targetAcctID, targetResellerID string) error {
	var ownerScope, resID, acctID string
	err := tx.QueryRow(ctx, `
		SELECT owner_scope, coalesce(reseller_id::text, ''), coalesce(account_id::text, '')
		  FROM public.dns_provider_profiles
		 WHERE id = $1 AND deleted_at IS NULL`, profileID).Scan(&ownerScope, &resID, &acctID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	switch ownerScope {
	case "admin":
		if !sc.IsAll() {
			return ErrNotFound
		}
	case "reseller":
		if !sc.IsAll() && (sc.reseller == "" || resID != sc.reseller) {
			return ErrNotFound
		}
		if targetResellerID != "" && resID != targetResellerID && !sc.IsAll() {
			return ErrNotFound
		}
	case "account":
		if acctID != targetAcctID {
			return ErrNotFound
		}
	}
	return nil
}

// EffectiveZoneProviderSummary returns non-secret active provider display metadata for a zone.
func (db *DB) EffectiveZoneProviderSummary(ctx context.Context, zoneID string) (EffectiveDNSProviderSummary, error) {
	var sum EffectiveDNSProviderSummary
	if !reUUID.MatchString(zoneID) {
		return sum, ErrNotFound
	}
	err := db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var acctID, mode string
		var resID, profID *string
		err := tx.QueryRow(ctx, `
			SELECT z.account_id::text, a.reseller_id::text, z.provider_mode, z.provider_profile_id::text
			  FROM public.dns_zones z JOIN public.accounts a ON a.id = z.account_id
			 WHERE z.id = $1 AND z.deleted_at IS NULL`, zoneID).Scan(&acctID, &resID, &mode, &profID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		resolved, err := resolveInheritanceTx(ctx, tx, acctID, deref(resID), mode, deref(profID))
		if err != nil {
			return err
		}
		sum = summarizeResolved(resolved, mode)
		return nil
	})
	return sum, err
}

func summarizeResolved(res ResolvedDNSProvider, mode string) EffectiveDNSProviderSummary {
	sum := EffectiveDNSProviderSummary{
		Mode:        mode,
		ProfileID:   res.ProfileID,
		Provider:    res.Provider,
		DisplayName: res.DisplayName,
	}
	switch res.Source {
	case "account_default":
		sum.InheritedFrom = "Account default"
	case "reseller_default":
		sum.InheritedFrom = "Reseller default"
	case "admin_default":
		sum.InheritedFrom = "Server default"
	case "builtin":
		sum.DisplayName = "UltraPanel Local PowerDNS"
		sum.InheritedFrom = "Built-in default"
	case "local_override":
		sum.DisplayName = "UltraPanel Local PowerDNS"
	}
	return sum
}

func isProxiedDNSProvider(res ResolvedDNSProvider) bool {
	if res.Config == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(res.Config["proxied"]), "true")
}

// ResolveDNSZoneProvider resolves full sealed credentials and settings for a dns_zones row (server-side only, including soft-deleted zones awaiting external DeleteZone).
func (db *DB) ResolveDNSZoneProvider(ctx context.Context, zoneID string) (ResolvedDNSProvider, error) {
	var out ResolvedDNSProvider
	if !reUUID.MatchString(zoneID) {
		return out, ErrNotFound
	}
	err := db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var acctID, mode string
		var resID, profID *string
		err := tx.QueryRow(ctx, `
			SELECT z.account_id::text, a.reseller_id::text, z.provider_mode, z.provider_profile_id::text
			  FROM public.dns_zones z JOIN public.accounts a ON a.id = z.account_id
			 WHERE z.id = $1`, zoneID).Scan(&acctID, &resID, &mode, &profID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		out, err = resolveInheritanceTx(ctx, tx, acctID, deref(resID), mode, deref(profID))
		return err
	})
	return out, err
}

// ResolveDomainDNSProvider resolves the effective DNS provider (including zone override if present) for a domainID.
func (db *DB) ResolveDomainDNSProvider(ctx context.Context, domainID string) (origin string, res ResolvedDNSProvider, err error) {
	if !reUUID.MatchString(domainID) {
		return "", res, ErrNotFound
	}
	err = db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var acctID, domMode string
		var resID, domProfID *string
		var zoneMode, zoneProfID *string
		err := tx.QueryRow(ctx, `
			SELECT d.name, d.account_id::text, a.reseller_id::text,
			       d.dns_provider_mode, d.dns_provider_profile_id::text,
			       z.provider_mode, z.provider_profile_id::text
			  FROM public.domains d
			  JOIN public.accounts a ON a.id = d.account_id
			  LEFT JOIN public.dns_zones z ON z.domain_id = d.id AND z.deleted_at IS NULL
			 WHERE d.id = $1 AND d.deleted_at IS NULL`, domainID).
			Scan(&origin, &acctID, &resID, &domMode, &domProfID, &zoneMode, &zoneProfID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		mode, profID := domMode, deref(domProfID)
		if zoneMode != nil && (*zoneMode != "inherit" || zoneProfID != nil) {
			mode = *zoneMode
			profID = deref(zoneProfID)
		}
		res, err = resolveInheritanceTx(ctx, tx, acctID, deref(resID), mode, profID)
		return err
	})
	return origin, res, err
}

func resolveInheritanceTx(ctx context.Context, tx pgx.Tx, acctID, resID, mode, explicitProfileID string) (ResolvedDNSProvider, error) {
	if mode == "" {
		mode = "inherit"
	}
	out := ResolvedDNSProvider{
		Source:      "builtin",
		Mode:        mode,
		Provider:    dnsprov.BuiltinPowerDNSID,
		DisplayName: "UltraPanel Local PowerDNS",
	}
	if mode == "local" {
		out.Source = "local_override"
		return out, nil
	}
	loadByID := func(pid, src string) (ResolvedDNSProvider, bool, error) {
		var r ResolvedDNSProvider
		var rawCfg []byte
		err := tx.QueryRow(ctx, `
			SELECT id::text, provider, display_name, config, secret_enc
			  FROM public.dns_provider_profiles
			 WHERE id = $1 AND deleted_at IS NULL`, pid).
			Scan(&r.ProfileID, &r.Provider, &r.DisplayName, &rawCfg, &r.SecretEnc)
		if errors.Is(err, pgx.ErrNoRows) {
			return r, false, nil
		}
		if err != nil {
			return r, false, err
		}
		_ = json.Unmarshal(rawCfg, &r.Config)
		r.Nameservers = defaultProviderNameservers(r.Provider, r.Config)
		r.Source = src
		r.Mode = mode
		return r, true, nil
	}

	if explicitProfileID != "" {
		if r, ok, err := loadByID(explicitProfileID, "zone_profile"); err != nil {
			return out, err
		} else if ok {
			return r, nil
		}
	}

	// Inheritance order: account default -> reseller default -> admin default -> builtin powerdns-local.
	tryDefault := func(scopeName, ownerID, src string) (ResolvedDNSProvider, bool, error) {
		var r ResolvedDNSProvider
		var rawCfg []byte
		var err error
		switch scopeName {
		case "account":
			err = tx.QueryRow(ctx, `
				SELECT id::text, provider, display_name, config, secret_enc
				  FROM public.dns_provider_profiles
				 WHERE owner_scope = 'account' AND account_id = $1 AND is_default AND deleted_at IS NULL LIMIT 1`, ownerID).
				Scan(&r.ProfileID, &r.Provider, &r.DisplayName, &rawCfg, &r.SecretEnc)
		case "reseller":
			if ownerID == "" {
				return r, false, nil
			}
			err = tx.QueryRow(ctx, `
				SELECT id::text, provider, display_name, config, secret_enc
				  FROM public.dns_provider_profiles
				 WHERE owner_scope = 'reseller' AND reseller_id = $1 AND is_default AND deleted_at IS NULL LIMIT 1`, ownerID).
				Scan(&r.ProfileID, &r.Provider, &r.DisplayName, &rawCfg, &r.SecretEnc)
		case "admin":
			err = tx.QueryRow(ctx, `
				SELECT id::text, provider, display_name, config, secret_enc
				  FROM public.dns_provider_profiles
				 WHERE owner_scope = 'admin' AND is_default AND deleted_at IS NULL LIMIT 1`).
				Scan(&r.ProfileID, &r.Provider, &r.DisplayName, &rawCfg, &r.SecretEnc)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return r, false, nil
		}
		if err != nil {
			return r, false, err
		}
		_ = json.Unmarshal(rawCfg, &r.Config)
		r.Nameservers = defaultProviderNameservers(r.Provider, r.Config)
		r.Source = src
		r.Mode = mode
		return r, true, nil
	}

	for _, step := range [][3]string{
		{"account", acctID, "account_default"},
		{"reseller", resID, "reseller_default"},
		{"admin", "", "admin_default"},
	} {
		if r, ok, err := tryDefault(step[0], step[1], step[2]); err != nil {
			return out, err
		} else if ok {
			return r, nil
		}
	}
	return out, nil
}

// LocalDNS01Backend returns a dnsprov.LocalBackend backed by PostgreSQL dns_zones/dns_records
// + outbox delivery for domainID when using UltraPanel's built-in powerdns-local provider.
func (db *DB) LocalDNS01Backend(domainID string) dnsprov.LocalBackend {
	return &panelLocalDNSBackend{db: db, domainID: domainID}
}

type panelLocalDNSBackend struct {
	db       *DB
	domainID string
}

func (b *panelLocalDNSBackend) EnsureZone(_ context.Context, _ string, _ []string) error { return nil }
func (b *panelLocalDNSBackend) DeleteZone(_ context.Context, _ string) error             { return nil }
func (b *panelLocalDNSBackend) Nameservers(_ context.Context, _ string) ([]string, error) {
	return nil, nil
}

func (b *panelLocalDNSBackend) ListRecords(ctx context.Context, origin string) ([]dnszone.Record, error) {
	var out []dnszone.Record
	err := b.db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var zoneID string
		if err := tx.QueryRow(ctx, `
			SELECT z.id::text FROM public.dns_zones z JOIN public.domains d ON d.id = z.domain_id
			 WHERE z.domain_id = $1 AND d.name = $2 AND z.deleted_at IS NULL`, b.domainID, origin).Scan(&zoneID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return dnsprov.ErrZoneNotFound
			}
			return err
		}
		rs, err := zoneRecords(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		out = plain(rs)
		return nil
	})
	return out, err
}

func (b *panelLocalDNSBackend) UpsertRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	return b.db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var zoneID string
		if err := tx.QueryRow(ctx, `
			SELECT z.id::text FROM public.dns_zones z JOIN public.domains d ON d.id = z.domain_id
			 WHERE z.domain_id = $1 AND d.name = $2 AND z.deleted_at IS NULL FOR UPDATE OF z`, b.domainID, origin).Scan(&zoneID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return dnsprov.ErrZoneNotFound
			}
			return err
		}
		nr, err := dnszone.Normalize(origin, rec)
		if err != nil {
			return err
		}
		var exists bool
		_ = tx.QueryRow(ctx, `
			SELECT EXISTS(SELECT 1 FROM public.dns_records WHERE zone_id = $1 AND name = $2 AND type = $3 AND content = $4)`,
			zoneID, nr.Name, nr.Type, nr.Content).Scan(&exists)
		if exists {
			return nil
		}
		if err := insertRecord(ctx, tx, zoneID, nr); err != nil {
			return err
		}
		c, err := zoneChange(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		_, err = Bump(ctx, tx, c)
		return err
	})
}

func (b *panelLocalDNSBackend) DeleteRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	return b.db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var zoneID string
		if err := tx.QueryRow(ctx, `
			SELECT z.id::text FROM public.dns_zones z JOIN public.domains d ON d.id = z.domain_id
			 WHERE z.domain_id = $1 AND d.name = $2 AND z.deleted_at IS NULL FOR UPDATE OF z`, b.domainID, origin).Scan(&zoneID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		nr, err := dnszone.Normalize(origin, rec)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			DELETE FROM public.dns_records WHERE zone_id = $1 AND name = $2 AND type = $3 AND content = $4`,
			zoneID, nr.Name, nr.Type, nr.Content)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		c, err := zoneChange(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		_, err = Bump(ctx, tx, c)
		return err
	})
}

// ListZoneDesiredRecords loads normalized records and deleted status of one zone for provider sync.
func (db *DB) ListZoneDesiredRecords(ctx context.Context, zoneID string) (origin string, acctID string, deleted bool, recs []dnszone.Record, err error) {
	if !reUUID.MatchString(zoneID) {
		return "", "", false, nil, ErrNotFound
	}
	err = db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var deletedAt *time.Time
		err := tx.QueryRow(ctx, `
			SELECT d.name, z.account_id::text, z.deleted_at
			  FROM public.dns_zones z JOIN public.domains d ON d.id = z.domain_id
			 WHERE z.id = $1`, zoneID).Scan(&origin, &acctID, &deletedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		deleted = deletedAt != nil
		rs, err := zoneRecords(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		recs = plain(rs)
		return nil
	})
	return origin, acctID, deleted, recs, err
}

// PendingExternalDNSOutbox returns due KindDNSZone outbox items belonging to external DNS providers
// so cloud/RFC2136 zones still converge cleanly even when no local DNS node is ready.
func (db *DB) PendingExternalDNSOutbox(ctx context.Context, limit int) ([]OutboxItem, error) {
	if limit <= 0 {
		limit = 20
	}
	var out []OutboxItem
	err := db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT o.id, coalesce(o.node_id::text, ''), o.resource_kind, o.resource_id::text, o.generation, o.payload, o.secret_enc, o.attempts
			  FROM public.outbox o
			  JOIN public.dns_zones z ON z.id = o.resource_id AND o.resource_kind = 'dns_zone'
			  JOIN public.accounts a ON a.id = z.account_id
			 WHERE o.delivered_at IS NULL AND o.next_attempt_at <= now()
			   AND (
			     z.provider_profile_id IS NOT NULL
			     OR (z.provider_mode = 'inherit' AND EXISTS (
			       SELECT 1 FROM public.dns_provider_profiles dp
			        WHERE dp.deleted_at IS NULL AND dp.is_default
			          AND (
			            (dp.owner_scope = 'account' AND dp.account_id = a.id)
			            OR (dp.owner_scope = 'reseller' AND dp.reseller_id = a.reseller_id)
			            OR dp.owner_scope = 'admin'
			          )
			     ))
			   )
			 ORDER BY o.id LIMIT $1`, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (OutboxItem, error) {
			var it OutboxItem
			var kind string
			err := r.Scan(&it.ID, &it.NodeID, &kind, &it.ResourceID, &it.Generation, &it.Payload, &it.SecretEnc, &it.Attempts)
			it.Kind = Kind(kind)
			return it, err
		})
		return err
	})
	return out, err
}

// MarkExternalDNSOutboxResult records delivery or backoff for one claimed external DNS outbox item.
func (db *DB) MarkExternalDNSOutboxResult(ctx context.Context, itemID int64, attempts int, deliverErr error) error {
	return db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		if deliverErr == nil {
			_, err := tx.Exec(ctx, `UPDATE public.outbox SET delivered_at = now(), secret_enc = NULL, last_error = NULL WHERE id = $1`, itemID)
			return err
		}
		backoff := min(time.Duration(1<<min(attempts, 8))*time.Second, 5*time.Minute)
		_, err := tx.Exec(ctx, `
			UPDATE public.outbox SET attempts = attempts + 1, last_error = $2,
			       next_attempt_at = now() + make_interval(secs => $3)
			 WHERE id = $1`, itemID, deliverErr.Error(), backoff.Seconds())
		return err
	})
}

// IsExternal reports whether the resolved DNS provider delegates DNS to an external API/RFC2136 server
// instead of UltraPanel's built-in PowerDNS engine.
func (r ResolvedDNSProvider) IsExternal() bool {
	return r.Provider != "" && r.Provider != dnsprov.BuiltinPowerDNSID
}

func defaultProviderNameservers(provider string, cfg map[string]string) []string {
	if raw := strings.TrimSpace(cfg["nameservers"]); raw != "" {
		var out []string
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
			part = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(part)), ".")
			if part != "" {
				out = append(out, part)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	switch provider {
	case "digitalocean":
		return []string{"ns1.digitalocean.com", "ns2.digitalocean.com", "ns3.digitalocean.com"}
	case "hetzner":
		return []string{"hydrogen.ns.hetzner.com", "oxygen.ns.hetzner.com", "helium.ns.hetzner.de"}
	case "linode":
		return []string{"ns1.linode.com", "ns2.linode.com", "ns3.linode.com", "ns4.linode.com", "ns5.linode.com"}
	case "vultr":
		return []string{"ns1.vultr.com", "ns2.vultr.com"}
	default:
		return []string{"ns1.externaldns.invalid", "ns2.externaldns.invalid"}
	}
}

// EffectiveDomainProviderSummary returns non-secret effective DNS provider metadata for a domain/site.
func (db *DB) EffectiveDomainProviderSummary(ctx context.Context, sc Scope, domainID string) (EffectiveDNSProviderSummary, error) {
	var sum EffectiveDNSProviderSummary
	if !reUUID.MatchString(domainID) {
		return sum, ErrNotFound
	}
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		var acctID, domMode string
		var resID, domProfID, zoneMode, zoneProfID *string
		err := tx.QueryRow(ctx, `
			SELECT d.account_id::text, a.reseller_id::text, d.dns_provider_mode, d.dns_provider_profile_id::text,
			       z.provider_mode, z.provider_profile_id::text
			  FROM public.domains d
			  JOIN public.accounts a ON a.id = d.account_id
			  LEFT JOIN public.dns_zones z ON z.domain_id = d.id AND z.deleted_at IS NULL
			 WHERE d.id = $1 AND d.deleted_at IS NULL AND `+sc.where("d.account_id", 2),
			append([]any{domainID}, sc.args()...)...).
			Scan(&acctID, &resID, &domMode, &domProfID, &zoneMode, &zoneProfID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		mode, profID := domMode, deref(domProfID)
		if zoneMode != nil && (*zoneMode != "inherit" || zoneProfID != nil) {
			mode = *zoneMode
			profID = deref(zoneProfID)
		}
		resolved, err := resolveInheritanceTx(ctx, tx, acctID, deref(resID), mode, profID)
		if err != nil {
			return err
		}
		sum = summarizeResolved(resolved, mode)
		return nil
	})
	return sum, err
}

// SetDomainDNSProvider assigns a per-site/per-domain DNS provider override ("inherit", "local", or "profile"),
// synchronizes any active dns_zones row for that domain, and bumps the outbox for reconciliation.
func (db *DB) SetDomainDNSProvider(ctx context.Context, sc Scope, domainID, mode, profileID string) error {
	if !reUUID.MatchString(domainID) {
		return ErrNotFound
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "inherit" && mode != "local" && mode != "profile" {
		return DNSProviderError("Select Inherit Default, Built-in PowerDNS, or an external provider profile.")
	}
	if mode == "profile" && !reUUID.MatchString(profileID) {
		return DNSProviderError("Select a valid DNS provider profile.")
	}
	if mode != "profile" {
		profileID = ""
	}

	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var acctID string
		var resID *string
		err := tx.QueryRow(ctx, `
			SELECT d.account_id::text, a.reseller_id::text
			  FROM public.domains d JOIN public.accounts a ON a.id = d.account_id
			 WHERE d.id = $1 AND d.kind IN ('primary','addon') AND d.deleted_at IS NULL AND `+sc.where("d.account_id", 2)+`
			 FOR UPDATE OF d`, append([]any{domainID}, sc.args()...)...).
			Scan(&acctID, &resID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}

		var profArg *string
		if mode == "profile" {
			if err := verifyAssignableProfileTx(ctx, tx, sc, profileID, acctID, deref(resID)); err != nil {
				return err
			}
			profArg = &profileID
		}

		if _, err := tx.Exec(ctx, `
			UPDATE public.domains
			   SET dns_provider_mode = $2, dns_provider_profile_id = $3
			 WHERE id = $1`, domainID, mode, profArg); err != nil {
			return err
		}

		var zoneID string
		var curNodeID *string
		err = tx.QueryRow(ctx, `
			SELECT id::text, node_id::text
			  FROM public.dns_zones
			 WHERE domain_id = $1 AND deleted_at IS NULL FOR UPDATE`, domainID).Scan(&zoneID, &curNodeID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return assignZoneProviderTx(ctx, tx, zoneID, acctID, deref(resID), mode, profArg, curNodeID)
	})
}

// SetSiteACMEMode records the preferred ACME challenge mode ("http01" or "dns01") for a domain.
func (db *DB) SetSiteACMEMode(ctx context.Context, sc Scope, domainID, mode string) error {
	if !reUUID.MatchString(domainID) {
		return ErrNotFound
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "http01" && mode != "dns01" {
		return DNSProviderError("ACME challenge mode must be http01 or dns01.")
	}
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE public.domains SET acme_challenge_mode = $2
			 WHERE id = $1 AND kind IN ('primary','addon') AND deleted_at IS NULL AND `+sc.where("account_id", 3),
			append([]any{domainID, mode}, sc.args()...)...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}
