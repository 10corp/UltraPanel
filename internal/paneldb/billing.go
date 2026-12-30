package paneldb

// Billing integrations (Phase 3 slice 3; WHMCS & Blesta). A billing system signs requests
// with its integration's key and can act only on accounts it created, found by its own service id.

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	// ErrNoNode: no node is ready to take new accounts.
	ErrNoNode = errors.New("paneldb: no node ready for new accounts")
	// ErrTerminated: the billing service's account was terminated.
	ErrTerminated = errors.New("paneldb: account terminated")
	// ErrTerminateDisabled: the integration forbids automated account termination.
	ErrTerminateDisabled = errors.New("paneldb: automated termination is disabled for this billing integration")
	// ErrBillingAccountCap: the billing integration reached its per-integration account cap.
	ErrBillingAccountCap = errors.New("paneldb: billing integration account cap reached")
	// ErrBillingResellerDenied: this billing integration cannot provision resellers.
	ErrBillingResellerDenied = errors.New("paneldb: reseller provisioning is disabled for this billing integration")
)

// BillingKinds are the billing systems an integration can be for.
var BillingKinds = []string{"whmcs", "blesta", "custom"}

// BillingKeyAAD binds a sealed billing key to its integration.
func BillingKeyAAD(integrationID string) []byte {
	return []byte("billing_integration:" + integrationID)
}

type BillingIntegration struct {
	ID, Kind, Name          string
	ResellerID              string // "" = global Admin integration; non-empty = locked to this reseller sandbox
	ResellerUsername        string
	ResellerStatus          string
	ResellerAllowBillingAPI bool
	AllowedIPs              []netip.Prefix
	AllowedPlanIDs          []string // empty = all allowed by admin/reseller scope
	AllowedPlanNames        []string
	AllowResellers          bool
	AllowTerminate          bool
	MaxAccounts             int
	Enabled                 bool
	Services                int64
	LastUsedAt              *time.Time
	KeyRotatedAt            time.Time
	CreatedAt               time.Time
}

type BillingIntegrationInput struct {
	Kind           string
	Name           string
	ResellerID     string // optional (required when created by a reseller, recommended for admin)
	AllowedIPs     []netip.Prefix
	AllowedPlanIDs []string
	AllowResellers bool
	AllowTerminate bool
	MaxAccounts    int
}

// AllowsPlan reports whether this integration may provision planID.
func (b *BillingIntegration) AllowsPlan(planID string) bool {
	if len(b.AllowedPlanIDs) == 0 {
		return true
	}
	return slices.Contains(b.AllowedPlanIDs, planID)
}

// AllowsIP reports whether ip may call as this integration (an empty list allows any).
func (b *BillingIntegration) AllowsIP(ip netip.Addr) bool {
	if len(b.AllowedIPs) == 0 {
		return true
	}
	for _, p := range b.AllowedIPs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

const billingCols = `b.id::text, b.kind, b.name,
	coalesce(b.reseller_id::text, ''), coalesce(r.username, ''),
	coalesce(r.status, ''), coalesce(rp.allow_billing_api, true),
	b.allowed_ips, coalesce(b.allowed_plan_ids::text[], '{}'),
	coalesce((SELECT array_agg(pl.name ORDER BY pl.name) FROM plans pl WHERE pl.id = ANY(b.allowed_plan_ids)), '{}'),
	b.allow_resellers, b.allow_terminate, b.max_accounts,
	b.enabled, b.last_used_at, b.key_rotated_at, b.created_at,
	(SELECT count(*) FROM billing_services s LEFT JOIN accounts a ON a.id = s.account_id
	  WHERE s.integration_id = b.id
	    AND ((s.account_id IS NOT NULL AND a.deleted_at IS NULL)
	         OR (s.reseller_id IS NOT NULL AND s.terminated_at IS NULL)))`

func scanBilling(row pgx.Row, extra ...any) (BillingIntegration, error) {
	var b BillingIntegration
	dest := append([]any{&b.ID, &b.Kind, &b.Name,
		&b.ResellerID, &b.ResellerUsername,
		&b.ResellerStatus, &b.ResellerAllowBillingAPI,
		&b.AllowedIPs, &b.AllowedPlanIDs, &b.AllowedPlanNames,
		&b.AllowResellers, &b.AllowTerminate, &b.MaxAccounts,
		&b.Enabled, &b.LastUsedAt, &b.KeyRotatedAt,
		&b.CreatedAt, &b.Services}, extra...)
	err := row.Scan(dest...)
	if err == pgx.ErrNoRows {
		err = ErrNotFound
	}
	return b, err
}

func (db *DB) ListBillingIntegrations(ctx context.Context) ([]BillingIntegration, error) {
	return db.ListBillingIntegrationsForScope(ctx, AllAccounts)
}

// ListBillingIntegrationsForScope returns all integrations for Admin, or only those owned by sc.Reseller().
func (db *DB) ListBillingIntegrationsForScope(ctx context.Context, sc Scope) ([]BillingIntegration, error) {
	resID := sc.Reseller()
	if !sc.IsAll() && resID == "" {
		return nil, nil
	}
	var out []BillingIntegration
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT `+billingCols+`
			  FROM billing_integrations b
			  LEFT JOIN principals r ON r.id = b.reseller_id
			  LEFT JOIN reseller_packages rp ON rp.id = r.reseller_package_id
			 WHERE ($1::boolean OR b.reseller_id = NULLIF($2, '')::uuid)
			 ORDER BY b.name`, sc.IsAll(), resID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (BillingIntegration, error) { return scanBilling(r) })
		return err
	})
	return out, err
}

// BillingIntegrationKey returns an integration and its sealed key.
func (db *DB) BillingIntegrationKey(ctx context.Context, id string) (BillingIntegration, []byte, error) {
	if !reUUID.MatchString(id) {
		return BillingIntegration{}, nil, ErrNotFound
	}
	var key []byte
	var b BillingIntegration
	err := db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var err error
		b, err = scanBilling(tx.QueryRow(ctx, `
			SELECT `+billingCols+`, b.hmac_key_enc
			  FROM billing_integrations b
			  LEFT JOIN principals r ON r.id = b.reseller_id
			  LEFT JOIN reseller_packages rp ON rp.id = r.reseller_package_id
			 WHERE b.id = $1`, id), &key)
		return err
	})
	return b, key, err
}

// CreateBillingIntegration stores an integration with its key sealed to its id.
func (db *DB) CreateBillingIntegration(ctx context.Context, kind, name string, allowed []netip.Prefix, key []byte, seal Sealer) (string, error) {
	return db.CreateBillingIntegrationWithOptions(ctx, BillingIntegrationInput{
		Kind: kind, Name: name, AllowedIPs: allowed, AllowResellers: true, AllowTerminate: true,
	}, key, seal)
}

// CreateBillingIntegrationWithOptions stores a scoped, policy-guarded billing integration.
func (db *DB) CreateBillingIntegrationWithOptions(ctx context.Context, in BillingIntegrationInput, key []byte, seal Sealer) (string, error) {
	if in.ResellerID != "" && !reUUID.MatchString(in.ResellerID) {
		return "", ErrNoRef
	}
	var planArg any
	if len(in.AllowedPlanIDs) > 0 {
		if err := checkPlans(ctx, db.Pool, in.AllowedPlanIDs); err != nil {
			return "", err
		}
		planArg = in.AllowedPlanIDs
	}
	if in.ResellerID != "" {
		in.AllowResellers = false
	}
	var id string
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO billing_integrations (kind, name, reseller_id, hmac_key_enc, allowed_ips, allowed_plan_ids, allow_resellers, allow_terminate, max_accounts)
			VALUES ($1, $2, NULLIF($3, '')::uuid, '\x00', $4, $5::uuid[], $6, $7, $8) RETURNING id::text`,
			in.Kind, in.Name, in.ResellerID, in.AllowedIPs, planArg, in.AllowResellers, in.AllowTerminate, in.MaxAccounts).Scan(&id); err != nil {
			return mapConflict(err)
		}
		return setBillingKey(ctx, tx, id, key, seal)
	})
	return id, err
}

func setBillingKey(ctx context.Context, tx pgx.Tx, id string, key []byte, seal Sealer) error {
	enc, err := seal(key, BillingKeyAAD(id))
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE billing_integrations SET hmac_key_enc = $2, key_rotated_at = now() WHERE id = $1`, id, enc)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// RotateBillingKey replaces an integration's key; the old one stops working at once.
func (db *DB) RotateBillingKey(ctx context.Context, sc Scope, id string, key []byte, seal Sealer) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	resID := sc.Reseller()
	if !sc.IsAll() && resID == "" {
		return ErrNotFound
	}
	return db.InTx(ctx, func(tx pgx.Tx) error {
		var ok int
		err := tx.QueryRow(ctx, `SELECT 1 FROM billing_integrations WHERE id = $1 AND ($2::boolean OR reseller_id = NULLIF($3, '')::uuid) FOR UPDATE`,
			id, sc.IsAll(), resID).Scan(&ok)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return setBillingKey(ctx, tx, id, key, seal)
	})
}

// UpdateBillingIntegration turns an integration on or off and sets its allowed addresses within scope.
func (db *DB) UpdateBillingIntegration(ctx context.Context, sc Scope, id string, enabled bool, allowed []netip.Prefix) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	resID := sc.Reseller()
	if !sc.IsAll() && resID == "" {
		return ErrNotFound
	}
	tag, err := db.Pool.Exec(ctx, `
		UPDATE billing_integrations SET enabled = $2, allowed_ips = $3
		 WHERE id = $1 AND ($4::boolean OR reseller_id = NULLIF($5, '')::uuid)`,
		id, enabled, allowed, sc.IsAll(), resID)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// UpdateBillingIntegrationPolicy updates IP allowlist, plan whitelist, account cap, terminate guard, and enabled flag within scope.
func (db *DB) UpdateBillingIntegrationPolicy(ctx context.Context, sc Scope, id string, enabled bool, allowedIPs []netip.Prefix, allowedPlanIDs []string, allowResellers, allowTerminate bool, maxAccounts int) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	resID := sc.Reseller()
	if !sc.IsAll() && resID == "" {
		return ErrNotFound
	}
	var planArg any
	if len(allowedPlanIDs) > 0 {
		if err := checkPlans(ctx, db.Pool, allowedPlanIDs); err != nil {
			return err
		}
		planArg = allowedPlanIDs
	}
	tag, err := db.Pool.Exec(ctx, `
		UPDATE billing_integrations
		   SET enabled = $2,
		       allowed_ips = $3,
		       allowed_plan_ids = $4::uuid[],
		       allow_resellers = CASE WHEN reseller_id IS NOT NULL THEN false ELSE $5 END,
		       allow_terminate = $6,
		       max_accounts = $7
		 WHERE id = $1
		   AND ($8::boolean OR reseller_id = NULLIF($9, '')::uuid)`,
		id, enabled, allowedIPs, planArg, allowResellers, allowTerminate, maxAccounts, sc.IsAll(), resID)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// TouchBillingIntegration records use, at most once a minute.
func (db *DB) TouchBillingIntegration(ctx context.Context, id string) error {
	_, err := db.Pool.Exec(ctx, `UPDATE billing_integrations SET last_used_at = now()
		WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, id)
	return err
}

// UseNonce records a request nonce; false means it was seen before (a replay).
func (db *DB) UseNonce(ctx context.Context, nonce []byte, ttl time.Duration) (bool, error) {
	tag, err := db.Pool.Exec(ctx, `INSERT INTO billing_nonces (sig_hash, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		hashToken(string(nonce)), time.Now().Add(ttl))
	return tag.RowsAffected() == 1, err
}

// ───────────────────────────── services

// BillingTarget is either a hosting account or a reseller provisioned for a billing service.
type BillingTarget struct {
	Kind       string // "account" or "reseller"
	Account    *CustomerAccount
	Reseller   *Reseller
	Terminated bool
}

// BillingLookup loads the account or reseller linked to (integrationID, externalID).
func (db *DB) BillingLookup(ctx context.Context, integrationID, externalID string) (BillingTarget, error) {
	return db.BillingLookupScoped(ctx, integrationID, externalID, AllAccounts)
}

// BillingLookupScoped loads the provisioned account or reseller while enforcing sc (OnlyReseller for reseller-bound integrations).
func (db *DB) BillingLookupScoped(ctx context.Context, integrationID, externalID string, sc Scope) (BillingTarget, error) {
	var accountID, resellerID, username string
	var terminated bool
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT coalesce(a.id::text, ''), coalesce(s.reseller_id::text, ''),
			       coalesce(ap.username, rp.username, ''),
			       (a.deleted_at IS NOT NULL OR s.terminated_at IS NOT NULL)
			  FROM billing_services s
			  LEFT JOIN accounts a ON a.id = s.account_id
			  LEFT JOIN principals ap ON ap.id = a.principal_id
			  LEFT JOIN principals rp ON rp.id = s.reseller_id
			 WHERE s.integration_id = $1 AND s.external_service_id = $2`,
			integrationID, externalID).Scan(&accountID, &resellerID, &username, &terminated)
	})
	switch {
	case err == pgx.ErrNoRows:
		return BillingTarget{}, ErrNotFound
	case err != nil:
		return BillingTarget{}, err
	}
	if resellerID != "" {
		if !sc.IsAll() {
			return BillingTarget{}, ErrNotFound
		}
		if terminated {
			return BillingTarget{Kind: "reseller", Terminated: true,
				Reseller: &Reseller{ID: resellerID, Username: username, Status: "terminated"}}, ErrTerminated
		}
		r, err := db.ResellerByID(ctx, resellerID)
		if err != nil {
			return BillingTarget{}, err
		}
		return BillingTarget{Kind: "reseller", Reseller: &r}, nil
	}
	if terminated {
		return BillingTarget{Kind: "account", Terminated: true,
			Account: &CustomerAccount{ID: accountID, Username: username, Status: "terminated"}}, ErrTerminated
	}
	a, err := db.AccountByID(ctx, sc, accountID)
	if err != nil {
		return BillingTarget{}, err
	}
	return BillingTarget{Kind: "account", Account: &a}, nil
}

// BillingAccount is the account linked to a billing service, or ErrNotFound when the
// integration never created one with that id. A terminated account is ErrTerminated.
func (db *DB) BillingAccount(ctx context.Context, integrationID, externalID string) (CustomerAccount, error) {
	t, err := db.BillingLookup(ctx, integrationID, externalID)
	if t.Account != nil {
		return *t.Account, err
	}
	if err == nil {
		return CustomerAccount{}, ErrNotFound
	}
	return CustomerAccount{}, err
}

// AccountBilling says which billing service an account belongs to ("" if none).
func (db *DB) AccountBilling(ctx context.Context, accountID string) (integration, externalID string, err error) {
	err = db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT b.name, s.external_service_id FROM billing_services s JOIN billing_integrations b ON b.id = s.integration_id
			 WHERE s.account_id = $1`, accountID).Scan(&integration, &externalID)
	})
	if err == pgx.ErrNoRows {
		return "", "", nil
	}
	return integration, externalID, err
}

// ProvisionInput is a new account or reseller requested by a billing system.
type ProvisionInput struct {
	IntegrationID, ExternalID     string
	ResellerID                    string   // non-empty locks account under this reseller sandbox + package limits
	AllowedPlanIDs                []string // non-empty whitelists allowed plans for this integration
	MaxAccounts                   int      // >0 caps active services created by this integration
	Username, Email, PasswordHash string
	Plan                          string // plan id, or name (case-insensitive)
	Node                          string // node hostname or id; "" picks the ready web node with fewest accounts
	WebServer                     string // default web server ("nginx" or "apache"; "" -> "nginx")
}

// ProvisionAccount creates an account for a billing service, or returns the one it made
// before (created false). The account and its service link are created together.
func (db *DB) ProvisionAccount(ctx context.Context, in ProvisionInput) (id string, created bool, err error) {
	sc := AllAccounts
	if in.ResellerID != "" {
		sc = OnlyReseller(in.ResellerID)
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		// Serialize requests for the same service so a retry can't create two accounts.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 42))`,
			in.IntegrationID+"/"+in.ExternalID); err != nil {
			return err
		}
		var existingAccount, existingReseller string
		var deleted bool
		err := tx.QueryRow(ctx, `
			SELECT coalesce(a.id::text, ''), coalesce(s.reseller_id::text, ''),
			       (a.deleted_at IS NOT NULL OR s.terminated_at IS NOT NULL)
			  FROM billing_services s LEFT JOIN accounts a ON a.id = s.account_id
			 WHERE s.integration_id = $1 AND s.external_service_id = $2`, in.IntegrationID, in.ExternalID).Scan(&existingAccount, &existingReseller, &deleted)
		if err == nil {
			if deleted {
				return ErrTerminated
			}
			if existingReseller != "" {
				return ErrConflict
			}
			id = existingAccount
			return nil
		}
		if err != pgx.ErrNoRows {
			return err
		}
		if in.MaxAccounts > 0 {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM billing_integrations WHERE id = $1 FOR UPDATE`, in.IntegrationID); err != nil {
				return err
			}
			var liveServices int
			if err := tx.QueryRow(ctx, `
				SELECT count(*) FROM billing_services s LEFT JOIN accounts a ON a.id = s.account_id
				 WHERE s.integration_id = $1 AND s.account_id IS NOT NULL AND a.deleted_at IS NULL`,
				in.IntegrationID).Scan(&liveServices); err != nil {
				return err
			}
			if liveServices >= in.MaxAccounts {
				return ErrBillingAccountCap
			}
		}
		planID, err := resolvePlanForScope(ctx, tx, in.Plan, in.ResellerID)
		if err != nil {
			return err
		}
		if len(in.AllowedPlanIDs) > 0 && !slices.Contains(in.AllowedPlanIDs, planID) {
			return ErrPlanNotAllowed
		}
		nodeID, err := resolveNode(ctx, tx, in.Node)
		if err != nil {
			return err
		}
		id, _, err = createAccountTx(ctx, tx, AccountInput{
			Username: in.Username, Email: in.Email, PasswordHash: in.PasswordHash,
			PlanID: planID, NodeID: nodeID, ResellerID: in.ResellerID, WebServer: in.WebServer,
		})
		if err != nil {
			return err
		}
		created = true
		_, err = tx.Exec(ctx, `INSERT INTO billing_services (integration_id, external_service_id, account_id) VALUES ($1, $2, $3)`,
			in.IntegrationID, in.ExternalID, id)
		return mapConflict(err)
	})
	return id, created, err
}

// ProvisionReseller creates a reseller principal for a billing service, or returns an existing one idempotently.
func (db *DB) ProvisionReseller(ctx context.Context, in ProvisionInput) (id string, created bool, err error) {
	err = db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 42))`,
			in.IntegrationID+"/"+in.ExternalID); err != nil {
			return err
		}
		var existingAccount, existingReseller string
		var terminated bool
		err := tx.QueryRow(ctx, `
			SELECT coalesce(s.account_id::text, ''), coalesce(s.reseller_id::text, ''),
			       (a.deleted_at IS NOT NULL OR s.terminated_at IS NOT NULL)
			  FROM billing_services s LEFT JOIN accounts a ON a.id = s.account_id
			 WHERE s.integration_id = $1 AND s.external_service_id = $2`, in.IntegrationID, in.ExternalID).Scan(&existingAccount, &existingReseller, &terminated)
		if err == nil {
			if terminated {
				return ErrTerminated
			}
			if existingAccount != "" {
				return ErrConflict
			}
			id = existingReseller
			return nil
		}
		if err != pgx.ErrNoRows {
			return err
		}
		pkgID, err := resolveResellerPackage(ctx, tx, in.Plan)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO principals (kind, username, email, password_hash, reseller_package_id)
			VALUES ('reseller', $1, $2, $3, $4) RETURNING id::text`,
			in.Username, in.Email, in.PasswordHash, pkgID).Scan(&id)
		if err != nil {
			return mapConflict(err)
		}
		created = true
		_, err = tx.Exec(ctx, `INSERT INTO billing_services (integration_id, external_service_id, reseller_id) VALUES ($1, $2, $3)`,
			in.IntegrationID, in.ExternalID, id)
		return mapConflict(err)
	})
	return id, created, err
}

// ResellerPackageByName finds a reseller package's id by its id or name (case-insensitive).
func (db *DB) ResellerPackageByName(ctx context.Context, pkg string) (string, error) {
	id, err := resolveResellerPackage(ctx, db.Pool, pkg)
	if errors.Is(err, ErrNoSuchPlan) {
		err = ErrNotFound
	}
	return id, err
}

func resolveResellerPackage(ctx context.Context, tx queryRower, pkg string) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM reseller_packages
		WHERE ($1 ~ '^[0-9a-f-]{36}$' AND id::text = $1) OR lower(name) = lower($1)
		ORDER BY (id::text = $1) DESC LIMIT 1`, pkg).Scan(&id)
	if err == pgx.ErrNoRows {
		return "", ErrNoSuchPlan
	}
	return id, err
}

// TerminateBillingReseller disables a provisioned reseller permanently for billing and kills its sessions.
func (db *DB) TerminateBillingReseller(ctx context.Context, integrationID, externalID string) (string, error) {
	var username string
	err := db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var resellerID string
		var terminated bool
		err := tx.QueryRow(ctx, `
			SELECT s.reseller_id::text, s.terminated_at IS NOT NULL, p.username
			  FROM billing_services s JOIN principals p ON p.id = s.reseller_id
			 WHERE s.integration_id = $1 AND s.external_service_id = $2
			 FOR UPDATE`, integrationID, externalID).Scan(&resellerID, &terminated, &username)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if terminated {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE billing_services SET terminated_at = now() WHERE integration_id = $1 AND external_service_id = $2`,
			integrationID, externalID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE principals SET status = 'disabled' WHERE id = $1 AND kind = 'reseller'`, resellerID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1`, resellerID)
		return err
	})
	return username, err
}

type queryRower interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// PlanByName finds a plan's id by its id or name (case-insensitive) across all plans.
func (db *DB) PlanByName(ctx context.Context, plan string) (string, error) {
	return db.PlanByNameForReseller(ctx, plan, "")
}

// PlanByNameForReseller resolves a plan visible to resellerID ("" = admin sees all; non-empty prioritizes reseller custom plans + shared package plans).
func (db *DB) PlanByNameForReseller(ctx context.Context, plan, resellerID string) (string, error) {
	id, err := resolvePlanForScope(ctx, db.Pool, plan, resellerID)
	if errors.Is(err, ErrNoSuchPlan) {
		err = ErrNotFound
	}
	return id, err
}

// resolvePlanForScope finds a plan by id or name (preferring reseller-owned custom plans when resellerID != "").
func resolvePlanForScope(ctx context.Context, tx queryRower, plan, resellerID string) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `
		SELECT p.id::text FROM plans p
		 WHERE (($1 ~ '^[0-9a-f-]{36}$' AND p.id::text = $1) OR lower(p.name) = lower($1))
		   AND ($2 = ''
		        OR p.owner_reseller_id = NULLIF($2, '')::uuid
		        OR p.id = ANY(COALESCE((SELECT rp.allowed_plan_ids FROM principals pr JOIN reseller_packages rp ON rp.id = pr.reseller_package_id WHERE pr.id = NULLIF($2, '')::uuid), '{}'::uuid[])))
		 ORDER BY (p.id::text = $1) DESC, (p.owner_reseller_id = NULLIF($2, '')::uuid) DESC
		 LIMIT 1`, plan, resellerID).Scan(&id)
	if err == pgx.ErrNoRows {
		return "", ErrNoSuchPlan
	}
	return id, err
}

// resolveNode finds a ready web node by id or hostname, or picks the least used one.
func resolveNode(ctx context.Context, tx pgx.Tx, node string) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `
		SELECT n.id::text FROM nodes n
		 WHERE n.status = 'ready' AND 'web' = ANY(n.roles)
		   AND ($1 = '' OR n.id::text = $1 OR lower(n.hostname) = lower($1))
		 ORDER BY (SELECT count(*) FROM accounts a WHERE a.node_id = n.id AND a.deleted_at IS NULL), n.created_at
		 LIMIT 1`, node).Scan(&id)
	if err == pgx.ErrNoRows {
		return "", ErrNoNode
	}
	return id, err
}
