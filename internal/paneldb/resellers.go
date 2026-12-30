package paneldb

// Resellers (Phase 3, slice 4; extended for WHM-style custom packages, feature lists,
// monthly bandwidth pools, overselling control, and scoped reseller billing).
// A reseller is a principal of kind 'reseller' with a reseller_package: how many
// accounts they may have, shared plans + custom plans they may sell, disk & monthly
// bandwidth pools, and allowed feature manager capabilities.

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	// ErrPlanNotAllowed: the reseller's package doesn't include the plan.
	ErrPlanNotAllowed = errors.New("paneldb: plan not in the reseller's package")
	// ErrResellerAccounts: the reseller already has as many accounts as the package allows.
	ErrResellerAccounts = errors.New("paneldb: reseller account limit reached")
	// ErrResellerDisk: the plan's disk doesn't fit in what the package has left to hand out.
	ErrResellerDisk = errors.New("paneldb: reseller disk allowance used up")
	// ErrResellerBandwidth: the plan's monthly bandwidth doesn't fit in what the package has left to hand out.
	ErrResellerBandwidth = errors.New("paneldb: reseller monthly bandwidth allowance used up")
	// ErrResellerOff: the reseller is turned off, so they can't add accounts.
	ErrResellerOff = errors.New("paneldb: reseller is turned off")
	// ErrResellerCustomPlansOff: the reseller package does not allow custom plans or feature lists.
	ErrResellerCustomPlansOff = errors.New("paneldb: reseller package does not permit custom packages or feature lists")
	// ErrFeatureNotAllowed: the feature list includes a feature disallowed by the reseller package.
	ErrFeatureNotAllowed = errors.New("paneldb: feature is not allowed by your reseller package")
	// ErrProviderSuspended: a reseller tried to change an account the provider suspended.
	ErrProviderSuspended = errors.New("paneldb: suspended by the provider")
	// ErrMoving: the account is moving to another node; nobody can change it meanwhile.
	ErrMoving = errors.New("paneldb: the account is moving to another node")
)

// ───────────────────────────── packages

type ResellerPackage struct {
	ID, Name, Description string
	MaxAccounts           int   // 0 = no limit
	MaxDiskMB             int64 // 0 = no limit
	MaxBandwidthMB        int64 // 0 = no limit
	AllowCustomPlans      bool
	AllowOverselling      bool
	AllowBillingAPI       bool
	AllowedFeatures       []string // empty/nil = all Features allowed
	PlanIDs               []string
	Plans                 []string // names of PlanIDs, by name
	Resellers             int64
	CreatedAt             time.Time
}

type ResellerPackageInput struct {
	Name, Description string
	MaxAccounts       int
	MaxDiskMB         int64
	MaxBandwidthMB    int64
	AllowCustomPlans  bool
	AllowOverselling  bool
	AllowBillingAPI   bool
	AllowedFeatures   []string // nil/empty = all Features allowed
	PlanIDs           []string
}

const packageCols = `rp.id::text, rp.name, rp.description, rp.max_accounts, rp.max_disk_mb, rp.max_bandwidth_mb,
	rp.allow_custom_plans, rp.allow_overselling, rp.allow_billing_api, coalesce(rp.allowed_features, '{}'),
	rp.allowed_plan_ids::text[],
	coalesce((SELECT array_agg(pl.name ORDER BY pl.name) FROM plans pl WHERE pl.id = ANY(rp.allowed_plan_ids)), '{}'),
	(SELECT count(*) FROM principals p WHERE p.reseller_package_id = rp.id), rp.created_at`

func scanPackage(row pgx.Row) (ResellerPackage, error) {
	var p ResellerPackage
	err := row.Scan(&p.ID, &p.Name, &p.Description, &p.MaxAccounts, &p.MaxDiskMB, &p.MaxBandwidthMB,
		&p.AllowCustomPlans, &p.AllowOverselling, &p.AllowBillingAPI, &p.AllowedFeatures,
		&p.PlanIDs, &p.Plans, &p.Resellers, &p.CreatedAt)
	if err == pgx.ErrNoRows {
		return p, ErrNotFound
	}
	return p, err
}

func (db *DB) ListResellerPackages(ctx context.Context) ([]ResellerPackage, error) {
	rows, err := db.Pool.Query(ctx, `SELECT `+packageCols+` FROM reseller_packages rp ORDER BY rp.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ResellerPackage, error) { return scanPackage(r) })
}

func (db *DB) ResellerPackageByID(ctx context.Context, id string) (ResellerPackage, error) {
	if !reUUID.MatchString(id) {
		return ResellerPackage{}, ErrNotFound
	}
	return scanPackage(db.Pool.QueryRow(ctx, `SELECT `+packageCols+` FROM reseller_packages rp WHERE rp.id = $1`, id))
}

// checkPlans makes sure every plan id exists (ErrNoSuchPlan otherwise).
func checkPlans(ctx context.Context, q queryRower, ids []string) error {
	for _, id := range ids {
		if !reUUID.MatchString(id) {
			return ErrNoSuchPlan
		}
	}
	var n int
	if err := q.QueryRow(ctx, `SELECT count(*) FROM plans WHERE id = ANY($1::uuid[])`, ids).Scan(&n); err != nil {
		return err
	}
	if n != len(ids) {
		return ErrNoSuchPlan
	}
	return nil
}

func normalizeNullableFeatures(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	clean, _ := CleanFeatures(in)
	if len(clean) == 0 {
		return nil
	}
	return clean
}

func (db *DB) CreateResellerPackage(ctx context.Context, in ResellerPackageInput) (string, error) {
	in.PlanIDs = nonNil(in.PlanIDs)
	if len(in.PlanIDs) > 0 {
		if err := checkPlans(ctx, db.Pool, in.PlanIDs); err != nil {
			return "", err
		}
	}
	feats := normalizeNullableFeatures(in.AllowedFeatures)
	var id string
	err := db.Pool.QueryRow(ctx, `
		INSERT INTO reseller_packages (name, description, max_accounts, max_disk_mb, max_bandwidth_mb,
		                               allow_custom_plans, allow_overselling, allow_billing_api, allowed_features, allowed_plan_ids)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::text[], $10::uuid[]) RETURNING id::text`,
		in.Name, in.Description, in.MaxAccounts, in.MaxDiskMB, in.MaxBandwidthMB,
		in.AllowCustomPlans, in.AllowOverselling, in.AllowBillingAPI, feats, in.PlanIDs).Scan(&id)
	return id, mapConflict(err)
}

// UpdateResellerPackage changes a package. Resellers already above the new limits keep
// their accounts; they just can't add more (or move accounts to plans no longer in it).
func (db *DB) UpdateResellerPackage(ctx context.Context, id string, in ResellerPackageInput) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	in.PlanIDs = nonNil(in.PlanIDs)
	if len(in.PlanIDs) > 0 {
		if err := checkPlans(ctx, db.Pool, in.PlanIDs); err != nil {
			return err
		}
	}
	feats := normalizeNullableFeatures(in.AllowedFeatures)
	tag, err := db.Pool.Exec(ctx, `
		UPDATE reseller_packages SET name = $2, description = $3, max_accounts = $4, max_disk_mb = $5,
		       max_bandwidth_mb = $6, allow_custom_plans = $7, allow_overselling = $8,
		       allow_billing_api = $9, allowed_features = $10::text[], allowed_plan_ids = $11::uuid[]
		 WHERE id = $1`,
		id, in.Name, in.Description, in.MaxAccounts, in.MaxDiskMB,
		in.MaxBandwidthMB, in.AllowCustomPlans, in.AllowOverselling,
		in.AllowBillingAPI, feats, in.PlanIDs)
	if err != nil {
		return mapConflict(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ───────────────────────────── resellers

type Reseller struct {
	ID, Username, Email, Status string
	PackageID, Package          string
	MaxAccounts                 int
	MaxDiskMB                   int64
	MaxBandwidthMB              int64
	AllowCustomPlans            bool
	AllowOverselling            bool
	AllowBillingAPI             bool
	AllowedFeatures             []string
	PlanIDs                     []string
	OwnedPlanIDs                []string
	Accounts                    int   // live accounts
	DiskMB                      int64 // sum of live accounts' plan disk
	DiskUsedBytes               int64 // sum of live accounts' actual measured disk
	BandwidthAllocatedMB        int64 // sum of live accounts' plan monthly bandwidth
	BandwidthUsedBytes          int64 // sum of live accounts' current-month bandwidth
	CreatedAt                   time.Time
}

// AllowsPlan reports whether the reseller's package includes the plan or the reseller owns it.
func (r *Reseller) AllowsPlan(planID string) bool {
	return slices.Contains(r.PlanIDs, planID) || slices.Contains(r.OwnedPlanIDs, planID)
}

// AllowedFeatureChoices returns the features this reseller may toggle in Feature Manager.
func (r *Reseller) AllowedFeatureChoices() []string {
	if len(r.AllowedFeatures) == 0 {
		return Features
	}
	out := make([]string, 0, len(r.AllowedFeatures))
	for _, f := range Features {
		if slices.Contains(r.AllowedFeatures, f) {
			out = append(out, f)
		}
	}
	return out
}

// AccountsLeft is how many more accounts the package allows (-1 = no limit).
func (r *Reseller) AccountsLeft() int {
	if r.MaxAccounts == 0 {
		return -1
	}
	return max(r.MaxAccounts-r.Accounts, 0)
}

const resellerCols = `p.id::text, p.username, p.email, p.status, rp.id::text, rp.name,
	rp.max_accounts, rp.max_disk_mb, rp.max_bandwidth_mb,
	rp.allow_custom_plans, rp.allow_overselling, rp.allow_billing_api, coalesce(rp.allowed_features, '{}'),
	rp.allowed_plan_ids::text[],
	coalesce((SELECT array_agg(op.id::text ORDER BY op.name) FROM plans op WHERE op.owner_reseller_id = p.id), '{}'),
	(SELECT count(*) FROM accounts a WHERE a.reseller_id = p.id AND a.deleted_at IS NULL),
	(SELECT coalesce(sum(pl.disk_mb), 0) FROM accounts a JOIN plans pl ON pl.id = a.plan_id
	  WHERE a.reseller_id = p.id AND a.deleted_at IS NULL),
	coalesce((SELECT sum(u.disk_bytes) FROM accounts a
	  LEFT JOIN LATERAL (SELECT s.disk_bytes FROM usage_samples s WHERE s.account_id = a.id ORDER BY s.taken_at DESC LIMIT 1) u ON true
	  WHERE a.reseller_id = p.id AND a.deleted_at IS NULL), 0)::bigint,
	(SELECT coalesce(sum(pl.max_bandwidth_mb), 0) FROM accounts a JOIN plans pl ON pl.id = a.plan_id
	  WHERE a.reseller_id = p.id AND a.deleted_at IS NULL),
	coalesce((SELECT sum(b.bytes_in + b.bytes_out) FROM accounts a
	  JOIN account_bandwidth_monthly b ON b.account_id = a.id
	   AND b.month = date_trunc('month', now() AT TIME ZONE 'UTC')::date
	  WHERE a.reseller_id = p.id AND a.deleted_at IS NULL), 0)::bigint,
	p.created_at`

const resellerFrom = ` FROM principals p JOIN reseller_packages rp ON rp.id = p.reseller_package_id WHERE p.kind = 'reseller'`

func scanReseller(row pgx.Row) (Reseller, error) {
	var r Reseller
	err := row.Scan(&r.ID, &r.Username, &r.Email, &r.Status, &r.PackageID, &r.Package,
		&r.MaxAccounts, &r.MaxDiskMB, &r.MaxBandwidthMB,
		&r.AllowCustomPlans, &r.AllowOverselling, &r.AllowBillingAPI, &r.AllowedFeatures,
		&r.PlanIDs, &r.OwnedPlanIDs,
		&r.Accounts, &r.DiskMB, &r.DiskUsedBytes, &r.BandwidthAllocatedMB, &r.BandwidthUsedBytes, &r.CreatedAt)
	if err == pgx.ErrNoRows {
		return r, ErrNotFound
	}
	return r, err
}

func (db *DB) ListResellers(ctx context.Context) ([]Reseller, error) {
	var out []Reseller
	err := db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+resellerCols+resellerFrom+` ORDER BY lower(p.username)`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Reseller, error) { return scanReseller(r) })
		return err
	})
	return out, err
}

// ResellerByID returns a reseller (any status).
func (db *DB) ResellerByID(ctx context.Context, id string) (Reseller, error) {
	if !reUUID.MatchString(id) {
		return Reseller{}, ErrNotFound
	}
	var out Reseller
	err := db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var err error
		out, err = scanReseller(tx.QueryRow(ctx, `SELECT `+resellerCols+resellerFrom+` AND p.id = $1`, id))
		return err
	})
	return out, err
}

// CreateReseller adds a reseller principal with a package.
func (db *DB) CreateReseller(ctx context.Context, username, email, passwordHash, packageID string) (string, error) {
	if !reUUID.MatchString(packageID) {
		return "", ErrNoRef
	}
	var id string
	err := db.Pool.QueryRow(ctx, `
		INSERT INTO principals (kind, username, email, password_hash, reseller_package_id)
		VALUES ('reseller', $1, $2, $3, $4) RETURNING id::text`, username, email, passwordHash, packageID).Scan(&id)
	return id, mapConflict(err)
}

// SetResellerPackage moves a reseller to another package.
func (db *DB) SetResellerPackage(ctx context.Context, id, packageID string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	if !reUUID.MatchString(packageID) {
		return ErrNoRef
	}
	tag, err := db.Pool.Exec(ctx, `UPDATE principals SET reseller_package_id = $2 WHERE id = $1 AND kind = 'reseller'`, id, packageID)
	if err != nil {
		return mapConflict(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetResellerEnabled turns a reseller's sign-in on or off. Turning it off ends their
// sessions (their API tokens stop working because the principal isn't active). Their
// customers' accounts are not touched.
func (db *DB) SetResellerEnabled(ctx context.Context, id string, enabled bool) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	status := "disabled"
	if enabled {
		status = "active"
	}
	return db.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE principals SET status = $2 WHERE id = $1 AND kind = 'reseller'`, id, status)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if !enabled {
			_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1`, id)
		}
		return err
	})
}

// ResetResellerPassword sets a new password for a reseller and signs them out everywhere.
func (db *DB) ResetResellerPassword(ctx context.Context, id, hash string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	return db.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE principals SET password_hash = $2, password_changed_at = now()
			WHERE id = $1 AND kind = 'reseller'`, id, hash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1`, id)
		return err
	})
}

type lockedResellerPkg struct {
	maxDiskMB       int64
	maxBWMB         int64
	allowOversell   bool
	allowedFeatures []string
}

func (p lockedResellerPkg) allowsFeatures(feats []string) bool {
	if len(p.allowedFeatures) == 0 {
		return true
	}
	for _, f := range feats {
		if !slices.Contains(p.allowedFeatures, f) {
			return false
		}
	}
	return true
}

func lockResellerCatalogTx(ctx context.Context, tx pgx.Tx, resellerID string) (lockedResellerPkg, error) {
	var status string
	var customPlans bool
	var pkg lockedResellerPkg
	err := tx.QueryRow(ctx, `
		SELECT p.status, rp.allow_custom_plans, rp.max_disk_mb, rp.max_bandwidth_mb,
		       rp.allow_overselling, coalesce(rp.allowed_features, '{}')
		  FROM principals p JOIN reseller_packages rp ON rp.id = p.reseller_package_id
		 WHERE p.id = $1 AND p.kind = 'reseller'
		   FOR UPDATE OF p`, resellerID).
		Scan(&status, &customPlans, &pkg.maxDiskMB, &pkg.maxBWMB, &pkg.allowOversell, &pkg.allowedFeatures)
	if err == pgx.ErrNoRows {
		return pkg, ErrNotFound
	}
	if err != nil {
		return pkg, err
	}
	if status != "active" {
		return pkg, ErrResellerOff
	}
	if !customPlans {
		return pkg, ErrResellerCustomPlansOff
	}
	return pkg, nil
}

func validateResellerPlanTx(ctx context.Context, tx pgx.Tx, resellerID string, in PlanInput) (lockedResellerPkg, error) {
	pkg, err := lockResellerCatalogTx(ctx, tx, resellerID)
	if err != nil {
		return pkg, err
	}
	if !reUUID.MatchString(in.FeatureSetID) {
		return pkg, ErrNoRef
	}
	var fsOwner string
	var fsFeatures []string
	err = tx.QueryRow(ctx, `
		SELECT coalesce(owner_reseller_id::text, ''), features
		  FROM feature_sets WHERE id = $1`, in.FeatureSetID).Scan(&fsOwner, &fsFeatures)
	if err == pgx.ErrNoRows {
		return pkg, ErrNoRef
	}
	if err != nil {
		return pkg, err
	}
	if fsOwner != "" && fsOwner != resellerID {
		return pkg, ErrNoRef
	}
	if !pkg.allowsFeatures(fsFeatures) {
		return pkg, ErrFeatureNotAllowed
	}
	if !pkg.allowOversell {
		if pkg.maxDiskMB > 0 && (in.DiskMB == 0 || in.DiskMB > pkg.maxDiskMB) {
			return pkg, ErrResellerDisk
		}
		if pkg.maxBWMB > 0 && (in.MaxBandwidthMB == 0 || in.MaxBandwidthMB > pkg.maxBWMB) {
			return pkg, ErrResellerBandwidth
		}
	}
	return pkg, nil
}

// notFrozen refuses any change to an account that is moving to another node (ErrMoving),
// and a reseller's change to an account the provider suspended.
func notFrozen(ctx context.Context, tx pgx.Tx, sc Scope, account, id string) error {
	var moving, frozen bool
	err := tx.QueryRow(ctx, `
		SELECT a.status = 'moving',
		       coalesce($2 <> '' AND a.reseller_id::text = $2 AND a.status = 'suspended'
		                AND coalesce(a.suspended_by, 'provider') = 'provider', false)
		  FROM accounts a WHERE a.id = `+account+` FOR SHARE`, id, sc.reseller).Scan(&moving, &frozen)
	switch {
	case err == pgx.ErrNoRows:
		return nil
	case err != nil:
		return err
	case moving:
		return ErrMoving
	case frozen:
		return ErrProviderSuspended
	}
	return nil
}

// resellerRoom checks, in tx, that the reseller may put an account on planID: the
// reseller is active, the plan is in their package or owned by them, the account cap
// isn't reached, and the plan's disk & monthly bandwidth fit in what is left to hand out
// (when overselling is disabled).
func resellerRoom(ctx context.Context, tx pgx.Tx, resellerID, planID, exceptAccount string) error {
	if !reUUID.MatchString(planID) {
		return ErrNoSuchPlan
	}
	var status string
	var maxAccounts int
	var maxDisk, maxBW int64
	var allowOversell bool
	var plans []string
	err := tx.QueryRow(ctx, `
		SELECT p.status, rp.max_accounts, rp.max_disk_mb, rp.max_bandwidth_mb, rp.allow_overselling, rp.allowed_plan_ids::text[]
		  FROM principals p JOIN reseller_packages rp ON rp.id = p.reseller_package_id
		 WHERE p.id = $1 AND p.kind = 'reseller'
		   FOR UPDATE OF p`, resellerID).Scan(&status, &maxAccounts, &maxDisk, &maxBW, &allowOversell, &plans)
	if err == pgx.ErrNoRows {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if status != "active" {
		return ErrResellerOff
	}
	var planOwner string
	var planDisk, planBW int64
	err = tx.QueryRow(ctx, `SELECT coalesce(owner_reseller_id::text, ''), disk_mb, max_bandwidth_mb FROM plans WHERE id = $1`, planID).
		Scan(&planOwner, &planDisk, &planBW)
	if err == pgx.ErrNoRows {
		return ErrNoSuchPlan
	}
	if err != nil {
		return err
	}
	if planOwner != resellerID && !slices.Contains(plans, planID) {
		return ErrPlanNotAllowed
	}

	var accounts int
	var usedDisk, curDisk, usedBW, curBW int64
	err = tx.QueryRow(ctx, `
		SELECT count(*),
		       coalesce(sum(pl.disk_mb), 0),
		       coalesce((SELECT cp.disk_mb FROM accounts ca JOIN plans cp ON cp.id = ca.plan_id WHERE ca.id::text = $2), -1),
		       coalesce(sum(pl.max_bandwidth_mb), 0),
		       coalesce((SELECT cp.max_bandwidth_mb FROM accounts ca JOIN plans cp ON cp.id = ca.plan_id WHERE ca.id::text = $2), -1)
		  FROM accounts a JOIN plans pl ON pl.id = a.plan_id
		 WHERE a.reseller_id = $1 AND a.deleted_at IS NULL AND a.id::text <> $2`,
		resellerID, exceptAccount).Scan(&accounts, &usedDisk, &curDisk, &usedBW, &curBW)
	if err != nil {
		return err
	}
	if exceptAccount == "" && maxAccounts > 0 && accounts >= maxAccounts {
		return ErrResellerAccounts
	}
	if !allowOversell {
		shrinkDisk := exceptAccount != "" && planDisk > 0 && (curDisk == 0 || planDisk <= curDisk)
		if maxDisk > 0 && !shrinkDisk && (planDisk == 0 || usedDisk+planDisk > maxDisk) {
			return ErrResellerDisk
		}
		shrinkBW := exceptAccount != "" && planBW > 0 && (curBW == 0 || planBW <= curBW)
		if maxBW > 0 && !shrinkBW && (planBW == 0 || usedBW+planBW > maxBW) {
			return ErrResellerBandwidth
		}
	}
	return nil
}
