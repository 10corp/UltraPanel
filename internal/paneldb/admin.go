package paneldb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrConflict is returned when a unique value (username, hostname, plan name) is taken.
var ErrConflict = errors.New("paneldb: already exists")

// ErrNoRef: a row the write points to (a plan, node or feature set) doesn't exist.
var ErrNoRef = errors.New("paneldb: referenced row doesn't exist")

// mapConflict turns unique and foreign-key violations into ErrConflict and ErrNoRef.
func mapConflict(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "23505":
			return fmt.Errorf("%w (%s)", ErrConflict, pe.ConstraintName)
		case "23503":
			return fmt.Errorf("%w (%s)", ErrNoRef, pe.ConstraintName)
		}
	}
	return err
}

// ───────────────────────────── principals

type Principal struct {
	ID, Kind, Username, Email, PasswordHash, Status string
	TOTPEnabled                                     bool
}

const principalCols = `id::text, kind, username, email, coalesce(password_hash, ''), status, totp_enabled`

func scanPrincipal(row pgx.Row) (Principal, error) {
	var p Principal
	err := row.Scan(&p.ID, &p.Kind, &p.Username, &p.Email, &p.PasswordHash, &p.Status, &p.TOTPEnabled)
	if err == pgx.ErrNoRows {
		return p, ErrNotFound
	}
	return p, err
}

func (db *DB) PrincipalByUsername(ctx context.Context, username string) (Principal, error) {
	return scanPrincipal(db.Pool.QueryRow(ctx,
		`SELECT `+principalCols+` FROM principals WHERE lower(username) = lower($1)`, username))
}

func (db *DB) PrincipalByID(ctx context.Context, id string) (Principal, error) {
	return scanPrincipal(db.Pool.QueryRow(ctx, `SELECT `+principalCols+` FROM principals WHERE id = $1`, id))
}

// CreateAdmin creates an administrator principal.
func (db *DB) CreateAdmin(ctx context.Context, username, email, passwordHash string) (string, error) {
	var id string
	err := db.Pool.QueryRow(ctx, `
		INSERT INTO principals (kind, username, email, password_hash)
		VALUES ('admin', $1, $2, $3) RETURNING id::text`, username, email, passwordHash).Scan(&id)
	return id, mapConflict(err)
}

func (db *DB) CountAdmins(ctx context.Context) (int, error) {
	var n int
	err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM principals WHERE kind = 'admin'`).Scan(&n)
	return n, err
}

// ───────────────────────────── dashboard

type Stats struct {
	Nodes, NodesReady, Accounts, AccountsPending, Domains, Databases, Mailboxes, OutboxPending, Plans int64
}

func (db *DB) Stats(ctx context.Context) (Stats, error) {
	var s Stats
	err := db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT
			  (SELECT count(*) FROM nodes WHERE status <> 'retired'),
			  (SELECT count(*) FROM nodes WHERE status = 'ready'),
			  (SELECT count(*) FROM accounts WHERE deleted_at IS NULL),
			  (SELECT count(*) FROM accounts WHERE deleted_at IS NULL AND observed_generation < desired_generation),
			  (SELECT count(*) FROM domains WHERE deleted_at IS NULL),
			  (SELECT count(*) FROM databases WHERE deleted_at IS NULL),
			  (SELECT count(*) FROM mailboxes WHERE deleted_at IS NULL),
			  (SELECT count(*) FROM outbox WHERE delivered_at IS NULL),
			  (SELECT count(*) FROM plans)`).
			Scan(&s.Nodes, &s.NodesReady, &s.Accounts, &s.AccountsPending, &s.Domains, &s.Databases, &s.Mailboxes, &s.OutboxPending, &s.Plans)
	})
	return s, err
}

// ───────────────────────────── nodes

type Node struct {
	ID, Hostname, Status, Endpoint string
	IPv4, IPv6                     string // public addresses ("" if not set)
	Roles                          []string
	LastSeen                       *time.Time
	CreatedAt                      time.Time
	Accounts                       int64
}

func (db *DB) ListNodes(ctx context.Context) ([]Node, error) {
	var out []Node
	err := db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT n.id::text, n.hostname, n.status, n.grpc_endpoint, coalesce(host(n.public_ipv4), ''),
			       coalesce(host(n.public_ipv6), ''), n.roles, n.last_seen_at, n.created_at,
			       (SELECT count(*) FROM accounts a WHERE a.node_id = n.id AND a.deleted_at IS NULL)
			  FROM nodes n WHERE n.status <> 'retired' ORDER BY n.hostname`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Node, error) {
			var n Node
			err := r.Scan(&n.ID, &n.Hostname, &n.Status, &n.Endpoint, &n.IPv4, &n.IPv6, &n.Roles, &n.LastSeen, &n.CreatedAt, &n.Accounts)
			return n, err
		})
		return err
	})
	return out, err
}

// AddNode registers a node in 'enrolling' state and issues its single-use join token secret.
func (db *DB) AddNode(ctx context.Context, hostname, endpoint string, roles []string, createdBy string, ttl time.Duration) (nodeID, joinToken string, err error) {
	token, hash, err := newToken()
	if err != nil {
		return "", "", err
	}
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO nodes (hostname, roles, grpc_endpoint) VALUES ($1, $2, $3) RETURNING id::text`,
			hostname, roles, endpoint).Scan(&nodeID); err != nil {
			return mapConflict(err)
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO node_join_tokens (token_hash, node_id, roles, created_by, expires_at)
			VALUES ($1, $2, $3, $4, $5)`, hash, nodeID, roles, createdBy, time.Now().Add(ttl))
		return err
	})
	return nodeID, token, err // the caller wraps it with the CA fingerprint (internal/enroll)
}

// ───────────────────────────── plans

type FeatureSet struct {
	ID, Name                       string
	OwnerResellerID, OwnerReseller string
	Features                       []string
	Plans                          int // plans that use it
}

func (db *DB) ListFeatureSets(ctx context.Context) ([]FeatureSet, error) {
	return db.ListFeatureSetsForScope(ctx, AllAccounts)
}

// ListFeatureSetsForScope lists feature sets accessible to sc: all sets for Admin, or
// global sets + the reseller's own custom feature lists for a Reseller.
func (db *DB) ListFeatureSetsForScope(ctx context.Context, sc Scope) ([]FeatureSet, error) {
	resID := sc.Reseller()
	if !sc.IsAll() && resID == "" {
		return nil, nil
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT f.id::text, f.name, coalesce(f.owner_reseller_id::text, ''), coalesce(r.username, ''),
		       f.features, (SELECT count(*) FROM plans p WHERE p.feature_set_id = f.id)
		  FROM feature_sets f
		  LEFT JOIN principals r ON r.id = f.owner_reseller_id
		 WHERE ($1::boolean OR f.owner_reseller_id IS NULL OR f.owner_reseller_id = NULLIF($2, '')::uuid)
		 ORDER BY (f.owner_reseller_id IS NOT NULL), f.name`, sc.IsAll(), resID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (FeatureSet, error) {
		var f FeatureSet
		return f, r.Scan(&f.ID, &f.Name, &f.OwnerResellerID, &f.OwnerReseller, &f.Features, &f.Plans)
	})
}

type Plan struct {
	ID, Name, Description, FeatureSet, FeatureSetID string
	OwnerResellerID, OwnerReseller                  string
	DiskMB, Inodes, MaxBandwidthMB                  int64
	BandwidthSuspend                                bool
	CPUMillicores, MemoryMB                         int
	TasksMax, IOPSLimit                             int
	MaxDomains, MaxSubdomains, MaxDatabases         int
	MaxMailboxes, MaxDBConnections, MailboxQuotaMB  int
	MaxHourlyEmail                                  int
	MaxBackupDestinations, BackupRetentionDays      int
	PHPMaxChildren, MaxUploadMB, ValkeyMaxMB        int
	PHPVersions                                     []string
	Accounts                                        int64
}

func (db *DB) ListPlans(ctx context.Context) ([]Plan, error) { return db.listPlans(ctx, "true") }

// ListPlansForScope returns plans visible to sc: all plans for Admin; for a reseller,
// shared plans in their package plus plans they created themselves.
func (db *DB) ListPlansForScope(ctx context.Context, sc Scope) ([]Plan, error) {
	if sc.IsAll() {
		return db.ListPlans(ctx)
	}
	if sc.Reseller() == "" {
		return nil, nil
	}
	return db.listPlans(ctx, `(p.owner_reseller_id = $1::uuid OR p.id = ANY(
		COALESCE((SELECT rp.allowed_plan_ids FROM principals pr JOIN reseller_packages rp ON rp.id = pr.reseller_package_id WHERE pr.id = $1::uuid), '{}'::uuid[])
	))`, sc.Reseller())
}

func (db *DB) listPlans(ctx context.Context, where string, args ...any) ([]Plan, error) {
	var out []Plan
	err := db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT p.id::text, p.name, p.description, f.name, f.id::text,
			       coalesce(p.owner_reseller_id::text, ''), coalesce(r.username, ''),
			       p.disk_mb, p.inodes, p.max_bandwidth_mb, p.bandwidth_suspend, p.cpu_millicores, p.memory_mb,
			       p.tasks_max, p.iops_limit,
			       p.max_domains, p.max_subdomains, p.max_databases, p.max_mailboxes, p.max_db_connections, p.mailbox_quota_mb, p.max_hourly_email, p.php_versions,
			       p.max_backup_destinations, p.backup_retention_days, p.php_max_children, p.max_upload_mb, p.valkey_max_mb,
			       (SELECT count(*) FROM accounts a WHERE a.plan_id = p.id AND a.deleted_at IS NULL)
			  FROM plans p
			  JOIN feature_sets f ON f.id = p.feature_set_id
			  LEFT JOIN principals r ON r.id = p.owner_reseller_id
			 WHERE `+where+` ORDER BY (p.owner_reseller_id IS NOT NULL), p.name`, args...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Plan, error) {
			var p Plan
			err := r.Scan(&p.ID, &p.Name, &p.Description, &p.FeatureSet, &p.FeatureSetID,
				&p.OwnerResellerID, &p.OwnerReseller,
				&p.DiskMB, &p.Inodes, &p.MaxBandwidthMB, &p.BandwidthSuspend, &p.CPUMillicores,
				&p.MemoryMB, &p.TasksMax, &p.IOPSLimit, &p.MaxDomains, &p.MaxSubdomains, &p.MaxDatabases, &p.MaxMailboxes, &p.MaxDBConnections, &p.MailboxQuotaMB, &p.MaxHourlyEmail, &p.PHPVersions,
				&p.MaxBackupDestinations, &p.BackupRetentionDays, &p.PHPMaxChildren, &p.MaxUploadMB, &p.ValkeyMaxMB, &p.Accounts)
			return p, err
		})
		return err
	})
	return out, err
}

type PlanInput struct {
	OwnerResellerID                  string // "" = global admin plan; non-empty = reseller custom plan
	Name, Description, FeatureSetID  string
	DiskMB, Inodes, MaxBandwidthMB   int64
	BandwidthSuspend                 bool
	CPUMillicores, MemoryMB          int
	TasksMax, IOPSLimit              int // TasksMax: 0 = unlimited; IOPSLimit: 0 = unlimited
	MaxDomains, MaxSubdomains        int
	MaxDatabases, MaxMailboxes       int
	MaxDBConnections, MailboxQuotaMB int
	MaxHourlyEmail                   int      // per mailbox; 0: no cap
	MaxBackupDestinations            int      // the customer's own backup destinations; 0: none
	BackupRetentionDays              int      // the longest a customer's own backups are kept; 0: 14
	PHPMaxChildren, MaxUploadMB      int      // PHP processes per version, upload size; 0: 10 and 64
	ValkeyMaxMB                      int      // the most Valkey memory an account can choose; 0: 256
	PHPVersions                      []string // nil: the default set (create) or unchanged (update)
}

func (db *DB) CreatePlan(ctx context.Context, in PlanInput) (string, error) {
	var id string
	err := db.Pool.QueryRow(ctx, `
		INSERT INTO plans (owner_reseller_id, name, description, feature_set_id, disk_mb, inodes, max_bandwidth_mb, bandwidth_suspend, cpu_millicores, memory_mb,
		                   max_domains, max_subdomains, max_databases, max_mailboxes, max_db_connections, php_versions, mailbox_quota_mb, max_hourly_email,
		                   max_backup_destinations, backup_retention_days, php_max_children, max_upload_mb, valkey_max_mb, tasks_max, iops_limit)
		VALUES (NULLIF($22, '')::uuid, $1, $2, $3, $4, $5, $23, $24, $6, $7, $8, $25, $9, $10, $11, coalesce($12::text[], ARRAY['7.4','8.0','8.1','8.2','8.3','8.4','8.5','8.6']), $13, $14, $15, coalesce(NULLIF($16, 0), 14),
		        coalesce(NULLIF($17, 0), 10), coalesce(NULLIF($18, 0), 64), coalesce(NULLIF($19, 0), 256), $20, $21)
		RETURNING id::text`,
		in.Name, in.Description, in.FeatureSetID, in.DiskMB, in.Inodes, in.CPUMillicores, in.MemoryMB,
		in.MaxDomains, in.MaxDatabases, in.MaxMailboxes, in.MaxDBConnections, in.PHPVersions, in.MailboxQuotaMB, in.MaxHourlyEmail,
		in.MaxBackupDestinations, in.BackupRetentionDays, in.PHPMaxChildren, in.MaxUploadMB, in.ValkeyMaxMB, in.TasksMax, in.IOPSLimit,
		in.OwnerResellerID, in.MaxBandwidthMB, in.BandwidthSuspend, in.MaxSubdomains).Scan(&id)
	return id, mapConflict(err)
}

// ───────────────────────────── accounts

type Account struct {
	ID, Username, Email, Plan, Node, Status string
	Reseller                                string // the reseller's username, "" if none
	UID                                     int
	Desired, Observed                       int64
	CreatedAt                               time.Time
}

// ListAccounts lists the live accounts the scope may see, newest first.
func (db *DB) ListAccounts(ctx context.Context, sc Scope) ([]Account, error) {
	var out []Account
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT a.id::text, p.username, p.email, pl.name, n.hostname, a.status, coalesce(r.username, ''), a.unix_uid,
			       a.desired_generation, a.observed_generation, a.created_at
			  FROM accounts a
			  JOIN principals p ON p.id = a.principal_id
			  JOIN plans pl ON pl.id = a.plan_id
			  JOIN nodes n ON n.id = a.node_id
			  LEFT JOIN principals r ON r.id = a.reseller_id
			 WHERE a.deleted_at IS NULL AND `+sc.where("a.id", 1)+`
			 ORDER BY a.created_at DESC`, sc.args()...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Account, error) {
			var a Account
			err := r.Scan(&a.ID, &a.Username, &a.Email, &a.Plan, &a.Node, &a.Status, &a.Reseller, &a.UID,
				&a.Desired, &a.Observed, &a.CreatedAt)
			return a, err
		})
		return err
	})
	return out, err
}

type AccountInput struct {
	Username, Email, PasswordHash, PlanID string
	// NodeID: "" picks the ready web node with the fewest accounts.
	NodeID string
	// ResellerID: the reseller who owns the account ("" = the provider's own). The
	// reseller's package limits are checked in the same transaction.
	ResellerID string
	// WebServer: initial default origin web server ("nginx" or "apache"; "" -> "nginx").
	WebServer string
}

// TenantPayload mirrors agent.proto TenantSpec (JSON form used in the outbox).
type TenantPayload struct {
	UnixUID     int            `json:"unix_uid"`
	Username    string         `json:"username"`
	Suspended   bool           `json:"suspended"`
	Limits      map[string]any `json:"limits"`
	PHPVersions []string       `json:"php_versions"`
	// The website mail relay (the account's mail node); empty without mail. The password
	// goes sealed beside the payload, once.
	MailRelayHost string `json:"mail_relay_host,omitempty"`
	MailRelayUser string `json:"mail_relay_user,omitempty"`
	// The web stack (ADR-033). The cache's purge token isn't here: the dispatcher adds it.
	WebServer     string        `json:"web_server"`
	Vinyl         VinylPayload  `json:"vinyl"`
	Valkey        ValkeyPayload `json:"valkey"`
	PHP           PHPPayload    `json:"php"`
	SFTPEnabled   bool          `json:"sftp_enabled"`
	SSHPublicKeys []string      `json:"ssh_public_keys,omitempty"`
	Deleted       bool          `json:"deleted,omitempty"` // tombstone marker (see nodes.BuildApply)
}

// CreateAccount creates the user principal, the tenant account and its generation-1
// outbox entry in one transaction.
func (db *DB) CreateAccount(ctx context.Context, in AccountInput) (id string, uid int, err error) {
	sc := AllAccounts
	if in.ResellerID != "" {
		sc = OnlyReseller(in.ResellerID)
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		id, uid, err = createAccountTx(ctx, tx, in)
		return err
	})
	return id, uid, err
}

// createAccountTx makes the principal and the account and queues the tenant, in tx.
func createAccountTx(ctx context.Context, tx pgx.Tx, in AccountInput) (id string, uid int, err error) {
	if in.ResellerID != "" {
		if err := resellerRoom(ctx, tx, in.ResellerID, in.PlanID, ""); err != nil {
			return "", 0, err
		}
	}
	if in.NodeID == "" {
		if in.NodeID, err = resolveNode(ctx, tx, ""); err != nil {
			return "", 0, err
		}
	}
	var principalID string
	if err := tx.QueryRow(ctx, `
		INSERT INTO principals (kind, username, email, password_hash)
		VALUES ('user', $1, $2, $3) RETURNING id::text`,
		in.Username, in.Email, in.PasswordHash).Scan(&principalID); err != nil {
		return "", 0, mapConflict(err)
	}
	if err := tx.QueryRow(ctx, `
		INSERT INTO accounts (principal_id, plan_id, node_id, reseller_id, unix_uid, status, web_server)
		VALUES ($1, $2, $3, NULLIF($4, '')::uuid, nextval('account_uid_seq'), 'provisioning', coalesce(NULLIF($5, ''), 'nginx'))
		RETURNING id::text, unix_uid`, principalID, in.PlanID, in.NodeID, in.ResellerID, in.WebServer).Scan(&id, &uid); err != nil {
		return "", 0, mapConflict(err)
	}
	p, nodeID, err := tenantPayload(ctx, tx, id)
	if err != nil {
		return "", 0, err
	}
	return id, uid, Enqueue(ctx, tx, Change{Kind: KindTenant, ID: id, NodeID: nodeID, Payload: p}, 1)
}

// ───────────────────────────── audit & rate limits

type AuditEntry struct {
	ActorID, Via, Action, TargetKind, TargetID string
	IP                                         netip.Addr
	Details                                    any
}

func normalizeAuditEntry(e AuditEntry) (AuditEntry, []byte) {
	var detailsMap map[string]any
	if e.Details != nil {
		if raw, err := json.Marshal(e.Details); err == nil && len(raw) > 0 && raw[0] == '{' {
			_ = json.Unmarshal(raw, &detailsMap)
		}
	}
	if e.ActorID != "" && !reUUID.MatchString(e.ActorID) {
		e.ActorID = ""
	}
	if e.TargetID != "" && !reUUID.MatchString(e.TargetID) {
		if detailsMap == nil {
			detailsMap = map[string]any{}
		}
		if _, exists := detailsMap["target_ref"]; !exists {
			detailsMap["target_ref"] = e.TargetID
		}
		e.TargetID = ""
	}
	var details []byte
	if detailsMap != nil {
		details, _ = json.Marshal(detailsMap)
	} else if e.Details != nil {
		details, _ = json.Marshal(e.Details)
	}
	if len(details) == 0 {
		details = []byte(`{}`)
	}
	return e, details
}

func (db *DB) Audit(ctx context.Context, e AuditEntry) error {
	e, details := normalizeAuditEntry(e)
	var ip *netip.Addr
	if e.IP.IsValid() {
		ip = &e.IP
	}
	_, err := db.Pool.Exec(ctx, `
		INSERT INTO audit_log (actor_id, via, ip, action, target_kind, target_id, details)
		VALUES (NULLIF($1, '')::uuid, $2, $3, $4, NULLIF($5, ''), NULLIF($6, '')::uuid, $7)`,
		e.ActorID, e.Via, ip, e.Action, e.TargetKind, e.TargetID, details)
	return err
}

type AuditRow struct {
	At                        time.Time
	Actor, Action, TargetKind string
	IP                        string
}

func (db *DB) RecentAudit(ctx context.Context, limit int) ([]AuditRow, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT l.at, coalesce(p.username, 'system'), l.action, coalesce(l.target_kind, ''), coalesce(host(l.ip), '')
		  FROM audit_log l LEFT JOIN principals p ON p.id = l.actor_id
		 ORDER BY l.id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (AuditRow, error) {
		var a AuditRow
		return a, r.Scan(&a.At, &a.Actor, &a.Action, &a.TargetKind, &a.IP)
	})
}

// RateLimitHit counts one hit in a fixed window and reports whether the bucket is
// still within limit.
func (db *DB) RateLimitHit(ctx context.Context, bucket string, limit int, window time.Duration) (bool, error) {
	var hits int
	err := db.Pool.QueryRow(ctx, `
		INSERT INTO rate_limits AS r (bucket, hits, window_end) VALUES ($1, 1, $2)
		ON CONFLICT (bucket) DO UPDATE SET
		  hits       = CASE WHEN r.window_end <= now() THEN 1 ELSE r.hits + 1 END,
		  window_end = CASE WHEN r.window_end <= now() THEN EXCLUDED.window_end ELSE r.window_end END
		RETURNING hits`, bucket, time.Now().Add(window)).Scan(&hits)
	return hits <= limit, err
}

func (db *DB) RateLimitReset(ctx context.Context, bucket string) error {
	_, err := db.Pool.Exec(ctx, `DELETE FROM rate_limits WHERE bucket = $1`, bucket)
	return err
}
