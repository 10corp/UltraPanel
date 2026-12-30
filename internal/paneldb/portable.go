package paneldb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/auth"
	"github.com/10corp/ultrapanel/internal/cpbackup"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/mailcfg"
	"github.com/10corp/ultrapanel/internal/pkgacct"
	"github.com/10corp/ultrapanel/internal/restorepkg"
	"github.com/10corp/ultrapanel/internal/webstack"
)

// RestoreDBOptions configures how RestoreManifest creates a destination tenant in PG.
type RestoreDBOptions struct {
	Username, Email, PasswordHash string
	PlanID, NodeID, ResellerID    string
	ActorID                       string
}

func resolveAccountIDTx(ctx context.Context, q queryRower, sc Scope, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", ErrNotFound
	}
	cond := `lower(p.username) = lower($1)`
	if reUUID.MatchString(ref) {
		cond = `a.id::text = $1`
	}
	var id string
	err := q.QueryRow(ctx, `
		SELECT a.id::text FROM accounts a JOIN principals p ON p.id = a.principal_id
		 WHERE `+cond+` AND a.deleted_at IS NULL AND a.status <> 'terminating' AND `+sc.where("a.id", 2),
		append([]any{ref}, sc.args()...)...).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// ExportManifest snapshots every configuration object of an account (sites, WAF, Nginx rules,
// PHP settings, Valkey, Vinyl, SFTP keys, MySQL DBs/users/grants, mail + Sieve, DNS, cron)
// into a versioned pkgacct.Manifest ready for streaming export.
func (db *DB) ExportManifest(ctx context.Context, sc Scope, accountRef string, includePasswordHash bool) (pkgacct.Manifest, error) {
	var m pkgacct.Manifest
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		id, err := resolveAccountIDTx(ctx, tx, sc, accountRef)
		if err != nil {
			return err
		}

		var pwHash string
		var phpINI []byte
		var acct pkgacct.AccountSpec
		err = tx.QueryRow(ctx, `
			SELECT p.username, p.email, a.unix_uid, a.status, coalesce(p.password_hash, ''), pl.name,
			       a.web_server, a.vinyl_enabled, a.vinyl_preset, a.vinyl_ttl_seconds, a.vinyl_bypass_paths, a.vinyl_bypass_cookies,
			       a.valkey_enabled, a.valkey_memory_mb, a.sftp_enabled, a.php_ini, a.malware_scan_schedule
			  FROM accounts a JOIN principals p ON p.id = a.principal_id JOIN plans pl ON pl.id = a.plan_id
			 WHERE a.id = $1`, id).
			Scan(&acct.Username, &acct.Email, &acct.OriginUID, &acct.Status, &pwHash, &acct.PlanName,
				&acct.WebServer, &acct.Vinyl.Enabled, &acct.Vinyl.Preset, &acct.Vinyl.TTL, &acct.Vinyl.BypassPaths, &acct.Vinyl.BypassCookies,
				&acct.Valkey.Enabled, &acct.Valkey.MemoryMB, &acct.SFTPEnabled, &phpINI, &acct.MalwareScanSchedule)
		if err != nil {
			return err
		}
		if includePasswordHash {
			acct.PasswordHash = pwHash
		}
		if len(phpINI) > 0 {
			_ = json.Unmarshal(phpINI, &acct.PHPIni)
		}

		krows, err := tx.Query(ctx, `SELECT label, public_key, fingerprint FROM sftp_keys WHERE account_id = $1 ORDER BY created_at`, id)
		if err != nil {
			return err
		}
		acct.SSHKeys, err = pgx.CollectRows(krows, func(r pgx.CollectableRow) (pkgacct.SSHKeySpec, error) {
			var k pkgacct.SSHKeySpec
			return k, r.Scan(&k.Label, &k.PublicKey, &k.Fingerprint)
		})
		if err != nil {
			return err
		}
		m.Account = acct

		if m.Sites, err = exportSitesTx(ctx, tx, id, acct.OriginUID); err != nil {
			return err
		}
		if m.Databases, m.DatabaseUsers, err = exportDatabasesTx(ctx, tx, id, acct.OriginUID); err != nil {
			return err
		}
		if m.MailDomains, err = exportMailTx(ctx, tx, id); err != nil {
			return err
		}
		if m.DNSZones, err = exportDNSTx(ctx, tx, id); err != nil {
			return err
		}
		if m.CronJobs, err = exportCronsTx(ctx, tx, id); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return pkgacct.Manifest{}, err
	}
	return m, m.Validate()
}

func exportSitesTx(ctx context.Context, tx pgx.Tx, accountID string, accountUID int) ([]pkgacct.SiteSpec, error) {
	rows, err := tx.Query(ctx, `
		SELECT d.name, coalesce(d.unix_uid, $2), d.docroot, coalesce(d.php_version, ''), d.vinyl_enabled, d.web_server, d.hsts,
		       coalesce(d.redirect_to, ''), d.waf_mode, d.waf_exceptions, d.nginx_rules,
		       coalesce((SELECT array_agg(x.name ORDER BY x.name) FROM domains x
		                  WHERE x.parent_domain_id = d.id AND x.deleted_at IS NULL), '{}')
		  FROM domains d WHERE d.account_id = $1 AND d.kind IN ('primary','addon') AND d.deleted_at IS NULL
		 ORDER BY d.created_at, d.id`, accountID, accountUID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (pkgacct.SiteSpec, error) {
		var s pkgacct.SiteSpec
		return s, r.Scan(&s.Name, &s.OriginUID, &s.Docroot, &s.PHPVersion, &s.Vinyl, &s.WebServer, &s.HSTS,
			&s.RedirectTo, &s.WAFMode, &s.WAFExceptions, &s.NginxRules, &s.Aliases)
	})
}

func exportDatabasesTx(ctx context.Context, tx pgx.Tx, accountID string, uid int) ([]pkgacct.DatabaseSpec, []pkgacct.DatabaseUserSpec, error) {
	drows, err := tx.Query(ctx, `
		SELECT name, charset, collation_name FROM databases WHERE account_id = $1 AND deleted_at IS NULL ORDER BY name`, accountID)
	if err != nil {
		return nil, nil, err
	}
	dbs, err := pgx.CollectRows(drows, func(r pgx.CollectableRow) (pkgacct.DatabaseSpec, error) {
		var d pkgacct.DatabaseSpec
		if err := r.Scan(&d.Name, &d.Charset, &d.Collation); err != nil {
			return d, err
		}
		d.Suffix = pkgacct.StripTenantPrefix(uid, d.Name)
		d.DumpPath = path.Join("databases", d.Suffix+".sql")
		return d, nil
	})
	if err != nil {
		return nil, nil, err
	}

	urows, err := tx.Query(ctx, `
		SELECT id::text, username, host_pattern FROM database_users WHERE account_id = $1 AND deleted_at IS NULL ORDER BY username`, accountID)
	if err != nil {
		return nil, nil, err
	}
	type userRow struct {
		id   string
		spec pkgacct.DatabaseUserSpec
	}
	rawUsers, err := pgx.CollectRows(urows, func(r pgx.CollectableRow) (userRow, error) {
		var u userRow
		if err := r.Scan(&u.id, &u.spec.Username, &u.spec.HostPattern); err != nil {
			return u, err
		}
		u.spec.Suffix = pkgacct.StripTenantPrefix(uid, u.spec.Username)
		return u, nil
	})
	if err != nil {
		return nil, nil, err
	}
	users := make([]pkgacct.DatabaseUserSpec, len(rawUsers))
	for i, u := range rawUsers {
		grows, err := tx.Query(ctx, `
			SELECT d.name, g.privileges FROM database_grants g JOIN databases d ON d.id = g.database_id
			 WHERE g.database_user_id = $1 AND d.deleted_at IS NULL ORDER BY d.name`, u.id)
		if err != nil {
			return nil, nil, err
		}
		u.spec.Grants, err = pgx.CollectRows(grows, func(r pgx.CollectableRow) (pkgacct.DatabaseGrantSpec, error) {
			var g pkgacct.DatabaseGrantSpec
			var dbName string
			if err := r.Scan(&dbName, &g.Privileges); err != nil {
				return g, err
			}
			g.DatabaseSuffix = pkgacct.StripTenantPrefix(uid, dbName)
			return g, nil
		})
		if err != nil {
			return nil, nil, err
		}
		users[i] = u.spec
	}
	return dbs, users, nil
}

func exportMailTx(ctx context.Context, tx pgx.Tx, accountID string) ([]pkgacct.MailDomainSpec, error) {
	rows, err := tx.Query(ctx, `
		SELECT m.id::text, d.name, m.dkim_selector
		  FROM mail_domains m JOIN domains d ON d.id = m.domain_id
		 WHERE m.account_id = $1 AND m.deleted_at IS NULL ORDER BY d.name`, accountID)
	if err != nil {
		return nil, err
	}
	type mdRow struct {
		id   string
		spec pkgacct.MailDomainSpec
	}
	mds, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (mdRow, error) {
		var m mdRow
		return m, r.Scan(&m.id, &m.spec.Domain, &m.spec.DKIMSelector)
	})
	if err != nil {
		return nil, err
	}
	out := make([]pkgacct.MailDomainSpec, len(mds))
	for i, md := range mds {
		brows, err := tx.Query(ctx, `
			SELECT id::text, local_part, password_hash, quota_mb FROM mailboxes
			 WHERE mail_domain_id = $1 AND deleted_at IS NULL ORDER BY local_part`, md.id)
		if err != nil {
			return nil, err
		}
		type mbRow struct {
			id   string
			spec pkgacct.MailboxSpec
		}
		mbs, err := pgx.CollectRows(brows, func(r pgx.CollectableRow) (mbRow, error) {
			var b mbRow
			return b, r.Scan(&b.id, &b.spec.LocalPart, &b.spec.PasswordHash, &b.spec.QuotaMB)
		})
		if err != nil {
			return nil, err
		}
		for _, b := range mbs {
			srows, err := tx.Query(ctx, `
				SELECT id::text, name, priority, enabled, match_field, match_op, match_value, action, action_value
				  FROM mail_sieve_rules WHERE mailbox_id = $1 ORDER BY priority, created_at, id`, b.id)
			if err != nil {
				return nil, err
			}
			b.spec.SieveRules, err = pgx.CollectRows(srows, func(r pgx.CollectableRow) (mailcfg.SieveRule, error) {
				var sr mailcfg.SieveRule
				return sr, r.Scan(&sr.ID, &sr.Name, &sr.Priority, &sr.Enabled, &sr.MatchField, &sr.MatchOp, &sr.MatchValue, &sr.Action, &sr.ActionValue)
			})
			if err != nil {
				return nil, err
			}
			md.spec.Mailboxes = append(md.spec.Mailboxes, b.spec)
		}

		arows, err := tx.Query(ctx, `
			SELECT source_local_part, destinations FROM mail_aliases
			 WHERE mail_domain_id = $1 AND deleted_at IS NULL ORDER BY source_local_part`, md.id)
		if err != nil {
			return nil, err
		}
		md.spec.Aliases, err = pgx.CollectRows(arows, func(r pgx.CollectableRow) (pkgacct.MailAliasSpec, error) {
			var a pkgacct.MailAliasSpec
			return a, r.Scan(&a.SourceLocalPart, &a.Destinations)
		})
		if err != nil {
			return nil, err
		}
		out[i] = md.spec
	}
	return out, nil
}

func exportDNSTx(ctx context.Context, tx pgx.Tx, accountID string) ([]pkgacct.DNSZoneSpec, error) {
	rows, err := tx.Query(ctx, `
		SELECT z.id::text, d.name, z.serial
		  FROM dns_zones z JOIN domains d ON d.id = z.domain_id
		 WHERE z.account_id = $1 AND z.deleted_at IS NULL ORDER BY d.name`, accountID)
	if err != nil {
		return nil, err
	}
	type zRow struct {
		id   string
		spec pkgacct.DNSZoneSpec
	}
	zs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (zRow, error) {
		var z zRow
		return z, r.Scan(&z.id, &z.spec.Domain, &z.spec.Serial)
	})
	if err != nil {
		return nil, err
	}
	out := make([]pkgacct.DNSZoneSpec, len(zs))
	for i, z := range zs {
		rs, err := zoneRecords(ctx, tx, z.id)
		if err != nil {
			return nil, err
		}
		z.spec.Records = plain(rs)
		out[i] = z.spec
	}
	return out, nil
}

func exportCronsTx(ctx context.Context, tx pgx.Tx, accountID string) ([]pkgacct.CronJobSpec, error) {
	rows, err := tx.Query(ctx, `
		SELECT description, coalesce(nullif(cron_expr, ''), schedule), command, php_version, enabled
		  FROM cron_jobs WHERE account_id = $1 AND deleted_at IS NULL ORDER BY created_at, id`, accountID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (pkgacct.CronJobSpec, error) {
		var c pkgacct.CronJobSpec
		return c, r.Scan(&c.Description, &c.CronExpr, &c.Command, &c.PHPVersion, &c.Enabled)
	})
}

// DestinationCaps inspects the target UltraPanel plan (by UUID, name, or default fallback) and
// returns its supported features/PHP versions plus the resolved planID and nodeID.
func (db *DB) DestinationCaps(ctx context.Context, planRef, nodeRef string) (caps restorepkg.DestCaps, planID, nodeID string, err error) {
	caps = restorepkg.DestCaps{AllowApache: true}
	var features []string
	var where string
	var args []any
	switch {
	case reUUID.MatchString(planRef):
		where, args = `p.id::text = $1`, []any{planRef}
	case strings.TrimSpace(planRef) != "":
		where, args = `lower(p.name) = lower($1)`, []any{strings.TrimSpace(planRef)}
	default:
		where = `true`
	}
	err = db.Pool.QueryRow(ctx, `
		SELECT p.id::text, p.php_versions, fs.features
		  FROM plans p JOIN feature_sets fs ON fs.id = p.feature_set_id
		 WHERE `+where+`
		 ORDER BY p.name = 'default' DESC, p.created_at LIMIT 1`, args...).
		Scan(&planID, &caps.AllowedPHPVersions, &features)
	if errors.Is(err, pgx.ErrNoRows) {
		return caps, "", "", ErrNoSuchPlan
	}
	if err != nil {
		return caps, "", "", err
	}
	caps.AllowVinyl = slices.Contains(features, "vinyl")
	caps.AllowValkey = slices.Contains(features, "valkey")

	nodeRef = strings.TrimSpace(nodeRef)
	if nodeRef != "" {
		nWhere := `lower(hostname) = lower($1)`
		if reUUID.MatchString(nodeRef) {
			nWhere = `id::text = $1`
		}
		err = db.Pool.QueryRow(ctx, `SELECT id::text FROM nodes WHERE `+nWhere+` AND 'web' = ANY(roles) AND status = 'ready' LIMIT 1`,
			nodeRef).Scan(&nodeID)
		if errors.Is(err, pgx.ErrNoRows) {
			return caps, "", "", fmt.Errorf("%w (%s)", ErrNoNode, nodeRef)
		}
	}
	return caps, planID, nodeID, err
}

// RestoreManifest atomically creates the destination account and rebuilds all exported
// settings, sites, DBs, users, SSH keys, crons, mail, and DNS records in one PG transaction.
func (db *DB) RestoreManifest(ctx context.Context, m pkgacct.Manifest, opts RestoreDBOptions, seal Sealer) (restorepkg.ProvisionResult, error) {
	var res restorepkg.ProvisionResult
	if err := m.Validate(); err != nil {
		return res, err
	}
	planID := opts.PlanID
	nodeID := opts.NodeID
	if planID == "" {
		var derr error
		_, planID, nodeID, derr = db.DestinationCaps(ctx, m.Account.PlanName, opts.NodeID)
		if derr != nil {
			return res, derr
		}
	} else if nodeID != "" && !reUUID.MatchString(nodeID) {
		var derr error
		_, _, nodeID, derr = db.DestinationCaps(ctx, planID, nodeID)
		if derr != nil {
			return res, derr
		}
	}

	username := strings.TrimSpace(opts.Username)
	if username == "" {
		username = m.Account.Username
	}
	email := strings.TrimSpace(opts.Email)
	if email == "" {
		email = m.Account.Email
	}
	pwHash := opts.PasswordHash
	if pwHash == "" {
		pwHash = m.Account.PasswordHash
	}
	if pwHash == "" {
		var herr error
		pwHash, herr = auth.HashPassword(auth.GeneratePassword())
		if herr != nil {
			return res, herr
		}
	}

	res.SiteUIDs = map[string]int{}
	res.DBMap = map[string]string{}
	res.DBUserPasswords = map[string]string{}

	err := db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		acctID, uid, err := createAccountTx(ctx, tx, AccountInput{
			Username:     username,
			Email:        email,
			PasswordHash: pwHash,
			PlanID:       planID,
			NodeID:       nodeID,
			ResellerID:   opts.ResellerID,
			WebServer:    m.Account.WebServer,
		})
		if err != nil {
			return err
		}
		res.AccountID, res.Username, res.NewUID = acctID, username, uid

		phpINIBytes, _ := json.Marshal(m.Account.PHPIni)
		targetStatus := "provisioning"
		if m.Account.Status == "suspended" {
			targetStatus = "suspended"
		}
		preset := m.Account.Vinyl.Preset
		if preset != "wordpress" && preset != "drupal11" {
			preset = "none"
		}
		ttl := m.Account.Vinyl.TTL
		if ttl < webstack.MinVinylTTL || ttl > webstack.MaxVinylTTL {
			ttl = 300
		}
		valMem := max(32, m.Account.Valkey.MemoryMB)
		malSched := m.Account.MalwareScanSchedule
		if malSched != "daily" && malSched != "weekly" {
			malSched = "off"
		}
		if _, err := tx.Exec(ctx, `
			UPDATE accounts
			   SET status = $2,
			       web_server = coalesce(NULLIF($3, ''), 'nginx'),
			       vinyl_enabled = $4, vinyl_preset = $5, vinyl_ttl_seconds = $6,
			       vinyl_bypass_paths = $7, vinyl_bypass_cookies = $8,
			       valkey_enabled = $9, valkey_memory_mb = least($10, (SELECT pl.valkey_max_mb FROM plans pl WHERE pl.id = plan_id)),
			       sftp_enabled = $11, php_ini = $12, malware_scan_schedule = $13
			 WHERE id = $1`,
			acctID, targetStatus, m.Account.WebServer,
			m.Account.Vinyl.Enabled, preset, ttl, nonNil(m.Account.Vinyl.BypassPaths), nonNil(m.Account.Vinyl.BypassCookies),
			m.Account.Valkey.Enabled, valMem, m.Account.SFTPEnabled, phpINIBytes, malSched); err != nil {
			return err
		}

		for _, k := range m.Account.SSHKeys {
			norm, fp, ok := webstack.ParseSSHPublicKey(k.PublicKey)
			if !ok {
				res.Warnings = append(res.Warnings, fmt.Sprintf("skipped invalid SSH key %q", k.Label))
				continue
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO sftp_keys (account_id, label, public_key, fingerprint)
				VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, acctID, k.Label, norm, fp); err != nil {
				return err
			}
		}
		if err := pushTenant(ctx, tx, acctID); err != nil {
			return err
		}

		domainIDByName, err := db.restoreSitesTx(ctx, tx, acctID, m.Sites, &res)
		if err != nil {
			return err
		}
		if err := db.restoreDatabasesTx(ctx, tx, acctID, m.Databases, m.DatabaseUsers, seal, &res); err != nil {
			return err
		}
		if err := db.restoreCronsTx(ctx, tx, acctID, uid, m.CronJobs, &res); err != nil {
			return err
		}
		if err := db.restoreMailTx(ctx, tx, acctID, domainIDByName, m.MailDomains, seal, &res); err != nil {
			return err
		}
		if err := db.restoreDNSTx(ctx, tx, acctID, domainIDByName, m.DNSZones, &res); err != nil {
			return err
		}
		return nil
	})
	return res, err
}

func (db *DB) restoreSitesTx(ctx context.Context, tx pgx.Tx, acctID string, sites []pkgacct.SiteSpec, res *restorepkg.ProvisionResult) (map[string]string, error) {
	domainIDs := map[string]string{}
	for _, s := range sites {
		siteID, err := createSite(ctx, tx, AllAccounts, SiteInput{
			AccountID:  acctID,
			Name:       s.Name,
			Aliases:    s.Aliases,
			Docroot:    s.Docroot,
			PHPVersion: s.PHPVersion,
			HSTS:       s.HSTS,
			WebServer:  s.WebServer,
		})
		if err != nil {
			return nil, fmt.Errorf("restore site %s: %w", s.Name, err)
		}
		waf := s.WAFMode
		if waf != "detect" && waf != "on" {
			waf = "off"
		}
		var ex []int32 = s.WAFExceptions
		if ex == nil {
			ex = []int32{}
		}
		var siteUID int
		if err := tx.QueryRow(ctx, `
			UPDATE domains SET vinyl_enabled = $2, waf_mode = $3, waf_exceptions = $4, nginx_rules = $5, redirect_to = NULLIF($6, '')
			 WHERE id = $1
			RETURNING coalesce(unix_uid, 0)`,
			siteID, s.Vinyl, waf, ex, s.NginxRules, s.RedirectTo).Scan(&siteUID); err != nil {
			return nil, err
		}
		if res != nil && siteUID >= 100000 {
			res.SiteUIDs[s.Name] = siteUID
		}
		if err := pushSite(ctx, tx, acctID, siteID, false); err != nil {
			return nil, err
		}
		domainIDs[s.Name] = siteID
	}
	return domainIDs, nil
}

func (db *DB) restoreDatabasesTx(ctx context.Context, tx pgx.Tx, acctID string, dbs []pkgacct.DatabaseSpec, users []pkgacct.DatabaseUserSpec, seal Sealer, res *restorepkg.ProvisionResult) error {
	dbIDBySuffix := map[string]string{}
	for _, d := range dbs {
		dbID, newName, err := createDatabase(ctx, tx, AllAccounts, DatabaseInput{AccountID: acctID, Suffix: d.Suffix})
		if err != nil {
			return fmt.Errorf("restore database %s: %w", d.Suffix, err)
		}
		if d.Charset != "" && d.Collation != "" {
			if _, err := tx.Exec(ctx, `UPDATE databases SET charset = $2, collation_name = $3 WHERE id = $1`,
				dbID, d.Charset, d.Collation); err != nil {
				return err
			}
		}
		dbIDBySuffix[d.Suffix] = dbID
		res.DBMap[d.Suffix] = newName
	}

	for _, u := range users {
		var dbIDs []string
		for _, g := range u.Grants {
			if id := dbIDBySuffix[g.DatabaseSuffix]; id != "" {
				dbIDs = append(dbIDs, id)
			}
		}
		suffix := cpbackup.Suffix(u.Suffix, 22)
		pw := auth.GeneratePassword()
		_, newUser, err := createDatabaseUser(ctx, tx, AllAccounts, DatabaseUserInput{
			AccountID:   acctID,
			Suffix:      suffix,
			Password:    pw,
			DatabaseIDs: dbIDs,
		}, seal)
		if err != nil {
			if errors.Is(err, ErrConflict) {
				suffix = cpbackup.Suffix(suffix+"_1", 22)
				_, newUser, err = createDatabaseUser(ctx, tx, AllAccounts, DatabaseUserInput{
					AccountID: acctID, Suffix: suffix, Password: pw, DatabaseIDs: dbIDs,
				}, seal)
			}
			if err != nil {
				return fmt.Errorf("restore database user %s: %w", u.Suffix, err)
			}
		}
		res.DBUserPasswords[newUser] = pw
	}
	return nil
}

func (db *DB) restoreCronsTx(ctx context.Context, tx pgx.Tx, acctID string, uid int, crons []pkgacct.CronJobSpec, res *restorepkg.ProvisionResult) error {
	var nodeID string
	if err := tx.QueryRow(ctx, `SELECT node_id::text FROM accounts WHERE id = $1`, acctID).Scan(&nodeID); err != nil {
		return err
	}
	for _, c := range crons {
		onCal, err := webstack.CronToOnCalendar(c.CronExpr)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped cron %q: %v", c.Command, err))
			continue
		}
		argv, err := webstack.ParseCronArgv(c.Command)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped cron %q: %v", c.Command, err))
			continue
		}
		var cid string
		if err := tx.QueryRow(ctx, `
			INSERT INTO cron_jobs (account_id, schedule, cron_expr, command, description, php_version, enabled)
			VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id::text`,
			acctID, onCal, c.CronExpr, strings.Join(argv, " "), c.Description, c.PHPVersion, c.Enabled).Scan(&cid); err != nil {
			return err
		}
		if err := Enqueue(ctx, tx, Change{Kind: KindCronJob, ID: cid, NodeID: nodeID, Payload: CronJobPayload{
			UnixUID: uid, OnCalendar: onCal, Argv: argv, Enabled: c.Enabled, PHPVersion: c.PHPVersion,
		}}, 1); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) restoreMailTx(ctx context.Context, tx pgx.Tx, acctID string, domainIDs map[string]string, mds []pkgacct.MailDomainSpec, seal Sealer, res *restorepkg.ProvisionResult) error {
	if len(mds) == 0 {
		return nil
	}
	var mailNodeID, mailHost string
	err := tx.QueryRow(ctx, `
		SELECT n.id::text, n.hostname FROM nodes n
		 WHERE 'mail' = ANY(n.roles) AND n.status = 'ready'
		 ORDER BY n.created_at LIMIT 1`).Scan(&mailNodeID, &mailHost)
	if errors.Is(err, pgx.ErrNoRows) {
		res.Warnings = append(res.Warnings, "no ready mail node on destination; skipped mail domain restoration")
		return nil
	}
	if err != nil {
		return err
	}

	relaySynced := false
	for _, md := range mds {
		domID := domainIDs[md.Domain]
		if domID == "" {
			continue
		}
		sel := md.DKIMSelector
		if sel == "" {
			sel = mailcfg.Selector
		}
		var mdID string
		if err := tx.QueryRow(ctx, `
			INSERT INTO mail_domains (account_id, domain_id, mail_node_id, dkim_selector) VALUES ($1, $2, $3, $4)
			RETURNING id::text`, acctID, domID, mailNodeID, sel).Scan(&mdID); err != nil {
			return err
		}
		if !relaySynced {
			if err := syncRelay(ctx, tx, acctID, seal); err != nil {
				return err
			}
			relaySynced = true
		}
		c, err := mailDomainChange(ctx, tx, mdID)
		if err != nil {
			return err
		}
		if err := Enqueue(ctx, tx, c, 1); err != nil {
			return err
		}
		for _, mb := range md.Mailboxes {
			var mbID string
			if err := tx.QueryRow(ctx, `
				INSERT INTO mailboxes (mail_domain_id, local_part, password_hash, quota_mb)
				VALUES ($1, $2, $3, $4) RETURNING id::text`,
				mdID, mb.LocalPart, mb.PasswordHash, mb.QuotaMB).Scan(&mbID); err != nil {
				return err
			}
			for _, sr := range mb.SieveRules {
				if err := mailcfg.ValidateSieveRule(sr); err != nil {
					continue
				}
				if _, err := tx.Exec(ctx, `
					INSERT INTO mail_sieve_rules (mailbox_id, name, priority, enabled, match_field, match_op, match_value, action, action_value)
					VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING`,
					mbID, sr.Name, sr.Priority, sr.Enabled, sr.MatchField, sr.MatchOp, sr.MatchValue, sr.Action, sr.ActionValue); err != nil {
					return err
				}
			}
			addr := mb.LocalPart + "@" + md.Domain
			mp, err := mailboxPayload(ctx, tx, mbID, addr)
			if err != nil {
				return err
			}
			if err := Enqueue(ctx, tx, Change{Kind: KindMailbox, ID: mbID, NodeID: mailNodeID, Payload: mp}, 1); err != nil {
				return err
			}
		}
		for _, al := range md.Aliases {
			var aid string
			src := al.SourceLocalPart + "@" + md.Domain
			if err := tx.QueryRow(ctx, `
				INSERT INTO mail_aliases (mail_domain_id, source_local_part, destinations) VALUES ($1, $2, $3)
				RETURNING id::text`, mdID, al.SourceLocalPart, al.Destinations).Scan(&aid); err != nil {
				return err
			}
			if err := Enqueue(ctx, tx, Change{
				Kind: KindMailAlias, ID: aid, NodeID: mailNodeID,
				Payload: MailAliasPayload{Source: src, Destinations: al.Destinations},
			}, 1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (db *DB) restoreDNSTx(ctx context.Context, tx pgx.Tx, acctID string, domainIDs map[string]string, zones []pkgacct.DNSZoneSpec, res *restorepkg.ProvisionResult) error {
	if len(zones) == 0 {
		return nil
	}
	var dnsNodeID string
	err := tx.QueryRow(ctx, `
		SELECT id::text FROM nodes WHERE 'dns' = ANY(roles) AND status = 'ready' ORDER BY created_at LIMIT 1`).Scan(&dnsNodeID)
	if errors.Is(err, pgx.ErrNoRows) {
		res.Warnings = append(res.Warnings, "no ready DNS node on destination; skipped DNS zone restoration")
		return nil
	}
	if err != nil {
		return err
	}

	for _, z := range zones {
		domID := domainIDs[z.Domain]
		if domID == "" {
			continue
		}
		var normalized []dnszone.Record
		for _, rec := range z.Records {
			nrec, nerr := dnszone.Normalize(z.Domain, rec)
			if nerr == nil {
				normalized = append(normalized, nrec)
			}
		}
		if err := dnszone.Check(z.Domain, normalized); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped invalid DNS zone %s: %v", z.Domain, err))
			continue
		}
		serial := max(1, z.Serial)
		var zid string
		if err := tx.QueryRow(ctx, `
			INSERT INTO dns_zones (account_id, domain_id, node_id, serial) VALUES ($1, $2, $3, $4)
			RETURNING id::text`, acctID, domID, dnsNodeID, serial).Scan(&zid); err != nil {
			return err
		}
		for _, rec := range normalized {
			if err := insertRecord(ctx, tx, zid, rec); err != nil {
				return err
			}
		}
		c, err := zoneChange(ctx, tx, zid)
		if err != nil {
			return err
		}
		if err := Enqueue(ctx, tx, c, 1); err != nil {
			return err
		}
	}
	return nil
}
