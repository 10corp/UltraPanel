package paneldb

// Account lifecycle: suspend, unsuspend, change plan, reset the owner's password,
// terminate. Each runs in one transaction that locks the account row, changes it and
// queues the resulting desired state for the account's node (tenant, sites, database
// users) through the outbox.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/mailcfg"
	"github.com/10corp/ultrapanel/internal/webstack"
)

var (
	// ErrState: the action isn't possible in the resource's current state
	// (suspending a suspended account, for example).
	ErrState = errors.New("paneldb: not allowed in the current state")
	// ErrNoSuchPlan: the plan to move to doesn't exist.
	ErrNoSuchPlan = errors.New("paneldb: no such plan")
)

// PHPInUseError: a plan change would remove PHP versions that sites still use.
// errors.Is(err, ErrNotInPlan) is true for it.
type PHPInUseError struct{ Versions []string }

func (e *PHPInUseError) Error() string {
	return "paneldb: sites use PHP " + strings.Join(e.Versions, ", ") + ", which the plan doesn't include"
}
func (e *PHPInUseError) Is(target error) bool { return target == ErrNotInPlan }

// lockAccount locks a live (not deleted) account the scope may change (a reseller can't
// change one the provider suspended).
func lockAccount(ctx context.Context, tx pgx.Tx, sc Scope, id string) (status, principalID string, err error) {
	if !reUUID.MatchString(id) {
		return "", "", ErrNotFound
	}
	err = tx.QueryRow(ctx, `
		SELECT status, principal_id::text FROM accounts
		 WHERE id = $1 AND deleted_at IS NULL AND `+sc.where("id", 2)+`
		   FOR UPDATE`, id, sc.all, sc.account, sc.reseller).Scan(&status, &principalID)
	if err == pgx.ErrNoRows {
		return "", "", ErrNotFound
	}
	if err == nil {
		err = notFrozen(ctx, tx, sc, "$1", id)
	}
	return status, principalID, err
}

// tenantPayload is the account's tenant spec as it should be now (plan limits, status).
func tenantPayload(ctx context.Context, tx pgx.Tx, accountID string) (TenantPayload, string, error) {
	var p TenantPayload
	var nodeID, status string
	var diskMB, inodes int64
	var cpu, memMB, tasks, iops, port, dbConns int
	var phpINI, phpCLI []byte
	err := tx.QueryRow(ctx, `
		SELECT a.unix_uid, a.node_id::text, a.status, pl.disk_mb, pl.inodes, pl.cpu_millicores, pl.memory_mb,
		       pl.tasks_max, pl.iops_limit, pl.port_speed_mbps, pl.max_db_connections, pl.php_versions,
		       a.web_server, a.vinyl_enabled, a.vinyl_preset, a.vinyl_ttl_seconds, a.vinyl_bypass_paths, a.vinyl_bypass_cookies,
		       a.valkey_enabled, least(a.valkey_memory_mb, pl.valkey_max_mb), pl.php_max_children, pl.max_upload_mb,
		       a.sftp_enabled, a.php_ini, a.php_cli_ini
		  FROM accounts a JOIN plans pl ON pl.id = a.plan_id
		 WHERE a.id = $1`, accountID).
		Scan(&p.UnixUID, &nodeID, &status, &diskMB, &inodes, &cpu, &memMB, &tasks, &iops, &port, &dbConns, &p.PHPVersions,
			&p.WebServer, &p.Vinyl.Enabled, &p.Vinyl.Preset, &p.Vinyl.TTL, &p.Vinyl.BypassPaths, &p.Vinyl.BypassCookies,
			&p.Valkey.Enabled, &p.Valkey.MemoryMB, &p.PHP.MaxChildren, &p.PHP.UploadMB, &p.SFTPEnabled, &phpINI, &phpCLI)
	if err == pgx.ErrNoRows {
		return p, "", ErrNotFound
	}
	if err != nil {
		return p, "", err
	}
	var ini, cliIni webstack.PHPSettings
	if len(phpINI) > 0 {
		if err := json.Unmarshal(phpINI, &ini); err != nil {
			return p, "", err
		}
	}
	if len(phpCLI) > 0 {
		if err := json.Unmarshal(phpCLI, &cliIni); err != nil {
			return p, "", err
		}
	}
	maxCh, upMB := p.PHP.MaxChildren, p.PHP.UploadMB
	p.PHP = toPHPPayload(ini)
	p.PHP.MaxChildren, p.PHP.UploadMB = maxCh, upMB
	p.PHP.CLIDirectives = webstack.MergePHPDirectives(cliIni.Directives)
	var platG, platC []byte
	if err := tx.QueryRow(ctx, `SELECT global_directives, cli_directives FROM platform_php_settings WHERE id = 1`).Scan(&platG, &platC); err == nil {
		if len(platG) > 0 {
			_ = json.Unmarshal(platG, &p.PHP.PlatformGlobalDirectives)
		}
		if len(platC) > 0 {
			_ = json.Unmarshal(platC, &p.PHP.PlatformCLIDirectives)
		}
	}
	krows, err := tx.Query(ctx, `SELECT public_key FROM sftp_keys WHERE account_id = $1 ORDER BY created_at, id`, accountID)
	if err != nil {
		return p, "", err
	}
	p.SSHPublicKeys, err = pgx.CollectRows(krows, pgx.RowTo[string])
	if err != nil {
		return p, "", err
	}
	p.Username = fmt.Sprintf("t%d", p.UnixUID)
	p.Suspended = status == "suspended" || status == "moving" // a move freezes the old node
	p.Limits = map[string]any{
		"cpu_millicores": cpu, "memory_bytes": int64(memMB) << 20, "tasks_max": tasks, "iops_limit": iops,
		"disk_bytes": diskMB << 20, "inodes": inodes, "port_speed_mbps": port, "max_db_connections": dbConns,
	}
	p.PHPVersions = nonNil(p.PHPVersions)
	err = tx.QueryRow(ctx, `
		SELECT coalesce((SELECT n.hostname FROM mail_domains m JOIN nodes n ON n.id = m.mail_node_id
		                  WHERE m.account_id = a.id AND m.deleted_at IS NULL ORDER BY m.created_at, m.id LIMIT 1), '')
		  FROM accounts a WHERE a.id = $1 AND a.mail_relay_hash IS NOT NULL`, accountID).Scan(&p.MailRelayHost)
	if err != nil && err != pgx.ErrNoRows {
		return p, "", err
	}
	if p.MailRelayHost != "" {
		p.MailRelayUser = mailcfg.RelayUser(p.UnixUID)
	}
	return p, nodeID, nil
}

func pushTenant(ctx context.Context, tx pgx.Tx, accountID string) error {
	p, nodeID, err := tenantPayload(ctx, tx, accountID)
	if err != nil {
		return err
	}
	if _, err = Bump(ctx, tx, Change{Kind: KindTenant, ID: accountID, NodeID: nodeID, Payload: p}); err != nil {
		return err
	}
	// Mail follows the same suspension and plan.
	return pushMailDomains(ctx, tx, accountID)
}

// pushSites queues every live site of the account again: with the account's current
// suspension state, or as deletions (remove).
func pushSites(ctx context.Context, tx pgx.Tx, accountID string, remove bool) error {
	return pushSite(ctx, tx, accountID, "", remove)
}

// pushSite is pushSites for one of the account's sites ("" = all).
func pushSite(ctx context.Context, tx pgx.Tx, accountID, siteID string, remove bool) error {
	type site struct {
		id, nodeID string
		hasCustom  bool
		verifyIP   bool
		basicAuth  []byte
		sitePHP    []byte
		resellerID *string
		domMode    string
		domProfID  *string
		zoneMode   *string
		zoneProfID *string
		p          DomainPayload
	}
	rows, err := tx.Query(ctx, `
		SELECT d.id::text, a.node_id::text, d.name, d.docroot, coalesce(d.php_version, ''), d.hsts,
		       NOT d.force_https, d.min_tls_version, d.vinyl_enabled, d.web_server, coalesce(d.redirect_to, ''),
		       coalesce(d.unix_uid, a.unix_uid), (a.status IN ('suspended', 'moving') OR d.suspended),
		       d.waf_mode, d.waf_paranoia, d.waf_exceptions, d.blocked_user_agents, d.basic_auth, d.nginx_rules, d.app_port,
		       d.acme_verify_ip, d.php_ini, a.reseller_id::text, d.dns_provider_mode, d.dns_provider_profile_id::text,
		       z.provider_mode, z.provider_profile_id::text,
		       EXISTS (SELECT 1 FROM custom_certificates cc WHERE cc.domain_id = d.id),
		       coalesce((SELECT array_agg(x.name ORDER BY x.name) FROM domains x
		                  WHERE x.parent_domain_id = d.id AND x.kind = 'alias' AND x.deleted_at IS NULL), '{}')
		  FROM domains d JOIN accounts a ON a.id = d.account_id
		  LEFT JOIN dns_zones z ON z.domain_id = d.id AND z.deleted_at IS NULL
		 WHERE d.account_id = $1 AND d.kind IN ('primary','addon','subdomain') AND d.deleted_at IS NULL
		   AND ($2 = '' OR d.id::text = $2)
		 ORDER BY d.created_at, d.id`, accountID, siteID)
	if err != nil {
		return err
	}
	sites, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (site, error) {
		var s site
		err := r.Scan(&s.id, &s.nodeID, &s.p.Name, &s.p.Docroot, &s.p.PHPVersion, &s.p.HSTS,
			&s.p.NoForceHTTPS, &s.p.MinTLSVersion, &s.p.Vinyl, &s.p.WebServer, &s.p.RedirectTo,
			&s.p.UnixUID, &s.p.Suspended, &s.p.WAF, &s.p.WAFParanoia, &s.p.WAFExceptions,
			&s.p.BlockedUserAgents, &s.basicAuth, &s.p.NginxRules, &s.p.AppPort,
			&s.verifyIP, &s.sitePHP, &s.resellerID, &s.domMode, &s.domProfID, &s.zoneMode, &s.zoneProfID,
			&s.hasCustom, &s.p.Aliases)
		return s, err
	})
	if err != nil {
		return err
	}
	for _, s := range sites {
		if len(s.basicAuth) > 0 {
			_ = json.Unmarshal(s.basicAuth, &s.p.BasicAuth)
		}
		if len(s.sitePHP) > 0 {
			var sp webstack.PHPSettings
			if json.Unmarshal(s.sitePHP, &sp) == nil && sp.HasOverrides() {
				pl := toPHPPayload(sp)
				s.p.SitePHP = &pl
			}
		}
		s.p.ACMESkipIPPrecheck = !s.verifyIP
		mode, profID := s.domMode, deref(s.domProfID)
		if s.zoneMode != nil && (*s.zoneMode != "inherit" || s.zoneProfID != nil) {
			mode = *s.zoneMode
			profID = deref(s.zoneProfID)
		}
		if resolved, rerr := resolveInheritanceTx(ctx, tx, accountID, deref(s.resellerID), mode, profID); rerr == nil {
			s.p.ACMEProxiedDNS = isProxiedDNSProvider(resolved)
		}
		s.p.TenantResourceID = accountID
		s.p.TLS = "TLS_MODE_ACME_HTTP01"
		if s.hasCustom {
			s.p.TLS = "TLS_MODE_CUSTOM"
		}
		c := Change{Kind: KindDomain, ID: s.id, NodeID: s.nodeID}
		if remove {
			s.p.Deleted = true
			c.Payload = s.p
			if _, err := tx.Exec(ctx, `UPDATE domains SET deleted_at = now() WHERE parent_domain_id = $1 AND kind = 'alias' AND deleted_at IS NULL`, s.id); err != nil {
				return err
			}
			if _, err := MarkDeleted(ctx, tx, c); err != nil {
				return err
			}
			continue
		}
		c.Payload = s.p
		if _, err := Bump(ctx, tx, c); err != nil {
			return err
		}
	}
	return nil
}

// pushDatabaseUsers queues the account's live database users again (after a change of
// the plan's per-user connection limit).
func pushDatabaseUsers(ctx context.Context, tx pgx.Tx, accountID string) error {
	rows, err := tx.Query(ctx, `SELECT id::text FROM database_users WHERE account_id = $1 AND deleted_at IS NULL ORDER BY id`, accountID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := bumpUser(ctx, tx, id, "", nil); err != nil {
			return err
		}
	}
	return nil
}

func suspendAccountInTx(ctx context.Context, tx pgx.Tx, id, reason, by string) error {
	if _, err := tx.Exec(ctx, `UPDATE accounts SET status = 'suspended', suspended_reason = NULLIF($2, ''), suspended_by = $3
		WHERE id = $1`, id, reason, by); err != nil {
		return err
	}
	if err := pushTenant(ctx, tx, id); err != nil {
		return err
	}
	return pushSites(ctx, tx, id, false)
}

// SuspendAccount stops an active account: its sites serve the suspended page, the
// Linux user can't log in (SFTP, cron), and its owner can't change anything in the panel.
// It records who suspended it: the account's reseller (a reseller scope) or the provider.
func (db *DB) SuspendAccount(ctx context.Context, sc Scope, id, reason string) error {
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		status, _, err := lockAccount(ctx, tx, sc, id)
		if err != nil {
			return err
		}
		if status != "active" && status != "provisioning" {
			return ErrState
		}
		by := "provider"
		if sc.reseller != "" {
			by = "reseller"
		}
		return suspendAccountInTx(ctx, tx, id, reason, by)
	})
}

// UnsuspendAccount lifts a suspension. An account its node has never converged goes back
// to 'provisioning' (and becomes active when the node reports it ready). A reseller can
// lift only a suspension a reseller made (ErrProviderSuspended).
func (db *DB) UnsuspendAccount(ctx context.Context, sc Scope, id string) error {
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		status, _, err := lockAccount(ctx, tx, sc, id)
		if err != nil {
			return err
		}
		if status != "suspended" {
			return ErrState
		}
		if _, err := tx.Exec(ctx, `
			UPDATE accounts SET suspended_reason = NULL, suspended_by = NULL,
			       status = CASE WHEN observed_generation > 0 THEN 'active' ELSE 'provisioning' END
			 WHERE id = $1`, id); err != nil {
			return err
		}
		if err := pushTenant(ctx, tx, id); err != nil {
			return err
		}
		return pushSites(ctx, tx, id, false)
	})
}

// phpInUse lists the PHP versions that live sites of the selected accounts use and
// that aren't in allowed. accountsWhere selects accounts by $1.
func phpInUse(ctx context.Context, tx pgx.Tx, accountsWhere string, arg any, allowed []string) error {
	rows, err := tx.Query(ctx, `
		SELECT DISTINCT d.php_version FROM domains d
		 WHERE d.account_id IN (SELECT id FROM accounts WHERE `+accountsWhere+` AND deleted_at IS NULL)
		   AND d.deleted_at IS NULL AND d.php_version IS NOT NULL AND NOT (d.php_version = ANY($2))
		 ORDER BY 1`, arg, nonNil(allowed))
	if err != nil {
		return err
	}
	used, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if len(used) > 0 {
		return &PHPInUseError{Versions: used}
	}
	return nil
}

// ChangeAccountPlan moves an account to another plan and sends the new limits to its
// node. Existing sites and databases stay even above the new plan's counts (only new
// ones are refused), but a plan that lacks a PHP version a site uses is refused. Through
// a reseller scope the plan must be in the reseller's package and its disk must fit.
func (db *DB) ChangeAccountPlan(ctx context.Context, sc Scope, id, planID string) (oldPlan, newPlan string, err error) {
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if _, _, err := lockAccount(ctx, tx, sc, id); err != nil {
			return err
		}
		if !reUUID.MatchString(planID) {
			return ErrNoSuchPlan
		}
		var php []string
		var oldConns, newConns int
		var oldID string
		err := tx.QueryRow(ctx, `
			SELECT np.name, np.php_versions, np.max_db_connections, op.name, op.max_db_connections, op.id::text
			  FROM plans np, accounts a JOIN plans op ON op.id = a.plan_id
			 WHERE np.id = $1 AND a.id = $2`, planID, id).Scan(&newPlan, &php, &newConns, &oldPlan, &oldConns, &oldID)
		if err == pgx.ErrNoRows {
			return ErrNoSuchPlan
		}
		if err != nil {
			return err
		}
		if oldID == planID {
			return nil
		}
		if sc.reseller != "" {
			if err := resellerRoom(ctx, tx, sc.reseller, planID, id); err != nil {
				return err
			}
		}
		if err := phpInUse(ctx, tx, "id = $1", id, php); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET plan_id = $2 WHERE id = $1`, id, planID); err != nil {
			return err
		}
		if err := pushTenant(ctx, tx, id); err != nil {
			return err
		}
		if oldConns != newConns {
			return pushDatabaseUsers(ctx, tx, id)
		}
		return nil
	})
	return oldPlan, newPlan, err
}

// UpdateAccountIdentity renames an account's panel login username and/or contact email.
// Because OS UID and database prefixes use t<unix_uid>, renaming principals.username never
// breaks tenant filesystem paths, quotas, or MySQL/PostgreSQL database grants.
func (db *DB) UpdateAccountIdentity(ctx context.Context, sc Scope, id, newUsername, newEmail string) (oldUsername string, err error) {
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		_, principalID, err := lockAccount(ctx, tx, sc, id)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT username FROM principals WHERE id = $1 FOR UPDATE`, principalID).Scan(&oldUsername); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE principals SET username = $2, email = $3
			 WHERE id = $1`, principalID, newUsername, newEmail); err != nil {
			return mapConflict(err)
		}
		if oldUsername != newUsername {
			_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1`, principalID)
		}
		return err
	})
	return oldUsername, err
}

// ResetAccountPassword sets a new password for the account's owner and signs them out
// everywhere. It also turns password sign-in back on if they had turned it off.
func (db *DB) ResetAccountPassword(ctx context.Context, sc Scope, id, hash string) (username string, err error) {
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		_, principalID, err := lockAccount(ctx, tx, sc, id)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			UPDATE principals SET password_hash = $2, password_changed_at = now()
			 WHERE id = $1 RETURNING username`, principalID, hash).Scan(&username); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1`, principalID)
		return err
	})
	return username, err
}

// TerminateAccount removes an account: its sites, DNS zones, databases and database users are
// deleted on the node (database data is dropped; files in the home folder are kept for
// backups and retention), the Linux user is locked, and the owner is signed out and can't
// sign in again. The username stays taken.
func (db *DB) TerminateAccount(ctx context.Context, sc Scope, id string) (username string, err error) {
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		_, principalID, err := lockAccount(ctx, tx, sc, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET status = 'terminating' WHERE id = $1`, id); err != nil {
			return err
		}
		if err := pushSites(ctx, tx, id, true); err != nil {
			return err
		}
		if err := removeMailDomains(ctx, tx, id, ""); err != nil {
			return err
		}
		if err := removeZones(ctx, tx, id, ""); err != nil {
			return err
		}

		rows, err := tx.Query(ctx, `SELECT id::text FROM database_users WHERE account_id = $1 AND deleted_at IS NULL ORDER BY id`, id)
		if err != nil {
			return err
		}
		users, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, u := range users {
			p, nodeID, err := userPayload(ctx, tx, u)
			if err != nil {
				return err
			}
			p.Deleted, p.Grants = true, []GrantPayload{}
			if _, err := MarkDeleted(ctx, tx, Change{Kind: KindDatabaseUser, ID: u, NodeID: nodeID, Payload: p}); err != nil {
				return err
			}
		}

		type dbRow struct {
			id, nodeID string
			p          DatabasePayload
		}
		rows, err = tx.Query(ctx, `
			SELECT d.id::text, a.node_id::text, d.name, d.charset, d.collation_name, a.unix_uid
			  FROM databases d JOIN accounts a ON a.id = d.account_id
			 WHERE d.account_id = $1 AND d.deleted_at IS NULL ORDER BY d.id`, id)
		if err != nil {
			return err
		}
		dbs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (dbRow, error) {
			var d dbRow
			return d, r.Scan(&d.id, &d.nodeID, &d.p.Name, &d.p.Charset, &d.p.Collation, &d.p.UnixUID)
		})
		if err != nil {
			return err
		}
		for _, d := range dbs {
			d.p.Deleted = true
			if _, err := MarkDeleted(ctx, tx, Change{Kind: KindDatabase, ID: d.id, NodeID: d.nodeID, Payload: d.p}); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM database_grants WHERE database_id IN (SELECT id FROM databases WHERE account_id = $1)`, id); err != nil {
			return err
		}

		p, nodeID, err := tenantPayload(ctx, tx, id)
		if err != nil {
			return err
		}
		p.Deleted = true
		if _, err := MarkDeleted(ctx, tx, Change{Kind: KindTenant, ID: id, NodeID: nodeID, Payload: p}); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `UPDATE principals SET status = 'disabled' WHERE id = $1 RETURNING username`, principalID).Scan(&username); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1`, principalID)
		return err
	})
	return username, err
}

// ───────────────────────────── plans and feature sets

// Features are the feature-set entries the panel knows, in display order.
var Features = []string{
	"domains", "ssl", "dns", "mail", "php", "wordpress", "git",
	"databases", "mycnf", "filemanager", "sftp", "terminal", "cron",
	"backups", "account", "sessions", "passkeys", "api", "vinyl", "waf", "valkey",
}

// FeatureLabel gives a human-friendly description for UI/Feature Manager rendering.
func FeatureLabel(key string) string {
	switch key {
	case "domains":
		return "Domains, Subdomains & Web Sites"
	case "ssl":
		return "AutoSSL, Custom & EV SSL Certificates"
	case "dns":
		return "DNS Zone Editor & DNSSEC"
	case "mail":
		return "Email Accounts, Webmail & Sieve Filters"
	case "php":
		return "Multi-PHP Selector & php.ini Editor"
	case "wordpress":
		return "WordPress Manager & CVE Scanner"
	case "git":
		return "Git Deployment & Webhooks"
	case "databases":
		return "Databases, SQL Studio & phpMyAdmin SSO"
	case "mycnf":
		return "Custom MySQL User Settings"
	case "filemanager":
		return "Browser File Manager & Code Editor"
	case "sftp":
		return "SFTP & SSH Keys"
	case "terminal":
		return "Isolated Web Terminal"
	case "cron":
		return "Scheduled Cron Jobs"
	case "backups":
		return "One-Click Snapshots & Offsite Backups"
	case "account":
		return "Account Overview & Quotas"
	case "sessions":
		return "Active Sessions"
	case "passkeys":
		return "Passkeys & Two-Factor Auth (TOTP)"
	case "api":
		return "Customer Bearer API Access"
	case "vinyl":
		return "Vinyl HTTP Full-Page Cache"
	case "waf":
		return "Coraza WAF & Attack Protection"
	case "valkey":
		return "Valkey Object Cache"
	default:
		return key
	}
}

var (
	// ErrPlanInUse is returned when deleting a plan that still has active accounts.
	ErrPlanInUse = errors.New("paneldb: plan still has active accounts")
	// ErrFeatureSetInUse is returned when deleting a feature list that a plan still references.
	ErrFeatureSetInUse = errors.New("paneldb: feature set is used by at least one plan")
)

// CleanFeatures returns the known features among in, in canonical order, and whether
// in had nothing else.
func CleanFeatures(in []string) ([]string, bool) {
	out := []string{}
	for _, f := range Features {
		if slices.Contains(in, f) {
			out = append(out, f)
		}
	}
	for _, f := range in {
		if !slices.Contains(Features, f) {
			return out, false
		}
	}
	return out, true
}

func (db *DB) FeatureSetByID(ctx context.Context, id string) (FeatureSet, error) {
	return db.FeatureSetByIDForScope(ctx, AllAccounts, id)
}

// FeatureSetByIDForScope returns a feature set visible to sc (Admin sees all; Reseller sees global sets and their own).
func (db *DB) FeatureSetByIDForScope(ctx context.Context, sc Scope, id string) (FeatureSet, error) {
	var f FeatureSet
	if !reUUID.MatchString(id) {
		return f, ErrNotFound
	}
	resID := sc.Reseller()
	if !sc.IsAll() && resID == "" {
		return f, ErrNotFound
	}
	err := db.Pool.QueryRow(ctx, `
		SELECT f.id::text, f.name, coalesce(f.owner_reseller_id::text, ''), coalesce(r.username, ''),
		       f.features, (SELECT count(*) FROM plans p WHERE p.feature_set_id = f.id)
		  FROM feature_sets f
		  LEFT JOIN principals r ON r.id = f.owner_reseller_id
		 WHERE f.id = $1
		   AND ($2::boolean OR f.owner_reseller_id IS NULL OR f.owner_reseller_id = NULLIF($3, '')::uuid)`,
		id, sc.IsAll(), resID).Scan(&f.ID, &f.Name, &f.OwnerResellerID, &f.OwnerReseller, &f.Features, &f.Plans)
	if err == pgx.ErrNoRows {
		return f, ErrNotFound
	}
	return f, err
}

func (db *DB) CreateFeatureSet(ctx context.Context, name string, features []string) (string, error) {
	return db.CreateFeatureSetForScope(ctx, AllAccounts, name, features)
}

// CreateFeatureSetForScope creates a global (Admin) or reseller-owned custom feature list.
func (db *DB) CreateFeatureSetForScope(ctx context.Context, sc Scope, name string, features []string) (string, error) {
	resID := sc.Reseller()
	if !sc.IsAll() && resID == "" {
		return "", ErrNotFound
	}
	var id string
	err := db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		if resID != "" {
			pkg, err := lockResellerCatalogTx(ctx, tx, resID)
			if err != nil {
				return err
			}
			if !pkg.allowsFeatures(features) {
				return ErrFeatureNotAllowed
			}
		}
		return tx.QueryRow(ctx, `
			INSERT INTO feature_sets (owner_reseller_id, name, features)
			VALUES (NULLIF($1, '')::uuid, $2, $3) RETURNING id::text`,
			resID, name, nonNil(features)).Scan(&id)
	})
	return id, mapConflict(err)
}

// UpdateFeatureSet renames a feature set and replaces its features. Customers on plans
// that use it see the change on their next page load.
func (db *DB) UpdateFeatureSet(ctx context.Context, id, name string, features []string) error {
	return db.UpdateFeatureSetForScope(ctx, AllAccounts, id, name, features)
}

// UpdateFeatureSetForScope updates a global feature set (Admin) or a reseller's own feature list.
func (db *DB) UpdateFeatureSetForScope(ctx context.Context, sc Scope, id, name string, features []string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	resID := sc.Reseller()
	if !sc.IsAll() && resID == "" {
		return ErrNotFound
	}
	err := db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		if resID != "" {
			pkg, err := lockResellerCatalogTx(ctx, tx, resID)
			if err != nil {
				return err
			}
			if !pkg.allowsFeatures(features) {
				return ErrFeatureNotAllowed
			}
		}
		tag, err := tx.Exec(ctx, `
			UPDATE feature_sets SET name = $2, features = $3
			 WHERE id = $1
			   AND ($4::boolean OR owner_reseller_id = NULLIF($5, '')::uuid)`,
			id, name, nonNil(features), sc.IsAll(), resID)
		if err != nil {
			return mapConflict(err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	return mapConflict(err)
}

// DeleteFeatureSetForScope removes an unused feature set owned by sc.
func (db *DB) DeleteFeatureSetForScope(ctx context.Context, sc Scope, id string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	resID := sc.Reseller()
	if !sc.IsAll() && resID == "" {
		return ErrNotFound
	}
	return db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var owner sqlNullString
		var used int
		err := tx.QueryRow(ctx, `
			SELECT coalesce(f.owner_reseller_id::text, ''), (SELECT count(*) FROM plans p WHERE p.feature_set_id = f.id)
			  FROM feature_sets f
			 WHERE f.id = $1 FOR UPDATE OF f`, id).Scan(&owner, &used)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !sc.IsAll() && string(owner) != resID {
			return ErrNotFound
		}
		if used > 0 {
			return ErrFeatureSetInUse
		}
		tag, err := tx.Exec(ctx, `DELETE FROM feature_sets WHERE id = $1`, id)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

type sqlNullString = string

func (db *DB) PlanByID(ctx context.Context, id string) (Plan, error) {
	return db.PlanByIDForScope(ctx, AllAccounts, id)
}

// PlanByIDForScope loads a plan visible to sc (all plans for Admin; shared/owned plans for Reseller).
func (db *DB) PlanByIDForScope(ctx context.Context, sc Scope, id string) (Plan, error) {
	if !reUUID.MatchString(id) {
		return Plan{}, ErrNotFound
	}
	if sc.IsAll() {
		plans, err := db.listPlans(ctx, "p.id = $1", id)
		if err != nil {
			return Plan{}, err
		}
		if len(plans) == 0 {
			return Plan{}, ErrNotFound
		}
		return plans[0], nil
	}
	resID := sc.Reseller()
	if resID == "" {
		return Plan{}, ErrNotFound
	}
	plans, err := db.listPlans(ctx, `p.id = $1 AND (p.owner_reseller_id = $2::uuid OR p.id = ANY(
		COALESCE((SELECT rp.allowed_plan_ids FROM principals pr JOIN reseller_packages rp ON rp.id = pr.reseller_package_id WHERE pr.id = $2::uuid), '{}'::uuid[])
	))`, id, resID)
	if err != nil {
		return Plan{}, err
	}
	if len(plans) == 0 {
		return Plan{}, ErrNotFound
	}
	return plans[0], nil
}

// CreatePlanForScope validates reseller package ceilings (if scoped to a reseller) and creates a plan.
func (db *DB) CreatePlanForScope(ctx context.Context, sc Scope, in PlanInput) (string, error) {
	resID := sc.Reseller()
	if !sc.IsAll() && resID == "" {
		return "", ErrNotFound
	}
	in.OwnerResellerID = resID
	var id string
	err := db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		if resID != "" {
			if _, err := validateResellerPlanTx(ctx, tx, resID, in); err != nil {
				return err
			}
		}
		return tx.QueryRow(ctx, `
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
	})
	return id, mapConflict(err)
}

// UpdatePlan changes a plan and sends the new limits to the node of every account on it.
// Removing a PHP version that sites on the plan still use is refused.
func (db *DB) UpdatePlan(ctx context.Context, id string, in PlanInput) (accounts int, err error) {
	return db.UpdatePlanForScope(ctx, AllAccounts, id, in)
}

// UpdatePlanForScope updates a plan visible and editable to sc (Admin: any; Reseller: own custom plans only).
func (db *DB) UpdatePlanForScope(ctx context.Context, sc Scope, id string, in PlanInput) (accounts int, err error) {
	if !reUUID.MatchString(id) {
		return 0, ErrNotFound
	}
	resID := sc.Reseller()
	if !sc.IsAll() && resID == "" {
		return 0, ErrNotFound
	}
	err = db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var oldConns int
		var ownerID string
		if err := tx.QueryRow(ctx, `
			SELECT max_db_connections, coalesce(owner_reseller_id::text, '')
			  FROM plans WHERE id = $1 FOR UPDATE`, id).Scan(&oldConns, &ownerID); err == pgx.ErrNoRows {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if !sc.IsAll() {
			if ownerID != resID {
				return ErrNotFound
			}
			in.OwnerResellerID = resID
			pkg, err := validateResellerPlanTx(ctx, tx, resID, in)
			if err != nil {
				return err
			}
			if !pkg.allowOversell {
				var countOnPlan, otherDisk, otherBW int64
				if err := tx.QueryRow(ctx, `
					SELECT count(*) FILTER (WHERE a.plan_id = $2),
					       coalesce(sum(pl.disk_mb) FILTER (WHERE a.plan_id <> $2), 0),
					       coalesce(sum(pl.max_bandwidth_mb) FILTER (WHERE a.plan_id <> $2), 0)
					  FROM accounts a
					  JOIN plans pl ON pl.id = a.plan_id
					 WHERE a.reseller_id = $1 AND a.deleted_at IS NULL`, resID, id).
					Scan(&countOnPlan, &otherDisk, &otherBW); err != nil {
					return err
				}
				if countOnPlan > 0 {
					if pkg.maxDiskMB > 0 {
						if in.DiskMB == 0 || otherDisk > pkg.maxDiskMB || countOnPlan > (pkg.maxDiskMB-otherDisk)/in.DiskMB {
							return ErrResellerDisk
						}
					}
					if pkg.maxBWMB > 0 {
						if in.MaxBandwidthMB == 0 || otherBW > pkg.maxBWMB || countOnPlan > (pkg.maxBWMB-otherBW)/in.MaxBandwidthMB {
							return ErrResellerBandwidth
						}
					}
				}
			}
		}
		if in.PHPVersions != nil {
			if err := phpInUse(ctx, tx, "plan_id = $1", id, in.PHPVersions); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
			UPDATE plans SET name = $2, description = $3, feature_set_id = $4, disk_mb = $5, inodes = $6,
			       cpu_millicores = $7, memory_mb = $8, max_domains = $9, max_subdomains = $23, max_databases = $10, max_mailboxes = $11,
			       php_versions = coalesce($12::text[], php_versions), max_db_connections = $13, mailbox_quota_mb = $14,
			       max_hourly_email = $15, max_backup_destinations = $16, backup_retention_days = coalesce(NULLIF($17, 0), 14),
			       php_max_children = coalesce(NULLIF($18, 0), 10), max_upload_mb = coalesce(NULLIF($19, 0), 64),
			       valkey_max_mb = coalesce(NULLIF($20, 0), 256), tasks_max = $21, iops_limit = $22,
			       max_bandwidth_mb = $24, bandwidth_suspend = $25
			 WHERE id = $1`,
			id, in.Name, in.Description, in.FeatureSetID, in.DiskMB, in.Inodes, in.CPUMillicores, in.MemoryMB,
			in.MaxDomains, in.MaxDatabases, in.MaxMailboxes, in.PHPVersions, in.MaxDBConnections, in.MailboxQuotaMB, in.MaxHourlyEmail,
			in.MaxBackupDestinations, in.BackupRetentionDays, in.PHPMaxChildren, in.MaxUploadMB, in.ValkeyMaxMB, in.TasksMax, in.IOPSLimit,
			in.MaxSubdomains, in.MaxBandwidthMB, in.BandwidthSuspend); err != nil {
			return mapConflict(err)
		}
		rows, err := tx.Query(ctx, `SELECT id::text FROM accounts WHERE plan_id = $1 AND deleted_at IS NULL ORDER BY id FOR UPDATE`, id)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, a := range ids {
			if err := pushTenant(ctx, tx, a); err != nil {
				return err
			}
			if oldConns != in.MaxDBConnections {
				if err := pushDatabaseUsers(ctx, tx, a); err != nil {
					return err
				}
			}
		}
		accounts = len(ids)
		return nil
	})
	return accounts, err
}

// DeletePlanForScope deletes a plan if it is owned by sc and has no live accounts.
func (db *DB) DeletePlanForScope(ctx context.Context, sc Scope, id string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	resID := sc.Reseller()
	if !sc.IsAll() && resID == "" {
		return ErrNotFound
	}
	return db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var ownerID string
		var liveAccts int
		err := tx.QueryRow(ctx, `
			SELECT coalesce(p.owner_reseller_id::text, ''),
			       (SELECT count(*) FROM accounts a WHERE a.plan_id = p.id AND a.deleted_at IS NULL)
			  FROM plans p
			 WHERE p.id = $1 FOR UPDATE OF p`, id).Scan(&ownerID, &liveAccts)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !sc.IsAll() && ownerID != resID {
			return ErrNotFound
		}
		if liveAccts > 0 {
			return ErrPlanInUse
		}
		_, err = tx.Exec(ctx, `DELETE FROM plans WHERE id = $1`, id)
		return err
	})
}

// ───────────────────────────── audit log

// AuditFilter selects audit log rows. Empty fields match everything.
type AuditFilter struct {
	Actor    string // username (case-insensitive)
	Action   string // prefix, e.g. "account." or "login.failed"
	TargetID string // UUID of the target
	Before   int64  // only rows with a smaller id (paging)
	Limit    int
}

// AuditEvent is one audit log row in full.
type AuditEvent struct {
	ID                                    int64
	At                                    time.Time
	Actor, Impersonator, Via, IP          string
	Action, TargetKind, TargetID, Details string
}

func (db *DB) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEvent, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 50
	}
	if f.TargetID != "" && !reUUID.MatchString(f.TargetID) {
		return nil, nil
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT l.id, l.at, coalesce(p.username, 'system'), coalesce(i.username, ''), l.via, coalesce(host(l.ip), ''),
		       l.action, coalesce(l.target_kind, ''), coalesce(l.target_id::text, ''), l.details::text
		  FROM audit_log l
		  LEFT JOIN principals p ON p.id = l.actor_id
		  LEFT JOIN principals i ON i.id = l.impersonator_id
		 WHERE ($1 = '' OR lower(p.username) = lower($1))
		   AND ($2 = '' OR starts_with(l.action, $2))
		   AND ($3 = '' OR l.target_id = NULLIF($3, '')::uuid)
		   AND ($4::bigint = 0 OR l.id < $4)
		 ORDER BY l.id DESC LIMIT $5`, f.Actor, f.Action, f.TargetID, f.Before, f.Limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (AuditEvent, error) {
		var e AuditEvent
		return e, r.Scan(&e.ID, &e.At, &e.Actor, &e.Impersonator, &e.Via, &e.IP,
			&e.Action, &e.TargetKind, &e.TargetID, &e.Details)
	})
}
