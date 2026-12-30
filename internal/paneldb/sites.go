package paneldb

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/webstack"
)

var reUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var (
	// ErrPlanLimit is returned when the account's plan does not allow another site or subdomain.
	ErrPlanLimit = errors.New("paneldb: plan limit reached")
	// ErrNotInPlan is returned when the requested PHP version is not offered by the plan.
	ErrNotInPlan = errors.New("paneldb: not included in the plan")
	// ErrHasSubdomains is returned when deleting or renaming a domain that still has active subdomains.
	ErrHasSubdomains = errors.New("paneldb: remove subdomains under this site first")
	// ErrSiteHasMailDomain is returned when renaming a domain that has an active mail domain.
	ErrSiteHasMailDomain = errors.New("paneldb: remove mail hosting on this domain before renaming it")
)

// DomainPayload mirrors agent.proto DomainSpec (JSON form used in the outbox).
type DomainBasicAuth struct {
	Username   string `json:"username"`
	BcryptHash string `json:"bcrypt_hash"`
}

type DomainPayload struct {
	TenantResourceID   string            `json:"tenant_resource_id"`
	UnixUID            int               `json:"unix_uid"`
	Name               string            `json:"name"`
	Aliases            []string          `json:"aliases"`
	Docroot            string            `json:"docroot"`
	PHPVersion         string            `json:"php_version"`
	Vinyl              bool              `json:"vinyl"`
	WebServer          string            `json:"web_server,omitempty"`
	HSTS               bool              `json:"hsts"`
	NoForceHTTPS       bool              `json:"no_force_https,omitempty"`
	MinTLSVersion      string            `json:"min_tls_version,omitempty"`
	RedirectTo         string            `json:"redirect_to"`
	TLS                string            `json:"tls"`
	Suspended          bool              `json:"suspended"`
	WAF                string            `json:"waf,omitempty"`
	WAFParanoia        int               `json:"waf_paranoia,omitempty"`
	WAFExceptions      []int32           `json:"waf_exceptions,omitempty"`
	BlockedUserAgents  []string          `json:"blocked_user_agents,omitempty"`
	BasicAuth          []DomainBasicAuth `json:"basic_auth,omitempty"`
	NginxRules         string            `json:"nginx_rules,omitempty"`
	AppPort            uint32            `json:"app_port,omitempty"`
	ACMESkipIPPrecheck bool              `json:"acme_skip_ip_precheck,omitempty"`
	ACMEProxiedDNS     bool              `json:"acme_proxied_dns,omitempty"`
	SitePHP            *PHPPayload       `json:"site_php,omitempty"`
	Deleted            bool              `json:"deleted,omitempty"` // tombstone marker (see nodes.BuildApply)
}

type SiteInput struct {
	AccountID  string
	Name       string
	Aliases    []string
	Docroot    string // empty: public_html for the first site, sites/<name>/public after that
	PHPVersion string // empty: static site
	HSTS       bool
	WebServer  string // empty: inherit account default; or "nginx" / "apache"
}

// CreateSite adds a site (a primary or addon domain) with its aliases and a pending
// certificate, and queues it for the account's node: one transaction.
func (db *DB) CreateSite(ctx context.Context, sc Scope, in SiteInput) (id string, err error) {
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		id, err = createSite(ctx, tx, sc, in)
		return err
	})
	return id, err
}

func createSite(ctx context.Context, tx pgx.Tx, sc Scope, in SiteInput) (id string, err error) {
	if !reUUID.MatchString(in.AccountID) {
		return "", ErrNotFound
	}
	var uid, maxDomains int
	var nodeID, status string
	var phpVersions []string
	// FOR UPDATE serializes concurrent creates for one account, so the limit check holds.
	err = tx.QueryRow(ctx, `
		SELECT a.unix_uid, a.node_id::text, a.status, pl.max_domains, pl.php_versions
		  FROM accounts a JOIN plans pl ON pl.id = a.plan_id
		 WHERE a.id = $1 AND a.deleted_at IS NULL AND `+sc.where("a.id", 2)+`
		   FOR UPDATE OF a`, append([]any{in.AccountID}, sc.args()...)...).Scan(&uid, &nodeID, &status, &maxDomains, &phpVersions)
	if err == pgx.ErrNoRows {
		return id, ErrNotFound
	}
	if err != nil {
		return id, err
	}
	if err := notFrozen(ctx, tx, sc, "$1", in.AccountID); err != nil {
		return id, err
	}
	if in.PHPVersion != "" && !slices.Contains(phpVersions, in.PHPVersion) {
		return id, ErrNotInPlan
	}
	var count int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM domains
		 WHERE account_id = $1 AND kind IN ('primary','addon') AND deleted_at IS NULL`, in.AccountID).Scan(&count); err != nil {
		return id, err
	}
	if maxDomains > 0 && count >= maxDomains {
		return id, ErrPlanLimit
	}
	kind, docroot := "addon", in.Docroot
	if count == 0 {
		kind = "primary"
	}
	if docroot == "" {
		docroot = "public_html"
		if kind == "addon" {
			docroot = "sites/" + in.Name + "/public"
		}
	}
	var php *string
	if in.PHPVersion != "" {
		php = &in.PHPVersion
	}
	var siteUID int
	if err := tx.QueryRow(ctx, `SELECT nextval('account_uid_seq')`).Scan(&siteUID); err != nil {
		return id, err
	}
	if err := tx.QueryRow(ctx, `
		INSERT INTO domains (account_id, name, kind, docroot, php_version, hsts, web_server, unix_uid)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id::text`,
		in.AccountID, in.Name, kind, docroot, php, in.HSTS, in.WebServer, siteUID).Scan(&id); err != nil {
		return id, mapConflict(err)
	}
	for _, alias := range in.Aliases {
		if _, err := tx.Exec(ctx, `
			INSERT INTO domains (account_id, name, kind, parent_domain_id, docroot, unix_uid)
			VALUES ($1, $2, 'alias', $3, $4, NULL)`, in.AccountID, alias, id, docroot); err != nil {
			return id, mapConflict(err)
		}
	}
	sans := append([]string{in.Name}, in.Aliases...)
	if _, err := tx.Exec(ctx, `INSERT INTO certificates (domain_id, sans) VALUES ($1, $2)`, id, sans); err != nil {
		return id, err
	}
	accountID := in.AccountID
	return id, Enqueue(ctx, tx, Change{Kind: KindDomain, ID: id, NodeID: nodeID, Payload: DomainPayload{
		TenantResourceID: accountID, UnixUID: siteUID, Name: in.Name, Aliases: nonNil(in.Aliases),
		Docroot: docroot, PHPVersion: in.PHPVersion, HSTS: in.HSTS, TLS: "TLS_MODE_ACME_HTTP01",
		Suspended: status == "suspended",
	}}, 1)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// SubdomainInput describes a new subdomain attached to an existing primary or addon site.
type SubdomainInput struct {
	AccountID    string
	ParentSiteID string
	Prefix       string // e.g. "blog" -> blog.<parent>
	Docroot      string // empty: subdomains/<fqdn>/public
	PHPVersion   string // empty: static
	WebServer    string
	HSTS         bool
}

// CreateSubdomain adds a subdomain site counted against plans.max_subdomains and provisions its own
// isolated UID/vhost/certificate.
func (db *DB) CreateSubdomain(ctx context.Context, sc Scope, in SubdomainInput) (id, fqdn string, err error) {
	if !reUUID.MatchString(in.AccountID) || !reUUID.MatchString(in.ParentSiteID) {
		return "", "", ErrNotFound
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var uid, maxSub int
		var nodeID, status string
		var phpVersions []string
		err := tx.QueryRow(ctx, `
			SELECT a.unix_uid, a.node_id::text, a.status, pl.max_subdomains, pl.php_versions
			  FROM accounts a JOIN plans pl ON pl.id = a.plan_id
			 WHERE a.id = $1 AND a.deleted_at IS NULL AND `+sc.where("a.id", 2)+`
			   FOR UPDATE OF a`, append([]any{in.AccountID}, sc.args()...)...).
			Scan(&uid, &nodeID, &status, &maxSub, &phpVersions)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := notFrozen(ctx, tx, sc, "$1", in.AccountID); err != nil {
			return err
		}
		if in.PHPVersion != "" && !slices.Contains(phpVersions, in.PHPVersion) {
			return ErrNotInPlan
		}
		var parentName string
		err = tx.QueryRow(ctx, `
			SELECT name FROM domains
			 WHERE id = $1 AND account_id = $2 AND kind IN ('primary','addon') AND deleted_at IS NULL
			   FOR SHARE`, in.ParentSiteID, in.AccountID).Scan(&parentName)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var subCount int
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FROM domains
			 WHERE account_id = $1 AND kind = 'subdomain' AND deleted_at IS NULL`, in.AccountID).Scan(&subCount); err != nil {
			return err
		}
		if maxSub > 0 && subCount >= maxSub {
			return ErrPlanLimit
		}
		prefix := strings.Trim(strings.ToLower(strings.TrimSpace(in.Prefix)), ".")
		fqdn = prefix + "." + parentName
		if prefix == "" || !webstack.ValidDomain(fqdn) {
			return errors.New("paneldb: invalid subdomain name")
		}
		docroot := strings.Trim(strings.TrimSpace(in.Docroot), "/")
		if docroot == "" {
			docroot = "subdomains/" + fqdn + "/public"
		}
		if !webstack.ValidDocroot(docroot) {
			return errors.New("paneldb: invalid docroot")
		}
		var php *string
		if in.PHPVersion != "" {
			php = &in.PHPVersion
		}
		var siteUID int
		if err := tx.QueryRow(ctx, `SELECT nextval('account_uid_seq')`).Scan(&siteUID); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO domains (account_id, name, kind, parent_domain_id, docroot, php_version, hsts, web_server, unix_uid)
			VALUES ($1, $2, 'subdomain', $3, $4, $5, $6, $7, $8) RETURNING id::text`,
			in.AccountID, fqdn, in.ParentSiteID, docroot, php, in.HSTS, in.WebServer, siteUID).Scan(&id); err != nil {
			return mapConflict(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO certificates (domain_id, sans) VALUES ($1, $2)`, id, []string{fqdn}); err != nil {
			return err
		}
		return Enqueue(ctx, tx, Change{Kind: KindDomain, ID: id, NodeID: nodeID, Payload: DomainPayload{
			TenantResourceID: in.AccountID, UnixUID: siteUID, Name: fqdn, Aliases: []string{},
			Docroot: docroot, PHPVersion: in.PHPVersion, HSTS: in.HSTS, WebServer: in.WebServer,
			TLS: "TLS_MODE_ACME_HTTP01", Suspended: status == "suspended",
		}}, 1)
	})
	return id, fqdn, err
}

// DeleteSite tombstones a site and its aliases and queues the removal for its node.
// Files under the tenant's home are kept; only the web server config goes. The domain's
// DNS zone goes too.
func (db *DB) DeleteSite(ctx context.Context, sc Scope, id string) (name string, err error) {
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var p DomainPayload
		var nodeID string
		var php *string
		if err := notFrozen(ctx, tx, sc, "(SELECT account_id FROM domains WHERE id = $1)", id); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `
			SELECT d.name, d.docroot, d.php_version, d.hsts, a.id::text, coalesce(d.unix_uid, a.unix_uid), a.node_id::text,
			       coalesce((SELECT array_agg(x.name ORDER BY x.name) FROM domains x
			                  WHERE x.parent_domain_id = d.id AND x.kind = 'alias' AND x.deleted_at IS NULL), '{}')
			  FROM domains d JOIN accounts a ON a.id = d.account_id
			 WHERE d.id = $1 AND d.kind IN ('primary','addon','subdomain') AND d.deleted_at IS NULL
			   AND `+sc.where("d.account_id", 2)+`
			   FOR UPDATE OF d`, id, sc.all, sc.account, sc.reseller).
			Scan(&p.Name, &p.Docroot, &php, &p.HSTS, &p.TenantResourceID, &p.UnixUID, &nodeID, &p.Aliases)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var hasSubs bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM domains WHERE parent_domain_id = $1 AND kind = 'subdomain' AND deleted_at IS NULL)`, id).
			Scan(&hasSubs); err != nil {
			return err
		}
		if hasSubs {
			return ErrHasSubdomains
		}
		if php != nil {
			p.PHPVersion = *php
		}
		p.TLS, p.Deleted, name = "TLS_MODE_ACME_HTTP01", true, p.Name
		if _, err := tx.Exec(ctx, `UPDATE domains SET deleted_at = now() WHERE parent_domain_id = $1 AND kind = 'alias' AND deleted_at IS NULL`, id); err != nil {
			return err
		}
		if _, err = MarkDeleted(ctx, tx, Change{Kind: KindDomain, ID: id, NodeID: nodeID, Payload: p}); err != nil {
			return err
		}
		if err := removeMailDomains(ctx, tx, "", id); err != nil {
			return err
		}
		return removeZones(ctx, tx, "", id)
	})
	return name, err
}

// RenameSite renames an existing primary, addon, or subdomain site (alongside its www. alias
// and pending/issued certificate SANs) and triggers node reconciliation.
func (db *DB) RenameSite(ctx context.Context, sc Scope, id, newDomain string) (oldDomain string, err error) {
	if !reUUID.MatchString(id) {
		return "", ErrNotFound
	}
	newDomain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(newDomain)), ".")
	if !webstack.ValidDomain(newDomain) {
		return "", errors.New("paneldb: invalid domain name")
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if err := notFrozen(ctx, tx, sc, "(SELECT account_id FROM domains WHERE id = $1)", id); err != nil {
			return err
		}
		var acctID string
		err := tx.QueryRow(ctx, `
			SELECT d.name, d.account_id::text
			  FROM domains d
			 WHERE d.id = $1 AND d.kind IN ('primary','addon','subdomain') AND d.deleted_at IS NULL
			   AND `+sc.where("d.account_id", 2)+`
			   FOR UPDATE OF d`, append([]any{id}, sc.args()...)...).Scan(&oldDomain, &acctID)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if oldDomain == newDomain {
			return nil
		}
		var hasMail, hasSubs bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mail_domains WHERE domain_id = $1 AND deleted_at IS NULL)`, id).Scan(&hasMail); err != nil {
			return err
		}
		if hasMail {
			return ErrSiteHasMailDomain
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM domains WHERE parent_domain_id = $1 AND kind = 'subdomain' AND deleted_at IS NULL)`, id).Scan(&hasSubs); err != nil {
			return err
		}
		if hasSubs {
			return ErrHasSubdomains
		}
		if _, err := tx.Exec(ctx, `UPDATE domains SET name = $2 WHERE id = $1`, id, newDomain); err != nil {
			return mapConflict(err)
		}
		oldWWW, newWWW := "www."+oldDomain, "www."+newDomain
		if !strings.HasPrefix(oldDomain, "www.") && !strings.HasPrefix(newDomain, "www.") && webstack.ValidDomain(newWWW) {
			if _, err := tx.Exec(ctx, `
				UPDATE domains SET name = $3
				 WHERE parent_domain_id = $1 AND kind = 'alias' AND name = $2 AND deleted_at IS NULL`,
				id, oldWWW, newWWW); err != nil {
				return mapConflict(err)
			}
		}
		sans := []string{newDomain}
		var aliases []string
		if err := tx.QueryRow(ctx, `
			SELECT coalesce(array_agg(name ORDER BY name), '{}')
			  FROM domains WHERE parent_domain_id = $1 AND kind = 'alias' AND deleted_at IS NULL`, id).
			Scan(&aliases); err != nil {
			return err
		}
		sans = append(sans, aliases...)
		if _, err := tx.Exec(ctx, `
			UPDATE certificates
			   SET status = 'pending', sans = $2, not_before = NULL, not_after = NULL, last_error = NULL
			 WHERE id = (SELECT id FROM certificates WHERE domain_id = $1 ORDER BY created_at DESC LIMIT 1)`,
			id, sans); err != nil {
			return err
		}
		return pushSite(ctx, tx, acctID, id, false)
	})
	return oldDomain, err
}

// SetSiteCache turns a site's Vinyl cache on or off (nil: leave it as it is) and queues
// the site for its node, which also clears what Vinyl holds for it. Turning it on also
// turns on the account's cache, if that was off.
func (db *DB) SetSiteCache(ctx context.Context, sc Scope, id string, on *bool) (name string, err error) {
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var accountID string
		if name, accountID, err = changeSite(ctx, tx, sc, id, `vinyl_enabled = coalesce($5, d.vinyl_enabled)`, on); err != nil {
			return err
		}
		if on == nil || !*on {
			return nil
		}
		tag, err := tx.Exec(ctx, `UPDATE accounts SET vinyl_enabled = true WHERE id = $1 AND NOT vinyl_enabled`, accountID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return pushTenant(ctx, tx, accountID)
	})
	return name, err
}

// SetSiteWebServer sets one site's origin web server ("nginx", "apache", or "" to inherit the account's).
func (db *DB) SetSiteWebServer(ctx context.Context, sc Scope, id, server string) (name string, err error) {
	return db.changeSite(ctx, sc, id, `web_server = $5`, server)
}

// SetSiteFirewall sets a site's firewall mode (off, detect or on) and the Core Rule Set
// rules it leaves out, and queues the site.
func (db *DB) SetSiteFirewall(ctx context.Context, sc Scope, id, mode string, except []int32) (name string, err error) {
	if except == nil {
		except = []int32{}
	}
	return db.changeSite(ctx, sc, id, `waf_mode = $5, waf_exceptions = $6`, mode, except)
}

// SetSiteSuspended suspends or unsuspends one site individually while leaving the rest of the
// account (other domains, SFTP, mail) active. Blocked if the parent account is provider-suspended or moving,
// and prevents customers or resellers from lifting a higher-authority site suspension.
func (db *DB) SetSiteSuspended(ctx context.Context, sc Scope, id string, suspended bool, reason, actorID string) (name string, err error) {
	if !reUUID.MatchString(id) {
		return "", ErrNotFound
	}
	callerBy := "provider"
	switch {
	case sc.account != "":
		callerBy = "customer"
	case sc.reseller != "":
		callerBy = "reseller"
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var curSuspended bool
		var curBy string
		qerr := tx.QueryRow(ctx, `
			SELECT d.suspended, coalesce(d.suspended_by, '')
			  FROM domains d
			 WHERE d.id = $1 AND d.kind IN ('primary','addon','subdomain') AND d.deleted_at IS NULL
			   AND `+sc.where("d.account_id", 2)+`
			 FOR UPDATE OF d`, append([]any{id}, sc.args()...)...).Scan(&curSuspended, &curBy)
		if errors.Is(qerr, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if qerr != nil {
			return qerr
		}
		if curSuspended {
			if callerBy == "customer" && (curBy == "provider" || curBy == "reseller" || curBy == "") {
				return ErrProviderSuspended
			}
			if callerBy == "reseller" && (curBy == "provider" || curBy == "") {
				return ErrProviderSuspended
			}
		}

		var acctID string
		var cerr error
		if suspended {
			name, acctID, cerr = changeSite(ctx, tx, sc, id, `suspended = true, suspended_reason = nullif($5, ''), suspended_by = $6`, reason, callerBy)
		} else {
			name, acctID, cerr = changeSite(ctx, tx, sc, id, `suspended = false, suspended_reason = NULL, suspended_by = NULL`)
		}
		if cerr != nil {
			return cerr
		}
		action := "site.unsuspended"
		if suspended {
			action = "site.suspended"
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: action, TargetKind: "domain", TargetID: id,
			Details: map[string]any{"domain": name, "account_id": acctID, "reason": reason, "suspended_by": callerBy},
		})
	})
	return name, err
}

// changeSite updates one site in scope (set's arguments start at $5) and queues it.
func (db *DB) changeSite(ctx context.Context, sc Scope, id, set string, args ...any) (name string, err error) {
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		name, _, err = changeSite(ctx, tx, sc, id, set, args...)
		return err
	})
	return name, err
}

func changeSite(ctx context.Context, tx pgx.Tx, sc Scope, id, set string, args ...any) (name, accountID string, err error) {
	if err := notFrozen(ctx, tx, sc, "(SELECT account_id FROM domains WHERE id = $1)", id); err != nil {
		return "", "", err
	}
	err = tx.QueryRow(ctx, `
		UPDATE domains d SET `+set+`
		 WHERE d.id = $1 AND d.kind IN ('primary','addon','subdomain') AND d.deleted_at IS NULL
		   AND `+sc.where("d.account_id", 2)+`
		RETURNING d.name, d.account_id::text`, append([]any{id, sc.all, sc.account, sc.reseller}, args...)...).Scan(&name, &accountID)
	if err == pgx.ErrNoRows {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	return name, accountID, pushSite(ctx, tx, accountID, id, false)
}

// Site is one row of a sites list.
type Site struct {
	ID, Name, Kind, ParentDomainID, ParentDomainName string
	Docroot, PHPVersion, AccountID, Username, Node   string
	Aliases                                          []string
	UID                                              int
	HSTS, Vinyl, Suspended                           bool
	SuspendedReason, SuspendedBy                     string
	CacheProblem                                     string // why the node serves it without the cache
	WAF                                              string // off, detect or on
	WAFExceptions                                    []int32
	WAFProblem                                       string // why the node serves it without the firewall
	WebServer                                        string // effective: apache or nginx
	OwnWebServer                                     string // "" = inherit account; else apache or nginx
	HasRules                                         bool   // has Nginx rules of its own
	Problem                                          string // why the node refused the site or its rules
	Desired, Observed                                int64
	CertStatus, CertError                            string
	CertNotAfter                                     *time.Time
	DNSZoneID                                        string
	DNSProviderMode, DNSProviderName                 string
	ACMEChallengeMode                                string
	ACMEVerifyIP                                     bool
	ACMEProxiedDNS                                   bool
	PHPIni                                           webstack.PHPSettings
	CreatedAt                                        time.Time
}

func (db *DB) ListSites(ctx context.Context, sc Scope) ([]Site, error) {
	var out []Site
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT d.id::text, d.name, d.kind, coalesce(d.parent_domain_id::text, ''), coalesce(pd.name, ''),
			       d.docroot, coalesce(d.php_version, ''), a.id::text, p.username, n.hostname,
			       coalesce((SELECT array_agg(x.name ORDER BY x.name) FROM domains x
			                  WHERE x.parent_domain_id = d.id AND x.kind = 'alias' AND x.deleted_at IS NULL), '{}'),
			       coalesce(d.unix_uid, a.unix_uid), d.hsts, d.vinyl_enabled AND a.vinyl_enabled,
			       coalesce((SELECT c->>'message' FROM jsonb_array_elements(d.conditions) c
			                  WHERE c->>'type' = 'Cache' AND c->>'status' = 'false' LIMIT 1), ''),
			       d.waf_mode, d.waf_exceptions,
			       coalesce((SELECT c->>'message' FROM jsonb_array_elements(d.conditions) c
			                  WHERE c->>'type' = 'Firewall' AND c->>'status' = 'false' LIMIT 1), ''),
			       coalesce(nullif(d.web_server, ''), a.web_server), d.web_server, d.nginx_rules <> '',
			       coalesce((SELECT c->>'message' FROM jsonb_array_elements(d.conditions) c
			                  WHERE c->>'type' IN ('Ready', 'Rules') AND c->>'status' = 'false' LIMIT 1), ''),
			       d.desired_generation, d.observed_generation,
			       coalesce(c.status, 'pending'), coalesce(c.last_error, ''), c.not_after,
			       coalesce(z.id::text, ''),
			       CASE WHEN z.id IS NOT NULL AND (z.provider_mode <> 'inherit' OR z.provider_profile_id IS NOT NULL)
			            THEN z.provider_mode ELSE d.dns_provider_mode END,
			       CASE WHEN z.id IS NOT NULL AND (z.provider_mode <> 'inherit' OR z.provider_profile_id IS NOT NULL)
			            THEN coalesce(z.provider_profile_id::text, '') ELSE coalesce(d.dns_provider_profile_id::text, '') END,
			       coalesce(a.reseller_id::text, ''), d.acme_challenge_mode, d.acme_verify_ip, d.php_ini, d.suspended, coalesce(d.suspended_reason, ''), coalesce(d.suspended_by, ''), d.created_at
			  FROM domains d
			  JOIN accounts a ON a.id = d.account_id
			  JOIN principals p ON p.id = a.principal_id
			  JOIN nodes n ON n.id = a.node_id
			  LEFT JOIN domains pd ON pd.id = d.parent_domain_id AND pd.deleted_at IS NULL
			  LEFT JOIN dns_zones z ON z.domain_id = d.id AND z.deleted_at IS NULL
			  LEFT JOIN LATERAL (SELECT status, last_error, not_after FROM certificates
			                      WHERE domain_id = d.id ORDER BY created_at DESC LIMIT 1) c ON true
			 WHERE d.kind IN ('primary','addon','subdomain') AND d.deleted_at IS NULL
			   AND `+sc.where("d.account_id", 1)+`
			 ORDER BY d.created_at DESC`, sc.all, sc.account, sc.reseller)
		if err != nil {
			return err
		}
		type siteRow struct {
			s        Site
			profID   string
			reseller string
			phpRaw   []byte
		}
		collected, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (siteRow, error) {
			var row siteRow
			err := r.Scan(&row.s.ID, &row.s.Name, &row.s.Kind, &row.s.ParentDomainID, &row.s.ParentDomainName,
				&row.s.Docroot, &row.s.PHPVersion, &row.s.AccountID, &row.s.Username, &row.s.Node,
				&row.s.Aliases, &row.s.UID, &row.s.HSTS, &row.s.Vinyl, &row.s.CacheProblem,
				&row.s.WAF, &row.s.WAFExceptions, &row.s.WAFProblem, &row.s.WebServer, &row.s.OwnWebServer, &row.s.HasRules, &row.s.Problem, &row.s.Desired, &row.s.Observed,
				&row.s.CertStatus, &row.s.CertError, &row.s.CertNotAfter,
				&row.s.DNSZoneID, &row.s.DNSProviderMode, &row.profID, &row.reseller, &row.s.ACMEChallengeMode, &row.s.ACMEVerifyIP, &row.phpRaw, &row.s.Suspended, &row.s.SuspendedReason, &row.s.SuspendedBy, &row.s.CreatedAt)
			return row, err
		})
		if err != nil {
			return err
		}
		out = make([]Site, len(collected))
		for i, row := range collected {
			res, err := resolveInheritanceTx(ctx, tx, row.s.AccountID, row.reseller, row.s.DNSProviderMode, row.profID)
			if err != nil {
				return err
			}
			row.s.DNSProviderName = summarizeResolved(res, row.s.DNSProviderMode).DisplayName
			row.s.ACMEProxiedDNS = isProxiedDNSProvider(res)
			if len(row.phpRaw) > 0 {
				_ = json.Unmarshal(row.phpRaw, &row.s.PHPIni)
			}
			out[i] = row.s
		}
		return nil
	})
	return out, err
}

// CertReport is one certificate state reported by a node (ListCertificates).
type CertReport struct {
	DomainID, State, Issuer, LastError string
	SANs                               []string
	NotBefore, NotAfter                *time.Time
}

// SyncCertificates stores certificate states reported by nodeID. A node can only
// update certificates of domains whose account lives on that node.
func (db *DB) SyncCertificates(ctx context.Context, nodeID string, reports []CertReport) error {
	return db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		for _, r := range reports {
			if !reUUID.MatchString(r.DomainID) {
				continue // reported by the node: never trust its shape
			}
			switch r.State {
			case "pending", "pending_dns", "issued", "failed", "excluded":
			default:
				continue
			}
			issuer := r.Issuer
			if issuer != "letsencrypt" && issuer != "zerossl" && issuer != "custom" {
				issuer = "letsencrypt"
			}
			if _, err := tx.Exec(ctx, `
				UPDATE certificates c
				   SET status = $3,
				       issuer = $4,
				       sans = CASE WHEN cardinality($8::text[]) > 0 THEN $8::text[] ELSE c.sans END,
				       not_before = $5,
				       not_after = $6,
				       last_error = nullif($7, '')
				 WHERE c.id = (SELECT c2.id FROM certificates c2
				                 JOIN domains d ON d.id = c2.domain_id
				                 JOIN accounts a ON a.id = d.account_id
				                WHERE c2.domain_id = $1 AND a.node_id = $2
				                ORDER BY c2.created_at DESC LIMIT 1)
				   AND (c.status, c.issuer, c.not_before, c.not_after, coalesce(c.last_error, ''), c.sans)
				       IS DISTINCT FROM ($3, $4, $5, $6, $7, CASE WHEN cardinality($8::text[]) > 0 THEN $8::text[] ELSE c.sans END)`,
				r.DomainID, nodeID, r.State, issuer, r.NotBefore, r.NotAfter, r.LastError, r.SANs); err != nil {
				return err
			}
		}
		return nil
	})
}
