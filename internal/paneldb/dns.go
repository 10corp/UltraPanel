package paneldb

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/dnsprov"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/mailcfg"
)

var (
	// ErrNoDNSNode: no node with the dns role is ready to be the primary.
	ErrNoDNSNode = errors.New("paneldb: no dns node is ready")
	// ErrNoNameservers: the panel has no name servers configured (ULTRAPANEL_NAMESERVERS).
	ErrNoNameservers = errors.New("paneldb: no name servers configured")
)

// DNSZone is one zone as lists and the zone page show it.
type DNSZone struct {
	ID, Name, DomainID, AccountID, Username, Node string
	ProviderMode, ProviderProfileID               string
	Provider, ProviderName                        string
	// Problem is the node's or provider's message when it couldn't apply the zone ("" if none).
	Problem                   string
	Records                   int
	Serial, Desired, Observed int64
	CreatedAt                 time.Time
}

// DNSRecord is a stored record.
type DNSRecord struct {
	ID string
	dnszone.Record
}

// DNSZonePayload mirrors agent.proto DNSZoneSpec.
type DNSZonePayload struct {
	Origin  string           `json:"origin"`
	Serial  int64            `json:"serial"`
	Records []dnszone.Record `json:"records"`
	Deleted bool             `json:"deleted,omitempty"`
}

const zoneSelect = `
	SELECT z.id::text, d.name, d.id::text, a.id::text, p.username, coalesce(n.hostname, ''),
	       z.provider_mode, coalesce(z.provider_profile_id::text, ''),
	       coalesce(dp.provider, ''), coalesce(dp.display_name, ''),
	       coalesce((SELECT c->>'message' FROM jsonb_array_elements(z.conditions) c
	                  WHERE c->>'status' = 'false' LIMIT 1), ''),
	       (SELECT count(*) FROM dns_records r WHERE r.zone_id = z.id),
	       z.serial, z.desired_generation, z.observed_generation, z.created_at
	  FROM dns_zones z JOIN domains d ON d.id = z.domain_id JOIN accounts a ON a.id = z.account_id
	  JOIN principals p ON p.id = a.principal_id LEFT JOIN nodes n ON n.id = z.node_id
	  LEFT JOIN public.dns_provider_profiles dp ON dp.id = z.provider_profile_id AND dp.deleted_at IS NULL
	 WHERE z.deleted_at IS NULL`

func scanZone(r pgx.CollectableRow) (DNSZone, error) {
	var z DNSZone
	err := r.Scan(&z.ID, &z.Name, &z.DomainID, &z.AccountID, &z.Username, &z.Node,
		&z.ProviderMode, &z.ProviderProfileID, &z.Provider, &z.ProviderName,
		&z.Problem, &z.Records, &z.Serial, &z.Desired, &z.Observed, &z.CreatedAt)
	return z, err
}

func (db *DB) ListDNSZones(ctx context.Context, sc Scope) ([]DNSZone, error) {
	var out []DNSZone
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, zoneSelect+` AND `+sc.where("z.account_id", 1)+` ORDER BY d.name`, sc.args()...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanZone)
		return err
	})
	return out, err
}

// DNSZoneByID returns a zone the scope may see, with its records.
func (db *DB) DNSZoneByID(ctx context.Context, sc Scope, id string) (DNSZone, []DNSRecord, error) {
	if !reUUID.MatchString(id) {
		return DNSZone{}, nil, ErrNotFound
	}
	var z DNSZone
	var rs []DNSRecord
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, zoneSelect+` AND z.id = $1 AND `+sc.where("z.account_id", 2), append([]any{id}, sc.args()...)...)
		if err != nil {
			return err
		}
		z, err = pgx.CollectExactlyOneRow(rows, scanZone)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		rs, err = zoneRecords(ctx, tx, id)
		return err
	})
	return z, rs, err
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func zoneRecords(ctx context.Context, q querier, zoneID string) ([]DNSRecord, error) {
	rows, err := q.Query(ctx, `
		SELECT id::text, name, type, ttl, coalesce(priority, 0), content, comment FROM dns_records
		 WHERE zone_id = $1 ORDER BY name <> '@', name, type, priority, content`, zoneID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DNSRecord, error) {
		var x DNSRecord
		err := r.Scan(&x.ID, &x.Name, &x.Type, &x.TTL, &x.Priority, &x.Content, &x.Comment)
		return x, err
	})
}

func plain(rs []DNSRecord) []dnszone.Record {
	out := make([]dnszone.Record, len(rs))
	for i, r := range rs {
		out[i] = r.Record
	}
	return out
}

// CreateDNSZone adds a zone for a site's domain (a primary or addon domain), with NS
// records for the name servers and A/AAAA records for the account's server, and queues
// it for either the primary local PowerDNS/BIND9 node or the domain's active external provider.
func (db *DB) CreateDNSZone(ctx context.Context, sc Scope, domainID string, nameservers []string) (id, name string, err error) {
	if !reUUID.MatchString(domainID) {
		return "", "", ErrNotFound
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var accountID string
		var resID *string
		var domMode string
		var domProfID *string
		err := tx.QueryRow(ctx, `
			SELECT d.account_id::text, a.reseller_id::text, d.dns_provider_mode, d.dns_provider_profile_id::text
			  FROM domains d JOIN accounts a ON a.id = d.account_id
			 WHERE d.id = $1 AND d.kind IN ('primary','addon') AND d.deleted_at IS NULL AND `+sc.where("d.account_id", 2),
			append([]any{domainID}, sc.args()...)...).Scan(&accountID, &resID, &domMode, &domProfID)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if status, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		} else if status == "terminating" {
			return ErrNotFound
		}
		resolved, err := resolveInheritanceTx(ctx, tx, accountID, deref(resID), domMode, deref(domProfID))
		if err != nil {
			return err
		}
		isLocal := resolved.Provider == dnsprov.BuiltinPowerDNSID

		var www bool
		var v4, v6 *string
		err = tx.QueryRow(ctx, `
			SELECT d.name, EXISTS (SELECT 1 FROM domains x WHERE x.parent_domain_id = d.id
			                          AND x.name = 'www.' || d.name AND x.deleted_at IS NULL),
			       host(n.public_ipv4), host(n.public_ipv6)
			  FROM domains d JOIN accounts a ON a.id = d.account_id JOIN nodes n ON n.id = a.node_id
			 WHERE d.id = $1 AND d.deleted_at IS NULL FOR SHARE OF d`, domainID).Scan(&name, &www, &v4, &v6)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}

		var nodeArg *string
		if isLocal {
			if len(nameservers) == 0 {
				return ErrNoNameservers
			}
			var nodeID string
			if err := findReadyDNSNodeTx(ctx, tx, &nodeID); err != nil {
				if err == pgx.ErrNoRows {
					return ErrNoDNSNode
				}
				return err
			}
			nodeArg = &nodeID
		} else if len(nameservers) == 0 {
			nameservers = defaultProviderNameservers(resolved.Provider, resolved.Config)
		}

		var rs []dnszone.Record
		for _, ns := range nameservers {
			rs = append(rs, dnszone.Record{Name: "@", Type: "NS", Content: ns})
		}
		for _, ip := range []*string{v4, v6} {
			if ip == nil {
				continue
			}
			typ := map[bool]string{true: "AAAA", false: "A"}[strings.Contains(*ip, ":")]
			rs = append(rs, dnszone.Record{Name: "@", Type: typ, Content: *ip})
			if www {
				rs = append(rs, dnszone.Record{Name: "www", Type: typ, Content: *ip})
			}
		}
		var mailHost, sel string
		var key *string
		err = tx.QueryRow(ctx, `
			SELECT n.hostname, m.dkim_selector, m.dkim_public_key FROM mail_domains m JOIN nodes n ON n.id = m.mail_node_id
			 WHERE m.domain_id = $1 AND m.deleted_at IS NULL`, domainID).Scan(&mailHost, &sel, &key)
		if err == nil {
			rs = append(rs, mailcfg.Records(mailHost, sel, deref(key))...)
		} else if err != pgx.ErrNoRows {
			return err
		}
		for i := range rs {
			if rs[i], err = dnszone.Normalize(name, rs[i]); err != nil {
				return err
			}
		}
		if err := dnszone.Check(name, rs); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO dns_zones (account_id, domain_id, node_id, provider_mode, provider_profile_id)
			VALUES ($1, $2, $3, $4, $5) RETURNING id::text`,
			accountID, domainID, nodeArg, domMode, domProfID).Scan(&id); err != nil {
			return mapConflict(err)
		}
		for _, r := range rs {
			if err := insertRecord(ctx, tx, id, r); err != nil {
				return err
			}
		}
		c, err := zoneChange(ctx, tx, id)
		if err != nil {
			return err
		}
		return Enqueue(ctx, tx, c, 1)
	})
	return id, name, err
}

func insertRecord(ctx context.Context, tx pgx.Tx, zoneID string, r dnszone.Record) error {
	_, err := tx.Exec(ctx, `INSERT INTO dns_records (zone_id, name, type, ttl, priority, content, comment) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		zoneID, r.Name, r.Type, r.TTL, r.Priority, r.Content, r.Comment)
	return err
}

// zoneChange moves the zone's serial forward (YYYYMMDDnn, or +1 past that) and returns
// the change carrying the zone as it is now.
func zoneChange(ctx context.Context, tx pgx.Tx, id string) (Change, error) {
	c := Change{Kind: KindDNSZone, ID: id}
	var p DNSZonePayload
	var acctID, mode string
	var resID, profID *string
	err := tx.QueryRow(ctx, `
		UPDATE dns_zones z SET serial = greatest(z.serial + 1, to_char(now() AT TIME ZONE 'UTC', 'YYYYMMDD')::bigint * 100)
		  FROM domains d, accounts a
		 WHERE z.id = $1 AND d.id = z.domain_id AND a.id = z.account_id
		RETURNING d.name || '.', z.serial, coalesce(z.node_id::text, ''),
		          z.account_id::text, a.reseller_id::text, z.provider_mode, z.provider_profile_id::text`, id).
		Scan(&p.Origin, &p.Serial, &c.NodeID, &acctID, &resID, &mode, &profID)
	if err != nil {
		return c, err
	}
	if res, rerr := resolveInheritanceTx(ctx, tx, acctID, deref(resID), mode, deref(profID)); rerr == nil && res.IsExternal() {
		c.NodeID = ""
	} else if rerr != nil {
		return c, rerr
	}
	rs, err := zoneRecords(ctx, tx, id)
	p.Records = plain(rs)
	c.Payload = p
	return c, err
}

// lockZone locks a live zone the scope may change, and its account; it returns the
// zone's name.
func lockZone(ctx context.Context, tx pgx.Tx, sc Scope, id string) (string, error) {
	if !reUUID.MatchString(id) {
		return "", ErrNotFound
	}
	var accountID, origin string
	err := tx.QueryRow(ctx, `SELECT account_id::text FROM dns_zones WHERE id = $1 AND deleted_at IS NULL AND `+sc.where("account_id", 2),
		append([]any{id}, sc.args()...)...).Scan(&accountID)
	if err == pgx.ErrNoRows {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if status, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
		return "", err
	} else if status == "terminating" {
		return "", ErrNotFound
	}
	err = tx.QueryRow(ctx, `
		SELECT d.name FROM dns_zones z JOIN domains d ON d.id = z.domain_id
		 WHERE z.id = $1 AND z.deleted_at IS NULL FOR UPDATE OF z`, id).Scan(&origin)
	if err == pgx.ErrNoRows {
		return "", ErrNotFound
	}
	return origin, err
}

// AddDNSRecord checks rec against the whole zone, stores it and queues the zone. It
// returns the record as stored (normalized). Errors of type dnszone.Error are for the user.
func (db *DB) AddDNSRecord(ctx context.Context, sc Scope, zoneID string, rec dnszone.Record) (dnszone.Record, error) {
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		origin, err := lockZone(ctx, tx, sc, zoneID)
		if err != nil {
			return err
		}
		if rec, err = dnszone.Normalize(origin, rec); err != nil {
			return err
		}
		rs, err := zoneRecords(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		if err := dnszone.Check(origin, append(plain(rs), rec)); err != nil {
			return err
		}
		if err := insertRecord(ctx, tx, zoneID, rec); err != nil {
			return err
		}
		c, err := zoneChange(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		_, err = Bump(ctx, tx, c)
		return err
	})
	return rec, err
}

// DeleteDNSRecord removes a record (unless the zone would then be invalid, e.g. without
// name servers) and queues the zone.
func (db *DB) DeleteDNSRecord(ctx context.Context, sc Scope, zoneID, recordID string) (dnszone.Record, error) {
	var rec dnszone.Record
	if !reUUID.MatchString(recordID) {
		return rec, ErrNotFound
	}
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		origin, err := lockZone(ctx, tx, sc, zoneID)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `
			DELETE FROM dns_records WHERE id = $2 AND zone_id = $1
			RETURNING name, type, ttl, coalesce(priority, 0), content, comment`, zoneID, recordID).
			Scan(&rec.Name, &rec.Type, &rec.TTL, &rec.Priority, &rec.Content, &rec.Comment)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		c, err := zoneChange(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		if err := dnszone.Check(origin, c.Payload.(DNSZonePayload).Records); err != nil {
			return err
		}
		_, err = Bump(ctx, tx, c)
		return err
	})
	return rec, err
}

// DeleteDNSZone removes a zone: the node stops serving it and drops it from the catalog,
// so the secondaries drop it too.
func (db *DB) DeleteDNSZone(ctx context.Context, sc Scope, id string) (name string, err error) {
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if name, err = lockZone(ctx, tx, sc, id); err != nil {
			return err
		}
		return removeZone(ctx, tx, id)
	})
	return name, err
}

func removeZone(ctx context.Context, tx pgx.Tx, id string) error {
	c, err := zoneChange(ctx, tx, id)
	if err != nil {
		return err
	}
	p := c.Payload.(DNSZonePayload)
	p.Deleted = true
	c.Payload = p
	_, err = MarkDeleted(ctx, tx, c)
	return err
}

// removeZones removes the live zones of an account or of a domain (pass "" for the other).
func removeZones(ctx context.Context, tx pgx.Tx, accountID, domainID string) error {
	rows, err := tx.Query(ctx, `
		SELECT id::text FROM dns_zones
		 WHERE deleted_at IS NULL AND (account_id::text = $1 OR domain_id::text = $2) ORDER BY id`, accountID, domainID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := removeZone(ctx, tx, id); err != nil {
			return err
		}
	}
	return nil
}

// SetNodeAddresses sets the public addresses new DNS zones point to ("" clears one).
// The caller checks that v4 and v6 are addresses of that family.
func (db *DB) SetNodeAddresses(ctx context.Context, id, v4, v6 string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	tag, err := db.Pool.Exec(ctx, `
		UPDATE nodes SET public_ipv4 = nullif($2, '')::inet, public_ipv6 = nullif($3, '')::inet
		 WHERE id = $1 AND status <> 'retired'`, id, v4, v6)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}
