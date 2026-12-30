package paneldb

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/dnsprov"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/mailcfg"
)

// DDNSToken is a tenant- and hostname-pinned dynamic DNS update token.
type DDNSToken struct {
	ID            string     `json:"id"`
	AccountID     string     `json:"account_id"`
	ZoneID        string     `json:"zone_id"`
	Hostname      string     `json:"hostname"`
	RecordType    string     `json:"record_type"`
	TokenPrefix   string     `json:"token_prefix"`
	LastIP        string     `json:"last_ip"`
	LastUpdatedAt *time.Time `json:"last_updated_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// ImportResult summarizes a BIND9 / CSV / JSON zone import.
type ImportResult struct {
	Origin  string
	Added   int
	Skipped int
	Total   int
}

// ImportDNSZoneBIND parses a raw BIND9 / Cloudflare / cPanel zone file and atomically replaces all records
// in the tenant's scoped zone after strict validation.
func (db *DB) ImportDNSZoneBIND(ctx context.Context, sc Scope, zoneID, rawBIND string) (origin string, count int, err error) {
	res, err := db.ImportDNSZoneWithMode(ctx, sc, zoneID, "bind", "replace", rawBIND)
	return res.Origin, res.Total, err
}

// ImportDNSZoneCSV parses CSV DNS records (headered or headerless) and atomically replaces
// all records in the tenant's scoped zone after strict validation.
func (db *DB) ImportDNSZoneCSV(ctx context.Context, sc Scope, zoneID, rawCSV string) (origin string, count int, err error) {
	res, err := db.ImportDNSZoneWithMode(ctx, sc, zoneID, "csv", "replace", rawCSV)
	return res.Origin, res.Total, err
}

// ImportDNSZoneJSON parses Cloudflare API v4 JSON, bare JSON arrays, or PowerDNS RRSets JSON
// and atomically replaces all records in the tenant's scoped zone after strict validation.
func (db *DB) ImportDNSZoneJSON(ctx context.Context, sc Scope, zoneID, rawJSON string) (origin string, count int, err error) {
	res, err := db.ImportDNSZoneWithMode(ctx, sc, zoneID, "json", "replace", rawJSON)
	return res.Origin, res.Total, err
}

// ImportDNSZoneWithMode parses BIND/CSV/JSON DNS records and either merges new records into the
// existing zone (skipping exact duplicates like Cloudflare Import) or replaces the entire zone.
func (db *DB) ImportDNSZoneWithMode(ctx context.Context, sc Scope, zoneID, format, mode, raw string) (ImportResult, error) {
	var res ImportResult
	parseFn := func(org string, fallbackNS []dnszone.Record) ([]dnszone.Record, error) {
		switch format {
		case "json":
			return dnszone.ParseJSONZoneWithFallbackNS(org, raw, fallbackNS)
		case "csv":
			return dnszone.ParseCSVZoneWithFallbackNS(org, raw, fallbackNS)
		default:
			return dnszone.ParseBINDZoneWithFallbackNS(org, raw, fallbackNS)
		}
	}
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		org, err := lockZone(ctx, tx, sc, zoneID)
		if err != nil {
			return err
		}
		res.Origin = org
		existingRows, err := zoneRecords(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		existing := make([]dnszone.Record, len(existingRows))
		var fallbackNS []dnszone.Record
		for i, r := range existingRows {
			existing[i] = r.Record
			if r.Name == "@" && r.Type == "NS" {
				fallbackNS = append(fallbackNS, r.Record)
			}
		}
		incoming, err := parseFn(org, fallbackNS)
		if err != nil {
			return err
		}
		if mode == "merge" {
			merged, added, skipped, merr := dnszone.MergeRecords(org, existing, incoming)
			if merr != nil {
				return merr
			}
			for _, r := range added {
				if err := insertRecord(ctx, tx, zoneID, r); err != nil {
					return err
				}
			}
			res.Added = len(added)
			res.Skipped = skipped
			res.Total = len(merged)
		} else {
			if _, err := tx.Exec(ctx, `DELETE FROM dns_records WHERE zone_id = $1`, zoneID); err != nil {
				return err
			}
			for _, r := range incoming {
				if err := insertRecord(ctx, tx, zoneID, r); err != nil {
					return err
				}
			}
			res.Added = len(incoming)
			res.Total = len(incoming)
		}
		c, err := zoneChange(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		_, err = Bump(ctx, tx, c)
		return err
	})
	return res, err
}

// ResetDNSZone restores a scoped DNS zone to clean default records (NS, A/AAAA, www, and active mail records).
func (db *DB) ResetDNSZone(ctx context.Context, sc Scope, zoneID string, nameservers []string) (origin string, count int, err error) {
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		org, err := lockZone(ctx, tx, sc, zoneID)
		if err != nil {
			return err
		}
		origin = org
		var domainID, acctID string
		var acctReseller, zoneMode, profID *string
		var www bool
		var v4, v6 *string
		if err := tx.QueryRow(ctx, `
			SELECT d.id::text, d.account_id::text, a.reseller_id::text, z.provider_mode, z.provider_profile_id::text,
			       EXISTS (SELECT 1 FROM domains x WHERE x.parent_domain_id = d.id
			                AND x.name = 'www.' || d.name AND x.deleted_at IS NULL),
			       host(n.public_ipv4), host(n.public_ipv6)
			  FROM dns_zones z
			  JOIN domains d ON d.id = z.domain_id
			  JOIN accounts a ON a.id = d.account_id
			  LEFT JOIN nodes n ON n.id = a.node_id
			 WHERE z.id = $1`, zoneID).
			Scan(&domainID, &acctID, &acctReseller, &zoneMode, &profID, &www, &v4, &v6); err != nil {
			return err
		}
		res, err := resolveInheritanceTx(ctx, tx, acctID, deref(acctReseller), deref(zoneMode), deref(profID))
		if err != nil {
			return err
		}
		useNS := nameservers
		if len(useNS) == 0 {
			if res.Provider == dnsprov.BuiltinPowerDNSID {
				return ErrNoNameservers
			}
			useNS = defaultProviderNameservers(res.Provider, res.Config)
		}
		var rs []dnszone.Record
		for _, ns := range useNS {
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
			SELECT n.hostname, m.dkim_selector, m.dkim_public_key
			  FROM mail_domains m JOIN nodes n ON n.id = m.mail_node_id
			 WHERE m.domain_id = $1 AND m.deleted_at IS NULL`, domainID).Scan(&mailHost, &sel, &key)
		if err == nil {
			rs = append(rs, mailcfg.Records(mailHost, sel, deref(key))...)
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		for i := range rs {
			if rs[i], err = dnszone.Normalize(org, rs[i]); err != nil {
				return err
			}
		}
		if err := dnszone.Check(org, rs); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM dns_records WHERE zone_id = $1`, zoneID); err != nil {
			return err
		}
		for _, r := range rs {
			if err := insertRecord(ctx, tx, zoneID, r); err != nil {
				return err
			}
		}
		count = len(rs)
		c, err := zoneChange(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		_, err = Bump(ctx, tx, c)
		return err
	})
	return origin, count, err
}

func hashDDNSToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

// CreateDDNSToken mints a scoped dynamic DNS update token bound strictly to one tenant,
// zone, hostname, and address family (A or AAAA). Plaintext is returned once and only its SHA-256 is stored.
func (db *DB) CreateDDNSToken(ctx context.Context, sc Scope, zoneID, hostname, recordType string) (tok DDNSToken, plaintext string, err error) {
	recordType = strings.ToUpper(strings.TrimSpace(recordType))
	if recordType != "A" && recordType != "AAAA" {
		return tok, "", dnszone.Error("DDNS record type must be A (IPv4) or AAAA (IPv6).")
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return tok, "", err
	}
	plaintext = "upddns_" + base64.RawURLEncoding.EncodeToString(b)
	hash := hashDDNSToken(plaintext)
	prefix := plaintext[:15]

	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		origin, err := lockZone(ctx, tx, sc, zoneID)
		if err != nil {
			return err
		}
		placeholder := "192.0.2.1"
		if recordType == "AAAA" {
			placeholder = "2001:db8::1"
		}
		norm, err := dnszone.Normalize(origin, dnszone.Record{Name: hostname, Type: recordType, TTL: 60, Content: placeholder})
		if err != nil {
			return err
		}
		var acctID string
		if err := tx.QueryRow(ctx, `SELECT account_id::text FROM dns_zones WHERE id = $1`, zoneID).Scan(&acctID); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO dns_ddns_tokens (account_id, zone_id, hostname, record_type, token_hash, token_prefix)
			VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING id::text, account_id::text, zone_id::text, hostname, record_type, token_prefix, last_ip, last_updated_at, created_at`,
			acctID, zoneID, norm.Name, recordType, hash, prefix).Scan(
			&tok.ID, &tok.AccountID, &tok.ZoneID, &tok.Hostname, &tok.RecordType, &tok.TokenPrefix, &tok.LastIP, &tok.LastUpdatedAt, &tok.CreatedAt)
		return mapConflict(err)
	})
	return tok, plaintext, err
}

// ListDDNSTokens lists active DDNS tokens inside a tenant-scoped DNS zone.
func (db *DB) ListDDNSTokens(ctx context.Context, sc Scope, zoneID string) ([]DDNSToken, error) {
	if !reUUID.MatchString(zoneID) {
		return nil, ErrNotFound
	}
	var out []DDNSToken
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::text, account_id::text, zone_id::text, hostname, record_type, token_prefix, last_ip, last_updated_at, created_at
			  FROM dns_ddns_tokens
			 WHERE zone_id = $1 AND `+sc.where("account_id", 2)+`
			 ORDER BY hostname, record_type`, append([]any{zoneID}, sc.args()...)...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (DDNSToken, error) {
			var t DDNSToken
			return t, r.Scan(&t.ID, &t.AccountID, &t.ZoneID, &t.Hostname, &t.RecordType, &t.TokenPrefix, &t.LastIP, &t.LastUpdatedAt, &t.CreatedAt)
		})
		return err
	})
	return out, err
}

// DeleteDDNSToken revokes a DDNS token cleanly inside the caller's scope.
func (db *DB) DeleteDDNSToken(ctx context.Context, sc Scope, zoneID, tokenID string) error {
	if !reUUID.MatchString(zoneID) || !reUUID.MatchString(tokenID) {
		return ErrNotFound
	}
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			DELETE FROM dns_ddns_tokens
			 WHERE id = $1 AND zone_id = $2 AND `+sc.where("account_id", 3),
			append([]any{tokenID, zoneID}, sc.args()...)...)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

// UpdateDDNSByToken atomically updates the single hostname pinned to plaintextToken inside
// its active tenant's zone and bumps the outbox for immediate PowerDNS/BIND sync.
func (db *DB) UpdateDDNSByToken(ctx context.Context, plaintextToken, rawIP string) (fqdn, updatedIP string, changed bool, err error) {
	plaintextToken = strings.TrimSpace(plaintextToken)
	if !strings.HasPrefix(plaintextToken, "upddns_") || len(plaintextToken) < 20 || len(plaintextToken) > 128 {
		return "", "", false, ErrNotFound
	}
	addr, perr := netip.ParseAddr(strings.TrimSpace(rawIP))
	if perr != nil || addr.Zone() != "" || addr.Is4In6() {
		return "", "", false, dnszone.Error("Invalid IP address for DDNS update.")
	}
	hash := hashDDNSToken(plaintextToken)

	err = db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		var tokID, zoneID, accountID, hostname, rtype, origin, status string
		err := tx.QueryRow(ctx, `
			SELECT t.id::text, t.zone_id::text, t.account_id::text, t.hostname, t.record_type, d.name, a.status
			  FROM dns_ddns_tokens t
			  JOIN dns_zones z ON z.id = t.zone_id
			  JOIN domains d ON d.id = z.domain_id
			  JOIN accounts a ON a.id = t.account_id
			 WHERE t.token_hash = $1 AND z.deleted_at IS NULL AND d.deleted_at IS NULL
			 FOR UPDATE OF t, z`, hash).Scan(&tokID, &zoneID, &accountID, &hostname, &rtype, &origin, &status)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if status != "active" {
			return dnszone.Error("Account is suspended or locked; DDNS updates disabled.")
		}
		if (rtype == "A") != addr.Is4() {
			return dnszone.Error("IP address family does not match token record type " + rtype + ".")
		}
		updatedIP = addr.String()
		fqdn = origin
		if hostname != "@" {
			fqdn = hostname + "." + origin
		}

		// Update existing matching record(s) or insert a new 60s TTL record.
		var curID, curContent string
		err = tx.QueryRow(ctx, `
			SELECT id::text, content FROM dns_records
			 WHERE zone_id = $1 AND name = $2 AND type = $3
			 ORDER BY id LIMIT 1`, zoneID, hostname, rtype).Scan(&curID, &curContent)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			norm, nerr := dnszone.Normalize(origin, dnszone.Record{
				Name: hostname, Type: rtype, TTL: 60, Content: updatedIP, Comment: "DDNS",
			})
			if nerr != nil {
				return nerr
			}
			rs, rerr := zoneRecords(ctx, tx, zoneID)
			if rerr != nil {
				return rerr
			}
			if cerr := dnszone.Check(origin, append(plain(rs), norm)); cerr != nil {
				return cerr
			}
			if ierr := insertRecord(ctx, tx, zoneID, norm); ierr != nil {
				return ierr
			}
			changed = true
		case err != nil:
			return err
		case curContent != updatedIP:
			if _, uerr := tx.Exec(ctx, `UPDATE dns_records SET content = $2, ttl = 60, comment = 'DDNS' WHERE id = $1`, curID, updatedIP); uerr != nil {
				return uerr
			}
			changed = true
		}

		if _, err := tx.Exec(ctx, `
			UPDATE dns_ddns_tokens SET last_ip = $2, last_updated_at = now() WHERE id = $1`, tokID, updatedIP); err != nil {
			return err
		}
		if changed {
			c, cerr := zoneChange(ctx, tx, zoneID)
			if cerr != nil {
				return cerr
			}
			_, err = Bump(ctx, tx, c)
			return err
		}
		return nil
	})
	return fqdn, updatedIP, changed, err
}
