package paneldb

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/certs"
	perconamysql "github.com/10corp/ultrapanel/internal/datastore/percona_mysql"
	"github.com/10corp/ultrapanel/internal/firewall"
	"github.com/10corp/ultrapanel/internal/hooks"
	"github.com/10corp/ultrapanel/internal/mailcfg"
	"github.com/10corp/ultrapanel/internal/notify"
	"github.com/10corp/ultrapanel/internal/webstack"
)

// Opener decrypts an AES-256-GCM sealed payload with matching AAD.
type Opener func(ciphertext, aad []byte) ([]byte, error)

func certAAD(domainID string) []byte     { return []byte("ultrapanel:ssl:" + domainID) }
func hookAAD(name string) []byte         { return []byte("ultrapanel:hook:" + name) }
func notifyAAD(kind, name string) []byte { return []byte("ultrapanel:notify:" + kind + ":" + name) }
func captchaAAD() []byte                 { return []byte("ultrapanel:captcha") }

// PendingCSRRecord stores a generated CSR and metadata (never raw key material unless decrypted server-side).
type PendingCSRRecord struct {
	ID              string    `json:"id"`
	DomainID        string    `json:"domain_id"`
	KeyAlgorithm    string    `json:"key_algorithm"`
	PublicKeySHA256 string    `json:"public_key_sha256"`
	CSRPEM          string    `json:"csr_pem"`
	CreatedAt       time.Time `json:"created_at"`
}

// CustomCertRecord summarizes a stored custom or EV SSL certificate for a domain.
type CustomCertRecord struct {
	ID                  string    `json:"id"`
	AccountID           string    `json:"account_id"`
	DomainID            string    `json:"domain_id"`
	DomainName          string    `json:"domain_name"`
	SubjectCN           string    `json:"subject_cn,omitempty"`
	IsEV                bool      `json:"is_ev"`
	EVOrg               string    `json:"ev_org,omitempty"`
	EVSerial            string    `json:"ev_serial,omitempty"`
	Issuer              string    `json:"issuer"`
	Serial              string    `json:"serial"`
	NotBefore           time.Time `json:"not_before"`
	NotAfter            time.Time `json:"not_after"`
	LastExpiryAlertDays int       `json:"last_expiry_alert_days"`
}

func (db *DB) resolveDomainAccount(ctx context.Context, tx pgx.Tx, sc Scope, domainID string) (acctID, name string, aliases []string, err error) {
	if !reUUID.MatchString(domainID) {
		return "", "", nil, ErrNotFound
	}
	err = tx.QueryRow(ctx, `
		SELECT d.account_id::text, d.name,
		       coalesce((SELECT array_agg(x.name ORDER BY x.name) FROM domains x WHERE x.parent_domain_id = d.id AND x.kind = 'alias' AND x.deleted_at IS NULL), '{}')
		  FROM domains d
		 WHERE d.id = $1 AND d.kind IN ('primary','addon','subdomain') AND d.deleted_at IS NULL
		   AND `+sc.where("d.account_id", 2), append([]any{domainID}, sc.args()...)...).
		Scan(&acctID, &name, &aliases)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil, ErrNotFound
	}
	return acctID, name, aliases, err
}

// GeneratePendingCSR creates a Go-native CSR + keypair, encrypts the key in pending_csrs, and logs audit_log.
func (db *DB) GeneratePendingCSR(ctx context.Context, sc Scope, domainID string, req certs.CSRRequest, seal Sealer, actorID string) (PendingCSRRecord, error) {
	var rec PendingCSRRecord
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		acctID, name, aliases, err := db.resolveDomainAccount(ctx, tx, sc, domainID)
		if err != nil {
			return err
		}
		if req.CommonName == "" {
			req.CommonName = name
		}
		req.DNSNames = append(req.DNSNames, aliases...)
		bundle, err := certs.GenerateCSR(req)
		if err != nil {
			return err
		}
		enc, err := seal(bundle.PrivateKeyPEM, certAAD(domainID))
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO pending_csrs (account_id, domain_id, key_algorithm, public_key_sha256, csr_pem, priv_key_enc)
			VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING id::text, domain_id::text, key_algorithm, public_key_sha256, csr_pem, created_at`,
			acctID, domainID, bundle.KeyAlgorithm, bundle.PublicKeySHA256, string(bundle.CSRPEM), enc).
			Scan(&rec.ID, &rec.DomainID, &rec.KeyAlgorithm, &rec.PublicKeySHA256, &rec.CSRPEM, &rec.CreatedAt); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "ssl.csr.generate", TargetKind: "domain", TargetID: domainID,
			Details: map[string]string{"algorithm": rec.KeyAlgorithm, "public_key_sha256": rec.PublicKeySHA256},
		})
	})
	return rec, err
}

// InstallCustomCertificate validates a Custom/EV fullchain PEM + private key (auto-pairing
// from pending_csrs when privKeyPEM is empty), seals the private key, saves it, and pushes the site.
func (db *DB) InstallCustomCertificate(ctx context.Context, sc Scope, domainID string, fullchainPEM, privKeyPEM []byte, roots *x509.CertPool, seal Sealer, open Opener, actorID string) (CustomCertRecord, error) {
	var rec CustomCertRecord
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		acctID, name, aliases, err := db.resolveDomainAccount(ctx, tx, sc, domainID)
		if err != nil {
			return err
		}
		if len(privKeyPEM) == 0 {
			leaf, _, err := certs.ParseCertificates(fullchainPEM)
			if err != nil {
				return err
			}
			fp, err := certs.PublicKeyFingerprint(leaf.PublicKey)
			if err != nil {
				return err
			}
			var keyEnc []byte
			if err := tx.QueryRow(ctx, `
				SELECT priv_key_enc FROM pending_csrs
				 WHERE domain_id = $1 AND public_key_sha256 = $2
				 ORDER BY created_at DESC LIMIT 1`, domainID, fp).Scan(&keyEnc); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return errors.New("ssl: private key required (no matching pending CSR key found)")
				}
				return err
			}
			privKeyPEM, err = open(keyEnc, certAAD(domainID))
			if err != nil {
				return err
			}
		}

		required := append([]string{name}, aliases...)
		info, err := certs.ValidateCustomBundle(fullchainPEM, privKeyPEM, required, roots, time.Now())
		if err != nil {
			return err
		}
		enc, err := seal(privKeyPEM, certAAD(domainID))
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO custom_certificates (account_id, domain_id, fullchain_pem, priv_key_enc, is_ev, ev_org, ev_serial, issuer, serial, not_before, not_after, last_expiry_alert_days)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 0)
			ON CONFLICT (domain_id) DO UPDATE SET
			  fullchain_pem = EXCLUDED.fullchain_pem,
			  priv_key_enc = EXCLUDED.priv_key_enc,
			  is_ev = EXCLUDED.is_ev,
			  ev_org = EXCLUDED.ev_org,
			  ev_serial = EXCLUDED.ev_serial,
			  issuer = EXCLUDED.issuer,
			  serial = EXCLUDED.serial,
			  not_before = EXCLUDED.not_before,
			  not_after = EXCLUDED.not_after,
			  last_expiry_alert_days = 0,
			  updated_at = now()
			RETURNING id::text, account_id::text, domain_id::text, is_ev, ev_org, ev_serial, issuer, serial, not_before, not_after`,
			acctID, domainID, string(fullchainPEM), enc, info.IsEV, info.EVOrg, info.EVSerial, info.Issuer, info.Serial, info.NotBefore, info.NotAfter).
			Scan(&rec.ID, &rec.AccountID, &rec.DomainID, &rec.IsEV, &rec.EVOrg, &rec.EVSerial, &rec.Issuer, &rec.Serial, &rec.NotBefore, &rec.NotAfter); err != nil {
			return err
		}
		rec.DomainName = name
		rec.SubjectCN = info.SubjectCN
		sans := info.SANs
		if len(sans) == 0 {
			sans = required
		}
		if tag, uerr := tx.Exec(ctx, `
			UPDATE certificates
			   SET status = 'issued', issuer = 'custom', sans = $2, not_before = $3, not_after = $4, last_error = NULL
			 WHERE id = (SELECT id FROM certificates WHERE domain_id = $1 ORDER BY created_at DESC LIMIT 1)`,
			domainID, sans, info.NotBefore, info.NotAfter); uerr != nil {
			return uerr
		} else if tag.RowsAffected() == 0 {
			if _, ierr := tx.Exec(ctx, `
				INSERT INTO certificates (domain_id, issuer, sans, not_before, not_after, status)
				VALUES ($1, 'custom', $2, $3, $4, 'issued')`,
				domainID, sans, info.NotBefore, info.NotAfter); ierr != nil {
				return ierr
			}
		}
		if err := pushSite(ctx, tx, acctID, domainID, false); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "ssl.custom.install", TargetKind: "domain", TargetID: domainID,
			Details: map[string]any{"is_ev": rec.IsEV, "ev_org": rec.EVOrg, "serial": rec.Serial, "not_after": rec.NotAfter},
		})
	})
	return rec, err
}

// ListExpiringCustomCerts returns custom/EV certs crossing a new 30/14/7 day alert stage.
func (db *DB) ListExpiringCustomCerts(ctx context.Context, now time.Time) ([]CustomCertRecord, error) {
	var all []CustomCertRecord
	err := db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT c.id::text, c.account_id::text, c.domain_id::text, d.name, c.is_ev, c.ev_org, c.ev_serial,
			       c.issuer, c.serial, c.not_before, c.not_after, c.last_expiry_alert_days
			  FROM custom_certificates c JOIN domains d ON d.id = c.domain_id
			 WHERE d.deleted_at IS NULL AND c.not_after <= $1`, now.Add(30*24*time.Hour))
		if err != nil {
			return err
		}
		all, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (CustomCertRecord, error) {
			var c CustomCertRecord
			return c, r.Scan(&c.ID, &c.AccountID, &c.DomainID, &c.DomainName, &c.IsEV, &c.EVOrg, &c.EVSerial,
				&c.Issuer, &c.Serial, &c.NotBefore, &c.NotAfter, &c.LastExpiryAlertDays)
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	var due []CustomCertRecord
	for _, c := range all {
		stage := certs.ExpiryAlertStage(c.NotAfter, now)
		if stage > 0 && (c.LastExpiryAlertDays == 0 || stage < c.LastExpiryAlertDays) {
			c.LastExpiryAlertDays = stage
			due = append(due, c)
		}
	}
	return due, nil
}

func (db *DB) MarkCustomCertAlertSent(ctx context.Context, certID string, stageDays int) error {
	return db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE custom_certificates SET last_expiry_alert_days = $2 WHERE id = $1`, certID, stageDays)
		return err
	})
}

// CustomCertForDelivery returns the decrypted certificate + key pair for in-flight mTLS delivery
// to a web node. Never persisted unencrypted in outbox.
func (db *DB) CustomCertForDelivery(ctx context.Context, domainID string, open Opener) (chainPEM, keyPEM []byte, found bool, err error) {
	if !reUUID.MatchString(domainID) {
		return nil, nil, false, ErrNotFound
	}
	var chain string
	var enc []byte
	err = db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT fullchain_pem, priv_key_enc FROM custom_certificates WHERE domain_id = $1`, domainID).Scan(&chain, &enc)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	if open == nil {
		return nil, nil, false, errors.New("paneldb: secret opener required")
	}
	keyPEM, err = open(enc, certAAD(domainID))
	if err != nil {
		return nil, nil, false, err
	}
	return []byte(chain), keyPEM, true, nil
}

// SiteSecurityDetail bundles TLS, WAF, Bot Blocking, BasicAuth, Pending CSRs, and Custom/EV Cert state for one site UI page.
type SiteSecurityDetail struct {
	SiteID            string
	AccountID         string
	NodeID            string
	Domain            string
	Aliases           []string
	Docroot           string
	PHPVersion        string
	UID               int
	RedirectTo        string
	AppPort           int
	ForceHTTPS        bool
	HSTS              bool
	AutoSSLExcluded   bool
	MinTLSVersion     string
	CertStatus        string
	CertIssuer        string
	CertSANs          []string
	CertNotAfter      time.Time
	CertLastError     string
	WAFMode           string
	WAFParanoia       int
	WAFExceptions     []int32
	BlockedUserAgents []string
	BasicAuthUsers    []string
	DNSZoneID         string
	DNSProviderMode   string
	DNSProviderProfID string
	DNSProvider       string
	DNSProviderName   string
	DNSInheritedFrom  string
	ACMEChallengeMode string
	ACMEVerifyIP      bool
	ACMEProxiedDNS    bool
	CustomCert        *CustomCertRecord
	PendingCSRs       []PendingCSRRecord
}

func (db *DB) SiteSecurityByID(ctx context.Context, sc Scope, domainID string) (SiteSecurityDetail, error) {
	var d SiteSecurityDetail
	if !reUUID.MatchString(domainID) {
		return d, ErrNotFound
	}
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		var baRaw []byte
		var resID, domProfID, zoneMode, zoneProfID *string
		var domMode string
		err := tx.QueryRow(ctx, `
			SELECT d.id::text, d.account_id::text, a.node_id::text, d.name,
			       coalesce((SELECT array_agg(x.name ORDER BY x.name) FROM domains x
			                  WHERE x.parent_domain_id = d.id AND x.kind = 'alias' AND x.deleted_at IS NULL), '{}'),
			       d.docroot, coalesce(d.php_version, ''),
			       coalesce(d.unix_uid, a.unix_uid), coalesce(d.redirect_to, ''), d.app_port, d.force_https, d.hsts, d.autossl_excluded, d.min_tls_version, d.waf_mode, d.waf_paranoia, d.waf_exceptions,
			       d.blocked_user_agents, d.basic_auth,
			       a.reseller_id::text, d.dns_provider_mode, d.dns_provider_profile_id::text,
			       coalesce(z.id::text, ''), z.provider_mode, z.provider_profile_id::text, d.acme_challenge_mode, d.acme_verify_ip
			  FROM domains d
			  JOIN accounts a ON a.id = d.account_id
			  LEFT JOIN dns_zones z ON z.domain_id = d.id AND z.deleted_at IS NULL
			 WHERE d.id = $1 AND d.kind IN ('primary','addon','subdomain') AND d.deleted_at IS NULL
			   AND `+sc.where("d.account_id", 2), append([]any{domainID}, sc.args()...)...).
			Scan(&d.SiteID, &d.AccountID, &d.NodeID, &d.Domain, &d.Aliases, &d.Docroot, &d.PHPVersion,
				&d.UID, &d.RedirectTo, &d.AppPort, &d.ForceHTTPS, &d.HSTS, &d.AutoSSLExcluded, &d.MinTLSVersion, &d.WAFMode, &d.WAFParanoia, &d.WAFExceptions,
				&d.BlockedUserAgents, &baRaw,
				&resID, &domMode, &domProfID, &d.DNSZoneID, &zoneMode, &zoneProfID, &d.ACMEChallengeMode, &d.ACMEVerifyIP)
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
		resolved, err := resolveInheritanceTx(ctx, tx, d.AccountID, deref(resID), mode, profID)
		if err != nil {
			return err
		}
		sum := summarizeResolved(resolved, mode)
		d.DNSProviderMode = mode
		d.DNSProviderProfID = profID
		d.DNSProvider = sum.Provider
		d.DNSProviderName = sum.DisplayName
		d.DNSInheritedFrom = sum.InheritedFrom
		d.ACMEProxiedDNS = isProxiedDNSProvider(resolved)
		if d.ACMEChallengeMode == "" {
			d.ACMEChallengeMode = "http01"
		}
		if len(baRaw) > 0 {
			var users []webstack.BasicAuthUser
			_ = json.Unmarshal(baRaw, &users)
			for _, u := range users {
				d.BasicAuthUsers = append(d.BasicAuthUsers, u.Username)
			}
		}
		var cc CustomCertRecord
		if err := tx.QueryRow(ctx, `
			SELECT id::text, account_id::text, domain_id::text, is_ev, ev_org, ev_serial, issuer, serial, not_before, not_after, last_expiry_alert_days
			  FROM custom_certificates WHERE domain_id = $1`, domainID).
			Scan(&cc.ID, &cc.AccountID, &cc.DomainID, &cc.IsEV, &cc.EVOrg, &cc.EVSerial, &cc.Issuer, &cc.Serial, &cc.NotBefore, &cc.NotAfter, &cc.LastExpiryAlertDays); err == nil {
			cc.DomainName = d.Domain
			d.CustomCert = &cc
		}
		var certErr *string
		var certNotAfter *time.Time
		if err := tx.QueryRow(ctx, `
			SELECT status, issuer, sans, not_after, last_error
			  FROM certificates WHERE domain_id = $1 ORDER BY created_at DESC LIMIT 1`, domainID).
			Scan(&d.CertStatus, &d.CertIssuer, &d.CertSANs, &certNotAfter, &certErr); err == nil {
			d.CertLastError = deref(certErr)
			if certNotAfter != nil {
				d.CertNotAfter = *certNotAfter
			}
		}
		rows, err := tx.Query(ctx, `
			SELECT id::text, domain_id::text, key_algorithm, public_key_sha256, csr_pem, created_at
			  FROM pending_csrs WHERE domain_id = $1 ORDER BY created_at DESC LIMIT 5`, domainID)
		if err != nil {
			return err
		}
		d.PendingCSRs, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (PendingCSRRecord, error) {
			var p PendingCSRRecord
			return p, r.Scan(&p.ID, &p.DomainID, &p.KeyAlgorithm, &p.PublicKeySHA256, &p.CSRPEM, &p.CreatedAt)
		})
		return err
	})
	return d, err
}

// SetSiteTLSWithHSTS updates force_https, hsts, and min_tls_version atomically and pushes it to the node.
func (db *DB) SetSiteTLSWithHSTS(ctx context.Context, sc Scope, id string, forceHTTPS, hsts bool, minTLS string, actorID string) (string, error) {
	v, err := certs.ValidateMinTLS(minTLS)
	if err != nil {
		return "", err
	}
	var name string
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var cerr error
		name, _, cerr = changeSite(ctx, tx, sc, id, `force_https = $5, hsts = $6, min_tls_version = $7`, forceHTTPS, hsts, v)
		if cerr != nil {
			return cerr
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "site.tls.update", TargetKind: "domain", TargetID: id,
			Details: map[string]any{"force_https": forceHTTPS, "hsts": hsts, "min_tls_version": v},
		})
	})
	return name, err
}

// SSLStatusRow summarizes one site's SSL/AutoSSL state for the cPanel-style SSL Status page.
type SSLStatusRow struct {
	SiteID          string
	AccountID       string
	AccountName     string
	Domain          string
	Aliases         []string
	Badge           string // Active | Pending DNS | Failed | Custom | Excluded | Pending
	Status          string
	Issuer          string
	SANs            []string
	NotAfter        time.Time
	LastError       string
	IsCustom        bool
	IsEV            bool
	AutoSSLExcluded bool
	ForceHTTPS      bool
	HSTS            bool
}

// ListSSLStatuses returns scoped per-domain SSL/AutoSSL status rows across all visible sites.
func (db *DB) ListSSLStatuses(ctx context.Context, sc Scope) ([]SSLStatusRow, error) {
	var out []SSLStatusRow
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT d.id::text, d.account_id::text, a.username, d.name,
			       coalesce((SELECT array_agg(x.name ORDER BY x.name) FROM domains x
			                  WHERE x.parent_domain_id = d.id AND x.kind = 'alias' AND x.deleted_at IS NULL), '{}'),
			       d.autossl_excluded, d.force_https, d.hsts,
			       coalesce(c.status, 'pending'), coalesce(c.issuer, 'letsencrypt'),
			       coalesce(c.sans, ARRAY[d.name]), c.not_after, coalesce(c.last_error, ''),
			       (cc.id IS NOT NULL), coalesce(cc.is_ev, false), coalesce(cc.issuer, ''), cc.not_after
			  FROM domains d
			  JOIN accounts a ON a.id = d.account_id
			  LEFT JOIN LATERAL (
			    SELECT status, issuer, sans, not_after, last_error
			      FROM certificates c2
			     WHERE c2.domain_id = d.id
			     ORDER BY c2.created_at DESC LIMIT 1
			  ) c ON true
			  LEFT JOIN custom_certificates cc ON cc.domain_id = d.id
			 WHERE d.kind IN ('primary','addon','subdomain') AND d.deleted_at IS NULL
			   AND `+sc.where("d.account_id", 1)+`
			 ORDER BY d.name`, sc.args()...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (SSLStatusRow, error) {
			var row SSLStatusRow
			var ccIssuer string
			var certNotAfter, ccNotAfter *time.Time
			if err := r.Scan(&row.SiteID, &row.AccountID, &row.AccountName, &row.Domain, &row.Aliases,
				&row.AutoSSLExcluded, &row.ForceHTTPS, &row.HSTS,
				&row.Status, &row.Issuer, &row.SANs, &certNotAfter, &row.LastError,
				&row.IsCustom, &row.IsEV, &ccIssuer, &ccNotAfter); err != nil {
				return row, err
			}
			if certNotAfter != nil {
				row.NotAfter = *certNotAfter
			}
			if row.IsCustom {
				if ccIssuer != "" {
					row.Issuer = ccIssuer
				}
				if ccNotAfter != nil {
					row.NotAfter = *ccNotAfter
				}
				row.Badge = "Custom"
			} else if row.AutoSSLExcluded || row.Status == "excluded" {
				row.Badge = "Excluded"
			} else {
				switch row.Status {
				case "issued":
					row.Badge = "Active"
				case "pending_dns":
					row.Badge = "Pending DNS"
				case "failed", "expired":
					row.Badge = "Failed"
				default:
					row.Badge = "Pending"
				}
			}
			return row, nil
		})
		return err
	})
	return out, err
}

// SetAutoSSLExcluded toggles AutoSSL exclusion for a domain and updates its certificate state.
func (db *DB) SetAutoSSLExcluded(ctx context.Context, sc Scope, domainID string, excluded bool, actorID string) (string, error) {
	var name string
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		acctID, domName, _, err := db.resolveDomainAccount(ctx, tx, sc, domainID)
		if err != nil {
			return err
		}
		name = domName
		if _, err := tx.Exec(ctx, `UPDATE domains SET autossl_excluded = $2 WHERE id = $1`, domainID, excluded); err != nil {
			return err
		}
		var hasCustom bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM custom_certificates WHERE domain_id = $1)`, domainID).Scan(&hasCustom); err != nil {
			return err
		}
		if !hasCustom {
			newStatus, lastErr := "pending", ""
			if excluded {
				newStatus, lastErr = "excluded", "AutoSSL excluded"
			}
			if _, err := tx.Exec(ctx, `
				UPDATE certificates
				   SET status = $2, last_error = nullif($3, '')
				 WHERE id = (SELECT id FROM certificates WHERE domain_id = $1 ORDER BY created_at DESC LIMIT 1)`,
				domainID, newStatus, lastErr); err != nil {
				return err
			}
			if !excluded {
				if err := pushSite(ctx, tx, acctID, domainID, false); err != nil {
					return err
				}
			}
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "ssl.autossl.exclude", TargetKind: "domain", TargetID: domainID,
			Details: map[string]any{"domain": name, "excluded": excluded},
		})
	})
	return name, err
}

// TriggerAutoSSL resets a domain's certificate state to pending and re-enqueues it to its node
// so the agent runs DNS pre-flight and Let's Encrypt issuance promptly.
func (db *DB) TriggerAutoSSL(ctx context.Context, sc Scope, domainID, actorID string) (string, error) {
	var name string
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		acctID, domName, aliases, err := db.resolveDomainAccount(ctx, tx, sc, domainID)
		if err != nil {
			return err
		}
		name = domName
		var excluded, hasCustom bool
		if err := tx.QueryRow(ctx, `
			SELECT d.autossl_excluded,
			       EXISTS (SELECT 1 FROM custom_certificates cc WHERE cc.domain_id = d.id)
			  FROM domains d WHERE d.id = $1`, domainID).Scan(&excluded, &hasCustom); err != nil {
			return err
		}
		if hasCustom {
			return errors.New("ssl: custom certificate is installed; revert to AutoSSL first")
		}
		if excluded {
			return errors.New("ssl: AutoSSL is excluded for this domain; include it first")
		}
		sans := append([]string{name}, aliases...)
		if tag, err := tx.Exec(ctx, `
			UPDATE certificates
			   SET status = 'pending', issuer = 'letsencrypt', sans = $2, last_error = NULL
			 WHERE id = (SELECT id FROM certificates WHERE domain_id = $1 ORDER BY created_at DESC LIMIT 1)`,
			domainID, sans); err != nil {
			return err
		} else if tag.RowsAffected() == 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO certificates (domain_id, issuer, sans, status) VALUES ($1, 'letsencrypt', $2, 'pending')`, domainID, sans); err != nil {
				return err
			}
		}
		if err := pushSite(ctx, tx, acctID, domainID, false); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "ssl.autossl.trigger", TargetKind: "domain", TargetID: domainID,
			Details: map[string]any{"domain": name},
		})
	})
	return name, err
}

// SetDomainACMEVerifyIP controls whether HTTP-01 AutoSSL requires DNS A/AAAA IP match ($verify_ip)
// or skips the IP pre-check for CDN/proxied setups (such as Cloudflare) and internal/NAT environments.
func (db *DB) SetDomainACMEVerifyIP(ctx context.Context, sc Scope, domainID string, verifyIP bool, actorID string) (string, error) {
	var name string
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		acctID, domName, _, err := db.resolveDomainAccount(ctx, tx, sc, domainID)
		if err != nil {
			return err
		}
		name = domName
		if _, err := tx.Exec(ctx, `UPDATE domains SET acme_verify_ip = $2 WHERE id = $1`, domainID, verifyIP); err != nil {
			return err
		}
		if err := pushSite(ctx, tx, acctID, domainID, false); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "ssl.autossl.verify_ip", TargetKind: "domain", TargetID: domainID,
			Details: map[string]any{"domain": name, "verify_ip": verifyIP},
		})
	})
	return name, err
}

// RevertCustomCertificate removes a domain's custom certificate, re-enables AutoSSL, and pushes
// the site with ACME HTTP-01 so the node replaces the custom cert on the next AutoSSL run.
func (db *DB) RevertCustomCertificate(ctx context.Context, sc Scope, domainID, actorID string) (string, error) {
	var name string
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		acctID, domName, aliases, err := db.resolveDomainAccount(ctx, tx, sc, domainID)
		if err != nil {
			return err
		}
		name = domName
		if _, err := tx.Exec(ctx, `DELETE FROM custom_certificates WHERE domain_id = $1`, domainID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE domains SET autossl_excluded = false WHERE id = $1`, domainID); err != nil {
			return err
		}
		sans := append([]string{name}, aliases...)
		if tag, err := tx.Exec(ctx, `
			UPDATE certificates
			   SET status = 'pending', issuer = 'letsencrypt', sans = $2, not_before = NULL, not_after = NULL, last_error = NULL
			 WHERE id = (SELECT id FROM certificates WHERE domain_id = $1 ORDER BY created_at DESC LIMIT 1)`,
			domainID, sans); err != nil {
			return err
		} else if tag.RowsAffected() == 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO certificates (domain_id, issuer, sans, status) VALUES ($1, 'letsencrypt', $2, 'pending')`, domainID, sans); err != nil {
				return err
			}
		}
		if err := pushSite(ctx, tx, acctID, domainID, false); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "ssl.custom.revert", TargetKind: "domain", TargetID: domainID,
			Details: map[string]any{"domain": name},
		})
	})
	return name, err
}

// SetSiteTLS updates force_https and min_tls_version on a site atomically and pushes it.
func (db *DB) SetSiteTLS(ctx context.Context, sc Scope, id string, forceHTTPS bool, minTLS string, actorID string) (string, error) {
	v, err := certs.ValidateMinTLS(minTLS)
	if err != nil {
		return "", err
	}
	var name string
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var acctID string
		var cerr error
		name, acctID, cerr = changeSite(ctx, tx, sc, id, `force_https = $5, min_tls_version = $6`, forceHTTPS, v)
		if cerr != nil {
			return cerr
		}
		_ = acctID
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "site.tls.update", TargetKind: "domain", TargetID: id,
			Details: map[string]any{"force_https": forceHTTPS, "min_tls_version": v},
		})
	})
	return name, err
}

// SetSiteWAFAdvanced updates WAF mode, paranoia level (1..4), rule exclusions, blocked UAs, and basic auth users.
func (db *DB) SetSiteWAFAdvanced(ctx context.Context, sc Scope, id, mode string, paranoia int, except []int32, blockedUA []string, basicAuth []webstack.BasicAuthUser, actorID string) (string, error) {
	if !slices.Contains([]string{"off", "detect", "on"}, mode) {
		return "", errors.New("waf_mode must be off, detect, or on")
	}
	if paranoia < 1 || paranoia > 4 {
		return "", errors.New("waf_paranoia must be between 1 and 4")
	}
	for _, e := range except {
		if e < 0 || !webstack.ValidWAFException(uint32(e)) {
			return "", fmt.Errorf("invalid WAF rule exclusion %d", e)
		}
	}
	if except == nil {
		except = []int32{}
	}
	if blockedUA == nil {
		blockedUA = []string{}
	}
	if basicAuth == nil {
		basicAuth = []webstack.BasicAuthUser{}
	}
	if err := (webstack.Site{
		ID: id, UID: webstack.MinUID, Name: "check.invalid", Docroot: "public_html",
		BlockedUserAgents: blockedUA, BasicAuth: basicAuth,
	}).Validate(); err != nil {
		return "", err
	}
	baJSON, _ := json.Marshal(basicAuth)

	var name string
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var cerr error
		name, _, cerr = changeSite(ctx, tx, sc, id,
			`waf_mode = $5, waf_paranoia = $6, waf_exceptions = $7, blocked_user_agents = $8, basic_auth = $9`,
			mode, paranoia, except, blockedUA, baJSON)
		if cerr != nil {
			return cerr
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "site.waf.update", TargetKind: "domain", TargetID: id,
			Details: map[string]any{"waf_mode": mode, "paranoia": paranoia, "blocked_ua": len(blockedUA)},
		})
	})
	return name, err
}

// ───────────────────────────── nftables Firewall Rules

func (db *DB) ListFirewallRules(ctx context.Context) ([]firewall.Rule, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT id::text, comment, direction, action, proto, port_spec, cidr, rate_limit, enabled
		  FROM firewall_rules ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (firewall.Rule, error) {
		var fr firewall.Rule
		return fr, r.Scan(&fr.ID, &fr.Comment, &fr.Direction, &fr.Action, &fr.Proto, &fr.PortSpec, &fr.CIDR, &fr.RateLimit, &fr.Enabled)
	})
}

func (db *DB) CreateFirewallRule(ctx context.Context, r firewall.Rule, actorID string) (firewall.Rule, error) {
	if err := firewall.ValidateRule(r); err != nil {
		return firewall.Rule{}, err
	}
	var out firewall.Rule
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO firewall_rules (comment, direction, action, proto, port_spec, cidr, rate_limit, enabled)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			RETURNING id::text, comment, direction, action, proto, port_spec, cidr, rate_limit, enabled`,
			r.Comment, r.Direction, r.Action, r.Proto, r.PortSpec, r.CIDR, r.RateLimit, r.Enabled).
			Scan(&out.ID, &out.Comment, &out.Direction, &out.Action, &out.Proto, &out.PortSpec, &out.CIDR, &out.RateLimit, &out.Enabled); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "firewall.rule.create", TargetKind: "firewall_rule", TargetID: out.ID,
			Details: out,
		})
	})
	return out, err
}

func (db *DB) DeleteFirewallRule(ctx context.Context, id, actorID string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	return db.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM firewall_rules WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return auditTx(ctx, tx, AuditEntry{ActorID: actorID, Via: "api", Action: "firewall.rule.delete", TargetKind: "firewall_rule", TargetID: id})
	})
}

// ───────────────────────────── Event Hooks

func (db *DB) CreateEventHook(ctx context.Context, h hooks.Hook, seal Sealer, actorID string) (hooks.Hook, error) {
	if err := hooks.Validate(h); err != nil {
		return hooks.Hook{}, err
	}
	var secEnc []byte
	if h.Secret != "" {
		var err error
		secEnc, err = seal([]byte(h.Secret), hookAAD(h.Name))
		if err != nil {
			return hooks.Hook{}, err
		}
	}
	var out hooks.Hook
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO event_hooks (name, event, phase, target_type, target, secret_enc, enabled)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			RETURNING id::text, name, event, phase, target_type, target, enabled`,
			h.Name, h.Event, h.Phase, h.TargetType, h.Target, secEnc, h.Enabled).
			Scan(&out.ID, &out.Name, &out.Event, &out.Phase, &out.TargetType, &out.Target, &out.Enabled); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "hook.create", TargetKind: "event_hook", TargetID: out.ID,
			Details: map[string]string{"name": out.Name, "event": out.Event, "phase": out.Phase},
		})
	})
	return out, err
}

func (db *DB) ListEventHooks(ctx context.Context, open Opener) ([]hooks.Hook, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT id::text, name, event, phase, target_type, target, secret_enc, enabled
		  FROM event_hooks ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	type row struct {
		h   hooks.Hook
		enc []byte
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		var item row
		return item, r.Scan(&item.h.ID, &item.h.Name, &item.h.Event, &item.h.Phase, &item.h.TargetType, &item.h.Target, &item.enc, &item.h.Enabled)
	})
	if err != nil {
		return nil, err
	}
	out := make([]hooks.Hook, len(list))
	for i, it := range list {
		if len(it.enc) > 0 && open != nil {
			raw, oerr := open(it.enc, hookAAD(it.h.Name))
			if oerr != nil {
				return nil, fmt.Errorf("decrypt event hook %q secret: %w", it.h.Name, oerr)
			}
			it.h.Secret = string(raw)
		}
		out[i] = it.h
	}
	return out, nil
}

func (db *DB) DeleteEventHook(ctx context.Context, id, actorID string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	return db.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM event_hooks WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return auditTx(ctx, tx, AuditEntry{ActorID: actorID, Via: "api", Action: "hook.delete", TargetKind: "event_hook", TargetID: id})
	})
}

// ───────────────────────────── Notification Channels

func (db *DB) CreateNotificationChannel(ctx context.Context, ch notify.Channel, seal Sealer, actorID string) (notify.Channel, error) {
	if err := notify.ValidateChannel(ch.Kind, ch.Name, ch.Config); err != nil {
		return notify.Channel{}, err
	}
	cfgJSON, err := json.Marshal(ch.Config)
	if err != nil {
		return notify.Channel{}, err
	}
	enc, err := seal(cfgJSON, notifyAAD(ch.Kind, ch.Name))
	if err != nil {
		return notify.Channel{}, err
	}
	evs := ch.Events
	if evs == nil {
		evs = []string{"*"}
	}
	var out notify.Channel
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO notification_channels (name, kind, events, config_enc, enabled)
			VALUES ($1, $2, $3, $4, $5)
			RETURNING id::text, name, kind, events, enabled`,
			ch.Name, ch.Kind, evs, enc, ch.Enabled).
			Scan(&out.ID, &out.Name, &out.Kind, &out.Events, &out.Enabled); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "notify.channel.create", TargetKind: "notification_channel", TargetID: out.ID,
			Details: map[string]string{"name": out.Name, "kind": out.Kind},
		})
	})
	return out, err
}

func (db *DB) ListNotificationChannels(ctx context.Context, open Opener) ([]notify.Channel, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT id::text, name, kind, events, config_enc, enabled FROM notification_channels ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	type row struct {
		ch  notify.Channel
		enc []byte
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		var it row
		return it, r.Scan(&it.ch.ID, &it.ch.Name, &it.ch.Kind, &it.ch.Events, &it.enc, &it.ch.Enabled)
	})
	if err != nil {
		return nil, err
	}
	out := make([]notify.Channel, len(list))
	for i, it := range list {
		if open != nil && len(it.enc) > 0 {
			raw, oerr := open(it.enc, notifyAAD(it.ch.Kind, it.ch.Name))
			if oerr != nil {
				return nil, fmt.Errorf("decrypt notification channel %q config: %w", it.ch.Name, oerr)
			}
			if uerr := json.Unmarshal(raw, &it.ch.Config); uerr != nil {
				return nil, fmt.Errorf("decode notification channel %q config: %w", it.ch.Name, uerr)
			}
		}
		out[i] = it.ch
	}
	return out, nil
}

func (db *DB) DeleteNotificationChannel(ctx context.Context, id, actorID string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	return db.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM notification_channels WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return auditTx(ctx, tx, AuditEntry{ActorID: actorID, Via: "api", Action: "notify.channel.delete", TargetKind: "notification_channel", TargetID: id})
	})
}

// ───────────────────────────── Mail Autoresponders & Remote MySQL Hosts

func (db *DB) SetMailAutoresponder(ctx context.Context, sc Scope, mailDomainID, mailboxID string, ar mailcfg.Autoresponder, actorID string) error {
	if ar.Enabled {
		if _, err := mailcfg.RenderVacationSieve(ar); err != nil {
			return err
		}
	}
	days := ar.Days
	if days < 1 || days > 90 {
		days = 7
	}
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var exists bool
		err := tx.QueryRow(ctx, `
			SELECT true FROM mailboxes b JOIN mail_domains m ON m.id = b.mail_domain_id
			 WHERE b.id = $1 AND m.id = $2 AND b.deleted_at IS NULL AND m.deleted_at IS NULL AND `+sc.where("m.account_id", 3),
			append([]any{mailboxID, mailDomainID}, sc.args()...)...).Scan(&exists)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO mail_autoresponders (mailbox_id, enabled, subject, body, days, updated_at)
			VALUES ($1, $2, $3, $4, $5, now())
			ON CONFLICT (mailbox_id) DO UPDATE SET
			  enabled = EXCLUDED.enabled, subject = EXCLUDED.subject, body = EXCLUDED.body, days = EXCLUDED.days, updated_at = now()`,
			mailboxID, ar.Enabled, ar.Subject, ar.Body, days); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "mail.autoresponder.update", TargetKind: "mailbox", TargetID: mailboxID,
			Details: map[string]any{"enabled": ar.Enabled, "days": days},
		})
	})
}

func (db *DB) AddDatabaseRemoteHost(ctx context.Context, sc Scope, userID, rawHost, actorID string) (string, error) {
	if !reUUID.MatchString(userID) {
		return "", ErrNotFound
	}
	norm, err := perconamysql.NormalizeRemoteHost(rawHost)
	if err != nil {
		return "", err
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, `
			SELECT true FROM database_users WHERE id = $1 AND deleted_at IS NULL AND `+sc.where("account_id", 2),
			append([]any{userID}, sc.args()...)...).Scan(&ok); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO database_remote_hosts (database_user_id, host_pattern) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
			userID, norm); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "database.remote_host.add", TargetKind: "database_user", TargetID: userID,
			Details: map[string]string{"host_pattern": norm},
		})
	})
	return norm, err
}

// ───────────────────────────── White-Label Branding & Login Captcha

type BrandingSettings struct {
	BrandName     string `json:"brand_name"`
	LightLogoURL  string `json:"light_logo_url"`
	DarkLogoURL   string `json:"dark_logo_url"`
	FaviconURL    string `json:"favicon_url"`
	LogoutURL     string `json:"logout_url"`
	DefaultLocale string `json:"default_locale"`
}

func validBrandAssetURL(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return true
	}
	if strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") {
		return len(s) <= 255
	}
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && len(s) <= 500
}

func (db *DB) Branding(ctx context.Context) (BrandingSettings, error) {
	var b BrandingSettings
	err := db.Pool.QueryRow(ctx, `
		SELECT brand_name, light_logo_url, dark_logo_url, favicon_url, logout_url, default_locale
		  FROM panel_branding WHERE id = 1`).
		Scan(&b.BrandName, &b.LightLogoURL, &b.DarkLogoURL, &b.FaviconURL, &b.LogoutURL, &b.DefaultLocale)
	if errors.Is(err, pgx.ErrNoRows) {
		return BrandingSettings{BrandName: "UltraPanel", DefaultLocale: "en"}, nil
	}
	return b, err
}

func (db *DB) SaveBranding(ctx context.Context, b BrandingSettings, actorID string) error {
	b.BrandName = strings.TrimSpace(b.BrandName)
	if b.BrandName == "" || len(b.BrandName) > 64 || strings.ContainsAny(b.BrandName, "\r\n\x00") {
		return errors.New("branding: valid brand_name required")
	}
	for _, u := range []string{b.LightLogoURL, b.DarkLogoURL, b.FaviconURL, b.LogoutURL} {
		if !validBrandAssetURL(u) {
			return fmt.Errorf("branding: invalid URL %q", u)
		}
	}
	loc := strings.ToLower(strings.TrimSpace(b.DefaultLocale))
	if loc == "" {
		loc = "en"
	}
	if len(loc) > 12 || strings.ContainsAny(loc, "\r\n\x00 ") {
		return errors.New("branding: invalid locale code")
	}
	return db.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO panel_branding (id, brand_name, light_logo_url, dark_logo_url, favicon_url, logout_url, default_locale, updated_at)
			VALUES (1, $1, $2, $3, $4, $5, $6, now())
			ON CONFLICT (id) DO UPDATE SET
			  brand_name = EXCLUDED.brand_name, light_logo_url = EXCLUDED.light_logo_url,
			  dark_logo_url = EXCLUDED.dark_logo_url, favicon_url = EXCLUDED.favicon_url,
			  logout_url = EXCLUDED.logout_url, default_locale = EXCLUDED.default_locale, updated_at = now()`,
			b.BrandName, b.LightLogoURL, b.DarkLogoURL, b.FaviconURL, b.LogoutURL, loc); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{ActorID: actorID, Via: "api", Action: "system.branding.update", Details: b})
	})
}

type CaptchaSettings struct {
	Provider string `json:"provider"` // none | turnstile | recaptcha
	SiteKey  string `json:"site_key"`
	Secret   string `json:"-"`
}

func (db *DB) Captcha(ctx context.Context, open Opener) (CaptchaSettings, error) {
	var c CaptchaSettings
	var enc []byte
	err := db.Pool.QueryRow(ctx, `SELECT provider, site_key, secret_enc FROM captcha_settings WHERE id = 1`).
		Scan(&c.Provider, &c.SiteKey, &enc)
	if errors.Is(err, pgx.ErrNoRows) {
		return CaptchaSettings{Provider: "none"}, nil
	}
	if err == nil && len(enc) > 0 && open != nil {
		raw, oerr := open(enc, captchaAAD())
		if oerr != nil {
			return CaptchaSettings{}, fmt.Errorf("decrypt captcha secret: %w", oerr)
		}
		c.Secret = string(raw)
	}
	return c, err
}

func (db *DB) SaveCaptcha(ctx context.Context, c CaptchaSettings, seal Sealer, actorID string) error {
	c.Provider = strings.ToLower(strings.TrimSpace(c.Provider))
	if c.Provider == "" {
		c.Provider = "none"
	}
	if c.Provider != "none" && c.Provider != "turnstile" && c.Provider != "recaptcha" {
		return errors.New("captcha: provider must be none, turnstile, or recaptcha")
	}
	var enc []byte
	if c.Provider != "none" {
		if c.SiteKey == "" || c.Secret == "" {
			return errors.New("captcha: site_key and secret required")
		}
		var err error
		enc, err = seal([]byte(c.Secret), captchaAAD())
		if err != nil {
			return err
		}
	} else {
		c.SiteKey = ""
	}
	return db.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO captcha_settings (id, provider, site_key, secret_enc, updated_at)
			VALUES (1, $1, $2, $3, now())
			ON CONFLICT (id) DO UPDATE SET
			  provider = EXCLUDED.provider, site_key = EXCLUDED.site_key, secret_enc = EXCLUDED.secret_enc, updated_at = now()`,
			c.Provider, c.SiteKey, enc); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{ActorID: actorID, Via: "api", Action: "security.captcha.update", Details: map[string]string{"provider": c.Provider}})
	})
}

func auditTx(ctx context.Context, tx pgx.Tx, e AuditEntry) error {
	details, err := json.Marshal(e.Details)
	if err != nil || e.Details == nil {
		details = []byte(`{}`)
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO audit_log (actor_id, via, action, target_kind, target_id, details)
		VALUES (NULLIF($1, '')::uuid, $2, $3, NULLIF($4, ''), NULLIF($5, '')::uuid, $6)`,
		e.ActorID, e.Via, e.Action, e.TargetKind, e.TargetID, details)
	return err
}
