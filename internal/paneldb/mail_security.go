package paneldb

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/mailcfg"
)

// MailSecuritySettings holds global mail security and default webmail settings.
type MailSecuritySettings struct {
	DefaultWebmailClient        string    `json:"default_webmail_client"`
	OutboundQuarantineScore     float64   `json:"outbound_quarantine_score"`
	OutboundRatelimitQuarantine bool      `json:"outbound_ratelimit_quarantine"`
	UpdatedAt                   time.Time `json:"updated_at"`
}

// MailQuarantineEntry describes a quarantined outbound sender or website relay.
type MailQuarantineEntry struct {
	ID            string     `json:"id"`
	AccountID     string     `json:"account_id,omitempty"`
	MailDomainID  string     `json:"mail_domain_id,omitempty"`
	Sender        string     `json:"sender"`
	Reason        string     `json:"reason"`
	Score         float64    `json:"score"`
	SampleSubject string     `json:"sample_subject"`
	HeldQueueIDs  []string   `json:"held_queue_ids"`
	Status        string     `json:"status"`
	QuarantinedAt time.Time  `json:"quarantined_at"`
	ReleasedAt    *time.Time `json:"released_at,omitempty"`
}

// MailSecuritySettings returns global defaults for webmail SSO and outbound quarantine thresholds.
func (db *DB) MailSecuritySettings(ctx context.Context) (MailSecuritySettings, error) {
	var s MailSecuritySettings
	err := db.Pool.QueryRow(ctx, `
		SELECT default_webmail_client, outbound_quarantine_score, outbound_ratelimit_quarantine, updated_at
		  FROM mail_security_settings WHERE id = 1`).Scan(
		&s.DefaultWebmailClient, &s.OutboundQuarantineScore, &s.OutboundRatelimitQuarantine, &s.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return MailSecuritySettings{
			DefaultWebmailClient:        mailcfg.WebmailRoundcube,
			OutboundQuarantineScore:     7.0,
			OutboundRatelimitQuarantine: true,
		}, nil
	}
	return s, err
}

// SetMailSecuritySettings updates the global webmail default and outbound quarantine policy.
func (db *DB) SetMailSecuritySettings(ctx context.Context, client string, quarantineScore float64, ratelimitQuarantine bool) error {
	c := mailcfg.NormalizeWebmailClient(client)
	if quarantineScore < 2.0 || quarantineScore > 50.0 {
		quarantineScore = 7.0
	}
	_, err := db.Pool.Exec(ctx, `
		INSERT INTO mail_security_settings (id, default_webmail_client, outbound_quarantine_score, outbound_ratelimit_quarantine, updated_at)
		VALUES (1, $1, $2, $3, now())
		ON CONFLICT (id) DO UPDATE
		   SET default_webmail_client = EXCLUDED.default_webmail_client,
		       outbound_quarantine_score = EXCLUDED.outbound_quarantine_score,
		       outbound_ratelimit_quarantine = EXCLUDED.outbound_ratelimit_quarantine,
		       updated_at = now()`,
		c, quarantineScore, ratelimitQuarantine)
	return err
}

// DomainWebmailClient returns the domain override ("" if unset) plus the global fallback.
func (db *DB) DomainWebmailClient(ctx context.Context, sc Scope, mailDomainID string) (override, effective, defaultClient string, err error) {
	cfg, err := db.MailSecuritySettings(ctx)
	if err != nil {
		return "", "", "", err
	}
	defaultClient = mailcfg.NormalizeWebmailClient(cfg.DefaultWebmailClient)
	if !reUUID.MatchString(mailDomainID) {
		return "", defaultClient, defaultClient, ErrNotFound
	}
	err = db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT m.webmail_client
			  FROM mail_domains m
			 WHERE m.id = $1 AND m.deleted_at IS NULL AND `+sc.where("m.account_id", 2),
			append([]any{mailDomainID}, sc.args()...)...).Scan(&override)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", defaultClient, defaultClient, ErrNotFound
	}
	if err != nil {
		return "", "", "", err
	}
	effective = override
	if effective == "" {
		effective = defaultClient
	}
	return override, effective, defaultClient, nil
}

// SetDomainWebmailClient sets a per-domain webmail client ("", "roundcube", or "snappymail").
func (db *DB) SetDomainWebmailClient(ctx context.Context, sc Scope, mailDomainID, client string) (domainName, chosen string, err error) {
	c := strings.ToLower(strings.TrimSpace(client))
	if c != "" && !mailcfg.ValidWebmailClient(c) {
		return "", "", mailcfg.Error("Choose Roundcube, SnappyMail, or Inherit server default.")
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		m, err := lockMailDomain(ctx, tx, sc, mailDomainID)
		if err != nil {
			return err
		}
		domainName = m.name
		chosen = c
		if _, err := tx.Exec(ctx, `UPDATE mail_domains SET webmail_client = $2 WHERE id = $1`, mailDomainID, c); err != nil {
			return err
		}
		chg, err := mailDomainChange(ctx, tx, mailDomainID)
		if err != nil {
			return err
		}
		_, err = Bump(ctx, tx, chg)
		return err
	})
	return domainName, chosen, err
}

// RecordMailQuarantine logs an outbound quarantine event and marks the mailbox or relay quarantined.
func (db *DB) RecordMailQuarantine(ctx context.Context, sc Scope, sender, reason string, score float64, sampleSubject string, heldQueueIDs []string) (string, error) {
	qid, _, err := db.RecordMailQuarantineStatus(ctx, sc, sender, reason, score, sampleSubject, heldQueueIDs)
	return qid, err
}

// RecordMailQuarantineStatus logs or updates an outbound quarantine event and reports whether a new row was created.
func (db *DB) RecordMailQuarantineStatus(ctx context.Context, sc Scope, sender, reason string, score float64, sampleSubject string, heldQueueIDs []string) (string, bool, error) {
	sender = strings.ToLower(strings.TrimSpace(sender))
	if sender == "" {
		return "", false, mailcfg.Error("Sender address required.")
	}
	var qid string
	var isNew bool
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var acctID, mdID *string
		var aID, mID string
		if strings.HasSuffix(sender, "@relay.invalid") {
			var foundAcct string
			if err := tx.QueryRow(ctx, `
				SELECT id::text FROM accounts
				 WHERE deleted_at IS NULL
				   AND (
				       ('t' || unix_uid::text || '@relay.invalid') = $1
				       OR EXISTS (
				           SELECT 1 FROM domains d
				            WHERE d.account_id = accounts.id
				              AND d.kind IN ('primary', 'addon')
				              AND d.deleted_at IS NULL
				              AND d.unix_uid IS NOT NULL
				              AND ('t' || d.unix_uid::text || '@relay.invalid') = $1
				       )
				   )
				   AND `+sc.where("id", 2)+`
				 FOR UPDATE`, append([]any{sender}, sc.args()...)...).Scan(&foundAcct); err == nil {
				acctID = &foundAcct
				_, _ = tx.Exec(ctx, `UPDATE accounts SET mail_relay_quarantined = true WHERE id = $1`, foundAcct)
			}
		} else if local, dom, ok := strings.Cut(sender, "@"); ok {
			var boxID string
			if err := tx.QueryRow(ctx, `
				SELECT b.id::text, m.account_id::text, m.id::text
				  FROM mailboxes b
				  JOIN mail_domains m ON m.id = b.mail_domain_id
				  JOIN domains d ON d.id = m.domain_id
				 WHERE lower(b.local_part) = $1 AND lower(d.name) = $2
				   AND b.deleted_at IS NULL AND m.deleted_at IS NULL
				   AND `+sc.where("m.account_id", 3)+`
				 FOR UPDATE OF b`, append([]any{local, dom}, sc.args()...)...).Scan(&boxID, &aID, &mID); err == nil {
				acctID = &aID
				mdID = &mID
				_, _ = tx.Exec(ctx, `UPDATE mailboxes SET quarantined = true WHERE id = $1`, boxID)
			}
		}

		// Avoid duplicate active quarantine rows for the same sender.
		err := tx.QueryRow(ctx, `
			SELECT id::text FROM mail_quarantines
			 WHERE lower(sender) = $1 AND status = 'quarantined'
			 ORDER BY quarantined_at DESC LIMIT 1`, sender).Scan(&qid)
		if err == nil && qid != "" {
			_, err = tx.Exec(ctx, `
				UPDATE mail_quarantines
				   SET reason = $2, score = GREATEST(score, $3), sample_subject = COALESCE(NULLIF($4, ''), sample_subject),
				       held_queue_ids = (SELECT ARRAY(SELECT DISTINCT unnest(held_queue_ids || $5::text[])))
				 WHERE id = $1`, qid, reason, score, sampleSubject, heldQueueIDs)
			return err
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		isNew = true
		return tx.QueryRow(ctx, `
			INSERT INTO mail_quarantines (account_id, mail_domain_id, sender, reason, score, sample_subject, held_queue_ids)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			RETURNING id::text`, acctID, mdID, sender, reason, score, sampleSubject, heldQueueIDs).Scan(&qid)
	})
	return qid, isNew, err
}

// ReleaseMailQuarantine marks a quarantine record released and restores mailbox/relay status.
func (db *DB) ReleaseMailQuarantine(ctx context.Context, sc Scope, id, releasedByPrincipalID string) (MailQuarantineEntry, string, error) {
	if !reUUID.MatchString(id) {
		return MailQuarantineEntry{}, "", ErrNotFound
	}
	var out MailQuarantineEntry
	var nodeID string
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var aID, mID *string
		err := tx.QueryRow(ctx, `
			SELECT q.id::text, q.account_id::text, q.mail_domain_id::text, q.sender, q.reason, q.score,
			       q.sample_subject, q.held_queue_ids, q.status, q.quarantined_at, q.released_at
			  FROM mail_quarantines q
			 WHERE q.id = $1 AND `+sc.where("q.account_id", 2)+`
			 FOR UPDATE`, append([]any{id}, sc.args()...)...).Scan(
			&out.ID, &aID, &mID, &out.Sender, &out.Reason, &out.Score,
			&out.SampleSubject, &out.HeldQueueIDs, &out.Status, &out.QuarantinedAt, &out.ReleasedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if aID != nil {
			out.AccountID = *aID
		}
		if mID != nil {
			out.MailDomainID = *mID
		}
		if out.AccountID != "" {
			_, _ = tx.Exec(ctx, `UPDATE accounts SET mail_relay_quarantined = false WHERE id = $1`, out.AccountID)
			_ = tx.QueryRow(ctx, `
				SELECT coalesce(m.mail_node_id::text, '') FROM mail_domains m
				 WHERE m.account_id = $1 AND m.deleted_at IS NULL LIMIT 1`, out.AccountID).Scan(&nodeID)
		}
		if local, dom, ok := strings.Cut(out.Sender, "@"); ok && !strings.HasSuffix(out.Sender, "@relay.invalid") {
			_, _ = tx.Exec(ctx, `
				UPDATE mailboxes b SET quarantined = false
				  FROM mail_domains m, domains d
				 WHERE b.mail_domain_id = m.id AND m.domain_id = d.id
				   AND lower(b.local_part) = $1 AND lower(d.name) = $2 AND b.deleted_at IS NULL`, local, dom)
		}
		var relBy *string
		if reUUID.MatchString(releasedByPrincipalID) {
			relBy = &releasedByPrincipalID
		}
		_, err = tx.Exec(ctx, `
			UPDATE mail_quarantines
			   SET status = 'released', released_at = now(), released_by = $2
			 WHERE id = $1`, id, relBy)
		return err
	})
	return out, nodeID, err
}

// ListMailQuarantines lists recent quarantine events visible to the given scope.
func (db *DB) ListMailQuarantines(ctx context.Context, sc Scope, mailDomainID string, limit int) ([]MailQuarantineEntry, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var out []MailQuarantineEntry
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT q.id::text, coalesce(q.account_id::text, ''), coalesce(q.mail_domain_id::text, ''),
			       q.sender, q.reason, q.score, q.sample_subject, q.held_queue_ids, q.status,
			       q.quarantined_at, q.released_at
			  FROM mail_quarantines q
			 WHERE `+sc.where("q.account_id", 1)+`
			 ORDER BY q.status ASC, q.quarantined_at DESC
			 LIMIT `+itoaLit(limit), sc.args()...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e MailQuarantineEntry
			if err := rows.Scan(&e.ID, &e.AccountID, &e.MailDomainID, &e.Sender, &e.Reason, &e.Score,
				&e.SampleSubject, &e.HeldQueueIDs, &e.Status, &e.QuarantinedAt, &e.ReleasedAt); err != nil {
				return err
			}
			if mailDomainID != "" && e.MailDomainID != "" && e.MailDomainID != mailDomainID {
				continue
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

func itoaLit(n int) string {
	const digits = "0123456789"
	if n <= 0 {
		return "50"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = digits[n%10]
		n /= 10
	}
	return string(b[i:])
}

// OutboundScanFinding records a single ClamAV or YARA detection linked to an outbound mail incident.
type OutboundScanFinding struct {
	ID              string     `json:"id"`
	AccountID       string     `json:"account_id"`
	IncidentID      string     `json:"incident_id"`
	RelPath         string     `json:"rel_path"`
	SHA256          string     `json:"sha256"`
	Engine          string     `json:"engine"`
	RuleName        string     `json:"rule_name"`
	FileMtime       *time.Time `json:"file_mtime,omitempty"`
	QuarantinedPath string     `json:"quarantined_path,omitempty"`
	QuarantinedAt   *time.Time `json:"quarantined_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

// OutboundMailIncident tracks a php_uid outbound mail abuse event and attached docroot malware scan.
type OutboundMailIncident struct {
	ID              string                `json:"id"`
	AccountID       string                `json:"account_id"`
	AccountUsername string                `json:"account_username"`
	UnixUID         int                   `json:"unix_uid"`
	NodeID          string                `json:"node_id,omitempty"`
	QuarantineID    string                `json:"quarantine_id,omitempty"`
	Sender          string                `json:"sender"`
	Reason          string                `json:"reason"`
	Score           float64               `json:"score"`
	SampleSubject   string                `json:"sample_subject"`
	ScanStatus      string                `json:"scan_status"`
	ScanSummary     string                `json:"scan_summary"`
	InfectedCount   int                   `json:"infected_count"`
	ScannedFiles    int64                 `json:"scanned_files"`
	ScanStartedAt   *time.Time            `json:"scan_started_at,omitempty"`
	ScanCompletedAt *time.Time            `json:"scan_completed_at,omitempty"`
	CreatedAt       time.Time             `json:"created_at"`
	UpdatedAt       time.Time             `json:"updated_at"`
	Findings        []OutboundScanFinding `json:"findings,omitempty"`
}

// MailSenderAccount identifies the tenant and web node owning an outbound sender address.
type MailSenderAccount struct {
	AccountID string
	Username  string
	UnixUID   int
	NodeID    string
	IsPHPUID  bool
}

func validIncidentScanStatus(s string) bool {
	switch s {
	case "pending", "running", "clean", "infected", "failed", "skipped":
		return true
	default:
		return false
	}
}

func nullableUUID(id string) *string {
	if reUUID.MatchString(id) {
		v := id
		return &v
	}
	return nil
}

// ResolveAccountByMailSender maps an outbound sender identity (e.g. t1001@relay.invalid) to its tenant account.
func (db *DB) ResolveAccountByMailSender(ctx context.Context, sc Scope, sender string) (MailSenderAccount, error) {
	sender = strings.ToLower(strings.TrimSpace(sender))
	if sender == "" {
		return MailSenderAccount{}, ErrNotFound
	}
	var out MailSenderAccount
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		if mailcfg.ValidRelayUser(sender) {
			rawUID := strings.TrimPrefix(strings.TrimSuffix(sender, "@relay.invalid"), "t")
			uid, perr := strconv.Atoi(rawUID)
			if perr != nil || uid <= 0 {
				return ErrNotFound
			}
			err := tx.QueryRow(ctx, `
				SELECT a.id::text, p.username,
				       coalesce((SELECT d.unix_uid FROM domains d
				                  WHERE d.account_id = a.id AND d.kind IN ('primary', 'addon')
				                    AND d.deleted_at IS NULL AND d.unix_uid = $1 LIMIT 1), a.unix_uid),
				       coalesce(a.node_id::text, '')
				  FROM accounts a
				  JOIN principals p ON p.id = a.principal_id
				 WHERE a.deleted_at IS NULL AND a.status <> 'terminating'
				   AND (
				       a.unix_uid = $1
				       OR EXISTS (
				           SELECT 1 FROM domains d
				            WHERE d.account_id = a.id AND d.kind IN ('primary', 'addon')
				              AND d.deleted_at IS NULL AND d.unix_uid = $1
				       )
				   )
				   AND `+sc.where("a.id", 2),
				append([]any{uid}, sc.args()...)...).Scan(&out.AccountID, &out.Username, &out.UnixUID, &out.NodeID)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			out.IsPHPUID = true
			return nil
		}
		local, dom, ok := strings.Cut(sender, "@")
		if !ok || local == "" || dom == "" {
			return ErrNotFound
		}
		err := tx.QueryRow(ctx, `
			SELECT a.id::text, p.username,
			       coalesce(d.unix_uid, (SELECT d2.unix_uid FROM domains d2
			                              WHERE d2.account_id = a.id AND d2.kind = 'primary'
			                                AND d2.deleted_at IS NULL LIMIT 1), a.unix_uid),
			       coalesce(a.node_id::text, '')
			  FROM mailboxes b
			  JOIN mail_domains m ON m.id = b.mail_domain_id
			  JOIN domains d ON d.id = m.domain_id
			  JOIN accounts a ON a.id = m.account_id
			  JOIN principals p ON p.id = a.principal_id
			 WHERE lower(b.local_part) = $1 AND lower(d.name) = $2
			   AND b.deleted_at IS NULL AND m.deleted_at IS NULL
			   AND a.deleted_at IS NULL AND a.status <> 'terminating'
			   AND `+sc.where("a.id", 3)+`
			 LIMIT 1`,
			append([]any{local, dom}, sc.args()...)...).Scan(&out.AccountID, &out.Username, &out.UnixUID, &out.NodeID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return out, err
}

// CreateOutboundIncident records or reuses a tenant-scoped incident attached to a quarantine spike.
func (db *DB) CreateOutboundIncident(ctx context.Context, sc Scope, in OutboundMailIncident) (OutboundMailIncident, bool, error) {
	if !reUUID.MatchString(in.AccountID) {
		return OutboundMailIncident{}, false, ErrNotFound
	}
	in.Sender = strings.ToLower(strings.TrimSpace(in.Sender))
	if in.Sender == "" {
		return OutboundMailIncident{}, false, mailcfg.Error("Sender address required.")
	}
	if !validIncidentScanStatus(in.ScanStatus) {
		in.ScanStatus = "pending"
	}
	var out OutboundMailIncident
	var created bool
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var exists int
		if err := tx.QueryRow(ctx, `
			SELECT 1 FROM accounts
			 WHERE id = $1 AND deleted_at IS NULL AND status <> 'terminating'
			   AND `+sc.where("id", 2),
			append([]any{in.AccountID}, sc.args()...)...).Scan(&exists); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		qPtr := nullableUUID(in.QuarantineID)
		if qPtr != nil {
			var existingID string
			err := tx.QueryRow(ctx, `
				SELECT id::text FROM mail_outbound_incidents
				 WHERE quarantine_id = $1 AND `+sc.where("account_id", 2)+`
				 ORDER BY created_at DESC LIMIT 1`,
				append([]any{*qPtr}, sc.args()...)...).Scan(&existingID)
			if err == nil && existingID != "" {
				_, uerr := tx.Exec(ctx, `
					UPDATE mail_outbound_incidents
					   SET reason = COALESCE(NULLIF($2, ''), reason),
					       score = GREATEST(score, $3),
					       sample_subject = COALESCE(NULLIF($4, ''), sample_subject),
					       updated_at = now()
					 WHERE id = $1`, existingID, in.Reason, in.Score, in.SampleSubject)
				if uerr != nil {
					return uerr
				}
				loaded, lerr := getOutboundIncidentTx(ctx, tx, sc, existingID)
				if lerr != nil {
					return lerr
				}
				out = loaded
				created = false
				return nil
			}
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}

		nPtr := nullableUUID(in.NodeID)
		var newID string
		err := tx.QueryRow(ctx, `
			INSERT INTO mail_outbound_incidents (
				account_id, quarantine_id, sender, unix_uid, node_id, reason, score, sample_subject, scan_status, scan_summary
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			RETURNING id::text`,
			in.AccountID, qPtr, in.Sender, in.UnixUID, nPtr, in.Reason, in.Score, in.SampleSubject, in.ScanStatus, in.ScanSummary,
		).Scan(&newID)
		if err != nil {
			return err
		}
		loaded, lerr := getOutboundIncidentTx(ctx, tx, sc, newID)
		if lerr != nil {
			return lerr
		}
		out = loaded
		created = true
		return nil
	})
	return out, created, err
}

// MarkOutboundIncidentRunning transitions an outbound incident into the running scan state.
func (db *DB) MarkOutboundIncidentRunning(ctx context.Context, sc Scope, incidentID string) (OutboundMailIncident, error) {
	if !reUUID.MatchString(incidentID) {
		return OutboundMailIncident{}, ErrNotFound
	}
	var out OutboundMailIncident
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE mail_outbound_incidents
			   SET scan_status = 'running', scan_started_at = now(), updated_at = now()
			 WHERE id = $1 AND `+sc.where("account_id", 2),
			append([]any{incidentID}, sc.args()...)...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		out, err = getOutboundIncidentTx(ctx, tx, sc, incidentID)
		return err
	})
	return out, err
}

// UpdateOutboundIncidentScan stores scan completion state, summary, and findings for an incident.
func (db *DB) UpdateOutboundIncidentScan(ctx context.Context, sc Scope, incidentID, scanStatus, summary string, scannedFiles int64, findings []OutboundScanFinding) error {
	if !reUUID.MatchString(incidentID) {
		return ErrNotFound
	}
	if !validIncidentScanStatus(scanStatus) {
		scanStatus = "failed"
	}
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var acctID string
		err := tx.QueryRow(ctx, `
			SELECT account_id::text FROM mail_outbound_incidents
			 WHERE id = $1 AND `+sc.where("account_id", 2)+`
			 FOR UPDATE`,
			append([]any{incidentID}, sc.args()...)...).Scan(&acctID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}

		// Preserve already quarantined findings during re-scans while refreshing active detections.
		if _, err := tx.Exec(ctx, `
			DELETE FROM mail_outbound_scan_findings
			 WHERE incident_id = $1 AND quarantined_path = ''`, incidentID); err != nil {
			return err
		}
		for _, f := range findings {
			eng := strings.ToLower(strings.TrimSpace(f.Engine))
			if eng != "clamav" && eng != "yara" {
				eng = "yara"
			}
			rel := strings.TrimSpace(f.RelPath)
			rule := strings.TrimSpace(f.RuleName)
			if rel == "" || rule == "" {
				continue
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO mail_outbound_scan_findings (
					account_id, incident_id, rel_path, sha256, engine, rule_name, file_mtime
				)
				VALUES ($1, $2, $3, $4, $5, $6, $7)
				ON CONFLICT (incident_id, rel_path, engine, rule_name) DO UPDATE
				   SET sha256 = EXCLUDED.sha256,
				       file_mtime = COALESCE(EXCLUDED.file_mtime, mail_outbound_scan_findings.file_mtime)`,
				acctID, incidentID, rel, strings.TrimSpace(f.SHA256), eng, rule, f.FileMtime); err != nil {
				return err
			}
		}

		var totalFindings int
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FROM mail_outbound_scan_findings WHERE incident_id = $1`, incidentID).Scan(&totalFindings); err != nil {
			return err
		}
		finalStatus := scanStatus
		if totalFindings > 0 && (finalStatus == "clean" || finalStatus == "pending" || finalStatus == "running") {
			finalStatus = "infected"
		}
		_, err = tx.Exec(ctx, `
			UPDATE mail_outbound_incidents
			   SET scan_status = $2,
			       scan_summary = $3,
			       infected_count = $4,
			       scanned_files = $5,
			       scan_completed_at = now(),
			       updated_at = now()
			 WHERE id = $1`, incidentID, finalStatus, summary, totalFindings, scannedFiles)
		return err
	})
}

func scanOutboundIncidentRow(rows pgx.Row) (OutboundMailIncident, error) {
	var inc OutboundMailIncident
	err := rows.Scan(
		&inc.ID, &inc.AccountID, &inc.AccountUsername, &inc.UnixUID, &inc.NodeID, &inc.QuarantineID,
		&inc.Sender, &inc.Reason, &inc.Score, &inc.SampleSubject, &inc.ScanStatus, &inc.ScanSummary,
		&inc.InfectedCount, &inc.ScannedFiles, &inc.ScanStartedAt, &inc.ScanCompletedAt,
		&inc.CreatedAt, &inc.UpdatedAt,
	)
	return inc, err
}

func getOutboundIncidentTx(ctx context.Context, tx pgx.Tx, sc Scope, incidentID string) (OutboundMailIncident, error) {
	inc, err := scanOutboundIncidentRow(tx.QueryRow(ctx, `
		SELECT i.id::text, i.account_id::text, p.username, i.unix_uid, coalesce(i.node_id::text, ''),
		       coalesce(i.quarantine_id::text, ''), i.sender, i.reason, i.score, i.sample_subject,
		       i.scan_status, i.scan_summary, i.infected_count, i.scanned_files,
		       i.scan_started_at, i.scan_completed_at, i.created_at, i.updated_at
		  FROM mail_outbound_incidents i
		  JOIN accounts a ON a.id = i.account_id
		  JOIN principals p ON p.id = a.principal_id
		 WHERE i.id = $1 AND `+sc.where("i.account_id", 2),
		append([]any{incidentID}, sc.args()...)...))
	if errors.Is(err, pgx.ErrNoRows) {
		return OutboundMailIncident{}, ErrNotFound
	}
	if err != nil {
		return OutboundMailIncident{}, err
	}
	fMap, err := loadFindingsByIncidentsTx(ctx, tx, sc, []string{inc.ID})
	if err != nil {
		return OutboundMailIncident{}, err
	}
	inc.Findings = fMap[inc.ID]
	return inc, nil
}

func loadFindingsByIncidentsTx(ctx context.Context, tx pgx.Tx, sc Scope, incidentIDs []string) (map[string][]OutboundScanFinding, error) {
	out := make(map[string][]OutboundScanFinding, len(incidentIDs))
	if len(incidentIDs) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `
		SELECT f.id::text, f.account_id::text, f.incident_id::text, f.rel_path, f.sha256, f.engine,
		       f.rule_name, f.file_mtime, f.quarantined_path, f.quarantined_at, f.created_at
		  FROM mail_outbound_scan_findings f
		 WHERE f.incident_id = ANY($1::uuid[]) AND `+sc.where("f.account_id", 2)+`
		 ORDER BY f.quarantined_path ASC, f.file_mtime DESC NULLS LAST, f.rel_path ASC`,
		append([]any{incidentIDs}, sc.args()...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var f OutboundScanFinding
		if err := rows.Scan(
			&f.ID, &f.AccountID, &f.IncidentID, &f.RelPath, &f.SHA256, &f.Engine,
			&f.RuleName, &f.FileMtime, &f.QuarantinedPath, &f.QuarantinedAt, &f.CreatedAt,
		); err != nil {
			return nil, err
		}
		out[f.IncidentID] = append(out[f.IncidentID], f)
	}
	return out, rows.Err()
}

// GetOutboundIncident returns one scoped outbound abuse incident with all attached scan findings.
func (db *DB) GetOutboundIncident(ctx context.Context, sc Scope, incidentID string) (OutboundMailIncident, error) {
	if !reUUID.MatchString(incidentID) {
		return OutboundMailIncident{}, ErrNotFound
	}
	var out OutboundMailIncident
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		var err error
		out, err = getOutboundIncidentTx(ctx, tx, sc, incidentID)
		return err
	})
	return out, err
}

// ListOutboundIncidents returns recent scoped outbound abuse incidents with attached ClamAV/YARA findings.
func (db *DB) ListOutboundIncidents(ctx context.Context, sc Scope, limit int) ([]OutboundMailIncident, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	var out []OutboundMailIncident
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT i.id::text, i.account_id::text, p.username, i.unix_uid, coalesce(i.node_id::text, ''),
			       coalesce(i.quarantine_id::text, ''), i.sender, i.reason, i.score, i.sample_subject,
			       i.scan_status, i.scan_summary, i.infected_count, i.scanned_files,
			       i.scan_started_at, i.scan_completed_at, i.created_at, i.updated_at
			  FROM mail_outbound_incidents i
			  JOIN accounts a ON a.id = i.account_id
			  JOIN principals p ON p.id = a.principal_id
			 WHERE `+sc.where("i.account_id", 1)+`
			 ORDER BY i.created_at DESC
			 LIMIT `+itoaLit(limit), sc.args()...)
		if err != nil {
			return err
		}
		defer rows.Close()
		ids := make([]string, 0, limit)
		for rows.Next() {
			inc, err := scanOutboundIncidentRow(rows)
			if err != nil {
				return err
			}
			ids = append(ids, inc.ID)
			out = append(out, inc)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		fMap, err := loadFindingsByIncidentsTx(ctx, tx, sc, ids)
		if err != nil {
			return err
		}
		for i := range out {
			out[i].Findings = fMap[out[i].ID]
		}
		return nil
	})
	return out, err
}

// GetOutboundFinding retrieves a scoped outbound incident and one of its findings.
func (db *DB) GetOutboundFinding(ctx context.Context, sc Scope, incidentID, findingID string) (OutboundMailIncident, OutboundScanFinding, error) {
	if !reUUID.MatchString(incidentID) || !reUUID.MatchString(findingID) {
		return OutboundMailIncident{}, OutboundScanFinding{}, ErrNotFound
	}
	var inc OutboundMailIncident
	var finding OutboundScanFinding
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		var err error
		inc, err = getOutboundIncidentTx(ctx, tx, sc, incidentID)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `
			SELECT id::text, account_id::text, incident_id::text, rel_path, sha256, engine,
			       rule_name, file_mtime, quarantined_path, quarantined_at, created_at
			  FROM mail_outbound_scan_findings
			 WHERE id = $1 AND incident_id = $2 AND `+sc.where("account_id", 3),
			append([]any{findingID, incidentID}, sc.args()...)...).Scan(
			&finding.ID, &finding.AccountID, &finding.IncidentID, &finding.RelPath, &finding.SHA256,
			&finding.Engine, &finding.RuleName, &finding.FileMtime, &finding.QuarantinedPath,
			&finding.QuarantinedAt, &finding.CreatedAt,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return inc, finding, err
}

// MarkOutboundFindingQuarantined records the quarantined vault path for an incident finding.
func (db *DB) MarkOutboundFindingQuarantined(ctx context.Context, sc Scope, incidentID, findingID, quarantinedPath string) (OutboundScanFinding, error) {
	if !reUUID.MatchString(incidentID) || !reUUID.MatchString(findingID) || strings.TrimSpace(quarantinedPath) == "" {
		return OutboundScanFinding{}, ErrNotFound
	}
	var out OutboundScanFinding
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE mail_outbound_scan_findings
			   SET quarantined_path = $3, quarantined_at = now()
			 WHERE id = $1 AND incident_id = $2 AND `+sc.where("account_id", 4)+`
			 RETURNING id::text, account_id::text, incident_id::text, rel_path, sha256, engine,
			           rule_name, file_mtime, quarantined_path, quarantined_at, created_at`,
			append([]any{findingID, incidentID, strings.TrimSpace(quarantinedPath)}, sc.args()...)...).Scan(
			&out.ID, &out.AccountID, &out.IncidentID, &out.RelPath, &out.SHA256,
			&out.Engine, &out.RuleName, &out.FileMtime, &out.QuarantinedPath,
			&out.QuarantinedAt, &out.CreatedAt,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return out, err
}
