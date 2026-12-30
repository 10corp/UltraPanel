package paneldb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/wp"
)

// WPVulnSyncState summarizes the global cached WordPress vulnerability intelligence feed.
type WPVulnSyncState struct {
	LastSyncedAt  *time.Time `json:"last_synced_at,omitempty"`
	Status        string     `json:"status"` // never | ok | failed
	LastError     string     `json:"last_error,omitempty"`
	AdvisoryCount int        `json:"advisory_count"`
	Source        string     `json:"source"`
}

// WPVulnScanRecord records a single WordPress CVE scan run for an account.
type WPVulnScanRecord struct {
	ID              string    `json:"id"`
	AccountID       string    `json:"account_id"`
	DomainID        string    `json:"domain_id,omitempty"`
	Status          string    `json:"status"`
	InstallsCount   int       `json:"installs_count"`
	VulnerableCount int       `json:"vulnerable_count"`
	Summary         string    `json:"summary"`
	StartedAt       time.Time `json:"started_at"`
	FinishedAt      time.Time `json:"finished_at"`
}

// WPVulnFinding represents one matched vulnerable WordPress core/plugin/theme entry.
type WPVulnFinding struct {
	ID               string    `json:"id"`
	ScanID           string    `json:"scan_id"`
	AccountID        string    `json:"account_id"`
	DomainID         string    `json:"domain_id,omitempty"`
	DomainName       string    `json:"domain_name,omitempty"`
	Docroot          string    `json:"docroot"`
	SoftwareKind     string    `json:"software_kind"` // core | plugin | theme
	Slug             string    `json:"slug"`
	SoftwareName     string    `json:"software_name"`
	InstalledVersion string    `json:"installed_version"`
	FixedIn          string    `json:"fixed_in,omitempty"`
	CVEID            string    `json:"cve_id,omitempty"`
	Severity         string    `json:"severity"`
	CVSSScore        float64   `json:"cvss_score"`
	Title            string    `json:"title"`
	ReferenceURL     string    `json:"reference_url,omitempty"`
	Status           string    `json:"status"` // open | fixed | ignored
	DetectedAt       time.Time `json:"detected_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// WPVulnSiteTarget holds the node and UID details needed to inventory WordPress sites cleanly.
type WPVulnSiteTarget struct {
	SiteID     string
	Domain     string
	Docroot    string
	PHPVersion string
	UID        int
}

// WPVulnAccountTarget describes one account eligible for on-demand or scheduled WP CVE scanning.
type WPVulnAccountTarget struct {
	ID       string
	Username string
	NodeID   string
	Schedule string
	UID      int
	Sites    []WPVulnSiteTarget
}

// WPVulnDashboardData backs both customer and admin per-account WordPress CVE views.
type WPVulnDashboardData struct {
	AccountID string
	Username  string
	NodeID    string
	Schedule  string
	Sync      WPVulnSyncState
	Scans     []WPVulnScanRecord
	Findings  []WPVulnFinding
}

// SyncWPVulnAdvisories replaces/updates Class 5 global CVE advisories and updates feed sync telemetry.
func (db *DB) SyncWPVulnAdvisories(ctx context.Context, source string, advisories []wp.Advisory, syncErr error) error {
	if source == "" {
		source = "wordfence"
	}
	return db.InTx(ctx, func(tx pgx.Tx) error {
		if syncErr != nil {
			_, err := tx.Exec(ctx, `
				INSERT INTO wp_vuln_sync_state (id, status, last_error, source)
				VALUES (1, 'failed', $1, $2)
				ON CONFLICT (id) DO UPDATE
				SET status = 'failed', last_error = $1, source = $2`,
				truncateForDB(syncErr.Error(), 500), source)
			return err
		}
		if len(advisories) > 0 {
			batch := &pgx.Batch{}
			for _, a := range advisories {
				rangesRaw, _ := json.Marshal(a.Ranges)
				batch.Queue(`
					INSERT INTO wp_vuln_advisories
						(id, software_kind, slug, title, cve_id, severity, cvss_score, affected_ranges, fixed_in, reference_url, source, updated_at)
					VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now())
					ON CONFLICT (id) DO UPDATE SET
						software_kind = EXCLUDED.software_kind,
						slug = EXCLUDED.slug,
						title = EXCLUDED.title,
						cve_id = EXCLUDED.cve_id,
						severity = EXCLUDED.severity,
						cvss_score = EXCLUDED.cvss_score,
						affected_ranges = EXCLUDED.affected_ranges,
						fixed_in = EXCLUDED.fixed_in,
						reference_url = EXCLUDED.reference_url,
						source = EXCLUDED.source,
						updated_at = now()`,
					a.ID, a.SoftwareKind, a.Slug, a.Title, a.CVEID, a.Severity, a.CVSSScore, rangesRaw, a.FixedIn, a.ReferenceURL, a.Source)
			}
			br := tx.SendBatch(ctx, batch)
			for range advisories {
				if _, err := br.Exec(); err != nil {
					_ = br.Close()
					return err
				}
			}
			if err := br.Close(); err != nil {
				return err
			}
		}
		var total int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM wp_vuln_advisories`).Scan(&total)
		_, err := tx.Exec(ctx, `
			INSERT INTO wp_vuln_sync_state (id, last_synced_at, status, last_error, advisory_count, source)
			VALUES (1, now(), 'ok', '', $1, $2)
			ON CONFLICT (id) DO UPDATE
			SET last_synced_at = now(), status = 'ok', last_error = '', advisory_count = $1, source = $2`,
			total, source)
		return err
	})
}

func truncateForDB(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// WPVulnSyncStatus returns global feed sync status (Class 5).
func (db *DB) WPVulnSyncStatus(ctx context.Context) (WPVulnSyncState, error) {
	var st WPVulnSyncState
	err := db.Pool.QueryRow(ctx, `
		SELECT last_synced_at, status, last_error, advisory_count, source
		  FROM wp_vuln_sync_state WHERE id = 1`).
		Scan(&st.LastSyncedAt, &st.Status, &st.LastError, &st.AdvisoryCount, &st.Source)
	if errors.Is(err, pgx.ErrNoRows) {
		return WPVulnSyncState{Status: "never", Source: "wordfence"}, nil
	}
	return st, err
}

// ListWPVulnAdvisories loads indexed advisories matching the supplied "kind:slug" keys from PostgreSQL.
func (db *DB) ListWPVulnAdvisories(ctx context.Context, keys []string) ([]wp.Advisory, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT id, software_kind, slug, title, cve_id, severity, cvss_score, affected_ranges, fixed_in, reference_url, source
		  FROM wp_vuln_advisories
		 WHERE (software_kind || ':' || slug) = ANY($1)`, keys)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (wp.Advisory, error) {
		var a wp.Advisory
		var rangesRaw []byte
		if err := r.Scan(&a.ID, &a.SoftwareKind, &a.Slug, &a.Title, &a.CVEID, &a.Severity, &a.CVSSScore, &rangesRaw, &a.FixedIn, &a.ReferenceURL, &a.Source); err != nil {
			return a, err
		}
		if len(rangesRaw) > 0 {
			_ = json.Unmarshal(rangesRaw, &a.Ranges)
		}
		return a, nil
	})
}

func wpVulnSitesTx(ctx context.Context, tx pgx.Tx, sc Scope, accountID string) ([]WPVulnSiteTarget, error) {
	rows, err := tx.Query(ctx, `
		SELECT d.id::text, d.name, d.docroot, coalesce(d.php_version, ''), coalesce(d.unix_uid, a.unix_uid)
		  FROM domains d JOIN accounts a ON a.id = d.account_id
		 WHERE d.account_id = $1 AND d.kind IN ('primary','addon','subdomain') AND d.deleted_at IS NULL
		   AND coalesce(d.php_version, '') <> ''
		   AND `+sc.where("d.account_id", 2)+`
		 ORDER BY d.created_at, d.name`, append([]any{accountID}, sc.args()...)...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (WPVulnSiteTarget, error) {
		var st WPVulnSiteTarget
		return st, r.Scan(&st.SiteID, &st.Domain, &st.Docroot, &st.PHPVersion, &st.UID)
	})
}

// WPVulnAccount resolves an account and its active PHP sites for WordPress CVE scanning.
func (db *DB) WPVulnAccount(ctx context.Context, sc Scope, accountID string) (WPVulnAccountTarget, error) {
	var tgt WPVulnAccountTarget
	if !reUUID.MatchString(accountID) {
		return tgt, ErrNotFound
	}
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			SELECT a.id::text, p.username, a.node_id::text, a.wp_cve_scan_schedule, a.unix_uid
			  FROM accounts a JOIN principals p ON p.id = a.principal_id
			 WHERE a.id = $1 AND a.deleted_at IS NULL AND `+sc.where("a.id", 2),
			append([]any{accountID}, sc.args()...)...).
			Scan(&tgt.ID, &tgt.Username, &tgt.NodeID, &tgt.Schedule, &tgt.UID); err != nil {
			return err
		}
		var err error
		tgt.Sites, err = wpVulnSitesTx(ctx, tx, sc, tgt.ID)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return tgt, ErrNotFound
	}
	return tgt, err
}

// ListDueWPVulnAccounts returns active accounts due for scheduled daily/weekly WordPress CVE scanning.
func (db *DB) ListDueWPVulnAccounts(ctx context.Context, limit int) ([]WPVulnAccountTarget, error) {
	if limit <= 0 || limit > 100 {
		limit = 10
	}
	var out []WPVulnAccountTarget
	err := db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT a.id::text, p.username, a.node_id::text, a.wp_cve_scan_schedule, a.unix_uid
			  FROM accounts a
			  JOIN principals p ON p.id = a.principal_id
			  JOIN nodes n ON n.id = a.node_id
			 WHERE a.deleted_at IS NULL AND a.status = 'active' AND 'web' = ANY(n.roles)
			   AND a.wp_cve_scan_schedule IN ('daily', 'weekly')
			   AND EXISTS (
			       SELECT 1 FROM domains d
			        WHERE d.account_id = a.id AND d.kind IN ('primary','addon','subdomain')
			          AND d.deleted_at IS NULL AND coalesce(d.php_version, '') <> ''
			   )
			   AND NOT EXISTS (
			       SELECT 1 FROM wp_vuln_scans s
			        WHERE s.account_id = a.id
			          AND s.started_at > now() - CASE WHEN a.wp_cve_scan_schedule = 'daily' THEN interval '23 hours' ELSE interval '6 days 23 hours' END
			   )
			 ORDER BY a.created_at
			 LIMIT $1`, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (WPVulnAccountTarget, error) {
			var t WPVulnAccountTarget
			return t, r.Scan(&t.ID, &t.Username, &t.NodeID, &t.Schedule, &t.UID)
		})
		if err != nil {
			return err
		}
		for i := range out {
			out[i].Sites, err = wpVulnSitesTx(ctx, tx, AllAccounts, out[i].ID)
			if err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// SetWPVulnSchedule configures an account's scheduled WP CVE scan frequency ("off", "daily", "weekly").
func (db *DB) SetWPVulnSchedule(ctx context.Context, sc Scope, accountID, schedule string) error {
	if !reUUID.MatchString(accountID) {
		return ErrNotFound
	}
	schedule = strings.ToLower(strings.TrimSpace(schedule))
	if schedule != "off" && schedule != "daily" && schedule != "weekly" {
		return errors.New("schedule must be off, daily, or weekly")
	}
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if _, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE accounts SET wp_cve_scan_schedule = $2 WHERE id = $1`, accountID, schedule)
		return err
	})
}

// WPVulnSiteMatch pairs a domain ID with matched vulnerabilities inside that site.
type WPVulnSiteMatch struct {
	DomainID string
	Matches  []wp.VulnMatch
}

// RecordWPVulnScan stores a scan run, reconciles previously open findings (marking patched ones 'fixed'),
// preserves 'ignored' findings, and returns (scanID, newFindingsCount, err).
func (db *DB) RecordWPVulnScan(ctx context.Context, sc Scope, accountID, status, summary string, installsCount int, siteMatches []WPVulnSiteMatch) (string, int, error) {
	if status != "succeeded" && status != "failed" {
		return "", 0, fmt.Errorf("invalid wp scan status %q", status)
	}
	var scanID string
	var newOpen int
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		totalVuln := 0
		for _, sm := range siteMatches {
			totalVuln += len(sm.Matches)
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO wp_vuln_scans (account_id, status, installs_count, vulnerable_count, summary, finished_at)
			VALUES ($1, $2, $3, $4, $5, now()) RETURNING id::text`,
			accountID, status, installsCount, totalVuln, truncateForDB(summary, 500)).Scan(&scanID); err != nil {
			return err
		}
		if status != "succeeded" {
			return nil
		}

		type sigKey struct{ domID, docroot, kind, slug, title string }
		existingRows, err := tx.Query(ctx, `
			SELECT id::text, coalesce(domain_id::text, ''), docroot, software_kind, slug, title, status
			  FROM wp_vuln_findings
			 WHERE account_id = $1 AND `+sc.where("account_id", 2), append([]any{accountID}, sc.args()...)...)
		if err != nil {
			return err
		}
		type existingItem struct {
			id, status string
		}
		existing := map[sigKey]existingItem{}
		for existingRows.Next() {
			var id, domID, docroot, kind, slug, title, st string
			if err := existingRows.Scan(&id, &domID, &docroot, &kind, &slug, &title, &st); err != nil {
				existingRows.Close()
				return err
			}
			existing[sigKey{domID, docroot, kind, slug, title}] = existingItem{id: id, status: st}
		}
		existingRows.Close()

		stillActive := map[sigKey]bool{}
		for _, sm := range siteMatches {
			var domPtr *string
			if sm.DomainID != "" {
				d := sm.DomainID
				domPtr = &d
			}
			for _, m := range sm.Matches {
				k := sigKey{sm.DomainID, m.Docroot, m.SoftwareKind, m.Slug, m.Title}
				stillActive[k] = true
				if prev, ok := existing[k]; ok {
					nextStatus := prev.status
					if nextStatus == "fixed" {
						nextStatus = "open"
						newOpen++
					}
					if _, err := tx.Exec(ctx, `
						UPDATE wp_vuln_findings
						   SET scan_id = $2, installed_version = $3, fixed_in = $4, cve_id = $5,
						       severity = $6, cvss_score = $7, reference_url = $8, status = $9, updated_at = now()
						 WHERE id = $1`,
						prev.id, scanID, m.InstalledVersion, m.FixedIn, m.CVEID, m.Severity, m.CVSSScore, m.ReferenceURL, nextStatus); err != nil {
						return err
					}
					continue
				}
				newOpen++
				if _, err := tx.Exec(ctx, `
					INSERT INTO wp_vuln_findings
						(scan_id, account_id, domain_id, docroot, software_kind, slug, software_name, installed_version, fixed_in, cve_id, severity, cvss_score, title, reference_url, status)
					VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 'open')`,
					scanID, accountID, domPtr, m.Docroot, m.SoftwareKind, m.Slug, m.SoftwareName,
					m.InstalledVersion, m.FixedIn, m.CVEID, m.Severity, m.CVSSScore, m.Title, m.ReferenceURL); err != nil {
					return err
				}
			}
		}

		// Mark previously open items fixed if they disappeared on a clean scan.
		for k, prev := range existing {
			if prev.status == "open" && !stillActive[k] {
				if _, err := tx.Exec(ctx, `UPDATE wp_vuln_findings SET status = 'fixed', updated_at = now() WHERE id = $1`, prev.id); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return scanID, newOpen, err
}

// WPVulnOverview returns an account's WordPress CVE scan history, open/fixed findings, and feed status.
func (db *DB) WPVulnOverview(ctx context.Context, sc Scope, accountID string) (WPVulnDashboardData, error) {
	var d WPVulnDashboardData
	if !reUUID.MatchString(accountID) {
		return d, ErrNotFound
	}
	st, err := db.WPVulnSyncStatus(ctx)
	if err != nil {
		return d, err
	}
	d.Sync = st
	err = db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			SELECT a.id::text, p.username, a.node_id::text, a.wp_cve_scan_schedule
			  FROM accounts a JOIN principals p ON p.id = a.principal_id
			 WHERE a.id = $1 AND a.deleted_at IS NULL AND `+sc.where("a.id", 2),
			append([]any{accountID}, sc.args()...)...).
			Scan(&d.AccountID, &d.Username, &d.NodeID, &d.Schedule); err != nil {
			return err
		}
		sRows, err := tx.Query(ctx, `
			SELECT id::text, account_id::text, coalesce(domain_id::text, ''), status, installs_count, vulnerable_count, summary, started_at, finished_at
			  FROM wp_vuln_scans
			 WHERE account_id = $1 AND `+sc.where("account_id", 2)+`
			 ORDER BY started_at DESC LIMIT 10`, append([]any{accountID}, sc.args()...)...)
		if err != nil {
			return err
		}
		d.Scans, err = pgx.CollectRows(sRows, func(r pgx.CollectableRow) (WPVulnScanRecord, error) {
			var s WPVulnScanRecord
			return s, r.Scan(&s.ID, &s.AccountID, &s.DomainID, &s.Status, &s.InstallsCount, &s.VulnerableCount, &s.Summary, &s.StartedAt, &s.FinishedAt)
		})
		if err != nil {
			return err
		}
		fRows, err := tx.Query(ctx, `
			SELECT f.id::text, f.scan_id::text, f.account_id::text, coalesce(f.domain_id::text, ''), coalesce(dom.name, ''),
			       f.docroot, f.software_kind, f.slug, f.software_name, f.installed_version, f.fixed_in,
			       f.cve_id, f.severity, f.cvss_score, f.title, f.reference_url, f.status, f.detected_at, f.updated_at
			  FROM wp_vuln_findings f
			  LEFT JOIN domains dom ON dom.id = f.domain_id
			 WHERE f.account_id = $1 AND `+sc.where("f.account_id", 2)+`
			 ORDER BY (f.status = 'open') DESC, f.cvss_score DESC, f.updated_at DESC
			 LIMIT 200`, append([]any{accountID}, sc.args()...)...)
		if err != nil {
			return err
		}
		d.Findings, err = pgx.CollectRows(fRows, func(r pgx.CollectableRow) (WPVulnFinding, error) {
			var f WPVulnFinding
			return f, r.Scan(&f.ID, &f.ScanID, &f.AccountID, &f.DomainID, &f.DomainName,
				&f.Docroot, &f.SoftwareKind, &f.Slug, &f.SoftwareName, &f.InstalledVersion, &f.FixedIn,
				&f.CVEID, &f.Severity, &f.CVSSScore, &f.Title, &f.ReferenceURL, &f.Status, &f.DetectedAt, &f.UpdatedAt)
		})
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// SetWPVulnFindingStatus updates a finding status ("open" or "ignored") within scope.
func (db *DB) SetWPVulnFindingStatus(ctx context.Context, sc Scope, accountID, findingID, status string) error {
	if !reUUID.MatchString(accountID) || !reUUID.MatchString(findingID) {
		return ErrNotFound
	}
	if status != "open" && status != "ignored" {
		return errors.New("finding status must be open or ignored")
	}
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if _, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			UPDATE wp_vuln_findings
			   SET status = $3, updated_at = now()
			 WHERE id = $1 AND account_id = $2 AND `+sc.where("account_id", 4),
			append([]any{findingID, accountID, status}, sc.args()...)...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}
