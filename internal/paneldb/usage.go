package paneldb

import (
	"context"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

// UsageKeep is how long samples are kept.
const UsageKeep = 8 * 24 * time.Hour

// UsageReport is what a node measured for one tenant (agent UsageSample).
type UsageReport struct {
	UID                                                             uint32
	Disk, Inodes, DB, Memory, CPUUsecTotal                          uint64
	NetRxBytes, NetTxBytes                                          uint64
	IOReadBytes, IOWriteBytes, IOReadIOPS, IOWriteIOPS, PidsCurrent uint64
}

// RecordUsage stores the reports of a node taken at at: one sample per account the node
// hosts (an account that moved away isn't recorded from its old node), rolls positive
// network byte deltas into the current UTC month's account_bandwidth_monthly rollup, and
// prunes samples older than UsageKeep. It returns how many usage_samples were stored.
func (db *DB) RecordUsage(ctx context.Context, nodeID string, at time.Time, reports []UsageReport) (int, error) {
	n := len(reports)
	uids, disk, inodes, dbs, mem, cpu := make([]int64, n), make([]int64, n), make([]int64, n), make([]int64, n), make([]int64, n), make([]int64, n)
	netRX, netTX := make([]int64, n), make([]int64, n)
	ioRB, ioWB, ioRI, ioWI := make([]int64, n), make([]int64, n), make([]int64, n), make([]int64, n)
	pids := make([]int32, n)
	clamp := func(v uint64) int64 { return int64(min(v, math.MaxInt64)) }
	for i, r := range reports {
		uids[i], disk[i], inodes[i], dbs[i], mem[i], cpu[i] = int64(r.UID), clamp(r.Disk), clamp(r.Inodes), clamp(r.DB), clamp(r.Memory), clamp(r.CPUUsecTotal)
		netRX[i], netTX[i] = clamp(r.NetRxBytes), clamp(r.NetTxBytes)
		ioRB[i], ioWB[i], ioRI[i], ioWI[i] = clamp(r.IOReadBytes), clamp(r.IOWriteBytes), clamp(r.IOReadIOPS), clamp(r.IOWriteIOPS)
		pids[i] = int32(min(r.PidsCurrent, math.MaxInt32))
	}
	monthUTC := time.Date(at.UTC().Year(), at.UTC().Month(), 1, 0, 0, 0, 0, time.UTC)
	var stored, bwRows int64
	err := db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			WITH raw AS (
				SELECT r.uid, r.disk, r.inodes, r.db, r.mem, r.cpu,
				       r.net_rx, r.net_tx,
				       r.io_rb, r.io_wb, r.io_ri, r.io_wi, r.pids
				  FROM unnest($3::bigint[], $4::bigint[], $5::bigint[], $6::bigint[], $7::bigint[], $8::bigint[],
				              $9::bigint[], $10::bigint[],
				              $11::bigint[], $12::bigint[], $13::bigint[], $14::bigint[], $15::integer[])
				       AS r(uid, disk, inodes, db, mem, cpu, net_rx, net_tx, io_rb, io_wb, io_ri, io_wi, pids)
			),
			uid_map AS (
				SELECT a.id AS account_id, a.node_id, a.unix_uid AS uid
				  FROM accounts a
				 WHERE a.node_id = $1::uuid AND a.deleted_at IS NULL
				UNION
				SELECT a.id AS account_id, a.node_id, d.unix_uid AS uid
				  FROM domains d
				  JOIN accounts a ON a.id = d.account_id
				 WHERE a.node_id = $1::uuid AND a.deleted_at IS NULL
				   AND d.deleted_at IS NULL AND d.kind IN ('primary', 'addon', 'subdomain')
				   AND d.unix_uid IS NOT NULL
			),
			agg AS (
				SELECT m.account_id, m.node_id,
				       sum(raw.disk)::bigint AS disk_bytes,
				       sum(raw.inodes)::bigint AS inodes,
				       sum(raw.db)::bigint AS db_bytes,
				       sum(raw.mem)::bigint AS memory_bytes,
				       sum(raw.cpu)::bigint AS cpu_usec,
				       sum(raw.net_rx)::bigint AS net_rx_bytes,
				       sum(raw.net_tx)::bigint AS net_tx_bytes,
				       sum(raw.io_rb)::bigint AS io_read_bytes,
				       sum(raw.io_wb)::bigint AS io_write_bytes,
				       sum(raw.io_ri)::bigint AS io_read_iops,
				       sum(raw.io_wi)::bigint AS io_write_iops,
				       sum(raw.pids)::integer AS pids_current
				  FROM raw
				  JOIN uid_map m ON m.uid = raw.uid
				 GROUP BY m.account_id, m.node_id
			),
			prev AS (
				SELECT DISTINCT ON (s.account_id) s.account_id, s.net_rx_bytes AS prev_rx, s.net_tx_bytes AS prev_tx
				  FROM usage_samples s
				  JOIN agg a ON a.account_id = s.account_id
				 WHERE s.taken_at < $2
				 ORDER BY s.account_id, s.taken_at DESC
			),
			ins AS (
				INSERT INTO usage_samples (
					account_id, node_id, taken_at, disk_bytes, inodes, db_bytes, memory_bytes, cpu_usec,
					net_rx_bytes, net_tx_bytes,
					io_read_bytes, io_write_bytes, io_read_iops, io_write_iops, pids_current
				)
				SELECT a.account_id, a.node_id, $2, a.disk_bytes, a.inodes, a.db_bytes, a.memory_bytes, a.cpu_usec,
				       a.net_rx_bytes, a.net_tx_bytes,
				       a.io_read_bytes, a.io_write_bytes, a.io_read_iops, a.io_write_iops, a.pids_current
				  FROM agg a
				ON CONFLICT DO NOTHING
				RETURNING account_id, net_rx_bytes, net_tx_bytes
			),
			deltas AS (
				SELECT i.account_id,
				       CASE WHEN p.prev_rx IS NULL THEN i.net_rx_bytes
				            WHEN i.net_rx_bytes >= p.prev_rx THEN i.net_rx_bytes - p.prev_rx
				            ELSE i.net_rx_bytes END AS rx_delta,
				       CASE WHEN p.prev_tx IS NULL THEN i.net_tx_bytes
				            WHEN i.net_tx_bytes >= p.prev_tx THEN i.net_tx_bytes - p.prev_tx
				            ELSE i.net_tx_bytes END AS tx_delta
				  FROM ins i
				  LEFT JOIN prev p ON p.account_id = i.account_id
			),
			bw AS (
				INSERT INTO account_bandwidth_monthly (account_id, month, bytes_in, bytes_out, updated_at)
				SELECT d.account_id, $16::date, d.rx_delta, d.tx_delta, now()
				  FROM deltas d
				 WHERE d.rx_delta > 0 OR d.tx_delta > 0
				ON CONFLICT (account_id, month) DO UPDATE SET
				  bytes_in = account_bandwidth_monthly.bytes_in + EXCLUDED.bytes_in,
				  bytes_out = account_bandwidth_monthly.bytes_out + EXCLUDED.bytes_out,
				  updated_at = now()
				RETURNING account_id
			)
			SELECT (SELECT count(*) FROM ins), (SELECT count(*) FROM bw)`,
			nodeID, at, uids, disk, inodes, dbs, mem, cpu, netRX, netTX, ioRB, ioWB, ioRI, ioWI, pids, monthUTC).
			Scan(&stored, &bwRows)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM usage_samples WHERE taken_at < $1`, at.Add(-UsageKeep))
		return err
	})
	return int(stored), err
}

// Usage is an account's latest sample, with CPU, I/O and peak memory/PIDs over the 24 hours
// before it, plus current-month HTTP/HTTPS bandwidth totals.
type Usage struct {
	At                                                             time.Time
	DiskBytes, Inodes, DBBytes, Memory                             int64
	BandwidthInBytes, BandwidthOutBytes, BandwidthMonthBytes       int64
	CPUSeconds24h                                                  float64
	PeakMemory24h                                                  int64
	PidsCurrent, PeakPids24h                                       int
	IOReadBytes24h, IOWriteBytes24h, IOReadIOPS24h, IOWriteIOPS24h int64
}

// CorePercent is the 24-hour CPU time as a share of one core.
func (u *Usage) CorePercent() float64 { return u.CPUSeconds24h / 864 }

// AccountUsage is the usage of an account sc may see; nil if it hasn't been measured.
func (db *DB) AccountUsage(ctx context.Context, sc Scope, accountID string) (*Usage, error) {
	if !reUUID.MatchString(accountID) {
		return nil, ErrNotFound
	}
	monthUTC := currentUTCMonth()
	var u Usage
	var cpuUsec int64
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			WITH latest AS (
				SELECT s.* FROM usage_samples s JOIN accounts a ON a.id = s.account_id
				 WHERE s.account_id = $1 AND `+sc.where("a.id", 2)+`
				 ORDER BY s.taken_at DESC LIMIT 1),
			day AS (
				SELECT s.cpu_usec, s.memory_bytes, s.pids_current,
				       s.io_read_bytes, s.io_write_bytes, s.io_read_iops, s.io_write_iops,
				       lag(s.cpu_usec) OVER (ORDER BY s.taken_at) AS prev,
				       lag(s.io_read_bytes) OVER (ORDER BY s.taken_at) AS prev_rb,
				       lag(s.io_write_bytes) OVER (ORDER BY s.taken_at) AS prev_wb,
				       lag(s.io_read_iops) OVER (ORDER BY s.taken_at) AS prev_ri,
				       lag(s.io_write_iops) OVER (ORDER BY s.taken_at) AS prev_wi
				  FROM usage_samples s, latest l
				 WHERE s.account_id = l.account_id AND s.taken_at > l.taken_at - interval '24 hours' AND s.taken_at <= l.taken_at)
			SELECT l.taken_at, l.disk_bytes, l.inodes, l.db_bytes, l.memory_bytes, l.pids_current,
			       coalesce((SELECT bytes_in FROM account_bandwidth_monthly WHERE account_id = l.account_id AND month = $5::date), 0),
			       coalesce((SELECT bytes_out FROM account_bandwidth_monthly WHERE account_id = l.account_id AND month = $5::date), 0),
			       -- a counter that went down was restarted: what it counted since is the new value
			       (SELECT coalesce(sum(CASE WHEN prev IS NULL THEN 0 WHEN cpu_usec >= prev THEN cpu_usec - prev ELSE cpu_usec END), 0)::bigint FROM day),
			       (SELECT coalesce(max(memory_bytes), 0) FROM day),
			       (SELECT coalesce(max(pids_current), 0) FROM day),
			       (SELECT coalesce(sum(CASE WHEN prev_rb IS NULL THEN 0 WHEN io_read_bytes >= prev_rb THEN io_read_bytes - prev_rb ELSE io_read_bytes END), 0)::bigint FROM day),
			       (SELECT coalesce(sum(CASE WHEN prev_wb IS NULL THEN 0 WHEN io_write_bytes >= prev_wb THEN io_write_bytes - prev_wb ELSE io_write_bytes END), 0)::bigint FROM day),
			       (SELECT coalesce(sum(CASE WHEN prev_ri IS NULL THEN 0 WHEN io_read_iops >= prev_ri THEN io_read_iops - prev_ri ELSE io_read_iops END), 0)::bigint FROM day),
			       (SELECT coalesce(sum(CASE WHEN prev_wi IS NULL THEN 0 WHEN io_write_iops >= prev_wi THEN io_write_iops - prev_wi ELSE io_write_iops END), 0)::bigint FROM day)
			  FROM latest l`, append(append([]any{accountID}, sc.args()...), monthUTC)...).
			Scan(&u.At, &u.DiskBytes, &u.Inodes, &u.DBBytes, &u.Memory, &u.PidsCurrent,
				&u.BandwidthInBytes, &u.BandwidthOutBytes,
				&cpuUsec, &u.PeakMemory24h, &u.PeakPids24h,
				&u.IOReadBytes24h, &u.IOWriteBytes24h, &u.IOReadIOPS24h, &u.IOWriteIOPS24h)
	})
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	u.CPUSeconds24h = float64(cpuUsec) / 1e6
	u.BandwidthMonthBytes = u.BandwidthInBytes + u.BandwidthOutBytes
	return &u, err
}

func currentUTCMonth() time.Time {
	now := time.Now().UTC()
	return time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// AccountUsageSummary holds compact disk and monthly bandwidth metrics for list/quota views.
type AccountUsageSummary struct {
	AccountID           string
	DiskBytes           int64
	DiskQuotaMB         int64
	Inodes              int64
	DBBytes             int64
	BandwidthMonthBytes int64
	BandwidthQuotaMB    int64
	MeasuredAt          *time.Time
}

// ListAccountUsageSummaries returns latest disk/DB and current-month bandwidth per visible account.
func (db *DB) ListAccountUsageSummaries(ctx context.Context, sc Scope, at time.Time) (map[string]AccountUsageSummary, error) {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	monthUTC := time.Date(at.UTC().Year(), at.UTC().Month(), 1, 0, 0, 0, 0, time.UTC)
	out := map[string]AccountUsageSummary{}
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT a.id::text,
			       coalesce(u.disk_bytes, 0),
			       pl.disk_mb,
			       coalesce(u.inodes, 0),
			       coalesce(u.db_bytes, 0),
			       coalesce(b.bytes_in + b.bytes_out, 0),
			       pl.max_bandwidth_mb,
			       u.taken_at
			  FROM accounts a
			  JOIN plans pl ON pl.id = a.plan_id
			  LEFT JOIN LATERAL (
			      SELECT disk_bytes, inodes, db_bytes, taken_at
			        FROM usage_samples s
			       WHERE s.account_id = a.id
			       ORDER BY s.taken_at DESC LIMIT 1
			  ) u ON true
			  LEFT JOIN account_bandwidth_monthly b
			    ON b.account_id = a.id AND b.month = $4::date
			 WHERE a.deleted_at IS NULL AND `+sc.where("a.id", 1),
			append(sc.args(), monthUTC)...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var s AccountUsageSummary
			if err := rows.Scan(&s.AccountID, &s.DiskBytes, &s.DiskQuotaMB, &s.Inodes, &s.DBBytes, &s.BandwidthMonthBytes, &s.BandwidthQuotaMB, &s.MeasuredAt); err != nil {
				rows.Close()
				return err
			}
			out[s.AccountID] = s
		}
		rows.Close()
		return rows.Err()
	})
	return out, err
}

// BandwidthAlert describes an account crossing an 80% or 100% monthly bandwidth threshold.
type BandwidthAlert struct {
	AccountID     string
	Username      string
	Reseller      string
	UsedBytes     int64
	LimitBytes    int64
	Percent       int
	AutoSuspended bool
}

// CheckBandwidthQuotas inspects all live accounts with a monthly bandwidth limit, marks newly
// crossed 80%/100% thresholds idempotently, and suspends accounts whose plan enables auto-suspend.
func (db *DB) CheckBandwidthQuotas(ctx context.Context, at time.Time) ([]BandwidthAlert, error) {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	monthUTC := time.Date(at.UTC().Year(), at.UTC().Month(), 1, 0, 0, 0, 0, time.UTC)
	var alerts []BandwidthAlert
	err := db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT a.id::text, p.username, coalesce(r.username, ''), a.status,
			       pl.max_bandwidth_mb, pl.bandwidth_suspend,
			       (b.bytes_in + b.bytes_out), b.warned_80, b.warned_100, b.auto_suspended
			  FROM account_bandwidth_monthly b
			  JOIN accounts a ON a.id = b.account_id
			  JOIN principals p ON p.id = a.principal_id
			  JOIN plans pl ON pl.id = a.plan_id
			  LEFT JOIN principals r ON r.id = a.reseller_id
			 WHERE b.month = $1::date
			   AND a.deleted_at IS NULL
			   AND pl.max_bandwidth_mb > 0
			   FOR UPDATE OF b, a`, monthUTC)
		if err != nil {
			return err
		}
		type cand struct {
			id, user, reseller, status string
			limitMB                    int64
			autoSuspend                bool
			used                       int64
			w80, w100, alreadyAutoSusp bool
		}
		var list []cand
		for rows.Next() {
			var c cand
			if err := rows.Scan(&c.id, &c.user, &c.reseller, &c.status, &c.limitMB, &c.autoSuspend,
				&c.used, &c.w80, &c.w100, &c.alreadyAutoSusp); err != nil {
				rows.Close()
				return err
			}
			list = append(list, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, c := range list {
			limitBytes := c.limitMB << 20
			if limitBytes <= 0 {
				continue
			}
			pct := int((c.used * 100) / limitBytes)
			if pct < 80 {
				continue
			}
			mark80 := c.w80
			mark100 := c.w100
			suspendedNow := false
			emit := false

			if pct >= 100 && !c.w100 {
				mark80 = true
				mark100 = true
				emit = true
			} else if pct >= 80 && !c.w80 {
				mark80 = true
				emit = true
			}
			if pct >= 100 && c.autoSuspend && !c.alreadyAutoSusp && (c.status == "active" || c.status == "provisioning") {
				if err := suspendAccountInTx(ctx, tx, c.id, "Monthly bandwidth quota exceeded", "provider"); err != nil {
					return err
				}
				suspendedNow = true
				emit = true
			}
			if mark80 != c.w80 || mark100 != c.w100 || suspendedNow {
				if _, err := tx.Exec(ctx, `
					UPDATE account_bandwidth_monthly
					   SET warned_80 = $3, warned_100 = $4,
					       auto_suspended = auto_suspended OR $5, updated_at = now()
					 WHERE account_id = $1 AND month = $2::date`,
					c.id, monthUTC, mark80, mark100, suspendedNow); err != nil {
					return err
				}
			}
			if emit {
				alerts = append(alerts, BandwidthAlert{
					AccountID:     c.id,
					Username:      c.user,
					Reseller:      c.reseller,
					UsedBytes:     c.used,
					LimitBytes:    limitBytes,
					Percent:       pct,
					AutoSuspended: suspendedNow,
				})
			}
		}
		return nil
	})
	return alerts, err
}
