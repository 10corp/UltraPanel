package paneldb

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/webstack"
)

// MaxCronJobs caps scheduled tasks per customer account.
const MaxCronJobs = 25

// CronJobPayload mirrors agent.proto CronJobSpec (JSON form used in the outbox).
type CronJobPayload struct {
	UnixUID    int      `json:"unix_uid"`
	OnCalendar string   `json:"on_calendar"`
	Argv       []string `json:"argv"`
	Enabled    bool     `json:"enabled"`
	PHPVersion string   `json:"php_version,omitempty"`
	Deleted    bool     `json:"deleted,omitempty"`
}

// CronJob is one scheduled task belonging to an account.
type CronJob struct {
	ID, AccountID, DomainID, Domain, Description, CronExpr, Schedule, Command, PHPVersion, Problem string
	UnixUID                                                                                        int
	Enabled                                                                                        bool
	Desired, Observed                                                                              int64
	CreatedAt                                                                                      time.Time
}

// ListCronJobs returns active scheduled jobs for one scoped account.
func (db *DB) ListCronJobs(ctx context.Context, sc Scope, accountID string) ([]CronJob, error) {
	if !reUUID.MatchString(accountID) {
		return nil, ErrNotFound
	}
	var out []CronJob
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT c.id::text, c.account_id::text, coalesce(c.domain_id::text, ''), coalesce(d.name, ''),
			       coalesce(d.unix_uid, a.unix_uid), c.description, coalesce(nullif(c.cron_expr, ''), c.schedule),
			       c.schedule, c.command, c.php_version, c.enabled,
			       coalesce((SELECT x->>'message' FROM jsonb_array_elements(c.conditions) x WHERE x->>'status' = 'false' LIMIT 1), ''),
			       c.desired_generation, c.observed_generation, c.created_at
			  FROM cron_jobs c
			  JOIN accounts a ON a.id = c.account_id
			  LEFT JOIN domains d ON d.id = c.domain_id AND d.deleted_at IS NULL
			 WHERE c.account_id = $1 AND c.deleted_at IS NULL AND a.deleted_at IS NULL AND `+sc.where("c.account_id", 2)+`
			 ORDER BY c.created_at DESC`, append([]any{accountID}, sc.args()...)...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (CronJob, error) {
			var j CronJob
			return j, r.Scan(&j.ID, &j.AccountID, &j.DomainID, &j.Domain, &j.UnixUID,
				&j.Description, &j.CronExpr, &j.Schedule, &j.Command,
				&j.PHPVersion, &j.Enabled, &j.Problem, &j.Desired, &j.Observed, &j.CreatedAt)
		})
		return err
	})
	return out, err
}

type CronJobInput struct {
	AccountID, DomainID, Description, CronExpr, Command, PHPVersion string
}

// CreateCronJob validates a 5-field cron schedule and plain argv command, stores it, and enqueues reconciliation.
func (db *DB) CreateCronJob(ctx context.Context, sc Scope, in CronJobInput) (id string, err error) {
	desc := strings.TrimSpace(in.Description)
	if len([]rune(desc)) > 120 || strings.ContainsAny(desc, "\x00\r\n") {
		return "", fmt.Errorf("description must be up to 120 single-line characters")
	}
	cronExpr := strings.TrimSpace(in.CronExpr)
	onCal, err := webstack.CronToOnCalendar(cronExpr)
	if err != nil {
		return "", err
	}
	argv, err := webstack.ParseCronArgv(in.Command)
	if err != nil {
		return "", err
	}
	phpVer := strings.TrimSpace(in.PHPVersion)
	if phpVer != "" && !webstack.ValidPHP(phpVer) {
		return "", fmt.Errorf("invalid PHP version %q", phpVer)
	}

	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		status, _, err := lockAccount(ctx, tx, sc, in.AccountID)
		if err != nil {
			return err
		}
		if status == "terminating" {
			return ErrNotFound
		}
		var uid int
		var nodeID string
		var allowedPHP []string
		if err := tx.QueryRow(ctx, `
			SELECT a.unix_uid, a.node_id::text, pl.php_versions
			  FROM accounts a JOIN plans pl ON pl.id = a.plan_id WHERE a.id = $1`,
			in.AccountID).Scan(&uid, &nodeID, &allowedPHP); err != nil {
			return err
		}
		if phpVer != "" && !slices.Contains(allowedPHP, phpVer) {
			return ErrNotInPlan
		}
		if in.DomainID != "" {
			if !reUUID.MatchString(in.DomainID) {
				return ErrNotFound
			}
			var siteUID int
			if err := tx.QueryRow(ctx, `
				SELECT coalesce(unix_uid, $3) FROM domains
				 WHERE id = $1 AND account_id = $2 AND kind IN ('primary','addon') AND deleted_at IS NULL`,
				in.DomainID, in.AccountID, uid).Scan(&siteUID); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			uid = siteUID
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM cron_jobs WHERE account_id = $1 AND deleted_at IS NULL`,
			in.AccountID).Scan(&count); err != nil {
			return err
		}
		if count >= MaxCronJobs {
			return ErrPlanLimit
		}
		cmd := strings.Join(argv, " ")
		if err := tx.QueryRow(ctx, `
			INSERT INTO cron_jobs (account_id, domain_id, schedule, cron_expr, command, description, php_version, enabled)
			VALUES ($1, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, true) RETURNING id::text`,
			in.AccountID, in.DomainID, onCal, cronExpr, cmd, desc, phpVer).Scan(&id); err != nil {
			return err
		}
		p := CronJobPayload{UnixUID: uid, OnCalendar: onCal, Argv: argv, Enabled: true, PHPVersion: phpVer}
		return Enqueue(ctx, tx, Change{Kind: KindCronJob, ID: id, NodeID: nodeID, Payload: p}, 1)
	})
	return id, err
}

// ToggleCronJob enables or disables an existing cron job and queues node reconciliation.
func (db *DB) ToggleCronJob(ctx context.Context, sc Scope, accountID, id string) (enabled bool, err error) {
	if !reUUID.MatchString(accountID) || !reUUID.MatchString(id) {
		return false, ErrNotFound
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if status, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		} else if status == "terminating" {
			return ErrNotFound
		}
		var uid int
		var nodeID, sched, cmd, phpVer string
		err := tx.QueryRow(ctx, `
			UPDATE cron_jobs c SET enabled = NOT c.enabled
			  FROM accounts a WHERE c.id = $1 AND c.account_id = $2 AND c.deleted_at IS NULL AND a.id = c.account_id
			RETURNING c.enabled, c.schedule, c.command, c.php_version,
			          coalesce((SELECT d.unix_uid FROM domains d WHERE d.id = c.domain_id AND d.deleted_at IS NULL), a.unix_uid),
			          a.node_id::text`,
			id, accountID).Scan(&enabled, &sched, &cmd, &phpVer, &uid, &nodeID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		argv, err := webstack.ParseCronArgv(cmd)
		if err != nil {
			return err
		}
		p := CronJobPayload{UnixUID: uid, OnCalendar: sched, Argv: argv, Enabled: enabled, PHPVersion: phpVer}
		_, err = Bump(ctx, tx, Change{Kind: KindCronJob, ID: id, NodeID: nodeID, Payload: p})
		return err
	})
	return enabled, err
}

// DeleteCronJob tombstones a cron job so the node stops and removes its systemd timer/service.
func (db *DB) DeleteCronJob(ctx context.Context, sc Scope, accountID, id string) error {
	if !reUUID.MatchString(accountID) || !reUUID.MatchString(id) {
		return ErrNotFound
	}
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if status, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		} else if status == "terminating" {
			return ErrNotFound
		}
		var uid int
		var nodeID, sched, cmd, phpVer string
		err := tx.QueryRow(ctx, `
			SELECT c.schedule, c.command, c.php_version, coalesce(d.unix_uid, a.unix_uid), a.node_id::text
			  FROM cron_jobs c
			  JOIN accounts a ON a.id = c.account_id
			  LEFT JOIN domains d ON d.id = c.domain_id AND d.deleted_at IS NULL
			 WHERE c.id = $1 AND c.account_id = $2 AND c.deleted_at IS NULL FOR UPDATE OF c`,
			id, accountID).Scan(&sched, &cmd, &phpVer, &uid, &nodeID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		argv, _ := webstack.ParseCronArgv(cmd)
		p := CronJobPayload{UnixUID: uid, OnCalendar: sched, Argv: argv, PHPVersion: phpVer, Deleted: true}
		_, err = MarkDeleted(ctx, tx, Change{Kind: KindCronJob, ID: id, NodeID: nodeID, Payload: p})
		return err
	})
}
