package paneldb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/notify"
)

// WatchdogSettings defines global thresholds and auto-repair toggles for node health watchdogs.
type WatchdogSettings struct {
	Enabled            bool
	AutoRepair         bool
	CheckIntervalSec   int
	LoadThreshold      float64
	CPUThresholdPct    int
	MemThresholdPct    int
	DiskThresholdPct   int
	TmpThresholdPct    int
	TmpCleanupAgeHours int
	UpdatedAt          time.Time
}

// WatchdogIncident records one service auto-repair, load mitigation, or resource threshold event.
type WatchdogIncident struct {
	ID           string
	NodeID       string
	Hostname     string
	AgentEventID string
	AlertType    string
	Severity     string
	Target       string
	Summary      string
	RepairAction string
	Repaired     bool
	OccurredAt   time.Time
}

func (db *DB) WatchdogSettings(ctx context.Context) (WatchdogSettings, error) {
	s := WatchdogSettings{
		Enabled:            true,
		AutoRepair:         true,
		CheckIntervalSec:   300,
		LoadThreshold:      0,
		CPUThresholdPct:    90,
		MemThresholdPct:    90,
		DiskThresholdPct:   85,
		TmpThresholdPct:    85,
		TmpCleanupAgeHours: 24,
	}
	err := db.Pool.QueryRow(ctx, `
		SELECT enabled, auto_repair, check_interval_sec, load_threshold,
		       cpu_threshold_pct, mem_threshold_pct, disk_threshold_pct,
		       tmp_threshold_pct, tmp_cleanup_age_hours, updated_at
		  FROM watchdog_settings WHERE id = 1`).
		Scan(&s.Enabled, &s.AutoRepair, &s.CheckIntervalSec, &s.LoadThreshold,
			&s.CPUThresholdPct, &s.MemThresholdPct, &s.DiskThresholdPct,
			&s.TmpThresholdPct, &s.TmpCleanupAgeHours, &s.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, nil
	}
	return s, err
}

func (db *DB) SaveWatchdogSettings(ctx context.Context, in WatchdogSettings, actorID string) error {
	switch in.CheckIntervalSec {
	case 300, 600, 900:
	default:
		return errors.New("check interval must be 5 min (300s), 10 min (600s), or 15 min (900s)")
	}
	if in.LoadThreshold < 0 || in.LoadThreshold > 1024 {
		return errors.New("load threshold must be between 0 and 1024")
	}
	for name, val := range map[string]int{
		"CPU threshold":    in.CPUThresholdPct,
		"memory threshold": in.MemThresholdPct,
	} {
		if val < 50 || val > 100 {
			return errors.New(name + " must be between 50 and 100%")
		}
	}
	for name, val := range map[string]int{
		"storage threshold": in.DiskThresholdPct,
		"/tmp threshold":    in.TmpThresholdPct,
	} {
		if val < 50 || val > 99 {
			return errors.New(name + " must be between 50 and 99%")
		}
	}
	if in.TmpCleanupAgeHours < 1 || in.TmpCleanupAgeHours > 720 {
		return errors.New("/tmp cleanup age must be between 1 and 720 hours")
	}

	return db.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO watchdog_settings (
			  id, enabled, auto_repair, check_interval_sec, load_threshold,
			  cpu_threshold_pct, mem_threshold_pct, disk_threshold_pct,
			  tmp_threshold_pct, tmp_cleanup_age_hours, updated_at
			) VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, now())
			ON CONFLICT (id) DO UPDATE SET
			  enabled = EXCLUDED.enabled,
			  auto_repair = EXCLUDED.auto_repair,
			  check_interval_sec = EXCLUDED.check_interval_sec,
			  load_threshold = EXCLUDED.load_threshold,
			  cpu_threshold_pct = EXCLUDED.cpu_threshold_pct,
			  mem_threshold_pct = EXCLUDED.mem_threshold_pct,
			  disk_threshold_pct = EXCLUDED.disk_threshold_pct,
			  tmp_threshold_pct = EXCLUDED.tmp_threshold_pct,
			  tmp_cleanup_age_hours = EXCLUDED.tmp_cleanup_age_hours,
			  updated_at = now()`,
			in.Enabled, in.AutoRepair, in.CheckIntervalSec, in.LoadThreshold,
			in.CPUThresholdPct, in.MemThresholdPct, in.DiskThresholdPct,
			in.TmpThresholdPct, in.TmpCleanupAgeHours); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "ui", Action: "watchdog.settings.saved", TargetKind: "watchdog_settings",
			Details: map[string]any{
				"settings_id": 1,
				"enabled":     in.Enabled, "auto_repair": in.AutoRepair,
				"load_threshold": in.LoadThreshold, "tmp_threshold_pct": in.TmpThresholdPct,
			},
		})
	})
}

// RecordWatchdogIncident stores a watchdog event idempotently by (node_id, agent_event_id).
// Returns inserted=true on the first sighting so callers only dispatch external notifications once.
func (db *DB) RecordWatchdogIncident(ctx context.Context, in WatchdogIncident) (inserted bool, err error) {
	if !reUUID.MatchString(in.NodeID) || strings.TrimSpace(in.AgentEventID) == "" {
		return false, errors.New("node_id and agent_event_id are required")
	}
	sev := strings.ToLower(strings.TrimSpace(in.Severity))
	switch sev {
	case "info", "warning", "critical":
	default:
		sev = "warning"
	}
	at := in.OccurredAt
	if at.IsZero() {
		at = time.Now().UTC()
	}
	var id string
	err = db.Pool.QueryRow(ctx, `
		INSERT INTO watchdog_incidents (
		  node_id, agent_event_id, alert_type, severity, target, summary, repair_action, repaired, occurred_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (node_id, agent_event_id) DO NOTHING
		RETURNING id::text`,
		in.NodeID, in.AgentEventID, in.AlertType, sev, in.Target, in.Summary, in.RepairAction, in.Repaired, at).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (db *DB) ListWatchdogIncidents(ctx context.Context, nodeID string, limit int) ([]WatchdogIncident, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var rows pgx.Rows
	var err error
	if reUUID.MatchString(nodeID) {
		rows, err = db.Pool.Query(ctx, `
			SELECT w.id::text, w.node_id::text, n.hostname, w.agent_event_id,
			       w.alert_type, w.severity, w.target, w.summary, w.repair_action, w.repaired, w.occurred_at
			  FROM watchdog_incidents w
			  JOIN nodes n ON n.id = w.node_id
			 WHERE w.node_id = $1
			 ORDER BY w.occurred_at DESC, w.id DESC
			 LIMIT $2`, nodeID, limit)
	} else {
		rows, err = db.Pool.Query(ctx, `
			SELECT w.id::text, w.node_id::text, n.hostname, w.agent_event_id,
			       w.alert_type, w.severity, w.target, w.summary, w.repair_action, w.repaired, w.occurred_at
			  FROM watchdog_incidents w
			  JOIN nodes n ON n.id = w.node_id
			 ORDER BY w.occurred_at DESC, w.id DESC
			 LIMIT $1`, limit)
	}
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (WatchdogIncident, error) {
		var out WatchdogIncident
		return out, r.Scan(&out.ID, &out.NodeID, &out.Hostname, &out.AgentEventID,
			&out.AlertType, &out.Severity, &out.Target, &out.Summary, &out.RepairAction, &out.Repaired, &out.OccurredAt)
	})
}

// UpsertPushoverChannel configures phone alert notifications using only two fields
// (Pushover User Key and API Token), updating the existing Pushover channel if present.
func (db *DB) UpsertPushoverChannel(ctx context.Context, userKey, apiToken string, seal Sealer, actorID string) (notify.Channel, error) {
	ch := notify.Channel{
		Name:    "Phone Alerts (Pushover)",
		Kind:    notify.KindPushover,
		Events:  []string{"*"},
		Enabled: true,
		Config: notify.ChannelConfig{
			PushoverUser:  strings.TrimSpace(userKey),
			PushoverToken: strings.TrimSpace(apiToken),
		},
	}
	if err := notify.ValidateChannel(ch.Kind, ch.Name, ch.Config); err != nil {
		return notify.Channel{}, err
	}
	cfgJSON, err := json.Marshal(ch.Config)
	if err != nil {
		return notify.Channel{}, err
	}
	enc, err := seal(cfgJSON, notifyAAD(ch.Kind, ch.Name))
	if err != nil {
		return notify.Channel{}, fmt.Errorf("seal pushover config: %w", err)
	}

	var out notify.Channel
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		var existingID string
		qErr := tx.QueryRow(ctx, `SELECT id::text FROM notification_channels WHERE kind = 'pushover' ORDER BY created_at LIMIT 1`).Scan(&existingID)
		if qErr == nil && existingID != "" {
			if err := tx.QueryRow(ctx, `
				UPDATE notification_channels
				   SET name = $2, events = $3, config_enc = $4, enabled = true
				 WHERE id = $1
				RETURNING id::text, name, kind, events, enabled`,
				existingID, ch.Name, ch.Events, enc).
				Scan(&out.ID, &out.Name, &out.Kind, &out.Events, &out.Enabled); err != nil {
				return err
			}
		} else {
			if err := tx.QueryRow(ctx, `
				INSERT INTO notification_channels (name, kind, events, config_enc, enabled)
				VALUES ($1, $2, $3, $4, true)
				RETURNING id::text, name, kind, events, enabled`,
				ch.Name, ch.Kind, ch.Events, enc).
				Scan(&out.ID, &out.Name, &out.Kind, &out.Events, &out.Enabled); err != nil {
				return err
			}
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "ui", Action: "notify.pushover.configured", TargetKind: "notification_channel", TargetID: out.ID,
			Details: map[string]any{"name": out.Name, "kind": out.Kind},
		})
	})
	if err != nil {
		return notify.Channel{}, err
	}
	out.Config = ch.Config
	return out, nil
}
