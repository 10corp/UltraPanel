package nodes

import (
	"context"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/notify"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

func (m *Manager) GetNodeMonitor(ctx context.Context, nodeID string) (*agentv1.GetMonitorStatusResponse, error) {
	cl, err := m.monitorClient(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return cl.GetMonitorStatus(cctx, &agentv1.GetMonitorStatusRequest{})
}

func (m *Manager) RunNodeWatchdogCheck(ctx context.Context, nodeID string, policy *agentv1.WatchdogPolicy, repair bool) (*agentv1.RunWatchdogCheckResponse, error) {
	cl, err := m.monitorClient(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		if s, err := m.db.WatchdogSettings(ctx); err == nil {
			policy = dbWatchdogToProto(s)
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := cl.RunWatchdogCheck(cctx, &agentv1.RunWatchdogCheckRequest{Policy: policy, Repair: repair})
	if err != nil {
		return nil, err
	}
	if n, nerr := m.resolveNode(ctx, nodeID); nerr == nil {
		m.watchdogPoll.Store(n.ID, time.Now())
		m.ingestEvents(ctx, n, resp.GetStatus().GetRecentEvents(), resp.GetTriggeredEvents())
	}
	return resp, nil
}

func (m *Manager) ManageNodeService(ctx context.Context, nodeID, unit, action string) (*agentv1.ManageSystemServiceResponse, error) {
	cl, err := m.monitorClient(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return cl.ManageSystemService(cctx, &agentv1.ManageSystemServiceRequest{Unit: unit, Action: action})
}

func (m *Manager) monitorClient(ctx context.Context, nodeID string) (agentv1.NodeAgentClient, error) {
	if strings.TrimSpace(nodeID) == "" {
		return m.controlNodeClient(ctx)
	}
	return m.clientByID(ctx, nodeID)
}

func (m *Manager) resolveNode(ctx context.Context, nodeID string) (paneldb.EnrolledNode, error) {
	list, err := m.db.EnrolledNodes(ctx)
	if err != nil {
		return paneldb.EnrolledNode{}, err
	}
	for _, n := range list {
		if n.ID == nodeID {
			return n, nil
		}
	}
	if strings.TrimSpace(nodeID) == "" && len(list) > 0 {
		return list[0], nil
	}
	return paneldb.EnrolledNode{}, fmt.Errorf("node %q not found", nodeID)
}

func dbWatchdogToProto(s paneldb.WatchdogSettings) *agentv1.WatchdogPolicy {
	return &agentv1.WatchdogPolicy{
		Enabled:            s.Enabled,
		AutoRepair:         s.AutoRepair,
		CheckIntervalSec:   uint32(s.CheckIntervalSec),
		LoadThreshold:      s.LoadThreshold,
		CpuThresholdPct:    uint32(s.CPUThresholdPct),
		MemThresholdPct:    uint32(s.MemThresholdPct),
		DiskThresholdPct:   uint32(s.DiskThresholdPct),
		TmpThresholdPct:    uint32(s.TmpThresholdPct),
		TmpCleanupAgeHours: uint32(s.TmpCleanupAgeHours),
	}
}

func (m *Manager) syncWatchdog(ctx context.Context, n paneldb.EnrolledNode, cl agentv1.NodeAgentClient) {
	s, err := m.db.WatchdogSettings(ctx)
	if err != nil || !s.Enabled {
		return
	}
	interval := time.Duration(s.CheckIntervalSec) * time.Second
	if interval < 5*time.Minute {
		interval = 5 * time.Minute
	}
	now := time.Now()
	if prev, ok := m.watchdogPoll.Load(n.ID); ok {
		if t, tok := prev.(time.Time); tok && now.Sub(t) < interval {
			return
		}
	}
	m.watchdogPoll.Store(n.ID, now)

	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	resp, err := cl.RunWatchdogCheck(cctx, &agentv1.RunWatchdogCheckRequest{
		Policy: dbWatchdogToProto(s),
		Repair: s.AutoRepair,
	})
	cancel()
	if err != nil {
		if status.Code(err) != codes.Unimplemented {
			m.log.Warn("watchdog poll failed", "node", n.Hostname, "err", err)
		}
		return
	}
	m.ingestEvents(ctx, n, resp.GetStatus().GetRecentEvents(), resp.GetTriggeredEvents())
}

func (m *Manager) ingestEvents(ctx context.Context, n paneldb.EnrolledNode, slicesList ...[]*agentv1.WatchdogEvent) {
	seen := map[string]bool{}
	for _, list := range slicesList {
		for _, ev := range list {
			if ev == nil || ev.GetId() == "" || seen[ev.GetId()] {
				continue
			}
			seen[ev.GetId()] = true
			at := time.Now().UTC()
			if parsed, perr := time.Parse(time.RFC3339, ev.GetOccurredAt()); perr == nil {
				at = parsed
			}
			inserted, err := m.db.RecordWatchdogIncident(ctx, paneldb.WatchdogIncident{
				NodeID:       n.ID,
				AgentEventID: ev.GetId(),
				AlertType:    ev.GetAlertType(),
				Severity:     ev.GetSeverity(),
				Target:       ev.GetTarget(),
				Summary:      ev.GetSummary(),
				RepairAction: ev.GetRepairAction(),
				Repaired:     ev.GetRepaired(),
				OccurredAt:   at,
			})
			if err != nil {
				m.log.Warn("record watchdog incident", "node", n.Hostname, "err", err)
				continue
			}
			if !inserted {
				continue
			}
			m.db.Audit(ctx, paneldb.AuditEntry{
				Via: "system", Action: "watchdog." + ev.GetAlertType(), TargetKind: "node", TargetID: n.ID,
				Details: map[string]any{
					"target": ev.GetTarget(), "severity": ev.GetSeverity(),
					"repaired": ev.GetRepaired(), "repair_action": ev.GetRepairAction(), "summary": ev.GetSummary(),
				},
			})
			m.notifyAlert(ctx, notify.Alert{
				Type:     ev.GetAlertType(),
				Severity: ev.GetSeverity(),
				Title:    fmt.Sprintf("[%s] %s (%s)", n.Hostname, ev.GetTarget(), ev.GetAlertType()),
				Message:  formatWatchdogAlertMessage(n.Hostname, ev),
				At:       at,
				Metadata: map[string]string{"node": n.Hostname, "target": ev.GetTarget()},
			})
		}
	}
}

func formatWatchdogAlertMessage(hostname string, ev *agentv1.WatchdogEvent) string {
	msg := fmt.Sprintf("Server: %s\nTarget: %s\n%s", hostname, ev.GetTarget(), ev.GetSummary())
	if act := strings.TrimSpace(ev.GetRepairAction()); act != "" {
		msg += fmt.Sprintf("\nRepair action: %s (repaired=%t)", act, ev.GetRepaired())
	}
	return msg
}

func (m *Manager) notifyAlert(ctx context.Context, alert notify.Alert) {
	if m.opt.Secrets == nil {
		return
	}
	chs, err := m.db.ListNotificationChannels(ctx, m.opt.Secrets.Open)
	if err != nil || len(chs) == 0 {
		return
	}
	dCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for _, derr := range (notify.Dispatcher{}).Send(dCtx, chs, alert) {
		m.log.Warn("watchdog alert delivery failed", "type", alert.Type, "err", derr)
	}
}
