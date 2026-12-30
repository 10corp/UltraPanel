package nodes

import (
	"context"
	"errors"
	"fmt"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/firewall"
)

const opCallTimeout = 30 * time.Second

// SyncFirewall pushes the full firewall rule list atomically to every enrolled web node.
func (m *Manager) SyncFirewall(ctx context.Context, rules []firewall.Rule) error {
	list, err := m.db.EnrolledNodes(ctx)
	if err != nil {
		return err
	}
	pbRules := make([]*agentv1.FirewallRuleSpec, 0, len(rules))
	for _, r := range rules {
		pbRules = append(pbRules, &agentv1.FirewallRuleSpec{
			Id: r.ID, Comment: r.Comment, Direction: r.Direction, Action: r.Action,
			Proto: r.Proto, PortSpec: r.PortSpec, Cidr: r.CIDR, RateLimit: r.RateLimit, Enabled: r.Enabled,
		})
	}
	req := &agentv1.ApplyFirewallRulesRequest{Rules: pbRules}
	var errs []error
	for _, n := range list {
		if n.Status != "ready" {
			continue
		}
		cl, err := m.client(n)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Hostname, err))
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, opCallTimeout)
		_, aerr := cl.ApplyFirewallRules(cctx, req)
		cancel()
		if aerr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Hostname, aerr))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) ManageCrowdSec(ctx context.Context, nodeID string, req *agentv1.ManageCrowdSecRequest) (*agentv1.ManageCrowdSecResponse, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, opCallTimeout)
	defer cancel()
	return cl.ManageCrowdSec(cctx, req)
}

func (m *Manager) ManageWordPress(ctx context.Context, nodeID string, req *agentv1.ManageWordPressRequest) (*agentv1.ManageWordPressResponse, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return cl.ManageWordPress(cctx, req)
}

func (m *Manager) OpenContainerTerminal(ctx context.Context, nodeID string) (agentv1.NodeAgent_ContainerTerminalClient, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	return cl.ContainerTerminal(ctx)
}

func (m *Manager) ListDatabaseProcesses(ctx context.Context, nodeID string, uid uint32, killID int64) ([]*agentv1.DatabaseProcessSpec, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, opCallTimeout)
	defer cancel()
	resp, err := cl.ListDatabaseProcesses(cctx, &agentv1.ListDatabaseProcessesRequest{UnixUid: uid, KillId: killID})
	if err != nil {
		return nil, err
	}
	return resp.GetProcesses(), nil
}
