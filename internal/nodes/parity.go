package nodes

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

func (m *Manager) ManageApp(ctx context.Context, nodeID string, req *agentv1.ManageAppRequest) (*agentv1.ManageAppResponse, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	return cl.ManageApp(cctx, req)
}

func (m *Manager) ManageGit(ctx context.Context, nodeID string, req *agentv1.ManageGitRequest) (*agentv1.ManageGitResponse, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return cl.ManageGit(cctx, req)
}

func (m *Manager) TailSiteLogs(ctx context.Context, nodeID string, req *agentv1.TailSiteLogsRequest) ([]*agentv1.SiteLogEntrySpec, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, opCallTimeout)
	defer cancel()
	resp, err := cl.TailSiteLogs(cctx, req)
	if err != nil {
		return nil, err
	}
	return resp.GetEntries(), nil
}

func (m *Manager) ManageWebConfig(ctx context.Context, nodeID string, req *agentv1.ManageWebConfigRequest) (*agentv1.ManageWebConfigResponse, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, opCallTimeout)
	defer cancel()
	return cl.ManageWebConfig(cctx, req)
}

func (m *Manager) ManageMailQueue(ctx context.Context, nodeID string, req *agentv1.ManageMailQueueRequest) (*agentv1.ManageMailQueueResponse, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, opCallTimeout)
	defer cancel()
	return cl.ManageMailQueue(cctx, req)
}

func (m *Manager) ManageMailSecurity(ctx context.Context, nodeID string, req *agentv1.ManageMailSecurityRequest) (*agentv1.ManageMailSecurityResponse, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, opCallTimeout)
	defer cancel()
	return cl.ManageMailSecurity(cctx, req)
}

func (m *Manager) ManagePhpMyAdmin(ctx context.Context, nodeID string, req *agentv1.ManagePhpMyAdminRequest) (*agentv1.ManagePhpMyAdminResponse, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, opCallTimeout)
	defer cancel()
	return cl.ManagePhpMyAdmin(cctx, req)
}

// SyncDNSCluster propagates secondary BIND9 cluster peers and notifies zones on ready DNS nodes.
func (m *Manager) SyncDNSCluster(ctx context.Context, peers []dnszone.ClusterPeer, origins []string) (string, error) {
	nodesList, err := m.db.EnrolledNodes(ctx)
	if err != nil {
		return "", err
	}
	pbPeers := make([]*agentv1.DNSClusterPeerSpec, 0, len(peers))
	for _, p := range peers {
		pbPeers = append(pbPeers, &agentv1.DNSClusterPeerSpec{
			Id: p.ID, Name: p.Name, Ipv4: p.IPv4, Port: uint32(p.Port),
			TsigKeyName: p.TSIGName, TsigAlgo: p.TSIGAlgo, Enabled: p.Enabled,
		})
	}
	req := &agentv1.SyncDNSClusterRequest{Peers: pbPeers, Origins: origins}
	var lastConf string
	var errs []error
	for _, n := range nodesList {
		if n.Status != "ready" {
			continue
		}
		cl, err := m.client(n)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Hostname, err))
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, opCallTimeout)
		resp, serr := cl.SyncDNSCluster(cctx, req)
		cancel()
		if serr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Hostname, serr))
		} else if resp != nil {
			lastConf = resp.GetRenderedConf()
		}
	}
	return lastConf, errors.Join(errs...)
}

func (m *Manager) controlNodeClient(ctx context.Context) (agentv1.NodeAgentClient, error) {
	list, err := m.db.EnrolledNodes(ctx)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, errors.New("no enrolled node agent found")
	}
	// Prefer local UDS master agent first, then any ready node, else first enrolled node.
	var picked *paneldb.EnrolledNode
	for i := range list {
		n := &list[i]
		if n.Status == "ready" && strings.HasPrefix(n.Endpoint, "unix://") {
			picked = n
			break
		}
		if picked == nil && n.Status == "ready" {
			picked = n
		}
	}
	if picked == nil {
		picked = &list[0]
	}
	return m.client(*picked)
}

func (m *Manager) GetUpdateStatus(ctx context.Context) (*agentv1.GetUpdateStatusResponse, error) {
	cl, err := m.controlNodeClient(ctx)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return cl.GetUpdateStatus(cctx, &agentv1.GetUpdateStatusRequest{})
}

func (m *Manager) SetUpdateChannel(ctx context.Context, channel agentv1.UpdateChannel) (*agentv1.SetUpdateChannelResponse, error) {
	cl, err := m.controlNodeClient(ctx)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, opCallTimeout)
	defer cancel()
	return cl.SetUpdateChannel(cctx, &agentv1.SetUpdateChannelRequest{Channel: channel})
}

func (m *Manager) SetUpdatePolicy(ctx context.Context, policy string) (*agentv1.SetUpdatePolicyResponse, error) {
	cl, err := m.controlNodeClient(ctx)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, opCallTimeout)
	defer cancel()
	return cl.SetUpdatePolicy(cctx, &agentv1.SetUpdatePolicyRequest{Policy: policy})
}

func (m *Manager) ApplySystemUpdate(ctx context.Context, channel agentv1.UpdateChannel, scope string) (*agentv1.ApplySystemUpdateResponse, error) {
	cl, err := m.controlNodeClient(ctx)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return cl.ApplySystemUpdate(cctx, &agentv1.ApplySystemUpdateRequest{Channel: channel, Scope: scope})
}
