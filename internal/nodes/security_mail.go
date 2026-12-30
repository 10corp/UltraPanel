package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
)

func (m *Manager) ScanMalware(ctx context.Context, nodeID string, req *agentv1.ScanMalwareRequest) (*agentv1.ScanMalwareResponse, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	return cl.ScanMalware(cctx, req)
}

func (m *Manager) QuarantineFile(ctx context.Context, nodeID string, req *agentv1.QuarantineFileRequest) (*agentv1.QuarantineFileResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.QuarantineFile)
}

func (m *Manager) ScanTenantDocroot(ctx context.Context, nodeID string, req *agentv1.ScanTenantDocrootRequest) (*agentv1.ScanTenantDocrootResponse, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 130*time.Second)
	defer cancel()
	return cl.ScanTenantDocroot(cctx, req)
}

func (m *Manager) QuarantineIncidentFile(ctx context.Context, nodeID string, req *agentv1.QuarantineIncidentFileRequest) (*agentv1.QuarantineIncidentFileResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.QuarantineIncidentFile)
}

// StartIMapMigration starts an async IMAP-to-Maildir migration job on a mail node.
func (m *Manager) StartIMapMigration(ctx context.Context, nodeID, jobID, host string, port int, useTLS bool, srcUser, password, destAddr string) error {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return err
	}
	sec, _ := json.Marshal(map[string]string{"password": password})
	tlsFlag := "true"
	if !useTLS {
		tlsFlag = "false"
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := cl.RunJob(cctx, &agentv1.RunJobRequest{
		JobId: jobID,
		Kind:  "imap-migrate",
		Params: map[string]string{
			"source_host":  host,
			"source_port":  fmt.Sprintf("%d", port),
			"source_tls":   tlsFlag,
			"source_user":  srcUser,
			"dest_address": destAddr,
		},
		Secret: sec,
	})
	if err != nil {
		return err
	}
	if !resp.GetAccepted() {
		return errors.New(resp.GetMessage())
	}
	return nil
}

// GetIMapMigrationJob polls an IMAP migration job on nodeID.
func (m *Manager) GetIMapMigrationJob(ctx context.Context, nodeID, jobID string) (*agentv1.JobProgress, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return cl.GetJob(cctx, &agentv1.GetJobRequest{JobId: jobID})
}
