package nodes

import (
	"context"
	"errors"
	"io"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
)

func (m *Manager) ListDatabaseTables(ctx context.Context, nodeID string, req *agentv1.ListDatabaseTablesRequest) (*agentv1.ListDatabaseTablesResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.ListDatabaseTables)
}

func (m *Manager) RunDatabaseQuery(ctx context.Context, nodeID string, req *agentv1.RunDatabaseQueryRequest) (*agentv1.RunDatabaseQueryResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.RunDatabaseQuery)
}

func (m *Manager) ImportDatabaseSQL(ctx context.Context, nodeID string, meta *agentv1.ImportDatabaseMeta, r io.Reader) (*agentv1.ImportDatabaseSQLResponse, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	stream, err := cl.ImportDatabaseSQL(cctx)
	if err != nil {
		return nil, err
	}
	if err := stream.Send(&agentv1.ImportDatabaseSQLRequest{Part: &agentv1.ImportDatabaseSQLRequest_Meta{Meta: meta}}); err != nil {
		return nil, err
	}
	buf := make([]byte, 256<<10)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			if err := stream.Send(&agentv1.ImportDatabaseSQLRequest{Part: &agentv1.ImportDatabaseSQLRequest_Data{Data: chunk}}); err != nil {
				return nil, err
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
	}
	return stream.CloseAndRecv()
}

func (m *Manager) ExportDatabaseSQL(ctx context.Context, nodeID string, req *agentv1.ExportDatabaseSQLRequest, w io.Writer) (string, int64, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return "", 0, err
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	stream, err := cl.ExportDatabaseSQL(cctx, req)
	if err != nil {
		return "", 0, err
	}
	return recvFileChunks(stream, w)
}
