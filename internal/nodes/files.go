package nodes

import (
	"context"
	"errors"
	"io"
	"time"

	"google.golang.org/grpc"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
)

const fileCallTimeout = 30 * time.Second

func callFileRPC[Req, Resp any](
	ctx context.Context, m *Manager, nodeID string, req Req,
	fn func(agentv1.NodeAgentClient, context.Context, Req, ...grpc.CallOption) (Resp, error),
) (Resp, error) {
	var zero Resp
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return zero, err
	}
	cctx, cancel := context.WithTimeout(ctx, fileCallTimeout)
	defer cancel()
	return fn(cl, cctx, req)
}

func (m *Manager) ListFiles(ctx context.Context, nodeID string, req *agentv1.ListFilesRequest) (*agentv1.ListFilesResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.ListFiles)
}

func (m *Manager) ReadFile(ctx context.Context, nodeID string, req *agentv1.ReadFileRequest) (*agentv1.ReadFileResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.ReadFile)
}

func (m *Manager) WriteFile(ctx context.Context, nodeID string, req *agentv1.WriteFileRequest) (*agentv1.WriteFileResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.WriteFile)
}

func (m *Manager) CreateFileEntry(ctx context.Context, nodeID string, req *agentv1.CreateFileEntryRequest) (*agentv1.CreateFileEntryResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.CreateFileEntry)
}

func (m *Manager) RenameFileEntry(ctx context.Context, nodeID string, req *agentv1.RenameFileEntryRequest) (*agentv1.RenameFileEntryResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.RenameFileEntry)
}

func (m *Manager) CopyFileEntry(ctx context.Context, nodeID string, req *agentv1.CopyFileEntryRequest) (*agentv1.CopyFileEntryResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.CopyFileEntry)
}

func (m *Manager) DeleteFileEntry(ctx context.Context, nodeID string, req *agentv1.DeleteFileEntryRequest) (*agentv1.DeleteFileEntryResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.DeleteFileEntry)
}

func (m *Manager) ChmodFileEntry(ctx context.Context, nodeID string, req *agentv1.ChmodFileEntryRequest) (*agentv1.ChmodFileEntryResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.ChmodFileEntry)
}

func (m *Manager) ExtractArchive(ctx context.Context, nodeID string, req *agentv1.ExtractArchiveRequest) (*agentv1.ExtractArchiveResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.ExtractArchive)
}

func (m *Manager) CompressFiles(ctx context.Context, nodeID string, req *agentv1.CompressFilesRequest) (*agentv1.CompressFilesResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.CompressFiles)
}

func (m *Manager) RepairFilePermissions(ctx context.Context, nodeID string, req *agentv1.RepairPermissionsRequest) (*agentv1.RepairPermissionsResponse, error) {
	return callFileRPC(ctx, m, nodeID, req, agentv1.NodeAgentClient.RepairFilePermissions)
}

// UploadFile streams a file from r to nodeID's tenant home via the node agent.
func (m *Manager) UploadFile(ctx context.Context, nodeID string, meta *agentv1.UploadFileMeta, r io.Reader) (*agentv1.UploadFileResponse, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	stream, err := cl.UploadFile(cctx)
	if err != nil {
		return nil, err
	}
	if err := stream.Send(&agentv1.UploadFileRequest{Part: &agentv1.UploadFileRequest_Meta{Meta: meta}}); err != nil {
		return nil, err
	}
	buf := make([]byte, 256<<10)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			if err := stream.Send(&agentv1.UploadFileRequest{Part: &agentv1.UploadFileRequest_Data{Data: chunk}}); err != nil {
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

func recvFileChunks(stream interface {
	Recv() (*agentv1.FileChunk, error)
}, w io.Writer) (string, int64, error) {
	var filename string
	var total, written int64
	for {
		chunk, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			if total == 0 {
				total = written
			}
			return filename, total, nil
		}
		if err != nil {
			return filename, written, err
		}
		if filename == "" {
			filename = chunk.GetFilename()
			total = chunk.GetTotalSize()
		}
		if len(chunk.GetData()) > 0 {
			n, werr := w.Write(chunk.GetData())
			written += int64(n)
			if werr != nil {
				return filename, written, werr
			}
		}
	}
}

// DownloadFile streams a file from nodeID's tenant home into w.
func (m *Manager) DownloadFile(ctx context.Context, nodeID string, req *agentv1.DownloadFileRequest, w io.Writer) (string, int64, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return "", 0, err
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	stream, err := cl.DownloadFile(cctx, req)
	if err != nil {
		return "", 0, err
	}
	return recvFileChunks(stream, w)
}
