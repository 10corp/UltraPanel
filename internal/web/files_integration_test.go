//go:build integration

package web

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/agent"
	"github.com/10corp/ultrapanel/internal/auth"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

var testFiles FileClient

type testFileProxy struct{}

func (testFileProxy) backend() (FileClient, error) {
	if testFiles == nil {
		return nil, status.Error(codes.FailedPrecondition, "no file manager in this test")
	}
	return testFiles, nil
}
func (p testFileProxy) ListFiles(ctx context.Context, nodeID string, req *agentv1.ListFilesRequest) (*agentv1.ListFilesResponse, error) {
	b, err := p.backend()
	if err != nil {
		return nil, err
	}
	return b.ListFiles(ctx, nodeID, req)
}
func (p testFileProxy) ReadFile(ctx context.Context, nodeID string, req *agentv1.ReadFileRequest) (*agentv1.ReadFileResponse, error) {
	b, err := p.backend()
	if err != nil {
		return nil, err
	}
	return b.ReadFile(ctx, nodeID, req)
}
func (p testFileProxy) WriteFile(ctx context.Context, nodeID string, req *agentv1.WriteFileRequest) (*agentv1.WriteFileResponse, error) {
	b, err := p.backend()
	if err != nil {
		return nil, err
	}
	return b.WriteFile(ctx, nodeID, req)
}
func (p testFileProxy) CreateFileEntry(ctx context.Context, nodeID string, req *agentv1.CreateFileEntryRequest) (*agentv1.CreateFileEntryResponse, error) {
	b, err := p.backend()
	if err != nil {
		return nil, err
	}
	return b.CreateFileEntry(ctx, nodeID, req)
}
func (p testFileProxy) RenameFileEntry(ctx context.Context, nodeID string, req *agentv1.RenameFileEntryRequest) (*agentv1.RenameFileEntryResponse, error) {
	b, err := p.backend()
	if err != nil {
		return nil, err
	}
	return b.RenameFileEntry(ctx, nodeID, req)
}
func (p testFileProxy) CopyFileEntry(ctx context.Context, nodeID string, req *agentv1.CopyFileEntryRequest) (*agentv1.CopyFileEntryResponse, error) {
	b, err := p.backend()
	if err != nil {
		return nil, err
	}
	return b.CopyFileEntry(ctx, nodeID, req)
}
func (p testFileProxy) DeleteFileEntry(ctx context.Context, nodeID string, req *agentv1.DeleteFileEntryRequest) (*agentv1.DeleteFileEntryResponse, error) {
	b, err := p.backend()
	if err != nil {
		return nil, err
	}
	return b.DeleteFileEntry(ctx, nodeID, req)
}
func (p testFileProxy) ChmodFileEntry(ctx context.Context, nodeID string, req *agentv1.ChmodFileEntryRequest) (*agentv1.ChmodFileEntryResponse, error) {
	b, err := p.backend()
	if err != nil {
		return nil, err
	}
	return b.ChmodFileEntry(ctx, nodeID, req)
}
func (p testFileProxy) ExtractArchive(ctx context.Context, nodeID string, req *agentv1.ExtractArchiveRequest) (*agentv1.ExtractArchiveResponse, error) {
	b, err := p.backend()
	if err != nil {
		return nil, err
	}
	return b.ExtractArchive(ctx, nodeID, req)
}
func (p testFileProxy) CompressFiles(ctx context.Context, nodeID string, req *agentv1.CompressFilesRequest) (*agentv1.CompressFilesResponse, error) {
	b, err := p.backend()
	if err != nil {
		return nil, err
	}
	return b.CompressFiles(ctx, nodeID, req)
}
func (p testFileProxy) UploadFile(ctx context.Context, nodeID string, meta *agentv1.UploadFileMeta, r io.Reader) (*agentv1.UploadFileResponse, error) {
	b, err := p.backend()
	if err != nil {
		return nil, err
	}
	return b.UploadFile(ctx, nodeID, meta, r)
}
func (p testFileProxy) DownloadFile(ctx context.Context, nodeID string, req *agentv1.DownloadFileRequest, w io.Writer) (string, int64, error) {
	b, err := p.backend()
	if err != nil {
		return "", 0, err
	}
	return b.DownloadFile(ctx, nodeID, req, w)
}
func (p testFileProxy) RepairFilePermissions(ctx context.Context, nodeID string, req *agentv1.RepairPermissionsRequest) (*agentv1.RepairPermissionsResponse, error) {
	b, err := p.backend()
	if err != nil {
		return nil, err
	}
	return b.RepairFilePermissions(ctx, nodeID, req)
}

type directFileBackend struct{ fm *agent.FileManager }

func (d directFileBackend) ListFiles(_ context.Context, _ string, r *agentv1.ListFilesRequest) (*agentv1.ListFilesResponse, error) {
	return d.fm.List(r)
}
func (d directFileBackend) ReadFile(_ context.Context, _ string, r *agentv1.ReadFileRequest) (*agentv1.ReadFileResponse, error) {
	return d.fm.Read(r)
}
func (d directFileBackend) WriteFile(_ context.Context, _ string, r *agentv1.WriteFileRequest) (*agentv1.WriteFileResponse, error) {
	return d.fm.Write(r)
}
func (d directFileBackend) CreateFileEntry(_ context.Context, _ string, r *agentv1.CreateFileEntryRequest) (*agentv1.CreateFileEntryResponse, error) {
	return d.fm.Create(r)
}
func (d directFileBackend) RenameFileEntry(_ context.Context, _ string, r *agentv1.RenameFileEntryRequest) (*agentv1.RenameFileEntryResponse, error) {
	return d.fm.Rename(r)
}
func (d directFileBackend) CopyFileEntry(_ context.Context, _ string, r *agentv1.CopyFileEntryRequest) (*agentv1.CopyFileEntryResponse, error) {
	return d.fm.Copy(r)
}
func (d directFileBackend) DeleteFileEntry(_ context.Context, _ string, r *agentv1.DeleteFileEntryRequest) (*agentv1.DeleteFileEntryResponse, error) {
	return d.fm.Delete(r)
}
func (d directFileBackend) ChmodFileEntry(_ context.Context, _ string, r *agentv1.ChmodFileEntryRequest) (*agentv1.ChmodFileEntryResponse, error) {
	return d.fm.Chmod(r)
}
func (d directFileBackend) ExtractArchive(_ context.Context, _ string, r *agentv1.ExtractArchiveRequest) (*agentv1.ExtractArchiveResponse, error) {
	return d.fm.Extract(r)
}
func (d directFileBackend) CompressFiles(_ context.Context, _ string, r *agentv1.CompressFilesRequest) (*agentv1.CompressFilesResponse, error) {
	return d.fm.Compress(r)
}
func (d directFileBackend) UploadFile(_ context.Context, _ string, meta *agentv1.UploadFileMeta, r io.Reader) (*agentv1.UploadFileResponse, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	target := meta.Filename
	if meta.Dir != "" && meta.Dir != "." {
		target = meta.Dir + "/" + meta.Filename
	}
	wr, err := d.fm.Write(&agentv1.WriteFileRequest{UnixUid: meta.UnixUid, Path: target, Content: data, CreateOnly: !meta.Overwrite})
	if err != nil {
		return nil, err
	}
	return &agentv1.UploadFileResponse{Path: wr.Path, Size: wr.Size}, nil
}
func (d directFileBackend) DownloadFile(_ context.Context, _ string, r *agentv1.DownloadFileRequest, w io.Writer) (string, int64, error) {
	rf, err := d.fm.Read(&agentv1.ReadFileRequest{UnixUid: r.UnixUid, Path: r.Path, MaxBytes: 2 << 20})
	if err != nil {
		return "", 0, err
	}
	n, err := w.Write(rf.Content)
	return filepath.Base(r.Path), int64(n), err
}
func (d directFileBackend) RepairFilePermissions(_ context.Context, _ string, r *agentv1.RepairPermissionsRequest) (*agentv1.RepairPermissionsResponse, error) {
	return d.fm.RepairPermissions(r)
}

func TestIntegrationFiles(t *testing.T) {
	db, srv := setup(t)
	root := t.TempDir()
	testFiles = directFileBackend{fm: &agent.FileManager{Root: root}}
	t.Cleanup(func() { testFiles = nil })

	ctx := context.Background()
	hash, _ := auth.HashPassword("files-admin-pass-0")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	if err != nil {
		t.Fatal(err)
	}
	nodeID, _, err := db.AddNode(ctx, "web1.example.net", "127.0.0.1:7443", []string{"web", "db"}, adminID, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.Pool.Exec(ctx, `UPDATE nodes SET status = 'ready' WHERE id = $1`, nodeID)

	var defaultFS string
	if err := db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&defaultFS); err != nil {
		t.Fatal(err)
	}
	var noFileFS string
	if err := db.Pool.QueryRow(ctx, `INSERT INTO feature_sets (name, features) VALUES ('nofile', ARRAY['domains']) RETURNING id::text`).Scan(&noFileFS); err != nil {
		t.Fatal(err)
	}
	var stdPlan, basicPlan string
	_ = db.Pool.QueryRow(ctx, `INSERT INTO plans (name, feature_set_id, disk_mb, cpu_millicores, memory_mb, max_domains, max_databases)
		VALUES ('Std', $1, 10240, 1000, 1024, 3, 5) RETURNING id::text`, defaultFS).Scan(&stdPlan)
	_ = db.Pool.QueryRow(ctx, `INSERT INTO plans (name, feature_set_id, disk_mb, cpu_millicores, memory_mb, max_domains, max_databases)
		VALUES ('Basic', $1, 1024, 500, 512, 1, 0) RETURNING id::text`, noFileFS).Scan(&basicPlan)

	passAlice, _ := auth.HashPassword("alice-pass-1234")
	_, aliceUID, err := db.CreateAccount(ctx, paneldb.AccountInput{
		Username: "alice", Email: "alice@example.net", PasswordHash: passAlice,
		PlanID: stdPlan, NodeID: nodeID, WebServer: "nginx",
	})
	if err != nil {
		t.Fatal(err)
	}
	passBob, _ := auth.HashPassword("bob-pass-123456")
	_, _, err = db.CreateAccount(ctx, paneldb.AccountInput{
		Username: "bob", Email: "bob@example.net", PasswordHash: passBob,
		PlanID: basicPlan, NodeID: nodeID, WebServer: "nginx",
	})
	if err != nil {
		t.Fatal(err)
	}

	aliceDir := filepath.Join(root, strconv.Itoa(aliceUID), "public_html")
	if err := os.MkdirAll(aliceDir, 0o755); err != nil {
		t.Fatal(err)
	}

	alice := newClient(t, srv.URL)
	if code, _ := alice.post("/login", url.Values{"username": {"alice"}, "password": {"alice-pass-1234"}}, nil); code != 200 {
		t.Fatal("alice login failed")
	}
	code, body := alice.get("/my/files?path=public_html")
	if code != 200 || !strings.Contains(body, "/my/files/upload") {
		t.Fatalf("alice GET /my/files → %d", code)
	}
	csrf := first(t, reCSRF, body)

	// Upload via multipart form (verifies multipart CSRF + FileManager upload)
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	_ = mw.WriteField("csrf_token", csrf)
	_ = mw.WriteField("dir", "public_html")
	_ = mw.WriteField("overwrite", "on")
	fw, _ := mw.CreateFormFile("file", "hello.txt")
	_, _ = fw.Write([]byte("from-upload"))
	_ = mw.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/my/files/upload", &mp)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := alice.c.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("upload → %v, err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// Customer without filemanager feature is blocked (403)
	bob := newClient(t, srv.URL)
	bob.post("/login", url.Values{"username": {"bob"}, "password": {"bob-pass-123456"}}, nil)
	if code, _ := bob.get("/my/files"); code != 403 {
		t.Fatalf("bob GET /my/files → %d, want 403", code)
	}
}
