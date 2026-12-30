package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
)

func runWorkerOnce(t *testing.T, root string, pinnedUID uint32, op string, req proto.Message) fsWorkerResp {
	t.Helper()
	payload, err := protojson.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var in, out bytes.Buffer
	if err := writeFrame(&in, fsWorkerReq{Op: op, Payload: payload}); err != nil {
		t.Fatal(err)
	}
	if err := RunFSWorker(root, pinnedUID, &in, &out); err != nil {
		t.Fatal(err)
	}
	var resp fsWorkerResp
	if err := readFrame(&out, &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestBuildFSWorkerCmd(t *testing.T) {
	cmd := buildFSWorkerCmd(context.Background(), "/usr/local/bin/panel-agent", 100042, "/srv/tenants")
	wantArgs := []string{"/usr/local/bin/panel-agent", "fs-worker", "-root", "/srv/tenants", "-uid", "100042"}
	if !slices.Equal(cmd.Args, wantArgs) {
		t.Fatalf("Args = %v, want %v", cmd.Args, wantArgs)
	}
	if len(cmd.Env) != 0 {
		t.Fatalf("Env = %v, want empty scrubbed environment", cmd.Env)
	}
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.Pdeathsig != syscall.SIGTERM || !cmd.SysProcAttr.Setpgid {
		t.Fatalf("SysProcAttr = %+v, want Pdeathsig=SIGTERM and Setpgid=true", cmd.SysProcAttr)
	}
	if os.Geteuid() == 0 {
		cred := cmd.SysProcAttr.Credential
		if cred == nil || cred.Uid != 100042 || cred.Gid != 100042 || !slices.Equal(cred.Groups, []uint32{100042}) {
			t.Fatalf("Credential = %+v, want uid/gid/groups 100042", cred)
		}
	}
}

func TestFSWorkerRoundTripAndPinning(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "100001")
	if err := os.MkdirAll(filepath.Join(home, "public_html"), 0o755); err != nil {
		t.Fatal(err)
	}
	uid := uint32(100001)

	// Reject invalid pinned UID
	resp := runWorkerOnce(t, root, 999, "list", &agentv1.ListFilesRequest{UnixUid: 999})
	if codes.Code(resp.ErrCode) != codes.InvalidArgument {
		t.Fatalf("invalid uid code = %v, want InvalidArgument", codes.Code(resp.ErrCode))
	}

	// Reject cross-tenant UID mismatch
	resp = runWorkerOnce(t, root, uid, "list", &agentv1.ListFilesRequest{UnixUid: 100002})
	if codes.Code(resp.ErrCode) != codes.PermissionDenied {
		t.Fatalf("cross-tenant code = %v, want PermissionDenied", codes.Code(resp.ErrCode))
	}

	// Write -> Read -> List -> Upload -> Download -> Delete
	resp = runWorkerOnce(t, root, uid, "write", &agentv1.WriteFileRequest{
		UnixUid: uid, Path: "public_html/hello.txt", Content: []byte("isolated-worker"), CreateOnly: true,
	})
	if resp.ErrCode != 0 {
		t.Fatalf("write err = %d %s", resp.ErrCode, resp.ErrMsg)
	}

	resp = runWorkerOnce(t, root, uid, "read", &agentv1.ReadFileRequest{UnixUid: uid, Path: "public_html/hello.txt"})
	if resp.ErrCode != 0 {
		t.Fatalf("read err = %d %s", resp.ErrCode, resp.ErrMsg)
	}
	var rf agentv1.ReadFileResponse
	if err := protojson.Unmarshal(resp.Payload, &rf); err != nil {
		t.Fatal(err)
	}
	if string(rf.Content) != "isolated-worker" {
		t.Fatalf("read content = %q, want isolated-worker", rf.Content)
	}

	// Upload stream over frames
	metaPayload, err := protojson.Marshal(&agentv1.UploadFileRequest{
		Part: &agentv1.UploadFileRequest_Meta{
			Meta: &agentv1.UploadFileMeta{UnixUid: uid, Dir: "public_html", Filename: "up.txt", TotalSize: 9, Overwrite: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var uIn, uOut bytes.Buffer
	_ = writeFrame(&uIn, fsWorkerReq{Op: "upload", Payload: metaPayload})
	_ = writeFrame(&uIn, fsWorkerReq{Op: "chunk", Chunk: []byte("chunk")})
	_ = writeFrame(&uIn, fsWorkerReq{Op: "chunk", Chunk: []byte("data")})
	_ = writeFrame(&uIn, fsWorkerReq{Op: "eof", EOF: true})
	if err := RunFSWorker(root, uid, &uIn, &uOut); err != nil {
		t.Fatal(err)
	}
	var uResp fsWorkerResp
	if err := readFrame(&uOut, &uResp); err != nil || uResp.ErrCode != 0 {
		t.Fatalf("upload resp = %+v, err=%v", uResp, err)
	}
	gotUp, err := os.ReadFile(filepath.Join(home, "public_html/up.txt"))
	if err != nil || string(gotUp) != "chunkdata" {
		t.Fatalf("uploaded = %q, err=%v", gotUp, err)
	}

	// Download stream over frames
	dlPayload, err := protojson.Marshal(&agentv1.DownloadFileRequest{UnixUid: uid, Path: "public_html/up.txt"})
	if err != nil {
		t.Fatal(err)
	}
	var dIn, dOut bytes.Buffer
	_ = writeFrame(&dIn, fsWorkerReq{Op: "download", Payload: dlPayload})
	if err := RunFSWorker(root, uid, &dIn, &dOut); err != nil {
		t.Fatal(err)
	}
	var downloaded []byte
	for {
		var dr fsWorkerResp
		if err := readFrame(&dOut, &dr); err != nil {
			t.Fatalf("read download frame: %v", err)
		}
		if dr.ErrCode != 0 {
			t.Fatalf("download error frame: %d %s", dr.ErrCode, dr.ErrMsg)
		}
		if dr.Done {
			break
		}
		var chunk agentv1.FileChunk
		if err := protojson.Unmarshal(dr.Payload, &chunk); err != nil {
			t.Fatal(err)
		}
		downloaded = append(downloaded, chunk.Data...)
	}
	if string(downloaded) != "chunkdata" {
		t.Fatalf("downloaded = %q, want chunkdata", downloaded)
	}

	// Reject unknown op
	resp = runWorkerOnce(t, root, uid, "shell", &agentv1.ListFilesRequest{UnixUid: uid})
	if codes.Code(resp.ErrCode) != codes.Unimplemented {
		t.Fatalf("unknown op code = %v, want Unimplemented", codes.Code(resp.ErrCode))
	}
}

func TestFileManagerRejectsHardlinks(t *testing.T) {
	fm, home := newTestFileManager(t)
	uid := uint32(100001)
	orig := filepath.Join(home, "public_html/index.php")
	hl := filepath.Join(home, "public_html/hardlink.php")
	if err := os.Link(orig, hl); err != nil {
		t.Fatal(err)
	}
	_, err := fm.Write(&agentv1.WriteFileRequest{UnixUid: uid, Path: "public_html/hardlink.php", Content: []byte("pwn")})
	wantCode(t, err, codes.PermissionDenied)

	_, err = fm.Chmod(&agentv1.ChmodFileEntryRequest{UnixUid: uid, Path: "public_html/hardlink.php", Mode: 0o600})
	wantCode(t, err, codes.PermissionDenied)
}
