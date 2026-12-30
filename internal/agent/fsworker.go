package agent

import (
	"archive/tar"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
)

const (
	// maxFSWorkerFrame bounds a single length-prefixed JSON frame between
	// panel-agent and the dropped-privilege fs-worker child process.
	maxFSWorkerFrame = 8 << 20 // 8 MiB (covers base64 2 MiB Read/Write payloads)
	fsWorkerTimeout  = 2 * time.Minute
	fsStreamTimeout  = 10 * time.Minute
)

// fsWorkerReq is one framed request sent from panel-agent to fs-worker over stdin.
type fsWorkerReq struct {
	Op      string          `json:"op"`
	Payload json.RawMessage `json:"payload,omitempty"`
	Chunk   []byte          `json:"chunk,omitempty"`
	EOF     bool            `json:"eof,omitempty"`
}

// fsWorkerResp is one framed response sent from fs-worker to panel-agent over stdout.
type fsWorkerResp struct {
	Done    bool            `json:"done,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
	Chunk   []byte          `json:"chunk,omitempty"`
	ErrCode uint32          `json:"err_code,omitempty"`
	ErrMsg  string          `json:"err_msg,omitempty"`
}

func writeFrame(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxFSWorkerFrame {
		return status.Errorf(codes.ResourceExhausted, "fs-worker frame exceeds %d bytes", maxFSWorkerFrame)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func readFrame(r io.Reader, dst any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxFSWorkerFrame {
		return status.Errorf(codes.InvalidArgument, "fs-worker frame length %d exceeds limit", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, dst)
}

func respFromErr(err error) fsWorkerResp {
	if err == nil {
		return fsWorkerResp{Done: true}
	}
	st, ok := status.FromError(err)
	if !ok {
		return fsWorkerResp{Done: true, ErrCode: uint32(codes.Internal), ErrMsg: err.Error()}
	}
	return fsWorkerResp{Done: true, ErrCode: uint32(st.Code()), ErrMsg: st.Message()}
}

func errFromResp(resp fsWorkerResp) error {
	if resp.ErrCode == 0 && resp.ErrMsg == "" {
		return nil
	}
	c := codes.Code(resp.ErrCode)
	if c == codes.OK {
		c = codes.Internal
	}
	return status.Error(c, resp.ErrMsg)
}

func (m *FileManager) shouldDrop() bool {
	return m != nil && m.DropPrivileges && !m.DryRun
}

// buildFSWorkerCmd creates the unprivileged child command for a single tenant UID.
// When running as root (production panel-agent), SysProcAttr.Credential drops
// UID, GID, and supplementary groups strictly to the tenant's unix_uid before
// execve runs. Environment is completely scrubbed so no panel secrets leak.
func buildFSWorkerCmd(ctx context.Context, exe string, uid uint32, root string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, exe, "fs-worker", "-root", root, "-uid", strconv.FormatUint(uint64(uid), 10))
	cmd.Env = []string{}
	attr := &syscall.SysProcAttr{
		Pdeathsig: syscall.SIGTERM,
		Setpgid:   true,
	}
	if os.Geteuid() == 0 {
		attr.Credential = &syscall.Credential{
			Uid:    uid,
			Gid:    uid,
			Groups: []uint32{uid},
		}
	}
	cmd.SysProcAttr = attr
	return cmd
}

func (m *FileManager) workerExecutable() (string, error) {
	if m.WorkerExe != "" {
		return m.WorkerExe, nil
	}
	return os.Executable()
}

func (m *FileManager) startWorker(ctx context.Context, uid uint32) (*exec.Cmd, io.WriteCloser, io.ReadCloser, error) {
	if uid < minFileTenantUID {
		return nil, nil, nil, status.Errorf(codes.InvalidArgument, "unix_uid must be >= %d", minFileTenantUID)
	}
	if m.Root == "" {
		return nil, nil, nil, status.Error(codes.FailedPrecondition, "file manager root is not configured")
	}
	exe, err := m.workerExecutable()
	if err != nil {
		return nil, nil, nil, status.Errorf(codes.Internal, "resolve fs-worker binary: %v", err)
	}
	cmd := buildFSWorkerCmd(ctx, exe, uid, m.Root)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, nil, status.Errorf(codes.Internal, "fs-worker stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, nil, nil, status.Errorf(codes.Internal, "fs-worker stdout pipe: %v", err)
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, nil, nil, status.Errorf(codes.Internal, "start fs-worker: %v", err)
	}
	return cmd, stdin, stdout, nil
}

func (m *FileManager) callWorker(uid uint32, op string, req proto.Message, resp proto.Message) error {
	ctx, cancel := context.WithTimeout(context.Background(), fsWorkerTimeout)
	defer cancel()

	payload, err := protojson.Marshal(req)
	if err != nil {
		return status.Errorf(codes.Internal, "marshal %s request: %v", op, err)
	}

	cmd, stdin, stdout, err := m.startWorker(ctx, uid)
	if err != nil {
		return err
	}
	defer func() {
		cancel()
		_ = stdin.Close()
		_ = stdout.Close()
		_ = cmd.Wait()
	}()

	if err := writeFrame(stdin, fsWorkerReq{Op: op, Payload: payload}); err != nil {
		return status.Errorf(codes.Internal, "send %s to fs-worker: %v", op, err)
	}
	_ = stdin.Close()

	var wr fsWorkerResp
	if err := readFrame(stdout, &wr); err != nil {
		return status.Errorf(codes.Internal, "read %s from fs-worker: %v", op, err)
	}
	if err := errFromResp(wr); err != nil {
		return err
	}
	if resp != nil && len(wr.Payload) > 0 {
		if err := protojson.Unmarshal(wr.Payload, resp); err != nil {
			return status.Errorf(codes.Internal, "unmarshal %s response: %v", op, err)
		}
	}
	return nil
}

func (m *FileManager) uploadViaWorker(first *agentv1.UploadFileRequest, stream agentv1.NodeAgent_UploadFileServer) error {
	meta := first.GetMeta()
	if meta == nil {
		return status.Error(codes.InvalidArgument, "upload metadata must be sent first")
	}
	parentCtx := stream.Context()
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, fsStreamTimeout)
	defer cancel()

	cmd, stdin, stdout, err := m.startWorker(ctx, meta.GetUnixUid())
	if err != nil {
		return err
	}
	defer func() {
		cancel()
		_ = stdin.Close()
		_ = stdout.Close()
		_ = cmd.Wait()
	}()

	payload, err := protojson.Marshal(first)
	if err != nil {
		return status.Errorf(codes.Internal, "marshal upload meta: %v", err)
	}
	if err := writeFrame(stdin, fsWorkerReq{Op: "upload", Payload: payload}); err != nil {
		return status.Errorf(codes.Internal, "send upload meta to fs-worker: %v", err)
	}
	for {
		msg, rerr := stream.Recv()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return mapFileErr(rerr)
		}
		if err := writeFrame(stdin, fsWorkerReq{Op: "chunk", Chunk: msg.GetData()}); err != nil {
			break
		}
	}
	_ = writeFrame(stdin, fsWorkerReq{Op: "eof", EOF: true})
	_ = stdin.Close()

	var wr fsWorkerResp
	if err := readFrame(stdout, &wr); err != nil {
		return status.Errorf(codes.Internal, "read upload response from fs-worker: %v", err)
	}
	if err := errFromResp(wr); err != nil {
		return err
	}
	var out agentv1.UploadFileResponse
	if len(wr.Payload) > 0 {
		if err := protojson.Unmarshal(wr.Payload, &out); err != nil {
			return status.Errorf(codes.Internal, "unmarshal upload response: %v", err)
		}
	}
	return stream.SendAndClose(&out)
}

func (m *FileManager) downloadViaWorker(req *agentv1.DownloadFileRequest, stream agentv1.NodeAgent_DownloadFileServer) error {
	parentCtx := stream.Context()
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, fsStreamTimeout)
	defer cancel()

	cmd, stdin, stdout, err := m.startWorker(ctx, req.GetUnixUid())
	if err != nil {
		return err
	}
	defer func() {
		cancel()
		_ = stdin.Close()
		_ = stdout.Close()
		_ = cmd.Wait()
	}()

	payload, err := protojson.Marshal(req)
	if err != nil {
		return status.Errorf(codes.Internal, "marshal download request: %v", err)
	}
	if err := writeFrame(stdin, fsWorkerReq{Op: "download", Payload: payload}); err != nil {
		return status.Errorf(codes.Internal, "send download request to fs-worker: %v", err)
	}
	_ = stdin.Close()

	for {
		var wr fsWorkerResp
		if err := readFrame(stdout, &wr); err != nil {
			return status.Errorf(codes.Internal, "read download frame from fs-worker: %v", err)
		}
		if wr.ErrCode != 0 || wr.ErrMsg != "" {
			return errFromResp(wr)
		}
		if wr.Done {
			return nil
		}
		var chunk agentv1.FileChunk
		if err := protojson.Unmarshal(wr.Payload, &chunk); err != nil {
			return status.Errorf(codes.Internal, "unmarshal download chunk: %v", err)
		}
		if err := stream.Send(&chunk); err != nil {
			return err
		}
	}
}

func (m *FileManager) quarantineReadViaWorker(ctx context.Context, uid uint32, rel string, maxBytes int64, dst io.Writer) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithTimeout(ctx, fsStreamTimeout)
	defer cancel()

	cmd, stdin, stdout, err := m.startWorker(cctx, uid)
	if err != nil {
		return 0, err
	}
	defer func() {
		cancel()
		_ = stdin.Close()
		_ = stdout.Close()
		_ = cmd.Wait()
	}()

	payload, err := protojson.Marshal(&agentv1.DownloadFileRequest{UnixUid: uid, Path: rel})
	if err != nil {
		return 0, status.Errorf(codes.Internal, "marshal quarantine_read request: %v", err)
	}
	if err := writeFrame(stdin, fsWorkerReq{Op: "quarantine_read", Payload: payload}); err != nil {
		return 0, status.Errorf(codes.Internal, "send quarantine_read to fs-worker: %v", err)
	}
	_ = stdin.Close()

	var total int64
	for {
		var wr fsWorkerResp
		if err := readFrame(stdout, &wr); err != nil {
			return total, status.Errorf(codes.Internal, "read quarantine_read frame from fs-worker: %v", err)
		}
		if wr.ErrCode != 0 || wr.ErrMsg != "" {
			return total, errFromResp(wr)
		}
		if wr.Done {
			return total, nil
		}
		var chunk agentv1.FileChunk
		if err := protojson.Unmarshal(wr.Payload, &chunk); err != nil {
			return total, status.Errorf(codes.Internal, "unmarshal quarantine_read chunk: %v", err)
		}
		total += int64(len(chunk.Data))
		if maxBytes > 0 && total > maxBytes {
			return total, status.Errorf(codes.ResourceExhausted, "file exceeds quarantine size limit (%d bytes)", maxBytes)
		}
		if len(chunk.Data) > 0 {
			if _, werr := dst.Write(chunk.Data); werr != nil {
				return total, status.Error(codes.Internal, "write quarantine vault failed")
			}
		}
	}
}

func (m *FileManager) quarantineUploadViaWorker(ctx context.Context, uid uint32, dirRel, filename string, size int64, src io.Reader) error {
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithTimeout(ctx, fsStreamTimeout)
	defer cancel()

	cmd, stdin, stdout, err := m.startWorker(cctx, uid)
	if err != nil {
		return err
	}
	defer func() {
		cancel()
		_ = stdin.Close()
		_ = stdout.Close()
		_ = cmd.Wait()
	}()

	first := &agentv1.UploadFileRequest{
		Part: &agentv1.UploadFileRequest_Meta{
			Meta: &agentv1.UploadFileMeta{
				UnixUid:   uid,
				Dir:       dirRel,
				Filename:  filename,
				TotalSize: size,
				Overwrite: true,
			},
		},
	}
	payload, err := protojson.Marshal(first)
	if err != nil {
		return status.Errorf(codes.Internal, "marshal upload meta: %v", err)
	}
	if err := writeFrame(stdin, fsWorkerReq{Op: "upload", Payload: payload}); err != nil {
		return status.Errorf(codes.Internal, "send upload meta to fs-worker: %v", err)
	}
	buf := make([]byte, downloadChunkSize)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if err := writeFrame(stdin, fsWorkerReq{Op: "chunk", Chunk: buf[:n]}); err != nil {
				break
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return status.Error(codes.Internal, "read quarantine vault failed")
		}
	}
	_ = writeFrame(stdin, fsWorkerReq{Op: "eof", EOF: true})
	_ = stdin.Close()

	var wr fsWorkerResp
	if err := readFrame(stdout, &wr); err != nil {
		return status.Errorf(codes.Internal, "read upload response from fs-worker: %v", err)
	}
	return errFromResp(wr)
}

func (m *FileManager) backupHomeViaWorker(ctx context.Context, uid uint32, dst io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithTimeout(ctx, fsStreamTimeout)
	defer cancel()

	cmd, stdin, stdout, err := m.startWorker(cctx, uid)
	if err != nil {
		return err
	}
	defer func() {
		cancel()
		_ = stdin.Close()
		_ = stdout.Close()
		_ = cmd.Wait()
	}()

	payload, err := protojson.Marshal(&agentv1.ListFilesRequest{UnixUid: uid})
	if err != nil {
		return status.Errorf(codes.Internal, "marshal backup_home request: %v", err)
	}
	if err := writeFrame(stdin, fsWorkerReq{Op: "backup_home", Payload: payload}); err != nil {
		return status.Errorf(codes.Internal, "send backup_home to fs-worker: %v", err)
	}
	_ = stdin.Close()

	for {
		var wr fsWorkerResp
		if err := readFrame(stdout, &wr); err != nil {
			return status.Errorf(codes.Internal, "read backup_home frame from fs-worker: %v", err)
		}
		if wr.ErrCode != 0 || wr.ErrMsg != "" {
			return errFromResp(wr)
		}
		if len(wr.Chunk) > 0 {
			if _, werr := dst.Write(wr.Chunk); werr != nil {
				return werr
			}
		}
		if wr.Done {
			return nil
		}
	}
}

type workerChunkWriter struct {
	w io.Writer
}

func (c workerChunkWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > downloadChunkSize {
			n = downloadChunkSize
		}
		if err := writeFrame(c.w, fsWorkerResp{Chunk: p[:n]}); err != nil {
			return written, err
		}
		p = p[n:]
		written += n
	}
	return written, nil
}

// RunFSWorker handles one framed request inside the dropped-privilege fs-worker
// process. Every request's unix_uid is verified against the pinned uid so a
// worker started for tenant A can never operate on tenant B.
func RunFSWorker(root string, pinnedUID uint32, r io.Reader, w io.Writer) error {
	if pinnedUID < minFileTenantUID {
		return writeFrame(w, respFromErr(status.Errorf(codes.InvalidArgument, "unix_uid must be >= %d", minFileTenantUID)))
	}
	if root == "" {
		return writeFrame(w, respFromErr(status.Error(codes.FailedPrecondition, "root is required")))
	}
	var req fsWorkerReq
	if err := readFrame(r, &req); err != nil {
		return writeFrame(w, respFromErr(status.Errorf(codes.InvalidArgument, "read request frame: %v", err)))
	}

	fm := &FileManager{Root: root, DropPrivileges: false}
	pin := func(uid uint32) error {
		if uid != pinnedUID {
			return status.Errorf(codes.PermissionDenied, "uid %d does not match pinned worker uid %d", uid, pinnedUID)
		}
		return nil
	}
	replyProto := func(msg proto.Message, err error) error {
		if err != nil {
			return writeFrame(w, respFromErr(err))
		}
		b, merr := protojson.Marshal(msg)
		if merr != nil {
			return writeFrame(w, respFromErr(status.Errorf(codes.Internal, "marshal response: %v", merr)))
		}
		return writeFrame(w, fsWorkerResp{Done: true, Payload: b})
	}

	switch req.Op {
	case "list":
		var in agentv1.ListFilesRequest
		if err := protojson.Unmarshal(req.Payload, &in); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if err := pin(in.GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		out, err := fm.List(&in)
		return replyProto(out, err)
	case "read":
		var in agentv1.ReadFileRequest
		if err := protojson.Unmarshal(req.Payload, &in); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if err := pin(in.GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		out, err := fm.Read(&in)
		return replyProto(out, err)
	case "write":
		var in agentv1.WriteFileRequest
		if err := protojson.Unmarshal(req.Payload, &in); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if err := pin(in.GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		out, err := fm.Write(&in)
		return replyProto(out, err)
	case "create":
		var in agentv1.CreateFileEntryRequest
		if err := protojson.Unmarshal(req.Payload, &in); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if err := pin(in.GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		out, err := fm.Create(&in)
		return replyProto(out, err)
	case "rename":
		var in agentv1.RenameFileEntryRequest
		if err := protojson.Unmarshal(req.Payload, &in); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if err := pin(in.GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		out, err := fm.Rename(&in)
		return replyProto(out, err)
	case "copy":
		var in agentv1.CopyFileEntryRequest
		if err := protojson.Unmarshal(req.Payload, &in); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if err := pin(in.GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		out, err := fm.Copy(&in)
		return replyProto(out, err)
	case "delete":
		var in agentv1.DeleteFileEntryRequest
		if err := protojson.Unmarshal(req.Payload, &in); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if err := pin(in.GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		out, err := fm.Delete(&in)
		return replyProto(out, err)
	case "chmod":
		var in agentv1.ChmodFileEntryRequest
		if err := protojson.Unmarshal(req.Payload, &in); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if err := pin(in.GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		out, err := fm.Chmod(&in)
		return replyProto(out, err)
	case "extract":
		var in agentv1.ExtractArchiveRequest
		if err := protojson.Unmarshal(req.Payload, &in); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if err := pin(in.GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		out, err := fm.Extract(&in)
		return replyProto(out, err)
	case "compress":
		var in agentv1.CompressFilesRequest
		if err := protojson.Unmarshal(req.Payload, &in); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if err := pin(in.GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		out, err := fm.Compress(&in)
		return replyProto(out, err)
	case "repair":
		var in agentv1.RepairPermissionsRequest
		if err := protojson.Unmarshal(req.Payload, &in); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if err := pin(in.GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		out, err := fm.RepairPermissions(&in)
		return replyProto(out, err)
	case "upload":
		var first agentv1.UploadFileRequest
		if err := protojson.Unmarshal(req.Payload, &first); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if first.GetMeta() == nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, "upload metadata must be sent first")))
		}
		if err := pin(first.GetMeta().GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		srv := &workerUploadServer{first: &first, r: r, w: w}
		if err := fm.Upload(srv); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		return nil
	case "quarantine_read":
		var in agentv1.DownloadFileRequest
		if err := protojson.Unmarshal(req.Payload, &in); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if err := pin(in.GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		rel, err := cleanRel(in.GetPath())
		if err != nil {
			return writeFrame(w, respFromErr(err))
		}
		if rel == "." || isProtectedSystemPath(rel) {
			return writeFrame(w, respFromErr(status.Error(codes.PermissionDenied, "system-managed path cannot be quarantined")))
		}
		froot, _, err := fm.openHome(in.GetUnixUid())
		if err != nil {
			return writeFrame(w, respFromErr(err))
		}
		defer froot.Close()
		if err := verifyNoSymlinkChain(froot, rel); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.PermissionDenied, "symlinks cannot be quarantined")))
		}
		f, st, err := openNoSymlink(froot, rel, os.O_RDONLY, 0)
		if err != nil {
			return writeFrame(w, respFromErr(err))
		}
		defer f.Close()
		if !st.Mode().IsRegular() {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, "only regular files can be quarantined")))
		}
		if err := checkNoHardlink(st); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		if st.Size() > maxUploadBytes {
			return writeFrame(w, respFromErr(status.Errorf(codes.ResourceExhausted, "file exceeds %d bytes quarantine limit", maxUploadBytes)))
		}
		srv := &workerDownloadServer{w: w}
		buf := make([]byte, downloadChunkSize)
		var sent int64
		for {
			n, rerr := f.Read(buf)
			if n > 0 {
				sent += int64(n)
				if sent > maxUploadBytes {
					return writeFrame(w, respFromErr(status.Errorf(codes.ResourceExhausted, "file exceeds %d bytes quarantine limit", maxUploadBytes)))
				}
				if serr := srv.Send(&agentv1.FileChunk{Filename: rel, TotalSize: st.Size(), Data: buf[:n]}); serr != nil {
					return serr
				}
			}
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				return writeFrame(w, respFromErr(mapFileErr(rerr)))
			}
		}
		return writeFrame(w, fsWorkerResp{Done: true})
	case "backup_home":
		var in agentv1.ListFilesRequest
		if err := protojson.Unmarshal(req.Payload, &in); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if err := pin(in.GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		froot, _, err := fm.openHome(in.GetUnixUid())
		if err != nil {
			return writeFrame(w, respFromErr(err))
		}
		defer froot.Close()
		tw := tar.NewWriter(workerChunkWriter{w: w})
		if err := writeHomeTar(context.Background(), froot, tw); err != nil {
			_ = tw.Close()
			return writeFrame(w, respFromErr(err))
		}
		if err := tw.Close(); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		return writeFrame(w, fsWorkerResp{Done: true})
	case "download":
		var in agentv1.DownloadFileRequest
		if err := protojson.Unmarshal(req.Payload, &in); err != nil {
			return writeFrame(w, respFromErr(status.Error(codes.InvalidArgument, err.Error())))
		}
		if err := pin(in.GetUnixUid()); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		srv := &workerDownloadServer{w: w}
		if err := fm.Download(&in, srv); err != nil {
			return writeFrame(w, respFromErr(err))
		}
		return writeFrame(w, fsWorkerResp{Done: true})
	default:
		return writeFrame(w, respFromErr(status.Error(codes.Unimplemented, fmt.Sprintf("unknown fs-worker op %q", req.Op))))
	}
}

type workerUploadServer struct {
	grpc.ServerStream
	first     *agentv1.UploadFileRequest
	sentFirst bool
	r         io.Reader
	w         io.Writer
}

func (s *workerUploadServer) Context() context.Context { return context.Background() }

func (s *workerUploadServer) Recv() (*agentv1.UploadFileRequest, error) {
	if !s.sentFirst {
		s.sentFirst = true
		return s.first, nil
	}
	var req fsWorkerReq
	if err := readFrame(s.r, &req); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, err
	}
	if req.EOF || req.Op == "eof" {
		return nil, io.EOF
	}
	return &agentv1.UploadFileRequest{
		Part: &agentv1.UploadFileRequest_Data{Data: req.Chunk},
	}, nil
}

func (s *workerUploadServer) SendAndClose(resp *agentv1.UploadFileResponse) error {
	b, err := protojson.Marshal(resp)
	if err != nil {
		return writeFrame(s.w, respFromErr(err))
	}
	return writeFrame(s.w, fsWorkerResp{Done: true, Payload: b})
}

type workerDownloadServer struct {
	grpc.ServerStream
	w io.Writer
}

func (s *workerDownloadServer) Context() context.Context { return context.Background() }

func (s *workerDownloadServer) Send(chunk *agentv1.FileChunk) error {
	b, err := protojson.Marshal(chunk)
	if err != nil {
		return err
	}
	return writeFrame(s.w, fsWorkerResp{Payload: b})
}
