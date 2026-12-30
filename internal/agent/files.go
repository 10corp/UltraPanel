package agent

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
)

const (
	minFileTenantUID  = 100000
	defaultReadBytes  = 1 << 20  // 1 MiB text preview/edit cap
	maxEditBytes      = 2 << 20  // 2 MiB inline read/write RPC limit
	maxUploadBytes    = 32 << 20 // 32 MiB upload stream cap
	maxDownloadBytes  = 64 << 20 // 64 MiB download stream cap
	maxExtractFiles   = 5000
	maxExtractBytes   = 128 << 20 // 128 MiB uncompressed zip/tar cap
	downloadChunkSize = 256 << 10
)

// FileManager performs interactive file operations for tenants inside /srv/tenants/<uid>,
// strictly confined at the kernel level using os.Root (openat2 on EL10).
// When DropPrivileges is true, every operation runs inside a short-lived
// `panel-agent fs-worker` subprocess dropped to the tenant's UID/GID.
type FileManager struct {
	Root           string // tenant homes root, e.g. /srv/tenants
	DryRun         bool
	DropPrivileges bool   // spawn dropped-privilege fs-worker per request (recommended when running as root)
	WorkerExe      string // optional override for fs-worker binary (defaults to os.Executable())
}

func (m *FileManager) openHome(uid uint32) (*os.Root, string, error) {
	if uid < minFileTenantUID {
		return nil, "", status.Errorf(codes.InvalidArgument, "unix_uid must be >= %d", minFileTenantUID)
	}
	if m == nil || m.Root == "" {
		return nil, "", status.Error(codes.FailedPrecondition, "file manager root is not configured")
	}
	if m.DryRun {
		return nil, "", status.Error(codes.FailedPrecondition, "file manager is disabled in dry-run mode")
	}
	home := filepath.Join(m.Root, strconv.FormatUint(uint64(uid), 10))
	root, err := os.OpenRoot(home)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", status.Error(codes.NotFound, "tenant home directory does not exist on this node")
		}
		return nil, "", mapFileErr(err)
	}
	return root, home, nil
}

// cleanRel normalizes a path inside a tenant's home and rejects escapes or null bytes.
func cleanRel(raw string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", status.Error(codes.InvalidArgument, "invalid null byte in path")
	}
	raw = strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/")
	raw = strings.TrimLeft(raw, "/")
	if raw == "" || raw == "." {
		return ".", nil
	}
	cleaned := path.Clean(raw)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", status.Error(codes.PermissionDenied, "path must stay inside the home directory")
	}
	if cleaned == "" {
		return ".", nil
	}
	return cleaned, nil
}

// isProtectedSystemPath blocks mutating UltraPanel-managed runtime internals under home.
func isProtectedSystemPath(rel string) bool {
	if rel == "." {
		return true
	}
	for _, prefix := range []string{".local", ".config", ".php"} {
		if rel == prefix || strings.HasPrefix(rel, prefix+"/") {
			return true
		}
	}
	return false
}

func mapFileErr(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return status.Error(codes.NotFound, "file or directory does not exist")
	case errors.Is(err, os.ErrExist):
		return status.Error(codes.AlreadyExists, "destination already exists")
	case errors.Is(err, os.ErrPermission), errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.EXDEV),
		strings.Contains(err.Error(), "escapes from parent"):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.EISDIR), errors.Is(err, syscall.EINVAL):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, syscall.EDQUOT), errors.Is(err, syscall.ENOSPC):
		return status.Error(codes.ResourceExhausted, "disk or inode quota exceeded")
	default:
		return status.Error(codes.Internal, err.Error())
	}
}

func openNoSymlink(root *os.Root, rel string, flag int, perm fs.FileMode) (*os.File, fs.FileInfo, error) {
	if linfo, err := root.Lstat(rel); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 {
			return nil, nil, status.Error(codes.PermissionDenied, "symlinks cannot be opened or modified")
		}
		if !linfo.Mode().IsRegular() && !linfo.IsDir() {
			return nil, nil, status.Error(codes.PermissionDenied, "special files cannot be opened")
		}
	} else if !errors.Is(err, os.ErrNotExist) || flag&os.O_CREATE == 0 {
		return nil, nil, mapFileErr(err)
	}
	openFlag := flag | syscall.O_NOFOLLOW
	if flag&os.O_WRONLY == 0 && flag&os.O_RDWR == 0 {
		openFlag |= syscall.O_NONBLOCK
	}
	f, err := root.OpenFile(rel, openFlag, perm)
	if err != nil {
		return nil, nil, mapFileErr(err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, mapFileErr(err)
	}
	if !st.Mode().IsRegular() && !st.IsDir() {
		_ = f.Close()
		return nil, nil, status.Error(codes.PermissionDenied, "special files cannot be opened")
	}
	return f, st, nil
}

func checkNoHardlink(st fs.FileInfo) error {
	if st == nil || !st.Mode().IsRegular() {
		return nil
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Nlink > 1 {
		return status.Error(codes.PermissionDenied, "hardlinked files cannot be modified")
	}
	return nil
}

func chownFD(f *os.File, uid uint32) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return f.Chown(int(uid), int(uid))
}

func ensureDirInside(root *os.Root, rel string, uid uint32) error {
	return ensureDirInsideMode(root, rel, uid, 0o755)
}

func ensureDirInsideMode(root *os.Root, rel string, uid uint32, perm fs.FileMode) error {
	if rel == "." || rel == "" {
		return nil
	}
	perm = perm & 0o777
	if perm == 0 {
		perm = 0o755
	}
	cur := ""
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		if info, err := root.Lstat(cur); err == nil {
			if !info.IsDir() {
				return status.Error(codes.AlreadyExists, "non-directory exists on path")
			}
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := root.Mkdir(cur, perm); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if os.Geteuid() == 0 {
			f, err := root.OpenFile(cur, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
			if err != nil {
				return err
			}
			cerr := chownFD(f, uid)
			_ = f.Close()
			if cerr != nil {
				return cerr
			}
		}
	}
	return nil
}

// List returns directory entries under req.Path sorted directories-first, then alphabetically.
func (m *FileManager) List(req *agentv1.ListFilesRequest) (*agentv1.ListFilesResponse, error) {
	if m.shouldDrop() {
		var out agentv1.ListFilesResponse
		if err := m.callWorker(req.GetUnixUid(), "list", req, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	rel, err := cleanRel(req.GetPath())
	if err != nil {
		return nil, err
	}
	root, _, err := m.openHome(req.GetUnixUid())
	if err != nil {
		return nil, err
	}
	defer root.Close()

	dir, err := root.Open(rel)
	if err != nil {
		return nil, mapFileErr(err)
	}
	defer dir.Close()

	st, err := dir.Stat()
	if err != nil {
		return nil, mapFileErr(err)
	}
	if !st.IsDir() {
		return nil, status.Error(codes.InvalidArgument, "path is not a directory")
	}

	dirEntries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, mapFileErr(err)
	}

	entries := make([]*agentv1.FileEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		name := de.Name()
		ep := name
		if rel != "." {
			ep = rel + "/" + name
		}
		info, lerr := root.Lstat(ep)
		if lerr != nil {
			continue
		}
		isSym := info.Mode()&os.ModeSymlink != 0
		var target string
		if isSym {
			target, _ = root.Readlink(ep)
		}
		entries = append(entries, &agentv1.FileEntry{
			Name:      name,
			Path:      ep,
			IsDir:     info.IsDir(),
			IsSymlink: isSym,
			Size:      info.Size(),
			Mode:      uint32(info.Mode().Perm()),
			ModTime:   timestamppb.New(info.ModTime().UTC()),
			Target:    target,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return &agentv1.ListFilesResponse{Path: rel, Entries: entries}, nil
}

// Read returns up to MaxBytes of a regular file (capped at 2 MiB) for inline view/edit.
func (m *FileManager) Read(req *agentv1.ReadFileRequest) (*agentv1.ReadFileResponse, error) {
	if m.shouldDrop() {
		var out agentv1.ReadFileResponse
		if err := m.callWorker(req.GetUnixUid(), "read", req, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	rel, err := cleanRel(req.GetPath())
	if err != nil {
		return nil, err
	}
	if rel == "." {
		return nil, status.Error(codes.InvalidArgument, "cannot read directory as a file")
	}
	limit := req.GetMaxBytes()
	if limit <= 0 {
		limit = defaultReadBytes
	}
	if limit > maxEditBytes {
		limit = maxEditBytes
	}
	root, _, err := m.openHome(req.GetUnixUid())
	if err != nil {
		return nil, err
	}
	defer root.Close()

	f, st, err := openNoSymlink(root, rel, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if !st.Mode().IsRegular() {
		return nil, status.Error(codes.InvalidArgument, "not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, mapFileErr(err)
	}
	truncated := int64(len(data)) > limit
	if truncated {
		data = data[:limit]
	}
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	return &agentv1.ReadFileResponse{
		Path:      rel,
		Content:   data,
		Size:      st.Size(),
		Mode:      uint32(st.Mode().Perm()),
		Truncated: truncated,
		IsBinary:  bytes.IndexByte(sample, 0) >= 0,
	}, nil
}

// Write creates or updates a regular file atomically inside the tenant home.
func (m *FileManager) Write(req *agentv1.WriteFileRequest) (*agentv1.WriteFileResponse, error) {
	if m.shouldDrop() {
		var out agentv1.WriteFileResponse
		if err := m.callWorker(req.GetUnixUid(), "write", req, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	rel, err := cleanRel(req.GetPath())
	if err != nil {
		return nil, err
	}
	if isProtectedSystemPath(rel) {
		return nil, status.Error(codes.PermissionDenied, "system-managed path cannot be modified")
	}
	if len(req.GetContent()) > maxEditBytes {
		return nil, status.Errorf(codes.InvalidArgument, "file content exceeds %d bytes", maxEditBytes)
	}
	perm := fs.FileMode(req.GetMode() & 0o777)
	if perm == 0 {
		perm = 0o644
	}
	root, _, err := m.openHome(req.GetUnixUid())
	if err != nil {
		return nil, err
	}
	defer root.Close()

	if parent := path.Dir(rel); parent != "." {
		if err := ensureDirInside(root, parent, req.GetUnixUid()); err != nil {
			return nil, mapFileErr(err)
		}
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if req.GetCreateOnly() {
		flags = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	}
	f, st, err := openNoSymlink(root, rel, flags, perm)
	if err != nil {
		return nil, err
	}
	if err := checkNoHardlink(st); err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := f.Write(req.GetContent()); err != nil {
		_ = f.Close()
		return nil, mapFileErr(err)
	}
	if err := chownFD(f, req.GetUnixUid()); err != nil {
		_ = f.Close()
		return nil, mapFileErr(err)
	}
	if err := f.Close(); err != nil {
		return nil, mapFileErr(err)
	}
	return &agentv1.WriteFileResponse{Path: rel, Size: int64(len(req.GetContent()))}, nil
}

// Create creates a new empty file or directory inside the tenant home.
func (m *FileManager) Create(req *agentv1.CreateFileEntryRequest) (*agentv1.CreateFileEntryResponse, error) {
	if m.shouldDrop() {
		var out agentv1.CreateFileEntryResponse
		if err := m.callWorker(req.GetUnixUid(), "create", req, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	rel, err := cleanRel(req.GetPath())
	if err != nil {
		return nil, err
	}
	if isProtectedSystemPath(rel) {
		return nil, status.Error(codes.PermissionDenied, "system-managed path cannot be modified")
	}
	root, _, err := m.openHome(req.GetUnixUid())
	if err != nil {
		return nil, err
	}
	defer root.Close()

	if parent := path.Dir(rel); parent != "." {
		if err := ensureDirInside(root, parent, req.GetUnixUid()); err != nil {
			return nil, mapFileErr(err)
		}
	}
	if req.GetIsDir() {
		perm := fs.FileMode(req.GetMode() & 0o777)
		if perm == 0 {
			perm = 0o755
		}
		if err := root.Mkdir(rel, perm); err != nil {
			return nil, mapFileErr(err)
		}
		if f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW, 0); err == nil {
			_ = chownFD(f, req.GetUnixUid())
			_ = f.Close()
		}
		return &agentv1.CreateFileEntryResponse{Path: rel}, nil
	}
	perm := fs.FileMode(req.GetMode() & 0o777)
	if perm == 0 {
		perm = 0o644
	}
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return nil, mapFileErr(err)
	}
	_ = chownFD(f, req.GetUnixUid())
	_ = f.Close()
	return &agentv1.CreateFileEntryResponse{Path: rel}, nil
}

// Rename moves or renames an entry inside the tenant home without overwriting existing targets.
func (m *FileManager) Rename(req *agentv1.RenameFileEntryRequest) (*agentv1.RenameFileEntryResponse, error) {
	if m.shouldDrop() {
		var out agentv1.RenameFileEntryResponse
		if err := m.callWorker(req.GetUnixUid(), "rename", req, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	oldRel, err := cleanRel(req.GetOldPath())
	if err != nil {
		return nil, err
	}
	newRel, err := cleanRel(req.GetNewPath())
	if err != nil {
		return nil, err
	}
	if isProtectedSystemPath(oldRel) || isProtectedSystemPath(newRel) {
		return nil, status.Error(codes.PermissionDenied, "system-managed path cannot be modified")
	}
	root, _, err := m.openHome(req.GetUnixUid())
	if err != nil {
		return nil, err
	}
	defer root.Close()

	if _, err := root.Lstat(oldRel); err != nil {
		return nil, mapFileErr(err)
	}
	if _, err := root.Lstat(newRel); err == nil {
		return nil, status.Error(codes.AlreadyExists, "destination already exists")
	}
	if parent := path.Dir(newRel); parent != "." {
		if err := ensureDirInside(root, parent, req.GetUnixUid()); err != nil {
			return nil, mapFileErr(err)
		}
	}
	if err := root.Rename(oldRel, newRel); err != nil {
		return nil, mapFileErr(err)
	}
	return &agentv1.RenameFileEntryResponse{NewPath: newRel}, nil
}

// Copy copies a regular file or directory tree safely inside the tenant home without following symlinks.
func (m *FileManager) Copy(req *agentv1.CopyFileEntryRequest) (*agentv1.CopyFileEntryResponse, error) {
	if m.shouldDrop() {
		var out agentv1.CopyFileEntryResponse
		if err := m.callWorker(req.GetUnixUid(), "copy", req, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	srcRel, err := cleanRel(req.GetSrcPath())
	if err != nil {
		return nil, err
	}
	dstRel, err := cleanRel(req.GetDestPath())
	if err != nil {
		return nil, err
	}
	if srcRel == "." || dstRel == "." {
		return nil, status.Error(codes.InvalidArgument, "source and destination paths must name a file or subfolder")
	}
	if isProtectedSystemPath(srcRel) || isProtectedSystemPath(dstRel) {
		return nil, status.Error(codes.PermissionDenied, "system-managed path cannot be copied")
	}
	if srcRel == dstRel || strings.HasPrefix(dstRel, srcRel+"/") {
		return nil, status.Error(codes.InvalidArgument, "destination cannot be the same as or inside the source directory")
	}
	root, _, err := m.openHome(req.GetUnixUid())
	if err != nil {
		return nil, err
	}
	defer root.Close()

	if _, err := root.Lstat(srcRel); err != nil {
		return nil, mapFileErr(err)
	}
	if !req.GetOverwrite() {
		if _, err := root.Lstat(dstRel); err == nil {
			return nil, status.Error(codes.AlreadyExists, "destination already exists")
		}
	}
	if parent := path.Dir(dstRel); parent != "." {
		if err := ensureDirInside(root, parent, req.GetUnixUid()); err != nil {
			return nil, mapFileErr(err)
		}
	}
	var count uint32
	var totalBytes int64
	if err := copyWalk(root, srcRel, dstRel, req.GetUnixUid(), req.GetOverwrite(), &count, &totalBytes); err != nil {
		return nil, err
	}
	return &agentv1.CopyFileEntryResponse{DestPath: dstRel, FilesCopied: count, BytesCopied: totalBytes}, nil
}

func copyWalk(root *os.Root, srcRel, dstRel string, uid uint32, overwrite bool, count *uint32, total *int64) error {
	if *count >= maxExtractFiles {
		return status.Errorf(codes.ResourceExhausted, "copy exceeds %d item limit", maxExtractFiles)
	}
	if isProtectedSystemPath(srcRel) || isProtectedSystemPath(dstRel) {
		return status.Error(codes.PermissionDenied, "system-managed path cannot be copied")
	}
	f, st, err := openNoSymlink(root, srcRel, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	if err := checkNoHardlink(st); err != nil {
		_ = f.Close()
		return err
	}
	if !st.IsDir() {
		defer f.Close()
		if !st.Mode().IsRegular() {
			return nil
		}
		n, werr := writeExtractedFileMode(root, dstRel, uid, st.Mode().Perm(), f, maxExtractBytes-*total, overwrite)
		if werr != nil {
			return werr
		}
		*count++
		*total += n
		return nil
	}
	entries, rerr := f.ReadDir(-1)
	_ = f.Close()
	if rerr != nil {
		return mapFileErr(rerr)
	}
	if err := ensureDirInsideMode(root, dstRel, uid, st.Mode().Perm()); err != nil {
		return mapFileErr(err)
	}
	*count++
	for _, de := range entries {
		if de.Type()&os.ModeSymlink != 0 {
			continue
		}
		if err := copyWalk(root, srcRel+"/"+de.Name(), dstRel+"/"+de.Name(), uid, overwrite, count, total); err != nil {
			return err
		}
	}
	return nil
}

// Delete removes a file or directory recursively inside the tenant home without following symlinks.
func (m *FileManager) Delete(req *agentv1.DeleteFileEntryRequest) (*agentv1.DeleteFileEntryResponse, error) {
	if m.shouldDrop() {
		var out agentv1.DeleteFileEntryResponse
		if err := m.callWorker(req.GetUnixUid(), "delete", req, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	rel, err := cleanRel(req.GetPath())
	if err != nil {
		return nil, err
	}
	if isProtectedSystemPath(rel) {
		return nil, status.Error(codes.PermissionDenied, "system-managed path cannot be deleted")
	}
	root, _, err := m.openHome(req.GetUnixUid())
	if err != nil {
		return nil, err
	}
	defer root.Close()

	if _, err := root.Lstat(rel); err != nil {
		return nil, mapFileErr(err)
	}
	if err := root.RemoveAll(rel); err != nil {
		return nil, mapFileErr(err)
	}
	return &agentv1.DeleteFileEntryResponse{}, nil
}

// Chmod changes POSIX permission bits on a file or directory (rejecting setuid/setgid and symlinks).
func (m *FileManager) Chmod(req *agentv1.ChmodFileEntryRequest) (*agentv1.ChmodFileEntryResponse, error) {
	if m.shouldDrop() {
		var out agentv1.ChmodFileEntryResponse
		if err := m.callWorker(req.GetUnixUid(), "chmod", req, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	rel, err := cleanRel(req.GetPath())
	if err != nil {
		return nil, err
	}
	if isProtectedSystemPath(rel) {
		return nil, status.Error(codes.PermissionDenied, "system-managed path cannot be modified")
	}
	if req.GetMode() > 0o777 {
		return nil, status.Error(codes.InvalidArgument, "mode must be in range 0000..0777 (special bits are forbidden)")
	}
	mode := fs.FileMode(req.GetMode())
	root, _, err := m.openHome(req.GetUnixUid())
	if err != nil {
		return nil, err
	}
	defer root.Close()

	if err := chmodOne(root, rel, mode, req.GetRecursive()); err != nil {
		return nil, mapFileErr(err)
	}
	return &agentv1.ChmodFileEntryResponse{}, nil
}

func chmodOne(root *os.Root, rel string, mode fs.FileMode, recursive bool) error {
	f, st, err := openNoSymlink(root, rel, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := checkNoHardlink(st); err != nil {
		return err
	}

	if err := f.Chmod(mode); err != nil {
		return err
	}
	if !recursive || !st.IsDir() {
		return nil
	}
	entries, err := f.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, de := range entries {
		if de.Type()&os.ModeSymlink != 0 {
			continue
		}
		if err := chmodOne(root, rel+"/"+de.Name(), mode, true); err != nil {
			return err
		}
	}
	return nil
}

// Upload receives a client stream (UploadFileMeta first, then data chunks) and writes atomically.
func (m *FileManager) Upload(stream agentv1.NodeAgent_UploadFileServer) error {
	first, err := stream.Recv()
	if err != nil {
		return mapFileErr(err)
	}
	meta := first.GetMeta()
	if meta == nil {
		return status.Error(codes.InvalidArgument, "upload metadata must be sent first")
	}
	if m.shouldDrop() {
		return m.uploadViaWorker(first, stream)
	}
	if meta.GetFilename() == "" || strings.ContainsAny(meta.GetFilename(), "/\\\x00") || meta.GetFilename() == "." || meta.GetFilename() == ".." {
		return status.Error(codes.InvalidArgument, "invalid filename")
	}
	if meta.GetTotalSize() > maxUploadBytes {
		return status.Errorf(codes.InvalidArgument, "upload exceeds %d bytes", maxUploadBytes)
	}
	dirRel, err := cleanRel(meta.GetDir())
	if err != nil {
		return err
	}
	targetRel := meta.GetFilename()
	if dirRel != "." {
		targetRel = dirRel + "/" + meta.GetFilename()
	}
	if isProtectedSystemPath(targetRel) || isProtectedSystemPath(dirRel) && dirRel != "." {
		return status.Error(codes.PermissionDenied, "system-managed path cannot be modified")
	}

	root, _, err := m.openHome(meta.GetUnixUid())
	if err != nil {
		return err
	}
	defer root.Close()

	if dirRel != "." {
		if err := ensureDirInside(root, dirRel, meta.GetUnixUid()); err != nil {
			return mapFileErr(err)
		}
	}
	if st, err := root.Lstat(targetRel); err == nil {
		if st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return status.Error(codes.PermissionDenied, "cannot overwrite directory or symlink")
		}
		if !meta.GetOverwrite() {
			return status.Error(codes.AlreadyExists, "file already exists")
		}
	}

	tmpName := ".up-upload-" + strconv.FormatUint(uint64(meta.GetUnixUid()), 10) + "-" + strconv.Itoa(os.Getpid())
	if dirRel != "." {
		tmpName = dirRel + "/" + tmpName
	}
	tmpFile, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return mapFileErr(err)
	}
	cleanupTmp := true
	defer func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
		}
		if cleanupTmp {
			_ = root.Remove(tmpName)
		}
	}()

	var written int64
	for {
		msg, rerr := stream.Recv()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return mapFileErr(rerr)
		}
		chunk := msg.GetData()
		if written+int64(len(chunk)) > maxUploadBytes {
			return status.Errorf(codes.InvalidArgument, "upload exceeds %d bytes", maxUploadBytes)
		}
		n, werr := tmpFile.Write(chunk)
		written += int64(n)
		if werr != nil {
			return mapFileErr(werr)
		}
	}
	if err := chownFD(tmpFile, meta.GetUnixUid()); err != nil {
		return mapFileErr(err)
	}
	if err := tmpFile.Close(); err != nil {
		tmpFile = nil
		return mapFileErr(err)
	}
	tmpFile = nil

	if err := root.Rename(tmpName, targetRel); err != nil {
		return mapFileErr(err)
	}
	cleanupTmp = false
	return stream.SendAndClose(&agentv1.UploadFileResponse{Path: targetRel, Size: written})
}

// Download streams a regular file out of the tenant home (refusing symlinks and files > 64 MiB).
func (m *FileManager) Download(req *agentv1.DownloadFileRequest, stream agentv1.NodeAgent_DownloadFileServer) error {
	if m.shouldDrop() {
		return m.downloadViaWorker(req, stream)
	}
	rel, err := cleanRel(req.GetPath())
	if err != nil {
		return err
	}
	if rel == "." {
		return status.Error(codes.InvalidArgument, "cannot download a directory")
	}
	root, _, err := m.openHome(req.GetUnixUid())
	if err != nil {
		return err
	}
	defer root.Close()

	f, st, err := openNoSymlink(root, rel, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()

	if !st.Mode().IsRegular() {
		return status.Error(codes.InvalidArgument, "not a regular file")
	}
	if st.Size() > maxDownloadBytes {
		return status.Errorf(codes.InvalidArgument, "file exceeds %d bytes download limit", maxDownloadBytes)
	}

	buf := make([]byte, downloadChunkSize)
	name := path.Base(rel)
	firstSent := false
	for {
		n, rerr := f.Read(buf)
		if n > 0 || !firstSent {
			chunk := &agentv1.FileChunk{Filename: name, TotalSize: st.Size(), Data: buf[:n]}
			if serr := stream.Send(chunk); serr != nil {
				return serr
			}
			firstSent = true
		}
		if errors.Is(rerr, io.EOF) {
			return nil
		}
		if rerr != nil {
			return mapFileErr(rerr)
		}
	}
}

func cleanArchiveMember(name string) (string, bool) {
	name = strings.ReplaceAll(strings.TrimSpace(name), `\`, "/")
	name = strings.TrimLeft(name, "/")
	if name == "" || name == "." {
		return "", false
	}
	cleaned := path.Clean(name)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.ContainsRune(cleaned, 0) {
		return "", false
	}
	return cleaned, true
}

// Extract extracts a .zip, .tar, or .tar.gz/.tgz archive safely within os.Root (pure Go, bounded size/count, zero symlinks).
func (m *FileManager) Extract(req *agentv1.ExtractArchiveRequest) (*agentv1.ExtractArchiveResponse, error) {
	if m.shouldDrop() {
		var out agentv1.ExtractArchiveResponse
		if err := m.callWorker(req.GetUnixUid(), "extract", req, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	arcRel, err := cleanRel(req.GetArchivePath())
	if err != nil {
		return nil, err
	}
	destRel, err := cleanRel(req.GetDestDir())
	if err != nil {
		return nil, err
	}
	if isProtectedSystemPath(destRel) && destRel != "." {
		return nil, status.Error(codes.PermissionDenied, "system-managed path cannot be targeted")
	}
	root, _, err := m.openHome(req.GetUnixUid())
	if err != nil {
		return nil, err
	}
	defer root.Close()

	f, st, err := openNoSymlink(root, arcRel, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if !st.Mode().IsRegular() {
		return nil, status.Error(codes.InvalidArgument, "archive is not a regular file")
	}
	if destRel != "." {
		if err := ensureDirInside(root, destRel, req.GetUnixUid()); err != nil {
			return nil, mapFileErr(err)
		}
	}

	lower := strings.ToLower(arcRel)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return extractZip(root, f, st.Size(), destRel, req.GetUnixUid())
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
		gz, gerr := gzip.NewReader(f)
		if gerr != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid gzip archive: %v", gerr)
		}
		defer gz.Close()
		return extractTar(root, tar.NewReader(gz), destRel, req.GetUnixUid())
	case strings.HasSuffix(lower, ".gz"):
		return extractGzip(root, f, arcRel, destRel, req.GetUnixUid())
	case strings.HasSuffix(lower, ".tar"):
		return extractTar(root, tar.NewReader(f), destRel, req.GetUnixUid())
	default:
		return nil, status.Error(codes.InvalidArgument, "supported formats: .zip, .tar.gz, .tgz, .tar, .gz")
	}
}

func extractGzip(root *os.Root, r io.Reader, arcRel, destRel string, uid uint32) (*agentv1.ExtractArchiveResponse, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid gzip file: %v", err)
	}
	defer gz.Close()

	base := path.Base(arcRel)
	if len(base) > 3 && strings.EqualFold(base[len(base)-3:], ".gz") {
		base = base[:len(base)-3]
	} else if strings.EqualFold(base, ".gz") {
		base = "extracted.bin"
	}
	member, ok := cleanArchiveMember(base)
	if !ok {
		member = "extracted.bin"
	}
	full, err := joinInside(destRel, member)
	if err != nil {
		return nil, err
	}
	n, err := writeExtractedFile(root, full, uid, 0o644, gz, maxExtractBytes)
	if err != nil {
		return nil, err
	}
	return &agentv1.ExtractArchiveResponse{FilesExtracted: 1, BytesExtracted: n}, nil
}

func joinInside(destRel, member string) (string, error) {
	full := member
	if destRel != "." {
		full = destRel + "/" + member
	}
	if isProtectedSystemPath(full) {
		return "", status.Error(codes.PermissionDenied, "archive attempts to overwrite system-managed files")
	}
	return full, nil
}

func writeExtractedFile(root *os.Root, full string, uid uint32, perm fs.FileMode, r io.Reader, budget int64) (int64, error) {
	return writeExtractedFileMode(root, full, uid, perm, r, budget, true)
}

func writeExtractedFileMode(root *os.Root, full string, uid uint32, perm fs.FileMode, r io.Reader, budget int64, overwrite bool) (int64, error) {
	if parent := path.Dir(full); parent != "." {
		if err := ensureDirInside(root, parent, uid); err != nil {
			return 0, mapFileErr(err)
		}
	}
	perm = perm & 0o777
	if perm == 0 {
		perm = 0o644
	}
	flags := os.O_WRONLY | os.O_CREATE
	if !overwrite {
		flags |= os.O_EXCL
	}
	out, st, err := openNoSymlink(root, full, flags, perm)
	if err != nil {
		return 0, err
	}
	if err := checkNoHardlink(st); err != nil {
		_ = out.Close()
		return 0, err
	}
	if overwrite {
		if err := out.Truncate(0); err != nil {
			_ = out.Close()
			return 0, mapFileErr(err)
		}
	}
	n, err := io.Copy(out, io.LimitReader(r, budget+1))
	if err != nil {
		_ = out.Close()
		return n, mapFileErr(err)
	}
	if n > budget {
		_ = out.Close()
		_ = root.Remove(full)
		return 0, status.Errorf(codes.ResourceExhausted, "extracted size exceeds %d byte limit", maxExtractBytes)
	}
	if err := chownFD(out, uid); err != nil {
		_ = out.Close()
		return n, mapFileErr(err)
	}
	if err := out.Close(); err != nil {
		return n, mapFileErr(err)
	}
	return n, nil
}

func extractZip(root *os.Root, r io.ReaderAt, size int64, destRel string, uid uint32) (*agentv1.ExtractArchiveResponse, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid zip archive: %v", err)
	}
	var count uint32
	var skipped uint32
	var total int64
	for _, zf := range zr.File {
		if zf.Mode()&os.ModeSymlink != 0 {
			skipped++
			if skipped > maxExtractFiles {
				return nil, status.Errorf(codes.ResourceExhausted, "archive exceeds %d skipped entry limit", maxExtractFiles)
			}
			continue
		}
		member, ok := cleanArchiveMember(zf.Name)
		if !ok {
			return nil, status.Errorf(codes.PermissionDenied, "unsafe archive entry %q", zf.Name)
		}
		full, err := joinInside(destRel, member)
		if err != nil {
			return nil, err
		}
		count++
		if count > maxExtractFiles {
			return nil, status.Errorf(codes.ResourceExhausted, "archive exceeds %d file limit", maxExtractFiles)
		}
		if zf.FileInfo().IsDir() {
			if err := ensureDirInside(root, full, uid); err != nil {
				return nil, mapFileErr(err)
			}
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return nil, mapFileErr(err)
		}
		n, werr := writeExtractedFile(root, full, uid, zf.Mode(), rc, maxExtractBytes-total)
		_ = rc.Close()
		if werr != nil {
			return nil, werr
		}
		total += n
	}
	return &agentv1.ExtractArchiveResponse{FilesExtracted: count, BytesExtracted: total}, nil
}

func extractTar(root *os.Root, tr *tar.Reader, destRel string, uid uint32) (*agentv1.ExtractArchiveResponse, error) {
	var count uint32
	var skipped uint32
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid tar archive: %v", err)
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink || hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader {
			skipped++
			if skipped > maxExtractFiles {
				return nil, status.Errorf(codes.ResourceExhausted, "archive exceeds %d skipped entry limit", maxExtractFiles)
			}
			continue
		}
		member, ok := cleanArchiveMember(hdr.Name)
		if !ok {
			return nil, status.Errorf(codes.PermissionDenied, "unsafe archive entry %q", hdr.Name)
		}
		full, err := joinInside(destRel, member)
		if err != nil {
			return nil, err
		}
		count++
		if count > maxExtractFiles {
			return nil, status.Errorf(codes.ResourceExhausted, "archive exceeds %d file limit", maxExtractFiles)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := ensureDirInside(root, full, uid); err != nil {
				return nil, mapFileErr(err)
			}
		case tar.TypeReg, tar.TypeRegA:
			n, werr := writeExtractedFile(root, full, uid, fs.FileMode(hdr.Mode), tr, maxExtractBytes-total)
			if werr != nil {
				return nil, werr
			}
			total += n
		}
	}
	return &agentv1.ExtractArchiveResponse{FilesExtracted: count, BytesExtracted: total}, nil
}

// Compress creates a .zip or .tar.gz archive inside the tenant home from selected paths.
func (m *FileManager) Compress(req *agentv1.CompressFilesRequest) (*agentv1.CompressFilesResponse, error) {
	if m.shouldDrop() {
		var out agentv1.CompressFilesResponse
		if err := m.callWorker(req.GetUnixUid(), "compress", req, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	if len(req.GetPaths()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "select at least one file or folder")
	}
	format := strings.ToLower(strings.TrimSpace(req.GetFormat()))
	if format == "" {
		format = "zip"
	}
	if format != "zip" && format != "tar.gz" {
		return nil, status.Error(codes.InvalidArgument, "format must be zip or tar.gz")
	}
	destRel, err := cleanRel(req.GetDestPath())
	if err != nil {
		return nil, err
	}
	if isProtectedSystemPath(destRel) {
		return nil, status.Error(codes.PermissionDenied, "system-managed path cannot be overwritten")
	}
	var srcs []string
	for _, raw := range req.GetPaths() {
		rel, err := cleanRel(raw)
		if err != nil {
			return nil, err
		}
		if rel == "." || isProtectedSystemPath(rel) {
			return nil, status.Error(codes.PermissionDenied, "cannot archive home root or system-managed paths")
		}
		srcs = append(srcs, rel)
	}

	root, _, err := m.openHome(req.GetUnixUid())
	if err != nil {
		return nil, err
	}
	defer root.Close()

	if parent := path.Dir(destRel); parent != "." {
		if err := ensureDirInside(root, parent, req.GetUnixUid()); err != nil {
			return nil, mapFileErr(err)
		}
	}
	tmpName := path.Dir(destRel) + "/.up-arc-" + strconv.Itoa(os.Getpid())
	if path.Dir(destRel) == "." {
		tmpName = ".up-arc-" + strconv.Itoa(os.Getpid())
	}
	tmpFile, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return nil, mapFileErr(err)
	}
	cleanup := true
	defer func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
		}
		if cleanup {
			_ = root.Remove(tmpName)
		}
	}()

	var werr error
	if format == "zip" {
		werr = writeZipArchive(root, tmpFile, srcs)
	} else {
		werr = writeTarGzArchive(root, tmpFile, srcs)
	}
	if werr != nil {
		return nil, mapFileErr(werr)
	}
	st, err := tmpFile.Stat()
	if err != nil {
		return nil, mapFileErr(err)
	}
	if err := chownFD(tmpFile, req.GetUnixUid()); err != nil {
		return nil, mapFileErr(err)
	}
	if err := tmpFile.Close(); err != nil {
		tmpFile = nil
		return nil, mapFileErr(err)
	}
	tmpFile = nil
	if err := root.Rename(tmpName, destRel); err != nil {
		return nil, mapFileErr(err)
	}
	cleanup = false
	return &agentv1.CompressFilesResponse{DestPath: destRel, Size: st.Size()}, nil
}

func walkInsideRoot(root *os.Root, rel, base string, seen *int64, fn func(rel, arcName string, info fs.FileInfo, f *os.File) error) error {
	info, err := root.Lstat(rel)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil // never follow or pack symlinks
	}
	arcName := base
	if info.IsDir() {
		dir, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		entries, rerr := dir.ReadDir(-1)
		_ = dir.Close()
		if rerr != nil {
			return rerr
		}
		if err := fn(rel, arcName+"/", info, nil); err != nil {
			return err
		}
		for _, de := range entries {
			if err := walkInsideRoot(root, rel+"/"+de.Name(), arcName+"/"+de.Name(), seen, fn); err != nil {
				return err
			}
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	*seen += info.Size()
	if *seen > maxExtractBytes {
		return fmt.Errorf("selected files exceed %d bytes archive limit", maxExtractBytes)
	}
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return fn(rel, arcName, info, f)
}

func writeZipArchive(root *os.Root, out io.Writer, srcs []string) error {
	zw := zip.NewWriter(out)
	var seen int64
	for _, src := range srcs {
		err := walkInsideRoot(root, src, path.Base(src), &seen, func(_, arcName string, info fs.FileInfo, f *os.File) error {
			hdr, err := zip.FileInfoHeader(info)
			if err != nil {
				return err
			}
			hdr.Name = arcName
			if info.IsDir() {
				hdr.Method = zip.Store
				_, err := zw.CreateHeader(hdr)
				return err
			}
			hdr.Method = zip.Deflate
			w, err := zw.CreateHeader(hdr)
			if err != nil {
				return err
			}
			_, err = io.Copy(w, f)
			return err
		})
		if err != nil {
			_ = zw.Close()
			return err
		}
	}
	return zw.Close()
}

func writeTarGzArchive(root *os.Root, out io.Writer, srcs []string) error {
	gw := gzip.NewWriter(out)
	tw := tar.NewWriter(gw)
	var seen int64
	for _, src := range srcs {
		err := walkInsideRoot(root, src, path.Base(src), &seen, func(_, arcName string, info fs.FileInfo, f *os.File) error {
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			hdr.Name = arcName
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if f == nil {
				return nil
			}
			_, err = io.Copy(tw, f)
			return err
		})
		if err != nil {
			_ = tw.Close()
			_ = gw.Close()
			return err
		}
	}
	if err := tw.Close(); err != nil {
		_ = gw.Close()
		return err
	}
	return gw.Close()
}

// RepairPermissions resets file/directory permissions and ownership cleanly inside root
// (0755 for subdirectories, 0644 for regular files, skipping protected dirs and symlinks).
func (m *FileManager) RepairPermissions(req *agentv1.RepairPermissionsRequest) (*agentv1.RepairPermissionsResponse, error) {
	if m.shouldDrop() {
		var out agentv1.RepairPermissionsResponse
		if err := m.callWorker(req.GetUnixUid(), "repair", req, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
	rel, err := cleanRel(req.GetPath())
	if err != nil {
		return nil, err
	}
	if rel != "." && isProtectedSystemPath(rel) {
		return nil, status.Error(codes.PermissionDenied, "system-managed path cannot be modified")
	}
	root, _, err := m.openHome(req.GetUnixUid())
	if err != nil {
		return nil, err
	}
	defer root.Close()

	var dirsFixed, filesFixed uint32
	if err := repairWalk(root, rel, req.GetUnixUid(), true, &dirsFixed, &filesFixed); err != nil {
		return nil, mapFileErr(err)
	}
	return &agentv1.RepairPermissionsResponse{DirsFixed: dirsFixed, FilesFixed: filesFixed}, nil
}

func repairWalk(root *os.Root, rel string, uid uint32, isStart bool, dirsFixed, filesFixed *uint32) error {
	if rel != "." && isProtectedSystemPath(rel) {
		return nil
	}
	f, st, err := openNoSymlink(root, rel, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		defer f.Close()
		if st.Mode().IsRegular() {
			if st.Mode().Perm() != 0o644 {
				if err := f.Chmod(0o644); err != nil {
					return err
				}
				*filesFixed++
			}
			_ = chownFD(f, uid)
		}
		return nil
	}
	entries, rerr := f.ReadDir(-1)
	if !(isStart && rel == ".") {
		if st.Mode().Perm() != 0o755 {
			if err := f.Chmod(0o755); err != nil {
				_ = f.Close()
				return err
			}
			*dirsFixed++
		}
		_ = chownFD(f, uid)
	}
	_ = f.Close()
	if rerr != nil {
		return rerr
	}
	for _, de := range entries {
		if de.Type()&os.ModeSymlink != 0 {
			continue
		}
		child := de.Name()
		if rel != "." {
			child = rel + "/" + de.Name()
		}
		if err := repairWalk(root, child, uid, false, dirsFixed, filesFixed); err != nil {
			return err
		}
	}
	return nil
}
