package agent

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
)

var reSafeBackupUser = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// ensureBackupSpoolDir resolves and creates (0700) a disk-backed temporary
// directory for SQL dump spools, avoiding /tmp (often RAM-backed tmpfs on EL10).
func ensureBackupSpoolDir(cfgDir string) (string, error) {
	if d := strings.TrimSpace(cfgDir); d != "" {
		clean := filepath.Clean(d)
		if !filepath.IsAbs(clean) {
			return "", errors.New("spool dir must be absolute")
		}
		if err := os.MkdirAll(clean, 0o700); err != nil {
			return "", err
		}
		return clean, nil
	}
	candidates := make([]string, 0, 3)
	if env := strings.TrimSpace(os.Getenv("ULTRAPANEL_SPOOL_DIR")); env != "" && filepath.IsAbs(filepath.Clean(env)) {
		candidates = append(candidates, filepath.Clean(env))
	}
	candidates = append(candidates, "/var/lib/ultrapanel/tmp", "/var/tmp")
	var lastErr error
	for _, dir := range candidates {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			lastErr = err
			continue
		}
		f, err := os.CreateTemp(dir, ".up-probe-*")
		if err == nil {
			name := f.Name()
			_ = f.Close()
			_ = os.Remove(name)
			return dir, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no disk-backed spool directory available")
	}
	return "", lastErr
}

func isExcludedBackupPath(rel string) bool {
	if rel == "." || rel == "" {
		return false
	}
	for _, prefix := range []string{".cache", ".local", ".config", ".ssh", ".bash_history", ".viminfo"} {
		if rel == prefix || strings.HasPrefix(rel, prefix+"/") {
			return true
		}
	}
	base := path.Base(rel)
	return strings.HasPrefix(base, ".restore-")
}

// writeHomeTar writes a tenant's home directory into tw under home/ using kernel os.Root
// confinement, O_NOFOLLOW, and regular-file checks (safe to run unprivileged inside fs-worker).
func writeHomeTar(ctx context.Context, homeRoot *os.Root, tw *tar.Writer) error {
	return writeHomeTarAt(ctx, homeRoot, tw, "home")
}

func writeHomeTarAt(ctx context.Context, homeRoot *os.Root, tw *tar.Writer, rootPrefix string) error {
	now := time.Now().UTC()
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeDir, Name: rootPrefix + "/", Mode: 0o755, ModTime: now,
	}); err != nil {
		return err
	}
	return fs.WalkDir(homeRoot.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if isExcludedBackupPath(rel) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if rel == "." {
			return nil
		}
		// Skip symlinks and special device/socket nodes to keep backups self-contained and safe.
		typ := d.Type()
		if typ&fs.ModeSymlink != 0 || typ&(fs.ModeDevice|fs.ModeNamedPipe|fs.ModeSocket) != 0 {
			return nil
		}
		if d.IsDir() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			return tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeDir,
				Name:     path.Join(rootPrefix, rel) + "/",
				Mode:     int64(info.Mode().Perm()),
				ModTime:  info.ModTime(),
			})
		}
		f, err := homeRoot.OpenFile(filepath.FromSlash(rel), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     path.Join(rootPrefix, rel),
			Size:     info.Size(),
			Mode:     int64(info.Mode().Perm()),
			ModTime:  info.ModTime(),
		}); err != nil {
			return err
		}
		_, err = io.CopyN(tw, f, info.Size())
		return err
	})
}

// copyTarEntries streams entries from srcTar (produced by unprivileged fs-worker) into dstTar,
// optionally relocating entries from home/... under rewritePrefix/... for isolated site homes.
func copyTarEntries(srcTar *tar.Reader, dstTar *tar.Writer, rewritePrefix string) error {
	for {
		hdr, err := srcTar.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		// Enforce path safety even across IPC from unprivileged worker.
		name := strings.TrimLeft(filepath.ToSlash(hdr.Name), "/")
		if name == "" || name == ".." || strings.HasPrefix(name, "../") || strings.Contains(name, "/../") || strings.ContainsRune(name, 0) {
			return errors.New("unsafe tar path from fs-worker")
		}
		if hdr.Typeflag != tar.TypeDir && hdr.Typeflag != tar.TypeReg {
			continue
		}
		if rewritePrefix != "" {
			switch {
			case name == "home" || name == "home/":
				name = rewritePrefix + "/"
			case strings.HasPrefix(name, "home/"):
				name = path.Join(rewritePrefix, strings.TrimPrefix(name, "home/"))
				if hdr.Typeflag == tar.TypeDir {
					name += "/"
				}
			default:
				name = path.Join(rewritePrefix, name)
				if hdr.Typeflag == tar.TypeDir {
					name += "/"
				}
			}
		}
		cp := *hdr
		cp.Name = name
		if err := dstTar.WriteHeader(&cp); err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg && hdr.Size > 0 {
			if _, err := io.CopyN(dstTar, srcTar, hdr.Size); err != nil {
				return err
			}
		}
	}
}

// DownloadAccountBackup streams a gzipped tar archive containing the tenant's home directory
// (files under home/) and fresh MySQL logical dumps (files under databases/<name>.sql).
// SQL dumps spool through unlinked temp files (zero multi-GB RAM buffering) and home reads
// execute inside dropped-privilege `fs-worker` whenever DropPrivileges is enabled.
func (s *Service) DownloadAccountBackup(req *agentv1.DownloadAccountBackupRequest, stream agentv1.NodeAgent_DownloadAccountBackupServer) error {
	uid := req.GetUnixUid()
	if uid < minFileTenantUID || uid > maxUID {
		return status.Errorf(codes.InvalidArgument, "unix_uid must be in [%d, %d]", minFileTenantUID, maxUID)
	}
	user := strings.TrimSpace(req.GetUsername())
	if !reSafeBackupUser.MatchString(user) {
		user = fmt.Sprintf("t%d", uid)
	}

	seenSiteUID := map[uint32]bool{uid: true}
	var extraUIDs []uint32
	for _, sh := range req.GetSiteHomes() {
		suid := sh.GetUnixUid()
		if suid < minFileTenantUID || suid > maxUID {
			return status.Errorf(codes.InvalidArgument, "site unix_uid must be in [%d, %d]", minFileTenantUID, maxUID)
		}
		if seenSiteUID[suid] {
			continue
		}
		seenSiteUID[suid] = true
		extraUIDs = append(extraUIDs, suid)
	}

	rootDir := ""
	switch {
	case s.Files != nil && s.Files.Root != "":
		rootDir = s.Files.Root
	case s.Tenants != nil && s.Tenants.Root != "":
		rootDir = s.Tenants.Root
	case s.Backups != nil && s.Backups.Root != "":
		rootDir = s.Backups.Root
	}
	if rootDir == "" {
		return status.Error(codes.FailedPrecondition, "tenant root directory is not configured")
	}

	type openedHome struct {
		uid  uint32
		root *os.Root
	}
	useWorker := s.Files != nil && s.Files.shouldDrop()
	var homeRoot *os.Root
	var extraHomes []openedHome
	defer func() {
		if homeRoot != nil {
			_ = homeRoot.Close()
		}
		for _, eh := range extraHomes {
			_ = eh.root.Close()
		}
	}()
	if !useWorker {
		homeDir := filepath.Join(rootDir, strconv.FormatUint(uint64(uid), 10))
		var err error
		homeRoot, err = os.OpenRoot(homeDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return status.Error(codes.NotFound, "tenant home directory does not exist on this node")
			}
			return mapFileErr(err)
		}
		for _, suid := range extraUIDs {
			sroot, serr := os.OpenRoot(filepath.Join(rootDir, strconv.FormatUint(uint64(suid), 10)))
			if errors.Is(serr, os.ErrNotExist) {
				continue
			}
			if serr != nil {
				return mapFileErr(serr)
			}
			extraHomes = append(extraHomes, openedHome{uid: suid, root: sroot})
		}
	}

	var eng StudioEngine
	if len(req.GetDatabases()) > 0 {
		var err error
		eng, err = s.requireStudio()
		if err != nil {
			return err
		}
	}

	archiveName := fmt.Sprintf("%s-backup-%s.tar.gz", user, time.Now().UTC().Format("20060102-150405"))
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)

	go func() {
		var werr error
		defer func() {
			_ = pw.CloseWithError(werr)
			errCh <- werr
		}()

		gw := gzip.NewWriter(pw)
		tw := tar.NewWriter(gw)
		defer func() {
			if cerr := tw.Close(); cerr != nil && werr == nil {
				werr = cerr
			}
			if cerr := gw.Close(); cerr != nil && werr == nil {
				werr = cerr
			}
		}()

		ctx := stream.Context()
		now := time.Now().UTC()

		// 1. Fresh database SQL dumps under databases/<name>.sql via unlinked temp spool (no RAM bloat).
		if len(req.GetDatabases()) > 0 {
			if err := tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeDir, Name: "databases/", Mode: 0o755, ModTime: now,
			}); err != nil {
				werr = err
				return
			}
			var spoolDir string
			for _, dbName := range req.GetDatabases() {
				if !reDBName.MatchString(dbName) {
					werr = status.Error(codes.InvalidArgument, "invalid database name")
					return
				}
				if spoolDir == "" {
					var derr error
					spoolDir, derr = ensureBackupSpoolDir(s.SpoolDir)
					if derr != nil {
						werr = status.Error(codes.Internal, "create dump spool dir failed")
						return
					}
				}
				spool, serr := os.CreateTemp(spoolDir, "up-sqldump-*")
				if serr != nil {
					werr = status.Error(codes.Internal, "create dump spool failed")
					return
				}
				_ = os.Remove(spool.Name()) // unlink immediately while open
				if err := eng.ExportSQL(ctx, uid, dbName, spool); err != nil {
					_ = spool.Close()
					werr = status.Error(codes.InvalidArgument, "database export failed")
					return
				}
				st, serr := spool.Stat()
				if serr != nil {
					_ = spool.Close()
					werr = status.Error(codes.Internal, "stat dump spool failed")
					return
				}
				if _, serr := spool.Seek(0, io.SeekStart); serr != nil {
					_ = spool.Close()
					werr = status.Error(codes.Internal, "seek dump spool failed")
					return
				}
				if err := tw.WriteHeader(&tar.Header{
					Typeflag: tar.TypeReg,
					Name:     path.Join("databases", dbName+".sql"),
					Size:     st.Size(),
					Mode:     0o640,
					ModTime:  now,
				}); err != nil {
					_ = spool.Close()
					werr = err
					return
				}
				_, cerr := io.CopyN(tw, spool, st.Size())
				_ = spool.Close()
				if cerr != nil {
					werr = cerr
					return
				}
			}
		}

		// 2. Tenant home directory under home/ plus any isolated per-site homes under site-homes/<uid>/
		// (via dropped-privilege fs-worker per UID in production).
		streamUIDViaWorker := func(targetUID uint32, rewritePrefix string) error {
			wpr, wpw := io.Pipe()
			workerErr := make(chan error, 1)
			go func() {
				err := s.Files.backupHomeViaWorker(ctx, targetUID, wpw)
				_ = wpw.CloseWithError(err)
				workerErr <- err
			}()
			copyErr := copyTarEntries(tar.NewReader(wpr), tw, rewritePrefix)
			_ = wpr.CloseWithError(copyErr)
			if err := <-workerErr; err != nil {
				return err
			}
			return copyErr
		}
		if useWorker {
			if err := streamUIDViaWorker(uid, ""); err != nil {
				werr = err
				return
			}
			wroteSiteRoot := false
			for _, suid := range extraUIDs {
				if !wroteSiteRoot {
					if err := tw.WriteHeader(&tar.Header{
						Typeflag: tar.TypeDir, Name: "site-homes/", Mode: 0o755, ModTime: now,
					}); err != nil {
						werr = err
						return
					}
					wroteSiteRoot = true
				}
				err := streamUIDViaWorker(suid, path.Join("site-homes", strconv.FormatUint(uint64(suid), 10)))
				if status.Code(err) == codes.NotFound {
					continue
				}
				if err != nil {
					werr = err
					return
				}
			}
			return
		}
		if err := writeHomeTar(ctx, homeRoot, tw); err != nil {
			werr = err
			return
		}
		if len(extraHomes) > 0 {
			if err := tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeDir, Name: "site-homes/", Mode: 0o755, ModTime: now,
			}); err != nil {
				werr = err
				return
			}
			for _, eh := range extraHomes {
				if err := writeHomeTarAt(ctx, eh.root, tw, path.Join("site-homes", strconv.FormatUint(uint64(eh.uid), 10))); err != nil {
					werr = err
					return
				}
			}
		}
	}()

	buf := make([]byte, downloadChunkSize)
	first := true
	for {
		n, rerr := pr.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			msg := &agentv1.FileChunk{Data: chunk}
			if first {
				msg.Filename = archiveName
				first = false
			}
			if serr := stream.Send(msg); serr != nil {
				_ = pr.CloseWithError(serr)
				<-errCh
				return serr
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			<-errCh
			return rerr
		}
	}
	return <-errCh
}
