package agent

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
)

func newTestFileManager(t *testing.T) (*FileManager, string) {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "100001")
	if err := os.MkdirAll(filepath.Join(home, "public_html"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "public_html", "index.php"), []byte("<?php echo 'ok';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return &FileManager{Root: root}, home
}

func wantCode(t *testing.T, err error, want codes.Code) {
	t.Helper()
	if err == nil {
		t.Fatalf("got nil error, want gRPC code %v", want)
	}
	if got := status.Code(err); got != want {
		t.Fatalf("got code %v (%v), want %v", got, err, want)
	}
}

func TestFileManagerLifecycleAndArchives(t *testing.T) {
	fm, home := newTestFileManager(t)
	uid := uint32(100001)

	// List root & subdir
	res, err := fm.List(&agentv1.ListFilesRequest{UnixUid: uid, Path: ""})
	if err != nil || res.Path != "." || len(res.Entries) != 1 || res.Entries[0].Name != "public_html" || !res.Entries[0].IsDir {
		t.Fatalf("list root = %+v, err=%v", res, err)
	}
	sub, err := fm.List(&agentv1.ListFilesRequest{UnixUid: uid, Path: "/public_html"})
	if err != nil || sub.Path != "public_html" || len(sub.Entries) != 1 || sub.Entries[0].Name != "index.php" {
		t.Fatalf("list public_html = %+v, err=%v", sub, err)
	}

	// Read, Write, Create, Rename, Chmod, Delete
	rf, err := fm.Read(&agentv1.ReadFileRequest{UnixUid: uid, Path: "public_html/index.php"})
	if err != nil || string(rf.Content) != "<?php echo 'ok';\n" || rf.IsBinary {
		t.Fatalf("read = %+v, err=%v", rf, err)
	}
	if _, err := fm.Write(&agentv1.WriteFileRequest{UnixUid: uid, Path: "public_html/app.txt", Content: []byte("hello"), CreateOnly: true}); err != nil {
		t.Fatalf("write new: %v", err)
	}
	// CreateOnly refuses second write
	_, err = fm.Write(&agentv1.WriteFileRequest{UnixUid: uid, Path: "public_html/app.txt", Content: []byte("dup"), CreateOnly: true})
	wantCode(t, err, codes.AlreadyExists)

	if _, err := fm.Create(&agentv1.CreateFileEntryRequest{UnixUid: uid, Path: "public_html/assets", IsDir: true, Mode: 0o750}); err != nil {
		t.Fatalf("create dir: %v", err)
	}
	if _, err := fm.Rename(&agentv1.RenameFileEntryRequest{UnixUid: uid, OldPath: "public_html/app.txt", NewPath: "public_html/assets/app.txt"}); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if _, err := fm.Chmod(&agentv1.ChmodFileEntryRequest{UnixUid: uid, Path: "public_html/assets/app.txt", Mode: 0o600}); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	st, err := os.Stat(filepath.Join(home, "public_html/assets/app.txt"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("stat after chmod = %v, %v", st, err)
	}

	// Compress -> Extract round-trip
	comp, err := fm.Compress(&agentv1.CompressFilesRequest{UnixUid: uid, DestPath: "backup.tar.gz", Paths: []string{"public_html"}, Format: "tar.gz"})
	if err != nil || comp.Size == 0 {
		t.Fatalf("compress tar.gz = %+v, err=%v", comp, err)
	}
	ext, err := fm.Extract(&agentv1.ExtractArchiveRequest{UnixUid: uid, ArchivePath: "backup.tar.gz", DestDir: "restored"})
	if err != nil || ext.FilesExtracted < 3 {
		t.Fatalf("extract = %+v, err=%v", ext, err)
	}
	got, err := os.ReadFile(filepath.Join(home, "restored/public_html/assets/app.txt"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("restored content = %q, err=%v", got, err)
	}

	// Delete
	if _, err := fm.Delete(&agentv1.DeleteFileEntryRequest{UnixUid: uid, Path: "restored"}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "restored")); !os.IsNotExist(err) {
		t.Fatalf("restored still exists: %v", err)
	}

	// Copy file & directory tree, plus boundary guards.
	cpFile, err := fm.Copy(&agentv1.CopyFileEntryRequest{
		UnixUid: uid, SrcPath: "public_html/assets/app.txt", DestPath: "public_html/assets/app_copy.txt",
	})
	if err != nil || cpFile.FilesCopied != 1 {
		t.Fatalf("copy file = %+v, err=%v", cpFile, err)
	}
	cpDir, err := fm.Copy(&agentv1.CopyFileEntryRequest{
		UnixUid: uid, SrcPath: "public_html", DestPath: "public_html_clone",
	})
	if err != nil || cpDir.FilesCopied < 3 {
		t.Fatalf("copy dir = %+v, err=%v", cpDir, err)
	}
	if b, rerr := os.ReadFile(filepath.Join(home, "public_html_clone/assets/app_copy.txt")); rerr != nil || string(b) != "hello" {
		t.Fatalf("copied dir content mismatch: %q, err=%v", b, rerr)
	}
	// Duplicate without overwrite rejects with AlreadyExists; self-copy rejects with InvalidArgument.
	_, err = fm.Copy(&agentv1.CopyFileEntryRequest{
		UnixUid: uid, SrcPath: "public_html/assets/app.txt", DestPath: "public_html/assets/app_copy.txt",
	})
	wantCode(t, err, codes.AlreadyExists)
	_, err = fm.Copy(&agentv1.CopyFileEntryRequest{
		UnixUid: uid, SrcPath: "public_html", DestPath: "public_html/inside",
	})
	wantCode(t, err, codes.InvalidArgument)

	// Standalone .gz extraction (e.g. dump.sql.gz -> dump.sql).
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte("SELECT 1;\n"))
	_ = gw.Close()
	if err := os.WriteFile(filepath.Join(home, "dump.sql.gz"), gzBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	gzExt, err := fm.Extract(&agentv1.ExtractArchiveRequest{UnixUid: uid, ArchivePath: "dump.sql.gz", DestDir: "public_html"})
	if err != nil || gzExt.FilesExtracted != 1 {
		t.Fatalf("extract .gz = %+v, err=%v", gzExt, err)
	}
	if b, rerr := os.ReadFile(filepath.Join(home, "public_html/dump.sql")); rerr != nil || string(b) != "SELECT 1;\n" {
		t.Fatalf("extracted .gz content mismatch: %q, err=%v", b, rerr)
	}
}

func TestFileManagerSecurityBoundaries(t *testing.T) {
	fm, home := newTestFileManager(t)
	uid := uint32(100001)

	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Symlink escape out of tenant home
	if err := os.Symlink(outsideFile, filepath.Join(home, "public_html", "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("index.php", filepath.Join(home, "public_html", "link_local")); err != nil {
		t.Fatal(err)
	}

	_, err := fm.List(&agentv1.ListFilesRequest{UnixUid: 99999, Path: "."})
	wantCode(t, err, codes.InvalidArgument)
	_, err = fm.List(&agentv1.ListFilesRequest{UnixUid: uid, Path: "../outside"})
	wantCode(t, err, codes.PermissionDenied)
	_, err = fm.Read(&agentv1.ReadFileRequest{UnixUid: uid, Path: "public_html/escape"})
	wantCode(t, err, codes.PermissionDenied)
	_, err = fm.Write(&agentv1.WriteFileRequest{UnixUid: uid, Path: "public_html/escape", Content: []byte("pwn")})
	wantCode(t, err, codes.PermissionDenied)
	_, err = fm.Chmod(&agentv1.ChmodFileEntryRequest{UnixUid: uid, Path: "public_html/link_local", Mode: 0o644})
	wantCode(t, err, codes.PermissionDenied)
	_, err = fm.Chmod(&agentv1.ChmodFileEntryRequest{UnixUid: uid, Path: "public_html/index.php", Mode: 0o4755})
	wantCode(t, err, codes.InvalidArgument)

	// Protected runtime paths & root '.'
	for _, p := range []string{".", ".local", ".local/share/containers", ".config/systemd", ".php/sessions"} {
		_, err = fm.Write(&agentv1.WriteFileRequest{UnixUid: uid, Path: p + "/x", Content: []byte("x")})
		if p != "." {
			wantCode(t, err, codes.PermissionDenied)
		}
		_, err = fm.Delete(&agentv1.DeleteFileEntryRequest{UnixUid: uid, Path: p})
		wantCode(t, err, codes.PermissionDenied)
	}

	// Zip-slip malicious archive blocked
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("../../etc/evil")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("pwn"))
	_ = zw.Close()
	if err := os.WriteFile(filepath.Join(home, "evil.zip"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = fm.Extract(&agentv1.ExtractArchiveRequest{UnixUid: uid, ArchivePath: "evil.zip", DestDir: "public_html"})
	wantCode(t, err, codes.PermissionDenied)

	// Binary file detection
	if err := os.WriteFile(filepath.Join(home, "public_html", "bin.dat"), []byte{0x7f, 'E', 'L', 'F', 0x00, 0x01}, 0o644); err != nil {
		t.Fatal(err)
	}
	rf, err := fm.Read(&agentv1.ReadFileRequest{UnixUid: uid, Path: "public_html/bin.dat"})
	if err != nil || !rf.IsBinary {
		t.Fatalf("binary detection failed: %+v, err=%v", rf, err)
	}
}
