package agent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/metadata"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
)

type mockBackupStream struct {
	ctx    context.Context
	chunks []*agentv1.FileChunk
}

type fakeExportEngine struct{ DryEngine }

func (fakeExportEngine) ExportSQL(_ context.Context, _ uint32, dbName string, w io.Writer) error {
	_, err := io.WriteString(w, "-- Dump for "+dbName+"\nSELECT 1;\n")
	return err
}

func (m *mockBackupStream) Send(c *agentv1.FileChunk) error {
	m.chunks = append(m.chunks, c)
	return nil
}
func (m *mockBackupStream) SetHeader(metadata.MD) error  { return nil }
func (m *mockBackupStream) SendHeader(metadata.MD) error { return nil }
func (m *mockBackupStream) SetTrailer(metadata.MD)       {}
func (m *mockBackupStream) Context() context.Context     { return m.ctx }
func (m *mockBackupStream) SendMsg(any) error            { return nil }
func (m *mockBackupStream) RecvMsg(any) error            { return nil }

func TestDownloadAccountBackupArchive(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "100001")
	if err := os.MkdirAll(filepath.Join(home, "public_html"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "public_html", "index.php"), []byte("<?php echo 'ok';"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Excluded caches and symlinks must stay out of the one-click archive.
	if err := os.MkdirAll(filepath.Join(home, ".cache", "pip"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".cache", "pip", "junk.bin"), []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/etc/passwd", filepath.Join(home, "public_html", "leak"))

	svc := &Service{
		Roles: []string{"web", "db"},
		Files: &FileManager{Root: root},
		DBs:   &DBReconciler{Engine: fakeExportEngine{}},
	}
	stream := &mockBackupStream{ctx: context.Background()}
	err := svc.DownloadAccountBackup(&agentv1.DownloadAccountBackupRequest{
		UnixUid:   100001,
		Username:  "alice",
		Databases: []string{"t100001_wp"},
	}, stream)
	if err != nil {
		t.Fatalf("DownloadAccountBackup failed: %v", err)
	}
	if len(stream.chunks) == 0 || stream.chunks[0].GetFilename() == "" {
		t.Fatalf("expected streamed filename chunk, got %#v", stream.chunks)
	}

	var raw bytes.Buffer
	for _, c := range stream.chunks {
		raw.Write(c.GetData())
	}
	gr, err := gzip.NewReader(&raw)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	seen := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar next: %v", err)
		}
		if hdr.Typeflag == tar.TypeReg {
			b, _ := io.ReadAll(tr)
			seen[hdr.Name] = string(b)
		}
	}
	if seen["home/public_html/index.php"] != "<?php echo 'ok';" {
		t.Fatalf("missing website file in archive: %#v", seen)
	}
	if dump, ok := seen["databases/t100001_wp.sql"]; !ok || dump != "-- Dump for t100001_wp\nSELECT 1;\n" {
		t.Fatalf("missing or wrong DB dump in archive: %#v", seen)
	}
	if _, ok := seen["home/.cache/pip/junk.bin"]; ok {
		t.Fatal("excluded .cache entry appeared in archive")
	}
	if _, ok := seen["home/public_html/leak"]; ok {
		t.Fatal("symlink appeared in archive")
	}
}

func TestFSWorkerBackupHomeStreamsTarAndRejectsCrossTenant(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "100001")
	if err := os.MkdirAll(filepath.Join(home, "public_html"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "public_html", "app.php"), []byte("<?php // hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "id_ed25519"), []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	var in, out bytes.Buffer
	_ = writeFrame(&in, fsWorkerReq{Op: "backup_home", Payload: []byte(`{"unixUid":100001}`)})
	if err := RunFSWorker(root, 100001, &in, &out); err != nil {
		t.Fatal(err)
	}
	var tarBuf bytes.Buffer
	for {
		var wr fsWorkerResp
		if err := readFrame(&out, &wr); err != nil {
			t.Fatal(err)
		}
		if wr.ErrCode != 0 {
			t.Fatalf("backup_home error: %d %s", wr.ErrCode, wr.ErrMsg)
		}
		tarBuf.Write(wr.Chunk)
		if wr.Done {
			break
		}
	}
	tr := tar.NewReader(&tarBuf)
	seen := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			b, _ := io.ReadAll(tr)
			seen[h.Name] = string(b)
		}
	}
	if seen["home/public_html/app.php"] != "<?php // hi" {
		t.Fatalf("expected app.php in backup_home tar, got %v", seen)
	}
	if _, leaked := seen["home/.ssh/id_ed25519"]; leaked {
		t.Fatal(".ssh must be excluded from backup_home tar")
	}

	// Cross-tenant backup_home rejected.
	in.Reset()
	out.Reset()
	_ = writeFrame(&in, fsWorkerReq{Op: "backup_home", Payload: []byte(`{"unixUid":100002}`)})
	if err := RunFSWorker(root, 100001, &in, &out); err != nil {
		t.Fatal(err)
	}
	var deny fsWorkerResp
	_ = readFrame(&out, &deny)
	if deny.ErrCode == 0 {
		t.Fatal("expected cross-tenant backup_home to be denied")
	}
}

type spoolCheckEngine struct {
	DryEngine
	spoolDir string
	sawFD    bool
}

func (e *spoolCheckEngine) ExportSQL(_ context.Context, _ uint32, dbName string, w io.Writer) error {
	if entries, err := os.ReadDir("/proc/self/fd"); err == nil {
		for _, ent := range entries {
			if target, lerr := os.Readlink(filepath.Join("/proc/self/fd", ent.Name())); lerr == nil {
				if strings.HasPrefix(target, filepath.Join(e.spoolDir, "up-sqldump-")) && strings.HasSuffix(target, " (deleted)") {
					e.sawFD = true
				}
			}
		}
	}
	_, err := io.WriteString(w, "-- "+dbName+"\n")
	return err
}

func TestDownloadAccountBackupUsesDiskSpoolDir(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "100002")
	if err := os.MkdirAll(filepath.Join(home, "public_html"), 0o755); err != nil {
		t.Fatal(err)
	}
	customSpool := filepath.Join(t.TempDir(), "agent-spool")
	eng := &spoolCheckEngine{spoolDir: customSpool}
	svc := &Service{
		Roles:    []string{"web", "db"},
		Files:    &FileManager{Root: root},
		DBs:      &DBReconciler{Engine: eng},
		SpoolDir: customSpool,
	}
	stream := &mockBackupStream{ctx: context.Background()}
	if err := svc.DownloadAccountBackup(&agentv1.DownloadAccountBackupRequest{
		UnixUid:   100002,
		Username:  "bob",
		Databases: []string{"t100002_db"},
	}, stream); err != nil {
		t.Fatalf("DownloadAccountBackup failed: %v", err)
	}
	info, err := os.Stat(customSpool)
	if err != nil {
		t.Fatalf("expected SpoolDir created: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 spool perms, got %#o", info.Mode().Perm())
	}
	if !eng.sawFD {
		t.Fatal("expected SQL dump spool fd to be unlinked inside configured SpoolDir")
	}
	rem, _ := os.ReadDir(customSpool)
	if len(rem) != 0 {
		t.Fatalf("expected no lingering files in spool dir, got %v", rem)
	}
	// Default empty SpoolDir must avoid /tmp and select /var/tmp when /var/lib/ultrapanel/tmp is unwritable.
	dir, err := ensureBackupSpoolDir("")
	if err != nil {
		t.Fatalf("ensureBackupSpoolDir failed: %v", err)
	}
	if dir == "/tmp" {
		t.Fatalf("default spool dir must not be /tmp (tmpfs)")
	}
}

func TestDownloadAccountBackupMultiSiteUID(t *testing.T) {
	root := t.TempDir()
	mainHome := filepath.Join(root, "100001")
	siteHome := filepath.Join(root, "100002")
	for _, dir := range []string{filepath.Join(mainHome, "public_html"), filepath.Join(siteHome, "public_html")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(mainHome, "public_html", "main.txt"), []byte("main-site"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteHome, "public_html", "addon.txt"), []byte("addon-site"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(siteHome, ".cache"), 0o755)
	_ = os.WriteFile(filepath.Join(siteHome, ".cache", "skip"), []byte("x"), 0o644)

	svc := &Service{
		Roles: []string{"web", "db"},
		Files: &FileManager{Root: root},
		DBs:   &DBReconciler{Engine: fakeExportEngine{}},
	}
	stream := &mockBackupStream{ctx: context.Background()}
	err := svc.DownloadAccountBackup(&agentv1.DownloadAccountBackupRequest{
		UnixUid:  100001,
		Username: "alice",
		SiteHomes: []*agentv1.DownloadSiteHome{
			{UnixUid: 100001, Domain: "main.example"}, // deduplicated with UnixUid
			{UnixUid: 100002, Domain: "addon.example"},
			{UnixUid: 100002, Domain: "addon2.example"}, // deduplicated with 100002
			{UnixUid: 100099, Domain: "missing.example"},
		},
	}, stream)
	if err != nil {
		t.Fatalf("DownloadAccountBackup failed: %v", err)
	}
	var raw bytes.Buffer
	for _, c := range stream.chunks {
		raw.Write(c.GetData())
	}
	gr, err := gzip.NewReader(&raw)
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	seen := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag == tar.TypeReg {
			b, _ := io.ReadAll(tr)
			seen[hdr.Name] = string(b)
		}
	}
	if seen["home/public_html/main.txt"] != "main-site" {
		t.Fatalf("missing main home file: %#v", seen)
	}
	if seen["site-homes/100002/public_html/addon.txt"] != "addon-site" {
		t.Fatalf("missing per-site home file: %#v", seen)
	}
	if _, ok := seen["site-homes/100002/.cache/skip"]; ok {
		t.Fatal(".cache in per-site home must be excluded")
	}

	if err := svc.DownloadAccountBackup(&agentv1.DownloadAccountBackupRequest{
		UnixUid:   100001,
		Username:  "alice",
		SiteHomes: []*agentv1.DownloadSiteHome{{UnixUid: 999, Domain: "bad"}},
	}, &mockBackupStream{ctx: context.Background()}); err == nil {
		t.Fatal("expected invalid site unix_uid to be rejected")
	}
}
