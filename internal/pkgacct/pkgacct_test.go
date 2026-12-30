package pkgacct

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type fakeDumper map[string]string

func (f fakeDumper) StreamDump(_ context.Context, dbName string, w io.Writer) error {
	_, err := io.WriteString(w, f[dbName])
	return err
}

func TestExportAndInspectPortableBundle(t *testing.T) {
	homeRoot := t.TempDir()
	home := filepath.Join(homeRoot, "100001")
	if err := os.MkdirAll(filepath.Join(home, "public_html"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "public_html", "index.php"), []byte("<?php echo 'hello';"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".cache"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".cache", "skip.bin"), []byte("ignored"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/etc/passwd", filepath.Join(home, "public_html", "badlink"))

	sqlDump := "CREATE TABLE t1 (id INT PRIMARY KEY);\nINSERT INTO t1 VALUES (1);\n"
	manifest := Manifest{
		Account: AccountSpec{
			Username:  "alice",
			Email:     "alice@example.com",
			OriginUID: 100001,
			WebServer: "nginx",
		},
		Sites: []SiteSpec{{Name: "example.com", Docroot: "public_html", PHPVersion: "8.4"}},
		Databases: []DatabaseSpec{
			{Name: "t100001_wp", Suffix: "wp", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci"},
		},
	}

	var archive bytes.Buffer
	exp := &Exporter{HomeRoot: homeRoot, Dumper: fakeDumper{"t100001_wp": sqlDump}}
	cs, err := exp.Export(context.Background(), manifest, &archive)
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}
	if cs.FilesCount != 1 || cs.HomeBytes != 19 || len(cs.DatabaseDumps) != 1 {
		t.Fatalf("unexpected checksums summary: %+v", cs)
	}
	wantSum := sha256.Sum256([]byte(sqlDump))
	if cs.DatabaseDumps[0].SHA256 != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("digest mismatch: got %s", cs.DatabaseDumps[0].SHA256)
	}

	gotManifest, err := Inspect(bytes.NewReader(archive.Bytes()))
	if err != nil {
		t.Fatalf("Inspect failed: %v", err)
	}
	if gotManifest.Account.Username != "alice" || len(gotManifest.Databases) != 1 || gotManifest.Databases[0].DumpPath != "databases/wp.sql" {
		t.Fatalf("unexpected inspected manifest: %+v", gotManifest)
	}

	// Verify default output is Zstandard (.tar.zst) via magic bytes, entry order, and exclusion.
	raw := archive.Bytes()
	if len(raw) < 4 || !bytes.Equal(raw[:4], []byte{0x28, 0xb5, 0x2f, 0xfd}) {
		t.Fatalf("expected zstd magic header, got %x", raw[:min(4, len(raw))])
	}
	tr, closeFn, err := OpenTarReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeFn() }()
	var names []string
	var decodedCS Checksums
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, hdr.Name)
		if hdr.Name == ChecksumsFile {
			b, _ := io.ReadAll(tr)
			if err := json.Unmarshal(b, &decodedCS); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(names) < 4 || names[0] != ManifestFile || names[len(names)-1] != ChecksumsFile {
		t.Fatalf("unexpected archive order: %v", names)
	}
	if slices.Contains(names, "home/.cache/skip.bin") || slices.Contains(names, "home/public_html/badlink") {
		t.Fatalf("excluded file leaked into archive: %v", names)
	}
	if decodedCS.DatabaseDumps[0].SHA256 != cs.DatabaseDumps[0].SHA256 {
		t.Fatal("checksums.json dump hash mismatch")
	}

	// Verify explicit legacy gzip mode remains inspectable and valid.
	var gzBuf bytes.Buffer
	gzExp := &Exporter{HomeRoot: homeRoot, Compression: CompressionGzip, Dumper: fakeDumper{"t100001_wp": sqlDump}}
	if _, err := gzExp.Export(context.Background(), manifest, &gzBuf); err != nil {
		t.Fatalf("gzip Export failed: %v", err)
	}
	if gr, err := gzip.NewReader(bytes.NewReader(gzBuf.Bytes())); err != nil {
		t.Fatalf("expected gzip stream: %v", err)
	} else {
		_ = gr.Close()
	}
	if gm, err := Inspect(bytes.NewReader(gzBuf.Bytes())); err != nil || gm.Account.Username != "alice" {
		t.Fatalf("Inspect gzip failed: %+v err=%v", gm, err)
	}
}

func TestExportLargeDatabaseSpilloverAndStreaming(t *testing.T) {
	// Exceed 4 MiB inMemSQLSpillThreshold to exercise unlinked temp-fd rollover + .tar.zst streaming.
	largeSQL := strings.Repeat("INSERT INTO big VALUES ('0123456789abcdef');\n", 120000)
	manifest := Manifest{
		Account:   AccountSpec{Username: "bigdb", Email: "b@example.com", OriginUID: 100002, WebServer: "nginx"},
		Databases: []DatabaseSpec{{Name: "t100002_big", Suffix: "big"}},
	}
	var out bytes.Buffer
	exp := &Exporter{Compression: CompressionZstd, TempDir: t.TempDir(), Dumper: fakeDumper{"t100002_big": largeSQL}}
	cs, err := exp.Export(context.Background(), manifest, &out)
	if err != nil {
		t.Fatalf("large Export failed: %v", err)
	}
	wantSum := sha256.Sum256([]byte(largeSQL))
	if cs.DatabaseDumps[0].SizeBytes != int64(len(largeSQL)) || cs.DatabaseDumps[0].SHA256 != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("large dump checksum mismatch: %+v", cs.DatabaseDumps[0])
	}
}

func TestMySQLDumperArgs(t *testing.T) {
	d := MySQLDumper{Socket: "/run/mysqld/mysqld.sock", User: "root"}
	args, err := d.args("t100001_shop")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(args, "--no-create-db") || slices.Contains(args, "--databases") {
		t.Fatalf("expected portable mysqldump args without --databases, got %v", args)
	}
	if _, err := d.args("t100001_shop; DROP TABLE x"); err == nil {
		t.Fatal("expected SQL injection identifier rejection")
	}
}

func TestExportMultiSiteHomes(t *testing.T) {
	homeRoot := t.TempDir()
	for uid, files := range map[string]map[string]string{
		"100001": {"acct.txt": "acct"},
		"100002": {"public_html/main.php": "main-site", ".cache/drop": "skip"},
		"100003": {"sites/shop/index.php": "addon-site"},
	} {
		for rel, body := range files {
			full := filepath.Join(homeRoot, uid, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = os.Symlink("/etc/passwd", filepath.Join(homeRoot, "100002", "public_html", "leak"))

	m := Manifest{
		Account: AccountSpec{Username: "alice", Email: "alice@example.com", OriginUID: 100001, WebServer: "nginx"},
		Sites: []SiteSpec{
			{Name: "main.example", OriginUID: 100002, Docroot: "public_html", PHPVersion: "8.4"},
			{Name: "addon.example", OriginUID: 100003, Docroot: "sites/shop", PHPVersion: "8.4"},
			{Name: "dup.example", OriginUID: 100002, Docroot: "public_html", PHPVersion: "8.4"},
		},
	}
	var buf bytes.Buffer
	cs, err := (&Exporter{HomeRoot: homeRoot}).Export(context.Background(), m, &buf)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	wantBytes := int64(len("acct") + len("main-site") + len("addon-site"))
	if cs.FilesCount != 3 || cs.HomeBytes != wantBytes {
		t.Fatalf("unexpected checksums summary: %+v", cs)
	}
	tr, closeFn, err := OpenTarReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeFn() }()
	got := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Size > 0 {
			b, _ := io.ReadAll(tr)
			got[hdr.Name] = string(b)
		} else {
			got[hdr.Name] = ""
		}
	}
	if got["home/acct.txt"] != "acct" ||
		got["site-homes/100002/public_html/main.php"] != "main-site" ||
		got["site-homes/100003/sites/shop/index.php"] != "addon-site" {
		t.Fatalf("missing multi-site files in archive: %#v", got)
	}
	if _, ok := got["site-homes/100002/.cache/drop"]; ok {
		t.Fatal(".cache in site-homes must be excluded")
	}
	if _, ok := got["site-homes/100002/public_html/leak"]; ok {
		t.Fatal("symlink in site-homes must be excluded")
	}
}
