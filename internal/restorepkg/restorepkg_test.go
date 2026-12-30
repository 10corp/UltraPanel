package restorepkg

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
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/10corp/ultrapanel/internal/pkgacct"
)

type testProvisioner struct {
	uid int
}

func (p testProvisioner) Provision(_ context.Context, m pkgacct.Manifest) (ProvisionResult, error) {
	dbMap := map[string]string{}
	for _, d := range m.Databases {
		dbMap[d.Suffix] = "t" + "100042_" + d.Suffix
	}
	return ProvisionResult{
		NewUID:          p.uid,
		AccountID:       "acct-new",
		Username:        m.Account.Username,
		DBMap:           dbMap,
		DBUserPasswords: map[string]string{"t100042_alice": "pass123"},
	}, nil
}

type recordingLoader struct {
	loaded map[string]string
}

func (l *recordingLoader) StreamLoad(_ context.Context, dbName string, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	l.loaded[dbName] = string(b)
	return nil
}

type mapDumper map[string]string

func (m mapDumper) StreamDump(_ context.Context, dbName string, w io.Writer) error {
	_, err := io.WriteString(w, m[dbName])
	return err
}

func TestRestorePortableRoundTripAndAdaptation(t *testing.T) {
	srcHome := t.TempDir()
	srcUserDir := filepath.Join(srcHome, "100001")
	if err := os.MkdirAll(filepath.Join(srcUserDir, "public_html", "wp-content"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcUserDir, "public_html", "index.php"), []byte("<?php echo 'migrated';"), 0o644); err != nil {
		t.Fatal(err)
	}

	rawSQL := "CREATE DATABASE `t100001_wp`;\n" +
		"USE `t100001_wp`;\n" +
		"SET sql_mode='NO_AUTO_CREATE_USER,STRICT_TRANS_TABLES';\n" +
		"CREATE /*!50017 DEFINER=`t100001_user`@`localhost`*/ TRIGGER tr1 BEFORE INSERT ON items FOR EACH ROW BEGIN END;\n" +
		"CREATE TABLE items (id INT PRIMARY KEY, body TEXT);\n" +
		"INSERT INTO items VALUES (1, 'hello');\n"

	var bundle bytes.Buffer
	exp := &pkgacct.Exporter{HomeRoot: srcHome, Dumper: mapDumper{"t100001_wp": rawSQL}}
	_, err := exp.Export(context.Background(), pkgacct.Manifest{
		Account: pkgacct.AccountSpec{
			Username:  "alice",
			Email:     "alice@example.com",
			OriginUID: 100001,
			WebServer: "apache",
		},
		Sites: []pkgacct.SiteSpec{
			{Name: "example.com", Docroot: "public_html", PHPVersion: "8.0", WebServer: "apache"},
		},
		Databases: []pkgacct.DatabaseSpec{
			{Name: "t100001_wp", Suffix: "wp"},
		},
	}, &bundle)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}

	destHome := t.TempDir()
	loader := &recordingLoader{loaded: map[string]string{}}
	rep, err := Restore(context.Background(), bytes.NewReader(bundle.Bytes()), Options{
		HomeRoot:        destHome,
		VerifyChecksums: true,
		Caps: DestCaps{
			AllowedPHPVersions: []string{"8.3", "8.4"},
			AllowApache:        false,
			AllowVinyl:         true,
			AllowValkey:        true,
		},
		Provisioner: testProvisioner{uid: 100042},
		Loader:      loader,
	})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !rep.ChecksumOK || rep.HomeFiles != 1 || len(rep.DatabasesLoaded) != 1 || rep.DatabasesLoaded[0] != "t100042_wp" {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.Manifest.Sites[0].PHPVersion != "8.3" || rep.Manifest.Sites[0].WebServer != "nginx" || len(rep.Warnings) < 2 {
		t.Fatalf("adaptation failed: sites=%+v warnings=%v", rep.Manifest.Sites, rep.Warnings)
	}
	gotHome, err := os.ReadFile(filepath.Join(destHome, "100042", "public_html", "index.php"))
	if err != nil || string(gotHome) != "<?php echo 'migrated';" {
		t.Fatalf("home file mismatch: %q err=%v", gotHome, err)
	}
	sqlLoaded := loader.loaded["t100042_wp"]
	if strings.Contains(sqlLoaded, "USE `t100001_wp`") || strings.Contains(sqlLoaded, "CREATE DATABASE") ||
		strings.Contains(sqlLoaded, "NO_AUTO_CREATE_USER") || !strings.Contains(sqlLoaded, "DEFINER=CURRENT_USER") {
		t.Fatalf("SQL stream was not sanitized for cross-version/cross-UID import:\n%s", sqlLoaded)
	}
}

func TestRestoreRejectsPathTraversalAndCorruptChecksum(t *testing.T) {
	for _, evilPath := range []string{"../etc/cron.d/pwn", "/etc/passwd", "home/../../etc/shadow"} {
		var evil bytes.Buffer
		gw := gzip.NewWriter(&evil)
		tw := tar.NewWriter(gw)
		_ = tw.WriteHeader(&tar.Header{Name: evilPath, Size: 2, Mode: 0o644, ModTime: time.Now()})
		_, _ = tw.Write([]byte("hi"))
		_ = tw.Close()
		_ = gw.Close()

		_, err := Restore(context.Background(), bytes.NewReader(evil.Bytes()), Options{DryRun: true})
		if err == nil || !strings.Contains(err.Error(), "unsafe path traversal") {
			t.Fatalf("path %q: expected unsafe path traversal error, got %v", evilPath, err)
		}
	}

	// Build a valid archive, then corrupt checksums.json to simulate bitrot/tampering.
	var valid bytes.Buffer
	exp := &pkgacct.Exporter{Dumper: mapDumper{"t100001_db": "SELECT 1;\n"}}
	if _, err := exp.Export(context.Background(), pkgacct.Manifest{
		Account:   pkgacct.AccountSpec{Username: "alice", Email: "a@example.com", OriginUID: 100001, WebServer: "nginx"},
		Databases: []pkgacct.DatabaseSpec{{Name: "t100001_db", Suffix: "db"}},
	}, &valid); err != nil {
		t.Fatal(err)
	}

	tampered := rewriteArchiveEntry(t, valid.Bytes(), pkgacct.ChecksumsFile, []byte(`{"files_count":0,"home_bytes":0,"database_dumps":[{"suffix":"db","dump_path":"databases/db.sql","sha256":"deadbeef","size_bytes":10}]}`))
	_, err := Restore(context.Background(), bytes.NewReader(tampered), Options{
		DryRun:          true,
		VerifyChecksums: true,
	})
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch error, got %v", err)
	}

	tamperedHome := rewriteArchiveEntry(t, valid.Bytes(), pkgacct.ChecksumsFile, []byte(`{"files_count":99,"home_bytes":0}`))
	_, err = Restore(context.Background(), bytes.NewReader(tamperedHome), Options{
		DryRun:          true,
		VerifyChecksums: true,
	})
	if err == nil || !strings.Contains(err.Error(), "home file checksum mismatch") {
		t.Fatalf("expected home file checksum mismatch error, got %v", err)
	}
}

func rewriteArchiveEntry(t *testing.T, archive []byte, targetName string, replacement []byte) []byte {
	t.Helper()
	tr, closeFn, err := pkgacct.OpenTarReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeFn() }()

	var out bytes.Buffer
	zw, err := zstd.NewWriter(&out, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Name == targetName {
			body = replacement
			hdr.Size = int64(len(body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(body) > 0 {
			if _, err := tw.Write(body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestMySQLLoaderArgsAndLargeSQLStreamLine(t *testing.T) {
	loader := MySQLLoader{Socket: "/run/mysqld/mysqld.sock", User: "root"}
	args, err := loader.args("t100042_wp")
	if err != nil {
		t.Fatalf("valid db rejected: %v", err)
	}
	got := strings.Join(args, " ")
	if got != "--no-defaults --binary-mode --local-infile=0 --default-character-set=utf8mb4 --socket=/run/mysqld/mysqld.sock --user=root -- t100042_wp" {
		t.Fatalf("unexpected mysql args: %s", got)
	}
	ensuring := MySQLLoader{Socket: "/run/mysqld/mysqld.sock", User: "root", EnsureDatabase: true}
	eargs, err := ensuring.args("t100042_wp")
	if err != nil || strings.Join(eargs, " ") != "--no-defaults --binary-mode --local-infile=0 --default-character-set=utf8mb4 --socket=/run/mysqld/mysqld.sock --user=root" {
		t.Fatalf("unexpected EnsureDatabase mysql args: %v err=%v", eargs, err)
	}
	for _, bad := range []string{"bad;db", "alice_db", "t100042_UP", ""} {
		if _, err := loader.args(bad); err == nil {
			t.Fatalf("expected invalid database name %q to fail", bad)
		}
	}

	// Prove extended INSERT lines > 128 KiB stream cleanly without Scanner 64 KiB token limits.
	hugeVal := strings.Repeat("x", 150<<10)
	sqlInput := "USE `old_db`;\nINSERT INTO big VALUES ('" + hugeVal + "');\n"
	sanitized, err := io.ReadAll(NewPortableSQLReader(strings.NewReader(sqlInput)))
	if err != nil {
		t.Fatalf("ReadAll large stream: %v", err)
	}
	s := string(sanitized)
	if strings.Contains(s, "USE `old_db`") || !strings.Contains(s, hugeVal) {
		t.Fatalf("large SQL stream corrupted (len=%d)", len(s))
	}
}

func TestAdaptManifestCapabilities(t *testing.T) {
	m := pkgacct.Manifest{
		Account: pkgacct.AccountSpec{
			Username:  "alice",
			Email:     "alice@example.com",
			OriginUID: 100001,
			WebServer: "apache",
			Vinyl:     pkgacct.VinylSpec{Enabled: true, Preset: "wordpress", TTL: 600},
			Valkey:    pkgacct.ValkeySpec{Enabled: true, MemoryMB: 256},
		},
		Sites: []pkgacct.SiteSpec{
			{Name: "legacy.example", Docroot: "public_html", PHPVersion: "5.6", WebServer: "apache", Vinyl: true},
			{Name: "future.example", Docroot: "sites/future/public", PHPVersion: "8.10", WebServer: "nginx", Vinyl: true},
		},
		CronJobs: []pkgacct.CronJobSpec{
			{CronExpr: "*/5 * * * *", Command: "/usr/bin/php public_html/cron.php", PHPVersion: "8.10", Enabled: true},
		},
	}

	adapted, warns, err := AdaptManifest(m, DestCaps{
		AllowedPHPVersions: []string{"8.2", "8.4", "8.3"},
		AllowApache:        false,
		AllowVinyl:         false,
		AllowValkey:        false,
	})
	if err != nil {
		t.Fatalf("AdaptManifest: %v", err)
	}
	if adapted.Account.WebServer != "nginx" || adapted.Account.Vinyl.Enabled || adapted.Account.Valkey.Enabled {
		t.Fatalf("account adaptation mismatch: %+v", adapted.Account)
	}
	if adapted.Sites[0].PHPVersion != "8.2" || adapted.Sites[0].WebServer != "nginx" || adapted.Sites[0].Vinyl {
		t.Fatalf("legacy site adaptation mismatch: %+v", adapted.Sites[0])
	}
	if adapted.Sites[1].PHPVersion != "8.4" || adapted.CronJobs[0].PHPVersion != "8.4" {
		t.Fatalf("numeric PHP version fallback mismatch: site=%+v cron=%+v", adapted.Sites[1], adapted.CronJobs[0])
	}
	if len(warns) < 6 {
		t.Fatalf("expected adaptation warnings, got %v", warns)
	}
}

type multiSiteProvisioner struct {
	acctUID  int
	siteUIDs map[string]int
}

func (p multiSiteProvisioner) Provision(_ context.Context, m pkgacct.Manifest) (ProvisionResult, error) {
	return ProvisionResult{
		NewUID:    p.acctUID,
		SiteUIDs:  p.siteUIDs,
		AccountID: "acct-multi",
		Username:  m.Account.Username,
	}, nil
}

func TestRestoreMultiSiteHomesAndLegacyDocrootRouting(t *testing.T) {
	t.Run("per-domain site-homes", func(t *testing.T) {
		srcHome := t.TempDir()
		for uid, files := range map[string]map[string]string{
			"100001": {"notes.txt": "acct-note"},
			"100002": {"public_html/index.php": "main-body"},
			"100003": {"sites/shop/app.php": "addon-body"},
		} {
			for rel, body := range files {
				full := filepath.Join(srcHome, uid, filepath.FromSlash(rel))
				os.MkdirAll(filepath.Dir(full), 0o755)
				os.WriteFile(full, []byte(body), 0o644)
			}
		}
		var bundle bytes.Buffer
		_, err := (&pkgacct.Exporter{HomeRoot: srcHome}).Export(context.Background(), pkgacct.Manifest{
			Account: pkgacct.AccountSpec{Username: "alice", Email: "alice@example.com", OriginUID: 100001, WebServer: "nginx"},
			Sites: []pkgacct.SiteSpec{
				{Name: "main.example", OriginUID: 100002, Docroot: "public_html", PHPVersion: "8.4"},
				{Name: "addon.example", OriginUID: 100003, Docroot: "sites/shop", PHPVersion: "8.4"},
			},
		}, &bundle)
		if err != nil {
			t.Fatal(err)
		}

		dstHome := t.TempDir()
		rep, err := Restore(context.Background(), bytes.NewReader(bundle.Bytes()), Options{
			HomeRoot:        dstHome,
			VerifyChecksums: true,
			Provisioner: multiSiteProvisioner{
				acctUID:  100050,
				siteUIDs: map[string]int{"main.example": 100051, "addon.example": 100052},
			},
		})
		if err != nil || !rep.ChecksumOK || rep.HomeFiles != 3 {
			t.Fatalf("Restore failed: rep=%+v err=%v", rep, err)
		}
		for rel, want := range map[string]string{
			"100050/notes.txt":             "acct-note",
			"100051/public_html/index.php": "main-body",
			"100052/sites/shop/app.php":    "addon-body",
		} {
			b, err := os.ReadFile(filepath.Join(dstHome, filepath.FromSlash(rel)))
			if err != nil || string(b) != want {
				t.Fatalf("dst %s = %q (err=%v), want %q", rel, b, err, want)
			}
		}
	})

	t.Run("legacy home docroots routed into per-site UIDs", func(t *testing.T) {
		srcHome := t.TempDir()
		for rel, body := range map[string]string{
			"notes.txt":               "acct-note",
			"public_html/index.php":   "main-body",
			"public_html/sub/app.php": "sub-body",
		} {
			full := filepath.Join(srcHome, "100001", filepath.FromSlash(rel))
			os.MkdirAll(filepath.Dir(full), 0o755)
			os.WriteFile(full, []byte(body), 0o644)
		}
		var bundle bytes.Buffer
		_, err := (&pkgacct.Exporter{HomeRoot: srcHome}).Export(context.Background(), pkgacct.Manifest{
			Account: pkgacct.AccountSpec{Username: "alice", Email: "alice@example.com", OriginUID: 100001, WebServer: "nginx"},
			Sites: []pkgacct.SiteSpec{
				{Name: "main.example", Docroot: "public_html", PHPVersion: "8.4"},
				{Name: "sub.example", Docroot: "public_html/sub", PHPVersion: "8.4"},
			},
		}, &bundle)
		if err != nil {
			t.Fatal(err)
		}

		dstHome := t.TempDir()
		rep, err := Restore(context.Background(), bytes.NewReader(bundle.Bytes()), Options{
			HomeRoot:        dstHome,
			VerifyChecksums: true,
			Provisioner: multiSiteProvisioner{
				acctUID:  100060,
				siteUIDs: map[string]int{"main.example": 100061, "sub.example": 100062},
			},
		})
		if err != nil || !rep.ChecksumOK || rep.HomeFiles != 3 {
			t.Fatalf("Restore failed: rep=%+v err=%v", rep, err)
		}
		for rel, want := range map[string]string{
			"100060/notes.txt":               "acct-note",
			"100061/public_html/index.php":   "main-body",
			"100062/public_html/sub/app.php": "sub-body",
		} {
			b, err := os.ReadFile(filepath.Join(dstHome, filepath.FromSlash(rel)))
			if err != nil || string(b) != want {
				t.Fatalf("dst %s = %q (err=%v), want %q", rel, b, err, want)
			}
		}
	})
}
