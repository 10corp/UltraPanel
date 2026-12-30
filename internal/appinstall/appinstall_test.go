package appinstall

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCatalogAndDownloadExtractConfined(t *testing.T) {
	for _, slug := range []string{"drupal", "nextcloud", "prestashop", "ojs", "sofawiki", "tinyfilemanager", "tinyphotogallery"} {
		a, ok := LookupApp(slug)
		if !ok {
			t.Fatalf("expected %s in catalog", slug)
		}
		if err := ValidatePublicHTTPURL(a.ArchiveURL); err != nil {
			t.Fatalf("catalog app %s invalid URL %q: %v", slug, a.ArchiveURL, err)
		}
	}
	if nc, _ := LookupApp("nextcloud"); nc.ArchiveType != "zip" || !strings.HasSuffix(nc.ArchiveURL, ".zip") {
		t.Fatalf("expected nextcloud to use .zip archive cleanly, got %+v", nc)
	}
	if len(Catalog()) < 17 {
		t.Fatalf("expected >=17 curated apps, got %d", len(Catalog()))
	}
	if err := ValidatePublicHTTPURL("http://127.0.0.1/evil.tar.gz"); err == nil {
		t.Fatal("expected loopback archive URL rejected")
	}

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	writeFile := func(name, content string, typeflag byte) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: typeflag})
		if content != "" {
			_, _ = tw.Write([]byte(content))
		}
	}
	writeFile("app-1.0/index.php", "<?php echo 'ok';", tar.TypeReg)
	writeFile("../escape.txt", "bad", tar.TypeReg)
	writeFile("app-1.0/evil-link", "/etc/passwd", tar.TypeSymlink)
	_ = tw.Close()
	_ = gw.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(buf.Bytes())
	}))
	defer srv.Close()

	// Point transport to local test server while keeping a public URL string.
	cl := srv.Client()
	orig := cl.Transport
	cl.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		clone := req.Clone(req.Context())
		clone.URL.Scheme = "http"
		clone.URL.Host = strings.TrimPrefix(srv.URL, "http://")
		return orig.RoundTrip(clone)
	})

	dir := t.TempDir()
	n, err := DownloadAndExtract(context.Background(), cl, AppSpec{
		Slug: "test", ArchiveURL: "https://downloads.example.org/app-1.0.tar.gz", ArchiveType: "tar.gz", StripTopDir: true,
	}, dir)
	if err != nil {
		t.Fatalf("DownloadAndExtract: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 extracted file (traversal & symlink skipped), got %d", n)
	}
	got, err := os.ReadFile(filepath.Join(dir, "index.php"))
	if err != nil || string(got) != "<?php echo 'ok';" {
		t.Fatalf("unexpected extracted content: %q err=%v", got, err)
	}
}

func TestRuntimeQuadletAndGitArgs(t *testing.T) {
	app := RuntimeApp{
		ID: "a1", UID: 100001, Name: "api-node", Runtime: "nodejs", Version: "22",
		Docroot: "sites/api", Port: 3000, StartupCmd: "node server.js", CPUMillicores: 150, MemoryMB: 128, TasksMax: 48, IOPSLimit: 900,
	}
	q, err := app.RenderQuadlet("/srv/tenants/100001")
	if err != nil {
		t.Fatalf("RenderQuadlet: %v", err)
	}
	for _, want := range []string{
		"docker.io/library/node:22-alpine", "PublishPort=127.0.0.1:3000:3000", "DropCapability=ALL",
		"CPUQuota=15%", "MemoryMax=128M", "MemorySwapMax=0", "PidsLimit=48", "TasksMax=48",
		"IOReadIOPSMax=/ 900", "IOWriteIOPSMax=/ 900", "IOReadIOPSMax=/srv/tenants 900", "IOWriteIOPSMax=/srv/tenants 900",
	} {
		if !strings.Contains(q, want) {
			t.Fatalf("quadlet missing %q:\n%s", want, q)
		}
	}

	if err := (RuntimeApp{
		ID: "a2", UID: 100001, Name: "py-app", Runtime: "python", Version: "3.12",
		Docroot: "sites/py", Port: 3001,
	}).Validate(); err == nil {
		t.Fatal("expected python runtime to be rejected")
	}
	if err := (RuntimeApp{
		ID: "a3", UID: 100001, Name: "rb-app", Runtime: "ruby", Version: "3.3",
		Docroot: "sites/rb", Port: 3002,
	}).Validate(); err == nil {
		t.Fatal("expected ruby runtime to be rejected")
	}
	if err := (RuntimeApp{
		ID: "a4", UID: 100001, Name: "old-node", Runtime: "nodejs", Version: "20",
		Docroot: "sites/old", Port: 3003,
	}).Validate(); err == nil {
		t.Fatal("expected non-22/24 Node.js version 20 to be rejected")
	}

	localApp := RuntimeApp{
		ID: "a5", UID: 100001, Name: "api-24", Runtime: "nodejs", Version: "24",
		RootfsDir: "/var/lib/ultrapanel/nodejs/24", Docroot: "sites/api24", Port: 3004,
	}
	q24, err := localApp.RenderQuadlet("/srv/tenants/100001")
	if err != nil || !strings.Contains(q24, "Rootfs=/var/lib/ultrapanel/nodejs/24") || strings.Contains(q24, "Image=") {
		t.Fatalf("expected Rootfs quadlet for local Node 24 LTS: %v\n%s", err, q24)
	}
	npmArgs, err := localApp.InstallDepsPodmanArgs("/srv/tenants/100001")
	if err != nil || !slices.Contains(npmArgs, "--rootfs") || !slices.Contains(npmArgs, "/var/lib/ultrapanel/nodejs/24") {
		t.Fatalf("expected --rootfs in npm install args: %v %q", err, npmArgs)
	}

	g := GitRepo{UID: 100001, Name: "mysite", RepoURL: "https://github.com/user/repo.git", Branch: "main", DeployDir: "public_html"}
	gitDir, workTree, args, err := g.DeployArgs("/srv/tenants", false)
	if err != nil {
		t.Fatalf("DeployArgs: %v", err)
	}
	if !strings.Contains(gitDir, ".ultrapanel-git/mysite.git") || !strings.HasSuffix(workTree, "/public_html") {
		t.Fatalf("unexpected paths: gitDir=%s workTree=%s", gitDir, workTree)
	}
	if len(args) < 4 || args[0] != "git" {
		t.Fatalf("unexpected git argv: %v", args)
	}
}

func TestWebAppAndCMSHelpersAndScanner(t *testing.T) {
	// 1. Subdirectory docroot resolution and traversal rejection.
	got, err := ResolveInstallDocroot("public_html", "blog/v2")
	if err != nil || got != "public_html/blog/v2" {
		t.Fatalf("ResolveInstallDocroot = %q, err=%v", got, err)
	}
	if _, err := ResolveInstallDocroot("public_html", "../secret"); err == nil {
		t.Fatal("expected traversal subdir rejected")
	}

	// 2. MinPHP compatibility checking.
	if err := CheckMinPHP("", "8.1"); err == nil {
		t.Fatal("expected static site rejected for PHP 8.1+ app")
	}
	if err := CheckMinPHP("8.1", "8.3"); err == nil {
		t.Fatal("expected PHP 8.1 rejected for Drupal 8.3+")
	}
	if err := CheckMinPHP("8.4", "8.3"); err != nil {
		t.Fatalf("expected PHP 8.4 accepted for 8.3+: %v", err)
	}

	// 3. ConfigureCMSDB for WordPress & Laravel (0600, non-overwriting).
	wpDir := t.TempDir()
	wpSpec, _ := LookupApp("wordpress")
	cfgFile, err := ConfigureCMSDB(wpDir, wpSpec, DBConfig{
		Name: "t100001_wp", User: "t100001_wp", Pass: "P@ss'123\\abc", SiteURL: "https://example.com",
	}, -1, -1)
	if err != nil || cfgFile != "wp-config.php" {
		t.Fatalf("ConfigureCMSDB(wordpress) = %q, err=%v", cfgFile, err)
	}
	rawWP, err := os.ReadFile(filepath.Join(wpDir, "wp-config.php"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawWP), `define('DB_NAME', 't100001_wp');`) ||
		!strings.Contains(string(rawWP), `'P@ss\'123\\abc'`) ||
		!strings.Contains(string(rawWP), "AUTH_KEY") {
		t.Fatalf("unexpected wp-config.php:\n%s", rawWP)
	}
	st, _ := os.Stat(filepath.Join(wpDir, "wp-config.php"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("wp-config.php mode = %o, want 0600", st.Mode().Perm())
	}

	larDir := t.TempDir()
	larSpec, _ := LookupApp("laravel")
	cfgEnv, err := ConfigureCMSDB(larDir, larSpec, DBConfig{
		Name: "t100001_lar", User: "t100001_lar", Pass: "Sec\"Pass$1", SiteURL: "https://lar.example.com",
	}, -1, -1)
	if err != nil || cfgEnv != ".env" {
		t.Fatalf("ConfigureCMSDB(laravel) = %q, err=%v", cfgEnv, err)
	}
	rawEnv, _ := os.ReadFile(filepath.Join(larDir, ".env"))
	if !strings.Contains(string(rawEnv), "APP_KEY=base64:") || !strings.Contains(string(rawEnv), `DB_DATABASE="t100001_lar"`) {
		t.Fatalf("unexpected laravel .env:\n%s", rawEnv)
	}

	// 4. ScanApps detects CMS & Node.js installs cleanly inside os.OpenRoot while ignoring symlinks & node_modules.
	homeRoot := t.TempDir()
	tenantDir := filepath.Join(homeRoot, "100001")
	_ = os.MkdirAll(filepath.Join(tenantDir, "public_html", "wp-includes"), 0o755)
	_ = os.WriteFile(filepath.Join(tenantDir, "public_html", "wp-includes", "version.php"), []byte("<?php $wp_version = '6.7.1';\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(tenantDir, "sites", "docs"), 0o755)
	_ = os.WriteFile(filepath.Join(tenantDir, "sites", "docs", "doku.php"), []byte("<?php"), 0o644)
	_ = os.WriteFile(filepath.Join(tenantDir, "sites", "docs", "VERSION"), []byte("2024-02-06b \"Kaos\"\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(tenantDir, "sites", "api", "node_modules", "fake"), 0o755)
	_ = os.WriteFile(filepath.Join(tenantDir, "sites", "api", "package.json"), []byte(`{"name":"my-api","version":"1.2.3"}`), 0o644)
	_ = os.WriteFile(filepath.Join(tenantDir, "sites", "api", "node_modules", "fake", "package.json"), []byte(`{"name":"ignored","version":"0.0.1"}`), 0o644)

	detected, err := ScanApps(homeRoot, 100001)
	if err != nil {
		t.Fatalf("ScanApps: %v", err)
	}
	if len(detected) != 3 {
		t.Fatalf("expected 3 detected apps (wp, dokuwiki, nodejs), got %d: %+v", len(detected), detected)
	}

	// 5. SSRF redirect guard in newPublicArchiveHTTPClient.
	cl := newPublicArchiveHTTPClient()
	redirReq, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/evil.tar.gz", nil)
	if err := cl.CheckRedirect(redirReq, []*http.Request{redirReq}); err == nil {
		t.Fatal("expected redirect to loopback to be blocked")
	}

	// 6. InstallDepsPodmanArgs confinement.
	rt := RuntimeApp{UID: 100001, Name: "api", Runtime: "nodejs", Version: "22", Docroot: "sites/api", Port: 3000}
	depArgs, err := rt.InstallDepsPodmanArgs("/srv/tenants/100001")
	if err != nil || !strings.Contains(strings.Join(depArgs, " "), "--cap-drop=ALL") || !strings.Contains(strings.Join(depArgs, " "), "npm install --omit=dev") {
		t.Fatalf("unexpected InstallDepsPodmanArgs: %v err=%v", depArgs, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
