// Package appinstall manages UltraPanel's 1-click open-source CMS catalog,
// rootless Podman runtime Quadlets (Node.js), and confined Git deployments.
package appinstall

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/10corp/ultrapanel/internal/netguard"
	"github.com/10corp/ultrapanel/internal/webstack"
)

// AppSpec describes a curated 1-click installable open-source web application.
type AppSpec struct {
	Slug         string `json:"slug"`
	Name         string `json:"name"`
	Category     string `json:"category"` // cms | ecommerce | wiki | education | analytics | forum | storage
	Description  string `json:"description"`
	Version      string `json:"version"`
	MinPHP       string `json:"min_php"`
	NeedsDB      bool   `json:"needs_db"`
	ArchiveURL   string `json:"archive_url"`
	ArchiveType  string `json:"archive_type"` // tar.gz | zip
	StripTopDir  bool   `json:"strip_top_dir"`
	InstallHints string `json:"install_hints"`
}

var curatedCatalog = []AppSpec{
	{Slug: "wordpress", Name: "WordPress", Category: "cms", Description: "World's most popular CMS and blogging platform", Version: "latest", MinPHP: "8.1", NeedsDB: true, ArchiveURL: "https://wordpress.org/latest.tar.gz", ArchiveType: "tar.gz", StripTopDir: true, InstallHints: "Managed via WordPress Manager or /wp-admin/install.php"},
	{Slug: "drupal", Name: "Drupal", Category: "cms", Description: "Enterprise open-source digital experience CMS", Version: "11.x", MinPHP: "8.3", NeedsDB: true, ArchiveURL: "https://www.drupal.org/download-latest/tar.gz", ArchiveType: "tar.gz", StripTopDir: true, InstallHints: "Open /core/install.php after deployment"},
	{Slug: "joomla", Name: "Joomla!", Category: "cms", Description: "Flexible open-source CMS with multilingual core", Version: "5.x", MinPHP: "8.1", NeedsDB: true, ArchiveURL: "https://downloads.joomla.org/cms/joomla5/latest/Joomla-5-Stable-Full_Package.zip", ArchiveType: "zip", StripTopDir: false, InstallHints: "Open /installation/index.php"},
	{Slug: "laravel", Name: "Laravel", Category: "cms", Description: "Modern PHP web framework starter skeleton", Version: "11.x", MinPHP: "8.2", NeedsDB: true, ArchiveURL: "https://github.com/laravel/laravel/archive/refs/heads/11.x.tar.gz", ArchiveType: "tar.gz", StripTopDir: true, InstallHints: "Point site docroot to public/ and run composer install in Web Terminal"},
	{Slug: "nextcloud", Name: "Nextcloud", Category: "storage", Description: "Self-hosted file sync, drive, and team collaboration", Version: "latest", MinPHP: "8.2", NeedsDB: true, ArchiveURL: "https://download.nextcloud.com/server/releases/latest.zip", ArchiveType: "zip", StripTopDir: true, InstallHints: "Finish storage and admin setup in the Nextcloud installer wizard"},
	{Slug: "matomo", Name: "Matomo Analytics", Category: "analytics", Description: "Privacy-first open-source Google Analytics alternative", Version: "latest", MinPHP: "8.1", NeedsDB: true, ArchiveURL: "https://builds.matomo.org/matomo.zip", ArchiveType: "zip", StripTopDir: true, InstallHints: "Finish database setup in the web wizard"},
	{Slug: "moodle", Name: "Moodle LMS", Category: "education", Description: "Open-source online learning and course platform", Version: "4.5", MinPHP: "8.2", NeedsDB: true, ArchiveURL: "https://download.moodle.org/download.php/direct/stable405/moodle-latest-405.tgz", ArchiveType: "tar.gz", StripTopDir: true, InstallHints: "Create a data directory outside public_html before web setup"},
	{Slug: "flarum", Name: "Flarum", Category: "forum", Description: "Lightweight modern discussion forum software", Version: "1.8", MinPHP: "8.1", NeedsDB: true, ArchiveURL: "https://github.com/flarum/flarum/archive/refs/heads/main.tar.gz", ArchiveType: "tar.gz", StripTopDir: true, InstallHints: "Run composer install in the tenant terminal and point docroot to public/"},
	{Slug: "mediawiki", Name: "MediaWiki", Category: "wiki", Description: "The collaborative wiki engine powering Wikipedia", Version: "1.43", MinPHP: "8.1", NeedsDB: true, ArchiveURL: "https://releases.wikimedia.org/mediawiki/1.43/mediawiki-1.43.0.tar.gz", ArchiveType: "tar.gz", StripTopDir: true, InstallHints: "Visit /mw-config/index.php to finish installation"},
	{Slug: "dokuwiki", Name: "DokuWiki", Category: "wiki", Description: "File-based open-source wiki with zero DB required", Version: "stable", MinPHP: "8.0", NeedsDB: false, ArchiveURL: "https://download.dokuwiki.org/src/dokuwiki/dokuwiki-stable.tgz", ArchiveType: "tar.gz", StripTopDir: true, InstallHints: "Open /install.php after extraction"},
	{Slug: "opencart", Name: "OpenCart", Category: "ecommerce", Description: "Lightweight PHP e-commerce storefront platform", Version: "4.0", MinPHP: "8.1", NeedsDB: true, ArchiveURL: "https://github.com/opencart/opencart/archive/refs/tags/4.0.2.3.tar.gz", ArchiveType: "tar.gz", StripTopDir: true, InstallHints: "Deploy upload/ contents and open /install/"},
	{Slug: "prestashop", Name: "PrestaShop", Category: "ecommerce", Description: "Full-featured open-source PHP e-commerce suite", Version: "8.2", MinPHP: "8.1", NeedsDB: true, ArchiveURL: "https://github.com/PrestaShop/PrestaShop/releases/download/8.2.1/prestashop_8.2.1.zip", ArchiveType: "zip", StripTopDir: false, InstallHints: "Open /install/ and remove install directory once completed"},
	{Slug: "phpbb", Name: "phpBB", Category: "forum", Description: "Classic open-source bulletin board system", Version: "3.3", MinPHP: "7.4", NeedsDB: true, ArchiveURL: "https://download.phpbb.com/pub/release/3.3/3.3.14/phpBB-3.3.14.zip", ArchiveType: "zip", StripTopDir: true, InstallHints: "Visit /install/app.php to initialize database tables"},
	{Slug: "ojs", Name: "Open Journal Systems", Category: "publishing", Description: "Open-source scholarly journal publishing and peer-review platform", Version: "3.4", MinPHP: "8.1", NeedsDB: true, ArchiveURL: "https://pkp.sfu.ca/ojs/download/ojs-3.4.0-8.tar.gz", ArchiveType: "tar.gz", StripTopDir: true, InstallHints: "Create files_dir outside public_html and open the web installer"},
	{Slug: "sofawiki", Name: "SofaWiki", Category: "wiki", Description: "Flat-file PHP wiki with built-in templating and zero SQL database", Version: "3.9", MinPHP: "8.0", NeedsDB: false, ArchiveURL: "https://github.com/bellerophon/sofawiki/archive/refs/heads/master.tar.gz", ArchiveType: "tar.gz", StripTopDir: true, InstallHints: "Open index.php to configure wiki name and admin credentials"},
	{Slug: "tinyfilemanager", Name: "Tiny File Manager", Category: "utility", Description: "Single-file PHP web file browser for quick docroot administration", Version: "2.6", MinPHP: "7.4", NeedsDB: false, ArchiveURL: "https://github.com/prasathmani/tinyfilemanager/archive/refs/tags/2.6.tar.gz", ArchiveType: "tar.gz", StripTopDir: true, InstallHints: "Change default credentials immediately after opening tinyfilemanager.php"},
	{Slug: "tinyphotogallery", Name: "Tiny Photo Gallery", Category: "media", Description: "Lightweight folder-based PHP photo gallery with zero database setup", Version: "latest", MinPHP: "7.4", NeedsDB: false, ArchiveURL: "https://github.com/bellerophon/tinyphotogallery/archive/refs/heads/main.tar.gz", ArchiveType: "tar.gz", StripTopDir: true, InstallHints: "Upload images into your configured gallery directory"},
}

// Catalog returns a copy of all curated open-source installable applications.
func Catalog() []AppSpec {
	return slices.Clone(curatedCatalog)
}

// LookupApp finds a catalog entry by slug.
func LookupApp(slug string) (AppSpec, bool) {
	s := strings.ToLower(strings.TrimSpace(slug))
	for _, a := range curatedCatalog {
		if a.Slug == s {
			return a, true
		}
	}
	return AppSpec{}, false
}

// ValidatePublicHTTPURL checks that urlStr is HTTPS/HTTP and not targeting loopback/RFC1918/link-local hosts.
func ValidatePublicHTTPURL(urlStr string) error {
	u, err := url.Parse(strings.TrimSpace(urlStr))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("appinstall: valid http/https URL required")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("appinstall: private host %q refused", host)
	}
	if ip := net.ParseIP(host); ip != nil && isDisallowedIP(ip) {
		return fmt.Errorf("appinstall: non-public IP %q refused", host)
	}
	return nil
}

func isDisallowedIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// ResolveInstallDocroot safely combines a site's base docroot with an optional relative subfolder.
func ResolveInstallDocroot(siteDocroot, subdir string) (string, error) {
	base := strings.Trim(strings.TrimSpace(filepath.ToSlash(siteDocroot)), "/")
	if !webstack.ValidDocroot(base) {
		return "", fmt.Errorf("appinstall: invalid site docroot %q", siteDocroot)
	}
	sub := strings.TrimSpace(filepath.ToSlash(subdir))
	if sub == "" || sub == "." {
		return base, nil
	}
	sub = strings.Trim(sub, "/")
	if sub == "" || strings.Contains(sub, "\x00") || strings.HasPrefix(sub, "-") {
		return "", fmt.Errorf("appinstall: invalid subdirectory %q", subdir)
	}
	for _, seg := range strings.Split(sub, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("appinstall: invalid subdirectory %q", subdir)
		}
	}
	joined := base + "/" + sub
	if !webstack.ValidDocroot(joined) {
		return "", fmt.Errorf("appinstall: resolved docroot %q is invalid", joined)
	}
	return joined, nil
}

func parsePHPMinor(v string) (int, int, bool) {
	v = strings.TrimSpace(v)
	majStr, minStr, ok := strings.Cut(v, ".")
	if !ok {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(majStr)
	min, err2 := strconv.Atoi(minStr)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return maj, min, true
}

// CheckMinPHP verifies that the target site's PHP version meets an app's MinPHP requirement.
func CheckMinPHP(sitePHP, minPHP string) error {
	minPHP = strings.TrimSpace(minPHP)
	if minPHP == "" {
		return nil
	}
	sitePHP = strings.TrimSpace(sitePHP)
	if sitePHP == "" {
		return fmt.Errorf("appinstall: requires PHP %s+, but target site is set to Static (enable PHP on Sites first)", minPHP)
	}
	sMaj, sMin, sOK := parsePHPMinor(sitePHP)
	mMaj, mMin, mOK := parsePHPMinor(minPHP)
	if !sOK || !mOK {
		return nil
	}
	if sMaj < mMaj || (sMaj == mMaj && sMin < mMin) {
		return fmt.Errorf("appinstall: requires PHP %s+, but target site uses PHP %s", minPHP, sitePHP)
	}
	return nil
}

func newPublicArchiveHTTPClient() *http.Client {
	dialer := netguard.PublicDialer(15 * time.Second)
	return &http.Client{
		Timeout: 3 * time.Minute,
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			ForceAttemptHTTP2:   true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("appinstall: too many redirects")
			}
			if err := ValidatePublicHTTPURL(req.URL.String()); err != nil {
				return err
			}
			if _, err := netguard.ValidatePublicURL(req.URL.String(), true); err != nil {
				return err
			}
			return nil
		},
	}
}

// DownloadAndExtract safely downloads a catalog archive (capped at 256 MiB) and extracts it
// inside tenantDocroot using os.OpenRoot to guarantee zero path-traversal or symlink escapes.
func DownloadAndExtract(ctx context.Context, client *http.Client, spec AppSpec, destRootPath string) (int, error) {
	return DownloadAndExtractWithOwner(ctx, client, spec, destRootPath, -1, -1)
}

// DownloadAndExtractWithOwner safely downloads and extracts a catalog archive inside destRootPath,
// applying uid/gid ownership directly on opened descriptors when running as root.
func DownloadAndExtractWithOwner(ctx context.Context, client *http.Client, spec AppSpec, destRootPath string, uid, gid int) (int, error) {
	if err := ValidatePublicHTTPURL(spec.ArchiveURL); err != nil {
		return 0, err
	}
	if client == nil {
		client = newPublicArchiveHTTPClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.ArchiveURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("appinstall: upstream returned HTTP %d", resp.StatusCode)
	}
	tmp, err := os.CreateTemp("", "up-app-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	const maxArchiveBytes = 256 << 20
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, maxArchiveBytes+1))
	if err != nil {
		return 0, err
	}
	if n > maxArchiveBytes {
		return 0, errors.New("appinstall: archive exceeds 256 MiB limit")
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(destRootPath, 0o755); err != nil {
		return 0, err
	}
	root, err := os.OpenRoot(destRootPath)
	if err != nil {
		return 0, err
	}
	defer root.Close()

	switch spec.ArchiveType {
	case "zip":
		return extractZipRoot(tmp, n, root, spec.StripTopDir, uid, gid)
	case "tar.gz":
		return extractTarGzRoot(tmp, root, spec.StripTopDir, uid, gid)
	default:
		return 0, fmt.Errorf("appinstall: unsupported archive type %q", spec.ArchiveType)
	}
}

func chownRootFile(f *os.File, uid, gid int) error {
	if uid <= 0 || gid <= 0 || os.Geteuid() != 0 {
		return nil
	}
	return f.Chown(uid, gid)
}

func mkdirAllOwned(root *os.Root, rel string, perm os.FileMode, uid, gid int) error {
	slash := filepath.ToSlash(filepath.Clean(rel))
	if slash == "." || slash == "" {
		return nil
	}
	cur := ""
	for _, seg := range strings.Split(slash, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = filepath.Join(cur, seg)
		}
		if st, err := root.Lstat(cur); err == nil {
			if st.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("appinstall: refusing symlink directory %q", cur)
			}
			if !st.IsDir() {
				return fmt.Errorf("appinstall: %q is not a directory", cur)
			}
			continue
		}
		if err := root.Mkdir(cur, perm); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if uid > 0 && gid > 0 && os.Geteuid() == 0 {
			df, err := root.OpenFile(cur, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
			if err == nil {
				_ = df.Chown(uid, gid)
				_ = df.Close()
			}
		}
	}
	return nil
}

// DBConfig holds auto-provisioned database credentials passed into CMS config templates.
type DBConfig struct {
	Name    string
	User    string
	Pass    string
	Host    string
	SiteURL string
}

func phpSingleQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`, "\x00", "", "\r", "", "\n", "").Replace(s) + "'"
}

func envDoubleQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, "\x00", "", "\r", "", "\n", "").Replace(s) + `"`
}

func randomHexSecret(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ConfigureCMSDB writes safe initial database configuration files inside destRootPath
// (wp-config.php for WordPress, .env for Laravel) when DB credentials are supplied and
// no existing configuration file is present.
func ConfigureCMSDB(destRootPath string, spec AppSpec, cfg DBConfig, uid, gid int) (string, error) {
	if strings.TrimSpace(cfg.Name) == "" || strings.TrimSpace(cfg.User) == "" {
		return "", nil
	}
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		host = "localhost:/run/mysqld/mysqld.sock"
	}
	root, err := os.OpenRoot(destRootPath)
	if err != nil {
		return "", err
	}
	defer root.Close()

	switch spec.Slug {
	case "wordpress":
		if _, err := root.Lstat("wp-config.php"); err == nil {
			return "", nil
		}
		var b strings.Builder
		b.WriteString("<?php\n")
		fmt.Fprintf(&b, "define('DB_NAME', %s);\n", phpSingleQuote(cfg.Name))
		fmt.Fprintf(&b, "define('DB_USER', %s);\n", phpSingleQuote(cfg.User))
		fmt.Fprintf(&b, "define('DB_PASSWORD', %s);\n", phpSingleQuote(cfg.Pass))
		fmt.Fprintf(&b, "define('DB_HOST', %s);\n", phpSingleQuote(host))
		b.WriteString("define('DB_CHARSET', 'utf8mb4');\n")
		b.WriteString("define('DB_COLLATE', '');\n")
		if u, uerr := url.Parse(strings.TrimSpace(cfg.SiteURL)); uerr == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
			fmt.Fprintf(&b, "define('WP_HOME', %s);\n", phpSingleQuote(u.String()))
			fmt.Fprintf(&b, "define('WP_SITEURL', %s);\n", phpSingleQuote(u.String()))
		}
		for _, k := range []string{"AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"} {
			fmt.Fprintf(&b, "define('%s', %s);\n", k, phpSingleQuote(randomHexSecret(32)))
		}
		b.WriteString("$table_prefix = 'wp_';\n")
		b.WriteString("define('WP_DEBUG', false);\n")
		b.WriteString("if (!defined('ABSPATH')) { define('ABSPATH', __DIR__ . '/'); }\n")
		b.WriteString("require_once ABSPATH . 'wp-settings.php';\n")
		f, err := root.OpenFile("wp-config.php", os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return "", nil
			}
			return "", err
		}
		_, werr := f.WriteString(b.String())
		if cerr := chownRootFile(f, uid, gid); werr == nil {
			werr = cerr
		}
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		return "wp-config.php", werr

	case "laravel":
		if _, err := root.Lstat(".env"); err == nil {
			return "", nil
		}
		keyBytes := make([]byte, 32)
		_, _ = rand.Read(keyBytes)
		appKey := "base64:" + base64.StdEncoding.EncodeToString(keyBytes)
		appURL := strings.TrimSpace(cfg.SiteURL)
		if appURL == "" {
			appURL = "https://localhost"
		}
		var b strings.Builder
		b.WriteString("APP_NAME=Laravel\nAPP_ENV=production\n")
		fmt.Fprintf(&b, "APP_KEY=%s\n", appKey)
		b.WriteString("APP_DEBUG=false\n")
		fmt.Fprintf(&b, "APP_URL=%s\n\n", envDoubleQuote(appURL))
		b.WriteString("DB_CONNECTION=mysql\n")
		b.WriteString("DB_HOST=127.0.0.1\n")
		b.WriteString("DB_PORT=3306\n")
		fmt.Fprintf(&b, "DB_DATABASE=%s\n", envDoubleQuote(cfg.Name))
		fmt.Fprintf(&b, "DB_USERNAME=%s\n", envDoubleQuote(cfg.User))
		fmt.Fprintf(&b, "DB_PASSWORD=%s\n", envDoubleQuote(cfg.Pass))
		f, err := root.OpenFile(".env", os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return "", nil
			}
			return "", err
		}
		_, werr := f.WriteString(b.String())
		if cerr := chownRootFile(f, uid, gid); werr == nil {
			werr = cerr
		}
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		return ".env", werr
	}
	return "", nil
}

func cleanArchiveRel(name string, stripTop bool) (string, bool) {
	cleaned := strings.TrimPrefix(filepath.ToSlash(name), "./")
	if cleaned == "" || cleaned == "." || strings.HasPrefix(cleaned, "/") || strings.Contains(cleaned, "\x00") {
		return "", false
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == ".." {
			return "", false
		}
	}
	if stripTop {
		idx := strings.IndexByte(cleaned, '/')
		if idx < 0 {
			return "", false
		}
		cleaned = cleaned[idx+1:]
	}
	if cleaned == "" || cleaned == "." {
		return "", false
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	return filepath.FromSlash(cleaned), true
}

func extractTarGzRoot(r io.Reader, root *os.Root, stripTop bool, uid, gid int) (int, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	count := 0
	const maxFiles = 25000
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return count, err
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			continue
		}
		rel, ok := cleanArchiveRel(hdr.Name, stripTop)
		if !ok {
			continue
		}
		if hdr.Typeflag == tar.TypeDir {
			if err := mkdirAllOwned(root, rel, 0o755, uid, gid); err != nil {
				return count, err
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		count++
		if count > maxFiles {
			return count, errors.New("appinstall: too many archive entries")
		}
		if dir := filepath.Dir(rel); dir != "." {
			if err := mkdirAllOwned(root, dir, 0o755, uid, gid); err != nil {
				return count, err
			}
		}
		out, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o644)
		if err != nil {
			return count, err
		}
		_, cerr := io.Copy(out, io.LimitReader(tr, 64<<20))
		if chErr := chownRootFile(out, uid, gid); cerr == nil {
			cerr = chErr
		}
		if closeErr := out.Close(); cerr == nil {
			cerr = closeErr
		}
		if cerr != nil {
			return count, cerr
		}
	}
	return count, nil
}

func extractZipRoot(ra io.ReaderAt, size int64, root *os.Root, stripTop bool, uid, gid int) (int, error) {
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return 0, err
	}
	count := 0
	const maxFiles = 25000
	for _, f := range zr.File {
		if f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		rel, ok := cleanArchiveRel(f.Name, stripTop)
		if !ok {
			continue
		}
		if f.FileInfo().IsDir() {
			if err := mkdirAllOwned(root, rel, 0o755, uid, gid); err != nil {
				return count, err
			}
			continue
		}
		count++
		if count > maxFiles {
			return count, errors.New("appinstall: too many archive entries")
		}
		if dir := filepath.Dir(rel); dir != "." {
			if err := mkdirAllOwned(root, dir, 0o755, uid, gid); err != nil {
				return count, err
			}
		}
		rc, err := f.Open()
		if err != nil {
			return count, err
		}
		out, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o644)
		if err != nil {
			_ = rc.Close()
			return count, err
		}
		_, cerr := io.Copy(out, io.LimitReader(rc, 64<<20))
		_ = rc.Close()
		if chErr := chownRootFile(out, uid, gid); cerr == nil {
			cerr = chErr
		}
		if closeErr := out.Close(); cerr == nil {
			cerr = closeErr
		}
		if cerr != nil {
			return count, cerr
		}
	}
	return count, nil
}
