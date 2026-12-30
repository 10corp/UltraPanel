// Package wp implements UltraPanel's native Go WordPress manager, driving WP-CLI
// directly inside a tenant's rootless PHP Podman container (`podman exec`, zero sh -c)
// for installation, core/plugin/theme updates, staging clones, and signed one-time SSO.
package wp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/10corp/ultrapanel/internal/webstack"
)

var (
	reSafeArg      = regexp.MustCompile(`^[A-Za-z0-9._:@/+=-]{1,128}$`)
	reSafeDBIdent  = regexp.MustCompile(`^t[0-9]+_[a-z0-9_]{1,48}$`)
	reSafePrefix   = regexp.MustCompile(`^[A-Za-z0-9_]{1,16}$`)
	reSafeTitle    = regexp.MustCompile(`^[^\r\n\x00]{1,100}$`)
	reSafeEmail    = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
	allowedSubcmds = []string{"core", "plugin", "theme", "option", "user", "cache", "rewrite", "search-replace", "db", "config", "maintenance-mode"}
	reWPMailSlug   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	reWPVerLine    = regexp.MustCompile(`\$wp_version\s*=\s*'([^']+)'`)
)

// ExecSpec locates a tenant's running rootless Podman PHP container and docroot.
type ExecSpec struct {
	UID        uint32
	PHPVersion string
	HomeRoot   string // e.g. /srv/tenants
	Docroot    string // relative to /srv/tenants/<uid>, e.g. public_html
}

func (e ExecSpec) Validate() (container string, hostDocroot string, err error) {
	if e.UID < webstack.MinUID {
		return "", "", fmt.Errorf("wp: invalid tenant uid %d", e.UID)
	}
	if !webstack.ValidPHP(e.PHPVersion) {
		return "", "", fmt.Errorf("wp: invalid php version %q", e.PHPVersion)
	}
	if !webstack.ValidDocroot(e.Docroot) {
		return "", "", fmt.Errorf("wp: invalid docroot %q", e.Docroot)
	}
	root := e.HomeRoot
	if root == "" {
		root = "/srv/tenants"
	}
	container = fmt.Sprintf("%s-%d", webstack.PHPUnit(e.PHPVersion), e.UID)
	hostDocroot = filepath.Join(root, strconv.FormatUint(uint64(e.UID), 10), filepath.FromSlash(e.Docroot))
	return container, hostDocroot, nil
}

// Manager runs validated WP-CLI operations inside rootless tenant containers.
type Manager struct {
	Command func(ctx context.Context, name string, args ...string) *exec.Cmd
}

func (m Manager) runWP(ctx context.Context, spec ExecSpec, wpArgs ...string) (string, error) {
	return m.runWPWithStdin(ctx, spec, "", wpArgs...)
}

func (m Manager) runWPWithStdin(ctx context.Context, spec ExecSpec, stdin string, wpArgs ...string) (string, error) {
	if len(wpArgs) == 0 || !slices.Contains(allowedSubcmds, wpArgs[0]) {
		return "", fmt.Errorf("wp: subcommand %v is not permitted", wpArgs)
	}
	for _, a := range wpArgs {
		if strings.ContainsAny(a, "\r\n\x00") {
			return "", errors.New("wp: control characters rejected in arguments")
		}
	}
	container, docroot, err := spec.Validate()
	if err != nil {
		return "", err
	}
	// Run inside the tenant's systemd user slice via runuser rootless podman exec with scrubbed env.
	userName := fmt.Sprintf("t%d", spec.UID)
	uidStr := strconv.FormatUint(uint64(spec.UID), 10)
	homeRoot := spec.HomeRoot
	if homeRoot == "" {
		homeRoot = "/srv/tenants"
	}
	argv := []string{
		"-u", userName, "--",
		"podman", "exec", "-i", container,
		"wp", "--path=" + filepath.ToSlash(docroot),
	}
	argv = append(argv, wpArgs...)

	var cmd *exec.Cmd
	if m.Command != nil {
		cmd = m.Command(ctx, "runuser", argv...)
	} else {
		cmd = exec.CommandContext(ctx, "runuser", argv...)
	}
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + filepath.Join(homeRoot, uidStr),
		"XDG_RUNTIME_DIR=/run/user/" + uidStr,
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return stdout.String(), fmt.Errorf("wp %s: %s: %w", wpArgs[0], msg, err)
		}
		return stdout.String(), err
	}
	return strings.TrimSpace(stdout.String()), nil
}

var blockedWPFlags = []string{
	"--require", "--exec", "--path", "--eval", "--config", "--ssh", "--http", "--url=", "--context",
}

// SafeCommand exposes validated ad-hoc WP-CLI execution strictly restricted to safe subcommands and flags.
func (m Manager) SafeCommand(ctx context.Context, spec ExecSpec, args []string) (string, error) {
	if len(args) == 0 || len(args) > 12 {
		return "", errors.New("wp: expected 1..12 arguments")
	}
	if args[0] == "db" && len(args) > 1 {
		switch strings.ToLower(args[1]) {
		case "query", "export", "import", "reset", "cli", "drop":
			return "", fmt.Errorf("wp: unsafe db action %q", args[1])
		}
	}
	for i, a := range args {
		if i > 0 && !reSafeArg.MatchString(a) {
			return "", fmt.Errorf("wp: unsafe argument %q", a)
		}
		lower := strings.ToLower(a)
		for _, bf := range blockedWPFlags {
			if lower == bf || strings.HasPrefix(lower, bf+"=") || (strings.HasSuffix(bf, "=") && strings.HasPrefix(lower, bf)) {
				return "", fmt.Errorf("wp: blocked flag %q", a)
			}
		}
	}
	return m.runWP(ctx, spec, args...)
}

type InstallInput struct {
	SiteURL     string
	Title       string
	AdminUser   string
	AdminPass   string
	AdminEmail  string
	DBName      string
	DBUser      string
	DBPass      string
	DBHost      string // e.g. localhost:/run/mysqld/mysqld.sock
	TablePrefix string // default wp_
}

func (m Manager) Install(ctx context.Context, spec ExecSpec, in InstallInput) error {
	u, err := url.Parse(strings.TrimSpace(in.SiteURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("wp: invalid site URL %q", in.SiteURL)
	}
	if !reSafeTitle.MatchString(in.Title) {
		return errors.New("wp: invalid site title")
	}
	if !reSafeArg.MatchString(in.AdminUser) || len(in.AdminPass) < 8 || strings.ContainsAny(in.AdminPass, "\r\n\x00") || !reSafeEmail.MatchString(in.AdminEmail) {
		return errors.New("wp: valid admin_user, >=8 char password (no control chars), and email are required")
	}
	if !reSafeDBIdent.MatchString(in.DBName) || !reSafeDBIdent.MatchString(in.DBUser) || in.DBPass == "" || strings.ContainsAny(in.DBPass, "\r\n\x00") {
		return errors.New("wp: tenant-prefixed database name, user, and valid password required")
	}
	prefix := in.TablePrefix
	if prefix == "" {
		prefix = "wp_"
	}
	if !reSafePrefix.MatchString(prefix) {
		return fmt.Errorf("wp: invalid table prefix %q", prefix)
	}
	dbHost := in.DBHost
	if dbHost == "" {
		dbHost = "localhost:/run/mysqld/mysqld.sock"
	}

	if _, err := m.runWP(ctx, spec, "core", "download", "--skip-content"); err != nil {
		return err
	}
	// Pass DB and admin passwords over stdin (--prompt=...) so they never appear in /proc/<pid>/cmdline.
	if _, err := m.runWPWithStdin(ctx, spec, in.DBPass+"\n", "config", "create",
		"--dbname="+in.DBName, "--dbuser="+in.DBUser, "--prompt=dbpass",
		"--dbhost="+dbHost, "--dbprefix="+prefix, "--skip-check"); err != nil {
		return err
	}
	_, err = m.runWPWithStdin(ctx, spec, in.AdminPass+"\n", "core", "install",
		"--url="+in.SiteURL, "--title="+in.Title,
		"--admin_user="+in.AdminUser, "--prompt=admin_password", "--admin_email="+in.AdminEmail,
		"--skip-email")
	return err
}

// Update updates WordPress "core", "plugins", "themes", or "all".
func (m Manager) Update(ctx context.Context, spec ExecSpec, target string) (map[string]string, error) {
	out := map[string]string{}
	run := func(name string, args ...string) error {
		res, err := m.runWP(ctx, spec, args...)
		out[name] = res
		return err
	}
	switch target {
	case "core":
		return out, run("core", "core", "update")
	case "plugins":
		return out, run("plugins", "plugin", "update", "--all")
	case "themes":
		return out, run("themes", "theme", "update", "--all")
	case "all":
		if err := run("core", "core", "update"); err != nil {
			return out, err
		}
		if err := run("plugins", "plugin", "update", "--all"); err != nil {
			return out, err
		}
		return out, run("themes", "theme", "update", "--all")
	default:
		return nil, fmt.Errorf("wp: unsupported update target %q", target)
	}
}

// CloneToStaging copies files between docroots inside one os.Root tenant home and rewrites URLs in staging.
func (m Manager) CloneToStaging(ctx context.Context, src, dst ExecSpec, srcURL, dstURL string) error {
	if src.UID != dst.UID {
		return errors.New("wp: cross-tenant staging clone not allowed")
	}
	if !webstack.ValidDocroot(src.Docroot) || !webstack.ValidDocroot(dst.Docroot) || src.Docroot == dst.Docroot {
		return errors.New("wp: valid distinct source and destination docroots required")
	}
	homeRoot := src.HomeRoot
	if homeRoot == "" {
		homeRoot = "/srv/tenants"
	}
	tenantHome := filepath.Join(homeRoot, strconv.FormatUint(uint64(src.UID), 10))
	root, err := os.OpenRoot(tenantHome)
	if err != nil {
		return err
	}
	defer root.Close()

	srcSlash := filepath.FromSlash(src.Docroot)
	dstSlash := filepath.FromSlash(dst.Docroot)
	if err := root.MkdirAll(dstSlash, 0o755); err != nil {
		return err
	}
	if err := copySubtreeRoot(root, srcSlash, dstSlash); err != nil {
		return fmt.Errorf("wp: copy staging files: %w", err)
	}
	if strings.HasPrefix(strings.TrimSpace(srcURL), "-") || strings.HasPrefix(strings.TrimSpace(dstURL), "-") {
		return errors.New("wp: source and destination URLs must not start with '-'")
	}
	_, err = m.runWP(ctx, dst, "search-replace", srcURL, dstURL, "--all-tables")
	return err
}

func copySubtreeRoot(root *os.Root, srcRel, dstRel string) error {
	return fs.WalkDir(root.FS(), filepath.ToSlash(srcRel), func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(filepath.ToSlash(srcRel), p)
		if err != nil || rel == "." {
			return err
		}
		target := filepath.Join(dstRel, filepath.FromSlash(rel))
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return root.MkdirAll(target, 0o755)
		}
		in, err := root.Open(filepath.FromSlash(p))
		if err != nil {
			return err
		}
		defer in.Close()
		mode := fs.FileMode(0o644)
		if info, serr := in.Stat(); serr == nil {
			mode = info.Mode().Perm() & 0o755
		}
		if strings.EqualFold(filepath.Base(target), "wp-config.php") {
			mode = 0o600
		}
		out, err := root.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			return err
		}
		_, cerr := io.Copy(out, in)
		if closeErr := out.Close(); cerr == nil {
			cerr = closeErr
		}
		return cerr
	})
}

// AutoLoginToken signs a short-lived one-time token + PHP mu-plugin snippet so panel users
// can log into wp-admin passwordlessly without exposing long-lived credentials.
type AutoLoginToken struct {
	URL       string    `json:"url"`
	TokenID   string    `json:"token_id"`
	ExpiresAt time.Time `json:"expires_at"`
	MUPlugin  string    `json:"mu_plugin"` // content of wp-content/mu-plugins/ultrapanel-sso.php
}

func CreateAutoLogin(siteURL, adminUser string, hmacSecret []byte, ttl time.Duration, now time.Time) (AutoLoginToken, error) {
	u, err := url.Parse(strings.TrimSpace(siteURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return AutoLoginToken{}, fmt.Errorf("wp: invalid site URL %q", siteURL)
	}
	if !reSafeArg.MatchString(adminUser) {
		return AutoLoginToken{}, errors.New("wp: invalid admin user")
	}
	if len(hmacSecret) < 16 {
		return AutoLoginToken{}, errors.New("wp: HMAC secret must be >= 16 bytes")
	}
	if ttl <= 0 || ttl > 5*time.Minute {
		ttl = 2 * time.Minute
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var rb [16]byte
	_, _ = rand.Read(rb[:])
	nonce := hex.EncodeToString(rb[:])
	exp := now.Add(ttl).UTC()
	payload := fmt.Sprintf("%s|%s|%d", adminUser, nonce, exp.Unix())
	mac := hmac.New(sha256.New, hmacSecret)
	mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	token := fmt.Sprintf("%s.%s", nonce, sig)

	q := u.Query()
	q.Set("up_wp_sso", token)
	u.Path = strings.TrimRight(u.Path, "/") + "/wp-login.php"
	u.RawQuery = q.Encode()

	// Store only the SHA-256 hash of the single-use token (never the raw HMAC secret)
	// and consume atomically via rename() so concurrent replay or read-only errors fail closed.
	tokSum := sha256.Sum256([]byte(token))
	tokHashHex := hex.EncodeToString(tokSum[:])
	php := fmt.Sprintf(`<?php
/* Plugin Name: UltraPanel One-Time SSO */
add_action('init', function() {
    if (empty($_GET['up_wp_sso'])) return;
    $raw = (string)$_GET['up_wp_sso'];
    $user = %q;
    $exp  = %d;
    $expectedHash = %q;
    if (time() > $exp) { @unlink(__FILE__); wp_die('Expired SSO link', 403); }
    if (!hash_equals($expectedHash, hash('sha256', $raw))) wp_die('Forbidden', 403);
    $used = __FILE__ . '.used.' . bin2hex(random_bytes(8));
    if (!@rename(__FILE__, $used)) wp_die('SSO link already used or unavailable', 403);
    @unlink($used);
    $u = get_user_by('login', $user);
    if (!$u) wp_die('Admin user not found', 404);
    wp_set_current_user($u->ID);
    wp_set_auth_cookie($u->ID, false);
    wp_safe_redirect(admin_url());
    exit;
});
`, adminUser, exp.Unix(), tokHashHex)

	return AutoLoginToken{
		URL:       u.String(),
		TokenID:   nonce,
		ExpiresAt: exp,
		MUPlugin:  php,
	}, nil
}

// ComponentInfo describes WordPress core, a plugin, or a theme discovered inside a docroot.
type ComponentInfo struct {
	Kind    string `json:"kind"` // core | plugin | theme
	Slug    string `json:"slug"` // "wordpress" for core, directory/file slug for plugins/themes
	Name    string `json:"name"`
	Version string `json:"version"`
	Status  string `json:"status"` // installed | must-use
}

// ScannedInstall describes a detected WordPress installation inside a tenant's home.
type ScannedInstall struct {
	Docroot    string          `json:"docroot"`
	Version    string          `json:"version"`
	Components []ComponentInfo `json:"components,omitempty"`
}

var (
	reWPPluginName = regexp.MustCompile(`(?im)^\s*(?:\*\s*)?Plugin Name:\s*(.+)$`)
	reWPThemeName  = regexp.MustCompile(`(?im)^\s*(?:\*\s*)?Theme Name:\s*(.+)$`)
	reWPHeaderVer  = regexp.MustCompile(`(?im)^\s*(?:\*\s*)?Version:\s*([0-9A-Za-z._+-]{1,40})`)
)

// ScanInstallations walks the tenant's home inside os.OpenRoot to discover existing wp-config.php installs.
func ScanInstallations(homeRoot string, uid uint32) ([]ScannedInstall, error) {
	return scanInstallations(homeRoot, uid, false)
}

// ScanInventory discovers existing WordPress installations along with core, plugin, and theme versions.
func ScanInventory(homeRoot string, uid uint32) ([]ScannedInstall, error) {
	return scanInstallations(homeRoot, uid, true)
}

func scanInstallations(homeRoot string, uid uint32, includeComponents bool) ([]ScannedInstall, error) {
	if uid < webstack.MinUID {
		return nil, fmt.Errorf("wp: invalid tenant uid %d", uid)
	}
	if homeRoot == "" {
		homeRoot = "/srv/tenants"
	}
	home := filepath.Join(homeRoot, strconv.FormatUint(uint64(uid), 10))
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	var found []ScannedInstall
	_ = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || d == nil {
			return nil
		}
		if d.IsDir() {
			// Skip deep vendor/cache/git trees cleanly.
			base := filepath.Base(p)
			if base == "wp-content" || base == "node_modules" || base == ".ultrapanel-git" {
				return fs.SkipDir
			}
			if strings.Count(filepath.ToSlash(p), "/") >= 4 {
				return fs.SkipDir
			}
			return nil
		}
		if filepath.Base(p) != "wp-config.php" {
			return nil
		}
		docroot := filepath.ToSlash(filepath.Dir(p))
		if docroot == "." || !webstack.ValidDocroot(docroot) {
			return nil
		}
		ver := "unknown"
		if raw, rerr := fs.ReadFile(root.FS(), filepath.ToSlash(filepath.Join(docroot, "wp-includes", "version.php"))); rerr == nil {
			if m := reWPVerLine.FindSubmatch(raw); len(m) == 2 {
				ver = string(m[1])
			}
		}
		inst := ScannedInstall{Docroot: docroot, Version: ver}
		if includeComponents {
			inst.Components = collectWPComponents(root.FS(), docroot, ver)
		}
		found = append(found, inst)
		return nil
	})
	return found, nil
}

func readHeaderBounded(fsys fs.FS, relPath string) []byte {
	f, err := fsys.Open(filepath.ToSlash(relPath))
	if err != nil {
		return nil
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 8192))
	return b
}

func collectWPComponents(fsys fs.FS, docroot, coreVer string) []ComponentInfo {
	var out []ComponentInfo
	if coreVer != "" && coreVer != "unknown" {
		out = append(out, ComponentInfo{Kind: "core", Slug: "wordpress", Name: "WordPress Core", Version: coreVer, Status: "installed"})
	}
	const maxComponents = 500

	scanPlugins := func(relDir, status string) {
		entries, err := fs.ReadDir(fsys, filepath.ToSlash(relDir))
		if err != nil {
			return
		}
		for _, ent := range entries {
			if len(out) >= maxComponents {
				return
			}
			name := ent.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			if !ent.IsDir() {
				if !strings.HasSuffix(name, ".php") {
					continue
				}
				slug := strings.TrimSuffix(name, ".php")
				raw := readHeaderBounded(fsys, filepath.Join(relDir, name))
				if pn := reWPPluginName.FindSubmatch(raw); len(pn) == 2 {
					ver := "0"
					if vm := reWPHeaderVer.FindSubmatch(raw); len(vm) == 2 {
						ver = strings.TrimSpace(string(vm[1]))
					}
					out = append(out, ComponentInfo{
						Kind: "plugin", Slug: strings.ToLower(slug), Name: strings.TrimSpace(string(pn[1])),
						Version: ver, Status: status,
					})
				}
				continue
			}
			subEntries, err := fs.ReadDir(fsys, filepath.ToSlash(filepath.Join(relDir, name)))
			if err != nil {
				continue
			}
			for _, sub := range subEntries {
				if sub.IsDir() || !strings.HasSuffix(sub.Name(), ".php") {
					continue
				}
				raw := readHeaderBounded(fsys, filepath.Join(relDir, name, sub.Name()))
				if pn := reWPPluginName.FindSubmatch(raw); len(pn) == 2 {
					ver := "0"
					if vm := reWPHeaderVer.FindSubmatch(raw); len(vm) == 2 {
						ver = strings.TrimSpace(string(vm[1]))
					}
					out = append(out, ComponentInfo{
						Kind: "plugin", Slug: strings.ToLower(name), Name: strings.TrimSpace(string(pn[1])),
						Version: ver, Status: status,
					})
					break
				}
			}
		}
	}

	scanPlugins(filepath.Join(docroot, "wp-content", "plugins"), "installed")
	scanPlugins(filepath.Join(docroot, "wp-content", "mu-plugins"), "must-use")

	themeEntries, err := fs.ReadDir(fsys, filepath.ToSlash(filepath.Join(docroot, "wp-content", "themes")))
	if err == nil {
		for _, ent := range themeEntries {
			if len(out) >= maxComponents {
				break
			}
			if !ent.IsDir() || strings.HasPrefix(ent.Name(), ".") {
				continue
			}
			raw := readHeaderBounded(fsys, filepath.Join(docroot, "wp-content", "themes", ent.Name(), "style.css"))
			if len(raw) == 0 {
				continue
			}
			tName := ent.Name()
			if tn := reWPThemeName.FindSubmatch(raw); len(tn) == 2 {
				tName = strings.TrimSpace(string(tn[1]))
			}
			ver := "0"
			if vm := reWPHeaderVer.FindSubmatch(raw); len(vm) == 2 {
				ver = strings.TrimSpace(string(vm[1]))
			}
			out = append(out, ComponentInfo{
				Kind: "theme", Slug: strings.ToLower(ent.Name()), Name: tName, Version: ver, Status: "installed",
			})
		}
	}
	return out
}

// SetDebug toggles WP_DEBUG and WP_DEBUG_LOG inside wp-config.php.
func (m Manager) SetDebug(ctx context.Context, spec ExecSpec, enabled bool) (string, error) {
	val := "false"
	if enabled {
		val = "true"
	}
	if _, err := m.runWP(ctx, spec, "config", "set", "WP_DEBUG", val, "--raw"); err != nil {
		return "", err
	}
	return m.runWP(ctx, spec, "config", "set", "WP_DEBUG_LOG", val, "--raw")
}

// SetMaintenance toggles WordPress core maintenance mode.
func (m Manager) SetMaintenance(ctx context.Context, spec ExecSpec, enabled bool) (string, error) {
	if enabled {
		return m.runWP(ctx, spec, "maintenance-mode", "activate")
	}
	return m.runWP(ctx, spec, "maintenance-mode", "deactivate")
}

// ApplyPreset batch-installs validated WordPress.org plugin and theme slugs onto a site.
func (m Manager) ApplyPreset(ctx context.Context, spec ExecSpec, plugins, themes []string) (string, error) {
	var logs []string
	for _, p := range plugins {
		s := strings.TrimSpace(p)
		if s == "" {
			continue
		}
		if !reWPMailSlug.MatchString(s) {
			return "", fmt.Errorf("wp: invalid plugin slug %q", s)
		}
		out, err := m.runWP(ctx, spec, "plugin", "install", s, "--activate")
		if err != nil {
			return out, err
		}
		logs = append(logs, out)
	}
	for _, th := range themes {
		s := strings.TrimSpace(th)
		if s == "" {
			continue
		}
		if !reWPMailSlug.MatchString(s) {
			return "", fmt.Errorf("wp: invalid theme slug %q", s)
		}
		out, err := m.runWP(ctx, spec, "theme", "install", s)
		if err != nil {
			return out, err
		}
		logs = append(logs, out)
	}
	return strings.Join(logs, "\n"), nil
}

// PushStagingToLive syncs staging files back to live docroot and rewrites URLs back to production.
func (m Manager) PushStagingToLive(ctx context.Context, staging, live ExecSpec, stagingURL, liveURL string) error {
	return m.CloneToStaging(ctx, staging, live, stagingURL, liveURL)
}

// BuildPreviewSubdomain produces a deterministic preview hostname for staging/pre-DNS testing.
func BuildPreviewSubdomain(siteDomain, previewZone string) (string, error) {
	z := strings.Trim(strings.ToLower(strings.TrimSpace(previewZone)), ".")
	s := strings.Trim(strings.ToLower(strings.TrimSpace(siteDomain)), ".")
	if s == "" || z == "" {
		return "", errors.New("wp: domain and preview base zone required")
	}
	slug := strings.ReplaceAll(s, ".", "-")
	cand := slug + "." + z
	if !webstack.ValidDomain(cand) {
		return "", fmt.Errorf("wp: invalid preview domain %q", cand)
	}
	return cand, nil
}
