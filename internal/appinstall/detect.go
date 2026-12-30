package appinstall

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/10corp/ultrapanel/internal/webstack"
)

// DetectedApp describes a CMS or Node.js web application discovered inside a tenant's home.
type DetectedApp struct {
	AppSlug string `json:"app_slug"`
	Name    string `json:"name"`
	Kind    string `json:"kind"` // cms | nodejs
	Version string `json:"version"`
	Docroot string `json:"docroot"`
}

var (
	reWPVer        = regexp.MustCompile(`\$wp_version\s*=\s*'([^']+)'`)
	reDrupalVer    = regexp.MustCompile(`const\s+VERSION\s*=\s*'([^']+)'`)
	reJoomlaMaj    = regexp.MustCompile(`const\s+MAJOR_VERSION\s*=\s*([0-9]+)`)
	reJoomlaMin    = regexp.MustCompile(`const\s+MINOR_VERSION\s*=\s*([0-9]+)`)
	reJoomlaPatch  = regexp.MustCompile(`const\s+PATCH_VERSION\s*=\s*([0-9]+)`)
	reNextcloudVer = regexp.MustCompile(`\$OC_VersionString\s*=\s*'([^']+)'`)
	reMatomoVer    = regexp.MustCompile(`const\s+VERSION\s*=\s*'([^']+)'`)
	reMoodleVer    = regexp.MustCompile(`\$release\s*=\s*'([^'\s]+)`)
	reMWVer        = regexp.MustCompile(`define\s*\(\s*'MW_VERSION'\s*,\s*'([^']+)'`)
	reOpenCartVer  = regexp.MustCompile(`define\s*\(\s*'VERSION'\s*,\s*'([^']+)'`)
	rePrestaVer    = regexp.MustCompile(`define\s*\(\s*'_PS_VERSION_'\s*,\s*'([^']+)'`)
	rePhpBBVer     = regexp.MustCompile(`define\s*\(\s*'PHPBB_VERSION'\s*,\s*'([^']+)'`)
	reOJSVer       = regexp.MustCompile(`<release>([^<]+)</release>`)
	reTFMVer       = regexp.MustCompile(`define\s*\(\s*'VERSION'\s*,\s*'([^']+)'`)
	reSofaVer      = regexp.MustCompile(`\$swVersion\s*=\s*['"]([^'"]+)['"]`)
)

// ScanApps walks a tenant's home inside os.OpenRoot to detect existing PHP CMS and Node.js apps.
func ScanApps(homeRoot string, uid uint32) ([]DetectedApp, error) {
	if uid < webstack.MinUID {
		return nil, fmt.Errorf("appinstall: invalid tenant uid %d", uid)
	}
	if strings.TrimSpace(homeRoot) == "" {
		homeRoot = "/srv/tenants"
	}
	home := filepath.Join(homeRoot, strconv.FormatUint(uint64(uid), 10))
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	skipDirs := map[string]bool{
		"node_modules":    true,
		"vendor":          true,
		".ultrapanel-git": true,
		".local":          true,
		".config":         true,
		".cache":          true,
		".php":            true,
		".ssh":            true,
		".gnupg":          true,
		"Maildir":         true,
		"wp-content":      true,
		"wp-admin":        true,
		"wp-includes":     true,
	}

	var dirs []string
	_ = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || d == nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		slash := filepath.ToSlash(p)
		if slash == "." {
			return nil
		}
		if skipDirs[d.Name()] {
			return fs.SkipDir
		}
		if strings.Count(slash, "/") >= 4 {
			return fs.SkipDir
		}
		if webstack.ValidDocroot(slash) {
			dirs = append(dirs, slash)
		}
		return nil
	})
	sort.Strings(dirs)

	var found []DetectedApp
	seen := map[string]bool{}
	add := func(slug, name, kind, ver, docroot string) {
		if ver == "" {
			ver = "detected"
		}
		key := slug + "\x00" + docroot
		if seen[key] {
			return
		}
		seen[key] = true
		found = append(found, DetectedApp{
			AppSlug: slug, Name: name, Kind: kind, Version: ver, Docroot: docroot,
		})
	}

	readCap := func(rel string) (string, bool) {
		f, err := root.Open(filepath.FromSlash(rel))
		if err != nil {
			return "", false
		}
		defer f.Close()
		buf := make([]byte, 64*1024)
		n, _ := f.Read(buf)
		return string(buf[:n]), true
	}

	hasFile := func(rel string) bool {
		st, err := root.Lstat(filepath.FromSlash(rel))
		return err == nil && st.Mode().IsRegular()
	}

	for _, dir := range dirs {
		// WordPress
		if hasFile(dir+"/wp-config.php") || hasFile(dir+"/wp-includes/version.php") {
			ver := ""
			if raw, ok := readCap(dir + "/wp-includes/version.php"); ok {
				if m := reWPVer.FindStringSubmatch(raw); len(m) == 2 {
					ver = m[1]
				}
			}
			add("wordpress", "WordPress", "cms", ver, dir)
			continue
		}
		// Drupal
		if raw, ok := readCap(dir + "/core/lib/Drupal.php"); ok {
			ver := ""
			if m := reDrupalVer.FindStringSubmatch(raw); len(m) == 2 {
				ver = m[1]
			}
			add("drupal", "Drupal", "cms", ver, dir)
			continue
		}
		// Joomla!
		if raw, ok := readCap(dir + "/libraries/src/Version.php"); ok {
			ver := ""
			maj := reJoomlaMaj.FindStringSubmatch(raw)
			min := reJoomlaMin.FindStringSubmatch(raw)
			pat := reJoomlaPatch.FindStringSubmatch(raw)
			if len(maj) == 2 && len(min) == 2 {
				ver = maj[1] + "." + min[1]
				if len(pat) == 2 {
					ver += "." + pat[1]
				}
			}
			add("joomla", "Joomla!", "cms", ver, dir)
			continue
		}
		// Nextcloud
		if hasFile(dir+"/occ") && hasFile(dir+"/version.php") {
			ver := ""
			if raw, ok := readCap(dir + "/version.php"); ok {
				if m := reNextcloudVer.FindStringSubmatch(raw); len(m) == 2 {
					ver = m[1]
				}
			}
			add("nextcloud", "Nextcloud", "cms", ver, dir)
			continue
		}
		// Matomo
		if raw, ok := readCap(dir + "/core/Version.php"); ok && strings.Contains(raw, "Piwik") {
			ver := ""
			if m := reMatomoVer.FindStringSubmatch(raw); len(m) == 2 {
				ver = m[1]
			}
			add("matomo", "Matomo Analytics", "cms", ver, dir)
			continue
		}
		// Moodle
		if hasFile(dir+"/lib/moodlelib.php") && hasFile(dir+"/version.php") {
			ver := ""
			if raw, ok := readCap(dir + "/version.php"); ok {
				if m := reMoodleVer.FindStringSubmatch(raw); len(m) == 2 {
					ver = m[1]
				}
			}
			add("moodle", "Moodle LMS", "cms", ver, dir)
			continue
		}
		// MediaWiki
		if raw, ok := readCap(dir + "/includes/Defines.php"); ok && strings.Contains(raw, "MEDIAWIKI") {
			ver := ""
			if m := reMWVer.FindStringSubmatch(raw); len(m) == 2 {
				ver = m[1]
			}
			add("mediawiki", "MediaWiki", "cms", ver, dir)
			continue
		}
		// DokuWiki
		if hasFile(dir+"/doku.php") && hasFile(dir+"/VERSION") {
			ver := ""
			if raw, ok := readCap(dir + "/VERSION"); ok {
				if fields := strings.Fields(raw); len(fields) > 0 {
					ver = fields[0]
				}
			}
			add("dokuwiki", "DokuWiki", "cms", ver, dir)
			continue
		}
		// OpenCart
		if raw, ok := readCap(dir + "/system/startup.php"); ok && strings.Contains(raw, "OpenCart") {
			ver := ""
			if idxRaw, ok2 := readCap(dir + "/index.php"); ok2 {
				if m := reOpenCartVer.FindStringSubmatch(idxRaw); len(m) == 2 {
					ver = m[1]
				}
			}
			add("opencart", "OpenCart", "cms", ver, dir)
			continue
		}
		// PrestaShop
		if raw, ok := readCap(dir + "/config/defines.inc.php"); ok && strings.Contains(raw, "_PS_VERSION_") {
			ver := ""
			if m := rePrestaVer.FindStringSubmatch(raw); len(m) == 2 {
				ver = m[1]
			}
			add("prestashop", "PrestaShop", "cms", ver, dir)
			continue
		}
		// phpBB
		if raw, ok := readCap(dir + "/includes/constants.php"); ok && strings.Contains(raw, "PHPBB_VERSION") {
			ver := ""
			if m := rePhpBBVer.FindStringSubmatch(raw); len(m) == 2 {
				ver = m[1]
			}
			add("phpbb", "phpBB", "cms", ver, dir)
			continue
		}
		// Open Journal Systems (OJS)
		if raw, ok := readCap(dir + "/dbscripts/xml/version.xml"); ok && strings.Contains(raw, "ojs") {
			ver := ""
			if m := reOJSVer.FindStringSubmatch(raw); len(m) == 2 {
				ver = strings.TrimSpace(m[1])
			}
			add("ojs", "Open Journal Systems", "cms", ver, dir)
			continue
		}
		// Flarum
		if hasFile(dir + "/flarum") {
			if raw, ok := readCap(dir + "/composer.json"); ok && strings.Contains(raw, "flarum/flarum") {
				add("flarum", "Flarum", "cms", "1.x", dir)
				continue
			}
		}
		// Laravel
		if hasFile(dir + "/artisan") {
			if raw, ok := readCap(dir + "/composer.json"); ok && strings.Contains(raw, "laravel/framework") {
				add("laravel", "Laravel", "cms", "11.x", dir)
				continue
			}
		}
		// SofaWiki
		if raw, ok := readCap(dir + "/inc/system-defaults.php"); ok && strings.Contains(raw, "swVersion") {
			ver := ""
			if m := reSofaVer.FindStringSubmatch(raw); len(m) == 2 {
				ver = m[1]
			}
			add("sofawiki", "SofaWiki", "cms", ver, dir)
			continue
		}
		// Tiny File Manager
		if raw, ok := readCap(dir + "/tinyfilemanager.php"); ok && strings.Contains(raw, "Tiny File Manager") {
			ver := ""
			if m := reTFMVer.FindStringSubmatch(raw); len(m) == 2 {
				ver = m[1]
			}
			add("tinyfilemanager", "Tiny File Manager", "cms", ver, dir)
			continue
		}
		// Node.js package.json
		if raw, ok := readCap(dir + "/package.json"); ok {
			var pkg struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			}
			if json.Unmarshal([]byte(raw), &pkg) == nil && pkg.Name != "" {
				add("nodejs", pkg.Name, "nodejs", pkg.Version, dir)
			}
		}
	}
	return found, nil
}
