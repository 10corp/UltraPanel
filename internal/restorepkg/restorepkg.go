// Package restorepkg implements the native Go UltraPanel account importer (restorepkg),
// reading portable pkgacct bundles (manifest.json + home files + streamed MySQL dumps) and
// rebuilding the tenant cleanly across UltraPanel versions and destination UIDs.
package restorepkg

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/10corp/ultrapanel/internal/pkgacct"
	"github.com/10corp/ultrapanel/internal/webstack"
)

// DestCaps describes capabilities supported on the target UltraPanel node/plan so manifests
// exported on older or newer versions adapt gracefully without failing the import.
type DestCaps struct {
	AllowedPHPVersions []string
	AllowApache        bool
	AllowVinyl         bool
	AllowValkey        bool
}

// DefaultCaps permits UltraPanel's current full stack.
func DefaultCaps() DestCaps {
	return DestCaps{
		AllowedPHPVersions: slices.Clone(webstack.SupportedPHPVersions),
		AllowApache:        true,
		AllowVinyl:         true,
		AllowValkey:        true,
	}
}

// AdaptManifest normalizes an exported manifest to fit destination UltraPanel capabilities,
// remapping unsupported PHP versions, origin web server, or caching options cleanly.
func AdaptManifest(m pkgacct.Manifest, caps DestCaps) (pkgacct.Manifest, []string, error) {
	if err := m.Validate(); err != nil {
		return m, nil, err
	}
	var warnings []string

	if m.Account.WebServer == "" {
		m.Account.WebServer = webstack.Nginx
	}
	if m.Account.WebServer == webstack.Apache && !caps.AllowApache {
		warnings = append(warnings, "origin web server apache unavailable on destination; switched to nginx")
		m.Account.WebServer = webstack.Nginx
	}
	if m.Account.Vinyl.Enabled && !caps.AllowVinyl {
		warnings = append(warnings, "vinyl cache not enabled in destination plan; disabled on account")
		m.Account.Vinyl.Enabled = false
	}
	if m.Account.Valkey.Enabled && !caps.AllowValkey {
		warnings = append(warnings, "valkey object cache not enabled in destination plan; disabled on account")
		m.Account.Valkey.Enabled = false
	}
	if m.Account.MalwareScanSchedule == "" {
		m.Account.MalwareScanSchedule = "off"
	}

	for i := range m.Sites {
		s := &m.Sites[i]
		if !webstack.ValidDomain(s.Name) {
			return m, nil, fmt.Errorf("restorepkg: invalid domain %q", s.Name)
		}
		if !webstack.ValidDocroot(s.Docroot) {
			return m, nil, fmt.Errorf("restorepkg: invalid docroot %q for %s", s.Docroot, s.Name)
		}
		if s.WebServer == webstack.Apache && !caps.AllowApache {
			warnings = append(warnings, fmt.Sprintf("site %s switched from apache to nginx", s.Name))
			s.WebServer = webstack.Nginx
		}
		if s.Vinyl && !caps.AllowVinyl {
			s.Vinyl = false
		}
		if s.PHPVersion != "" && len(caps.AllowedPHPVersions) > 0 && !slices.Contains(caps.AllowedPHPVersions, s.PHPVersion) {
			fallback := pickClosestPHP(s.PHPVersion, caps.AllowedPHPVersions)
			warnings = append(warnings, fmt.Sprintf("site %s PHP %s adapted to %q", s.Name, s.PHPVersion, fallback))
			s.PHPVersion = fallback
		}
	}
	for i := range m.CronJobs {
		cj := &m.CronJobs[i]
		if cj.PHPVersion != "" && len(caps.AllowedPHPVersions) > 0 && !slices.Contains(caps.AllowedPHPVersions, cj.PHPVersion) {
			fallback := pickClosestPHP(cj.PHPVersion, caps.AllowedPHPVersions)
			warnings = append(warnings, fmt.Sprintf("cron job %q PHP %s adapted to %q", cj.Command, cj.PHPVersion, fallback))
			cj.PHPVersion = fallback
		}
	}
	return m, warnings, nil
}

func parseVerTuple(v string) (int, int, bool) {
	parts := strings.SplitN(strings.TrimSpace(v), ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	return maj, min, err1 == nil && err2 == nil
}

func comparePHPVersions(a, b string) int {
	amaj, amin, aok := parseVerTuple(a)
	bmaj, bmin, bok := parseVerTuple(b)
	if aok && bok {
		if amaj != bmaj {
			return amaj - bmaj
		}
		return amin - bmin
	}
	return strings.Compare(a, b)
}

func pickClosestPHP(want string, allowed []string) string {
	if len(allowed) == 0 {
		return ""
	}
	sorted := slices.Clone(allowed)
	slices.SortFunc(sorted, comparePHPVersions)
	for _, a := range sorted {
		if comparePHPVersions(a, want) >= 0 {
			return a
		}
	}
	return sorted[len(sorted)-1]
}

// ProvisionResult captures destination identifiers and generated secrets returned by Provisioner.
type ProvisionResult struct {
	NewUID          int               `json:"unix_uid"`
	SiteUIDs        map[string]int    `json:"site_uids,omitempty"` // site domain name -> destination isolated unix_uid
	AccountID       string            `json:"account_id"`
	Username        string            `json:"username"`
	DBMap           map[string]string `json:"db_map,omitempty"`            // database suffix -> destination prefixed MySQL DB name
	DBUserPasswords map[string]string `json:"db_user_passwords,omitempty"` // generated MySQL username -> plaintext password
	Warnings        []string          `json:"warnings,omitempty"`
}

// Provisioner rebuilds control-plane resources atomically before home/SQL data streams in.
type Provisioner interface {
	Provision(ctx context.Context, m pkgacct.Manifest) (ProvisionResult, error)
}

type Options struct {
	HomeRoot        string // destination tenant parent root, e.g. /srv/tenants
	Chown           bool   // apply UID ownership when creating unpacked directories/files (requires root)
	DryRun          bool   // validate manifest, stream & verify checksums without mutating control plane or disk
	VerifyChecksums bool
	Caps            DestCaps
	Provisioner     Provisioner
	Loader          DatabaseLoader
}

type RestoreReport struct {
	Manifest        pkgacct.Manifest `json:"manifest"`
	Provision       ProvisionResult  `json:"provision"`
	Warnings        []string         `json:"warnings,omitempty"`
	HomeFiles       int64            `json:"home_files"`
	HomeBytes       int64            `json:"home_bytes"`
	DatabasesLoaded []string         `json:"databases_loaded,omitempty"`
	ChecksumOK      bool             `json:"checksum_ok"`
}

const (
	maxManifestRead = 16 << 20
	maxChecksumRead = 16 << 20
)

func sanitizeArchiveRel(raw string) (string, bool) {
	if strings.ContainsRune(raw, 0) {
		return "", false
	}
	norm := strings.ReplaceAll(raw, `\`, "/")
	if strings.HasPrefix(norm, "/") || (len(norm) >= 2 && norm[1] == ':') {
		return "", false
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", false
		}
	}
	cleaned := path.Clean(norm)
	if cleaned == "" || cleaned == "." {
		return ".", true
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false
	}
	return cleaned, true
}

func allowedHomeRel(rel string) bool {
	if rel == "." || rel == "" {
		return false
	}
	for _, skip := range []string{".local", ".config", ".ssh", ".cache", ".bash_history", ".viminfo"} {
		if rel == skip || strings.HasPrefix(rel, skip+"/") {
			return false
		}
	}
	return !strings.HasPrefix(path.Base(rel), ".restore-")
}

// Restore validates and unpacks an UltraPanel portable archive in a single sequential stream:
// manifest.json -> Provisioner -> confined home unpack + streaming sanitized SQL loads -> checksums.json.
func Restore(ctx context.Context, r io.Reader, opts Options) (RestoreReport, error) {
	var rep RestoreReport
	if !opts.DryRun && opts.Provisioner == nil {
		return rep, errors.New("restorepkg: Provisioner is required when DryRun is false")
	}

	tr, closeFn, err := pkgacct.OpenTarReader(r)
	if err != nil {
		return rep, err
	}
	defer func() { _ = closeFn() }()

	if len(opts.Caps.AllowedPHPVersions) == 0 && !opts.Caps.AllowApache && !opts.Caps.AllowVinyl && !opts.Caps.AllowValkey {
		opts.Caps = DefaultCaps()
	}

	type uidTarget struct {
		uid  int
		root *os.Root
	}
	type docrootRoute struct {
		docroot string
		target  uidTarget
	}

	var (
		provisioned       bool
		homeTargets       []uidTarget
		openedByUID       = map[int]*os.Root{}
		siteRootsByOldUID = map[int][]uidTarget{}
		docrootRoutes     []docrootRoute
		suffixByPath      = map[string]string{}
		seenDigests       = map[string]pkgacct.DumpDigest{}
		archiveCS         *pkgacct.Checksums
	)
	defer func() {
		for _, rt := range openedByUID {
			if rt != nil {
				_ = rt.Close()
			}
		}
	}()
	openDestUID := func(destUID int) (*os.Root, error) {
		if opts.HomeRoot == "" || destUID < 100000 {
			return nil, nil
		}
		if rt, ok := openedByUID[destUID]; ok {
			return rt, nil
		}
		homeDir := filepath.Join(opts.HomeRoot, strconv.Itoa(destUID))
		if merr := os.MkdirAll(homeDir, 0o710); merr != nil {
			return nil, merr
		}
		if opts.Chown {
			_ = os.Chown(homeDir, destUID, destUID)
		}
		rt, oerr := os.OpenRoot(homeDir)
		if oerr != nil {
			return nil, oerr
		}
		openedByUID[destUID] = rt
		return rt, nil
	}

	for {
		if cerr := ctx.Err(); cerr != nil {
			return rep, cerr
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return rep, fmt.Errorf("restorepkg: read archive entry: %w", err)
		}

		clean, ok := sanitizeArchiveRel(hdr.Name)
		if !ok {
			return rep, fmt.Errorf("restorepkg: unsafe path traversal in archive entry %q", hdr.Name)
		}

		switch {
		case clean == pkgacct.ManifestFile:
			if provisioned {
				return rep, errors.New("restorepkg: duplicate manifest.json in archive")
			}
			if hdr.Size > maxManifestRead {
				return rep, fmt.Errorf("restorepkg: manifest.json exceeds %d bytes", maxManifestRead)
			}
			raw, rerr := io.ReadAll(io.LimitReader(tr, maxManifestRead+1))
			if rerr != nil {
				return rep, rerr
			}
			var m pkgacct.Manifest
			if jerr := json.Unmarshal(raw, &m); jerr != nil {
				return rep, fmt.Errorf("restorepkg: decode manifest.json: %w", jerr)
			}
			adapted, warns, aerr := AdaptManifest(m, opts.Caps)
			if aerr != nil {
				return rep, aerr
			}
			rep.Manifest = adapted
			rep.Warnings = append(rep.Warnings, warns...)
			for _, d := range adapted.Databases {
				suffixByPath[d.DumpPath] = d.Suffix
			}

			if !opts.DryRun {
				prov, perr := opts.Provisioner.Provision(ctx, adapted)
				if perr != nil {
					return rep, fmt.Errorf("restorepkg: provision account: %w", perr)
				}
				rep.Provision = prov
				rep.Warnings = append(rep.Warnings, prov.Warnings...)
				if hr, oerr := openDestUID(prov.NewUID); oerr != nil {
					return rep, oerr
				} else if hr != nil {
					homeTargets = []uidTarget{{uid: prov.NewUID, root: hr}}
				}
				for _, s := range adapted.Sites {
					destUID := prov.SiteUIDs[s.Name]
					if destUID < 100000 {
						destUID = prov.NewUID
					}
					sr, oerr := openDestUID(destUID)
					if oerr != nil {
						return rep, oerr
					}
					if sr == nil {
						continue
					}
					tgt := uidTarget{uid: destUID, root: sr}
					if s.OriginUID >= 100000 && s.OriginUID != adapted.Account.OriginUID {
						existing := siteRootsByOldUID[s.OriginUID]
						seen := false
						for _, e := range existing {
							if e.uid == tgt.uid {
								seen = true
								break
							}
						}
						if !seen {
							siteRootsByOldUID[s.OriginUID] = append(existing, tgt)
						}
					} else if destUID != prov.NewUID {
						dr := strings.Trim(path.Clean("/"+s.Docroot), "/")
						if dr != "" && dr != "." {
							docrootRoutes = append(docrootRoutes, docrootRoute{docroot: dr, target: tgt})
						}
					}
				}
				slices.SortFunc(docrootRoutes, func(a, b docrootRoute) int {
					return len(b.docroot) - len(a.docroot)
				})
			}
			provisioned = true

		case clean == pkgacct.ChecksumsFile:
			if hdr.Size > maxChecksumRead {
				return rep, fmt.Errorf("restorepkg: checksums.json exceeds %d bytes", maxChecksumRead)
			}
			raw, rerr := io.ReadAll(io.LimitReader(tr, maxChecksumRead+1))
			if rerr != nil {
				return rep, rerr
			}
			var cs pkgacct.Checksums
			if jerr := json.Unmarshal(raw, &cs); jerr != nil {
				return rep, fmt.Errorf("restorepkg: decode checksums.json: %w", jerr)
			}
			archiveCS = &cs

		case clean == "home" || clean == "site-homes" || clean == "databases":
			if !provisioned {
				return rep, errors.New("restorepkg: archive entries appeared before manifest.json")
			}

		case strings.HasPrefix(clean, "home/"), strings.HasPrefix(clean, "site-homes/"):
			if !provisioned {
				return rep, errors.New("restorepkg: home entry appeared before manifest.json")
			}
			var rel string
			var targets []uidTarget
			if strings.HasPrefix(clean, "home/") {
				rel = strings.TrimPrefix(clean, "home/")
				targets = homeTargets
				for _, r := range docrootRoutes {
					if rel == r.docroot || strings.HasPrefix(rel, r.docroot+"/") {
						targets = []uidTarget{r.target}
						break
					}
				}
			} else {
				rest := strings.TrimPrefix(clean, "site-homes/")
				uidStr, subRel, hasSlash := strings.Cut(rest, "/")
				if !hasSlash || subRel == "" {
					continue
				}
				oldUID, uerr := strconv.Atoi(uidStr)
				if uerr != nil || oldUID < 100000 {
					continue
				}
				rel = subRel
				targets = siteRootsByOldUID[oldUID]
				if !opts.DryRun && len(targets) == 0 && len(homeTargets) > 0 {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("skipped unmapped site-homes/%d entry %s", oldUID, rel))
					continue
				}
			}
			if !allowedHomeRel(rel) {
				continue
			}
			if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("skipped link entry %s", clean))
				continue
			}
			if hdr.Typeflag == tar.TypeDir {
				if !opts.DryRun {
					for _, tgt := range targets {
						if err := mkdirAllRoot(tgt.root, rel, os.FileMode(hdr.Mode)&0o755|0o700, opts.Chown, tgt.uid); err != nil {
							return rep, err
						}
					}
				}
				continue
			}
			if hdr.Typeflag != tar.TypeReg {
				continue
			}
			if opts.DryRun || len(targets) == 0 {
				n, err := io.Copy(io.Discard, tr)
				if err != nil {
					return rep, err
				}
				rep.HomeFiles++
				rep.HomeBytes += n
				continue
			}
			fmode := os.FileMode(hdr.Mode) & 0o755
			if fmode == 0 {
				fmode = 0o644
			}
			openFiles := make([]*os.File, 0, len(targets))
			writers := make([]io.Writer, 0, len(targets))
			closeAll := func() {
				for _, of := range openFiles {
					_ = of.Close()
				}
			}
			for _, tgt := range targets {
				if parent := path.Dir(rel); parent != "." {
					if err := mkdirAllRoot(tgt.root, parent, 0o755, opts.Chown, tgt.uid); err != nil {
						closeAll()
						return rep, err
					}
				}
				outF, ferr := tgt.root.OpenFile(filepath.FromSlash(rel), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fmode)
				if ferr != nil {
					closeAll()
					return rep, fmt.Errorf("restorepkg: create %s: %w", clean, ferr)
				}
				openFiles = append(openFiles, outF)
				writers = append(writers, outF)
			}
			var n int64
			var cerr error
			if len(writers) == 1 {
				n, cerr = io.Copy(writers[0], tr)
			} else {
				n, cerr = io.Copy(io.MultiWriter(writers...), tr)
			}
			if cerr != nil {
				closeAll()
				return rep, fmt.Errorf("restorepkg: write %s: %w", clean, cerr)
			}
			for i, outF := range openFiles {
				if opts.Chown {
					_ = outF.Chown(targets[i].uid, targets[i].uid)
				}
				if cerr := outF.Close(); cerr != nil {
					for j := i + 1; j < len(openFiles); j++ {
						_ = openFiles[j].Close()
					}
					return rep, cerr
				}
			}
			rep.HomeFiles++
			rep.HomeBytes += n

		case strings.HasPrefix(clean, "databases/"):
			if !provisioned {
				return rep, errors.New("restorepkg: database dump appeared before manifest.json")
			}
			if hdr.Typeflag != tar.TypeReg {
				continue
			}
			suffix, known := suffixByPath[clean]
			if !known {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("skipped unlisted SQL entry %s", clean))
				continue
			}
			hasher := sha256.New()
			tee := io.TeeReader(tr, hasher)

			if opts.DryRun || opts.Loader == nil {
				n, cerr := io.Copy(io.Discard, NewPortableSQLReader(tee))
				if cerr != nil {
					return rep, cerr
				}
				_ = n
			} else {
				destDB := rep.Provision.DBMap[suffix]
				if destDB == "" {
					return rep, fmt.Errorf("restorepkg: missing destination DB mapping for suffix %q", suffix)
				}
				if lerr := opts.Loader.StreamLoad(ctx, destDB, NewPortableSQLReader(tee)); lerr != nil {
					return rep, fmt.Errorf("restorepkg: load database %s (%s): %w", suffix, destDB, lerr)
				}
				// Ensure the full tar entry stream is drained through the SHA-256 tee even if Loader finished early.
				if _, derr := io.Copy(io.Discard, tee); derr != nil {
					return rep, derr
				}
				rep.DatabasesLoaded = append(rep.DatabasesLoaded, destDB)
			}
			if _, dup := seenDigests[suffix]; dup {
				return rep, fmt.Errorf("restorepkg: duplicate database dump entry %q", clean)
			}
			seenDigests[suffix] = pkgacct.DumpDigest{
				Suffix:    suffix,
				DumpPath:  clean,
				SHA256:    hex.EncodeToString(hasher.Sum(nil)),
				SizeBytes: hdr.Size,
			}
		}
	}

	if !provisioned {
		return rep, errors.New("restorepkg: archive did not contain manifest.json")
	}

	if opts.VerifyChecksums {
		if archiveCS == nil {
			return rep, errors.New("restorepkg: archive is missing required checksums.json")
		}
		if archiveCS.FilesCount != rep.HomeFiles || archiveCS.HomeBytes != rep.HomeBytes {
			return rep, fmt.Errorf("restorepkg: home file checksum mismatch (expected %d files / %d bytes, got %d / %d)",
				archiveCS.FilesCount, archiveCS.HomeBytes, rep.HomeFiles, rep.HomeBytes)
		}
		for _, want := range archiveCS.DatabaseDumps {
			got, ok := seenDigests[want.Suffix]
			if !ok {
				return rep, fmt.Errorf("restorepkg: missing database dump %q required by checksums.json", want.DumpPath)
			}
			if got.SHA256 != want.SHA256 || got.SizeBytes != want.SizeBytes {
				return rep, fmt.Errorf("restorepkg: checksum mismatch on %s (got %s, want %s)", want.DumpPath, got.SHA256, want.SHA256)
			}
		}
		rep.ChecksumOK = true
	}
	return rep, nil
}

func mkdirAllRoot(root *os.Root, rel string, mode os.FileMode, chown bool, uid int) error {
	parts := strings.Split(rel, "/")
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if cur == "" {
			cur = p
		} else {
			cur += "/" + p
		}
		native := filepath.FromSlash(cur)
		if _, err := root.Stat(native); err == nil {
			continue
		}
		if err := root.Mkdir(native, mode); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if chown {
			if d, oerr := root.Open(native); oerr == nil {
				_ = d.Chown(uid, uid)
				_ = d.Close()
			}
		}
	}
	return nil
}
