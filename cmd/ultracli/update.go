package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/10corp/ultrapanel/internal/updater"
	"github.com/10corp/ultrapanel/internal/version"
)

// ReleaseManifest describes a signed UltraPanel binary update bundle.
type ReleaseManifest struct {
	Version   string            `json:"version"`
	Arch      string            `json:"arch"`                 // e.g. linux/amd64
	ExpiresAt string            `json:"expires_at,omitempty"` // RFC3339 expiry timestamp (anti-replay)
	SHA256    map[string]string `json:"sha256"`               // binary name -> hex sha256
	URLs      map[string]string `json:"urls"`                 // binary name -> download url
	Signature string            `json:"signature"`            // base64 Ed25519 signature over canonical signed bytes
}

// CanonicalPayload returns the deterministic JSON string signed by UltraPanel's release key.
func (r ReleaseManifest) CanonicalPayload() ([]byte, error) {
	clone := ReleaseManifest{Version: r.Version, Arch: r.Arch, ExpiresAt: r.ExpiresAt, SHA256: r.SHA256, URLs: r.URLs}
	return json.Marshal(clone)
}

// Verify checks Ed25519 authenticity against pubKey before any binary is downloaded or swapped.
func (r ReleaseManifest) Verify(pubKey ed25519.PublicKey) error {
	if len(pubKey) != ed25519.PublicKeySize {
		return errors.New("update: invalid Ed25519 public key length")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(r.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("update: malformed Ed25519 signature")
	}
	payload, err := r.CanonicalPayload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pubKey, payload, sig) {
		return errors.New("update: Ed25519 signature verification failed")
	}
	return nil
}

// VerifyPolicy verifies signature, manifest expiration (fails closed when missing/expired),
// target architecture, and monotonic anti-rollback against minVersion.
func (r ReleaseManifest) VerifyPolicy(pubKey ed25519.PublicKey, now time.Time, minVersion string) error {
	if err := r.Verify(pubKey); err != nil {
		return err
	}
	if strings.TrimSpace(r.ExpiresAt) == "" {
		return errors.New("update: manifest missing required expires_at")
	}
	exp, err := time.Parse(time.RFC3339, strings.TrimSpace(r.ExpiresAt))
	if err != nil {
		return errors.New("update: manifest expires_at must be valid RFC3339")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !now.Before(exp) {
		return fmt.Errorf("update: manifest expired at %s", exp.UTC().Format(time.RFC3339))
	}
	if r.Arch != runtime.GOOS+"/"+runtime.GOARCH {
		return fmt.Errorf("update: manifest arch %q does not match %s/%s", r.Arch, runtime.GOOS, runtime.GOARCH)
	}
	if _, ok := parseSemver(r.Version); !ok {
		return fmt.Errorf("update: invalid semantic version %q", r.Version)
	}
	if strings.TrimSpace(minVersion) != "" {
		cmp, err := compareSemver(r.Version, minVersion)
		if err != nil {
			return err
		}
		if cmp <= 0 {
			return fmt.Errorf("update: rollback rejected (manifest %s <= installed %s)", r.Version, minVersion)
		}
	}
	return nil
}

func parseSemver(v string) ([3]int, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexAny(v, "+-"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i, p := range parts {
		if p == "" || len(p) > 6 {
			return [3]int{}, false
		}
		n := 0
		for _, ch := range p {
			if ch < '0' || ch > '9' {
				return [3]int{}, false
			}
			n = n*10 + int(ch-'0')
		}
		out[i] = n
	}
	return out, true
}

func compareSemver(a, b string) (int, error) {
	pa, ok := parseSemver(a)
	if !ok {
		return 0, fmt.Errorf("update: invalid version %q", a)
	}
	pb, ok := parseSemver(b)
	if !ok {
		return 0, fmt.Errorf("update: invalid installed version %q", b)
	}
	for i := range 3 {
		if pa[i] < pb[i] {
			return -1, nil
		}
		if pa[i] > pb[i] {
			return 1, nil
		}
	}
	return 0, nil
}

type updateState struct {
	Version   string `json:"version"`
	UpdatedAt string `json:"updated_at"`
}

func readUpdateState(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	var st updateState
	if err := json.Unmarshal(b, &st); err != nil {
		return "", fmt.Errorf("update: corrupt state file %s: %w", path, err)
	}
	return strings.TrimSpace(st.Version), nil
}

// effectiveInstalledVersion resolves the installed release version for anti-rollback
// enforcement, falling back to compiledVer when no state file exists yet on a fresh node.
func effectiveInstalledVersion(statePath, compiledVer string) (string, error) {
	installedVer, err := readUpdateState(statePath)
	if err != nil {
		return "", err
	}
	if installedVer == "" {
		if _, ok := parseSemver(compiledVer); ok {
			return strings.TrimSpace(compiledVer), nil
		}
	}
	return installedVer, nil
}

func writeUpdateState(path, version string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(updateState{Version: version, UpdatedAt: time.Now().UTC().Format(time.RFC3339)})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".update-state-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

const (
	defaultOptRoot      = "/opt/ultrapanel"
	defaultSbinDir      = "/usr/sbin"
	defaultReleaseKeep  = 3
	releaseManagedUnits = "ultrapanel-agent,ultrapanel-api"
)

func validateBinaryName(bin string) error {
	if bin == "" || bin == "." || bin == ".." || strings.ContainsAny(bin, "/\\\x00") {
		return fmt.Errorf("update: invalid binary name %q", bin)
	}
	return nil
}

func validateReleaseVersion(ver string) error {
	ver = strings.TrimSpace(ver)
	if ver == "" || ver == "." || ver == ".." || strings.ContainsAny(ver, "/\\\x00 \t\r\n") {
		return fmt.Errorf("update: unsafe release version %q", ver)
	}
	if _, ok := parseSemver(ver); !ok {
		return fmt.Errorf("update: release version %q must be valid semver", ver)
	}
	return nil
}

// downloadVerifiedBinary downloads bin into a uniquely named temp file inside stageDir,
// verifies HTTPS (or loopback for local tests), 256 MiB size cap, and SHA-256 checksum.
func downloadVerifiedBinary(ctx context.Context, cl *http.Client, m ReleaseManifest, bin, stageDir string) (tmpPath, gotHex string, err error) {
	if err := validateBinaryName(bin); err != nil {
		return "", "", err
	}
	u := m.URLs[bin]
	wantHex := strings.ToLower(strings.TrimSpace(m.SHA256[bin]))
	if u == "" || wantHex == "" {
		return "", "", fmt.Errorf("update: binary %q missing from signed manifest", bin)
	}
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://127.0.0.1:") && !strings.HasPrefix(u, "http://[::1]:") {
		return "", "", fmt.Errorf("update: download URL for %q must use https://", bin)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", "", err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return "", "", err
	}
	tmpFile, terr := os.CreateTemp(stageDir, "."+bin+".new-*")
	if terr != nil {
		_ = resp.Body.Close()
		return "", "", terr
	}
	h := sha256.New()
	_, cerr := io.Copy(io.MultiWriter(tmpFile, h), io.LimitReader(resp.Body, 256<<20))
	status := resp.StatusCode
	_ = resp.Body.Close()
	_ = tmpFile.Chmod(0o755)
	_ = tmpFile.Close()
	if status >= 300 || cerr != nil {
		_ = os.Remove(tmpFile.Name())
		return "", "", fmt.Errorf("update: download %s failed (status=%d err=%v)", bin, status, cerr)
	}
	gotHex = hex.EncodeToString(h.Sum(nil))
	if gotHex != wantHex {
		_ = os.Remove(tmpFile.Name())
		return "", "", fmt.Errorf("update: sha256 mismatch for %s (got %s want %s)", bin, gotHex, wantHex)
	}
	return tmpFile.Name(), gotHex, nil
}

// AtomicUpgradeVerified downloads, SHA-256 checks, and atomically swaps binaries into targetDir,
// rolling back all modified binaries if any single replacement fails.
func AtomicUpgradeVerified(ctx context.Context, cl *http.Client, m ReleaseManifest, pubKey ed25519.PublicKey, targetDir string, binaries []string) (map[string]string, error) {
	if err := m.Verify(pubKey); err != nil {
		return nil, err
	}
	if m.Arch != "" && m.Arch != runtime.GOOS+"/"+runtime.GOARCH {
		return nil, fmt.Errorf("update: manifest arch %q does not match %s/%s", m.Arch, runtime.GOOS, runtime.GOARCH)
	}
	if cl == nil {
		cl = &http.Client{Timeout: 60 * time.Second}
	}
	type staged struct {
		name, tmp, dst, bak string
		hadOrig             bool
	}
	var swaps []staged
	cleanupTmp := func() {
		for _, s := range swaps {
			_ = os.Remove(s.tmp)
		}
	}

	updated := map[string]string{}
	for _, bin := range binaries {
		tmpName, gotHex, err := downloadVerifiedBinary(ctx, cl, m, bin, targetDir)
		if err != nil {
			cleanupTmp()
			return nil, err
		}
		dst := filepath.Join(targetDir, bin)
		_, statErr := os.Stat(dst)
		swaps = append(swaps, staged{
			name: bin, tmp: tmpName, dst: dst, bak: dst + ".bak", hadOrig: statErr == nil,
		})
		updated[bin] = gotHex
	}

	// Atomically back up and swap; roll back on any failure.
	rollback := func(done int) {
		for i := done - 1; i >= 0; i-- {
			s := swaps[i]
			if s.hadOrig {
				_ = os.Rename(s.bak, s.dst)
			} else {
				_ = os.Remove(s.dst)
			}
		}
		cleanupTmp()
	}

	for i, s := range swaps {
		if s.hadOrig {
			if err := os.Rename(s.dst, s.bak); err != nil {
				rollback(i)
				return nil, fmt.Errorf("update: backup %s: %w", s.dst, err)
			}
		}
		if err := os.Rename(s.tmp, s.dst); err != nil {
			if s.hadOrig {
				_ = os.Rename(s.bak, s.dst)
			}
			rollback(i)
			return nil, fmt.Errorf("update: install %s: %w", s.dst, err)
		}
	}
	return updated, nil
}

// ReleaseUpgradeOptions configures an atomic /opt/ultrapanel/releases/<ver> upgrade and rollback.
type ReleaseUpgradeOptions struct {
	HTTPClient  *http.Client
	Manifest    ReleaseManifest
	PubKey      ed25519.PublicKey
	OptRoot     string // default /opt/ultrapanel
	SbinDir     string // default /usr/sbin (empty skips /usr/sbin symlink maintenance)
	Binaries    []string
	Retain      int // retained releases (default 3)
	StateFile   string
	Relabel     func(dir string) error
	Migrate     func(ctx context.Context, cliBin string) error
	Restart     func(ctx context.Context) error
	HealthCheck func(ctx context.Context) error
}

// ReleaseUpgradeResult summarizes the outcome of an atomic release swap.
type ReleaseUpgradeResult struct {
	Version        string            `json:"version"`
	ReleaseDir     string            `json:"release_dir"`
	CurrentTarget  string            `json:"current_target"`
	PreviousTarget string            `json:"previous_target,omitempty"`
	SHA256         map[string]string `json:"sha256"`
	Migrated       bool              `json:"migrated"`
	Pruned         []string          `json:"pruned,omitempty"`
	RolledBack     bool              `json:"rolled_back,omitempty"`
}

func randomHex8() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// atomicSwapSymlink atomically replaces linkPath -> target via temp symlink + os.Rename.
func atomicSwapSymlink(linkPath, target string) error {
	dir := filepath.Dir(linkPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.tmp-%s", filepath.Base(linkPath), randomHex8()))
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, linkPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func syncSbinSymlinks(sbinDir, optRoot string, binaries []string) error {
	if sbinDir == "" {
		return nil
	}
	if err := os.MkdirAll(sbinDir, 0o755); err != nil {
		return err
	}
	currentBinDir := filepath.Join(optRoot, "current", "bin")
	candidates := append([]string(nil), binaries...)
	for _, std := range []string{"ultracli", "pkgacct", "restorepkg"} {
		found := false
		for _, c := range candidates {
			if c == std {
				found = true
				break
			}
		}
		if !found {
			candidates = append(candidates, std)
		}
	}
	for _, name := range candidates {
		if err := validateBinaryName(name); err != nil {
			return err
		}
		target := filepath.Join(currentBinDir, name)
		if _, err := os.Stat(target); err != nil {
			continue
		}
		if err := atomicSwapSymlink(filepath.Join(sbinDir, name), target); err != nil {
			return fmt.Errorf("update: link %s: %w", name, err)
		}
	}
	return nil
}

func pruneOldReleases(releasesDir string, retain int, keepNames ...string) ([]string, error) {
	if retain <= 0 {
		retain = defaultReleaseKeep
	}
	entries, err := os.ReadDir(releasesDir)
	if err != nil {
		return nil, err
	}
	keep := make(map[string]bool, len(keepNames))
	for _, k := range keepNames {
		if k != "" {
			keep[k] = true
		}
	}
	type relEntry struct {
		name    string
		modTime time.Time
	}
	var list []relEntry
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		var mt time.Time
		if info, ierr := e.Info(); ierr == nil {
			mt = info.ModTime()
		}
		list = append(list, relEntry{name: name, modTime: mt})
	}
	sort.Slice(list, func(i, j int) bool {
		_, okI := parseSemver(list[i].name)
		_, okJ := parseSemver(list[j].name)
		if okI && okJ {
			if cmp, err := compareSemver(list[i].name, list[j].name); err == nil && cmp != 0 {
				return cmp > 0
			}
		}
		if !list[i].modTime.Equal(list[j].modTime) {
			return list[i].modTime.After(list[j].modTime)
		}
		return list[i].name > list[j].name
	})

	keptCount := 0
	var pruned []string
	for _, item := range list {
		if keptCount < retain || keep[item.name] {
			keptCount++
			continue
		}
		if err := os.RemoveAll(filepath.Join(releasesDir, item.name)); err != nil {
			return pruned, err
		}
		pruned = append(pruned, item.name)
	}
	return pruned, nil
}

func defaultRelabel(path string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	bin, err := exec.LookPath("restorecon")
	if err != nil {
		return nil
	}
	out, err := exec.Command(bin, "-RF", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("restorecon -RF %s: %v (%s)", path, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func activeManagedServices(ctx context.Context) []string {
	var units []string
	for _, u := range strings.Split(releaseManagedUnits, ",") {
		if exec.CommandContext(ctx, "systemctl", "is-enabled", "--quiet", u).Run() == nil ||
			exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", u).Run() == nil {
			units = append(units, u)
		}
	}
	return units
}

func defaultRestartServices(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return nil
	}
	units := activeManagedServices(ctx)
	if len(units) == 0 {
		return nil
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	for _, u := range units {
		if out, err := exec.CommandContext(ctx, "systemctl", "restart", u).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl restart %s: %v (%s)", u, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func apiReadyzURL() string {
	addr := "127.0.0.1:8090"
	if b, err := os.ReadFile("/etc/ultrapanel/api.env"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "ULTRAPANEL_API_LISTEN=") {
				v := strings.Trim(strings.TrimPrefix(line, "ULTRAPANEL_API_LISTEN="), `"'`)
				if h, p, serr := net.SplitHostPort(v); serr == nil && p != "" {
					if h == "" || h == "0.0.0.0" {
						h = "127.0.0.1"
					} else if h == "::" {
						h = "::1"
					}
					if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
						addr = net.JoinHostPort(h, p)
					}
				}
			}
		}
	}
	return "http://" + addr + "/readyz"
}

func defaultHealthCheck(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return nil
	}
	units := activeManagedServices(ctx)
	if len(units) == 0 {
		return nil
	}
	deadline := time.Now().Add(20 * time.Second)
	hasAPI := false
	for _, u := range units {
		if u == "ultrapanel-api" {
			hasAPI = true
		}
		for {
			if exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", u).Run() == nil {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("service %s failed health check (not active)", u)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
	if hasAPI {
		hc := &http.Client{Timeout: 2 * time.Second}
		readyURL := apiReadyzURL()
		for {
			req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, readyURL, nil)
			if rerr == nil {
				resp, herr := hc.Do(req)
				if herr == nil {
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						return nil
					}
				}
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("control plane %s failed readiness check", readyURL)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
	return nil
}

// ApplyReleaseUpgrade stages verified binaries into <optRoot>/releases/<ver>/bin,
// atomically flips <optRoot>/current -> releases/<ver>, runs migrations, restarts services,
// health-checks, and automatically rolls back current -> <prev> on any failure while
// retaining only the newest releases.
func ApplyReleaseUpgrade(ctx context.Context, opts ReleaseUpgradeOptions) (*ReleaseUpgradeResult, error) {
	if err := opts.Manifest.Verify(opts.PubKey); err != nil {
		return nil, err
	}
	if opts.Manifest.Arch != "" && opts.Manifest.Arch != runtime.GOOS+"/"+runtime.GOARCH {
		return nil, fmt.Errorf("update: manifest arch %q does not match %s/%s", opts.Manifest.Arch, runtime.GOOS, runtime.GOARCH)
	}
	if err := validateReleaseVersion(opts.Manifest.Version); err != nil {
		return nil, err
	}
	if len(opts.Binaries) == 0 {
		return nil, errors.New("update: no binaries requested")
	}
	if opts.OptRoot == "" {
		opts.OptRoot = defaultOptRoot
	}
	if opts.Retain <= 0 {
		opts.Retain = defaultReleaseKeep
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	}
	relabel := opts.Relabel
	if relabel == nil {
		relabel = defaultRelabel
	}

	releasesDir := filepath.Join(opts.OptRoot, "releases")
	if err := os.MkdirAll(releasesDir, 0o755); err != nil {
		return nil, err
	}
	currentLink := filepath.Join(opts.OptRoot, "current")
	prevTarget, readlinkErr := os.Readlink(currentLink)
	hasPrev := readlinkErr == nil && strings.TrimSpace(prevTarget) != ""
	prevVer := ""
	if hasPrev {
		prevVer = filepath.Base(filepath.Clean(prevTarget))
	}

	targetRel := filepath.Join("releases", opts.Manifest.Version)
	releaseDir := filepath.Join(releasesDir, opts.Manifest.Version)
	if hasPrev && prevVer == opts.Manifest.Version {
		return nil, fmt.Errorf("update: release %s is already active", opts.Manifest.Version)
	}

	stageDir, err := os.MkdirTemp(releasesDir, ".staging-"+opts.Manifest.Version+"-*")
	if err != nil {
		return nil, err
	}
	cleanStage := true
	defer func() {
		if cleanStage {
			_ = os.RemoveAll(stageDir)
		}
	}()
	if err := os.Chmod(stageDir, 0o755); err != nil {
		return nil, err
	}
	stageBin := filepath.Join(stageDir, "bin")
	if err := os.MkdirAll(stageBin, 0o755); err != nil {
		return nil, err
	}

	updated := make(map[string]string, len(opts.Binaries))
	for _, bin := range opts.Binaries {
		tmpPath, gotHex, derr := downloadVerifiedBinary(ctx, opts.HTTPClient, opts.Manifest, bin, stageBin)
		if derr != nil {
			return nil, derr
		}
		dstPath := filepath.Join(stageBin, bin)
		if err := os.Rename(tmpPath, dstPath); err != nil {
			return nil, fmt.Errorf("update: stage %s: %w", bin, err)
		}
		updated[bin] = gotHex
	}

	if err := os.RemoveAll(releaseDir); err != nil {
		return nil, err
	}
	if err := os.Rename(stageDir, releaseDir); err != nil {
		return nil, fmt.Errorf("update: commit release dir %s: %w", releaseDir, err)
	}
	cleanStage = false

	if err := relabel(releaseDir); err != nil {
		return nil, err
	}
	if err := atomicSwapSymlink(currentLink, targetRel); err != nil {
		return nil, fmt.Errorf("update: swap current symlink: %w", err)
	}
	_ = relabel(currentLink)

	rollback := func(stage string, cause error) (*ReleaseUpgradeResult, error) {
		rolledBack := false
		if hasPrev {
			if serr := atomicSwapSymlink(currentLink, prevTarget); serr == nil {
				_ = relabel(filepath.Join(opts.OptRoot, prevTarget))
				_ = relabel(currentLink)
				_ = syncSbinSymlinks(opts.SbinDir, opts.OptRoot, opts.Binaries)
				if (stage == "restart" || stage == "healthcheck") && opts.Restart != nil {
					rCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
					_ = opts.Restart(rCtx)
					cancel()
				}
				rolledBack = true
			}
		}
		return &ReleaseUpgradeResult{
			Version:        opts.Manifest.Version,
			ReleaseDir:     releaseDir,
			CurrentTarget:  targetRel,
			PreviousTarget: prevTarget,
			SHA256:         updated,
			RolledBack:     rolledBack,
		}, fmt.Errorf("update: %s failed (rolled_back=%v): %w", stage, rolledBack, cause)
	}

	if err := syncSbinSymlinks(opts.SbinDir, opts.OptRoot, opts.Binaries); err != nil {
		return rollback("symlinks", err)
	}

	migrated := false
	if opts.Migrate != nil {
		cliBin := filepath.Join(opts.OptRoot, "current", "bin", "ultracli")
		if err := opts.Migrate(ctx, cliBin); err != nil {
			return rollback("migrate", err)
		}
		migrated = true
	}
	if opts.Restart != nil {
		if err := opts.Restart(ctx); err != nil {
			return rollback("restart", err)
		}
	}
	if opts.HealthCheck != nil {
		if err := opts.HealthCheck(ctx); err != nil {
			return rollback("healthcheck", err)
		}
	}

	if opts.StateFile != "" {
		if err := writeUpdateState(opts.StateFile, opts.Manifest.Version); err != nil {
			return nil, fmt.Errorf("update: release %s active but failed to record state: %w", opts.Manifest.Version, err)
		}
	}
	pruned, err := pruneOldReleases(releasesDir, opts.Retain, opts.Manifest.Version, prevVer)
	if err != nil {
		return nil, fmt.Errorf("update: release %s active but pruning old releases failed: %w", opts.Manifest.Version, err)
	}
	return &ReleaseUpgradeResult{
		Version:        opts.Manifest.Version,
		ReleaseDir:     releaseDir,
		CurrentTarget:  targetRel,
		PreviousTarget: prevTarget,
		SHA256:         updated,
		Migrated:       migrated,
		Pruned:         pruned,
	}, nil
}

func (c *apiClient) runUpdate(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ultracli update <status|channel|policy|apply|auto-run|check|sign-channels> [flags]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("update "+sub, flag.ContinueOnError)
	channelFlag := fs.String("channel", "", "release channel (stable or beta)")
	policyFlag := fs.String("policy", "", "auto-update policy (manual | security | automatic)")
	scopeFlag := fs.String("scope", updater.ScopeFull, "update scope (full | security | panel)")
	panelOnly := fs.Bool("panel-only", false, "shortcut for -scope=panel (skip dnf upgrade and container runtime refresh)")
	forceRPM := fs.Bool("force", false, "force reinstalling panel RPM even if current version matches")
	repoURL := fs.String("repo-url", "", "self-hosted repo base URL (default from /etc/ultrapanel/update-channel.env)")
	channelEnv := fs.String("channel-env", envOr("ULTRAPANEL_CHANNEL_ENV", updater.DefaultChannelEnvPath), "path to update-channel.env")
	yumRepo := fs.String("yum-repo", updater.DefaultYumRepoPath, "path to /etc/yum.repos.d/ultrapanel.repo")
	gpgKey := fs.String("gpg-key", updater.DefaultGPGKeyPath, "local RPM GPG key path")
	manifestURL := fs.String("manifest", "", "signed ReleaseManifest JSON URL (legacy binary update mode)")
	pubHex := fs.String("pubkey", os.Getenv("ULTRAPANEL_RELEASE_PUBKEY"), "Ed25519 public key (hex or base64)")
	optRoot := fs.String("opt-root", defaultOptRoot, "atomic release layout root directory")
	sbinDir := fs.String("sbin-dir", defaultSbinDir, "symlink bin directory (e.g. /usr/sbin)")
	retain := fs.Int("retain", defaultReleaseKeep, "number of historical releases to retain")
	targetDir := fs.String("dir", "", "legacy direct binary target directory (overrides -opt-root when set)")
	binsCSV := fs.String("binaries", "panel-api,panel-agent,ultracli", "comma-separated binaries to upgrade")
	stateFile := fs.String("state", updater.DefaultStatePath, "monotonic anti-rollback version state file")
	lockFile := fs.String("lock", updater.DefaultUpdateLockPath, "exclusive update lockfile path")
	logFile := fs.String("log", updater.DefaultUpdateLogPath, "update execution log file path")
	migratorEnv := fs.String("migrator-env", envOr("ULTRAPANEL_MIGRATOR_ENV", defaultMigratorEnvPath), "root-only migrator env file for automatic schema migrations")
	skipMigrate := fs.Bool("skip-migrate", false, "skip running schema migrations automatically after binary upgrade")
	dryRun := fs.Bool("dry-run", false, "verify downloads and SHA-512 checksums without installing")
	inFile := fs.String("in", "", "input file path (sign-channels)")
	privKeyFile := fs.String("key", "", "Ed25519 private key file (sign-channels)")
	genKeyOut := fs.String("gen-key", "", "generate new Ed25519 keypair prefix (writes .key 0600 and .pub 0644)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	applyStackUpdate := func(normCh, scope string, cfg updater.ChannelConfig) error {
		base := strings.TrimSpace(*repoURL)
		if base == "" {
			base = cfg.RepoBaseURL
		}
		var pubKey ed25519.PublicKey
		pkStr := strings.TrimSpace(*pubHex)
		if pkStr == "" {
			pkStr = strings.TrimSpace(cfg.ReleasePubKey)
		}
		if pkStr != "" {
			var err error
			if pubKey, err = decodeEd25519Pub(pkStr); err != nil {
				return err
			}
		}

		currentLink := filepath.Join(*optRoot, "current")
		prevTarget, _ := os.Readlink(currentLink)
		var bins []string
		for _, b := range strings.Split(*binsCSV, ",") {
			if b = strings.TrimSpace(b); b != "" {
				bins = append(bins, b)
			}
		}

		var migrateFn func(context.Context) error
		if !*skipMigrate && os.Geteuid() == 0 {
			if _, serr := os.Stat(*migratorEnv); serr == nil || strings.TrimSpace(os.Getenv("ULTRAPANEL_MIGRATOR_DSN")) != "" {
				migrateFn = func(mCtx context.Context) error {
					cliBin := filepath.Join(*optRoot, "current", "bin", "ultracli")
					if _, serr := os.Stat(cliBin); serr != nil {
						if self, eerr := os.Executable(); eerr == nil {
							cliBin = self
						}
					}
					mArgs := []string{"migrate"}
					if _, serr := os.Stat(*migratorEnv); serr == nil {
						mArgs = append(mArgs, "-env="+*migratorEnv)
					}
					out, merr := exec.CommandContext(mCtx, cliBin, mArgs...).CombinedOutput()
					if merr != nil {
						return fmt.Errorf("%v (%s)", merr, strings.TrimSpace(string(out)))
					}
					return nil
				}
			}
		}

		rollbackFn := func(rCtx context.Context, _ string) error {
			if strings.TrimSpace(prevTarget) == "" {
				return nil
			}
			if serr := atomicSwapSymlink(currentLink, prevTarget); serr != nil {
				return serr
			}
			_ = defaultRelabel(filepath.Join(*optRoot, prevTarget))
			_ = defaultRelabel(currentLink)
			_ = syncSbinSymlinks(*sbinDir, *optRoot, bins)
			return defaultRestartServices(rCtx)
		}

		dlClient := updater.NewDownloadHTTPClient()
		stackMgr := updater.DefaultStackManager(dlClient, *logFile)
		var upgradeStack func(context.Context, string) error
		var refreshContainers func(context.Context, string, string, string) ([]string, error)
		var restartContainers func(context.Context, []string) error
		var restartOutdated func(context.Context) error
		if !*dryRun && os.Geteuid() == 0 {
			upgradeStack = stackMgr.UpgradeHostStack
			refreshContainers = stackMgr.RefreshContainerRuntimes
			restartContainers = stackMgr.RestartUpdatedTenantContainers
			restartOutdated = stackMgr.RestartOutdatedHostServices
		}

		entry, err := updater.ApplyChannelUpdate(ctx, updater.ApplyOptions{
			Channel:                 normCh,
			Scope:                   scope,
			ForcePanelRPM:           *forceRPM,
			RepoBaseURL:             base,
			PubKey:                  pubKey,
			ChannelEnvPath:          *channelEnv,
			YumRepoPath:             *yumRepo,
			GPGKeyPath:              *gpgKey,
			StatePath:               *stateFile,
			LockPath:                *lockFile,
			LogPath:                 *logFile,
			HTTPClient:              dlClient,
			DryRun:                  *dryRun,
			Migrate:                 migrateFn,
			UpgradeStack:            upgradeStack,
			RefreshContainers:       refreshContainers,
			RestartContainers:       restartContainers,
			RestartOutdatedServices: restartOutdated,
			Restart:                 defaultRestartServices,
			HealthCheck:             defaultHealthCheck,
			OnRollback:              rollbackFn,
		})
		if err != nil {
			return err
		}
		return c.printOut(map[string]any{
			"upgraded": true,
			"dry_run":  *dryRun,
			"channel":  normCh,
			"scope":    scope,
			"version":  entry.Version,
			"rpm_name": entry.RPMName,
		})
	}

	switch sub {
	case "status":
		cfg, err := updater.ReadChannelConfig(*channelEnv)
		if err != nil {
			return err
		}
		base := strings.TrimSpace(*repoURL)
		if base == "" {
			base = cfg.RepoBaseURL
		}
		var pubKey ed25519.PublicKey
		pkStr := strings.TrimSpace(*pubHex)
		if pkStr == "" {
			pkStr = strings.TrimSpace(cfg.ReleasePubKey)
		}
		if pkStr != "" {
			if pubKey, err = decodeEd25519Pub(pkStr); err != nil {
				return err
			}
		}
		installedVer, err := effectiveInstalledVersion(*stateFile, version.Version)
		if err != nil {
			return err
		}
		doc, fetchErr := updater.FetchAndVerifyChannels(ctx, c.httpClient(), base, pubKey)
		out := map[string]any{
			"installed_version": installedVer,
			"active_channel":    cfg.Channel,
			"auto_policy":       cfg.AutoPolicy,
			"repo_base_url":     base,
			"update_running":    updater.IsUpdateLockHeld(*lockFile),
			"last_result":       cfg.LastResult,
		}
		if fetchErr != nil {
			out["manifest_error"] = fetchErr.Error()
		} else {
			out["generated_at"] = doc.GeneratedAt
			out["stable"] = doc.Channels[updater.ChannelStable]
			out["beta"] = doc.Channels[updater.ChannelBeta]
		}
		return c.printOut(out)

	case "channel":
		targetCh := strings.TrimSpace(*channelFlag)
		if targetCh == "" && fs.NArg() > 0 {
			targetCh = strings.TrimSpace(fs.Arg(0))
		}
		normCh, err := updater.NormalizeChannel(targetCh)
		if err != nil {
			return err
		}
		cfg, err := updater.ReadChannelConfig(*channelEnv)
		if err != nil {
			return err
		}
		if base := strings.TrimSpace(*repoURL); base != "" {
			cfg.RepoBaseURL = base
		}
		if pk := strings.TrimSpace(*pubHex); pk != "" {
			cfg.ReleasePubKey = pk
		}
		cfg.Channel = normCh
		if err := updater.WriteChannelConfig(*channelEnv, cfg); err != nil {
			return err
		}
		if err := updater.WriteYumRepo(*yumRepo, cfg.RepoBaseURL, normCh, *gpgKey); err != nil {
			return err
		}
		return c.printOut(map[string]any{
			"active_channel": normCh,
			"repo_base_url":  cfg.RepoBaseURL,
			"repo_url":       strings.TrimRight(cfg.RepoBaseURL, "/") + "/" + normCh + "/rpms/",
			"yum_repo":       *yumRepo,
		})

	case "policy":
		targetPol := strings.TrimSpace(*policyFlag)
		if targetPol == "" && fs.NArg() > 0 {
			targetPol = strings.TrimSpace(fs.Arg(0))
		}
		normPol, err := updater.NormalizeAutoPolicy(targetPol)
		if err != nil {
			return err
		}
		cfg, err := updater.ReadChannelConfig(*channelEnv)
		if err != nil {
			return err
		}
		cfg.AutoPolicy = normPol
		if err := updater.WriteChannelConfig(*channelEnv, cfg); err != nil {
			return err
		}
		if !*dryRun {
			if err := updater.DefaultStackManager(c.httpClient(), *logFile).SyncAutoUpdateTimer(ctx, normPol); err != nil {
				return err
			}
		}
		return c.printOut(map[string]any{
			"auto_policy": normPol,
			"channel_env": *channelEnv,
		})

	case "sign-channels":
		return runSignChannels(c, *inFile, *privKeyFile, *genKeyOut)

	case "auto-run":
		cfg, err := updater.ReadChannelConfig(*channelEnv)
		if err != nil {
			return err
		}
		pol, _ := updater.NormalizeAutoPolicy(cfg.AutoPolicy)
		if pol == updater.PolicyManual {
			return c.printOut(map[string]any{
				"skipped": true,
				"reason":  "auto_policy is manual",
			})
		}
		scope := updater.ScopeSecurity
		if pol == updater.PolicyAutomatic {
			scope = updater.ScopeFull
		}
		normCh, err := updater.NormalizeChannel(cfg.Channel)
		if err != nil {
			normCh = updater.ChannelStable
		}
		return applyStackUpdate(normCh, scope, cfg)

	case "apply", "check":
		// Legacy signed binary ReleaseManifest mode when -manifest is passed (or sub == "check" without channels.json).
		if strings.TrimSpace(*manifestURL) != "" || (sub == "check" && *pubHex != "") {
			if strings.TrimSpace(*manifestURL) == "" {
				*manifestURL = "https://releases.ultrapanel.org/el10/manifest.json"
			}
			return c.runLegacyManifestUpdate(ctx, sub, *manifestURL, *pubHex, *optRoot, *sbinDir, *retain, *targetDir, *binsCSV, *stateFile, *migratorEnv, *skipMigrate)
		}
		if sub == "check" {
			return c.runUpdate(ctx, append([]string{"status"}, args[1:]...))
		}

		cfg, err := updater.ReadChannelConfig(*channelEnv)
		if err != nil {
			return err
		}
		targetCh := strings.TrimSpace(*channelFlag)
		if targetCh == "" {
			targetCh = cfg.Channel
		}
		normCh, err := updater.NormalizeChannel(targetCh)
		if err != nil {
			return err
		}
		scope := strings.TrimSpace(*scopeFlag)
		if *panelOnly {
			scope = updater.ScopePanel
		}
		normScope, err := updater.NormalizeUpdateScope(scope)
		if err != nil {
			return err
		}
		return applyStackUpdate(normCh, normScope, cfg)

	default:
		return fmt.Errorf("unknown update action %q", sub)
	}
}

func runSignChannels(c *apiClient, inFile, keyFile, genKeyPrefix string) error {
	if genKeyPrefix != "" {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		if err := os.WriteFile(genKeyPrefix+".key", []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(genKeyPrefix+".pub", []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
			return err
		}
		return c.printOut(map[string]any{"key": genKeyPrefix + ".key", "pub": genKeyPrefix + ".pub", "pubkey_base64": base64.StdEncoding.EncodeToString(pub)})
	}
	if inFile == "" || keyFile == "" {
		return errors.New("sign-channels requires -in channels.json and -key <privkey-file> (or -gen-key <prefix>)")
	}
	rawJSON, err := os.ReadFile(inFile)
	if err != nil {
		return err
	}
	sum := sha512.Sum512(rawJSON)
	shaLine := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), filepath.Base(inFile))
	if err := os.WriteFile(inFile+".sha512", []byte(shaLine), 0o644); err != nil {
		return err
	}
	rawKey, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	privStr := strings.TrimSpace(string(rawKey))
	var priv []byte
	if b, decErr := base64.StdEncoding.DecodeString(privStr); decErr == nil && len(b) == ed25519.PrivateKeySize {
		priv = b
	} else if b, hexErr := hex.DecodeString(privStr); hexErr == nil && len(b) == ed25519.PrivateKeySize {
		priv = b
	} else if len(rawKey) == ed25519.PrivateKeySize {
		priv = rawKey
	} else {
		return errors.New("invalid Ed25519 private key file (want 64-byte raw/base64/hex)")
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, rawJSON))
	if err := os.WriteFile(inFile+".sig", []byte(sig+"\n"), 0o644); err != nil {
		return err
	}
	return c.printOut(map[string]any{"sha512_file": inFile + ".sha512", "sig_file": inFile + ".sig"})
}

func (c *apiClient) runLegacyManifestUpdate(ctx context.Context, sub, manifestURL, pubHex, optRoot, sbinDir string, retain int, targetDir, binsCSV, stateFile, migratorEnv string, skipMigrate bool) error {
	if !strings.HasPrefix(manifestURL, "https://") && !strings.HasPrefix(manifestURL, "http://127.0.0.1:") && !strings.HasPrefix(manifestURL, "http://[::1]:") {
		return errors.New("update: manifest URL must use https://")
	}
	pubBytes, err := decodeEd25519Pub(pubHex)
	if err != nil {
		return err
	}
	installedVer, err := effectiveInstalledVersion(stateFile, version.Version)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("fetch manifest: HTTP %d", resp.StatusCode)
	}
	var rel ReleaseManifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return err
	}
	if err := rel.VerifyPolicy(pubBytes, time.Now().UTC(), installedVer); err != nil {
		return err
	}
	switch sub {
	case "check":
		return c.printOut(map[string]any{"verified": true, "version": rel.Version, "expires_at": rel.ExpiresAt, "arch": rel.Arch, "binaries": rel.SHA256})
	case "apply":
		var bins []string
		for _, b := range strings.Split(binsCSV, ",") {
			if b = strings.TrimSpace(b); b != "" {
				bins = append(bins, b)
			}
		}
		var migrateFn func(context.Context, string) error
		if !skipMigrate && os.Geteuid() == 0 {
			_, statErr := os.Stat(migratorEnv)
			hasMigratorEnv := statErr == nil
			if hasMigratorEnv || strings.TrimSpace(os.Getenv("ULTRAPANEL_MIGRATOR_DSN")) != "" {
				migrateFn = func(mCtx context.Context, cliBin string) error {
					if _, serr := os.Stat(cliBin); serr != nil {
						if self, eerr := os.Executable(); eerr == nil {
							cliBin = self
						}
					}
					mArgs := []string{"migrate"}
					if hasMigratorEnv {
						mArgs = append(mArgs, "-env="+migratorEnv)
					}
					out, merr := exec.CommandContext(mCtx, cliBin, mArgs...).CombinedOutput()
					if merr != nil {
						return fmt.Errorf("%v (%s)", merr, strings.TrimSpace(string(out)))
					}
					return nil
				}
			}
		}

		// Legacy flat -dir override preserves backwards compatibility for callers specifying -dir explicitly.
		if strings.TrimSpace(targetDir) != "" {
			res, err := AtomicUpgradeVerified(ctx, c.httpClient(), rel, pubBytes, targetDir, bins)
			if err != nil {
				return err
			}
			if err := writeUpdateState(stateFile, rel.Version); err != nil {
				return fmt.Errorf("update: binaries upgraded but failed to record state: %w", err)
			}
			migrated := false
			if migrateFn != nil {
				if merr := migrateFn(ctx, filepath.Join(targetDir, "ultracli")); merr != nil {
					return fmt.Errorf("update: binaries upgraded to %s but database migration failed: %v", rel.Version, merr)
				}
				migrated = true
			}
			return c.printOut(map[string]any{"upgraded": true, "version": rel.Version, "sha256": res, "migrated": migrated})
		}

		out, err := ApplyReleaseUpgrade(ctx, ReleaseUpgradeOptions{
			HTTPClient:  c.httpClient(),
			Manifest:    rel,
			PubKey:      pubBytes,
			OptRoot:     optRoot,
			SbinDir:     sbinDir,
			Binaries:    bins,
			Retain:      retain,
			StateFile:   stateFile,
			Migrate:     migrateFn,
			Restart:     defaultRestartServices,
			HealthCheck: defaultHealthCheck,
		})
		if err != nil {
			return err
		}
		return c.printOut(out)
	default:
		return fmt.Errorf("unknown update action %q", sub)
	}
}

func decodeEd25519Pub(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("Ed25519 public key (-pubkey or ULTRAPANEL_RELEASE_PUBKEY) is required")
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	return nil, errors.New("invalid Ed25519 public key (want 32-byte hex or base64)")
}

var _ = bytes.Equal
