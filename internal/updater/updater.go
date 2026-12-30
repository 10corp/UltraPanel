// Package updater implements self-hosted RPM/DNF mirror manifests (channels.json +
// .sha512 + optional Ed25519 signature), SHA-512 verified RPM downloads, Stable/Beta
// channel state management, exclusive update locking, and bounded update log tailing.
package updater

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/10corp/ultrapanel/internal/version"
)

const (
	ChannelStable = "stable"
	ChannelBeta   = "beta"

	PolicyManual    = "manual"
	PolicySecurity  = "security"
	PolicyAutomatic = "automatic"

	ScopeFull     = "full"
	ScopeSecurity = "security"
	ScopePanel    = "panel"

	DefaultChannelEnvPath = "/etc/ultrapanel/update-channel.env"
	DefaultYumRepoPath    = "/etc/yum.repos.d/ultrapanel.repo"
	DefaultGPGKeyPath     = "/etc/pki/rpm-gpg/RPM-GPG-KEY-ultrapanel"
	DefaultUpdateLogPath  = "/var/log/ultrapanel/update.log"
	DefaultUpdateLockPath = "/run/ultrapanel-agent/update.lock"
	DefaultStatePath      = "/var/lib/ultrapanel/update-state.json"
	DefaultRepoBaseURL    = "https://repo.10corp.com/el10"

	maxManifestBytes = 2 << 20
	maxChecksumBytes = 16 << 10
	maxRPMBytes      = 512 << 20
)

var (
	reRPMName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~+-]*\.rpm$`)
	reHexSHA512  = regexp.MustCompile(`^[0-9a-f]{128}$`)
	reSafeScalar = regexp.MustCompile(`^[^\r\n\x00'"]*$`)
)

// ChannelEntry describes one release entry ("stable" or "beta") inside channels.json.
type ChannelEntry struct {
	Version           string `json:"version"`
	RPMName           string `json:"rpm_name"`
	RPMURL            string `json:"rpm_url"`
	SHA512URL         string `json:"sha512_url"`
	RepoURL           string `json:"repo_url"`
	ReleasedAt        string `json:"released_at"`
	Notes             string `json:"notes"`
	SHA512Verified    bool   `json:"sha512_verified"`
	SignatureVerified bool   `json:"signature_verified"`
}

// ChannelsDocument mirrors /el10/channels.json on the self-hosted repo server.
type ChannelsDocument struct {
	GeneratedAt string                  `json:"generated_at"`
	Channels    map[string]ChannelEntry `json:"channels"`
}

// ChannelConfig stores persistent update channel settings from /etc/ultrapanel/update-channel.env.
type ChannelConfig struct {
	Channel       string
	AutoPolicy    string
	RepoBaseURL   string
	ReleasePubKey string
	LastResult    string
}

// NormalizeChannel validates and normalizes the release channel enum.
func NormalizeChannel(ch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(ch)) {
	case ChannelStable:
		return ChannelStable, nil
	case ChannelBeta:
		return ChannelBeta, nil
	default:
		return "", fmt.Errorf("updater: invalid channel %q (must be stable or beta)", ch)
	}
}

// NormalizeAutoPolicy validates the automatic update schedule policy (manual | security | automatic).
func NormalizeAutoPolicy(p string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "", PolicyManual:
		return PolicyManual, nil
	case PolicySecurity:
		return PolicySecurity, nil
	case PolicyAutomatic, "auto":
		return PolicyAutomatic, nil
	default:
		return "", fmt.Errorf("updater: invalid auto-update policy %q (must be manual, security, or automatic)", p)
	}
}

// NormalizeUpdateScope validates the update execution scope (full | security | panel).
func NormalizeUpdateScope(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", ScopeFull:
		return ScopeFull, nil
	case ScopeSecurity:
		return ScopeSecurity, nil
	case ScopePanel:
		return ScopePanel, nil
	default:
		return "", fmt.Errorf("updater: invalid update scope %q (must be full, security, or panel)", s)
	}
}

// DecodeEd25519PubKey parses a 32-byte Ed25519 public key encoded in hex or base64.
func DecodeEd25519PubKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("updater: empty Ed25519 public key")
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	return nil, errors.New("updater: invalid Ed25519 public key (want 32-byte hex or base64)")
}

// ValidateRPMFilename restricts RPM filenames strictly to safe single basenames.
func ValidateRPMFilename(name string) error {
	if !reRPMName.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("updater: unsafe RPM filename %q", name)
	}
	return nil
}

// ValidateRepoURL ensures repo/download URLs use HTTPS (or loopback HTTP for tests)
// and rejects link-local / cloud metadata addresses (169.254.0.0/16, fe80::/10).
func ValidateRepoURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if !reSafeScalar.MatchString(raw) {
		return nil, errors.New("updater: URL contains disallowed characters")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("updater: invalid URL %q", raw)
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
		return nil, errors.New("updater: link-local metadata address is blocked")
	}
	switch u.Scheme {
	case "https":
		return u, nil
	case "http":
		if host == "127.0.0.1" || host == "::1" {
			return u, nil
		}
		return nil, fmt.Errorf("updater: URL %q must use https://", raw)
	default:
		return nil, fmt.Errorf("updater: unsupported URL scheme %q", u.Scheme)
	}
}

// SameOriginHost checks that target shares the exact scheme and host with base.
func SameOriginHost(baseRaw, targetRaw string) error {
	baseU, err := ValidateRepoURL(baseRaw)
	if err != nil {
		return err
	}
	targetU, err := ValidateRepoURL(targetRaw)
	if err != nil {
		return err
	}
	if !strings.EqualFold(baseU.Scheme, targetU.Scheme) || !strings.EqualFold(baseU.Host, targetU.Host) {
		return fmt.Errorf("updater: cross-origin manifest URL %q rejected (must stay on %s://%s)", targetRaw, baseU.Scheme, baseU.Host)
	}
	return nil
}

// ParseSHA512Sum extracts a hex SHA-512 digest from a sha512sum output file or bare hex string.
func ParseSHA512Sum(data []byte, wantFilename string) (string, error) {
	var fallback string
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		sum := strings.ToLower(fields[0])
		if !reHexSHA512.MatchString(sum) {
			continue
		}
		if len(fields) == 1 {
			if fallback == "" {
				fallback = sum
			}
			continue
		}
		fname := strings.TrimPrefix(fields[1], "*")
		fname = filepath.Base(fname)
		if wantFilename == "" || fname == wantFilename {
			return sum, nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", fmt.Errorf("updater: missing valid SHA-512 digest for %q", wantFilename)
}

// VerifySHA512Bytes verifies data against an expected SHA-512 checksum file in constant time.
func VerifySHA512Bytes(data, sha512File []byte, wantFilename string) error {
	wantHex, err := ParseSHA512Sum(sha512File, wantFilename)
	if err != nil {
		return err
	}
	sum := sha512.Sum512(data)
	gotHex := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
		return fmt.Errorf("updater: SHA-512 mismatch for %s (got %s want %s)", wantFilename, gotHex[:16]+"...", wantHex[:16]+"...")
	}
	return nil
}

// DecodeEd25519Sig decodes a detached signature formatted as base64, hex, or raw 64 bytes.
func DecodeEd25519Sig(raw []byte) ([]byte, error) {
	if len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	s := strings.TrimSpace(string(raw))
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	return nil, errors.New("updater: malformed Ed25519 signature (want 64 raw/base64/hex bytes)")
}

// ParseAndVerifyChannels validates channels.json integrity against rawSHA512 and (when pubKey != nil) rawSig.
func ParseAndVerifyChannels(repoBaseURL string, rawJSON, rawSHA512, rawSig []byte, pubKey ed25519.PublicKey) (*ChannelsDocument, error) {
	if err := VerifySHA512Bytes(rawJSON, rawSHA512, "channels.json"); err != nil {
		return nil, err
	}
	sigVerified := false
	if len(pubKey) > 0 {
		if len(rawSig) == 0 {
			return nil, errors.New("updater: missing required channels.json Ed25519 signature")
		}
		sig, err := DecodeEd25519Sig(rawSig)
		if err != nil {
			return nil, err
		}
		if !ed25519.Verify(pubKey, rawJSON, sig) {
			return nil, errors.New("updater: channels.json Ed25519 signature verification failed")
		}
		sigVerified = true
	}

	var doc ChannelsDocument
	if err := json.Unmarshal(rawJSON, &doc); err != nil {
		return nil, fmt.Errorf("updater: decode channels.json: %w", err)
	}
	if len(doc.Channels) == 0 {
		return nil, errors.New("updater: channels.json has no channels")
	}
	base := strings.TrimRight(strings.TrimSpace(repoBaseURL), "/")
	for ch, entry := range doc.Channels {
		normCh, err := NormalizeChannel(ch)
		if err != nil {
			return nil, err
		}
		if !reSafeScalar.MatchString(entry.Version) || !reSafeScalar.MatchString(entry.ReleasedAt) || !reSafeScalar.MatchString(entry.Notes) {
			return nil, fmt.Errorf("updater: channel %s contains unsafe control characters", normCh)
		}
		if entry.RPMName != "" {
			if err := ValidateRPMFilename(entry.RPMName); err != nil {
				return nil, fmt.Errorf("updater: channel %s: %w", normCh, err)
			}
			if entry.RPMURL == "" {
				entry.RPMURL = base + "/" + normCh + "/rpms/" + entry.RPMName
			}
			if entry.SHA512URL == "" {
				entry.SHA512URL = entry.RPMURL + ".sha512"
			}
		}
		if entry.RepoURL == "" {
			entry.RepoURL = base + "/" + normCh + "/rpms/"
		}
		for _, u := range []string{entry.RPMURL, entry.SHA512URL, entry.RepoURL} {
			if u != "" {
				if err := SameOriginHost(base, u); err != nil {
					return nil, err
				}
			}
		}
		entry.SHA512Verified = true
		entry.SignatureVerified = sigVerified
		doc.Channels[normCh] = entry
	}
	return &doc, nil
}

// FetchAndVerifyChannels downloads channels.json + .sha512 (+ .sig when pubKey provided)
// and returns the verified ChannelsDocument.
func FetchAndVerifyChannels(ctx context.Context, cl *http.Client, repoBaseURL string, pubKey ed25519.PublicKey) (*ChannelsDocument, error) {
	u, err := ValidateRepoURL(repoBaseURL)
	if err != nil {
		return nil, err
	}
	if cl == nil {
		cl = &http.Client{Timeout: 30 * time.Second}
	}
	base := strings.TrimRight(u.String(), "/")
	rawJSON, err := fetchSmall(ctx, cl, base+"/channels.json", maxManifestBytes)
	if err != nil {
		return nil, fmt.Errorf("fetch channels.json: %w", err)
	}
	rawSHA, err := fetchSmall(ctx, cl, base+"/channels.json.sha512", maxChecksumBytes)
	if err != nil {
		return nil, fmt.Errorf("fetch channels.json.sha512: %w", err)
	}
	var rawSig []byte
	if len(pubKey) > 0 {
		rawSig, err = fetchSmall(ctx, cl, base+"/channels.json.sig", maxChecksumBytes)
		if err != nil {
			return nil, fmt.Errorf("fetch channels.json.sig: %w", err)
		}
	}
	return ParseAndVerifyChannels(base, rawJSON, rawSHA, rawSig, pubKey)
}

func fetchSmall(ctx context.Context, cl *http.Client, targetURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// DownloadAndVerifyRPM downloads entry.RPMURL + entry.SHA512URL into stageDir,
// enforces SameOriginHost & 512 MiB cap, verifies SHA-512 cleanly, and returns the local RPM path.
func DownloadAndVerifyRPM(ctx context.Context, cl *http.Client, repoBaseURL string, entry ChannelEntry, stageDir string) (rpmPath string, gotHex string, err error) {
	if err := ValidateRPMFilename(entry.RPMName); err != nil {
		return "", "", err
	}
	if err := SameOriginHost(repoBaseURL, entry.RPMURL); err != nil {
		return "", "", err
	}
	if err := SameOriginHost(repoBaseURL, entry.SHA512URL); err != nil {
		return "", "", err
	}
	if cl == nil {
		cl = &http.Client{Timeout: 2 * time.Minute}
	}
	rawSHA, err := fetchSmall(ctx, cl, entry.SHA512URL, maxChecksumBytes)
	if err != nil {
		return "", "", fmt.Errorf("updater: fetch %s: %w", entry.SHA512URL, err)
	}
	wantHex, err := ParseSHA512Sum(rawSHA, entry.RPMName)
	if err != nil {
		return "", "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, entry.RPMURL, nil)
	if err != nil {
		return "", "", err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("updater: download %s returned HTTP %d", entry.RPMName, resp.StatusCode)
	}

	dstPath := filepath.Join(stageDir, entry.RPMName)
	f, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", "", err
	}
	h := sha512.New()
	_, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxRPMBytes))
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(dstPath)
		return "", "", fmt.Errorf("updater: write %s: %v", entry.RPMName, errors.Join(copyErr, closeErr))
	}
	gotHex = hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
		_ = os.Remove(dstPath)
		return "", "", fmt.Errorf("updater: SHA-512 checksum mismatch for %s (got %s want %s)", entry.RPMName, gotHex[:16]+"...", wantHex[:16]+"...")
	}
	return dstPath, gotHex, nil
}

// ReadChannelConfig reads /etc/ultrapanel/update-channel.env with safe defaults.
func ReadChannelConfig(path string) (ChannelConfig, error) {
	if path == "" {
		path = DefaultChannelEnvPath
	}
	cfg := ChannelConfig{
		Channel:     ChannelStable,
		AutoPolicy:  PolicyManual,
		RepoBaseURL: DefaultRepoBaseURL,
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, err
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '\'' && v[len(v)-1] == '\'') || (v[0] == '"' && v[len(v)-1] == '"')) {
			v = v[1 : len(v)-1]
		}
		switch k {
		case "ULTRAPANEL_UPDATE_CHANNEL":
			if norm, nerr := NormalizeChannel(v); nerr == nil {
				cfg.Channel = norm
			}
		case "ULTRAPANEL_AUTO_UPDATE":
			if norm, nerr := NormalizeAutoPolicy(v); nerr == nil {
				cfg.AutoPolicy = norm
			}
		case "ULTRAPANEL_REPO_BASE_URL":
			if v != "" {
				cfg.RepoBaseURL = strings.TrimRight(v, "/")
			}
		case "ULTRAPANEL_RELEASE_PUBKEY":
			cfg.ReleasePubKey = v
		case "ULTRAPANEL_LAST_UPDATE_RESULT":
			cfg.LastResult = v
		}
	}
	return cfg, sc.Err()
}

// WriteChannelConfig writes update-channel.env atomically with validated fields.
func WriteChannelConfig(path string, cfg ChannelConfig) error {
	if path == "" {
		path = DefaultChannelEnvPath
	}
	ch, err := NormalizeChannel(cfg.Channel)
	if err != nil {
		return err
	}
	policy, err := NormalizeAutoPolicy(cfg.AutoPolicy)
	if err != nil {
		return err
	}
	u, err := ValidateRepoURL(cfg.RepoBaseURL)
	if err != nil {
		return err
	}
	base := strings.TrimRight(u.String(), "/")
	for _, s := range []string{cfg.ReleasePubKey, cfg.LastResult} {
		if !reSafeScalar.MatchString(s) {
			return errors.New("updater: config value contains disallowed characters")
		}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	var sb strings.Builder
	sb.WriteString("# Managed by ultracli / panel-agent update channel manager.\n")
	sb.WriteString("ULTRAPANEL_UPDATE_CHANNEL=" + ch + "\n")
	sb.WriteString("ULTRAPANEL_AUTO_UPDATE=" + policy + "\n")
	sb.WriteString("ULTRAPANEL_REPO_BASE_URL=" + base + "\n")
	if strings.TrimSpace(cfg.ReleasePubKey) != "" {
		sb.WriteString("ULTRAPANEL_RELEASE_PUBKEY=" + strings.TrimSpace(cfg.ReleasePubKey) + "\n")
	}
	if strings.TrimSpace(cfg.LastResult) != "" {
		sb.WriteString("ULTRAPANEL_LAST_UPDATE_RESULT=" + strings.TrimSpace(cfg.LastResult) + "\n")
	}
	return writeFileAtomic(path, []byte(sb.String()), 0o640)
}

// collectRepoGPGKeys gathers local file:// RPM GPG key URIs starting with localGPGKeyPath
// followed by sibling public vendor keys (RPM-GPG-KEY-*) in the same directory.
func collectRepoGPGKeys(localGPGKeyPath string) ([]string, bool) {
	trimmed := strings.TrimSpace(localGPGKeyPath)
	if trimmed == "" {
		return nil, false
	}
	st, err := os.Stat(trimmed)
	if err != nil || st.IsDir() {
		return nil, false
	}
	cleanMain := filepath.Clean(trimmed)
	keys := []string{"file://" + cleanMain}
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(cleanMain), "RPM-GPG-KEY-*"))
	if err != nil {
		return keys, true
	}
	sort.Strings(matches)
	for _, m := range matches {
		cm := filepath.Clean(m)
		if cm == cleanMain {
			continue
		}
		mst, merr := os.Stat(cm)
		if merr != nil || mst.IsDir() {
			continue
		}
		// Never expose private key material in yum repo config.
		if b, rerr := os.ReadFile(cm); rerr == nil && bytes.Contains(b, []byte("BEGIN PGP PRIVATE KEY")) {
			continue
		}
		keys = append(keys, "file://"+cm)
	}
	return keys, true
}

// RenderYumRepo produces /etc/yum.repos.d/ultrapanel.repo pointing DNF at channel rpms.
func RenderYumRepo(repoBaseURL, channel, localGPGKeyPath string) (string, error) {
	ch, err := NormalizeChannel(channel)
	if err != nil {
		return "", err
	}
	u, err := ValidateRepoURL(repoBaseURL)
	if err != nil {
		return "", err
	}
	base := strings.TrimRight(u.String(), "/")
	keys, hasLocal := collectRepoGPGKeys(localGPGKeyPath)
	repoGPGCheck := 1
	if !hasLocal {
		keys = []string{base + "/keys/RPM-GPG-KEY-ultrapanel"}
		// When an explicit local GPG key path is configured yet absent on disk (unsigned mirror),
		// avoid blocking DNF metadata refreshes looking for nonexistent repomd.xml.asc.
		if strings.TrimSpace(localGPGKeyPath) != "" {
			repoGPGCheck = 0
		}
	}
	return fmt.Sprintf(`[ultrapanel]
name=UltraPanel EL10 (%s)
baseurl=%s/%s/rpms/
enabled=1
gpgcheck=1
repo_gpgcheck=%d
gpgkey=%s
sslverify=1
metadata_expire=300
`, ch, base, ch, repoGPGCheck, strings.Join(keys, "\n       ")), nil
}

// WriteYumRepo atomically writes /etc/yum.repos.d/ultrapanel.repo.
func WriteYumRepo(repoFilePath, repoBaseURL, channel, localGPGKeyPath string) error {
	if repoFilePath == "" {
		repoFilePath = DefaultYumRepoPath
	}
	content, err := RenderYumRepo(repoBaseURL, channel, localGPGKeyPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(repoFilePath), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(repoFilePath, []byte(content), 0o644)
}

func writeFileAtomic(path string, content []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ReadInstalledVersion reads update-state.json with compiled version.Version fallback.
func ReadInstalledVersion(statePath string) string {
	if statePath == "" {
		statePath = DefaultStatePath
	}
	if b, err := os.ReadFile(statePath); err == nil {
		var st struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(b, &st) == nil && strings.TrimSpace(st.Version) != "" {
			return strings.TrimSpace(st.Version)
		}
	}
	return version.Version
}

// CompareVersions compares two RPM/SemVer strings (supporting `-beta.N` / `~beta.N` prereleases).
// Returns -1 if a < b, 0 if a == b, 1 if a > b.
func CompareVersions(a, b string) (int, error) {
	pa, err := parseRelVer(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseRelVer(b)
	if err != nil {
		return 0, err
	}
	for i := range 3 {
		if pa.core[i] < pb.core[i] {
			return -1, nil
		}
		if pa.core[i] > pb.core[i] {
			return 1, nil
		}
	}
	// Stable release (empty pre) is newer than prerelease on the same X.Y.Z.
	if pa.pre == "" && pb.pre == "" {
		return 0, nil
	}
	if pa.pre == "" {
		return 1, nil
	}
	if pb.pre == "" {
		return -1, nil
	}
	if pa.pre < pb.pre {
		return -1, nil
	}
	if pa.pre > pb.pre {
		return 1, nil
	}
	return 0, nil
}

type parsedVer struct {
	core [3]int
	pre  string
}

func parseRelVer(v string) (parsedVer, error) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if v == "" {
		return parsedVer{}, errors.New("updater: empty version")
	}
	corePart := v
	prePart := ""
	if idx := strings.IndexAny(v, "-~"); idx >= 0 {
		corePart = v[:idx]
		prePart = v[idx+1:]
	}
	parts := strings.Split(corePart, ".")
	if len(parts) != 3 {
		return parsedVer{}, fmt.Errorf("updater: invalid version %q", v)
	}
	var out parsedVer
	for i, p := range parts {
		if p == "" || len(p) > 6 {
			return parsedVer{}, fmt.Errorf("updater: invalid version %q", v)
		}
		n := 0
		for _, ch := range p {
			if ch < '0' || ch > '9' {
				return parsedVer{}, fmt.Errorf("updater: invalid version %q", v)
			}
			n = n*10 + int(ch-'0')
		}
		out.core[i] = n
	}
	out.pre = prePart
	return out, nil
}

// AcquireUpdateLock acquires a non-blocking exclusive flock at lockPath.
func AcquireUpdateLock(lockPath string) (*os.File, error) {
	if lockPath == "" {
		lockPath = DefaultUpdateLockPath
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errors.New("another update is already in progress")
		}
		return nil, err
	}
	return f, nil
}

// IsUpdateLockHeld checks non-destructively whether another process holds lockPath.
func IsUpdateLockHeld(lockPath string) bool {
	if lockPath == "" {
		lockPath = DefaultUpdateLockPath
	}
	f, err := os.OpenFile(lockPath, os.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN)
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}

// AppendLog writes one timestamped line to logPath (0640).
func AppendLog(logPath, msg string) {
	if logPath == "" {
		logPath = DefaultUpdateLogPath
	}
	_ = os.MkdirAll(filepath.Dir(logPath), 0o750)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().UTC().Format(time.RFC3339), strings.TrimSpace(msg))
}

// ReadLogTail reads at most the last maxBytes (and maxLines) from logPath safely.
func ReadLogTail(logPath string, maxBytes int64, maxLines int) string {
	if logPath == "" {
		logPath = DefaultUpdateLogPath
	}
	f, err := os.Open(logPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return ""
	}
	size := st.Size()
	if size == 0 {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = 32 << 10
	}
	if size > maxBytes {
		_, _ = f.Seek(size-maxBytes, io.SeekStart)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\r\n"), "\n")
	if maxLines > 0 && len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, "\n")
}

// ApplyOptions configures an end-to-end verified channel upgrade.
type ApplyOptions struct {
	Channel                 string
	Scope                   string // full (default) | security | panel
	ForcePanelRPM           bool
	RepoBaseURL             string
	PubKey                  ed25519.PublicKey
	ChannelEnvPath          string
	YumRepoPath             string
	GPGKeyPath              string
	StatePath               string
	LockPath                string
	LogPath                 string
	HTTPClient              *http.Client
	DryRun                  bool
	AllowSameDowngrade      bool
	InstallRPM              func(ctx context.Context, rpmPath string) error
	UpgradeStack            func(ctx context.Context, scope string) error
	RefreshContainers       func(ctx context.Context, scope, channel, repoBaseURL string) ([]string, error)
	RestartContainers       func(ctx context.Context, refreshedRoots []string) error
	RestartOutdatedServices func(ctx context.Context) error
	Migrate                 func(ctx context.Context) error
	Restart                 func(ctx context.Context) error
	HealthCheck             func(ctx context.Context) error
	OnRollback              func(ctx context.Context, stage string) error
}

// ApplyChannelUpdate fetches channels.json, verifies .sha512 + optional Ed25519 .sig,
// downloads & verifies the target channel RPM, switches yum repo/channel config, runs
// DNF upgrade (panel + optional OS/vendor stack + smart container runtime refresh),
// migrates DB, restarts updated tenant containers & host services, and checks /readyz.
func ApplyChannelUpdate(ctx context.Context, opts ApplyOptions) (ChannelEntry, error) {
	ch, err := NormalizeChannel(opts.Channel)
	if err != nil {
		return ChannelEntry{}, err
	}
	scope, err := NormalizeUpdateScope(opts.Scope)
	if err != nil {
		return ChannelEntry{}, err
	}
	lock, err := AcquireUpdateLock(opts.LockPath)
	if err != nil {
		return ChannelEntry{}, err
	}
	defer func() {
		_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
		_ = lock.Close()
	}()

	cfg, _ := ReadChannelConfig(opts.ChannelEnvPath)
	if strings.TrimSpace(opts.RepoBaseURL) == "" {
		opts.RepoBaseURL = cfg.RepoBaseURL
	}
	if len(opts.PubKey) == 0 && strings.TrimSpace(cfg.ReleasePubKey) != "" {
		k, kerr := DecodeEd25519PubKey(cfg.ReleasePubKey)
		if kerr != nil {
			AppendLog(opts.LogPath, "ERROR: "+kerr.Error())
			return ChannelEntry{}, kerr
		}
		opts.PubKey = k
	}

	AppendLog(opts.LogPath, fmt.Sprintf("Starting verified update check on channel=%s scope=%s repo=%s", ch, scope, opts.RepoBaseURL))
	doc, err := FetchAndVerifyChannels(ctx, opts.HTTPClient, opts.RepoBaseURL, opts.PubKey)
	if err != nil {
		AppendLog(opts.LogPath, "ERROR: manifest verification failed: "+err.Error())
		return ChannelEntry{}, err
	}
	entry, ok := doc.Channels[ch]
	if !ok {
		err := fmt.Errorf("updater: channel %q missing from channels.json", ch)
		AppendLog(opts.LogPath, "ERROR: "+err.Error())
		return ChannelEntry{}, err
	}
	installed := ReadInstalledVersion(opts.StatePath)
	if cfg.Channel == ch && !opts.AllowSameDowngrade {
		if cmp, cerr := CompareVersions(entry.Version, installed); cerr == nil && cmp < 0 {
			rerr := fmt.Errorf("updater: downgrade rejected on %s (%s < installed %s)", ch, entry.Version, installed)
			AppendLog(opts.LogPath, "ERROR: "+rerr.Error())
			return ChannelEntry{}, rerr
		}
	}
	AppendLog(opts.LogPath, fmt.Sprintf("Verified channels.json for %s version=%s rpm=%s", ch, entry.Version, entry.RPMName))

	skipPanelRPM := !opts.ForcePanelRPM && installed != "" && entry.Version == installed &&
		scope != ScopePanel && (opts.UpgradeStack != nil || opts.RefreshContainers != nil)

	var rpmPath string
	var stageDir string
	if !skipPanelRPM {
		var derr error
		stageDir, derr = os.MkdirTemp("", "up-rpm-stage-*")
		if derr != nil {
			return entry, derr
		}
		defer os.RemoveAll(stageDir)

		var gotHex string
		rpmPath, gotHex, err = DownloadAndVerifyRPM(ctx, opts.HTTPClient, opts.RepoBaseURL, entry, stageDir)
		if err != nil {
			AppendLog(opts.LogPath, "ERROR: "+err.Error())
			return entry, err
		}
		AppendLog(opts.LogPath, fmt.Sprintf("Verified %s SHA-512=%s...", entry.RPMName, gotHex[:24]))
	}

	if opts.DryRun {
		if skipPanelRPM {
			AppendLog(opts.LogPath, fmt.Sprintf("DRY-RUN: panel RPM already at %s; would run %s stack & runtime checks", entry.Version, scope))
		} else {
			AppendLog(opts.LogPath, fmt.Sprintf("DRY-RUN: skipping dnf install for %s (scope=%s)", entry.RPMName, scope))
		}
		cfg.Channel = ch
		cfg.RepoBaseURL = opts.RepoBaseURL
		cfg.LastResult = fmt.Sprintf("dry-run verified %s (%s)", entry.Version, ch)
		_ = WriteChannelConfig(opts.ChannelEnvPath, cfg)
		return entry, nil
	}

	if err := WriteYumRepo(opts.YumRepoPath, opts.RepoBaseURL, ch, opts.GPGKeyPath); err != nil {
		AppendLog(opts.LogPath, "ERROR: write yum repo: "+err.Error())
		return entry, err
	}

	if skipPanelRPM {
		AppendLog(opts.LogPath, fmt.Sprintf("Panel RPM already at %s; checking host & container runtime updates (scope=%s)...", entry.Version, scope))
	} else {
		installFn := opts.InstallRPM
		if installFn == nil {
			installFn = func(c context.Context, p string) error {
				return defaultDNFInstall(c, p, opts.GPGKeyPath)
			}
		}
		AppendLog(opts.LogPath, "Installing verified package "+entry.RPMName+"...")
		if err := installFn(ctx, rpmPath); err != nil {
			AppendLog(opts.LogPath, "ERROR: install failed: "+err.Error())
			cfg.LastResult = "failed: " + err.Error()
			_ = WriteChannelConfig(opts.ChannelEnvPath, cfg)
			return entry, err
		}
	}

	if opts.UpgradeStack != nil && scope != ScopePanel {
		AppendLog(opts.LogPath, fmt.Sprintf("Upgrading host & vendor packages (scope=%s)...", scope))
		if err := opts.UpgradeStack(ctx, scope); err != nil {
			AppendLog(opts.LogPath, "ERROR: host stack upgrade failed: "+err.Error())
			cfg.LastResult = "failed: " + err.Error()
			_ = WriteChannelConfig(opts.ChannelEnvPath, cfg)
			return entry, err
		}
	}

	var refreshedRoots []string
	if opts.RefreshContainers != nil && scope != ScopePanel {
		AppendLog(opts.LogPath, fmt.Sprintf("Checking PHP, web, Node.js, and Valkey container runtimes (scope=%s)...", scope))
		refreshedRoots, err = opts.RefreshContainers(ctx, scope, ch, opts.RepoBaseURL)
		if err != nil {
			AppendLog(opts.LogPath, "ERROR: container runtime refresh failed: "+err.Error())
			cfg.LastResult = "failed: " + err.Error()
			_ = WriteChannelConfig(opts.ChannelEnvPath, cfg)
			return entry, err
		}
		if len(refreshedRoots) == 0 {
			AppendLog(opts.LogPath, "All container runtimes are up to date.")
		} else {
			AppendLog(opts.LogPath, "Refreshed container runtimes: "+strings.Join(refreshedRoots, ", "))
		}
	}

	if opts.Migrate != nil {
		AppendLog(opts.LogPath, "Running ultracli migrate...")
		if err := opts.Migrate(ctx); err != nil {
			AppendLog(opts.LogPath, "ERROR: migrate failed: "+err.Error())
			if opts.OnRollback != nil {
				_ = opts.OnRollback(ctx, "migrate")
			}
			return entry, err
		}
	}

	if len(refreshedRoots) > 0 && opts.RestartContainers != nil {
		AppendLog(opts.LogPath, "Rolling restart of affected tenant containers...")
		if err := opts.RestartContainers(ctx, refreshedRoots); err != nil {
			AppendLog(opts.LogPath, "WARN: tenant container restart reported issues: "+err.Error())
		}
	}

	if opts.RestartOutdatedServices != nil && scope != ScopePanel {
		if err := opts.RestartOutdatedServices(ctx); err != nil {
			AppendLog(opts.LogPath, "WARN: outdated service restart reported issues: "+err.Error())
		}
	}

	if opts.Restart != nil {
		AppendLog(opts.LogPath, "Restarting UltraPanel services...")
		if err := opts.Restart(ctx); err != nil {
			AppendLog(opts.LogPath, "ERROR: restart failed: "+err.Error())
			if opts.OnRollback != nil {
				_ = opts.OnRollback(ctx, "restart")
			}
			return entry, err
		}
	}
	if opts.HealthCheck != nil {
		AppendLog(opts.LogPath, "Checking panel-api /readyz...")
		if err := opts.HealthCheck(ctx); err != nil {
			AppendLog(opts.LogPath, "ERROR: healthcheck failed: "+err.Error())
			if opts.OnRollback != nil {
				_ = opts.OnRollback(ctx, "healthcheck")
			}
			return entry, err
		}
	}

	cfg.Channel = ch
	cfg.RepoBaseURL = opts.RepoBaseURL
	if len(refreshedRoots) > 0 {
		cfg.LastResult = fmt.Sprintf("updated to %s (%s; %d runtimes refreshed)", entry.Version, ch, len(refreshedRoots))
	} else {
		cfg.LastResult = fmt.Sprintf("updated to %s (%s)", entry.Version, ch)
	}
	if err := WriteChannelConfig(opts.ChannelEnvPath, cfg); err != nil {
		return entry, err
	}
	if opts.StatePath != "" {
		_ = os.MkdirAll(filepath.Dir(opts.StatePath), 0o700)
		b, _ := json.Marshal(struct {
			Version   string `json:"version"`
			UpdatedAt string `json:"updated_at"`
		}{Version: entry.Version, UpdatedAt: time.Now().UTC().Format(time.RFC3339)})
		_ = writeFileAtomic(opts.StatePath, b, 0o600)
	}
	AppendLog(opts.LogPath, "Completed update to "+entry.Version+" ("+ch+") cleanly.")
	return entry, nil
}

// buildDNFInstallArgs enforces localpkg_gpgcheck=1 when the local RPM GPG key is present,
// and falls back to --nogpgcheck only after upstream .sha512 (+ optional Ed25519) verification
// when no RPM GPG key is configured on the node.
func buildDNFInstallArgs(rpmPath, gpgKeyPath string) ([]string, bool) {
	keyPath := strings.TrimSpace(gpgKeyPath)
	if keyPath == "" {
		keyPath = DefaultGPGKeyPath
	}
	if st, err := os.Stat(keyPath); err == nil && !st.IsDir() {
		return []string{"-y", "--setopt=localpkg_gpgcheck=1", "install", "--refresh", rpmPath}, true
	}
	return []string{"-y", "--nogpgcheck", "install", "--refresh", rpmPath}, false
}

func defaultDNFInstall(ctx context.Context, rpmPath, gpgKeyPath string) error {
	if _, err := os.Stat(rpmPath); err != nil {
		return err
	}
	dnfArgs, strictGPG := buildDNFInstallArgs(rpmPath, gpgKeyPath)
	if _, err := exec.LookPath("dnf"); err == nil {
		out, err := exec.CommandContext(ctx, "dnf", dnfArgs...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("dnf install %s: %v (%s)", filepath.Base(rpmPath), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	rpmArgs := []string{"-Uvh", "--replacepkgs", rpmPath}
	if !strictGPG {
		rpmArgs = []string{"-Uvh", "--replacepkgs", "--nosignature", rpmPath}
	}
	out, err := exec.CommandContext(ctx, "rpm", rpmArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("rpm -Uvh %s: %v (%s)", filepath.Base(rpmPath), err, strings.TrimSpace(string(out)))
	}
	return nil
}
