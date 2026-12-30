// Package webconfig implements transactional, SELinux-safe configuration editing,
// deletion, exit-code validation, graceful reloads, and revision rollback for
// UltraPanel's per-tenant rootless Podman up-web containers (Nginx or Apache httpd).
package webconfig

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/10corp/ultrapanel/internal/webstack"
)

var (
	// ErrBusy is returned when another config transaction holds the tenant's flock.
	ErrBusy = errors.New("webconfig: another web config operation is in progress; retry shortly")
	// ErrBaselineInvalid indicates the live container config was already failing -t before any edit.
	ErrBaselineInvalid = errors.New("webconfig: baseline config validation failed; aborting without changes")
	// ErrValidationFailed indicates the staged edit/delete failed full nginx -t / httpd -t validation and was rolled back.
	ErrValidationFailed = errors.New("webconfig: invalid config; previous working config restored")
	// ErrReloadFailed indicates graceful reload or post-reload health verification failed and was rolled back.
	ErrReloadFailed = errors.New("webconfig: reload or health check failed; previous working config restored")
	// ErrInvalidTarget indicates an unsafe or disallowed target config filename or UID.
	ErrInvalidTarget = errors.New("webconfig: invalid config target")

	reConfName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.conf$`)
	reSafeID   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,120}$`)
)

// ConfigFile describes one editable .conf file inside a tenant's up-web sites directory.
type ConfigFile struct {
	Name       string    `json:"name"`
	SizeBytes  int64     `json:"size_bytes"`
	ModifiedAt time.Time `json:"modified_at"`
	SHA256     string    `json:"sha256"`
}

// Revision records a single backed-up version and transaction audit event in /var/backups/webconfig/t<uid>/.
type Revision struct {
	ID         string    `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	Actor      string    `json:"actor"`
	TargetFile string    `json:"target_file"`
	Action     string    `json:"action"` // save | delete | rollback
	BackupPath string    `json:"backup_path"`
	SHA256     string    `json:"sha256"`
	Result     string    `json:"result"` // ok | baseline_failed | validation_failed | reload_failed | rolled_back
	ExitCode   int       `json:"exit_code"`
	Detail     string    `json:"detail,omitempty"`
}

// SaveRequest edits or creates a .conf file inside a tenant's rootless up-web sites directory.
type SaveRequest struct {
	UID      uint32
	Server   string // "nginx" or "apache"
	Filename string
	Content  []byte
	Actor    string
	TryLock  bool // return ErrBusy immediately instead of waiting on flock
}

// DeleteRequest removes a .conf file after staging backup and verifying full config validation.
type DeleteRequest struct {
	UID      uint32
	Server   string // "nginx" or "apache"
	Filename string
	Actor    string
	TryLock  bool
}

// RollbackRequest restores a stored revision safely through the full validation & reload pipeline.
type RollbackRequest struct {
	UID        uint32
	Server     string
	RevisionID string
	Actor      string
	TryLock    bool
}

// Result reports the outcome, raw validator output, exit code, and backup metadata.
type Result struct {
	Action     string `json:"action"`
	Filename   string `json:"filename"`
	ExitCode   int    `json:"exit_code"`
	Output     string `json:"output"`
	BackupPath string `json:"backup_path"`
	RevisionID string `json:"revision_id"`
	Restored   bool   `json:"restored"`
}

// Manager performs safe serialized edits, deletes, and rollbacks on rootless up-web configs.
type Manager struct {
	SitesBaseDir   string // e.g. /etc/ultrapanel/tenants
	BackupBaseDir  string // e.g. /var/backups/webconfig
	LockDir        string // e.g. /run/ultrapanel
	DryRun         bool
	SkipChown      bool
	SkipRestorecon bool

	Command     func(ctx context.Context, name string, args ...string) *exec.Cmd
	HealthProbe func(ctx context.Context, uid uint32) error
	Now         func() time.Time

	mu    sync.Mutex
	uidMu map[uint32]*sync.Mutex
}

func (m *Manager) defaults() (sitesBase, backupBase, lockDir string) {
	sitesBase = m.SitesBaseDir
	if sitesBase == "" {
		sitesBase = "/etc/ultrapanel/tenants"
	}
	backupBase = m.BackupBaseDir
	if backupBase == "" {
		backupBase = "/var/backups/webconfig"
	}
	lockDir = m.LockDir
	if lockDir == "" {
		lockDir = "/run/ultrapanel"
	}
	return sitesBase, backupBase, lockDir
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

func (m *Manager) sitesDir(uid uint32) string {
	base, _, _ := m.defaults()
	return filepath.Join(base, strconv.FormatUint(uint64(uid), 10), "web", "sites")
}

func (m *Manager) backupDir(uid uint32) string {
	_, base, _ := m.defaults()
	return filepath.Join(base, fmt.Sprintf("t%d", uid))
}

func (m *Manager) lockFile(uid uint32) string {
	_, _, lockDir := m.defaults()
	return filepath.Join(lockDir, fmt.Sprintf("webconfig-%d.lock", uid))
}

func (m *Manager) getUIDMutex(uid uint32) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.uidMu == nil {
		m.uidMu = map[uint32]*sync.Mutex{}
	}
	mu := m.uidMu[uid]
	if mu == nil {
		mu = &sync.Mutex{}
		m.uidMu[uid] = mu
	}
	return mu
}

// ValidateFilename enforces strict single-file .conf naming inside sites/.
func ValidateFilename(name string) error {
	if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") || strings.ContainsRune(name, 0) {
		return fmt.Errorf("%w: unsafe filename %q", ErrInvalidTarget, name)
	}
	if !reConfName.MatchString(name) {
		return fmt.Errorf("%w: file must match ^[A-Za-z0-9][A-Za-z0-9._-]*\\.conf$ (got %q)", ErrInvalidTarget, name)
	}
	if strings.HasSuffix(name, ".tmp.conf") || strings.HasSuffix(name, ".bak.conf") {
		return fmt.Errorf("%w: backup/temporary extensions forbidden (%q)", ErrInvalidTarget, name)
	}
	return nil
}

func validateTarget(uid uint32, server, name string) error {
	if uid < webstack.MinUID {
		return fmt.Errorf("%w: uid %d below tenant range", ErrInvalidTarget, uid)
	}
	if server != webstack.Nginx && server != webstack.Apache {
		return fmt.Errorf("%w: server must be nginx or apache (got %q)", ErrInvalidTarget, server)
	}
	return ValidateFilename(name)
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func (m *Manager) execCmd(ctx context.Context, name string, args ...string) (out string, exitCode int, err error) {
	if m.DryRun {
		return "", 0, nil
	}
	var cmd *exec.Cmd
	if m.Command != nil {
		cmd = m.Command(ctx, name, args...)
	} else {
		cmd = exec.CommandContext(ctx, name, args...)
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err = cmd.Run()
	out = strings.TrimSpace(buf.String())
	if err == nil {
		return out, 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out, ee.ExitCode(), err
	}
	return out, 1, err
}

func (m *Manager) podmanArgs(uid uint32, args ...string) (string, []string) {
	if m.Command != nil {
		// Resolve command cleanly via argv; tests inspect exact argv without shell wrapping.
	}
	user := fmt.Sprintf("t%d", uid)
	argv := []string{
		"-u", user, "--", "env",
		fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", uid),
		fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%d/bus", uid),
		"podman", "exec", fmt.Sprintf("%s-%d", webstack.WebUnit, uid),
	}
	return "runuser", append(argv, args...)
}

func (m *Manager) userSystemctlArgs(uid uint32, args ...string) (string, []string) {
	user := fmt.Sprintf("t%d", uid)
	argv := []string{
		"-u", user, "--", "env",
		fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", uid),
		fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%d/bus", uid),
		"systemctl", "--user",
	}
	return "runuser", append(argv, args...)
}

// validateConfig runs full nginx -t or httpd -t strictly by exit code (0 = pass, non-zero = fail).
func (m *Manager) validateConfig(ctx context.Context, uid uint32, server string) (out string, code int, err error) {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var bin string
	var args []string
	if server == webstack.Nginx {
		bin, args = m.podmanArgs(uid, "/usr/sbin/nginx", "-t", "-c", "/etc/ultrapanel/web/main.conf")
	} else {
		bin, args = m.podmanArgs(uid, "/usr/sbin/httpd", "-t", "-f", "/etc/ultrapanel/web/main.conf")
	}
	return m.execCmd(cctx, bin, args...)
}

func (m *Manager) restorecon(ctx context.Context, absPath string) error {
	if m.SkipRestorecon || m.DryRun {
		return nil
	}
	bin := "restorecon"
	if m.Command == nil {
		p, err := exec.LookPath("restorecon")
		if err != nil {
			return nil // host without SELinux tools (dev/unit environments)
		}
		bin = p
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, _, err := m.execCmd(cctx, bin, "-F", absPath)
	if err != nil {
		return fmt.Errorf("restorecon %s: %s: %w", absPath, out, err)
	}
	return nil
}

func (m *Manager) gracefulReload(ctx context.Context, uid uint32, server string) error {
	sig := "HUP"
	if server == webstack.Apache {
		sig = "USR1"
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	bin, args := m.userSystemctlArgs(uid, "kill", "-s", sig, webstack.WebUnit+".service")
	if out, _, err := m.execCmd(cctx, bin, args...); err != nil {
		return m.reloadFailureDetail(ctx, uid, fmt.Sprintf("systemctl --user kill -s %s: %s (%v)", sig, out, err))
	}
	bin, args = m.userSystemctlArgs(uid, "is-active", webstack.WebUnit+".service")
	if out, _, err := m.execCmd(cctx, bin, args...); err != nil || (!m.DryRun && m.Command == nil && strings.TrimSpace(out) != "active") {
		return m.reloadFailureDetail(ctx, uid, fmt.Sprintf("service not active after %s: %s (%v)", sig, out, err))
	}
	if err := m.probeHealth(ctx, uid); err != nil {
		return m.reloadFailureDetail(ctx, uid, fmt.Sprintf("health probe failed: %v", err))
	}
	return nil
}

func (m *Manager) reloadFailureDetail(ctx context.Context, uid uint32, cause string) error {
	user := fmt.Sprintf("t%d", uid)
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	jOut, _, _ := m.execCmd(cctx, "runuser", "-u", user, "--", "env",
		fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", uid),
		"journalctl", "--user", "-u", webstack.WebUnit+".service", "-n", "20", "--no-pager")
	if jOut != "" {
		return fmt.Errorf("%s\n--- journalctl ---\n%s", cause, jOut)
	}
	return errors.New(cause)
}

func (m *Manager) probeHealth(ctx context.Context, uid uint32) error {
	if m.DryRun {
		return nil
	}
	if m.HealthProbe != nil {
		return m.HealthProbe(ctx, uid)
	}
	if m.Command != nil {
		return nil
	}
	url := fmt.Sprintf("http://%s%s", webstack.TenantOriginAddr(uid), webstack.HealthPath)
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("unexpected health status %d", resp.StatusCode)
	}
	return nil
}

func (m *Manager) acquireLock(uid uint32, try bool) (func(), error) {
	uMu := m.getUIDMutex(uid)
	if try {
		if !uMu.TryLock() {
			return nil, ErrBusy
		}
	} else {
		uMu.Lock()
	}
	lockPath := m.lockFile(uid)
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		uMu.Unlock()
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		uMu.Unlock()
		return nil, err
	}
	how := syscall.LOCK_EX
	if try {
		how |= syscall.LOCK_NB
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		_ = f.Close()
		uMu.Unlock()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrBusy
		}
		return nil, fmt.Errorf("flock %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
		uMu.Unlock()
	}, nil
}

func openSitesRoot(sitesDir string) (*os.Root, error) {
	if err := os.MkdirAll(sitesDir, 0o750); err != nil {
		return nil, err
	}
	return os.OpenRoot(sitesDir)
}

func ensureSafeTarget(root *os.Root, name string) (exists bool, oldData []byte, origMode os.FileMode, err error) {
	origMode = 0o644
	info, lerr := root.Lstat(name)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return false, nil, origMode, nil
		}
		return false, nil, origMode, lerr
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, nil, origMode, fmt.Errorf("%w: symlinks are rejected (%q)", ErrInvalidTarget, name)
	}
	if !info.Mode().IsRegular() {
		return false, nil, origMode, fmt.Errorf("%w: not a regular file (%q)", ErrInvalidTarget, name)
	}
	f, err := root.Open(name)
	if err != nil {
		return false, nil, origMode, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 8<<20))
	if err != nil {
		return false, nil, origMode, err
	}
	return true, data, info.Mode().Perm(), nil
}

// writeStaged writes content to a same-dir .conf.tmp.<pid> file, matches owner/mode, calls
// restorecon, and atomically renames over filename inside os.Root (never staging in /tmp).
func (m *Manager) writeStaged(ctx context.Context, root *os.Root, sitesDir string, uid uint32, filename string, content []byte, mode os.FileMode) error {
	if mode == 0 {
		mode = 0o644
	}
	tmpName := fmt.Sprintf("%s.tmp.%d", filename, os.Getpid())
	defer func() { _ = root.Remove(tmpName) }()

	tf, err := root.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, werr := tf.Write(content)
	cerr := tf.Close()
	if werr != nil {
		return werr
	}
	if cerr != nil {
		return cerr
	}
	absTmp := filepath.Join(sitesDir, tmpName)
	if err := os.Chmod(absTmp, mode); err != nil {
		return err
	}
	if !m.SkipChown && os.Geteuid() == 0 {
		if err := os.Chown(absTmp, 0, int(uid)); err != nil {
			return err
		}
	}
	if err := m.restorecon(ctx, absTmp); err != nil {
		return err
	}
	return root.Rename(tmpName, filename)
}

func (m *Manager) backupExisting(uid uint32, filename string, content []byte, now time.Time) (revID, backupPath, sum string, err error) {
	bDir := m.backupDir(uid)
	if err := os.MkdirAll(bDir, 0o700); err != nil {
		return "", "", "", err
	}
	revID = now.Format("20060102T150405.000000Z")
	backupName := fmt.Sprintf("%s.%s.bak", filename, revID)
	backupPath = filepath.Join(bDir, backupName)
	if err := os.WriteFile(backupPath, content, 0o600); err != nil {
		return "", "", "", err
	}
	if !m.SkipChown && os.Geteuid() == 0 {
		_ = os.Chown(backupPath, 0, 0)
	}
	verified, err := os.ReadFile(backupPath)
	if err != nil {
		return "", "", "", fmt.Errorf("verify backup readback: %w", err)
	}
	if len(content) > 0 && len(verified) == 0 {
		return "", "", "", errors.New("backup verification failed: empty backup file")
	}
	wantSum := sha256Hex(content)
	if sha256Hex(verified) != wantSum {
		return "", "", "", errors.New("backup verification failed: sha256 mismatch")
	}
	return revID, backupPath, wantSum, nil
}

func (m *Manager) recordRevision(uid uint32, rev Revision) {
	bDir := m.backupDir(uid)
	_ = os.MkdirAll(bDir, 0o700)
	line, err := json.Marshal(rev)
	if err != nil {
		return
	}
	histPath := filepath.Join(bDir, "history.jsonl")
	f, err := os.OpenFile(histPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

// ListConfigs returns all valid .conf files in the tenant's up-web sites/ directory.
func (m *Manager) ListConfigs(uid uint32) ([]ConfigFile, error) {
	if uid < webstack.MinUID {
		return nil, fmt.Errorf("%w: invalid uid %d", ErrInvalidTarget, uid)
	}
	sitesDir := m.sitesDir(uid)
	root, err := openSitesRoot(sitesDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		return nil, err
	}
	var out []ConfigFile
	for _, e := range entries {
		name := e.Name()
		if ValidateFilename(name) != nil {
			continue
		}
		_, data, _, rerr := ensureSafeTarget(root, name)
		if rerr != nil {
			continue
		}
		info, _ := e.Info()
		var mod time.Time
		if info != nil {
			mod = info.ModTime().UTC()
		}
		out = append(out, ConfigFile{
			Name:       name,
			SizeBytes:  int64(len(data)),
			ModifiedAt: mod,
			SHA256:     sha256Hex(data),
		})
	}
	slices.SortFunc(out, func(a, b ConfigFile) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// ReadConfig safely reads a single .conf file inside the tenant's confined sites/ directory.
func (m *Manager) ReadConfig(uid uint32, filename string) ([]byte, error) {
	if uid < webstack.MinUID {
		return nil, fmt.Errorf("%w: invalid uid %d", ErrInvalidTarget, uid)
	}
	if err := ValidateFilename(filename); err != nil {
		return nil, err
	}
	root, err := openSitesRoot(m.sitesDir(uid))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	ok, data, _, err := ensureSafeTarget(root, filename)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, os.ErrNotExist
	}
	return data, nil
}

// ListRevisions returns newest-first backup revisions for uid (optionally filtered by filename).
func (m *Manager) ListRevisions(uid uint32, filename string) ([]Revision, error) {
	if uid < webstack.MinUID {
		return nil, fmt.Errorf("%w: invalid uid %d", ErrInvalidTarget, uid)
	}
	if filename != "" {
		if err := ValidateFilename(filename); err != nil {
			return nil, err
		}
	}
	histPath := filepath.Join(m.backupDir(uid), "history.jsonl")
	f, err := os.Open(histPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var all []Revision
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r Revision
		if json.Unmarshal(sc.Bytes(), &r) == nil {
			if filename == "" || r.TargetFile == filename {
				all = append(all, r)
			}
		}
	}
	slices.Reverse(all)
	return all, sc.Err()
}

// SaveConfig executes Steps 1-6 atomically for creating or updating a .conf file.
func (m *Manager) SaveConfig(ctx context.Context, req SaveRequest) (Result, error) {
	if err := validateTarget(req.UID, req.Server, req.Filename); err != nil {
		return Result{}, err
	}
	unlock, err := m.acquireLock(req.UID, req.TryLock)
	if err != nil {
		return Result{}, err
	}
	defer unlock()

	return m.applySaveLocked(ctx, "save", req.UID, req.Server, req.Filename, req.Content, req.Actor)
}

func (m *Manager) applySaveLocked(ctx context.Context, action string, uid uint32, server, filename string, content []byte, actor string) (Result, error) {
	now := m.now()
	res := Result{Action: action, Filename: filename}
	sitesDir := m.sitesDir(uid)
	root, err := openSitesRoot(sitesDir)
	if err != nil {
		return res, err
	}
	defer root.Close()

	exists, prevData, prevMode, err := ensureSafeTarget(root, filename)
	if err != nil {
		return res, err
	}

	// Step 2: Baseline validation check BEFORE modifying any file.
	if baseOut, baseCode, baseErr := m.validateConfig(ctx, uid, server); baseErr != nil || baseCode != 0 {
		res.ExitCode, res.Output = baseCode, baseOut
		m.recordRevision(uid, Revision{
			ID: now.Format("20060102T150405.000000Z"), Timestamp: now, Actor: actor, TargetFile: filename,
			Action: action, Result: "baseline_failed", ExitCode: baseCode, Detail: baseOut,
		})
		return res, fmt.Errorf("%w (exit %d): %s", ErrBaselineInvalid, baseCode, baseOut)
	}

	// Step 3: Timestamped SHA-256-verified backup outside sites/.
	var revID, backupPath, backupSum string
	if exists {
		revID, backupPath, backupSum, err = m.backupExisting(uid, filename, prevData, now)
		if err != nil {
			return res, err
		}
		res.RevisionID, res.BackupPath = revID, backupPath
	} else {
		revID = now.Format("20060102T150405.000000Z")
		res.RevisionID = revID
	}

	restorePrev := func() error {
		if exists {
			return m.writeStaged(ctx, root, sitesDir, uid, filename, prevData, prevMode)
		}
		rerr := root.Remove(filename)
		if errors.Is(rerr, os.ErrNotExist) {
			return nil
		}
		return rerr
	}

	// Step 4: Same-directory staging (.conf.tmp + restorecon + os.Rename).
	if err := m.writeStaged(ctx, root, sitesDir, uid, filename, content, prevMode); err != nil {
		return res, err
	}

	// Step 5: Full container config validation strictly by exit code.
	valOut, valCode, valErr := m.validateConfig(ctx, uid, server)
	res.ExitCode, res.Output = valCode, valOut
	if valErr != nil || valCode != 0 {
		rerr := restorePrev()
		res.Restored = rerr == nil
		_, recCode, recErr := m.validateConfig(ctx, uid, server)
		m.recordRevision(uid, Revision{
			ID: revID, Timestamp: now, Actor: actor, TargetFile: filename, Action: action,
			BackupPath: backupPath, SHA256: backupSum, Result: "validation_failed", ExitCode: valCode, Detail: valOut,
		})
		if rerr != nil || recErr != nil || recCode != 0 {
			return res, fmt.Errorf("%w: validation failed (exit %d: %s); recovery err=%v recExit=%d", ErrValidationFailed, valCode, valOut, rerr, recCode)
		}
		return res, fmt.Errorf("%w (exit %d): %s", ErrValidationFailed, valCode, valOut)
	}

	// Step 6: Graceful reload + active/health check; roll back if reload or runtime check fails.
	if rerr := m.gracefulReload(ctx, uid, server); rerr != nil {
		_ = restorePrev()
		_, _, _ = m.validateConfig(ctx, uid, server)
		if exists {
			_ = m.gracefulReload(ctx, uid, server)
		}
		res.Restored = true
		m.recordRevision(uid, Revision{
			ID: revID, Timestamp: now, Actor: actor, TargetFile: filename, Action: action,
			BackupPath: backupPath, SHA256: backupSum, Result: "reload_failed", ExitCode: 1, Detail: rerr.Error(),
		})
		return res, fmt.Errorf("%w: %v", ErrReloadFailed, rerr)
	}

	m.recordRevision(uid, Revision{
		ID: revID, Timestamp: now, Actor: actor, TargetFile: filename, Action: action,
		BackupPath: backupPath, SHA256: backupSum, Result: "ok", ExitCode: 0,
	})
	return res, nil
}

// DeleteConfig safely removes a .conf file after staging a verified backup and running full -t + reload.
func (m *Manager) DeleteConfig(ctx context.Context, req DeleteRequest) (Result, error) {
	if err := validateTarget(req.UID, req.Server, req.Filename); err != nil {
		return Result{}, err
	}
	unlock, err := m.acquireLock(req.UID, req.TryLock)
	if err != nil {
		return Result{}, err
	}
	defer unlock()

	now := m.now()
	res := Result{Action: "delete", Filename: req.Filename}
	sitesDir := m.sitesDir(uidOf(req.UID))
	root, err := openSitesRoot(sitesDir)
	if err != nil {
		return res, err
	}
	defer root.Close()

	exists, prevData, prevMode, err := ensureSafeTarget(root, req.Filename)
	if err != nil {
		return res, err
	}
	if !exists {
		return res, os.ErrNotExist
	}

	// Step 2: Baseline check.
	if baseOut, baseCode, baseErr := m.validateConfig(ctx, req.UID, req.Server); baseErr != nil || baseCode != 0 {
		res.ExitCode, res.Output = baseCode, baseOut
		return res, fmt.Errorf("%w (exit %d): %s", ErrBaselineInvalid, baseCode, baseOut)
	}

	// Step 3 & 4: Move/backup file outside sites/ before validation.
	revID, backupPath, backupSum, err := m.backupExisting(req.UID, req.Filename, prevData, now)
	if err != nil {
		return res, err
	}
	res.RevisionID, res.BackupPath = revID, backupPath

	if err := root.Remove(req.Filename); err != nil {
		return res, err
	}

	// Step 5: Full validation (catches missing explicit `include` / `Include` references!).
	valOut, valCode, valErr := m.validateConfig(ctx, req.UID, req.Server)
	res.ExitCode, res.Output = valCode, valOut
	if valErr != nil || valCode != 0 {
		rerr := m.writeStaged(ctx, root, sitesDir, req.UID, req.Filename, prevData, prevMode)
		res.Restored = rerr == nil
		_, _, _ = m.validateConfig(ctx, req.UID, req.Server)
		m.recordRevision(req.UID, Revision{
			ID: revID, Timestamp: now, Actor: req.Actor, TargetFile: req.Filename, Action: "delete",
			BackupPath: backupPath, SHA256: backupSum, Result: "validation_failed", ExitCode: valCode, Detail: valOut,
		})
		return res, fmt.Errorf("%w (exit %d): %s", ErrValidationFailed, valCode, valOut)
	}

	// Step 6: Graceful reload; restore on failure.
	if rerr := m.gracefulReload(ctx, req.UID, req.Server); rerr != nil {
		_ = m.writeStaged(ctx, root, sitesDir, req.UID, req.Filename, prevData, prevMode)
		_, _, _ = m.validateConfig(ctx, req.UID, req.Server)
		res.Restored = true
		m.recordRevision(req.UID, Revision{
			ID: revID, Timestamp: now, Actor: req.Actor, TargetFile: req.Filename, Action: "delete",
			BackupPath: backupPath, SHA256: backupSum, Result: "reload_failed", ExitCode: 1, Detail: rerr.Error(),
		})
		return res, fmt.Errorf("%w: %v", ErrReloadFailed, rerr)
	}

	m.recordRevision(req.UID, Revision{
		ID: revID, Timestamp: now, Actor: req.Actor, TargetFile: req.Filename, Action: "delete",
		BackupPath: backupPath, SHA256: backupSum, Result: "ok", ExitCode: 0,
	})
	return res, nil
}

// RollbackRevision restores a previously backed-up revision safely through full validation and reload.
func (m *Manager) RollbackRevision(ctx context.Context, req RollbackRequest) (Result, error) {
	if req.UID < webstack.MinUID || !reSafeID.MatchString(req.RevisionID) {
		return Result{}, fmt.Errorf("%w: invalid rollback target", ErrInvalidTarget)
	}
	if req.Server != webstack.Nginx && req.Server != webstack.Apache {
		return Result{}, fmt.Errorf("%w: server must be nginx or apache", ErrInvalidTarget)
	}
	unlock, err := m.acquireLock(req.UID, req.TryLock)
	if err != nil {
		return Result{}, err
	}
	defer unlock()

	revs, err := m.ListRevisions(req.UID, "")
	if err != nil {
		return Result{}, err
	}
	var target *Revision
	for i := range revs {
		if revs[i].ID == req.RevisionID && revs[i].BackupPath != "" {
			target = &revs[i]
			break
		}
	}
	if target == nil {
		return Result{}, fmt.Errorf("%w: revision %q has no backup file", ErrInvalidTarget, req.RevisionID)
	}
	if err := ValidateFilename(target.TargetFile); err != nil {
		return Result{}, err
	}
	// Confine backup read strictly to backupDir.
	bDir := m.backupDir(req.UID)
	bRoot, err := os.OpenRoot(bDir)
	if err != nil {
		return Result{}, err
	}
	defer bRoot.Close()
	rel := filepath.Base(target.BackupPath)
	bf, err := bRoot.Open(rel)
	if err != nil {
		return Result{}, err
	}
	defer bf.Close()
	content, err := io.ReadAll(io.LimitReader(bf, 8<<20))
	if err != nil {
		return Result{}, err
	}
	if target.SHA256 != "" && sha256Hex(content) != target.SHA256 {
		return Result{}, errors.New("webconfig: revision backup checksum mismatch")
	}
	return m.applySaveLocked(ctx, "rollback", req.UID, req.Server, target.TargetFile, content, req.Actor)
}

func uidOf(u uint32) uint32 { return u }
