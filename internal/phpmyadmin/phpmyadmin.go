// Package phpmyadmin manages ephemeral, isolated rootless Podman phpMyAdmin
// containers with single-use SSO tokens scoped strictly to one tenant's t<uid>_ schemas.
package phpmyadmin

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/10corp/ultrapanel/internal/webstack"
)

const (
	// DefaultImage is the official rootless-compatible phpMyAdmin image.
	DefaultImage = "docker.io/phpmyadmin/phpmyadmin:5.2-apache"
	// DefaultTTL bounds how long an ephemeral phpMyAdmin container may stay alive.
	DefaultTTL = 30 * time.Minute
	// MaxTTL caps requested ephemeral session lifetime.
	MaxTTL = 120 * time.Minute
	// BasePort..BasePort+PortSpan-1 is the per-tenant loopback port range for ephemeral containers.
	BasePort = 30000
	PortSpan = 2000
)

// SignonScript is the embedded single-use SSO handler mounted read-only into the container.
//
//go:embed signon.php
var SignonScript []byte

var (
	// ErrInvalidTarget rejects invalid UIDs, database names outside t<uid>_, or unsafe hosts.
	ErrInvalidTarget = errors.New("phpmyadmin: invalid tenant target")
	reDBName         = regexp.MustCompile(`^t[0-9]+_[a-z0-9_]{1,48}$`)
)

// Session tracks one active ephemeral phpMyAdmin container for a tenant.
type Session struct {
	UID           uint32    `json:"uid"`
	ContainerName string    `json:"container_name"`
	Port          uint32    `json:"port"`
	Token         string    `json:"-"`
	EphemeralUser string    `json:"ephemeral_user"`
	Database      string    `json:"database,omitempty"`
	URL           string    `json:"url"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// LaunchRequest starts (or replaces) an ephemeral phpMyAdmin container for one tenant.
type LaunchRequest struct {
	UID       uint32
	Database  string // optional; must begin with t<uid>_ if set
	Host      string // public hostname for SSO redirect URL
	TTL       time.Duration
	Password  string   // ephemeral MySQL password; generated if empty
	Databases []string // optional explicit list of tenant schemas for grant provisioning
}

// ContainerName returns the deterministic rootless container name for uid.
func ContainerName(uid uint32) string { return fmt.Sprintf("up-pma-%d", uid) }

// PortForUID returns the deterministic loopback port for a tenant's ephemeral phpMyAdmin container.
func PortForUID(uid uint32) uint32 {
	if uid < webstack.MinUID {
		return BasePort
	}
	return BasePort + ((uid - webstack.MinUID) % PortSpan)
}

// ValidateDatabase checks that db belongs strictly to the tenant identified by uid.
func ValidateDatabase(uid uint32, db string) error {
	if uid < webstack.MinUID {
		return ErrInvalidTarget
	}
	if db == "" {
		return nil
	}
	prefix := fmt.Sprintf("t%d_", uid)
	if !reDBName.MatchString(db) || !strings.HasPrefix(db, prefix) {
		return fmt.Errorf("%w: database %q does not belong to tenant t%d", ErrInvalidTarget, db, uid)
	}
	return nil
}

// RenderConfig writes phpMyAdmin's config.user.inc.php enabling Signon auth over Unix socket only.
func RenderConfig(blowfishSecret string) []byte {
	return []byte(fmt.Sprintf(`<?php
// Written by panel-agent. Changes here are lost.
$cfg['blowfish_secret'] = '%s';
$cfg['Servers'][1]['auth_type'] = 'signon';
$cfg['Servers'][1]['SignonSession'] = 'SignonSession';
$cfg['Servers'][1]['SignonURL'] = 'signon.php';
$cfg['Servers'][1]['LogoutURL'] = 'signon.php';
$cfg['Servers'][1]['host'] = 'localhost';
$cfg['Servers'][1]['socket'] = '/run/mysqld/mysqld.sock';
$cfg['Servers'][1]['AllowNoPassword'] = false;
$cfg['ShowCreateDb'] = false;
$cfg['AllowArbitraryServer'] = false;
$cfg['LoginCookieValidity'] = 1800;
$cfg['TempDir'] = '/tmp';
`, blowfishSecret))
}

// Manager launches, inspects, stops, and reaps ephemeral rootless phpMyAdmin containers.
type Manager struct {
	RunBaseDir  string // default /run/ultrapanel/pma
	MySQLSocket string // default /run/mysqld/mysqld.sock
	Image       string // default DefaultImage
	DryRun      bool

	Command func(ctx context.Context, name string, args ...string) *exec.Cmd
	Now     func() time.Time

	mu       sync.Mutex
	sessions map[uint32]Session
}

func (m *Manager) defaults() (runBase, sock, img string) {
	runBase = m.RunBaseDir
	if runBase == "" {
		runBase = "/run/ultrapanel/pma"
	}
	sock = m.MySQLSocket
	if sock == "" {
		sock = "/run/mysqld/mysqld.sock"
	}
	img = m.Image
	if img == "" {
		img = DefaultImage
	}
	return runBase, sock, img
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now().UTC()
}

func (m *Manager) execCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	if m.DryRun {
		return nil, nil
	}
	var cmd *exec.Cmd
	if m.Command != nil {
		cmd = m.Command(ctx, name, args...)
	} else {
		cmd = exec.CommandContext(ctx, name, args...)
	}
	return cmd.CombinedOutput()
}

// PodmanRunArgs constructs the hardened rootless Podman argv array (zero sh -c).
func PodmanRunArgs(uid uint32, port uint32, image, mysqlSockDir, tenantRunDir, cfgFile, signonFile string) []string {
	user := fmt.Sprintf("t%d", uid)
	return []string{
		"runuser", "-u", user, "--", "env",
		fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", uid),
		"podman", "run", "-d", "--rm", "--replace",
		"--name", ContainerName(uid),
		"--network=pasta:--no-map-gw",
		"--publish", fmt.Sprintf("127.0.0.1:%d:80", port),
		"--read-only",
		"--security-opt=no-new-privileges",
		"--cap-drop=ALL",
		"--memory=256m",
		"--pids-limit=64",
		"--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=32m",
		"--tmpfs", "/var/run:rw,nosuid,nodev,size=8m",
		"--tmpfs", "/sessions:rw,nosuid,nodev,size=16m",
		"--volume", mysqlSockDir + ":/run/mysqld:ro",
		"--volume", tenantRunDir + ":/run/ultrapanel/pma:rw",
		"--volume", cfgFile + ":/etc/phpmyadmin/config.user.inc.php:ro",
		"--volume", signonFile + ":/var/www/html/signon.php:ro",
		image,
	}
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Launch writes a single-use SSO token and config, starts an ephemeral rootless
// phpMyAdmin container for the tenant, and returns its SSO session metadata.
func (m *Manager) Launch(ctx context.Context, req LaunchRequest) (Session, string, error) {
	if req.UID < webstack.MinUID {
		return Session{}, "", ErrInvalidTarget
	}
	if err := ValidateDatabase(req.UID, req.Database); err != nil {
		return Session{}, "", err
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if ttl > MaxTTL {
		ttl = MaxTTL
	}

	runBase, sock, img := m.defaults()
	tenantDir := filepath.Join(runBase, fmt.Sprintf("t%d", req.UID))
	cfgDir := filepath.Join(runBase, fmt.Sprintf("t%d-cfg", req.UID))
	if err := os.MkdirAll(tenantDir, 0o750); err != nil {
		return Session{}, "", err
	}
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		return Session{}, "", err
	}

	tok, err := randomToken(32)
	if err != nil {
		return Session{}, "", err
	}
	userSuffix, err := randomHex(3)
	if err != nil {
		return Session{}, "", err
	}
	blowfish, err := randomHex(16)
	if err != nil {
		return Session{}, "", err
	}
	ephemeralPW := req.Password
	if ephemeralPW == "" {
		ephemeralPW, err = randomToken(24)
		if err != nil {
			return Session{}, "", err
		}
	}
	ephemeralUser := fmt.Sprintf("t%d_pma%s", req.UID, userSuffix)

	now := m.now()
	exp := now.Add(ttl)

	tokenPayload, err := json.Marshal(struct {
		User      string `json:"user"`
		Password  string `json:"password"`
		Database  string `json:"database,omitempty"`
		ExpiresAt int64  `json:"expires_at"`
	}{
		User:      ephemeralUser,
		Password:  ephemeralPW,
		Database:  req.Database,
		ExpiresAt: now.Add(60 * time.Second).Unix(),
	})
	if err != nil {
		return Session{}, "", err
	}

	cfgFile := filepath.Join(cfgDir, "config.user.inc.php")
	signonFile := filepath.Join(cfgDir, "signon.php")
	tokenFile := filepath.Join(tenantDir, tok)

	if err := os.WriteFile(cfgFile, RenderConfig(blowfish), 0o640); err != nil {
		return Session{}, "", err
	}
	if err := os.WriteFile(signonFile, SignonScript, 0o644); err != nil {
		return Session{}, "", err
	}
	if err := os.WriteFile(tokenFile, tokenPayload, 0o640); err != nil {
		return Session{}, "", err
	}

	if req.UID < webstack.MinUID || req.UID-webstack.MinUID >= PortSpan {
		return Session{}, "", fmt.Errorf("%w: uid %d exceeds non-overlapping phpMyAdmin port range (%d..%d)", ErrInvalidTarget, req.UID, webstack.MinUID, webstack.MinUID+PortSpan-1)
	}
	port := PortForUID(req.UID)
	argv := PodmanRunArgs(req.UID, port, img, filepath.Dir(sock), tenantDir, cfgFile, signonFile)
	if out, err := m.execCmd(ctx, argv[0], argv[1:]...); err != nil {
		_ = os.Remove(tokenFile)
		return Session{}, "", fmt.Errorf("phpmyadmin start container: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	host := strings.TrimSpace(req.Host)
	if host == "" {
		host = "127.0.0.1"
	} else if !webstack.ValidDomain(host) {
		if _, err := netip.ParseAddr(host); err != nil {
			_ = os.Remove(tokenFile)
			return Session{}, "", fmt.Errorf("%w: invalid redirect host %q", ErrInvalidTarget, host)
		}
	}
	ssoURL := fmt.Sprintf("https://%s:2083/pma/t%d/signon.php?ultrapanel_sso=%s", host, req.UID, tok)

	sess := Session{
		UID:           req.UID,
		ContainerName: ContainerName(req.UID),
		Port:          port,
		Token:         tok,
		EphemeralUser: ephemeralUser,
		Database:      req.Database,
		URL:           ssoURL,
		CreatedAt:     now,
		ExpiresAt:     exp,
	}

	m.mu.Lock()
	if m.sessions == nil {
		m.sessions = map[uint32]Session{}
	}
	m.sessions[req.UID] = sess
	m.mu.Unlock()
	return sess, ephemeralPW, nil
}

// Status returns the active session for uid, if any and not yet expired.
func (m *Manager) Status(uid uint32) (Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[uid]
	if !ok || m.now().After(s.ExpiresAt) {
		return Session{}, false
	}
	return s, true
}

// Stop terminates the tenant's ephemeral container and wipes its temporary SSO files.
func (m *Manager) Stop(ctx context.Context, uid uint32) (ephemeralUser string, err error) {
	if uid < webstack.MinUID {
		return "", ErrInvalidTarget
	}
	m.mu.Lock()
	prev, ok := m.sessions[uid]
	delete(m.sessions, uid)
	m.mu.Unlock()
	if ok {
		ephemeralUser = prev.EphemeralUser
	}

	user := fmt.Sprintf("t%d", uid)
	_, _ = m.execCmd(ctx, "runuser", "-u", user, "--", "env",
		fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", uid),
		"podman", "stop", "-t", "5", ContainerName(uid))

	runBase, _, _ := m.defaults()
	_ = os.RemoveAll(filepath.Join(runBase, fmt.Sprintf("t%d", uid)))
	_ = os.RemoveAll(filepath.Join(runBase, fmt.Sprintf("t%d-cfg", uid)))
	return ephemeralUser, nil
}

// CleanupExpired stops all ephemeral containers past their TTL and returns their ephemeral DB usernames.
func (m *Manager) CleanupExpired(ctx context.Context) []struct {
	UID  uint32
	User string
} {
	now := m.now()
	var expired []uint32
	m.mu.Lock()
	for uid, s := range m.sessions {
		if now.After(s.ExpiresAt) {
			expired = append(expired, uid)
		}
	}
	m.mu.Unlock()

	var dropped []struct {
		UID  uint32
		User string
	}
	for _, uid := range expired {
		if u, err := m.Stop(ctx, uid); err == nil {
			dropped = append(dropped, struct {
				UID  uint32
				User string
			}{UID: uid, User: u})
		}
	}
	return dropped
}
