package mtls

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const (
	// DefaultAgentUnixDir is the sole directory permitted for UI-submitted UDS node endpoints.
	DefaultAgentUnixDir = "/run/ultrapanel-agent"

	// DefaultAgentUnixEndpoint is the canonical single-node UDS endpoint for panel-agent.
	DefaultAgentUnixEndpoint = "unix://" + DefaultAgentUnixDir + "/agent.sock"

	// maxUnixPathLen matches Linux sockaddr_un.sun_path limit minus NUL terminator.
	maxUnixPathLen = 107
)

// UDSOptions configures Unix domain socket permissions and peer credential enforcement.
type UDSOptions struct {
	// AllowedUIDs overrides the permitted SO_PEERCRED UIDs. When empty,
	// DefaultAllowedAgentUIDs() is resolved (UID 0 and the "ultrapanel" user UID; fail-closed).
	AllowedUIDs []uint32
	// GroupName sets group ownership on the socket directory and socket file when running as root.
	// Defaults to "ultrapanel".
	GroupName string
	// DirMode overrides the socket parent directory permissions (defaults to 0o750).
	DirMode os.FileMode
	// FileMode overrides the socket file permissions (defaults to 0o660).
	FileMode os.FileMode
	// OnReject is an optional hook called when an unauthorized SO_PEERCRED connection is dropped.
	OnReject func(uid uint32, err error)
}

// ParseUnixEndpoint reports whether raw is a unix:// endpoint and validates its canonical socket path.
func ParseUnixEndpoint(raw string) (sockPath string, isUnix bool, err error) {
	if !strings.HasPrefix(raw, "unix://") {
		return "", false, nil
	}
	p := strings.TrimPrefix(raw, "unix://")
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", true, fmt.Errorf("mtls: unix socket endpoint must use an absolute path: %q", raw)
	}
	if strings.HasSuffix(p, "/") {
		return "", true, fmt.Errorf("mtls: unix socket endpoint must not end with '/': %q", raw)
	}
	if len(p) > maxUnixPathLen {
		return "", true, fmt.Errorf("mtls: unix socket path exceeds %d bytes", maxUnixPathLen)
	}
	for _, r := range p {
		if r == 0 || r == '\\' || r == '?' || r == '#' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", true, fmt.Errorf("mtls: unix socket endpoint contains disallowed character: %q", raw)
		}
	}
	if path.Clean(p) != p {
		return "", true, fmt.Errorf("mtls: unix socket endpoint must be canonical (no '.' or '..' or '//'): %q", raw)
	}
	return p, true, nil
}

// ValidateDialEndpoint validates a node gRPC endpoint accepted from operators or configuration:
// either a canonical unix:///... socket path or a TCP host:port with a valid port (1..65535).
func ValidateDialEndpoint(raw string) error {
	if _, isUnix, err := ParseUnixEndpoint(raw); isUnix {
		return err
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil || host == "" || !validTCPPort(port) {
		return fmt.Errorf("mtls: invalid agent endpoint %q", raw)
	}
	return nil
}

// ValidateUINodeEndpoint restricts UI-submitted unix:// endpoints strictly to socket files directly
// inside DefaultAgentUnixDir (/run/ultrapanel-agent/), while allowing canonical TCP host:port endpoints.
func ValidateUINodeEndpoint(raw string) error {
	sockPath, isUnix, err := ParseUnixEndpoint(raw)
	if isUnix {
		if err != nil {
			return err
		}
		if path.Dir(sockPath) != DefaultAgentUnixDir {
			return fmt.Errorf("mtls: UI unix endpoint must reside under %s/: %q", DefaultAgentUnixDir, raw)
		}
		return nil
	}
	return ValidateDialEndpoint(raw)
}

func validTCPPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

// DefaultAllowedAgentUIDs returns UID 0 and the resolved "ultrapanel" user UID.
// It fails closed if the "ultrapanel" account cannot be resolved.
func DefaultAllowedAgentUIDs() ([]uint32, error) {
	u, err := user.Lookup("ultrapanel")
	if err != nil {
		return nil, fmt.Errorf("mtls: fail-closed UDS peer check cannot resolve user ultrapanel: %w", err)
	}
	uid64, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("mtls: invalid ultrapanel uid %q: %w", u.Uid, err)
	}
	return []uint32{0, uint32(uid64)}, nil
}

func lookupGID(groupName string) (int, error) {
	g, err := user.LookupGroup(groupName)
	if err != nil {
		return 0, fmt.Errorf("mtls: resolve group %q: %w", groupName, err)
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return 0, fmt.Errorf("mtls: invalid gid %q for %q: %w", g.Gid, groupName, err)
	}
	return gid, nil
}

// ListenAgent binds either a TCP listener or a hardened Unix domain socket listener
// (for unix:///... endpoints) with stale-socket type verification and SO_PEERCRED UID filtering.
func ListenAgent(listenAddr string, opts UDSOptions) (net.Listener, error) {
	sockPath, isUnix, err := ParseUnixEndpoint(listenAddr)
	if err != nil {
		return nil, err
	}
	if !isUnix {
		return net.Listen("tcp", listenAddr)
	}

	allowedUIDs := opts.AllowedUIDs
	if len(allowedUIDs) == 0 {
		allowedUIDs, err = DefaultAllowedAgentUIDs()
		if err != nil {
			return nil, err
		}
	}
	allowedSet := make(map[uint32]bool, len(allowedUIDs))
	for _, uid := range allowedUIDs {
		allowedSet[uid] = true
	}

	groupName := opts.GroupName
	if groupName == "" {
		groupName = "ultrapanel"
	}
	dirMode := opts.DirMode
	if dirMode == 0 {
		dirMode = 0o750
	}
	fileMode := opts.FileMode
	if fileMode == 0 {
		fileMode = 0o660
	}

	var gid int
	needChown := os.Geteuid() == 0 && groupName != ""
	if needChown {
		gid, err = lookupGID(groupName)
		if err != nil {
			return nil, err
		}
	}

	dir := filepath.Dir(sockPath)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return nil, fmt.Errorf("mtls: create unix socket directory %s: %w", dir, err)
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("mtls: lstat unix socket directory %s: %w", dir, err)
	}
	if !dirInfo.IsDir() {
		return nil, fmt.Errorf("mtls: socket parent %s is not a directory (mode %s)", dir, dirInfo.Mode())
	}
	if err := os.Chmod(dir, dirMode); err != nil {
		return nil, fmt.Errorf("mtls: chmod unix socket directory %s: %w", dir, err)
	}
	if needChown {
		if err := os.Chown(dir, 0, gid); err != nil {
			return nil, fmt.Errorf("mtls: chown unix socket directory %s: %w", dir, err)
		}
	}

	// Only unlink a stale entry if Lstat confirms it is strictly a Unix socket.
	if fi, err := os.Lstat(sockPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("mtls: refusing to remove symlink at unix socket path %s", sockPath)
		}
		if fi.Mode()&os.ModeType != os.ModeSocket {
			return nil, fmt.Errorf("mtls: refusing to remove non-socket path %s (mode %s)", sockPath, fi.Mode())
		}
		if err := os.Remove(sockPath); err != nil {
			return nil, fmt.Errorf("mtls: remove stale socket %s: %w", sockPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("mtls: lstat socket %s: %w", sockPath, err)
	}

	ul, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, fileMode); err != nil {
		_ = ul.Close()
		return nil, fmt.Errorf("mtls: chmod socket %s: %w", sockPath, err)
	}
	if needChown {
		if err := os.Chown(sockPath, 0, gid); err != nil {
			_ = ul.Close()
			return nil, fmt.Errorf("mtls: chown socket %s: %w", sockPath, err)
		}
	}

	return &peerCredListener{
		UnixListener: ul,
		allowedUIDs:  allowedSet,
		onReject:     opts.OnReject,
	}, nil
}

// DialAgentGRPC dials either a TCP host:port or a unix:///... socket while enforcing
// identical TLS 1.3 SPIFFE mutual authentication over both transports.
func DialAgentGRPC(endpoint string, tlsCfg *tls.Config, opts ...grpc.DialOption) (*grpc.ClientConn, error) {
	if tlsCfg == nil {
		return nil, errors.New("mtls: nil TLS config")
	}
	sockPath, isUnix, err := ParseUnixEndpoint(endpoint)
	if err != nil {
		return nil, err
	}

	target := "passthrough:///" + endpoint
	dialOpts := make([]grpc.DialOption, 0, len(opts)+3)
	if isUnix {
		// Use a valid HTTP/2 :authority and override the network transport with the Unix socket.
		target = "passthrough:///ultrapanel-agent.local"
		dialOpts = append(dialOpts,
			grpc.WithAuthority("ultrapanel-agent.local"),
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			}),
		)
	}
	dialOpts = append(dialOpts, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	dialOpts = append(dialOpts, opts...)
	return grpc.NewClient(target, dialOpts...)
}

type peerCredListener struct {
	*net.UnixListener
	allowedUIDs map[uint32]bool
	onReject    func(uid uint32, err error)
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		c, err := l.UnixListener.AcceptUnix()
		if err != nil {
			return nil, err
		}
		uid, err := unixPeerUID(c)
		if err != nil || !l.allowedUIDs[uid] {
			_ = c.Close()
			if l.onReject != nil {
				l.onReject(uid, err)
			}
			// Continue accepting so an unauthorized local connection cannot stop gRPC Serve.
			continue
		}
		return c, nil
	}
}
