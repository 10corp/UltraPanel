package mtls

import (
	"context"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

func TestParseAndValidateEndpoints(t *testing.T) {
	validUnix := []string{
		DefaultAgentUnixEndpoint,
		"unix:///tmp/agent.sock",
	}
	for _, ep := range validUnix {
		p, ok, err := ParseUnixEndpoint(ep)
		if !ok || err != nil || p == "" {
			t.Fatalf("ParseUnixEndpoint(%q) = (%q, %v, %v), want valid unix path", ep, p, ok, err)
		}
		if err := ValidateDialEndpoint(ep); err != nil {
			t.Fatalf("ValidateDialEndpoint(%q): %v", ep, err)
		}
	}

	validTCP := []string{
		"web1.example.net:7443",
		"127.0.0.1:7443",
		"[::1]:7443",
	}
	for _, ep := range validTCP {
		if _, ok, err := ParseUnixEndpoint(ep); ok || err != nil {
			t.Fatalf("ParseUnixEndpoint(%q) should not treat TCP as unix", ep)
		}
		if err := ValidateDialEndpoint(ep); err != nil {
			t.Fatalf("ValidateDialEndpoint(%q): %v", ep, err)
		}
	}

	invalid := []string{
		"",
		"unix://",
		"unix://relative.sock",
		"unix:///run/ultrapanel-agent/",
		"unix:///run/../etc/passwd",
		"unix:///run/./agent.sock",
		"unix:///run//agent.sock",
		"unix:///run/bad\nsock",
		"unix:///run/bad?query",
		"unix:///" + strings.Repeat("a", 120) + ".sock",
		":7443",
		"web1.example.net",
		"web1.example.net:0",
		"web1.example.net:70000",
	}
	for _, ep := range invalid {
		if err := ValidateDialEndpoint(ep); err == nil {
			t.Fatalf("ValidateDialEndpoint(%q) expected error, got nil", ep)
		}
	}

	validUI := []string{
		DefaultAgentUnixEndpoint,
		"unix:///run/ultrapanel-agent/custom.sock",
		"web1.example.net:7443",
		"[::1]:7443",
	}
	for _, ep := range validUI {
		if err := ValidateUINodeEndpoint(ep); err != nil {
			t.Fatalf("ValidateUINodeEndpoint(%q): %v", ep, err)
		}
	}

	invalidUIUnix := []string{
		"unix:///run/dbus/system_bus_socket",
		"unix:///run/docker.sock",
		"unix:///tmp/agent.sock",
		"unix:///run/ultrapanel-agent",
		"unix:///run/ultrapanel-agent/",
		"unix:///run/ultrapanel-agent/nested/agent.sock",
		"unix:///run/ultrapanel-agent/../dbus/system_bus_socket",
		"unix:///run/ultrapanel-agent-evil/agent.sock",
	}
	for _, ep := range invalidUIUnix {
		if err := ValidateUINodeEndpoint(ep); err == nil {
			t.Fatalf("ValidateUINodeEndpoint(%q) expected rejection for out-of-scope UDS path", ep)
		}
	}
}

func TestListenAgentStaleSocketGuard(t *testing.T) {
	dir := t.TempDir()
	allowed := []uint32{uint32(os.Getuid())}

	// 1. Refuse to remove a symlink.
	symlinkPath := filepath.Join(dir, "symlink.sock")
	if err := os.Symlink("/etc/passwd", symlinkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenAgent("unix://"+symlinkPath, UDSOptions{AllowedUIDs: allowed}); err == nil {
		t.Fatal("expected symlink target to be rejected")
	}
	if fi, err := os.Lstat(symlinkPath); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink must remain untouched after rejection, got err=%v", err)
	}

	// 2. Refuse to remove a regular file.
	regPath := filepath.Join(dir, "regular.sock")
	if err := os.WriteFile(regPath, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenAgent("unix://"+regPath, UDSOptions{AllowedUIDs: allowed}); err == nil {
		t.Fatal("expected regular file target to be rejected")
	}
	if b, err := os.ReadFile(regPath); err != nil || string(b) != "keep" {
		t.Fatalf("regular file must remain untouched, got %q err=%v", string(b), err)
	}

	// 3. Refuse to remove a directory.
	dirPath := filepath.Join(dir, "dir.sock")
	if err := os.Mkdir(dirPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenAgent("unix://"+dirPath, UDSOptions{AllowedUIDs: allowed}); err == nil {
		t.Fatal("expected directory target to be rejected")
	}

	// 4. Stale Unix socket is unlinked cleanly and replaced.
	stalePath := filepath.Join(dir, "stale.sock")
	staleLis, err := net.ListenUnix("unix", &net.UnixAddr{Name: stalePath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	staleLis.SetUnlinkOnClose(false)
	_ = staleLis.Close()

	lis, err := ListenAgent("unix://"+stalePath, UDSOptions{AllowedUIDs: allowed})
	if err != nil {
		t.Fatalf("expected stale unix socket to be replaced cleanly: %v", err)
	}
	defer lis.Close()

	fi, err := os.Lstat(stalePath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode = %o, want 0660", fi.Mode().Perm())
	}
	parentInfo, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if parentInfo.Mode().Perm() != 0o750 {
		t.Fatalf("parent dir mode = %o, want 0750", parentInfo.Mode().Perm())
	}
}

func TestUDSMutualTLSAndSO_PEERCRED(t *testing.T) {
	ca := newCA(t)
	certDir := t.TempDir()
	nodeID := "11111111-1111-1111-1111-111111111111"
	nodeKP := ca.issue(t, certDir, "node", NodeID(nodeID), x509.ExtKeyUsageServerAuth)
	ctrlKP := ca.issue(t, certDir, "ctrl", ControlPlaneID, x509.ExtKeyUsageClientAuth)
	rogueKP := ca.issue(t, certDir, "rogue", NodeID("22222222-2222-2222-2222-222222222222"), x509.ExtKeyUsageClientAuth)

	newHealthServer := func(lis net.Listener) *grpc.Server {
		gs := grpc.NewServer(
			grpc.Creds(credentials.NewTLS(ServerConfig(nodeKP, ca.pool))),
			grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
				p, ok := peer.FromContext(ctx)
				if !ok {
					return nil, status.Error(codes.PermissionDenied, "missing peer")
				}
				ti, ok := p.AuthInfo.(credentials.TLSInfo)
				if !ok || !PeerHasID(ti.State, ControlPlaneID) {
					return nil, status.Error(codes.PermissionDenied, "caller is not control-plane")
				}
				return handler(ctx, req)
			}),
		)
		hs := health.NewServer()
		hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
		healthpb.RegisterHealthServer(gs, hs)
		go func() { _ = gs.Serve(lis) }()
		t.Cleanup(gs.Stop)
		return gs
	}

	t.Run("allowed_uid_and_spiffe_mtls", func(t *testing.T) {
		sockPath := filepath.Join(t.TempDir(), "sub", "agent.sock")
		lis, err := ListenAgent("unix://"+sockPath, UDSOptions{AllowedUIDs: []uint32{uint32(os.Getuid())}})
		if err != nil {
			t.Fatal(err)
		}
		defer lis.Close()
		newHealthServer(lis)

		cc, err := DialAgentGRPC("unix://"+sockPath, ClientConfig(ctrlKP, ca.pool, nodeID))
		if err != nil {
			t.Fatal(err)
		}
		defer cc.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := healthpb.NewHealthClient(cc).Check(ctx, &healthpb.HealthCheckRequest{})
		if err != nil {
			t.Fatalf("UDS mTLS health check failed: %v", err)
		}
		if resp.GetStatus() != healthpb.HealthCheckResponse_SERVING {
			t.Fatalf("status = %v, want SERVING", resp.GetStatus())
		}

		// SPIFFE server identity mismatch fails TLS verification over UDS.
		badTargetCC, err := DialAgentGRPC("unix://"+sockPath, ClientConfig(ctrlKP, ca.pool, "99999999-9999-9999-9999-999999999999"))
		if err != nil {
			t.Fatal(err)
		}
		defer badTargetCC.Close()
		ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel2()
		if _, err := healthpb.NewHealthClient(badTargetCC).Check(ctx2, &healthpb.HealthCheckRequest{}); err == nil {
			t.Fatal("expected SPIFFE server SAN mismatch over UDS to fail")
		}

		// Wrong client SPIFFE ID fails authorization over UDS.
		rogueCC, err := DialAgentGRPC("unix://"+sockPath, ClientConfig(rogueKP, ca.pool, nodeID))
		if err != nil {
			t.Fatal(err)
		}
		defer rogueCC.Close()
		ctx3, cancel3 := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel3()
		if _, err := healthpb.NewHealthClient(rogueCC).Check(ctx3, &healthpb.HealthCheckRequest{}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("expected PermissionDenied for non-control-plane SPIFFE ID, got %v", err)
		}
	})

	t.Run("peercred_rejects_unauthorized_uid", func(t *testing.T) {
		sockPath := filepath.Join(t.TempDir(), "agent.sock")
		rejected := make(chan uint32, 4)
		unauthorizedUID := uint32(os.Getuid()) + 12345
		lis, err := ListenAgent("unix://"+sockPath, UDSOptions{
			AllowedUIDs: []uint32{unauthorizedUID},
			OnReject: func(uid uint32, _ error) {
				rejected <- uid
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer lis.Close()
		newHealthServer(lis)

		cc, err := DialAgentGRPC("unix://"+sockPath, ClientConfig(ctrlKP, ca.pool, nodeID))
		if err != nil {
			t.Fatal(err)
		}
		defer cc.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err = healthpb.NewHealthClient(cc).Check(ctx, &healthpb.HealthCheckRequest{})
		if err == nil {
			t.Fatal("expected UDS call from disallowed UID to fail")
		}
		select {
		case gotUID := <-rejected:
			if gotUID != uint32(os.Getuid()) {
				t.Fatalf("OnReject uid = %d, want %d", gotUID, os.Getuid())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for SO_PEERCRED rejection hook")
		}
	})
}
