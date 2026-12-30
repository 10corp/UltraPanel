package transfer

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/10corp/ultrapanel/internal/mtls"
	"github.com/10corp/ultrapanel/internal/pkgacct"
	"github.com/10corp/ultrapanel/internal/restorepkg"
)

const maxWireHeaderBytes = 1 << 20

// MTLSConfig configures TLS 1.3 mutual authentication over UltraPanel's SPIFFE PKI.
type MTLSConfig struct {
	CAFile   string
	CertFile string
	KeyFile  string

	CAPool     *x509.CertPool   // optional preloaded CA pool (overrides CAFile)
	Reloadable *mtls.Reloadable // optional reloadable key pair (overrides CertFile/KeyFile)
	StaticCert *tls.Certificate // optional fixed key pair

	// AllowedPeerIDs pins accepted peer spiffe://ultrapanel/... URIs.
	// If empty, any leaf signed by the CA with a valid spiffe://ultrapanel/... URI SAN and EKU is accepted.
	AllowedPeerIDs []string
}

func resolveMTLS(cfg MTLSConfig) (*x509.CertPool, func() (*tls.Certificate, error), error) {
	pool := cfg.CAPool
	if pool == nil {
		if cfg.CAFile == "" {
			return nil, nil, errors.New("transfer: mtls CAFile or CAPool is required")
		}
		var err error
		pool, err = mtls.LoadCAPool(cfg.CAFile)
		if err != nil {
			return nil, nil, err
		}
	}

	var getCert func() (*tls.Certificate, error)
	switch {
	case cfg.StaticCert != nil:
		c := cfg.StaticCert
		getCert = func() (*tls.Certificate, error) { return c, nil }
	case cfg.Reloadable != nil:
		r := cfg.Reloadable
		getCert = func() (*tls.Certificate, error) {
			c := r.Certificate()
			if c == nil {
				return nil, errors.New("transfer: reloadable certificate is empty")
			}
			return c, nil
		}
	default:
		if cfg.CertFile == "" || cfg.KeyFile == "" {
			return nil, nil, errors.New("transfer: mtls CertFile/KeyFile or StaticCert is required")
		}
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("transfer: load mtls key pair: %w", err)
		}
		getCert = func() (*tls.Certificate, error) { return &cert, nil }
	}
	return pool, getCert, nil
}

func verifyMTLSConnection(roots *x509.CertPool, requiredEKU x509.ExtKeyUsage, allowed []string) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if cs.Version != tls.VersionTLS13 {
			return fmt.Errorf("transfer: tls version %x refused (TLS 1.3 required)", cs.Version)
		}
		if len(cs.PeerCertificates) == 0 {
			return errors.New("transfer: peer presented no certificate")
		}
		inter := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		leaf := cs.PeerCertificates[0]
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: inter,
			KeyUsages:     []x509.ExtKeyUsage{requiredEKU},
		}); err != nil {
			return fmt.Errorf("transfer: verify peer chain: %w", err)
		}
		id, err := mtls.SPIFFEID(leaf)
		if err != nil {
			return fmt.Errorf("transfer: %w", err)
		}
		if len(allowed) == 0 {
			return errors.New("transfer: AllowedPeerIDs must be non-empty")
		}
		if !slices.Contains(allowed, id) {
			return fmt.Errorf("transfer: unauthorized peer SPIFFE identity %q", id)
		}
		return nil
	}
}

// ServerTLSConfig builds a strict TLS 1.3 server config verifying client SPIFFE identity.
func ServerTLSConfig(cfg MTLSConfig) (*tls.Config, error) {
	if len(cfg.AllowedPeerIDs) == 0 {
		return nil, errors.New("transfer: ServerTLSConfig requires at least one AllowedPeerID")
	}
	roots, getCert, err := resolveMTLS(cfg)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAnyClientCert, // verified strictly by VerifyConnection (roots + EKU + SPIFFE)
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return getCert()
		},
		VerifyConnection: verifyMTLSConnection(roots, x509.ExtKeyUsageClientAuth, cfg.AllowedPeerIDs),
		NextProtos:       []string{DefaultALPN},
	}, nil
}

// ClientTLSConfig builds a strict TLS 1.3 client config verifying server SPIFFE identity.
func ClientTLSConfig(cfg MTLSConfig, serverSPIFFE ...string) (*tls.Config, error) {
	roots, getCert, err := resolveMTLS(cfg)
	if err != nil {
		return nil, err
	}
	allowed := cfg.AllowedPeerIDs
	if len(serverSPIFFE) > 0 && serverSPIFFE[0] != "" {
		allowed = serverSPIFFE
	}
	if len(allowed) == 0 {
		return nil, errors.New("transfer: ClientTLSConfig requires at least one AllowedPeerID or server SPIFFE URI")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return getCert()
		},
		// Hostname verification is replaced (not skipped) by full CA + EKU + SPIFFE verification.
		InsecureSkipVerify: true,
		VerifyConnection:   verifyMTLSConnection(roots, x509.ExtKeyUsageServerAuth, allowed),
		NextProtos:         []string{DefaultALPN},
	}, nil
}

type wireRequest struct {
	Op      string               `json:"op"` // push | pull
	Format  pkgacct.Compression  `json:"format,omitempty"`
	Account string               `json:"account,omitempty"`
	Restore RemoteRestoreOptions `json:"restore,omitempty"`
	Export  RemoteExportOptions  `json:"export,omitempty"`
}

type wireResponse struct {
	OK     bool                      `json:"ok"`
	Error  string                    `json:"error,omitempty"`
	Bytes  int64                     `json:"bytes,omitempty"`
	Report *restorepkg.RestoreReport `json:"report,omitempty"`
}

func readJSONLine(br *bufio.Reader, dst any) error {
	line, err := br.ReadSlice('\n')
	if err != nil {
		return err
	}
	if len(line) > maxWireHeaderBytes {
		return errors.New("transfer: wire header too large")
	}
	return json.Unmarshal(line, dst)
}

func writeJSONLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

func watchConnContext(ctx context.Context, conn net.Conn) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()
	return func() { close(done) }
}

// PushOverMTLS dials addr over TLS 1.3 mTLS and streams a .tar.zst pkgacct bundle directly
// over the encrypted socket into the destination Server's restorepkg pipeline.
func PushOverMTLS(ctx context.Context, addr string, tlscfg MTLSConfig, expectedServerSPIFFE string, exp *pkgacct.Exporter, m pkgacct.Manifest, ropts RemoteRestoreOptions, opts ...Options) (Result, error) {
	start := time.Now()
	tcfg, err := ClientTLSConfig(tlscfg, expectedServerSPIFFE)
	if err != nil {
		return Result{}, err
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 15 * time.Second},
		Config:    tcfg,
	}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Result{}, fmt.Errorf("transfer: dial mTLS %s: %w", addr, err)
	}
	conn := rawConn.(*tls.Conn)
	defer func() { _ = conn.Close() }()
	stopWatch := watchConnContext(ctx, conn)
	defer stopWatch()

	o := firstOpt(opts)
	req := wireRequest{Op: "push", Format: o.compression(), Restore: ropts}
	if err := writeJSONLine(conn, req); err != nil {
		return Result{}, fmt.Errorf("transfer: write mTLS request: %w", err)
	}

	cs, sent, sendErr := PkgAcct(ctx, exp, m, conn, o)
	if cerr := conn.CloseWrite(); cerr != nil && sendErr == nil {
		sendErr = cerr
	}

	var resp wireResponse
	br := bufio.NewReaderSize(conn, 64<<10)
	if rerr := readJSONLine(br, &resp); rerr != nil {
		if sendErr != nil {
			return Result{}, sendErr
		}
		return Result{}, fmt.Errorf("transfer: read mTLS response: %w", rerr)
	}
	if !resp.OK {
		return Result{}, fmt.Errorf("transfer: destination rejected push: %s", resp.Error)
	}
	if sendErr != nil {
		return Result{}, sendErr
	}
	var rep restorepkg.RestoreReport
	if resp.Report != nil {
		rep = *resp.Report
	}
	return Result{
		Mode:          ModeMTLS,
		Format:        o.compression(),
		BytesSent:     sent,
		BytesReceived: resp.Bytes,
		Duration:      time.Since(start),
		Checksums:     cs,
		Report:        rep,
	}, nil
}

// PullOverMTLS dials a source Server over TLS 1.3 mTLS and streams the exported .tar.zst
// account bundle straight through restorepkg.Restore without touching disk for an archive.
func PullOverMTLS(ctx context.Context, addr string, tlscfg MTLSConfig, expectedServerSPIFFE string, accountRef string, expOpts RemoteExportOptions, ropts restorepkg.Options, opts ...Options) (Result, error) {
	start := time.Now()
	accountRef = strings.TrimSpace(accountRef)
	if !reSafeAcctRef.MatchString(accountRef) {
		return Result{}, fmt.Errorf("transfer: invalid remote account ref %q", accountRef)
	}
	tcfg, err := ClientTLSConfig(tlscfg, expectedServerSPIFFE)
	if err != nil {
		return Result{}, err
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 15 * time.Second},
		Config:    tcfg,
	}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Result{}, fmt.Errorf("transfer: dial mTLS %s: %w", addr, err)
	}
	conn := rawConn.(*tls.Conn)
	defer func() { _ = conn.Close() }()
	stopWatch := watchConnContext(ctx, conn)
	defer stopWatch()

	o := firstOpt(opts)
	req := wireRequest{Op: "pull", Format: o.compression(), Account: accountRef, Export: expOpts}
	if err := writeJSONLine(conn, req); err != nil {
		return Result{}, fmt.Errorf("transfer: write mTLS pull request: %w", err)
	}
	_ = conn.CloseWrite()

	// Wrap conn ONCE in br so zero buffered tar.zst bytes following the ack line are lost.
	br := bufio.NewReaderSize(conn, 128<<10)
	var ack wireResponse
	if err := readJSONLine(br, &ack); err != nil {
		return Result{}, fmt.Errorf("transfer: read mTLS pull ack: %w", err)
	}
	if !ack.OK {
		return Result{}, fmt.Errorf("transfer: source rejected pull: %s", ack.Error)
	}

	rep, recvd, err := RestorePkg(ctx, br, ropts, o)
	if err != nil {
		return Result{}, err
	}
	return Result{
		Mode:          ModeMTLS,
		Format:        o.compression(),
		BytesReceived: recvd,
		Duration:      time.Since(start),
		Report:        rep,
	}, nil
}

// Server accepts authenticated TLS 1.3 mTLS connections for direct Push and/or Pull transfers.
type Server struct {
	TLS     MTLSConfig
	OnPush  func(ctx context.Context, req RemoteRestoreOptions) (restorepkg.Options, error)
	OnPull  func(ctx context.Context, accountRef string, req RemoteExportOptions) (*pkgacct.Exporter, pkgacct.Manifest, error)
	Options Options
}

// ListenAndServe binds addr on TCP and serves mTLS streams until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Serve accepts connections from ln wrapped in TLS 1.3 mTLS until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	tcfg, err := ServerTLSConfig(s.TLS)
	if err != nil {
		_ = ln.Close()
		return err
	}
	tlsLn := tls.NewListener(ln, tcfg)
	var wg sync.WaitGroup
	go func() {
		<-ctx.Done()
		_ = tlsLn.Close()
	}()

	for {
		conn, err := tlsLn.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			s.serveConn(ctx, c)
		}(conn)
	}
}

func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	stopWatch := watchConnContext(ctx, conn)
	defer stopWatch()

	if tc, ok := conn.(*tls.Conn); ok {
		if err := tc.HandshakeContext(ctx); err != nil {
			return
		}
	}

	br := bufio.NewReaderSize(conn, 128<<10)
	var req wireRequest
	if err := readJSONLine(br, &req); err != nil {
		_ = writeJSONLine(conn, wireResponse{OK: false, Error: err.Error()})
		return
	}

	switch req.Op {
	case "push":
		if s.OnPush == nil {
			_ = writeJSONLine(conn, wireResponse{OK: false, Error: "push receiver not enabled"})
			return
		}
		ropts, err := s.OnPush(ctx, req.Restore)
		if err != nil {
			_ = writeJSONLine(conn, wireResponse{OK: false, Error: err.Error()})
			return
		}
		rep, n, err := RestorePkg(ctx, br, ropts, Options{OnProgress: s.Options.OnProgress})
		if err != nil {
			_ = writeJSONLine(conn, wireResponse{OK: false, Error: err.Error(), Bytes: n})
			return
		}
		_ = writeJSONLine(conn, wireResponse{OK: true, Bytes: n, Report: &rep})

	case "pull":
		if s.OnPull == nil {
			_ = writeJSONLine(conn, wireResponse{OK: false, Error: "pull exporter not enabled"})
			return
		}
		if !reSafeAcctRef.MatchString(strings.TrimSpace(req.Account)) {
			_ = writeJSONLine(conn, wireResponse{OK: false, Error: "invalid account reference"})
			return
		}
		exp, m, err := s.OnPull(ctx, req.Account, req.Export)
		if err != nil {
			_ = writeJSONLine(conn, wireResponse{OK: false, Error: err.Error()})
			return
		}
		if err := writeJSONLine(conn, wireResponse{OK: true}); err != nil {
			return
		}
		opt := s.Options
		if req.Format != "" {
			opt.Format = req.Format
		}
		if _, _, err := PkgAcct(ctx, exp, m, conn, opt); err != nil {
			return
		}
		if tc, ok := conn.(*tls.Conn); ok {
			_ = tc.CloseWrite()
		}

	default:
		_ = writeJSONLine(conn, wireResponse{OK: false, Error: fmt.Sprintf("unknown transfer op %q", req.Op)})
	}
}
