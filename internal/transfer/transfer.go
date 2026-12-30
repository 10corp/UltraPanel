// Package transfer streams UltraPanel account bundles (.tar.zst by default) between a
// source server and a destination server directly over an io.Pipe, SSH pipe, or mTLS pipe
// without writing a full archive to local disk on either side.
package transfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/10corp/ultrapanel/internal/pkgacct"
	"github.com/10corp/ultrapanel/internal/restorepkg"
)

const (
	// DefaultALPN identifies UltraPanel TLS 1.3 account-transfer streams.
	DefaultALPN = "ultrapanel-transfer/1"
)

// Mode identifies how the compressed account stream moved between nodes.
type Mode string

const (
	ModePipe Mode = "pipe"
	ModeSSH  Mode = "ssh"
	ModeMTLS Mode = "mtls"
)

// Options tunes streaming compression and progress callbacks across all transports.
type Options struct {
	Format     pkgacct.Compression // empty defaults to pkgacct.CompressionZstd (.tar.zst)
	ZstdLevel  zstd.EncoderLevel   // zero defaults to zstd.SpeedDefault
	OnProgress func(bytesTransferred int64)
}

func (o Options) compression() pkgacct.Compression {
	if o.Format == "" {
		return pkgacct.CompressionZstd
	}
	return o.Format
}

// RemoteRestoreOptions parameterizes how destination restorepkg rebuilds a streamed account.
type RemoteRestoreOptions struct {
	Username        string `json:"username,omitempty"`
	Email           string `json:"email,omitempty"`
	Plan            string `json:"plan,omitempty"`
	Node            string `json:"node,omitempty"`
	Reseller        string `json:"reseller,omitempty"`
	HomeRoot        string `json:"home_root,omitempty"`
	MySQLSocket     string `json:"mysql_socket,omitempty"`
	MySQLUser       string `json:"mysql_user,omitempty"`
	Chown           *bool  `json:"chown,omitempty"`
	VerifyChecksums *bool  `json:"verify_checksums,omitempty"`
	DryRun          bool   `json:"dry_run,omitempty"`
}

// RemoteExportOptions tunes source pkgacct invocation during pull transfers.
type RemoteExportOptions struct {
	HomeRoot            string `json:"home_root,omitempty"`
	MySQLSocket         string `json:"mysql_socket,omitempty"`
	MySQLUser           string `json:"mysql_user,omitempty"`
	IncludePasswordHash *bool  `json:"include_password_hash,omitempty"`
}

// Result summarizes a completed zero-disk streaming transfer.
type Result struct {
	Mode          Mode                     `json:"mode"`
	Format        pkgacct.Compression      `json:"format"`
	BytesSent     int64                    `json:"bytes_sent,omitempty"`
	BytesReceived int64                    `json:"bytes_received,omitempty"`
	Duration      time.Duration            `json:"duration"`
	Checksums     pkgacct.Checksums        `json:"checksums,omitempty"`
	Report        restorepkg.RestoreReport `json:"report"`
}

type countingWriter struct {
	w        io.Writer
	n        atomic.Int64
	progress func(int64)
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	if n > 0 {
		total := cw.n.Add(int64(n))
		if cw.progress != nil {
			cw.progress(total)
		}
	}
	return n, err
}

type countingReader struct {
	r        io.Reader
	n        atomic.Int64
	progress func(int64)
}

func (cr *countingReader) Read(p []byte) (int, error) {
	n, err := cr.r.Read(p)
	if n > 0 {
		total := cr.n.Add(int64(n))
		if cr.progress != nil {
			cr.progress(total)
		}
	}
	return n, err
}

func firstOpt(opts []Options) Options {
	if len(opts) > 0 {
		return opts[0]
	}
	return Options{}
}

// PkgAcct encodes m + home files + MySQL dumps via exp directly into wire writer w
// using Zstandard (.tar.zst) compression by default without writing any archive to disk.
func PkgAcct(ctx context.Context, exp *pkgacct.Exporter, m pkgacct.Manifest, w io.Writer, opts ...Options) (pkgacct.Checksums, int64, error) {
	if exp == nil {
		return pkgacct.Checksums{}, 0, errors.New("transfer: pkgacct exporter is nil")
	}
	o := firstOpt(opts)
	expCopy := *exp
	if expCopy.Compression == "" || o.Format != "" {
		expCopy.Compression = o.compression()
	}
	if o.ZstdLevel != 0 {
		expCopy.ZstdLevel = o.ZstdLevel
	}
	cw := &countingWriter{w: w, progress: o.OnProgress}
	cs, err := expCopy.Export(ctx, m, cw)
	return cs, cw.n.Load(), err
}

// RestorePkg consumes a streamed .tar.zst (or .tar.gz/.tar) bundle directly from wire reader r
// into restorepkg.Restore without staging a full archive file on disk.
func RestorePkg(ctx context.Context, r io.Reader, ropts restorepkg.Options, opts ...Options) (restorepkg.RestoreReport, int64, error) {
	o := firstOpt(opts)
	cr := &countingReader{r: r, progress: o.OnProgress}
	rep, err := restorepkg.Restore(ctx, cr, ropts)
	return rep, cr.n.Load(), err
}

// StreamPipe wires PkgAcct directly into RestorePkg concurrently through an unbuffered
// in-memory io.Pipe() with zero temporary archive files on disk.
func StreamPipe(ctx context.Context, exp *pkgacct.Exporter, m pkgacct.Manifest, ropts restorepkg.Options, opts ...Options) (Result, error) {
	start := time.Now()
	o := firstOpt(opts)
	pr, pw := io.Pipe()

	var (
		wg      sync.WaitGroup
		cs      pkgacct.Checksums
		sent    int64
		sendErr error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cs, sent, sendErr = PkgAcct(ctx, exp, m, pw, o)
		_ = pw.CloseWithError(sendErr)
	}()

	rep, recvd, recvErr := RestorePkg(ctx, pr, ropts, Options{OnProgress: nil})
	if recvErr != nil {
		_ = pr.CloseWithError(recvErr)
	} else {
		_ = pr.Close()
	}
	wg.Wait()

	err := errors.Join(sendErr, recvErr)
	if sendErr != nil && recvErr != nil {
		err = fmt.Errorf("transfer pipe failed (export=%v; restore=%v)", sendErr, recvErr)
	}
	return Result{
		Mode:          ModePipe,
		Format:        o.compression(),
		BytesSent:     sent,
		BytesReceived: recvd,
		Duration:      time.Since(start),
		Checksums:     cs,
		Report:        rep,
	}, err
}

// Endpoint represents a parsed remote transfer URI (`ssh://[user@]host[:port]` or `mtls://host:port`).
type Endpoint struct {
	Mode Mode
	User string
	Host string
	Port int
	Addr string
}

// ParseEndpoint parses `ssh://[user@]host[:port]` or `mtls://host:port` into an Endpoint.
func ParseEndpoint(raw string) (Endpoint, error) {
	var ep Endpoint
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ep, fmt.Errorf("transfer: parse endpoint %q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "ssh":
		ep.Mode = ModeSSH
		ep.User = u.User.Username()
		ep.Host = u.Hostname()
		if ep.Host == "" {
			return ep, fmt.Errorf("transfer: ssh endpoint %q missing host", raw)
		}
		if ps := u.Port(); ps != "" {
			p, perr := strconv.Atoi(ps)
			if perr != nil || p < 1 || p > 65535 {
				return ep, fmt.Errorf("transfer: invalid ssh port %q", ps)
			}
			ep.Port = p
		}
		ep.Addr = u.Host
	case "mtls":
		ep.Mode = ModeMTLS
		ep.Host = u.Hostname()
		if ep.Host == "" || u.Port() == "" {
			return ep, fmt.Errorf("transfer: mtls endpoint %q requires host:port", raw)
		}
		p, perr := strconv.Atoi(u.Port())
		if perr != nil || p < 1 || p > 65535 {
			return ep, fmt.Errorf("transfer: invalid mtls port %q", u.Port())
		}
		ep.Port = p
		ep.Addr = u.Host
	default:
		return ep, fmt.Errorf("transfer: unsupported endpoint scheme %q (want ssh:// or mtls://)", u.Scheme)
	}
	return ep, nil
}
