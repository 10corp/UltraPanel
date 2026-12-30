// Package terminal implements UltraPanel's pure-Go (zero-CGO) RFC 6455 WebSocket
// terminal bridge scoped strictly to a tenant's rootless PHP Podman container (`podman exec`).
package terminal

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/10corp/ultrapanel/internal/webstack"
)

const (
	wsGUID         = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxFrameBytes  = 64 << 10
	defaultIdleTTL = 10 * time.Minute

	OpCont   = 0x0
	OpText   = 0x1
	OpBinary = 0x2
	OpClose  = 0x8
	OpPing   = 0x9
	OpPong   = 0xA
)

// Target defines the tenant container shell command to launch safely without shell-escaping.
type Target struct {
	UID        uint32
	PHPVersion string
	Shell      string // defaults to /bin/sh
}

// ContainerExecArgs constructs the unprivileged rootless podman shell argv array.
func ContainerExecArgs(t Target) (string, []string, error) {
	if t.UID < webstack.MinUID {
		return "", nil, fmt.Errorf("terminal: invalid tenant uid %d", t.UID)
	}
	if !webstack.ValidPHP(t.PHPVersion) {
		return "", nil, fmt.Errorf("terminal: invalid php version %q", t.PHPVersion)
	}
	sh := t.Shell
	if sh == "" {
		sh = "/bin/sh"
	}
	if sh != "/bin/sh" && sh != "/bin/bash" {
		return "", nil, fmt.Errorf("terminal: unsupported shell %q", sh)
	}
	container := fmt.Sprintf("%s-%d", webstack.PHPUnit(t.PHPVersion), t.UID)
	userName := fmt.Sprintf("t%d", t.UID)
	return "runuser", []string{
		"-u", userName, "--",
		"/usr/bin/env", fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", t.UID),
		"podman", "exec", "-i", "-e", "TERM=xterm-256color", container, sh,
	}, nil
}

// ComputeAccept calculates the RFC 6455 Sec-WebSocket-Accept header value.
func ComputeAccept(key string) string {
	h := sha1.Sum([]byte(strings.TrimSpace(key) + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// WSConn provides minimal, allocation-bounded RFC 6455 framing over a hijacked HTTP connection.
type WSConn struct {
	rwc io.ReadWriteCloser
	br  *bufio.Reader
	wmu sync.Mutex
}

// Upgrade upgrades an HTTP/1.1 GET request into a raw RFC 6455 WebSocket connection.
func Upgrade(w http.ResponseWriter, r *http.Request) (*WSConn, error) {
	if r.Method != http.MethodGet ||
		!headerHasToken(r.Header, "Connection", "upgrade") ||
		!strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return nil, errors.New("terminal: websocket upgrade headers missing")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return nil, errors.New("terminal: missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("terminal: http.ResponseWriter does not implement Hijacker")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + ComputeAccept(key) + "\r\n\r\n"
	if _, err := io.WriteString(conn, resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &WSConn{rwc: conn, br: rw.Reader}, nil
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func (c *WSConn) ReadFrame() (opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode = hdr[0] & 0x0f
	masked := (hdr[1] & 0x80) != 0
	n := uint64(hdr[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	if n > maxFrameBytes {
		return 0, nil, fmt.Errorf("terminal: frame exceeds %d bytes", maxFrameBytes)
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(c.br, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload = make([]byte, n)
	if _, err := io.ReadFull(c.br, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return opcode, payload, nil
}

func (c *WSConn) WriteFrame(opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var hdr [10]byte
	hdr[0] = 0x80 | (opcode & 0x0f)
	hdrLen := 2
	l := len(payload)
	switch {
	case l <= 125:
		hdr[1] = byte(l)
	case l <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(l))
		hdrLen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(l))
		hdrLen = 10
	}
	if _, err := c.rwc.Write(hdr[:hdrLen]); err != nil {
		return err
	}
	if l > 0 {
		_, err := c.rwc.Write(payload)
		return err
	}
	return nil
}

func (c *WSConn) Close() error {
	_ = c.WriteFrame(OpClose, nil)
	return c.rwc.Close()
}

// ServeSession pumps bidirectional I/O between ws and cmd's stdin/stdout/stderr inside ctx,
// terminating cleanly when ctx expires, idleTTL passes with no activity, or ws closes.
func ServeSession(ctx context.Context, ws *WSConn, cmd *exec.Cmd, idleTTL time.Duration) error {
	if idleTTL <= 0 {
		idleTTL = defaultIdleTTL
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return err
	}

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)

	// Container stdout -> WebSocket
	go func() {
		defer wg.Done()
		defer cancel()
		buf := make([]byte, 8192)
		for {
			n, rerr := stdout.Read(buf)
			if n > 0 {
				if werr := ws.WriteFrame(OpText, buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// WebSocket -> Container stdin (with ping/pong + close handling)
	go func() {
		defer wg.Done()
		defer cancel()
		defer func() { _ = stdin.Close() }()
		for {
			if sctx.Err() != nil {
				return
			}
			op, data, rerr := ws.ReadFrame()
			if rerr != nil {
				return
			}
			switch op {
			case OpText, OpBinary:
				if len(data) > 0 {
					if _, werr := stdin.Write(data); werr != nil {
						return
					}
				}
			case OpPing:
				_ = ws.WriteFrame(OpPong, data)
			case OpClose:
				return
			}
		}
	}()

	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		select {
		case <-sctx.Done():
		case <-time.After(idleTTL):
			cancel()
		}
		_ = stdin.Close()
		_ = ws.Close()
	}()

	err = cmd.Wait()
	cancel()
	wg.Wait()
	<-waitDone
	return err
}

func ParseSizeHint(colsStr, rowsStr string) (cols, rows uint16) {
	c, _ := strconv.Atoi(colsStr)
	r, _ := strconv.Atoi(rowsStr)
	if c < 20 || c > 400 {
		c = 80
	}
	if r < 10 || r > 200 {
		r = 24
	}
	return uint16(c), uint16(r)
}
