package terminal

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestContainerExecArgs(t *testing.T) {
	bin, args, err := ContainerExecArgs(Target{UID: 100005, PHPVersion: "8.4"})
	if err != nil {
		t.Fatal(err)
	}
	if bin != "runuser" || !strings.Contains(strings.Join(args, " "), "up-php-fpm-84-100005 /bin/sh") {
		t.Fatalf("unexpected container exec: %s %v", bin, args)
	}
	if _, _, err := ContainerExecArgs(Target{UID: 1000, PHPVersion: "8.4"}); err == nil {
		t.Fatal("expected UID below MinUID rejected")
	}
	if _, _, err := ContainerExecArgs(Target{UID: 100005, PHPVersion: "8.4", Shell: "/bin/zsh"}); err == nil {
		t.Fatal("expected unapproved shell rejected")
	}
}

func TestWebSocketUpgradeAndInteractiveSession(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := Upgrade(w, r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer ws.Close()
		cmd := exec.Command("cat")
		_ = ServeSession(r.Context(), ws, cmd, 5*time.Second)
	}))
	defer srv.Close()

	// Perform manual RFC 6455 handshake over TCP directly against httptest server.
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")

	tr := &http.Transport{}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("RFC 6455 accept mismatch: %q", got)
	}

	rwc, ok := resp.Body.(interface {
		Read([]byte) (int, error)
		Write([]byte) (int, error)
		Close() error
	})
	if !ok {
		t.Fatal("expected read-write upgraded body")
	}
	defer rwc.Close()

	wsClient := &WSConn{rwc: rwc, br: bufio.NewReader(rwc)}
	if err := wsClient.WriteFrame(OpText, []byte("hello ultrapanel\n")); err != nil {
		t.Fatal(err)
	}
	op, data, err := wsClient.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if op != OpText || string(data) != "hello ultrapanel\n" {
		t.Fatalf("unexpected echoed payload: op=%d data=%q", op, data)
	}
	_ = wsClient.WriteFrame(OpClose, nil)
}
