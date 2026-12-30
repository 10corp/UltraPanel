package agent

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
)

func TestIMapSSRFAndSync(t *testing.T) {
	for _, bad := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.10", "169.254.169.254", "100.64.0.1", "::1"} {
		if !isForbiddenIMapIP(net.ParseIP(bad)) {
			t.Errorf("expected SSRF block for %s", bad)
		}
	}
	if isForbiddenIMapIP(net.ParseIP("93.184.216.34")) {
		t.Error("public IP should be allowed")
	}

	// Spin up an in-memory mock IMAP server via net.Pipe.
	vmail := t.TempDir()
	mig := &IMapMigrator{
		VmailDir: vmail,
		Dial: func(_ context.Context, _ string, _ int, _ bool) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				r := bufio.NewReader(c2)
				_, _ = fmt.Fprint(c2, "* OK Dovecot ready.\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					parts := strings.Fields(line)
					tag := parts[0]
					rest := strings.Join(parts[1:], " ")
					switch {
					case strings.HasPrefix(rest, "LOGIN"):
						_, _ = fmt.Fprintf(c2, "%s OK Logged in\r\n", tag)
					case strings.HasPrefix(rest, "EXAMINE"):
						_, _ = fmt.Fprintf(c2, "* 1 EXISTS\r\n%s OK Examine completed\r\n", tag)
					case strings.HasPrefix(rest, "UID SEARCH"):
						_, _ = fmt.Fprintf(c2, "* SEARCH 7\r\n%s OK Search completed\r\n", tag)
					case strings.HasPrefix(rest, "UID FETCH"):
						msg := "Subject: Hello from remote\r\n\r\nBody text\r\n"
						_, _ = fmt.Fprintf(c2, "* 1 FETCH (RFC822 {%d}\r\n%s)\r\n%s OK Fetch completed\r\n", len(msg), msg, tag)
					case strings.HasPrefix(rest, "LOGOUT"):
						_, _ = fmt.Fprintf(c2, "* BYE\r\n%s OK Logout completed\r\n", tag)
						return
					}
				}
			}()
			return c1, nil
		},
	}

	const jobID = "0190dddd-0000-7000-8000-000000000001"
	err := mig.Start(&agentv1.RunJobRequest{
		JobId: jobID,
		Kind:  "imap-migrate",
		Params: map[string]string{
			"source_host":  "imap.example.com",
			"source_port":  "993",
			"source_user":  "old@example.com",
			"dest_address": "new@example.net",
		},
		Secret: []byte(`{"password":"secret-imap-pass"}`),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		jp, ok := mig.Get(jobID)
		if ok && jp.State == agentv1.JobProgress_SUCCEEDED {
			entries, _ := os.ReadDir(filepath.Join(vmail, "example.net", "new", "cur"))
			if len(entries) != 1 {
				t.Fatalf("expected 1 Maildir file, got %d", len(entries))
			}
			return
		}
		if ok && jp.State == agentv1.JobProgress_FAILED {
			t.Fatalf("migration failed: %s", jp.Message)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for mock IMAP migration")
}

func TestIMapTLSOnlyAndMaildirWriteHardening(t *testing.T) {
	vmail := t.TempDir()
	mig := &IMapMigrator{VmailDir: vmail}
	err := mig.Start(&agentv1.RunJobRequest{
		JobId: "0190dddd-0000-7000-8000-000000000002",
		Kind:  "imap-migrate",
		Params: map[string]string{
			"source_host":  "imap.example.com",
			"source_port":  "143",
			"source_user":  "old@example.com",
			"dest_address": "new@example.net",
			"source_tls":   "false",
		},
		Secret: []byte(`{"password":"secret-imap-pass"}`),
	})
	if err == nil {
		t.Fatal("expected plaintext IMAP (source_tls=false) to be rejected")
	}

	// Valid message write creates standard tmp/new/cur Maildir and atomically renames into cur/ (0640).
	if err := RunMaildirWrite(vmail, "example.net", "alice", "12345.abc.example.net:2,S", strings.NewReader("Subject: hi\r\n\r\nbody")); err != nil {
		t.Fatalf("RunMaildirWrite valid: %v", err)
	}
	if tmpEntries, _ := os.ReadDir(filepath.Join(vmail, "example.net", "alice", "tmp")); len(tmpEntries) != 0 {
		t.Fatalf("expected tmp/ empty after atomic rename, got %v", tmpEntries)
	}
	if _, err := os.Stat(filepath.Join(vmail, "example.net", "alice", "new")); err != nil {
		t.Fatalf("expected new/ directory created: %v", err)
	}
	st, err := os.Stat(filepath.Join(vmail, "example.net", "alice", "cur", "12345.abc.example.net:2,S"))
	if err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("expected 0640 maildir file, got st=%v err=%v", st, err)
	}
	// Reject path traversal filenames.
	for _, bad := range []string{"", "../evil", "a/b", ".."} {
		if err := RunMaildirWrite(vmail, "example.net", "alice", bad, strings.NewReader("x")); err == nil {
			t.Fatalf("expected bad filename %q to be rejected", bad)
		}
	}
	// Reject symlinked cur dir.
	extDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(vmail, "sym.net", "bob"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(extDir, filepath.Join(vmail, "sym.net", "bob", "cur")); err != nil {
		t.Fatal(err)
	}
	if err := RunMaildirWrite(vmail, "sym.net", "bob", "msg1", strings.NewReader("x")); err == nil {
		t.Fatal("expected symlinked maildir cur/ to be rejected")
	}
}
