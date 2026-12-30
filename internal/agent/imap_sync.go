package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/mailcfg"
)

const (
	maxIMapMsgBytes   = 64 << 20
	maxIMapMessages   = 10000
	maxIMapTotalBytes = 1 << 30 // 1 GiB per migration job
)

// IMapMigrator executes asynchronous IMAP-to-Maildir email migration jobs (RunJob kind "imap-migrate").
// Enforces TLS 1.2+ only, SSRF IP filtering before dialing external mail servers, and drops
// Maildir writes strictly to the unprivileged `vmail` account.
type IMapMigrator struct {
	VmailDir       string // e.g. /var/vmail
	DryRun         bool
	DropPrivileges bool   // defaults to os.Geteuid() == 0 when WorkerExe or os.Executable is invoked
	WorkerExe      string // optional override for maildir-write binary (defaults to os.Executable())
	MaxMessages    int    // 0 = default maxIMapMessages (10000)
	MaxTotalBytes  int64  // 0 = default maxIMapTotalBytes (1 GiB)
	Dial           func(ctx context.Context, host string, port int, useTLS bool) (net.Conn, error)

	mu   sync.Mutex
	jobs map[string]*agentv1.JobProgress
}

func (m *IMapMigrator) msgLimit() int {
	if m.MaxMessages > 0 {
		return m.MaxMessages
	}
	return maxIMapMessages
}

func (m *IMapMigrator) totalBytesLimit() int64 {
	if m.MaxTotalBytes > 0 {
		return m.MaxTotalBytes
	}
	return maxIMapTotalBytes
}

func (m *IMapMigrator) Get(id string) (*agentv1.JobProgress, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	return j, ok
}

// Start validates params + secret and starts an IMAP migration in the background.
func (m *IMapMigrator) Start(req *agentv1.RunJobRequest) error {
	id := req.GetJobId()
	if !reJobID.MatchString(id) {
		return errors.New("invalid job_id")
	}
	host := strings.TrimSpace(req.GetParams()["source_host"])
	portStr := strings.TrimSpace(req.GetParams()["source_port"])
	srcUser := strings.TrimSpace(req.GetParams()["source_user"])
	destAddr := strings.TrimSpace(req.GetParams()["dest_address"])
	if strings.EqualFold(strings.TrimSpace(req.GetParams()["source_tls"]), "false") {
		return errors.New("plaintext IMAP is disabled; TLS 1.2+ is required")
	}
	useTLS := true
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("invalid source_port")
	}
	if host == "" || srcUser == "" || strings.ContainsAny(host+srcUser, "\r\n\x00") {
		return errors.New("invalid source host or username")
	}
	local, dom, err := mailcfg.ParseAddress(destAddr)
	if err != nil {
		return err
	}
	var sec struct {
		Password string `json:"password"`
	}
	if err := json.Unmarshal(req.GetSecret(), &sec); err != nil || sec.Password == "" || strings.ContainsAny(sec.Password, "\r\n\x00") {
		return errors.New("source IMAP password secret is required")
	}

	m.mu.Lock()
	if m.jobs == nil {
		m.jobs = map[string]*agentv1.JobProgress{}
	}
	if _, exists := m.jobs[id]; exists {
		m.mu.Unlock()
		return nil
	}
	jp := &agentv1.JobProgress{JobId: id, State: agentv1.JobProgress_RUNNING, Percent: 5, Message: "connecting to " + host}
	m.jobs[id] = jp
	m.mu.Unlock()

	go m.run(id, host, port, useTLS, srcUser, sec.Password, dom, local)
	return nil
}

func (m *IMapMigrator) update(id string, state agentv1.JobProgress_State, pct uint32, msg string, copied int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.jobs[id] = &agentv1.JobProgress{
		JobId: id, State: state, Percent: pct, Message: msg,
		Result: map[string]string{"copied_messages": strconv.FormatInt(copied, 10)},
	}
}

// isForbiddenIMapIP refuses loopback, private, link-local, metadata, CGNAT, and multicast IPs (SSRF defense).
func isForbiddenIMapIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// Carrier-grade NAT 100.64.0.0/10
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
	}
	return false
}

func safeDialIMap(ctx context.Context, host string, port int, _ bool) (net.Conn, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve %s: %v", host, err)
	}
	var allowed net.IP
	for _, ip := range ips {
		if isForbiddenIMapIP(ip) {
			return nil, fmt.Errorf("refused connection to private/reserved IP %s", ip)
		}
		if allowed == nil {
			allowed = ip
		}
	}
	addr := net.JoinHostPort(allowed.String(), strconv.Itoa(port))
	d := &net.Dialer{Timeout: 15 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	// Always enforce TLS 1.2+ (plaintext IMAP credentials are strictly forbidden).
	tc := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return tc, nil
}

func imapQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func (m *IMapMigrator) run(id, host string, port int, useTLS bool, user, pass, dom, local string) {
	if m.DryRun {
		m.update(id, agentv1.JobProgress_SUCCEEDED, 100, "dry-run: IMAP migration skipped", 0)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	dial := m.Dial
	if dial == nil {
		dial = safeDialIMap
	}
	conn, err := dial(ctx, host, port, useTLS)
	if err != nil {
		m.update(id, agentv1.JobProgress_FAILED, 100, err.Error(), 0)
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Minute))

	r := bufio.NewReader(conn)
	// Read IMAP server greeting (* OK ...)
	greet, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(greet, "* OK") {
		m.update(id, agentv1.JobProgress_FAILED, 100, "unexpected IMAP greeting", 0)
		return
	}
	tagNum := 1
	cmd := func(line string) ([]string, error) {
		tag := fmt.Sprintf("A%04d", tagNum)
		tagNum++
		if _, err := fmt.Fprintf(conn, "%s %s\r\n", tag, line); err != nil {
			return nil, err
		}
		var untagged []string
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return untagged, err
			}
			l = strings.TrimRight(l, "\r\n")
			if strings.HasPrefix(l, tag+" OK") {
				return untagged, nil
			}
			if strings.HasPrefix(l, tag+" NO") || strings.HasPrefix(l, tag+" BAD") {
				return untagged, errors.New(l)
			}
			untagged = append(untagged, l)
		}
	}

	if _, err := cmd("LOGIN " + imapQuote(user) + " " + imapQuote(pass)); err != nil {
		m.update(id, agentv1.JobProgress_FAILED, 100, "IMAP login failed", 0)
		return
	}
	if _, err := cmd("EXAMINE INBOX"); err != nil {
		m.update(id, agentv1.JobProgress_FAILED, 100, "IMAP INBOX failed", 0)
		return
	}
	searchOut, err := cmd("UID SEARCH ALL")
	if err != nil {
		m.update(id, agentv1.JobProgress_FAILED, 100, "IMAP search failed", 0)
		return
	}
	var uids []string
	for _, l := range searchOut {
		if rest, ok := strings.CutPrefix(l, "* SEARCH "); ok {
			uids = append(uids, strings.Fields(rest)...)
		}
	}
	maxMsgs := m.msgLimit()
	if len(uids) > maxMsgs {
		m.update(id, agentv1.JobProgress_FAILED, 100, fmt.Sprintf("mailbox exceeds %d message import limit", maxMsgs), 0)
		return
	}

	var copied int64
	var totalBytes int64
	maxBytes := m.totalBytesLimit()
	for i, msgUID := range uids {
		body, err := fetchIMAPMessage(conn, r, fmt.Sprintf("A%04d", tagNum), msgUID)
		tagNum++
		if err != nil {
			m.update(id, agentv1.JobProgress_FAILED, 100, "fetch failed", copied)
			return
		}
		totalBytes += int64(len(body))
		if totalBytes > maxBytes {
			m.update(id, agentv1.JobProgress_FAILED, 100, "mailbox exceeds total migration size limit", copied)
			return
		}
		var rb [6]byte
		if _, err := rand.Read(rb[:]); err != nil {
			m.update(id, agentv1.JobProgress_FAILED, 100, "generate maildir filename failed", copied)
			return
		}
		fname := fmt.Sprintf("%d.%s.%s:2,S", time.Now().UnixNano(), hex.EncodeToString(rb[:]), dom)
		if err := m.writeMessage(ctx, dom, local, fname, body); err != nil {
			m.update(id, agentv1.JobProgress_FAILED, 100, "write maildir message failed", copied)
			return
		}
		copied++
		pct := uint32(10 + (85*(i+1))/max(len(uids), 1))
		m.update(id, agentv1.JobProgress_RUNNING, pct, fmt.Sprintf("copied %d of %d messages", copied, len(uids)), copied)
	}
	_, _ = cmd("LOGOUT")
	m.update(id, agentv1.JobProgress_SUCCEEDED, 100, fmt.Sprintf("imported %d message(s) into INBOX", copied), copied)
}

func lookupVmailIDs() (uint32, uint32, error) {
	u, err := user.Lookup("vmail")
	if err != nil {
		return 0, 0, fmt.Errorf("lookup vmail user: %w", err)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("parse vmail uid: %w", err)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("parse vmail gid: %w", err)
	}
	if uid == 0 || gid == 0 {
		return 0, 0, errors.New("refusing to drop maildir write to uid/gid 0")
	}
	return uint32(uid), uint32(gid), nil
}

func (m *IMapMigrator) writeMessage(ctx context.Context, dom, local, fname string, body []byte) error {
	vmailRoot := m.vmailDir()
	drop := m.DropPrivileges || os.Geteuid() == 0
	if !drop {
		return RunMaildirWrite(vmailRoot, dom, local, fname, bytes.NewReader(body))
	}
	vuid, vgid, err := lookupVmailIDs()
	if err != nil {
		return err
	}
	exe := m.WorkerExe
	if exe == "" {
		exe, err = os.Executable()
		if err != nil {
			return err
		}
	}
	cmd := exec.CommandContext(ctx, exe, "maildir-write", "-root", vmailRoot, "-domain", dom, "-local", local, "-file", fname)
	cmd.Env = []string{}
	cmd.Stdin = bytes.NewReader(body)
	cmd.Stderr = io.Discard
	cmd.Stdout = io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Pdeathsig:  syscall.SIGTERM,
		Setpgid:    true,
		Credential: &syscall.Credential{Uid: vuid, Gid: vgid, Groups: []uint32{vgid}},
	}
	return cmd.Run()
}

// RunMaildirWrite performs standard atomic Maildir delivery inside vmailRoot/<dom>/<local>/:
// writes to tmp/<fname> with O_EXCL|O_NOFOLLOW (0640), fsyncs, closes, then atomically renames
// into cur/<fname> so Dovecot never reads a partial message mid-sync.
func RunMaildirWrite(vmailRoot, dom, local, fname string, r io.Reader) error {
	if _, _, err := mailcfg.ParseAddress(local + "@" + dom); err != nil {
		return err
	}
	if fname == "" || len(fname) > 200 || fname == "." || fname == ".." || strings.ContainsAny(fname, "/\\\r\n\x00") {
		return errors.New("invalid maildir filename")
	}
	root, err := os.OpenRoot(vmailRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, sub := range []string{"tmp", "new", "cur"} {
		subRel := path.Join(dom, local, sub)
		if err := verifyNoSymlinkChain(root, subRel); err != nil {
			return errors.New("symlink rejected in maildir path")
		}
		curPath := ""
		for _, seg := range []string{dom, local, sub} {
			if curPath == "" {
				curPath = seg
			} else {
				curPath = curPath + "/" + seg
			}
			if err := root.Mkdir(curPath, 0o750); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
			if err := verifyNoSymlinkChain(root, curPath); err != nil {
				return errors.New("symlink rejected in maildir path")
			}
		}
	}
	tmpRel := path.Join(dom, local, "tmp", fname)
	curRel := path.Join(dom, local, "cur", fname)
	f, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return err
	}
	n, cerr := io.Copy(f, io.LimitReader(r, maxIMapMsgBytes+1))
	if cerr != nil || n > maxIMapMsgBytes {
		_ = f.Close()
		_ = root.Remove(tmpRel)
		if n > maxIMapMsgBytes {
			return errors.New("message exceeds 64 MiB limit")
		}
		return cerr
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpRel)
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	if err := root.Rename(tmpRel, curRel); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	return nil
}

func (m *IMapMigrator) vmailDir() string {
	if m.VmailDir != "" {
		return m.VmailDir
	}
	return "/var/vmail"
}

func fetchIMAPMessage(conn io.Writer, r *bufio.Reader, tag, msgUID string) ([]byte, error) {
	if msgUID == "" || len(msgUID) > 20 || strings.IndexFunc(msgUID, func(c rune) bool { return c < '0' || c > '9' }) >= 0 {
		return nil, errors.New("invalid IMAP message UID")
	}
	if _, err := fmt.Fprintf(conn, "%s UID FETCH %s RFC822\r\n", tag, msgUID); err != nil {
		return nil, err
	}
	var payload []byte
	const maxLineBytes = 16 << 10
	for {
		line, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		if isPrefix || len(line) > maxLineBytes {
			return nil, errors.New("IMAP server line exceeds limit")
		}
		trimmed := string(line)
		if strings.HasPrefix(trimmed, tag+" OK") {
			return payload, nil
		}
		if strings.HasPrefix(trimmed, tag+" NO") || strings.HasPrefix(trimmed, tag+" BAD") {
			return nil, errors.New("IMAP server rejected FETCH command")
		}
		if idx := strings.LastIndex(trimmed, "{"); idx >= 0 && strings.HasSuffix(trimmed, "}") {
			nStr := strings.TrimSuffix(trimmed[idx+1:], "}")
			if n, err := strconv.Atoi(nStr); err == nil && n >= 0 && n <= 64<<20 {
				buf := make([]byte, n)
				if _, err := io.ReadFull(r, buf); err != nil {
					return nil, err
				}
				payload = buf
			}
		}
	}
}
