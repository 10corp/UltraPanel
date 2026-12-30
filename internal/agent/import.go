package agent

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/cpbackup"
	"github.com/10corp/ultrapanel/internal/webstack"
)

// jobTable keeps job states in memory: after an agent restart the panel sees NotFound and
// fails the job.
type jobTable struct {
	mu   sync.Mutex
	jobs map[string]*jobState
}

func (t *jobTable) set(id string, st agentv1.JobProgress_State, msg string, result map[string]string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.jobs == nil {
		t.jobs = map[string]*jobState{}
	}
	t.jobs[id] = &jobState{State: st, Message: msg, Result: result, At: time.Now()}
}

// Get reports a job; false if this agent doesn't know it.
func (t *jobTable) Get(id string) (*agentv1.JobProgress, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	j, ok := t.jobs[id]
	if !ok {
		return nil, false
	}
	return &agentv1.JobProgress{JobId: id, State: j.State, Message: j.Message, Result: j.Result}, true
}

// launch runs do in the background under id, once.
func (t *jobTable) launch(id string, do func(context.Context) (map[string]string, error)) {
	if _, known := t.Get(id); known {
		return
	}
	t.set(id, agentv1.JobProgress_RUNNING, "", nil)
	go func() {
		result, err := do(context.Background())
		if err != nil {
			t.set(id, agentv1.JobProgress_FAILED, err.Error(), nil)
			return
		}
		t.set(id, agentv1.JobProgress_SUCCEEDED, "", result)
	}()
}

// Importer reads another panel's backup from Dir and puts it into an account (ADR-031).
// A backup is untrusted, so tar and mysql run as the tenant's Linux user, and mysql signs
// in as a MySQL user that has only the tenant's databases.
type Importer struct {
	Root        string // tenant homes, e.g. /srv/tenants
	Dir         string // where the operator puts backups (root only), e.g. /var/lib/ultrapanel/agent/import
	MySQLSocket string
	DryRun      bool // read the backup, but unpack and load nothing
	Command     func(ctx context.Context, name string, args ...string) *exec.Cmd

	jobTable
	run sync.Mutex // one import unpacks at a time
}

var reOldDBName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

type importSiteRoot struct {
	docroot string
	uid     uint32
}

// Start checks an import job and runs it in the background.
func (m *Importer) Start(req *agentv1.RunJobRequest) error {
	id, uid, p := req.GetJobId(), req.GetUnixUid(), req.GetParams()
	bad := func(what string) error { return fmt.Errorf("%w: bad %s", ErrInvalidSpec, what) }
	switch {
	case !reJobID.MatchString(id):
		return bad("job id")
	case uid < 100000 || uid > maxUID:
		return bad("uid")
	case !cpbackup.ValidFile(p["file"]):
		return bad("file name")
	}
	switch req.GetKind() {
	case "import-inspect":
		m.launch(id, func(context.Context) (map[string]string, error) { return m.inspect(p["file"]) })
		return nil
	case "import-run":
	default:
		return bad("job kind")
	}
	docroots := csv(p["docroots"])
	if slices.ContainsFunc(docroots, func(d string) bool { return !webstack.ValidDocroot(d) }) {
		return bad("docroot")
	}
	var siteRoots []importSiteRoot
	for _, kv := range csv(p["site_roots"]) {
		rawUID, dr, ok := strings.Cut(kv, "=")
		v, perr := strconv.ParseUint(rawUID, 10, 32)
		if !ok || perr != nil || v < 100000 || v > maxUID || !webstack.ValidDocroot(dr) {
			return bad("site_roots")
		}
		siteRoots = append(siteRoots, importSiteRoot{
			docroot: strings.Trim(path.Clean("/"+dr), "/"),
			uid:     uint32(v),
		})
	}
	dbs := map[string]string{} // name in the backup → name here
	for _, kv := range csv(p["databases"]) {
		from, to, _ := strings.Cut(kv, "=")
		if !reOldDBName.MatchString(from) || !reDBName.MatchString(to) || tenantPrefix(uid, to) != nil {
			return fmt.Errorf("%w: database %q is not the tenant's", ErrInvalidSpec, to)
		}
		dbs[from] = to
	}
	user := p["db_user"]
	if len(dbs) > 0 && (!reDBName.MatchString(user) || tenantPrefix(uid, user) != nil || len(req.GetSecret()) == 0) {
		return bad("database user")
	}
	password := string(req.GetSecret())
	m.launch(id, func(ctx context.Context) (map[string]string, error) {
		m.run.Lock()
		defer m.run.Unlock()
		return nil, m.load(ctx, p["file"], uid, docroots, siteRoots, dbs, user, password)
	})
	return nil
}

func (m *Importer) open(file string) (*os.File, error) {
	f, err := os.Open(filepath.Join(m.Dir, file))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("there is no %s in %s on this server", file, m.Dir)
	}
	return f, err
}

func (m *Importer) inspect(file string) (map[string]string, error) {
	f, err := m.open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s, err := cpbackup.Inspect(f)
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(s)
	return map[string]string{"summary": string(b)}, nil
}

// asTenant is a command that runs with the tenant's rights and nothing of the agent's
// environment.
func (m *Importer) asTenant(ctx context.Context, uid uint32, env []string, argv ...string) *exec.Cmd {
	command, id := m.Command, strconv.FormatUint(uint64(uid), 10)
	if command == nil {
		command = exec.CommandContext
	}
	c := command(ctx, "setpriv", append([]string{"--reuid=" + id, "--regid=" + id, "--clear-groups", "--no-new-privs", "--"}, argv...)...)
	if c.Env == nil {
		c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/nonexistent", "LC_ALL=C.UTF-8"}
	}
	c.Env = append(c.Env, env...)
	return c
}

// feed runs c with what write writes as its input. The command's own error explains a
// broken pipe, so it comes first.
func feed(c *exec.Cmd, write func(io.Writer) error) error {
	in, err := c.StdinPipe()
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	c.Stderr = &stderr
	if err := c.Start(); err != nil {
		return err
	}
	werr := write(in)
	in.Close()
	if err := c.Wait(); err != nil {
		return fmt.Errorf("%v: %s", err, tail(stderr.String()))
	}
	return werr
}

// load unpacks the home folder (routing isolated site docroots into their per-domain UIDs when set)
// and loads the databases in one pass over the backup. Doing it again after a failure is safe:
// files are overwritten and dumps replace tables.
func (m *Importer) load(ctx context.Context, file string, uid uint32, docroots []string, siteRoots []importSiteRoot, dbs map[string]string, user, password string) error {
	f, err := m.open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	loaded := 0
	var sqlErr error
	database := func(name string, sql io.Reader) error {
		to, wanted := dbs[name]
		if !wanted {
			return nil
		}
		loaded++
		if m.DryRun {
			_, err := io.Copy(io.Discard, sql)
			return err
		}
		// --binary-mode turns off the client's own commands: a dump could otherwise run a
		// shell with "\!" or read other files with "source".
		c := m.asTenant(ctx, uid, []string{"MYSQL_PWD=" + password}, "mysql", "--no-defaults", "--binary-mode", "--local-infile=0",
			"--default-character-set=utf8mb4", "--socket="+m.MySQLSocket, "--user="+user, to)
		if err := feed(c, func(w io.Writer) error { _, err := io.Copy(w, sql); return err }); err != nil {
			sqlErr = fmt.Errorf("load the database %s: %v", name, err)
		}
		return sqlErr
	}
	extract := func(w io.Writer) error { return cpbackup.Extract(f, docroots, w, database) }
	extraUID := slices.ContainsFunc(siteRoots, func(r importSiteRoot) bool { return r.uid != uid })
	switch {
	case m.DryRun:
		err = extract(io.Discard)
	case extraUID:
		err = m.unpackMultiUID(ctx, uid, siteRoots, extract)
	default:
		home := path.Join(m.Root, strconv.FormatUint(uint64(uid), 10))
		err = feed(m.asTenant(ctx, uid, nil, "tar", "--extract", "--file=-", "--directory="+home,
			"--preserve-permissions", "--no-same-owner"), extract)
	}
	switch {
	case sqlErr != nil: // tar then complains about its cut-off input too
		return sqlErr
	case err != nil:
		return fmt.Errorf("unpack the files (is the disk quota big enough?): %v", err)
	case loaded != len(dbs):
		return errors.New("the backup changed since it was read: a database is missing")
	}
	return nil
}

// unpackMultiUID streams cpbackup's extracted tar output in a single pass and demultiplexes entries
// by longest docroot prefix into per-domain tar processes running under each site's isolated UID.
func (m *Importer) unpackMultiUID(ctx context.Context, defaultUID uint32, siteRoots []importSiteRoot, extract func(io.Writer) error) error {
	routes := slices.Clone(siteRoots)
	slices.SortFunc(routes, func(a, b importSiteRoot) int {
		return len(b.docroot) - len(a.docroot)
	})
	routeUID := func(name string) uint32 {
		rel := strings.Trim(path.Clean("/"+name), "/")
		for _, r := range routes {
			if rel == r.docroot || strings.HasPrefix(rel, r.docroot+"/") {
				return r.uid
			}
		}
		return defaultUID
	}

	type tarProc struct {
		uid    uint32
		cmd    *exec.Cmd
		stdin  io.WriteCloser
		stderr bytes.Buffer
		tw     *tar.Writer
	}
	seenUID := map[uint32]bool{defaultUID: true}
	uids := []uint32{defaultUID}
	for _, r := range routes {
		if !seenUID[r.uid] {
			seenUID[r.uid] = true
			uids = append(uids, r.uid)
		}
	}
	procs := make([]*tarProc, 0, len(uids))
	byUID := make(map[uint32]*tarProc, len(uids))
	cleanupStarted := func() {
		for _, p := range procs {
			_ = p.tw.Close()
			_ = p.stdin.Close()
		}
		for _, p := range procs {
			_ = p.cmd.Wait()
		}
	}
	for _, u := range uids {
		home := path.Join(m.Root, strconv.FormatUint(uint64(u), 10))
		c := m.asTenant(ctx, u, nil, "tar", "--extract", "--file=-", "--directory="+home,
			"--preserve-permissions", "--no-same-owner")
		in, err := c.StdinPipe()
		if err != nil {
			cleanupStarted()
			return err
		}
		p := &tarProc{uid: u, cmd: c, stdin: in, tw: tar.NewWriter(in)}
		c.Stderr = &p.stderr
		if err := c.Start(); err != nil {
			_ = in.Close()
			cleanupStarted()
			return err
		}
		procs = append(procs, p)
		byUID[u] = p
	}

	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		tr := tar.NewReader(pr)
		var routeErr error
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				routeErr = err
				break
			}
			tuid := routeUID(hdr.Name)
			if hdr.Typeflag == tar.TypeLink && routeUID(hdr.Linkname) != tuid {
				continue // omit cross-UID hardlink across isolated homes
			}
			p := byUID[tuid]
			cp := *hdr
			if err := p.tw.WriteHeader(&cp); err != nil {
				routeErr = err
				break
			}
			if hdr.Size > 0 {
				if _, err := io.CopyN(p.tw, tr, hdr.Size); err != nil {
					routeErr = err
					break
				}
			}
		}
		for _, p := range procs {
			if cerr := p.tw.Close(); cerr != nil && routeErr == nil {
				routeErr = cerr
			}
			_ = p.stdin.Close()
		}
		_ = pr.CloseWithError(routeErr)
		var procErr error
		for _, p := range procs {
			if werr := p.cmd.Wait(); werr != nil && procErr == nil {
				procErr = fmt.Errorf("%v: %s", werr, tail(p.stderr.String()))
			}
		}
		if procErr != nil {
			done <- procErr
			return
		}
		done <- routeErr
	}()

	extractErr := extract(pw)
	_ = pw.CloseWithError(extractErr)
	pipeErr := <-done
	if pipeErr != nil {
		return pipeErr
	}
	return extractErr
}
