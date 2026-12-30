package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
)

// BackupRunner runs backup and restore jobs (RunJob kinds "backup" and "restore", ADR-023,
// ADR-024): an account's home folder and a dump of each of its databases go into one restic
// snapshot, through rclone, to the destination the master sends with the job, and come back
// from it. One job runs at a time.
type BackupRunner struct {
	Root    string // tenant homes, e.g. /srv/tenants
	WorkDir string // database dumps while a job runs (root only), e.g. /var/lib/ultrapanel/backup
	// SecretDir holds the job's rclone config and restic password while it runs; use a
	// tmpfs, e.g. /run/ultrapanel/backup.
	SecretDir string
	Host      string // this node's name, recorded in snapshots
	// MySQLSocket and MySQLUser are how mysqldump reaches the local Percona.
	MySQLSocket, MySQLUser string
	StateFile              string // job states, so the master can ask after an agent restart
	DryRun                 bool   // commands aren't run, so their output isn't checked
	Runner                 Runner
	// LoadSQL streams a verified SQL dump file into dbName via mysql stdin.
	// When nil, loadMySQLDumpNoSymlink enforces O_NOFOLLOW + --no-defaults --binary-mode --local-infile=0.
	LoadSQL func(ctx context.Context, dbName, sqlPath string) error
	// VerifyDump verifies a staged SQL dump file is complete and not a symlink.
	// When nil, verifyDumpComplete scans the file via os.OpenRoot + O_NOFOLLOW.
	VerifyDump func(stage, relPath string) error
	FS         HostFS
	Log        *slog.Logger

	mu   sync.Mutex
	jobs map[string]*jobState
	run  sync.Mutex // one job at a time
}

type jobState struct {
	State   agentv1.JobProgress_State `json:"state"`
	Message string                    `json:"message,omitempty"`
	Result  map[string]string         `json:"result,omitempty"`
	At      time.Time                 `json:"at"`
}

// backupSecret is RunJobRequest.secret for a backup.
type backupSecret struct {
	Rclone         map[string]string `json:"rclone"` // the "dest" remote's options
	ResticPassword string            `json:"restic_password"`
}

var (
	reJobID      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reRepoPath   = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)
	reDBName     = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	rcloneOption = []string{"type", "provider", "endpoint", "region", "access_key_id", "secret_access_key", "host", "port", "user", "key_pem",
		"client_id", "client_secret", "scope", "token", "drive_id", "drive_type"}
	rcloneTypes = []string{"s3", "sftp", "drive", "onedrive"}
)

// Load reads the job states. Jobs that were running when the agent stopped failed.
func (b *BackupRunner) Load() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.jobs = map[string]*jobState{}
	raw, err := os.ReadFile(b.StateFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &b.jobs); err != nil {
		return fmt.Errorf("job states %s: %w", b.StateFile, err)
	}
	for _, j := range b.jobs {
		if j.State == agentv1.JobProgress_QUEUED || j.State == agentv1.JobProgress_RUNNING {
			j.State, j.Message = agentv1.JobProgress_FAILED, "the agent restarted during the job"
		}
	}
	return b.saveLocked()
}

// saveLocked writes the states, keeping the newest 200 jobs.
func (b *BackupRunner) saveLocked() error {
	if len(b.jobs) > 200 {
		ids := make([]string, 0, len(b.jobs))
		for id := range b.jobs {
			ids = append(ids, id)
		}
		slices.SortFunc(ids, func(x, y string) int { return b.jobs[x].At.Compare(b.jobs[y].At) })
		for _, id := range ids[:len(ids)-200] {
			delete(b.jobs, id)
		}
	}
	raw, _ := json.Marshal(b.jobs)
	return writeState(b.StateFile, raw)
}

func (b *BackupRunner) set(id string, st agentv1.JobProgress_State, msg string, result map[string]string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.jobs[id] = &jobState{State: st, Message: msg, Result: result, At: time.Now()}
	if err := b.saveLocked(); err != nil && b.Log != nil {
		b.Log.Warn("save job states", "err", err)
	}
}

// Get reports a job; false if this agent doesn't know it.
func (b *BackupRunner) Get(id string) (*agentv1.JobProgress, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	j, ok := b.jobs[id]
	if !ok {
		return nil, false
	}
	return &agentv1.JobProgress{JobId: id, State: j.State, Message: j.Message, Result: j.Result}, true
}

// backupJob is a checked backup or restore request.
type backupJob struct {
	kind, id, repo string
	uid            uint32
	siteUIDs       []uint32 // isolated per-domain UIDs != uid
	databases      []string
	keepDays       int    // backup
	snapshot       string // restore
	files          bool   // restore: the home folder too
	secret         backupSecret
}

func (j backupJob) allUIDs() []uint32 {
	out := make([]uint32, 0, 1+len(j.siteUIDs))
	out = append(out, j.uid)
	return append(out, j.siteUIDs...)
}

var reSnapshot = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

func (b *BackupRunner) check(req *agentv1.RunJobRequest) (backupJob, error) {
	j := backupJob{kind: req.GetKind(), id: req.GetJobId(), uid: req.GetUnixUid(), repo: req.GetParams()["repository"]}
	p := req.GetParams()
	var err error
	switch {
	case j.kind != "backup" && j.kind != "restore":
		return j, errors.New("unknown job kind")
	case !reJobID.MatchString(j.id):
		return j, errors.New("bad job id")
	case j.uid < 100000 || j.uid > maxUID:
		return j, errors.New("bad uid")
	case !reRepoPath.MatchString(j.repo) || strings.Contains(j.repo, ".."):
		return j, errors.New("bad repository path")
	}
	if j.kind == "backup" {
		if j.keepDays, err = strconv.Atoi(p["retention_days"]); err != nil || j.keepDays < 1 || j.keepDays > 3650 {
			return j, errors.New("bad retention_days")
		}
	} else {
		j.snapshot, j.files = p["snapshot"], p["files"] == "1"
		if !reSnapshot.MatchString(j.snapshot) {
			return j, errors.New("bad snapshot id")
		}
		if !j.files && p["databases"] == "" {
			return j, errors.New("nothing to restore")
		}
	}
	if dbs := p["databases"]; dbs != "" {
		j.databases = strings.Split(dbs, ",")
	}
	for _, d := range j.databases {
		if !reDBName.MatchString(d) || tenantPrefix(j.uid, d) != nil {
			return j, fmt.Errorf("database %q is not the tenant's", d)
		}
	}
	seenUID := map[uint32]bool{j.uid: true}
	for _, raw := range csv(p["site_uids"]) {
		v, perr := strconv.ParseUint(raw, 10, 32)
		if perr != nil || v < 100000 || v > maxUID {
			return j, fmt.Errorf("bad site uid %q", raw)
		}
		suid := uint32(v)
		if seenUID[suid] {
			continue
		}
		seenUID[suid] = true
		j.siteUIDs = append(j.siteUIDs, suid)
	}
	if err := json.Unmarshal(req.GetSecret(), &j.secret); err != nil || len(j.secret.ResticPassword) < 24 || !slices.Contains(rcloneTypes, j.secret.Rclone["type"]) {
		return j, errors.New("bad backup credentials")
	}
	for k, v := range j.secret.Rclone {
		if !slices.Contains(rcloneOption, k) || strings.ContainsAny(v, "\r\n") {
			return j, fmt.Errorf("rclone option %q not allowed", k)
		}
	}
	return j, nil
}

// Start checks the request and runs the job in the background. Asking again for a job it
// already knows changes nothing.
func (b *BackupRunner) Start(req *agentv1.RunJobRequest) error {
	j, err := b.check(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	if _, known := b.Get(j.id); known {
		return nil
	}
	b.set(j.id, agentv1.JobProgress_QUEUED, "", nil)
	go func() {
		b.run.Lock()
		defer b.run.Unlock()
		b.set(j.id, agentv1.JobProgress_RUNNING, "", nil)
		do := b.backup
		if j.kind == "restore" {
			do = b.restore
		}
		result, warn, err := do(context.Background(), j)
		if err != nil {
			b.set(j.id, agentv1.JobProgress_FAILED, err.Error(), nil)
			return
		}
		b.set(j.id, agentv1.JobProgress_SUCCEEDED, warn, result)
	}()
	return nil
}

// exitCode is a command's exit status, or -1.
func exitCode(err error) int {
	var e interface{ ExitCode() int }
	if errors.As(err, &e) {
		return e.ExitCode()
	}
	return -1
}

type commandFn func(argv []string) (string, error)

// session writes the job's rclone config and restic password to tmpfs and returns how to
// run restic and other commands. done removes the credentials.
func (b *BackupRunner) session(ctx context.Context, j backupJob) (restic func(args ...string) []string, run commandFn, done func(), err error) {
	conf, pw := path.Join(b.SecretDir, j.id+".conf"), path.Join(b.SecretDir, j.id+".pw")
	done = func() { b.FS.RemoveAll(conf); b.FS.RemoveAll(pw) }
	var c strings.Builder
	c.WriteString("[dest]\n")
	for _, k := range rcloneOption {
		if v, ok := j.secret.Rclone[k]; ok {
			fmt.Fprintf(&c, "%s = %s\n", k, v)
		}
	}
	if err := b.FS.WriteFile(conf, []byte(c.String()), 0o600); err != nil {
		done()
		return nil, nil, nil, err
	}
	if err := b.FS.WriteFile(pw, []byte(j.secret.ResticPassword), 0o600); err != nil {
		done()
		return nil, nil, nil, err
	}
	restic = func(args ...string) []string {
		return append([]string{"restic", "-r", "rclone:dest:" + j.repo, "--password-file", pw,
			"-o", "rclone.args=serve restic --stdio --config " + conf}, args...)
	}
	run = func(argv []string) (string, error) {
		out, err := b.Runner.Run(ctx, argv)
		if errors.Is(err, ErrDryRun) {
			return "", nil
		}
		if errors.Is(err, exec.ErrNotFound) {
			return out, fmt.Errorf("%s not found: is it installed?", argv[0])
		}
		return out, err
	}
	return restic, run, done, nil
}

// Kept out of backups (caches, container images) and left as they are by restores.
var liveDirs = []string{".cache", ".config", ".local"}

// backup runs one job: credentials into tmpfs, the repository made if it's new, the
// databases dumped, one snapshot of home and dumps, then old snapshots forgotten. warn is
// set when the snapshot was made but something around it went wrong.
func (b *BackupRunner) backup(ctx context.Context, j backupJob) (result map[string]string, warn string, err error) {
	restic, run, done, err := b.session(ctx, j)
	if err != nil {
		return nil, "", err
	}
	defer done()

	// A new destination (or a new node on it) starts with an empty repository.
	if _, err := run(restic("cat", "config")); err != nil {
		if exitCode(err) != 10 {
			return nil, "", fmt.Errorf("open the repository: %v", err)
		}
		if _, err := run(restic("init")); err != nil {
			return nil, "", fmt.Errorf("create the repository: %v", err)
		}
	}

	uid := strconv.FormatUint(uint64(j.uid), 10)
	dumps := path.Join(b.WorkDir, uid)
	defer b.FS.RemoveAll(dumps)
	if _, err := run([]string{"install", "-d", "-m", "0700", path.Join(dumps, "databases")}); err != nil {
		return nil, "", err
	}
	for _, d := range j.databases {
		if _, err := run([]string{"mysqldump", "--socket=" + b.MySQLSocket, "--user=" + b.MySQLUser, "--single-transaction",
			"--routines", "--triggers", "--events", "--result-file=" + path.Join(dumps, "databases", d+".sql"), "--databases", d}); err != nil {
			return nil, "", fmt.Errorf("dump %s: %v", d, err)
		}
	}

	tag := "uid=" + uid
	args := []string{"backup", "--json", "--tag", tag, "--host", b.Host}
	var homes []string
	for _, u := range j.allUIDs() {
		home := path.Join(b.Root, strconv.FormatUint(uint64(u), 10))
		args = append(args, "--exclude", path.Join(home, ".cache"), "--exclude", path.Join(home, ".local/share/containers"))
		homes = append(homes, home)
	}
	args = append(args, homes...)
	args = append(args, dumps)
	out, err := run(restic(args...))
	switch code := exitCode(err); {
	case err == nil:
	case code == 3: // snapshot made, some files unreadable
		warn = "some files couldn't be read"
	default:
		return nil, "", fmt.Errorf("back up: %v", err)
	}
	result = map[string]string{}
	for l := range strings.Lines(out) {
		var s struct {
			Type       string `json:"message_type"`
			SnapshotID string `json:"snapshot_id"`
			DataAdded  int64  `json:"data_added"`
		}
		if json.Unmarshal([]byte(l), &s) == nil && s.Type == "summary" {
			result["snapshot_id"], result["bytes_added"] = s.SnapshotID, strconv.FormatInt(s.DataAdded, 10)
		}
	}

	// Older snapshots of this account on this node, beyond the retention.
	if _, err := run(restic("forget", "--tag", tag, "--host", b.Host, "--keep-within", fmt.Sprintf("%dd", j.keepDays), "--prune")); err != nil {
		warn = strings.TrimPrefix(warn+"; old snapshots weren't removed: "+err.Error(), "; ")
	}
	return result, warn, nil
}

// swapScript runs as the tenant in its home folder: it moves the live entries aside and the
// restored ones in (renames in one folder, so the switch takes moments). The folders in
// liveDirs stay as they are.
const swapScript = `set -eu
cd "$1"
new=".restore-new-$2"; old=".restore-old-$2"
rm -rf "$new/.cache" "$new/.config" "$new/.local"
mkdir "$old"
find . -mindepth 1 -maxdepth 1 ! -name "$new" ! -name "$old" ! -name .cache ! -name .config ! -name .local -exec mv -t "$old" -- {} +
find "$new" -mindepth 1 -maxdepth 1 -exec mv -t . -- {} +
rmdir "$new"
`

// restore puts an account back as it was in one of its snapshots (ADR-024). Everything is
// fetched and checked before anything live changes: the snapshot must carry the account's
// tag, restic verifies what it restored, each dump must be complete, and the files are
// copied into the home folder (where the quota applies) as the tenant. Then each database
// is replaced (and put back if that fails) and the files are swapped in. Everything that
// touches the home folder runs as the tenant, so links planted there can't redirect root.
func (b *BackupRunner) restore(ctx context.Context, j backupJob) (result map[string]string, warn string, err error) {
	restic, run, done, err := b.session(ctx, j)
	if err != nil {
		return nil, "", err
	}
	defer done()
	uid := strconv.FormatUint(uint64(j.uid), 10)
	dumps := path.Join(b.WorkDir, uid, "databases")

	out, err := run(restic("snapshots", "--json", "--tag", "uid="+uid, j.snapshot))
	if err != nil {
		return nil, "", fmt.Errorf("find the snapshot: %v", err)
	}
	if !b.DryRun {
		var snaps []struct {
			ID   string   `json:"id"`
			Tags []string `json:"tags"`
		}
		json.Unmarshal([]byte(out), &snaps)
		if len(snaps) != 1 || !strings.HasPrefix(snaps[0].ID, j.snapshot) || !slices.Contains(snaps[0].Tags, "uid="+uid) {
			return nil, "", errors.New("that snapshot isn't one of this account's")
		}
	}

	// Staging is under a root-only folder; the tenant can't reach it.
	stage := path.Join(b.Root, ".restore", j.id)
	if _, err := run([]string{"install", "-d", "-m", "0711", path.Join(b.Root, ".restore")}); err != nil {
		return nil, "", err
	}
	if _, err := run([]string{"mkdir", "-m", "0711", stage}); err != nil {
		return nil, "", fmt.Errorf("make the staging folder: %v", err)
	}
	defer func() {
		if stage != "" {
			run([]string{"rm", "-rf", "--one-file-system", stage})
		}
	}()
	args := restic("restore", j.snapshot, "--target", stage, "--verify")
	for _, u := range j.allUIDs() {
		if j.files {
			args = append(args, "--include", path.Join(b.Root, strconv.FormatUint(uint64(u), 10)))
		}
	}
	for _, d := range j.databases {
		args = append(args, "--include", path.Join(dumps, d+".sql"))
	}
	if _, err := run(args); err != nil {
		return nil, "", fmt.Errorf("restore from the backup: %v", err)
	}
	verifyDump := b.VerifyDump
	if verifyDump == nil {
		verifyDump = func(st, rel string) error {
			if b.DryRun {
				return nil
			}
			return verifyDumpFile(st, rel)
		}
	}
	for _, d := range j.databases {
		if err := verifyDump(stage, path.Join(dumps, d+".sql")); err != nil {
			return nil, "", fmt.Errorf("the backup of %s is incomplete or missing", d)
		}
	}

	asUser := func(uidStr string, argv ...string) []string {
		return append([]string{"setpriv", "--reuid=" + uidStr, "--regid=" + uidStr, "--clear-groups", "--"}, argv...)
	}
	type restoreTarget struct {
		uidStr, home, newDir string
	}
	var targets []restoreTarget
	cleanupStaged := func() {
		for _, t := range targets {
			run(asUser(t.uidStr, "rm", "-rf", t.newDir))
		}
	}
	appendWarn := func(msg string) {
		if warn == "" {
			warn = msg
		} else {
			warn += "; " + msg
		}
	}

	id := j.id[:8]
	if j.files {
		chmodDone := map[string]bool{}
		for _, u := range j.allUIDs() {
			uStr := strconv.FormatUint(uint64(u), 10)
			uHome := path.Join(b.Root, uStr)
			src := path.Join(stage, uHome)
			// Addon site UIDs created after an older snapshot won't exist inside stage.
			if u != j.uid && !b.DryRun && b.FS != nil && !b.FS.Exists(src) {
				appendWarn("site home " + uStr + " was not present in snapshot")
				continue
			}
			for p := path.Dir(src); p != stage; p = path.Dir(p) { // restic made these as root
				if chmodDone[p] {
					continue
				}
				chmodDone[p] = true
				if _, err := run([]string{"chmod", "0711", p}); err != nil {
					cleanupStaged()
					return nil, "", err
				}
			}
			newDir := path.Join(uHome, ".restore-new-"+id)
			if _, err := run(asUser(uStr, "cp", "-a", "--no-target-directory", src, newDir)); err != nil {
				run(asUser(uStr, "rm", "-rf", newDir))
				cleanupStaged()
				return nil, "", fmt.Errorf("copy the files into the home folder (is the disk quota big enough for a second copy?): %v", err)
			}
			targets = append(targets, restoreTarget{uidStr: uStr, home: uHome, newDir: newDir})
		}
	}

	loadSQL := b.LoadSQL
	if loadSQL == nil {
		loadSQL = func(c context.Context, dbName, sqlPath string) error {
			if b.DryRun {
				return nil
			}
			return b.loadMySQLDumpNoSymlink(c, stage, dbName, sqlPath)
		}
	}
	for i, d := range j.databases {
		safety := path.Join(stage, "current-"+d+".sql")
		if _, err := run([]string{"mysqldump", "--socket=" + b.MySQLSocket, "--user=" + b.MySQLUser, "--single-transaction",
			"--routines", "--triggers", "--events", "--result-file=" + safety, "--databases", d}); err != nil {
			err = fmt.Errorf("save %s before replacing it: %v", d, err)
			if i > 0 || j.files {
				cleanupStaged()
				err = fmt.Errorf("%v (%s were restored already)", err, strings.Join(j.databases[:i], ", "))
			}
			return nil, "", err
		}
		if err := loadSQL(ctx, d, path.Join(stage, dumps, d+".sql")); err != nil {
			msg := fmt.Sprintf("restore %s: %v", d, err)
			if perr := loadSQL(ctx, d, safety); perr != nil {
				msg += fmt.Sprintf("; putting it back failed too, its earlier copy is %s: %v", safety, perr)
				stage = "" // keep the staging folder
			} else {
				msg += " (put back as it was)"
			}
			cleanupStaged()
			return nil, "", errors.New(msg)
		}
	}

	for _, t := range targets {
		if _, err := run(asUser(t.uidStr, "sh", "-c", swapScript, "sh", t.home, id)); err != nil {
			return nil, "", fmt.Errorf("swap the files in (the earlier files are in .restore-old-%s): %v", id, err)
		}
		if _, err := run(asUser(t.uidStr, "rm", "-rf", path.Join(t.home, ".restore-old-"+id))); err != nil {
			appendWarn("the earlier files couldn't all be removed from .restore-old-" + id + " for uid " + t.uidStr)
		}
	}
	return map[string]string{}, warn, nil
}

// openRegularInStage opens rel inside stage without following symlinks and ensures it is a regular file.
func openRegularInStage(stage, rel string) (*os.File, error) {
	rel = strings.TrimLeft(rel, "/")
	root, err := os.OpenRoot(stage)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := verifyNoSymlinkChain(root, rel); err != nil {
		return nil, err
	}
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("staged dump must be a regular non-symlink file")
	}
	return f, nil
}

func verifyDumpFile(stage, rel string) error {
	f, err := openRegularInStage(stage, rel)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 64*1024)
	for {
		line, rerr := br.ReadString('\n')
		if strings.HasPrefix(line, "-- Dump completed") {
			return nil
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return errors.New("missing dump completion marker")
}

func (b *BackupRunner) loadMySQLDumpNoSymlink(ctx context.Context, stage, dbName, sqlPath string) error {
	if !reDBName.MatchString(dbName) {
		return fmt.Errorf("invalid database name %q", dbName)
	}
	rel, err := filepath.Rel(stage, sqlPath)
	if err != nil || strings.HasPrefix(rel, "..") {
		return errors.New("dump path escapes staging directory")
	}
	f, err := openRegularInStage(stage, filepath.ToSlash(rel))
	if err != nil {
		return err
	}
	defer f.Close()

	args := []string{
		"--no-defaults",
		"--binary-mode",
		"--local-infile=0",
		"--default-character-set=utf8mb4",
		"--socket=" + b.MySQLSocket,
		"--user=" + b.MySQLUser,
	}
	prologue := fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;\nCREATE DATABASE `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;\nUSE `%s`;\n", dbName, dbName, dbName)
	cmd := exec.CommandContext(ctx, "mysql", args...)
	cmd.Stdin = io.MultiReader(strings.NewReader(prologue), f)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}
