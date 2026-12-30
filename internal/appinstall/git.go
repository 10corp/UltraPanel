package appinstall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/10corp/ultrapanel/internal/webstack"
)

var (
	reGitBranch  = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,96}$`)
	reGitRepoURL = regexp.MustCompile(`^(https://|ssh://|git@[A-Za-z0-9.-]+:)[^\r\n\x00\s]{4,256}$`)
	reGitSlug    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// GitRepo describes a validated tenant Git repository checkout target.
type GitRepo struct {
	UID       uint32
	Name      string
	RepoURL   string
	Branch    string
	DeployDir string // relative inside /srv/tenants/<uid>
}

func (g GitRepo) Validate() error {
	if g.UID < webstack.MinUID {
		return fmt.Errorf("git: invalid uid %d", g.UID)
	}
	if !reGitSlug.MatchString(g.Name) {
		return fmt.Errorf("git: invalid repository name %q", g.Name)
	}
	if !reGitRepoURL.MatchString(strings.TrimSpace(g.RepoURL)) {
		return fmt.Errorf("git: unsupported repository URL %q (use https://, ssh://, or git@host:path)", g.RepoURL)
	}
	if strings.HasPrefix(strings.ToLower(g.RepoURL), "https://") {
		if err := ValidatePublicHTTPURL(g.RepoURL); err != nil {
			return err
		}
	}
	br := g.Branch
	if br == "" {
		br = "main"
	}
	if !reGitBranch.MatchString(br) || strings.Contains(br, "..") {
		return fmt.Errorf("git: invalid branch %q", g.Branch)
	}
	if !webstack.ValidDocroot(g.DeployDir) {
		return fmt.Errorf("git: invalid deploy directory %q", g.DeployDir)
	}
	return nil
}

// DeployArgs constructs safe argv arrays for `git` inside the tenant's UID (zero sh -c).
// WorkTree points inside /srv/tenants/<uid>/<DeployDir>; GitDir stays separate under /srv/tenants/<uid>/.ultrapanel-git/<Name>.git
// so `.git` is never exposed inside public_html.
func (g GitRepo) DeployArgs(tenantRoot string, isExistingRepo bool) (gitDir, workTree string, args []string, err error) {
	if err := g.Validate(); err != nil {
		return "", "", nil, err
	}
	br := g.Branch
	if br == "" {
		br = "main"
	}
	home := filepath.Join(tenantRoot, strconv.FormatUint(uint64(g.UID), 10))
	gitDir = filepath.Join(home, ".ultrapanel-git", g.Name+".git")
	workTree = filepath.Join(home, filepath.FromSlash(g.DeployDir))
	if isExistingRepo {
		return gitDir, workTree, []string{
			"git", "--git-dir=" + gitDir, "--work-tree=" + workTree,
			"fetch", "--depth=1", "origin", br,
		}, nil
	}
	return gitDir, workTree, []string{
		"git", "clone", "--bare", "--depth=1", "--branch", br, "--", g.RepoURL, gitDir,
	}, nil
}

// CheckoutArgs constructs safe `git checkout -f FETCH_HEAD` / branch checkout into WorkTree without exposing `.git`.
func (g GitRepo) CheckoutArgs(gitDir, workTree string) []string {
	br := g.Branch
	if br == "" {
		br = "main"
	}
	return []string{
		"git", "--git-dir=" + gitDir, "--work-tree=" + workTree,
		"checkout", "-f", br,
	}
}

// Runner executes Git clone/fetch + clean work-tree checkout strictly under `runuser -u t<uid>`.
type Runner struct {
	Command func(ctx context.Context, name string, args ...string) *exec.Cmd
}

func (r Runner) execAsTenant(ctx context.Context, uid uint32, argv ...string) (string, error) {
	user := fmt.Sprintf("t%d", uid)
	full := append([]string{"-u", user, "--"}, argv...)
	var cmd *exec.Cmd
	if r.Command != nil {
		cmd = r.Command(ctx, "runuser", full...)
	} else {
		cmd = exec.CommandContext(ctx, "runuser", full...)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.String(), errors.New(msg)
	}
	return strings.TrimSpace(out.String()), nil
}
