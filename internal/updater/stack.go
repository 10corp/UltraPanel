package updater

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultQuadletUsersDir = "/etc/containers/systemd/users"
	DefaultWebRootDir      = "/var/lib/ultrapanel/web"
	DefaultPHPRootDir      = "/var/lib/ultrapanel/php-fpm"
	DefaultNodeJSRootDir   = "/var/lib/ultrapanel/nodejs"
	DefaultValkeyRootDir   = "/var/lib/ultrapanel/valkey"
	DefaultRPMDeployDir    = "/opt/ultrapanel/current/deploy/el10"
	DefaultShareDeployDir  = "/usr/local/share/ultrapanel/el10"
	DefaultUpcpTimerUnit   = "ultrapanel-upcp.timer"
)

var reNumericUID = regexp.MustCompile(`^[0-9]+$`)

// CmdResult captures command execution output and exit status for stack operations.
type CmdResult struct {
	Stdout   string
	Stderr   string
	Combined string
	ExitCode int
	Err      error
}

// StackRunner abstracts host command execution for unit testing and production Linux calls.
type StackRunner interface {
	Run(ctx context.Context, name string, args ...string) CmdResult
	LookPath(file string) (string, error)
}

type osStackRunner struct{}

func (osStackRunner) LookPath(file string) (string, error) { return exec.LookPath(file) }

func (osStackRunner) Run(ctx context.Context, name string, args ...string) CmdResult {
	cmd := exec.CommandContext(ctx, name, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}
	comb := strings.TrimSpace(outBuf.String() + "\n" + errBuf.String())
	return CmdResult{
		Stdout:   outBuf.String(),
		Stderr:   errBuf.String(),
		Combined: comb,
		ExitCode: exitCode,
		Err:      err,
	}
}

// StackManager implements cPanel upcp-style full-stack updates: host/vendor DNF upgrades,
// smart delta container runtime refreshes, rolling tenant Quadlet restarts, outdated service
// restarts, and systemd auto-update timer synchronization.
type StackManager struct {
	Runner        StackRunner
	HTTPClient    *http.Client
	LogPath       string
	QuadletDir    string
	WebRootDir    string
	PHPRootDir    string
	NodeJSRootDir string
	ValkeyRootDir string
	DeployDirs    []string
	YumReposDir   string
	GPGKeyPath    string
}

// NewDownloadHTTPClient returns an HTTP client with connect/TLS/header timeouts
// and no fixed overall body timeout so multi-hundred-MB tarballs and RPMs finish cleanly under ctx.
func NewDownloadHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	tr.TLSHandshakeTimeout = 15 * time.Second
	tr.ResponseHeaderTimeout = 60 * time.Second
	return &http.Client{Transport: tr}
}

// DefaultStackManager returns a production-configured StackManager writing to logPath.
func DefaultStackManager(cl *http.Client, logPath string) *StackManager {
	if cl == nil {
		cl = NewDownloadHTTPClient()
	}
	if logPath == "" {
		logPath = DefaultUpdateLogPath
	}
	return &StackManager{
		Runner:        osStackRunner{},
		HTTPClient:    cl,
		LogPath:       logPath,
		QuadletDir:    DefaultQuadletUsersDir,
		WebRootDir:    DefaultWebRootDir,
		PHPRootDir:    DefaultPHPRootDir,
		NodeJSRootDir: DefaultNodeJSRootDir,
		ValkeyRootDir: DefaultValkeyRootDir,
		DeployDirs:    []string{DefaultRPMDeployDir, DefaultShareDeployDir},
		YumReposDir:   "/etc/yum.repos.d",
		GPGKeyPath:    DefaultGPGKeyPath,
	}
}

func (m *StackManager) runner() StackRunner {
	if m.Runner != nil {
		return m.Runner
	}
	return osStackRunner{}
}

// SyncAutoUpdateTimer enables or disables ultrapanel-upcp.timer cleanly based on policy.
func (m *StackManager) SyncAutoUpdateTimer(ctx context.Context, policy string) error {
	norm, err := NormalizeAutoPolicy(policy)
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return nil
	}
	unitInstalled := false
	for _, p := range []string{
		"/etc/systemd/system/" + DefaultUpcpTimerUnit,
		"/usr/lib/systemd/system/" + DefaultUpcpTimerUnit,
	} {
		if _, serr := os.Stat(p); serr == nil {
			unitInstalled = true
			break
		}
	}
	if !unitInstalled {
		return nil
	}
	r := m.runner()
	_ = r.Run(ctx, "systemctl", "daemon-reload")
	if norm == PolicyManual {
		res := r.Run(ctx, "systemctl", "disable", "--now", DefaultUpcpTimerUnit)
		if res.Err != nil {
			return fmt.Errorf("disable %s: %v (%s)", DefaultUpcpTimerUnit, res.Err, res.Combined)
		}
		return nil
	}
	res := r.Run(ctx, "systemctl", "enable", "--now", DefaultUpcpTimerUnit)
	if res.Err != nil {
		return fmt.Errorf("enable %s: %v (%s)", DefaultUpcpTimerUnit, res.Err, res.Combined)
	}
	return nil
}

// UpgradeHostStack runs DNF upgrades for host OS and enabled vendor/self-hosted repositories.
func (m *StackManager) UpgradeHostStack(ctx context.Context, scope string) error {
	normScope, err := NormalizeUpdateScope(scope)
	if err != nil {
		return err
	}
	if normScope == ScopePanel {
		return nil
	}
	r := m.runner()
	if _, lerr := r.LookPath("dnf"); lerr != nil {
		return nil
	}
	args := []string{"-y", "--disablerepo=remi*", "upgrade", "--refresh"}
	if normScope == ScopeSecurity {
		args = []string{"-y", "--disablerepo=remi*", "upgrade", "--security", "--refresh"}
	}
	res := r.Run(ctx, "dnf", args...)
	if res.Err != nil {
		return fmt.Errorf("dnf %s: %v (%s)", strings.Join(args, " "), res.Err, res.Combined)
	}

	// Custom signed host RPMs (e.g. ultrapanel-caddy, ultrapanel-coraza-crs) may not carry
	// errata XML in repodata, so explicitly upgrade installed custom packages in security mode.
	if normScope == ScopeSecurity {
		var customInstalled []string
		for _, pkg := range []string{"ultrapanel-caddy", "ultrapanel-coraza-crs"} {
			if q := r.Run(ctx, "rpm", "-q", pkg); q.Err == nil {
				customInstalled = append(customInstalled, pkg)
			}
		}
		if len(customInstalled) > 0 {
			uArgs := append([]string{"-y", "--disablerepo=remi*", "upgrade"}, customInstalled...)
			if uRes := r.Run(ctx, "dnf", uArgs...); uRes.Err != nil {
				return fmt.Errorf("dnf upgrade custom packages: %v (%s)", uRes.Err, uRes.Combined)
			}
		}
	}
	return nil
}

type runtimeTarget struct {
	Kind       string // php | web | nodejs | valkey
	Version    string
	DestDir    string
	TarName    string
	ImageTag   string
	PrimaryPkg string
}

func (m *StackManager) discoverRuntimeTargets() []runtimeTarget {
	var out []runtimeTarget
	if m.PHPRootDir != "" {
		if ents, err := os.ReadDir(m.PHPRootDir); err == nil {
			for _, e := range ents {
				if !e.IsDir() {
					continue
				}
				ver := e.Name()
				if strings.HasSuffix(ver, ".new") || strings.HasSuffix(ver, ".old") {
					continue
				}
				if _, derr := os.Stat(filepath.Join(m.PHPRootDir, ver)); derr == nil {
					tag := strings.ReplaceAll(ver, ".", "")
					out = append(out, runtimeTarget{
						Kind:       "php",
						Version:    ver,
						DestDir:    filepath.Join(m.PHPRootDir, ver),
						TarName:    fmt.Sprintf("localhost_ultrapanel_php-fpm_%s.tar.gz", ver),
						ImageTag:   "localhost/ultrapanel/php-fpm:" + ver,
						PrimaryPkg: "ultrapanel-php" + tag,
					})
				}
			}
		}
	}
	if m.WebRootDir != "" {
		for _, srv := range []string{"nginx", "apache"} {
			dir := filepath.Join(m.WebRootDir, srv)
			if st, err := os.Stat(dir); err == nil && st.IsDir() {
				pkg := "nginx"
				if srv == "apache" {
					pkg = "httpd"
				}
				out = append(out, runtimeTarget{
					Kind:       "web",
					Version:    srv,
					DestDir:    dir,
					TarName:    fmt.Sprintf("localhost_ultrapanel_web-%s_latest.tar.gz", srv),
					ImageTag:   fmt.Sprintf("localhost/ultrapanel/web-%s:latest", srv),
					PrimaryPkg: pkg,
				})
			}
		}
	}
	if m.NodeJSRootDir != "" {
		if ents, err := os.ReadDir(m.NodeJSRootDir); err == nil {
			for _, e := range ents {
				if !e.IsDir() {
					continue
				}
				ver := e.Name()
				if ver != "22" && ver != "24" {
					continue
				}
				out = append(out, runtimeTarget{
					Kind:       "nodejs",
					Version:    ver,
					DestDir:    filepath.Join(m.NodeJSRootDir, ver),
					TarName:    fmt.Sprintf("localhost_ultrapanel_nodejs_%s.tar.gz", ver),
					ImageTag:   "localhost/ultrapanel/nodejs:" + ver,
					PrimaryPkg: "nodejs",
				})
			}
		}
	}
	if m.ValkeyRootDir != "" {
		valkeyDest := m.ValkeyRootDir
		if resolved, err := filepath.EvalSymlinks(filepath.Join(m.ValkeyRootDir, "current")); err == nil {
			valkeyDest = resolved
		}
		if st, err := os.Stat(valkeyDest); err == nil && st.IsDir() {
			out = append(out, runtimeTarget{
				Kind:     "valkey",
				Version:  "latest",
				DestDir:  valkeyDest,
				TarName:  "localhost_ultrapanel_valkey_latest.tar.gz",
				ImageTag: "localhost/ultrapanel/valkey:latest",
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DestDir < out[j].DestDir })
	return out
}

// RefreshContainerRuntimes performs a smart delta check across installed PHP, Web, Node.js,
// and Valkey rootfs directories: pulls prebuilt signed tarballs when repo hashes differ, or
// rebuilds only runtimes whose packages or container OS libraries have pending updates.
func (m *StackManager) RefreshContainerRuntimes(ctx context.Context, scope, channel, repoBaseURL string) ([]string, error) {
	normScope, err := NormalizeUpdateScope(scope)
	if err != nil {
		return nil, err
	}
	if normScope == ScopePanel {
		return nil, nil
	}
	targets := m.discoverRuntimeTargets()
	if len(targets) == 0 {
		return nil, nil
	}
	var refreshed []string
	for _, rt := range targets {
		if remoteHex, hasRemote := m.checkRemoteImageDigest(ctx, channel, repoBaseURL, rt); hasRemote {
			localHex, _ := os.ReadFile(filepath.Join(rt.DestDir, ".image.sha512"))
			if strings.EqualFold(strings.TrimSpace(string(localHex)), remoteHex) {
				continue
			}
			AppendLog(m.LogPath, fmt.Sprintf("Pulling updated %s runtime image (%s)...", rt.Kind, rt.TarName))
			if err := m.pullAndExportImage(ctx, channel, repoBaseURL, rt, remoteHex); err != nil {
				return refreshed, err
			}
			refreshed = append(refreshed, rt.DestDir)
			continue
		}

		need, nerr := m.runtimeNeedsRebuild(ctx, rt, normScope)
		if nerr != nil {
			AppendLog(m.LogPath, fmt.Sprintf("WARN: update check failed for %s: %v", rt.DestDir, nerr))
			continue
		}
		if !need {
			continue
		}
		AppendLog(m.LogPath, fmt.Sprintf("Rebuilding updated %s runtime rootfs (%s)...", rt.Kind, rt.DestDir))
		if err := m.rebuildAndExportRuntime(ctx, rt); err != nil {
			return refreshed, err
		}
		refreshed = append(refreshed, rt.DestDir)
	}
	if len(refreshed) > 0 {
		_ = m.runner().Run(ctx, "podman", "image", "prune", "-f")
	}
	return refreshed, nil
}

func (m *StackManager) checkRemoteImageDigest(ctx context.Context, channel, repoBaseURL string, rt runtimeTarget) (string, bool) {
	if strings.TrimSpace(repoBaseURL) == "" || m.HTTPClient == nil {
		return "", false
	}
	u, err := ValidateRepoURL(repoBaseURL)
	if err != nil {
		return "", false
	}
	ch, err := NormalizeChannel(channel)
	if err != nil {
		return "", false
	}
	shaURL := strings.TrimRight(u.String(), "/") + "/" + ch + "/images/" + rt.TarName + ".sha512"
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	raw, err := fetchSmall(cctx, m.HTTPClient, shaURL, maxChecksumBytes)
	if err != nil {
		return "", false
	}
	wantHex, err := ParseSHA512Sum(raw, rt.TarName)
	if err != nil {
		return "", false
	}
	return wantHex, true
}

func (m *StackManager) pullAndExportImage(ctx context.Context, channel, repoBaseURL string, rt runtimeTarget, wantHex string) error {
	base := strings.TrimRight(repoBaseURL, "/")
	tarURL := base + "/" + channel + "/images/" + rt.TarName
	if err := SameOriginHost(base, tarURL); err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp("", "up-img-pull-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	tarPath := filepath.Join(tmpDir, rt.TarName)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tarURL, nil)
	if err != nil {
		return err
	}
	resp, err := m.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch %s: HTTP %d", tarURL, resp.StatusCode)
	}
	const maxTarBytes = int64(2) << 30
	f, err := os.OpenFile(tarPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	h := sha512.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxTarBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n > maxTarBytes {
		return fmt.Errorf("fetch %s: archive exceeds %d byte safety limit", rt.TarName, maxTarBytes)
	}
	gotHex := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(wantHex))), []byte(gotHex)) != 1 {
		return fmt.Errorf("verify pulled image %s: sha512 mismatch (got %s, want %s)", rt.TarName, gotHex, wantHex)
	}

	r := m.runner()
	res := r.Run(ctx, "podman", "load", "-i", tarPath)
	if res.Err != nil {
		return fmt.Errorf("podman load %s: %v (%s)", rt.TarName, res.Err, res.Combined)
	}
	loadedTag := parseLoadedImageRef(res.Stdout)
	if loadedTag != "" && loadedTag != rt.ImageTag {
		if tRes := r.Run(ctx, "podman", "tag", loadedTag, rt.ImageTag); tRes.Err != nil {
			return fmt.Errorf("podman tag %s %s: %v (%s)", loadedTag, rt.ImageTag, tRes.Err, tRes.Combined)
		}
	}
	return m.exportImageRootfs(ctx, rt.ImageTag, rt.DestDir, wantHex)
}

func parseLoadedImageRef(out string) string {
	var ref string
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if idx := strings.Index(line, "Loaded image:"); idx >= 0 {
			ref = strings.TrimSpace(line[idx+len("Loaded image:"):])
		} else if idx := strings.Index(line, "Loaded image("); idx >= 0 {
			if c := strings.Index(line, ":"); c >= 0 {
				ref = strings.TrimSpace(line[c+1:])
			}
		}
	}
	return ref
}

func (m *StackManager) hasRPMDatabase(destDir string) bool {
	for _, rel := range []string{"usr/lib/sysimage/rpm", "var/lib/rpm"} {
		if st, err := os.Stat(filepath.Join(destDir, rel)); err == nil && st.IsDir() {
			return true
		}
	}
	return false
}

func (m *StackManager) runtimeNeedsRebuild(ctx context.Context, rt runtimeTarget, scope string) (bool, error) {
	if !m.hasRPMDatabase(rt.DestDir) {
		return false, nil
	}
	r := m.runner()
	if _, lerr := r.LookPath("dnf"); lerr != nil {
		return false, nil
	}

	tempRepos, err := m.stageCombinedReposDir(rt.DestDir)
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(tempRepos)

	elVer := detectHostELRelease(rt.DestDir)

	if rt.PrimaryPkg != "" {
		q := r.Run(ctx, "rpm", "--root", rt.DestDir, "-q", "--qf", "%{name}-%{evr}.%{arch}", rt.PrimaryPkg)
		if q.Err == nil && strings.TrimSpace(q.Stdout) != "" {
			inst := strings.TrimSpace(q.Stdout)
			rq := r.Run(ctx, "dnf", "-q", "--refresh", "--setopt=reposdir="+tempRepos, "--releasever="+elVer, "--disablerepo=remi*",
				"repoquery", "--latest-limit=1", "--qf", "%{name}-%{evr}.%{arch}", rt.PrimaryPkg)
			if rq.Err == nil {
				latest := lastNonEmptyLine(rq.Stdout)
				if latest != "" && latest != inst {
					return true, nil
				}
			}
		}
	}

	checkArgs := []string{
		"--installroot=" + rt.DestDir,
		"--setopt=reposdir=" + tempRepos,
		"--releasever=" + elVer,
		"--disablerepo=remi*",
		"-q",
		"check-update",
	}
	if scope == ScopeSecurity {
		checkArgs = append(checkArgs, "--security")
	}
	res := r.Run(ctx, "dnf", checkArgs...)
	switch res.ExitCode {
	case 0:
		return false, nil
	case 100:
		return true, nil
	default:
		return false, fmt.Errorf("dnf check-update exited %d (%s)", res.ExitCode, res.Combined)
	}
}

func (m *StackManager) stageCombinedReposDir(rootfsDir string) (string, error) {
	tmp, err := os.MkdirTemp("", "up-repos-*")
	if err != nil {
		return "", err
	}
	copyRepos := func(srcDir string, onlyVendor bool) {
		ents, err := os.ReadDir(srcDir)
		if err != nil {
			return
		}
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".repo") {
				continue
			}
			lower := strings.ToLower(e.Name())
			if strings.HasPrefix(lower, "remi") {
				continue
			}
			if onlyVendor && !strings.HasPrefix(lower, "nginx") && !strings.HasPrefix(lower, "nodesource") {
				continue
			}
			b, rerr := os.ReadFile(filepath.Join(srcDir, e.Name()))
			if rerr != nil {
				continue
			}
			_ = os.WriteFile(filepath.Join(tmp, e.Name()), b, 0o644)
		}
	}
	copyRepos(m.YumReposDir, false)
	copyRepos(filepath.Join(rootfsDir, "etc", "yum.repos.d"), true)
	return tmp, nil
}

func detectHostELRelease(rootfsDir string) string {
	for _, p := range []string{"/etc/os-release", filepath.Join(rootfsDir, "etc", "os-release")} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(string(b)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "VERSION_ID=") {
				v := strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), `"'`)
				if major, _, _ := strings.Cut(v, "."); major != "" {
					return major
				}
			}
		}
	}
	return "10"
}

func lastNonEmptyLine(s string) string {
	var last string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			last = line
		}
	}
	return last
}

func (m *StackManager) findDeployDir() (string, error) {
	for _, d := range m.DeployDirs {
		if st, err := os.Stat(filepath.Join(d, "Containerfile.php-repo")); err == nil && !st.IsDir() {
			return d, nil
		}
	}
	return "", errors.New("Containerfile deploy directory not found (/opt/ultrapanel/current/deploy/el10 or /usr/local/share/ultrapanel/el10)")
}

func (m *StackManager) rebuildAndExportRuntime(ctx context.Context, rt runtimeTarget) error {
	deployDir, err := m.findDeployDir()
	if err != nil {
		return err
	}
	r := m.runner()
	args := []string{"build", "--no-cache"}
	if _, err := os.Stat(filepath.Join(m.YumReposDir, "ultrapanel.repo")); err == nil {
		args = append(args, "-v", filepath.Join(m.YumReposDir, "ultrapanel.repo")+":/etc/yum.repos.d/ultrapanel.repo:ro")
	}
	if _, err := os.Stat("/etc/pki/rpm-gpg"); err == nil {
		args = append(args, "-v", "/etc/pki/rpm-gpg:/etc/pki/rpm-gpg:ro")
	}
	if st, err := os.Stat("/etc/pki/ultrapanel"); err == nil && st.IsDir() {
		args = append(args, "-v", "/etc/pki/ultrapanel:/etc/pki/ultrapanel:ro")
	}
	exRepo := "no"
	if _, err := os.Stat(filepath.Join(m.YumReposDir, "ultrapanel.repo")); err == nil {
		exRepo = "yes"
	}

	var cf string
	switch rt.Kind {
	case "php":
		tag := strings.ReplaceAll(rt.Version, ".", "")
		if q := r.Run(ctx, "rpm", "--root", rt.DestDir, "-q", "ultrapanel-php"+tag); q.Err == nil {
			cf = "Containerfile.php-repo"
			args = append(args, "--build-arg", "TAG="+tag, "--build-arg", "EXCLUSIVE_REPO="+exRepo)
		} else if rt.Version == "8.4" && r.Run(ctx, "rpm", "--root", rt.DestDir, "-q", "php8.4-php-fpm").Err == nil {
			cf = "Containerfile"
			args = append(args, "--build-arg", "TAG=84")
		} else if !m.hasRPMDatabase(rt.DestDir) {
			cf = "Containerfile.openpanel-php"
			args = append(args, "--pull=newer", "--build-arg", "VERSION="+rt.Version)
		} else {
			return fmt.Errorf("unable to determine Containerfile source for %s", rt.DestDir)
		}
	case "web":
		if rt.Version == "nginx" {
			cf = "Containerfile.web-nginx"
			src := "repo"
			channel := "stable"
			nginxEx := exRepo
			if raw, err := os.ReadFile(filepath.Join(rt.DestDir, "etc", "yum.repos.d", "nginx.repo")); err == nil {
				src = "direct"
				nginxEx = "no"
				channel = detectNginxChannelFromRepo(string(raw))
			}
			args = append(args,
				"--build-arg", "NGINX_SOURCE="+src,
				"--build-arg", "NGINX_CHANNEL="+channel,
				"--build-arg", "EXCLUSIVE_REPO="+nginxEx,
			)
		} else {
			cf = "Containerfile.web-apache"
		}
	case "nodejs":
		cf = "Containerfile.nodejs-repo"
		src := "repo"
		nodeEx := exRepo
		if matches, _ := filepath.Glob(filepath.Join(rt.DestDir, "etc", "yum.repos.d", "nodesource*.repo")); len(matches) > 0 {
			src = "direct"
			nodeEx = "no"
		}
		args = append(args,
			"--build-arg", "NODE_MAJOR="+rt.Version,
			"--build-arg", "NODEJS_SOURCE="+src,
			"--build-arg", "EXCLUSIVE_REPO="+nodeEx,
		)
	default:
		return fmt.Errorf("unsupported local rebuild kind %q", rt.Kind)
	}

	args = append(args, "-t", rt.ImageTag, "-f", filepath.Join(deployDir, cf), deployDir)
	res := r.Run(ctx, "podman", args...)
	if res.Err != nil {
		return fmt.Errorf("podman build %s: %v (%s)", rt.ImageTag, res.Err, res.Combined)
	}
	return m.exportImageRootfs(ctx, rt.ImageTag, rt.DestDir, "")
}

func detectNginxChannelFromRepo(content string) string {
	inMainline := false
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			inMainline = line == "[nginx-mainline]"
			continue
		}
		if inMainline && line == "enabled=1" {
			return "mainline"
		}
	}
	return "stable"
}

func (m *StackManager) exportImageRootfs(ctx context.Context, imageTag, destDir, imageSHA512 string) error {
	r := m.runner()
	cRes := r.Run(ctx, "podman", "create", imageTag, "true")
	if cRes.Err != nil {
		return fmt.Errorf("podman create %s: %v (%s)", imageTag, cRes.Err, cRes.Combined)
	}
	cid := strings.TrimSpace(cRes.Stdout)
	defer func() { _ = r.Run(context.Background(), "podman", "rm", cid) }()

	newDir := destDir + ".new"
	oldDir := destDir + ".old"
	_ = os.RemoveAll(newDir)
	_ = os.RemoveAll(oldDir)
	if err := os.MkdirAll(newDir, 0o755); err != nil {
		return err
	}

	expCmd := exec.CommandContext(ctx, "podman", "export", cid)
	tarCmd := exec.CommandContext(ctx, "tar", "-xp", "--numeric-owner", "-C", newDir)
	pipe, err := expCmd.StdoutPipe()
	if err != nil {
		_ = os.RemoveAll(newDir)
		return err
	}
	tarCmd.Stdin = pipe
	if err := tarCmd.Start(); err != nil {
		_ = os.RemoveAll(newDir)
		return err
	}
	if err := expCmd.Run(); err != nil {
		_ = tarCmd.Wait()
		_ = os.RemoveAll(newDir)
		return fmt.Errorf("podman export %s: %w", cid, err)
	}
	if err := tarCmd.Wait(); err != nil {
		_ = os.RemoveAll(newDir)
		return fmt.Errorf("extract rootfs %s: %w", destDir, err)
	}

	_ = os.RemoveAll(filepath.Join(newDir, "run"))
	_ = os.MkdirAll(filepath.Join(newDir, "run"), 0o755)
	if imageSHA512 != "" {
		_ = os.WriteFile(filepath.Join(newDir, ".image.sha512"), []byte(imageSHA512+"\n"), 0o644)
	}

	_ = os.Rename(destDir, oldDir)
	if err := os.Rename(newDir, destDir); err != nil {
		_ = os.Rename(oldDir, destDir)
		_ = os.RemoveAll(newDir)
		return err
	}
	// Preserve oldDir across running containers until RestartUpdatedTenantContainers rolls them over.
	if rRes := r.Run(ctx, "restorecon", "-R", destDir); rRes.Err != nil {
		AppendLog(m.LogPath, "WARN: restorecon "+destDir+": "+rRes.Combined)
	}
	return nil
}

type restartTarget struct {
	UID  uint32
	Unit string
}

// RestartUpdatedTenantContainers scans rootless Quadlet definitions under /etc/containers/systemd/users,
// performs a rolling systemd try-restart ONLY for active tenant services whose Rootfs matches refreshedRoots,
// and removes deferred .old staging directories once containers have moved onto the updated rootfs.
func (m *StackManager) RestartUpdatedTenantContainers(ctx context.Context, refreshedRoots []string) error {
	if len(refreshedRoots) == 0 {
		return nil
	}
	targets := findTenantUnitsMatchingRoots(m.QuadletDir, refreshedRoots)
	r := m.runner()
	var errs []string
	for _, t := range targets {
		user := fmt.Sprintf("t%d", t.UID)
		xdg := fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", t.UID)
		res := r.Run(ctx, "runuser", "-u", user, "--", "env", xdg, "systemctl", "--user", "try-restart", t.Unit)
		if res.Err != nil {
			errs = append(errs, fmt.Sprintf("%s/%s: %v", user, t.Unit, res.Err))
			continue
		}
		AppendLog(m.LogPath, fmt.Sprintf("Reloaded active container %s (%s)", t.Unit, user))
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	for _, rt := range refreshedRoots {
		clean := filepath.Clean(strings.TrimSpace(rt))
		if clean != "" && clean != "." && clean != "/" {
			if rerr := os.RemoveAll(clean + ".old"); rerr != nil {
				AppendLog(m.LogPath, "WARN: remove "+clean+".old: "+rerr.Error())
			}
		}
	}
	return nil
}

func findTenantUnitsMatchingRoots(quadletDir string, refreshedRoots []string) []restartTarget {
	if quadletDir == "" {
		quadletDir = DefaultQuadletUsersDir
	}
	wantRoots := make(map[string]bool, len(refreshedRoots)*2)
	for _, rt := range refreshedRoots {
		clean := filepath.Clean(strings.TrimSpace(rt))
		if clean != "" && clean != "." && clean != "/" {
			wantRoots[clean] = true
			if resolved, err := filepath.EvalSymlinks(clean); err == nil && resolved != "" {
				wantRoots[filepath.Clean(resolved)] = true
			}
		}
	}
	uidEnts, err := os.ReadDir(quadletDir)
	if err != nil {
		return nil
	}
	var out []restartTarget
	for _, ue := range uidEnts {
		if !ue.IsDir() || !reNumericUID.MatchString(ue.Name()) {
			continue
		}
		uid64, err := strconv.ParseUint(ue.Name(), 10, 32)
		if err != nil || uid64 == 0 {
			continue
		}
		uDir := filepath.Join(quadletDir, ue.Name())
		files, err := os.ReadDir(uDir)
		if err != nil {
			continue
		}
		for _, fe := range files {
			if fe.IsDir() || !strings.HasSuffix(fe.Name(), ".container") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(uDir, fe.Name()))
			if err != nil {
				continue
			}
			if rootfs := parseQuadletRootfs(b); rootfs != "" {
				match := wantRoots[rootfs]
				if !match {
					if resolved, err := filepath.EvalSymlinks(rootfs); err == nil {
						match = wantRoots[filepath.Clean(resolved)]
					}
				}
				if match {
					out = append(out, restartTarget{
						UID:  uint32(uid64),
						Unit: strings.TrimSuffix(fe.Name(), ".container") + ".service",
					})
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UID != out[j].UID {
			return out[i].UID < out[j].UID
		}
		return out[i].Unit < out[j].Unit
	})
	return out
}

func parseQuadletRootfs(data []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && strings.EqualFold(strings.TrimSpace(k), "Rootfs") {
			return filepath.Clean(strings.TrimSpace(v))
		}
	}
	return ""
}

// RestartOutdatedHostServices restarts active non-panel daemons reported by needs-restarting -s
// after host package upgrades (databases first, then edge/mail/dns daemons).
func (m *StackManager) RestartOutdatedHostServices(ctx context.Context) error {
	r := m.runner()
	if _, err := r.LookPath("needs-restarting"); err != nil {
		return nil
	}
	res := r.Run(ctx, "needs-restarting", "-s")
	if res.Err != nil && strings.TrimSpace(res.Stdout) == "" {
		return nil
	}
	svcs := orderServicesForRestart(parseNeedsRestartingServices(res.Stdout))
	if len(svcs) == 0 {
		return nil
	}
	_ = r.Run(ctx, "systemctl", "daemon-reload")
	var errs []string
	for _, svc := range svcs {
		if rRes := r.Run(ctx, "systemctl", "try-restart", svc); rRes.Err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", svc, rRes.Err))
			continue
		}
		AppendLog(m.LogPath, "Restarted updated host service "+svc)
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func parseNeedsRestartingServices(out string) []string {
	allowedHostServices := map[string]bool{
		"postgresql-19.service": true,
		"mysqld.service":        true,
		"valkey.service":        true,
		"crowdsec.service":      true,
		"pdns.service":          true,
		"vinyl.service":         true,
		"caddy.service":         true,
		"nginx.service":         true,
		"httpd.service":         true,
		"postfix.service":       true,
		"dovecot.service":       true,
		"rspamd.service":        true,
		"clamd@scan.service":    true,
	}
	seen := map[string]bool{}
	var svcs []string
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		svc := strings.TrimSpace(sc.Text())
		if svc == "" || strings.HasPrefix(svc, "#") {
			continue
		}
		// Restart only known UltraPanel host daemons; never terminate ultrapanel-upcp, user@uid, NetworkManager, or systemd core units.
		if !allowedHostServices[svc] {
			continue
		}
		if !seen[svc] {
			seen[svc] = true
			svcs = append(svcs, svc)
		}
	}
	return svcs
}

func orderServicesForRestart(svcs []string) []string {
	priority := map[string]int{
		"postgresql-19.service": 1,
		"mysqld.service":        2,
		"valkey.service":        3,
		"crowdsec.service":      4,
		"pdns.service":          5,
		"vinyl.service":         6,
		"caddy.service":         7,
		"postfix.service":       8,
		"dovecot.service":       9,
		"rspamd.service":        10,
	}
	out := append([]string(nil), svcs...)
	sort.Slice(out, func(i, j int) bool {
		pi, okI := priority[out[i]]
		pj, okJ := priority[out[j]]
		if okI && okJ && pi != pj {
			return pi < pj
		}
		if okI != okJ {
			return okI
		}
		return out[i] < out[j]
	})
	return out
}
