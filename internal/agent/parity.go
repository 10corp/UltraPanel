package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/appinstall"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/mailcfg"
	"github.com/10corp/ultrapanel/internal/webstack"
)

func (s *Service) ManageApp(ctx context.Context, req *agentv1.ManageAppRequest) (*agentv1.ManageAppResponse, error) {
	if s.Sites == nil {
		return nil, status.Error(codes.FailedPrecondition, "node lacks web role")
	}
	if req.GetUnixUid() < webstack.MinUID {
		return nil, status.Error(codes.InvalidArgument, "invalid tenant uid")
	}
	tenantHome := filepath.Join(s.Sites.Paths.TenantRoot, strconv.FormatUint(uint64(req.GetUnixUid()), 10))
	if req.GetAction() == "scan_apps" {
		if s.dryRunMode() {
			return &agentv1.ManageAppResponse{Message: "Dry-run simulated app scan"}, nil
		}
		found, err := appinstall.ScanApps(s.Sites.Paths.TenantRoot, req.GetUnixUid())
		if err != nil {
			return nil, status.Errorf(codes.Internal, "app scan failed: %v", err)
		}
		out := make([]*agentv1.DetectedAppSpec, 0, len(found))
		for _, d := range found {
			out = append(out, &agentv1.DetectedAppSpec{
				AppSlug: d.AppSlug, Name: d.Name, Kind: d.Kind, Version: d.Version, Docroot: d.Docroot,
			})
		}
		return &agentv1.ManageAppResponse{
			Message:  fmt.Sprintf("Detected %d application(s)", len(out)),
			Detected: out,
		}, nil
	}

	if !webstack.ValidDocroot(req.GetDocroot()) {
		return nil, status.Error(codes.InvalidArgument, "invalid docroot")
	}
	targetDir := filepath.Join(tenantHome, filepath.FromSlash(req.GetDocroot()))

	switch req.GetAction() {
	case "install_cms":
		appSpec, ok := appinstall.LookupApp(req.GetAppSlug())
		if !ok {
			return nil, status.Errorf(codes.InvalidArgument, "unknown app slug %q", req.GetAppSlug())
		}
		if s.dryRunMode() {
			return &agentv1.ManageAppResponse{Message: "Dry-run simulated install for " + appSpec.Name}, nil
		}
		// Ensure target docroot exists as the tenant UID (never mkdir as root inside tenant home).
		if err := mkdirAsTenant(ctx, req.GetUnixUid(), tenantHome, req.GetDocroot()); err != nil {
			return nil, status.Error(codes.Internal, "failed to prepare app directory")
		}
		homeRoot, err := os.OpenRoot(tenantHome)
		if err != nil {
			return nil, status.Error(codes.Internal, "tenant home unavailable")
		}
		defer homeRoot.Close()
		if err := verifyNoSymlinkChain(homeRoot, req.GetDocroot()); err != nil {
			return nil, status.Error(codes.PermissionDenied, "symlinks are not allowed in app docroot path")
		}
		uidInt := int(req.GetUnixUid())
		n, err := appinstall.DownloadAndExtractWithOwner(ctx, nil, appSpec, targetDir, uidInt, uidInt)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "app installation failed: %v", err)
		}
		configuredFile := ""
		if req.GetDbName() != "" {
			cfgFile, cerr := appinstall.ConfigureCMSDB(targetDir, appSpec, appinstall.DBConfig{
				Name:    req.GetDbName(),
				User:    req.GetDbUser(),
				Pass:    req.GetDbPassword(),
				Host:    req.GetDbHost(),
				SiteURL: req.GetSiteUrl(),
			}, uidInt, uidInt)
			if cerr != nil {
				return nil, status.Errorf(codes.Internal, "app config failed: %v", cerr)
			}
			configuredFile = cfgFile
		}
		// Best-effort SELinux MCS label alignment as the tenant user so rootless PHP-FPM can access files immediately.
		if level, lerr := webstack.MCSLevel(req.GetUnixUid()); lerr == nil {
			user := fmt.Sprintf("t%d", req.GetUnixUid())
			cmd := exec.CommandContext(ctx, "runuser", "-u", user, "--", "chcon", "-R", "-h", "-l", level, "--", targetDir)
			cmd.Env = []string{"HOME=" + tenantHome, "PATH=/usr/bin:/bin"}
			_ = cmd.Run()
		}
		msg := fmt.Sprintf("Installed %s %s (%d files extracted)", appSpec.Name, appSpec.Version, n)
		if configuredFile != "" {
			msg += fmt.Sprintf("; wrote %s", configuredFile)
		}
		return &agentv1.ManageAppResponse{
			Message:        msg,
			FilesExtracted: int32(n),
		}, nil

	case "create_runtime", "start_runtime", "stop_runtime", "restart_runtime", "delete_runtime":
		rt := appinstall.RuntimeApp{
			UID:           req.GetUnixUid(),
			Name:          req.GetName(),
			Runtime:       req.GetRuntime(),
			Version:       req.GetVersion(),
			Docroot:       req.GetDocroot(),
			Port:          int(req.GetPort()),
			StartupCmd:    req.GetStartupCmd(),
			CPUMillicores: int(req.GetCpuMillicores()),
			MemoryMB:      int(req.GetMemoryMb()),
			TasksMax:      int(req.GetTasksMax()),
			IOPSLimit:     int(req.GetIopsLimit()),
			InstallDeps:   req.GetInstallDeps(),
		}
		if rt.Runtime == "nodejs" && rt.Version != "" {
			localRoot := filepath.Join("/var/lib/ultrapanel/nodejs", rt.Version)
			if st, serr := os.Stat(filepath.Join(localRoot, "usr/bin/node")); serr == nil && !st.IsDir() {
				rt.RootfsDir = localRoot
			}
		}
		quadlet, err := rt.RenderQuadlet(tenantHome)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		if s.dryRunMode() {
			return &agentv1.ManageAppResponse{Message: quadlet}, nil
		}
		user := fmt.Sprintf("t%d", rt.UID)
		// Store runtime Quadlets in root-owned /etc/containers/systemd/users/<uid>/ so
		// tenants cannot strip DropCapability=ALL, NoNewPrivileges, or cgroup limits.
		unitDir := filepath.Join("/etc/containers/systemd/users", strconv.FormatUint(uint64(rt.UID), 10))
		unitFile := filepath.Join(unitDir, rt.UnitName()+".container")
		switch req.GetAction() {
		case "create_runtime":
			if err := os.MkdirAll(unitDir, 0o755); err != nil {
				return nil, status.Error(codes.Internal, "prepare runtime unit directory")
			}
			if err := mkdirAsTenant(ctx, rt.UID, tenantHome, req.GetDocroot()); err != nil {
				return nil, status.Error(codes.Internal, "prepare runtime app directory")
			}
			depNote := ""
			if rt.InstallDeps {
				if _, serr := os.Stat(filepath.Join(targetDir, "package.json")); serr == nil {
					if npmArgs, aerr := rt.InstallDepsPodmanArgs(tenantHome); aerr == nil {
						npmCmd := exec.CommandContext(ctx, "runuser", append([]string{"-u", user, "--"}, npmArgs...)...)
						npmCmd.Env = []string{"HOME=" + tenantHome, "PATH=/usr/bin:/bin", fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", rt.UID)}
						if _, nerr := npmCmd.CombinedOutput(); nerr != nil {
							depNote = " (npm install warning: check package.json)"
						} else {
							depNote = " (dependencies installed)"
						}
					}
				}
			}
			if err := writeAtomicRootFile(unitFile, []byte(quadlet), 0o644); err != nil {
				return nil, status.Error(codes.Internal, "write runtime unit")
			}
			_ = runSystemdUser(ctx, user, "daemon-reload")
			if err := runSystemdUser(ctx, user, "restart", rt.UnitName()); err != nil {
				return &agentv1.ManageAppResponse{Message: "Quadlet written; start deferred" + depNote}, nil
			}
			return &agentv1.ManageAppResponse{Message: "Runtime container started on 127.0.0.1:" + strconv.Itoa(rt.Port) + depNote}, nil
		case "start_runtime":
			if err := runSystemdUser(ctx, user, "start", rt.UnitName()); err != nil {
				return nil, status.Error(codes.Internal, "failed to start runtime")
			}
			return &agentv1.ManageAppResponse{Message: "Started " + rt.UnitName()}, nil
		case "stop_runtime":
			if err := runSystemdUser(ctx, user, "stop", rt.UnitName()); err != nil {
				return nil, status.Error(codes.Internal, "failed to stop runtime")
			}
			return &agentv1.ManageAppResponse{Message: "Stopped " + rt.UnitName()}, nil
		case "restart_runtime":
			if err := runSystemdUser(ctx, user, "restart", rt.UnitName()); err != nil {
				return nil, status.Error(codes.Internal, "failed to restart runtime")
			}
			return &agentv1.ManageAppResponse{Message: "Restarted " + rt.UnitName()}, nil
		case "delete_runtime":
			_ = runSystemdUser(ctx, user, "stop", rt.UnitName())
			_ = os.Remove(unitFile)
			_ = runSystemdUser(ctx, user, "daemon-reload")
			return &agentv1.ManageAppResponse{Message: "Removed " + rt.UnitName()}, nil
		}
		return &agentv1.ManageAppResponse{}, nil
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unknown ManageApp action %q", req.GetAction())
	}
}

func (s *Service) ManageGit(ctx context.Context, req *agentv1.ManageGitRequest) (*agentv1.ManageGitResponse, error) {
	if s.Sites == nil {
		return nil, status.Error(codes.FailedPrecondition, "node lacks web role")
	}
	repo := appinstall.GitRepo{
		UID:       req.GetUnixUid(),
		Name:      req.GetName(),
		RepoURL:   req.GetRepoUrl(),
		Branch:    req.GetBranch(),
		DeployDir: req.GetDeployDir(),
	}
	if err := repo.Validate(); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if s.dryRunMode() {
		return &agentv1.ManageGitResponse{Output: "Dry-run Git deploy simulated", Commit: "0000000"}, nil
	}
	_, statDirErr := os.Stat(filepath.Join(s.Sites.Paths.TenantRoot, strconv.FormatUint(uint64(repo.UID), 10), ".ultrapanel-git", repo.Name+".git"))
	exists := statDirErr == nil
	gitDir, workTree, args, err := repo.DeployArgs(s.Sites.Paths.TenantRoot, exists)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	user := fmt.Sprintf("t%d", repo.UID)
	tenantHome := filepath.Join(s.Sites.Paths.TenantRoot, strconv.FormatUint(uint64(repo.UID), 10))
	tenantEnv := []string{"HOME=" + tenantHome, "PATH=/usr/bin:/bin", "GIT_TERMINAL_PROMPT=0"}
	if err := mkdirAsTenant(ctx, repo.UID, tenantHome, ".ultrapanel-git"); err != nil {
		return nil, status.Error(codes.Internal, "prepare git directory")
	}
	if err := mkdirAsTenant(ctx, repo.UID, tenantHome, repo.DeployDir); err != nil {
		return nil, status.Error(codes.Internal, "prepare deploy directory")
	}

	cmd := exec.CommandContext(ctx, "runuser", append([]string{"-u", user, "--"}, args...)...)
	cmd.Env = tenantEnv
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, status.Error(codes.Internal, "git fetch/clone failed")
	}
	coArgs := repo.CheckoutArgs(gitDir, workTree)
	coCmd := exec.CommandContext(ctx, "runuser", append([]string{"-u", user, "--"}, coArgs...)...)
	coCmd.Env = tenantEnv
	coOut, err := coCmd.CombinedOutput()
	if err != nil {
		return nil, status.Error(codes.Internal, "git checkout failed")
	}
	revCmd := exec.CommandContext(ctx, "runuser", "-u", user, "--", "git", "--git-dir="+gitDir, "rev-parse", "--short", "HEAD")
	revCmd.Env = tenantEnv
	revOut, _ := revCmd.Output()
	return &agentv1.ManageGitResponse{
		Output: strings.TrimSpace(string(out) + "\n" + string(coOut)),
		Commit: strings.TrimSpace(string(revOut)),
	}, nil
}

func (s *Service) TailSiteLogs(ctx context.Context, req *agentv1.TailSiteLogsRequest) (*agentv1.TailSiteLogsResponse, error) {
	if s.Sites == nil {
		return nil, status.Error(codes.FailedPrecondition, "node lacks web role")
	}
	dom := strings.ToLower(strings.TrimSpace(req.GetDomain()))
	if !webstack.ValidDomain(dom) {
		return nil, status.Error(codes.InvalidArgument, "invalid domain name")
	}
	logRoot, err := os.OpenRoot(s.Sites.Paths.LogDir)
	if err != nil {
		return &agentv1.TailSiteLogsResponse{}, nil
	}
	defer logRoot.Close()

	suffix := ".access.log"
	if req.GetKind() == "error" {
		suffix = ".error.log"
	}
	f, err := logRoot.Open(dom + suffix)
	if err != nil {
		return &agentv1.TailSiteLogsResponse{}, nil
	}
	defer f.Close()

	parsed := webstack.ParseAccessLog(f, req.GetStatusClass(), req.GetQuery(), int(req.GetLimit()))
	out := make([]*agentv1.SiteLogEntrySpec, 0, len(parsed))
	for _, e := range parsed {
		out = append(out, &agentv1.SiteLogEntrySpec{
			Timestamp: e.Timestamp, ClientIp: e.ClientIP, Method: e.Method,
			Uri: e.URI, Status: int32(e.Status), Size: e.Size, DurationS: e.DurationS, Raw: e.Raw,
		})
	}
	return &agentv1.TailSiteLogsResponse{Entries: out}, nil
}

func (s *Service) ManageMailQueue(ctx context.Context, req *agentv1.ManageMailQueueRequest) (*agentv1.ManageMailQueueResponse, error) {
	if s.Mail == nil {
		return nil, status.Error(codes.FailedPrecondition, "node lacks mail role")
	}
	switch req.GetAction() {
	case "", "list":
		if s.dryRunMode() {
			return &agentv1.ManageMailQueueResponse{}, nil
		}
		raw, err := exec.CommandContext(ctx, "postqueue", "-j").Output()
		if err != nil {
			return &agentv1.ManageMailQueueResponse{Message: "postqueue unavailable: " + err.Error()}, nil
		}
		items := mailcfg.ParsePostqueueJSON(raw)
		out := make([]*agentv1.MailQueueItemSpec, 0, len(items))
		for _, it := range items {
			out = append(out, &agentv1.MailQueueItemSpec{
				QueueId: it.QueueID, QueueName: it.QueueName, ArrivalTime: it.ArrivalTime,
				Size: it.Size, Sender: it.Sender, Recipients: it.Recipients, Reason: it.Reason,
			})
		}
		return &agentv1.ManageMailQueueResponse{Queue: out}, nil
	case "track":
		if s.dryRunMode() {
			return &agentv1.ManageMailQueueResponse{}, nil
		}
		f, err := os.Open("/var/log/maillog")
		if err != nil {
			return &agentv1.ManageMailQueueResponse{}, nil
		}
		defer f.Close()
		evs := mailcfg.ParseMailLog(f, req.GetFilterDomain(), req.GetStatusFilter(), int(req.GetLimit()))
		out := make([]*agentv1.MailDeliveryEventSpec, 0, len(evs))
		for _, e := range evs {
			out = append(out, &agentv1.MailDeliveryEventSpec{
				Timestamp: e.Timestamp, QueueId: e.QueueID, Direction: e.Direction,
				Sender: e.Sender, Recipient: e.Recipient, Status: e.Status, Detail: e.Detail,
			})
		}
		return &agentv1.ManageMailQueueResponse{Tracking: out}, nil
	case "flush", "retry", "hold", "release", "delete", "delete-all":
		bin, args, err := mailcfg.QueueActionArgs(req.GetAction(), req.GetQueueId())
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		if s.dryRunMode() {
			return &agentv1.ManageMailQueueResponse{Message: "Dry-run queue command: " + bin + " " + strings.Join(args, " ")}, nil
		}
		out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
		if err != nil {
			return nil, status.Errorf(codes.Internal, "%s: %s (%v)", bin, strings.TrimSpace(string(out)), err)
		}
		return &agentv1.ManageMailQueueResponse{Message: "Queue action " + req.GetAction() + " executed."}, nil
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unknown mail queue action %q", req.GetAction())
	}
}

func (s *Service) SyncDNSCluster(ctx context.Context, req *agentv1.SyncDNSClusterRequest) (*agentv1.SyncDNSClusterResponse, error) {
	if s.DNS == nil {
		return nil, status.Error(codes.FailedPrecondition, "node lacks dns role")
	}
	peers := make([]dnszone.ClusterPeer, 0, len(req.GetPeers()))
	activeCount := 0
	for _, p := range req.GetPeers() {
		cp := dnszone.ClusterPeer{
			ID: p.GetId(), Name: p.GetName(), IPv4: p.GetIpv4(), Port: int(p.GetPort()),
			TSIGName: p.GetTsigKeyName(), TSIGAlgo: p.GetTsigAlgo(), Enabled: p.GetEnabled(),
		}
		if err := dnszone.ValidateClusterPeer(cp); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		if cp.Enabled {
			activeCount++
		}
		peers = append(peers, cp)
	}
	rendered := string(dnszone.RenderClusterConf(peers))
	if !s.dryRunMode() {
		if s.DNS.Dir != "" {
			// Write secondary peers include file atomically under named dir and issue rndc notify.
			dir := "/etc/named/ultrapanel"
			_ = os.MkdirAll(dir, 0o750)
			if err := writeAtomicRootFile(filepath.Join(dir, "cluster-peers.conf"), []byte(rendered), 0o640); err != nil {
				return nil, status.Error(codes.Internal, "write cluster config failed")
			}
			_ = exec.CommandContext(ctx, "rndc", "reconfig").Run()
		}
		for _, o := range req.GetOrigins() {
			if dnszone.ValidOrigin(o) {
				if s.DNS.PowerDNS != nil {
					_ = exec.CommandContext(ctx, "pdns_control", "notify", o).Run()
				}
				if s.DNS.Dir != "" {
					_ = exec.CommandContext(ctx, "rndc", "notify", o).Run()
				}
			}
		}
	}
	return &agentv1.SyncDNSClusterResponse{RenderedConf: rendered, NotifiedPeers: int32(activeCount)}, nil
}

// mkdirAsTenant creates rel inside tenantHome strictly as the unprivileged tenant UID
// so symlinks inside tenant space can never redirect a root mkdir outside home.
func mkdirAsTenant(ctx context.Context, uid uint32, tenantHome, rel string) error {
	clean, err := cleanRel(rel)
	if err != nil {
		return err
	}
	if clean == "." {
		return nil
	}
	target := filepath.Join(tenantHome, filepath.FromSlash(clean))
	cmd := exec.CommandContext(ctx, "runuser", "-u", fmt.Sprintf("t%d", uid), "--", "mkdir", "-p", "--", target)
	cmd.Env = []string{"HOME=" + tenantHome, "PATH=/usr/bin:/bin"}
	return cmd.Run()
}

// verifyNoSymlinkChain ensures every existing path segment of rel inside root is not a symlink.
func verifyNoSymlinkChain(root *os.Root, rel string) error {
	clean, err := cleanRel(rel)
	if err != nil {
		return err
	}
	if clean == "." {
		return nil
	}
	cur := ""
	for _, part := range strings.Split(clean, "/") {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		st, err := root.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink rejected at %q", cur)
		}
	}
	return nil
}

func writeAtomicRootFile(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, ".up-tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func runSystemdUser(ctx context.Context, user string, args ...string) error {
	full := append([]string{"--machine=" + user + "@.host", "--user"}, args...)
	cmd := exec.CommandContext(ctx, "systemctl", full...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	return cmd.Run()
}
