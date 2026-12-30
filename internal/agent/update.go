package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/updater"
)

// UpdateManager holds configuration and callbacks for channel-based system updates.
type UpdateManager struct {
	ChannelEnvPath string
	YumRepoPath    string
	GPGKeyPath     string
	StatePath      string
	LockPath       string
	LogPath        string
	MigratorEnv    string
	HTTPClient     *http.Client
	DryRun         bool
	SyncApply      bool // tests: run synchronously instead of background goroutine
	InstallRPM     func(ctx context.Context, rpmPath string) error
	UpgradeStack   func(ctx context.Context, scope string) error
	RefreshRootfs  func(ctx context.Context, scope, channel, repoBaseURL string) ([]string, error)
	RestartTenants func(ctx context.Context, refreshedRoots []string) error
	RestartHostSvc func(ctx context.Context) error
	SyncTimer      func(ctx context.Context, policy string) error

	mu      sync.Mutex
	running bool
}

func (s *Service) updateManager() *UpdateManager {
	if s.Updates != nil {
		return s.Updates
	}
	return &UpdateManager{DryRun: s.dryRunMode()}
}

func (m *UpdateManager) paths() (envPath, repoPath, gpgPath, statePath, lockPath, logPath, migratorEnv string) {
	envPath = m.ChannelEnvPath
	if envPath == "" {
		envPath = updater.DefaultChannelEnvPath
	}
	repoPath = m.YumRepoPath
	if repoPath == "" {
		repoPath = updater.DefaultYumRepoPath
	}
	gpgPath = m.GPGKeyPath
	if gpgPath == "" {
		gpgPath = updater.DefaultGPGKeyPath
	}
	statePath = m.StatePath
	if statePath == "" {
		statePath = updater.DefaultStatePath
	}
	lockPath = m.LockPath
	if lockPath == "" {
		lockPath = updater.DefaultUpdateLockPath
	}
	logPath = m.LogPath
	if logPath == "" {
		logPath = updater.DefaultUpdateLogPath
	}
	migratorEnv = m.MigratorEnv
	if migratorEnv == "" {
		migratorEnv = "/etc/ultrapanel/migrator.env"
	}
	return
}

func (m *UpdateManager) isRunning(lockPath string) bool {
	m.mu.Lock()
	r := m.running
	m.mu.Unlock()
	if r {
		return true
	}
	return updater.IsUpdateLockHeld(lockPath)
}

func protoToChannel(c agentv1.UpdateChannel) (string, error) {
	switch c {
	case agentv1.UpdateChannel_UPDATE_CHANNEL_STABLE:
		return updater.ChannelStable, nil
	case agentv1.UpdateChannel_UPDATE_CHANNEL_BETA:
		return updater.ChannelBeta, nil
	default:
		return "", status.Error(codes.InvalidArgument, "update channel must be stable or beta")
	}
}

func channelToProto(ch string) agentv1.UpdateChannel {
	switch ch {
	case updater.ChannelStable:
		return agentv1.UpdateChannel_UPDATE_CHANNEL_STABLE
	case updater.ChannelBeta:
		return agentv1.UpdateChannel_UPDATE_CHANNEL_BETA
	default:
		return agentv1.UpdateChannel_UPDATE_CHANNEL_UNSPECIFIED
	}
}

func (s *Service) GetUpdateStatus(ctx context.Context, _ *agentv1.GetUpdateStatusRequest) (*agentv1.GetUpdateStatusResponse, error) {
	m := s.updateManager()
	envPath, _, _, statePath, lockPath, logPath, _ := m.paths()

	cfg, err := updater.ReadChannelConfig(envPath)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "read channel config: %v", err)
	}
	installed := updater.ReadInstalledVersion(statePath)
	resp := &agentv1.GetUpdateStatusResponse{
		InstalledVersion: installed,
		ActiveChannel:    channelToProto(cfg.Channel),
		AutoPolicy:       cfg.AutoPolicy,
		RepoBaseUrl:      cfg.RepoBaseURL,
		UpdateRunning:    m.isRunning(lockPath),
		LastResult:       cfg.LastResult,
		LogTail:          updater.ReadLogTail(logPath, 32<<10, 120),
	}

	var pubKey []byte
	if strings.TrimSpace(cfg.ReleasePubKey) != "" {
		k, kerr := updater.DecodeEd25519PubKey(cfg.ReleasePubKey)
		if kerr != nil {
			resp.ManifestError = kerr.Error()
			return resp, nil
		}
		pubKey = k
	}

	fctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	doc, ferr := updater.FetchAndVerifyChannels(fctx, m.HTTPClient, cfg.RepoBaseURL, pubKey)
	if ferr != nil {
		resp.ManifestError = ferr.Error()
		return resp, nil
	}

	toProto := func(ch string) *agentv1.ChannelReleaseInfo {
		e, ok := doc.Channels[ch]
		if !ok {
			return nil
		}
		avail := false
		if cmp, cerr := updater.CompareVersions(e.Version, installed); cerr == nil && cmp > 0 {
			avail = true
		}
		return &agentv1.ChannelReleaseInfo{
			Version:           e.Version,
			RpmName:           e.RPMName,
			RpmUrl:            e.RPMURL,
			Sha512Url:         e.SHA512URL,
			RepoUrl:           e.RepoURL,
			ReleasedAt:        e.ReleasedAt,
			Notes:             e.Notes,
			Sha512Verified:    e.SHA512Verified,
			SignatureVerified: e.SignatureVerified,
			UpdateAvailable:   avail,
		}
	}
	resp.Stable = toProto(updater.ChannelStable)
	resp.Beta = toProto(updater.ChannelBeta)
	return resp, nil
}

func (s *Service) SetUpdateChannel(_ context.Context, req *agentv1.SetUpdateChannelRequest) (*agentv1.SetUpdateChannelResponse, error) {
	ch, err := protoToChannel(req.GetChannel())
	if err != nil {
		return nil, err
	}
	m := s.updateManager()
	envPath, repoPath, gpgPath, _, lockPath, logPath, _ := m.paths()
	if m.isRunning(lockPath) {
		return nil, status.Error(codes.FailedPrecondition, "cannot switch channels while an update is running")
	}

	cfg, err := updater.ReadChannelConfig(envPath)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "read channel config: %v", err)
	}
	cfg.Channel = ch
	if err := updater.WriteChannelConfig(envPath, cfg); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "write channel config: %v", err)
	}
	if err := updater.WriteYumRepo(repoPath, cfg.RepoBaseURL, ch, gpgPath); err != nil {
		return nil, status.Errorf(codes.Internal, "write yum repo: %v", err)
	}
	repoURL := strings.TrimRight(cfg.RepoBaseURL, "/") + "/" + ch + "/rpms/"
	updater.AppendLog(logPath, fmt.Sprintf("Active update channel switched to %s (%s)", ch, repoURL))

	return &agentv1.SetUpdateChannelResponse{
		ActiveChannel: channelToProto(ch),
		RepoUrl:       repoURL,
		Message:       fmt.Sprintf("Switched active update channel to %s", ch),
	}, nil
}

func (s *Service) SetUpdatePolicy(ctx context.Context, req *agentv1.SetUpdatePolicyRequest) (*agentv1.SetUpdatePolicyResponse, error) {
	policy, err := updater.NormalizeAutoPolicy(req.GetPolicy())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	m := s.updateManager()
	envPath, _, _, _, lockPath, logPath, _ := m.paths()
	if m.isRunning(lockPath) {
		return nil, status.Error(codes.FailedPrecondition, "cannot change update policy while an update is running")
	}

	cfg, err := updater.ReadChannelConfig(envPath)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "read channel config: %v", err)
	}
	cfg.AutoPolicy = policy
	if err := updater.WriteChannelConfig(envPath, cfg); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "write channel config: %v", err)
	}

	syncTimer := m.SyncTimer
	if syncTimer == nil && !m.DryRun && !s.dryRunMode() {
		syncTimer = updater.DefaultStackManager(m.HTTPClient, logPath).SyncAutoUpdateTimer
	}
	if syncTimer != nil {
		if terr := syncTimer(ctx, policy); terr != nil {
			return nil, status.Errorf(codes.Internal, "sync update timer: %v", terr)
		}
	}
	updater.AppendLog(logPath, "Automatic update policy set to "+policy)
	return &agentv1.SetUpdatePolicyResponse{
		Policy:  policy,
		Message: "Automatic update policy saved (" + policy + ").",
	}, nil
}

func (s *Service) ApplySystemUpdate(ctx context.Context, req *agentv1.ApplySystemUpdateRequest) (*agentv1.ApplySystemUpdateResponse, error) {
	ch, err := protoToChannel(req.GetChannel())
	if err != nil {
		return nil, err
	}
	scope, err := updater.NormalizeUpdateScope(req.GetScope())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	m := s.updateManager()
	envPath, repoPath, gpgPath, statePath, lockPath, logPath, migratorEnv := m.paths()

	m.mu.Lock()
	if m.running || updater.IsUpdateLockHeld(lockPath) {
		m.mu.Unlock()
		return nil, status.Error(codes.FailedPrecondition, "another update is already in progress")
	}
	cfg, cerr := updater.ReadChannelConfig(envPath)
	if cerr != nil {
		m.mu.Unlock()
		return nil, status.Errorf(codes.Internal, "read channel config: %v", cerr)
	}

	var pubKey []byte
	if strings.TrimSpace(cfg.ReleasePubKey) != "" {
		k, kerr := updater.DecodeEd25519PubKey(cfg.ReleasePubKey)
		if kerr != nil {
			m.mu.Unlock()
			return nil, status.Errorf(codes.FailedPrecondition, "invalid release pubkey: %v", kerr)
		}
		pubKey = k
	}

	// Verify channels.json eagerly before returning started=true cleanly.
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	doc, ferr := updater.FetchAndVerifyChannels(pctx, m.HTTPClient, cfg.RepoBaseURL, pubKey)
	cancel()
	if ferr != nil {
		m.mu.Unlock()
		updater.AppendLog(logPath, "ERROR: preflight failed: "+ferr.Error())
		return nil, status.Errorf(codes.FailedPrecondition, "verify channels manifest: %v", ferr)
	}
	targetEntry, ok := doc.Channels[ch]
	if !ok {
		m.mu.Unlock()
		return nil, status.Errorf(codes.NotFound, "channel %q missing from channels.json", ch)
	}

	m.running = true
	m.mu.Unlock()

	runApply := func(runCtx context.Context) error {
		defer func() {
			m.mu.Lock()
			m.running = false
			m.mu.Unlock()
		}()
		dry := m.DryRun || s.dryRunMode()
		dlClient := m.HTTPClient
		if dlClient == nil {
			dlClient = updater.NewDownloadHTTPClient()
		}
		stackMgr := updater.DefaultStackManager(dlClient, logPath)
		upgradeStack := m.UpgradeStack
		refreshContainers := m.RefreshRootfs
		restartContainers := m.RestartTenants
		restartHostSvc := m.RestartHostSvc
		if !dry && os.Geteuid() == 0 {
			if upgradeStack == nil {
				upgradeStack = stackMgr.UpgradeHostStack
			}
			if refreshContainers == nil {
				refreshContainers = stackMgr.RefreshContainerRuntimes
			}
			if restartContainers == nil {
				restartContainers = stackMgr.RestartUpdatedTenantContainers
			}
			if restartHostSvc == nil {
				restartHostSvc = stackMgr.RestartOutdatedHostServices
			}
		}

		applyOpts := updater.ApplyOptions{
			Channel:                 ch,
			Scope:                   scope,
			RepoBaseURL:             cfg.RepoBaseURL,
			PubKey:                  pubKey,
			ChannelEnvPath:          envPath,
			YumRepoPath:             repoPath,
			GPGKeyPath:              gpgPath,
			StatePath:               statePath,
			LockPath:                lockPath,
			LogPath:                 logPath,
			HTTPClient:              dlClient,
			DryRun:                  dry,
			InstallRPM:              m.InstallRPM,
			UpgradeStack:            upgradeStack,
			RefreshContainers:       refreshContainers,
			RestartContainers:       restartContainers,
			RestartOutdatedServices: restartHostSvc,
			Migrate: func(mCtx context.Context) error {
				if os.Geteuid() != 0 {
					return nil
				}
				if _, serr := os.Stat(migratorEnv); serr != nil {
					return nil
				}
				out, merr := exec.CommandContext(mCtx, "/usr/sbin/ultracli", "migrate", "-env="+migratorEnv).CombinedOutput()
				if merr != nil {
					return fmt.Errorf("ultracli migrate: %v (%s)", merr, strings.TrimSpace(string(out)))
				}
				return nil
			},
			Restart: func(rCtx context.Context) error {
				if os.Geteuid() != 0 {
					return nil
				}
				if err := exec.CommandContext(rCtx, "systemctl", "is-active", "-q", "ultrapanel-api").Run(); err == nil {
					if out, rerr := exec.CommandContext(rCtx, "systemctl", "restart", "ultrapanel-api").CombinedOutput(); rerr != nil {
						return fmt.Errorf("restart ultrapanel-api: %v (%s)", rerr, strings.TrimSpace(string(out)))
					}
				}
				return nil
			},
			HealthCheck: func(hCtx context.Context) error {
				if os.Geteuid() != 0 {
					return nil
				}
				if err := exec.CommandContext(hCtx, "systemctl", "is-active", "-q", "ultrapanel-api").Run(); err != nil {
					return nil
				}
				cl := &http.Client{Timeout: 3 * time.Second}
				deadline := time.Now().Add(20 * time.Second)
				for time.Now().Before(deadline) {
					req, _ := http.NewRequestWithContext(hCtx, http.MethodGet, "http://127.0.0.1:8090/readyz", nil)
					if resp, rerr := cl.Do(req); rerr == nil {
						_ = resp.Body.Close()
						if resp.StatusCode == http.StatusOK {
							return nil
						}
					}
					select {
					case <-hCtx.Done():
						return hCtx.Err()
					case <-time.After(1 * time.Second):
					}
				}
				return errors.New("panel-api /readyz did not become ready after update")
			},
		}
		_, aerr := updater.ApplyChannelUpdate(runCtx, applyOpts)
		// Schedule non-blocking self-restart of panel-agent only after state & logs flush cleanly.
		if aerr == nil && !applyOpts.DryRun && os.Geteuid() == 0 {
			_ = exec.Command("systemctl", "restart", "--no-block", "ultrapanel-agent").Start()
		}
		return aerr
	}

	if m.SyncApply {
		aerr := runApply(ctx)
		if aerr != nil {
			return nil, status.Errorf(codes.Internal, "apply update failed: %v", aerr)
		}
		return &agentv1.ApplySystemUpdateResponse{
			Started:       true,
			Completed:     true,
			Channel:       channelToProto(ch),
			TargetVersion: targetEntry.Version,
			LogTail:       updater.ReadLogTail(logPath, 32<<10, 120),
			Message:       fmt.Sprintf("Updated cleanly to %s (%s)", targetEntry.Version, ch),
		}, nil
	}

	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		_ = runApply(bgCtx)
	}()

	return &agentv1.ApplySystemUpdateResponse{
		Started:       true,
		Completed:     false,
		Channel:       channelToProto(ch),
		TargetVersion: targetEntry.Version,
		LogTail:       updater.ReadLogTail(logPath, 32<<10, 120),
		Message:       fmt.Sprintf("Started update to %s (%s)", targetEntry.Version, ch),
	}, nil
}
