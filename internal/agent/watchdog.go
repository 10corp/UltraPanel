package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
)

type serviceCatalogEntry struct {
	Unit     string
	Label    string
	Category string // panel | web | db | mail | dns | security
	Core     bool   // monitored even if systemd unit file uses static/indirect state
}

// managedServiceCatalog lists UltraPanel's EL10 host & control-plane services monitored by the watchdog.
var managedServiceCatalog = []serviceCatalogEntry{
	{Unit: "ultrapanel-api", Label: "UltraPanel Control Plane", Category: "panel", Core: true},
	{Unit: "ultrapanel-agent", Label: "UltraPanel Node Agent", Category: "panel", Core: true},
	{Unit: "caddy", Label: "Caddy Edge & Coraza WAF", Category: "web"},
	{Unit: "vinyl", Label: "Vinyl Cache 9.1 LTS", Category: "web"},
	{Unit: "nginx", Label: "Nginx Origin", Category: "web"},
	{Unit: "httpd", Label: "Apache Origin", Category: "web"},
	{Unit: "postgresql-19", Label: "Percona PostgreSQL 19", Category: "db"},
	{Unit: "mysqld", Label: "Percona MySQL 9.7 LTS", Category: "db"},
	{Unit: "valkey", Label: "Valkey 9 Cache", Category: "db"},
	{Unit: "postfix", Label: "Postfix SMTP", Category: "mail"},
	{Unit: "dovecot", Label: "Dovecot IMAP / POP3", Category: "mail"},
	{Unit: "rspamd", Label: "Rspamd Mail Filter", Category: "mail"},
	{Unit: "clamd@scan", Label: "ClamAV Scanner", Category: "mail"},
	{Unit: "pdns", Label: "PowerDNS Auth 5.1", Category: "dns"},
	{Unit: "crowdsec", Label: "CrowdSec IPS", Category: "security"},
	{Unit: "sshd", Label: "OpenSSH / Chrooted SFTP", Category: "security", Core: true},
}

func lookupManagedService(unit string) (serviceCatalogEntry, bool) {
	u := strings.TrimSuffix(strings.TrimSpace(unit), ".service")
	for _, s := range managedServiceCatalog {
		if s.Unit == u {
			return s, true
		}
	}
	return serviceCatalogEntry{}, false
}

// WatchdogRunner abstracts systemd and process inspection calls so Watchdog logic can be unit-tested cleanly.
type WatchdogRunner interface {
	Output(ctx context.Context, name string, args ...string) ([]byte, error)
	Run(ctx context.Context, name string, args ...string) error
}

type osWatchdogRunner struct{}

func (osWatchdogRunner) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}

func (osWatchdogRunner) Run(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%s %s: %v (%s)", name, strings.Join(args, " "), err, msg)
		}
		return err
	}
	return nil
}

// NodeWatchdog monitors UltraPanel services, system load, CPU, memory, root/tenant disks, and /tmp,
// automatically repairing stopped daemons, runaway tenant PHP pools, and expired /tmp clutter.
type NodeWatchdog struct {
	Runner     WatchdogRunner
	StateDir   string
	TenantRoot string
	RootPath   string
	TmpPath    string
	QuadletDir string
	Hostname   string
	NodeID     string
	DryRun     bool
	Log        *slog.Logger

	sweepMu        sync.Mutex
	mu             sync.Mutex
	policy         *agentv1.WatchdogPolicy
	policyLoaded   bool
	policyWake     chan struct{}
	events         []*agentv1.WatchdogEvent
	eventsLoaded   bool
	manualLoaded   bool
	manualStopped  map[string]bool
	repairHistory  map[string][]time.Time
	lastRepairAt   map[string]time.Time
	repairCounts   map[string]uint32
	lastErrors     map[string]string
	alertCooldowns map[string]time.Time
	prevCPUTotal   uint64
	prevCPUIdle    uint64
}

func defaultWatchdogPolicy() *agentv1.WatchdogPolicy {
	return &agentv1.WatchdogPolicy{
		Enabled:            true,
		AutoRepair:         true,
		CheckIntervalSec:   300,
		LoadThreshold:      0, // 0 => max(4.0, 2*cpu_cores)
		CpuThresholdPct:    90,
		MemThresholdPct:    90,
		DiskThresholdPct:   85,
		TmpThresholdPct:    85,
		TmpCleanupAgeHours: 24,
	}
}

func normalizeIntervalSec(v uint32) uint32 {
	switch v {
	case 300, 600, 900:
		return v
	default:
		return 300
	}
}

type persistedWatchdogPolicy struct {
	Enabled            bool    `json:"enabled"`
	AutoRepair         bool    `json:"auto_repair"`
	CheckIntervalSec   uint32  `json:"check_interval_sec"`
	LoadThreshold      float64 `json:"load_threshold"`
	CPUThresholdPct    uint32  `json:"cpu_threshold_pct"`
	MemThresholdPct    uint32  `json:"mem_threshold_pct"`
	DiskThresholdPct   uint32  `json:"disk_threshold_pct"`
	TmpThresholdPct    uint32  `json:"tmp_threshold_pct"`
	TmpCleanupAgeHours uint32  `json:"tmp_cleanup_age_hours"`
}

func (w *NodeWatchdog) initLocked() {
	if w.policyWake == nil {
		w.policyWake = make(chan struct{}, 1)
	}
	if w.manualStopped == nil {
		w.manualStopped = map[string]bool{}
	}
	if w.repairHistory == nil {
		w.repairHistory = map[string][]time.Time{}
	}
	if w.lastRepairAt == nil {
		w.lastRepairAt = map[string]time.Time{}
	}
	if w.repairCounts == nil {
		w.repairCounts = map[string]uint32{}
	}
	if w.lastErrors == nil {
		w.lastErrors = map[string]string{}
	}
	if w.alertCooldowns == nil {
		w.alertCooldowns = map[string]time.Time{}
	}
	if w.policy == nil {
		w.policy = defaultWatchdogPolicy()
	}
	if !w.policyLoaded && w.StateDir != "" {
		w.policyLoaded = true
		if raw, err := os.ReadFile(filepath.Join(w.StateDir, "watchdog-policy.json")); err == nil {
			var saved persistedWatchdogPolicy
			if json.Unmarshal(raw, &saved) == nil {
				w.policy = &agentv1.WatchdogPolicy{
					Enabled:            saved.Enabled,
					AutoRepair:         saved.AutoRepair,
					CheckIntervalSec:   normalizeIntervalSec(saved.CheckIntervalSec),
					LoadThreshold:      saved.LoadThreshold,
					CpuThresholdPct:    saved.CPUThresholdPct,
					MemThresholdPct:    saved.MemThresholdPct,
					DiskThresholdPct:   saved.DiskThresholdPct,
					TmpThresholdPct:    saved.TmpThresholdPct,
					TmpCleanupAgeHours: saved.TmpCleanupAgeHours,
				}
			}
		}
	}
	if !w.eventsLoaded && w.StateDir != "" {
		w.eventsLoaded = true
		if raw, err := os.ReadFile(filepath.Join(w.StateDir, "watchdog-events.json")); err == nil {
			var list []*agentv1.WatchdogEvent
			if json.Unmarshal(raw, &list) == nil {
				w.events = list
			}
		}
	}
	if !w.manualLoaded && w.StateDir != "" {
		w.manualLoaded = true
		if raw, err := os.ReadFile(filepath.Join(w.StateDir, "watchdog-manual-stopped.json")); err == nil {
			var stopped map[string]bool
			if json.Unmarshal(raw, &stopped) == nil {
				for k, v := range stopped {
					if v {
						w.manualStopped[k] = true
					}
				}
			}
		}
	}
}

func (w *NodeWatchdog) runner() WatchdogRunner {
	if w.Runner != nil {
		return w.Runner
	}
	return osWatchdogRunner{}
}

func (w *NodeWatchdog) log() *slog.Logger {
	if w.Log != nil {
		return w.Log
	}
	return slog.Default()
}

func (w *NodeWatchdog) rootDir() string {
	if w.RootPath != "" {
		return w.RootPath
	}
	return "/"
}

func (w *NodeWatchdog) tenantDir() string {
	if w.TenantRoot != "" {
		return w.TenantRoot
	}
	return "/srv/tenants"
}

func (w *NodeWatchdog) tmpDir() string {
	if w.TmpPath != "" {
		return w.TmpPath
	}
	return "/tmp"
}

func (w *NodeWatchdog) quadletDir() string {
	if w.QuadletDir != "" {
		return w.QuadletDir
	}
	return "/etc/containers/systemd/users"
}

func (w *NodeWatchdog) effectivePolicy() *agentv1.WatchdogPolicy {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.initLocked()
	return proto.CloneOf(w.policy)
}

func (w *NodeWatchdog) SetPolicy(p *agentv1.WatchdogPolicy) {
	if p == nil {
		return
	}
	w.mu.Lock()
	w.initLocked()
	cp := proto.CloneOf(p)
	cp.CheckIntervalSec = normalizeIntervalSec(cp.CheckIntervalSec)
	if cp.CpuThresholdPct < 50 {
		cp.CpuThresholdPct = 90
	}
	if cp.MemThresholdPct < 50 {
		cp.MemThresholdPct = 90
	}
	if cp.DiskThresholdPct < 50 {
		cp.DiskThresholdPct = 85
	}
	if cp.TmpThresholdPct < 50 {
		cp.TmpThresholdPct = 85
	}
	if cp.TmpCleanupAgeHours < 1 {
		cp.TmpCleanupAgeHours = 24
	}
	w.policy = cp
	if w.StateDir != "" {
		if b, merr := json.Marshal(persistedWatchdogPolicy{
			Enabled:            cp.Enabled,
			AutoRepair:         cp.AutoRepair,
			CheckIntervalSec:   cp.CheckIntervalSec,
			LoadThreshold:      cp.LoadThreshold,
			CPUThresholdPct:    cp.CpuThresholdPct,
			MemThresholdPct:    cp.MemThresholdPct,
			DiskThresholdPct:   cp.DiskThresholdPct,
			TmpThresholdPct:    cp.TmpThresholdPct,
			TmpCleanupAgeHours: cp.TmpCleanupAgeHours,
		}); merr != nil {
			w.log().Warn("marshal watchdog policy failed", "err", merr)
		} else if werr := writeState(filepath.Join(w.StateDir, "watchdog-policy.json"), b); werr != nil {
			w.log().Warn("persist watchdog policy failed", "err", werr)
		}
	}
	wake := w.policyWake
	w.mu.Unlock()
	if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

// RunLoop periodically runs service watchdog & resource self-healing in the agent background.
func (w *NodeWatchdog) RunLoop(ctx context.Context) {
	// Wait briefly at startup so services finish booting cleanly before first watchdog sweep.
	select {
	case <-ctx.Done():
		return
	case <-time.After(10 * time.Second):
	}
	for {
		pol := w.effectivePolicy()
		if pol.Enabled && !w.DryRun {
			_, _ = w.RunCheck(ctx, pol, pol.AutoRepair)
		}
		interval := time.Duration(normalizeIntervalSec(pol.CheckIntervalSec)) * time.Second
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-w.policyWake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (w *NodeWatchdog) CollectStatus(ctx context.Context) *agentv1.GetMonitorStatusResponse {
	res := w.collectResources()
	svcs := w.collectServices(ctx)
	w.mu.Lock()
	w.initLocked()
	evCopy := make([]*agentv1.WatchdogEvent, 0, len(w.events))
	for _, ev := range w.events {
		evCopy = append(evCopy, proto.CloneOf(ev))
	}
	polCopy := proto.CloneOf(w.policy)
	w.mu.Unlock()

	return &agentv1.GetMonitorStatusResponse{
		NodeId:       w.NodeID,
		Hostname:     w.Hostname,
		Resources:    res,
		Services:     svcs,
		RecentEvents: evCopy,
		Policy:       polCopy,
		CollectedAt:  time.Now().UTC().Format(time.RFC3339),
	}
}

// RunCheck inspects services, load, CPU, RAM, storage, and /tmp, performs repairs when repair=true,
// records deduplicated events, and returns updated telemetry plus newly triggered events.
func (w *NodeWatchdog) RunCheck(ctx context.Context, override *agentv1.WatchdogPolicy, repair bool) (*agentv1.RunWatchdogCheckResponse, error) {
	w.sweepMu.Lock()
	defer w.sweepMu.Unlock()

	if override != nil {
		w.SetPolicy(override)
	}
	pol := w.effectivePolicy()
	now := time.Now().UTC()

	var triggered []*agentv1.WatchdogEvent
	if !pol.Enabled && !repair {
		return &agentv1.RunWatchdogCheckResponse{
			Status:          w.CollectStatus(ctx),
			TriggeredEvents: nil,
		}, nil
	}

	// 1. Services check + auto-repair
	svcs := w.collectServices(ctx)
	for _, svc := range svcs {
		if !w.shouldMonitorService(svc) {
			continue
		}
		if svc.ActiveState == "active" || svc.ActiveState == "activating" || svc.ActiveState == "reloading" {
			continue
		}
		w.mu.Lock()
		w.initLocked()
		stoppedByAdmin := w.manualStopped[svc.Unit]
		w.mu.Unlock()
		if stoppedByAdmin {
			continue
		}

		ev := w.handleStoppedService(ctx, svc, repair && pol.AutoRepair, now)
		if ev != nil {
			triggered = append(triggered, ev)
		}
	}

	// 2. Resources check + safe mitigation (/tmp cleanup + runaway load mitigation)
	res := w.collectResources()
	if res.TmpUsedPct >= float64(pol.TmpThresholdPct) || res.TmpInodePct >= float64(pol.TmpThresholdPct) {
		if ev := w.handleTmpPressure(res, pol, repair && pol.AutoRepair, now); ev != nil {
			triggered = append(triggered, ev)
		}
	}
	loadThresh := pol.LoadThreshold
	if loadThresh <= 0 {
		cores := float64(res.CpuCores)
		if cores < 1 {
			cores = 1
		}
		loadThresh = max(4.0, cores*2.0)
	}
	if res.Load_1M > loadThresh {
		if ev := w.handleHighLoad(ctx, res, loadThresh, repair && pol.AutoRepair, now); ev != nil {
			triggered = append(triggered, ev)
		}
	}
	if res.CpuUsedPct >= float64(pol.CpuThresholdPct) {
		if ev := w.recordCooldownAlert("cpu", "resource.threshold", "warning", "cpu",
			fmt.Sprintf("CPU utilization is %.1f%% (threshold %d%%)", res.CpuUsedPct, pol.CpuThresholdPct), "", false, now); ev != nil {
			triggered = append(triggered, ev)
		}
	}
	if res.MemUsedPct >= float64(pol.MemThresholdPct) {
		if ev := w.recordCooldownAlert("memory", "resource.threshold", "warning", "memory",
			fmt.Sprintf("Memory utilization is %.1f%% (%d MiB used)", res.MemUsedPct, res.MemUsedBytes>>20), "", false, now); ev != nil {
			triggered = append(triggered, ev)
		}
	}
	if res.RootUsedPct >= float64(pol.DiskThresholdPct) {
		sev := "warning"
		if res.RootUsedPct >= 95 {
			sev = "critical"
		}
		if ev := w.recordCooldownAlert("disk:/", "resource.threshold", sev, "/",
			fmt.Sprintf("Root filesystem (/) usage is %.1f%% (%d MiB free)", res.RootUsedPct, res.RootFreeBytes>>20), "", false, now); ev != nil {
			triggered = append(triggered, ev)
		}
	}
	if res.TenantTotalBytes > 0 && res.TenantUsedPct >= float64(pol.DiskThresholdPct) {
		sev := "warning"
		if res.TenantUsedPct >= 95 {
			sev = "critical"
		}
		if ev := w.recordCooldownAlert("disk:tenants", "resource.threshold", sev, w.tenantDir(),
			fmt.Sprintf("Tenant storage (%s) usage is %.1f%% (%d MiB free)", w.tenantDir(), res.TenantUsedPct, res.TenantFreeBytes>>20), "", false, now); ev != nil {
			triggered = append(triggered, ev)
		}
	}

	st := w.CollectStatus(ctx)
	return &agentv1.RunWatchdogCheckResponse{
		Status:          st,
		TriggeredEvents: triggered,
	}, nil
}

func (w *NodeWatchdog) shouldMonitorService(s *agentv1.MonitoredServiceStatus) bool {
	if s.ActiveState == "unknown" || s.ActiveState == "not-found" {
		return false
	}
	entry, ok := lookupManagedService(s.Unit)
	if !ok {
		return false
	}
	return s.Enabled || entry.Core || s.ActiveState == "failed"
}

func (w *NodeWatchdog) handleStoppedService(ctx context.Context, svc *agentv1.MonitoredServiceStatus, canRepair bool, now time.Time) *agentv1.WatchdogEvent {
	r := w.runner()
	unit := svc.Unit
	w.mu.Lock()
	w.initLocked()
	recent := w.repairHistory[unit]
	var keep []time.Time
	for _, ts := range recent {
		if now.Sub(ts) <= 10*time.Minute {
			keep = append(keep, ts)
		}
	}
	tooManyFlaps := len(keep) >= 3
	if !canRepair || tooManyFlaps || w.DryRun {
		w.mu.Unlock()
		reason := fmt.Sprintf("%s (%s) is %s", svc.Label, unit, svc.ActiveState)
		if tooManyFlaps {
			reason = fmt.Sprintf("%s (%s) stopped repeatedly (%d restarts in 10m); manual inspection required", svc.Label, unit, len(keep))
		}
		return w.recordCooldownAlert("svc-down:"+unit, "service.down", "critical", unit, reason, "", false, now)
	}
	w.repairHistory[unit] = append(keep, now)
	w.mu.Unlock()

	err := r.Run(ctx, "systemctl", "restart", unit)
	after := w.inspectService(ctx, serviceCatalogEntry{Unit: unit, Label: svc.Label, Category: svc.Category})
	if err == nil && after != nil && after.ActiveState == "active" {
		w.mu.Lock()
		w.repairCounts[unit]++
		w.lastRepairAt[unit] = now
		delete(w.lastErrors, unit)
		w.mu.Unlock()
		w.log().Warn("watchdog repaired stopped service", "unit", unit, "label", svc.Label)
		return w.appendEvent(&agentv1.WatchdogEvent{
			Id:           newEventID(),
			AlertType:    "service.repaired",
			Severity:     "warning",
			Target:       unit,
			Summary:      fmt.Sprintf("%s (%s) was %s and was automatically restarted", svc.Label, unit, svc.ActiveState),
			RepairAction: "systemctl restart " + unit,
			Repaired:     true,
			OccurredAt:   now.Format(time.RFC3339),
		})
	}

	errText := "still inactive after restart"
	if err != nil {
		errText = err.Error()
	}
	w.mu.Lock()
	w.lastErrors[unit] = errText
	w.mu.Unlock()
	w.log().Error("watchdog failed to repair stopped service", "unit", unit, "err", errText)
	return w.recordCooldownAlert("svc-fail:"+unit, "service.down", "critical", unit,
		fmt.Sprintf("%s (%s) stopped (%s) and auto-repair failed: %s", svc.Label, unit, svc.ActiveState, errText),
		"systemctl restart "+unit, false, now)
}

func (w *NodeWatchdog) handleTmpPressure(res *agentv1.SystemResourcesSnapshot, pol *agentv1.WatchdogPolicy, canRepair bool, now time.Time) *agentv1.WatchdogEvent {
	beforePct := max(res.TmpUsedPct, res.TmpInodePct)
	if !canRepair || w.DryRun {
		return w.recordCooldownAlert("tmp", "resource.threshold", "warning", "/tmp",
			fmt.Sprintf("%s usage reached %.1f%% (inodes %.1f%%)", w.tmpDir(), res.TmpUsedPct, res.TmpInodePct), "", false, now)
	}

	maxAge := time.Duration(max(1, int(pol.TmpCleanupAgeHours))) * time.Hour
	if beforePct >= 95 && maxAge > 2*time.Hour {
		maxAge = 2 * time.Hour
	}
	removedFiles, freedBytes := cleanupExpiredTmp(w.tmpDir(), maxAge, now)
	after := statFS(w.tmpDir())
	afterPct := max(after.usedPct, after.inodePct)
	repaired := afterPct < float64(pol.TmpThresholdPct) || removedFiles > 0
	sev := "warning"
	if afterPct >= 95 {
		sev = "critical"
	}
	summary := fmt.Sprintf("%s reached %.1f%%; purged %d expired temp files (%d MiB freed), now %.1f%%",
		w.tmpDir(), beforePct, removedFiles, freedBytes>>20, afterPct)
	action := fmt.Sprintf("purged %d expired files (>%dh)", removedFiles, int(maxAge.Hours()))
	return w.recordCooldownAlert("tmp", "resource.threshold", sev, "/tmp", summary, action, repaired, now)
}

// cleanupExpiredTmp removes stale regular files and empty temp subdirectories older than maxAge
// using os.OpenRoot + O_NOFOLLOW + device-boundary checks so symlinks in /tmp cannot be followed or escaped.
func cleanupExpiredTmp(tmpDir string, maxAge time.Duration, now time.Time) (removed int, freed uint64) {
	linfo, err := os.Lstat(tmpDir)
	if err != nil || linfo.Mode()&os.ModeSymlink != 0 || !linfo.IsDir() {
		return 0, 0
	}
	rootSys, ok := linfo.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0
	}
	rootDev := rootSys.Dev
	root, err := os.OpenRoot(tmpDir)
	if err != nil {
		return 0, 0
	}
	defer root.Close()

	cutoff := now.Add(-maxAge)
	var walk func(relDir string, depth int)
	walk = func(relDir string, depth int) {
		dirFile, err := root.OpenFile(relDir, os.O_RDONLY|unix.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return
		}
		dstat, serr := dirFile.Stat()
		entries, rerr := dirFile.ReadDir(-1)
		_ = dirFile.Close()
		if serr != nil || rerr != nil {
			return
		}
		if dsys, ok := dstat.Sys().(*syscall.Stat_t); !ok || dsys.Dev != rootDev {
			return
		}
		for _, e := range entries {
			name := e.Name()
			if name == "." || name == ".." || strings.ContainsRune(name, '/') {
				continue
			}
			if depth == 0 && isProtectedTmpTopEntry(name) {
				continue
			}
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			rel := name
			if relDir != "." {
				rel = path.Join(relDir, name)
			}
			info, lerr := root.Lstat(rel)
			if lerr != nil {
				continue
			}
			mode := info.Mode()
			if mode&os.ModeSymlink != 0 || mode&os.ModeSocket != 0 || mode&os.ModeNamedPipe != 0 || mode&os.ModeDevice != 0 {
				continue
			}
			if info.IsDir() {
				if sys, ok := info.Sys().(*syscall.Stat_t); !ok || sys.Dev != rootDev {
					continue
				}
				if depth < 4 {
					walk(rel, depth+1)
				}
				if info.ModTime().Before(cutoff) {
					if subDir, oerr := root.OpenFile(rel, os.O_RDONLY|unix.O_DIRECTORY|syscall.O_NOFOLLOW, 0); oerr == nil {
						sub, subErr := subDir.ReadDir(-1)
						_ = subDir.Close()
						if subErr == nil && len(sub) == 0 {
							_ = root.Remove(rel)
						}
					}
				}
				continue
			}
			if mode.IsRegular() && info.ModTime().Before(cutoff) {
				sz := uint64(max(0, int(info.Size())))
				if root.Remove(rel) == nil {
					removed++
					freed += sz
				}
			}
		}
	}
	walk(".", 0)
	return removed, freed
}

func isProtectedTmpTopEntry(name string) bool {
	if name == "." || name == ".." {
		return true
	}
	for _, p := range []string{
		"systemd-private-", ".X11-unix", ".ICE-unix", ".font-unix", ".Test-unix", ".XIM-unix",
		"tmux-", "ssh-", "podman-", "containers-", "snap.",
	} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func (w *NodeWatchdog) handleHighLoad(ctx context.Context, res *agentv1.SystemResourcesSnapshot, threshold float64, canRepair bool, now time.Time) *agentv1.WatchdogEvent {
	r := w.runner()
	topProcs := ""
	var offendingUIDs []uint64
	seenUID := map[uint64]bool{}
	if out, err := r.Output(ctx, "ps", "-eo", "uid=,pid=,comm=,pcpu=", "--sort=-pcpu"); err == nil {
		var top []string
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if len(top) < 3 {
				top = append(top, strings.Join(fields, " "))
			}
			if len(fields) >= 4 {
				uid, uerr := strconv.ParseUint(fields[0], 10, 32)
				comm := strings.ToLower(fields[2])
				pcpu, perr := strconv.ParseFloat(fields[3], 64)
				if uerr == nil && uid >= 100000 && strings.Contains(comm, "php") && perr == nil && pcpu >= 25.0 && !seenUID[uid] {
					seenUID[uid] = true
					offendingUIDs = append(offendingUIDs, uid)
				}
			}
		}
		topProcs = strings.Join(top, "; ")
	}

	var action string
	repaired := false
	if canRepair && !w.DryRun && len(offendingUIDs) > 0 {
		// Safe mitigation: gracefully restart active runaway PHP-FPM pools only for offending tenant UIDs.
		if reloaded := w.mitigateRunawayPHPPools(ctx, offendingUIDs, now); len(reloaded) > 0 {
			repaired = true
			action = "restarted busy tenant PHP pools: " + strings.Join(reloaded, ", ")
		}
	}

	sev := "warning"
	if res.Load_1M > threshold*1.5 {
		sev = "critical"
	}
	summary := fmt.Sprintf("System load %.2f / %.2f / %.2f exceeds threshold %.2f (%d cores)",
		res.Load_1M, res.Load_5M, res.Load_15M, threshold, res.CpuCores)
	if topProcs != "" {
		summary += " [top: " + topProcs + "]"
	}
	return w.recordCooldownAlert("loadavg", "system.load", sev, "loadavg", summary, action, repaired, now)
}

func (w *NodeWatchdog) mitigateRunawayPHPPools(ctx context.Context, offendingUIDs []uint64, now time.Time) []string {
	if len(offendingUIDs) == 0 {
		return nil
	}
	qDir := w.quadletDir()
	w.mu.Lock()
	w.initLocked()
	lastMit := w.alertCooldowns["load-mitigate"]
	if now.Sub(lastMit) < 15*time.Minute {
		w.mu.Unlock()
		return nil
	}
	w.alertCooldowns["load-mitigate"] = now
	w.mu.Unlock()

	r := w.runner()
	var restarted []string
	for _, uid64 := range offendingUIDs {
		if uid64 < 100000 {
			continue
		}
		uidName := strconv.FormatUint(uid64, 10)
		files, err := os.ReadDir(filepath.Join(qDir, uidName))
		if err != nil {
			continue
		}
		for _, fe := range files {
			name := fe.Name()
			if strings.HasPrefix(name, "up-php-fpm-") && strings.HasSuffix(name, ".container") {
				svcName := strings.TrimSuffix(name, ".container") + ".service"
				user := fmt.Sprintf("t%d", uid64)
				xdg := fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", uid64)
				if r.Run(ctx, "runuser", "-u", user, "--", "env", xdg, "systemctl", "--user", "is-active", "--quiet", svcName) != nil {
					continue
				}
				if r.Run(ctx, "runuser", "-u", user, "--", "env", xdg, "systemctl", "--user", "try-restart", svcName) == nil {
					restarted = append(restarted, user+"/"+svcName)
				}
				if len(restarted) >= 3 {
					return restarted
				}
			}
		}
	}
	return restarted
}

func (w *NodeWatchdog) recordCooldownAlert(key, alertType, severity, target, summary, repairAction string, repaired bool, now time.Time) *agentv1.WatchdogEvent {
	w.mu.Lock()
	w.initLocked()
	if prev, ok := w.alertCooldowns[key]; ok && now.Sub(prev) < 15*time.Minute {
		w.mu.Unlock()
		return nil
	}
	w.alertCooldowns[key] = now
	w.mu.Unlock()

	return w.appendEvent(&agentv1.WatchdogEvent{
		Id:           newEventID(),
		AlertType:    alertType,
		Severity:     severity,
		Target:       target,
		Summary:      summary,
		RepairAction: repairAction,
		Repaired:     repaired,
		OccurredAt:   now.Format(time.RFC3339),
	})
}

func (w *NodeWatchdog) appendEvent(ev *agentv1.WatchdogEvent) *agentv1.WatchdogEvent {
	if ev == nil {
		return nil
	}
	w.mu.Lock()
	w.initLocked()
	w.events = append([]*agentv1.WatchdogEvent{ev}, w.events...)
	if len(w.events) > 200 {
		w.events = w.events[:200]
	}
	if w.StateDir != "" {
		if raw, err := json.Marshal(w.events); err != nil {
			w.log().Warn("marshal watchdog events failed", "err", err)
		} else if werr := writeState(filepath.Join(w.StateDir, "watchdog-events.json"), raw); werr != nil {
			w.log().Warn("persist watchdog events failed", "err", werr)
		}
	}
	w.mu.Unlock()
	return ev
}

// ManageService starts, stops, restarts, or reloads an allowlisted system service via systemctl.
func (w *NodeWatchdog) ManageService(ctx context.Context, rawUnit, rawAction string) (*agentv1.MonitoredServiceStatus, string, error) {
	entry, ok := lookupManagedService(rawUnit)
	if !ok {
		return nil, "", fmt.Errorf("service %q is not an allowlisted managed service", rawUnit)
	}
	act := strings.ToLower(strings.TrimSpace(rawAction))
	switch act {
	case "start", "stop", "restart", "reload":
	default:
		return nil, "", fmt.Errorf("unsupported service action %q (allowed: start, stop, restart, reload)", rawAction)
	}
	if act == "stop" && (entry.Unit == "ultrapanel-agent" || entry.Unit == "ultrapanel-api" || entry.Unit == "sshd") {
		return nil, "", fmt.Errorf("cannot stop critical unit %q from panel (use restart instead)", entry.Unit)
	}
	if act == "reload" && (entry.Unit == "ultrapanel-agent" || entry.Unit == "ultrapanel-api") {
		act = "restart"
	}

	w.mu.Lock()
	w.initLocked()
	if act == "stop" {
		w.manualStopped[entry.Unit] = true
	} else {
		delete(w.manualStopped, entry.Unit)
	}
	if w.StateDir != "" {
		if raw, merr := json.Marshal(w.manualStopped); merr == nil {
			if werr := writeState(filepath.Join(w.StateDir, "watchdog-manual-stopped.json"), raw); werr != nil {
				w.log().Warn("persist manual stopped services failed", "err", werr)
			}
		}
	}
	w.mu.Unlock()

	if !w.DryRun {
		r := w.runner()
		var runErr error
		if entry.Unit == "ultrapanel-agent" && act == "restart" {
			runErr = r.Run(ctx, "systemctl", "restart", "--no-block", entry.Unit)
		} else {
			runErr = r.Run(ctx, "systemctl", act, entry.Unit)
		}
		if runErr != nil {
			w.mu.Lock()
			w.lastErrors[entry.Unit] = runErr.Error()
			w.mu.Unlock()
			return nil, "", runErr
		}
	}

	st := w.inspectService(ctx, entry)
	if act != "stop" {
		w.mu.Lock()
		delete(w.lastErrors, entry.Unit)
		w.mu.Unlock()
		if st != nil {
			st.LastError = ""
		}
	}
	return st, fmt.Sprintf("Executed %s on %s (%s).", act, entry.Label, entry.Unit), nil
}

func (w *NodeWatchdog) collectServices(ctx context.Context) []*agentv1.MonitoredServiceStatus {
	out := make([]*agentv1.MonitoredServiceStatus, 0, len(managedServiceCatalog))
	for _, entry := range managedServiceCatalog {
		st := w.inspectService(ctx, entry)
		if st != nil && st.Enabled {
			out = append(out, st)
		} else if st != nil && entry.Core {
			out = append(out, st)
		}
	}
	return out
}

func (w *NodeWatchdog) inspectService(ctx context.Context, entry serviceCatalogEntry) *agentv1.MonitoredServiceStatus {
	w.mu.Lock()
	w.initLocked()
	repCount := w.repairCounts[entry.Unit]
	lastRep := ""
	if ts, ok := w.lastRepairAt[entry.Unit]; ok && !ts.IsZero() {
		lastRep = ts.Format(time.RFC3339)
	}
	lastErr := w.lastErrors[entry.Unit]
	w.mu.Unlock()

	st := &agentv1.MonitoredServiceStatus{
		Unit:         entry.Unit,
		Label:        entry.Label,
		Category:     entry.Category,
		ActiveState:  "unknown",
		SubState:     "unknown",
		RepairCount:  repCount,
		LastRepairAt: lastRep,
		LastError:    lastErr,
	}

	raw, err := w.runner().Output(ctx, "systemctl", "show", entry.Unit,
		"--property=LoadState,UnitFileState,ActiveState,SubState,MainPID,MemoryCurrent")
	if err != nil && len(raw) == 0 {
		return st
	}

	props := parseSystemctlProps(raw)
	loadState := props["LoadState"]
	if loadState != "loaded" {
		st.ActiveState = "not-found"
		return st
	}
	ufState := props["UnitFileState"]
	active := props["ActiveState"]
	st.ActiveState = active
	st.SubState = props["SubState"]
	st.Enabled = ufState == "enabled" || ufState == "enabled-runtime" || ufState == "static" || ufState == "indirect" || active == "active" || active == "failed"

	if pid64, perr := strconv.ParseUint(props["MainPID"], 10, 32); perr == nil {
		st.MainPid = uint32(pid64)
	}
	if memStr := props["MemoryCurrent"]; memStr != "" && memStr != "[not set]" && memStr != "infinity" {
		if mem, merr := strconv.ParseUint(memStr, 10, 64); merr == nil {
			st.MemoryBytes = mem
		}
	}
	return st
}

func parseSystemctlProps(raw []byte) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if k, v, ok := strings.Cut(line, "="); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

func (w *NodeWatchdog) collectResources() *agentv1.SystemResourcesSnapshot {
	cores := uint32(runtime.NumCPU())
	if cores < 1 {
		cores = 1
	}
	l1, l5, l15 := readLoadAvg()
	memTotal, memUsed, swapTotal, swapUsed := readMemInfo()
	memPct := 0.0
	if memTotal > 0 {
		memPct = float64(memUsed) * 100.0 / float64(memTotal)
	}
	rootFS := statFS(w.rootDir())
	tenantFS := statFS(w.tenantDir())
	tmpFS := statFS(w.tmpDir())

	return &agentv1.SystemResourcesSnapshot{
		Load_1M:          l1,
		Load_5M:          l5,
		Load_15M:         l15,
		CpuCores:         cores,
		CpuUsedPct:       w.sampleCPUPct(),
		MemTotalBytes:    memTotal,
		MemUsedBytes:     memUsed,
		MemUsedPct:       memPct,
		SwapTotalBytes:   swapTotal,
		SwapUsedBytes:    swapUsed,
		RootUsedPct:      rootFS.usedPct,
		RootTotalBytes:   rootFS.totalBytes,
		RootFreeBytes:    rootFS.freeBytes,
		RootInodePct:     rootFS.inodePct,
		TenantUsedPct:    tenantFS.usedPct,
		TenantTotalBytes: tenantFS.totalBytes,
		TenantFreeBytes:  tenantFS.freeBytes,
		TmpUsedPct:       tmpFS.usedPct,
		TmpTotalBytes:    tmpFS.totalBytes,
		TmpFreeBytes:     tmpFS.freeBytes,
		TmpInodePct:      tmpFS.inodePct,
		UptimeSeconds:    readUptimeSec(),
	}
}

func (w *NodeWatchdog) sampleCPUPct() float64 {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	if !sc.Scan() {
		return 0
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0
	}
	var total, idle uint64
	for i, f := range fields[1:] {
		v, _ := strconv.ParseUint(f, 10, 64)
		total += v
		if i == 3 || i == 4 { // idle + iowait
			idle += v
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.prevCPUTotal == 0 || total <= w.prevCPUTotal {
		w.prevCPUTotal = total
		w.prevCPUIdle = idle
		return 0
	}
	dt := total - w.prevCPUTotal
	di := uint64(0)
	if idle >= w.prevCPUIdle {
		di = idle - w.prevCPUIdle
	}
	w.prevCPUTotal = total
	w.prevCPUIdle = idle
	if dt == 0 {
		return 0
	}
	pct := float64(dt-di) * 100.0 / float64(dt)
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return pct
}

func readLoadAvg() (l1, l5, l15 float64) {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	fields := strings.Fields(string(b))
	if len(fields) >= 3 {
		l1, _ = strconv.ParseFloat(fields[0], 64)
		l5, _ = strconv.ParseFloat(fields[1], 64)
		l15, _ = strconv.ParseFloat(fields[2], 64)
	}
	return l1, l5, l15
}

func readMemInfo() (memTotal, memUsed, swapTotal, swapUsed uint64) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	var memAvail, memFree, swapFree uint64
	haveAvail := false
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		kb, _ := strconv.ParseUint(f[1], 10, 64)
		val := kb * 1024
		switch f[0] {
		case "MemTotal:":
			memTotal = val
		case "MemAvailable:":
			memAvail = val
			haveAvail = true
		case "MemFree:":
			memFree = val
		case "SwapTotal:":
			swapTotal = val
		case "SwapFree:":
			swapFree = val
		}
	}
	if !haveAvail {
		memAvail = memFree
	}
	if memTotal > memAvail {
		memUsed = memTotal - memAvail
	}
	if swapTotal > swapFree {
		swapUsed = swapTotal - swapFree
	}
	return
}

func readUptimeSec() uint64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	sec, _ := strconv.ParseFloat(f[0], 64)
	if sec < 0 {
		return 0
	}
	return uint64(sec)
}

type fsStats struct {
	totalBytes uint64
	freeBytes  uint64
	usedPct    float64
	inodePct   float64
}

func statFS(path string) fsStats {
	var st unix.Statfs_t
	if unix.Statfs(path, &st) != nil || st.Bsize <= 0 {
		return fsStats{}
	}
	total := st.Blocks * uint64(st.Bsize)
	avail := st.Bavail * uint64(st.Bsize)
	var usedPct float64
	if st.Blocks >= st.Bfree {
		usedBlocks := st.Blocks - st.Bfree
		denom := usedBlocks + st.Bavail
		if denom > 0 {
			usedPct = float64(usedBlocks) * 100.0 / float64(denom)
		}
	}
	var inodePct float64
	if st.Files > 0 && st.Files >= st.Ffree {
		inodePct = float64(st.Files-st.Ffree) * 100.0 / float64(st.Files)
	}
	return fsStats{totalBytes: total, freeBytes: avail, usedPct: usedPct, inodePct: inodePct}
}

func newEventID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%d-%s", time.Now().UTC().UnixMilli(), hex.EncodeToString(b[:]))
}

// Unused import guard when non-linux compile checks run.
var _ = sort.Strings
var _ = slices.Contains[[]string, string]
var _ = syscall.LOCK_EX
