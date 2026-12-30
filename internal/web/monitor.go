package web

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/notify"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

type monitorStore interface {
	EnrolledNodes(ctx context.Context) ([]paneldb.EnrolledNode, error)
	WatchdogSettings(ctx context.Context) (paneldb.WatchdogSettings, error)
	SaveWatchdogSettings(ctx context.Context, in paneldb.WatchdogSettings, actorID string) error
	ListWatchdogIncidents(ctx context.Context, nodeID string, limit int) ([]paneldb.WatchdogIncident, error)
	ListNotificationChannels(ctx context.Context, open paneldb.Opener) ([]notify.Channel, error)
	UpsertPushoverChannel(ctx context.Context, userKey, apiToken string, seal paneldb.Sealer, actorID string) (notify.Channel, error)
}

type monitorServiceRow struct {
	Unit         string
	Label        string
	Category     string
	ActiveState  string
	SubState     string
	MainPID      uint32
	MemoryText   string
	RepairCount  uint32
	LastRepairAt string
	LastError    string
	BadgeClass   string
}

type monitorResourceMetrics struct {
	LoadLine       string
	LoadBadge      string
	CPULine        string
	CPUBadge       string
	MemLine        string
	MemDetail      string
	MemBadge       string
	RootLine       string
	RootDetail     string
	RootBadge      string
	TenantLine     string
	TenantDetail   string
	TenantBadge    string
	TmpLine        string
	TmpDetail      string
	TmpBadge       string
	UptimeText     string
	CollectedLabel string
}

type monitorPageData struct {
	Nodes              []paneldb.EnrolledNode
	SelectedNode       string
	SelectedHost       string
	CSRF               string
	Recent             bool
	HasMetrics         bool
	Metrics            monitorResourceMetrics
	Services           []monitorServiceRow
	Policy             paneldb.WatchdogSettings
	Incidents          []paneldb.WatchdogIncident
	PushoverConfigured bool
	PushoverChannel    string
	PushoverUserMasked string
	AlertChannelsCount int
	AutoLoadThreshold  string
}

func (s *Server) monStore() monitorStore {
	if s.db != nil {
		return s.db
	}
	return nil
}

func (s *Server) buildMonitorData(r *http.Request, store monitorStore) (monitorPageData, string) {
	v := viewerFrom(r.Context())
	csrfTok := ""
	if v != nil {
		csrfTok = v.CSRF
	}
	d := monitorPageData{
		CSRF:   csrfTok,
		Recent: v != nil && v.RecentSignIn(),
		Policy: paneldb.WatchdogSettings{
			Enabled:            true,
			AutoRepair:         true,
			CheckIntervalSec:   300,
			CPUThresholdPct:    90,
			MemThresholdPct:    90,
			DiskThresholdPct:   85,
			TmpThresholdPct:    85,
			TmpCleanupAgeHours: 24,
		},
	}

	reqNode := strings.TrimSpace(r.URL.Query().Get("node"))
	if reqNode == "" {
		reqNode = strings.TrimSpace(r.PostFormValue("node"))
	}

	if store != nil {
		if pol, err := store.WatchdogSettings(r.Context()); err == nil {
			d.Policy = pol
		}
		if nodesList, err := store.EnrolledNodes(r.Context()); err == nil {
			d.Nodes = nodesList
			for _, n := range nodesList {
				if reqNode != "" && n.ID == reqNode {
					d.SelectedNode = n.ID
					d.SelectedHost = n.Hostname
					break
				}
			}
			if d.SelectedNode == "" && len(nodesList) > 0 {
				for _, n := range nodesList {
					if n.Status == "ready" {
						d.SelectedNode = n.ID
						d.SelectedHost = n.Hostname
						break
					}
				}
				if d.SelectedNode == "" {
					d.SelectedNode = nodesList[0].ID
					d.SelectedHost = nodesList[0].Hostname
				}
			}
		}
		if chs, err := store.ListNotificationChannels(r.Context(), nil); err == nil {
			for _, ch := range chs {
				if ch.Enabled {
					d.AlertChannelsCount++
				}
				if ch.Kind == notify.KindPushover {
					d.PushoverConfigured = true
					d.PushoverChannel = ch.Name
				}
			}
		}
		if incs, err := store.ListWatchdogIncidents(r.Context(), d.SelectedNode, 30); err == nil {
			d.Incidents = incs
		}
	}

	if s.opt.Ops == nil {
		return d, "Monitoring agent is not attached in this panel mode."
	}

	st, err := s.opt.Ops.GetNodeMonitor(r.Context(), d.SelectedNode)
	if err != nil {
		return d, "Could not fetch live telemetry: " + err.Error()
	}
	if d.SelectedHost == "" {
		d.SelectedHost = st.GetHostname()
	}
	if d.SelectedNode == "" {
		d.SelectedNode = st.GetNodeId()
	}
	d.populateFromAgent(st)
	return d, ""
}

func (d *monitorPageData) populateFromAgent(st *agentv1.GetMonitorStatusResponse) {
	if st == nil {
		return
	}
	if res := st.GetResources(); res != nil {
		d.HasMetrics = true
		cores := float64(res.GetCpuCores())
		if cores < 1 {
			cores = 1
		}
		autoLoad := max(4.0, cores*2.0)
		d.AutoLoadThreshold = fmt.Sprintf("%.1f", autoLoad)
		effLoad := d.Policy.LoadThreshold
		if effLoad <= 0 {
			effLoad = autoLoad
		}

		d.Metrics = monitorResourceMetrics{
			LoadLine:       fmt.Sprintf("%.2f / %.2f / %.2f", res.GetLoad_1M(), res.GetLoad_5M(), res.GetLoad_15M()),
			LoadBadge:      thresholdBadge(res.GetLoad_1M(), effLoad, effLoad*1.5),
			CPULine:        fmt.Sprintf("%.1f%%", res.GetCpuUsedPct()),
			CPUBadge:       thresholdBadge(res.GetCpuUsedPct(), float64(d.Policy.CPUThresholdPct), 98),
			MemLine:        fmt.Sprintf("%.1f%%", res.GetMemUsedPct()),
			MemDetail:      fmt.Sprintf("%s / %s used (swap %s)", size(int64(res.GetMemUsedBytes())), size(int64(res.GetMemTotalBytes())), size(int64(res.GetSwapUsedBytes()))),
			MemBadge:       thresholdBadge(res.GetMemUsedPct(), float64(d.Policy.MemThresholdPct), 98),
			RootLine:       fmt.Sprintf("%.1f%%", res.GetRootUsedPct()),
			RootDetail:     fmt.Sprintf("%s free of %s (inodes %.1f%%)", size(int64(res.GetRootFreeBytes())), size(int64(res.GetRootTotalBytes())), res.GetRootInodePct()),
			RootBadge:      thresholdBadge(res.GetRootUsedPct(), float64(d.Policy.DiskThresholdPct), 95),
			TenantLine:     fmt.Sprintf("%.1f%%", res.GetTenantUsedPct()),
			TenantDetail:   fmt.Sprintf("%s free of %s", size(int64(res.GetTenantFreeBytes())), size(int64(res.GetTenantTotalBytes()))),
			TenantBadge:    thresholdBadge(res.GetTenantUsedPct(), float64(d.Policy.DiskThresholdPct), 95),
			TmpLine:        fmt.Sprintf("%.1f%%", res.GetTmpUsedPct()),
			TmpDetail:      fmt.Sprintf("%s free · inodes %.1f%%", size(int64(res.GetTmpFreeBytes())), res.GetTmpInodePct()),
			TmpBadge:       thresholdBadge(max(res.GetTmpUsedPct(), res.GetTmpInodePct()), float64(d.Policy.TmpThresholdPct), 95),
			UptimeText:     formatUptime(res.GetUptimeSeconds()),
			CollectedLabel: st.GetCollectedAt(),
		}
	}

	d.Services = make([]monitorServiceRow, 0, len(st.GetServices()))
	for _, svc := range st.GetServices() {
		badge := "badge-offline"
		switch svc.GetActiveState() {
		case "active":
			badge = "badge-ready"
		case "activating", "reloading":
			badge = "badge-enrolling"
		}
		memText := "—"
		if svc.GetMemoryBytes() > 0 {
			memText = size(int64(svc.GetMemoryBytes()))
		}
		d.Services = append(d.Services, monitorServiceRow{
			Unit:         svc.GetUnit(),
			Label:        svc.GetLabel(),
			Category:     svc.GetCategory(),
			ActiveState:  svc.GetActiveState(),
			SubState:     svc.GetSubState(),
			MainPID:      svc.GetMainPid(),
			MemoryText:   memText,
			RepairCount:  svc.GetRepairCount(),
			LastRepairAt: svc.GetLastRepairAt(),
			LastError:    svc.GetLastError(),
			BadgeClass:   badge,
		})
	}
}

func thresholdBadge(val, warn, crit float64) string {
	switch {
	case val >= crit && crit > 0:
		return "badge-offline"
	case val >= warn && warn > 0:
		return "badge-enrolling"
	default:
		return "badge-ready"
	}
}

func formatUptime(sec uint64) string {
	if sec == 0 {
		return "—"
	}
	d := time.Duration(sec) * time.Second
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

func (s *Server) renderMonitorWithStore(w http.ResponseWriter, r *http.Request, store monitorStore, status int, notice, errMsg string) {
	d, fetchErr := s.buildMonitorData(r, store)
	if errMsg == "" && fetchErr != "" {
		errMsg = fetchErr
	}
	s.render(w, r, status, "monitor", page{
		Title:  "System Monitor & Watchdog",
		Active: "monitor",
		URL:    "/monitor",
		Notice: notice,
		Error:  errMsg,
		Data:   d,
	})
}

func (s *Server) monitorPage(w http.ResponseWriter, r *http.Request) {
	s.renderMonitorWithStore(w, r, s.monStore(), http.StatusOK, "", "")
}

func (s *Server) monitorPartial(w http.ResponseWriter, r *http.Request) {
	d, _ := s.buildMonitorData(r, s.monStore())
	t, ok := s.pages["monitor"]
	if !ok {
		http.Error(w, "template missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, "monitor_live", d); err != nil {
		s.serverError(w, r, err)
	}
}

func (s *Server) monitorServiceAction(w http.ResponseWriter, r *http.Request) {
	s.monitorServiceActionWithStore(w, r, s.monStore())
}

func (s *Server) monitorServiceActionWithStore(w http.ResponseWriter, r *http.Request, store monitorStore) {
	v := viewerFrom(r.Context())
	if v == nil || !v.IsAdmin() || !v.RecentSignIn() {
		s.renderMonitorWithStore(w, r, store, http.StatusPreconditionRequired, "", needRecent)
		return
	}
	unit := strings.TrimSpace(r.PostFormValue("unit"))
	action := strings.TrimSpace(r.PostFormValue("action"))
	nodeID := strings.TrimSpace(r.PostFormValue("node"))
	if unit == "" || action == "" {
		s.renderMonitorWithStore(w, r, store, http.StatusUnprocessableEntity, "", "Service unit and action are required.")
		return
	}
	if s.opt.Ops == nil {
		s.renderMonitorWithStore(w, r, store, http.StatusServiceUnavailable, "", "Agent connection is unavailable.")
		return
	}
	resp, err := s.opt.Ops.ManageNodeService(r.Context(), nodeID, unit, action)
	if err != nil {
		s.renderMonitorWithStore(w, r, store, http.StatusBadGateway, "", "Service action failed: "+err.Error())
		return
	}
	s.audit(r, "monitor.service_action", "service", "", map[string]any{
		"unit": unit, "node_id": nodeID, "action": action, "state": resp.GetService().GetActiveState(),
	})
	msg := resp.GetMessage()
	if msg == "" {
		msg = fmt.Sprintf("Executed %s on %s.", action, unit)
	}
	s.renderMonitorWithStore(w, r, store, http.StatusOK, msg, "")
}

func (s *Server) monitorRunCheck(w http.ResponseWriter, r *http.Request) {
	s.monitorRunCheckWithStore(w, r, s.monStore())
}

func (s *Server) monitorRunCheckWithStore(w http.ResponseWriter, r *http.Request, store monitorStore) {
	v := viewerFrom(r.Context())
	if v == nil || !v.IsAdmin() || !v.RecentSignIn() {
		s.renderMonitorWithStore(w, r, store, http.StatusPreconditionRequired, "", needRecent)
		return
	}
	if s.opt.Ops == nil {
		s.renderMonitorWithStore(w, r, store, http.StatusServiceUnavailable, "", "Agent connection is unavailable.")
		return
	}
	nodeID := strings.TrimSpace(r.PostFormValue("node"))
	var pol *agentv1.WatchdogPolicy
	if store != nil {
		if ps, err := store.WatchdogSettings(r.Context()); err == nil {
			pol = settingsToProtoPolicy(ps)
		}
	}
	resp, err := s.opt.Ops.RunNodeWatchdogCheck(r.Context(), nodeID, pol, true)
	if err != nil {
		s.renderMonitorWithStore(w, r, store, http.StatusBadGateway, "", "Watchdog sweep failed: "+err.Error())
		return
	}
	nEvents := len(resp.GetTriggeredEvents())
	notice := "Watchdog sweep completed: all monitored services and resources healthy."
	if nEvents > 0 {
		notice = fmt.Sprintf("Watchdog sweep completed: handled %d service/resource event(s).", nEvents)
	}
	s.audit(r, "monitor.watchdog_sweep", "node", nodeID, map[string]any{"events": nEvents})
	s.renderMonitorWithStore(w, r, store, http.StatusOK, notice, "")
}

func settingsToProtoPolicy(ps paneldb.WatchdogSettings) *agentv1.WatchdogPolicy {
	return &agentv1.WatchdogPolicy{
		Enabled:            ps.Enabled,
		AutoRepair:         ps.AutoRepair,
		CheckIntervalSec:   uint32(ps.CheckIntervalSec),
		LoadThreshold:      ps.LoadThreshold,
		CpuThresholdPct:    uint32(ps.CPUThresholdPct),
		MemThresholdPct:    uint32(ps.MemThresholdPct),
		DiskThresholdPct:   uint32(ps.DiskThresholdPct),
		TmpThresholdPct:    uint32(ps.TmpThresholdPct),
		TmpCleanupAgeHours: uint32(ps.TmpCleanupAgeHours),
	}
}

func (s *Server) monitorSavePolicy(w http.ResponseWriter, r *http.Request) {
	s.monitorSavePolicyWithStore(w, r, s.monStore())
}

func (s *Server) monitorSavePolicyWithStore(w http.ResponseWriter, r *http.Request, store monitorStore) {
	v := viewerFrom(r.Context())
	if v == nil || !v.IsAdmin() || !v.RecentSignIn() {
		s.renderMonitorWithStore(w, r, store, http.StatusPreconditionRequired, "", needRecent)
		return
	}
	if store == nil {
		s.renderMonitorWithStore(w, r, store, http.StatusServiceUnavailable, "", "Watchdog settings store is unavailable.")
		return
	}
	loadThresh, _ := strconv.ParseFloat(strings.TrimSpace(r.PostFormValue("load_threshold")), 64)
	intervalSec, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("check_interval_sec")))
	cpuPct, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("cpu_threshold_pct")))
	memPct, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("mem_threshold_pct")))
	diskPct, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("disk_threshold_pct")))
	tmpPct, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("tmp_threshold_pct")))
	tmpAge, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("tmp_cleanup_age_hours")))

	in := paneldb.WatchdogSettings{
		Enabled:            r.PostFormValue("enabled") == "on",
		AutoRepair:         r.PostFormValue("auto_repair") == "on",
		CheckIntervalSec:   intervalSec,
		LoadThreshold:      loadThresh,
		CPUThresholdPct:    cpuPct,
		MemThresholdPct:    memPct,
		DiskThresholdPct:   diskPct,
		TmpThresholdPct:    tmpPct,
		TmpCleanupAgeHours: tmpAge,
	}
	if err := store.SaveWatchdogSettings(r.Context(), in, v.Principal.ID); err != nil {
		s.renderMonitorWithStore(w, r, store, http.StatusUnprocessableEntity, "", err.Error())
		return
	}
	// Immediately sync updated cadence & thresholds to enrolled ready nodes.
	if s.opt.Ops != nil {
		protoPol := settingsToProtoPolicy(in)
		if list, err := store.EnrolledNodes(r.Context()); err == nil {
			for _, n := range list {
				if n.Status == "ready" {
					_, _ = s.opt.Ops.RunNodeWatchdogCheck(r.Context(), n.ID, protoPol, false)
				}
			}
		}
	}
	s.renderMonitorWithStore(w, r, store, http.StatusOK, fmt.Sprintf("Watchdog policy saved (every %d minutes).", intervalSec/60), "")
}

func (s *Server) monitorSavePushover(w http.ResponseWriter, r *http.Request) {
	s.monitorSavePushoverWithStore(w, r, s.monStore())
}

func (s *Server) monitorSavePushoverWithStore(w http.ResponseWriter, r *http.Request, store monitorStore) {
	v := viewerFrom(r.Context())
	if v == nil || !v.IsAdmin() || !v.RecentSignIn() {
		s.renderMonitorWithStore(w, r, store, http.StatusPreconditionRequired, "", needRecent)
		return
	}
	if store == nil {
		s.renderMonitorWithStore(w, r, store, http.StatusServiceUnavailable, "", "Notification channel store is unavailable.")
		return
	}
	userKey := strings.TrimSpace(r.PostFormValue("pushover_user"))
	apiToken := strings.TrimSpace(r.PostFormValue("pushover_token"))
	ch, err := store.UpsertPushoverChannel(r.Context(), userKey, apiToken, s.seal, v.Principal.ID)
	if err != nil {
		s.renderMonitorWithStore(w, r, store, http.StatusUnprocessableEntity, "", err.Error())
		return
	}
	notice := "Pushover phone alerts enabled."
	if r.PostFormValue("send_test") == "on" {
		errs := notify.Dispatcher{}.Send(r.Context(), []notify.Channel{ch}, notify.Alert{
			Type:     "test",
			Severity: "info",
			Title:    "UltraPanel Watchdog Active",
			Message:  "Phone alerts configured cleanly for services, load, CPU, memory, storage, and /tmp.",
		})
		if len(errs) > 0 {
			s.renderMonitorWithStore(w, r, store, http.StatusBadGateway, "", "Pushover saved, but test delivery failed: "+errs[0].Error())
			return
		}
		notice = "Pushover phone alerts enabled and test alert delivered to your phone."
	}
	s.audit(r, "monitor.pushover_configured", "notification_channel", ch.ID, map[string]any{"name": ch.Name})
	s.renderMonitorWithStore(w, r, store, http.StatusOK, notice, "")
}
