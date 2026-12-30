package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/mailcfg"
	"github.com/10corp/ultrapanel/internal/notify"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

func (s *Server) mailSecuritySave(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if !v.IsAdmin() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	client := mailcfg.NormalizeWebmailClient(r.PostFormValue("default_webmail_client"))
	score, err := strconv.ParseFloat(strings.TrimSpace(r.PostFormValue("outbound_quarantine_score")), 64)
	if err != nil || score < 2.0 || score > 50.0 {
		score = 7.0
	}
	autoQuarantine := r.PostFormValue("outbound_ratelimit_quarantine") == "on"

	if err := s.db.SetMailSecuritySettings(r.Context(), client, score, autoQuarantine); err != nil {
		s.renderMail(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()})
		return
	}

	syncedNodes := 0
	if s.opt.Ops != nil {
		if nodes, nerr := s.db.ListNodes(r.Context()); nerr == nil {
			for _, n := range nodes {
				if !slices.Contains(n.Roles, "mail") || n.Status == "retired" {
					continue
				}
				if _, derr := s.opt.Ops.ManageMailSecurity(r.Context(), n.ID, &agentv1.ManageMailSecurityRequest{
					Action:                  "set_webmail",
					WebmailClient:           client,
					OutboundQuarantineScore: score,
				}); derr == nil {
					syncedNodes++
				}
			}
		}
	}

	s.audit(r, "mail.security_saved", "mail_security", "1", map[string]any{
		"default_webmail_client":        client,
		"outbound_quarantine_score":     score,
		"outbound_ratelimit_quarantine": autoQuarantine,
		"synced_nodes":                  syncedNodes,
	})
	s.renderMail(w, r, http.StatusOK, page{
		Notice: fmt.Sprintf("Saved mail security policy (default SSO webmail: %s, outbound reject/quarantine score: %.1f).", client, score),
	})
}

type outboundScanStore interface {
	MailSecuritySettings(ctx context.Context) (paneldb.MailSecuritySettings, error)
	ListNodes(ctx context.Context) ([]paneldb.Node, error)
	RecordMailQuarantineStatus(ctx context.Context, sc paneldb.Scope, sender, reason string, score float64, sampleSubject string, heldQueueIDs []string) (string, bool, error)
	ResolveAccountByMailSender(ctx context.Context, sc paneldb.Scope, sender string) (paneldb.MailSenderAccount, error)
	CreateOutboundIncident(ctx context.Context, sc paneldb.Scope, in paneldb.OutboundMailIncident) (paneldb.OutboundMailIncident, bool, error)
	MarkOutboundIncidentRunning(ctx context.Context, sc paneldb.Scope, incidentID string) (paneldb.OutboundMailIncident, error)
	UpdateOutboundIncidentScan(ctx context.Context, sc paneldb.Scope, incidentID, scanStatus, summary string, scannedFiles int64, findings []paneldb.OutboundScanFinding) error
	GetOutboundIncident(ctx context.Context, sc paneldb.Scope, incidentID string) (paneldb.OutboundMailIncident, error)
	ListNotificationChannels(ctx context.Context, open paneldb.Opener) ([]notify.Channel, error)
}

func (s *Server) outboundStore() outboundScanStore {
	if s.outboundTestStore != nil {
		return s.outboundTestStore
	}
	if s.db == nil {
		return nil
	}
	return s.db
}

// RunOutboundAbuseCycle automatically polls ready mail nodes for outbound Rspamd abuse spikes,
// persists new quarantine records, dispatches targeted ClamAV+YARA docroot scans for php_uid
// senders, and fires enriched alerts for newly discovered incidents.
func (s *Server) RunOutboundAbuseCycle(ctx context.Context) (totalQuarantined int, newSenders []string, triggeredScans int) {
	return s.runOutboundAbuseScan(ctx, false)
}

func (s *Server) runOutboundAbuseScan(ctx context.Context, async bool) (totalQuarantined int, newSenders []string, triggeredScans int) {
	store := s.outboundStore()
	if store == nil || s.opt.Ops == nil {
		return 0, nil, 0
	}
	cfg, _ := store.MailSecuritySettings(ctx)
	nodes, err := store.ListNodes(ctx)
	if err != nil {
		return 0, nil, 0
	}
	for _, n := range nodes {
		if ctx.Err() != nil {
			break
		}
		if !slices.Contains(n.Roles, "mail") || n.Status == "retired" {
			continue
		}
		resp, rerr := s.opt.Ops.ManageMailSecurity(ctx, n.ID, &agentv1.ManageMailSecurityRequest{
			Action:                  "scan_abuse",
			OutboundQuarantineScore: cfg.OutboundQuarantineScore,
		})
		if rerr != nil {
			continue
		}
		for _, q := range resp.GetQuarantined() {
			qid, isNew, qerr := store.RecordMailQuarantineStatus(
				ctx, paneldb.AllAccounts,
				q.GetSender(), q.GetReason(), q.GetScore(), q.GetSampleSubject(), q.GetHeldQueueIds(),
			)
			if qerr != nil {
				continue
			}
			totalQuarantined++
			if isNew {
				newSenders = append(newSenders, q.GetSender())
			}
			if inc, shouldScan := s.maybeEnqueuePHPUIDIncident(ctx, store, qid, q); shouldScan {
				triggeredScans++
				scanInc := inc
				if async {
					go func() {
						sctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
						defer cancel()
						_, _ = s.runOutboundIncidentScan(sctx, store, paneldb.AllAccounts, scanInc, false)
					}()
				} else {
					sctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
					_, _ = s.runOutboundIncidentScan(sctx, store, paneldb.AllAccounts, scanInc, false)
					cancel()
				}
			}
		}
	}

	if len(newSenders) > 0 {
		if chs, err := store.ListNotificationChannels(ctx, s.open); err == nil && len(chs) > 0 {
			s.dispatchOutboundAlert(ctx, chs, notify.Alert{
				Type:     "mail.quarantine",
				Severity: "critical",
				Title:    fmt.Sprintf("Outbound Mail Auto-Quarantine (%d sender(s))", len(newSenders)),
				Message:  "UltraPanel automatically quarantined compromised outbound mail sender(s): " + strings.Join(newSenders, ", "),
				At:       time.Now().UTC(),
				Metadata: map[string]string{"senders": strings.Join(newSenders, ",")},
			})
		}
	}
	return totalQuarantined, newSenders, triggeredScans
}

func (s *Server) mailScanAbuse(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if !v.IsAdmin() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	totalQuarantined, newSenders, triggeredScans := s.runOutboundAbuseScan(r.Context(), true)

	s.audit(r, "mail.abuse_scanned", "mail_security", "1", map[string]any{
		"quarantined_count": totalQuarantined,
		"new_senders":       newSenders,
		"triggered_scans":   triggeredScans,
	})
	s.renderMail(w, r, http.StatusOK, page{
		Notice: fmt.Sprintf("Scanned Rspamd outbound logs across mail nodes (%d active quarantine record(s) synced; %d php_uid docroot scan(s) queued).", totalQuarantined, triggeredScans),
	})
}

func (s *Server) mailQuarantineRelease(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if !v.IsAdmin() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	qid := r.PathValue("qid")
	releaseQueue := r.PostFormValue("release_queue") == "on"
	entry, nodeID, err := s.db.ReleaseMailQuarantine(r.Context(), paneldb.AllAccounts, qid, v.Principal.ID)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderMail(w, r, http.StatusNotFound, page{Error: "Quarantine record not found."})
		return
	}
	if err != nil {
		s.renderMail(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()})
		return
	}

	if s.opt.Ops != nil {
		releaseOnNode := func(nid string) {
			_, _ = s.opt.Ops.ManageMailSecurity(r.Context(), nid, &agentv1.ManageMailSecurityRequest{
				Action:           "release",
				Sender:           entry.Sender,
				ReleaseHeldQueue: releaseQueue,
			})
		}
		if nodeID != "" {
			releaseOnNode(nodeID)
		} else if nodes, nerr := s.db.ListNodes(r.Context()); nerr == nil {
			for _, n := range nodes {
				if slices.Contains(n.Roles, "mail") && n.Status != "retired" {
					releaseOnNode(n.ID)
				}
			}
		}
	}

	s.audit(r, "mail.quarantine_released", "mail_quarantine", entry.ID, map[string]any{
		"sender":        entry.Sender,
		"release_queue": releaseQueue,
	})
	s.renderMail(w, r, http.StatusOK, page{
		Notice: "Released quarantine and re-enabled SMTP authentication for " + entry.Sender + ".",
	})
}

func (s *Server) mailDomainWebmailSave(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	id := r.PathValue("id")
	choice := strings.TrimSpace(r.PostFormValue("webmail_client"))
	domName, saved, err := s.db.SetDomainWebmailClient(r.Context(), v.scope(), id, choice)
	if !s.mailItemResult(w, r, id, err, "", nil) {
		return
	}
	label := saved
	if label == "" {
		label = "server default"
	}
	s.audit(r, "mail.webmail_client_updated", "mail_domain", id, map[string]any{"domain": domName, "client": saved})
	s.renderMailDomain(w, r, http.StatusOK, id, page{
		Notice: fmt.Sprintf("Webmail SSO client for %s set to %s.", domName, label),
	}, nil)
}

func (s *Server) dispatchOutboundAlert(ctx context.Context, chs []notify.Channel, alert notify.Alert) {
	if s.outboundNotifyFn != nil {
		s.outboundNotifyFn(ctx, chs, alert)
		return
	}
	notify.Dispatcher{}.Send(ctx, chs, alert)
}

func (s *Server) maybeEnqueuePHPUIDIncident(ctx context.Context, store outboundScanStore, qid string, q *agentv1.MailQuarantineRecordSpec) (paneldb.OutboundMailIncident, bool) {
	if store == nil || q == nil {
		return paneldb.OutboundMailIncident{}, false
	}
	acct, err := store.ResolveAccountByMailSender(ctx, paneldb.AllAccounts, q.GetSender())
	if err != nil || !acct.IsPHPUID {
		return paneldb.OutboundMailIncident{}, false
	}
	scanStatus := "pending"
	scanSummary := "Queued for targeted ClamAV + YARA docroot scan."
	if s.opt.Malware == nil || acct.NodeID == "" {
		scanStatus = "skipped"
		scanSummary = "Skipped: web node or malware scanner unavailable."
	}
	inc, created, err := store.CreateOutboundIncident(ctx, paneldb.AllAccounts, paneldb.OutboundMailIncident{
		AccountID:     acct.AccountID,
		UnixUID:       acct.UnixUID,
		NodeID:        acct.NodeID,
		QuarantineID:  qid,
		Sender:        q.GetSender(),
		Reason:        q.GetReason(),
		Score:         q.GetScore(),
		SampleSubject: q.GetSampleSubject(),
		ScanStatus:    scanStatus,
		ScanSummary:   scanSummary,
	})
	if err != nil || !created || inc.ScanStatus != "pending" {
		return inc, false
	}
	return inc, true
}

func (s *Server) runOutboundIncidentScan(ctx context.Context, store outboundScanStore, sc paneldb.Scope, inc paneldb.OutboundMailIncident, force bool) (paneldb.OutboundMailIncident, error) {
	if store == nil {
		return inc, errors.New("outbound incident store unavailable")
	}
	if s.opt.Malware == nil || inc.NodeID == "" || inc.UnixUID < 1000 {
		_ = store.UpdateOutboundIncidentScan(ctx, sc, inc.ID, "skipped", "Web node or targeted scanner unavailable.", 0, nil)
		return store.GetOutboundIncident(ctx, sc, inc.ID)
	}
	if _, err := store.MarkOutboundIncidentRunning(ctx, sc, inc.ID); err != nil {
		return inc, err
	}
	resp, err := s.opt.Malware.ScanTenantDocroot(ctx, inc.NodeID, &agentv1.ScanTenantDocrootRequest{
		UnixUid: uint32(inc.UnixUID),
		Force:   force,
	})
	if err != nil {
		_ = store.UpdateOutboundIncidentScan(ctx, sc, inc.ID, "failed", "Agent scan failed: "+err.Error(), 0, nil)
		return store.GetOutboundIncident(ctx, sc, inc.ID)
	}

	findings := make([]paneldb.OutboundScanFinding, 0, len(resp.GetFindings()))
	for _, f := range resp.GetFindings() {
		var mtime *time.Time
		if ts := f.GetFileMtimeUnix(); ts > 0 {
			t := time.Unix(ts, 0).UTC()
			mtime = &t
		}
		findings = append(findings, paneldb.OutboundScanFinding{
			RelPath:   f.GetRelPath(),
			SHA256:    f.GetSha256(),
			Engine:    f.GetEngine(),
			RuleName:  f.GetRuleName(),
			FileMtime: mtime,
		})
	}
	finalStatus := strings.ToLower(strings.TrimSpace(resp.GetStatus()))
	switch finalStatus {
	case "clean", "infected", "skipped", "failed":
	default:
		finalStatus = "clean"
		if len(findings) > 0 {
			finalStatus = "infected"
		}
	}
	if uerr := store.UpdateOutboundIncidentScan(ctx, sc, inc.ID, finalStatus, resp.GetSummary(), int64(resp.GetScannedFiles()), findings); uerr != nil {
		return inc, uerr
	}
	updated, gerr := store.GetOutboundIncident(ctx, sc, inc.ID)
	if gerr == nil && updated.InfectedCount > 0 {
		s.sendEnrichedOutboundAlert(ctx, store, updated)
	}
	return updated, gerr
}

func (s *Server) sendEnrichedOutboundAlert(ctx context.Context, store outboundScanStore, inc paneldb.OutboundMailIncident) {
	if store == nil || inc.InfectedCount <= 0 {
		return
	}
	chs, err := store.ListNotificationChannels(ctx, s.open)
	if err != nil || len(chs) == 0 {
		return
	}
	limit := len(inc.Findings)
	if limit > 5 {
		limit = 5
	}
	details := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		f := inc.Findings[i]
		shortSHA := f.SHA256
		if len(shortSHA) > 12 {
			shortSHA = shortSHA[:12]
		}
		details = append(details, fmt.Sprintf("%s:%s @ %s (sha256:%s)", f.Engine, f.RuleName, f.RelPath, shortSHA))
	}
	meta := map[string]string{
		"incident_id":    inc.ID,
		"sender":         inc.Sender,
		"account":        inc.AccountUsername,
		"uid":            strconv.Itoa(inc.UnixUID),
		"infected_count": strconv.Itoa(inc.InfectedCount),
	}
	if len(inc.Findings) > 0 {
		meta["top_finding"] = inc.Findings[0].RelPath
	}
	s.dispatchOutboundAlert(ctx, chs, notify.Alert{
		Type:     "mail.quarantine",
		Severity: "critical",
		Title:    fmt.Sprintf("Webshell / Malware Detected on Outbound PHP Mail Spike (%s)", inc.Sender),
		Message:  fmt.Sprintf("Outbound PHP mail spike (%s, account %s, uid %d) matched %d suspected file(s): %s", inc.Sender, inc.AccountUsername, inc.UnixUID, inc.InfectedCount, strings.Join(details, "; ")),
		At:       time.Now().UTC(),
		Metadata: meta,
	})
}

func (s *Server) mailIncidentRescan(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if v == nil || v.Account != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !v.RecentSignIn() {
		if s.db == nil {
			http.Error(w, needRecent, http.StatusPreconditionRequired)
			return
		}
		s.renderMail(w, r, http.StatusPreconditionRequired, page{Error: needRecent})
		return
	}
	iid := r.PathValue("id")
	inc, err := s.db.GetOutboundIncident(r.Context(), v.scope(), iid)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if s.opt.Malware == nil || inc.NodeID == "" || inc.UnixUID < 1000 {
		s.renderMail(w, r, http.StatusServiceUnavailable, page{Error: "Targeted malware scanner is unavailable for this account."})
		return
	}
	updated, serr := s.runOutboundIncidentScan(r.Context(), s.db, v.scope(), inc, true)
	if serr != nil {
		s.serverError(w, r, serr)
		return
	}
	s.audit(r, "mail.outbound_incident_rescanned", "mail_outbound_incident", inc.ID, map[string]any{
		"sender":         inc.Sender,
		"scan_status":    updated.ScanStatus,
		"infected_count": updated.InfectedCount,
	})
	s.renderMail(w, r, http.StatusOK, page{
		Notice: fmt.Sprintf("Re-scanned %s docroot (%s: %d match(es)).", inc.AccountUsername, updated.ScanStatus, updated.InfectedCount),
	})
}

func (s *Server) mailIncidentQuarantine(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if v == nil || v.Account != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !v.RecentSignIn() {
		if s.db == nil {
			http.Error(w, needRecent, http.StatusPreconditionRequired)
			return
		}
		s.renderMail(w, r, http.StatusPreconditionRequired, page{Error: needRecent})
		return
	}
	iid, fid := r.PathValue("id"), r.PathValue("fid")
	inc, finding, err := s.db.GetOutboundFinding(r.Context(), v.scope(), iid, fid)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if finding.QuarantinedPath != "" {
		s.renderMail(w, r, http.StatusOK, page{
			Notice: fmt.Sprintf("%s is already quarantined at %s.", finding.RelPath, finding.QuarantinedPath),
		})
		return
	}
	if s.opt.Malware == nil || inc.NodeID == "" || inc.UnixUID < 1000 {
		s.renderMail(w, r, http.StatusServiceUnavailable, page{Error: "Malware quarantine service is unavailable for this account."})
		return
	}
	resp, qerr := s.opt.Malware.QuarantineIncidentFile(r.Context(), inc.NodeID, &agentv1.QuarantineIncidentFileRequest{
		UnixUid:        uint32(inc.UnixUID),
		RelPath:        finding.RelPath,
		ExpectedSha256: finding.SHA256,
		IncidentId:     inc.ID,
	})
	if qerr != nil {
		if s.opt.Logger != nil {
			s.opt.Logger.Error("outbound incident quarantine failed", "incident", inc.ID, "finding", finding.ID, "err", qerr)
		}
		s.renderMail(w, r, http.StatusBadGateway, page{Error: "Could not quarantine file on the hosting node: " + qerr.Error()})
		return
	}
	if _, uerr := s.db.MarkOutboundFindingQuarantined(r.Context(), v.scope(), inc.ID, finding.ID, resp.GetQuarantinedPath()); uerr != nil {
		s.serverError(w, r, uerr)
		return
	}
	s.audit(r, "mail.outbound_finding_quarantined", "mail_outbound_incident", inc.ID, map[string]any{
		"finding_id":       finding.ID,
		"rel_path":         finding.RelPath,
		"sha256":           resp.GetSha256(),
		"quarantined_path": resp.GetQuarantinedPath(),
	})
	s.renderMail(w, r, http.StatusOK, page{
		Notice: fmt.Sprintf("Quarantined %s -> %s.", finding.RelPath, resp.GetQuarantinedPath()),
	})
}
