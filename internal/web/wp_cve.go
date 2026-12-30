package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/nav"
	"github.com/10corp/ultrapanel/internal/notify"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/wp"
)

// SyncWPVulnFeed downloads Wordfence's free scanner JSON intelligence feed into PostgreSQL.
func SyncWPVulnFeed(ctx context.Context, db *paneldb.DB, feedURL string) (int, error) {
	if db == nil {
		return 0, errors.New("db unavailable")
	}
	advisories, err := wp.FetchWordfenceScannerFeed(ctx, nil, feedURL)
	if err != nil {
		_ = db.SyncWPVulnAdvisories(ctx, "wordfence", nil, err)
		return 0, err
	}
	if serr := db.SyncWPVulnAdvisories(ctx, "wordfence", advisories, nil); serr != nil {
		return 0, serr
	}
	return len(advisories), nil
}

// ScanAccountWPCVE inventories all WordPress installs across tgt's isolated site UIDs, matches them
// locally against cached advisories in PostgreSQL, records results, and sends CVE alerts for new findings.
func ScanAccountWPCVE(ctx context.Context, db *paneldb.DB, ops OpsClient, openSecret paneldb.Opener, sc paneldb.Scope, tgt paneldb.WPVulnAccountTarget) (installsCount, vulnsCount, newOpen int, summary string, err error) {
	if db == nil || ops == nil {
		return 0, 0, 0, "", errors.New("wordpress CVE scanner is unavailable")
	}
	if st, serr := db.WPVulnSyncStatus(ctx); serr == nil && st.AdvisoryCount == 0 && st.Status == "never" {
		_, _ = SyncWPVulnFeed(ctx, db, "")
	}

	type uidScan struct {
		uid      int
		siteID   string
		domain   string
		installs []wp.ScannedInstall
	}
	seenUID := map[int]bool{}
	var scanned []uidScan
	keySet := map[string]bool{}
	var lookupKeys []string

	for _, site := range tgt.Sites {
		if ctx.Err() != nil {
			return 0, 0, 0, "", ctx.Err()
		}
		if site.UID < 1000 || seenUID[site.UID] {
			continue
		}
		seenUID[site.UID] = true
		resp, merr := ops.ManageWordPress(ctx, tgt.NodeID, &agentv1.ManageWordPressRequest{
			UnixUid: uint32(site.UID), PhpVersion: site.PHPVersion, Docroot: site.Docroot, Action: "inventory",
		})
		if merr != nil {
			return 0, 0, 0, "", merr
		}
		var list []wp.ScannedInstall
		for _, inst := range resp.GetScanned() {
			si := wp.ScannedInstall{Docroot: inst.GetDocroot(), Version: inst.GetVersion()}
			for _, c := range inst.GetComponents() {
				si.Components = append(si.Components, wp.ComponentInfo{
					Kind: c.GetKind(), Slug: c.GetSlug(), Name: c.GetName(), Version: c.GetVersion(), Status: c.GetStatus(),
				})
				k := strings.ToLower(c.GetKind()) + ":" + strings.ToLower(c.GetSlug())
				if !keySet[k] {
					keySet[k] = true
					lookupKeys = append(lookupKeys, k)
				}
			}
			list = append(list, si)
			installsCount++
		}
		scanned = append(scanned, uidScan{uid: site.UID, siteID: site.SiteID, domain: site.Domain, installs: list})
	}

	advisories, aerr := db.ListWPVulnAdvisories(ctx, lookupKeys)
	if aerr != nil {
		return 0, 0, 0, "", aerr
	}

	var siteMatches []paneldb.WPVulnSiteMatch
	hasCritical := false
	for _, us := range scanned {
		matches := wp.MatchInventory(us.installs, advisories)
		if len(matches) > 0 {
			for _, m := range matches {
				if m.Severity == "critical" || m.Severity == "high" {
					hasCritical = true
				}
			}
			vulnsCount += len(matches)
			siteMatches = append(siteMatches, paneldb.WPVulnSiteMatch{DomainID: us.siteID, Matches: matches})
		}
	}

	summary = fmt.Sprintf("Scanned %d WordPress install(s); found %d vulnerability match(es).", installsCount, vulnsCount)
	_, newOpen, rerr := db.RecordWPVulnScan(ctx, sc, tgt.ID, "succeeded", summary, installsCount, siteMatches)
	if rerr != nil {
		return installsCount, vulnsCount, 0, summary, rerr
	}

	if newOpen > 0 && openSecret != nil {
		if chs, cerr := db.ListNotificationChannels(ctx, openSecret); cerr == nil && len(chs) > 0 {
			notify.Dispatcher{}.Send(ctx, chs, notify.NewWPCVEAlert(tgt.Username, summary, newOpen, hasCritical))
		}
	}
	return installsCount, vulnsCount, newOpen, summary, nil
}

// RunDueWPCVEScans refreshes the cached WP vulnerability feed when stale and runs due account scans.
func RunDueWPCVEScans(ctx context.Context, db *paneldb.DB, ops OpsClient, openSecret paneldb.Opener, regFn func() *nav.Registry) {
	if db == nil || ops == nil {
		return
	}
	if regFn != nil {
		if r := regFn(); r != nil && !r.ModuleEnabled(nav.ModCVEWP) {
			return
		}
	}
	if st, err := db.WPVulnSyncStatus(ctx); err == nil {
		if st.LastSyncedAt == nil || time.Since(*st.LastSyncedAt) > 12*time.Hour {
			_, _ = SyncWPVulnFeed(ctx, db, "")
		}
	}
	due, err := db.ListDueWPVulnAccounts(ctx, 5)
	if err != nil {
		return
	}
	for _, tgt := range due {
		if ctx.Err() != nil {
			return
		}
		_, _, _, _, serr := ScanAccountWPCVE(ctx, db, ops, openSecret, paneldb.AllAccounts, tgt)
		if serr != nil {
			_, _, _ = db.RecordWPVulnScan(ctx, paneldb.AllAccounts, tgt.ID, "failed", serr.Error(), 0, nil)
		}
	}
}

func (s *Server) cveAccountIDFromPost(r *http.Request) string {
	return actingAccount(r, strings.TrimSpace(r.PostFormValue("account_id")))
}

func (s *Server) wordpressCVEScanNow(w http.ResponseWriter, r *http.Request) {
	if !s.NavRegistry().ModuleEnabled(nav.ModCVEWP) {
		http.Error(w, "WordPress CVE alerts module is disabled.", http.StatusForbidden)
		return
	}
	if s.opt.Ops == nil {
		s.renderWordPress(w, r, http.StatusServiceUnavailable, page{Error: "Node manager unavailable."}, "", "", nil)
		return
	}
	v, acctID := viewerFrom(r.Context()), s.cveAccountIDFromPost(r)
	tgt, err := s.db.WPVulnAccount(r.Context(), v.scope(), acctID)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var openFn paneldb.Opener
	if s.opt.Secrets != nil {
		openFn = s.opt.Secrets.Open
	}
	installs, vulns, newOpen, summary, serr := ScanAccountWPCVE(r.Context(), s.db, s.opt.Ops, openFn, v.scope(), tgt)
	if serr != nil {
		_, _, _ = s.db.RecordWPVulnScan(r.Context(), v.scope(), tgt.ID, "failed", serr.Error(), 0, nil)
		s.renderWordPress(w, r, http.StatusBadGateway, page{Error: "WordPress CVE scan failed: " + serr.Error()}, "", "", nil)
		return
	}
	s.audit(r, "wordpress.cve_scan", "account", tgt.ID, map[string]any{
		"installs": installs, "vulns": vulns, "new_open": newOpen,
	})
	s.renderWordPress(w, r, http.StatusOK, page{Notice: summary}, "", "", nil)
}

func (s *Server) wordpressCVESchedule(w http.ResponseWriter, r *http.Request) {
	if !s.NavRegistry().ModuleEnabled(nav.ModCVEWP) {
		http.Error(w, "WordPress CVE alerts module is disabled.", http.StatusForbidden)
		return
	}
	v, acctID := viewerFrom(r.Context()), s.cveAccountIDFromPost(r)
	sched := strings.TrimSpace(r.PostFormValue("schedule"))
	err := s.db.SetWPVulnSchedule(r.Context(), v.scope(), acctID, sched)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, "", "", nil)
		return
	}
	s.audit(r, "wordpress.cve_schedule_changed", "account", acctID, map[string]any{"schedule": sched})
	s.renderWordPress(w, r, http.StatusOK, page{Notice: "WordPress CVE scan schedule set to " + sched + "."}, "", "", nil)
}

func (s *Server) wordpressCVEFindingAction(w http.ResponseWriter, r *http.Request) {
	if !s.NavRegistry().ModuleEnabled(nav.ModCVEWP) {
		http.Error(w, "WordPress CVE alerts module is disabled.", http.StatusForbidden)
		return
	}
	v, acctID, fid := viewerFrom(r.Context()), s.cveAccountIDFromPost(r), r.PathValue("fid")
	nextStatus := strings.TrimSpace(r.PostFormValue("status"))
	err := s.db.SetWPVulnFindingStatus(r.Context(), v.scope(), acctID, fid, nextStatus)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.renderWordPress(w, r, http.StatusUnprocessableEntity, page{Error: err.Error()}, "", "", nil)
		return
	}
	s.audit(r, "wordpress.cve_finding_"+nextStatus, "account", acctID, map[string]any{"finding_id": fid})
	s.renderWordPress(w, r, http.StatusOK, page{Notice: "Marked CVE finding as " + nextStatus + "."}, "", "", nil)
}

func (s *Server) adminSyncWPVulnFeed(w http.ResponseWriter, r *http.Request) {
	if !s.NavRegistry().ModuleEnabled(nav.ModCVEWP) {
		http.Error(w, "WordPress CVE alerts module is disabled.", http.StatusForbidden)
		return
	}
	count, err := SyncWPVulnFeed(r.Context(), s.db, "")
	if err != nil {
		s.renderWordPress(w, r, http.StatusBadGateway, page{Error: "Feed sync failed: " + err.Error()}, "", "", nil)
		return
	}
	s.audit(r, "wordpress.cve_feed_synced", "wp_vuln_advisories", "", map[string]any{"source": "wordfence", "count": count})
	s.renderWordPress(w, r, http.StatusOK, page{Notice: fmt.Sprintf("Synced %d WordPress vulnerability advisories from Wordfence Intelligence.", count)}, "", "", nil)
}
