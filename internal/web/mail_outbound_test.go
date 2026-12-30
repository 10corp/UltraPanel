package web

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/notify"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

type stubOutboundMalwareClient struct {
	scanCalled       bool
	quarantineCalled bool
}

func (s *stubOutboundMalwareClient) ScanMalware(context.Context, string, *agentv1.ScanMalwareRequest) (*agentv1.ScanMalwareResponse, error) {
	return nil, nil
}
func (s *stubOutboundMalwareClient) QuarantineFile(context.Context, string, *agentv1.QuarantineFileRequest) (*agentv1.QuarantineFileResponse, error) {
	return nil, nil
}
func (s *stubOutboundMalwareClient) ScanTenantDocroot(context.Context, string, *agentv1.ScanTenantDocrootRequest) (*agentv1.ScanTenantDocrootResponse, error) {
	s.scanCalled = true
	return &agentv1.ScanTenantDocrootResponse{Status: "clean"}, nil
}
func (s *stubOutboundMalwareClient) QuarantineIncidentFile(context.Context, string, *agentv1.QuarantineIncidentFileRequest) (*agentv1.QuarantineIncidentFileResponse, error) {
	s.quarantineCalled = true
	return &agentv1.QuarantineIncidentFileResponse{}, nil
}

func TestMailTemplateRendersOutboundIncidentDrawer(t *testing.T) {
	pages, err := loadTemplates()
	if err != nil {
		t.Fatalf("loadTemplates: %v", err)
	}
	adminV := &viewer{
		Principal:  paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"},
		SignedInAt: time.Now().UTC(),
		CSRF:       "csrf-mail-1",
	}
	mtime := time.Date(2026, 12, 26, 9, 30, 0, 0, time.UTC)
	completed := mtime.Add(time.Minute)

	d := mailData{
		Incidents: []paneldb.OutboundMailIncident{
			{
				ID:              "00000000-0000-0000-0000-000000000010",
				AccountID:       "00000000-0000-0000-0000-000000000020",
				AccountUsername: "acme",
				UnixUID:         100001,
				Sender:          "t100001@relay.invalid",
				ScanStatus:      "infected",
				ScanSummary:     "clamdscan+yara: 1 match(es) across 42 PHP/script file(s)",
				InfectedCount:   1,
				ScannedFiles:    42,
				ScanCompletedAt: &completed,
				Findings: []paneldb.OutboundScanFinding{
					{
						ID:         "00000000-0000-0000-0000-000000000030",
						IncidentID: "00000000-0000-0000-0000-000000000010",
						RelPath:    "public_html/wp-content/mailer.php",
						SHA256:     "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
						Engine:     "yara",
						RuleName:   "PHP_Eval_Mail_Backdoor",
						FileMtime:  &mtime,
					},
				},
			},
		},
	}

	var buf bytes.Buffer
	if err := pages["mail"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "Mail",
		Active: "mail",
		Viewer: adminV,
		Data:   d,
	}); err != nil {
		t.Fatalf("execute mail template: %v", err)
	}
	html := buf.String()
	for _, want := range []string{
		"Outbound Guard Docroot Scans",
		"t100001@relay.invalid",
		"infected",
		"public_html/wp-content/mailer.php",
		"PHP_Eval_Mail_Backdoor",
		"yara",
		"aabbccddeeff0011",
		"/mail/incidents/00000000-0000-0000-0000-000000000010/rescan",
		"/mail/incidents/00000000-0000-0000-0000-000000000010/findings/00000000-0000-0000-0000-000000000030/quarantine",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("mail template missing %q", want)
		}
	}
	if strings.Contains(html, "style=") || strings.Contains(html, "<script>") {
		t.Fatal("mail template contains forbidden inline style or script")
	}
}

func TestMailIncidentActionsRequireRecentSignInAndDenyCustomers(t *testing.T) {
	pages, err := loadTemplates()
	if err != nil {
		t.Fatalf("loadTemplates: %v", err)
	}
	stub := &stubOutboundMalwareClient{}
	srv := &Server{
		pages: pages,
		opt:   Options{Malware: stub},
	}

	staleAdmin := &viewer{
		Principal:  paneldb.Principal{ID: "adm-1", Username: "admin", Kind: "admin"},
		SignedInAt: time.Now().Add(-30 * time.Minute),
		CSRF:       "csrf-1",
	}
	cust := &viewer{
		Principal:  paneldb.Principal{ID: "cust-1", Username: "acme", Kind: "customer"},
		Account:    &paneldb.CustomerAccount{ID: "00000000-0000-0000-0000-000000000020"},
		SignedInAt: time.Now(),
		CSRF:       "csrf-2",
	}

	// Stale session must receive 428 Precondition Required and never touch the agent.
	req := httptest.NewRequest(http.MethodPost, "/mail/incidents/00000000-0000-0000-0000-000000000010/rescan", nil)
	req.SetPathValue("id", "00000000-0000-0000-0000-000000000010")
	req = req.WithContext(context.WithValue(req.Context(), ctxKey{}, staleAdmin))
	rec := httptest.NewRecorder()
	srv.mailIncidentRescan(rec, req)
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("stale mailIncidentRescan = %d, want 428", rec.Code)
	}

	reqQ := httptest.NewRequest(http.MethodPost, "/mail/incidents/00000000-0000-0000-0000-000000000010/findings/00000000-0000-0000-0000-000000000030/quarantine", nil)
	reqQ.SetPathValue("id", "00000000-0000-0000-0000-000000000010")
	reqQ.SetPathValue("fid", "00000000-0000-0000-0000-000000000030")
	reqQ = reqQ.WithContext(context.WithValue(reqQ.Context(), ctxKey{}, staleAdmin))
	recQ := httptest.NewRecorder()
	srv.mailIncidentQuarantine(recQ, reqQ)
	if recQ.Code != http.StatusPreconditionRequired {
		t.Fatalf("stale mailIncidentQuarantine = %d, want 428", recQ.Code)
	}

	// Customers must be denied (403 Forbidden).
	reqCust := httptest.NewRequest(http.MethodPost, "/mail/incidents/00000000-0000-0000-0000-000000000010/rescan", nil)
	reqCust.SetPathValue("id", "00000000-0000-0000-0000-000000000010")
	reqCust = reqCust.WithContext(context.WithValue(reqCust.Context(), ctxKey{}, cust))
	recCust := httptest.NewRecorder()
	srv.mailIncidentRescan(recCust, reqCust)
	if recCust.Code != http.StatusForbidden {
		t.Fatalf("customer mailIncidentRescan = %d, want 403", recCust.Code)
	}

	if stub.scanCalled || stub.quarantineCalled {
		t.Fatal("agent RPC must not be called when step-up auth or role check fails")
	}
}

type stubMailOps struct {
	OpsClient
	resp *agentv1.ManageMailSecurityResponse
}

func (s *stubMailOps) ManageMailSecurity(_ context.Context, _ string, req *agentv1.ManageMailSecurityRequest) (*agentv1.ManageMailSecurityResponse, error) {
	if req.GetAction() == "scan_abuse" {
		return s.resp, nil
	}
	return &agentv1.ManageMailSecurityResponse{}, nil
}

type stubCycleMalwareClient struct {
	calls []*agentv1.ScanTenantDocrootRequest
	resp  *agentv1.ScanTenantDocrootResponse
}

func (s *stubCycleMalwareClient) ScanMalware(context.Context, string, *agentv1.ScanMalwareRequest) (*agentv1.ScanMalwareResponse, error) {
	return nil, nil
}
func (s *stubCycleMalwareClient) QuarantineFile(context.Context, string, *agentv1.QuarantineFileRequest) (*agentv1.QuarantineFileResponse, error) {
	return nil, nil
}
func (s *stubCycleMalwareClient) ScanTenantDocroot(_ context.Context, _ string, req *agentv1.ScanTenantDocrootRequest) (*agentv1.ScanTenantDocrootResponse, error) {
	s.calls = append(s.calls, req)
	return s.resp, nil
}
func (s *stubCycleMalwareClient) QuarantineIncidentFile(context.Context, string, *agentv1.QuarantineIncidentFileRequest) (*agentv1.QuarantineIncidentFileResponse, error) {
	return &agentv1.QuarantineIncidentFileResponse{}, nil
}

type fakeOutboundStore struct {
	quarantined map[string]string
	incidents   map[string]paneldb.OutboundMailIncident
}

func (f *fakeOutboundStore) MailSecuritySettings(context.Context) (paneldb.MailSecuritySettings, error) {
	return paneldb.MailSecuritySettings{OutboundQuarantineScore: 7.0, OutboundRatelimitQuarantine: true}, nil
}

func (f *fakeOutboundStore) ListNodes(context.Context) ([]paneldb.Node, error) {
	return []paneldb.Node{
		{ID: "node-mail-1", Hostname: "mail1.example", Roles: []string{"mail"}, Status: "ready"},
		{ID: "node-web-1", Hostname: "web1.example", Roles: []string{"web"}, Status: "ready"},
	}, nil
}

func (f *fakeOutboundStore) RecordMailQuarantineStatus(_ context.Context, _ paneldb.Scope, sender string, _ string, _ float64, _ string, _ []string) (string, bool, error) {
	if qid, ok := f.quarantined[sender]; ok {
		return qid, false, nil
	}
	qid := "q-" + sender
	f.quarantined[sender] = qid
	return qid, true, nil
}

func (f *fakeOutboundStore) ResolveAccountByMailSender(_ context.Context, _ paneldb.Scope, sender string) (paneldb.MailSenderAccount, error) {
	if sender == "t100001@relay.invalid" {
		return paneldb.MailSenderAccount{
			AccountID: "acct-1",
			Username:  "acme",
			UnixUID:   100001,
			NodeID:    "node-web-1",
			IsPHPUID:  true,
		}, nil
	}
	return paneldb.MailSenderAccount{AccountID: "acct-2", Username: "bob", UnixUID: 100002, NodeID: "node-web-1", IsPHPUID: false}, nil
}

func (f *fakeOutboundStore) CreateOutboundIncident(_ context.Context, _ paneldb.Scope, in paneldb.OutboundMailIncident) (paneldb.OutboundMailIncident, bool, error) {
	for _, existing := range f.incidents {
		if existing.QuarantineID == in.QuarantineID {
			return existing, false, nil
		}
	}
	in.ID = "inc-" + in.QuarantineID
	in.AccountUsername = "acme"
	f.incidents[in.ID] = in
	return in, true, nil
}

func (f *fakeOutboundStore) MarkOutboundIncidentRunning(_ context.Context, _ paneldb.Scope, incidentID string) (paneldb.OutboundMailIncident, error) {
	inc := f.incidents[incidentID]
	inc.ScanStatus = "running"
	f.incidents[incidentID] = inc
	return inc, nil
}

func (f *fakeOutboundStore) UpdateOutboundIncidentScan(_ context.Context, _ paneldb.Scope, incidentID, scanStatus, summary string, scannedFiles int64, findings []paneldb.OutboundScanFinding) error {
	inc := f.incidents[incidentID]
	inc.ScanStatus = scanStatus
	inc.ScanSummary = summary
	inc.ScannedFiles = scannedFiles
	inc.Findings = findings
	inc.InfectedCount = len(findings)
	if len(findings) > 0 {
		inc.ScanStatus = "infected"
	}
	f.incidents[incidentID] = inc
	return nil
}

func (f *fakeOutboundStore) GetOutboundIncident(_ context.Context, _ paneldb.Scope, incidentID string) (paneldb.OutboundMailIncident, error) {
	return f.incidents[incidentID], nil
}

func (f *fakeOutboundStore) ListNotificationChannels(context.Context, paneldb.Opener) ([]notify.Channel, error) {
	return []notify.Channel{{ID: "ch-1", Name: "ops", Kind: "webhook", Enabled: true}}, nil
}

func TestAutomaticPHPUIDOutboundScanCycleAndDeduplication(t *testing.T) {
	store := &fakeOutboundStore{
		quarantined: map[string]string{},
		incidents:   map[string]paneldb.OutboundMailIncident{},
	}
	mal := &stubCycleMalwareClient{
		resp: &agentv1.ScanTenantDocrootResponse{
			Status:       "infected",
			ClamavUsed:   true,
			YaraUsed:     true,
			ScannedFiles: 12,
			Summary:      "clamdscan+yara: 1 match(es) across 12 PHP/script file(s)",
			Findings: []*agentv1.DocrootScanFinding{{
				RelPath:  "public_html/mailer.php",
				Sha256:   strings.Repeat("ab", 32),
				Engine:   "yara",
				RuleName: "UltraPanel_PHP_Command_Exec_Superglobal",
			}},
		},
	}
	ops := &stubMailOps{
		resp: &agentv1.ManageMailSecurityResponse{
			Quarantined: []*agentv1.MailQuarantineRecordSpec{
				{Sender: "t100001@relay.invalid", Reason: "RATELIMIT", Score: 9.5, SampleSubject: "Promo"},
				{Sender: "alice@example.com", Reason: "SCORE", Score: 8.2, SampleSubject: "Other"},
			},
		},
	}
	var alerts []notify.Alert
	srv := &Server{
		opt:               Options{Ops: ops, Malware: mal},
		outboundTestStore: store,
		outboundNotifyFn: func(_ context.Context, _ []notify.Channel, a notify.Alert) {
			alerts = append(alerts, a)
		},
	}

	total, newSenders, scans := srv.RunOutboundAbuseCycle(context.Background())
	if total != 2 || len(newSenders) != 2 || scans != 1 {
		t.Fatalf("first cycle = (total=%d new=%d scans=%d), want (2, 2, 1)", total, len(newSenders), scans)
	}
	if len(mal.calls) != 1 || mal.calls[0].GetUnixUid() != 100001 || mal.calls[0].GetForce() {
		t.Fatalf("expected single automatic non-forced docroot scan for uid 100001, got %+v", mal.calls)
	}
	inc := store.incidents["inc-q-t100001@relay.invalid"]
	if inc.ScanStatus != "infected" || inc.InfectedCount != 1 {
		t.Fatalf("expected infected incident saved, got %+v", inc)
	}
	if len(alerts) != 2 {
		t.Fatalf("expected 2 alerts (1 enriched finding alert + 1 auto-quarantine summary), got %d", len(alerts))
	}
	if !strings.Contains(alerts[0].Message, "public_html/mailer.php") || !strings.Contains(alerts[0].Message, "UltraPanel_PHP_Command_Exec_Superglobal") {
		t.Fatalf("expected enriched alert with file path and YARA rule, got %+v", alerts[0])
	}

	// Second automatic poll with the same quarantined senders must NOT re-scan or spam alerts.
	total2, newSenders2, scans2 := srv.RunOutboundAbuseCycle(context.Background())
	if total2 != 2 || len(newSenders2) != 0 || scans2 != 0 {
		t.Fatalf("second cycle = (total=%d new=%d scans=%d), want (2, 0, 0)", total2, len(newSenders2), scans2)
	}
	if len(mal.calls) != 1 || len(alerts) != 2 {
		t.Fatalf("expected no duplicate scans or alerts on repeat poll: scans=%d alerts=%d", len(mal.calls), len(alerts))
	}
}
