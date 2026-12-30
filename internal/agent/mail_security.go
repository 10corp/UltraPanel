package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/mailcfg"
)

type quarantinedSenderRecord struct {
	Sender        string   `json:"sender"`
	Reason        string   `json:"reason"`
	Score         float64  `json:"score"`
	SampleSubject string   `json:"sample_subject,omitempty"`
	HeldQueueIDs  []string `json:"held_queue_ids,omitempty"`
	QuarantinedAt string   `json:"quarantined_at"`
}

func (r *MailReconciler) quarantineFile() string {
	if r.StateDir == "" {
		return ""
	}
	return path.Join(r.StateDir, "quarantined_senders.json")
}

func (r *MailReconciler) loadQuarantinedList() []quarantinedSenderRecord {
	f := r.quarantineFile()
	if f == "" {
		return nil
	}
	b, err := r.FS.ReadFile(f)
	if err != nil {
		return nil
	}
	var out []quarantinedSenderRecord
	_ = json.Unmarshal(b, &out)
	return out
}

func (r *MailReconciler) loadQuarantinedSet() map[string]quarantinedSenderRecord {
	list := r.loadQuarantinedList()
	m := make(map[string]quarantinedSenderRecord, len(list))
	for _, rec := range list {
		if s := strings.ToLower(strings.TrimSpace(rec.Sender)); s != "" {
			m[s] = rec
		}
	}
	return m
}

func (r *MailReconciler) saveQuarantinedList(list []quarantinedSenderRecord) error {
	f := r.quarantineFile()
	if f == "" {
		return nil
	}
	slices.SortFunc(list, func(a, b quarantinedSenderRecord) int {
		return strings.Compare(a.Sender, b.Sender)
	})
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return r.FS.WriteFile(f, raw, 0o600)
}

func (r *MailReconciler) writeSecurityExtras(ctx context.Context) error {
	// Dual-direction Postfix header checks (strip untrusted inbound Settings-ID;
	// tag outbound submission & local pickup with Settings-ID: ultrapanel_outbound).
	if r.PostfixDir != "" {
		if err := r.FS.WriteFile(path.Join(r.PostfixDir, "ultrapanel_inbound_headers.pcre"), mailcfg.RenderPostfixInboundHeaders(), 0o644); err != nil {
			return err
		}
		if err := r.FS.WriteFile(path.Join(r.PostfixDir, "ultrapanel_outbound_headers.pcre"), mailcfg.RenderPostfixOutboundHeaders(), 0o644); err != nil {
			return err
		}
		if err := r.FS.WriteFile(path.Join(r.PostfixDir, "ultrapanel_egress_headers.pcre"), mailcfg.RenderPostfixEgressHeaders(), 0o644); err != nil {
			return err
		}
	}

	// Dovecot IMAP Sieve auto-learning (Spam/Junk -> rspamc learn_spam; Spam/Junk -> Inbox/other excludes Trash -> learn_ham).
	if r.DovecotConfDir != "" {
		if err := r.FS.WriteFile(path.Join(r.DovecotConfDir, "99-ultrapanel-imapsieve.conf"), mailcfg.RenderDovecotIMAPSieveConf(), 0o644); err != nil {
			return err
		}
	}
	if r.SieveGlobalDir != "" {
		spamSieve := path.Join(r.SieveGlobalDir, "report-spam.sieve")
		hamSieve := path.Join(r.SieveGlobalDir, "report-ham.sieve")
		if err := r.FS.WriteFile(spamSieve, mailcfg.RenderReportSpamSieve(), 0o644); err != nil {
			return err
		}
		if err := r.FS.WriteFile(hamSieve, mailcfg.RenderReportHamSieve(), 0o644); err != nil {
			return err
		}
		if !r.DryRun {
			_ = r.run(ctx, "sievec", spamSieve)
			_ = r.run(ctx, "sievec", hamSieve)
		}
		pipeDir := "/usr/libexec/ultrapanel-sieve"
		for _, pair := range [][2]string{
			{"learn-spam.sh", "learn_spam"},
			{"learn-ham.sh", "learn_ham"},
		} {
			script, err := mailcfg.RenderLearnPipeScript(pair[1])
			if err != nil {
				return err
			}
			_ = r.run(ctx, "install", "-d", "-m", "0755", pipeDir)
			if err := r.FS.WriteFile(path.Join(pipeDir, pair[0]), script, 0o755); err != nil {
				return err
			}
		}
	}

	// Caddy webmail route switch (supports both Roundcube and SnappyMail simultaneously).
	if r.WebmailCaddyFile != "" {
		want := mailcfg.RenderWebmailCaddy(r.EffectiveWebmailClient(""))
		if prev, err := r.FS.ReadFile(r.WebmailCaddyFile); err != nil || !bytes.Equal(prev, want) {
			if err := r.FS.WriteFile(r.WebmailCaddyFile, want, 0o644); err != nil {
				return err
			}
			_ = r.run(ctx, "systemctl", "reload-or-restart", "caddy")
		}
	}
	return nil
}

func (r *MailReconciler) configureSnappyMailSSO(ctx context.Context, masterPW string) error {
	if r.SnappyMailDir == "" {
		return nil
	}
	ssoKey, _, err := r.secret("snappymail.sso_key", 16)
	if err != nil {
		return err
	}
	cfg, err := mailcfg.SnappyMailConfig(mailcfg.Roundcube{
		Host:           r.Host,
		MasterPassword: masterPW,
		DESKey:         strings.Repeat("0", 24), // unused by SnappyMailConfig check except non-empty length
		TokenDir:       webmailTokens,
	}, ssoKey)
	if err != nil {
		return err
	}
	_ = r.run(ctx, "install", "-d", "-m", "0750", "-g", "roundcube", r.SnappyMailDir)
	if err := r.FS.WriteFile(path.Join(r.SnappyMailDir, "ultrapanel_sso_config.php"), cfg, 0o640); err != nil {
		return err
	}
	return r.FS.WriteFile(path.Join(r.SnappyMailDir, "ultrapanel_snappymail_sso.php"), mailcfg.SnappyMailSSOPlugin, 0o644)
}

// EffectiveWebmailClient resolves the node's active global webmail client or domain override.
func (r *MailReconciler) EffectiveWebmailClient(domain string) string {
	if domain != "" && r.Specs != nil {
		if st, err := r.load(); err == nil {
			if d := st.domain(strings.ToLower(strings.TrimSpace(domain))); d != nil {
				if mailcfg.ValidWebmailClient(d.GetWebmailClient()) {
					return d.GetWebmailClient()
				}
			}
		}
	}
	if r.StateDir != "" {
		if b, err := r.FS.ReadFile(path.Join(r.StateDir, "webmail_client")); err == nil {
			if c := strings.TrimSpace(string(b)); mailcfg.ValidWebmailClient(c) {
				return c
			}
		}
	}
	return mailcfg.NormalizeWebmailClient(r.ActiveWebmailClient)
}

// SetActiveWebmailClient persists the node's default webmail frontend and switches Caddy :2096 routing.
func (r *MailReconciler) SetActiveWebmailClient(ctx context.Context, client string) (string, error) {
	c := mailcfg.NormalizeWebmailClient(client)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ActiveWebmailClient = c
	if r.StateDir != "" {
		if err := r.FS.WriteFile(path.Join(r.StateDir, "webmail_client"), []byte(c+"\n"), 0o644); err != nil {
			return "", err
		}
	}
	if r.WebmailCaddyFile != "" {
		if err := r.FS.WriteFile(r.WebmailCaddyFile, mailcfg.RenderWebmailCaddy(c), 0o644); err != nil {
			return "", err
		}
		_ = r.run(ctx, "systemctl", "reload-or-restart", "caddy")
	}
	return c, nil
}

// QuarantineSender blocks outbound SMTP login for sender, holds matching queued messages,
// and persists the quarantine record on this mail node.
func (r *MailReconciler) QuarantineSender(ctx context.Context, sender, reason string, score float64, sampleSubject string) (quarantinedSenderRecord, error) {
	sender = strings.ToLower(strings.TrimSpace(sender))
	if sender == "" || !strings.Contains(sender, "@") {
		return quarantinedSenderRecord{}, fmt.Errorf("%w: invalid sender %q", ErrInvalidSpec, sender)
	}
	if reason == "" {
		reason = "Outbound spam or rate-limit quarantine"
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	var held []string
	if !r.DryRun && r.Runner != nil {
		if rawQueue, qerr := r.Runner.Run(ctx, []string{"postqueue", "-j"}); qerr == nil {
			for _, item := range mailcfg.ParsePostqueueJSON([]byte(rawQueue)) {
				if strings.EqualFold(item.Sender, sender) {
					if bin, args, cerr := mailcfg.QueueActionArgs("hold", item.QueueID); cerr == nil {
						if _, herr := r.Runner.Run(ctx, append([]string{bin}, args...)); herr == nil {
							held = append(held, item.QueueID)
						}
					}
				}
			}
		}
	}

	cur := r.loadQuarantinedSet()
	rec := quarantinedSenderRecord{
		Sender:        sender,
		Reason:        reason,
		Score:         score,
		SampleSubject: sampleSubject,
		HeldQueueIDs:  held,
		QuarantinedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if prev, ok := cur[sender]; ok {
		for _, id := range prev.HeldQueueIDs {
			if !slices.Contains(rec.HeldQueueIDs, id) {
				rec.HeldQueueIDs = append(rec.HeldQueueIDs, id)
			}
		}
		if prev.Score > rec.Score {
			rec.Score = prev.Score
		}
	}
	cur[sender] = rec

	list := make([]quarantinedSenderRecord, 0, len(cur))
	for _, v := range cur {
		list = append(list, v)
	}
	if err := r.saveQuarantinedList(list); err != nil {
		return quarantinedSenderRecord{}, err
	}
	if r.Specs != nil {
		st, err := r.load()
		if err != nil {
			return rec, err
		}
		if err := r.write(ctx, st); err != nil {
			return rec, err
		}
	}
	return rec, nil
}

// ReleaseSender removes sender from local quarantine, optionally releases held queue items,
// and restores Dovecot/Postfix login tables.
func (r *MailReconciler) ReleaseSender(ctx context.Context, sender string, releaseQueue bool) error {
	sender = strings.ToLower(strings.TrimSpace(sender))
	if sender == "" {
		return fmt.Errorf("%w: sender required", ErrInvalidSpec)
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	cur := r.loadQuarantinedSet()
	prev, existed := cur[sender]
	delete(cur, sender)
	list := make([]quarantinedSenderRecord, 0, len(cur))
	for _, v := range cur {
		list = append(list, v)
	}
	if err := r.saveQuarantinedList(list); err != nil {
		return err
	}
	if existed && releaseQueue && !r.DryRun && r.Runner != nil {
		for _, qid := range prev.HeldQueueIDs {
			if bin, args, err := mailcfg.QueueActionArgs("release", qid); err == nil {
				_, _ = r.Runner.Run(ctx, append([]string{bin}, args...))
			}
		}
	}
	if r.Specs != nil {
		st, err := r.load()
		if err != nil {
			return err
		}
		return r.write(ctx, st)
	}
	return nil
}

// ScanAndQuarantineOutboundAbuse inspects Rspamd outbound logs (or reader in tests) and
// quarantines any sender violating outbound score or ratelimit policy.
func (r *MailReconciler) ScanAndQuarantineOutboundAbuse(ctx context.Context, logReader io.Reader, scoreThreshold float64) ([]quarantinedSenderRecord, error) {
	if scoreThreshold <= 0 {
		if r.OutboundQuarantineScore > 0 {
			scoreThreshold = r.OutboundQuarantineScore
		} else {
			scoreThreshold = 7.0
		}
	}
	if logReader == nil {
		if r.DryRun {
			return r.loadQuarantinedList(), nil
		}
		out, err := r.Runner.Run(ctx, []string{"journalctl", "-u", "rspamd", "-n", "500", "-o", "cat", "--no-pager"})
		if err != nil && !errors.Is(err, ErrDryRun) {
			return nil, err
		}
		logReader = strings.NewReader(out)
	}
	events := mailcfg.ScanRspamdAbuseLogs(logReader, scoreThreshold)
	var added []quarantinedSenderRecord
	for _, ev := range events {
		rec, err := r.QuarantineSender(ctx, ev.Sender, ev.Reason, ev.Score, ev.Subject)
		if err == nil {
			added = append(added, rec)
		}
	}
	return added, nil
}

// ManageMailSecurity handles control-plane mail security operations: status checks,
// manual/automatic outbound quarantine & release, and Roundcube/SnappyMail toggling.
func (s *Service) ManageMailSecurity(ctx context.Context, req *agentv1.ManageMailSecurityRequest) (*agentv1.ManageMailSecurityResponse, error) {
	if s.Mail == nil || !slices.Contains(s.Roles, "mail") {
		return nil, status.Error(codes.FailedPrecondition, "node lacks mail role")
	}
	resp := &agentv1.ManageMailSecurityResponse{
		DovecotAutolearnActive: s.Mail.DovecotConfDir != "" || s.Mail.SieveGlobalDir != "" || s.Mail.VmailDir != "",
		RspamdSettingsActive:   s.Mail.RspamdDir != "",
		ClamavActive:           s.Mail.RspamdDir != "",
	}
	switch req.GetAction() {
	case "", "status":
		resp.ActiveWebmailClient = s.Mail.EffectiveWebmailClient("")
	case "set_webmail":
		c, err := s.Mail.SetActiveWebmailClient(ctx, req.GetWebmailClient())
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		resp.ActiveWebmailClient = c
		resp.Message = "Switched default webmail SSO frontend to " + c
	case "quarantine":
		rec, err := s.Mail.QuarantineSender(ctx, req.GetSender(), req.GetReason(), req.GetScore(), req.GetSampleSubject())
		if err != nil {
			if errors.Is(err, ErrInvalidSpec) {
				return nil, status.Error(codes.InvalidArgument, err.Error())
			}
			return nil, status.Error(codes.Internal, err.Error())
		}
		resp.ActiveWebmailClient = s.Mail.EffectiveWebmailClient("")
		resp.Message = fmt.Sprintf("Quarantined %s (%d queued messages held)", rec.Sender, len(rec.HeldQueueIDs))
	case "release":
		if err := s.Mail.ReleaseSender(ctx, req.GetSender(), req.GetReleaseHeldQueue()); err != nil {
			if errors.Is(err, ErrInvalidSpec) {
				return nil, status.Error(codes.InvalidArgument, err.Error())
			}
			return nil, status.Error(codes.Internal, err.Error())
		}
		resp.ActiveWebmailClient = s.Mail.EffectiveWebmailClient("")
		resp.Message = "Released quarantine for " + req.GetSender()
	case "scan_abuse":
		added, err := s.Mail.ScanAndQuarantineOutboundAbuse(ctx, nil, req.GetOutboundQuarantineScore())
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		resp.ActiveWebmailClient = s.Mail.EffectiveWebmailClient("")
		resp.Message = fmt.Sprintf("Scanned outbound logs; %d sender(s) quarantined", len(added))
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported mail security action %q", req.GetAction())
	}

	for _, rec := range s.Mail.loadQuarantinedList() {
		resp.Quarantined = append(resp.Quarantined, &agentv1.MailQuarantineRecordSpec{
			Sender:        rec.Sender,
			Reason:        rec.Reason,
			Score:         rec.Score,
			SampleSubject: rec.SampleSubject,
			HeldQueueIds:  rec.HeldQueueIDs,
			QuarantinedAt: rec.QuarantinedAt,
		})
	}
	return resp, nil
}
