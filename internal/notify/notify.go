// Package notify implements UltraPanel's native alert dispatch engine across
// SMTP (TLS / STARTTLS), HMAC-signed Webhooks, Telegram Bot API, and Slack Webhooks
// for SSL expiry (30/14/7d), backup failures, quota thresholds, and node offline alerts.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/10corp/ultrapanel/internal/netguard"
)

const (
	KindSMTP     = "smtp"
	KindWebhook  = "webhook"
	KindTelegram = "telegram"
	KindSlack    = "slack"
	KindPushover = "pushover"
)

var CanonicalAlertTypes = []string{
	"ssl.expiry",
	"backup.failed",
	"quota.threshold",
	"node.offline",
	"mail.quarantine",
	"service.repaired",
	"service.down",
	"system.load",
	"resource.threshold",
	"wp.cve",
	"test",
}

// ChannelConfig holds decrypted delivery settings for a notification channel.
type ChannelConfig struct {
	// SMTP fields
	SMTPHost     string `json:"smtp_host,omitempty"`
	SMTPPort     int    `json:"smtp_port,omitempty"`
	SMTPUser     string `json:"smtp_user,omitempty"`
	SMTPPassword string `json:"smtp_password,omitempty"`
	SMTPFrom     string `json:"smtp_from,omitempty"`
	SMTPTo       string `json:"smtp_to,omitempty"`
	SMTPUseTLS   bool   `json:"smtp_tls,omitempty"`

	// Webhook / Slack fields
	URL    string `json:"url,omitempty"`
	Secret string `json:"secret,omitempty"`

	// Telegram fields
	BotToken string `json:"bot_token,omitempty"`
	ChatID   string `json:"chat_id,omitempty"`

	// Pushover phone alert fields
	PushoverUser  string `json:"pushover_user,omitempty"`
	PushoverToken string `json:"pushover_token,omitempty"`
}

type Channel struct {
	ID      string
	Name    string
	Kind    string
	Events  []string
	Enabled bool
	Config  ChannelConfig
}

type Alert struct {
	Type     string            `json:"type"`
	Severity string            `json:"severity"` // info | warning | critical
	Title    string            `json:"title"`
	Message  string            `json:"message"`
	At       time.Time         `json:"at"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

func NewSSLExpiryAlert(domain, serial string, daysLeft int) Alert {
	sev := "warning"
	if daysLeft <= 7 {
		sev = "critical"
	}
	return Alert{
		Type:     "ssl.expiry",
		Severity: sev,
		Title:    fmt.Sprintf("SSL certificate expiring in %d days: %s", daysLeft, domain),
		Message:  fmt.Sprintf("Custom/EV certificate (serial %s) for %s expires in %d day(s).", serial, domain, daysLeft),
		At:       time.Now().UTC(),
		Metadata: map[string]string{"domain": domain, "serial": serial, "days_left": strconv.Itoa(daysLeft)},
	}
}

// NewWPCVEAlert builds an alert payload for newly detected WordPress core/plugin/theme vulnerabilities.
func NewWPCVEAlert(account, summary string, openCount int, hasCritical bool) Alert {
	sev := "warning"
	if hasCritical {
		sev = "critical"
	}
	return Alert{
		Type:     "wp.cve",
		Severity: sev,
		Title:    fmt.Sprintf("WordPress vulnerabilities detected on %s (%d open)", account, openCount),
		Message:  summary,
		At:       time.Now().UTC(),
		Metadata: map[string]string{"account": account, "open_count": strconv.Itoa(openCount)},
	}
}

func ValidateChannel(kind, name string, cfg ChannelConfig) error {
	return validateChannel(kind, name, cfg, false)
}

func validateChannel(kind, name string, cfg ChannelConfig, allowPrivateHTTP bool) error {
	if strings.TrimSpace(name) == "" || len(name) > 80 || strings.ContainsAny(name, "\r\n\x00") {
		return errors.New("notify: channel name is required (up to 80 chars)")
	}
	switch kind {
	case KindSMTP:
		if err := netguard.ValidatePublicHost(cfg.SMTPHost); err != nil || cfg.SMTPPort < 1 || cfg.SMTPPort > 65535 {
			return errors.New("notify: valid public SMTP host and port required")
		}
		if strings.ContainsAny(cfg.SMTPFrom+cfg.SMTPTo, "\r\n\x00") || cfg.SMTPFrom == "" || cfg.SMTPTo == "" {
			return errors.New("notify: valid SMTP From and To addresses required")
		}
	case KindWebhook, KindSlack:
		if _, err := netguard.ValidatePublicURL(cfg.URL, allowPrivateHTTP); err != nil {
			if allowPrivateHTTP {
				if !strings.HasPrefix(strings.TrimSpace(cfg.URL), "http://") && !strings.HasPrefix(strings.TrimSpace(cfg.URL), "https://") {
					return fmt.Errorf("notify: valid webhook URL required for %s", kind)
				}
			} else {
				return fmt.Errorf("notify: valid public HTTPS URL required for %s: %w", kind, err)
			}
		}
	case KindTelegram:
		if strings.TrimSpace(cfg.BotToken) == "" || strings.TrimSpace(cfg.ChatID) == "" || strings.ContainsAny(cfg.BotToken, "/?#% \r\n\x00") {
			return errors.New("notify: Telegram bot_token and chat_id required")
		}
	case KindPushover:
		u := strings.TrimSpace(cfg.PushoverUser)
		tok := strings.TrimSpace(cfg.PushoverToken)
		if u == "" || tok == "" || strings.ContainsAny(u+tok, "/?#% \t\r\n\x00") || len(u) < 10 || len(tok) < 10 || len(u) > 64 || len(tok) > 64 {
			return errors.New("notify: valid Pushover user key and API token required")
		}
	default:
		return fmt.Errorf("notify: unsupported channel kind %q", kind)
	}
	return nil
}

type Dispatcher struct {
	HTTPClient      *http.Client
	TelegramBaseURL string // defaults to https://api.telegram.org
	PushoverBaseURL string // defaults to https://api.pushover.net
}

func (d Dispatcher) httpClient() *http.Client {
	if d.HTTPClient != nil {
		return d.HTTPClient
	}
	return netguard.NewPublicHTTPClient(10 * time.Second)
}

// Send delivers alert to every enabled channel subscribed to alert.Type (or all enabled if event filter matches "all" or alert.Type == "test").
func (d Dispatcher) Send(ctx context.Context, channels []Channel, alert Alert) []error {
	if alert.At.IsZero() {
		alert.At = time.Now().UTC()
	}
	var errs []error
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		if alert.Type != "test" && len(ch.Events) > 0 && !slices.Contains(ch.Events, alert.Type) && !slices.Contains(ch.Events, "*") {
			continue
		}
		if err := d.sendOne(ctx, ch, alert); err != nil {
			errs = append(errs, fmt.Errorf("channel %s (%s): %w", ch.Name, ch.Kind, err))
		}
	}
	return errs
}

func (d Dispatcher) sendOne(ctx context.Context, ch Channel, a Alert) error {
	if err := validateChannel(ch.Kind, ch.Name, ch.Config, d.HTTPClient != nil); err != nil {
		return err
	}
	switch ch.Kind {
	case KindWebhook:
		body, _ := json.Marshal(a)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ch.Config.URL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if ch.Config.Secret != "" {
			mac := hmac.New(sha256.New, []byte(ch.Config.Secret))
			mac.Write(body)
			req.Header.Set("X-UltraPanel-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
		return doPostOK(d.httpClient(), req)

	case KindSlack:
		text := fmt.Sprintf("*[%s] %s*\n%s", strings.ToUpper(a.Severity), a.Title, a.Message)
		body, _ := json.Marshal(map[string]string{"text": text})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ch.Config.URL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		return doPostOK(d.httpClient(), req)

	case KindTelegram:
		base := d.TelegramBaseURL
		if base == "" {
			base = "https://api.telegram.org"
		}
		endpoint := strings.TrimRight(base, "/") + "/bot" + ch.Config.BotToken + "/sendMessage"
		text := fmt.Sprintf("[%s] %s\n%s", strings.ToUpper(a.Severity), a.Title, a.Message)
		body, _ := json.Marshal(map[string]string{"chat_id": ch.Config.ChatID, "text": text})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		return doPostOK(d.httpClient(), req)

	case KindPushover:
		base := d.PushoverBaseURL
		if base == "" {
			base = "https://api.pushover.net"
		}
		endpoint := strings.TrimRight(base, "/") + "/1/messages.json"
		prio := "0"
		if strings.EqualFold(a.Severity, "critical") {
			prio = "1"
		}
		form := url.Values{
			"token":    {strings.TrimSpace(ch.Config.PushoverToken)},
			"user":     {strings.TrimSpace(ch.Config.PushoverUser)},
			"title":    {fmt.Sprintf("[%s] %s", strings.ToUpper(a.Severity), a.Title)},
			"message":  {a.Message},
			"priority": {prio},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return doPostOK(d.httpClient(), req)

	case KindSMTP:
		return sendSMTP(ch.Config, a)
	}
	return nil
}

func doPostOK(cl *http.Client, req *http.Request) error {
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func sanitizeSMTPHeader(s string) string {
	return strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(s)
}

func sendSMTP(cfg ChannelConfig, a Alert) error {
	addr := net.JoinHostPort(cfg.SMTPHost, strconv.Itoa(cfg.SMTPPort))
	var auth smtp.Auth
	if cfg.SMTPUser != "" {
		auth = smtp.PlainAuth("", cfg.SMTPUser, cfg.SMTPPassword, cfg.SMTPHost)
	}
	msg := "From: " + sanitizeSMTPHeader(cfg.SMTPFrom) + "\r\n" +
		"To: " + sanitizeSMTPHeader(cfg.SMTPTo) + "\r\n" +
		"Subject: " + sanitizeSMTPHeader(a.Title) + "\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n\r\n" +
		a.Message + "\r\n"

	if cfg.SMTPUseTLS {
		dialer := netguard.PublicDialer(10 * time.Second)
		rawConn, err := dialer.Dial("tcp", addr)
		if err != nil {
			return errors.New("notify: SMTP connection failed")
		}
		_ = rawConn.SetDeadline(time.Now().Add(30 * time.Second))
		conn := tls.Client(rawConn, &tls.Config{ServerName: cfg.SMTPHost, MinVersion: tls.VersionTLS12})
		if err := conn.Handshake(); err != nil {
			_ = rawConn.Close()
			return errors.New("notify: SMTP TLS handshake failed")
		}
		cl, err := smtp.NewClient(conn, cfg.SMTPHost)
		if err != nil {
			_ = conn.Close()
			return err
		}
		defer func() { _ = cl.Quit() }()
		if auth != nil {
			if err := cl.Auth(auth); err != nil {
				return err
			}
		}
		if err := cl.Mail(cfg.SMTPFrom); err != nil {
			return err
		}
		if err := cl.Rcpt(cfg.SMTPTo); err != nil {
			return err
		}
		wc, err := cl.Data()
		if err != nil {
			return err
		}
		if _, err := io.WriteString(wc, msg); err != nil {
			_ = wc.Close()
			return err
		}
		return wc.Close()
	}
	dialer := netguard.PublicDialer(10 * time.Second)
	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return errors.New("notify: SMTP connection failed")
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	cl, err := smtp.NewClient(conn, cfg.SMTPHost)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = cl.Quit() }()
	if auth != nil {
		if err := cl.Auth(auth); err != nil {
			return err
		}
	}
	if err := cl.Mail(cfg.SMTPFrom); err != nil {
		return err
	}
	if err := cl.Rcpt(cfg.SMTPTo); err != nil {
		return err
	}
	wc, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := io.WriteString(wc, msg); err != nil {
		_ = wc.Close()
		return err
	}
	return wc.Close()
}
