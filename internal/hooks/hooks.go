// Package hooks manages UltraPanel pre- and post-event hooks (webhooks signed with HMAC-SHA256
// and strictly confined local executables under HookRoot, zero sh -c).
package hooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/10corp/ultrapanel/internal/netguard"
)

const (
	PhasePre  = "pre"
	PhasePost = "post"

	TargetWebhook = "webhook"
	TargetExec    = "exec"
)

var CanonicalEvents = []string{
	"user.create",
	"domain.add",
	"ssl.issued",
	"backup.complete",
	"transfer.finish",
}

// ValidEvent checks whether event is a canonical lifecycle event name.
func ValidEvent(ev string) bool {
	return slices.Contains(CanonicalEvents, strings.TrimSpace(strings.ToLower(ev)))
}

// Hook defines one registered pre/post lifecycle handler.
type Hook struct {
	ID         string
	Name       string
	Event      string
	Phase      string // pre | post
	TargetType string // webhook | exec
	Target     string // https://... (or http:// for internal) OR filename inside HookRoot
	Secret     string // optional HMAC-SHA256 secret (decrypted transiently in memory)
	Enabled    bool
}

// EventPayload is delivered as JSON over HTTP POST or executable stdin.
type EventPayload struct {
	DeliveryID string    `json:"delivery_id"`
	Event      string    `json:"event"`
	Phase      string    `json:"phase"`
	Timestamp  time.Time `json:"timestamp"`
	Account    string    `json:"account,omitempty"`
	ResourceID string    `json:"resource_id,omitempty"`
	Data       any       `json:"data,omitempty"`
}

type DispatchResult struct {
	HookID     string        `json:"hook_id"`
	HookName   string        `json:"hook_name"`
	StatusCode int           `json:"status_code,omitempty"`
	Duration   time.Duration `json:"duration"`
	OK         bool          `json:"ok"`
	Error      string        `json:"error,omitempty"`
}

// Validate checks hook safety before saving or executing.
func Validate(h Hook) error {
	return validateHook(h, false)
}

func validateHook(h Hook, allowPrivateHTTP bool) error {
	if strings.TrimSpace(h.Name) == "" || len(h.Name) > 80 || strings.ContainsAny(h.Name, "\r\n\x00") {
		return errors.New("hooks: valid name is required (up to 80 chars)")
	}
	if !ValidEvent(h.Event) {
		return fmt.Errorf("hooks: unsupported event %q (want one of %v)", h.Event, CanonicalEvents)
	}
	if h.Phase != PhasePre && h.Phase != PhasePost {
		return fmt.Errorf("hooks: phase must be 'pre' or 'post' (got %q)", h.Phase)
	}
	switch h.TargetType {
	case TargetWebhook:
		if _, err := netguard.ValidatePublicURL(h.Target, allowPrivateHTTP); err != nil {
			if allowPrivateHTTP {
				// Still require valid http/https URL in test mode.
				if !strings.HasPrefix(strings.TrimSpace(h.Target), "http://") && !strings.HasPrefix(strings.TrimSpace(h.Target), "https://") {
					return fmt.Errorf("hooks: invalid webhook URL %q", h.Target)
				}
			} else {
				return fmt.Errorf("hooks: invalid webhook URL: %w", err)
			}
		}
	case TargetExec:
		rel := filepath.ToSlash(strings.TrimSpace(h.Target))
		if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "/") || rel == "." || rel == ".." || strings.ContainsAny(rel, "\r\n\x00 ") {
			return fmt.Errorf("hooks: executable target must be a safe basename inside HookRoot (got %q)", h.Target)
		}
	default:
		return fmt.Errorf("hooks: unsupported target_type %q", h.TargetType)
	}
	return nil
}

// SignPayload returns the X-UltraPanel-Signature hex header value (`sha256=<hex>`).
func SignPayload(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

type Dispatcher struct {
	HookRoot   string // directory holding local executables, e.g. /etc/ultrapanel/hooks
	HTTPClient *http.Client
	Timeout    time.Duration
}

func newDeliveryID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Fire executes matching hooks synchronously; for PhasePre hooks, any failure returns an error
// so callers can abort before committing the action.
func (d Dispatcher) Fire(ctx context.Context, list []Hook, ev, phase, account, resourceID string, data any) ([]DispatchResult, error) {
	if !ValidEvent(ev) {
		return nil, fmt.Errorf("hooks: unsupported event %q", ev)
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	payload := EventPayload{
		DeliveryID: newDeliveryID(),
		Event:      ev,
		Phase:      phase,
		Timestamp:  time.Now().UTC(),
		Account:    account,
		ResourceID: resourceID,
		Data:       data,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	var results []DispatchResult
	for _, h := range list {
		if !h.Enabled || h.Event != ev || h.Phase != phase {
			continue
		}
		if err := validateHook(h, d.HTTPClient != nil); err != nil {
			res := DispatchResult{HookID: h.ID, HookName: h.Name, OK: false, Error: err.Error()}
			results = append(results, res)
			if phase == PhasePre {
				return results, err
			}
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, timeout)
		res := d.runOne(cctx, h, payload, body)
		cancel()
		results = append(results, res)
		if !res.OK && phase == PhasePre {
			return results, fmt.Errorf("hooks: pre-hook %q blocked %s: %s", h.Name, ev, res.Error)
		}
	}
	return results, nil
}

func (d Dispatcher) runOne(ctx context.Context, h Hook, p EventPayload, body []byte) DispatchResult {
	start := time.Now()
	res := DispatchResult{HookID: h.ID, HookName: h.Name}
	switch h.TargetType {
	case TargetWebhook:
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.Target, bytes.NewReader(body))
		if err != nil {
			res.Error = err.Error()
			res.Duration = time.Since(start)
			return res
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-UltraPanel-Event", p.Event)
		req.Header.Set("X-UltraPanel-Phase", p.Phase)
		req.Header.Set("X-UltraPanel-Delivery", p.DeliveryID)
		if h.Secret != "" {
			req.Header.Set("X-UltraPanel-Signature", SignPayload(h.Secret, body))
		}
		hc := d.HTTPClient
		if hc == nil {
			hc = netguard.NewPublicHTTPClient(10 * time.Second)
		}
		resp, err := hc.Do(req)
		if err != nil {
			res.Error = "webhook delivery failed"
			res.Duration = time.Since(start)
			return res
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		res.StatusCode = resp.StatusCode
		res.OK = resp.StatusCode >= 200 && resp.StatusCode < 300
		if !res.OK {
			res.Error = fmt.Sprintf("webhook returned HTTP %d", resp.StatusCode)
		}
	case TargetExec:
		if d.HookRoot == "" {
			res.Error = "hook root is not configured"
			res.Duration = time.Since(start)
			return res
		}
		bin := filepath.Join(d.HookRoot, h.Target)
		st, err := os.Lstat(bin)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 || st.Mode().Perm()&0o022 != 0 {
			res.Error = "hook binary missing, symlinked, not executable, or group/world-writable"
			res.Duration = time.Since(start)
			return res
		}
		cmd := exec.CommandContext(ctx, bin)
		cmd.Stdin = bytes.NewReader(body)
		cmd.Env = []string{
			"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
			"ULTRAPANEL_HOOK_EVENT=" + p.Event,
			"ULTRAPANEL_HOOK_PHASE=" + p.Phase,
			"ULTRAPANEL_HOOK_DELIVERY=" + p.DeliveryID,
		}
		var errb bytes.Buffer
		cmd.Stderr = &errb
		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(errb.String())
			if msg == "" {
				msg = err.Error()
			}
			res.Error = msg
		} else {
			res.OK = true
		}
	}
	res.Duration = time.Since(start)
	return res
}
