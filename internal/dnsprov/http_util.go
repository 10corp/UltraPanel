package dnsprov

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/10corp/ultrapanel/internal/netguard"
)

const (
	defaultHTTPTimeout = 15 * time.Second
	maxHTTPBodyBytes   = 2 << 20
)

func safeHTTPClient(opts Options) *http.Client {
	if opts.HTTPClient != nil {
		return opts.HTTPClient
	}
	if opts.AllowPrivateIP {
		return &http.Client{Timeout: defaultHTTPTimeout}
	}
	return netguard.NewPublicHTTPClient(defaultHTTPTimeout)
}

// resolveCloudBaseURL enforces exact official HTTPS API bases in production and only permits
// Options.BaseURL overrides during tests (never read from user-controlled config maps).
func resolveCloudBaseURL(officialBase string, opts Options) (string, error) {
	if strings.TrimSpace(opts.BaseURL) != "" {
		return strings.TrimRight(opts.BaseURL, "/"), nil
	}
	if _, err := netguard.ValidatePublicURL(officialBase, false); err != nil {
		return "", err
	}
	return strings.TrimRight(officialBase, "/"), nil
}

// sanitizeError scrubs secret strings from any error before exposing it to logs, DB, or UI.
func sanitizeError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, s := range secrets {
		s = strings.TrimSpace(s)
		if len(s) >= 4 {
			msg = strings.ReplaceAll(msg, s, "[REDACTED]")
		}
	}
	msg = strings.ReplaceAll(msg, "\r", " ")
	msg = strings.ReplaceAll(msg, "\n", " ")
	if len(msg) > 400 {
		msg = msg[:400] + "..."
	}
	return fmt.Errorf("%s", msg)
}

type jsonHTTPClient struct {
	baseURL string
	client  *http.Client
	secrets []string
	headers func(req *http.Request)
}

func (c *jsonHTTPClient) doJSON(ctx context.Context, method, path string, reqBody, out any) (int, []byte, error) {
	var rdr io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, sanitizeError(err, c.secrets...)
		}
		rdr = bytes.NewReader(raw)
	}
	u := strings.TrimRight(c.baseURL, "/") + "/" + strings.TrimLeft(path, "/")
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return 0, nil, sanitizeError(err, c.secrets...)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "UltraPanel-DNS/1.0")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.headers != nil {
		c.headers(req)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, sanitizeError(err, c.secrets...)
	}
	defer resp.Body.Close()
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes))
	if rerr != nil {
		return resp.StatusCode, nil, sanitizeError(rerr, c.secrets...)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && out != nil && len(body) > 0 {
		if jerr := json.Unmarshal(body, out); jerr != nil {
			return resp.StatusCode, body, sanitizeError(fmt.Errorf("decode response: %w", jerr), c.secrets...)
		}
	}
	return resp.StatusCode, body, nil
}

func normOrigin(origin string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(origin)), ".")
}

func fqdnRecordName(origin, name string) string {
	org := normOrigin(origin)
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	switch {
	case n == "" || n == "@" || n == org:
		return org
	case strings.HasSuffix(n, "."+org):
		return n
	default:
		return n + "." + org
	}
}

func relRecordName(origin, fqdn string) string {
	org := normOrigin(origin)
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	if n == "" || n == "@" || n == org {
		return "@"
	}
	return strings.TrimSuffix(n, "."+org)
}

func defaultTTL(ttl uint32) uint32 {
	if ttl < 60 {
		return 3600
	}
	return ttl
}

func cleanTXTValue(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		s = s[1 : len(s)-1]
	}
	return strings.ReplaceAll(s, `\"`, `"`)
}

func quoteTXTValue(s string) string {
	s = cleanTXTValue(s)
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func parseCommaList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(strings.TrimSuffix(part, "."))
		if p != "" {
			out = append(out, strings.ToLower(p))
		}
	}
	return out
}

func deriveChallengeName(origin, fqdn string) string {
	org := normOrigin(origin)
	f := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	if f == org {
		return "@"
	}
	if strings.HasSuffix(f, "."+org) {
		return strings.TrimSuffix(f, "."+org)
	}
	return f
}

func apiHTTPError(provider string, code int, body []byte, secrets ...string) error {
	snippet := strings.TrimSpace(string(body))
	if len(snippet) > 200 {
		snippet = snippet[:200] + "..."
	}
	return sanitizeError(fmt.Errorf("%s API HTTP %d: %s", provider, code, snippet), secrets...)
}
