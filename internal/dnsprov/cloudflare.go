package dnsprov

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/10corp/ultrapanel/internal/dnszone"
)

const cloudflareOfficialBase = "https://api.cloudflare.com/client/v4"

func init() {
	Register(ProviderMeta{
		ID:                 "cloudflare",
		DisplayName:        "Cloudflare DNS",
		Description:        "Cloudflare Zones & DNS v4 API using a scoped API Token (recommended) or Global API Key + Email.",
		SupportsZoneCRUD:   true,
		SupportsDNS01:      true,
		SupportsRecordList: true,
		Fields: []FieldSchema{
			{Name: "api_token", Label: "API Token (Zone:Edit + DNS:Edit)", Kind: "secret", Help: "Recommended scoped Bearer token; leave Global Key/Email blank when using a token."},
			{Name: "email", Label: "Account Email (Global Key only)", Kind: "text", Placeholder: "admin@example.com"},
			{Name: "api_key", Label: "Global API Key (optional legacy)", Kind: "secret"},
			{Name: "proxied", Label: "Proxy A/AAAA/CNAME Through Cloudflare", Kind: "bool", Default: "false", Options: []string{"false", "true"}},
		},
	}, newCloudflareProvider)
}

type cloudflareProvider struct {
	meta    ProviderMeta
	http    *jsonHTTPClient
	token   string
	email   string
	apiKey  string
	proxied bool
}

func newCloudflareProvider(creds map[string]string, opts Options) (Provider, error) {
	token := creds["api_token"]
	email := creds["email"]
	apiKey := creds["api_key"]
	if token == "" && (email == "" || apiKey == "") {
		return nil, fmt.Errorf("%w: provide api_token or both email and api_key", ErrInvalidConfig)
	}
	base, err := resolveCloudBaseURL(cloudflareOfficialBase, opts)
	if err != nil {
		return nil, err
	}
	m, _ := Get("cloudflare")
	return &cloudflareProvider{
		meta:    m,
		token:   token,
		email:   email,
		apiKey:  apiKey,
		proxied: strings.EqualFold(creds["proxied"], "true"),
		http: &jsonHTTPClient{
			baseURL: base,
			client:  safeHTTPClient(opts),
			secrets: []string{token, apiKey},
			headers: func(req *http.Request) {
				if token != "" {
					req.Header.Set("Authorization", "Bearer "+token)
				} else {
					req.Header.Set("X-Auth-Email", email)
					req.Header.Set("X-Auth-Key", apiKey)
				}
			},
		},
	}, nil
}

func (p *cloudflareProvider) Name() string       { return "cloudflare" }
func (p *cloudflareProvider) Meta() ProviderMeta { return p.meta }

type cfEnvelope[T any] struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result     T `json:"result"`
	ResultInfo struct {
		Page       int `json:"page"`
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

type cfZone struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	NameServers []string `json:"name_servers"`
}

type cfRecord struct {
	ID       string         `json:"id,omitempty"`
	Type     string         `json:"type"`
	Name     string         `json:"name"`
	Content  string         `json:"content"`
	TTL      uint32         `json:"ttl"`
	Priority *uint32        `json:"priority,omitempty"`
	Proxied  *bool          `json:"proxied,omitempty"`
	Comment  string         `json:"comment,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
}

func (p *cloudflareProvider) cfErr(code int, body []byte, fallback string) error {
	var env cfEnvelope[any]
	if len(body) > 0 {
		if jsonErr := json.Unmarshal(body, &env); jsonErr == nil && len(env.Errors) > 0 {
			return sanitizeError(fmt.Errorf("Cloudflare API error (%d): %s", code, env.Errors[0].Message), p.token, p.apiKey)
		}
	}
	if fallback != "" {
		return sanitizeError(fmt.Errorf("Cloudflare %s (HTTP %d)", fallback, code), p.token, p.apiKey)
	}
	return apiHTTPError("Cloudflare", code, body, p.token, p.apiKey)
}

func (p *cloudflareProvider) Validate(ctx context.Context) error {
	if p.token != "" {
		var env cfEnvelope[map[string]any]
		code, body, err := p.http.doJSON(ctx, http.MethodGet, "/user/tokens/verify", nil, &env)
		if err != nil {
			return err
		}
		if code < 200 || code >= 300 || !env.Success {
			return p.cfErr(code, body, "token verification failed")
		}
		return nil
	}
	var env cfEnvelope[[]cfZone]
	code, body, err := p.http.doJSON(ctx, http.MethodGet, "/zones?per_page=1", nil, &env)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 || !env.Success {
		return p.cfErr(code, body, "credential check failed")
	}
	return nil
}

func (p *cloudflareProvider) findZone(ctx context.Context, origin string) (cfZone, error) {
	org := normOrigin(origin)
	var env cfEnvelope[[]cfZone]
	code, body, err := p.http.doJSON(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(org)+"&per_page=5", nil, &env)
	if err != nil {
		return cfZone{}, err
	}
	if code < 200 || code >= 300 || !env.Success {
		return cfZone{}, p.cfErr(code, body, "zone lookup failed")
	}
	for _, z := range env.Result {
		if strings.EqualFold(z.Name, org) {
			return z, nil
		}
	}
	return cfZone{}, ErrZoneNotFound
}

func (p *cloudflareProvider) EnsureZone(ctx context.Context, origin string, _ []string) error {
	org := normOrigin(origin)
	_, err := p.findZone(ctx, org)
	if err == nil {
		return nil
	}
	if !errors.Is(err, ErrZoneNotFound) {
		return err
	}
	var env cfEnvelope[cfZone]
	code, body, err := p.http.doJSON(ctx, http.MethodPost, "/zones", map[string]any{
		"name":       org,
		"type":       "full",
		"jump_start": false,
	}, &env)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 || !env.Success {
		return p.cfErr(code, body, "create zone failed")
	}
	return nil
}

func (p *cloudflareProvider) DeleteZone(ctx context.Context, origin string) error {
	z, err := p.findZone(ctx, origin)
	if errors.Is(err, ErrZoneNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var env cfEnvelope[map[string]any]
	code, body, err := p.http.doJSON(ctx, http.MethodDelete, "/zones/"+url.PathEscape(z.ID), nil, &env)
	if err != nil {
		return err
	}
	if code == http.StatusNotFound {
		return nil
	}
	if code < 200 || code >= 300 || !env.Success {
		return p.cfErr(code, body, "delete zone failed")
	}
	return nil
}

func (p *cloudflareProvider) listRawRecords(ctx context.Context, zoneID string) ([]cfRecord, error) {
	var all []cfRecord
	for page := 1; page <= 50; page++ {
		var env cfEnvelope[[]cfRecord]
		path := fmt.Sprintf("/zones/%s/dns_records?per_page=100&page=%d", url.PathEscape(zoneID), page)
		code, body, err := p.http.doJSON(ctx, http.MethodGet, path, nil, &env)
		if err != nil {
			return nil, err
		}
		if code < 200 || code >= 300 || !env.Success {
			return nil, p.cfErr(code, body, "list records failed")
		}
		all = append(all, env.Result...)
		if env.ResultInfo.TotalPages <= page || len(env.Result) == 0 {
			break
		}
	}
	return all, nil
}

func (p *cloudflareProvider) ListRecords(ctx context.Context, origin string) ([]dnszone.Record, error) {
	org := normOrigin(origin)
	z, err := p.findZone(ctx, org)
	if err != nil {
		return nil, err
	}
	raw, err := p.listRawRecords(ctx, z.ID)
	if err != nil {
		return nil, err
	}
	var out []dnszone.Record
	for _, r := range raw {
		typ := strings.ToUpper(r.Type)
		if !slices.Contains(dnszone.Types, typ) {
			continue
		}
		ttl := r.TTL
		if ttl == 1 {
			ttl = 3600
		}
		rec := dnszone.Record{
			Name:    relRecordName(org, r.Name),
			Type:    typ,
			TTL:     ttl,
			Comment: r.Comment,
			Content: r.Content,
		}
		if r.Priority != nil {
			rec.Priority = *r.Priority
		}
		switch typ {
		case "TXT":
			rec.Content = cleanTXTValue(r.Content)
		case "SRV":
			if r.Data != nil {
				w := fmt.Sprint(r.Data["weight"])
				pt := fmt.Sprint(r.Data["port"])
				tg := strings.TrimSuffix(strings.ToLower(fmt.Sprint(r.Data["target"])), ".")
				if pr, ok := r.Data["priority"].(float64); ok {
					rec.Priority = uint32(pr)
				}
				rec.Content = w + " " + pt + " " + tg
			} else if strings.Contains(r.Content, "\t") || len(strings.Fields(r.Content)) == 3 {
				f := strings.Fields(r.Content)
				rec.Content = f[0] + " " + f[1] + " " + strings.TrimSuffix(strings.ToLower(f[2]), ".")
			}
		case "CNAME", "NS", "MX":
			rec.Content = strings.TrimSuffix(strings.ToLower(r.Content), ".")
		}
		if nr, nerr := dnszone.Normalize(org, rec); nerr == nil {
			out = append(out, nr)
		}
	}
	return out, nil
}

func (p *cloudflareProvider) toCFPayload(origin string, nr dnszone.Record) map[string]any {
	fq := fqdnRecordName(origin, nr.Name)
	payload := map[string]any{
		"name": fq,
		"type": nr.Type,
		"ttl":  defaultTTL(nr.TTL),
	}
	if nr.Comment != "" {
		payload["comment"] = nr.Comment
	}
	switch nr.Type {
	case "MX":
		prio := nr.Priority
		payload["priority"] = prio
		payload["content"] = nr.Content
	case "SRV":
		f := strings.Fields(nr.Content)
		w, _ := strconv.Atoi(f[0])
		pt, _ := strconv.Atoi(f[1])
		payload["data"] = map[string]any{
			"priority": nr.Priority,
			"weight":   w,
			"port":     pt,
			"target":   f[2],
		}
	case "TXT":
		payload["content"] = cleanTXTValue(nr.Content)
	default:
		payload["content"] = nr.Content
	}
	if (nr.Type == "A" || nr.Type == "AAAA" || nr.Type == "CNAME") && !strings.HasPrefix(nr.Name, "_acme-challenge") {
		payload["proxied"] = p.proxied
	} else {
		payload["proxied"] = false
	}
	return payload
}

func (p *cloudflareProvider) UpsertRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	org := normOrigin(origin)
	nr, err := dnszone.Normalize(org, rec)
	if err != nil {
		return err
	}
	z, err := p.findZone(ctx, org)
	if errors.Is(err, ErrZoneNotFound) {
		if eerr := p.EnsureZone(ctx, org, nil); eerr != nil {
			return eerr
		}
		z, err = p.findZone(ctx, org)
	}
	if err != nil {
		return err
	}
	fq := fqdnRecordName(org, nr.Name)
	existing, err := p.listRawRecords(ctx, z.ID)
	if err != nil {
		return err
	}
	var matchID string
	for _, r := range existing {
		if !strings.EqualFold(r.Name, fq) || !strings.EqualFold(r.Type, nr.Type) {
			continue
		}
		if nr.Type == "CNAME" {
			matchID = r.ID
			break
		}
		if nr.Type == "TXT" && cleanTXTValue(r.Content) == cleanTXTValue(nr.Content) {
			matchID = r.ID
			break
		}
		if strings.EqualFold(strings.TrimSuffix(r.Content, "."), strings.TrimSuffix(nr.Content, ".")) &&
			(r.Priority == nil || *r.Priority == nr.Priority) {
			matchID = r.ID
			break
		}
	}
	payload := p.toCFPayload(org, nr)
	var env cfEnvelope[cfRecord]
	method := http.MethodPost
	path := "/zones/" + url.PathEscape(z.ID) + "/dns_records"
	if matchID != "" {
		method = http.MethodPut
		path += "/" + url.PathEscape(matchID)
	}
	code, body, err := p.http.doJSON(ctx, method, path, payload, &env)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 || !env.Success {
		return p.cfErr(code, body, "upsert record failed")
	}
	return nil
}

func (p *cloudflareProvider) DeleteRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	org := normOrigin(origin)
	nr, err := dnszone.Normalize(org, rec)
	if err != nil {
		return err
	}
	z, err := p.findZone(ctx, org)
	if errors.Is(err, ErrZoneNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	fq := fqdnRecordName(org, nr.Name)
	existing, err := p.listRawRecords(ctx, z.ID)
	if err != nil {
		return err
	}
	for _, r := range existing {
		if !strings.EqualFold(r.Name, fq) || !strings.EqualFold(r.Type, nr.Type) {
			continue
		}
		if nr.Content != "" {
			if nr.Type == "TXT" {
				if cleanTXTValue(r.Content) != cleanTXTValue(nr.Content) {
					continue
				}
			} else if nr.Type == "SRV" && r.Data != nil {
				tg := strings.TrimSuffix(strings.ToLower(fmt.Sprint(r.Data["target"])), ".")
				val := fmt.Sprint(r.Data["weight"]) + " " + fmt.Sprint(r.Data["port"]) + " " + tg
				if val != nr.Content {
					continue
				}
			} else if !strings.EqualFold(strings.TrimSuffix(r.Content, "."), strings.TrimSuffix(nr.Content, ".")) {
				continue
			}
		}
		var env cfEnvelope[map[string]any]
		code, body, derr := p.http.doJSON(ctx, http.MethodDelete, "/zones/"+url.PathEscape(z.ID)+"/dns_records/"+url.PathEscape(r.ID), nil, &env)
		if derr != nil {
			return derr
		}
		if code != http.StatusNotFound && (code < 200 || code >= 300 || !env.Success) {
			return p.cfErr(code, body, "delete record failed")
		}
	}
	return nil
}

func (p *cloudflareProvider) Nameservers(ctx context.Context, origin string) ([]string, error) {
	z, err := p.findZone(ctx, origin)
	if err != nil {
		return nil, err
	}
	return slices.Clone(z.NameServers), nil
}

func (p *cloudflareProvider) PresentDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.UpsertRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
		Comment: "ACME DNS-01",
	})
}

func (p *cloudflareProvider) CleanUpDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.DeleteRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
	})
}
