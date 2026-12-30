package dnsprov

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/10corp/ultrapanel/internal/dnszone"
)

const vultrOfficialBase = "https://api.vultr.com/v2"

func init() {
	Register(ProviderMeta{
		ID:                 "vultr",
		DisplayName:        "Vultr DNS",
		Description:        "Vultr DNS v2 REST API using an API Bearer Key.",
		SupportsZoneCRUD:   true,
		SupportsDNS01:      true,
		SupportsRecordList: true,
		Fields: []FieldSchema{
			{Name: "api_key", Label: "Vultr API Key", Kind: "secret", Required: true},
		},
	}, newVultrProvider)
}

type vultrProvider struct {
	meta   ProviderMeta
	http   *jsonHTTPClient
	apiKey string
}

func newVultrProvider(creds map[string]string, opts Options) (Provider, error) {
	apiKey := creds["api_key"]
	if apiKey == "" {
		return nil, fmt.Errorf("%w: api_key is required", ErrInvalidConfig)
	}
	base, err := resolveCloudBaseURL(vultrOfficialBase, opts)
	if err != nil {
		return nil, err
	}
	m, _ := Get("vultr")
	return &vultrProvider{
		meta:   m,
		apiKey: apiKey,
		http: &jsonHTTPClient{
			baseURL: base,
			client:  safeHTTPClient(opts),
			secrets: []string{apiKey},
			headers: func(req *http.Request) {
				req.Header.Set("Authorization", "Bearer "+apiKey)
			},
		},
	}, nil
}

func (p *vultrProvider) Name() string       { return "vultr" }
func (p *vultrProvider) Meta() ProviderMeta { return p.meta }

type vultrRecord struct {
	ID       string `json:"id,omitempty"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Data     string `json:"data"`
	Priority int    `json:"priority"`
	TTL      uint32 `json:"ttl"`
}

func (p *vultrProvider) Validate(ctx context.Context) error {
	code, body, err := p.http.doJSON(ctx, http.MethodGet, "/domains?per_page=1", nil, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("Vultr", code, body, p.apiKey)
	}
	return nil
}

func (p *vultrProvider) EnsureZone(ctx context.Context, origin string, _ []string) error {
	org := normOrigin(origin)
	code, body, err := p.http.doJSON(ctx, http.MethodGet, "/domains/"+url.PathEscape(org), nil, nil)
	if err != nil {
		return err
	}
	if code >= 200 && code < 300 {
		return nil
	}
	if code != http.StatusNotFound {
		return apiHTTPError("Vultr", code, body, p.apiKey)
	}
	pcode, pbody, perr := p.http.doJSON(ctx, http.MethodPost, "/domains", map[string]any{"domain": org}, nil)
	if perr != nil {
		return perr
	}
	if pcode < 200 || pcode >= 300 {
		return apiHTTPError("Vultr", pcode, pbody, p.apiKey)
	}
	return nil
}

func (p *vultrProvider) DeleteZone(ctx context.Context, origin string) error {
	org := normOrigin(origin)
	code, body, err := p.http.doJSON(ctx, http.MethodDelete, "/domains/"+url.PathEscape(org), nil, nil)
	if err != nil {
		return err
	}
	if code == http.StatusNotFound || (code >= 200 && code < 300) {
		return nil
	}
	return apiHTTPError("Vultr", code, body, p.apiKey)
}

func (p *vultrProvider) listRaw(ctx context.Context, origin string) ([]vultrRecord, error) {
	org := normOrigin(origin)
	var all []vultrRecord
	cursor := ""
	for page := 0; page < 50; page++ {
		var res struct {
			Records []vultrRecord `json:"records"`
			Meta    struct {
				Links struct {
					Next string `json:"next"`
				} `json:"links"`
			} `json:"meta"`
		}
		path := fmt.Sprintf("/domains/%s/records?per_page=500", url.PathEscape(org))
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		code, body, err := p.http.doJSON(ctx, http.MethodGet, path, nil, &res)
		if err != nil {
			return nil, err
		}
		if code == http.StatusNotFound {
			return nil, ErrZoneNotFound
		}
		if code < 200 || code >= 300 {
			return nil, apiHTTPError("Vultr", code, body, p.apiKey)
		}
		all = append(all, res.Records...)
		if res.Meta.Links.Next == "" || len(res.Records) == 0 {
			break
		}
		cursor = res.Meta.Links.Next
	}
	return all, nil
}

func (p *vultrProvider) ListRecords(ctx context.Context, origin string) ([]dnszone.Record, error) {
	org := normOrigin(origin)
	raw, err := p.listRaw(ctx, org)
	if err != nil {
		return nil, err
	}
	var out []dnszone.Record
	for _, r := range raw {
		typ := strings.ToUpper(r.Type)
		if !slices.Contains(dnszone.Types, typ) {
			continue
		}
		name := r.Name
		if name == "" {
			name = "@"
		}
		rec := dnszone.Record{
			Name:    name,
			Type:    typ,
			TTL:     defaultTTL(r.TTL),
			Content: r.Data,
		}
		if r.Priority >= 0 {
			rec.Priority = uint32(r.Priority)
		}
		switch typ {
		case "TXT":
			rec.Content = cleanTXTValue(r.Data)
		case "CNAME", "NS", "MX":
			rec.Content = strings.TrimSuffix(strings.ToLower(r.Data), ".")
		}
		if nr, nerr := dnszone.Normalize(org, rec); nerr == nil {
			out = append(out, nr)
		}
	}
	return out, nil
}

func vultrPayload(origin string, nr dnszone.Record) map[string]any {
	name := nr.Name
	if name == "@" {
		name = ""
	}
	m := map[string]any{
		"name": name,
		"type": nr.Type,
		"ttl":  defaultTTL(nr.TTL),
	}
	switch nr.Type {
	case "MX":
		m["priority"] = nr.Priority
		m["data"] = strings.TrimSuffix(doTarget(origin, nr.Content), ".")
	case "CNAME", "NS":
		m["data"] = strings.TrimSuffix(doTarget(origin, nr.Content), ".")
	case "SRV":
		m["priority"] = nr.Priority
		m["data"] = nr.Content
	case "TXT":
		m["data"] = quoteTXTValue(nr.Content)
	default:
		m["data"] = nr.Content
	}
	return m
}

func (p *vultrProvider) UpsertRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	org := normOrigin(origin)
	nr, err := dnszone.Normalize(org, rec)
	if err != nil {
		return err
	}
	raw, err := p.listRaw(ctx, org)
	if errors.Is(err, ErrZoneNotFound) {
		if eerr := p.EnsureZone(ctx, org, nil); eerr != nil {
			return eerr
		}
		raw, err = p.listRaw(ctx, org)
	}
	if err != nil {
		return err
	}
	var matchID string
	for _, r := range raw {
		rName := r.Name
		if rName == "" {
			rName = "@"
		}
		if relRecordName(org, rName) != nr.Name || !strings.EqualFold(r.Type, nr.Type) {
			continue
		}
		if nr.Type == "CNAME" {
			matchID = r.ID
			break
		}
		if nr.Type == "TXT" && cleanTXTValue(r.Data) == cleanTXTValue(nr.Content) {
			matchID = r.ID
			break
		}
		if strings.EqualFold(strings.TrimSuffix(r.Data, "."), strings.TrimSuffix(nr.Content, ".")) && uint32(max(r.Priority, 0)) == nr.Priority {
			matchID = r.ID
			break
		}
	}
	payload := vultrPayload(org, nr)
	method := http.MethodPost
	path := "/domains/" + url.PathEscape(org) + "/records"
	if matchID != "" {
		method = http.MethodPatch
		path += "/" + url.PathEscape(matchID)
	}
	code, body, err := p.http.doJSON(ctx, method, path, payload, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("Vultr", code, body, p.apiKey)
	}
	return nil
}

func (p *vultrProvider) DeleteRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	org := normOrigin(origin)
	nr, err := dnszone.Normalize(org, rec)
	if err != nil {
		return err
	}
	raw, err := p.listRaw(ctx, org)
	if errors.Is(err, ErrZoneNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, r := range raw {
		rName := r.Name
		if rName == "" {
			rName = "@"
		}
		if relRecordName(org, rName) != nr.Name || !strings.EqualFold(r.Type, nr.Type) {
			continue
		}
		if nr.Content != "" {
			if nr.Type == "TXT" && cleanTXTValue(r.Data) != cleanTXTValue(nr.Content) {
				continue
			} else if nr.Type != "TXT" && !strings.EqualFold(strings.TrimSuffix(r.Data, "."), strings.TrimSuffix(nr.Content, ".")) {
				continue
			}
		}
		code, body, derr := p.http.doJSON(ctx, http.MethodDelete, "/domains/"+url.PathEscape(org)+"/records/"+url.PathEscape(r.ID), nil, nil)
		if derr != nil {
			return derr
		}
		if code != http.StatusNotFound && (code < 200 || code >= 300) {
			return apiHTTPError("Vultr", code, body, p.apiKey)
		}
	}
	return nil
}

func (p *vultrProvider) Nameservers(_ context.Context, _ string) ([]string, error) {
	return []string{"ns1.vultr.com", "ns2.vultr.com"}, nil
}

func (p *vultrProvider) PresentDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.UpsertRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
	})
}

func (p *vultrProvider) CleanUpDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.DeleteRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
	})
}

var _ = strconv.Itoa
