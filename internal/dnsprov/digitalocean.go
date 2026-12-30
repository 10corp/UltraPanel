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

const digitalOceanOfficialBase = "https://api.digitalocean.com/v2"

func init() {
	Register(ProviderMeta{
		ID:                 "digitalocean",
		DisplayName:        "DigitalOcean DNS",
		Description:        "DigitalOcean Domains & DNS v2 REST API using a Personal Access Token.",
		SupportsZoneCRUD:   true,
		SupportsDNS01:      true,
		SupportsRecordList: true,
		Fields: []FieldSchema{
			{Name: "api_token", Label: "Personal Access Token", Kind: "secret", Required: true},
		},
	}, newDigitalOceanProvider)
}

type digitalOceanProvider struct {
	meta  ProviderMeta
	http  *jsonHTTPClient
	token string
}

func newDigitalOceanProvider(creds map[string]string, opts Options) (Provider, error) {
	token := creds["api_token"]
	if token == "" {
		return nil, fmt.Errorf("%w: api_token is required", ErrInvalidConfig)
	}
	base, err := resolveCloudBaseURL(digitalOceanOfficialBase, opts)
	if err != nil {
		return nil, err
	}
	m, _ := Get("digitalocean")
	return &digitalOceanProvider{
		meta:  m,
		token: token,
		http: &jsonHTTPClient{
			baseURL: base,
			client:  safeHTTPClient(opts),
			secrets: []string{token},
			headers: func(req *http.Request) {
				req.Header.Set("Authorization", "Bearer "+token)
			},
		},
	}, nil
}

func (p *digitalOceanProvider) Name() string       { return "digitalocean" }
func (p *digitalOceanProvider) Meta() ProviderMeta { return p.meta }

type doRecord struct {
	ID       int64   `json:"id,omitempty"`
	Type     string  `json:"type"`
	Name     string  `json:"name"`
	Data     string  `json:"data"`
	Priority *uint32 `json:"priority,omitempty"`
	Port     *int    `json:"port,omitempty"`
	TTL      uint32  `json:"ttl"`
	Weight   *int    `json:"weight,omitempty"`
}

func (p *digitalOceanProvider) Validate(ctx context.Context) error {
	code, body, err := p.http.doJSON(ctx, http.MethodGet, "/domains?per_page=1", nil, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("DigitalOcean", code, body, p.token)
	}
	return nil
}

func (p *digitalOceanProvider) EnsureZone(ctx context.Context, origin string, _ []string) error {
	org := normOrigin(origin)
	code, body, err := p.http.doJSON(ctx, http.MethodGet, "/domains/"+url.PathEscape(org), nil, nil)
	if err != nil {
		return err
	}
	if code >= 200 && code < 300 {
		return nil
	}
	if code != http.StatusNotFound {
		return apiHTTPError("DigitalOcean", code, body, p.token)
	}
	pcode, pbody, perr := p.http.doJSON(ctx, http.MethodPost, "/domains", map[string]any{"name": org}, nil)
	if perr != nil {
		return perr
	}
	if pcode < 200 || pcode >= 300 {
		return apiHTTPError("DigitalOcean", pcode, pbody, p.token)
	}
	return nil
}

func (p *digitalOceanProvider) DeleteZone(ctx context.Context, origin string) error {
	org := normOrigin(origin)
	code, body, err := p.http.doJSON(ctx, http.MethodDelete, "/domains/"+url.PathEscape(org), nil, nil)
	if err != nil {
		return err
	}
	if code == http.StatusNotFound || (code >= 200 && code < 300) {
		return nil
	}
	return apiHTTPError("DigitalOcean", code, body, p.token)
}

func (p *digitalOceanProvider) listRaw(ctx context.Context, origin string) ([]doRecord, error) {
	org := normOrigin(origin)
	var out []doRecord
	for page := 1; page <= 50; page++ {
		var res struct {
			DomainRecords []doRecord `json:"domain_records"`
			Meta          struct {
				Total int `json:"total"`
			} `json:"meta"`
		}
		path := fmt.Sprintf("/domains/%s/records?per_page=100&page=%d", url.PathEscape(org), page)
		code, body, err := p.http.doJSON(ctx, http.MethodGet, path, nil, &res)
		if err != nil {
			return nil, err
		}
		if code == http.StatusNotFound {
			return nil, ErrZoneNotFound
		}
		if code < 200 || code >= 300 {
			return nil, apiHTTPError("DigitalOcean", code, body, p.token)
		}
		out = append(out, res.DomainRecords...)
		if len(out) >= res.Meta.Total || len(res.DomainRecords) == 0 {
			break
		}
	}
	return out, nil
}

func (p *digitalOceanProvider) ListRecords(ctx context.Context, origin string) ([]dnszone.Record, error) {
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
		rec := dnszone.Record{
			Name:    r.Name,
			Type:    typ,
			TTL:     r.TTL,
			Content: r.Data,
		}
		if r.Priority != nil {
			rec.Priority = *r.Priority
		}
		switch typ {
		case "TXT":
			rec.Content = cleanTXTValue(r.Data)
		case "SRV":
			w, pt := 0, 0
			if r.Weight != nil {
				w = *r.Weight
			}
			if r.Port != nil {
				pt = *r.Port
			}
			tg := strings.TrimSuffix(strings.ToLower(r.Data), ".")
			rec.Content = strconv.Itoa(w) + " " + strconv.Itoa(pt) + " " + tg
		case "CNAME", "NS", "MX":
			rec.Content = strings.TrimSuffix(strings.ToLower(r.Data), ".")
		}
		if nr, nerr := dnszone.Normalize(org, rec); nerr == nil {
			out = append(out, nr)
		}
	}
	return out, nil
}

func doTarget(origin, target string) string {
	t := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(target, ".")))
	if t == "" || t == "@" {
		return normOrigin(origin) + "."
	}
	if !strings.Contains(t, ".") {
		return t + "." + normOrigin(origin) + "."
	}
	return t + "."
}

func (p *digitalOceanProvider) toDOPayload(origin string, nr dnszone.Record) map[string]any {
	payload := map[string]any{
		"name": nr.Name,
		"type": nr.Type,
		"ttl":  defaultTTL(nr.TTL),
	}
	switch nr.Type {
	case "MX":
		payload["priority"] = nr.Priority
		payload["data"] = doTarget(origin, nr.Content)
	case "CNAME", "NS":
		payload["data"] = doTarget(origin, nr.Content)
	case "SRV":
		f := strings.Fields(nr.Content)
		w, _ := strconv.Atoi(f[0])
		pt, _ := strconv.Atoi(f[1])
		payload["priority"] = nr.Priority
		payload["weight"] = w
		payload["port"] = pt
		if f[2] == "." {
			payload["data"] = "."
		} else {
			payload["data"] = doTarget(origin, f[2])
		}
	case "TXT":
		payload["data"] = cleanTXTValue(nr.Content)
	default:
		payload["data"] = nr.Content
	}
	return payload
}

func (p *digitalOceanProvider) UpsertRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	org := normOrigin(origin)
	nr, err := dnszone.Normalize(org, rec)
	if err != nil {
		return err
	}
	existing, err := p.listRaw(ctx, org)
	if errors.Is(err, ErrZoneNotFound) {
		if eerr := p.EnsureZone(ctx, org, nil); eerr != nil {
			return eerr
		}
		existing, err = p.listRaw(ctx, org)
	}
	if err != nil {
		return err
	}
	var matchID int64
	for _, r := range existing {
		if relRecordName(org, r.Name) != nr.Name || !strings.EqualFold(r.Type, nr.Type) {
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
		if strings.EqualFold(strings.TrimSuffix(r.Data, "."), strings.TrimSuffix(nr.Content, ".")) &&
			(r.Priority == nil || *r.Priority == nr.Priority) {
			matchID = r.ID
			break
		}
	}
	payload := p.toDOPayload(org, nr)
	method := http.MethodPost
	path := "/domains/" + url.PathEscape(org) + "/records"
	if matchID > 0 {
		method = http.MethodPut
		path += "/" + strconv.FormatInt(matchID, 10)
	}
	code, body, err := p.http.doJSON(ctx, method, path, payload, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("DigitalOcean", code, body, p.token)
	}
	return nil
}

func (p *digitalOceanProvider) DeleteRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	org := normOrigin(origin)
	nr, err := dnszone.Normalize(org, rec)
	if err != nil {
		return err
	}
	existing, err := p.listRaw(ctx, org)
	if errors.Is(err, ErrZoneNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, r := range existing {
		if relRecordName(org, r.Name) != nr.Name || !strings.EqualFold(r.Type, nr.Type) {
			continue
		}
		if nr.Content != "" {
			if nr.Type == "TXT" && cleanTXTValue(r.Data) != cleanTXTValue(nr.Content) {
				continue
			} else if nr.Type != "TXT" && !strings.EqualFold(strings.TrimSuffix(r.Data, "."), strings.TrimSuffix(nr.Content, ".")) {
				continue
			}
		}
		code, body, derr := p.http.doJSON(ctx, http.MethodDelete, "/domains/"+url.PathEscape(org)+"/records/"+strconv.FormatInt(r.ID, 10), nil, nil)
		if derr != nil {
			return derr
		}
		if code != http.StatusNotFound && (code < 200 || code >= 300) {
			return apiHTTPError("DigitalOcean", code, body, p.token)
		}
	}
	return nil
}

func (p *digitalOceanProvider) Nameservers(_ context.Context, _ string) ([]string, error) {
	return []string{"ns1.digitalocean.com", "ns2.digitalocean.com", "ns3.digitalocean.com"}, nil
}

func (p *digitalOceanProvider) PresentDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.UpsertRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
	})
}

func (p *digitalOceanProvider) CleanUpDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.DeleteRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
	})
}
