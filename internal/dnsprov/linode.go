package dnsprov

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/10corp/ultrapanel/internal/dnszone"
)

const linodeOfficialBase = "https://api.linode.com/v4"

func init() {
	Register(ProviderMeta{
		ID:                 "linode",
		DisplayName:        "Linode / Akamai DNS",
		Description:        "Linode Domains v4 REST API using an API Personal Access Token.",
		SupportsZoneCRUD:   true,
		SupportsDNS01:      true,
		SupportsRecordList: true,
		Fields: []FieldSchema{
			{Name: "api_token", Label: "Linode API Token (Domains Read/Write)", Kind: "secret", Required: true},
		},
	}, newLinodeProvider)
}

type linodeProvider struct {
	meta  ProviderMeta
	http  *jsonHTTPClient
	token string
}

func newLinodeProvider(creds map[string]string, opts Options) (Provider, error) {
	token := creds["api_token"]
	if token == "" {
		return nil, fmt.Errorf("%w: api_token is required", ErrInvalidConfig)
	}
	base, err := resolveCloudBaseURL(linodeOfficialBase, opts)
	if err != nil {
		return nil, err
	}
	m, _ := Get("linode")
	return &linodeProvider{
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

func (p *linodeProvider) Name() string       { return "linode" }
func (p *linodeProvider) Meta() ProviderMeta { return p.meta }

type linodeDomain struct {
	ID     int64  `json:"id"`
	Domain string `json:"domain"`
}

type linodeRecord struct {
	ID       int64  `json:"id,omitempty"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Target   string `json:"target"`
	Priority uint32 `json:"priority"`
	Weight   uint32 `json:"weight"`
	Port     uint32 `json:"port"`
	TTLSec   uint32 `json:"ttl_sec"`
}

func (p *linodeProvider) Validate(ctx context.Context) error {
	code, body, err := p.http.doJSON(ctx, http.MethodGet, "/domains?page_size=25", nil, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("Linode", code, body, p.token)
	}
	return nil
}

func (p *linodeProvider) findDomain(ctx context.Context, origin string) (linodeDomain, error) {
	org := normOrigin(origin)
	for page := 1; page <= 50; page++ {
		var res struct {
			Data  []linodeDomain `json:"data"`
			Pages int            `json:"pages"`
		}
		code, body, err := p.http.doJSON(ctx, http.MethodGet, fmt.Sprintf("/domains?page_size=100&page=%d", page), nil, &res)
		if err != nil {
			return linodeDomain{}, err
		}
		if code < 200 || code >= 300 {
			return linodeDomain{}, apiHTTPError("Linode", code, body, p.token)
		}
		for _, d := range res.Data {
			if strings.EqualFold(d.Domain, org) {
				return d, nil
			}
		}
		if res.Pages <= page || len(res.Data) == 0 {
			break
		}
	}
	return linodeDomain{}, ErrZoneNotFound
}

func (p *linodeProvider) EnsureZone(ctx context.Context, origin string, _ []string) error {
	org := normOrigin(origin)
	if _, err := p.findDomain(ctx, org); err == nil {
		return nil
	} else if !errors.Is(err, ErrZoneNotFound) {
		return err
	}
	code, body, err := p.http.doJSON(ctx, http.MethodPost, "/domains", map[string]any{
		"domain":    org,
		"type":      "master",
		"soa_email": "hostmaster@" + org,
	}, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("Linode", code, body, p.token)
	}
	return nil
}

func (p *linodeProvider) DeleteZone(ctx context.Context, origin string) error {
	d, err := p.findDomain(ctx, origin)
	if errors.Is(err, ErrZoneNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	code, body, derr := p.http.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/domains/%d", d.ID), nil, nil)
	if derr != nil {
		return derr
	}
	if code == http.StatusNotFound || (code >= 200 && code < 300) {
		return nil
	}
	return apiHTTPError("Linode", code, body, p.token)
}

func (p *linodeProvider) listRaw(ctx context.Context, domID int64) ([]linodeRecord, error) {
	var all []linodeRecord
	for page := 1; page <= 50; page++ {
		var res struct {
			Data  []linodeRecord `json:"data"`
			Pages int            `json:"pages"`
		}
		code, body, err := p.http.doJSON(ctx, http.MethodGet, fmt.Sprintf("/domains/%d/records?page_size=100&page=%d", domID, page), nil, &res)
		if err != nil {
			return nil, err
		}
		if code < 200 || code >= 300 {
			return nil, apiHTTPError("Linode", code, body, p.token)
		}
		all = append(all, res.Data...)
		if res.Pages <= page || len(res.Data) == 0 {
			break
		}
	}
	return all, nil
}

func (p *linodeProvider) ListRecords(ctx context.Context, origin string) ([]dnszone.Record, error) {
	org := normOrigin(origin)
	d, err := p.findDomain(ctx, org)
	if err != nil {
		return nil, err
	}
	raw, err := p.listRaw(ctx, d.ID)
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
			Name:     name,
			Type:     typ,
			TTL:      defaultTTL(r.TTLSec),
			Priority: r.Priority,
			Content:  r.Target,
		}
		switch typ {
		case "TXT":
			rec.Content = cleanTXTValue(r.Target)
		case "SRV":
			tg := strings.TrimSuffix(strings.ToLower(r.Target), ".")
			rec.Content = fmt.Sprintf("%d %d %s", r.Weight, r.Port, tg)
		case "CNAME", "NS", "MX":
			rec.Content = strings.TrimSuffix(strings.ToLower(r.Target), ".")
		}
		if nr, nerr := dnszone.Normalize(org, rec); nerr == nil {
			out = append(out, nr)
		}
	}
	return out, nil
}

func linodePayload(origin string, nr dnszone.Record) map[string]any {
	name := nr.Name
	if name == "@" {
		name = ""
	}
	m := map[string]any{
		"name":    name,
		"type":    nr.Type,
		"ttl_sec": defaultTTL(nr.TTL),
	}
	switch nr.Type {
	case "MX":
		m["priority"] = nr.Priority
		m["target"] = strings.TrimSuffix(doTarget(origin, nr.Content), ".")
	case "CNAME", "NS":
		m["target"] = strings.TrimSuffix(doTarget(origin, nr.Content), ".")
	case "SRV":
		f := strings.Fields(nr.Content)
		w, _ := strconv.Atoi(f[0])
		pt, _ := strconv.Atoi(f[1])
		m["priority"] = nr.Priority
		m["weight"] = w
		m["port"] = pt
		m["target"] = strings.TrimSuffix(f[2], ".")
	case "TXT":
		m["target"] = cleanTXTValue(nr.Content)
	default:
		m["target"] = nr.Content
	}
	return m
}

func (p *linodeProvider) UpsertRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	org := normOrigin(origin)
	nr, err := dnszone.Normalize(org, rec)
	if err != nil {
		return err
	}
	d, err := p.findDomain(ctx, org)
	if errors.Is(err, ErrZoneNotFound) {
		if eerr := p.EnsureZone(ctx, org, nil); eerr != nil {
			return eerr
		}
		d, err = p.findDomain(ctx, org)
	}
	if err != nil {
		return err
	}
	raw, err := p.listRaw(ctx, d.ID)
	if err != nil {
		return err
	}
	var matchID int64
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
		if nr.Type == "TXT" && cleanTXTValue(r.Target) == cleanTXTValue(nr.Content) {
			matchID = r.ID
			break
		}
		if strings.EqualFold(strings.TrimSuffix(r.Target, "."), strings.TrimSuffix(nr.Content, ".")) && r.Priority == nr.Priority {
			matchID = r.ID
			break
		}
	}
	payload := linodePayload(org, nr)
	method := http.MethodPost
	path := fmt.Sprintf("/domains/%d/records", d.ID)
	if matchID > 0 {
		method = http.MethodPut
		path += "/" + strconv.FormatInt(matchID, 10)
	}
	code, body, err := p.http.doJSON(ctx, method, path, payload, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("Linode", code, body, p.token)
	}
	return nil
}

func (p *linodeProvider) DeleteRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	org := normOrigin(origin)
	nr, err := dnszone.Normalize(org, rec)
	if err != nil {
		return err
	}
	d, err := p.findDomain(ctx, org)
	if errors.Is(err, ErrZoneNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	raw, err := p.listRaw(ctx, d.ID)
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
			if nr.Type == "TXT" && cleanTXTValue(r.Target) != cleanTXTValue(nr.Content) {
				continue
			} else if nr.Type != "TXT" && !strings.EqualFold(strings.TrimSuffix(r.Target, "."), strings.TrimSuffix(nr.Content, ".")) {
				continue
			}
		}
		code, body, derr := p.http.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/domains/%d/records/%d", d.ID, r.ID), nil, nil)
		if derr != nil {
			return derr
		}
		if code != http.StatusNotFound && (code < 200 || code >= 300) {
			return apiHTTPError("Linode", code, body, p.token)
		}
	}
	return nil
}

func (p *linodeProvider) Nameservers(_ context.Context, _ string) ([]string, error) {
	return []string{"ns1.linode.com", "ns2.linode.com", "ns3.linode.com", "ns4.linode.com", "ns5.linode.com"}, nil
}

func (p *linodeProvider) PresentDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.UpsertRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
	})
}

func (p *linodeProvider) CleanUpDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.DeleteRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
	})
}
