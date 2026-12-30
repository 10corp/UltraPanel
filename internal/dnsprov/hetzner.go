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

const hetznerOfficialBase = "https://api.hetzner.cloud/v1"

func init() {
	Register(ProviderMeta{
		ID:                 "hetzner",
		DisplayName:        "Hetzner Cloud DNS",
		Description:        "Hetzner Cloud DNS Zones & RRSets API using a Cloud API Token.",
		SupportsZoneCRUD:   true,
		SupportsDNS01:      true,
		SupportsRecordList: true,
		Fields: []FieldSchema{
			{Name: "api_token", Label: "Hetzner Cloud API Token", Kind: "secret", Required: true},
		},
	}, newHetznerProvider)
}

type hetznerProvider struct {
	meta  ProviderMeta
	http  *jsonHTTPClient
	token string
}

func newHetznerProvider(creds map[string]string, opts Options) (Provider, error) {
	token := creds["api_token"]
	if token == "" {
		return nil, fmt.Errorf("%w: api_token is required", ErrInvalidConfig)
	}
	base, err := resolveCloudBaseURL(hetznerOfficialBase, opts)
	if err != nil {
		return nil, err
	}
	m, _ := Get("hetzner")
	return &hetznerProvider{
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

func (p *hetznerProvider) Name() string       { return "hetzner" }
func (p *hetznerProvider) Meta() ProviderMeta { return p.meta }

type hetznerZone struct {
	ID                       int64  `json:"id"`
	Name                     string `json:"name"`
	AuthoritativeNameservers struct {
		Assigned []string `json:"assigned"`
	} `json:"authoritative_nameservers"`
}

type hetznerRRSet struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	TTL     uint32 `json:"ttl"`
	Records []struct {
		Value   string `json:"value"`
		Comment string `json:"comment,omitempty"`
	} `json:"records"`
}

func (p *hetznerProvider) Validate(ctx context.Context) error {
	code, body, err := p.http.doJSON(ctx, http.MethodGet, "/zones?per_page=1", nil, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("Hetzner", code, body, p.token)
	}
	return nil
}

func (p *hetznerProvider) findZone(ctx context.Context, origin string) (hetznerZone, error) {
	org := normOrigin(origin)
	var res struct {
		Zones []hetznerZone `json:"zones"`
	}
	code, body, err := p.http.doJSON(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(org), nil, &res)
	if err != nil {
		return hetznerZone{}, err
	}
	if code < 200 || code >= 300 {
		return hetznerZone{}, apiHTTPError("Hetzner", code, body, p.token)
	}
	for _, z := range res.Zones {
		if strings.EqualFold(z.Name, org) {
			return z, nil
		}
	}
	return hetznerZone{}, ErrZoneNotFound
}

func (p *hetznerProvider) EnsureZone(ctx context.Context, origin string, _ []string) error {
	org := normOrigin(origin)
	_, err := p.findZone(ctx, org)
	if err == nil {
		return nil
	}
	if !errors.Is(err, ErrZoneNotFound) {
		return err
	}
	code, body, perr := p.http.doJSON(ctx, http.MethodPost, "/zones", map[string]any{
		"name": org,
		"mode": "primary",
		"ttl":  3600,
	}, nil)
	if perr != nil {
		return perr
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("Hetzner", code, body, p.token)
	}
	return nil
}

func (p *hetznerProvider) DeleteZone(ctx context.Context, origin string) error {
	z, err := p.findZone(ctx, origin)
	if errors.Is(err, ErrZoneNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	code, body, derr := p.http.doJSON(ctx, http.MethodDelete, "/zones/"+strconv.FormatInt(z.ID, 10), nil, nil)
	if derr != nil {
		return derr
	}
	if code == http.StatusNotFound || (code >= 200 && code < 300) {
		return nil
	}
	return apiHTTPError("Hetzner", code, body, p.token)
}

func (p *hetznerProvider) listRRSets(ctx context.Context, zoneID int64) ([]hetznerRRSet, error) {
	var all []hetznerRRSet
	for page := 1; page <= 50; page++ {
		var res struct {
			RRSets []hetznerRRSet `json:"rrsets"`
			Meta   struct {
				Pagination struct {
					NextPage *int `json:"next_page"`
				} `json:"pagination"`
			} `json:"meta"`
		}
		path := fmt.Sprintf("/zones/%d/rrsets?per_page=100&page=%d", zoneID, page)
		code, body, err := p.http.doJSON(ctx, http.MethodGet, path, nil, &res)
		if err != nil {
			return nil, err
		}
		if code < 200 || code >= 300 {
			return nil, apiHTTPError("Hetzner", code, body, p.token)
		}
		all = append(all, res.RRSets...)
		if res.Meta.Pagination.NextPage == nil || *res.Meta.Pagination.NextPage == 0 {
			break
		}
	}
	return all, nil
}

func (p *hetznerProvider) ListRecords(ctx context.Context, origin string) ([]dnszone.Record, error) {
	org := normOrigin(origin)
	z, err := p.findZone(ctx, org)
	if err != nil {
		return nil, err
	}
	sets, err := p.listRRSets(ctx, z.ID)
	if err != nil {
		return nil, err
	}
	var out []dnszone.Record
	for _, s := range sets {
		typ := strings.ToUpper(s.Type)
		if !slices.Contains(dnszone.Types, typ) {
			continue
		}
		for _, r := range s.Records {
			rec := dnszone.Record{
				Name:    relRecordName(org, s.Name),
				Type:    typ,
				TTL:     defaultTTL(s.TTL),
				Content: r.Value,
				Comment: r.Comment,
			}
			switch typ {
			case "TXT":
				rec.Content = cleanTXTValue(r.Value)
			case "MX":
				f := strings.Fields(r.Value)
				if len(f) == 2 {
					if pr, perr := strconv.ParseUint(f[0], 10, 32); perr == nil {
						rec.Priority = uint32(pr)
					}
					rec.Content = strings.TrimSuffix(strings.ToLower(f[1]), ".")
				}
			case "SRV":
				f := strings.Fields(r.Value)
				if len(f) == 4 {
					if pr, perr := strconv.ParseUint(f[0], 10, 32); perr == nil {
						rec.Priority = uint32(pr)
					}
					rec.Content = f[1] + " " + f[2] + " " + strings.TrimSuffix(strings.ToLower(f[3]), ".")
				}
			case "CNAME", "NS":
				rec.Content = strings.TrimSuffix(strings.ToLower(r.Value), ".")
			}
			if nr, nerr := dnszone.Normalize(org, rec); nerr == nil {
				out = append(out, nr)
			}
		}
	}
	return out, nil
}

func hetznerValue(origin string, rec dnszone.Record) string {
	switch rec.Type {
	case "TXT":
		return quoteTXTValue(rec.Content)
	case "MX":
		return fmt.Sprintf("%d %s", rec.Priority, doTarget(origin, rec.Content))
	case "SRV":
		f := strings.Fields(rec.Content)
		if len(f) == 3 {
			tg := f[2]
			if tg != "." {
				tg = doTarget(origin, tg)
			}
			return fmt.Sprintf("%d %s %s %s", rec.Priority, f[0], f[1], tg)
		}
		return rec.Content
	case "CNAME", "NS":
		return doTarget(origin, rec.Content)
	default:
		return rec.Content
	}
}

func (p *hetznerProvider) UpsertRecord(ctx context.Context, origin string, rec dnszone.Record) error {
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
	val := hetznerValue(org, nr)
	sets, err := p.listRRSets(ctx, z.ID)
	if err != nil {
		return err
	}
	exists := false
	for _, s := range sets {
		if strings.EqualFold(s.Name, nr.Name) && strings.EqualFold(s.Type, nr.Type) {
			exists = true
			break
		}
	}
	recordEntry := map[string]any{"value": val}
	if nr.Comment != "" {
		recordEntry["comment"] = nr.Comment
	}
	if !exists {
		code, body, perr := p.http.doJSON(ctx, http.MethodPost, fmt.Sprintf("/zones/%d/rrsets", z.ID), map[string]any{
			"name":    nr.Name,
			"type":    nr.Type,
			"ttl":     defaultTTL(nr.TTL),
			"records": []any{recordEntry},
		}, nil)
		if perr != nil {
			return perr
		}
		if code < 200 || code >= 300 {
			return apiHTTPError("Hetzner", code, body, p.token)
		}
		return nil
	}

	action := "add_records"
	if nr.Type == "CNAME" {
		action = "set_records"
	}
	path := fmt.Sprintf("/zones/%d/rrsets/%s/%s/actions/%s", z.ID, url.PathEscape(nr.Name), url.PathEscape(nr.Type), action)
	payload := map[string]any{
		"records": []any{recordEntry},
	}
	if action == "add_records" {
		payload["ttl"] = defaultTTL(nr.TTL)
	}
	code, body, aerr := p.http.doJSON(ctx, http.MethodPost, path, payload, nil)
	if aerr != nil {
		return aerr
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("Hetzner", code, body, p.token)
	}
	return nil
}

func (p *hetznerProvider) DeleteRecord(ctx context.Context, origin string, rec dnszone.Record) error {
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
	sets, err := p.listRRSets(ctx, z.ID)
	if err != nil {
		return err
	}
	var target *hetznerRRSet
	for i := range sets {
		if strings.EqualFold(sets[i].Name, nr.Name) && strings.EqualFold(sets[i].Type, nr.Type) {
			target = &sets[i]
			break
		}
	}
	if target == nil {
		return nil
	}
	val := hetznerValue(org, nr)
	if nr.Content == "" || len(target.Records) <= 1 && target.Records[0].Value == val {
		path := fmt.Sprintf("/zones/%d/rrsets/%s/%s", z.ID, url.PathEscape(nr.Name), url.PathEscape(nr.Type))
		code, body, derr := p.http.doJSON(ctx, http.MethodDelete, path, nil, nil)
		if derr != nil {
			return derr
		}
		if code != http.StatusNotFound && (code < 200 || code >= 300) {
			return apiHTTPError("Hetzner", code, body, p.token)
		}
		return nil
	}
	path := fmt.Sprintf("/zones/%d/rrsets/%s/%s/actions/remove_records", z.ID, url.PathEscape(nr.Name), url.PathEscape(nr.Type))
	code, body, rerr := p.http.doJSON(ctx, http.MethodPost, path, map[string]any{
		"records": []any{map[string]any{"value": val}},
	}, nil)
	if rerr != nil {
		return rerr
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("Hetzner", code, body, p.token)
	}
	return nil
}

func (p *hetznerProvider) Nameservers(ctx context.Context, origin string) ([]string, error) {
	z, err := p.findZone(ctx, origin)
	if err != nil {
		return nil, err
	}
	if len(z.AuthoritativeNameservers.Assigned) > 0 {
		out := make([]string, len(z.AuthoritativeNameservers.Assigned))
		for i, ns := range z.AuthoritativeNameservers.Assigned {
			out[i] = strings.TrimSuffix(strings.ToLower(ns), ".")
		}
		return out, nil
	}
	return []string{"hydrogen.ns.hetzner.com", "oxygen.ns.hetzner.com", "helium.ns.hetzner.de"}, nil
}

func (p *hetznerProvider) PresentDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.UpsertRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
		Comment: "ACME DNS-01",
	})
}

func (p *hetznerProvider) CleanUpDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.DeleteRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
	})
}
