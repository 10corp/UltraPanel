package dnsprov

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/netguard"
)

func init() {
	Register(ProviderMeta{
		ID:                 BuiltinPowerDNSID,
		DisplayName:        "UltraPanel Local PowerDNS / Cluster",
		Description:        "Built-in authoritative PowerDNS (PostgreSQL gpgsql + REST API) and BIND9 secondary cluster.",
		SupportsZoneCRUD:   true,
		SupportsDNS01:      true,
		SupportsRecordList: true,
		Fields:             nil,
	}, newLocalPowerDNSProvider)

	Register(ProviderMeta{
		ID:                 "powerdns-external",
		DisplayName:        "External PowerDNS Server (REST API v1)",
		Description:        "Remote authoritative PowerDNS server or cluster controlled over HTTPS REST API v1.",
		SupportsZoneCRUD:   true,
		SupportsDNS01:      true,
		SupportsRecordList: true,
		Fields: []FieldSchema{
			{Name: "api_url", Label: "API Base URL", Kind: "url", Required: true, Placeholder: "https://ns1.example.com:8081", Help: "HTTPS endpoint of the PowerDNS webserver API."},
			{Name: "api_key", Label: "API Key", Kind: "secret", Required: true, Help: "Value of api-key from pdns.conf."},
			{Name: "server_id", Label: "Server ID", Kind: "text", Default: "localhost", Placeholder: "localhost"},
			{Name: "nameservers", Label: "Authoritative Nameservers", Kind: "text", Placeholder: "ns1.example.com,ns2.example.com"},
		},
	}, newExternalPowerDNSProvider)
}

type localPowerDNSProvider struct {
	meta ProviderMeta
	opts Options
}

func newLocalPowerDNSProvider(_ map[string]string, opts Options) (Provider, error) {
	m, _ := Get(BuiltinPowerDNSID)
	return &localPowerDNSProvider{meta: m, opts: opts}, nil
}

func (p *localPowerDNSProvider) Name() string       { return BuiltinPowerDNSID }
func (p *localPowerDNSProvider) Meta() ProviderMeta { return p.meta }

func (p *localPowerDNSProvider) Validate(_ context.Context) error {
	return nil
}

func (p *localPowerDNSProvider) EnsureZone(ctx context.Context, origin string, ns []string) error {
	if p.opts.LocalBackend == nil {
		return nil
	}
	if len(ns) == 0 {
		ns = p.opts.Nameservers
	}
	return p.opts.LocalBackend.EnsureZone(ctx, normOrigin(origin), ns)
}

func (p *localPowerDNSProvider) DeleteZone(ctx context.Context, origin string) error {
	if p.opts.LocalBackend == nil {
		return nil
	}
	return p.opts.LocalBackend.DeleteZone(ctx, normOrigin(origin))
}

func (p *localPowerDNSProvider) ListRecords(ctx context.Context, origin string) ([]dnszone.Record, error) {
	if p.opts.LocalBackend == nil {
		return nil, ErrNotSupported
	}
	return p.opts.LocalBackend.ListRecords(ctx, normOrigin(origin))
}

func (p *localPowerDNSProvider) UpsertRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	if p.opts.LocalBackend == nil {
		return ErrNotSupported
	}
	return p.opts.LocalBackend.UpsertRecord(ctx, normOrigin(origin), rec)
}

func (p *localPowerDNSProvider) DeleteRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	if p.opts.LocalBackend == nil {
		return ErrNotSupported
	}
	return p.opts.LocalBackend.DeleteRecord(ctx, normOrigin(origin), rec)
}

func (p *localPowerDNSProvider) Nameservers(ctx context.Context, origin string) ([]string, error) {
	if p.opts.LocalBackend != nil {
		if ns, err := p.opts.LocalBackend.Nameservers(ctx, normOrigin(origin)); err == nil && len(ns) > 0 {
			return ns, nil
		}
	}
	return slices.Clone(p.opts.Nameservers), nil
}

func (p *localPowerDNSProvider) PresentDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.UpsertRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
		Comment: "ACME DNS-01",
	})
}

func (p *localPowerDNSProvider) CleanUpDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.DeleteRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
	})
}

// ───────────────────────────── External PowerDNS REST API v1

var rePDNSServerID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

type externalPowerDNSProvider struct {
	meta     ProviderMeta
	http     *jsonHTTPClient
	client   *dnszone.PowerDNSClient
	serverID string
	apiKey   string
	ns       []string
}

func newExternalPowerDNSProvider(creds map[string]string, opts Options) (Provider, error) {
	rawURL := strings.TrimRight(creds["api_url"], "/")
	if opts.BaseURL != "" {
		rawURL = strings.TrimRight(opts.BaseURL, "/")
	} else {
		if _, err := netguard.ValidatePublicURL(rawURL, false); err != nil {
			return nil, fmt.Errorf("%w: api_url rejected: %v", ErrInvalidConfig, err)
		}
	}
	apiKey := creds["api_key"]
	if apiKey == "" {
		return nil, fmt.Errorf("%w: api_key is required", ErrInvalidConfig)
	}
	serverID := creds["server_id"]
	if serverID == "" {
		serverID = "localhost"
	}
	if !rePDNSServerID.MatchString(serverID) {
		return nil, fmt.Errorf("%w: invalid server_id %q", ErrInvalidConfig, serverID)
	}
	hc := safeHTTPClient(opts)
	m, _ := Get("powerdns-external")
	return &externalPowerDNSProvider{
		meta:     m,
		serverID: serverID,
		apiKey:   apiKey,
		ns:       parseCommaList(creds["nameservers"]),
		http: &jsonHTTPClient{
			baseURL: rawURL,
			client:  hc,
			secrets: []string{apiKey},
			headers: func(req *http.Request) {
				req.Header.Set("X-API-Key", apiKey)
			},
		},
		client: &dnszone.PowerDNSClient{
			BaseURL: rawURL,
			APIKey:  apiKey,
			HTTP:    hc,
		},
	}, nil
}

func (p *externalPowerDNSProvider) Name() string       { return "powerdns-external" }
func (p *externalPowerDNSProvider) Meta() ProviderMeta { return p.meta }

func (p *externalPowerDNSProvider) Validate(ctx context.Context) error {
	path := "/api/v1/servers/" + url.PathEscape(p.serverID)
	code, body, err := p.http.doJSON(ctx, http.MethodGet, path, nil, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("PowerDNS", code, body, p.apiKey)
	}
	return nil
}

func (p *externalPowerDNSProvider) zonePath(origin string) string {
	return "/api/v1/servers/" + url.PathEscape(p.serverID) + "/zones/" + url.PathEscape(normOrigin(origin)+".")
}

func (p *externalPowerDNSProvider) EnsureZone(ctx context.Context, origin string, ns []string) error {
	org := normOrigin(origin)
	code, body, err := p.http.doJSON(ctx, http.MethodGet, p.zonePath(org), nil, nil)
	if err != nil {
		return err
	}
	if code >= 200 && code < 300 {
		return nil
	}
	if code != http.StatusNotFound {
		return apiHTTPError("PowerDNS", code, body, p.apiKey)
	}
	useNS := ns
	if len(useNS) == 0 {
		useNS = p.ns
	}
	if len(useNS) == 0 {
		useNS = []string{"ns1." + org + ".", "ns2." + org + "."}
	} else {
		cp := make([]string, len(useNS))
		for i, n := range useNS {
			cp[i] = normOrigin(n) + "."
		}
		useNS = cp
	}
	payload := map[string]any{
		"name":        org + ".",
		"kind":        "Master",
		"nameservers": useNS,
	}
	pcode, pbody, perr := p.http.doJSON(ctx, http.MethodPost, "/api/v1/servers/"+url.PathEscape(p.serverID)+"/zones", payload, nil)
	if perr != nil {
		return perr
	}
	if pcode < 200 || pcode >= 300 {
		return apiHTTPError("PowerDNS", pcode, pbody, p.apiKey)
	}
	return nil
}

func (p *externalPowerDNSProvider) DeleteZone(ctx context.Context, origin string) error {
	code, body, err := p.http.doJSON(ctx, http.MethodDelete, p.zonePath(origin), nil, nil)
	if err != nil {
		return err
	}
	if code == http.StatusNotFound || (code >= 200 && code < 300) {
		return nil
	}
	return apiHTTPError("PowerDNS", code, body, p.apiKey)
}

func (p *externalPowerDNSProvider) getZone(ctx context.Context, origin string) (dnszone.PowerDNSZone, error) {
	var z dnszone.PowerDNSZone
	code, body, err := p.http.doJSON(ctx, http.MethodGet, p.zonePath(origin), nil, &z)
	if err != nil {
		return z, err
	}
	if code == http.StatusNotFound {
		return z, ErrZoneNotFound
	}
	if code < 200 || code >= 300 {
		return z, apiHTTPError("PowerDNS", code, body, p.apiKey)
	}
	return z, nil
}

func (p *externalPowerDNSProvider) ListRecords(ctx context.Context, origin string) ([]dnszone.Record, error) {
	org := normOrigin(origin)
	z, err := p.getZone(ctx, org)
	if err != nil {
		return nil, err
	}
	var out []dnszone.Record
	for _, rr := range z.RRSets {
		typ := strings.ToUpper(rr.Type)
		if !slices.Contains(dnszone.Types, typ) {
			continue
		}
		comment := ""
		if len(rr.Comments) > 0 {
			comment = rr.Comments[0].Content
		}
		for _, r := range rr.Records {
			rec := dnszone.Record{
				Name:    relRecordName(org, rr.Name),
				Type:    typ,
				TTL:     rr.TTL,
				Comment: comment,
			}
			switch typ {
			case "TXT":
				rec.Content = cleanTXTValue(r.Content)
			case "MX":
				fields := strings.Fields(r.Content)
				if len(fields) == 2 {
					if pr, perr := strconv.ParseUint(fields[0], 10, 32); perr == nil {
						rec.Priority = uint32(pr)
					}
					rec.Content = strings.TrimSuffix(strings.ToLower(fields[1]), ".")
				}
			case "SRV":
				fields := strings.Fields(r.Content)
				if len(fields) == 4 {
					if pr, perr := strconv.ParseUint(fields[0], 10, 32); perr == nil {
						rec.Priority = uint32(pr)
					}
					rec.Content = fields[1] + " " + fields[2] + " " + strings.TrimSuffix(strings.ToLower(fields[3]), ".")
				}
			case "CNAME", "NS":
				rec.Content = strings.TrimSuffix(strings.ToLower(r.Content), ".")
			default:
				rec.Content = r.Content
			}
			if nr, nerr := dnszone.Normalize(org, rec); nerr == nil {
				out = append(out, nr)
			}
		}
	}
	return out, nil
}

func pdnsContentForRecord(origin string, rec dnszone.Record) string {
	org := normOrigin(origin)
	switch rec.Type {
	case "TXT":
		return quoteTXTValue(rec.Content)
	case "CNAME", "NS":
		t := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Content), "."))
		if t == "@" || t == "" {
			return org + "."
		}
		if !strings.Contains(t, ".") {
			return t + "." + org + "."
		}
		return t + "."
	case "MX":
		t := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Content), "."))
		if !strings.Contains(t, ".") {
			t = t + "." + org
		}
		return fmt.Sprintf("%d %s.", rec.Priority, t)
	case "SRV":
		f := strings.Fields(rec.Content)
		if len(f) == 3 {
			t := strings.ToLower(strings.TrimSuffix(f[2], "."))
			if t != "." && !strings.Contains(t, ".") {
				t = t + "." + org
			}
			if t != "." {
				t += "."
			}
			return fmt.Sprintf("%d %s %s %s", rec.Priority, f[0], f[1], t)
		}
		return rec.Content
	default:
		return rec.Content
	}
}

func (p *externalPowerDNSProvider) UpsertRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	org := normOrigin(origin)
	nr, err := dnszone.Normalize(org, rec)
	if err != nil {
		return err
	}
	z, err := p.getZone(ctx, org)
	if errors.Is(err, ErrZoneNotFound) {
		if eerr := p.EnsureZone(ctx, org, p.ns); eerr != nil {
			return eerr
		}
		z, err = p.getZone(ctx, org)
	}
	if err != nil {
		return err
	}
	fq := fqdnRecordName(org, nr.Name) + "."
	newVal := pdnsContentForRecord(org, nr)

	var recs []dnszone.PowerDNSRecord
	seen := false
	for _, rr := range z.RRSets {
		if strings.EqualFold(rr.Name, fq) && strings.EqualFold(rr.Type, nr.Type) {
			if nr.Type == "CNAME" {
				break
			}
			for _, existing := range rr.Records {
				if existing.Content == newVal {
					seen = true
				}
				recs = append(recs, existing)
			}
			break
		}
	}
	if !seen {
		recs = append(recs, dnszone.PowerDNSRecord{Content: newVal})
	}
	set := dnszone.PowerDNSRRSet{
		Name:       fq,
		Type:       nr.Type,
		TTL:        defaultTTL(nr.TTL),
		ChangeType: "REPLACE",
		Records:    recs,
	}
	if nr.Comment != "" {
		set.Comments = []dnszone.PowerDNSComment{{Content: nr.Comment}}
	}
	code, body, err := p.http.doJSON(ctx, http.MethodPatch, p.zonePath(org), map[string]any{"rrsets": []dnszone.PowerDNSRRSet{set}}, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("PowerDNS", code, body, p.apiKey)
	}
	return nil
}

func (p *externalPowerDNSProvider) DeleteRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	org := normOrigin(origin)
	nr, err := dnszone.Normalize(org, rec)
	if err != nil {
		return err
	}
	z, err := p.getZone(ctx, org)
	if errors.Is(err, ErrZoneNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	fq := fqdnRecordName(org, nr.Name) + "."
	delVal := pdnsContentForRecord(org, nr)

	var remaining []dnszone.PowerDNSRecord
	foundSet := false
	var ttl uint32 = 3600
	for _, rr := range z.RRSets {
		if strings.EqualFold(rr.Name, fq) && strings.EqualFold(rr.Type, nr.Type) {
			foundSet = true
			ttl = rr.TTL
			for _, existing := range rr.Records {
				if nr.Content == "" || existing.Content == delVal {
					continue
				}
				remaining = append(remaining, existing)
			}
			break
		}
	}
	if !foundSet {
		return nil
	}
	patch := dnszone.PowerDNSRRSet{Name: fq, Type: nr.Type}
	if len(remaining) == 0 {
		patch.ChangeType = "DELETE"
	} else {
		patch.ChangeType = "REPLACE"
		patch.TTL = defaultTTL(ttl)
		patch.Records = remaining
	}
	code, body, err := p.http.doJSON(ctx, http.MethodPatch, p.zonePath(org), map[string]any{"rrsets": []dnszone.PowerDNSRRSet{patch}}, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("PowerDNS", code, body, p.apiKey)
	}
	return nil
}

func (p *externalPowerDNSProvider) SyncZone(ctx context.Context, origin string, ns []string, desired []dnszone.Record) error {
	org := normOrigin(origin)
	if err := p.EnsureZone(ctx, org, ns); err != nil {
		return err
	}
	// Preserve live _acme-challenge TXT challenges from external ACME renewals while applying desired records.
	cur, err := p.ListRecords(ctx, org)
	if err == nil {
		for _, r := range cur {
			if r.Type == "TXT" && strings.HasPrefix(r.Name, "_acme-challenge") {
				already := false
				for _, d := range desired {
					if d.Type == "TXT" && d.Name == r.Name && d.Content == r.Content {
						already = true
						break
					}
				}
				if !already {
					desired = append(desired, r)
				}
			}
		}
	}
	zoneSpec := dnszone.BuildPowerDNSZone(org, 1, desired)
	// Do not touch server-specific NS/SOA sets on existing remote zones unless explicitly included.
	existing, err := p.getZone(ctx, org)
	if err != nil {
		return err
	}
	wantKeys := map[string]bool{}
	var patches []dnszone.PowerDNSRRSet
	for _, rr := range zoneSpec.RRSets {
		if rr.Type == "SOA" || (strings.EqualFold(rr.Name, org+".") && rr.Type == "NS") {
			continue
		}
		wantKeys[strings.ToLower(rr.Name)+"|"+strings.ToUpper(rr.Type)] = true
		patches = append(patches, rr)
	}
	for _, old := range existing.RRSets {
		typ := strings.ToUpper(old.Type)
		if typ == "SOA" || (strings.EqualFold(old.Name, org+".") && typ == "NS") {
			continue
		}
		if !wantKeys[strings.ToLower(old.Name)+"|"+typ] {
			patches = append(patches, dnszone.PowerDNSRRSet{
				Name:       old.Name,
				Type:       typ,
				ChangeType: "DELETE",
			})
		}
	}
	if len(patches) == 0 {
		return nil
	}
	code, body, err := p.http.doJSON(ctx, http.MethodPatch, p.zonePath(org), map[string]any{"rrsets": patches}, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiHTTPError("PowerDNS", code, body, p.apiKey)
	}
	return nil
}

func (p *externalPowerDNSProvider) Nameservers(ctx context.Context, origin string) ([]string, error) {
	if z, err := p.getZone(ctx, origin); err == nil {
		var out []string
		for _, ns := range z.Nameservers {
			n := strings.TrimSuffix(strings.ToLower(ns), ".")
			if n != "" {
				out = append(out, n)
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	return slices.Clone(p.ns), nil
}

func (p *externalPowerDNSProvider) PresentDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.UpsertRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
		Comment: "ACME DNS-01",
	})
}

func (p *externalPowerDNSProvider) CleanUpDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.DeleteRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
	})
}
