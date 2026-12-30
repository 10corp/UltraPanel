package dnsprov

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/10corp/ultrapanel/internal/dnszone"
)

const (
	route53OfficialBase = "https://route53.amazonaws.com"
	route53XMLNS        = "https://route53.amazonaws.com/doc/2013-04-01/"
)

func init() {
	Register(ProviderMeta{
		ID:                 "route53",
		DisplayName:        "AWS Route 53",
		Description:        "Amazon Route 53 authoritative DNS signed natively with AWS Signature Version 4.",
		SupportsZoneCRUD:   true,
		SupportsDNS01:      true,
		SupportsRecordList: true,
		Fields: []FieldSchema{
			{Name: "access_key_id", Label: "IAM Access Key ID", Kind: "text", Required: true, Placeholder: "AKIA..."},
			{Name: "secret_access_key", Label: "IAM Secret Access Key", Kind: "secret", Required: true},
			{Name: "session_token", Label: "STS Session Token (optional)", Kind: "secret"},
			{Name: "region", Label: "AWS Region", Kind: "text", Default: "us-east-1", Placeholder: "us-east-1"},
		},
	}, newRoute53Provider)
}

type route53Provider struct {
	meta         ProviderMeta
	baseURL      string
	client       *http.Client
	accessKey    string
	secretKey    string
	sessionToken string
	region       string
	now          func() time.Time
}

func newRoute53Provider(creds map[string]string, opts Options) (Provider, error) {
	ak := creds["access_key_id"]
	sk := creds["secret_access_key"]
	if ak == "" || sk == "" {
		return nil, fmt.Errorf("%w: access_key_id and secret_access_key are required", ErrInvalidConfig)
	}
	reg := creds["region"]
	if reg == "" {
		reg = "us-east-1"
	}
	base, err := resolveCloudBaseURL(route53OfficialBase, opts)
	if err != nil {
		return nil, err
	}
	m, _ := Get("route53")
	return &route53Provider{
		meta:         m,
		baseURL:      base,
		client:       safeHTTPClient(opts),
		accessKey:    ak,
		secretKey:    sk,
		sessionToken: creds["session_token"],
		region:       reg,
		now:          time.Now,
	}, nil
}

func (p *route53Provider) Name() string       { return "route53" }
func (p *route53Provider) Meta() ProviderMeta { return p.meta }

func (p *route53Provider) doXML(ctx context.Context, method, path string, reqPayload []byte, out any) (int, []byte, error) {
	var rdr io.Reader
	if reqPayload != nil {
		rdr = bytes.NewReader(reqPayload)
	}
	u := strings.TrimRight(p.baseURL, "/") + "/" + strings.TrimLeft(path, "/")
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return 0, nil, sanitizeError(err, p.accessKey, p.secretKey, p.sessionToken)
	}
	if reqPayload != nil {
		req.Header.Set("Content-Type", "application/xml")
	}
	req.Header.Set("Accept", "application/xml")
	req.Header.Set("User-Agent", "UltraPanel-DNS/1.0")
	// Route 53 control plane uses global us-east-1 for SigV4 signing.
	signAWSV4(req, p.accessKey, p.secretKey, p.sessionToken, "us-east-1", "route53", reqPayload, p.now())

	resp, err := p.client.Do(req)
	if err != nil {
		return 0, nil, sanitizeError(err, p.accessKey, p.secretKey, p.sessionToken)
	}
	defer resp.Body.Close()
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes))
	if rerr != nil {
		return resp.StatusCode, nil, sanitizeError(rerr, p.accessKey, p.secretKey, p.sessionToken)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && out != nil && len(body) > 0 {
		if xerr := xml.Unmarshal(body, out); xerr != nil {
			return resp.StatusCode, body, sanitizeError(fmt.Errorf("decode Route 53 XML: %w", xerr), p.accessKey, p.secretKey, p.sessionToken)
		}
	}
	return resp.StatusCode, body, nil
}

type r53HostedZonesResp struct {
	HostedZones []struct {
		ID     string `xml:"Id"`
		Name   string `xml:"Name"`
		Config struct {
			PrivateZone bool `xml:"PrivateZone"`
		} `xml:"Config"`
	} `xml:"HostedZones>HostedZone"`
}

type r53GetZoneResp struct {
	HostedZone struct {
		ID   string `xml:"Id"`
		Name string `xml:"Name"`
	} `xml:"HostedZone"`
	DelegationSet struct {
		NameServers []string `xml:"NameServers>NameServer"`
	} `xml:"DelegationSet"`
}

type r53RRSet struct {
	Name            string `xml:"Name"`
	Type            string `xml:"Type"`
	TTL             uint32 `xml:"TTL"`
	ResourceRecords struct {
		Values []string `xml:"ResourceRecord>Value"`
	} `xml:"ResourceRecords"`
}

type r53ListRRSetsResp struct {
	RRSets          []r53RRSet `xml:"ResourceRecordSets>ResourceRecordSet"`
	IsTruncated     bool       `xml:"IsTruncated"`
	NextRecordName  string     `xml:"NextRecordName"`
	NextRecordType  string     `xml:"NextRecordType"`
	NextRecordIdent string     `xml:"NextRecordIdentifier"`
}

type r53ErrorResp struct {
	Error struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	} `xml:"Error"`
}

func (p *route53Provider) r53Err(code int, body []byte) error {
	var e r53ErrorResp
	if len(body) > 0 && xml.Unmarshal(body, &e) == nil && e.Error.Message != "" {
		return sanitizeError(fmt.Errorf("Route 53 %s (%d): %s", e.Error.Code, code, e.Error.Message), p.accessKey, p.secretKey, p.sessionToken)
	}
	return apiHTTPError("Route 53", code, body, p.accessKey, p.secretKey, p.sessionToken)
}

func cleanR53ZoneID(id string) string {
	id = strings.TrimPrefix(strings.TrimSpace(id), "/hostedzone/")
	return id
}

func (p *route53Provider) Validate(ctx context.Context) error {
	code, body, err := p.doXML(ctx, http.MethodGet, "/2013-04-01/hostedzone?maxitems=1", nil, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return p.r53Err(code, body)
	}
	return nil
}

func (p *route53Provider) findZoneID(ctx context.Context, origin string) (string, error) {
	org := normOrigin(origin)
	var resp r53HostedZonesResp
	path := "/2013-04-01/hostedzonebyname?dnsname=" + url.QueryEscape(org+".")
	code, body, err := p.doXML(ctx, http.MethodGet, path, nil, &resp)
	if err != nil {
		return "", err
	}
	if code < 200 || code >= 300 {
		return "", p.r53Err(code, body)
	}
	for _, z := range resp.HostedZones {
		if !z.Config.PrivateZone && strings.TrimSuffix(strings.ToLower(z.Name), ".") == org {
			return cleanR53ZoneID(z.ID), nil
		}
	}
	return "", ErrZoneNotFound
}

func (p *route53Provider) EnsureZone(ctx context.Context, origin string, _ []string) error {
	org := normOrigin(origin)
	_, err := p.findZoneID(ctx, org)
	if err == nil {
		return nil
	}
	if !errors.Is(err, ErrZoneNotFound) {
		return err
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	callerRef := "up-" + hex.EncodeToString(rnd[:])

	type createReq struct {
		XMLName         xml.Name `xml:"CreateHostedZoneRequest"`
		Xmlns           string   `xml:"xmlns,attr"`
		Name            string   `xml:"Name"`
		CallerReference string   `xml:"CallerReference"`
	}
	raw, err := xml.Marshal(createReq{Xmlns: route53XMLNS, Name: org + ".", CallerReference: callerRef})
	if err != nil {
		return err
	}
	code, body, derr := p.doXML(ctx, http.MethodPost, "/2013-04-01/hostedzone", raw, nil)
	if derr != nil {
		return derr
	}
	if code < 200 || code >= 300 {
		return p.r53Err(code, body)
	}
	return nil
}

func (p *route53Provider) DeleteZone(ctx context.Context, origin string) error {
	id, err := p.findZoneID(ctx, origin)
	if errors.Is(err, ErrZoneNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	code, body, derr := p.doXML(ctx, http.MethodDelete, "/2013-04-01/hostedzone/"+url.PathEscape(id), nil, nil)
	if derr != nil {
		return derr
	}
	if code == http.StatusNotFound || (code >= 200 && code < 300) {
		return nil
	}
	return p.r53Err(code, body)
}

func (p *route53Provider) listAllRRSets(ctx context.Context, zoneID string) ([]r53RRSet, error) {
	var all []r53RRSet
	q := url.Values{"maxitems": {"300"}}
	for i := 0; i < 50; i++ {
		var resp r53ListRRSetsResp
		path := "/2013-04-01/hostedzone/" + url.PathEscape(zoneID) + "/rrset?" + q.Encode()
		code, body, err := p.doXML(ctx, http.MethodGet, path, nil, &resp)
		if err != nil {
			return nil, err
		}
		if code < 200 || code >= 300 {
			return nil, p.r53Err(code, body)
		}
		all = append(all, resp.RRSets...)
		if !resp.IsTruncated || resp.NextRecordName == "" {
			break
		}
		q.Set("name", resp.NextRecordName)
		if resp.NextRecordType != "" {
			q.Set("type", resp.NextRecordType)
		}
	}
	return all, nil
}

func (p *route53Provider) ListRecords(ctx context.Context, origin string) ([]dnszone.Record, error) {
	org := normOrigin(origin)
	id, err := p.findZoneID(ctx, org)
	if err != nil {
		return nil, err
	}
	sets, err := p.listAllRRSets(ctx, id)
	if err != nil {
		return nil, err
	}
	var out []dnszone.Record
	for _, s := range sets {
		typ := strings.ToUpper(s.Type)
		if !slices.Contains(dnszone.Types, typ) {
			continue
		}
		for _, v := range s.ResourceRecords.Values {
			rec := dnszone.Record{
				Name: relRecordName(org, unescapeR53Name(s.Name)),
				Type: typ,
				TTL:  defaultTTL(s.TTL),
			}
			switch typ {
			case "TXT":
				rec.Content = cleanTXTValue(v)
			case "MX":
				f := strings.Fields(v)
				if len(f) == 2 {
					if pr, perr := strconv.ParseUint(f[0], 10, 32); perr == nil {
						rec.Priority = uint32(pr)
					}
					rec.Content = strings.TrimSuffix(strings.ToLower(f[1]), ".")
				}
			case "SRV":
				f := strings.Fields(v)
				if len(f) == 4 {
					if pr, perr := strconv.ParseUint(f[0], 10, 32); perr == nil {
						rec.Priority = uint32(pr)
					}
					rec.Content = f[1] + " " + f[2] + " " + strings.TrimSuffix(strings.ToLower(f[3]), ".")
				}
			case "CNAME", "NS":
				rec.Content = strings.TrimSuffix(strings.ToLower(v), ".")
			default:
				rec.Content = v
			}
			if nr, nerr := dnszone.Normalize(org, rec); nerr == nil {
				out = append(out, nr)
			}
		}
	}
	return out, nil
}

func unescapeR53Name(s string) string {
	// Route 53 octal-escapes wildcard prefix as \052.
	return strings.ReplaceAll(s, `\052`, "*")
}

func r53Value(origin string, rec dnszone.Record) string {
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

func (p *route53Provider) submitChange(ctx context.Context, zoneID, action, fqdn, typ string, ttl uint32, values []string) error {
	type rrVal struct {
		Value string `xml:"Value"`
	}
	type rrSetXML struct {
		Name            string  `xml:"Name"`
		Type            string  `xml:"Type"`
		TTL             uint32  `xml:"TTL"`
		ResourceRecords []rrVal `xml:"ResourceRecords>ResourceRecord"`
	}
	type changeXML struct {
		Action string   `xml:"Action"`
		RRSet  rrSetXML `xml:"ResourceRecordSet"`
	}
	type batchReq struct {
		XMLName xml.Name    `xml:"ChangeResourceRecordSetsRequest"`
		Xmlns   string      `xml:"xmlns,attr"`
		Changes []changeXML `xml:"ChangeBatch>Changes>Change"`
	}
	rrVals := make([]rrVal, len(values))
	for i, v := range values {
		rrVals[i] = rrVal{Value: v}
	}
	payload, err := xml.Marshal(batchReq{
		Xmlns: route53XMLNS,
		Changes: []changeXML{{
			Action: action,
			RRSet: rrSetXML{
				Name:            fqdn,
				Type:            typ,
				TTL:             defaultTTL(ttl),
				ResourceRecords: rrVals,
			},
		}},
	})
	if err != nil {
		return err
	}
	code, body, derr := p.doXML(ctx, http.MethodPost, "/2013-04-01/hostedzone/"+url.PathEscape(zoneID)+"/rrset", payload, nil)
	if derr != nil {
		return derr
	}
	if code < 200 || code >= 300 {
		return p.r53Err(code, body)
	}
	return nil
}

func (p *route53Provider) UpsertRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	org := normOrigin(origin)
	nr, err := dnszone.Normalize(org, rec)
	if err != nil {
		return err
	}
	zoneID, err := p.findZoneID(ctx, org)
	if errors.Is(err, ErrZoneNotFound) {
		if eerr := p.EnsureZone(ctx, org, nil); eerr != nil {
			return eerr
		}
		zoneID, err = p.findZoneID(ctx, org)
	}
	if err != nil {
		return err
	}
	fq := fqdnRecordName(org, nr.Name) + "."
	newVal := r53Value(org, nr)

	existingSets, err := p.listAllRRSets(ctx, zoneID)
	if err != nil {
		return err
	}
	var vals []string
	if nr.Type != "CNAME" {
		for _, s := range existingSets {
			if strings.EqualFold(unescapeR53Name(s.Name), fq) && strings.EqualFold(s.Type, nr.Type) {
				vals = append(vals, s.ResourceRecords.Values...)
				break
			}
		}
	}
	if !slices.Contains(vals, newVal) {
		vals = append(vals, newVal)
	}
	return p.submitChange(ctx, zoneID, "UPSERT", fq, nr.Type, defaultTTL(nr.TTL), vals)
}

func (p *route53Provider) DeleteRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	org := normOrigin(origin)
	nr, err := dnszone.Normalize(org, rec)
	if err != nil {
		return err
	}
	zoneID, err := p.findZoneID(ctx, org)
	if errors.Is(err, ErrZoneNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	fq := fqdnRecordName(org, nr.Name) + "."
	delVal := r53Value(org, nr)

	existingSets, err := p.listAllRRSets(ctx, zoneID)
	if err != nil {
		return err
	}
	var match *r53RRSet
	for i := range existingSets {
		if strings.EqualFold(unescapeR53Name(existingSets[i].Name), fq) && strings.EqualFold(existingSets[i].Type, nr.Type) {
			match = &existingSets[i]
			break
		}
	}
	if match == nil || len(match.ResourceRecords.Values) == 0 {
		return nil
	}
	if nr.Content == "" {
		return p.submitChange(ctx, zoneID, "DELETE", match.Name, match.Type, match.TTL, match.ResourceRecords.Values)
	}
	var remaining []string
	for _, v := range match.ResourceRecords.Values {
		if v != delVal {
			remaining = append(remaining, v)
		}
	}
	if len(remaining) == len(match.ResourceRecords.Values) {
		return nil
	}
	if len(remaining) == 0 {
		return p.submitChange(ctx, zoneID, "DELETE", match.Name, match.Type, match.TTL, match.ResourceRecords.Values)
	}
	return p.submitChange(ctx, zoneID, "UPSERT", match.Name, match.Type, match.TTL, remaining)
}

func (p *route53Provider) Nameservers(ctx context.Context, origin string) ([]string, error) {
	id, err := p.findZoneID(ctx, origin)
	if err != nil {
		return nil, err
	}
	var resp r53GetZoneResp
	code, body, derr := p.doXML(ctx, http.MethodGet, "/2013-04-01/hostedzone/"+url.PathEscape(id), nil, &resp)
	if derr != nil {
		return nil, derr
	}
	if code < 200 || code >= 300 {
		return nil, p.r53Err(code, body)
	}
	out := make([]string, 0, len(resp.DelegationSet.NameServers))
	for _, ns := range resp.DelegationSet.NameServers {
		out = append(out, strings.TrimSuffix(strings.ToLower(ns), "."))
	}
	return out, nil
}

func (p *route53Provider) PresentDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.UpsertRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
	})
}

func (p *route53Provider) CleanUpDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.DeleteRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
	})
}
