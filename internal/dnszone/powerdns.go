package dnszone

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// PowerDNSRecord is one resource record entry in a PowerDNS REST API RRSet.
type PowerDNSRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

// PowerDNSComment attaches an annotation to an RRSet in PowerDNS REST API v1.
type PowerDNSComment struct {
	Content    string `json:"content"`
	Account    string `json:"account,omitempty"`
	ModifiedAt int64  `json:"modified_at,omitempty"`
}

// PowerDNSRRSet models one (name, type) RRSet patch in PowerDNS API v1.
type PowerDNSRRSet struct {
	Name       string            `json:"name"`
	Type       string            `json:"type"`
	TTL        uint32            `json:"ttl"`
	ChangeType string            `json:"changetype"` // REPLACE | DELETE
	Records    []PowerDNSRecord  `json:"records"`
	Comments   []PowerDNSComment `json:"comments,omitempty"`
}

// PowerDNSZone is the payload posted to POST /api/v1/servers/localhost/zones
// or patched via PATCH /api/v1/servers/localhost/zones/{zone_id}.
type PowerDNSZone struct {
	Name        string          `json:"name"`
	Kind        string          `json:"kind,omitempty"` // Native | Master
	Nameservers []string        `json:"nameservers,omitempty"`
	RRSets      []PowerDNSRRSet `json:"rrsets"`
}

func fqdnName(origin, name string) string {
	origin = strings.TrimSuffix(strings.ToLower(origin), ".")
	if name == "" || name == "@" || name == origin {
		return origin + "."
	}
	if strings.HasSuffix(name, ".") {
		return strings.ToLower(name)
	}
	return strings.ToLower(name) + "." + origin + "."
}

func targetFQDN(origin, target string) string {
	origin = strings.TrimSuffix(strings.ToLower(origin), ".")
	target = strings.ToLower(strings.TrimSpace(target))
	switch {
	case target == "" || target == "@":
		return origin + "."
	case strings.HasSuffix(target, "."):
		return target
	case strings.Contains(target, "."):
		return target + "."
	default:
		return target + "." + origin + "."
	}
}

func pdnsContent(origin string, r Record) string {
	switch r.Type {
	case "CNAME", "NS":
		return targetFQDN(origin, r.Content)
	case "MX":
		return fmt.Sprintf("%d %s", r.Priority, targetFQDN(origin, r.Content))
	case "SRV":
		f := strings.Fields(r.Content)
		t := f[2]
		if t != "." {
			t = targetFQDN(origin, t)
		}
		return fmt.Sprintf("%d %s %s %s", r.Priority, f[0], f[1], t)
	case "TXT":
		return quote(r.Content)
	default:
		return r.Content
	}
}

// BuildPowerDNSZone constructs canonical PowerDNS REST API v1 RRSets (including SOA, TLSA,
// and record comments) from UltraPanel's normalized records.
func BuildPowerDNSZone(origin string, serial uint32, rs []Record) PowerDNSZone {
	org := strings.TrimSuffix(strings.ToLower(origin), ".")
	mname := "ns1." + org
	var nsList []string
	for _, r := range rs {
		if r.Name == "@" && r.Type == "NS" {
			if len(nsList) == 0 {
				mname = r.Content
			}
			nsList = append(nsList, targetFQDN(org, r.Content))
		}
	}

	type rrKey struct {
		name string
		typ  string
	}
	order := make([]rrKey, 0)
	grouped := map[rrKey]*PowerDNSRRSet{}

	add := func(name, typ string, ttl uint32, content, comment string) {
		k := rrKey{name: name, typ: typ}
		set, ok := grouped[k]
		if !ok {
			set = &PowerDNSRRSet{
				Name:       name,
				Type:       typ,
				TTL:        ttl,
				ChangeType: "REPLACE",
			}
			grouped[k] = set
			order = append(order, k)
		}
		if ttl < set.TTL {
			set.TTL = ttl
		}
		set.Records = append(set.Records, PowerDNSRecord{Content: content})
		if comment != "" {
			set.Comments = append(set.Comments, PowerDNSComment{Content: comment})
		}
	}

	apex := org + "."
	soaContent := fmt.Sprintf("%s hostmaster.%s %d 7200 3600 1209600 300", targetFQDN(org, mname), apex, serial)
	add(apex, "SOA", 3600, soaContent, "")
	for _, r := range rs {
		add(fqdnName(org, r.Name), r.Type, r.TTL, pdnsContent(org, r), r.Comment)
	}

	rrsets := make([]PowerDNSRRSet, 0, len(order))
	for _, k := range order {
		rrsets = append(rrsets, *grouped[k])
	}
	return PowerDNSZone{
		Name:        apex,
		Kind:        "Master",
		Nameservers: nsList,
		RRSets:      rrsets,
	}
}

// PowerDNSClient synchronizes zones directly over PowerDNS HTTP API v1.
type PowerDNSClient struct {
	BaseURL string // e.g. http://127.0.0.1:8089
	APIKey  string
	HTTP    *http.Client
}

func (c *PowerDNSClient) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (c *PowerDNSClient) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-API-Key", c.APIKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return resp.StatusCode, data, nil
}

// ApplyZone idempotently creates or updates origin on PowerDNS API v1 and notifies secondaries.
func (c *PowerDNSClient) ApplyZone(ctx context.Context, origin string, serial uint32, rs []Record) error {
	zoneSpec := BuildPowerDNSZone(origin, serial, rs)
	zonePath := "/api/v1/servers/localhost/zones/" + zoneSpec.Name
	code, getBody, err := c.do(ctx, http.MethodGet, zonePath, nil)
	if err != nil {
		return err
	}
	if code == http.StatusNotFound {
		createPayload := map[string]any{
			"name":        zoneSpec.Name,
			"kind":        "Master",
			"nameservers": []string{},
			"rrsets":      zoneSpec.RRSets,
		}
		postCode, postBody, perr := c.do(ctx, http.MethodPost, "/api/v1/servers/localhost/zones", createPayload)
		if perr != nil {
			return perr
		}
		if postCode < 200 || postCode >= 300 {
			return fmt.Errorf("powerdns create zone %s: HTTP %d: %s", zoneSpec.Name, postCode, strings.TrimSpace(string(postBody)))
		}
		return nil
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("powerdns get zone %s: HTTP %d: %s", zoneSpec.Name, code, strings.TrimSpace(string(getBody)))
	}

	// Delete stale RRSets removed from the control plane before applying current RRSets.
	var cur PowerDNSZone
	_ = json.Unmarshal(getBody, &cur)
	wantKeys := map[string]bool{}
	for _, rr := range zoneSpec.RRSets {
		wantKeys[strings.ToLower(rr.Name)+"|"+strings.ToUpper(rr.Type)] = true
	}
	var patches []PowerDNSRRSet
	for _, old := range cur.RRSets {
		k := strings.ToLower(old.Name) + "|" + strings.ToUpper(old.Type)
		if !wantKeys[k] && strings.ToUpper(old.Type) != "SOA" {
			patches = append(patches, PowerDNSRRSet{
				Name:       old.Name,
				Type:       old.Type,
				ChangeType: "DELETE",
			})
		}
	}
	patches = append(patches, zoneSpec.RRSets...)
	patchCode, patchBody, err := c.do(ctx, http.MethodPatch, zonePath, map[string]any{"rrsets": patches})
	if err != nil {
		return err
	}
	if patchCode < 200 || patchCode >= 300 {
		return fmt.Errorf("powerdns patch zone %s: HTTP %d: %s", zoneSpec.Name, patchCode, strings.TrimSpace(string(patchBody)))
	}
	_, _, _ = c.do(ctx, http.MethodPut, zonePath+"/notify", nil)
	return nil
}

// DeleteZone removes origin from PowerDNS REST API v1 (no error if absent).
func (c *PowerDNSClient) DeleteZone(ctx context.Context, origin string) error {
	zonePath := "/api/v1/servers/localhost/zones/" + fqdnName(origin, "@")
	code, body, err := c.do(ctx, http.MethodDelete, zonePath, nil)
	if err != nil {
		return err
	}
	if code == http.StatusNotFound || (code >= 200 && code < 300) {
		return nil
	}
	return fmt.Errorf("powerdns delete zone %s: HTTP %d: %s", origin, code, strings.TrimSpace(string(body)))
}

// RenderPowerDNSConf renders /etc/pdns/pdns.conf backed by an isolated PostgreSQL gpgsql
// role/database and local-only HTTP REST API (127.0.0.1:8089).
func RenderPowerDNSConf(pgSocket, pgDB, pgUser, pgPass, apiKey string, peers []ClusterPeer) ([]byte, error) {
	if pgSocket == "" || pgDB == "" || pgUser == "" || apiKey == "" ||
		strings.ContainsAny(pgSocket+pgDB+pgUser+pgPass+apiKey, "\r\n\x00") {
		return nil, Error("Invalid PowerDNS PostgreSQL or API configuration.")
	}
	var allowAXFR, notifyIPs []string
	for _, p := range peers {
		if !p.Enabled || ValidateClusterPeer(p) != nil {
			continue
		}
		allowAXFR = append(allowAXFR, p.IPv4+"/32")
		notifyIPs = append(notifyIPs, fmt.Sprintf("%s:%d", p.IPv4, p.Port))
	}
	slices.Sort(allowAXFR)
	slices.Sort(notifyIPs)

	var b bytes.Buffer
	fmt.Fprintf(&b, `# Written by panel-agent / setup. Changes here are lost.
launch=gpgsql
gpgsql-host=%s
gpgsql-dbname=%s
gpgsql-user=%s
gpgsql-password=%s
gpgsql-dnssec=yes

primary=yes
default-ttl=3600
local-address=0.0.0.0, ::
local-port=53

api=yes
api-key=%s
webserver=yes
webserver-address=127.0.0.1
webserver-port=8089
webserver-allow-from=127.0.0.1/32
`, pgSocket, pgDB, pgUser, pgPass, apiKey)
	if len(allowAXFR) > 0 {
		fmt.Fprintf(&b, "allow-axfr-ips=%s\n", strings.Join(allowAXFR, ","))
	} else {
		b.WriteString("disable-axfr=yes\n")
	}
	if len(notifyIPs) > 0 {
		fmt.Fprintf(&b, "also-notify=%s\n", strings.Join(notifyIPs, ","))
	}
	return b.Bytes(), nil
}
