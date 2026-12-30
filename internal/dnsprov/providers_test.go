package dnsprov

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/10corp/ultrapanel/internal/dnszone"
)

func TestCatalogMaskingAndValidation(t *testing.T) {
	cat := Catalog()
	if len(cat) < 9 || cat[0].ID != BuiltinPowerDNSID {
		t.Fatalf("unexpected catalog: len=%d first=%v", len(cat), cat)
	}
	for _, want := range []string{"powerdns-local", "cloudflare", "route53", "digitalocean", "hetzner", "linode", "vultr", "rfc2136", "powerdns-external"} {
		if _, ok := Get(want); !ok {
			t.Fatalf("provider %q missing from registry", want)
		}
	}

	if got := MaskSecret("cf_live_token_9876"); got != "••••9876" {
		t.Fatalf("MaskSecret long = %q", got)
	}
	if got := MaskSecret("abc"); got != "••••" {
		t.Fatalf("MaskSecret short = %q", got)
	}
	masked := MaskCredentials("cloudflare", map[string]string{
		"api_token": "cf_super_secret_token_1234",
		"email":     "ops@example.com",
		"proxied":   "true",
	})
	if masked["api_token"] != "••••1234" || masked["email"] != "ops@example.com" || masked["proxied"] != "true" {
		t.Fatalf("unexpected masked credentials: %+v", masked)
	}

	// Reject unknown fields and control chars cleanly.
	if _, _, _, err := SplitAndValidateCredentials("digitalocean", map[string]string{"api_token": "tok", "evil": "1"}, Options{}); err == nil {
		t.Fatal("expected unknown field error")
	}
	if _, _, _, err := SplitAndValidateCredentials("cloudflare", map[string]string{"email": "a@b.com"}, Options{}); err == nil {
		t.Fatal("expected missing cloudflare api_key/api_token error")
	}
	nonSec, sec, hint, err := SplitAndValidateCredentials("cloudflare", map[string]string{
		"api_token": "tok_secret_abcd",
		"proxied":   "true",
	}, Options{})
	if err != nil {
		t.Fatalf("SplitAndValidateCredentials: %v", err)
	}
	if nonSec["proxied"] != "true" || sec["api_token"] != "tok_secret_abcd" || hint != "••••abcd" {
		t.Fatalf("unexpected split result: nonSec=%+v sec=%+v hint=%q", nonSec, sec, hint)
	}
}

func TestSSRFGuardsAndSecretRedaction(t *testing.T) {
	badURLs := []string{
		"http://ns1.example.com:8081",
		"https://127.0.0.1:8081",
		"https://169.254.169.254/latest",
		"https://10.0.0.8:8081",
		"https://localhost:8081",
		"https://user:pass@ns1.example.com",
	}
	for _, u := range badURLs {
		if _, err := Build("powerdns-external", map[string]string{"api_url": u, "api_key": "k"}, Options{}); err == nil {
			t.Fatalf("powerdns-external unexpectedly accepted unsafe URL %q", u)
		}
	}

	badServers := []string{"127.0.0.1:53", "169.254.169.254:53", "10.0.0.1:53", "localhost:53", "192.168.1.5:53"}
	tsigSec := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	for _, s := range badServers {
		if _, err := Build("rfc2136", map[string]string{
			"server": s, "tsig_key_name": "k", "tsig_secret": tsigSec,
		}, Options{}); err == nil {
			t.Fatalf("rfc2136 unexpectedly accepted private server %q", s)
		}
	}

	// Hostile HTTP error echoing bearer token must be redacted.
	secretToken := "super_secret_leaked_token_9999"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"bad token: ` + secretToken + `"}`))
	}))
	defer srv.Close()

	p, err := Build("digitalocean", map[string]string{"api_token": secretToken}, Options{BaseURL: srv.URL, HTTPClient: srv.Client(), AllowPrivateIP: true})
	if err != nil {
		t.Fatal(err)
	}
	err = p.Validate(context.Background())
	if err == nil {
		t.Fatal("expected 401 error")
	}
	if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("error leaked secret token: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in sanitized error, got: %v", err)
	}
}

func TestCloudflareProviderLifecycleAndDNS01(t *testing.T) {
	var mu sync.Mutex
	zones := map[string]bool{}
	records := map[string]cfRecord{}
	nextID := 1

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cf-tok-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/user/tokens/verify":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"status": "active"}})
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			name := r.URL.Query().Get("name")
			var res []cfZone
			if zones[name] {
				res = append(res, cfZone{ID: "zone-1", Name: name, NameServers: []string{"ada.ns.cloudflare.com", "bob.ns.cloudflare.com"}})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": res})
		case r.Method == http.MethodPost && r.URL.Path == "/zones":
			var req struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			zones[req.Name] = true
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": cfZone{ID: "zone-1", Name: req.Name}})
		case r.Method == http.MethodGet && r.URL.Path == "/zones/zone-1/dns_records":
			var res []cfRecord
			for _, rec := range records {
				res = append(res, rec)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true, "result": res,
				"result_info": map[string]int{"page": 1, "total_pages": 1},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone-1/dns_records":
			var req cfRecord
			_ = json.NewDecoder(r.Body).Decode(&req)
			req.ID = "rec-" + string(rune('0'+nextID))
			nextID++
			records[req.ID] = req
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": req})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/zones/zone-1/dns_records/"):
			id := strings.TrimPrefix(r.URL.Path, "/zones/zone-1/dns_records/")
			var req cfRecord
			_ = json.NewDecoder(r.Body).Decode(&req)
			req.ID = id
			records[id] = req
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": req})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/zone-1/dns_records/"):
			id := strings.TrimPrefix(r.URL.Path, "/zones/zone-1/dns_records/")
			delete(records, id)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"id": id}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p, err := Build("cloudflare", map[string]string{"api_token": "cf-tok-123", "proxied": "true"}, Options{
		BaseURL: srv.URL, HTTPClient: srv.Client(), AllowPrivateIP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := p.Validate(ctx); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if err := SyncZone(ctx, p, "example.com", nil, []dnszone.Record{
		{Name: "@", Type: "A", TTL: 300, Content: "203.0.113.10"},
		{Name: "mail", Type: "A", TTL: 300, Content: "203.0.113.10"},
		{Name: "@", Type: "MX", TTL: 3600, Priority: 10, Content: "mail.example.com"},
	}); err != nil {
		t.Fatalf("SyncZone: %v", err)
	}
	// Dual wildcard+apex DNS-01 coexistence (both TXT records remain until cleaned up).
	if err := p.PresentDNS01(ctx, "example.com", "_acme-challenge.example.com.", "val-apex"); err != nil {
		t.Fatal(err)
	}
	if err := p.PresentDNS01(ctx, "example.com", "_acme-challenge.example.com.", "val-wild"); err != nil {
		t.Fatal(err)
	}
	recs, err := p.ListRecords(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	var txtVals []string
	for _, r := range recs {
		if r.Name == "_acme-challenge" && r.Type == "TXT" {
			txtVals = append(txtVals, r.Content)
		}
	}
	slices.Sort(txtVals)
	if !slices.Equal(txtVals, []string{"val-apex", "val-wild"}) {
		t.Fatalf("expected both ACME TXT records preserved, got %v", txtVals)
	}
	// Ensure proxied is disabled for _acme-challenge TXT.
	for _, r := range records {
		if r.Type == "TXT" && r.Proxied != nil && *r.Proxied {
			t.Fatal("TXT record must never be proxied on Cloudflare")
		}
	}
	if err := p.CleanUpDNS01(ctx, "example.com", "_acme-challenge.example.com.", "val-apex"); err != nil {
		t.Fatal(err)
	}
	recs, _ = p.ListRecords(ctx, "example.com")
	if countTXT(recs, "_acme-challenge") != 1 {
		t.Fatalf("expected 1 ACME TXT after single cleanup, got %+v", recs)
	}
}

func TestRoute53SigV4AndXML(t *testing.T) {
	var mu sync.Mutex
	zones := map[string]bool{}
	rrsets := map[string][]string{} // key: name+"|"+type -> quoted values
	var lastAuth, lastAmzDate, lastHash string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuth = r.Header.Get("Authorization")
		lastAmzDate = r.Header.Get("X-Amz-Date")
		lastHash = r.Header.Get("X-Amz-Content-Sha256")
		body, _ := io.ReadAll(r.Body)
		wantSum := sha256.Sum256(body)
		if lastHash == "" || lastAmzDate == "" || !strings.HasPrefix(lastAuth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/") {
			http.Error(w, "missing sigv4", http.StatusForbidden)
			return
		}
		if lastHash != sha256Hex(body) || len(wantSum) != 32 {
			http.Error(w, "bad body hash", http.StatusForbidden)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzone":
			_, _ = w.Write([]byte(`<ListHostedZonesResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><HostedZones></HostedZones></ListHostedZonesResponse>`))
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzonebyname":
			dnsName := r.URL.Query().Get("dnsname")
			if zones[dnsName] {
				_, _ = w.Write([]byte(`<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/Z123</Id><Name>` + dnsName + `</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone></HostedZones></ListHostedZonesByNameResponse>`))
			} else {
				_, _ = w.Write([]byte(`<ListHostedZonesByNameResponse><HostedZones></HostedZones></ListHostedZonesByNameResponse>`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/2013-04-01/hostedzone":
			var req struct {
				Name string `xml:"Name"`
			}
			_ = xml.Unmarshal(body, &req)
			zones[req.Name] = true
			_, _ = w.Write([]byte(`<CreateHostedZoneResponse><HostedZone><Id>/hostedzone/Z123</Id></HostedZone></CreateHostedZoneResponse>`))
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzone/Z123":
			_, _ = w.Write([]byte(`<GetHostedZoneResponse><DelegationSet><NameServers><NameServer>ns-1.awsdns-01.org</NameServer></NameServers></DelegationSet></GetHostedZoneResponse>`))
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzone/Z123/rrset":
			var b strings.Builder
			b.WriteString(`<ListResourceRecordSetsResponse><ResourceRecordSets>`)
			for k, vals := range rrsets {
				parts := strings.SplitN(k, "|", 2)
				b.WriteString(`<ResourceRecordSet><Name>` + parts[0] + `</Name><Type>` + parts[1] + `</Type><TTL>300</TTL><ResourceRecords>`)
				for _, v := range vals {
					b.WriteString(`<ResourceRecord><Value>` + v + `</Value></ResourceRecord>`)
				}
				b.WriteString(`</ResourceRecords></ResourceRecordSet>`)
			}
			b.WriteString(`</ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>`)
			_, _ = w.Write([]byte(b.String()))
		case r.Method == http.MethodPost && r.URL.Path == "/2013-04-01/hostedzone/Z123/rrset":
			var req struct {
				Changes []struct {
					Action string   `xml:"Action"`
					RRSet  r53RRSet `xml:"ResourceRecordSet"`
				} `xml:"ChangeBatch>Changes>Change"`
			}
			_ = xml.Unmarshal(body, &req)
			for _, ch := range req.Changes {
				k := ch.RRSet.Name + "|" + ch.RRSet.Type
				if ch.Action == "DELETE" {
					delete(rrsets, k)
				} else {
					rrsets[k] = append([]string(nil), ch.RRSet.ResourceRecords.Values...)
				}
			}
			_, _ = w.Write([]byte(`<ChangeResourceRecordSetsResponse/>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p, err := Build("route53", map[string]string{
		"access_key_id":     "AKIAEXAMPLE",
		"secret_access_key": "secretKeyExample",
		"region":            "us-east-1",
	}, Options{BaseURL: srv.URL, HTTPClient: srv.Client(), AllowPrivateIP: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := p.Validate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.EnsureZone(ctx, "r53.example", nil); err != nil {
		t.Fatal(err)
	}
	if err := p.PresentDNS01(ctx, "r53.example", "_acme-challenge.r53.example.", "challenge-1"); err != nil {
		t.Fatal(err)
	}
	if err := p.PresentDNS01(ctx, "r53.example", "_acme-challenge.r53.example.", "challenge-2"); err != nil {
		t.Fatal(err)
	}
	if len(rrsets["_acme-challenge.r53.example.|TXT"]) != 2 {
		t.Fatalf("expected 2 coexisting Route53 TXT values, got %v", rrsets)
	}
	if err := p.CleanUpDNS01(ctx, "r53.example", "_acme-challenge.r53.example.", "challenge-1"); err != nil {
		t.Fatal(err)
	}
	if vals := rrsets["_acme-challenge.r53.example.|TXT"]; !slices.Equal(vals, []string{`"challenge-2"`}) {
		t.Fatalf("expected remaining challenge-2 after cleanup, got %v", vals)
	}
	ns, err := p.Nameservers(ctx, "r53.example")
	if err != nil || !slices.Equal(ns, []string{"ns-1.awsdns-01.org"}) {
		t.Fatalf("Nameservers = %v err=%v", ns, err)
	}
}

func TestDO_Hetzner_Linode_Vultr_PowerDNS_And_RFC2136(t *testing.T) {
	ctx := context.Background()

	// 1. DigitalOcean + Linode + Vultr common mock API test
	for _, provID := range []string{"digitalocean", "hetzner", "linode", "vultr", "powerdns-external"} {
		t.Run(provID, func(t *testing.T) {
			var mu sync.Mutex
			doRecs := map[int64]doRecord{}
			hzSets := map[string]hetznerRRSet{}
			linRecs := map[int64]linodeRecord{}
			vulRecs := map[string]vultrRecord{}
			pdnsSets := map[string]dnszone.PowerDNSRRSet{}
			zoneCreated := false
			idSeq := int64(10)

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch provID {
				case "digitalocean":
					if r.URL.Path == "/domains" && r.Method == http.MethodGet {
						_, _ = w.Write([]byte(`{"domains":[]}`))
					} else if r.URL.Path == "/domains/ex.test" && r.Method == http.MethodGet {
						if !zoneCreated {
							w.WriteHeader(404)
							return
						}
						_, _ = w.Write([]byte(`{"domain":{"name":"ex.test"}}`))
					} else if r.URL.Path == "/domains" && r.Method == http.MethodPost {
						zoneCreated = true
						_, _ = w.Write([]byte(`{"domain":{"name":"ex.test"}}`))
					} else if r.URL.Path == "/domains/ex.test/records" && r.Method == http.MethodGet {
						var list []doRecord
						for _, x := range doRecs {
							list = append(list, x)
						}
						_ = json.NewEncoder(w).Encode(map[string]any{"domain_records": list, "meta": map[string]int{"total": len(list)}})
					} else if r.URL.Path == "/domains/ex.test/records" && r.Method == http.MethodPost {
						var req doRecord
						_ = json.NewDecoder(r.Body).Decode(&req)
						idSeq++
						req.ID = idSeq
						doRecs[req.ID] = req
						w.WriteHeader(201)
						_ = json.NewEncoder(w).Encode(map[string]any{"domain_record": req})
					} else if strings.HasPrefix(r.URL.Path, "/domains/ex.test/records/") && r.Method == http.MethodDelete {
						var id int64
						_, _ = io.ReadAll(r.Body)
						_ = json.Unmarshal([]byte(strings.TrimPrefix(r.URL.Path, "/domains/ex.test/records/")), &id)
						delete(doRecs, id)
						w.WriteHeader(204)
					}
				case "hetzner":
					switch {
					case r.URL.Path == "/zones" && r.Method == http.MethodGet:
						var zs []hetznerZone
						if zoneCreated {
							zs = append(zs, hetznerZone{ID: 7, Name: "ex.test"})
						}
						_ = json.NewEncoder(w).Encode(map[string]any{"zones": zs})
					case r.URL.Path == "/zones" && r.Method == http.MethodPost:
						zoneCreated = true
						_ = json.NewEncoder(w).Encode(map[string]any{"zone": hetznerZone{ID: 7, Name: "ex.test"}})
					case r.URL.Path == "/zones/7/rrsets" && r.Method == http.MethodGet:
						var sets []hetznerRRSet
						for _, s := range hzSets {
							sets = append(sets, s)
						}
						_ = json.NewEncoder(w).Encode(map[string]any{"rrsets": sets})
					case r.URL.Path == "/zones/7/rrsets" && r.Method == http.MethodPost:
						var s hetznerRRSet
						_ = json.NewDecoder(r.Body).Decode(&s)
						hzSets[s.Name+"|"+s.Type] = s
						w.WriteHeader(201)
					case strings.HasSuffix(r.URL.Path, "/actions/add_records"):
						parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/zones/7/rrsets/"), "/")
						var payload struct {
							Records []struct {
								Value   string `json:"value"`
								Comment string `json:"comment,omitempty"`
							} `json:"records"`
						}
						_ = json.NewDecoder(r.Body).Decode(&payload)
						s := hzSets[parts[0]+"|"+parts[1]]
						for _, rc := range payload.Records {
							s.Records = append(s.Records, rc)
						}
						hzSets[parts[0]+"|"+parts[1]] = s
					case strings.HasPrefix(r.URL.Path, "/zones/7/rrsets/") && r.Method == http.MethodDelete:
						parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/zones/7/rrsets/"), "/")
						delete(hzSets, parts[0]+"|"+parts[1])
						w.WriteHeader(204)
					}
				case "linode":
					switch {
					case r.URL.Path == "/domains" && r.Method == http.MethodGet:
						var ds []linodeDomain
						if zoneCreated {
							ds = append(ds, linodeDomain{ID: 42, Domain: "ex.test"})
						}
						_ = json.NewEncoder(w).Encode(map[string]any{"data": ds, "pages": 1})
					case r.URL.Path == "/domains" && r.Method == http.MethodPost:
						zoneCreated = true
						_ = json.NewEncoder(w).Encode(linodeDomain{ID: 42, Domain: "ex.test"})
					case r.URL.Path == "/domains/42/records" && r.Method == http.MethodGet:
						var rs []linodeRecord
						for _, rc := range linRecs {
							rs = append(rs, rc)
						}
						_ = json.NewEncoder(w).Encode(map[string]any{"data": rs, "pages": 1})
					case r.URL.Path == "/domains/42/records" && r.Method == http.MethodPost:
						var rc linodeRecord
						_ = json.NewDecoder(r.Body).Decode(&rc)
						idSeq++
						rc.ID = idSeq
						linRecs[rc.ID] = rc
						_ = json.NewEncoder(w).Encode(rc)
					case strings.HasPrefix(r.URL.Path, "/domains/42/records/") && r.Method == http.MethodDelete:
						var id int64
						_ = json.Unmarshal([]byte(strings.TrimPrefix(r.URL.Path, "/domains/42/records/")), &id)
						delete(linRecs, id)
						w.WriteHeader(200)
					}
				case "vultr":
					switch {
					case r.URL.Path == "/domains" && r.Method == http.MethodGet:
						_, _ = w.Write([]byte(`{"domains":[]}`))
					case r.URL.Path == "/domains/ex.test" && r.Method == http.MethodGet:
						if !zoneCreated {
							w.WriteHeader(404)
							return
						}
						_, _ = w.Write([]byte(`{"domain":{"domain":"ex.test"}}`))
					case r.URL.Path == "/domains" && r.Method == http.MethodPost:
						zoneCreated = true
						_, _ = w.Write([]byte(`{"domain":{"domain":"ex.test"}}`))
					case r.URL.Path == "/domains/ex.test/records" && r.Method == http.MethodGet:
						var rs []vultrRecord
						for _, rc := range vulRecs {
							rs = append(rs, rc)
						}
						_ = json.NewEncoder(w).Encode(map[string]any{"records": rs})
					case r.URL.Path == "/domains/ex.test/records" && r.Method == http.MethodPost:
						var rc vultrRecord
						_ = json.NewDecoder(r.Body).Decode(&rc)
						idSeq++
						rc.ID = "v" + string(rune('a'+idSeq%26))
						vulRecs[rc.ID] = rc
						w.WriteHeader(201)
					case strings.HasPrefix(r.URL.Path, "/domains/ex.test/records/") && r.Method == http.MethodDelete:
						delete(vulRecs, strings.TrimPrefix(r.URL.Path, "/domains/ex.test/records/"))
						w.WriteHeader(204)
					}
				case "powerdns-external":
					switch {
					case r.URL.Path == "/api/v1/servers/localhost" && r.Method == http.MethodGet:
						_, _ = w.Write([]byte(`{"id":"localhost"}`))
					case r.URL.Path == "/api/v1/servers/localhost/zones/ex.test." && r.Method == http.MethodGet:
						if !zoneCreated {
							w.WriteHeader(404)
							return
						}
						var sets []dnszone.PowerDNSRRSet
						for _, s := range pdnsSets {
							sets = append(sets, s)
						}
						_ = json.NewEncoder(w).Encode(dnszone.PowerDNSZone{Name: "ex.test.", Nameservers: []string{"ns1.ex.test."}, RRSets: sets})
					case r.URL.Path == "/api/v1/servers/localhost/zones" && r.Method == http.MethodPost:
						zoneCreated = true
						w.WriteHeader(201)
					case r.URL.Path == "/api/v1/servers/localhost/zones/ex.test." && r.Method == http.MethodPatch:
						var patch struct {
							RRSets []dnszone.PowerDNSRRSet `json:"rrsets"`
						}
						_ = json.NewDecoder(r.Body).Decode(&patch)
						for _, s := range patch.RRSets {
							k := s.Name + "|" + s.Type
							if s.ChangeType == "DELETE" {
								delete(pdnsSets, k)
							} else {
								pdnsSets[k] = s
							}
						}
						w.WriteHeader(204)
					}
				}
			}))
			defer srv.Close()

			creds := map[string]string{"api_token": "tok-test"}
			switch provID {
			case "vultr":
				creds = map[string]string{"api_key": "vultr-key-test"}
			case "powerdns-external":
				creds = map[string]string{"api_url": "https://ns.example.com:8081", "api_key": "pdns-key"}
			}
			p, err := Build(provID, creds, Options{BaseURL: srv.URL, HTTPClient: srv.Client(), AllowPrivateIP: true})
			if err != nil {
				t.Fatalf("Build(%s): %v", provID, err)
			}
			if err := p.Validate(ctx); err != nil {
				t.Fatalf("Validate(%s): %v", provID, err)
			}
			if err := p.EnsureZone(ctx, "ex.test", nil); err != nil {
				t.Fatalf("EnsureZone(%s): %v", provID, err)
			}
			legoP, err := AsLegoProvider(p, "ex.test")
			if err != nil {
				t.Fatal(err)
			}
			if err := legoP.Present("ex.test", "tok", "key-auth-abc"); err != nil {
				t.Fatalf("Present(%s): %v", provID, err)
			}
			recs, err := p.ListRecords(ctx, "ex.test")
			if err != nil || countTXT(recs, "_acme-challenge") != 1 {
				t.Fatalf("ListRecords(%s) = %+v err=%v", provID, recs, err)
			}
			if err := legoP.CleanUp("ex.test", "tok", "key-auth-abc"); err != nil {
				t.Fatalf("CleanUp(%s): %v", provID, err)
			}
			recs, _ = p.ListRecords(ctx, "ex.test")
			if countTXT(recs, "_acme-challenge") != 0 {
				t.Fatalf("expected cleanup on %s, still have %+v", provID, recs)
			}
		})
	}

	// 2. RFC 2136 TSIG live loopback DNS test
	t.Run("rfc2136", func(t *testing.T) {
		pc, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()

		tsigSecret := base64.StdEncoding.EncodeToString([]byte("ultrapanel-tsig-test-secret-32b!"))
		var seenUpdates []string
		handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			if ts := r.IsTsig(); ts != nil {
				resp.SetTsig(ts.Hdr.Name, dns.HmacSHA256, 300, int64(ts.TimeSigned))
			}
			if r.Opcode == dns.OpcodeUpdate {
				for _, rr := range r.Ns {
					seenUpdates = append(seenUpdates, rr.String())
				}
			}
			_ = w.WriteMsg(resp)
		})
		ds := &dns.Server{
			Listener:      pc,
			Handler:       handler,
			TsigSecret:    map[string]string{"up-key.": tsigSecret},
			MsgAcceptFunc: func(_ dns.Header) dns.MsgAcceptAction { return dns.MsgAccept },
		}
		started := make(chan struct{})
		ds.NotifyStartedFunc = func() { close(started) }
		go func() { _ = ds.ActivateAndServe() }()
		defer func() { _ = ds.Shutdown() }()
		<-started

		p, err := Build("rfc2136", map[string]string{
			"server":        pc.Addr().String(),
			"tsig_key_name": "up-key",
			"tsig_secret":   tsigSecret,
			"tsig_algo":     "hmac-sha256",
		}, Options{AllowPrivateIP: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Validate(ctx); err != nil {
			t.Fatalf("RFC2136 Validate: %v", err)
		}
		if err := p.PresentDNS01(ctx, "example.org", "_acme-challenge.example.org.", "rfc2136-val"); err != nil {
			t.Fatalf("RFC2136 PresentDNS01: %v", err)
		}
		if err := p.CleanUpDNS01(ctx, "example.org", "_acme-challenge.example.org.", "rfc2136-val"); err != nil {
			t.Fatalf("RFC2136 CleanUpDNS01: %v", err)
		}
		if len(seenUpdates) != 2 {
			t.Fatalf("expected 2 signed RFC2136 update messages, got %v", seenUpdates)
		}
	})
}

func countTXT(recs []dnszone.Record, name string) int {
	n := 0
	for _, r := range recs {
		if r.Name == name && r.Type == "TXT" {
			n++
		}
	}
	return n
}
