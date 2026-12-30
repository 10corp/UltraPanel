package dnszone

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestJSONRoundTripAndCloudflarePowerDNSFormats(t *testing.T) {
	in := []Record{
		{Name: "@", Type: "NS", TTL: 3600, Content: "ns1.host.net"},
		{Name: "@", Type: "A", TTL: 300, Content: "192.0.2.10", Comment: "Edge apex"},
		{Name: "@", Type: "MX", TTL: 3600, Priority: 10, Content: "mail.example.com"},
		{Name: "www", Type: "CNAME", TTL: 3600, Content: "example.com"},
	}

	raw, err := RenderJSON("example.com", 2026122401, in)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	parsed, err := ParseJSONZone("example.com", string(raw))
	if err != nil {
		t.Fatalf("ParseJSONZone round-trip: %v", err)
	}
	if len(parsed) != len(in) || parsed[1].Comment != "Edge apex" || parsed[2].Priority != 10 {
		t.Fatalf("unexpected JSON round-trip: %+v", parsed)
	}

	// Cloudflare API v4 export with ttl=1 ("Auto") and extra fields ignored safely.
	cfAPI := `{
	  "success": true,
	  "result": [
	    {"name":"example.com","type":"NS","content":"ns1.cloudflare.com","ttl":1,"proxied":false},
	    {"name":"example.com","type":"A","content":"203.0.113.50","ttl":1,"proxied":true,"comment":"CF origin"}
	  ]
	}`
	cfRecs, err := ParseJSONZone("example.com", cfAPI)
	if err != nil || len(cfRecs) != 2 || cfRecs[1].TTL != 3600 || cfRecs[1].Comment != "CF origin" {
		t.Fatalf("Cloudflare JSON parse failed: recs=%+v err=%v", cfRecs, err)
	}

	// PowerDNS rrsets export round-trip cleanly.
	pdns := BuildPowerDNSZone("example.com", 2026122402, in)
	pdnsRecs, err := ParseJSONZone("example.com", string(mustMarshal(t, pdns)))
	if err != nil || len(pdnsRecs) != len(in) || pdnsRecs[1].Comment != "Edge apex" {
		t.Fatalf("PowerDNS JSON parse failed: recs=%+v err=%v", pdnsRecs, err)
	}

	// Cloudflare BIND export with TTL=1 ("Auto") and cf_tags comment.
	cfBIND := "$ORIGIN example.com.\n@ 1 IN NS ns1.host.net.\n@ 1 IN A 203.0.113.50 ; cf_tags=cf-proxied:true\n"
	bindRecs, err := ParseBINDZone("example.com", cfBIND)
	if err != nil || len(bindRecs) != 2 || bindRecs[1].TTL != 3600 || !strings.Contains(bindRecs[1].Comment, "cf-proxied") {
		t.Fatalf("Cloudflare BIND TTL=1 parse failed: recs=%+v err=%v", bindRecs, err)
	}

	// Cloudflare BIND export WITHOUT @ NS lines preserves fallbackNS and merges cleanly without duplicating existing records.
	cfNoNS := "\ufeff;; Exported from Cloudflare\n$ORIGIN example.com.\n@ 1 IN A 203.0.113.50\nblog 1 IN CNAME edge.example.net.\n"
	fallback := []Record{{Name: "@", Type: "NS", TTL: 3600, Content: "ns1.host.net"}}
	parsedNoNS, err := ParseBINDZoneWithFallbackNS("example.com", cfNoNS, fallback)
	if err != nil || len(parsedNoNS) != 3 || parsedNoNS[0].Type != "NS" {
		t.Fatalf("ParseBINDZoneWithFallbackNS failed: recs=%+v err=%v", parsedNoNS, err)
	}
	existing := []Record{
		{Name: "@", Type: "NS", TTL: 3600, Content: "ns1.host.net"},
		{Name: "@", Type: "A", TTL: 3600, Content: "203.0.113.50"},
		{Name: "mail", Type: "A", TTL: 3600, Content: "198.51.100.2"},
	}
	merged, added, skipped, err := MergeRecords("example.com", existing, parsedNoNS)
	if err != nil || len(added) != 1 || added[0].Name != "blog" || skipped != 2 || len(merged) != 4 {
		t.Fatalf("MergeRecords failed: merged=%d added=%+v skipped=%d err=%v", len(merged), added, skipped, err)
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
