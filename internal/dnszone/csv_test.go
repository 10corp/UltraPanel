package dnszone

import (
	"strings"
	"testing"
)

func TestCSVRoundTripAndVariants(t *testing.T) {
	in := []Record{
		{Name: "@", Type: "NS", TTL: 3600, Content: "ns1.host.net", Comment: "Primary"},
		{Name: "@", Type: "A", TTL: 300, Content: "192.0.2.10"},
		{Name: "@", Type: "MX", TTL: 3600, Priority: 10, Content: "mail.example.com"},
		{Name: "www", Type: "CNAME", TTL: 3600, Content: "example.com"},
		{Name: "_dmarc", Type: "TXT", TTL: 3600, Content: "v=DMARC1; p=quarantine; rua=mailto:d@example.com", Comment: "DMARC policy"},
	}

	rawCSV, err := RenderCSV(in)
	if err != nil {
		t.Fatalf("RenderCSV: %v", err)
	}
	if !strings.HasPrefix(string(rawCSV), "name,type,content,ttl,priority,comment\n") {
		t.Fatalf("unexpected CSV header:\n%s", string(rawCSV))
	}

	parsed, err := ParseCSVZone("example.com", string(rawCSV))
	if err != nil {
		t.Fatalf("ParseCSVZone round-trip: %v", err)
	}
	if len(parsed) != len(in) || parsed[0].Comment != "Primary" || parsed[2].Priority != 10 || parsed[4].Content != in[4].Content {
		t.Fatalf("unexpected round-trip records: %+v", parsed)
	}

	// Cloudflare-style / API-dumped CSV with proxied extra column, "auto" TTL, and header ordering Type,Name,Content,TTL,Proxied,Comment.
	cfVariant := strings.Join([]string{
		"\ufeffType,Name,Content,TTL,Proxied,Comment",
		"NS,example.com.,ns1.host.net.,3600,false,Nameserver",
		"A,example.com.,203.0.113.20,auto,true,Origin IP",
		"MX,example.com.,15 mail.example.com.,3600,false,",
		"TXT,_acme-challenge,\"token,with,commas\",120,false,ACME",
	}, "\n")
	parsedCF, err := ParseCSVZone("example.com", cfVariant)
	if err != nil {
		t.Fatalf("ParseCSVZone variant: %v", err)
	}
	if len(parsedCF) != 4 || parsedCF[1].TTL != 3600 || parsedCF[2].Priority != 15 || parsedCF[3].Content != "token,with,commas" {
		t.Fatalf("unexpected variant parsed: %+v", parsedCF)
	}

	// Headerless Type,Name,Content,TTL also parses cleanly.
	headerless := "NS,@,ns1.host.net,3600\nA,home,198.51.100.5,60\n"
	if recs, err := ParseCSVZone("example.com", headerless); err != nil || len(recs) != 2 || recs[1].Name != "home" {
		t.Fatalf("headerless ParseCSVZone failed: recs=%+v err=%v", recs, err)
	}
}
