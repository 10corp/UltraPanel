package dnszone

import (
	"strings"
	"testing"
)

func TestExpandTemplateAndClusterConf(t *testing.T) {
	tmpl := []Record{
		{Name: "@", Type: "A", TTL: 3600, Content: "{server_ip}"},
		{Name: "www", Type: "CNAME", TTL: 3600, Content: "{domain}."},
		{Name: "@", Type: "NS", TTL: 3600, Content: "{ns1}"},
		{Name: "@", Type: "NS", TTL: 3600, Content: "{ns2}"},
	}
	out, err := ExpandTemplate("example.com", tmpl, TemplateVars{
		Domain:     "example.com",
		Nameserver: [4]string{"ns1.host.example", "ns2.host.example"},
		IPv4:       "203.0.113.10",
		RPEmail:    "hostmaster.host.example",
	})
	if err != nil {
		t.Fatalf("ExpandTemplate: %v", err)
	}
	if len(out) != 4 || out[0].Content != "203.0.113.10" || out[1].Content != "example.com" {
		t.Fatalf("unexpected expanded template records: %+v", out)
	}

	peers := []ClusterPeer{
		{ID: "p1", Name: "ns2-eu", IPv4: "198.51.100.2", Port: 53, TSIGName: "axfr-ns2", Enabled: true},
	}
	if err := ValidateClusterPeer(peers[0]); err != nil {
		t.Fatalf("ValidateClusterPeer: %v", err)
	}
	conf := string(RenderClusterConf(peers))
	if !strings.Contains(conf, "198.51.100.2;") || !strings.Contains(conf, "ultrapanel-secondaries") {
		t.Fatalf("unexpected cluster conf:\n%s", conf)
	}
	if err := ValidateClusterPeer(ClusterPeer{Name: "bad", IPv4: "not-ip", Port: 53}); err == nil {
		t.Fatal("expected invalid peer IPv4 rejected")
	}
}
