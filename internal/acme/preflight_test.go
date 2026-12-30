package acme

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

type stubResolver struct {
	records map[string][]net.IPAddr
	err     error
}

func (r stubResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.records[host], nil
}

func TestCheckDNSPreflight(t *testing.T) {
	nodeIP := net.ParseIP("203.0.113.10")
	otherIP := net.ParseIP("198.51.100.7")
	ctx := context.Background()

	// 1. Matching A record passes HTTP-01 pre-flight.
	err := CheckDNS(ctx, []string{"example.com", "www.example.com"}, PreflightOptions{
		NodeIPs: []net.IP{nodeIP},
		Resolver: stubResolver{records: map[string][]net.IPAddr{
			"example.com":     {{IP: nodeIP}},
			"www.example.com": {{IP: otherIP}, {IP: nodeIP}},
		}},
	})
	if err != nil {
		t.Fatalf("expected matching DNS to pass, got %v", err)
	}

	// 2. Wrong IP fails closed with ErrDNSNotReady.
	err = CheckDNS(ctx, []string{"example.com"}, PreflightOptions{
		NodeIPs:  []net.IP{nodeIP},
		Resolver: stubResolver{records: map[string][]net.IPAddr{"example.com": {{IP: otherIP}}}},
	})
	if !errors.Is(err, ErrDNSNotReady) || !strings.Contains(err.Error(), "198.51.100.7") {
		t.Fatalf("expected ErrDNSNotReady with resolved IP, got %v", err)
	}

	// 3. Lookup failure fails closed with ErrDNSNotReady.
	err = CheckDNS(ctx, []string{"example.com"}, PreflightOptions{
		NodeIPs:  []net.IP{nodeIP},
		Resolver: stubResolver{err: errors.New("no such host")},
	})
	if !errors.Is(err, ErrDNSNotReady) {
		t.Fatalf("expected ErrDNSNotReady on lookup error, got %v", err)
	}

	// 4. Empty records fail closed with ErrDNSNotReady.
	err = CheckDNS(ctx, []string{"example.com"}, PreflightOptions{
		NodeIPs:  []net.IP{nodeIP},
		Resolver: stubResolver{records: map[string][]net.IPAddr{}},
	})
	if !errors.Is(err, ErrDNSNotReady) {
		t.Fatalf("expected ErrDNSNotReady on empty records, got %v", err)
	}

	// 5. Wildcard SAN requires active DNS-01 zone/provider.
	err = CheckDNS(ctx, []string{"*.example.com"}, PreflightOptions{
		NodeIPs:  []net.IP{nodeIP},
		Resolver: stubResolver{},
	})
	if !errors.Is(err, ErrDNSNotReady) {
		t.Fatalf("expected wildcard without DNS-01 zone to return ErrDNSNotReady, got %v", err)
	}
	err = CheckDNS(ctx, []string{"*.example.com", "example.com"}, PreflightOptions{
		NodeIPs:      []net.IP{nodeIP},
		HasDNS01Zone: func(domain string) bool { return domain == "example.com" },
		Resolver:     stubResolver{records: map[string][]net.IPAddr{"example.com": {{IP: nodeIP}}}},
	})
	if err != nil {
		t.Fatalf("expected wildcard with active DNS-01 zone to pass, got %v", err)
	}
}

func TestProxyAndInternalIPDetection(t *testing.T) {
	ctx := context.Background()
	nodeIP := net.ParseIP("203.0.113.10")
	otherIP := net.ParseIP("198.51.100.7")
	cfIP := net.ParseIP("104.21.18.42")
	cfIPv6 := net.ParseIP("2606:4700:3031::ac43:c122")
	privateIP := net.ParseIP("10.20.0.15")
	cgnatIP := net.ParseIP("100.64.12.5")

	// 1. Cloudflare proxied A / AAAA auto-disables verify_ip.
	res, err := AnalyzeDNS(ctx, []string{"cf.example.com"}, PreflightOptions{
		NodeIPs:  []net.IP{nodeIP},
		Resolver: stubResolver{records: map[string][]net.IPAddr{"cf.example.com": {{IP: cfIP}, {IP: cfIPv6}}}},
	})
	if err != nil || !res.SkippedIPCheck {
		t.Fatalf("expected Cloudflare proxy IP to skip IP precheck, got res=%+v err=%v", res, err)
	}

	// 2. Internal resolved IP (RFC1918 / CGNAT / split-DNS / tunnel) sets verify_ip = false.
	for _, internal := range []net.IP{privateIP, cgnatIP, net.ParseIP("127.0.0.1"), net.ParseIP("fc00::1")} {
		res, err := AnalyzeDNS(ctx, []string{"int.example.com"}, PreflightOptions{
			NodeIPs:  []net.IP{nodeIP},
			Resolver: stubResolver{records: map[string][]net.IPAddr{"int.example.com": {{IP: internal}}}},
		})
		if err != nil || !res.SkippedIPCheck {
			t.Fatalf("expected internal IP %s to skip IP precheck, got res=%+v err=%v", internal, res, err)
		}
	}

	// 3. Internal/NAT NodeIP bypasses strict IP check when DNS points to public proxy/LB IP.
	res, err = AnalyzeDNS(ctx, []string{"nat.example.com"}, PreflightOptions{
		NodeIPs:  []net.IP{privateIP},
		Resolver: stubResolver{records: map[string][]net.IPAddr{"nat.example.com": {{IP: otherIP}}}},
	})
	if err != nil || !res.SkippedIPCheck {
		t.Fatalf("expected internal NodeIP to skip IP precheck, got res=%+v err=%v", res, err)
	}

	// 4. ProxiedDNSProvider flag disables strict IP check even for unknown CDN proxy IPs.
	res, err = AnalyzeDNS(ctx, []string{"cdn.example.com"}, PreflightOptions{
		NodeIPs:            []net.IP{nodeIP},
		ProxiedDNSProvider: true,
		Resolver:           stubResolver{records: map[string][]net.IPAddr{"cdn.example.com": {{IP: otherIP}}}},
	})
	if err != nil || !res.SkippedIPCheck {
		t.Fatalf("expected ProxiedDNSProvider=true to skip IP precheck, got res=%+v err=%v", res, err)
	}

	// 5. Explicit VerifyIP=false disables IP check per site, while still requiring DNS resolution to succeed.
	verifyFalse := false
	res, err = AnalyzeDNS(ctx, []string{"manual.example.com"}, PreflightOptions{
		NodeIPs:  []net.IP{nodeIP},
		VerifyIP: &verifyFalse,
		Resolver: stubResolver{records: map[string][]net.IPAddr{"manual.example.com": {{IP: otherIP}}}},
	})
	if err != nil || !res.SkippedIPCheck {
		t.Fatalf("expected VerifyIP=false to skip IP precheck, got res=%+v err=%v", res, err)
	}
}

func TestParseNodeIPsAndStagingConst(t *testing.T) {
	ips := ParseNodeIPs("203.0.113.10, 2001:db8::1 invalid")
	if len(ips) != 2 || ips[0].String() != "203.0.113.10" || ips[1].String() != "2001:db8::1" {
		t.Fatalf("unexpected parsed node IPs: %v", ips)
	}
	if !strings.Contains(LetsEncryptStaging, "staging") {
		t.Fatalf("unexpected LetsEncryptStaging URL: %q", LetsEncryptStaging)
	}
}
