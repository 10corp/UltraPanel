package netguard

import (
	"net/netip"
	"testing"
)

func TestIsPublicIPAndValidatePublicURL(t *testing.T) {
	blockedIPs := []string{
		"127.0.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0",
		"10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "::ffff:169.254.169.254",
		"100.64.0.1", "224.0.0.1", "198.18.0.1",
	}
	for _, s := range blockedIPs {
		ip := netip.MustParseAddr(s)
		if IsPublicIP(ip) {
			t.Fatalf("expected %s to be blocked", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		ip := netip.MustParseAddr(s)
		if !IsPublicIP(ip) {
			t.Fatalf("expected %s to be allowed", s)
		}
	}

	badURLs := []string{
		"http://example.com/hook",
		"https://127.0.0.1:2019/config/",
		"https://169.254.169.254/latest/meta-data/",
		"https://localhost:8090/",
		"https://sub.localhost/",
		"https://[::ffff:127.0.0.1]/",
		"https://user:pass@example.com/hook",
		"file:///etc/passwd",
		"ftp://example.com/",
	}
	for _, u := range badURLs {
		if _, err := ValidatePublicURL(u, false); err == nil {
			t.Fatalf("expected URL %q to be rejected", u)
		}
	}
	if _, err := ValidatePublicURL("https://hooks.example.com/notify", false); err != nil {
		t.Fatalf("expected valid public HTTPS URL to pass: %v", err)
	}
	for _, h := range []string{"127.0.0.1", "localhost", "169.254.169.254", "10.0.0.5", "evil.com/path"} {
		if err := ValidatePublicHost(h); err == nil {
			t.Fatalf("expected host %q to be rejected", h)
		}
	}
	if err := ValidatePublicHost("smtp.example.com"); err != nil {
		t.Fatalf("expected smtp.example.com to pass: %v", err)
	}
}
