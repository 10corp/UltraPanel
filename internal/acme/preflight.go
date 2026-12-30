package acme

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// ErrDNSNotReady is returned by CheckDNS when a domain's DNS does not yet point to this
// node (HTTP-01) or lacks an active DNS-01 zone/provider (wildcard SANs).
var ErrDNSNotReady = errors.New("acme: DNS not ready for validation")

// DNSResolver abstracts IP lookup for unit testing.
type DNSResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// PreflightOptions configures AutoSSL DNS pre-flight checks before calling the CA.
type PreflightOptions struct {
	NodeIPs            []net.IP
	HasDNS01Zone       func(domain string) bool
	Resolver           DNSResolver
	VerifyIP           *bool // nil = auto-detect; explicit false disables IP equality check
	ProxiedDNSProvider bool  // true when site DNS provider proxies traffic (e.g. Cloudflare orange-cloud)
}

// PreflightResult summarizes the DNS resolution and IP pre-check disposition.
type PreflightResult struct {
	SkippedIPCheck bool
	SkipReason     string
	ResolvedIPs    []string
}

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	cloudflareCIDRs = mustParsePrefixes([]string{
		// Cloudflare IPv4 published ranges
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"190.93.240.0/20",
		"188.114.96.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
		"162.158.0.0/15",
		"104.16.0.0/13",
		"172.64.0.0/13",
		"131.0.72.0/22",
		// Cloudflare IPv6 published ranges
		"2400:cb00::/32",
		"2606:4700::/32",
		"2803:f800::/32",
		"2405:b500::/32",
		"2405:8100::/32",
		"2a06:98c0::/29",
		"2c0f:f248::/32",
	})
)

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func toNetipAddr(ip net.IP) (netip.Addr, bool) {
	if ip == nil {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// IsInternalIP reports whether ip is private (RFC1918/ULA), CGNAT (100.64.0.0/10),
// loopback, link-local, or unspecified.
func IsInternalIP(ip net.IP) bool {
	addr, ok := toNetipAddr(ip)
	if !ok {
		return false
	}
	return addr.IsPrivate() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() ||
		cgnatPrefix.Contains(addr)
}

// IsProxiedIP reports whether ip belongs to a known reverse-proxy/CDN edge network
// (such as Cloudflare) where HTTP-01 reaches this origin via proxy rather than direct DNS IP match.
func IsProxiedIP(ip net.IP) bool {
	addr, ok := toNetipAddr(ip)
	if !ok {
		return false
	}
	for _, pfx := range cloudflareCIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// ShouldVerifyIP evaluates whether strict node IP matching ($verify_ip) should run for resolved A/AAAA IPs.
// Returns (false, reason) when disabled explicitly, behind a proxied provider (Cloudflare), or on internal/NAT IPs.
func ShouldVerifyIP(resolved []net.IPAddr, opt PreflightOptions) (verifyIP bool, reason string) {
	if opt.VerifyIP != nil && !*opt.VerifyIP {
		return false, "verify_ip disabled per site configuration"
	}
	if opt.ProxiedDNSProvider {
		return false, "proxied DNS provider active"
	}
	if len(opt.NodeIPs) > 0 {
		allInternal := true
		for _, ip := range opt.NodeIPs {
			if !IsInternalIP(ip) {
				allInternal = false
				break
			}
		}
		if allInternal {
			return false, fmt.Sprintf("all node IPs are internal/NAT (%s)", opt.NodeIPs[0])
		}
	}
	for _, a := range resolved {
		if IsInternalIP(a.IP) {
			return false, fmt.Sprintf("resolved address %s is internal", a.IP)
		}
		if IsProxiedIP(a.IP) {
			return false, fmt.Sprintf("resolved address %s matches CDN/proxy network", a.IP)
		}
	}
	return true, ""
}

// AnalyzeDNS runs pre-flight DNS verification and reports whether IP pre-check was skipped.
func AnalyzeDNS(ctx context.Context, sans []string, opt PreflightOptions) (PreflightResult, error) {
	var resOut PreflightResult
	if len(sans) == 0 {
		return resOut, fmt.Errorf("%w: no domain names requested", ErrDNSNotReady)
	}
	res := opt.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	checked := 0
	for _, raw := range sans {
		name := strings.TrimSpace(strings.ToLower(strings.TrimSuffix(raw, ".")))
		if name == "" {
			continue
		}
		checked++
		if strings.HasPrefix(name, "*.") {
			base := strings.TrimPrefix(name, "*.")
			if opt.HasDNS01Zone == nil || !opt.HasDNS01Zone(base) {
				return resOut, fmt.Errorf("%w: wildcard %s requires an active DNS-01 zone/provider for %s", ErrDNSNotReady, name, base)
			}
			continue
		}
		addrs, err := res.LookupIPAddr(ctx, name)
		if err != nil {
			return resOut, fmt.Errorf("%w: lookup %s failed: %v", ErrDNSNotReady, name, err)
		}
		if len(addrs) == 0 {
			return resOut, fmt.Errorf("%w: %s has no A/AAAA records", ErrDNSNotReady, name)
		}
		resolved := make([]string, 0, len(addrs))
		for _, a := range addrs {
			resolved = append(resolved, a.IP.String())
			resOut.ResolvedIPs = append(resOut.ResolvedIPs, a.IP.String())
		}
		if len(opt.NodeIPs) == 0 {
			resOut.SkippedIPCheck = true
			if resOut.SkipReason == "" {
				resOut.SkipReason = "no node IPs configured"
			}
			continue
		}
		verifyIP, skipReason := ShouldVerifyIP(addrs, opt)
		if !verifyIP {
			resOut.SkippedIPCheck = true
			if resOut.SkipReason == "" {
				resOut.SkipReason = skipReason
			}
			continue
		}
		matched := false
		for _, a := range addrs {
			if slices.ContainsFunc(opt.NodeIPs, func(expected net.IP) bool { return expected != nil && expected.Equal(a.IP) }) {
				matched = true
				break
			}
		}
		if !matched {
			expected := make([]string, 0, len(opt.NodeIPs))
			for _, ip := range opt.NodeIPs {
				if ip != nil {
					expected = append(expected, ip.String())
				}
			}
			return resOut, fmt.Errorf("%w: %s resolves to %s, expected node IP %s",
				ErrDNSNotReady, name, strings.Join(resolved, ", "), strings.Join(expected, ", "))
		}
	}
	if checked == 0 {
		return resOut, fmt.Errorf("%w: no domain names requested", ErrDNSNotReady)
	}
	return resOut, nil
}

// CheckDNS verifies every SAN is ready for validation before sending an order to Let's Encrypt:
//   - Wildcard SANs (*.domain) require an active DNS-01 zone/provider.
//   - Standard SANs must resolve via DNS; unless IP verification is skipped ($verify_ip = false due
//     to proxied CDN/Cloudflare IPs, internal/NAT addresses, or per-site override), at least one
//     resolved A/AAAA address must match this node.
func CheckDNS(ctx context.Context, sans []string, opt PreflightOptions) error {
	_, err := AnalyzeDNS(ctx, sans, opt)
	return err
}

// ParseNodeIPs parses comma/whitespace-separated IP strings into net.IP values.
func ParseNodeIPs(raw string) []net.IP {
	var out []net.IP
	for _, f := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		if ip := net.ParseIP(strings.TrimSpace(f)); ip != nil {
			out = append(out, ip)
		}
	}
	return out
}
