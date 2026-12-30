// Package netguard enforces outbound SSRF protections for control-plane HTTP and TCP dialers.
package netguard

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// ErrBlockedAddress is returned when an outbound connection targets a non-public IP.
var ErrBlockedAddress = errors.New("outbound connection to non-public IP address is blocked")

// IsPublicIP reports whether ip is a routable public unicast IP (rejecting loopback,
// RFC1918 private, CGNAT 100.64.0.0/10, link-local/metadata, unspecified, and multicast).
func IsPublicIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if ip.Is4() {
		b := ip.As4()
		// RFC 6598 CGNAT 100.64.0.0/10
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return false
		}
		// 0.0.0.0/8, 192.0.2.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24
		if b[0] == 0 || (b[0] == 198 && (b[1] == 18 || b[1] == 19)) {
			return false
		}
	}
	return true
}

// ValidatePublicURL validates that rawURL uses HTTPS (or HTTP only when allowHTTP is true)
// and does not embed a non-public literal IP host.
func ValidatePublicURL(rawURL string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return nil, errors.New("invalid URL")
	}
	if u.User != nil {
		return nil, errors.New("URL credentials are not allowed")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowHTTP {
			return nil, errors.New("URL must use https://")
		}
	default:
		return nil, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	h := u.Hostname()
	if h == "" {
		return nil, errors.New("URL host is required")
	}
	lh := strings.ToLower(h)
	if lh == "localhost" || strings.HasSuffix(lh, ".localhost") {
		return nil, ErrBlockedAddress
	}
	if ip, err := netip.ParseAddr(h); err == nil && !IsPublicIP(ip) {
		return nil, ErrBlockedAddress
	}
	return u, nil
}

// ValidatePublicHost rejects localhost and non-public literal IPs for TCP targets (SMTP/SFTP).
func ValidatePublicHost(host string) error {
	h := strings.TrimSpace(host)
	if h == "" || strings.ContainsAny(h, "/\\\r\n\x00 @?") {
		return errors.New("invalid host")
	}
	lh := strings.ToLower(h)
	if lh == "localhost" || strings.HasSuffix(lh, ".localhost") {
		return ErrBlockedAddress
	}
	if ip, err := netip.ParseAddr(h); err == nil && !IsPublicIP(ip) {
		return ErrBlockedAddress
	}
	return nil
}

// PublicDialer returns a net.Dialer that rejects non-public IPs at connect(2) time,
// neutralizing DNS rebinding and IPv4-mapped IPv6 bypasses.
func PublicDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(host)
			if err != nil || !IsPublicIP(ip) {
				return ErrBlockedAddress
			}
			return nil
		},
	}
}

// NewPublicHTTPClient constructs an http.Client that refuses non-public IPs and disables redirects.
func NewPublicHTTPClient(timeout time.Duration) *http.Client {
	dialer := PublicDialer(5 * time.Second)
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			TLSHandshakeTimeout: 5 * time.Second,
			ForceAttemptHTTP2:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
