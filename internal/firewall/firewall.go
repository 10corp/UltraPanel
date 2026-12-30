// Package firewall manages UltraPanel's native L3/L4 nftables firewall rulesets
// (port allow/deny, IP/CIDR allow/deny, rate limiting) and CrowdSec LAPI/cscli decisions
// with zero shell invocation (strict os/exec argv and atomic nft -c -f verification).
package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	ActionAllow     = "allow"
	ActionDeny      = "deny"
	ActionRateLimit = "ratelimit"

	DirIn  = "in"
	DirOut = "out"

	ProtoTCP = "tcp"
	ProtoUDP = "udp"
	ProtoAny = "any"
)

// DefaultServicePort describes a standard UltraPanel network port assignment.
type DefaultServicePort struct {
	Service string
	Port    int
	Proto   string
	Purpose string
	Blocked bool
}

// DefaultPortMatrix returns UltraPanel's canonical service port layout, including
// mandatory blocks on legacy SMTP ports 25 and 26.
func DefaultPortMatrix() []DefaultServicePort {
	return []DefaultServicePort{
		{Service: "Client Panel HTTP", Port: 2082, Proto: ProtoTCP, Purpose: "Redirects to Client Panel HTTPS (2083)"},
		{Service: "Client Panel HTTPS", Port: 2083, Proto: ProtoTCP, Purpose: "Customer control panel (/my)"},
		{Service: "Admin Panel HTTP", Port: 2086, Proto: ProtoTCP, Purpose: "Redirects to Admin Panel HTTPS (2087)"},
		{Service: "Admin Panel HTTPS", Port: 2087, Proto: ProtoTCP, Purpose: "Admin & Reseller control panel"},
		{Service: "Webmail HTTP", Port: 2095, Proto: ProtoTCP, Purpose: "Redirects to Webmail HTTPS (2096)"},
		{Service: "Webmail HTTPS", Port: 2096, Proto: ProtoTCP, Purpose: "Roundcube Webmail"},
		{Service: "IMAP", Port: 143, Proto: ProtoTCP, Purpose: "Incoming mail (STARTTLS, syncs across devices)"},
		{Service: "IMAPS", Port: 993, Proto: ProtoTCP, Purpose: "Incoming mail over TLS (syncs across devices)"},
		{Service: "POP3", Port: 110, Proto: ProtoTCP, Purpose: "Incoming mail (STARTTLS, downloads locally)"},
		{Service: "POP3S", Port: 995, Proto: ProtoTCP, Purpose: "Incoming mail over TLS (downloads locally)"},
		{Service: "SMTPS", Port: 465, Proto: ProtoTCP, Purpose: "Outgoing mail (implicit TLS)"},
		{Service: "SMTP Submission", Port: 587, Proto: ProtoTCP, Purpose: "Outgoing mail (STARTTLS)"},
		{Service: "SMTP Legacy 25", Port: 25, Proto: ProtoTCP, Purpose: "Always blocked inbound & outbound", Blocked: true},
		{Service: "SMTP Alternate 26", Port: 26, Proto: ProtoTCP, Purpose: "Always blocked inbound & outbound", Blocked: true},
		{Service: "Web HTTP", Port: 80, Proto: ProtoTCP, Purpose: "Standard website HTTP traffic & ACME HTTP-01"},
		{Service: "Web HTTPS", Port: 443, Proto: ProtoTCP, Purpose: "Standard website HTTPS traffic"},
		{Service: "Web HTTP/3", Port: 443, Proto: ProtoUDP, Purpose: "Standard website QUIC/HTTP/3 traffic"},
		{Service: "SSH / SFTP", Port: 22, Proto: ProtoTCP, Purpose: "Server terminal access & chrooted SFTP"},
		{Service: "DNS TCP", Port: 53, Proto: ProtoTCP, Purpose: "Authoritative domain name resolution & AXFR"},
		{Service: "DNS UDP", Port: 53, Proto: ProtoUDP, Purpose: "Authoritative domain name resolution"},
		{Service: "MySQL", Port: 3306, Proto: ProtoTCP, Purpose: "Percona Server for MySQL 9.7 LTS"},
	}
}

// DefaultServiceRules converts DefaultPortMatrix into baseline nftables filter rules.
func DefaultServiceRules() []Rule {
	matrix := DefaultPortMatrix()
	out := make([]Rule, 0, len(matrix)+2)
	for _, p := range matrix {
		portStr := strconv.Itoa(p.Port)
		if p.Blocked {
			out = append(out,
				Rule{ID: "default-block-in-" + portStr, Comment: p.Service, Direction: DirIn, Action: ActionDeny, Proto: p.Proto, PortSpec: portStr, Enabled: true},
				Rule{ID: "default-block-out-" + portStr, Comment: p.Service, Direction: DirOut, Action: ActionDeny, Proto: p.Proto, PortSpec: portStr, Enabled: true},
			)
			continue
		}
		out = append(out, Rule{
			ID: "default-allow-" + p.Proto + "-" + portStr, Comment: p.Service,
			Direction: DirIn, Action: ActionAllow, Proto: p.Proto, PortSpec: portStr, Enabled: true,
		})
	}
	return out
}

func portRangeIncludesBlockedSMTP(spec string) bool {
	if spec == "" {
		return false
	}
	parts := strings.Split(spec, "-")
	p1, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	p2 := p1
	if len(parts) == 2 {
		if p2, err = strconv.Atoi(parts[1]); err != nil {
			return false
		}
	}
	return (p1 <= 25 && 25 <= p2) || (p1 <= 26 && 26 <= p2)
}

var (
	rePortRange = regexp.MustCompile(`^[0-9]{1,5}(-[0-9]{1,5})?$`)
	reRateLimit = regexp.MustCompile(`^([1-9][0-9]{0,5})/(second|minute|hour)$`)
	reSafeText  = regexp.MustCompile(`^[A-Za-z0-9._:/ -]{0,80}$`)
	reSafeIPArg = regexp.MustCompile(`^[0-9A-Fa-f.:/]{2,49}$`)
	reSafeDur   = regexp.MustCompile(`^[1-9][0-9]{0,4}[hms]$`)
	reSafeDecID = regexp.MustCompile(`^[0-9]{1,20}$`)
)

// Rule defines one operator-managed nftables filter entry.
type Rule struct {
	ID        string
	Comment   string
	Direction string // in | out
	Action    string // allow | deny | ratelimit
	Proto     string // tcp | udp | any
	PortSpec  string // e.g. "443" or "8000-8100"; empty matches all ports
	CIDR      string // IP or IP/prefix; empty matches any address
	RateLimit string // required when Action == ratelimit, e.g. "60/minute"
	Enabled   bool
}

// ValidateRule enforces strict nftables syntax & value bounds so rules never inject nft statements.
func ValidateRule(r Rule) error {
	if r.Direction != DirIn && r.Direction != DirOut {
		return fmt.Errorf("firewall: invalid direction %q", r.Direction)
	}
	if r.Action != ActionAllow && r.Action != ActionDeny && r.Action != ActionRateLimit {
		return fmt.Errorf("firewall: invalid action %q", r.Action)
	}
	if r.Proto != ProtoTCP && r.Proto != ProtoUDP && r.Proto != ProtoAny {
		return fmt.Errorf("firewall: invalid protocol %q", r.Proto)
	}
	if r.PortSpec != "" {
		if r.Proto == ProtoAny {
			return errors.New("firewall: port specification requires proto tcp or udp")
		}
		if !rePortRange.MatchString(r.PortSpec) {
			return fmt.Errorf("firewall: invalid port specification %q", r.PortSpec)
		}
		parts := strings.Split(r.PortSpec, "-")
		p1, _ := strconv.Atoi(parts[0])
		if p1 < 1 || p1 > 65535 {
			return fmt.Errorf("firewall: port %d out of range", p1)
		}
		if len(parts) == 2 {
			p2, _ := strconv.Atoi(parts[1])
			if p2 < p1 || p2 > 65535 {
				return fmt.Errorf("firewall: invalid port range %q", r.PortSpec)
			}
		}
		if r.Proto == ProtoTCP && r.Action == ActionAllow && portRangeIncludesBlockedSMTP(r.PortSpec) {
			return errors.New("firewall: SMTP ports 25 and 26 are always blocked; use SMTPS (465) or Submission (587)")
		}
	}
	if r.CIDR != "" {
		if strings.Contains(r.CIDR, "/") {
			if _, err := netip.ParsePrefix(r.CIDR); err != nil {
				return fmt.Errorf("firewall: invalid CIDR %q: %w", r.CIDR, err)
			}
		} else {
			if _, err := netip.ParseAddr(r.CIDR); err != nil {
				return fmt.Errorf("firewall: invalid IP %q: %w", r.CIDR, err)
			}
		}
	}
	if r.Action == ActionRateLimit {
		if !reRateLimit.MatchString(r.RateLimit) {
			return fmt.Errorf("firewall: invalid rate limit %q (expected e.g. 60/minute)", r.RateLimit)
		}
	}
	if !reSafeText.MatchString(r.Comment) {
		return errors.New("firewall: comment may only contain safe ASCII characters")
	}
	return nil
}

func formatCIDRMatch(dir, cidr string) (string, error) {
	if cidr == "" {
		return "", nil
	}
	var isV6 bool
	if strings.Contains(cidr, "/") {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return "", err
		}
		isV6 = p.Addr().Is6()
		cidr = p.Masked().String()
	} else {
		a, err := netip.ParseAddr(cidr)
		if err != nil {
			return "", err
		}
		isV6 = a.Is6()
		cidr = a.String()
	}
	family := "ip"
	if isV6 {
		family = "ip6"
	}
	field := "saddr"
	if dir == DirOut {
		field = "daddr"
	}
	return fmt.Sprintf("%s %s %s", family, field, cidr), nil
}

// RenderNftables generates a self-contained, atomically reloadable inet ultrapanel nftables table.
func RenderNftables(rules []Rule) (string, error) {
	var inLines, outLines []string
	for _, r := range rules {
		if err := ValidateRule(r); err != nil {
			return "", err
		}
		if !r.Enabled {
			continue
		}
		var parts []string
		if cm, err := formatCIDRMatch(r.Direction, r.CIDR); err != nil {
			return "", err
		} else if cm != "" {
			parts = append(parts, cm)
		}
		if r.PortSpec != "" {
			parts = append(parts, fmt.Sprintf("%s dport %s", r.Proto, r.PortSpec))
		} else if r.Proto != ProtoAny {
			parts = append(parts, fmt.Sprintf("meta l4proto %s", r.Proto))
		}
		switch r.Action {
		case ActionAllow:
			parts = append(parts, "accept")
		case ActionDeny:
			parts = append(parts, "drop")
		case ActionRateLimit:
			parts = append(parts, fmt.Sprintf("limit rate over %s drop", r.RateLimit))
		}
		stmt := "    " + strings.Join(parts, " ")
		if r.Comment != "" {
			stmt += fmt.Sprintf(" comment %q", r.Comment)
		}
		if r.Direction == DirIn {
			inLines = append(inLines, stmt)
		} else {
			outLines = append(outLines, stmt)
		}
	}

	var b strings.Builder
	b.WriteString("# Managed by UltraPanel firewall controller. Do not edit manually.\n")
	b.WriteString("table inet ultrapanel\n")
	b.WriteString("flush table inet ultrapanel\n")
	b.WriteString("table inet ultrapanel {\n")
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority filter - 10; policy accept;\n")
	b.WriteString("    iif \"lo\" accept\n")
	b.WriteString("    ct state established,related accept\n")
	b.WriteString("    tcp dport { 25, 26 } drop comment \"Always block SMTP ports 25 and 26\"\n")
	for _, l := range inLines {
		b.WriteString(l + "\n")
	}
	b.WriteString("  }\n")
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority filter - 10; policy accept;\n")
	b.WriteString("    tcp dport { 25, 26 } drop comment \"Always block SMTP ports 25 and 26\"\n")
	for _, l := range outLines {
		b.WriteString(l + "\n")
	}
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

// Manager atomically validates and applies nftables rules and manages CrowdSec decisions.
type Manager struct {
	RulesetPath string
	Command     func(ctx context.Context, name string, args ...string) *exec.Cmd
}

func (m Manager) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	var cmd *exec.Cmd
	if m.Command != nil {
		cmd = m.Command(ctx, name, args...)
	} else {
		cmd = exec.CommandContext(ctx, name, args...)
	}
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg != "" {
			return out.Bytes(), fmt.Errorf("%s %s: %s: %w", name, strings.Join(args, " "), msg, err)
		}
		return out.Bytes(), err
	}
	return out.Bytes(), nil
}

// Apply writes ruleset atomically, validates with `nft -c -f`, and loads with `nft -f`.
func (m Manager) Apply(ctx context.Context, rules []Rule) error {
	rendered, err := RenderNftables(rules)
	if err != nil {
		return err
	}
	target := m.RulesetPath
	if target == "" {
		target = "/etc/nftables/ultrapanel.nft"
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, []byte(rendered), 0o600); err != nil {
		return err
	}
	if _, err := m.run(ctx, "nft", "-c", "-f", tmp); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("firewall: nft check failed: %w", err)
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_, err = m.run(ctx, "nft", "-f", target)
	return err
}

// CrowdSecDecision models an active block/captcha decision returned by `cscli decisions list -o json`.
type CrowdSecDecision struct {
	ID       int64  `json:"id"`
	Origin   string `json:"origin"`
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Duration string `json:"duration"`
	Scenario string `json:"scenario"`
}

// ParseCrowdSecDecisions decodes `cscli decisions list -o json` output (handling both flat arrays and wrapped alerts).
func ParseCrowdSecDecisions(raw []byte) ([]CrowdSecDecision, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	// cscli returns either []Decision or []Alert{Decisions []Decision}.
	var direct []CrowdSecDecision
	if err := json.Unmarshal(trimmed, &direct); err == nil && len(direct) > 0 && direct[0].Value != "" {
		return direct, nil
	}
	var alerts []struct {
		Decisions []CrowdSecDecision `json:"decisions"`
	}
	if err := json.Unmarshal(trimmed, &alerts); err != nil {
		return nil, fmt.Errorf("firewall: parse cscli json: %w", err)
	}
	var out []CrowdSecDecision
	for _, a := range alerts {
		out = append(out, a.Decisions...)
	}
	return out, nil
}

func (m Manager) ListCrowdSecDecisions(ctx context.Context) ([]CrowdSecDecision, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := m.run(cctx, "cscli", "decisions", "list", "-o", "json")
	if err != nil {
		return nil, err
	}
	return ParseCrowdSecDecisions(out)
}

func (m Manager) BanIP(ctx context.Context, ipOrCIDR, duration, reason string) error {
	if !reSafeIPArg.MatchString(ipOrCIDR) {
		return fmt.Errorf("firewall: invalid IP/CIDR %q", ipOrCIDR)
	}
	if duration == "" {
		duration = "4h"
	}
	if !reSafeDur.MatchString(duration) {
		return fmt.Errorf("firewall: invalid duration %q", duration)
	}
	if !reSafeText.MatchString(reason) || reason == "" {
		reason = "manual block via UltraPanel"
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := m.run(cctx, "cscli", "decisions", "add", "--ip", ipOrCIDR, "--duration", duration, "--reason", reason)
	return err
}

func (m Manager) UnbanDecision(ctx context.Context, id int64) error {
	if id <= 0 {
		return errors.New("firewall: positive decision id required")
	}
	s := strconv.FormatInt(id, 10)
	if !reSafeDecID.MatchString(s) {
		return errors.New("firewall: invalid decision id")
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := m.run(cctx, "cscli", "decisions", "delete", "--id", s)
	return err
}
