package dnszone

import (
	"bytes"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// TemplateVars supplies placeholders substituted into reusable DNS zone templates.
type TemplateVars struct {
	Domain     string
	Nameserver [4]string
	IPv4       string
	IPv6       string
	RPEmail    string
}

// ExpandTemplate substitutes {domain}, {ns1}..{ns4}, {server_ip}, {server_ipv6}, {rpemail}
// and validates every resulting record with Normalize.
func ExpandTemplate(origin string, tmpl []Record, vars TemplateVars) ([]Record, error) {
	if !ValidOrigin(origin) {
		return nil, Error("Invalid zone domain.")
	}
	rep := strings.NewReplacer(
		"{domain}", origin,
		"{ns1}", vars.Nameserver[0],
		"{ns2}", vars.Nameserver[1],
		"{ns3}", vars.Nameserver[2],
		"{ns4}", vars.Nameserver[3],
		"{server_ip}", vars.IPv4,
		"{server_ipv6}", vars.IPv6,
		"{rpemail}", vars.RPEmail,
	)
	out := make([]Record, 0, len(tmpl))
	for _, raw := range tmpl {
		r := raw
		r.Name = rep.Replace(r.Name)
		r.Content = rep.Replace(r.Content)
		if (r.Type == "A" && vars.IPv4 == "") || (r.Type == "AAAA" && vars.IPv6 == "") {
			continue
		}
		if r.Content == "" {
			continue
		}
		norm, err := Normalize(origin, r)
		if err != nil {
			return nil, err
		}
		out = append(out, norm)
	}
	return out, nil
}

// ClusterPeer represents a secondary BIND9 / CoreDNS node synced via AXFR/NOTIFY.
type ClusterPeer struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	IPv4       string `json:"ipv4"`
	Port       int    `json:"port"`
	TSIGName   string `json:"tsig_key_name,omitempty"`
	TSIGAlgo   string `json:"tsig_algo,omitempty"`
	TSIGSecret string `json:"-"`
	Enabled    bool   `json:"enabled"`
	LastStatus string `json:"last_status,omitempty"`
}

var reTSIGName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)

func ValidateClusterPeer(p ClusterPeer) error {
	if strings.TrimSpace(p.Name) == "" || len(p.Name) > 64 || strings.ContainsAny(p.Name, "\r\n\x00") {
		return Error("Cluster peer name is required.")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(p.IPv4))
	if err != nil || !addr.Is4() || addr.IsUnspecified() {
		return Error("Enter a valid secondary IPv4 address.")
	}
	if p.Port < 1 || p.Port > 65535 {
		return Error("Cluster peer port must be between 1 and 65535.")
	}
	if p.TSIGName != "" && !reTSIGName.MatchString(p.TSIGName) {
		return Error("TSIG key name must use lowercase letters, digits, dots, underscores, or hyphens.")
	}
	return nil
}

// RenderClusterConf emits the BIND9 `named.conf` cluster peers block (`allow-transfer` + `also-notify`)
// so secondary nodes pull all catalog and tenant zones automatically.
func RenderClusterConf(peers []ClusterPeer) []byte {
	var b bytes.Buffer
	b.WriteString("// Managed by panel-agent (DNS cluster secondaries).\n")
	var ips []string
	for _, p := range peers {
		if !p.Enabled {
			continue
		}
		if err := ValidateClusterPeer(p); err != nil {
			continue
		}
		ips = append(ips, strings.TrimSpace(p.IPv4))
	}
	if len(ips) == 0 {
		b.WriteString("// No active secondary DNS cluster peers configured.\n")
		return b.Bytes()
	}
	acl := strings.Join(ips, "; ") + ";"
	fmt.Fprintf(&b, "acl \"ultrapanel-secondaries\" { %s };\n", acl)
	fmt.Fprintf(&b, "// Include inside named.conf options: allow-transfer { ultrapanel-secondaries; }; also-notify { %s };\n", acl)
	return b.Bytes()
}
