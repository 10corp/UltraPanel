package mailcfg

import (
	"context"
	"net"
	"strings"
)

// DNSResolver abstracts Go net.Resolver lookups for deliverability checks and unit tests.
type DNSResolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

type DeliverabilityReport struct {
	Domain  string   `json:"domain"`
	MXOK    bool     `json:"mx_ok"`
	MXHosts []string `json:"mx_hosts,omitempty"`
	SPFOK   bool     `json:"spf_ok"`
	SPF     string   `json:"spf,omitempty"`
	DKIMOK  bool     `json:"dkim_ok"`
	DKIM    string   `json:"dkim,omitempty"`
	DMARCOK bool     `json:"dmarc_ok"`
	DMARC   string   `json:"dmarc,omitempty"`
}

// CheckDeliverability queries live DNS MX, SPF, DKIM, and DMARC records for domain.
func CheckDeliverability(ctx context.Context, r DNSResolver, domain, dkimSelector string) DeliverabilityReport {
	if r == nil {
		r = net.DefaultResolver
	}
	if dkimSelector == "" {
		dkimSelector = Selector
	}
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	rep := DeliverabilityReport{Domain: domain}

	if mxs, err := r.LookupMX(ctx, domain); err == nil && len(mxs) > 0 {
		rep.MXOK = true
		for _, mx := range mxs {
			rep.MXHosts = append(rep.MXHosts, strings.TrimSuffix(mx.Host, "."))
		}
	}
	if txts, err := r.LookupTXT(ctx, domain); err == nil {
		for _, txt := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=spf1") {
				rep.SPFOK = true
				rep.SPF = txt
				break
			}
		}
	}
	if dkimTxts, err := r.LookupTXT(ctx, dkimSelector+"._domainkey."+domain); err == nil {
		for _, txt := range dkimTxts {
			if strings.Contains(txt, "v=DKIM1") || strings.Contains(txt, "p=") {
				rep.DKIMOK = true
				rep.DKIM = txt
				break
			}
		}
	}
	if dmarcTxts, err := r.LookupTXT(ctx, "_dmarc."+domain); err == nil {
		for _, txt := range dmarcTxts {
			if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(txt)), "V=DMARC1") {
				rep.DMARCOK = true
				rep.DMARC = txt
				break
			}
		}
	}
	return rep
}
