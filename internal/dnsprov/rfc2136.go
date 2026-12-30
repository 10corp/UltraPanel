package dnsprov

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/netguard"
)

func init() {
	Register(ProviderMeta{
		ID:                 "rfc2136",
		DisplayName:        "RFC 2136 Dynamic DNS (TSIG)",
		Description:        "Standard RFC 2136 dynamic DNS updates authenticated with TSIG against BIND9, Knot DNS, or CoreDNS.",
		SupportsZoneCRUD:   false, // RFC 2136 mutates records inside pre-provisioned zones
		SupportsDNS01:      true,
		SupportsRecordList: true, // via TSIG AXFR if allowed
		Fields: []FieldSchema{
			{Name: "server", Label: "Nameserver (host:port)", Kind: "text", Required: true, Placeholder: "ns1.example.com:53"},
			{Name: "tsig_key_name", Label: "TSIG Key Name", Kind: "text", Required: true, Placeholder: "ultrapanel-update"},
			{Name: "tsig_secret", Label: "TSIG Secret (Base64)", Kind: "secret", Required: true},
			{Name: "tsig_algo", Label: "TSIG Algorithm", Kind: "select", Default: "hmac-sha256", Options: []string{"hmac-sha256", "hmac-sha512", "hmac-sha1"}},
			{Name: "nameservers", Label: "Authoritative Nameservers", Kind: "text", Placeholder: "ns1.example.com,ns2.example.com"},
		},
	}, newRFC2136Provider)
}

type rfc2136Provider struct {
	meta       ProviderMeta
	server     string
	tsigName   string
	tsigSecret string
	tsigAlgo   string
	ns         []string
	opts       Options
}

func tsigAlgoURI(short string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(short)) {
	case "", "hmac-sha256":
		return dns.HmacSHA256, nil
	case "hmac-sha512":
		return dns.HmacSHA512, nil
	case "hmac-sha1":
		return dns.HmacSHA1, nil
	default:
		return "", fmt.Errorf("%w: unsupported TSIG algorithm %q", ErrInvalidConfig, short)
	}
}

func newRFC2136Provider(creds map[string]string, opts Options) (Provider, error) {
	server := strings.TrimSpace(creds["server"])
	if server == "" {
		return nil, fmt.Errorf("%w: server is required", ErrInvalidConfig)
	}
	if !strings.Contains(server, ":") {
		server = net.JoinHostPort(server, "53")
	}
	host, portStr, err := net.SplitHostPort(server)
	if err != nil || host == "" {
		return nil, fmt.Errorf("%w: invalid server %q (expected host:port)", ErrInvalidConfig, server)
	}
	portNum, perr := strconv.Atoi(portStr)
	if perr != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("%w: invalid server port %q", ErrInvalidConfig, portStr)
	}
	if !opts.AllowPrivateIP {
		if verr := netguard.ValidatePublicHost(host); verr != nil {
			return nil, fmt.Errorf("%w: server host blocked: %v", ErrInvalidConfig, verr)
		}
	}
	keyName := strings.TrimSpace(creds["tsig_key_name"])
	if keyName == "" {
		return nil, fmt.Errorf("%w: tsig_key_name is required", ErrInvalidConfig)
	}
	secret := strings.TrimSpace(creds["tsig_secret"])
	if secret == "" {
		return nil, fmt.Errorf("%w: tsig_secret is required", ErrInvalidConfig)
	}
	if _, berr := base64.StdEncoding.DecodeString(secret); berr != nil {
		return nil, fmt.Errorf("%w: tsig_secret must be valid base64", ErrInvalidConfig)
	}
	algo, err := tsigAlgoURI(creds["tsig_algo"])
	if err != nil {
		return nil, err
	}
	m, _ := Get("rfc2136")
	return &rfc2136Provider{
		meta:       m,
		server:     net.JoinHostPort(host, strconv.Itoa(portNum)),
		tsigName:   dns.Fqdn(strings.ToLower(keyName)),
		tsigSecret: secret,
		tsigAlgo:   algo,
		ns:         parseCommaList(creds["nameservers"]),
		opts:       opts,
	}, nil
}

func (p *rfc2136Provider) Name() string       { return "rfc2136" }
func (p *rfc2136Provider) Meta() ProviderMeta { return p.meta }

func (p *rfc2136Provider) dnsClient() *dns.Client {
	dialer := netguard.PublicDialer(5 * time.Second)
	if p.opts.AllowPrivateIP {
		dialer = &net.Dialer{Timeout: 5 * time.Second}
	}
	return &dns.Client{
		Net:        "tcp",
		Timeout:    10 * time.Second,
		Dialer:     dialer,
		TsigSecret: map[string]string{p.tsigName: p.tsigSecret},
	}
}

func (p *rfc2136Provider) Validate(ctx context.Context) error {
	m := new(dns.Msg)
	m.SetQuestion(".", dns.TypeSOA)
	m.SetTsig(p.tsigName, p.tsigAlgo, 300, time.Now().Unix())
	resp, _, err := p.dnsClient().ExchangeContext(ctx, m, p.server)
	if err != nil {
		return sanitizeError(fmt.Errorf("RFC2136 probe %s failed: %w", p.server, err), p.tsigSecret)
	}
	if resp != nil && resp.Rcode == dns.RcodeNotAuth {
		return sanitizeError(errors.New("RFC2136 TSIG authentication rejected"), p.tsigSecret)
	}
	return nil
}

func (p *rfc2136Provider) EnsureZone(ctx context.Context, origin string, _ []string) error {
	org := dns.Fqdn(normOrigin(origin))
	m := new(dns.Msg)
	m.SetQuestion(org, dns.TypeSOA)
	m.SetTsig(p.tsigName, p.tsigAlgo, 300, time.Now().Unix())
	resp, _, err := p.dnsClient().ExchangeContext(ctx, m, p.server)
	if err != nil {
		return sanitizeError(err, p.tsigSecret)
	}
	if resp.Rcode == dns.RcodeNameError || resp.Rcode == dns.RcodeRefused {
		return fmt.Errorf("%w: zone %s is not served on RFC2136 target %s (rcode %s)", ErrZoneNotFound, normOrigin(origin), p.server, dns.RcodeToString[resp.Rcode])
	}
	return nil
}

func (p *rfc2136Provider) DeleteZone(_ context.Context, _ string) error {
	return ErrNotSupported
}

func (p *rfc2136Provider) ListRecords(ctx context.Context, origin string) ([]dnszone.Record, error) {
	org := normOrigin(origin)
	tr := &dns.Transfer{
		TsigSecret: map[string]string{p.tsigName: p.tsigSecret},
	}
	m := new(dns.Msg)
	m.SetAxfr(dns.Fqdn(org))
	m.SetTsig(p.tsigName, p.tsigAlgo, 300, time.Now().Unix())

	if p.opts.DialTCP != nil {
		conn, err := p.opts.DialTCP(ctx, "tcp", p.server)
		if err != nil {
			return nil, sanitizeError(err, p.tsigSecret)
		}
		tr.Conn = &dns.Conn{Conn: conn}
	} else if !p.opts.AllowPrivateIP {
		conn, err := netguard.PublicDialer(10*time.Second).DialContext(ctx, "tcp", p.server)
		if err != nil {
			return nil, sanitizeError(err, p.tsigSecret)
		}
		tr.Conn = &dns.Conn{Conn: conn}
	}

	ch, err := tr.In(m, p.server)
	if err != nil {
		return nil, sanitizeError(err, p.tsigSecret)
	}
	var out []dnszone.Record
	for env := range ch {
		if env.Error != nil {
			return nil, sanitizeError(env.Error, p.tsigSecret)
		}
		for _, rr := range env.RR {
			if rec, ok := rrToZoneRecord(org, rr); ok {
				out = append(out, rec)
			}
		}
	}
	return out, nil
}

func rrToZoneRecord(origin string, rr dns.RR) (dnszone.Record, bool) {
	h := rr.Header()
	typ := dns.TypeToString[h.Rrtype]
	if !slices.Contains(dnszone.Types, typ) {
		return dnszone.Record{}, false
	}
	rec := dnszone.Record{
		Name: relRecordName(origin, h.Name),
		Type: typ,
		TTL:  defaultTTL(h.Ttl),
	}
	switch v := rr.(type) {
	case *dns.A:
		rec.Content = v.A.String()
	case *dns.AAAA:
		rec.Content = v.AAAA.String()
	case *dns.CNAME:
		rec.Content = strings.TrimSuffix(strings.ToLower(v.Target), ".")
	case *dns.NS:
		rec.Content = strings.TrimSuffix(strings.ToLower(v.Ns), ".")
	case *dns.MX:
		rec.Priority = uint32(v.Preference)
		rec.Content = strings.TrimSuffix(strings.ToLower(v.Mx), ".")
	case *dns.TXT:
		rec.Content = strings.Join(v.Txt, "")
	case *dns.SRV:
		rec.Priority = uint32(v.Priority)
		rec.Content = fmt.Sprintf("%d %d %s", v.Weight, v.Port, strings.TrimSuffix(strings.ToLower(v.Target), "."))
	case *dns.CAA:
		rec.Content = fmt.Sprintf("%d %s %s", v.Flag, v.Tag, v.Value)
	case *dns.TLSA:
		rec.Content = fmt.Sprintf("%d %d %d %s", v.Usage, v.Selector, v.MatchingType, strings.ToLower(v.Certificate))
	default:
		return dnszone.Record{}, false
	}
	norm, err := dnszone.Normalize(origin, rec)
	if err != nil {
		return dnszone.Record{}, false
	}
	return norm, true
}

func zoneRecordToRR(origin string, rec dnszone.Record) (dns.RR, error) {
	fq := dns.Fqdn(fqdnRecordName(origin, rec.Name))
	ttl := defaultTTL(rec.TTL)
	var line string
	switch rec.Type {
	case "A", "AAAA":
		line = fmt.Sprintf("%s %d IN %s %s", fq, ttl, rec.Type, rec.Content)
	case "CNAME", "NS":
		line = fmt.Sprintf("%s %d IN %s %s", fq, ttl, rec.Type, doTarget(origin, rec.Content))
	case "MX":
		line = fmt.Sprintf("%s %d IN MX %d %s", fq, ttl, rec.Priority, doTarget(origin, rec.Content))
	case "TXT":
		return &dns.TXT{
			Hdr: dns.RR_Header{Name: fq, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl},
			Txt: []string{cleanTXTValue(rec.Content)},
		}, nil
	case "SRV":
		f := strings.Fields(rec.Content)
		tg := f[2]
		if tg != "." {
			tg = doTarget(origin, tg)
		}
		line = fmt.Sprintf("%s %d IN SRV %d %s %s %s", fq, ttl, rec.Priority, f[0], f[1], tg)
	case "CAA":
		line = fmt.Sprintf("%s %d IN CAA %s", fq, ttl, rec.Content)
	case "TLSA":
		line = fmt.Sprintf("%s %d IN TLSA %s", fq, ttl, rec.Content)
	default:
		return nil, fmt.Errorf("dnsprov: unsupported RFC2136 type %q", rec.Type)
	}
	return dns.NewRR(line)
}

func (p *rfc2136Provider) UpsertRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	org := normOrigin(origin)
	nr, err := dnszone.Normalize(org, rec)
	if err != nil {
		return err
	}
	rr, err := zoneRecordToRR(org, nr)
	if err != nil {
		return err
	}
	m := new(dns.Msg)
	m.SetUpdate(dns.Fqdn(org))
	if nr.Type == "CNAME" {
		m.RemoveName([]dns.RR{&dns.ANY{Hdr: dns.RR_Header{Name: rr.Header().Name, Rrtype: dns.TypeCNAME, Class: dns.ClassANY}}})
	}
	m.Insert([]dns.RR{rr})
	m.SetTsig(p.tsigName, p.tsigAlgo, 300, time.Now().Unix())
	resp, _, derr := p.dnsClient().ExchangeContext(ctx, m, p.server)
	if derr != nil {
		return sanitizeError(derr, p.tsigSecret)
	}
	if resp.Rcode != dns.RcodeSuccess {
		return sanitizeError(fmt.Errorf("RFC2136 update rejected: %s", dns.RcodeToString[resp.Rcode]), p.tsigSecret)
	}
	return nil
}

func (p *rfc2136Provider) DeleteRecord(ctx context.Context, origin string, rec dnszone.Record) error {
	org := normOrigin(origin)
	nr, err := dnszone.Normalize(org, rec)
	if err != nil {
		return err
	}
	m := new(dns.Msg)
	m.SetUpdate(dns.Fqdn(org))
	if nr.Content == "" {
		tCode, ok := dns.StringToType[nr.Type]
		if !ok {
			return fmt.Errorf("dnsprov: unsupported record type %q", nr.Type)
		}
		m.RemoveRRset([]dns.RR{&dns.ANY{Hdr: dns.RR_Header{Name: dns.Fqdn(fqdnRecordName(org, nr.Name)), Rrtype: tCode, Class: dns.ClassANY}}})
	} else {
		rr, rerr := zoneRecordToRR(org, nr)
		if rerr != nil {
			return rerr
		}
		m.Remove([]dns.RR{rr})
	}
	m.SetTsig(p.tsigName, p.tsigAlgo, 300, time.Now().Unix())
	resp, _, derr := p.dnsClient().ExchangeContext(ctx, m, p.server)
	if derr != nil {
		return sanitizeError(derr, p.tsigSecret)
	}
	if resp.Rcode != dns.RcodeSuccess {
		return sanitizeError(fmt.Errorf("RFC2136 delete rejected: %s", dns.RcodeToString[resp.Rcode]), p.tsigSecret)
	}
	return nil
}

func (p *rfc2136Provider) Nameservers(_ context.Context, _ string) ([]string, error) {
	if len(p.ns) > 0 {
		return slices.Clone(p.ns), nil
	}
	h, _, err := net.SplitHostPort(p.server)
	if err == nil && h != "" {
		return []string{h}, nil
	}
	return nil, nil
}

func (p *rfc2136Provider) PresentDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.UpsertRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
	})
}

func (p *rfc2136Provider) CleanUpDNS01(ctx context.Context, origin, fqdn, value string) error {
	return p.DeleteRecord(ctx, origin, dnszone.Record{
		Name:    deriveChallengeName(origin, fqdn),
		Type:    "TXT",
		TTL:     60,
		Content: cleanTXTValue(value),
	})
}
