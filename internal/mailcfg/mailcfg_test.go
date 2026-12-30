package mailcfg

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net"
	"strings"
	"testing"

	"github.com/10corp/ultrapanel/internal/auth"
	"github.com/10corp/ultrapanel/internal/dnszone"
)

func TestAddresses(t *testing.T) {
	for _, s := range []string{"a", "info", "first.last", "a+tag", "x_y-z", "0"} {
		if !ValidLocal(s) {
			t.Errorf("ValidLocal(%q) = false", s)
		}
	}
	for _, s := range []string{"", ".a", "a.", "a..b", "-a", "A", "a b", "a:b", "a\nb", "a,b", "*", strings.Repeat("a", 65)} {
		if ValidLocal(s) {
			t.Errorf("ValidLocal(%q) = true", s)
		}
	}
	if l, d, err := ParseAddress(" Info@Example.COM "); err != nil || l != "info" || d != "example.com" {
		t.Errorf("ParseAddress: %q %q %v", l, d, err)
	}
	for _, s := range []string{"info", "@example.com", "info@", "info@bad_domain", "a@b@example.com", "i:x@example.com"} {
		if _, _, err := ParseAddress(s); err == nil {
			t.Errorf("ParseAddress(%q) accepted", s)
		}
	}
	ds, err := Destinations("a@x.com, b@y.org\nA@X.com")
	if err != nil || strings.Join(ds, ",") != "a@x.com,b@y.org" {
		t.Errorf("Destinations: %v %v", ds, err)
	}
	if _, err := Destinations(" , "); err == nil {
		t.Error("empty destinations accepted")
	}
	if _, err := Destinations(strings.Repeat("u@x.com ", 51)); err != nil {
		t.Errorf("duplicates should collapse: %v", err)
	}
	var many []string
	for i := range 51 {
		many = append(many, string(rune('a'+i%26))+strings.Repeat("x", i/26)+"@x.com")
	}
	if _, err := Destinations(strings.Join(many, ",")); err == nil {
		t.Error("51 destinations accepted")
	}
}

func TestRender(t *testing.T) {
	h, err := auth.HashMailPassword("correct horse")
	if err != nil || !ValidHash(h) {
		t.Fatalf("HashMailPassword gave %q (%v), which ValidHash refuses", h, err)
	}
	if ok, _ := auth.VerifyPassword("correct horse", strings.TrimPrefix(h, "{ARGON2ID}")); !ok {
		t.Fatal("the mail hash doesn't verify")
	}
	for _, bad := range []string{"", "plain", strings.Replace(h, "p=1", "p=2", 1), h + ":x", h + "\nevil@x.com:" + h, strings.TrimPrefix(h, "{ARGON2ID}")} {
		if ValidHash(bad) {
			t.Errorf("ValidHash(%q) = true", bad)
		}
	}
	ms := []Mailbox{{Address: "b@example.com", Hash: h, QuotaMB: 1024}, {Address: "a@example.com", Hash: h}}
	passwd := string(RenderPasswd(ms))
	if !strings.Contains(passwd, "\na@example.com:"+h+"::::::\nb@example.com:"+h+"::::::userdb_quota_rule=*:storage=1024M\n") {
		t.Errorf("passwd:\n%s", passwd)
	}
	if got := string(RenderMailboxes(ms)); !strings.HasSuffix(got, "\na@example.com a@example.com\nb@example.com b@example.com\n") {
		t.Errorf("mailboxes:\n%s", got)
	}
	if got := string(RenderDomains([]string{"example.com"})); !strings.HasSuffix(got, "\nexample.com OK\n") {
		t.Errorf("domains:\n%s", got)
	}
	as := []Alias{{Source: "*@example.com", Destinations: []string{"a@example.com"}}, {Source: "sales@example.com", Destinations: []string{"a@example.com", "x@y.org"}}}
	if got := string(RenderAliases(as)); !strings.HasSuffix(got, "\n@example.com a@example.com\nsales@example.com a@example.com,x@y.org\n") {
		t.Errorf("aliases:\n%s", got)
	}
	for _, m := range []Mailbox{{Address: "A@example.com", Hash: h}, {Address: "a@example.com", Hash: "x"}, {Address: "a@example.com", Hash: h, QuotaMB: -1}, {Address: "a b@example.com", Hash: h}} {
		if CheckMailbox(m) == nil {
			t.Errorf("CheckMailbox(%+v) accepted", m)
		}
	}
	if CheckMailbox(ms[0]) != nil || CheckAlias(as[0]) != nil || CheckAlias(as[1]) != nil {
		t.Error("good values refused")
	}
	for _, a := range []Alias{{Source: "*", Destinations: []string{"a@x.com"}}, {Source: "a@example.com"}, {Source: "a@example.com", Destinations: []string{"A@x.com"}},
		{Source: "a@example.com", Destinations: []string{"a@x.com b@x.com"}}, {Source: "a,b@example.com", Destinations: []string{"a@x.com"}}} {
		if CheckAlias(a) == nil {
			t.Errorf("CheckAlias(%+v) accepted", a)
		}
	}
}

func TestRecords(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	key := base64.StdEncoding.EncodeToString(der)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	sder, _ := x509.MarshalPKIXPublicKey(&small.PublicKey)
	if DKIMKey(key) != nil || DKIMKey(base64.StdEncoding.EncodeToString(sder)) == nil || DKIMKey("x y") == nil || DKIMKey("AAAA") == nil {
		t.Error("DKIMKey")
	}
	rs := Records("mail1.host.net", Selector, key)
	if len(rs) != 4 || rs[3].Name != "op1._domainkey" {
		t.Fatalf("records: %+v", rs)
	}
	zone := []dnszone.Record{{Name: "@", Type: "NS", Content: "ns1.host.net"}}
	for _, r := range rs {
		n, err := dnszone.Normalize("example.com", r)
		if err != nil {
			t.Fatalf("%s %s: %v", r.Name, r.Type, err)
		}
		zone = append(zone, n)
	}
	if err := dnszone.Check("example.com", zone); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dnszone.Render("example.com", 1, zone)), "op1._domainkey") {
		t.Error("DKIM record not rendered")
	}
	if len(Records("mail1.host.net", Selector, "")) != 3 {
		t.Error("no key should leave DKIM out")
	}
	spf, other := dnszone.Record{Name: "@", Type: "TXT", Content: "V=SPF1 a -all"}, dnszone.Record{Name: "@", Type: "TXT", Content: "google-site-verification=x"}
	if !Slot(rs[1])(spf) || Slot(rs[1])(other) || !Slot(rs[0])(dnszone.Record{Name: "@", Type: "MX"}) || Slot(rs[0])(dnszone.Record{Name: "sub", Type: "MX"}) ||
		!Slot(rs[2])(dnszone.Record{Name: "_dmarc", Type: "TXT"}) {
		t.Error("Slot")
	}
}

type mockDNS struct {
	mx  map[string][]*net.MX
	txt map[string][]string
}

func (m mockDNS) LookupMX(_ context.Context, name string) ([]*net.MX, error) { return m.mx[name], nil }
func (m mockDNS) LookupTXT(_ context.Context, name string) ([]string, error) { return m.txt[name], nil }

func TestVacationSieveAndDeliverability(t *testing.T) {
	sc, err := RenderVacationSieve(Autoresponder{
		Enabled: true, Address: "alice@example.com", Subject: "Out of Office", Body: "Back Monday.", Days: 5,
	})
	if err != nil {
		t.Fatalf("RenderVacationSieve: %v", err)
	}
	if !strings.Contains(sc, `require ["vacation"];`) || !strings.Contains(sc, `:days 5 :addresses ["alice@example.com"]`) {
		t.Fatalf("unexpected vacation sieve:\n%s", sc)
	}
	if _, err := RenderVacationSieve(Autoresponder{Enabled: true, Address: "bad", Subject: "Hi", Body: "x"}); err == nil {
		t.Fatal("expected invalid email error")
	}

	rep := CheckDeliverability(context.Background(), mockDNS{
		mx: map[string][]*net.MX{"example.com": {{Host: "mail.example.com.", Pref: 10}}},
		txt: map[string][]string{
			"example.com":                {"v=spf1 mx -all"},
			"op1._domainkey.example.com": {"v=DKIM1; k=rsa; p=MIIBIjAN"},
			"_dmarc.example.com":         {"v=DMARC1; p=quarantine"},
		},
	}, "example.com", "")
	if !rep.MXOK || !rep.SPFOK || !rep.DKIMOK || !rep.DMARCOK {
		t.Fatalf("expected full deliverability pass: %+v", rep)
	}

	rawQueue := []byte(`{"queue_id":"ABCD1234EF","queue_name":"deferred","arrival_time":1700000000,"message_size":4096,"sender":"hi@example.com","recipients":[{"address":"user@gmail.com","delay_reason":"connection timed out"}]}` + "\n")
	qitems := ParsePostqueueJSON(rawQueue)
	if len(qitems) != 1 || qitems[0].QueueID != "ABCD1234EF" || qitems[0].Reason != "connection timed out" {
		t.Fatalf("unexpected postqueue parsed items: %+v", qitems)
	}
	if bin, args, err := QueueActionArgs("retry", "ABCD1234EF"); err != nil || bin != "postqueue" || len(args) != 2 {
		t.Fatalf("unexpected QueueActionArgs: %s %v %v", bin, args, err)
	}
	if _, _, err := QueueActionArgs("delete", "bad;id"); err == nil {
		t.Fatal("expected invalid queue id rejected")
	}

	logLines := strings.Join([]string{
		"Dec 24 12:00:01 mail postfix/qmgr[123]: DEADBEEF12: from=<hi@example.com>, size=1024, nrcpt=1 (queue active)",
		"Dec 24 12:00:02 mail postfix/smtp[124]: DEADBEEF12: to=<alice@gmail.com>, relay=gmail-smtp-in.l.google.com, status=sent (250 2.0.0 OK)",
		"Dec 24 12:05:00 mail postfix/smtpd[125]: NOQUEUE: reject: RCPT from bad[198.51.100.5]: 550 5.1.1 <nouser@example.com>: Recipient unknown; from=<spam@evil.test> to=<nouser@example.com>",
	}, "\n")
	evs := ParseMailLog(strings.NewReader(logLines), "example.com", "", 50)
	if len(evs) != 2 || evs[0].Status != "rejected" || evs[1].Status != "delivered" {
		t.Fatalf("unexpected delivery tracking events: %+v", evs)
	}
}
