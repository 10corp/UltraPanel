package firewall

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderNftablesAndValidation(t *testing.T) {
	rules := []Rule{
		{ID: "1", Comment: "allow HTTPS", Direction: DirIn, Action: ActionAllow, Proto: ProtoTCP, PortSpec: "443", Enabled: true},
		{ID: "2", Comment: "block scanner", Direction: DirIn, Action: ActionDeny, Proto: ProtoAny, CIDR: "198.51.100.24", Enabled: true},
		{ID: "3", Comment: "limit ssh", Direction: DirIn, Action: ActionRateLimit, Proto: ProtoTCP, PortSpec: "22", RateLimit: "20/minute", Enabled: true},
		{ID: "4", Comment: "disabled", Direction: DirOut, Action: ActionDeny, Proto: ProtoTCP, PortSpec: "25", Enabled: false},
	}
	rendered, err := RenderNftables(rules)
	if err != nil {
		t.Fatalf("RenderNftables: %v", err)
	}
	for _, want := range []string{
		"table inet ultrapanel",
		`tcp dport { 25, 26 } drop comment "Always block SMTP ports 25 and 26"`,
		"tcp dport 443 accept",
		"ip saddr 198.51.100.24 drop",
		"tcp dport 22 limit rate over 20/minute drop",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered ruleset missing %q:\n%s", want, rendered)
		}
	}
	if strings.Count(rendered, `tcp dport { 25, 26 } drop`) != 2 {
		t.Fatalf("expected SMTP 25/26 drop in both input and output chains:\n%s", rendered)
	}
	if strings.Contains(rendered, "25 drop") {
		t.Fatalf("disabled rule leaked into ruleset:\n%s", rendered)
	}

	// Injection / invalid rule & mandatory SMTP 25/26 block checks.
	for _, bad := range []Rule{
		{Direction: DirIn, Action: ActionAllow, Proto: ProtoAny, PortSpec: "80", Enabled: true},
		{Direction: DirIn, Action: ActionAllow, Proto: ProtoTCP, PortSpec: "25", Enabled: true},
		{Direction: DirOut, Action: ActionAllow, Proto: ProtoTCP, PortSpec: "26", Enabled: true},
		{Direction: DirIn, Action: ActionAllow, Proto: ProtoTCP, PortSpec: "24-27", Enabled: true},
		{Direction: DirIn, Action: ActionDeny, Proto: ProtoTCP, CIDR: "not-an-ip; drop table", Enabled: true},
		{Direction: DirIn, Action: ActionRateLimit, Proto: ProtoTCP, PortSpec: "80", RateLimit: "fast", Enabled: true},
		{Direction: DirIn, Action: ActionAllow, Proto: ProtoTCP, PortSpec: "80", Comment: "bad\nline", Enabled: true},
	} {
		if _, err := RenderNftables([]Rule{bad}); err == nil {
			t.Fatalf("expected error for invalid rule %+v", bad)
		}
	}

	// Verify baseline port matrix renders cleanly without error.
	if _, err := RenderNftables(DefaultServiceRules()); err != nil {
		t.Fatalf("DefaultServiceRules failed validation: %v", err)
	}
}

func TestApplyAndCrowdSecParse(t *testing.T) {
	var calls []string
	mgr := Manager{
		RulesetPath: filepath.Join(t.TempDir(), "ultrapanel.nft"),
		Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return exec.CommandContext(ctx, "true")
		},
	}
	if err := mgr.Apply(context.Background(), []Rule{
		{Direction: DirIn, Action: ActionAllow, Proto: ProtoTCP, PortSpec: "443", Enabled: true},
	}); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if len(calls) != 2 || !strings.HasPrefix(calls[0], "nft -c -f ") || !strings.HasPrefix(calls[1], "nft -f ") {
		t.Fatalf("expected atomic nft check-then-load sequence, got %v", calls)
	}

	decs, err := ParseCrowdSecDecisions([]byte(`[{"decisions":[{"id":42,"origin":"cscli","type":"ban","scope":"Ip","value":"203.0.113.5","duration":"3h59m","scenario":"manual"}]}]`))
	if err != nil || len(decs) != 1 || decs[0].Value != "203.0.113.5" {
		t.Fatalf("unexpected CrowdSec decisions: %+v err=%v", decs, err)
	}
	if err := mgr.BanIP(context.Background(), "bad;ip", "4h", "test"); err == nil {
		t.Fatal("expected bad IP rejection")
	}
}
