package mailcfg

import (
	"strings"
	"testing"
)

func TestRenderSieveAndValidation(t *testing.T) {
	rules := []SieveRule{
		{Name: "Disabled", Priority: 1, Enabled: false, MatchField: "subject", MatchOp: "contains", MatchValue: "x", Action: "discard"},
		{Name: "Spam to Junk", Priority: 20, Enabled: true, MatchField: "header_spam", MatchOp: "is", Action: "fileinto", ActionValue: "Junk"},
		{Name: "Invoices", Priority: 10, Enabled: true, MatchField: "subject", MatchOp: "contains", MatchValue: `Invoice "2026"`, Action: "redirect", ActionValue: "accounting@example.com"},
	}
	out, err := RenderSieve(rules)
	if err != nil {
		t.Fatalf("RenderSieve: %v", err)
	}
	if strings.Contains(out, "Disabled") {
		t.Fatal("disabled rule emitted")
	}
	// Priority 10 comes before 20
	if idx1, idx2 := strings.Index(out, "Invoices"), strings.Index(out, "Spam to Junk"); idx1 < 0 || idx2 < idx1 {
		t.Fatalf("wrong priority ordering:\n%s", out)
	}
	for _, want := range []string{`require ["fileinto"];`, `if header :contains "Subject" "Invoice \"2026\""`, `redirect "accounting@example.com";`, `if header :is "X-Spam" "Yes"`, `fileinto "Junk";`} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered script missing %q:\n%s", want, out)
		}
	}

	// Empty / all disabled returns ""
	empty, err := RenderSieve(rules[:1])
	if err != nil || empty != "" {
		t.Fatalf("expected empty script, got %q, %v", empty, err)
	}

	// Injection attempts fail
	for _, bad := range []SieveRule{
		{Name: "bad", Priority: 1, MatchField: "subject", MatchOp: "contains", MatchValue: "x\nredirect \"evil@a.b\"", Action: "discard"},
		{Name: "bad2", Priority: 1, MatchField: "subject", MatchOp: "contains", MatchValue: "ok", Action: "fileinto", ActionValue: "../../etc"},
		{Name: "bad3", Priority: 1, MatchField: "subject", MatchOp: "contains", MatchValue: "ok", Action: "redirect", ActionValue: "not-an-email"},
	} {
		if err := ValidateSieveRule(bad); err == nil {
			t.Errorf("expected rejection for %+v", bad)
		}
	}
}
