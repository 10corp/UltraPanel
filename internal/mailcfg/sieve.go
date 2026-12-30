package mailcfg

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// SieveRule is a structured server-side Dovecot filter rule for one mailbox.
type SieveRule struct {
	ID          string
	Name        string
	Priority    int
	Enabled     bool
	MatchField  string // subject | from | to | header_spam
	MatchOp     string // contains | is | matches
	MatchValue  string
	Action      string // fileinto | redirect | discard | reject
	ActionValue string
}

var (
	reSieveFolder = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,63}$`)
	validFields   = []string{"subject", "from", "to", "header_spam"}
	validOps      = []string{"contains", "is", "matches"}
	validActions  = []string{"fileinto", "redirect", "discard", "reject"}
)

func safeSingleLine(s string, maxLen int) bool {
	return len(s) <= maxLen && !strings.ContainsAny(s, "\x00\r\n")
}

// ValidateSieveRule checks every field cleanly so unsafe Sieve code cannot be injected.
func ValidateSieveRule(r SieveRule) error {
	if strings.TrimSpace(r.Name) == "" || !safeSingleLine(r.Name, 64) {
		return Error("Filter name is required (up to 64 characters).")
	}
	if r.Priority < 1 || r.Priority > 9999 {
		return Error("Priority must be between 1 and 9999.")
	}
	if !slices.Contains(validFields, r.MatchField) {
		return Error("Unsupported match field.")
	}
	if !slices.Contains(validOps, r.MatchOp) {
		return Error("Unsupported match operator.")
	}
	if r.MatchField != "header_spam" {
		if strings.TrimSpace(r.MatchValue) == "" || !safeSingleLine(r.MatchValue, 200) {
			return Error("Match pattern is required (up to 200 characters).")
		}
	} else if !safeSingleLine(r.MatchValue, 64) {
		return Error("Match value is invalid.")
	}
	if !slices.Contains(validActions, r.Action) {
		return Error("Unsupported filter action.")
	}
	switch r.Action {
	case "fileinto":
		f := strings.TrimSpace(r.ActionValue)
		if !reSieveFolder.MatchString(f) || strings.Contains(f, "..") {
			return Error("Target folder may contain letters, digits, spaces, '.', '_', '-', and '/'.")
		}
	case "redirect":
		if _, _, err := ParseAddress(r.ActionValue); err != nil {
			return Error("Redirect destination must be a valid email address.")
		}
	case "reject":
		if strings.TrimSpace(r.ActionValue) == "" || !safeSingleLine(r.ActionValue, 200) {
			return Error("Reject message is required (up to 200 characters).")
		}
	}
	return nil
}

func sieveStr(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

// RenderSieve produces a Dovecot Pigeonhole Sieve script from validated rules.
func RenderSieve(rules []SieveRule) (string, error) {
	active := make([]SieveRule, 0, len(rules))
	hasFileinto, hasReject := false, false
	for _, r := range rules {
		if err := ValidateSieveRule(r); err != nil {
			return "", err
		}
		if !r.Enabled {
			continue
		}
		if r.Action == "fileinto" {
			hasFileinto = true
		}
		if r.Action == "reject" {
			hasReject = true
		}
		active = append(active, r)
	}
	if len(active) == 0 {
		return "", nil
	}
	sort.SliceStable(active, func(i, j int) bool {
		if active[i].Priority != active[j].Priority {
			return active[i].Priority < active[j].Priority
		}
		return active[i].Name < active[j].Name
	})

	var reqs []string
	if hasFileinto {
		reqs = append(reqs, `"fileinto"`)
	}
	if hasReject {
		reqs = append(reqs, `"reject"`)
	}
	var b strings.Builder
	b.WriteString("# Managed by panel-agent (Sieve filters). Local edits are overwritten.\n")
	if len(reqs) > 0 {
		fmt.Fprintf(&b, "require [%s];\n\n", strings.Join(reqs, ", "))
	}

	for _, r := range active {
		fmt.Fprintf(&b, "# rule: %s (priority %d)\n", strings.ReplaceAll(r.Name, "\n", " "), r.Priority)
		if r.MatchField == "header_spam" {
			b.WriteString(`if header :is "X-Spam" "Yes" {` + "\n")
		} else {
			hdr := map[string]string{"subject": "Subject", "from": "From", "to": "To"}[r.MatchField]
			fmt.Fprintf(&b, "if header :%s %s %s {\n", r.MatchOp, sieveStr(hdr), sieveStr(r.MatchValue))
		}
		switch r.Action {
		case "fileinto":
			fmt.Fprintf(&b, "  fileinto %s;\n  stop;\n", sieveStr(strings.TrimSpace(r.ActionValue)))
		case "redirect":
			fmt.Fprintf(&b, "  redirect %s;\n  stop;\n", sieveStr(strings.ToLower(strings.TrimSpace(r.ActionValue))))
		case "discard":
			b.WriteString("  discard;\n  stop;\n")
		case "reject":
			fmt.Fprintf(&b, "  reject %s;\n  stop;\n", sieveStr(strings.TrimSpace(r.ActionValue)))
		}
		b.WriteString("}\n\n")
	}
	return b.String(), nil
}

// Autoresponder models a vacation / out-of-office reply compiled safely to Sieve.
type Autoresponder struct {
	Enabled bool
	Address string
	Subject string
	Body    string
	Days    int // reply rate limit in days (1..90, default 7)
}

func RenderVacationSieve(ar Autoresponder) (string, error) {
	if !ar.Enabled {
		return "", nil
	}
	if _, _, err := ParseAddress(ar.Address); err != nil {
		return "", Error("Autoresponder address must be a valid email address.")
	}
	subj := strings.TrimSpace(ar.Subject)
	if subj == "" || !safeSingleLine(subj, 150) {
		return "", Error("Autoresponder subject is required (up to 150 single-line chars).")
	}
	body := strings.TrimSpace(ar.Body)
	if body == "" || len(body) > 4000 || strings.ContainsRune(body, 0) {
		return "", Error("Autoresponder message body is required (up to 4000 chars).")
	}
	days := ar.Days
	if days < 1 {
		days = 7
	}
	if days > 90 {
		days = 90
	}
	return fmt.Sprintf("# Managed by panel-agent (Autoresponder).\nrequire [\"vacation\"];\nvacation :days %d :addresses [%s] :subject %s %s;\n",
		days, sieveStr(strings.ToLower(strings.TrimSpace(ar.Address))), sieveStr(subj), sieveStr(body)), nil
}
