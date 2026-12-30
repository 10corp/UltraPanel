package mailcfg

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/10corp/ultrapanel/internal/webstack"
)

// ValkeySocket is where Valkey listens: no TCP at all (ADR-012).
const ValkeySocket = "/run/valkey/valkey.sock"

// RenderValkey is valkey.conf: Unix socket only, protected mode, dangerous commands
// renamed away, an ACL file, evictions limited to keys with a TTL so Bayes data stays.
func RenderValkey(aclFile string, maxMemoryMB int) []byte {
	return []byte(fmt.Sprintf(`# Written by panel-agent (ADR-012). Changes here are lost.
port 0
unixsocket %s
unixsocketperm 770
protected-mode yes
aclfile %s
maxmemory %dmb
maxmemory-policy volatile-lru
save 900 1
save 300 100
appendonly no
dir /var/lib/valkey
rename-command CONFIG ""
rename-command FLUSHALL ""
rename-command FLUSHDB ""
rename-command DEBUG ""
rename-command MODULE ""
`, ValkeySocket, aclFile, maxMemoryMB))
}

// RenderValkeyACL turns the default user off and lets "rspamd" in with the password,
// stored as its SHA-256 (the file holds no password).
func RenderValkeyACL(password string) []byte {
	sum := sha256.Sum256([]byte(password))
	return []byte("user default off\nuser rspamd on #" + hex.EncodeToString(sum[:]) + " ~* &* +@all -@admin\n")
}

// RenderRspamdRedis is Rspamd's local.d/redis.conf.
func RenderRspamdRedis(password string) []byte {
	return []byte(fmt.Sprintf("# Written by panel-agent (ADR-012). Changes here are lost.\nservers = %q;\nusername = \"rspamd\";\npassword = %q;\n",
		ValkeySocket, password))
}

// RenderDKIMSigning is Rspamd's local.d/dkim_signing.conf: sign mail from signed-in
// mailboxes with the key the agent made, only for domains in the selector map.
func RenderDKIMSigning(dkimDir, selectorMap string) []byte {
	return []byte(fmt.Sprintf(`# Written by panel-agent. Changes here are lost.
path = "%s/$domain.$selector.key";
selector_map = %q;
try_fallback = false;
sign_authenticated = true;
sign_local = true;
use_domain = "header";
allow_username_mismatch = false;
`, dkimDir, selectorMap))
}

// RenderSelectors is the selector map: "domain selector" per signing domain.
func RenderSelectors(selectors map[string]string) []byte {
	ls := make([]string, 0, len(selectors))
	for d, s := range selectors {
		ls = append(ls, d+" "+s)
	}
	return lines(ls)
}

// RenderRatelimit is Rspamd's local.d/ratelimit.conf: one bucket per signed-in mailbox,
// "cap / 1h". Mailboxes are grouped by cap (each plan has one), and a rate applies only
// to the mailboxes listed in its selector; mail without a sign-in has no user and is
// never counted, so mail claiming to be from a domain can't use up its mailboxes' cap.
func RenderRatelimit(caps map[string]int) []byte {
	groups := map[int][]string{}
	for addr, n := range caps {
		if n > 0 {
			groups[n] = append(groups[n], addr)
		}
	}
	keys := make([]int, 0, len(groups))
	for n := range groups {
		keys = append(keys, n)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteString("# Written by panel-agent. Changes here are lost.\nrates {\n")
	for _, n := range keys {
		addrs := groups[n]
		slices.Sort(addrs)
		fmt.Fprintf(&b, "  ultrapanel_%d = {\n    selector = \"user.lower.in('%s')\";\n    bucket = { burst = %d; rate = \"%d / 1h\"; };\n  }\n",
			n, strings.Join(addrs, "','"), n, n)
	}
	b.WriteString("}\n")
	return []byte(b.String())
}

// DomainSpamRule carries per-domain Rspamd inbound tag/reject thresholds.
type DomainSpamRule struct {
	Domain       string
	SubjectScore float64
	RejectScore  float64
}

// RenderPostfixInboundHeaders strips client-supplied Settings-ID / internal Rspamd
// headers at Postfix's main boundary so callers cannot spoof outbound classification.
func RenderPostfixInboundHeaders() []byte {
	return []byte(`# Written by panel-agent. Changes here are lost.
/^Settings-ID:/i IGNORE
/^X-Rspamd-/i IGNORE
/^X-Spamd-/i IGNORE
`)
}

// RenderPostfixOutboundHeaders prepends Settings-ID: ultrapanel_outbound exactly once
// on authenticated submission (587/465) and local pickup (non_smtpd_milters).
func RenderPostfixOutboundHeaders() []byte {
	return []byte(`# Written by panel-agent. Changes here are lost.
/^Settings-ID:/i IGNORE
/^X-Rspamd-/i IGNORE
/^From:/i PREPEND Settings-ID: ultrapanel_outbound
`)
}

// RenderPostfixEgressHeaders strips internal Rspamd routing/policy headers before
// outbound SMTP delivery so external recipients never observe Settings-ID or internal tags.
func RenderPostfixEgressHeaders() []byte {
	return []byte(`# Written by panel-agent. Changes here are lost.
/^Settings-ID:/i IGNORE
/^X-Rspamd-/i IGNORE
/^X-Spamd-/i IGNORE
`)
}

// RenderRspamdSettings writes Rspamd local.d/settings.conf:
//   - ultrapanel_outbound_header / ultrapanel_outbound_auth: strict ApisCP-style outbound
//     policy (Bayes, Fuzzy, Neural, SURBL/URL-RBL, ClamAV antivirus, phishing, DKIM, ARC,
//     ratelimit) triggered by authenticated SASL login OR Settings-ID: ultrapanel_outbound.
//   - Per-domain inbound rules overriding subject rewrite and reject thresholds.
func RenderRspamdSettings(domains []DomainSpamRule, outboundReject float64) []byte {
	if outboundReject <= 0 {
		outboundReject = 7.0
	}
	outboundWarn := outboundReject - 3.0
	if outboundWarn < 2.0 {
		outboundWarn = 2.0
	}
	var b strings.Builder
	b.WriteString("# Written by panel-agent. Changes here are lost.\n")
	outboundApply := fmt.Sprintf(`  apply {
    groups_enabled = ["bayes", "fuzzy", "neural", "surbl", "rbl", "antivirus", "phishing", "dkim_signing", "arc", "ratelimit"];
    actions {
      reject = %.1f;
      add_header = %.1f;
      greylist = null;
    }
  }`, outboundReject, outboundWarn)

	fmt.Fprintf(&b, "ultrapanel_outbound_header {\n  priority = high;\n  request_header = {\n    \"Settings-ID\" = \"^ultrapanel_outbound$\";\n  }\n%s\n}\n\n", outboundApply)
	fmt.Fprintf(&b, "ultrapanel_outbound_auth {\n  priority = high;\n  authenticated = yes;\n%s\n}\n", outboundApply)

	sorted := make([]DomainSpamRule, 0, len(domains))
	for _, d := range domains {
		if webstack.ValidDomain(d.Domain) && (d.SubjectScore > 0 || d.RejectScore > 0) {
			sorted = append(sorted, d)
		}
	}
	slices.SortFunc(sorted, func(a, c DomainSpamRule) int { return strings.Compare(a.Domain, c.Domain) })
	for i, d := range sorted {
		subj := d.SubjectScore
		if subj <= 0 {
			subj = 6.0
		}
		rej := d.RejectScore
		if rej <= subj {
			rej = subj + 9.0
		}
		fmt.Fprintf(&b, "\nultrapanel_inbound_%d {\n  priority = medium;\n  authenticated = no;\n  rcpt = \"@%s\";\n  apply {\n    actions {\n      reject = %.1f;\n      rewrite_subject = %.1f;\n      add_header = %.1f;\n    }\n  }\n}\n",
			i, d.Domain, rej, subj, subj)
	}
	return []byte(b.String())
}

// RenderAntivirusConf configures Rspamd's ClamAV scanner (local.d/antivirus.conf).
func RenderAntivirusConf() []byte {
	return []byte(`# Written by panel-agent. Changes here are lost.
clamav {
  action = "reject";
  scan_mime_parts = true;
  attachments_only = false;
  max_size = 20971520;
  scan_timeout = 10.0;
  log_clean = false;
  symbol = "CLAM_VIRUS";
  type = "clamav";
  servers = "/run/clamd.scan/clamd.sock";
  patterns {
    JUST_EICAR = "^Eicar-Test-Signature$";
  }
}
`)
}

// RenderURLRedirectorConf configures Rspamd url_redirector backed by Valkey
// to expand shortened phishing/malware links before URL-RBL scoring.
func RenderURLRedirectorConf() []byte {
	return []byte(`# Written by panel-agent. Changes here are lost.
expire = 1d;
timeout = 5.0;
nested_limit = 3;
max_size = 1048576;
check_ssl = true;
key_prefix = "rdr:";
`)
}

// RenderMultimapConf configures Rspamd multimap blocklists for known phishing/disposable
// sender domains and blocked addresses using safe local map files.
func RenderMultimapConf(mapsDir string) ([]byte, error) {
	if mapsDir == "" || !strings.HasPrefix(mapsDir, "/") || strings.ContainsAny(mapsDir, "\r\n\x00\"\\;") {
		return nil, fmt.Errorf("mailcfg: invalid Rspamd maps dir %q", mapsDir)
	}
	return []byte(fmt.Sprintf(`# Written by panel-agent. Changes here are lost.
ULTRAPANEL_BLOCKED_DOMAINS {
  type = "from";
  filter = "email:domain";
  map = "file://%s/ultrapanel_blocked_domains.map";
  action = "reject";
  prefilter = true;
  score = 12.0;
  description = "UltraPanel blocked phishing or disposable sender domain";
}

ULTRAPANEL_BLOCKED_SENDERS {
  type = "from";
  filter = "email";
  map = "file://%s/ultrapanel_blocked_senders.map";
  action = "reject";
  prefilter = true;
  score = 12.0;
  description = "UltraPanel blocked sender address";
}
`, mapsDir, mapsDir)), nil
}

// RenderDMARCConf enforces DMARC policy actions backed by Valkey.
func RenderDMARCConf() []byte {
	return []byte(`# Written by panel-agent. Changes here are lost.
use_redis = true;
actions {
  reject = "reject";
  quarantine = "add_header";
  softfail = "no action";
}
`)
}

// RenderGreylistConf configures inbound-only greylisting backed by Valkey
// (outbound policies explicitly set greylist = null).
func RenderGreylistConf() []byte {
	return []byte(`# Written by panel-agent. Changes here are lost.
expire = 1d;
timeout = 5min;
key_prefix = "rg";
ipv4_mask = 24;
ipv6_mask = 64;
whitelisted_ip = [];
`)
}

// RenderARCConf enables ARC signing alongside DKIM in local.d/arc.conf.
func RenderARCConf(dkimDir, selectorMap string) []byte {
	return []byte(fmt.Sprintf(`# Written by panel-agent. Changes here are lost.
path = "%s/$domain.$selector.key";
selector_map = %q;
try_fallback = false;
sign_authenticated = true;
sign_inbound = true;
sign_local = true;
use_domain = "header";
allow_username_mismatch = false;
`, dkimDir, selectorMap))
}

// RenderClassifierBayesConf binds Rspamd per-user/global Bayes learning to Valkey.
func RenderClassifierBayesConf() []byte {
	return []byte(`# Written by panel-agent. Changes here are lost.
backend = "redis";
per_user = true;
autolearn {
  spam_threshold = 6.0;
  ham_threshold = -0.5;
  check_balance = true;
  min_balance = 0.9;
}
`)
}

// RenderNeuralConf enables Rspamd's Neural network module backed by Valkey.
func RenderNeuralConf() []byte {
	return []byte(`# Written by panel-agent. Changes here are lost.
enabled = true;
`)
}

// AbuseEvent represents an outbound spam or ratelimit incident detected in Rspamd logs.
type AbuseEvent struct {
	Sender  string  `json:"sender"`
	Reason  string  `json:"reason"`
	Score   float64 `json:"score"`
	Subject string  `json:"subject,omitempty"`
}

var (
	reRspamdUser    = regexp.MustCompile(`\buser:<([^>]+)>`)
	reRspamdFrom    = regexp.MustCompile(`\bfrom:<([^>]+)>`)
	reRspamdScore   = regexp.MustCompile(`\((?:reject|soft reject|add header|rewrite subject)[^[]*\[(-?[0-9]+(?:\.[0-9]+)?)/`)
	reRspamdSubject = regexp.MustCompile(`\bsubject:"([^"]{0,160})"`)
)

// ScanRspamdAbuseLogs inspects Rspamd task log lines for outbound policy violations
// (`ultrapanel_outbound_*`, `RATELIMIT`, `CLAM_VIRUS`, or high outbound score) and returns
// the worst incident seen per authenticated/relay sender.
func ScanRspamdAbuseLogs(r io.Reader, scoreThreshold float64) []AbuseEvent {
	if scoreThreshold <= 0 {
		scoreThreshold = 7.0
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 32<<10), 1<<20)
	worst := map[string]AbuseEvent{}
	for sc.Scan() {
		line := sc.Text()
		isOutbound := strings.Contains(line, "ultrapanel_outbound") || strings.Contains(line, "RATELIMIT")
		if !isOutbound {
			continue
		}
		var sender string
		if m := reRspamdUser.FindStringSubmatch(line); len(m) == 2 {
			sender = strings.ToLower(strings.TrimSpace(m[1]))
		} else if m := reRspamdFrom.FindStringSubmatch(line); len(m) == 2 {
			sender = strings.ToLower(strings.TrimSpace(m[1]))
		}
		if sender == "" || (!strings.Contains(sender, "@")) {
			continue
		}
		var score float64
		if m := reRspamdScore.FindStringSubmatch(line); len(m) == 2 {
			score, _ = strconv.ParseFloat(m[1], 64)
		}
		var subj string
		if m := reRspamdSubject.FindStringSubmatch(line); len(m) == 2 {
			subj = m[1]
		}
		reason := ""
		switch {
		case strings.Contains(line, "CLAM_VIRUS") || strings.Contains(line, "JUST_EICAR"):
			reason = "Outbound malware signature blocked by ClamAV"
		case strings.Contains(line, "RATELIMIT") || strings.Contains(line, "soft reject"):
			reason = "Outbound hourly rate limit exceeded"
		case score >= scoreThreshold || strings.Contains(line, "(reject:"):
			reason = fmt.Sprintf("Outbound spam policy triggered (score %.1f)", score)
		default:
			continue
		}
		prev, ok := worst[sender]
		if !ok || score > prev.Score || strings.Contains(reason, "malware") {
			worst[sender] = AbuseEvent{
				Sender:  sender,
				Reason:  reason,
				Score:   score,
				Subject: subj,
			}
		}
	}
	out := make([]AbuseEvent, 0, len(worst))
	for _, ev := range worst {
		out = append(out, ev)
	}
	slices.SortFunc(out, func(a, b AbuseEvent) int { return strings.Compare(a.Sender, b.Sender) })
	return out
}
