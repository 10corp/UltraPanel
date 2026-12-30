package dnszone

import (
	"fmt"
	"strconv"
	"strings"
)

// ParseBINDZone parses raw RFC 1035 / BIND9 zone text (including multiline parenthesized
// records and trailing `; comment` annotations) into validated, normalized Records.
// Rejects unsafe master directives ($INCLUDE, $GENERATE) and verifies Check(origin, rs).
func ParseBINDZone(origin, raw string) ([]Record, error) {
	return ParseBINDZoneWithFallbackNS(origin, raw, nil)
}

// ParseBINDZoneWithFallbackNS parses BIND9 / Cloudflare zone text and preserves fallbackNS
// (@ NS records) when the imported file omits apex NS entries (common in Cloudflare exports).
func ParseBINDZoneWithFallbackNS(origin, raw string, fallbackNS []Record) ([]Record, error) {
	origin = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(origin)), ".")
	if !ValidOrigin(origin) {
		return nil, Error("Invalid zone domain.")
	}
	raw = strings.TrimPrefix(raw, "\ufeff")
	if strings.ContainsRune(raw, '\r') {
		raw = strings.ReplaceAll(raw, "\r\n", "\n")
		if strings.ContainsRune(raw, '\r') {
			return nil, Error("Carriage returns are not allowed in zone files.")
		}
	}

	rawLines := strings.Split(raw, "\n")
	defaultTTL := uint32(3600)
	lastOwner := "@"
	var out []Record

	for i := 0; i < len(rawLines); i++ {
		line := rawLines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "$") {
			fields := strings.Fields(trimmed)
			switch strings.ToUpper(fields[0]) {
			case "$TTL":
				if len(fields) >= 2 {
					if ttl, ok := parseTTLToken(fields[1]); ok {
						defaultTTL = ttl
					}
				}
			case "$ORIGIN":
				if len(fields) >= 2 {
					org := strings.TrimSuffix(strings.ToLower(fields[1]), ".")
					if org != origin {
						return nil, Error(fmt.Sprintf("Zone $ORIGIN must match %s.", origin))
					}
				}
			default:
				return nil, Error(fmt.Sprintf("Zone directive %s is not allowed.", fields[0]))
			}
			continue
		}

		// Handle ownerless continuation (leading whitespace) vs explicit owner.
		ownerExplicit := len(line) > 0 && line[0] != ' ' && line[0] != '\t'
		logical, comment := stripBINDComment(trimmed)
		for parenBalance(logical) > 0 && i+1 < len(rawLines) {
			i++
			nextPart, nextComment := stripBINDComment(strings.TrimSpace(rawLines[i]))
			if nextPart != "" {
				logical += " " + nextPart
			}
			if comment == "" && nextComment != "" {
				comment = nextComment
			}
		}
		logical = strings.NewReplacer("(", " ", ")", " ").Replace(logical)
		tokens := tokenizeBIND(logical)
		if len(tokens) < 2 {
			continue
		}

		idx := 0
		owner := lastOwner
		if ownerExplicit {
			owner = tokens[0]
			lastOwner = owner
			idx = 1
		}

		ttl := defaultTTL
		// Parse optional TTL and CLASS (IN) in either order.
		for step := 0; step < 2 && idx < len(tokens); step++ {
			upper := strings.ToUpper(tokens[idx])
			if upper == "IN" {
				idx++
				continue
			}
			if parsedTTL, ok := parseTTLToken(tokens[idx]); ok {
				ttl = parsedTTL
				// Cloudflare BIND exports encode "Auto" TTL as 1.
				if ttl == 1 {
					ttl = defaultTTL
				}
				idx++
				continue
			}
			break
		}
		if idx >= len(tokens) {
			continue
		}

		recType := strings.ToUpper(tokens[idx])
		idx++
		if recType == "SOA" {
			continue
		}
		rest := tokens[idx:]
		if len(rest) == 0 {
			return nil, Error(fmt.Sprintf("Missing record data for %s %s.", owner, recType))
		}

		var rec Record
		rec.Name = owner
		rec.Type = recType
		rec.TTL = ttl
		rec.Comment = comment

		switch recType {
		case "MX":
			if len(rest) < 2 {
				return nil, Error("MX record must include priority and host.")
			}
			prio, err := strconv.ParseUint(rest[0], 10, 16)
			if err != nil {
				return nil, Error("Invalid MX priority.")
			}
			rec.Priority = uint32(prio)
			rec.Content = rest[1]
		case "SRV":
			if len(rest) < 4 {
				return nil, Error("SRV record must include priority, weight, port, and target.")
			}
			prio, err := strconv.ParseUint(rest[0], 10, 16)
			if err != nil {
				return nil, Error("Invalid SRV priority.")
			}
			rec.Priority = uint32(prio)
			rec.Content = strings.Join(rest[1:4], " ")
		case "TXT":
			rec.Content = strings.Join(rest, "")
		case "CAA":
			if len(rest) < 3 {
				return nil, Error(`CAA: enter "flags tag value".`)
			}
			rec.Content = fmt.Sprintf(`%s %s "%s"`, rest[0], rest[1], strings.Join(rest[2:], " "))
		default:
			rec.Content = strings.Join(rest, " ")
		}

		norm, err := Normalize(origin, rec)
		if err != nil {
			return nil, err
		}
		out = append(out, norm)
	}

	hasApexNS := false
	for _, r := range out {
		if r.Name == "@" && r.Type == "NS" {
			hasApexNS = true
			break
		}
	}
	if !hasApexNS && len(fallbackNS) > 0 {
		out = append(append([]Record{}, fallbackNS...), out...)
	}

	if err := Check(origin, out); err != nil {
		return nil, err
	}
	return out, nil
}

func recordDedupKey(r Record) string {
	return r.Name + "|" + r.Type + "|" + strconv.FormatUint(uint64(r.Priority), 10) + "|" + r.Content
}

// MergeRecords merges incoming validated records onto existing zone records (Cloudflare-style import):
// exact duplicates (name, type, priority, content) are skipped, new records are appended, and the
// full combined zone is checked against RFC constraints (CNAME conflicts, limits, apex NS).
func MergeRecords(origin string, existing, incoming []Record) (merged, added []Record, skipped int, err error) {
	seen := make(map[string]bool, len(existing)+len(incoming))
	merged = make([]Record, 0, len(existing)+len(incoming))
	for _, r := range existing {
		norm, nerr := Normalize(origin, r)
		if nerr != nil {
			return nil, nil, 0, nerr
		}
		k := recordDedupKey(norm)
		if !seen[k] {
			seen[k] = true
			merged = append(merged, norm)
		}
	}
	for _, r := range incoming {
		norm, nerr := Normalize(origin, r)
		if nerr != nil {
			return nil, nil, 0, nerr
		}
		k := recordDedupKey(norm)
		if seen[k] {
			skipped++
			continue
		}
		seen[k] = true
		added = append(added, norm)
		merged = append(merged, norm)
	}
	if cerr := Check(origin, merged); cerr != nil {
		return nil, nil, 0, cerr
	}
	return merged, added, skipped, nil
}

func parseTTLToken(tok string) (uint32, bool) {
	if tok == "" {
		return 0, false
	}
	if n, err := strconv.ParseUint(tok, 10, 32); err == nil {
		return uint32(n), true
	}
	last := tok[len(tok)-1]
	mult := uint64(0)
	switch last {
	case 's', 'S':
		mult = 1
	case 'm', 'M':
		mult = 60
	case 'h', 'H':
		mult = 3600
	case 'd', 'D':
		mult = 86400
	case 'w', 'W':
		mult = 604800
	default:
		return 0, false
	}
	n, err := strconv.ParseUint(tok[:len(tok)-1], 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n * mult), true
}

func stripBINDComment(s string) (code, comment string) {
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if c == ';' && !inQuote {
			return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:])
		}
	}
	return strings.TrimSpace(s), ""
}

func parenBalance(s string) int {
	bal, inQuote, escaped := 0, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote {
			if c == '(' {
				bal++
			} else if c == ')' {
				bal--
			}
		}
	}
	return bal
}

func tokenizeBIND(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote, hasToken, escaped := false, false, false
	flush := func() {
		if hasToken {
			out = append(out, cur.String())
			cur.Reset()
			hasToken = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			hasToken = true
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			hasToken = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			hasToken = true
			continue
		}
		if !inQuote && (c == ' ' || c == '\t') {
			flush()
			continue
		}
		cur.WriteByte(c)
		hasToken = true
	}
	flush()
	return out
}
