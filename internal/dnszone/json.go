package dnszone

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// JSONRecord is a single record entry compatible with Cloudflare API v4
// (`result` elements) and bare record array exports.
type JSONRecord struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Content  string `json:"content"`
	TTL      uint32 `json:"ttl"`
	Priority uint32 `json:"priority,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

// JSONZoneExport wraps records in a Cloudflare-compatible API payload alongside zone metadata.
type JSONZoneExport struct {
	Origin  string       `json:"origin"`
	Serial  uint32       `json:"serial"`
	Success bool         `json:"success"`
	Result  []JSONRecord `json:"result"`
}

// RenderJSON renders normalized records as pretty-printed Cloudflare-compatible JSON (`<domain>.json`).
func RenderJSON(origin string, serial uint32, rs []Record) ([]byte, error) {
	org := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(origin)), ".")
	out := JSONZoneExport{
		Origin:  org,
		Serial:  serial,
		Success: true,
		Result:  make([]JSONRecord, 0, len(rs)),
	}
	for _, r := range rs {
		name := r.Name
		if name == "@" {
			name = org
		} else if !strings.Contains(name, ".") {
			name = name + "." + org
		}
		out.Result = append(out.Result, JSONRecord{
			Name:     name,
			Type:     r.Type,
			Content:  r.Content,
			TTL:      r.TTL,
			Priority: r.Priority,
			Comment:  r.Comment,
		})
	}
	return json.MarshalIndent(out, "", "  ")
}

// ParseJSONZone parses Cloudflare REST API v4 zone dumps (`{"result":[...]}`),
// bare JSON record arrays (`[...]`), or PowerDNS API v1 zone exports (`{"rrsets":[...]}`)
// into validated, normalized Records.
func ParseJSONZone(origin, raw string) ([]Record, error) {
	return ParseJSONZoneWithFallbackNS(origin, raw, nil)
}

// ParseJSONZoneWithFallbackNS parses DNS JSON records and preserves fallbackNS (@ NS)
// when the source JSON (e.g., Cloudflare API GET /dns_records dumps) omits apex NS records.
func ParseJSONZoneWithFallbackNS(origin, raw string, fallbackNS []Record) ([]Record, error) {
	origin = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(origin)), ".")
	if !ValidOrigin(origin) {
		return nil, Error("Invalid zone domain.")
	}
	trim := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if trim == "" {
		return nil, Error("JSON input is empty.")
	}

	var parsed []JSONRecord
	if strings.HasPrefix(trim, "[") {
		if err := json.Unmarshal([]byte(trim), &parsed); err != nil {
			return nil, Error("Invalid DNS JSON array: " + err.Error())
		}
	} else {
		var envelope struct {
			Result []JSONRecord    `json:"result"`
			RRSets []PowerDNSRRSet `json:"rrsets"`
		}
		if err := json.Unmarshal([]byte(trim), &envelope); err != nil {
			return nil, Error("Invalid DNS JSON object: " + err.Error())
		}
		switch {
		case len(envelope.Result) > 0:
			parsed = envelope.Result
		case len(envelope.RRSets) > 0:
			for _, set := range envelope.RRSets {
				typ := strings.ToUpper(strings.TrimSpace(set.Type))
				if typ == "" || typ == "SOA" {
					continue
				}
				comment := ""
				if len(set.Comments) > 0 {
					comment = set.Comments[0].Content
				}
				for _, rec := range set.Records {
					if rec.Disabled {
						continue
					}
					content := strings.TrimSpace(rec.Content)
					var prio uint32
					if typ == "MX" || typ == "SRV" {
						if f := strings.Fields(content); len(f) >= 2 {
							if n, perr := strconv.ParseUint(f[0], 10, 16); perr == nil {
								prio = uint32(n)
								content = strings.Join(f[1:], " ")
							}
						}
					}
					parsed = append(parsed, JSONRecord{
						Name:     set.Name,
						Type:     typ,
						Content:  content,
						TTL:      set.TTL,
						Priority: prio,
						Comment:  comment,
					})
				}
			}
		default:
			return nil, Error("JSON contains no DNS records (`result` or `rrsets`).")
		}
	}

	out := make([]Record, 0, len(parsed))
	for _, jr := range parsed {
		typ := strings.ToUpper(strings.TrimSpace(jr.Type))
		if typ == "" || typ == "SOA" {
			continue
		}
		ttl := jr.TTL
		if ttl == 0 || ttl == 1 {
			ttl = 3600 // Cloudflare "Auto" TTL (1) -> 3600
		}
		content := strings.TrimSpace(jr.Content)
		prio := jr.Priority
		if typ == "MX" && prio == 0 && strings.Contains(content, " ") {
			if f := strings.Fields(content); len(f) == 2 {
				if n, err := strconv.ParseUint(f[0], 10, 16); err == nil {
					prio = uint32(n)
					content = f[1]
				}
			}
		}
		norm, err := Normalize(origin, Record{
			Name:     jr.Name,
			Type:     typ,
			TTL:      ttl,
			Priority: prio,
			Content:  content,
			Comment:  jr.Comment,
		})
		if err != nil {
			return nil, fmt.Errorf("%w", err)
		}
		out = append(out, norm)
	}

	out = appendFallbackNS(origin, out, fallbackNS)
	if err := Check(origin, out); err != nil {
		return nil, err
	}
	return out, nil
}
