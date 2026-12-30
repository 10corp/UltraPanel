package dnszone

import (
	"bytes"
	"encoding/csv"
	"io"
	"slices"
	"strconv"
	"strings"
)

// RenderCSV serializes normalized zone records as RFC 4180 CSV (`<domain>.csv`),
// compatible with spreadsheets and DNS migration tools.
func RenderCSV(rs []Record) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"name", "type", "content", "ttl", "priority", "comment"}); err != nil {
		return nil, err
	}
	for _, r := range rs {
		prio := ""
		if r.Type == "MX" || r.Type == "SRV" {
			prio = strconv.FormatUint(uint64(r.Priority), 10)
		}
		if err := w.Write([]string{
			r.Name,
			r.Type,
			r.Content,
			strconv.FormatUint(uint64(r.TTL), 10),
			prio,
			r.Comment,
		}); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ParseCSVZone parses CSV DNS records (headered or headerless, e.g. Cloudflare/registrar
// spreadsheets such as <domain>.csv) into validated, normalized Records checked via Check.
func ParseCSVZone(origin, raw string) ([]Record, error) {
	return ParseCSVZoneWithFallbackNS(origin, raw, nil)
}

// ParseCSVZoneWithFallbackNS parses CSV DNS records and preserves fallbackNS (@ NS)
// when the exported CSV (e.g., Cloudflare API record dumps) omits apex NS records.
func ParseCSVZoneWithFallbackNS(origin, raw string, fallbackNS []Record) ([]Record, error) {
	origin = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(origin)), ".")
	if !ValidOrigin(origin) {
		return nil, Error("Invalid zone domain.")
	}
	// Strip UTF-8 BOM if exported by Excel / Windows tools.
	raw = strings.TrimPrefix(raw, "\ufeff")
	r := csv.NewReader(strings.NewReader(raw))
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true

	var rows [][]string
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, Error("Invalid CSV format: " + err.Error())
		}
		nonEmpty := false
		for _, cell := range rec {
			if strings.TrimSpace(cell) != "" {
				nonEmpty = true
				break
			}
		}
		if !nonEmpty || strings.HasPrefix(strings.TrimSpace(rec[0]), "#") {
			continue
		}
		rows = append(rows, rec)
	}
	if len(rows) == 0 {
		return nil, Error("CSV file contains no DNS records.")
	}

	idxName, idxType, idxContent, idxTTL, idxPrio, idxComment := -1, -1, -1, -1, -1, -1
	startRow := 0

	// Detect header row by matching common DNS CSV column names.
	first := rows[0]
	for i, h := range first {
		switch strings.ToLower(strings.TrimSpace(h)) {
		case "name", "host", "hostname", "subdomain", "record", "record name":
			idxName = i
		case "type", "record type", "record_type":
			idxType = i
		case "content", "value", "data", "target", "answer", "address", "ip":
			idxContent = i
		case "ttl":
			idxTTL = i
		case "priority", "prio", "preference", "mx_priority":
			idxPrio = i
		case "comment", "notes", "note", "description":
			idxComment = i
		}
	}
	if idxType >= 0 && idxContent >= 0 {
		startRow = 1
		if idxName < 0 {
			idxName = 0
		}
	} else {
		// Headerless fallback: support `Name,Type,Content[,TTL,Priority,Comment]`
		// or `Type,Name,Content[,TTL,Priority,Comment]`.
		col0Type := slices.Contains(Types, strings.ToUpper(strings.TrimSpace(first[0])))
		if col0Type && len(first) >= 3 {
			idxType, idxName, idxContent, idxTTL, idxPrio, idxComment = 0, 1, 2, 3, 4, 5
		} else {
			idxName, idxType, idxContent, idxTTL, idxPrio, idxComment = 0, 1, 2, 3, 4, 5
		}
	}

	cell := func(row []string, idx int) string {
		if idx < 0 || idx >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[idx])
	}

	var out []Record
	for _, row := range rows[startRow:] {
		typ := strings.ToUpper(cell(row, idxType))
		if typ == "" || typ == "SOA" {
			continue
		}
		name := cell(row, idxName)
		content := cell(row, idxContent)
		ttl := uint32(3600)
		if ttlStr := cell(row, idxTTL); ttlStr != "" && !strings.EqualFold(ttlStr, "auto") {
			if parsed, ok := parseTTLToken(ttlStr); ok {
				ttl = parsed
				if ttl == 1 {
					ttl = 3600
				}
			} else {
				return nil, Error("Invalid CSV TTL value: " + ttlStr)
			}
		}
		var prio uint32
		if prioStr := cell(row, idxPrio); prioStr != "" {
			n, err := strconv.ParseUint(prioStr, 10, 16)
			if err != nil {
				return nil, Error("Invalid CSV priority value: " + prioStr)
			}
			prio = uint32(n)
		}
		// Tolerate combined "10 mail.example.com" in content when priority column is blank.
		if typ == "MX" && idxPrio < 0 || (typ == "MX" && cell(row, idxPrio) == "" && strings.Contains(content, " ")) {
			if f := strings.Fields(content); len(f) == 2 {
				if n, err := strconv.ParseUint(f[0], 10, 16); err == nil {
					prio = uint32(n)
					content = f[1]
				}
			}
		}
		norm, err := Normalize(origin, Record{
			Name:     name,
			Type:     typ,
			TTL:      ttl,
			Priority: prio,
			Content:  content,
			Comment:  cell(row, idxComment),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, norm)
	}

	out = appendFallbackNS(origin, out, fallbackNS)
	if err := Check(origin, out); err != nil {
		return nil, err
	}
	return out, nil
}

func appendFallbackNS(origin string, rs, fallbackNS []Record) []Record {
	if len(fallbackNS) == 0 || slices.ContainsFunc(rs, func(r Record) bool { return r.Name == "@" && r.Type == "NS" }) {
		return rs
	}
	for _, ns := range fallbackNS {
		if norm, err := Normalize(origin, ns); err == nil && norm.Name == "@" && norm.Type == "NS" {
			rs = append(rs, norm)
		}
	}
	return rs
}
