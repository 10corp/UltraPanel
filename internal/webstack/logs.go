package webstack

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"
)

// AccessLogEntry is a parsed HTTP request line from Caddy's structured JSON access logs
// or a plain Apache/Nginx error log line.
type AccessLogEntry struct {
	Timestamp string  `json:"timestamp"`
	ClientIP  string  `json:"client_ip"`
	Method    string  `json:"method"`
	URI       string  `json:"uri"`
	Status    int     `json:"status"`
	Size      int64   `json:"size"`
	DurationS float64 `json:"duration_s"`
	Raw       string  `json:"raw"`
}

// ParseAccessLog reads log lines from r, keeping up to `limit` newest matching entries.
func ParseAccessLog(r io.Reader, statusClass, query string, limit int) []AccessLogEntry {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := strings.ToLower(strings.TrimSpace(query))
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 2<<20)

	var all []AccessLogEntry
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(line), q) {
			continue
		}
		entry := AccessLogEntry{Raw: line}
		var cj struct {
			TS      float64 `json:"ts"`
			Status  int     `json:"status"`
			Size    int64   `json:"size"`
			Dur     float64 `json:"duration"`
			Request struct {
				RemoteIP string `json:"remote_ip"`
				ClientIP string `json:"client_ip"`
				Method   string `json:"method"`
				URI      string `json:"uri"`
			} `json:"request"`
		}
		if json.Unmarshal([]byte(line), &cj) == nil && cj.Request.Method != "" {
			entry.Status = cj.Status
			entry.Size = cj.Size
			entry.DurationS = cj.Dur
			entry.Method = cj.Request.Method
			entry.URI = cj.Request.URI
			entry.ClientIP = cj.Request.ClientIP
			if entry.ClientIP == "" {
				entry.ClientIP = cj.Request.RemoteIP
			}
		}
		switch statusClass {
		case "2xx":
			if entry.Status < 200 || entry.Status >= 300 {
				continue
			}
		case "3xx":
			if entry.Status < 300 || entry.Status >= 400 {
				continue
			}
		case "4xx":
			if entry.Status < 400 || entry.Status >= 500 {
				continue
			}
		case "5xx":
			if entry.Status < 500 || entry.Status >= 600 {
				continue
			}
		}
		all = append(all, entry)
	}
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	// Reverse so newest entries appear first.
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	return all
}
