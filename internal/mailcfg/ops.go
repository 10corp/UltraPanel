package mailcfg

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// QueueItem represents one queued message reported by `postqueue -j`.
type QueueItem struct {
	QueueID     string   `json:"queue_id"`
	QueueName   string   `json:"queue_name"`
	ArrivalTime int64    `json:"arrival_time"`
	Size        int64    `json:"message_size"`
	Sender      string   `json:"sender"`
	Recipients  []string `json:"recipients"`
	Reason      string   `json:"reason"`
}

// ParsePostqueueJSON decodes newline-delimited JSON output from `postqueue -j`.
func ParsePostqueueJSON(raw []byte) []QueueItem {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 32<<10), 2<<20)
	var out []QueueItem
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rawObj struct {
			QueueID     string `json:"queue_id"`
			QueueName   string `json:"queue_name"`
			ArrivalTime int64  `json:"arrival_time"`
			Size        int64  `json:"message_size"`
			Sender      string `json:"sender"`
			Recipients  []struct {
				Address     string `json:"address"`
				DelayReason string `json:"delay_reason"`
			} `json:"recipients"`
		}
		if json.Unmarshal(line, &rawObj) != nil || rawObj.QueueID == "" {
			continue
		}
		item := QueueItem{
			QueueID:     rawObj.QueueID,
			QueueName:   rawObj.QueueName,
			ArrivalTime: rawObj.ArrivalTime,
			Size:        rawObj.Size,
			Sender:      rawObj.Sender,
		}
		for _, r := range rawObj.Recipients {
			item.Recipients = append(item.Recipients, r.Address)
			if item.Reason == "" && r.DelayReason != "" {
				item.Reason = r.DelayReason
			}
		}
		out = append(out, item)
	}
	return out
}

var reQueueID = regexp.MustCompile(`^[A-Za-z0-9]{6,24}$`)

// QueueActionArgs validates a Postfix queue management command (`flush`, `retry`, `hold`, `release`, `delete`).
func QueueActionArgs(action, queueID string) (bin string, args []string, err error) {
	switch action {
	case "flush":
		return "postqueue", []string{"-f"}, nil
	case "delete-all":
		return "postsuper", []string{"-d", "ALL"}, nil
	case "retry":
		if !reQueueID.MatchString(queueID) {
			return "", nil, Error("Invalid Postfix queue ID.")
		}
		return "postqueue", []string{"-i", queueID}, nil
	case "hold":
		if !reQueueID.MatchString(queueID) {
			return "", nil, Error("Invalid Postfix queue ID.")
		}
		return "postsuper", []string{"-h", queueID}, nil
	case "release":
		if !reQueueID.MatchString(queueID) {
			return "", nil, Error("Invalid Postfix queue ID.")
		}
		return "postsuper", []string{"-H", queueID}, nil
	case "delete":
		if !reQueueID.MatchString(queueID) {
			return "", nil, Error("Invalid Postfix queue ID.")
		}
		return "postsuper", []string{"-d", queueID}, nil
	default:
		return "", nil, fmt.Errorf("mailcfg: unsupported queue action %q", action)
	}
}

// DeliveryEvent summarizes a Postfix mail delivery / rejection log entry.
type DeliveryEvent struct {
	Timestamp string `json:"timestamp"`
	QueueID   string `json:"queue_id"`
	Direction string `json:"direction"` // sent | received
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Status    string `json:"status"` // delivered | deferred | bounced | rejected
	Detail    string `json:"detail"`
}

var (
	reLogQID    = regexp.MustCompile(`\b([A-F0-9]{8,16}):`)
	reLogFrom   = regexp.MustCompile(`from=<([^>]*)>`)
	reLogTo     = regexp.MustCompile(`to=<([^>]*)>`)
	reLogStatus = regexp.MustCompile(`status=(sent|deferred|bounced|expired)\s*\(([^)]*)\)`)
)

// ParseMailLog parses Postfix log lines filtered by domain (or email substring) and status, newest first.
func ParseMailLog(r io.Reader, filterDomain, statusFilter string, limit int) []DeliveryEvent {
	if limit <= 0 || limit > 500 {
		limit = 150
	}
	dom := strings.ToLower(strings.TrimSpace(filterDomain))
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 32<<10), 1<<20)

	byQIDFrom := map[string]string{}
	var all []DeliveryEvent
	for sc.Scan() {
		line := sc.Text()
		qm := reLogQID.FindStringSubmatch(line)
		qid := ""
		if len(qm) == 2 {
			qid = qm[1]
		}
		if fm := reLogFrom.FindStringSubmatch(line); len(fm) == 2 && qid != "" {
			byQIDFrom[qid] = strings.ToLower(fm[1])
		}
		var ev *DeliveryEvent
		if sm := reLogStatus.FindStringSubmatch(line); len(sm) == 3 {
			st := sm[1]
			if st == "sent" {
				st = "delivered"
			}
			to := ""
			if tm := reLogTo.FindStringSubmatch(line); len(tm) == 2 {
				to = strings.ToLower(tm[1])
			}
			from := byQIDFrom[qid]
			ts := ""
			if len(line) >= 15 {
				ts = strings.TrimSpace(line[:19])
			}
			dir := "received"
			if dom != "" && strings.HasSuffix(from, "@"+dom) {
				dir = "sent"
			}
			ev = &DeliveryEvent{
				Timestamp: ts, QueueID: qid, Direction: dir,
				Sender: from, Recipient: to, Status: st, Detail: sm[2],
			}
		} else if strings.Contains(line, "NOQUEUE: reject:") {
			from, to := "", ""
			if fm := reLogFrom.FindStringSubmatch(line); len(fm) == 2 {
				from = strings.ToLower(fm[1])
			}
			if tm := reLogTo.FindStringSubmatch(line); len(tm) == 2 {
				to = strings.ToLower(tm[1])
			}
			ts := ""
			if len(line) >= 15 {
				ts = strings.TrimSpace(line[:19])
			}
			ev = &DeliveryEvent{
				Timestamp: ts, Direction: "received",
				Sender: from, Recipient: to, Status: "rejected", Detail: line,
			}
		}
		if ev == nil {
			continue
		}
		if dom != "" && !strings.HasSuffix(ev.Sender, "@"+dom) && !strings.HasSuffix(ev.Recipient, "@"+dom) {
			continue
		}
		if statusFilter != "" && ev.Status != statusFilter {
			continue
		}
		all = append(all, *ev)
	}
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	return all
}
