package webstack

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	reCronField = regexp.MustCompile(`^(\*(/[1-9][0-9]*)?|[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*)$`)
	cronMacros  = map[string]string{
		"@hourly":   "hourly",
		"@daily":    "daily",
		"@midnight": "daily",
		"@weekly":   "weekly",
		"@monthly":  "monthly",
	}
	cronBins = map[string]bool{"php": true, "/usr/bin/curl": true, "curl": true, "wp": true}
)

// CronToOnCalendar converts a standard 5-field cron expression or macro into a
// systemd OnCalendar string, rejecting invalid syntax.
func CronToOnCalendar(expr string) (string, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" || strings.ContainsAny(expr, "\x00\r\n") {
		return "", invalid("schedule is required")
	}
	if m, ok := cronMacros[strings.ToLower(expr)]; ok {
		return m, nil
	}
	if strings.HasPrefix(strings.ToLower(expr), "@every ") {
		d, err := time.ParseDuration(strings.TrimSpace(expr[len("@every "):]))
		if err != nil || d < 10*time.Second {
			return "", invalid("@every interval must be a valid duration >= 10s (e.g. @every 30s, @every 5m)")
		}
		return expr, nil
	}
	parts := strings.Fields(expr)
	var secF, minF, hourF, domF, monF, dowF string
	switch len(parts) {
	case 5:
		secF, minF, hourF, domF, monF, dowF = "00", parts[0], parts[1], parts[2], parts[3], parts[4]
	case 6:
		secF, minF, hourF, domF, monF, dowF = parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]
		if err := checkCronBounds(secF, 0, 59); err != nil {
			return "", err
		}
	default:
		return "", invalid("cron schedule must have 5 fields (min hour day month weekday), 6 fields (sec min hour day month weekday), or @hourly/@daily/@weekly/@monthly/@every")
	}
	if err := checkCronBounds(minF, 0, 59); err != nil {
		return "", err
	}
	if err := checkCronBounds(hourF, 0, 23); err != nil {
		return "", err
	}
	if err := checkCronBounds(domF, 1, 31); err != nil {
		return "", err
	}
	if err := checkCronBounds(monF, 1, 12); err != nil {
		return "", err
	}
	if err := checkCronBounds(dowF, 0, 7); err != nil {
		return "", err
	}

	toCal := func(f string, pad int) string {
		if f == "*" {
			return "*"
		}
		if step, ok := strings.CutPrefix(f, "*/"); ok {
			return "00/" + step
		}
		segs := strings.Split(f, ",")
		for i, seg := range segs {
			if a, b, ok := strings.Cut(seg, "-"); ok {
				segs[i] = padNum(a, pad) + ".." + padNum(b, pad)
			} else {
				segs[i] = padNum(seg, pad)
			}
		}
		return strings.Join(segs, ",")
	}

	dow := ""
	if dowF != "*" {
		names := []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}
		var out []string
		for _, tok := range strings.Split(dowF, ",") {
			if n, err := strconv.Atoi(tok); err == nil && n >= 0 && n <= 7 {
				out = append(out, names[n])
			} else {
				return "", invalid("weekday %q must be numeric list 0..7 or *", dowF)
			}
		}
		dow = strings.Join(out, ",") + " "
	}
	return fmt.Sprintf("%s*-%s-%s %s:%s:%s", dow, toCal(monF, 2), toCal(domF, 2), toCal(hourF, 2), toCal(minF, 2), toCal(secF, 2)), nil
}

func padNum(s string, width int) string {
	n, _ := strconv.Atoi(s)
	return fmt.Sprintf("%0*d", width, n)
}

func checkCronBounds(f string, lo, hi int) error {
	if !reCronField.MatchString(f) {
		return invalid("invalid cron field %q", f)
	}
	if f == "*" {
		return nil
	}
	if step, ok := strings.CutPrefix(f, "*/"); ok {
		v, err := strconv.Atoi(step)
		if err != nil || v < 1 || v > hi {
			return invalid("invalid step %q", f)
		}
		return nil
	}
	for _, seg := range strings.Split(f, ",") {
		a, b, hasRange := strings.Cut(seg, "-")
		va, err1 := strconv.Atoi(a)
		if err1 != nil || va < lo || va > hi {
			return invalid("cron value %q outside %d..%d", seg, lo, hi)
		}
		if hasRange {
			vb, err2 := strconv.Atoi(b)
			if err2 != nil || vb < va || vb > hi {
				return invalid("cron range %q invalid", seg)
			}
		}
	}
	return nil
}

// ParseCronArgv splits a plain command line into argv tokens, rejecting shell meta-syntax.
func ParseCronArgv(cmd string) ([]string, error) {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" || len(cmd) > 512 || strings.ContainsAny(cmd, "\x00\r\n;|&`$><") {
		return nil, invalid("command must be plain executable arguments without shell operators (|, &, ;, `, $, >, <)")
	}
	argv := strings.Fields(cmd)
	if len(argv) == 0 || len(argv) > 32 {
		return nil, invalid("command needs 1 to 32 arguments")
	}
	exe := argv[0]
	if !cronBins[exe] && !strings.HasPrefix(exe, "public_html/") {
		return nil, invalid("allowed cron executables are php, curl, wp, or public_html/<script>")
	}
	for _, a := range argv {
		if strings.Contains(a, "..") {
			return nil, invalid("parent directory traversal (..) is not allowed in cron commands")
		}
	}
	return argv, nil
}
