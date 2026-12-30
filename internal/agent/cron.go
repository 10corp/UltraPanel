package agent

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/cronsched"
	"github.com/10corp/ultrapanel/internal/storage/xfsquota"
	"github.com/10corp/ultrapanel/internal/webstack"
)

const kindCronJob = "cron_job"

// CronReconciler manages scheduled tenant cron jobs. When Scheduler is configured,
// jobs execute directly inside panel-agent's native Go scheduler (5- & 6-field + @every,
// per-job no-overlap mutex, zero systemctl daemon-reload storms) while still isolating
// every run inside user-<uid>.slice / rootless podman exec.
type CronReconciler struct {
	UnitDir   string // fallback systemd unit directory when Scheduler is nil
	Root      string // tenant home root, e.g. /srv/tenants
	Scheduler *cronsched.Scheduler
	Runner    Runner
	FS        HostFS
	Specs     *SpecStore
	DryRun    bool

	mu sync.Mutex
}

var reSafeUnitID = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// CronToOnCalendar converts a standard 5-field cron expression or macro into a
// systemd OnCalendar string, wrapping validation errors with ErrInvalidSpec.
func CronToOnCalendar(expr string) (string, error) {
	cal, err := webstack.CronToOnCalendar(expr)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	return cal, nil
}

// ParseCronArgv splits a plain command line into argv tokens cleanly, rejecting shell meta-syntax.
func ParseCronArgv(cmd string) ([]string, error) {
	argv, err := webstack.ParseCronArgv(cmd)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	return argv, nil
}

func (r *CronReconciler) unitNames(id string) (svc, timer string, err error) {
	if !reSafeUnitID.MatchString(id) || len(id) > 64 {
		return "", "", fmt.Errorf("%w: invalid cron job id", ErrInvalidSpec)
	}
	short := strings.ReplaceAll(id, "-", "")
	if len(short) > 16 {
		short = short[:16]
	}
	return "up-cron-" + short + ".service", "up-cron-" + short + ".timer", nil
}

func quoteSystemdArgs(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		escaped := strings.ReplaceAll(a, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		escaped = strings.ReplaceAll(escaped, `%`, `%%`)
		out[i] = `"` + escaped + `"`
	}
	return strings.Join(out, " ")
}

func (r *CronReconciler) Apply(ctx context.Context, id string, spec *agentv1.CronJobSpec, deleted bool) ([]*agentv1.Condition, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	svc, timer, err := r.unitNames(id)
	if err != nil {
		return nil, err
	}
	dir := r.UnitDir
	if dir == "" {
		dir = "/etc/systemd/system"
	}
	svcPath, timerPath := path.Join(dir, svc), path.Join(dir, timer)

	if deleted {
		if r.Scheduler != nil {
			r.Scheduler.Remove(id)
			if r.Specs != nil {
				_ = r.Specs.Delete(kindCronJob, id)
			}
			return []*agentv1.Condition{cond("Ready", true, "Removed", "cron job removed from native scheduler")}, nil
		}
		_, _ = r.Runner.Run(ctx, []string{"systemctl", "disable", "--now", timer})
		_ = r.FS.RemoveAll(svcPath)
		_ = r.FS.RemoveAll(timerPath)
		_, _ = r.Runner.Run(ctx, []string{"systemctl", "daemon-reload"})
		if r.Specs != nil {
			_ = r.Specs.Delete(kindCronJob, id)
		}
		return []*agentv1.Condition{cond("Ready", true, "Removed", "cron job removed")}, nil
	}

	if spec.GetUnixUid() < xfsquota.MinProjectID || spec.GetUnixUid() > maxUID {
		return nil, fmt.Errorf("%w: unix_uid %d out of range", ErrInvalidSpec, spec.GetUnixUid())
	}
	if len(spec.GetArgv()) == 0 {
		return nil, fmt.Errorf("%w: command argv is required", ErrInvalidSpec)
	}
	for _, a := range spec.GetArgv() {
		if strings.ContainsAny(a, "\r\n\x00") {
			return nil, fmt.Errorf("%w: cron argv contains control characters", ErrInvalidSpec)
		}
	}
	if _, err := webstack.ParseCronArgv(strings.Join(spec.GetArgv(), " ")); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	onCal, err := CronToOnCalendar(spec.GetOnCalendar())
	if err != nil {
		return nil, err
	}
	if pv := spec.GetPhpVersion(); pv != "" && !webstack.ValidPHP(pv) {
		return nil, fmt.Errorf("%w: invalid php_version %q", ErrInvalidSpec, pv)
	}

	uid := spec.GetUnixUid()
	home := path.Join(r.Root, strconv.FormatUint(uint64(uid), 10))
	var execArgv []string
	if pv := spec.GetPhpVersion(); pv != "" {
		cName := fmt.Sprintf("up-php-fpm-%s-%d", webstack.PHPTag(pv), uid)
		execArgv = append([]string{
			"/usr/sbin/runuser", "-u", fmt.Sprintf("t%d", uid), "--",
			"/usr/bin/env", fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", uid),
			fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%d/bus", uid),
			"/usr/bin/podman", "exec", "-w", home, cName,
		}, spec.GetArgv()...)
	} else {
		execArgv = append([]string{"/usr/sbin/runuser", "-u", fmt.Sprintf("t%d", uid), "--"}, spec.GetArgv()...)
	}

	if r.Scheduler != nil {
		isolatedArgv := append([]string{
			"/usr/bin/systemd-run", "--quiet", "--wait", "--collect",
			fmt.Sprintf("--slice=user-%d.slice", uid),
			"--",
		}, execArgv...)
		if err := r.Scheduler.Upsert(cronsched.Job{
			ID:      id,
			UID:     uid,
			Expr:    spec.GetOnCalendar(),
			Argv:    isolatedArgv,
			WorkDir: home,
			Enabled: spec.GetEnabled(),
		}); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
		}
		if r.Specs != nil {
			if err := r.Specs.Put(kindCronJob, id, spec); err != nil {
				return nil, err
			}
		}
		if r.DryRun {
			return []*agentv1.Condition{cond("Ready", true, "DryRun", spec.GetOnCalendar())}, nil
		}
		return []*agentv1.Condition{cond("Ready", true, "Applied", "native Go scheduler: "+spec.GetOnCalendar())}, nil
	}

	svcBody := fmt.Sprintf(`# Managed by panel-agent (cron_job %s).
[Unit]
Description=UltraPanel cron job %s (t%d)

[Service]
Type=oneshot
Slice=user-%d.slice
WorkingDirectory=%s
ExecStart=%s
`, id, id, uid, uid, home, quoteSystemdArgs(execArgv))

	timerBody := fmt.Sprintf(`# Managed by panel-agent (cron_job %s).
[Unit]
Description=UltraPanel cron timer %s (t%d)

[Timer]
OnCalendar=%s
Persistent=true
RandomizedDelaySec=15s

[Install]
WantedBy=timers.target
`, id, id, uid, onCal)

	if err := r.FS.WriteFile(svcPath, []byte(svcBody), 0o644); err != nil {
		return nil, err
	}
	if err := r.FS.WriteFile(timerPath, []byte(timerBody), 0o644); err != nil {
		return nil, err
	}
	if _, err := r.Runner.Run(ctx, []string{"systemctl", "daemon-reload"}); err != nil && !errors.Is(err, ErrDryRun) {
		return nil, err
	}
	stateCmd := []string{"systemctl", "disable", "--now", timer}
	if spec.GetEnabled() {
		stateCmd = []string{"systemctl", "enable", "--now", timer}
	}
	if _, err := r.Runner.Run(ctx, stateCmd); err != nil && !errors.Is(err, ErrDryRun) {
		return nil, err
	}
	if r.Specs != nil {
		if err := r.Specs.Put(kindCronJob, id, spec); err != nil {
			return nil, err
		}
	}
	if r.DryRun {
		return []*agentv1.Condition{cond("Ready", true, "DryRun", onCal)}, nil
	}
	return []*agentv1.Condition{cond("Ready", true, "Applied", onCal)}, nil
}
