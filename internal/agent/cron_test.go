package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/cronsched"
)

func TestCronConversionAndReconciler(t *testing.T) {
	cases := map[string]string{
		"@hourly":      "hourly",
		"@daily":       "daily",
		"*/5 * * * *":  "*-*-* *:00/5:00",
		"30 2 * * 1":   "Mon *-*-* 02:30:00",
		"0 0 1,15 * *": "*-*-01,15 00:00:00",
	}
	for in, want := range cases {
		got, err := CronToOnCalendar(in)
		if err != nil || got != want {
			t.Errorf("CronToOnCalendar(%q) = %q, %v (want %q)", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "* * *", "61 * * * *", "0 25 * * *", "* * * * mon"} {
		if _, err := CronToOnCalendar(bad); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("expected ErrInvalidSpec for %q", bad)
		}
	}
	if _, err := ParseCronArgv("php public_html/wp-cron.php"); err != nil {
		t.Fatalf("ParseCronArgv valid failed: %v", err)
	}
	if _, err := ParseCronArgv("php a; rm -rf /"); !errors.Is(err, ErrInvalidSpec) {
		t.Fatal("expected shell metachar rejection")
	}

	fs := &DryFS{}
	run := &host{}
	r := &CronReconciler{UnitDir: "/etc/systemd/system", Root: "/srv/tenants", Runner: run, FS: fs}
	conds, err := r.Apply(context.Background(), "0190aaaa-0000-7000-8000-000000000001", &agentv1.CronJobSpec{
		UnixUid:    100001,
		OnCalendar: "*/5 * * * *",
		Argv:       []string{"php", "public_html/wp-cron.php"},
		Enabled:    true,
		PhpVersion: "8.4",
	}, false)
	if err != nil || len(conds) != 1 || !conds[0].Status {
		t.Fatalf("Apply cron = %+v, err=%v", conds, err)
	}
	svcBytes, _ := fs.ReadFile("/etc/systemd/system/up-cron-0190aaaa00007000.service")
	timerBytes, _ := fs.ReadFile("/etc/systemd/system/up-cron-0190aaaa00007000.timer")
	if !strings.Contains(string(svcBytes), "up-php-fpm-84-100001") || !strings.Contains(string(timerBytes), "OnCalendar=*-*-* *:00/5:00") {
		t.Fatalf("rendered cron files mismatch:\n%s\n%s", svcBytes, timerBytes)
	}
}

func TestCronReconcilerNativeSchedulerNoDaemonReload(t *testing.T) {
	sched := cronsched.New()
	run := &scriptRunner{fail: map[string]error{}}
	r := &CronReconciler{Root: "/srv/tenants", Scheduler: sched, Runner: run, FS: &DryFS{}}

	const id = "0190aaaa-0000-7000-8000-000000000002"
	conds, err := r.Apply(context.Background(), id, &agentv1.CronJobSpec{
		UnixUid:    100001,
		OnCalendar: "*/10 * * * * *",
		Argv:       []string{"php", "public_html/wp-cron.php"},
		Enabled:    true,
		PhpVersion: "8.4",
	}, false)
	if err != nil || len(conds) != 1 || !strings.Contains(conds[0].GetMessage(), "native Go scheduler") {
		t.Fatalf("native Apply failed: conds=%v err=%v", conds, err)
	}
	if len(run.ran) != 0 {
		t.Fatalf("expected zero systemctl daemon-reload calls, got %v", run.ran)
	}
	if _, ok := sched.Status(id); !ok {
		t.Fatal("expected job registered in native Go scheduler")
	}

	if _, err := r.Apply(context.Background(), id, &agentv1.CronJobSpec{UnixUid: 100001}, true); err != nil {
		t.Fatalf("native delete failed: %v", err)
	}
	if _, ok := sched.Status(id); ok {
		t.Fatal("expected job removed from native Go scheduler")
	}
}
