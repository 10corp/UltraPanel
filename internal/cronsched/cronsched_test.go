package cronsched

import (
	"context"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"
)

func TestParse5And6FieldAndMacros(t *testing.T) {
	base := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

	cases := []struct {
		expr string
		want time.Time
	}{
		{"*/15 * * * *", time.Date(2026, 12, 24, 10, 15, 0, 0, time.UTC)},
		{"*/10 * * * * *", time.Date(2026, 12, 24, 10, 0, 10, 0, time.UTC)},
		{"@hourly", time.Date(2026, 12, 24, 11, 0, 0, 0, time.UTC)},
		{"@daily", time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)},
		{"@every 30s", time.Date(2026, 12, 24, 10, 0, 30, 0, time.UTC)},
	}
	for _, tc := range cases {
		s, err := Parse(tc.expr)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.expr, err)
		}
		if got := s.Next(base); !got.Equal(tc.want) {
			t.Errorf("Parse(%q).Next = %v, want %v", tc.expr, got, tc.want)
		}
	}

	if _, err := Parse("@every 2s"); err == nil {
		t.Fatal("expected @every below 10s to be rejected")
	}
	if _, err := Parse("* * *"); err == nil {
		t.Fatal("expected invalid 3-field expr to be rejected")
	}
}

func TestSchedulerNoOverlapAndExecution(t *testing.T) {
	s := New()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }

	block := make(chan struct{})
	var started atomic.Int32
	s.Command = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		started.Add(1)
		return exec.CommandContext(ctx, "sh", "-c", "echo ok; sleep 0.2")
	}
	_ = block

	if err := s.Upsert(Job{
		ID:      "job-1",
		UID:     100001,
		Expr:    "*/10 * * * * *",
		Argv:    []string{"echo", "ok"},
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	// Trigger first run at :10.
	s.Tick(context.Background(), now.Add(10*time.Second))
	// Immediately trigger again at :20 while first is sleeping -> must skip overlap.
	s.Tick(context.Background(), now.Add(20*time.Second))
	time.Sleep(300 * time.Millisecond)

	res, ok := s.Status("job-1")
	if !ok {
		t.Fatal("missing job status")
	}
	if res.Runs != 1 || res.ExitCode != 0 || res.Skipped != 1 {
		t.Fatalf("unexpected no-overlap result: %+v", res)
	}
}
