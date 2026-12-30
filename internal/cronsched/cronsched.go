// Package cronsched implements a zero-CGO Native Go cron scheduler supporting both
// standard 5-field Unix expressions (`*/5 * * * *`), 6-field second-precision
// expressions (`*/10 * * * * *`), and `@hourly`/`@daily`/`@weekly`/`@monthly`/`@yearly`/
// `@every <dur>` macros — with per-job non-blocking no-overlap mutexes and bounded
// execution log capture. No external cron daemon or systemd daemon-reload storms.
package cronsched

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// MaxLogBytes caps the stdout/stderr tail retained per job execution.
	MaxLogBytes = 4096
	// MinEveryInterval prevents accidental sub-second DoS loops on shared hosts.
	MinEveryInterval = 10 * time.Second
)

// Schedule represents a parsed 5-field, 6-field, or @every cron schedule.
type Schedule struct {
	Raw   string
	Every time.Duration // non-zero only for @every <duration>

	sec  [60]bool
	min  [60]bool
	hour [24]bool
	dom  [32]bool // 1..31
	mon  [13]bool // 1..12
	dow  [7]bool  // 0=Sun..6=Sat
}

var macroMap = map[string]string{
	"@yearly":   "0 0 0 1 1 *",
	"@annually": "0 0 0 1 1 *",
	"@monthly":  "0 0 0 1 * *",
	"@weekly":   "0 0 0 * * 0",
	"@daily":    "0 0 0 * * *",
	"@midnight": "0 0 0 * * *",
	"@hourly":   "0 0 * * * *",
}

// Parse compiles a 5-field Unix, 6-field seconds, or @macro cron expression.
func Parse(expr string) (*Schedule, error) {
	raw := strings.TrimSpace(expr)
	if raw == "" || strings.ContainsAny(raw, "\x00\r\n") {
		return nil, errors.New("cronsched: schedule is required")
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "@every ") {
		d, err := time.ParseDuration(strings.TrimSpace(lower[len("@every "):]))
		if err != nil {
			return nil, fmt.Errorf("cronsched: invalid @every duration %q: %w", raw, err)
		}
		if d < MinEveryInterval {
			return nil, fmt.Errorf("cronsched: @every interval must be at least %s", MinEveryInterval)
		}
		return &Schedule{Raw: raw, Every: d}, nil
	}
	if expanded, ok := macroMap[lower]; ok {
		s, err := Parse(expanded)
		if err != nil {
			return nil, err
		}
		s.Raw = raw
		return s, nil
	}

	parts := strings.Fields(raw)
	var secF, minF, hourF, domF, monF, dowF string
	switch len(parts) {
	case 5:
		secF, minF, hourF, domF, monF, dowF = "0", parts[0], parts[1], parts[2], parts[3], parts[4]
	case 6:
		secF, minF, hourF, domF, monF, dowF = parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]
	default:
		return nil, fmt.Errorf("cronsched: expected 5-field, 6-field (seconds), or @macro schedule, got %q", raw)
	}

	s := &Schedule{Raw: raw}
	if err := fillField(s.sec[:], secF, 0, 59, false); err != nil {
		return nil, fmt.Errorf("cronsched: seconds: %w", err)
	}
	if err := fillField(s.min[:], minF, 0, 59, false); err != nil {
		return nil, fmt.Errorf("cronsched: minutes: %w", err)
	}
	if err := fillField(s.hour[:], hourF, 0, 23, false); err != nil {
		return nil, fmt.Errorf("cronsched: hours: %w", err)
	}
	if err := fillField(s.dom[:], domF, 1, 31, false); err != nil {
		return nil, fmt.Errorf("cronsched: day-of-month: %w", err)
	}
	if err := fillField(s.mon[:], monF, 1, 12, false); err != nil {
		return nil, fmt.Errorf("cronsched: month: %w", err)
	}
	if err := fillField(s.dow[:], dowF, 0, 6, true); err != nil {
		return nil, fmt.Errorf("cronsched: weekday: %w", err)
	}
	return s, nil
}

func fillField(dst []bool, field string, lo, hi int, isDOW bool) error {
	maxVal := hi
	if isDOW {
		maxVal = 7 // allow 7 as alias for Sunday (0)
	}
	set := func(v int) {
		if isDOW && v == 7 {
			v = 0
		}
		if v >= 0 && v < len(dst) {
			dst[v] = true
		}
	}
	for _, seg := range strings.Split(field, ",") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			return fmt.Errorf("empty segment in %q", field)
		}
		base, stepStr, hasStep := strings.Cut(seg, "/")
		step := 1
		if hasStep {
			n, err := strconv.Atoi(stepStr)
			if err != nil || n < 1 || n > maxVal {
				return fmt.Errorf("invalid step %q", seg)
			}
			step = n
		}
		var start, end int
		switch {
		case base == "*":
			start, end = lo, hi
		case strings.Contains(base, "-"):
			a, b, _ := strings.Cut(base, "-")
			va, err1 := strconv.Atoi(a)
			vb, err2 := strconv.Atoi(b)
			if err1 != nil || err2 != nil || va < lo || vb > maxVal || va > vb {
				return fmt.Errorf("invalid range %q", seg)
			}
			start, end = va, vb
		default:
			v, err := strconv.Atoi(base)
			if err != nil || v < lo || v > maxVal {
				return fmt.Errorf("value %q outside %d..%d", seg, lo, maxVal)
			}
			start, end = v, v
			if hasStep {
				end = hi
			}
		}
		for v := start; v <= end; v += step {
			set(v)
		}
	}
	return nil
}

// Next returns the next execution time strictly after t (UTC).
func (s *Schedule) Next(t time.Time) time.Time {
	t = t.UTC().Truncate(time.Second).Add(time.Second)
	if s.Every > 0 {
		return t.Add(s.Every - time.Second)
	}
	limit := t.AddDate(5, 0, 0)
	for t.Before(limit) {
		if !s.mon[int(t.Month())] {
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, time.UTC)
			continue
		}
		if !s.dom[t.Day()] || !s.dow[int(t.Weekday())] {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, time.UTC)
			continue
		}
		if !s.hour[t.Hour()] {
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, time.UTC)
			continue
		}
		if !s.min[t.Minute()] {
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute()+1, 0, 0, time.UTC)
			continue
		}
		if !s.sec[t.Second()] {
			t = t.Add(time.Second)
			continue
		}
		return t
	}
	return time.Time{}
}

// Job defines a scheduled command executed strictly via os/exec argv (zero sh -c).
type Job struct {
	ID      string
	UID     uint32
	Expr    string
	Argv    []string
	WorkDir string
	Enabled bool
	Timeout time.Duration // default 10m
}

type jobEntry struct {
	job        Job
	sched      *Schedule
	nextRun    time.Time
	runMu      sync.Mutex // non-blocking no-overlap lock per job
	lastResult RunResult
}

// RunResult summarizes the latest execution of a job.
type RunResult struct {
	StartedAt time.Time     `json:"started_at"`
	Duration  time.Duration `json:"duration"`
	ExitCode  int           `json:"exit_code"`
	Output    string        `json:"output,omitempty"`
	Skipped   int64         `json:"skipped_overlaps"`
	Runs      int64         `json:"runs"`
	LastErr   string        `json:"last_error,omitempty"`
}

// Scheduler runs registered tenant cron jobs in-process with per-job no-overlap locking.
type Scheduler struct {
	Command func(ctx context.Context, name string, args ...string) *exec.Cmd
	Now     func() time.Time
	OnRun   func(jobID string, res RunResult)

	mu      sync.Mutex
	jobs    map[string]*jobEntry
	started bool
	stopCh  chan struct{}
	wg      sync.WaitGroup
}

// New returns an initialized Scheduler.
func New() *Scheduler {
	return &Scheduler{
		jobs: make(map[string]*jobEntry),
	}
}

func (s *Scheduler) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Upsert validates and registers (or updates) a job in memory immediately (zero daemon-reload).
func (s *Scheduler) Upsert(j Job) error {
	if j.ID == "" || len(j.Argv) == 0 {
		return errors.New("cronsched: job ID and argv are required")
	}
	sched, err := Parse(j.Expr)
	if err != nil {
		return err
	}
	if j.Timeout <= 0 {
		j.Timeout = 10 * time.Minute
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.jobs == nil {
		s.jobs = make(map[string]*jobEntry)
	}
	if prev, ok := s.jobs[j.ID]; ok {
		prev.job = j
		prev.sched = sched
		prev.nextRun = sched.Next(s.now())
		return nil
	}
	s.jobs[j.ID] = &jobEntry{
		job:     j,
		sched:   sched,
		nextRun: sched.Next(s.now()),
	}
	return nil
}

// Remove deletes a job from the scheduler.
func (s *Scheduler) Remove(id string) {
	s.mu.Lock()
	delete(s.jobs, id)
	s.mu.Unlock()
}

// Status returns the latest execution stats for a job.
func (s *Scheduler) Status(id string) (RunResult, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.jobs[id]
	if !ok {
		return RunResult{}, false
	}
	return e.lastResult, true
}

// Start launches the 1-second scheduling loop cleanly.
func (s *Scheduler) Start(ctx context.Context) {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		tk := time.NewTicker(time.Second)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-tk.C:
				s.Tick(ctx, s.now())
			}
		}
	}()
}

// Stop halts the ticker loop and waits for in-flight executions to return.
func (s *Scheduler) Stop() {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return
	}
	s.started = false
	close(s.stopCh)
	s.mu.Unlock()
	s.wg.Wait()
}

// Tick checks every enabled job due at or before now and runs each in a goroutine
// guarded by its non-blocking per-job mutex (no-overlap).
func (s *Scheduler) Tick(ctx context.Context, now time.Time) {
	s.mu.Lock()
	var due []*jobEntry
	for _, e := range s.jobs {
		if !e.job.Enabled || e.nextRun.IsZero() || now.Before(e.nextRun) {
			continue
		}
		e.nextRun = e.sched.Next(now)
		due = append(due, e)
	}
	s.mu.Unlock()

	for _, e := range due {
		if !e.runMu.TryLock() {
			s.mu.Lock()
			e.lastResult.Skipped++
			s.mu.Unlock()
			continue
		}
		s.wg.Add(1)
		go func(entry *jobEntry) {
			defer s.wg.Done()
			defer entry.runMu.Unlock()
			s.execJob(ctx, entry)
		}(e)
	}
}

func (s *Scheduler) execJob(parent context.Context, e *jobEntry) {
	s.mu.Lock()
	j := e.job
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(parent, j.Timeout)
	defer cancel()
	start := s.now()

	var cmd *exec.Cmd
	if s.Command != nil {
		cmd = s.Command(ctx, j.Argv[0], j.Argv[1:]...)
	} else {
		cmd = exec.CommandContext(ctx, j.Argv[0], j.Argv[1:]...)
	}
	if j.WorkDir != "" {
		cmd.Dir = j.WorkDir
	}
	// Scrub inherited panel-agent environment so no control-plane secrets leak to tenant cron jobs.
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	if j.WorkDir != "" {
		cmd.Env = append(cmd.Env, "HOME="+j.WorkDir)
	}
	var outBuf tailBuffer
	outBuf.max = MaxLogBytes
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	err := cmd.Run()
	dur := s.now().Sub(start)
	exitCode := 0
	lastErr := ""
	if err != nil {
		lastErr = err.Error()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}

	s.mu.Lock()
	e.lastResult.StartedAt = start
	e.lastResult.Duration = dur
	e.lastResult.ExitCode = exitCode
	e.lastResult.Output = outBuf.String()
	e.lastResult.Runs++
	e.lastResult.LastErr = lastErr
	res := e.lastResult
	onRun := s.OnRun
	s.mu.Unlock()

	if onRun != nil {
		onRun(j.ID, res)
	}
}

type tailBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.buf.Write(p)
	if b.max > 0 && b.buf.Len() > b.max {
		extra := b.buf.Len() - b.max
		b.buf.Next(extra)
	}
	return len(p), nil
}

func (b *tailBuffer) String() string { return b.buf.String() }
