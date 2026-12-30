package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type fakeStackRunner struct {
	lookPath map[string]bool
	calls    [][]string
	fn       func(name string, args []string) CmdResult
}

func (f *fakeStackRunner) LookPath(file string) (string, error) {
	if f.lookPath != nil && f.lookPath[file] {
		return "/usr/bin/" + file, nil
	}
	return "", os.ErrNotExist
}

func (f *fakeStackRunner) Run(_ context.Context, name string, args ...string) CmdResult {
	f.calls = append(f.calls, append([]string{name}, args...))
	if f.fn != nil {
		return f.fn(name, args)
	}
	return CmdResult{}
}

func TestAutoPolicyAndScopeValidationAndPersistence(t *testing.T) {
	if p, err := NormalizeAutoPolicy(""); err != nil || p != PolicyManual {
		t.Fatalf("empty policy = (%q, %v), want manual", p, err)
	}
	if p, err := NormalizeAutoPolicy("Security"); err != nil || p != PolicySecurity {
		t.Fatalf("security policy = (%q, %v)", p, err)
	}
	if p, err := NormalizeAutoPolicy("automatic"); err != nil || p != PolicyAutomatic {
		t.Fatalf("automatic policy = (%q, %v)", p, err)
	}
	for _, bad := range []string{"nightly", "beta", "always"} {
		if _, err := NormalizeAutoPolicy(bad); err == nil {
			t.Fatalf("expected invalid auto policy %q rejected", bad)
		}
	}

	if s, err := NormalizeUpdateScope(""); err != nil || s != ScopeFull {
		t.Fatalf("empty scope = (%q, %v), want full", s, err)
	}
	for _, bad := range []string{"nightly", "all", "php"} {
		if _, err := NormalizeUpdateScope(bad); err == nil {
			t.Fatalf("expected invalid scope %q rejected", bad)
		}
	}

	envPath := filepath.Join(t.TempDir(), "update-channel.env")
	if err := WriteChannelConfig(envPath, ChannelConfig{
		Channel:     ChannelStable,
		AutoPolicy:  PolicySecurity,
		RepoBaseURL: "https://repo.10corp.com/el10",
	}); err != nil {
		t.Fatalf("WriteChannelConfig: %v", err)
	}
	got, err := ReadChannelConfig(envPath)
	if err != nil {
		t.Fatalf("ReadChannelConfig: %v", err)
	}
	if got.AutoPolicy != PolicySecurity || got.Channel != ChannelStable {
		t.Fatalf("unexpected persisted config: %+v", got)
	}
}

func TestUpgradeHostStackAndNeedsRestartingOrdering(t *testing.T) {
	runner := &fakeStackRunner{
		lookPath: map[string]bool{"dnf": true, "needs-restarting": true},
		fn: func(name string, args []string) CmdResult {
			if name == "rpm" && len(args) >= 2 && args[1] == "ultrapanel-caddy" {
				return CmdResult{Stdout: "ultrapanel-caddy-2.9.1-1.el10.x86_64\n"}
			}
			if name == "rpm" {
				return CmdResult{ExitCode: 1, Err: os.ErrNotExist}
			}
			if name == "needs-restarting" {
				return CmdResult{Stdout: strings.Join([]string{
					"ultrapanel-api.service",
					"ultrapanel-upcp.service",
					"user@100001.service",
					"NetworkManager.service",
					"postgresql-19.service",
					"pdns.service",
					"ultrapanel-agent.service",
					"caddy.service",
				}, "\n")}
			}
			return CmdResult{}
		},
	}

	m := &StackManager{Runner: runner, LogPath: filepath.Join(t.TempDir(), "update.log")}
	if err := m.UpgradeHostStack(context.Background(), ScopeSecurity); err != nil {
		t.Fatalf("UpgradeHostStack(security): %v", err)
	}
	if len(runner.calls) != 4 {
		t.Fatalf("unexpected command count %d: %v", len(runner.calls), runner.calls)
	}
	if !slices.Contains(runner.calls[0], "--security") || !slices.Contains(runner.calls[0], "--disablerepo=remi*") {
		t.Fatalf("expected --security and --disablerepo=remi* in first call: %v", runner.calls[0])
	}
	if !slices.Contains(runner.calls[3], "ultrapanel-caddy") {
		t.Fatalf("expected custom host package upgrade in security mode: %v", runner.calls[3])
	}

	runner.calls = nil
	if err := m.RestartOutdatedHostServices(context.Background()); err != nil {
		t.Fatalf("RestartOutdatedHostServices: %v", err)
	}
	var restarted []string
	for _, c := range runner.calls {
		if len(c) == 3 && c[0] == "systemctl" && c[1] == "try-restart" {
			restarted = append(restarted, c[2])
		}
	}
	wantRestart := []string{"postgresql-19.service", "pdns.service", "caddy.service"}
	if !slices.Equal(restarted, wantRestart) {
		t.Fatalf("restarted host services = %v, want %v", restarted, wantRestart)
	}
}

func TestRuntimeDeltaDetectionAndRollingTenantRestarts(t *testing.T) {
	dir := t.TempDir()
	phpRoot := filepath.Join(dir, "php-fpm")
	php74 := filepath.Join(phpRoot, "7.4")
	php84 := filepath.Join(phpRoot, "8.4")
	valkeyRoot := filepath.Join(dir, "valkey")
	reposDir := filepath.Join(dir, "yum.repos.d")
	quadletsDir := filepath.Join(dir, "users")

	for _, p := range []string{
		filepath.Join(php74, "usr/lib/sysimage/rpm"),
		filepath.Join(php84, "usr/lib/sysimage/rpm"),
		valkeyRoot,
		reposDir,
		filepath.Join(quadletsDir, "100001"),
		filepath.Join(quadletsDir, "100002"),
	} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(reposDir, "ultrapanel.repo"), []byte("[ultrapanel]\nenabled=1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(reposDir, "remi.repo"), []byte("[remi]\nenabled=1\n"), 0o644)

	runner := &fakeStackRunner{
		lookPath: map[string]bool{"dnf": true},
		fn: func(name string, args []string) CmdResult {
			// Simulate ultrapanel-php74 bumped from release 1 -> 2, while 8.4 stays identical & clean.
			if name == "rpm" && len(args) >= 6 && args[1] == php74 && args[5] == "ultrapanel-php74" {
				return CmdResult{Stdout: "ultrapanel-php74-7.4.33-1.el10.x86_64\n"}
			}
			if name == "rpm" && len(args) >= 6 && args[1] == php84 && args[5] == "ultrapanel-php84" {
				return CmdResult{Stdout: "ultrapanel-php84-8.4.5-1.el10.x86_64\n"}
			}
			if name == "dnf" && slices.Contains(args, "repoquery") {
				pkg := args[len(args)-1]
				if pkg == "ultrapanel-php74" {
					return CmdResult{Stdout: "ultrapanel-php74-7.4.33-2.el10.x86_64\n"}
				}
				return CmdResult{Stdout: "ultrapanel-php84-8.4.5-1.el10.x86_64\n"}
			}
			if name == "dnf" && slices.Contains(args, "check-update") {
				return CmdResult{ExitCode: 0}
			}
			return CmdResult{}
		},
	}

	m := &StackManager{
		Runner:        runner,
		LogPath:       filepath.Join(dir, "update.log"),
		PHPRootDir:    phpRoot,
		ValkeyRootDir: valkeyRoot,
		YumReposDir:   reposDir,
		QuadletDir:    quadletsDir,
	}

	targets := m.discoverRuntimeTargets()
	need74, err := m.runtimeNeedsRebuild(context.Background(), targets[0], ScopeFull)
	if err != nil || !need74 {
		t.Fatalf("expected php 7.4 to need rebuild, got need=%v err=%v", need74, err)
	}
	need84, err := m.runtimeNeedsRebuild(context.Background(), targets[1], ScopeFull)
	if err != nil || need84 {
		t.Fatalf("expected php 8.4 up to date, got need=%v err=%v", need84, err)
	}
	needValkey, err := m.runtimeNeedsRebuild(context.Background(), targets[2], ScopeFull)
	if err != nil || needValkey {
		t.Fatalf("expected non-RPM valkey dir to skip cleanly, got need=%v err=%v", needValkey, err)
	}

	// Write tenant Quadlet container files referencing refreshed and unchanged roots.
	_ = os.WriteFile(filepath.Join(quadletsDir, "100001", "up-php-fpm-74.container"), []byte("[Container]\nRootfs="+php74+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(quadletsDir, "100001", "up-php-fpm-84.container"), []byte("[Container]\nRootfs="+php84+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(quadletsDir, "100002", "up-php-fpm-74.container"), []byte("[Container]\nRootfs="+php74+"\n"), 0o644)

	runner.calls = nil
	if err := m.RestartUpdatedTenantContainers(context.Background(), []string{php74}); err != nil {
		t.Fatalf("RestartUpdatedTenantContainers: %v", err)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("expected 2 rolling restarts for php74 only, got %d: %v", len(runner.calls), runner.calls)
	}
	if !slices.Contains(runner.calls[0], "t100001") || !slices.Contains(runner.calls[0], "up-php-fpm-74.service") ||
		!slices.Contains(runner.calls[1], "t100002") || !slices.Contains(runner.calls[1], "up-php-fpm-74.service") {
		t.Fatalf("unexpected tenant restart commands: %v", runner.calls)
	}
}

func TestApplyChannelUpdateRunsStackHooksWhenPanelRPMCurrent(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()

	doc := ChannelsDocument{
		GeneratedAt: "2026-12-27T09:00:00Z",
		Channels: map[string]ChannelEntry{
			ChannelStable: {
				Version: "0.3.0", RPMName: "ultrapanel-0.3.0-1.el10.x86_64.rpm",
				RPMURL:    srv.URL + "/stable/rpms/ultrapanel-0.3.0-1.el10.x86_64.rpm",
				SHA512URL: srv.URL + "/stable/rpms/ultrapanel-0.3.0-1.el10.x86_64.rpm.sha512",
				RepoURL:   srv.URL + "/stable/rpms/",
			},
		},
	}
	rawJSON, _ := json.Marshal(doc)
	jsonSum := sha512.Sum512(rawJSON)
	rawSHA := []byte(hex.EncodeToString(jsonSum[:]) + "  channels.json\n")
	rawSig := ed25519.Sign(priv, rawJSON)
	mux.HandleFunc("/channels.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rawJSON) })
	mux.HandleFunc("/channels.json.sha512", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rawSHA) })
	mux.HandleFunc("/channels.json.sig", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rawSig) })

	dir := t.TempDir()
	statePath := filepath.Join(dir, "update-state.json")
	_ = os.WriteFile(statePath, []byte(`{"version":"0.3.0"}`), 0o600)

	rpmInstalled := false
	stackUpgraded := false
	restartedRoots := []string(nil)

	entry, err := ApplyChannelUpdate(context.Background(), ApplyOptions{
		Channel:        ChannelStable,
		Scope:          ScopeSecurity,
		RepoBaseURL:    srv.URL,
		PubKey:         pub,
		ChannelEnvPath: filepath.Join(dir, "update-channel.env"),
		YumRepoPath:    filepath.Join(dir, "ultrapanel.repo"),
		StatePath:      statePath,
		LockPath:       filepath.Join(dir, "update.lock"),
		LogPath:        filepath.Join(dir, "update.log"),
		HTTPClient:     srv.Client(),
		InstallRPM: func(context.Context, string) error {
			rpmInstalled = true
			return nil
		},
		UpgradeStack: func(_ context.Context, scope string) error {
			if scope != ScopeSecurity {
				t.Fatalf("scope = %q, want security", scope)
			}
			stackUpgraded = true
			return nil
		},
		RefreshContainers: func(context.Context, string, string, string) ([]string, error) {
			return []string{"/var/lib/ultrapanel/php-fpm/7.4"}, nil
		},
		RestartContainers: func(_ context.Context, roots []string) error {
			restartedRoots = roots
			return nil
		},
	})
	if err != nil {
		t.Fatalf("ApplyChannelUpdate: %v", err)
	}
	if rpmInstalled {
		t.Fatal("expected redundant same-version panel RPM install to be skipped while still updating stack/PHP")
	}
	if !stackUpgraded || !slices.Equal(restartedRoots, []string{"/var/lib/ultrapanel/php-fpm/7.4"}) || entry.Version != "0.3.0" {
		t.Fatalf("unexpected stack run result: upgraded=%v restarted=%v entry=%+v", stackUpgraded, restartedRoots, entry)
	}
}
