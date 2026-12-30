package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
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

func TestChannelEnumAndRepoURLGuards(t *testing.T) {
	if ch, err := NormalizeChannel(" Stable "); err != nil || ch != ChannelStable {
		t.Fatalf("NormalizeChannel stable = (%q, %v)", ch, err)
	}
	if ch, err := NormalizeChannel("BETA"); err != nil || ch != ChannelBeta {
		t.Fatalf("NormalizeChannel beta = (%q, %v)", ch, err)
	}
	for _, bad := range []string{"", "nightly", "edge", "stable;rm -rf /", "../beta"} {
		if _, err := NormalizeChannel(bad); err == nil {
			t.Fatalf("expected invalid channel %q to fail closed", bad)
		}
	}

	for _, badURL := range []string{
		"http://repo.example.com/el10",
		"https://169.254.169.254/latest/meta-data",
		"file:///etc/passwd",
		"https://repo.example.com/el10\nevil=1",
	} {
		if _, err := ValidateRepoURL(badURL); err == nil {
			t.Fatalf("expected unsafe URL %q to be rejected", badURL)
		}
	}
	if _, err := ValidateRepoURL("https://repo.example.com/el10"); err != nil {
		t.Fatalf("expected valid https URL to pass: %v", err)
	}

	for _, badRPM := range []string{"", "../evil.rpm", "foo/bar.rpm", "-rf.rpm", "pkg.rpm;id"} {
		if err := ValidateRPMFilename(badRPM); err == nil {
			t.Fatalf("expected bad RPM name %q to be rejected", badRPM)
		}
	}
	if err := ValidateRPMFilename("ultrapanel-0.3.0~beta.1-1.el10.x86_64.rpm"); err != nil {
		t.Fatalf("expected valid tilde beta RPM filename to pass: %v", err)
	}
}

func TestChannelsVerificationSHA512AndEd25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	rpmBytes := []byte("fake-rpm-archive-payload-v0.3.0-beta.1")
	rpmSum := sha512.Sum512(rpmBytes)
	rpmSumHex := hex.EncodeToString(rpmSum[:])
	rpmName := "ultrapanel-0.3.0~beta.1-1.el10.x86_64.rpm"
	rpmSHAFile := []byte(rpmSumHex + "  " + rpmName + "\n")

	var srvURL string
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	doc := ChannelsDocument{
		GeneratedAt: "2026-12-24T18:00:00Z",
		Channels: map[string]ChannelEntry{
			ChannelStable: {
				Version:    "0.2.0",
				RPMName:    "ultrapanel-0.2.0-1.el10.x86_64.rpm",
				RPMURL:     srvURL + "/stable/rpms/ultrapanel-0.2.0-1.el10.x86_64.rpm",
				SHA512URL:  srvURL + "/stable/rpms/ultrapanel-0.2.0-1.el10.x86_64.rpm.sha512",
				RepoURL:    srvURL + "/stable/rpms/",
				ReleasedAt: "2026-12-20",
				Notes:      "Pass 1-3 hardening",
			},
			ChannelBeta: {
				Version:    "0.3.0-beta.1",
				RPMName:    rpmName,
				RPMURL:     srvURL + "/beta/rpms/" + rpmName,
				SHA512URL:  srvURL + "/beta/rpms/" + rpmName + ".sha512",
				RepoURL:    srvURL + "/beta/rpms/",
				ReleasedAt: "2026-12-24",
				Notes:      "Multi-provider DNS & Updates UI",
			},
		},
	}
	rawJSON, _ := json.Marshal(doc)
	jsonSum := sha512.Sum512(rawJSON)
	rawSHA := []byte(hex.EncodeToString(jsonSum[:]) + "  channels.json\n")
	rawSig := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, rawJSON)))

	serveTamperedRPM := false
	mux.HandleFunc("/channels.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rawJSON) })
	mux.HandleFunc("/channels.json.sha512", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rawSHA) })
	mux.HandleFunc("/channels.json.sig", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rawSig) })
	mux.HandleFunc("/beta/rpms/"+rpmName, func(w http.ResponseWriter, _ *http.Request) {
		if serveTamperedRPM {
			_, _ = w.Write([]byte("TAMPERED-RPM"))
			return
		}
		_, _ = w.Write(rpmBytes)
	})
	mux.HandleFunc("/beta/rpms/"+rpmName+".sha512", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rpmSHAFile) })

	// 1. Valid channels.json + SHA-512 + Ed25519 verification passes cleanly.
	parsed, err := FetchAndVerifyChannels(context.Background(), srv.Client(), srvURL, pub)
	if err != nil {
		t.Fatalf("FetchAndVerifyChannels: %v", err)
	}
	if !parsed.Channels[ChannelBeta].SHA512Verified || !parsed.Channels[ChannelBeta].SignatureVerified {
		t.Fatalf("expected verified flags true, got %+v", parsed.Channels[ChannelBeta])
	}

	// 2. Corrupted channels.json SHA-512 fails closed.
	if _, err := ParseAndVerifyChannels(srvURL, append(rawJSON, ' '), rawSHA, rawSig, pub); err == nil {
		t.Fatal("expected SHA-512 mismatch to fail closed")
	}

	// 3. Wrong Ed25519 key fails closed.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := FetchAndVerifyChannels(context.Background(), srv.Client(), srvURL, otherPub); err == nil {
		t.Fatal("expected wrong Ed25519 pubkey to fail closed")
	}

	// 4. Cross-origin redirect in channels.json fails closed.
	evilDoc := doc
	evilDoc.Channels[ChannelBeta] = ChannelEntry{
		Version:   "0.3.0-beta.2",
		RPMName:   rpmName,
		RPMURL:    "https://evil.invalid/" + rpmName,
		SHA512URL: srvURL + "/beta/rpms/" + rpmName + ".sha512",
		RepoURL:   srvURL + "/beta/rpms/",
	}
	evilJSON, _ := json.Marshal(evilDoc)
	evilSum := sha512.Sum512(evilJSON)
	evilSHA := []byte(hex.EncodeToString(evilSum[:]) + "  channels.json\n")
	evilSig := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, evilJSON)))
	if _, err := ParseAndVerifyChannels(srvURL, evilJSON, evilSHA, evilSig, pub); err == nil {
		t.Fatal("expected cross-origin rpm_url to fail closed")
	}

	// 5. Full ApplyChannelUpdate downloads & SHA-512 verifies RPM, runs hooks, writes config & yum repo & log.
	dir := t.TempDir()
	envPath := filepath.Join(dir, "update-channel.env")
	repoPath := filepath.Join(dir, "ultrapanel.repo")
	statePath := filepath.Join(dir, "update-state.json")
	lockPath := filepath.Join(dir, "update.lock")
	logPath := filepath.Join(dir, "update.log")

	installedCalled := false
	entry, err := ApplyChannelUpdate(context.Background(), ApplyOptions{
		Channel:        ChannelBeta,
		RepoBaseURL:    srvURL,
		PubKey:         pub,
		ChannelEnvPath: envPath,
		YumRepoPath:    repoPath,
		StatePath:      statePath,
		LockPath:       lockPath,
		LogPath:        logPath,
		HTTPClient:     srv.Client(),
		InstallRPM: func(_ context.Context, rpmPath string) error {
			installedCalled = true
			b, err := os.ReadFile(rpmPath)
			if err != nil || string(b) != string(rpmBytes) {
				t.Fatalf("installed RPM payload mismatch: %q %v", b, err)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("ApplyChannelUpdate: %v", err)
	}
	if !installedCalled || entry.Version != "0.3.0-beta.1" {
		t.Fatalf("unexpected ApplyChannelUpdate result: called=%v entry=%+v", installedCalled, entry)
	}
	cfg, _ := ReadChannelConfig(envPath)
	if cfg.Channel != ChannelBeta {
		t.Fatalf("persisted channel = %q, want beta", cfg.Channel)
	}
	repoBytes, _ := os.ReadFile(repoPath)
	if !strings.Contains(string(repoBytes), "/beta/rpms/") || !strings.Contains(string(repoBytes), "gpgcheck=1") {
		t.Fatalf("unexpected yum repo file:\n%s", repoBytes)
	}
	if logTail := ReadLogTail(logPath, 4096, 50); !strings.Contains(logTail, "Completed update to 0.3.0-beta.1 (beta)") {
		t.Fatalf("missing completion log line:\n%s", logTail)
	}

	// 6. Tampered RPM fails SHA-512 verification BEFORE InstallRPM runs.
	serveTamperedRPM = true
	tamperCalled := false
	_, err = ApplyChannelUpdate(context.Background(), ApplyOptions{
		Channel:        ChannelBeta,
		RepoBaseURL:    srvURL,
		PubKey:         pub,
		ChannelEnvPath: envPath,
		YumRepoPath:    repoPath,
		LockPath:       lockPath,
		LogPath:        logPath,
		HTTPClient:     srv.Client(),
		InstallRPM:     func(context.Context, string) error { tamperCalled = true; return nil },
	})
	if err == nil || tamperCalled {
		t.Fatalf("expected SHA-512 mismatch to block install (called=%v, err=%v)", tamperCalled, err)
	}

	// 7. Exclusive flock prevents concurrent updates.
	lk, err := AcquireUpdateLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if !IsUpdateLockHeld(lockPath) {
		t.Fatal("expected IsUpdateLockHeld=true while held")
	}
	if _, err := ApplyChannelUpdate(context.Background(), ApplyOptions{
		Channel:  ChannelBeta,
		LockPath: lockPath,
	}); err == nil {
		t.Fatal("expected concurrent ApplyChannelUpdate to fail closed on lock")
	}
	_ = lk.Close()
}

func TestRenderYumRepoMultiKeyAndDNFArgs(t *testing.T) {
	gpgDir := t.TempDir()
	mainKey := filepath.Join(gpgDir, "RPM-GPG-KEY-ultrapanel")
	vendorKey := filepath.Join(gpgDir, "RPM-GPG-KEY-percona")
	privLeak := filepath.Join(gpgDir, "RPM-GPG-KEY-leak")
	if err := os.WriteFile(mainKey, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vendorKey, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privLeak, []byte("-----BEGIN PGP PRIVATE KEY BLOCK-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rendered, err := RenderYumRepo("https://repo.example.com/el10", ChannelStable, mainKey)
	if err != nil {
		t.Fatalf("RenderYumRepo(local): %v", err)
	}
	if !strings.Contains(rendered, "gpgcheck=1\nrepo_gpgcheck=1\n") {
		t.Fatalf("expected gpgcheck=1 and repo_gpgcheck=1:\n%s", rendered)
	}
	wantGPG := "gpgkey=file://" + mainKey + "\n       file://" + vendorKey + "\n"
	if !strings.Contains(rendered, wantGPG) {
		t.Fatalf("expected multi-key gpgkey block %q:\n%s", wantGPG, rendered)
	}
	if strings.Contains(rendered, "RPM-GPG-KEY-leak") {
		t.Fatalf("private key file must never appear in yum repo:\n%s", rendered)
	}

	// Missing explicit local key falls back to HTTPS key URL and disables repodata GPG check
	// so unsigned dev mirrors don't brick dnf metadata refreshes.
	missingKey := filepath.Join(gpgDir, "RPM-GPG-KEY-missing")
	renderedMissing, err := RenderYumRepo("https://repo.example.com/el10", ChannelBeta, missingKey)
	if err != nil {
		t.Fatalf("RenderYumRepo(missing): %v", err)
	}
	if !strings.Contains(renderedMissing, "gpgcheck=1\nrepo_gpgcheck=0\n") || !strings.Contains(renderedMissing, "gpgkey=https://repo.example.com/el10/keys/RPM-GPG-KEY-ultrapanel\n") {
		t.Fatalf("unexpected fallback yum repo:\n%s", renderedMissing)
	}

	strictArgs, strict := buildDNFInstallArgs("/tmp/pkg.rpm", mainKey)
	if !strict || !slices.Equal(strictArgs, []string{"-y", "--setopt=localpkg_gpgcheck=1", "install", "--refresh", "/tmp/pkg.rpm"}) {
		t.Fatalf("unexpected strict DNF args: strict=%v args=%v", strict, strictArgs)
	}
	nogpgArgs, strict2 := buildDNFInstallArgs("/tmp/pkg.rpm", missingKey)
	if strict2 || !slices.Equal(nogpgArgs, []string{"-y", "--nogpgcheck", "install", "--refresh", "/tmp/pkg.rpm"}) {
		t.Fatalf("unexpected missing-key DNF args: strict=%v args=%v", strict2, nogpgArgs)
	}
}
