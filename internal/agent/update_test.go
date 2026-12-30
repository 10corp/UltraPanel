package agent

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
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/updater"
)

func TestAgentUpdateRPCsChannelSwitchAndVerifiedApply(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rpmName := "ultrapanel-0.3.0~beta.1-1.el10.x86_64.rpm"
	rpmBytes := []byte("rpm-binary-payload-v0.3.0")
	rpmSum := sha512.Sum512(rpmBytes)
	rpmSHA := []byte(hex.EncodeToString(rpmSum[:]) + "  " + rpmName + "\n")

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()

	doc := updater.ChannelsDocument{
		GeneratedAt: "2026-12-24T18:00:00Z",
		Channels: map[string]updater.ChannelEntry{
			updater.ChannelStable: {
				Version: "0.2.0", RPMName: "ultrapanel-0.2.0-1.el10.x86_64.rpm",
				RPMURL:    srv.URL + "/stable/rpms/ultrapanel-0.2.0-1.el10.x86_64.rpm",
				SHA512URL: srv.URL + "/stable/rpms/ultrapanel-0.2.0-1.el10.x86_64.rpm.sha512",
				RepoURL:   srv.URL + "/stable/rpms/", ReleasedAt: "2026-12-20", Notes: "Stable release",
			},
			updater.ChannelBeta: {
				Version: "0.3.0-beta.1", RPMName: rpmName,
				RPMURL:    srv.URL + "/beta/rpms/" + rpmName,
				SHA512URL: srv.URL + "/beta/rpms/" + rpmName + ".sha512",
				RepoURL:   srv.URL + "/beta/rpms/", ReleasedAt: "2026-12-24", Notes: "Beta DNS + Updates",
			},
		},
	}
	rawJSON, _ := json.Marshal(doc)
	jsonSum := sha512.Sum512(rawJSON)
	rawSHA := []byte(hex.EncodeToString(jsonSum[:]) + "  channels.json\n")
	rawSig := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, rawJSON)))

	mux.HandleFunc("/channels.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rawJSON) })
	mux.HandleFunc("/channels.json.sha512", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rawSHA) })
	mux.HandleFunc("/channels.json.sig", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rawSig) })
	mux.HandleFunc("/beta/rpms/"+rpmName, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rpmBytes) })
	mux.HandleFunc("/beta/rpms/"+rpmName+".sha512", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rpmSHA) })

	dir := t.TempDir()
	envPath := filepath.Join(dir, "update-channel.env")
	repoPath := filepath.Join(dir, "ultrapanel.repo")
	statePath := filepath.Join(dir, "update-state.json")
	lockPath := filepath.Join(dir, "update.lock")
	logPath := filepath.Join(dir, "update.log")

	if err := updater.WriteChannelConfig(envPath, updater.ChannelConfig{
		Channel:       updater.ChannelStable,
		RepoBaseURL:   srv.URL,
		ReleasePubKey: base64.StdEncoding.EncodeToString(pub),
	}); err != nil {
		t.Fatal(err)
	}

	svc := &Service{
		Updates: &UpdateManager{
			ChannelEnvPath: envPath,
			YumRepoPath:    repoPath,
			StatePath:      statePath,
			LockPath:       lockPath,
			LogPath:        logPath,
			HTTPClient:     srv.Client(),
			DryRun:         true,
			SyncApply:      true,
		},
	}

	st, err := svc.GetUpdateStatus(context.Background(), &agentv1.GetUpdateStatusRequest{})
	if err != nil {
		t.Fatalf("GetUpdateStatus: %v", err)
	}
	if st.GetActiveChannel() != agentv1.UpdateChannel_UPDATE_CHANNEL_STABLE || st.GetAutoPolicy() != updater.PolicyManual {
		t.Fatalf("unexpected GetUpdateStatus channel/policy: ch=%v policy=%q", st.GetActiveChannel(), st.GetAutoPolicy())
	}
	if st.GetBeta() == nil || !st.GetBeta().GetSha512Verified() || !st.GetBeta().GetSignatureVerified() {
		t.Fatalf("expected verified beta metadata, got %+v", st.GetBeta())
	}

	if _, err := svc.SetUpdatePolicy(context.Background(), &agentv1.SetUpdatePolicyRequest{Policy: "nightly"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument on nightly policy, got %v", err)
	}
	polResp, err := svc.SetUpdatePolicy(context.Background(), &agentv1.SetUpdatePolicyRequest{Policy: updater.PolicySecurity})
	if err != nil || polResp.GetPolicy() != updater.PolicySecurity {
		t.Fatalf("SetUpdatePolicy: (%+v, %v)", polResp, err)
	}

	// Reject unspecified channel enum fail-closed.
	if _, err := svc.SetUpdateChannel(context.Background(), &agentv1.SetUpdateChannelRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument on UNSPECIFIED channel, got %v", err)
	}

	setResp, err := svc.SetUpdateChannel(context.Background(), &agentv1.SetUpdateChannelRequest{
		Channel: agentv1.UpdateChannel_UPDATE_CHANNEL_BETA,
	})
	if err != nil {
		t.Fatalf("SetUpdateChannel: %v", err)
	}
	if !strings.HasSuffix(setResp.GetRepoUrl(), "/beta/rpms/") {
		t.Fatalf("unexpected repo URL: %q", setResp.GetRepoUrl())
	}
	if repoBytes, err := os.ReadFile(repoPath); err != nil || !strings.Contains(string(repoBytes), "/beta/rpms/") {
		t.Fatalf("yum repo file missing beta URL: %v %q", err, repoBytes)
	}

	appResp, err := svc.ApplySystemUpdate(context.Background(), &agentv1.ApplySystemUpdateRequest{
		Channel: agentv1.UpdateChannel_UPDATE_CHANNEL_BETA,
		Scope:   updater.ScopeSecurity,
	})
	if err != nil {
		t.Fatalf("ApplySystemUpdate: %v", err)
	}
	if !appResp.GetStarted() || appResp.GetTargetVersion() != "0.3.0-beta.1" || !strings.Contains(appResp.GetLogTail(), "DRY-RUN") {
		t.Fatalf("unexpected ApplySystemUpdate response: %+v", appResp)
	}
}
