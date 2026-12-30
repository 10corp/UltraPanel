package hooks

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebhookDispatchAndPreHookAbort(t *testing.T) {
	var gotEvent, gotSig, gotBody string
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEvent = r.Header.Get("X-UltraPanel-Event")
		gotSig = r.Header.Get("X-UltraPanel-Signature")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer okSrv.Close()

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer failSrv.Close()

	d := Dispatcher{HookRoot: t.TempDir(), HTTPClient: okSrv.Client()}
	registered := []Hook{
		{ID: "h1", Name: "post-user", Event: "user.create", Phase: PhasePost, TargetType: TargetWebhook, Target: okSrv.URL, Secret: "s3cr3t", Enabled: true},
		{ID: "h2", Name: "pre-block", Event: "domain.add", Phase: PhasePre, TargetType: TargetWebhook, Target: failSrv.URL, Enabled: true},
	}

	res, err := d.Fire(context.Background(), registered, "user.create", PhasePost, "alice", "acct-1", map[string]string{"plan": "pro"})
	if err != nil || len(res) != 1 || !res[0].OK {
		t.Fatalf("post hook failed: res=%+v err=%v", res, err)
	}
	if gotEvent != "user.create" || gotSig != SignPayload("s3cr3t", []byte(gotBody)) {
		t.Fatalf("signature mismatch: event=%q sig=%q", gotEvent, gotSig)
	}

	// Pre-hook failure must return an error so the caller aborts the mutation.
	if _, err := d.Fire(context.Background(), registered, "domain.add", PhasePre, "alice", "dom-1", nil); err == nil {
		t.Fatal("expected pre-hook failure to block execution")
	}

	// Reject path traversal in exec hooks.
	if err := Validate(Hook{Name: "bad", Event: "user.create", Phase: PhasePost, TargetType: TargetExec, Target: "../evil"}); err == nil {
		t.Fatal("expected exec traversal rejection")
	}

	// Verify confined executable hook invocation without sh -c.
	hookDir := t.TempDir()
	script := filepath.Join(hookDir, "check-ok")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nread body\ntest -n \"$ULTRAPANEL_HOOK_EVENT\"\n"), 0o750); err != nil {
		t.Fatal(err)
	}
	dExec := Dispatcher{HookRoot: hookDir}
	eres, err := dExec.Fire(context.Background(), []Hook{
		{ID: "h3", Name: "local", Event: "transfer.finish", Phase: PhasePost, TargetType: TargetExec, Target: "check-ok", Enabled: true},
	}, "transfer.finish", PhasePost, "alice", "tx-1", nil)
	if err != nil || len(eres) != 1 || !eres[0].OK {
		t.Fatalf("exec hook failed: %+v err=%v", eres, err)
	}
	if !strings.Contains(gotBody, `"account":"alice"`) {
		t.Fatalf("unexpected JSON body: %s", gotBody)
	}
}
