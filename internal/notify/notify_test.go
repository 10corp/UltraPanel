package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDispatchChannels(t *testing.T) {
	var whSig, slackBody, tgPath, poBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/webhook":
			whSig = r.Header.Get("X-UltraPanel-Signature")
		case r.URL.Path == "/slack":
			slackBody = string(b)
		case strings.HasPrefix(r.URL.Path, "/bot"):
			tgPath = r.URL.Path
		case r.URL.Path == "/1/messages.json":
			poBody = string(b)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	channels := []Channel{
		{ID: "c1", Name: "ops-wh", Kind: KindWebhook, Events: []string{"ssl.expiry"}, Enabled: true, Config: ChannelConfig{URL: srv.URL + "/webhook", Secret: "topsecret"}},
		{ID: "c2", Name: "ops-slack", Kind: KindSlack, Events: []string{"*"}, Enabled: true, Config: ChannelConfig{URL: srv.URL + "/slack"}},
		{ID: "c3", Name: "ops-tg", Kind: KindTelegram, Events: []string{"ssl.expiry"}, Enabled: true, Config: ChannelConfig{BotToken: "123:abc", ChatID: "-1001"}},
		{ID: "c4", Name: "muted", Kind: KindWebhook, Events: []string{"ssl.expiry"}, Enabled: false, Config: ChannelConfig{URL: "https://disabled.invalid"}},
		{ID: "c5", Name: "ops-phone", Kind: KindPushover, Events: []string{"*"}, Enabled: true, Config: ChannelConfig{PushoverUser: "uQiRzpo4DXghDmr9QzzfQu27cmVRsG", PushoverToken: "azGDORePK8gMaC0QOYAMyEEuzJnyUi"}},
	}

	d := Dispatcher{TelegramBaseURL: srv.URL, PushoverBaseURL: srv.URL, HTTPClient: srv.Client()}
	errs := d.Send(context.Background(), channels, NewSSLExpiryAlert("example.com", "ff01", 7))
	if len(errs) != 0 {
		t.Fatalf("unexpected notification errors: %v", errs)
	}
	if !strings.HasPrefix(whSig, "sha256=") || !strings.Contains(slackBody, "CRITICAL") || tgPath != "/bot123:abc/sendMessage" {
		t.Fatalf("unexpected delivery state: sig=%q slack=%q tg=%q", whSig, slackBody, tgPath)
	}
	if !strings.Contains(poBody, "user=uQiRzpo4DXghDmr9QzzfQu27cmVRsG") || !strings.Contains(poBody, "token=azGDORePK8gMaC0QOYAMyEEuzJnyUi") || !strings.Contains(poBody, "priority=1") {
		t.Fatalf("unexpected Pushover payload: %q", poBody)
	}
}
