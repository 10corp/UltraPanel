package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestVerifyCaptchaTurnstileAndRecaptcha(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostFormValue("secret") == "sec" && r.PostFormValue("response") == "good-tok" {
			_, _ = w.Write([]byte(`{"success":true}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":false}`))
	}))
	defer srv.Close()

	// Route siteverify URLs via transport rewrite so we test the exact VerifyCaptcha encoding.
	cl := srv.Client()
	orig := cl.Transport
	cl.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		clone := req.Clone(req.Context())
		u := *clone.URL
		u.Scheme = "http"
		u.Host = stringsTrimScheme(srv.URL)
		clone.URL = &u
		return orig.RoundTrip(clone)
	})

	for _, prov := range []string{"turnstile", "recaptcha"} {
		ok, err := VerifyCaptcha(context.Background(), cl, prov, "sec", "good-tok", "203.0.113.5")
		if err != nil || !ok {
			t.Fatalf("%s good token failed: ok=%v err=%v", prov, ok, err)
		}
		ok, err = VerifyCaptcha(context.Background(), cl, prov, "sec", "bad-tok", "203.0.113.5")
		if err != nil || ok {
			t.Fatalf("%s bad token accepted: ok=%v err=%v", prov, ok, err)
		}
	}
	if _, err := VerifyCaptcha(context.Background(), cl, "unknown", "sec", "tok", ""); err == nil {
		t.Fatal("expected unknown captcha provider rejected")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func stringsTrimScheme(u string) string {
	for _, p := range []string{"https://", "http://"} {
		if len(u) > len(p) && u[:len(p)] == p {
			return u[len(p):]
		}
	}
	return u
}

func TestSameOriginWSAndCollectSystemServices(t *testing.T) {
	opt := Options{PublicURL: "https://panel.example.com", UIURL: "https://admin.example.com:8443"}

	okReq := httptest.NewRequest(http.MethodGet, "https://panel.example.com/my/terminal/ws", nil)
	okReq.Host = "panel.example.com"
	okReq.Header.Set("Origin", "https://panel.example.com")
	if !sameOriginWS(okReq, opt) {
		t.Fatal("same-host Origin should be accepted")
	}

	uiReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/my/terminal/ws", nil)
	uiReq.Host = "127.0.0.1:8080"
	uiReq.Header.Set("Origin", "https://admin.example.com:8443")
	if !sameOriginWS(uiReq, opt) {
		t.Fatal("configured UIURL Origin should be accepted")
	}

	evilReq := httptest.NewRequest(http.MethodGet, "https://panel.example.com/my/terminal/ws", nil)
	evilReq.Host = "panel.example.com"
	evilReq.Header.Set("Origin", "https://evil.attacker")
	if sameOriginWS(evilReq, opt) {
		t.Fatal("cross-origin Origin must be rejected")
	}

	svcs := collectSystemServices(context.Background())
	var names []string
	for _, st := range svcs {
		names = append(names, st.Unit)
	}
	for _, want := range []string{"ultrapanel-api", "postgresql-19", "mysqld", "caddy", "vinyl", "nginx", "crowdsec"} {
		if !slices.Contains(names, want) {
			t.Fatalf("collectSystemServices missing %q in %v", want, names)
		}
	}
}
