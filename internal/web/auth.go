package web

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/10corp/ultrapanel/internal/auth"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

const (
	loginLimit  = 10
	loginWindow = 15 * time.Minute
	genericAuth = "Wrong username or password."
)

type loginData struct {
	Username        string
	Passkeys        bool   // passkey sign-in works at this address
	PasskeysOff     string // why not, when it doesn't
	CaptchaProvider string
	CaptchaSiteKey  string
}

func (s *Server) buildLoginData(ctx context.Context, username string) loginData {
	d := loginData{Username: username, Passkeys: s.wa != nil, PasskeysOff: s.passkeysOff}
	if s.db != nil {
		if c, err := s.db.Captcha(ctx, nil); err == nil && c.Provider != "" && c.Provider != "none" {
			d.CaptchaProvider = c.Provider
			d.CaptchaSiteKey = c.SiteKey
		}
	}
	return d
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "login", page{Title: "Sign in", Data: s.buildLoginData(r.Context(), "")})
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	fail := func(status int, msg string) {
		s.render(w, r, status, "login", page{Title: "Sign in", Error: msg, Data: s.buildLoginData(ctx, username)})
	}
	if username == "" || password == "" || len(username) > 64 || len(password) > 1024 {
		fail(http.StatusBadRequest, genericAuth)
		return
	}

	ipBucket := "login:ip:" + clientIP(r).String()
	userBucket := "login:user:" + strings.ToLower(username)
	okIP, err1 := s.db.RateLimitHit(ctx, ipBucket, loginLimit*3, loginWindow)
	okUser, err2 := s.db.RateLimitHit(ctx, userBucket, loginLimit, loginWindow)
	if err := errors.Join(err1, err2); err != nil {
		s.serverError(w, r, err)
		return
	}
	if !okIP || !okUser {
		s.audit(r, "login.rate_limited", "", "", map[string]string{"username": username})
		fail(http.StatusTooManyRequests, "Too many sign-in attempts. Wait 15 minutes and try again.")
		return
	}
	capCfg, cerr := s.db.Captcha(ctx, s.open)
	if cerr != nil {
		s.opt.Logger.Error("captcha configuration unavailable", "err", cerr)
		fail(http.StatusServiceUnavailable, "Sign-in is temporarily unavailable. Try again shortly.")
		return
	}
	if capCfg.Provider != "none" {
		if capCfg.Secret == "" {
			s.opt.Logger.Error("captcha enabled without usable secret")
			fail(http.StatusServiceUnavailable, "Sign-in is temporarily unavailable. Try again shortly.")
			return
		}
		tok := strings.TrimSpace(r.PostFormValue("captcha_token"))
		if tok == "" {
			tok = strings.TrimSpace(r.PostFormValue("cf-turnstile-response"))
		}
		if tok == "" {
			tok = strings.TrimSpace(r.PostFormValue("g-recaptcha-response"))
		}
		if okCap, _ := VerifyCaptcha(ctx, nil, capCfg.Provider, capCfg.Secret, tok, clientIP(r).String()); !okCap {
			fail(http.StatusForbidden, "Captcha verification failed.")
			return
		}
	}

	p, err := s.db.PrincipalByUsername(ctx, username)
	if errors.Is(err, paneldb.ErrNotFound) || (err == nil && p.PasswordHash == "") {
		auth.VerifyDummy(password)
		fail(http.StatusUnauthorized, genericAuth)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	ok, err := auth.VerifyPassword(password, p.PasswordHash)
	if err != nil || !ok || !canSignIn(p) {
		s.db.Audit(ctx, paneldb.AuditEntry{ActorID: p.ID, Via: "ui", IP: clientIP(r), Action: "login.failed"})
		fail(http.StatusUnauthorized, genericAuth)
		return
	}
	if p.TOTPEnabled {
		s.beginTOTPLogin(w, r, p)
		return
	}

	token, err := s.db.CreateSession(ctx, p.ID, paneldb.SessionOpts{
		Idle: s.opt.SessionIdle, Absolute: s.opt.SessionAbsolute,
		IP: clientIP(r), UserAgent: truncate(r.UserAgent(), 300),
	})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.db.RateLimitReset(ctx, userBucket)
	s.db.Audit(ctx, paneldb.AuditEntry{ActorID: p.ID, Via: "ui", IP: clientIP(r), Action: "login.succeeded"})
	s.setSessionCookie(w, token)
	http.Redirect(w, r, homeOf(p.Kind), http.StatusSeeOther)
}

// canSignIn: an active admin, reseller or customer (a customer's account is checked per
// request).
func canSignIn(p paneldb.Principal) bool {
	return p.Status == "active" && (p.Kind == "admin" || p.Kind == "reseller" || p.Kind == "user")
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	s.db.DeleteSession(r.Context(), v.session)
	s.audit(r, "logout", "", "", nil)
	s.clearSessionCookie(w)
	dest := "/login"
	if s.db != nil {
		if b, err := s.db.Branding(r.Context()); err == nil && b.LogoutURL != "" {
			dest = b.LogoutURL
		}
	}
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", dest)
		return
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
