package web

// Billing login links (/login/link/{token}): a billing system asks for a single-use,
// 15-minute link (provLoginLink) and sends its customer there. Opening the link shows a
// button; only the POST it sends uses the link, so mail scanners and link previews that
// fetch URLs don't spend it. The session it opens never counts as a recent sign-in.

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/10corp/ultrapanel/internal/paneldb"
)

var reLinkToken = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

const linkGone = "This sign-in link has expired or was already used. Open your panel again from your billing account, or sign in below."

type linkData struct{ Token string }

func (s *Server) loginLinkPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	token := r.PathValue("token")
	if !reLinkToken.MatchString(token) {
		s.render(w, r, http.StatusNotFound, "login", page{Title: "Sign in", Error: linkGone,
			Data: loginData{Passkeys: s.wa != nil, PasskeysOff: s.passkeysOff}})
		return
	}
	s.render(w, r, http.StatusOK, "loginlink", page{Title: "Open your panel", Data: linkData{Token: token}})
}

func (s *Server) loginLinkSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set("Referrer-Policy", "no-referrer")
	gone := func() {
		s.render(w, r, http.StatusGone, "login", page{Title: "Sign in", Error: linkGone,
			Data: loginData{Passkeys: s.wa != nil, PasskeysOff: s.passkeysOff}})
	}
	okLink, lerr := s.db.RateLimitHit(ctx, "link:ip:"+clientIP(r).String(), 30, 15*time.Minute)
	if lerr != nil {
		s.serverError(w, r, lerr)
		return
	}
	if !okLink {
		s.render(w, r, http.StatusTooManyRequests, "login", page{Title: "Sign in", Error: "Too many attempts. Try again later.",
			Data: loginData{Passkeys: s.wa != nil, PasskeysOff: s.passkeysOff}})
		return
	}
	token := r.PostFormValue("token")
	if !reLinkToken.MatchString(token) {
		gone()
		return
	}
	principalID, target, err := s.db.ConsumeTempLink(ctx, token, "sso")
	if errors.Is(err, paneldb.ErrNotFound) {
		gone()
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var t struct {
		Account  string `json:"account"`
		Reseller string `json:"reseller"`
	}
	_ = json.Unmarshal(target, &t)
	p, err := s.db.PrincipalByID(ctx, principalID)
	if err != nil || !canSignIn(p) {
		gone()
		return
	}
	var targetKind, targetID string
	switch p.Kind {
	case "user":
		acct, aerr := s.db.AccountOfPrincipal(ctx, p.ID)
		if aerr != nil || acct.ID != t.Account {
			gone() // terminated, or no longer this account
			return
		}
		targetKind, targetID = "account", acct.ID
	case "reseller":
		rs, rerr := s.db.ResellerByID(ctx, p.ID)
		if rerr != nil || rs.ID != t.Reseller || rs.Status != "active" {
			gone()
			return
		}
		targetKind, targetID = "reseller", rs.ID
	default:
		gone()
		return
	}
	// Signed in already (as anyone)? That session ends; the link decides who this is.
	if c, err := r.Cookie(s.cookieName()); err == nil {
		s.db.DeleteSession(ctx, c.Value)
	}
	sess, err := s.db.CreateSession(ctx, p.ID, paneldb.SessionOpts{
		Idle: s.opt.SessionIdle, Absolute: s.opt.SessionAbsolute,
		IP: clientIP(r), UserAgent: truncate(r.UserAgent(), 300), ViaLink: true,
	})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.db.Audit(ctx, paneldb.AuditEntry{ActorID: p.ID, Via: "ui", IP: clientIP(r), Action: "login.link",
		TargetKind: targetKind, TargetID: targetID})
	s.setSessionCookie(w, sess)
	http.Redirect(w, r, homeOf(p.Kind), http.StatusSeeOther)
}
