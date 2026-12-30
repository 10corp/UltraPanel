package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/10corp/ultrapanel/internal/auth"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

type totpLoginData struct {
	Token    string
	Username string
}

type totpLinkTarget struct {
	Intent string `json:"intent"`
	Secret string `json:"secret,omitempty"`
}

func (s *Server) beginTOTPLogin(w http.ResponseWriter, r *http.Request, p paneldb.Principal) {
	tok, err := s.db.CreateTempLink(r.Context(), "totp_login", p.ID, totpLinkTarget{Intent: "login"}, challengeTTL)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.render(w, r, http.StatusOK, "login_totp", page{
		Title: "Two-factor verification",
		Data:  totpLoginData{Token: tok, Username: p.Username},
	})
}

func (s *Server) totpLoginPage(w http.ResponseWriter, r *http.Request) {
	s.redirect(w, r, "/login")
}

func (s *Server) totpLoginSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set("Referrer-Policy", "no-referrer")
	okRate, err := s.db.RateLimitHit(ctx, "totp:ip:"+clientIP(r).String(), loginLimit*3, loginWindow)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !okRate {
		s.render(w, r, http.StatusTooManyRequests, "login", page{
			Title: "Sign in", Error: "Too many verification attempts. Wait 15 minutes and try again.",
			Data: loginData{Passkeys: s.wa != nil, PasskeysOff: s.passkeysOff},
		})
		return
	}
	token := strings.TrimSpace(r.PostFormValue("token"))
	code := strings.TrimSpace(r.PostFormValue("code"))
	if !reLinkToken.MatchString(token) {
		s.render(w, r, http.StatusGone, "login", page{
			Title: "Sign in", Error: "That verification challenge expired. Sign in again.",
			Data: loginData{Passkeys: s.wa != nil, PasskeysOff: s.passkeysOff},
		})
		return
	}
	pid, rawTarget, err := s.db.ConsumeTempLink(ctx, token, "totp_login")
	if errors.Is(err, paneldb.ErrNotFound) {
		s.render(w, r, http.StatusGone, "login", page{
			Title: "Sign in", Error: "That verification challenge expired. Sign in again.",
			Data: loginData{Passkeys: s.wa != nil, PasskeysOff: s.passkeysOff},
		})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var tgt totpLinkTarget
	_ = json.Unmarshal(rawTarget, &tgt)
	if tgt.Intent != "login" || pid == "" {
		s.render(w, r, http.StatusBadRequest, "login", page{Title: "Sign in", Error: "Invalid verification request."})
		return
	}
	p, err := s.db.PrincipalByID(ctx, pid)
	if err != nil || !canSignIn(p) {
		s.render(w, r, http.StatusUnauthorized, "login", page{Title: "Sign in", Error: genericAuth})
		return
	}
	enabled, sealedSecret, err := s.db.PrincipalTOTP(ctx, p.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !enabled || len(sealedSecret) == 0 || s.opt.Secrets == nil {
		s.render(w, r, http.StatusUnauthorized, "login", page{Title: "Sign in", Error: genericAuth})
		return
	}
	plainSecret, err := s.opt.Secrets.Open(sealedSecret, paneldb.TOTPAAD(p.ID))
	if err != nil {
		s.serverError(w, r, err)
		return
	}

	okUserRate, urErr := s.db.RateLimitHit(ctx, "totp:user:"+p.ID, loginLimit, loginWindow)
	if urErr != nil {
		s.serverError(w, r, urErr)
		return
	}
	if !okUserRate {
		s.render(w, r, http.StatusTooManyRequests, "login", page{
			Title: "Sign in", Error: "Too many verification attempts for this account. Wait 15 minutes and try again.",
			Data: loginData{Passkeys: s.wa != nil, PasskeysOff: s.passkeysOff},
		})
		return
	}

	method := "totp"
	verified, matchedStep := auth.VerifyTOTP(string(plainSecret), code, time.Now())
	if verified {
		// Prevent replaying the same 30s TOTP code within the +/-1 step window.
		replayKey := "totp:step:" + p.ID + ":" + strconv.FormatInt(matchedStep, 10)
		freshStep, serr := s.db.RateLimitHit(ctx, replayKey, 1, 3*time.Minute)
		if serr != nil {
			s.serverError(w, r, serr)
			return
		}
		if !freshStep {
			verified = false
		}
	}
	if !verified {
		usedRecovery, cerr := s.db.ConsumeRecoveryCode(ctx, p.ID, auth.HashRecoveryCode(code))
		if cerr != nil {
			s.serverError(w, r, cerr)
			return
		}
		if !usedRecovery {
			s.db.Audit(ctx, paneldb.AuditEntry{ActorID: p.ID, Via: "ui", IP: clientIP(r), Action: "login.failed",
				Details: map[string]string{"method": "totp"}})
			// Issue a fresh single-use token so a mistyped digit doesn't throw away the login.
			nextTok, lerr := s.db.CreateTempLink(ctx, "totp_login", p.ID, totpLinkTarget{Intent: "login"}, challengeTTL)
			if lerr != nil {
				s.serverError(w, r, lerr)
				return
			}
			s.render(w, r, http.StatusUnauthorized, "login_totp", page{
				Title: "Two-factor verification",
				Error: "Invalid authenticator or recovery code. Try again.",
				Data:  totpLoginData{Token: nextTok, Username: p.Username},
			})
			return
		}
		method = "totp_recovery"
	}

	sessTok, err := s.db.CreateSession(ctx, p.ID, paneldb.SessionOpts{
		Idle: s.opt.SessionIdle, Absolute: s.opt.SessionAbsolute, MFAPassed: true,
		IP: clientIP(r), UserAgent: truncate(r.UserAgent(), 300),
	})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.db.Audit(ctx, paneldb.AuditEntry{ActorID: p.ID, Via: "ui", IP: clientIP(r), Action: "login.succeeded",
		Details: map[string]string{"method": method}})
	s.setSessionCookie(w, sessTok)
	s.redirect(w, r, homeOf(p.Kind))
}

func (s *Server) totpBegin(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if !v.RecentSignIn() {
		s.renderSecurity(w, r, http.StatusForbidden, page{Error: needRecent})
		return
	}
	if s.opt.Secrets == nil {
		s.renderSecurity(w, r, http.StatusServiceUnavailable, page{Error: "Secret encryption is not configured on this server (ULTRAPANEL_KEK_FILE)."})
		return
	}
	secretStr, err := auth.GenerateTOTPSecret()
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	tok, err := s.db.CreateTempLink(r.Context(), "totp_login", v.Principal.ID, totpLinkTarget{Intent: "enroll", Secret: secretStr}, 10*time.Minute)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderSecurityWith(w, r, http.StatusOK, page{
		Notice: "Enter this secret key in your authenticator app and confirm with a 6-digit code.",
	}, securityData{
		TOTPSetupSecret: secretStr,
		TOTPSetupURI:    auth.TOTPURI("UltraPanel", v.Principal.Username, secretStr),
		TOTPSetupToken:  tok,
	})
}

func (s *Server) totpConfirm(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if !v.RecentSignIn() {
		s.renderSecurity(w, r, http.StatusForbidden, page{Error: needRecent})
		return
	}
	tok := strings.TrimSpace(r.PostFormValue("token"))
	code := strings.TrimSpace(r.PostFormValue("code"))
	if !reLinkToken.MatchString(tok) {
		s.renderSecurity(w, r, http.StatusBadRequest, page{Error: "Setup session expired. Start authenticator setup again."})
		return
	}
	pid, rawTarget, err := s.db.ConsumeTempLink(r.Context(), tok, "totp_login")
	if errors.Is(err, paneldb.ErrNotFound) || pid != v.Principal.ID {
		s.renderSecurity(w, r, http.StatusGone, page{Error: "Setup session expired. Start authenticator setup again."})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var tgt totpLinkTarget
	_ = json.Unmarshal(rawTarget, &tgt)
	if tgt.Intent != "enroll" || tgt.Secret == "" {
		s.renderSecurity(w, r, http.StatusBadRequest, page{Error: "Invalid setup request."})
		return
	}
	if ok, _ := auth.VerifyTOTP(tgt.Secret, code, time.Now()); !ok {
		nextTok, lerr := s.db.CreateTempLink(r.Context(), "totp_login", v.Principal.ID, tgt, 10*time.Minute)
		if lerr != nil {
			s.serverError(w, r, lerr)
			return
		}
		s.renderSecurityWith(w, r, http.StatusUnprocessableEntity, page{
			Error: "The 6-digit code did not match. Check your device clock and try again.",
		}, securityData{
			TOTPSetupSecret: tgt.Secret,
			TOTPSetupURI:    auth.TOTPURI("UltraPanel", v.Principal.Username, tgt.Secret),
			TOTPSetupToken:  nextTok,
		})
		return
	}
	sealed, err := s.seal([]byte(tgt.Secret), paneldb.TOTPAAD(v.Principal.ID))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	plainCodes, hashes, err := auth.GenerateRecoveryCodes(8)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.db.EnableTOTP(r.Context(), v.Principal.ID, sealed, hashes); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "totp.enabled", "principal", v.Principal.ID, nil)
	s.renderSecurity(w, r, http.StatusOK, page{
		Notice: "Authenticator app 2FA is enabled." + s.signedOutOthers(r),
		Secret: &secret{
			Label: "TOTP backup recovery codes",
			Value: strings.Join(plainCodes, "  "),
			Hint:  "Shown only once. Store these offline: each code can be used once if you lose your authenticator app.",
		},
	})
}

func (s *Server) totpDisable(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	v := viewerFrom(ctx)
	if !v.RecentSignIn() {
		s.renderSecurity(w, r, http.StatusForbidden, page{Error: needRecent})
		return
	}
	okRate, rerr := s.db.RateLimitHit(ctx, "totp:user:"+v.Principal.ID, loginLimit, loginWindow)
	if rerr != nil {
		s.serverError(w, r, rerr)
		return
	}
	if !okRate {
		s.renderSecurity(w, r, http.StatusTooManyRequests, page{Error: "Too many verification attempts. Wait 15 minutes and try again."})
		return
	}
	code := strings.TrimSpace(r.PostFormValue("code"))
	if code == "" {
		s.renderSecurity(w, r, http.StatusUnprocessableEntity, page{Error: "Enter your current 6-digit authenticator code or a recovery code to turn off 2FA."})
		return
	}
	enabled, sealedSecret, err := s.db.PrincipalTOTP(ctx, v.Principal.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !enabled {
		s.renderSecurity(w, r, http.StatusOK, page{Notice: "Authenticator app 2FA is already off."})
		return
	}
	if len(sealedSecret) == 0 || s.opt.Secrets == nil {
		s.serverError(w, r, errors.New("totp secret unavailable"))
		return
	}
	plainSecret, err := s.opt.Secrets.Open(sealedSecret, paneldb.TOTPAAD(v.Principal.ID))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	verified, matchedStep := auth.VerifyTOTP(string(plainSecret), code, time.Now())
	if verified {
		replayKey := "totp:step:" + v.Principal.ID + ":" + strconv.FormatInt(matchedStep, 10)
		freshStep, serr := s.db.RateLimitHit(ctx, replayKey, 1, 3*time.Minute)
		if serr != nil {
			s.serverError(w, r, serr)
			return
		}
		if !freshStep {
			verified = false
		}
	}
	if !verified {
		usedRecovery, cerr := s.db.ConsumeRecoveryCode(ctx, v.Principal.ID, auth.HashRecoveryCode(code))
		if cerr != nil {
			s.serverError(w, r, cerr)
			return
		}
		if !usedRecovery {
			s.audit(r, "totp.disable_failed", "principal", v.Principal.ID, nil)
			s.renderSecurity(w, r, http.StatusUnauthorized, page{Error: "Invalid authenticator or recovery code."})
			return
		}
	}
	if err := s.db.DisableTOTP(ctx, v.Principal.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "totp.disabled", "principal", v.Principal.ID, nil)
	s.renderSecurity(w, r, http.StatusOK, page{Notice: "Authenticator app 2FA turned off." + s.signedOutOthers(r)})
}
