package web

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/caddy-panel/caddy-panel/internal/apply"
	"github.com/caddy-panel/caddy-panel/internal/auth"
	"github.com/caddy-panel/caddy-panel/internal/model"
	"github.com/caddy-panel/caddy-panel/internal/store"
)

var usernameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{3,64}$`)

type setupData struct {
	Username, BaseDomain  string
	DefaultTLS            model.TLSMode
	Offline, PublishPanel bool
}

func (s *Server) setupForm(w http.ResponseWriter, r *http.Request) {
	if n, err := s.st.CountUsers(r.Context()); err != nil || n > 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, http.StatusOK, "setup", s.page(r, "", setupData{BaseDomain: "home.lan", DefaultTLS: model.TLSInternal, PublishPanel: true}))
}

func (s *Server) setupSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if n, err := s.st.CountUsers(ctx); err != nil || n > 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	lang := pickLang(r)
	d := setupData{
		Username:     strings.TrimSpace(r.FormValue("username")),
		BaseDomain:   strings.ToLower(strings.TrimSpace(r.FormValue("base_domain"))),
		DefaultTLS:   model.TLSMode(r.FormValue("default_tls")),
		Offline:      r.FormValue("offline") == "on",
		PublishPanel: r.FormValue("publish_panel") == "on",
	}
	pw, pw2 := r.FormValue("password"), r.FormValue("password2")
	p := s.page(r, "", d)
	switch {
	case !usernameRe.MatchString(d.Username):
		p.Error = T(lang, "err.username")
	case len([]rune(pw)) < auth.MinPasswordLen:
		p.Error = T(lang, "err.password_short")
	case pw != pw2:
		p.Error = T(lang, "err.password_mismatch")
	case model.ValidHost(d.BaseDomain) != nil || strings.HasPrefix(d.BaseDomain, "*"):
		p.Error = "Invalid base domain"
	case d.DefaultTLS != model.TLSInternal && d.DefaultTLS != model.TLSPublicACME && d.DefaultTLS != model.TLSNone:
		p.Error = "Invalid TLS mode"
	}
	if p.Error != "" {
		s.render(w, http.StatusUnprocessableEntity, "setup", p)
		return
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	uid, err := s.st.CreateFirstAdmin(ctx, d.Username, hash)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	st, _ := s.st.Settings(ctx)
	st.Offline = d.Offline
	st.DefaultTLS = d.DefaultTLS
	if d.Offline && d.DefaultTLS == model.TLSPublicACME {
		st.DefaultTLS = model.TLSInternal
	}
	if d.PublishPanel {
		st.PanelHost = "panel." + d.BaseDomain
	}
	st.RootHost = "ca." + d.BaseDomain
	s.st.SaveSettings(ctx, st)
	s.st.AddBaseDomain(ctx, model.BaseDomain{Domain: d.BaseDomain, DefaultTLS: model.TLSInherit, IsDefault: true})
	s.st.Audit(ctx, store.AuditEntry{UserID: &uid, Username: d.Username, IP: s.clientIP(r), Action: "setup.complete", Target: d.BaseDomain})

	// Apply in the background: the user should not wait for Caddy here.
	go func() {
		c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		s.cfg.Applier.ApplyCurrent(c, apply.Actor{UserID: &uid, Username: d.Username}, "first-run setup")
	}()
	if err := s.startSession(w, r, uid); err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	if n, err := s.st.CountUsers(r.Context()); err == nil && n == 0 {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if currentUser(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, http.StatusOK, "login", s.loginPage(r, ""))
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	lang := pickLang(r)
	ip := s.clientIP(r)
	p := s.loginPage(r, r.FormValue("username"))
	if blocked, until := s.limiter.Blocked(ip); blocked {
		p.Error = T(lang, "login.blocked", until.Format("15:04"))
		s.render(w, http.StatusTooManyRequests, "login", p)
		return
	}
	name, pw := strings.TrimSpace(r.FormValue("username")), r.FormValue("password")
	u, err := s.st.UserByName(ctx, name)
	ok := false
	if err == nil && u.PasswordHash != "" && !u.Disabled {
		ok, _ = auth.VerifyPassword(u.PasswordHash, pw)
	} else {
		auth.DummyVerify(pw)
	}
	if !ok {
		s.limiter.Fail(ip)
		s.st.Audit(ctx, store.AuditEntry{Username: name, IP: ip, Action: "login.failed"})
		p.Error = T(lang, "login.invalid")
		s.render(w, http.StatusUnauthorized, "login", p)
		return
	}
	if u.TOTPEnabled {
		// Password is right; the session starts only after the second factor.
		tok := s.mfa.start(u.ID, ip)
		http.SetCookie(w, &http.Cookie{Name: mfaCookie, Value: tok, Path: "/login", HttpOnly: true,
			Secure: !s.cfg.DevNoSecure, SameSite: http.SameSiteStrictMode, MaxAge: int(mfaTTL.Seconds())})
		http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
		return
	}
	s.finishLogin(w, r, u, "password")
}

// finishLogin starts the session after every factor has passed.
func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, u *store.User, method string) {
	ip := s.clientIP(r)
	s.limiter.Success(ip)
	if err := s.startSession(w, r, u.ID); err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.TouchLogin(r.Context(), u.ID)
	s.st.Audit(r.Context(), store.AuditEntry{UserID: &u.ID, Username: u.Username, IP: ip, Action: "login", Details: method})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) mfaForm(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(mfaCookie)
	if err != nil || !s.mfa.valid(c.Value) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, http.StatusOK, "login_2fa", s.page(r, "", nil))
}

func (s *Server) mfaSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	lang := pickLang(r)
	ip := s.clientIP(r)
	c, err := r.Cookie(mfaCookie)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	p := s.page(r, "", nil)
	if blocked, until := s.limiter.Blocked(ip); blocked {
		p.Error = T(lang, "login.blocked", until.Format("15:04"))
		s.render(w, http.StatusTooManyRequests, "login_2fa", p)
		return
	}
	uid, ok := s.mfa.user(c.Value)
	var u *store.User
	if ok {
		u, err = s.st.UserByID(ctx, uid)
		ok = err == nil && !u.Disabled && u.TOTPEnabled
	}
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))
	method := ""
	if secret, err := s.cfg.Applier.Open(u.TOTPSecret); err == nil {
		if step, good := auth.VerifyTOTP(secret, code, time.Now(), s.mfa.lastStep(u.ID)); good {
			s.mfa.used(u.ID, step)
			method = "password+totp"
		}
	}
	if method == "" && len(code) > 6 {
		if left, good := auth.UseRecoveryCode(u.RecoveryCodes, code); good {
			u.RecoveryCodes = left
			s.st.UpdateUser(ctx, u)
			method = "password+recovery_code"
		}
	}
	if method == "" {
		s.limiter.Fail(ip)
		if s.mfa.fail(c.Value) {
			s.st.Audit(ctx, store.AuditEntry{UserID: &u.ID, Username: u.Username, IP: ip, Action: "login.2fa_failed"})
			http.SetCookie(w, &http.Cookie{Name: mfaCookie, Path: "/login", MaxAge: -1})
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		s.st.Audit(ctx, store.AuditEntry{UserID: &u.ID, Username: u.Username, IP: ip, Action: "login.2fa_failed"})
		p.Error = T(lang, "mfa.invalid")
		s.render(w, http.StatusUnauthorized, "login_2fa", p)
		return
	}
	s.mfa.done(c.Value)
	http.SetCookie(w, &http.Cookie{Name: mfaCookie, Path: "/login", MaxAge: -1})
	s.finishLogin(w, r, u, method)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if sess := currentSession(r); sess != nil {
		s.st.DeleteSession(r.Context(), sess.ID)
	}
	s.clearCookie(w)
	s.redirect(w, r, "/login")
}

func (s *Server) logoutAll(w http.ResponseWriter, r *http.Request) {
	if u := currentUser(r); u != nil {
		s.st.DeleteUserSessions(r.Context(), u.ID)
		s.auditLog(r, "logout.all", u.Username, "")
	}
	s.clearCookie(w)
	s.redirect(w, r, "/login")
}
