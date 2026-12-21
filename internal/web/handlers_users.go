package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/caddy-panel/caddy-panel/internal/auth"
	"github.com/caddy-panel/caddy-panel/internal/store"
)

var roles = []string{auth.RoleViewer, auth.RoleEditor, auth.RoleAdmin}

// ---------- Users (admin) ----------

type usersData struct {
	Users  []store.User
	Tokens []store.APIToken
	Me     int64
	Error  string
	Flash  string
	New    store.User
}

func (s *Server) usersData(r *http.Request) usersData {
	ctx := r.Context()
	d := usersData{Me: currentUser(r).ID, New: store.User{Role: auth.RoleViewer}}
	d.Users, _ = s.st.Users(ctx)
	d.Tokens, _ = s.st.Tokens(ctx, 0)
	switch r.URL.Query().Get("ok") {
	case "created":
		d.Flash = T(pickLang(r), "us.created")
	case "saved":
		d.Flash = T(pickLang(r), "common.saved")
	}
	return d
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "users", s.page(r, "users", s.usersData(r)))
}

func (s *Server) usersFail(w http.ResponseWriter, r *http.Request, msg string, nu *store.User) {
	d := s.usersData(r)
	d.Error = msg
	if nu != nil {
		d.New = *nu
	}
	s.render(w, http.StatusUnprocessableEntity, "users", s.page(r, "users", d))
}

func validRole(r string) bool {
	return r == auth.RoleAdmin || r == auth.RoleEditor || r == auth.RoleViewer
}

func (s *Server) userCreate(w http.ResponseWriter, r *http.Request) {
	lang := pickLang(r)
	u := &store.User{Username: strings.TrimSpace(r.FormValue("username")), Role: r.FormValue("role")}
	pw := r.FormValue("password")
	ssoOnly := r.FormValue("sso_only") == "on"
	switch {
	case !usernameRe.MatchString(u.Username):
		s.usersFail(w, r, T(lang, "err.username"), u)
		return
	case !validRole(u.Role):
		s.usersFail(w, r, "invalid role", u)
		return
	case !ssoOnly && len([]rune(pw)) < auth.MinPasswordLen:
		s.usersFail(w, r, T(lang, "err.password_short"), u)
		return
	}
	// An SSO-only account has no password; its first OIDC login links it.
	if !ssoOnly {
		var err error
		if u.PasswordHash, err = auth.HashPassword(pw); err != nil {
			s.usersFail(w, r, err.Error(), u)
			return
		}
	}
	if err := s.st.CreateUser(r.Context(), u); err != nil {
		if errors.Is(err, store.ErrUserExists) {
			s.usersFail(w, r, T(lang, "us.exists"), u)
			return
		}
		s.usersFail(w, r, err.Error(), u)
		return
	}
	s.auditLog(r, "user.create", u.Username, "role="+u.Role)
	s.redirect(w, r, "/users?ok=created")
}

// loadUser reads {id}; the admin may act on anyone.
func (s *Server) loadUser(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	u, err := s.st.UserByID(r.Context(), id)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return nil, false
	}
	return u, true
}

// keepsAdmin refuses a change that would leave no enabled admin.
func (s *Server) keepsAdmin(r *http.Request, before, after *store.User) bool {
	if before.Role != auth.RoleAdmin || before.Disabled {
		return true
	}
	if after != nil && after.Role == auth.RoleAdmin && !after.Disabled {
		return true
	}
	n, err := s.st.CountAdmins(r.Context())
	return err == nil && n > 1
}

func (s *Server) userUpdate(w http.ResponseWriter, r *http.Request) {
	u, ok := s.loadUser(w, r)
	if !ok {
		return
	}
	lang := pickLang(r)
	before := *u
	switch r.FormValue("op") {
	case "role":
		if !validRole(r.FormValue("role")) {
			s.usersFail(w, r, "invalid role", nil)
			return
		}
		u.Role = r.FormValue("role")
	case "disable":
		u.Disabled = true
	case "enable":
		u.Disabled = false
	case "password":
		pw := r.FormValue("password")
		if len([]rune(pw)) < auth.MinPasswordLen {
			s.usersFail(w, r, T(lang, "err.password_short"), nil)
			return
		}
		hash, err := auth.HashPassword(pw)
		if err != nil {
			s.usersFail(w, r, err.Error(), nil)
			return
		}
		u.PasswordHash = hash
	case "reset_2fa":
		u.TOTPEnabled, u.TOTPSecret, u.RecoveryCodes = false, nil, nil
	case "unlink_oidc":
		if u.PasswordHash == "" {
			s.usersFail(w, r, T(lang, "us.unlink_needs_password"), nil)
			return
		}
		u.OIDCIssuer, u.OIDCSubject = "", ""
	case "delete":
		if u.ID == currentUser(r).ID {
			s.usersFail(w, r, T(lang, "us.self"), nil)
			return
		}
		if !s.keepsAdmin(r, &before, nil) {
			s.usersFail(w, r, T(lang, "us.last_admin"), nil)
			return
		}
		if err := s.st.DeleteUser(r.Context(), u.ID); err != nil {
			s.usersFail(w, r, err.Error(), nil)
			return
		}
		s.auditLog(r, "user.delete", u.Username, "")
		s.redirect(w, r, "/users?ok=saved")
		return
	case "logout":
		if err := s.st.DeleteUserSessions(r.Context(), u.ID); err != nil {
			s.usersFail(w, r, err.Error(), nil)
			return
		}
		s.auditLog(r, "user.logout_all", u.Username, "")
		s.redirect(w, r, "/users?ok=saved")
		return
	default:
		s.usersFail(w, r, "unknown operation", nil)
		return
	}
	if !s.keepsAdmin(r, &before, u) {
		s.usersFail(w, r, T(lang, "us.last_admin"), nil)
		return
	}
	if err := s.st.UpdateUser(r.Context(), u); err != nil {
		s.usersFail(w, r, err.Error(), nil)
		return
	}
	// A disabled account, a new password or a reset second factor ends
	// every session of that user.
	if op := r.FormValue("op"); op == "disable" || op == "password" || op == "reset_2fa" {
		if err := s.st.DeleteUserSessions(r.Context(), u.ID); err != nil {
			s.usersFail(w, r, err.Error(), nil)
			return
		}
	}
	details := r.FormValue("op")
	if details == "role" {
		details += " " + before.Role + "→" + u.Role
	}
	s.auditLog(r, "user.update", u.Username, details)
	s.redirect(w, r, "/users?ok=saved")
}

func (s *Server) tokenRevokeAny(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := s.st.DeleteToken(r.Context(), id, 0); err != nil {
		s.usersFail(w, r, err.Error(), nil)
		return
	}
	s.auditLog(r, "token.revoke", strconv.FormatInt(id, 10), "")
	s.redirect(w, r, "/users?ok=saved#tokens")
}

// ---------- Account (every user) ----------

type accountData struct {
	U          *store.User
	Sessions   []store.SessionInfo
	CurrentSID string
	Tokens     []store.APIToken
	Roles      []string // roles a new token may have
	Error      string
	Flash      string
	// TOTP enrolment in progress.
	Enrolling  bool
	SecretText string
	// Shown once.
	NewCodes []string
	NewToken string
	OIDCOn   bool
}

func (s *Server) accountData(r *http.Request) accountData {
	ctx := r.Context()
	u, _ := s.st.UserByID(ctx, currentUser(r).ID)
	d := accountData{U: u}
	if sess := currentSession(r); sess != nil {
		d.CurrentSID = sess.ID
	}
	d.Sessions, _ = s.st.UserSessions(ctx, u.ID)
	d.Tokens, _ = s.st.Tokens(ctx, u.ID)
	for _, x := range roles {
		if auth.RoleAtLeast(u.Role, x) {
			d.Roles = append(d.Roles, x)
		}
	}
	if !u.TOTPEnabled && len(u.TOTPSecret) > 0 {
		if secret, err := s.cfg.Applier.Open(u.TOTPSecret); err == nil {
			d.Enrolling, d.SecretText = true, auth.TOTPSecretText(secret)
		}
	}
	oc, _ := s.st.OIDC(ctx)
	d.OIDCOn = oc.Enabled
	if r.URL.Query().Get("ok") == "1" {
		d.Flash = T(pickLang(r), "common.saved")
	}
	return d
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "account", s.page(r, "account", s.accountData(r)))
}

func (s *Server) accountFail(w http.ResponseWriter, r *http.Request, msg string) {
	d := s.accountData(r)
	d.Error = msg
	s.render(w, http.StatusUnprocessableEntity, "account", s.page(r, "account", d))
}

// reauth asks for the current password, or a TOTP code for an account
// without a password (OIDC only). It returns the message to show, "" when
// the check passed.
func (s *Server) reauth(r *http.Request, u *store.User) string {
	lang, ip := pickLang(r), s.clientIP(r)
	// The same limit as the login form: a stolen session must not allow
	// unlimited guesses of the password or the 2FA code.
	if blocked, until := s.limiter.Blocked(ip); blocked {
		return T(lang, "login.blocked", until.Format("15:04"))
	}
	if !s.reauthOK(r, u) {
		s.limiter.Fail(ip)
		return T(lang, "ac.bad_current")
	}
	return ""
}

func (s *Server) reauthOK(r *http.Request, u *store.User) bool {
	if u.PasswordHash != "" {
		ok, _ := auth.VerifyPassword(u.PasswordHash, r.FormValue("current_password"))
		return ok
	}
	if u.TOTPEnabled {
		if secret, err := s.cfg.Applier.Open(u.TOTPSecret); err == nil {
			step, ok := auth.VerifyTOTP(secret, r.FormValue("code"), time.Now(), s.mfa.lastStep(u.ID))
			if ok {
				s.mfa.used(u.ID, step)
			}
			return ok
		}
	}
	return true // OIDC-only account without 2FA: the session is the proof
}

func (s *Server) accountPassword(w http.ResponseWriter, r *http.Request) {
	lang := pickLang(r)
	u, _ := s.st.UserByID(r.Context(), currentUser(r).ID)
	pw, pw2 := r.FormValue("password"), r.FormValue("password2")
	if msg := s.reauth(r, u); msg != "" {
		s.accountFail(w, r, msg)
		return
	}
	switch {
	case len([]rune(pw)) < auth.MinPasswordLen:
		s.accountFail(w, r, T(lang, "err.password_short"))
		return
	case pw != pw2:
		s.accountFail(w, r, T(lang, "err.password_mismatch"))
		return
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		s.accountFail(w, r, err.Error())
		return
	}
	u.PasswordHash = hash
	if err := s.st.UpdateUser(r.Context(), u); err != nil {
		s.accountFail(w, r, err.Error())
		return
	}
	// Other browsers are signed out; this one keeps its session.
	if sess := currentSession(r); sess != nil {
		if err := s.st.DeleteUserSessionsExcept(r.Context(), u.ID, sess.ID); err != nil {
			s.accountFail(w, r, err.Error())
			return
		}
	}
	s.auditLog(r, "account.password", u.Username, "")
	s.redirect(w, r, "/account?ok=1")
}

func (s *Server) totpStart(w http.ResponseWriter, r *http.Request) {
	u, _ := s.st.UserByID(r.Context(), currentUser(r).ID)
	if u.TOTPEnabled {
		s.redirect(w, r, "/account")
		return
	}
	sealed, err := s.cfg.Applier.Seal(auth.NewTOTPSecret())
	if err != nil {
		s.accountFail(w, r, err.Error())
		return
	}
	u.TOTPSecret = sealed
	if err := s.st.UpdateUser(r.Context(), u); err != nil {
		s.accountFail(w, r, err.Error())
		return
	}
	s.redirect(w, r, "/account#2fa")
}

func (s *Server) totpQR(w http.ResponseWriter, r *http.Request) {
	u, _ := s.st.UserByID(r.Context(), currentUser(r).ID)
	secret, err := s.cfg.Applier.Open(u.TOTPSecret)
	if err != nil || u.TOTPEnabled || len(u.TOTPSecret) == 0 {
		http.NotFound(w, r)
		return
	}
	png, err := auth.TOTPQR(auth.TOTPURI("Berth", u.Username, secret))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(png)
}

func (s *Server) totpEnable(w http.ResponseWriter, r *http.Request) {
	u, _ := s.st.UserByID(r.Context(), currentUser(r).ID)
	secret, err := s.cfg.Applier.Open(u.TOTPSecret)
	if err != nil || u.TOTPEnabled {
		s.redirect(w, r, "/account")
		return
	}
	step, ok := auth.VerifyTOTP(secret, r.FormValue("code"), time.Now(), 0)
	if !ok {
		s.accountFail(w, r, T(pickLang(r), "mfa.invalid"))
		return
	}
	s.mfa.used(u.ID, step)
	codes, hashes := auth.NewRecoveryCodes(10)
	u.TOTPEnabled, u.RecoveryCodes = true, hashes
	if err := s.st.UpdateUser(r.Context(), u); err != nil {
		s.accountFail(w, r, err.Error())
		return
	}
	s.auditLog(r, "account.2fa_enable", u.Username, "")
	d := s.accountData(r)
	d.NewCodes = codes
	d.Flash = T(pickLang(r), "ac.2fa_on")
	s.render(w, http.StatusOK, "account", s.page(r, "account", d))
}

func (s *Server) totpDisable(w http.ResponseWriter, r *http.Request) {
	u, _ := s.st.UserByID(r.Context(), currentUser(r).ID)
	if !u.TOTPEnabled {
		// Cancel an unfinished enrolment.
		u.TOTPSecret = nil
		if err := s.st.UpdateUser(r.Context(), u); err != nil {
			s.accountFail(w, r, err.Error())
			return
		}
		s.redirect(w, r, "/account")
		return
	}
	if msg := s.reauth(r, u); msg != "" {
		s.accountFail(w, r, msg)
		return
	}
	u.TOTPEnabled, u.TOTPSecret, u.RecoveryCodes = false, nil, nil
	if err := s.st.UpdateUser(r.Context(), u); err != nil {
		s.accountFail(w, r, err.Error())
		return
	}
	s.auditLog(r, "account.2fa_disable", u.Username, "")
	s.redirect(w, r, "/account?ok=1")
}

func (s *Server) recoveryRegen(w http.ResponseWriter, r *http.Request) {
	u, _ := s.st.UserByID(r.Context(), currentUser(r).ID)
	if !u.TOTPEnabled {
		s.redirect(w, r, "/account")
		return
	}
	if msg := s.reauth(r, u); msg != "" {
		s.accountFail(w, r, msg)
		return
	}
	codes, hashes := auth.NewRecoveryCodes(10)
	u.RecoveryCodes = hashes
	if err := s.st.UpdateUser(r.Context(), u); err != nil {
		s.accountFail(w, r, err.Error())
		return
	}
	s.auditLog(r, "account.recovery_codes", u.Username, "")
	d := s.accountData(r)
	d.NewCodes = codes
	s.render(w, http.StatusOK, "account", s.page(r, "account", d))
}

func (s *Server) sessionRevoke(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if err := s.st.DeleteUserSession(r.Context(), u.ID, r.PathValue("id")); err != nil {
		s.accountFail(w, r, err.Error())
		return
	}
	s.auditLog(r, "account.session_revoke", u.Username, "")
	s.redirect(w, r, "/account#sessions")
}

func (s *Server) tokenCreate(w http.ResponseWriter, r *http.Request) {
	lang := pickLang(r)
	u := currentUser(r)
	name := strings.TrimSpace(r.FormValue("name"))
	role := r.FormValue("role")
	if name == "" || len(name) > 64 {
		s.accountFail(w, r, T(lang, "tk.name_required"))
		return
	}
	if !validRole(role) || !auth.RoleAtLeast(u.Role, role) {
		s.accountFail(w, r, T(lang, "tk.role_too_high"))
		return
	}
	tok := tokenPrefix + auth.Token()
	t := &store.APIToken{UserID: u.ID, Name: name, Hash: auth.HashToken(tok), Prefix: tok[:len(tokenPrefix)+6], Role: role}
	if days, _ := strconv.Atoi(r.FormValue("days")); days > 0 {
		exp := time.Now().Add(time.Duration(days) * 24 * time.Hour)
		t.ExpiresAt = &exp
	}
	if err := s.st.CreateToken(r.Context(), t); err != nil {
		s.accountFail(w, r, err.Error())
		return
	}
	s.auditLog(r, "token.create", name, "role="+role)
	d := s.accountData(r)
	d.NewToken = tok
	s.render(w, http.StatusOK, "account", s.page(r, "account", d))
}

func (s *Server) tokenRevoke(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := s.st.DeleteToken(r.Context(), id, currentUser(r).ID); err != nil {
		s.accountFail(w, r, err.Error())
		return
	}
	s.auditLog(r, "token.revoke", strconv.FormatInt(id, 10), "")
	s.redirect(w, r, "/account#tokens")
}
