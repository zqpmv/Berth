// Package web is the server-rendered UI (html/template + HTMX).
package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/zqpmv/Berth/internal/apply"
	"github.com/zqpmv/Berth/internal/auth"
	"github.com/zqpmv/Berth/internal/autopub"
	"github.com/zqpmv/Berth/internal/backup"
	"github.com/zqpmv/Berth/internal/caddyapi"
	"github.com/zqpmv/Berth/internal/discovery"
	"github.com/zqpmv/Berth/internal/obs"
	"github.com/zqpmv/Berth/internal/store"
)

// Config for the web server.
type Config struct {
	Store        *store.Store
	Applier      *apply.Applier
	Caddy        *caddyapi.Client
	Discovery    *discovery.Service // may be nil when Docker is not configured
	Checker      *Checker
	Logger       *slog.Logger
	Assets       fs.FS // contains templates/ and static/
	TrustedProxy []netip.Prefix
	// TrustedProxyHosts are proxies named by host (the Caddy container);
	// their addresses are looked up and refreshed at run time.
	TrustedProxyHosts []string
	SessionTTL        time.Duration
	DevNoSecure       bool // only for local tests over plain http on non-localhost
	CaddyNetwork      string
	DocsBase          string
	StorageDir        string              // Caddy's data dir (…/caddy), mounted read-only for the inventory
	AutoPublish       *autopub.Reconciler // nil without Docker
	Backup            *backup.Service     // nil = backups not configured
}

// contextDetached keeps request values but outlives the request.
func contextDetached(r *http.Request) context.Context { return context.WithoutCancel(r.Context()) }

// Server is the HTTP handler.
type Server struct {
	cfg     Config
	st      *store.Store
	log     *slog.Logger
	pages   map[string]*template.Template
	limiter *auth.Limiter
	mux     *http.ServeMux

	proxyHosts *proxyHosts

	metricsMu   sync.Mutex
	lastMetrics *obs.Snapshot

	mfa  *mfaState
	oidc *oidcState
}

type ctxKey int

const (
	ctxUser ctxKey = iota
	ctxSession
	ctxAPI
	ctxToken
	ctxNonce
)

const (
	sessionCookie = "berth_session"
	tokenPrefix   = "berth_"
)

// New builds the server and parses templates.
func New(cfg Config) (*Server, error) {
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = 12 * time.Hour
	}
	if cfg.DocsBase == "" {
		cfg.DocsBase = "https://caddyserver.com/docs/"
	}
	s := &Server{cfg: cfg, st: cfg.Store, log: cfg.Logger, limiter: auth.NewLimiter(5, 15*time.Minute, 15*time.Minute),
		mfa: newMFA(), oidc: newOIDCState(), proxyHosts: newProxyHosts(cfg.TrustedProxyHosts)}
	if err := s.parseTemplates(); err != nil {
		return nil, err
	}
	s.routes()
	return s, nil
}

func (s *Server) parseTemplates() error {
	s.pages = map[string]*template.Template{}
	pages, err := fs.Glob(s.cfg.Assets, "templates/pages/*.html")
	if err != nil {
		return err
	}
	for _, p := range pages {
		name := strings.TrimSuffix(path.Base(p), ".html")
		t := template.New(name).Funcs(funcs)
		t, err = t.ParseFS(s.cfg.Assets, "templates/layout.html", "templates/partials/*.html", p)
		if err != nil {
			return fmt.Errorf("template %s: %w", name, err)
		}
		s.pages[name] = t
	}
	return nil
}

func (s *Server) routes() {
	m := http.NewServeMux()
	static, _ := fs.Sub(s.cfg.Assets, "static")
	m.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(http.FileServerFS(static))))
	m.HandleFunc("GET /healthz", s.healthz)
	m.HandleFunc("GET /tls/ask", s.tlsAsk)
	m.HandleFunc("GET /lang/{lang}", s.setLang)

	// Public, unauthenticated root CA download (also proxied from ca.<base>).
	m.HandleFunc("GET /public/ca/{$}", s.publicCA)
	m.HandleFunc("GET /public/ca/{file}", s.publicCAFile)
	m.HandleFunc("GET /public/ca/{ca}/{file}", s.publicCACAFile)

	m.HandleFunc("GET /setup", s.setupForm)
	m.HandleFunc("POST /setup", s.setupSubmit)
	m.HandleFunc("GET /login", s.loginForm)
	m.HandleFunc("POST /login", s.loginSubmit)
	m.HandleFunc("GET /login/2fa", s.mfaForm)
	m.HandleFunc("POST /login/2fa", s.mfaSubmit)
	m.HandleFunc("GET /auth/oidc/start", s.oidcStart)
	m.HandleFunc("GET /auth/oidc/callback", s.oidcCallback)

	view, edit, admin := auth.RoleViewer, auth.RoleEditor, auth.RoleAdmin
	h := func(pattern, role string, f http.HandlerFunc) { m.Handle(pattern, s.requireRole(role, f)) }

	h("POST /logout", view, s.logout)
	h("POST /logout-all", view, s.logoutAll)
	h("GET /{$}", view, s.overview)
	h("GET /events", view, s.events)

	h("GET /containers", view, s.containers)
	h("GET /containers/table", view, s.containersTable)
	h("GET /containers/{id}/publish", edit, s.publishForm)
	h("POST /containers/{id}/preview", edit, s.publishPreview)
	h("POST /containers/{id}/publish", edit, s.publishSubmit)
	h("POST /containers/{id}/connect", admin, s.connectNetwork)

	h("GET /sites", view, s.sites)
	h("GET /sites/new", edit, s.siteNew)
	h("POST /sites", edit, s.siteCreate)
	h("POST /sites/preview", edit, s.sitePreview)
	h("GET /sites/{id}", view, s.siteEdit)
	h("GET /sites/{id}/status", view, s.siteStatus)
	h("GET /sites/{id}/caddyfile", view, s.siteCaddyfile)
	h("POST /sites/{id}", edit, s.siteUpdate)
	h("POST /sites/{id}/toggle", edit, s.siteToggle)
	h("POST /sites/{id}/duplicate", edit, s.siteDuplicate)
	h("POST /sites/{id}/delete", edit, s.siteDelete)
	for _, tab := range []string{"proxy", "rules", "access", "extra"} {
		h("GET /sites/{id}/"+tab, view, s.siteTabGet(tab))
	}
	h("POST /sites/{id}/proxy", edit, s.siteProxySave)
	h("POST /sites/{id}/access", edit, s.siteAccessSave)
	h("POST /sites/{id}/extra", edit, s.siteExtraSave)
	h("GET /sites/{id}/logs", view, s.siteLogs)
	h("POST /sites/{id}/logs", edit, s.siteLogsSave)
	h("GET /sites/{id}/rules/{rid}", edit, s.siteRuleForm)
	h("POST /sites/{id}/rules", edit, s.siteRuleSave)
	h("POST /sites/{id}/rules/{rid}/{act}", edit, s.siteRuleAction)
	h("GET /sites/{id}/matchers/{name}", edit, s.siteMatcherForm)
	h("POST /sites/{id}/matchers", edit, s.siteMatcherSave)
	h("POST /sites/{id}/matchers/{name}/delete", edit, s.siteMatcherDelete)
	h("POST /sites/{id}/templates/{tpl}", edit, s.siteTemplate)

	h("GET /snippets", view, s.snippets)
	h("GET /snippets/{id}", edit, s.snippets)
	h("POST /snippets", edit, s.snippetSave)
	h("POST /snippets/{id}/delete", edit, s.snippetDelete)
	h("GET /modules", view, s.modules)
	h("GET /server", admin, s.serverPage)
	h("POST /server", admin, s.serverSave)
	h("GET /logs", view, s.logsPage)
	h("GET /logs/stream", view, s.logsStream)
	h("GET /metrics", view, s.metricsPage)
	h("GET /import", admin, s.importPage)
	h("POST /import", admin, s.importSubmit)

	h("GET /pki", view, s.pki)
	h("GET /pki/{file}", view, s.pkiFile)
	h("GET /pki/ca/{ca}/{file}", view, s.pkiCAFile)
	h("GET /pki/ca/new", admin, s.caNew)
	h("GET /pki/ca/{ca}", admin, s.caEdit)
	h("POST /pki/ca", admin, s.caSave)
	h("POST /pki/ca/{ca}/delete", admin, s.caDelete)
	h("POST /pki/acme-server", admin, s.acmeServerSave)

	h("GET /issuers", view, s.issuers)
	h("GET /issuers/new", admin, s.issuerNew)
	h("GET /issuers/{id}", admin, s.issuerEdit)
	h("POST /issuers", admin, s.issuerSave)
	h("POST /issuers/check", admin, s.issuerCheck)
	h("POST /issuers/{id}/delete", admin, s.issuerDelete)

	h("GET /certs", view, s.certs)
	h("POST /certs", admin, s.certUpload)
	h("POST /certs/warn", admin, s.certWarnSave)
	h("POST /certs/{id}/delete", admin, s.certDelete)
	h("POST /certs/wildcards", admin, s.wildcardAdd)
	h("POST /certs/wildcards/{domain}/delete", admin, s.wildcardDelete)
	h("GET /certs/clients", admin, s.clientsPage)
	h("POST /certs/clients", admin, s.clientIssue)
	h("POST /certs/clients/ca/rotate", admin, s.clientCARotate)
	h("POST /certs/clients/{id}/{act}", admin, s.clientRevoke)
	h("GET /certs/clients/ca.pem", admin, s.clientCAFile)

	h("GET /history", view, s.history)
	h("GET /history/{id}", view, s.version)
	h("POST /history/{id}/rollback", admin, s.rollback)

	h("GET /settings", admin, s.settings)
	h("POST /settings", admin, s.settingsSave)
	h("POST /settings/domains", admin, s.domainAdd)
	h("POST /settings/domains/{id}/delete", admin, s.domainDelete)
	h("GET /settings/raw", admin, s.rawApps)
	h("POST /settings/raw", admin, s.rawAppsSave)
	h("POST /settings/autopublish/run", admin, s.autoPublishRun)
	h("GET /settings/oidc", admin, s.oidcPage)
	h("POST /settings/oidc", admin, s.oidcSave)

	h("GET /users", admin, s.usersPage)
	h("POST /users", admin, s.userCreate)
	h("POST /users/{id}", admin, s.userUpdate)
	h("POST /users/tokens/{id}/revoke", admin, s.tokenRevokeAny)
	h("GET /account", view, s.accountPage)
	h("POST /account/password", view, s.accountPassword)
	h("POST /account/2fa/start", view, s.totpStart)
	h("GET /account/2fa/qr.png", view, s.totpQR)
	h("POST /account/2fa/enable", view, s.totpEnable)
	h("POST /account/2fa/disable", view, s.totpDisable)
	h("POST /account/2fa/recovery", view, s.recoveryRegen)
	h("POST /account/sessions/{id}/revoke", view, s.sessionRevoke)
	h("POST /account/tokens", view, s.tokenCreate)
	h("POST /account/tokens/{id}/revoke", view, s.tokenRevoke)

	h("GET /backups", admin, s.backupsPage)
	h("POST /backups", admin, s.backupCreate)
	h("POST /backups/schedule", admin, s.backupSchedule)
	h("GET /backups/file/{name}", admin, s.backupDownload)
	h("POST /backups/file/{name}/delete", admin, s.backupDelete)
	h("POST /backups/restore", admin, s.backupRestore)

	s.apiRoutes(m)

	h("GET /audit", admin, s.audit)
	s.mux = m
}

// ServeHTTP applies security headers, session loading and CSRF checks.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	// The per-request nonce allows only the code editor's generated
	// stylesheet (CodeMirror's EditorView.cspNonce); scripts stay 'self'.
	nb := make([]byte, 16)
	rand.Read(nb)
	nonce := base64.RawStdEncoding.EncodeToString(nb)
	r = r.WithContext(context.WithValue(r.Context(), ctxNonce, nonce))
	hd.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'nonce-"+nonce+"'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("X-Frame-Options", "DENY")
	hd.Set("Referrer-Policy", "same-origin")
	hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	hd.Set("Cross-Origin-Opener-Policy", "same-origin")

	r = s.loadSession(r)
	// Cap the body before anything parses it (the CSRF check reads the
	// form): without a cap, a multipart upload to /login is spooled to
	// memory and /tmp until the client stops sending.
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, s.maxBody(r))
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !strings.HasPrefix(r.URL.Path, "/public/") && !isAPI(r) {
		if !s.checkCSRF(r) {
			s.fail(w, r, http.StatusForbidden, T(pickLang(r), "err.csrf"))
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

// Request body limits: sign-in forms are tiny, the panel's own forms carry
// Caddyfile text and PEM files, only a backup restore is large.
const (
	maxBodyAnon = 1 << 20
	maxBodyUser = 4 << 20
)

func (s *Server) maxBody(r *http.Request) int64 {
	u := currentUser(r)
	switch {
	case u == nil:
		return maxBodyAnon
	case r.URL.Path == "/backups/restore" && auth.RoleAtLeast(u.Role, auth.RoleAdmin):
		return backup.MaxSize + 1<<20
	}
	return maxBodyUser
}

func cacheStatic(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		h.ServeHTTP(w, r)
	})
}

// ---------- sessions & CSRF ----------

func (s *Server) loadSession(r *http.Request) *http.Request {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return s.loadToken(r, strings.TrimSpace(strings.TrimPrefix(h, "Bearer ")))
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil || len(c.Value) != 64 {
		return r
	}
	sess, err := s.st.SessionByID(r.Context(), auth.HashToken(c.Value))
	if err != nil {
		return r
	}
	u, err := s.st.UserByID(r.Context(), sess.UserID)
	if err != nil || u.Disabled {
		return r
	}
	ctx := context.WithValue(r.Context(), ctxSession, sess)
	ctx = context.WithValue(ctx, ctxUser, u)
	return r.WithContext(ctx)
}

// loadToken authenticates an API request. The effective role is the lower
// of the token's role and the owner's current role; a disabled owner or an
// expired token authenticates nothing.
func (s *Server) loadToken(r *http.Request, tok string) *http.Request {
	ctx := context.WithValue(r.Context(), ctxAPI, true)
	r = r.WithContext(ctx)
	// Tokens open the REST API only, never the HTML pages.
	if !strings.HasPrefix(tok, tokenPrefix) || !strings.HasPrefix(r.URL.Path, "/api/") {
		return r
	}
	t, err := s.st.TokenByHash(ctx, auth.HashToken(tok))
	if err != nil {
		return r
	}
	u, err := s.st.UserByID(ctx, t.UserID)
	if err != nil || u.Disabled {
		return r
	}
	if !auth.RoleAtLeast(t.Role, u.Role) {
		u.Role = t.Role
	}
	s.logErr("token touch failed", s.st.TouchToken(ctx, t.ID))
	ctx = context.WithValue(ctx, ctxUser, u)
	ctx = context.WithValue(ctx, ctxToken, t)
	return r.WithContext(ctx)
}

// isAPI reports a bearer-token request (no cookies, no CSRF).
func isAPI(r *http.Request) bool { v, _ := r.Context().Value(ctxAPI).(bool); return v }

func currentUser(r *http.Request) *store.User {
	u, _ := r.Context().Value(ctxUser).(*store.User)
	return u
}

func currentSession(r *http.Request) *store.Session {
	s, _ := r.Context().Value(ctxSession).(*store.Session)
	return s
}

// checkCSRF: logged-in requests must carry the session's token; anonymous
// POSTs (login, setup) must be same-origin (Origin / Sec-Fetch-Site).
func (s *Server) checkCSRF(r *http.Request) bool {
	if sess := currentSession(r); sess != nil {
		tok := r.Header.Get("X-CSRF-Token")
		if tok == "" {
			tok = r.FormValue("_csrf")
		}
		return subtle.ConstantTimeCompare([]byte(tok), []byte(sess.CSRFToken)) == 1
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" && o != "null" {
		return strings.TrimPrefix(strings.TrimPrefix(o, "https://"), "http://") == r.Host
	}
	return true
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, userID int64) error {
	tok := auth.Token()
	sess := store.Session{ID: auth.HashToken(tok), UserID: userID, CSRFToken: auth.Token(), ExpiresAt: time.Now().Add(s.cfg.SessionTTL)}
	if err := s.st.CreateSession(r.Context(), sess, s.clientIP(r), r.UserAgent()); err != nil {
		return err
	}
	s.setCookie(w, sessionCookie, tok, "/", int(s.cfg.SessionTTL.Seconds()), http.SameSiteStrictMode)
	return nil
}

func (s *Server) clearCookie(w http.ResponseWriter) {
	s.setCookie(w, sessionCookie, "", "/", -1, http.SameSiteStrictMode)
}

// setCookie sets every panel cookie: HttpOnly always, Secure unless the
// panel runs without TLS in development (PANEL_INSECURE_COOKIES).
func (s *Server) setCookie(w http.ResponseWriter, name, value, path string, maxAge int, sameSite http.SameSite) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: path, MaxAge: maxAge, //nolint:gosec // G124: Secure is off only in explicit dev mode
		HttpOnly: true, Secure: !s.cfg.DevNoSecure, SameSite: sameSite})
}

// requireRole redirects to setup/login and enforces roles.
func (s *Server) requireRole(role string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := currentUser(r)
		if u == nil {
			if n, err := s.st.CountUsers(r.Context()); err == nil && n == 0 {
				s.redirect(w, r, "/setup")
				return
			}
			s.redirect(w, r, "/login")
			return
		}
		if !auth.RoleAtLeast(u.Role, role) {
			s.fail(w, r, http.StatusForbidden, T(pickLang(r), "err.forbidden"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) actor(r *http.Request) apply.Actor {
	a := apply.Actor{IP: s.clientIP(r)}
	if u := currentUser(r); u != nil {
		id := u.ID
		a.UserID, a.Username = &id, u.Username
	}
	return a
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request) { s.auditPage(w, r) }

func (s *Server) auditLog(r *http.Request, action, target, details string) {
	a := s.actor(r)
	if err := s.st.Audit(r.Context(), store.AuditEntry{UserID: a.UserID, Username: a.Username, IP: a.IP,
		Action: action, Target: target, Details: details}); err != nil {
		s.log.Error("audit write failed", "err", err)
	}
}

// record writes an audit entry; a failed write is logged, never shown to the user.
func (s *Server) record(ctx context.Context, e store.AuditEntry) {
	if err := s.st.Audit(ctx, e); err != nil {
		s.log.Error("audit write failed", "action", e.Action, "err", err)
	}
}

// logErr logs a failure of a best-effort step that must not stop the request.
func (s *Server) logErr(msg string, err error) {
	if err != nil {
		s.log.Warn(msg, "err", err)
	}
}

// parseForm parses a urlencoded or multipart form of at most maxMemory bytes
// held in memory; on a broken or oversized body it answers 400 and returns false.
func (s *Server) parseForm(w http.ResponseWriter, r *http.Request, maxMemory int64) bool {
	err := r.ParseMultipartForm(maxMemory)
	if err == nil || errors.Is(err, http.ErrNotMultipart) {
		return true
	}
	s.fail(w, r, http.StatusBadRequest, err.Error())
	return false
}

// dbFailed answers 500 when err is set and reports whether it did.
func (s *Server) dbFailed(w http.ResponseWriter, r *http.Request, err error) bool {
	if err == nil {
		return false
	}
	s.log.Error("request failed", "path", r.URL.Path, "err", err)
	s.fail(w, r, http.StatusInternalServerError, err.Error())
	return true
}

// ---------- rendering ----------

// Page is passed to every template.
type Page struct {
	Lang     string
	Title    string
	Nav      string
	User     *store.User
	CSRF     string
	Flash    string
	Error    string
	Data     any
	Network  string
	DocsBase string
	HX       bool
	Nonce    string // CSP style nonce for the code editor
}

// T translates for templates: {{.T "key" args...}}.
func (p *Page) T(key string, args ...any) string { return T(p.Lang, key, args...) }

// Can reports whether the user has at least role.
func (p *Page) Can(role string) bool { return p.User != nil && auth.RoleAtLeast(p.User.Role, role) }

func (s *Server) page(r *http.Request, nav string, data any) *Page {
	p := &Page{Lang: pickLang(r), Nav: nav, User: currentUser(r), Data: data, Network: s.cfg.CaddyNetwork,
		DocsBase: s.cfg.DocsBase, HX: r.Header.Get("HX-Request") == "true"}
	p.Nonce, _ = r.Context().Value(ctxNonce).(string)
	if sess := currentSession(r); sess != nil {
		p.CSRF = sess.CSRFToken
	}
	return p
}

// render executes a page template; name "page#block" renders only a block.
func (s *Server) render(w http.ResponseWriter, status int, name string, p *Page) {
	tpl, block, _ := strings.Cut(name, "#")
	t, ok := s.pages[tpl]
	if !ok {
		http.Error(w, "template not found: "+tpl, http.StatusInternalServerError)
		return
	}
	if block == "" {
		block = "layout"
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, block, p); err != nil {
		s.log.Error("render failed", "template", name, "err", err)
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w) // the client went away; nothing to report to
}

func (s *Server) redirect(w http.ResponseWriter, r *http.Request, to string) {
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", to)
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// fail shows an error: inline alert for HTMX, full page otherwise.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	p := s.page(r, "", nil)
	p.Error = msg
	if r.Header.Get("HX-Request") == "true" {
		s.render(w, status, "error#alert", p)
		return
	}
	s.render(w, status, "error", p)
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.st.DB().PingContext(ctx); err != nil {
		http.Error(w, "db: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) setLang(w http.ResponseWriter, r *http.Request) {
	l := r.PathValue("lang")
	ok := false
	for _, x := range Languages {
		ok = ok || x == l
	}
	if ok {
		s.setCookie(w, "lang", l, "/", 365*24*3600, http.SameSiteLaxMode)
	}
	http.Redirect(w, r, safeBack(r), http.StatusSeeOther)
}

// safeBack returns the Referer path if it is local, else "/".
func safeBack(r *http.Request) string {
	ref := r.Header.Get("Referer")
	if i := strings.Index(ref, "://"); i >= 0 {
		rest := ref[i+3:]
		host, p, _ := strings.Cut(rest, "/")
		if host == r.Host && !strings.HasPrefix(p, "/") {
			return "/" + p
		}
	}
	return "/"
}
