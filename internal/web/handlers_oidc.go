package web

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/zqpmv/Berth/internal/auth"
	"github.com/zqpmv/Berth/internal/model"
	"github.com/zqpmv/Berth/internal/store"
)

const (
	oidcCookie = "berth_oidc"
	oidcTTL    = 10 * time.Minute
)

// oidcState caches the provider (discovery + keys) and holds logins in
// flight: state → PKCE verifier and nonce, bound to a cookie.
type oidcState struct {
	mu       sync.Mutex
	key      string // hash of the config the provider was built for
	provider *oidc.Provider
	client   *http.Client
	pending  map[string]oidcPending
}

type oidcPending struct {
	cookie   string // sha256 of the browser cookie
	verifier string
	nonce    string
	expires  time.Time
}

func newOIDCState() *oidcState { return &oidcState{pending: map[string]oidcPending{}} }

// oidcClient trusts the system roots, every CA the panel runs (a local IdP
// is usually published through this very Caddy) and the configured PEM.
func (s *Server) oidcClient(c model.OIDCConfig) (*http.Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if s.cfg.StorageDir != "" {
		roots, _ := filepath.Glob(filepath.Join(s.cfg.StorageDir, "pki", "authorities", "*", "root.crt"))
		for _, f := range roots {
			if b, err := os.ReadFile(f); err == nil {
				pool.AppendCertsFromPEM(b)
			}
		}
	}
	if p, err := s.st.PKI(context.Background()); err == nil {
		for _, ca := range p.CAs {
			if ca.RootCert != "" {
				if b, err := s.cfg.Applier.BlobData(context.Background(), ca.RootCert); err == nil {
					pool.AppendCertsFromPEM(b)
				}
			}
		}
	}
	if strings.TrimSpace(c.ExtraCA) != "" && !pool.AppendCertsFromPEM([]byte(c.ExtraCA)) {
		return nil, errors.New("extra CA: no PEM certificate found")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return &http.Client{Timeout: 15 * time.Second, Transport: tr}, nil
}

func oidcKey(c model.OIDCConfig) string {
	b, _ := json.Marshal([]string{c.Issuer, c.ExtraCA})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// provider returns the cached provider, running discovery when the issuer
// changed or the last attempt failed.
func (s *Server) oidcProvider(c model.OIDCConfig) (*oidc.Provider, *http.Client, error) {
	s.oidc.mu.Lock()
	defer s.oidc.mu.Unlock()
	if s.oidc.provider != nil && s.oidc.key == oidcKey(c) {
		return s.oidc.provider, s.oidc.client, nil
	}
	hc, err := s.oidcClient(c)
	if err != nil {
		return nil, nil, err
	}
	// The provider keeps this context for key refreshes: it must outlive
	// the request.
	p, err := oidc.NewProvider(oidc.ClientContext(context.Background(), hc), c.Issuer)
	if err != nil {
		return nil, nil, err
	}
	s.oidc.provider, s.oidc.client, s.oidc.key = p, hc, oidcKey(c)
	return p, hc, nil
}

func (s *Server) resetOIDC() {
	s.oidc.mu.Lock()
	s.oidc.provider, s.oidc.key = nil, ""
	s.oidc.mu.Unlock()
}

// redirectURL is where the provider sends the browser back.
func (s *Server) oidcRedirectURL(r *http.Request, c model.OIDCConfig) string {
	if c.PanelURL != "" {
		return strings.TrimRight(c.PanelURL, "/") + "/auth/oidc/callback"
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	} else if host, _, err := splitHost(r.RemoteAddr); err == nil && s.trusted(host) && r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return scheme + "://" + r.Host + "/auth/oidc/callback"
}

func (s *Server) oauthConfig(r *http.Request, c model.OIDCConfig, p *oidc.Provider) (*oauth2.Config, error) {
	secret := ""
	if c.ClientSecret != "" {
		b, err := s.cfg.Applier.BlobData(r.Context(), c.ClientSecret)
		if err != nil {
			return nil, err
		}
		secret = string(b)
	}
	scopes := c.Scopes
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	return &oauth2.Config{ClientID: c.ClientID, ClientSecret: secret, Endpoint: p.Endpoint(),
		RedirectURL: s.oidcRedirectURL(r, c), Scopes: scopes}, nil
}

func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	c, _ := s.st.OIDC(r.Context())
	if !c.Enabled {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	p, _, err := s.oidcProvider(c)
	if err != nil {
		s.loginError(w, r, http.StatusBadGateway, T(pickLang(r), "oidc.unreachable", err.Error()))
		return
	}
	oc, err := s.oauthConfig(r, c, p)
	if err != nil {
		s.loginError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	state, nonce, verifier, cookie := auth.Token(), auth.Token(), oauth2.GenerateVerifier(), auth.Token()
	s.oidc.mu.Lock()
	now := time.Now()
	for k, v := range s.oidc.pending {
		if now.After(v.expires) {
			delete(s.oidc.pending, k)
		}
	}
	s.oidc.pending[state] = oidcPending{cookie: auth.HashToken(cookie), verifier: verifier, nonce: nonce, expires: now.Add(oidcTTL)}
	s.oidc.mu.Unlock()
	// Lax: the provider's redirect back is a cross-site top-level GET.
	s.setCookie(w, oidcCookie, cookie, "/auth/oidc", int(oidcTTL.Seconds()), http.SameSiteLaxMode)
	http.Redirect(w, r, oc.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

// loginError shows the login page with an error.
func (s *Server) loginError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	p := s.loginPage(r, "")
	p.Error = msg
	s.render(w, status, "login", p)
}

// loginPage carries the typed username and the SSO button label.
func (s *Server) loginPage(r *http.Request, username string) *Page {
	d := map[string]string{"Username": username}
	if c, err := s.st.OIDC(r.Context()); err == nil && c.Enabled {
		d["SSO"] = c.ButtonLabel
		if d["SSO"] == "" {
			d["SSO"] = "SSO"
		}
	}
	return s.page(r, "", d)
}

func splitHost(addr string) (netip.Addr, string, error) {
	h, port, err := net.SplitHostPort(addr)
	if err != nil {
		h = addr
	}
	a, err := netip.ParseAddr(h)
	return a, port, err
}

var usernameStrip = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

type oidcClaims struct {
	Subject           string `json:"sub"`
	PreferredUsername string `json:"preferred_username"`
	Email             string `json:"email"`
	Name              string `json:"name"`
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	lang := pickLang(r)
	ip := s.clientIP(r)
	if blocked, until := s.limiter.Blocked(ip); blocked {
		s.loginError(w, r, http.StatusTooManyRequests, T(lang, "login.blocked", until.Format("15:04")))
		return
	}
	deny := func(reason string, user string) {
		s.limiter.Fail(ip)
		s.record(ctx, store.AuditEntry{Username: user, IP: ip, Action: "login.oidc_failed", Details: reason})
		s.loginError(w, r, http.StatusUnauthorized, T(lang, "oidc.denied", reason))
	}
	c, _ := s.st.OIDC(ctx)
	if !c.Enabled {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	state := r.FormValue("state")
	s.oidc.mu.Lock()
	pend, ok := s.oidc.pending[state]
	delete(s.oidc.pending, state)
	s.oidc.mu.Unlock()
	ck, err := r.Cookie(oidcCookie)
	if !ok || err != nil || time.Now().After(pend.expires) || auth.HashToken(ck.Value) != pend.cookie {
		// Not a login this browser started: any page can make a visitor
		// request this URL, so it must not count against their address.
		s.loginError(w, r, http.StatusUnauthorized, T(lang, "oidc.denied", "invalid or expired state"))
		return
	}
	if e := r.FormValue("error"); e != "" {
		deny("provider: "+e+" "+r.FormValue("error_description"), "")
		return
	}
	s.setCookie(w, oidcCookie, "", "/auth/oidc", -1, http.SameSiteLaxMode)
	p, hc, err := s.oidcProvider(c)
	if err != nil {
		deny(err.Error(), "")
		return
	}
	oc, err := s.oauthConfig(r, c, p)
	if err != nil {
		deny(err.Error(), "")
		return
	}
	cctx := oidc.ClientContext(ctx, hc)
	tok, err := oc.Exchange(cctx, r.FormValue("code"), oauth2.VerifierOption(pend.verifier))
	if err != nil {
		deny("code exchange: "+err.Error(), "")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		deny("no id_token in the token response", "")
		return
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: c.ClientID}).Verify(cctx, raw)
	if err != nil {
		deny("id_token: "+err.Error(), "")
		return
	}
	if idt.Nonce != pend.nonce {
		deny("nonce mismatch", "")
		return
	}
	var cl oidcClaims
	var all map[string]any
	if err := idt.Claims(&cl); err != nil {
		deny("bad id token claims", "")
		return
	}
	if err := idt.Claims(&all); err != nil {
		deny("bad id token claims", "")
		return
	}
	groups := claimStrings(all[c.GroupsClaim])
	if (len(groups) == 0 && c.GroupsClaim != "") || (cl.PreferredUsername == "" && cl.Email == "") {
		// Some providers (Authelia by default) keep groups, username and
		// email out of the ID token and return them only from UserInfo.
		// The subject must match the ID token's (OIDC Core 5.3.2).
		if ui, err := p.UserInfo(cctx, oauth2.StaticTokenSource(tok)); err == nil && ui.Subject == idt.Subject {
			var um map[string]any
			var uc oidcClaims
			if ui.Claims(&um) == nil && ui.Claims(&uc) == nil {
				if len(groups) == 0 {
					groups = claimStrings(um[c.GroupsClaim])
				}
				if cl.PreferredUsername == "" {
					cl.PreferredUsername = uc.PreferredUsername
				}
				if cl.Email == "" {
					cl.Email = uc.Email
				}
			}
		}
	}
	name := cl.PreferredUsername
	if name == "" {
		name, _, _ = strings.Cut(cl.Email, "@")
	}
	name = usernameStrip.ReplaceAllString(name, "")
	role := c.RoleFor(groups)
	if role == "" {
		deny(fmt.Sprintf("no role for groups %v", groups), name)
		return
	}
	u, err := s.st.UserByOIDC(ctx, idt.Issuer, idt.Subject)
	if errors.Is(err, store.ErrNotFound) {
		// Link only an account an admin created for single sign-on (no
		// password, no link yet): matching on username alone must never
		// take over a password account.
		if ex, err2 := s.st.UserByName(ctx, name); err2 == nil {
			if ex.PasswordHash != "" || ex.OIDCSubject != "" {
				deny("username "+name+" belongs to a local account", name)
				return
			}
			u, err = ex, nil
			u.OIDCIssuer, u.OIDCSubject = idt.Issuer, idt.Subject
		} else if c.AutoCreate {
			if !usernameRe.MatchString(name) {
				deny("the provider sent no usable username", name)
				return
			}
			u = &store.User{Username: name, Role: role, OIDCIssuer: idt.Issuer, OIDCSubject: idt.Subject}
			if err := s.st.CreateUser(ctx, u); err != nil {
				deny(err.Error(), name)
				return
			}
			s.record(ctx, store.AuditEntry{UserID: &u.ID, Username: u.Username, IP: ip, Action: "user.create", Details: "oidc role=" + role})
			err = nil
		} else {
			deny("no account for "+name, name)
			return
		}
	}
	if err != nil {
		deny(err.Error(), name)
		return
	}
	if u.Disabled {
		deny("account disabled", u.Username)
		return
	}
	if u.Role != role {
		s.record(ctx, store.AuditEntry{UserID: &u.ID, Username: u.Username, IP: ip, Action: "user.update", Details: "oidc role " + u.Role + "→" + role})
	}
	u.Role = role
	if err := s.st.UpdateUser(ctx, u); err != nil {
		deny(err.Error(), u.Username)
		return
	}
	s.finishLogin(w, r, u, "oidc")
}

func claimStrings(v any) []string {
	switch x := v.(type) {
	case string:
		return strings.Fields(strings.ReplaceAll(x, ",", " "))
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// ---------- settings page ----------

type oidcData struct {
	C        model.OIDCConfig
	Redirect string
	Error    string
	Flash    string
	HasSec   bool
}

func (s *Server) oidcPage(w http.ResponseWriter, r *http.Request) {
	c, _ := s.st.OIDC(r.Context())
	d := oidcData{C: c, Redirect: s.oidcRedirectURL(r, c), HasSec: c.ClientSecret != ""}
	switch r.URL.Query().Get("ok") {
	case "1":
		d.Flash = T(pickLang(r), "common.saved")
	}
	s.render(w, http.StatusOK, "oidc", s.page(r, "settings", d))
}

func (s *Server) oidcSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	old, _ := s.st.OIDC(ctx)
	c := model.OIDCConfig{
		Enabled: r.FormValue("enabled") == "on", Issuer: trimmed(r, "issuer"),
		ClientID: trimmed(r, "client_id"), ClientSecret: old.ClientSecret,
		Scopes: strings.Fields(r.FormValue("scopes")), ButtonLabel: trimmed(r, "button_label"),
		GroupsClaim: trimmed(r, "groups_claim"), AdminGroups: splitList(r.FormValue("admin_groups")),
		EditorGroups: splitList(r.FormValue("editor_groups")), ViewerGroups: splitList(r.FormValue("viewer_groups")),
		DefaultRole: r.FormValue("default_role"), AutoCreate: r.FormValue("auto_create") == "on",
		ExtraCA: strings.TrimSpace(r.FormValue("extra_ca")), PanelURL: strings.TrimRight(trimmed(r, "panel_url"), "/"),
	}
	d := oidcData{C: c, Redirect: s.oidcRedirectURL(r, c), HasSec: c.ClientSecret != ""}
	fail := func(msg string) {
		d.Error = msg
		s.render(w, http.StatusUnprocessableEntity, "oidc", s.page(r, "settings", d))
	}
	if err := c.Validate(); err != nil {
		fail(err.Error())
		return
	}
	if sec := r.FormValue("client_secret"); sec != "" {
		id, err := s.cfg.Applier.PutBlob(ctx, "secret", "oidc client secret", []byte(sec))
		if err != nil {
			fail(err.Error())
			return
		}
		c.ClientSecret = id
	} else if r.FormValue("clear_secret") == "on" {
		c.ClientSecret = ""
	}
	if c.Enabled || r.FormValue("test") == "1" {
		s.resetOIDC()
		if _, _, err := s.oidcProvider(c); err != nil {
			// The issuer must equal the provider's own identifier to the
			// character, and providers disagree on the trailing slash
			// (Authentik has one, Keycloak does not): try the other form
			// before refusing.
			alt := c
			if alt.Issuer = strings.TrimSuffix(c.Issuer, "/"); alt.Issuer == c.Issuer {
				alt.Issuer += "/"
			}
			if _, _, err2 := s.oidcProvider(alt); err2 != nil {
				fail(T(pickLang(r), "oidc.unreachable", err.Error()))
				return
			}
			c.Issuer, d.C.Issuer = alt.Issuer, alt.Issuer
		}
	}
	if r.FormValue("test") == "1" {
		d.C, d.Flash = c, T(pickLang(r), "oidc.ok")
		s.render(w, http.StatusOK, "oidc", s.page(r, "settings", d))
		return
	}
	if err := s.st.SaveOIDC(ctx, c); err != nil {
		fail(err.Error())
		return
	}
	s.resetOIDC()
	s.auditLog(r, "settings.oidc", c.Issuer, fmt.Sprintf("enabled=%v", c.Enabled))
	s.redirect(w, r, "/settings/oidc?ok=1")
}
