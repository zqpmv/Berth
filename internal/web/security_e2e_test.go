package web_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/zqpmv/Berth/internal/auth"
)

const adminPW = "correct horse battery staple"

// as returns a copy of the env with its own cookie jar (another browser).
func (e *env) as() *env {
	c := *e
	jar, _ := cookiejar.New(nil)
	c.client = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &c
}

func (e *env) login(t *testing.T, user, pw string) *http.Response {
	t.Helper()
	resp, _ := e.do(t, "POST", "/login", url.Values{"username": {user}, "password": {pw}}, nil)
	return resp
}

func (e *env) csrf(t *testing.T) string {
	t.Helper()
	_, body := e.do(t, "GET", "/account", nil, nil)
	m := csrfRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no csrf on /account:\n%.400s", body)
	}
	return m[1]
}

func (e *env) api(t *testing.T, method, path, token string, body any) (int, string) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, e.panel.URL+path, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req) // no cookies
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b)
}

var (
	secretRe   = regexp.MustCompile(`<code class="mono">([A-Z2-7]{16,})</code>`)
	codesRe    = regexp.MustCompile(`<li>([a-z0-9]{5}-[a-z0-9]{5})</li>`)
	newTokenRe = regexp.MustCompile(`id="token-value">(berth_[0-9a-f]{64})<`)
)

func TestUsersRolesTOTPAndTokens(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "api backend ok") }))
	defer backend.Close()
	up := strings.TrimPrefix(backend.URL, "http://")
	e := setupWith(t, nil)
	ctx := context.Background()
	csrf := e.firstRun(t, true)

	for _, p := range []string{"/users", "/account", "/backups", "/settings/oidc", "/api/docs"} {
		if resp, body := e.do(t, "GET", p, nil, nil); resp.StatusCode != 200 {
			t.Fatalf("GET %s: %d\n%s", p, resp.StatusCode, body)
		}
	}

	// ---- users and roles ----
	mk := func(name, role string) {
		t.Helper()
		resp, body := e.do(t, "POST", "/users", url.Values{"_csrf": {csrf}, "username": {name}, "role": {role}, "password": {"password for " + name}}, nil)
		if resp.StatusCode != 303 {
			t.Fatalf("create %s: %d\n%s", name, resp.StatusCode, body)
		}
	}
	mk("eddie", "editor")
	mk("vicky", "viewer")
	if resp, _ := e.do(t, "POST", "/users", url.Values{"_csrf": {csrf}, "username": {"eddie"}, "role": {"viewer"}, "password": {"another long password"}}, nil); resp.StatusCode != 422 {
		t.Fatalf("duplicate user should be 422, got %d", resp.StatusCode)
	}
	if resp, _ := e.do(t, "POST", "/users", url.Values{"_csrf": {csrf}, "username": {"sso-frank"}, "role": {"viewer"}, "sso_only": {"on"}}, nil); resp.StatusCode != 303 {
		t.Fatalf("sso-only user: %d", resp.StatusCode)
	}
	// SSO-only account cannot sign in with an empty password.
	if resp := e.as().login(t, "sso-frank", ""); resp.StatusCode == 303 {
		t.Fatal("passwordless account signed in with an empty password")
	}

	ed := e.as()
	if resp := ed.login(t, "eddie", "password for eddie"); resp.StatusCode != 303 {
		t.Fatalf("editor login: %d", resp.StatusCode)
	}
	edCSRF := ed.csrf(t)
	for path, want := range map[string]int{"/sites": 200, "/sites/new": 200, "/settings": 403, "/users": 403, "/backups": 403, "/pki/ca/new": 403, "/server": 403} {
		if resp, _ := ed.do(t, "GET", path, nil, nil); resp.StatusCode != want {
			t.Errorf("editor GET %s: %d, want %d", path, resp.StatusCode, want)
		}
	}
	if resp, body := ed.do(t, "POST", "/sites", url.Values{"_csrf": {edCSRF}, "name": {"ed-site"}, "hosts": {"ed.home.lan"}, "upstreams": {up}, "scheme": {"http"}, "enabled": {"on"}}, nil); resp.StatusCode != 303 {
		t.Fatalf("editor creates site: %d\n%s", resp.StatusCode, body)
	}
	if resp, _ := ed.do(t, "POST", "/users", url.Values{"_csrf": {edCSRF}, "username": {"x"}, "role": {"admin"}, "password": {"password password"}}, nil); resp.StatusCode != 403 {
		t.Fatalf("editor must not create users: %d", resp.StatusCode)
	}
	vi := e.as()
	vi.login(t, "vicky", "password for vicky")
	viCSRF := vi.csrf(t)
	if resp, _ := vi.do(t, "GET", "/sites", nil, nil); resp.StatusCode != 200 {
		t.Fatal("viewer cannot read sites")
	}
	if resp, _ := vi.do(t, "POST", "/sites", url.Values{"_csrf": {viCSRF}, "name": {"v"}, "hosts": {"v.home.lan"}, "upstreams": {up}}, nil); resp.StatusCode != 403 {
		t.Fatalf("viewer must not create sites: %d", resp.StatusCode)
	}

	// Disabling a user ends their sessions at once.
	viUser, _ := e.st.UserByName(ctx, "vicky")
	if resp, _ := e.do(t, "POST", fmt.Sprintf("/users/%d", viUser.ID), url.Values{"_csrf": {csrf}, "op": {"disable"}}, nil); resp.StatusCode != 303 {
		t.Fatalf("disable: %d", resp.StatusCode)
	}
	if resp, _ := vi.do(t, "GET", "/sites", nil, nil); resp.StatusCode != 303 {
		t.Fatalf("disabled user's session still works: %d", resp.StatusCode)
	}
	if resp := e.as().login(t, "vicky", "password for vicky"); resp.StatusCode == 303 {
		t.Fatal("disabled user signed in")
	}
	// The last admin cannot be demoted.
	adm, _ := e.st.UserByName(ctx, "admin")
	if resp, _ := e.do(t, "POST", fmt.Sprintf("/users/%d", adm.ID), url.Values{"_csrf": {csrf}, "op": {"role"}, "role": {"viewer"}}, nil); resp.StatusCode != 422 {
		t.Fatalf("demoting the last admin: %d", resp.StatusCode)
	}

	// ---- TOTP ----
	if resp, _ := e.do(t, "POST", "/account/2fa/start", url.Values{"_csrf": {csrf}}, nil); resp.StatusCode != 303 {
		t.Fatalf("2fa start: %d", resp.StatusCode)
	}
	resp, body := e.do(t, "GET", "/account", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("account page: %d", resp.StatusCode)
	}
	m := secretRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no TOTP secret on account page:\n%s", body)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(m[1])
	if err != nil {
		t.Fatal(err)
	}
	if resp, _ := e.do(t, "GET", "/account/2fa/qr.png", nil, nil); resp.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("qr: %s", resp.Header.Get("Content-Type"))
	}
	if resp, _ := e.do(t, "POST", "/account/2fa/enable", url.Values{"_csrf": {csrf}, "code": {"000000"}}, nil); resp.StatusCode != 422 {
		t.Fatalf("wrong enrolment code: %d", resp.StatusCode)
	}
	resp, body = e.do(t, "POST", "/account/2fa/enable", url.Values{"_csrf": {csrf}, "code": {auth.TOTPCode(secret, time.Now())}}, nil)
	codes := codesRe.FindAllStringSubmatch(body, -1)
	if resp.StatusCode != 200 || len(codes) != 10 {
		t.Fatalf("enable 2fa: %d, %d codes\n%s", resp.StatusCode, len(codes), body)
	}
	// Password alone no longer signs in.
	b := e.as()
	resp = b.login(t, "admin", adminPW)
	if loc := resp.Header.Get("Location"); loc != "/login/2fa" {
		t.Fatalf("2fa redirect: %d %s", resp.StatusCode, loc)
	}
	if resp, _ := b.do(t, "GET", "/sites", nil, nil); resp.StatusCode != 303 {
		t.Fatal("half-signed-in browser reached /sites")
	}
	if resp, _ := b.do(t, "POST", "/login/2fa", url.Values{"code": {"123456"}}, nil); resp.StatusCode != 401 {
		t.Fatalf("wrong code: %d", resp.StatusCode)
	}
	// The step used at enrolment cannot be replayed; wait for the next one.
	time.Sleep(time.Until(time.Now().Truncate(30 * time.Second).Add(30*time.Second + 200*time.Millisecond)))
	otp := auth.TOTPCode(secret, time.Now())
	if resp, _ := b.do(t, "POST", "/login/2fa", url.Values{"code": {otp}}, nil); resp.StatusCode != 303 {
		t.Fatalf("right code: %d", resp.StatusCode)
	}
	if resp, _ := b.do(t, "GET", "/sites", nil, nil); resp.StatusCode != 200 {
		t.Fatal("not signed in after 2fa")
	}
	// Same code again in another browser: refused (replay).
	c := e.as()
	c.login(t, "admin", adminPW)
	if resp, _ := c.do(t, "POST", "/login/2fa", url.Values{"code": {otp}}, nil); resp.StatusCode != 401 {
		t.Fatalf("replayed TOTP code accepted: %d", resp.StatusCode)
	}
	// Recovery code works once.
	rc := codes[0][1]
	if resp, _ := c.do(t, "POST", "/login/2fa", url.Values{"code": {rc}}, nil); resp.StatusCode != 303 {
		t.Fatalf("recovery code: %d", resp.StatusCode)
	}
	d := e.as()
	d.login(t, "admin", adminPW)
	if resp, _ := d.do(t, "POST", "/login/2fa", url.Values{"code": {rc}}, nil); resp.StatusCode != 401 {
		t.Fatal("recovery code accepted twice")
	}

	// ---- API tokens ----
	mkToken := func(cl *env, csrf, name, role string) string {
		t.Helper()
		resp, body := cl.do(t, "POST", "/account/tokens", url.Values{"_csrf": {csrf}, "name": {name}, "role": {role}, "days": {"30"}}, nil)
		m := newTokenRe.FindStringSubmatch(body)
		if resp.StatusCode != 200 || m == nil {
			t.Fatalf("token %s: %d\n%s", name, resp.StatusCode, body)
		}
		return m[1]
	}
	viewTok := mkToken(e, csrf, "read", "viewer")
	adminTok := mkToken(e, csrf, "ci", "admin")
	// An editor cannot mint an admin token.
	if resp, _ := ed.do(t, "POST", "/account/tokens", url.Values{"_csrf": {edCSRF}, "name": {"x"}, "role": {"admin"}}, nil); resp.StatusCode != 422 {
		t.Fatalf("editor minted admin token: %d", resp.StatusCode)
	}
	edTok := mkToken(ed, edCSRF, "ed", "editor")

	if code, _ := e.api(t, "GET", "/api/v1/sites", "", nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := e.api(t, "GET", "/api/v1/sites", "berth_"+strings.Repeat("0", 64), nil); code != 401 {
		t.Fatalf("bad token: %d", code)
	}
	code, out := e.api(t, "GET", "/api/v1/me", viewTok, nil)
	if code != 200 || !strings.Contains(out, `"role": "viewer"`) {
		t.Fatalf("me: %d %s", code, out)
	}
	if code, _ := e.api(t, "GET", "/api/v1/sites", viewTok, nil); code != 200 {
		t.Fatalf("viewer list: %d", code)
	}
	site := map[string]any{"hosts": []string{"api.home.lan"}, "upstreams": []map[string]any{{"dial": up, "scheme": "http"}}, "lan_only": false}
	if code, _ := e.api(t, "POST", "/api/v1/sites", viewTok, site); code != 403 {
		t.Fatalf("viewer token created a site: %d", code)
	}
	if code, _ := e.api(t, "GET", "/api/v1/audit", edTok, nil); code != 403 {
		t.Fatalf("editor token read the audit log: %d", code)
	}
	// Tokens work only for /api/: a bearer token on a page is ignored.
	req, _ := http.NewRequest("GET", e.panel.URL+"/settings", nil)
	req.Header.Set("Authorization", "Bearer "+adminTok)
	if resp, err := e.as().client.Do(req); err != nil || resp.StatusCode != 303 {
		t.Fatalf("token on a page: %v %d", err, resp.StatusCode)
	}
	code, out = e.api(t, "POST", "/api/v1/sites", edTok, site)
	if code != 201 {
		t.Fatalf("create via API: %d %s", code, out)
	}
	var created struct {
		ID    string   `json:"id"`
		Hosts []string `json:"hosts"`
	}
	json.Unmarshal([]byte(out), &created)
	if code, out := e.api(t, "POST", "/api/v1/sites", edTok, site); code != 409 {
		t.Fatalf("duplicate host: %d %s", code, out)
	}
	if code, out := e.api(t, "POST", "/api/v1/sites", edTok, map[string]any{"hosts": []string{"bad host"}}); code != 422 {
		t.Fatalf("invalid site: %d %s", code, out)
	}
	if code, out := e.api(t, "POST", "/api/v1/sites", edTok, map[string]any{"hosts": []string{"x.home.lan"}, "nope": 1}); code != 400 {
		t.Fatalf("unknown field: %d %s", code, out)
	}
	// The site is live in Caddy.
	cfg, _, _ := e.caddy.Config(ctx)
	if !strings.Contains(string(cfg), "api.home.lan") {
		t.Fatal("API-created site not in Caddy config")
	}
	if code, out := e.api(t, "POST", "/api/v1/sites/"+created.ID+"/disable", edTok, nil); code != 200 {
		t.Fatalf("disable: %d %s", code, out)
	}
	code, out = e.api(t, "GET", "/api/v1/versions?limit=2", viewTok, nil)
	if code != 200 || !strings.Contains(out, "disable site") {
		t.Fatalf("versions: %d %s", code, out)
	}
	if code, out := e.api(t, "GET", "/api/v1/audit?limit=5", adminTok, nil); code != 200 || !strings.Contains(out, "api") {
		t.Fatalf("audit: %d %s", code, out)
	}
	if code, out := e.api(t, "DELETE", "/api/v1/sites/"+created.ID, edTok, nil); code != 200 {
		t.Fatalf("delete: %d %s", code, out)
	}
	if code, _ := e.api(t, "GET", "/api/v1/nope", viewTok, nil); code != 404 {
		t.Fatalf("unknown endpoint: %d", code)
	}
	// OpenAPI document is valid JSON and lists every route.
	code, out = e.api(t, "GET", "/api/openapi.json", "", nil)
	var spec struct {
		OpenAPI string                    `json:"openapi"`
		Paths   map[string]map[string]any `json:"paths"`
	}
	if code != 200 || json.Unmarshal([]byte(out), &spec) != nil || spec.OpenAPI != "3.1.0" || spec.Paths["/api/v1/sites/{id}"]["put"] == nil {
		t.Fatalf("openapi: %d %.300s", code, out)
	}
	// The editor's own token dies with the editor's demotion to viewer.
	edUser, _ := e.st.UserByName(ctx, "eddie")
	e.do(t, "POST", fmt.Sprintf("/users/%d", edUser.ID), url.Values{"_csrf": {csrf}, "op": {"role"}, "role": {"viewer"}}, nil)
	if code, _ := e.api(t, "POST", "/api/v1/sites", edTok, site); code != 403 {
		t.Fatalf("token kept editor rights after demotion: %d", code)
	}
	// Revoked tokens stop at once.
	toks, _ := e.st.Tokens(ctx, 0)
	for _, tk := range toks {
		if tk.Name == "read" {
			e.do(t, "POST", fmt.Sprintf("/account/tokens/%d/revoke", tk.ID), url.Values{"_csrf": {csrf}}, nil)
		}
	}
	if code, _ := e.api(t, "GET", "/api/v1/sites", viewTok, nil); code != 401 {
		t.Fatalf("revoked token: %d", code)
	}
	// Tokens are stored hashed.
	var raw int
	e.st.DB().QueryRow("SELECT COUNT(*) FROM api_tokens WHERE token_hash = ?", adminTok).Scan(&raw)
	if raw != 0 {
		t.Fatal("token stored in plain text")
	}
}

// ---------- OIDC with an in-process provider ----------

type fakeIdP struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	codes  map[string]idpGrant
	user   string
	groups []string
	// minimal: like Authelia's default, the ID token carries only the
	// required claims; username, email and groups come from /userinfo.
	minimal bool
	issued  map[string]string // access token -> user
	// slash: the issuer identifier ends with "/", as Authentik's does.
	slash bool
}

func (p *fakeIdP) issuer() string {
	if p.slash {
		return p.srv.URL + "/"
	}
	return p.srv.URL
}

type idpGrant struct{ nonce, challenge, user string }

func newFakeIdP(t *testing.T) *fakeIdP {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	p := &fakeIdP{key: key, codes: map[string]idpGrant{}, issued: map[string]string{}}
	mux := http.NewServeMux()
	p.srv = httptest.NewServer(mux)
	iss := p.srv.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": p.issuer(), "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
			"jwks_uri": iss + "/jwks", "userinfo_endpoint": iss + "/userinfo",
			"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported":      []string{"S256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != "berth" || q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" {
			http.Error(w, "bad authorize request", 400)
			return
		}
		code := fmt.Sprintf("code-%d", time.Now().UnixNano())
		p.mu.Lock()
		p.codes[code] = idpGrant{q.Get("nonce"), q.Get("code_challenge"), p.user}
		p.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		id, sec, ok := r.BasicAuth()
		if !ok {
			id, sec = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
		}
		if id != "berth" || sec != "s3cret" {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		p.mu.Lock()
		g, found := p.codes[r.PostForm.Get("code")]
		delete(p.codes, r.PostForm.Get("code"))
		groups, minimal := p.groups, p.minimal
		at := fmt.Sprintf("at-%d", time.Now().UnixNano())
		p.issued[at] = g.user
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !found || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		cm := map[string]any{
			"iss": p.issuer(), "aud": "berth", "sub": "sub-" + g.user, "nonce": g.nonce,
			"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
		}
		if !minimal {
			cm["preferred_username"], cm["email"], cm["groups"] = g.user, g.user+"@example.test", groups
		}
		claims, _ := json.Marshal(cm)
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, (&jose.SignerOptions{}).WithType("JWT"))
		jws, _ := signer.Sign(claims)
		tok, _ := jws.CompactSerialize()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": at, "token_type": "Bearer", "expires_in": 300, "id_token": tok})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		user, ok := p.issued[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		groups := p.groups
		p.mu.Unlock()
		if !ok {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"sub": "sub-" + user, "preferred_username": user,
			"email": user + "@example.test", "groups": groups})
	})
	t.Cleanup(p.srv.Close)
	return p
}

func (p *fakeIdP) as(user string, groups ...string) {
	p.mu.Lock()
	p.user, p.groups = user, groups
	p.mu.Unlock()
}

// ssoLogin runs the browser side of the code flow and returns the callback response.
func (e *env) ssoLogin(t *testing.T) (*http.Response, string) {
	t.Helper()
	resp, _ := e.do(t, "GET", "/auth/oidc/start", nil, nil)
	if resp.StatusCode != 303 && resp.StatusCode != 302 {
		t.Fatalf("oidc start: %d", resp.StatusCode)
	}
	authz := resp.Header.Get("Location")
	if !strings.Contains(authz, "code_challenge=") || !strings.Contains(authz, "nonce=") {
		t.Fatalf("authorize URL lacks PKCE or nonce: %s", authz)
	}
	r2, err := e.client.Get(authz)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	cb := r2.Header.Get("Location")
	if cb == "" {
		t.Fatalf("idp did not redirect: %d", r2.StatusCode)
	}
	u, _ := url.Parse(cb)
	return e.do(t, "GET", u.RequestURI(), nil, nil)
}

func TestOIDCLogin(t *testing.T) {
	idp := newFakeIdP(t)
	e := setupWith(t, nil)
	ctx := context.Background()
	csrf := e.firstRun(t, true)
	form := url.Values{"_csrf": {csrf}, "enabled": {"on"}, "issuer": {idp.srv.URL}, "client_id": {"berth"}, "client_secret": {"s3cret"},
		"scopes": {"openid profile email"}, "groups_claim": {"groups"}, "admin_groups": {"berth-admins"}, "editor_groups": {"berth-editors"},
		"auto_create": {"on"}, "button_label": {"Authentik"}}
	if resp, body := e.do(t, "POST", "/settings/oidc", form, nil); resp.StatusCode != 303 {
		t.Fatalf("save oidc: %d\n%s", resp.StatusCode, body)
	}
	// Bad issuer is reported, not saved.
	bad := url.Values{}
	for k, v := range form {
		bad[k] = v
	}
	bad.Set("issuer", "http://127.0.0.1:1")
	if resp, _ := e.do(t, "POST", "/settings/oidc", bad, nil); resp.StatusCode != 422 {
		t.Fatalf("unreachable issuer: %d", resp.StatusCode)
	}
	if _, body := e.as().do(t, "GET", "/login", nil, nil); !strings.Contains(body, "Authentik") {
		t.Fatal("no SSO button on the login page")
	}

	// Group → role; account created on first login.
	idp.as("carol", "staff", "berth-admins")
	b := e.as()
	resp, body := b.ssoLogin(t)
	if resp.StatusCode != 303 || resp.Header.Get("Location") != "/" {
		t.Fatalf("sso login: %d %s\n%s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	if resp, _ := b.do(t, "GET", "/settings", nil, nil); resp.StatusCode != 200 {
		t.Fatalf("carol should be admin: %d", resp.StatusCode)
	}
	carol, err := e.st.UserByName(ctx, "carol")
	if err != nil || carol.OIDCSubject != "sub-carol" || carol.PasswordHash != "" {
		t.Fatalf("carol: %+v %v", carol, err)
	}
	// Role follows the groups at every login.
	idp.as("carol", "berth-editors")
	b2 := e.as()
	b2.ssoLogin(t)
	if resp, _ := b2.do(t, "GET", "/settings", nil, nil); resp.StatusCode != 403 {
		t.Fatalf("carol should now be editor: %d", resp.StatusCode)
	}
	// No matching group and no default role → no access.
	idp.as("dave", "staff")
	if resp, body := e.as().ssoLogin(t); resp.StatusCode == 303 {
		t.Fatalf("dave got in: %s", body)
	}
	if _, err := e.st.UserByName(ctx, "dave"); err == nil {
		t.Fatal("dave was created")
	}
	// A local password account with the same name is not taken over.
	e.do(t, "POST", "/users", url.Values{"_csrf": {csrf}, "username": {"erin"}, "role": {"admin"}, "password": {"erin's own password"}}, nil)
	idp.as("erin", "berth-admins")
	if resp, _ := e.as().ssoLogin(t); resp.StatusCode == 303 {
		t.Fatal("SSO took over a local password account")
	}
	// A pre-created SSO-only account is linked.
	e.do(t, "POST", "/users", url.Values{"_csrf": {csrf}, "username": {"gina"}, "role": {"viewer"}, "sso_only": {"on"}}, nil)
	idp.as("gina", "berth-editors")
	if resp, body := e.as().ssoLogin(t); resp.StatusCode != 303 {
		t.Fatalf("gina: %d\n%s", resp.StatusCode, html.UnescapeString(body))
	}
	gina, _ := e.st.UserByName(ctx, "gina")
	if gina.OIDCSubject != "sub-gina" || gina.Role != "editor" {
		t.Fatalf("gina not linked: %+v", gina)
	}
	// Authelia-style provider: minimal ID token, claims only from UserInfo.
	idp.mu.Lock()
	idp.minimal = true
	idp.mu.Unlock()
	idp.as("hank", "berth-editors")
	if resp, body := e.as().ssoLogin(t); resp.StatusCode != 303 {
		t.Fatalf("userinfo-only login: %d\n%s", resp.StatusCode, html.UnescapeString(body))
	}
	if hank, err := e.st.UserByName(ctx, "hank"); err != nil || hank.Role != "editor" || hank.OIDCSubject != "sub-hank" {
		t.Fatalf("hank from userinfo: %+v %v", hank, err)
	}
	idp.mu.Lock()
	idp.minimal = false
	idp.mu.Unlock()
	// A tampered state is refused.
	c := e.as()
	_, _ = c.do(t, "GET", "/auth/oidc/start", nil, nil)
	if resp, _ := c.do(t, "GET", "/auth/oidc/callback?code=x&state=forged", nil, nil); resp.StatusCode == 303 {
		t.Fatal("forged state accepted")
	}
}

// Authentik's issuer identifier ends with a slash, Keycloak's does not, and
// the provider's discovery document must match the configured value exactly.
// The panel keeps the address as typed and, when only the slash is wrong,
// corrects it instead of refusing the provider.
func TestOIDCIssuerTrailingSlash(t *testing.T) {
	idp := newFakeIdP(t)
	idp.slash = true
	e := setupWith(t, nil)
	csrf := e.firstRun(t, true)
	save := func(issuer string) {
		t.Helper()
		form := url.Values{"_csrf": {csrf}, "enabled": {"on"}, "issuer": {issuer}, "client_id": {"berth"}, "client_secret": {"s3cret"},
			"scopes": {"openid profile email"}, "groups_claim": {"groups"}, "admin_groups": {"berth-admins"}, "auto_create": {"on"}}
		if resp, body := e.do(t, "POST", "/settings/oidc", form, nil); resp.StatusCode != 303 {
			t.Fatalf("save oidc with issuer %q: %d\n%s", issuer, resp.StatusCode, body)
		}
		c, err := e.st.OIDC(context.Background())
		if err != nil || c.Issuer != idp.srv.URL+"/" {
			t.Fatalf("typed %q, stored issuer %q (%v), want the provider's own %q", issuer, c.Issuer, err, idp.srv.URL+"/")
		}
	}
	save(idp.srv.URL + "/") // as the provider documents it
	save(idp.srv.URL)       // slash forgotten: corrected

	idp.as("dana", "berth-admins")
	if resp, body := e.as().ssoLogin(t); resp.StatusCode != 303 || resp.Header.Get("Location") != "/" {
		t.Fatalf("login with a slash-terminated issuer: %d %s", resp.StatusCode, body)
	}

	// And the other way round: a slash typed for a provider without one.
	idp.slash = false
	form := url.Values{"_csrf": {csrf}, "enabled": {"on"}, "issuer": {idp.srv.URL + "/"}, "client_id": {"berth"}, "client_secret": {"s3cret"},
		"scopes": {"openid profile email"}, "groups_claim": {"groups"}, "admin_groups": {"berth-admins"}, "auto_create": {"on"}}
	if resp, body := e.do(t, "POST", "/settings/oidc", form, nil); resp.StatusCode != 303 {
		t.Fatalf("save oidc with an extra slash: %d\n%s", resp.StatusCode, body)
	}
	if c, _ := e.st.OIDC(context.Background()); c.Issuer != idp.srv.URL {
		t.Fatalf("stored issuer %q, want %q", c.Issuer, idp.srv.URL)
	}
}
