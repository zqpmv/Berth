package web_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/caddy-panel/caddy-panel/internal/store"
	"github.com/caddy-panel/caddy-panel/internal/testpki"
)

// TestReviewFindings covers the fixes from the code review of the whole
// repository, end to end against a real Caddy and MariaDB.
func TestReviewFindings(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer backend.Close()
	up := strings.TrimPrefix(backend.URL, "http://")
	idp := newFakeIdP(t)

	e := setupWith(t, nil)
	ctx := context.Background()
	csrf := e.firstRun(t, true)
	post := func(path string, f url.Values, want int) string {
		t.Helper()
		if f == nil {
			f = url.Values{}
		}
		f.Set("_csrf", csrf)
		resp, body := e.do(t, "POST", path, f, nil)
		if resp.StatusCode != want {
			t.Fatalf("POST %s: %d (want %d)\n%.1500s", path, resp.StatusCode, want, body)
		}
		return body
	}
	siteID := func(name string) string {
		t.Helper()
		sites, _ := e.st.Sites(ctx)
		for _, s := range sites {
			if s.Name == name {
				return s.ID
			}
		}
		t.Fatalf("no site %s", name)
		return ""
	}
	post("/sites", url.Values{"name": {"admin"}, "hosts": {"admin.home.lan"}, "upstreams": {up}, "scheme": {"http"}, "enabled": {"on"}}, 303)
	base := "/sites/" + siteID("admin")

	// ---- secrets cannot be pulled into a site ----
	t.Run("no secret leaks through site options", func(t *testing.T) {
		for name, f := range map[string]url.Values{
			"proxy header_down env":  {"header_down": {"X-Leak: {env.HOME}"}},
			"proxy header_down file": {"header_down": {"X-Leak: {file./data/caddy/pki/authorities/local/root.key}"}},
			"proxy header_up secret": {"header_up": {"X-Leak: cp-secret:0f0e0d0c-0000-4000-8000-000000000001"}},
			"proxy health header":    {"health_uri": {"/h"}, "health_headers": {"X-Leak: {env.HOME}"}},
		} {
			if resp, _ := e.do(t, "POST", base+"/proxy", merge(f, url.Values{"_csrf": {csrf}}), nil); resp.StatusCode != 422 {
				t.Errorf("%s: %d, want 422", name, resp.StatusCode)
			}
		}
		for name, extra := range map[string]string{
			"templates":         "templates",
			"templates + file":  "templates\nrespond `{{placeholder \"file./data/caddy/pki/authorities/local/root.key\"}}`",
			"templates + env":   "route /t/* {\n\ttemplates\n\trespond `{{env \"HOME\"}}`\n}",
			"stored secret ref": "respond \"x cp-secret:0f0e0d0c-0000-4000-8000-000000000001\"",
		} {
			if resp, _ := e.do(t, "POST", base+"/extra", url.Values{"_csrf": {csrf}, "extra": {extra}}, nil); resp.StatusCode != 422 {
				t.Errorf("%s: %d, want 422", name, resp.StatusCode)
			}
		}
		s, _ := e.st.Site(ctx, siteID("admin"))
		if s.Opts.Extra != "" || len(s.Opts.Proxy.HeaderDown)+len(s.Opts.Proxy.HeaderUp)+len(s.Opts.Proxy.HealthHeaders) != 0 {
			t.Fatalf("a refused option was saved: %+v", s.Opts)
		}
		// Ordinary placeholders still work.
		post(base+"/proxy", url.Values{"header_down": {"X-Upstream: {http.reverse_proxy.upstream.hostport}"}, "header_up": {"X-Real-IP: {remote_host}"}}, 303)
	})

	// Access protection for the next checks: basic auth and an IP allow list.
	post(base+"/access", url.Values{"ba_user": {"bob"}, "ba_password": {"correct horse"}, "realm": {"Home"}, "allow_ips": {"10.0.0.0/8"}}, 303)
	src, _ := e.st.Site(ctx, siteID("admin"))
	if len(src.Opts.Access.BasicAuth) != 1 {
		t.Fatal("basic auth not saved")
	}
	ownBlob := src.Opts.Access.BasicAuth[0].HashBlob

	// ---- the API cannot point basic_auth at another stored secret ----
	t.Run("API basic_auth hash_blob", func(t *testing.T) {
		_, body := e.do(t, "POST", "/account/tokens", url.Values{"_csrf": {csrf}, "name": {"review"}, "role": {"editor"}, "days": {"1"}}, nil)
		m := newTokenRe.FindStringSubmatch(body)
		if m == nil {
			t.Fatal("no token")
		}
		tok := m[1]
		other, err := e.st.PutBlob(ctx, blob("secret", "someone else's secret"))
		if err != nil {
			t.Fatal(err)
		}
		in := func(hash string, extra string) map[string]any {
			return map[string]any{"name": "admin", "hosts": []string{"admin.home.lan"},
				"upstreams": []map[string]string{{"dial": up, "scheme": "http"}},
				"opts":      map[string]any{"extra": extra, "access": map[string]any{"basic_auth": []map[string]string{{"name": "bob", "hash_blob": hash}}}}}
		}
		if code, body := e.api(t, "PUT", "/api/v1/sites/"+src.ID, tok, in(other, "")); code != 422 || !strings.Contains(body, "hash_blob") {
			t.Fatalf("foreign hash_blob: %d %s", code, body)
		}
		if code, body := e.api(t, "PUT", "/api/v1/sites/"+src.ID, tok, in(ownBlob, `respond /leak "cp-secret:`+other+`"`)); code != 422 {
			t.Fatalf("secret reference in opts.extra: %d %s", code, body)
		}
		if code, body := e.api(t, "PUT", "/api/v1/sites/"+src.ID, tok, in(ownBlob, "templates")); code != 422 {
			t.Fatalf("templates over the API: %d %s", code, body)
		}
		// A new site has no users of its own to refer to.
		create := in(ownBlob, "")
		create["name"], create["hosts"] = "thief", []string{"thief.home.lan"}
		if code, body := e.api(t, "POST", "/api/v1/sites", tok, create); code != 422 {
			t.Fatalf("new site with another site's hash_blob: %d %s", code, body)
		}
		// Keeping the site's own user works.
		if code, body := e.api(t, "PUT", "/api/v1/sites/"+src.ID, tok, in(ownBlob, "")); code != 200 {
			t.Fatalf("own hash_blob: %d %s", code, body)
		}
		// The API call replaced opts; put the access settings back for the next checks.
		post(base+"/access", url.Values{"keep_bob": {"on"}, "realm": {"Home"}, "allow_ips": {"10.0.0.0/8"}}, 303)
		post(base+"/proxy", url.Values{"header_up": {"X-Real-IP: {remote_host}"}}, 303)
	})

	// ---- a duplicated site keeps its protection ----
	t.Run("duplicate keeps options", func(t *testing.T) {
		body := post(base+"/duplicate", nil, 200)
		if !strings.Contains(body, `name="copy_of" value="`+src.ID+`"`) {
			t.Fatal("the duplicate form does not carry the source site")
		}
		post("/sites", url.Values{"copy_of": {src.ID}, "name": {"admin copy"}, "hosts": {"admin-copy.home.lan"},
			"upstreams": {up}, "scheme": {"http"}, "enabled": {"on"}}, 303)
		cp, _ := e.st.Site(ctx, siteID("admin copy"))
		a := cp.Opts.Access
		if len(a.BasicAuth) != 1 || a.BasicAuth[0].Name != "bob" || len(a.AllowIPs) != 1 || a.AllowIPs[0] != "10.0.0.0/8" {
			t.Fatalf("the copy lost its access protection: %+v", a)
		}
		if len(cp.Opts.Proxy.HeaderUp) != 1 || cp.Opts.Compiled == nil {
			t.Fatalf("the copy lost its proxy options or compiled rules: %+v", cp.Opts)
		}
		// The running config protects the copy like the original.
		raw, _, err := e.caddy.Config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(raw), `"handler":"authentication"`); n != 2 {
			t.Fatalf("%d authentication handlers in Caddy's config, want 2 (original and copy)", n)
		}
		// A plain new site is still empty; an unknown source is refused.
		post("/sites", url.Values{"name": {"plain"}, "hosts": {"plain.home.lan"}, "upstreams": {up}, "scheme": {"http"}, "enabled": {"on"}}, 303)
		if p, _ := e.st.Site(ctx, siteID("plain")); p.Opts.Access.Any() {
			t.Fatal("a new site got access options from nowhere")
		}
		post("/sites", url.Values{"copy_of": {"no-such-site"}, "name": {"x"}, "hosts": {"x.home.lan"}, "upstreams": {up}, "scheme": {"http"}}, 404)
	})

	// ---- rollback to a version whose certificate was deleted since ----
	t.Run("rollback after a certificate was deleted", func(t *testing.T) {
		pair := testpki.Root("Review Root").Leaf(24*time.Hour, "files.home.lan")
		if resp, body := e.multipart(t, "/certs", csrf, map[string]string{"name": "files"},
			map[string][]byte{"cert": pair.CertPEM, "key": pair.KeyPEM}); resp.StatusCode != 303 {
			t.Fatalf("upload: %d\n%s", resp.StatusCode, body)
		}
		p, _ := e.st.PKI(ctx)
		cert := p.Certs[0]
		post("/sites", url.Values{"name": {"files"}, "hosts": {"files.home.lan"}, "upstreams": {up}, "scheme": {"http"}, "enabled": {"on"},
			"tls": {"custom"}, "cert_id": {cert.ID}}, 303)
		vs, _ := e.st.Versions(ctx, 1)
		withCert := vs[0].ID
		fid := siteID("files")
		post("/sites/"+fid+"/delete", nil, 303)
		post("/certs/"+cert.ID+"/delete", nil, 303)
		if p, _ := e.st.PKI(ctx); len(p.Certs) != 0 {
			t.Fatal("certificate not deleted")
		}
		// History still needs the files.
		for _, id := range []string{cert.CertBlob, cert.KeyBlob} {
			if _, err := e.st.Blob(ctx, id); err != nil {
				t.Fatalf("blob %s was deleted although version %d uses it: %v", id, withCert, err)
			}
		}
		post(fmt.Sprintf("/history/%d/rollback", withCert), nil, 303)
		if p, _ := e.st.PKI(ctx); len(p.Certs) != 1 || p.Certs[0].ID != cert.ID {
			t.Fatal("the rollback did not bring the certificate back")
		}
		leaf, err := e.handshake(t, "files.home.lan", poolOf(pair.CertPEM))
		if err != nil || leaf.SerialNumber.Cmp(pair.Cert.SerialNumber) != 0 {
			t.Fatalf("the uploaded certificate is not served after the rollback: %v", err)
		}
	})

	// ---- request bodies are capped before they are parsed ----
	t.Run("body limits", func(t *testing.T) {
		pad := strings.Repeat("x", 2<<20)
		anon := e.as()
		// A correct password inside an oversized body must not get anyone in.
		if resp, _ := anon.do(t, "POST", "/login", url.Values{"pad": {pad}, "username": {"admin"}, "password": {adminPW}}, nil); resp.StatusCode == 303 {
			t.Fatal("a 2 MiB anonymous form was read in full")
		}
		anon = e.as()
		if resp := anon.login(t, "admin", adminPW); resp.StatusCode != 303 {
			t.Fatalf("normal login: %d", resp.StatusCode)
		}
		// Signed in: forms up to 4 MiB.
		big := url.Values{"pad": {strings.Repeat("x", 5<<20)}, "name": {"big"}, "hosts": {"big.home.lan"}, "upstreams": {up}, "scheme": {"http"}}
		if resp, _ := e.do(t, "POST", "/sites", big, map[string]string{"X-CSRF-Token": csrf}); resp.StatusCode == 303 {
			t.Fatal("a 5 MiB form was accepted")
		}
		ok := url.Values{"pad": {pad}, "name": {"roomy"}, "hosts": {"roomy.home.lan"}, "upstreams": {up}, "scheme": {"http"}}
		if resp, body := e.do(t, "POST", "/sites", ok, map[string]string{"X-CSRF-Token": csrf}); resp.StatusCode != 303 {
			t.Fatalf("a 2 MiB form from a signed-in user: %d\n%.500s", resp.StatusCode, body)
		}
	})

	// ---- a failed login with a huge user name is still audited ----
	t.Run("audit of long user names", func(t *testing.T) {
		long := strings.Repeat("u", 300)
		if resp := e.as().login(t, long, "whatever password"); resp.StatusCode == 303 {
			t.Fatal("login with a made-up user")
		}
		var n int
		e.st.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'login.failed' AND username = ?", long[:64]).Scan(&n)
		if n != 1 {
			t.Fatalf("%d audit rows for the failed login, want 1", n)
		}
		e.as().login(t, "admin", adminPW) // clears the failure count for this address
	})

	// ---- stray SSO callbacks do not lock the visitor out ----
	t.Run("oidc callback without a pending login", func(t *testing.T) {
		post("/settings/oidc", url.Values{"enabled": {"on"}, "issuer": {idp.srv.URL}, "client_id": {"berth"}, "client_secret": {"s3cret"},
			"scopes": {"openid profile email"}, "groups_claim": {"groups"}, "admin_groups": {"berth-admins"}, "auto_create": {"on"}, "button_label": {"SSO"}}, 303)
		// What any web page can make a visitor's browser do, well past the limit of 5.
		for i := 0; i < 8; i++ {
			for _, q := range []string{"?state=x", "?error=access_denied&state=x", ""} {
				if resp, _ := e.as().do(t, "GET", "/auth/oidc/callback"+q, nil, nil); resp.StatusCode != 401 {
					t.Fatalf("callback%s: %d, want 401", q, resp.StatusCode)
				}
			}
		}
		if resp := e.as().login(t, "admin", adminPW); resp.StatusCode != 303 {
			t.Fatalf("password login after stray callbacks: %d (the address was locked out)", resp.StatusCode)
		}
		idp.as("carol", "berth-admins")
		if resp, body := e.as().ssoLogin(t); resp.StatusCode != 303 {
			t.Fatalf("SSO login after stray callbacks: %d\n%.300s", resp.StatusCode, body)
		}
	})

	// ---- the current-password check is rate-limited (last: it blocks this address) ----
	t.Run("reauth limiter", func(t *testing.T) {
		for i := 0; i < 5; i++ {
			post("/account/password", url.Values{"current_password": {"wrong guess"}, "password": {"a brand new password"}, "password2": {"a brand new password"}}, 422)
		}
		// The sixth guess is right, but the address is blocked: no change.
		body := post("/account/password", url.Values{"current_password": {adminPW}, "password": {"a brand new password"}, "password2": {"a brand new password"}}, 422)
		if strings.Contains(body, "a brand new password") {
			t.Fatal("the new password is echoed back")
		}
		if resp := e.as().login(t, "admin", "a brand new password"); resp.StatusCode == 303 {
			t.Fatal("the password was changed by a guess made after the limit")
		}
		u, _ := e.st.UserByName(ctx, "admin")
		if u == nil {
			t.Fatal("no admin")
		}
		var fails int
		e.st.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'account.password'").Scan(&fails)
		if fails != 0 {
			t.Fatal("a password change was recorded")
		}
	})
}

func merge(a, b url.Values) url.Values {
	out := url.Values{}
	for _, m := range []url.Values{a, b} {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func blob(kind, name string) store.Blob {
	return store.Blob{Kind: kind, Name: name, Data: []byte(name)}
}
