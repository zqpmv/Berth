package web_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestRulesFlow drives stage 4 end to end against a real Caddy: load
// balancing with health checks, rules and matchers, basic_auth, snippets,
// the Caddyfile fragment and its policy, error pages, templates, raw apps
// and rollback of snippets.
func TestRulesFlow(t *testing.T) {
	mk := func(name string, healthy bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/health" && !healthy {
				w.WriteHeader(500)
				return
			}
			w.Header().Set("X-Backend", name)
			fmt.Fprintf(w, "%s path=%s user=%s", name, r.URL.Path, r.Header.Get("X-Who"))
		}))
	}
	a, b := mk("A", true), mk("B", false)
	defer a.Close()
	defer b.Close()
	upA, upB := strings.TrimPrefix(a.URL, "http://"), strings.TrimPrefix(b.URL, "http://")

	e := setupWith(t, nil)
	csrf := e.firstRun(t, true)
	post := func(path string, f url.Values, want int) string {
		t.Helper()
		if f == nil {
			f = url.Values{}
		}
		f.Set("_csrf", csrf)
		resp, body := e.do(t, "POST", path, f, nil)
		if resp.StatusCode != want {
			t.Fatalf("POST %s: %d (want %d)\n%s", path, resp.StatusCode, want, body)
		}
		return body
	}
	post("/sites", url.Values{"name": {"app"}, "hosts": {"app.home.lan"}, "upstreams": {upA + "\n" + upB}, "scheme": {"http"}, "enabled": {"on"}}, 303)
	sites, _ := e.st.Sites(context.Background())
	id := sites[0].ID
	base := "/sites/" + id

	hc := &http.Client{Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "app.home.lan"},
			DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, n, "127.0.0.1:"+strconv.Itoa(e.httpsPort))
			},
		}}
	get := func(path string, hdr map[string]string, user, pass string) (*http.Response, string) {
		t.Helper()
		var last error
		for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); { // by the clock: issuing a certificate is slow on a busy machine
			req, _ := http.NewRequest("GET", "https://app.home.lan"+path, nil)
			for k, v := range hdr {
				req.Header.Set(k, v)
			}
			if user != "" {
				req.SetBasicAuth(user, pass)
			}
			resp, err := hc.Do(req)
			if err == nil {
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				return resp, string(body)
			}
			last = err
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("GET %s: %v", path, last)
		return nil, ""
	}

	for _, p := range []string{"/proxy", "/rules", "/rules/new", "/matchers/_new", "/access", "/extra"} {
		if resp, body := e.do(t, "GET", base+p, nil, nil); resp.StatusCode != 200 {
			t.Fatalf("GET %s: %d\n%s", p, resp.StatusCode, body)
		}
	}
	for _, p := range []string{"/snippets", "/snippets/new", "/modules", "/settings/raw"} {
		if resp, body := e.do(t, "GET", p, nil, nil); resp.StatusCode != 200 {
			t.Fatalf("GET %s: %d\n%s", p, resp.StatusCode, body)
		}
	}

	// 1. Load balancing + active health checks: B fails /health → only A answers.
	post(base+"/proxy", url.Values{"lb_policy": {"round_robin"}, "health_uri": {"/health"}, "health_interval": {"200ms"},
		"health_timeout": {"1s"}, "health_status": {"2xx"}, "header_up": {"X-Who: panel-test"}}, 303)
	time.Sleep(800 * time.Millisecond)
	for i := 0; i < 6; i++ {
		_, body := get("/x", nil, "", "")
		if !strings.HasPrefix(body, "A ") || !strings.Contains(body, "user=panel-test") {
			t.Fatalf("request %d went to %q; unhealthy B must be skipped and header_up applied", i, body)
		}
	}
	// Invalid duration is refused by the panel before Caddy.
	post(base+"/proxy", url.Values{"health_interval": {"soon"}}, 422)

	// 2. Rules: handle (first match), handle_path (strip prefix), matcher, order, toggle.
	post(base+"/rules", url.Values{"group": {"handle"}, "matcher": {"_inline"}, "cond_type_0": {"path"}, "cond_value_0": {"/api/*"},
		"action": {"respond"}, "code": {"200"}, "body": {"api-rule"}}, 303)
	post(base+"/rules", url.Values{"group": {"handle_path"}, "path_prefix": {"/static/*"}, "action": {"proxy"}, "upstreams": {upA}}, 303)
	post(base+"/matchers", url.Values{"name": {"teapot"}, "cond_type_0": {"header"}, "cond_name_0": {"X-Tea"}, "cond_value_0": {"1"}}, 303)
	post(base+"/rules", url.Values{"group": {"handle"}, "matcher": {"teapot"}, "action": {"respond"}, "code": {"418"}, "body": {"short and stout"}}, 303)
	post(base+"/rules", url.Values{"group": {"handle"}, "matcher": {"_inline"}, "cond_type_0": {"path"}, "cond_value_0": {"/old"},
		"action": {"redir"}, "to": {"/new"}, "redir_code": {"301"}}, 303)

	if _, body := get("/api/users", nil, "", ""); body != "api-rule" {
		t.Fatalf("/api rule: %q", body)
	}
	if _, body := get("/static/app.js", nil, "", ""); !strings.Contains(body, "path=/app.js") {
		t.Fatalf("handle_path must strip the prefix: %q", body)
	}
	if resp, body := get("/x", map[string]string{"X-Tea": "1"}, "", ""); resp.StatusCode != 418 || body != "short and stout" {
		t.Fatalf("matcher rule: %d %q", resp.StatusCode, body)
	}
	if resp, _ := get("/old", nil, "", ""); resp.StatusCode != 301 || resp.Header.Get("Location") != "/new" {
		t.Fatalf("redir: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	st, _ := e.st.Site(context.Background(), id)
	if len(st.Opts.Rules) != 4 {
		t.Fatalf("rules: %+v", st.Opts.Rules)
	}
	// Disable the /api rule → falls through to the backend.
	post(base+"/rules/"+st.Opts.Rules[0].ID+"/toggle", nil, 303)
	if _, body := get("/api/users", nil, "", ""); !strings.HasPrefix(body, "A path=/api/users") {
		t.Fatalf("disabled rule still active: %q", body)
	}
	post(base+"/rules/"+st.Opts.Rules[0].ID+"/toggle", nil, 303)
	// A matcher used by a rule cannot be deleted.
	post(base+"/matchers/teapot/delete", nil, 409)
	// Bad rule input never reaches Caddy.
	post(base+"/rules", url.Values{"group": {"handle"}, "action": {"file_server"}, "root": {"/data/caddy"}}, 422)
	post(base+"/rules", url.Values{"group": {"handle"}, "action": {"proxy"}, "upstreams": {"unix//run/caddy/admin.sock"}}, 422)
	// A raw rule Caddy cannot parse is refused with Caddy's own message.
	body := post(base+"/rules", url.Values{"group": {"handle"}, "action": {"caddyfile"}, "raw": {"respond {"}}, 422)
	if !strings.Contains(body, "line") && !strings.Contains(body, "Caddyfile") {
		t.Fatalf("adapter error should be shown: %s", body)
	}

	// 3. basic_auth: hash encrypted, redacted in history, enforced by Caddy.
	post(base+"/access", url.Values{"ba_user": {"bob"}, "ba_password": {"correct horse"}, "realm": {"Home"}}, 303)
	if resp, _ := get("/x", nil, "", ""); resp.StatusCode != 401 {
		t.Fatalf("without credentials: %d", resp.StatusCode)
	}
	if resp, _ := get("/x", nil, "bob", "wrong password"); resp.StatusCode != 401 {
		t.Fatalf("wrong password: %d", resp.StatusCode)
	}
	if resp, body := get("/x", nil, "bob", "correct horse"); resp.StatusCode != 200 || !strings.HasPrefix(body, "A ") {
		t.Fatalf("with credentials: %d %q", resp.StatusCode, body)
	}
	last, _ := e.st.LastApplied(context.Background())
	if strings.Contains(last.Config, "$2a$") || !strings.Contains(last.Config, "[redacted]") {
		t.Fatal("bcrypt hash must be redacted in stored config")
	}
	// Keep the user, add security headers via template.
	post(base+"/templates/security_headers", nil, 303)
	if resp, _ := get("/x", nil, "bob", "correct horse"); resp.Header.Get("Strict-Transport-Security") == "" {
		t.Fatal("security headers template not applied")
	}
	// Remove the user again (untick) so later checks run without auth.
	post(base+"/access", url.Values{"security": {"on"}}, 303)
	if resp, _ := get("/x", nil, "", ""); resp.StatusCode != 200 {
		t.Fatalf("basic_auth removed but got %d", resp.StatusCode)
	}

	// 4. Snippets: import with args; editing recompiles every user.
	post("/snippets", url.Values{"id": {"mark"}, "kind": {"snippet"}, "body": {"header X-Snippet {args[0]}"}}, 303)
	post("/snippets", url.Values{"id": {"hello"}, "kind": {"route"}, "body": {"respond \"from named route\""}}, 303)
	post(base+"/extra", url.Values{"snippets": {"mark yes"}, "extra": {"invoke /named hello\nheader /x X-Extra fragment"},
		"ep_codes_0": {"404"}, "ep_html_0": {"<h1>custom {err.status_code}</h1>"}}, 303)
	resp, _ := get("/x", nil, "", "")
	if resp.Header.Get("X-Snippet") != "yes" || resp.Header.Get("X-Extra") != "fragment" {
		t.Fatalf("snippet/fragment headers: %v", resp.Header)
	}
	if _, body := get("/named", nil, "", ""); body != "from named route" {
		t.Fatalf("invoke: %q", body)
	}
	post("/snippets", url.Values{"old": {"mark"}, "id": {"mark"}, "kind": {"snippet"}, "body": {"header X-Snippet changed-{args[0]}"}}, 303)
	if resp, _ := get("/x", nil, "", ""); resp.Header.Get("X-Snippet") != "changed-yes" {
		t.Fatalf("snippet change not applied to the site: %q", resp.Header.Get("X-Snippet"))
	}
	versionBefore, _ := e.st.LastApplied(context.Background())
	// A broken snippet is refused and nothing changes.
	post("/snippets", url.Values{"old": {"mark"}, "id": {"mark"}, "kind": {"snippet"}, "body": {"header {"}}, 422)
	if resp, _ := get("/x", nil, "", ""); resp.Header.Get("X-Snippet") != "changed-yes" {
		t.Fatal("refused snippet must not change the site")
	}
	post("/snippets/mark/delete", nil, 409) // still used

	// 5. Error page from handle_errors for an error rule.
	post(base+"/rules", url.Values{"group": {"handle"}, "matcher": {"_inline"}, "cond_type_0": {"path"}, "cond_value_0": {"/missing"},
		"action": {"error"}, "code": {"404"}}, 303)
	if resp, body := get("/missing", nil, "", ""); resp.StatusCode != 404 || body != "<h1>custom 404</h1>" {
		t.Fatalf("error page: %d %q", resp.StatusCode, body)
	}

	// 6. Fragment policy: Caddy's internals stay out of reach.
	for _, bad := range []string{
		"reverse_proxy /a unix//run/caddy/admin.sock",
		"root * /data\nfile_server",
		"respond {file./etc/passwd}",
		"import /etc/caddy/Caddyfile",
		"}\nhttp://evil.example {\n\trespond hi",
		"bind 0.0.0.0",
		"handle {",
	} {
		t.Logf("policy case %q", bad)
		post(base+"/extra", url.Values{"snippets": {"mark yes"}, "extra": {bad}}, 422)
	}
	if resp, _ := get("/x", nil, "", ""); resp.Header.Get("X-Extra") != "fragment" {
		t.Fatal("refused fragments must leave the running config alone")
	}

	// 7. Raw global apps: reserved apps refused, others merged.
	post("/settings/raw", url.Values{"apps": {`{"http": {}}`}}, 422)
	post("/settings/raw", url.Values{"apps": {`{"events": {}}`}}, 303)
	cfg, _, _ := e.caddy.Config(context.Background())
	if !strings.Contains(string(cfg), `"events"`) {
		t.Fatal("raw app not in running config")
	}
	post("/settings/raw", url.Values{"apps": {`{}`}}, 303)

	// 8. Rollback restores the snippet body of an older version.
	post("/history/"+strconv.FormatInt(versionBefore.ID-1, 10)+"/rollback", nil, 303)
	if resp, _ := get("/x", nil, "", ""); resp.Header.Get("X-Snippet") != "yes" {
		t.Fatalf("rollback should restore the old snippet: %q", resp.Header.Get("X-Snippet"))
	}
	sn, _ := e.st.Snippets(context.Background())
	if len(sn) != 2 || !strings.Contains(sn[0].Body+sn[1].Body, "X-Snippet {args[0]}") {
		t.Fatalf("snippets after rollback: %+v", sn)
	}
}
