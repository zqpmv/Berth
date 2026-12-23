//go:build integration

package integration

import (
	"crypto/x509"
	"fmt"
	"html"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// browser is a cookie-keeping HTTP client that follows redirects by hand,
// like a person's browser going panel → identity provider → panel.
type browser struct {
	t       *testing.T
	c       *http.Client
	visited []*url.URL // every URL requested, in order
}

func newBrowser(t *testing.T, roots *x509.CertPool) *browser {
	jar, _ := cookiejar.New(nil)
	c := httpsClient(roots)
	c.Jar, c.Timeout = jar, 60*time.Second
	return &browser{t: t, c: c}
}

// page is where the browser ended up after following redirects.
type page struct {
	url  *url.URL
	code int
	body string
}

func (b *browser) do(req *http.Request) page {
	b.t.Helper()
	for i := 0; i < 20; i++ {
		b.visited = append(b.visited, req.URL)
		resp, err := b.c.Do(req)
		if err != nil {
			b.t.Fatalf("%s %s: %v", req.Method, req.URL, err)
		}
		text := body(resp)
		loc := resp.Header.Get("Location")
		if resp.StatusCode < 300 || resp.StatusCode > 399 || loc == "" {
			return page{url: req.URL, code: resp.StatusCode, body: text}
		}
		next, err := req.URL.Parse(loc)
		if err != nil {
			b.t.Fatalf("bad redirect %q from %s", loc, req.URL)
		}
		req, _ = http.NewRequest("GET", next.String(), nil)
	}
	b.t.Fatal("too many redirects")
	return page{}
}

// lastVisited is the latest requested URL whose path contains part.
func (b *browser) lastVisited(part string) string {
	b.t.Helper()
	for i := len(b.visited) - 1; i >= 0; i-- {
		if strings.Contains(b.visited[i].Path, part) {
			return b.visited[i].String()
		}
	}
	b.t.Fatalf("the browser never visited %q: %v", part, b.visited)
	return ""
}

func (b *browser) get(u string) page {
	b.t.Helper()
	req, _ := http.NewRequest("GET", u, nil)
	return b.do(req)
}

func (b *browser) post(u string, f url.Values) page {
	b.t.Helper()
	req, _ := http.NewRequest("POST", u, strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(req)
}

// formAction finds a form by a regexp on its opening tag and returns its
// action resolved against the page URL.
func (pg page) formAction(t *testing.T, tag string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<form[^>]*` + tag + `[^>]*>`).FindString(pg.body)
	a := regexp.MustCompile(`action="([^"]*)"`).FindStringSubmatch(m)
	if a == nil {
		t.Fatalf("no form %q on %s (%d):\n%.500s", tag, pg.url, pg.code, pg.body)
	}
	u, err := pg.url.Parse(html.UnescapeString(a[1]))
	if err != nil {
		t.Fatal(err)
	}
	return u.String()
}

// ssoConfig switches the panel's SSO on. extra overrides the defaults that
// docs/sso.md gives for every provider.
func ssoConfig(p *panel, issuer string, extra url.Values) {
	p.t.Helper()
	f := url.Values{"enabled": {"on"}, "issuer": {issuer}, "client_id": {"berth"}, "client_secret": {"berth-client-secret"},
		"scopes": {"openid profile email"}, "groups_claim": {"groups"}, "admin_groups": {"berth-admins"},
		"editor_groups": {"berth-editors"}, "default_role": {""}, "auto_create": {"on"}, "panel_url": {p.base}}
	for k, v := range extra {
		f[k] = v
	}
	// The provider may still be starting: saving checks its discovery document.
	eventually(p.t, 5*time.Minute, "SSO settings accepted (provider reachable)", func() error {
		if code, htm := p.form("/settings/oidc", f); code != http.StatusSeeOther {
			return fmt.Errorf("%d %s", code, alertText(htm))
		}
		return nil
	})
}

// role reports the panel role the browser session ended up with:
// "admin", "editor", "viewer", or "" when the panel did not let it in.
func (b *browser) role(base string) string {
	b.t.Helper()
	if pg := b.get(base + "/"); pg.code != 200 || !strings.Contains(pg.body, "X-CSRF-Token") {
		return ""
	}
	if b.get(base+"/users").code == 200 {
		return "admin"
	}
	if b.get(base+"/sites/new").code == 200 {
		return "editor"
	}
	return "viewer"
}

// ssoRoles runs the checks every provider must pass. login drives the
// provider's own sign-in pages, starting from the page the panel's
// "sign in with SSO" link leads to. base is the panel's address as the
// browser sees it.
func ssoRoles(t *testing.T, p *panel, base string, roots *x509.CertPool, login func(b *browser, start page, user, password string) page) {
	signIn := func(user string) *browser {
		b := newBrowser(t, roots)
		start := b.get(base + "/auth/oidc/start")
		if start.code != 200 {
			t.Fatalf("%s: the provider's sign-in page answered %d at %s:\n%.300s", user, start.code, start.url, start.body)
		}
		login(b, start, user, user+"-password")
		return b
	}
	for _, c := range []struct{ user, role, why string }{
		{"alice", "admin", "member of berth-admins"},
		{"bob", "editor", "member of berth-editors"},
		{"carol", "", "in no mapped group and there is no default role"},
		{"admin", "", "same name as the local password account: must not take it over"},
	} {
		got := signIn(c.user).role(base)
		if got != c.role {
			t.Errorf("%s (%s): panel role %q, want %q", c.user, c.why, got, c.role)
			continue
		}
		fmt.Printf("PASS  %s → %q (%s)\n", c.user, got, c.why)
	}
	// Both refusals are in the audit log.
	if _, b := p.api("GET", "/audit", nil); !strings.Contains(b, "login.oidc_failed") || !strings.Contains(b, "login.oidc") {
		t.Errorf("audit log has no SSO sign-in records")
	}
}
