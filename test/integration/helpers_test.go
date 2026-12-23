//go:build integration

// Package integration holds scenarios that run the whole stack against real
// third-party software in Docker (see run.sh). The tests are compiled into
// one binary that runs inside the scenario's network.
package integration

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

const adminPassword = "integration test password"

// panel is a signed-in admin session plus an API token.
type panel struct {
	t     *testing.T
	base  string
	c     *http.Client // keeps cookies, does not follow redirects
	csrf  string
	token string
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// eventually retries f until it returns nil or the time is up.
func eventually(t *testing.T, d time.Duration, what string, f func() error) {
	t.Helper()
	deadline := time.Now().Add(d)
	var err error
	for {
		if err = f(); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %v (after %s)", what, err, d)
		}
		time.Sleep(time.Second)
	}
}

func body(resp *http.Response) string {
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return string(b)
}

// alertText pulls the error box out of a rendered page.
func alertText(html string) string {
	m := regexp.MustCompile(`(?s)alert-error.{0,900}`).FindString(html)
	if m == "" {
		if len(html) > 600 {
			html = html[:600]
		}
		return html
	}
	m = regexp.MustCompile(`<[^>]*>`).ReplaceAllString(m, " ")
	return strings.Join(strings.Fields(m), " ")
}

// newPanel waits for the panel, runs the first-run wizard and makes a token.
func newPanel(t *testing.T, baseDomain string, offline bool) *panel {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	p := &panel{t: t, base: strings.TrimRight(os.Getenv("PANEL_URL"), "/"),
		c: &http.Client{Jar: jar, CheckRedirect: noRedirect, Timeout: 60 * time.Second}}
	if p.base == "" {
		t.Skip("PANEL_URL is not set: run through test/integration/run.sh")
	}
	eventually(t, 2*time.Minute, "panel start", func() error {
		resp, err := p.c.Get(p.base + "/setup")
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("GET /setup: %d", resp.StatusCode)
		}
		return nil
	})
	f := url.Values{"username": {"admin"}, "password": {adminPassword}, "password2": {adminPassword},
		"base_domain": {baseDomain}, "default_tls": {"internal"}}
	if offline {
		f.Set("offline", "on")
	}
	resp, err := p.c.PostForm(p.base+"/setup", f)
	if err != nil {
		t.Fatal(err)
	}
	if b := body(resp); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("setup: %d %s", resp.StatusCode, alertText(b))
	}
	p.loadCSRF()
	_, html := p.form("/account/tokens", url.Values{"name": {"integration"}, "role": {"admin"}, "days": {"1"}})
	p.token = regexp.MustCompile(`berth_[0-9a-f]{64}`).FindString(html)
	if p.token == "" {
		t.Fatalf("no API token: %s", alertText(html))
	}
	return p
}

func (p *panel) loadCSRF() {
	p.t.Helper()
	resp, err := p.c.Get(p.base + "/")
	if err != nil {
		p.t.Fatal(err)
	}
	m := regexp.MustCompile(`"X-CSRF-Token":"([0-9a-f]{64})"`).FindStringSubmatch(body(resp))
	if m == nil {
		p.t.Fatalf("no session: GET / answered %d", resp.StatusCode)
	}
	p.csrf = m[1]
}

// form posts a urlencoded form as the admin and returns status and page.
func (p *panel) form(path string, f url.Values) (int, string) {
	p.t.Helper()
	f.Set("_csrf", p.csrf)
	resp, err := p.c.PostForm(p.base+path, f)
	if err != nil {
		p.t.Fatal(err)
	}
	return resp.StatusCode, body(resp)
}

// mustForm posts a form and requires the redirect that means "saved".
func (p *panel) mustForm(path string, f url.Values) {
	p.t.Helper()
	if code, html := p.form(path, f); code != http.StatusSeeOther {
		p.t.Fatalf("POST %s: %d %s", path, code, alertText(html))
	}
}

// upload posts a multipart form; files maps field name to content.
func (p *panel) upload(path string, f url.Values, files map[string][]byte) (int, string) {
	p.t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	f.Set("_csrf", p.csrf)
	for k, vs := range f {
		for _, v := range vs {
			_ = w.WriteField(k, v)
		}
	}
	for k, b := range files {
		fw, _ := w.CreateFormFile(k, k+".pem")
		_, _ = fw.Write(b)
	}
	w.Close()
	resp, err := p.c.Post(p.base+path, w.FormDataContentType(), &buf)
	if err != nil {
		p.t.Fatal(err)
	}
	return resp.StatusCode, body(resp)
}

func (p *panel) mustUpload(path string, f url.Values, files map[string][]byte) {
	p.t.Helper()
	if code, html := p.upload(path, f, files); code != http.StatusSeeOther {
		p.t.Fatalf("POST %s: %d %s", path, code, alertText(html))
	}
}

// api calls the REST API with the admin token.
func (p *panel) api(method, path string, in any) (int, string) {
	p.t.Helper()
	var rd io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, p.base+"/api/v1"+path, rd)
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.c.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	return resp.StatusCode, body(resp)
}

type obj = map[string]any

// site creates a reverse-proxy site.
func (p *panel) site(host, dial string, extra obj) {
	p.t.Helper()
	in := obj{"hosts": []string{host}, "upstreams": []obj{{"dial": dial, "scheme": "http"}}, "tls_mode": "internal"}
	for k, v := range extra {
		in[k] = v
	}
	if code, b := p.api("POST", "/sites", in); code != http.StatusCreated && code != http.StatusOK {
		p.t.Fatalf("create site %s: %d %s", host, code, b)
	}
}

// get fetches a panel page as the admin.
func (p *panel) get(path string) (int, string) {
	p.t.Helper()
	resp, err := p.c.Get(p.base + path)
	if err != nil {
		p.t.Fatal(err)
	}
	return resp.StatusCode, body(resp)
}

// rootPEM is the root of the panel's local CA.
func (p *panel) rootPEM() []byte {
	p.t.Helper()
	code, b := p.get("/pki/root.crt")
	if code != 200 || !strings.Contains(b, "BEGIN CERTIFICATE") {
		p.t.Fatalf("root download: %d", code)
	}
	return []byte(b)
}

func (p *panel) inSync() {
	p.t.Helper()
	eventually(p.t, 30*time.Second, "caddy in sync", func() error {
		if _, b := p.api("GET", "/status", nil); !regexp.MustCompile(`"in_sync":\s*true`).MatchString(b) {
			return fmt.Errorf("status: %s", b)
		}
		return nil
	})
}

func pool(t *testing.T, pems ...[]byte) *x509.CertPool {
	t.Helper()
	cp := x509.NewCertPool()
	for _, b := range pems {
		if !cp.AppendCertsFromPEM(b) {
			t.Fatal("no certificate in PEM")
		}
	}
	return cp
}

// httpsClient verifies servers against roots only.
func httpsClient(roots *x509.CertPool) *http.Client {
	return &http.Client{Timeout: 20 * time.Second, CheckRedirect: noRedirect,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true}}
}

// fetch GETs a URL and returns the body of a 200 answer.
func fetch(c *http.Client, u string) (string, error) {
	resp, err := c.Get(u)
	if err != nil {
		return "", err
	}
	b := body(resp)
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("GET %s: %d %.200s", u, resp.StatusCode, b)
	}
	return b, nil
}

// myIP is this container's address on the test network.
func myIP(t *testing.T) string {
	t.Helper()
	c, err := net.Dial("udp", "panel:8080")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}

func TestNothing(t *testing.T) { t.Skip("choose a scenario with run.sh") }
