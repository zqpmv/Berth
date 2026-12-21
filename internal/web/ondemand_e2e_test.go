package web_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOnDemandTLS(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "od host=%s", r.Host) }))
	defer backend.Close()
	up := strings.TrimPrefix(backend.URL, "http://")
	e := setupWith(t, nil)
	ctx := context.Background()
	csrf := e.firstRun(t, true)
	st, _ := e.st.Settings(ctx)
	st.OnDemandAsk = e.panel.URL + "/tls/ask"
	e.st.SaveSettings(ctx, st)

	ask := func(domain string, hdr map[string]string) int {
		resp, _ := e.as().do(t, "GET", "/tls/ask?domain="+url.QueryEscape(domain), nil, hdr)
		return resp.StatusCode
	}
	if resp, body := e.do(t, "POST", "/sites", url.Values{"_csrf": {csrf}, "name": {"apps"}, "hosts": {"*.apps.home.lan"}, "upstreams": {up},
		"scheme": {"http"}, "enabled": {"on"}, "tls": {"internal"}, "on_demand": {"on"}}, nil); resp.StatusCode != 303 {
		t.Fatalf("on-demand site: %d\n%s", resp.StatusCode, body)
	}
	e.do(t, "POST", "/sites", url.Values{"_csrf": {csrf}, "name": {"plain"}, "hosts": {"plain.home.lan"}, "upstreams": {up}, "scheme": {"http"}, "enabled": {"on"}}, nil)
	cfg, _, _ := e.caddy.Config(ctx)
	if !strings.Contains(string(cfg), `"on_demand":true`) || !strings.Contains(string(cfg), `/tls/ask`) {
		t.Fatalf("no on-demand policy in Caddy config:\n%s", cfg)
	}
	for domain, want := range map[string]int{
		"foo.apps.home.lan": 200, "plain.home.lan": 200, "PLAIN.home.lan.": 200,
		"a.b.apps.home.lan": 404, "apps.home.lan": 404, "evil.example.com": 404, "": 400,
	} {
		if got := ask(domain, nil); got != want {
			t.Errorf("ask %q: %d, want %d", domain, got, want)
		}
	}
	if got := ask("foo.apps.home.lan", map[string]string{"X-Forwarded-For": "1.2.3.4"}); got != 403 {
		t.Errorf("ask via proxy: %d", got)
	}
	// Caddy obtains a certificate for the exact name at handshake time.
	var leafNames []string
	for i := 0; i < 40 && leafNames == nil; i++ {
		c, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", e.httpsPort), &tls.Config{ServerName: "foo.apps.home.lan", InsecureSkipVerify: true})
		if err == nil {
			leafNames = c.ConnectionState().PeerCertificates[0].DNSNames
			c.Close()
		}
		time.Sleep(250 * time.Millisecond)
	}
	if len(leafNames) != 1 || leafNames[0] != "foo.apps.home.lan" {
		t.Fatalf("on-demand certificate names: %v", leafNames)
	}
	root, err := os.ReadFile(filepath.Join(e.dir, "caddy", "pki", "authorities", "local", "root.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.handshake(t, "foo.apps.home.lan", poolOf(root)); err != nil {
		t.Fatalf("on-demand cert does not verify: %v", err)
	}
	// Disabling the site revokes permission.
	sites, _ := e.st.Sites(ctx)
	for _, s := range sites {
		if s.Name == "apps" {
			e.do(t, "POST", "/sites/"+s.ID+"/toggle", url.Values{"_csrf": {csrf}}, nil)
		}
	}
	if got := ask("bar.apps.home.lan", nil); got != 404 {
		t.Errorf("ask after disable: %d", got)
	}
}
