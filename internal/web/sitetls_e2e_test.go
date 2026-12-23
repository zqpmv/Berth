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
	"strings"
	"testing"
	"time"

	"github.com/zqpmv/Berth/internal/testpki"
)

// A site that requires verified client certificates, on a real Caddy: it
// lets in the holder of a certificate from the trusted authority and nobody
// else, also not through the name of a neighbouring open site; and the
// minimum TLS version of the site is enforced.
func TestSiteClientCertificates(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "secret of "+r.Host) }))
	defer backend.Close()
	up := strings.TrimPrefix(backend.URL, "http://")
	e := setupWith(t, nil)
	ctx := context.Background()
	csrf := e.firstRun(t, true)

	clients := testpki.Root("Clients Root")
	strangers := testpki.Root("Strangers Root")
	base := func(name, host string) url.Values {
		return url.Values{"_csrf": {csrf}, "name": {name}, "hosts": {host}, "upstreams": {up}, "scheme": {"http"}, "enabled": {"on"}, "tls": {"internal"}}
	}
	post := func(path string, f url.Values, want int) string {
		t.Helper()
		resp, body := e.do(t, "POST", path, f, nil)
		if resp.StatusCode != want {
			t.Fatalf("POST %s: %d, want %d\n%s", path, resp.StatusCode, want, body)
		}
		return body
	}
	post("/sites", base("open", "open.home.lan"), 303)

	vault := base("vault", "vault.home.lan")
	vault.Set("tls_opts", "1")
	vault.Set("tls_min", "tls1.3")
	vault.Set("client_auth", "require_and_verify")
	// A client certificate where the authority belongs, and no authority at all.
	vault.Set("client_cas", string(clients.Client("alice").CertPEM))
	if body := post("/sites", vault, 422); !strings.Contains(body, "is not a CA certificate") {
		t.Fatalf("a client certificate was accepted as an authority:\n%s", body)
	}
	vault.Set("client_cas", "")
	post("/sites", vault, 422)
	vault.Set("client_cas", strings.ReplaceAll(string(clients.CertPEM), "\n", "\r\n")) // as a browser posts a textarea
	post("/sites", vault, 303)

	_, rootPEM := e.do(t, "GET", "/pki/root.crt", nil, nil)
	if _, err := e.handshake(t, "open.home.lan", poolOf([]byte(rootPEM))); err != nil {
		t.Fatalf("open site: %v", err)
	}
	// get requests host over a connection whose SNI is sni.
	get := func(sni, host string, maxVersion uint16, cert *testpki.Pair) (int, string, error) {
		cfg := &tls.Config{ServerName: sni, RootCAs: poolOf([]byte(rootPEM)), MaxVersion: maxVersion}
		if cert != nil {
			c, err := tls.X509KeyPair(cert.CertPEM, cert.KeyPEM)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Certificates = []tls.Certificate{c}
		}
		hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true,
			DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, n, fmt.Sprintf("127.0.0.1:%d", e.httpsPort))
			}}}
		req, _ := http.NewRequest("GET", "https://"+sni+"/", nil)
		req.Host = host
		resp, err := hc.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), nil
	}
	alice, mallory := clients.Client("alice"), strangers.Client("mallory")

	// Wait until the site's certificate is there, then the checks are stable.
	if _, err := e.handshake(t, "vault.home.lan", poolOf([]byte(rootPEM))); err != nil {
		t.Fatalf("vault handshake: %v", err)
	}
	if code, body, err := get("vault.home.lan", "vault.home.lan", 0, &alice); err != nil || code != 200 || body != "secret of vault.home.lan" {
		t.Fatalf("with a trusted client certificate: %d %q %v", code, body, err)
	}
	if code, body, err := get("vault.home.lan", "vault.home.lan", 0, nil); err == nil {
		t.Fatalf("without a client certificate the site answered: %d %q", code, body)
	}
	if code, body, err := get("vault.home.lan", "vault.home.lan", 0, &mallory); err == nil {
		t.Fatalf("a certificate of a foreign authority was accepted: %d %q", code, body)
	}
	// The neighbour asks for no certificate; its connection must not reach the vault.
	if code, body, err := get("open.home.lan", "vault.home.lan", 0, nil); err != nil || code != http.StatusMisdirectedRequest || strings.Contains(body, "secret") {
		t.Fatalf("vault through the open site's name: %d %q %v", code, body, err)
	}
	if code, _, err := get("open.home.lan", "open.home.lan", 0, nil); err != nil || code != 200 {
		t.Fatalf("open site: %d %v", code, err)
	}
	// Minimum version: the vault refuses TLS 1.2, the open site does not.
	if _, _, err := get("vault.home.lan", "vault.home.lan", tls.VersionTLS12, &alice); err == nil {
		t.Fatal("vault accepted TLS 1.2 with a minimum of TLS 1.3")
	}
	if code, _, err := get("open.home.lan", "open.home.lan", tls.VersionTLS12, nil); err != nil || code != 200 {
		t.Fatalf("open site over TLS 1.2: %d %v", code, err)
	}

	sites, _ := e.st.Sites(ctx)
	var id string
	for _, s := range sites {
		if s.Name == "vault" {
			id = s.ID
		}
	}
	// The form shows what is saved, and the Caddyfile view names the authority.
	_, page := e.do(t, "GET", "/sites/"+id, nil, nil)
	for _, want := range []string{`<option value="tls1.3" selected>`, `<option value="require_and_verify" selected>`, "BEGIN CERTIFICATE", "# Clients Root"} {
		if !strings.Contains(page, want) {
			t.Errorf("site page lacks %q", want)
		}
	}
	// A form without the handshake fields (the publish drawer, older API
	// clients) must not silently drop the protection.
	post("/sites/"+id, base("vault", "vault.home.lan"), 303)
	if _, _, err := get("vault.home.lan", "vault.home.lan", 0, nil); err == nil {
		t.Fatal("saving the site without the TLS fields removed client authentication")
	}
	// strict_sni_host cannot be switched off while a site relies on it.
	srv := url.Values{"_csrf": {csrf}, "https_strict_sni": {"insecure_off"}}
	if resp, body := e.do(t, "POST", "/server", srv, nil); resp.StatusCode != 422 || !strings.Contains(body, "strict_sni_host") {
		t.Fatalf("insecure_off accepted next to client certificates: %d", resp.StatusCode)
	}
	// Clearing the options through the form opens the site again.
	open := base("vault", "vault.home.lan")
	open.Set("tls_opts", "1")
	post("/sites/"+id, open, 303)
	ok := false
	for i := 0; i < 20 && !ok; i++ {
		code, _, err := get("vault.home.lan", "vault.home.lan", 0, nil)
		ok = err == nil && code == 200
		time.Sleep(200 * time.Millisecond)
	}
	if !ok {
		t.Fatal("the site still asks for a client certificate after the options were cleared")
	}
}
