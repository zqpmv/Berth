package web_test

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/zqpmv/Berth/internal/testpki"
)

// Client certificates issued by the panel, on a real Caddy: the downloaded
// .p12 opens the site, a revoked certificate stops working at once and stays
// revoked through a rollback, and a foreign certificate never gets in.
func TestPanelClientCertificates(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "secret") }))
	defer backend.Close()
	e := setupWith(t, nil)
	ctx := context.Background()
	csrf := e.firstRun(t, true)
	post := func(path string, f url.Values, want int) string {
		t.Helper()
		f.Set("_csrf", csrf)
		resp, body := e.do(t, "POST", path, f, nil)
		if resp.StatusCode != want {
			t.Fatalf("POST %s: %d, want %d\n%.600s", path, resp.StatusCode, want, body)
		}
		return body
	}
	vault := url.Values{"name": {"vault"}, "hosts": {"vault.home.lan"}, "upstreams": {strings.TrimPrefix(backend.URL, "http://")},
		"scheme": {"http"}, "enabled": {"on"}, "tls": {"internal"},
		"tls_opts": {"1"}, "client_auth": {"require_and_verify"}, "panel_clients": {"on"}}

	// Nothing is issued yet: the site would trust an authority that does not exist.
	if body := post("/sites", vault, 422); !strings.Contains(body, "none has been issued yet") {
		t.Fatalf("site saved without a client authority:\n%.400s", body)
	}
	post("/certs/clients", url.Values{"name": {"-bad-"}, "days": {"30"}}, 422)
	post("/certs/clients", url.Values{"name": {"alice"}, "days": {"0"}}, 422)

	// issue returns the certificate as the browser would get it from the .p12.
	issue := func(name string) tls.Certificate {
		t.Helper()
		// Unescaped as a browser reads the attributes ("+" arrives as &#43;).
		page := html.UnescapeString(post("/certs/clients", url.Values{"name": {name}, "days": {"30"}}, 200))
		pw := regexp.MustCompile(`id="p12-password">([a-z0-9-]+)<`).FindStringSubmatch(page)
		p12 := regexp.MustCompile(`href="data:application/x-pkcs12;base64,([A-Za-z0-9+/=]+)"`).FindStringSubmatch(page)
		pemB := regexp.MustCompile(`href="data:application/x-pem-file;base64,([A-Za-z0-9+/=]+)"`).FindStringSubmatch(page)
		if pw == nil || p12 == nil || pemB == nil {
			t.Fatalf("the page after issuing lacks the password or the downloads:\n%.800s", page)
		}
		raw, _ := base64.StdEncoding.DecodeString(p12[1])
		key, cert, chain, err := pkcs12.DecodeChain(raw, pw[1])
		if err != nil {
			t.Fatalf("the .p12 does not open with the shown password: %v", err)
		}
		if cert.Subject.CommonName != name || len(chain) != 1 || chain[0].Subject.CommonName != "Berth client CA" {
			t.Fatalf(".p12 content: CN %q, chain %d", cert.Subject.CommonName, len(chain))
		}
		pemBytes, _ := base64.StdEncoding.DecodeString(pemB[1])
		if _, err := tls.X509KeyPair(pemBytes, pemBytes); err != nil {
			t.Fatalf("the PEM download is not a certificate with its key: %v", err)
		}
		return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}
	}
	alice := issue("alice")
	post("/sites", vault, 303)

	_, rootPEM := e.do(t, "GET", "/pki/root.crt", nil, nil)
	if _, err := e.handshake(t, "vault.home.lan", poolOf([]byte(rootPEM))); err != nil {
		t.Fatalf("vault handshake: %v", err)
	}
	get := func(cert *tls.Certificate) (int, error) {
		cfg := &tls.Config{ServerName: "vault.home.lan", RootCAs: poolOf([]byte(rootPEM))}
		if cert != nil {
			cfg.Certificates = []tls.Certificate{*cert}
		}
		hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true,
			DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, n, fmt.Sprintf("127.0.0.1:%d", e.httpsPort))
			}}}
		resp, err := hc.Get("https://vault.home.lan/")
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	mustOpen := func(who string, cert *tls.Certificate) {
		t.Helper()
		if code, err := get(cert); err != nil || code != 200 {
			t.Fatalf("%s: %d %v, want 200", who, code, err)
		}
	}
	mustRefuse := func(who string, cert *tls.Certificate) {
		t.Helper()
		if code, err := get(cert); err == nil {
			t.Fatalf("%s got in: %d", who, code)
		}
	}
	mustOpen("alice", &alice)
	mustRefuse("no certificate", nil)
	m := testpki.Root("Berth client CA").Client("alice") // same names, another key
	mallory, _ := tls.X509KeyPair(m.CertPEM, m.KeyPEM)
	mustRefuse("a look-alike authority", &mallory)

	// A certificate issued while the site is live works without saving the site.
	bob := issue("bob")
	mustOpen("bob", &bob)
	beforeRevoke, err := e.st.LastApplied(ctx)
	if err != nil {
		t.Fatal(err)
	}

	certs, _ := e.st.ClientCerts(ctx)
	id := map[string]int64{}
	for _, c := range certs {
		id[c.Name] = c.ID
		if strings.Contains(c.CertPEM, "PRIVATE KEY") {
			t.Fatal("a private key is stored with the certificate")
		}
	}
	// A valid certificate cannot be dropped from the list, only revoked.
	post(fmt.Sprintf("/certs/clients/%d/delete", id["alice"]), url.Values{}, 422)
	post(fmt.Sprintf("/certs/clients/%d/revoke", id["alice"]), url.Values{}, 303)
	mustRefuse("revoked alice", &alice)
	mustOpen("bob after alice's revocation", &bob)

	// The list is not part of the config history: a rollback to the version
	// in which alice was valid does not bring her back.
	post(fmt.Sprintf("/history/%d/rollback", beforeRevoke.ID), url.Values{}, 303)
	mustRefuse("revoked alice after a rollback", &alice)
	mustOpen("bob after the rollback", &bob)

	post(fmt.Sprintf("/certs/clients/%d/delete", id["alice"]), url.Values{}, 303)
	mustRefuse("deleted alice", &alice)
	_, page := e.do(t, "GET", "/certs/clients", nil, nil)
	if strings.Contains(page, "<b>alice</b>") || !strings.Contains(page, "<b>bob</b>") || !strings.Contains(page, "<b>vault</b>") {
		t.Fatalf("the list after deleting alice:\n%.1500s", page)
	}
	// With the last certificate revoked the site lets nobody in: the empty
	// list must not turn into "anything the authority signed".
	post(fmt.Sprintf("/certs/clients/%d/revoke", id["bob"]), url.Values{}, 303)
	mustRefuse("revoked bob, the list is empty", &bob)
	carol := issue("carol")
	mustOpen("carol, issued after everything was revoked", &carol)
	mustRefuse("bob after carol was issued", &bob)
	if resp, body := e.do(t, "GET", "/certs/clients/ca.pem", nil, nil); resp.StatusCode != 200 || !strings.Contains(body, "BEGIN CERTIFICATE") || strings.Contains(body, "PRIVATE") {
		t.Fatalf("client CA download: %d", resp.StatusCode)
	}
}
