package web_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zqpmv/Berth/internal/testpki"
)

// multipart posts fields and files (name → content) with the CSRF header.
func (e *env) multipart(t *testing.T, path, csrf string, fields map[string]string, files map[string][]byte) (*http.Response, string) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for k, v := range fields {
		w.WriteField(k, v)
	}
	for k, v := range files {
		fw, _ := w.CreateFormFile(k, k+".pem")
		fw.Write(v)
	}
	w.Close()
	req, _ := http.NewRequest("POST", e.panel.URL+path, &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("X-CSRF-Token", csrf)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

// firstRun creates the admin and returns a CSRF token.
func (e *env) firstRun(t *testing.T, offline bool) string {
	t.Helper()
	pw := "correct horse battery staple"
	f := url.Values{"username": {"admin"}, "password": {pw}, "password2": {pw}, "base_domain": {"home.lan"}, "default_tls": {"internal"}}
	if offline {
		f.Set("offline", "on")
	}
	if resp, _ := e.do(t, "POST", "/setup", f, nil); resp.StatusCode != 303 {
		t.Fatalf("setup: %d", resp.StatusCode)
	}
	_, body := e.do(t, "GET", "/", nil, nil)
	m := csrfRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no csrf")
	}
	return m[1]
}

// handshake connects to Caddy's HTTPS port with SNI host and returns the
// verified chain (verification against pool; nil pool = no verification).
func (e *env) handshake(t *testing.T, host string, pool *x509.CertPool) (*x509.Certificate, error) {
	t.Helper()
	// Caddy issues the certificate after the config is loaded, and on a
	// busy machine that takes a while: wait by the clock, not by attempts.
	var last error
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp",
			fmt.Sprintf("127.0.0.1:%d", e.httpsPort), &tls.Config{ServerName: host, RootCAs: pool})
		if err == nil {
			leaf := c.ConnectionState().PeerCertificates[0]
			c.Close()
			return leaf, nil
		}
		last = err
		time.Sleep(250 * time.Millisecond)
	}
	return nil, last
}

func poolOf(pemBytes ...[]byte) *x509.CertPool {
	p := x509.NewCertPool()
	for _, b := range pemBytes {
		p.AppendCertsFromPEM(b)
	}
	return p
}

func TestPKIFlow(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ok host=%s", r.Host)
	}))
	defer backend.Close()
	up := strings.TrimPrefix(backend.URL, "http://")
	e := setupWith(t, nil)
	ctx := context.Background()
	csrf := e.firstRun(t, true)
	hdr := map[string]string{"X-CSRF-Token": csrf}

	for _, p := range []string{"/pki", "/pki/ca/new", "/pki/ca/local", "/issuers", "/issuers/new", "/issuers/new?preset=caddy", "/certs"} {
		if resp, body := e.do(t, "GET", p, nil, nil); resp.StatusCode != 200 {
			t.Fatalf("GET %s: %d\n%s", p, resp.StatusCode, body)
		}
	}
	site := func(name, host string, extra url.Values) {
		t.Helper()
		f := url.Values{"_csrf": {csrf}, "name": {name}, "hosts": {host}, "upstreams": {up}, "scheme": {"http"}, "enabled": {"on"}}
		for k, v := range extra {
			f[k] = v
		}
		if resp, body := e.do(t, "POST", "/sites", f, nil); resp.StatusCode != 303 {
			t.Fatalf("site %s: %d\n%s", name, resp.StatusCode, body)
		}
	}

	// 1. Imported corporate CA (root + intermediate): sites signed by it verify against our root.
	root := testpki.Root("Corp Root")
	inter := root.Intermediate("Corp Intermediate")
	other := testpki.Root("Other Root")
	// Intermediate not signed by this root → refused.
	resp, body := e.multipart(t, "/pki/ca", csrf, map[string]string{"new": "1", "id": "corp", "name": "Corp"},
		map[string][]byte{"root_cert": root.CertPEM, "root_key": root.KeyPEM,
			"int_cert": other.Intermediate("x").CertPEM, "int_key": other.Intermediate("x").KeyPEM})
	if resp.StatusCode != 422 {
		t.Fatalf("foreign intermediate should be refused: %d\n%s", resp.StatusCode, body)
	}
	resp, body = e.multipart(t, "/pki/ca", csrf, map[string]string{"new": "1", "id": "corp", "name": "Corp", "intermediate_lifetime": "30d"},
		map[string][]byte{"root_cert": root.CertPEM, "root_key": root.KeyPEM, "int_cert": inter.CertPEM, "int_key": inter.KeyPEM})
	if resp.StatusCode != 303 {
		t.Fatalf("import CA: %d\n%s", resp.StatusCode, body)
	}
	site("corp", "corp.home.lan", url.Values{"tls": {"internal"}, "ca_id": {"corp"}})
	leaf, err := e.handshake(t, "corp.home.lan", poolOf(root.CertPEM))
	if err != nil {
		t.Fatalf("corp site does not verify against imported root: %v", err)
	}
	if leaf.Issuer.CommonName != "Corp Intermediate" {
		t.Fatalf("issuer = %q", leaf.Issuer.CommonName)
	}
	_, dl := e.do(t, "GET", "/pki/ca/corp/root.crt", nil, nil)
	if strings.TrimSpace(dl) != strings.TrimSpace(string(root.CertPEM)) {
		t.Fatal("downloaded corp root differs from the imported one")
	}
	if resp, _ := e.do(t, "GET", "/public/ca/corp/root.mobileconfig", nil, nil); resp.StatusCode != 200 {
		t.Fatalf("public corp mobileconfig: %d", resp.StatusCode)
	}
	// Private keys are on disk 0600 and never in the stored config.
	ents, _ := os.ReadDir(e.dir + "/files")
	if len(ents) != 4 {
		t.Fatalf("expected 4 materialized files, got %d", len(ents))
	}
	for _, en := range ents {
		if fi, _ := en.Info(); fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v", en.Name(), fi.Mode())
		}
	}
	vs, _ := e.st.Versions(ctx, 1)
	if strings.Contains(vs[0].Config, "PRIVATE KEY") {
		t.Fatal("private key leaked into stored config")
	}
	// CA in use cannot be deleted.
	if resp, _ := e.do(t, "POST", "/pki/ca/corp/delete", url.Values{"_csrf": {csrf}}, nil); resp.StatusCode == 303 {
		t.Fatal("CA in use was deleted")
	}

	// 2. Uploaded certificate served as is.
	files := other.Leaf(90*24*time.Hour, "files.home.lan")
	resp, body = e.multipart(t, "/certs", csrf, map[string]string{"name": "files"},
		map[string][]byte{"cert": files.CertPEM, "key": root.KeyPEM})
	if resp.StatusCode != 422 {
		t.Fatalf("mismatched key should be refused: %d\n%s", resp.StatusCode, body)
	}
	resp, body = e.multipart(t, "/certs", csrf, map[string]string{"name": "files"},
		map[string][]byte{"cert": files.CertPEM, "key": files.KeyPEM})
	if resp.StatusCode != 303 {
		t.Fatalf("upload cert: %d\n%s", resp.StatusCode, body)
	}
	p, _ := e.st.PKI(ctx)
	if len(p.Certs) != 1 {
		t.Fatal("cert not stored")
	}
	site("files", "files.home.lan", url.Values{"tls": {"custom"}, "cert_id": {p.Certs[0].ID}})
	leaf, err = e.handshake(t, "files.home.lan", poolOf(other.CertPEM))
	if err != nil || leaf.SerialNumber.Cmp(files.Cert.SerialNumber) != 0 {
		t.Fatalf("uploaded cert not served: %v", err)
	}
	// Other sites keep their automated certificates.
	if _, err := e.handshake(t, "corp.home.lan", poolOf(root.CertPEM)); err != nil {
		t.Fatalf("corp site broke after custom cert: %v", err)
	}

	// 3. Wildcard: a subdomain site is served by the *.wild.lan certificate.
	resp, body = e.do(t, "POST", "/certs/wildcards", url.Values{"_csrf": {csrf}, "domain": {"wild.lan"}, "w_tls": {"internal"}, "w_ca_id": {"local"}}, nil)
	if resp.StatusCode != 303 {
		t.Fatalf("wildcard: %d\n%s", resp.StatusCode, body)
	}
	site("a-wild", "a.wild.lan", url.Values{"tls": {"internal"}})
	_, err = e.handshake(t, "a.wild.lan", nil)
	if err == nil {
		t.Fatal("expected verification error without root")
	}
	_, localRoot := e.do(t, "GET", "/pki/root.crt", nil, nil)
	leaf, err = e.handshake(t, "a.wild.lan", poolOf([]byte(localRoot)))
	if err != nil {
		t.Fatalf("wildcard site: %v", err)
	}
	if !contains(leaf.DNSNames, "*.wild.lan") {
		t.Fatalf("expected wildcard SAN, got %v", leaf.DNSNames)
	}

	// 4. ACME server on localhost + issuer check against it.
	resp, body = e.do(t, "POST", "/pki/acme-server", url.Values{"_csrf": {csrf}, "enabled": {"on"}, "host": {"localhost"},
		"ca_id": {"local"}, "lifetime": {"12h"}, "lan_only": {"on"}}, nil)
	if resp.StatusCode != 303 {
		t.Fatalf("acme server: %d\n%s", resp.StatusCode, body)
	}
	dir := fmt.Sprintf("https://localhost:%d/acme/local/directory", e.httpsPort)
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: poolOf([]byte(localRoot))}}}
	var dirBody string
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); { // by the clock: issuing a certificate is slow on a busy machine
		if r, err := hc.Get(dir); err == nil {
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			dirBody = string(b)
			if r.StatusCode == 200 {
				break
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !strings.Contains(dirBody, "newNonce") {
		t.Fatalf("ACME directory: %s", dirBody)
	}
	_, body = e.multipart(t, "/issuers/check", csrf, map[string]string{"new": "1", "id": "self", "directory": dir, "root_ca": "local"}, nil)
	if !strings.Contains(body, "alert-ok") {
		t.Fatalf("issuer check should pass:\n%s", body)
	}
	_, body = e.multipart(t, "/issuers/check", csrf, map[string]string{"new": "1", "id": "self", "directory": dir}, map[string][]byte{"root_file": other.CertPEM})
	if !strings.Contains(body, "alert-warn") {
		t.Fatalf("issuer check with wrong root should warn:\n%s", body)
	}
	resp, body = e.multipart(t, "/issuers", csrf, map[string]string{"new": "1", "id": "self", "name": "This Caddy", "directory": dir, "root_ca": "local"}, nil)
	if resp.StatusCode != 303 {
		t.Fatalf("save issuer: %d\n%s", resp.StatusCode, body)
	}
	// Offline: public issuers refused.
	resp, _ = e.multipart(t, "/issuers", csrf, map[string]string{"new": "1", "id": "le", "name": "LE", "public": "on",
		"directory": "https://acme-v02.api.letsencrypt.org/directory"}, nil)
	if resp.StatusCode != 422 {
		t.Fatalf("public issuer in offline mode: %d", resp.StatusCode)
	}

	// 5. Inventory lists certificates from Caddy's storage, with the site name.
	_, body = e.do(t, "GET", "/certs", nil, nil)
	for _, want := range []string{"corp.home.lan", "*.wild.lan", "files"} {
		if !strings.Contains(body, want) {
			t.Fatalf("certs page lacks %q", want)
		}
	}
	_, body = e.do(t, "GET", "/pki", nil, hdr)
	if !strings.Contains(body, dir) || !strings.Contains(body, "Corp") {
		t.Fatal("pki page lacks directory URL or corp CA")
	}

	// 6. Rollback to before the custom cert keeps everything consistent.
	vs, _ = e.st.Versions(ctx, 50)
	var before int64
	for _, v := range vs {
		if strings.HasPrefix(v.Comment, "upload certificate") {
			before = v.ID - 1
		}
	}
	if before > 0 {
		if resp, _ := e.do(t, "POST", "/history/"+strconv.FormatInt(before, 10)+"/rollback", url.Values{"_csrf": {csrf}}, nil); resp.StatusCode != 303 {
			t.Fatalf("rollback: %d", resp.StatusCode)
		}
		if _, err := e.handshake(t, "corp.home.lan", poolOf(root.CertPEM)); err != nil {
			t.Fatalf("after rollback: %v", err)
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// TestLocalACMEIssuance issues a real certificate over ACME (HTTP-01) from
// Caddy's own acme_server. Needs ports 80/443 and names resolving to
// 127.0.0.1, so it runs only inside a throwaway namespace:
//
//	unshare -rnm sh -c 'mount --bind hosts.test /etc/hosts; ip link set lo up;
//	  PANEL_TEST_STD_PORTS=1 go test -run TestLocalACMEIssuance ./internal/web/'
//
// with hosts.test mapping acme.test and issued.test to 127.0.0.1.
func TestLocalACMEIssuance(t *testing.T) {
	if os.Getenv("PANEL_TEST_STD_PORTS") != "1" {
		t.Skip("PANEL_TEST_STD_PORTS=1 (inside unshare -rnm) required")
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "issued ok")
	}))
	defer backend.Close()
	e := setupWith(t, nil)
	csrf := e.firstRun(t, true)

	if resp, body := e.do(t, "POST", "/pki/acme-server", url.Values{"_csrf": {csrf}, "enabled": {"on"}, "host": {"acme.test"},
		"ca_id": {"local"}, "lifetime": {"24h"}, "challenges": {"http-01"}, "lan_only": {"on"}}, nil); resp.StatusCode != 303 {
		t.Fatalf("acme server: %d\n%s", resp.StatusCode, body)
	}
	dir := "https://acme.test/acme/local/directory"
	if resp, body := e.multipart(t, "/issuers", csrf, map[string]string{"new": "1", "id": "self", "name": "This Caddy",
		"directory": dir, "root_ca": "local", "challenge": "http-01"}, nil); resp.StatusCode != 303 {
		t.Fatalf("issuer: %d\n%s", resp.StatusCode, body)
	}
	f := url.Values{"_csrf": {csrf}, "name": {"issued"}, "hosts": {"issued.test"}, "upstreams": {strings.TrimPrefix(backend.URL, "http://")},
		"scheme": {"http"}, "enabled": {"on"}, "tls": {"local_acme"}, "issuer_local": {"self"}}
	if resp, body := e.do(t, "POST", "/sites", f, nil); resp.StatusCode != 303 {
		t.Fatalf("site: %d\n%s", resp.StatusCode, body)
	}
	_, localRoot := e.do(t, "GET", "/pki/root.crt", nil, nil)
	var leaf *x509.Certificate
	for i := 0; i < 120 && leaf == nil; i++ {
		c, err := tls.Dial("tcp", "127.0.0.1:443", &tls.Config{ServerName: "issued.test", RootCAs: poolOf([]byte(localRoot))})
		if err == nil {
			l := c.ConnectionState().PeerCertificates[0]
			c.Close()
			// Issued through ACME: Caddy stores it under the issuer's directory key.
			if l.NotAfter.Sub(l.NotBefore) > 20*time.Hour {
				leaf = l
				break
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	if leaf == nil {
		running, _, _ := e.caddy.Config(context.Background())
		t.Fatalf("no ACME-issued certificate for issued.test\nconfig: %s", running)
	}
	ents, _ := os.ReadDir(e.dir + "/caddy/certificates")
	var dirs []string
	for _, en := range ents {
		dirs = append(dirs, en.Name())
	}
	if !strings.Contains(strings.Join(dirs, " "), "acme.test") {
		t.Fatalf("expected an acme.test storage folder, got %v", dirs)
	}
	_, body := e.do(t, "GET", "/certs", nil, nil)
	if !strings.Contains(body, "issued.test") {
		t.Fatal("inventory lacks issued.test")
	}
}
