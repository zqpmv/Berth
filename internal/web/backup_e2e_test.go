package web_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (e *env) restore(t *testing.T, csrf string, data []byte, password string) (*http.Response, string) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	w.WriteField("_csrf", csrf)
	w.WriteField("password", password)
	w.WriteField("confirm", "RESTORE")
	fw, _ := w.CreateFormFile("file", "backup.berthbak")
	fw.Write(data)
	w.Close()
	req, _ := http.NewRequest("POST", e.panel.URL+"/backups/restore", &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

// TestBackupRestoreOnAnotherMachine is the stage 6 acceptance check: a
// backup restored on another machine (new database, new Caddy, another
// panel key) brings back the sites and the same root CA.
func TestBackupRestoreOnAnotherMachine(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "restored ok host=%s", r.Host) }))
	defer backend.Close()
	up := strings.TrimPrefix(backend.URL, "http://")
	ctx := context.Background()

	// ---- machine 1 ----
	e1 := setupWith(t, nil)
	csrf := e1.firstRun(t, true)
	if resp, body := e1.do(t, "POST", "/sites", url.Values{"_csrf": {csrf}, "name": {"app"}, "hosts": {"app.home.lan"}, "upstreams": {up}, "scheme": {"http"}, "enabled": {"on"}}, nil); resp.StatusCode != 303 {
		t.Fatalf("site: %d\n%s", resp.StatusCode, body)
	}
	var rootPEM []byte
	var err error
	for i := 0; i < 40 && len(rootPEM) == 0; i++ { // Caddy creates the CA on first use
		e1.handshake1(t, "app.home.lan")
		rootPEM, err = os.ReadFile(filepath.Join(e1.dir, "caddy", "pki", "authorities", "local", "root.crt"))
	}
	if err != nil {
		t.Fatalf("machine 1 root: %v", err)
	}
	pool := poolOf(rootPEM)
	if _, err := e1.handshake(t, "app.home.lan", pool); err != nil {
		t.Fatalf("machine 1 does not chain to its root: %v", err)
	}
	// A second account with 2FA-free password and a secret (OIDC client secret) to carry over.
	e1.do(t, "POST", "/users", url.Values{"_csrf": {csrf}, "username": {"eddie"}, "role": {"editor"}, "password": {"password for eddie"}}, nil)

	// Weak password refused.
	if resp, _ := e1.do(t, "POST", "/backups", url.Values{"_csrf": {csrf}, "password": {"short"}, "download": {"1"}}, nil); resp.StatusCode != 422 {
		t.Fatalf("short backup password: %d", resp.StatusCode)
	}
	const bpw = "backup passphrase 2026"
	resp, data := e1.do(t, "POST", "/backups", url.Values{"_csrf": {csrf}, "password": {bpw}, "download": {"1"}}, nil)
	if resp.StatusCode != 200 || !strings.HasPrefix(data, "BERTHBK1\n") || !strings.Contains(resp.Header.Get("Content-Disposition"), ".berthbak") {
		t.Fatalf("download backup: %d %q", resp.StatusCode, resp.Header.Get("Content-Disposition"))
	}
	if strings.Contains(data, "BEGIN") || strings.Contains(data, "app.home.lan") {
		t.Fatal("backup is not encrypted")
	}
	// Saved copy on the server, listed and downloadable.
	if resp, _ := e1.do(t, "POST", "/backups", url.Values{"_csrf": {csrf}, "password": {bpw}, "download": {"0"}}, nil); resp.StatusCode != 303 {
		t.Fatalf("save backup: %d", resp.StatusCode)
	}
	files, _ := e1.backup.Files()
	if len(files) != 1 {
		t.Fatalf("files: %+v", files)
	}
	if resp, body := e1.do(t, "GET", "/backups/file/"+files[0].Name, nil, nil); resp.StatusCode != 200 || !strings.HasPrefix(body, "BERTHBK1") {
		t.Fatalf("download file: %d", resp.StatusCode)
	}
	if resp, _ := e1.do(t, "GET", "/backups/file/..%2f..%2fetc%2fpasswd", nil, nil); resp.StatusCode == 200 {
		t.Fatal("path traversal")
	}
	// Machine 1 goes away (frees its ports).
	ports := e1.httpsPort
	e1.stopCaddy()

	// ---- machine 2: fresh database, Caddy and secret key ----
	e2 := setupWith(t, nil)
	csrf2 := e2.firstRun(t, true)
	if resp, _ := e2.restore(t, csrf2, []byte(data), "wrong password here"); resp.StatusCode != 422 {
		t.Fatalf("wrong password: %d", resp.StatusCode)
	}
	if resp, _ := e2.restore(t, csrf2, []byte("not a backup"), bpw); resp.StatusCode != 422 {
		t.Fatalf("garbage: %d", resp.StatusCode)
	}
	resp, body := e2.restore(t, csrf2, []byte(data), bpw)
	if resp.StatusCode != 200 || !strings.Contains(body, "login") {
		t.Fatalf("restore: %d\n%s", resp.StatusCode, body)
	}
	// Sessions ended; the restored accounts sign in.
	if resp, _ := e2.do(t, "GET", "/sites", nil, nil); resp.StatusCode != 303 {
		t.Fatal("session survived the restore")
	}
	if resp := e2.login(t, "eddie", "password for eddie"); resp.StatusCode != 303 {
		t.Fatalf("restored user cannot sign in: %d", resp.StatusCode)
	}
	sites, _ := e2.st.Sites(ctx)
	if len(sites) != 1 || sites[0].Hosts[0] != "app.home.lan" {
		t.Fatalf("sites after restore: %+v", sites)
	}
	// The local CA now uses the old machine's keys...
	p, _ := e2.st.PKI(ctx)
	if p.CAs[0].RootCert == "" || p.CAs[0].RootKey == "" {
		t.Fatalf("CA keys not adopted: %+v", p.CAs[0])
	}
	// ...so machine 2's Caddy serves certificates that chain to machine 1's root.
	e2.httpsPort = ports // the restored settings carry machine 1's ports
	if _, err := e2.handshake(t, "app.home.lan", pool); err != nil {
		t.Fatalf("machine 2 does not chain to machine 1's root: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(e2.dir, "caddy", "pki", "authorities", "local", "root.crt")); len(b) > 0 && !bytes.Equal(b, rootPEM) {
		blk, _ := pem.Decode(b)
		c, _ := x509.ParseCertificate(blk.Bytes)
		t.Logf("note: machine 2 storage still has its own generated root %s (unused)", c.Subject)
	}
	// The restore is in the new audit log.
	var n int
	e2.st.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'backup.restore'").Scan(&n)
	if n != 1 {
		t.Fatalf("restore not audited: %d", n)
	}
}

// handshake1 makes one unverified handshake so that Caddy issues a certificate.
func (e *env) handshake1(t *testing.T, host string) {
	c, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", e.httpsPort), &tls.Config{ServerName: host, InsecureSkipVerify: true})
	if err == nil {
		c.Close()
	}
	time.Sleep(250 * time.Millisecond)
}
