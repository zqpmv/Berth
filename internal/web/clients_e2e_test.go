package web_test

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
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
	issuedFrom := func(name, page string) tls.Certificate {
		t.Helper()
		// Unescaped as a browser reads the attributes ("+" arrives as &#43;).
		page = html.UnescapeString(page)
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
		// The file for older systems holds the same certificate under the same password.
		old := regexp.MustCompile(`id="p12-legacy-download" download="[^"]+" href="data:application/x-pkcs12;base64,([A-Za-z0-9+/=]+)"`).FindStringSubmatch(page)
		if old == nil {
			t.Fatal("no .p12 for older systems on the page")
		}
		oldRaw, _ := base64.StdEncoding.DecodeString(old[1])
		if _, oldCert, _, err := pkcs12.DecodeChain(oldRaw, pw[1]); err != nil || !oldCert.Equal(cert) || string(oldRaw) == string(raw) {
			t.Fatalf("the .p12 for older systems: %v", err)
		}
		pemBytes, _ := base64.StdEncoding.DecodeString(pemB[1])
		if _, err := tls.X509KeyPair(pemBytes, pemBytes); err != nil {
			t.Fatalf("the PEM download is not a certificate with its key: %v", err)
		}
		return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}
	}
	issue := func(name string) tls.Certificate {
		t.Helper()
		return issuedFrom(name, post("/certs/clients", url.Values{"name": {name}, "days": {"30"}}, 200))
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

	// ---- the same through the REST API ----
	mkToken := func(name, role string) string {
		t.Helper()
		m := newTokenRe.FindStringSubmatch(post("/account/tokens", url.Values{"name": {name}, "role": {role}, "days": {"30"}}, 200))
		if m == nil {
			t.Fatalf("no token %s on the page", name)
		}
		return m[1]
	}
	tok, viewer := mkToken("certs", "admin"), mkToken("look", "viewer")
	if code, _ := e.api(t, "GET", "/api/v1/client-certs", viewer, nil); code != 403 {
		t.Fatalf("a viewer token lists client certificates: %d", code)
	}
	if code, _ := e.api(t, "POST", "/api/v1/client-certs", viewer, map[string]any{"name": "eve"}); code != 403 {
		t.Fatalf("a viewer token issues a client certificate: %d", code)
	}
	if code, out := e.api(t, "POST", "/api/v1/client-certs", tok, map[string]any{"name": "", "days": 30}); code != 422 {
		t.Fatalf("empty name through the API: %d %s", code, out)
	}
	code, out := e.api(t, "POST", "/api/v1/client-certs", tok, map[string]any{"name": "dave", "days": 30})
	if code != 201 {
		t.Fatalf("issue through the API: %d %s", code, out)
	}
	var issued struct {
		Certificate struct {
			ID     int64  `json:"id"`
			Status string `json:"status"`
		} `json:"certificate"`
		CertPEM, KeyPEM, CAPEM string
		Password               string `json:"p12_password"`
		P12                    string `json:"p12"`
		P12Legacy              string `json:"p12_legacy"`
	}
	var flat map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &issued); err != nil {
		t.Fatal(err)
	}
	json.Unmarshal([]byte(out), &flat)
	json.Unmarshal(flat["cert_pem"], &issued.CertPEM)
	json.Unmarshal(flat["key_pem"], &issued.KeyPEM)
	json.Unmarshal(flat["ca_pem"], &issued.CAPEM)
	dave, err := tls.X509KeyPair([]byte(issued.CertPEM), []byte(issued.KeyPEM))
	if err != nil || issued.Certificate.Status != "valid" || !strings.Contains(issued.CAPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("API answer: %v, status %q", err, issued.Certificate.Status)
	}
	for _, f := range []string{issued.P12, issued.P12Legacy} {
		raw, _ := base64.StdEncoding.DecodeString(f)
		if _, c, _, err := pkcs12.DecodeChain(raw, issued.Password); err != nil || c.Subject.CommonName != "dave" {
			t.Fatalf("a .p12 from the API does not open: %v", err)
		}
	}
	mustOpen("dave, issued through the API", &dave)
	if code, out := e.api(t, "GET", "/api/v1/client-certs", tok, nil); code != 200 || !strings.Contains(out, `"name": "dave"`) || strings.Contains(out, "PRIVATE") || strings.Contains(out, "BEGIN") {
		t.Fatalf("API list: %d %s", code, out)
	}
	daveURL := fmt.Sprintf("/api/v1/client-certs/%d", issued.Certificate.ID)
	if code, _ := e.api(t, "DELETE", daveURL, tok, nil); code != 409 {
		t.Fatalf("deleting a valid certificate through the API: %d, want 409", code)
	}
	if code, out := e.api(t, "POST", daveURL+"/revoke", tok, nil); code != 200 {
		t.Fatalf("revoke through the API: %d %s", code, out)
	}
	mustRefuse("dave, revoked through the API", &dave)
	mustOpen("carol after dave's revocation", &carol)
	if code, _ := e.api(t, "DELETE", daveURL, tok, nil); code != 200 {
		t.Fatalf("deleting a revoked certificate through the API: %d", code)
	}
	if code, _ := e.api(t, "POST", daveURL+"/revoke", tok, nil); code != 404 {
		t.Fatalf("revoking a deleted certificate: %d, want 404", code)
	}

	// ---- replacing the authority revokes everything it signed ----
	_, oldCA := e.do(t, "GET", "/certs/clients/ca.pem", nil, nil)
	post("/certs/clients/ca/rotate", url.Values{"confirm": {"rotate"}}, 422)
	mustOpen("carol after a rotation that was not confirmed", &carol)
	if code, _ := e.api(t, "POST", "/api/v1/client-certs/ca/rotate", tok, map[string]any{"confirm": "yes"}); code != 422 {
		t.Fatalf("API rotation without the confirmation word: %d", code)
	}
	post("/certs/clients/ca/rotate", url.Values{"confirm": {"ROTATE"}}, 303)
	_, newCA := e.do(t, "GET", "/certs/clients/ca.pem", nil, nil)
	if newCA == oldCA || !strings.Contains(newCA, "BEGIN CERTIFICATE") {
		t.Fatal("the authority did not change")
	}
	mustRefuse("carol after the authority was replaced", &carol)
	list, _ := e.st.ClientCerts(ctx)
	for _, c := range list {
		if c.RevokedAt == nil {
			t.Fatalf("%s is not marked revoked after the rotation", c.Name)
		}
	}
	erin := issue("erin")
	mustOpen("erin, issued by the new authority", &erin)
	mustRefuse("carol after erin was issued", &carol)
	// And through the API.
	code, out = e.api(t, "POST", "/api/v1/client-certs/ca/rotate", tok, map[string]any{"confirm": "ROTATE"})
	if code != 200 || !strings.Contains(out, `"revoked": 1`) {
		t.Fatalf("API rotation: %d %s", code, out)
	}
	mustRefuse("erin after the API rotation", &erin)

	// ---- a planned replacement keeps the issued certificates working ----
	frank := issue("frank")
	_, caBefore := e.do(t, "GET", "/certs/clients/ca.pem", nil, nil)
	post("/certs/clients/ca/rotate", url.Values{"confirm": {"ROTATE"}, "keep": {"1"}}, 303)
	_, caAfter := e.do(t, "GET", "/certs/clients/ca.pem", nil, nil)
	if caAfter == caBefore {
		t.Fatal("the authority did not change in a planned replacement")
	}
	mustOpen("frank after a replacement that keeps certificates", &frank)
	grace := issue("grace")
	mustOpen("grace, issued by the new authority", &grace)
	mustOpen("frank after grace was issued", &frank)
	if _, page := e.do(t, "GET", "/certs/clients", nil, nil); !strings.Contains(page, `id="old-cas"`) {
		t.Fatal("the page does not say an earlier authority is still trusted")
	}
	// Twice in a row, through the API: both earlier authorities stay trusted.
	code, out = e.api(t, "POST", "/api/v1/client-certs/ca/rotate", tok, map[string]any{"confirm": "ROTATE", "keep_issued": true})
	if code != 200 || !strings.Contains(out, `"revoked": 0`) {
		t.Fatalf("API rotation that keeps certificates: %d %s", code, out)
	}
	mustOpen("frank after two replacements", &frank)
	mustOpen("grace after the second replacement", &grace)
	if ca, _ := e.st.ClientCA(ctx); len(ca.Previous) != 2 {
		t.Fatalf("%d earlier authorities are kept, want 2", len(ca.Previous))
	}
	// A kept certificate can still be revoked, and its authority is dropped
	// at the next replacement because nothing it signed works any more.
	list, _ = e.st.ClientCerts(ctx)
	for _, c := range list {
		if c.Name == "frank" {
			post(fmt.Sprintf("/certs/clients/%d/revoke", c.ID), url.Values{}, 303)
		}
	}
	mustRefuse("frank, revoked after the replacements", &frank)
	mustOpen("grace after frank's revocation", &grace)
	post("/certs/clients/ca/rotate", url.Values{"confirm": {"ROTATE"}, "keep": {"1"}}, 303)
	mustOpen("grace after the third replacement", &grace)
	if ca, _ := e.st.ClientCA(ctx); len(ca.Previous) != 1 {
		t.Fatalf("%d earlier authorities are kept, want 1 (frank's is no longer needed)", len(ca.Previous))
	}
	// The replacement that revokes forgets the earlier authorities too.
	post("/certs/clients/ca/rotate", url.Values{"confirm": {"ROTATE"}}, 303)
	mustRefuse("grace after the replacement that revokes", &grace)
	if ca, _ := e.st.ClientCA(ctx); len(ca.Previous) != 0 {
		t.Fatalf("%d earlier authorities are kept after everything was revoked", len(ca.Previous))
	}

	// ---- reissuing: a new certificate for the same name, the old one revoked ----
	idOf := func(name string) int64 {
		t.Helper()
		list, _ := e.st.ClientCerts(ctx)
		for _, c := range list {
			if c.Name == name && c.RevokedAt == nil {
				return c.ID
			}
		}
		t.Fatalf("no valid certificate named %s", name)
		return 0
	}
	heidi := issue("heidi")
	mustOpen("heidi", &heidi)
	heidiID := idOf("heidi")
	heidi2 := issuedFrom("heidi", post(fmt.Sprintf("/certs/clients/%d/reissue", heidiID), url.Values{}, 200))
	mustRefuse("heidi's replaced certificate", &heidi)
	mustOpen("heidi's reissued certificate", &heidi2)
	if d := heidi2.Leaf.NotAfter.Sub(heidi2.Leaf.NotBefore); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("the reissued certificate is valid for %v, want the 30 days of the original", d)
	}
	// A revoked certificate is not reissued.
	post(fmt.Sprintf("/certs/clients/%d/reissue", heidiID), url.Values{}, 422)
	if code, _ := e.api(t, "POST", fmt.Sprintf("/api/v1/client-certs/%d/reissue", heidiID), tok, nil); code != 409 {
		t.Fatalf("reissuing a revoked certificate through the API: %d, want 409", code)
	}

	// ---- a certificate about to expire is pointed out and reissued through the API ----
	if _, page := e.do(t, "GET", "/certs/clients", nil, nil); strings.Contains(page, `id="clients-soon"`) {
		t.Fatal("a warning about expiring certificates with none expiring")
	}
	ivan := issuedFrom("ivan", post("/certs/clients", url.Values{"name": {"ivan"}, "days": {"7"}}, 200))
	if _, page := e.do(t, "GET", "/certs/clients", nil, nil); !strings.Contains(page, `id="clients-soon"`) {
		t.Fatal("no warning on the page about a certificate that expires in a week")
	}
	if _, page := e.do(t, "GET", "/", nil, nil); !strings.Contains(page, `id="client-soon"`) || !strings.Contains(page, ">ivan<") {
		t.Fatal("the overview does not name the expiring client certificate")
	}
	code, out = e.api(t, "GET", "/api/v1/client-certs", tok, nil)
	if code != 200 || strings.Count(out, `"expires_soon": true`) != 1 {
		t.Fatalf("API list, want one certificate expiring soon: %d %s", code, out)
	}
	code, out = e.api(t, "POST", fmt.Sprintf("/api/v1/client-certs/%d/reissue", idOf("ivan")), tok, nil)
	if code != 201 {
		t.Fatalf("API reissue: %d %s", code, out)
	}
	flat = nil
	json.Unmarshal([]byte(out), &flat)
	var certPEM, keyPEM string
	json.Unmarshal(flat["cert_pem"], &certPEM)
	json.Unmarshal(flat["key_pem"], &keyPEM)
	ivan2, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatalf("API reissue answer: %v", err)
	}
	mustRefuse("ivan's replaced certificate", &ivan)
	mustOpen("ivan's reissued certificate", &ivan2)
	mustOpen("heidi after ivan's reissue", &heidi2)
}
