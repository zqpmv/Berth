//go:build integration

package integration

import (
	"crypto/tls"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	pebbleDir    = "https://pebble:14000/dir"
	pebbleKeyID  = "kid-1"
	pebbleMACKey = "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W"
)

// pebbleRoots returns the CA of Pebble's API certificate and the root that
// signs what Pebble issues (new on every start, served by its management API).
func pebbleRoots(t *testing.T) (minica, issuing []byte) {
	t.Helper()
	minica, err := os.ReadFile("/pebble-minica.pem")
	if err != nil {
		t.Fatal(err)
	}
	c := httpsClient(pool(t, minica))
	eventually(t, time.Minute, "Pebble's root", func() error {
		b, err := fetch(c, "https://pebble:15000/roots/0")
		issuing = []byte(b)
		return err
	})
	return minica, issuing
}

// issuedBy connects and reports the issuer of the certificate served for host.
func issuedBy(host string, roots []byte, t *testing.T) (string, error) {
	c, err := tls.Dial("tcp", "caddy:443", &tls.Config{ServerName: host, RootCAs: pool(t, roots)})
	if err != nil {
		return "", err
	}
	defer c.Close()
	return c.ConnectionState().PeerCertificates[0].Issuer.CommonName, nil
}

// A "public" ACME CA with mandatory External Account Binding: account
// registration with EAB, then issuance over HTTP-01 and over TLS-ALPN-01.
func TestPebbleACME(t *testing.T) {
	p := newPanel(t, "it.lan", false)
	minica, root := pebbleRoots(t)

	issuer := func(id, challenge, mac string) url.Values {
		return url.Values{"new": {"1"}, "id": {id}, "name": {"Pebble " + challenge}, "public": {"on"},
			"directory": {pebbleDir}, "email": {"admin@it.lan"}, "challenge": {challenge}, "key_type": {"p256"},
			"eab_key_id": {pebbleKeyID}, "eab_mac_key": {mac}}
	}
	files := map[string][]byte{"root_file": minica}
	p.mustUpload("/issuers", issuer("pebble-http", "http-01", pebbleMACKey), files)
	p.mustUpload("/issuers", issuer("pebble-alpn", "tls-alpn-01", pebbleMACKey), files)

	for host, id := range map[string]string{"http01.it.lan": "pebble-http", "alpn.it.lan": "pebble-alpn"} {
		p.site(host, "whoami:80", obj{"tls_mode": "public_acme", "issuer_id": id})
	}
	for _, host := range []string{"http01.it.lan", "alpn.it.lan"} {
		var cn string
		eventually(t, 3*time.Minute, "certificate for "+host+" from Pebble", func() (err error) {
			cn, err = issuedBy(host, root, t)
			return err
		})
		if !strings.Contains(cn, "Pebble") {
			t.Fatalf("%s: issued by %q, want Pebble", host, cn)
		}
		out, err := fetch(httpsClient(pool(t, root)), "https://"+host+"/")
		if err != nil || !strings.Contains(out, "Host: "+host) {
			t.Fatalf("%s over HTTPS: %v\n%.200s", host, err, out)
		}
		fmt.Printf("PASS  %s: certificate issued by %q\n", host, cn)
	}

	// The certificates page lists both, with the ACME source as the issuer.
	if code, html := p.get("/certs"); code != 200 || !strings.Contains(html, "http01.it.lan") || !strings.Contains(html, "alpn.it.lan") {
		t.Errorf("certificate inventory does not list the issued certificates (GET /certs: %d)", code)
	}
}
