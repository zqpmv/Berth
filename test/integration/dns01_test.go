//go:build integration

package integration

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	bindAddr = "10.89.77.30:53"
	tsigKey  = "aW50ZWdyYXRpb24tdGVzdC10c2lnLWtleS0wMTIzNDU=" // test-only, see compose/dns01-named.conf
)

// A wildcard certificate over DNS-01: the panel hands Caddy the DNS
// provider's credentials, Caddy publishes the challenge in BIND by dynamic
// update, the ACME server (Pebble) validates it, and Caddy cleans up.
func TestDNS01(t *testing.T) {
	p := newPanel(t, "it.lan", false)
	minica, root := pebbleRoots(t)

	if code, html := p.get("/issuers/new"); code != 200 || !strings.Contains(html, `value="rfc2136"`) {
		t.Fatalf("the panel does not offer the rfc2136 module of this Caddy build (GET /issuers/new: %d)", code)
	}
	p.mustUpload("/issuers", url.Values{"new": {"1"}, "id": {"pebble-dns"}, "name": {"Pebble DNS-01"}, "public": {"on"},
		"directory": {pebbleDir}, "email": {"admin@it.lan"}, "challenge": {"dns-01"}, "key_type": {"p256"},
		"eab_key_id": {pebbleKeyID}, "eab_mac_key": {pebbleMACKey},
		"dns_provider": {"rfc2136"}, "dns_resolvers": {bindAddr},
		"dns_credentials": {"key_name=berth-test\nkey_alg=hmac-sha256\nkey=" + tsigKey + "\nserver=" + bindAddr},
	}, map[string][]byte{"root_file": minica})

	p.site("*.w.dns01.test", "whoami:80", obj{"tls_mode": "public_acme", "issuer_id": "pebble-dns"})

	var cs tls.ConnectionState
	eventually(t, 4*time.Minute, "wildcard certificate from Pebble over DNS-01", func() error {
		c, err := tls.Dial("tcp", "caddy:443", &tls.Config{ServerName: "anything.w.dns01.test", RootCAs: pool(t, root)})
		if err != nil {
			return err
		}
		cs = c.ConnectionState()
		return c.Close()
	})
	leaf := cs.PeerCertificates[0]
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "*.w.dns01.test" || !strings.Contains(leaf.Issuer.CommonName, "Pebble") {
		t.Fatalf("served certificate: names %v, issuer %q", leaf.DNSNames, leaf.Issuer.CommonName)
	}
	fmt.Printf("PASS  %v issued by %q over DNS-01\n", leaf.DNSNames, leaf.Issuer.CommonName)

	// The challenge record must not stay in the zone.
	res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, bindAddr)
	}}
	eventually(t, time.Minute, "challenge record removed from the zone", func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		txt, err := res.LookupTXT(ctx, "_acme-challenge.w.dns01.test")
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil
		}
		return fmt.Errorf("TXT %v, err %v", txt, err)
	})
	fmt.Println("PASS  _acme-challenge record cleaned up in BIND")

	// The stored credentials never appear in the panel's pages or history.
	for _, path := range []string{"/issuers/pebble-dns", "/history"} {
		if _, html := p.get(path); strings.Contains(html, tsigKey) {
			t.Errorf("the TSIG key is shown on %s", path)
		}
	}
}
