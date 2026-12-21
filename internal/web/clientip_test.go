package web

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"testing"
)

func reqFrom(remote, xff string) *http.Request {
	r, _ := http.NewRequest("GET", "http://panel/", nil)
	r.RemoteAddr = remote
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	return r
}

func TestClientIP(t *testing.T) {
	caddy := netip.MustParseAddr("172.18.0.3")
	hosts := newProxyHosts([]string{"caddy"})
	hosts.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "caddy" {
			return []netip.Addr{caddy}, nil
		}
		return nil, errors.New("no such host")
	}
	// Default setup: only the Caddy container (by name) and loopback are proxies.
	byName := &Server{cfg: Config{TrustedProxy: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, proxyHosts: hosts}
	// Old default: every private range is "a proxy", so LAN clients are too.
	wide := &Server{cfg: Config{TrustedProxy: []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("10.0.0.0/8")}}, proxyHosts: newProxyHosts(nil)}

	for _, c := range []struct {
		name        string
		s           *Server
		remote, xff string
		want        string
	}{
		{"LAN client through Caddy", byName, "172.18.0.3:40000", "192.168.1.50", "192.168.1.50"},
		{"public client through Caddy", byName, "172.18.0.3:40000", "203.0.113.7", "203.0.113.7"},
		{"direct, no header", byName, "172.18.0.1:5555", "", "172.18.0.1"},
		// Another container on the Docker network is not a proxy: its header is ignored,
		// so it cannot get a fresh address per request to dodge the login limiter.
		{"forged by a neighbour container", byName, "172.18.0.9:5555", "198.51.100.1", "172.18.0.9"},
		{"forged, then appended by Caddy", byName, "172.18.0.3:40000", "198.51.100.1, 192.168.1.50", "192.168.1.50"},
		{"garbage header", byName, "172.18.0.3:40000", "not-an-ip", "172.18.0.3"},
		{"IPv4-mapped peer", byName, "[::ffff:172.18.0.3]:40000", "192.168.1.50", "192.168.1.50"},
		// With wide trusted ranges the client is inside them: it must still be
		// reported as itself, not as the proxy (which every LAN user shares).
		{"wide ranges, LAN client", wide, "172.18.0.3:40000", "192.168.1.50", "192.168.1.50"},
		{"wide ranges, chain of proxies", wide, "172.18.0.3:40000", "192.168.1.50, 10.0.0.2", "192.168.1.50"},
		{"wide ranges, public client", wide, "172.18.0.3:40000", "203.0.113.7, 10.0.0.2", "203.0.113.7"},
		{"wide ranges, untrusted peer", wide, "203.0.113.9:1", "192.168.1.50", "203.0.113.9"},
	} {
		if got := c.s.clientIP(reqFrom(c.remote, c.xff)); got != c.want {
			t.Errorf("%s: clientIP = %s, want %s", c.name, got, c.want)
		}
	}
}

// A failed lookup keeps the last known addresses of the proxy.
func TestProxyHostsKeepsLastAnswer(t *testing.T) {
	caddy := netip.MustParseAddr("172.18.0.3")
	fail := false
	calls := 0
	p := newProxyHosts([]string{"caddy"})
	p.lookup = func(context.Context, string) ([]netip.Addr, error) {
		calls++
		if fail {
			return nil, errors.New("dns down")
		}
		return []netip.Addr{caddy}, nil
	}
	if !p.contains(caddy) || p.contains(netip.MustParseAddr("172.18.0.9")) {
		t.Fatal("first lookup")
	}
	if p.contains(caddy); calls != 1 {
		t.Fatalf("answer not cached: %d lookups", calls)
	}
	fail = true
	p.at = p.at.Add(-2 * proxyHostsTTL)
	if !p.contains(caddy) {
		t.Fatal("a failed refresh must keep the last addresses")
	}
	if calls != 2 {
		t.Fatalf("expected a refresh after the TTL, got %d lookups", calls)
	}
	if newProxyHosts(nil).contains(caddy) {
		t.Fatal("no hosts configured: nothing is trusted")
	}
}
