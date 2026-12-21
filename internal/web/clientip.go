package web

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// proxyHosts resolves the host names of trusted proxies (the Caddy
// container) and remembers the answer for a short time. A failed lookup
// keeps the last known addresses.
type proxyHosts struct {
	names  []string
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)

	mu    sync.Mutex
	addrs map[netip.Addr]bool
	at    time.Time
}

const proxyHostsTTL = 30 * time.Second

func newProxyHosts(names []string) *proxyHosts {
	return &proxyHosts{names: names, lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}}
}

func (p *proxyHosts) contains(a netip.Addr) bool {
	if len(p.names) == 0 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.addrs == nil || time.Since(p.at) > proxyHostsTTL {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		found := map[netip.Addr]bool{}
		for _, n := range p.names {
			ips, err := p.lookup(ctx, n)
			if err != nil {
				continue
			}
			for _, ip := range ips {
				found[ip.Unmap()] = true
			}
		}
		if len(found) > 0 || p.addrs == nil {
			p.addrs = found
		}
		p.at = time.Now()
	}
	return p.addrs[a.Unmap()]
}

// clientIP uses X-Forwarded-For only when the direct peer is a trusted proxy
// (Caddy). The right-most address that is not itself a trusted proxy wins;
// when every address is trusted (a client inside a trusted range), the
// left-most one is the client — never the proxy, or every user behind it
// would share one address in the login limiter and the audit log.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !s.trusted(peer) {
		return host
	}
	client := host
	parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			break
		}
		client = a.Unmap().String()
		if !s.trusted(a) {
			break
		}
	}
	return client
}

func (s *Server) trusted(a netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxy {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return s.proxyHosts.contains(a)
}
