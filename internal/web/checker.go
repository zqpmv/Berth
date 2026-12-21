package web

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"sync"
	"time"
)

// Checker probes backend reachability (from the panel, which sits on the
// Caddy network) and the certificate Caddy actually serves for a host.
type Checker struct {
	CaddyTLSAddr string // e.g. caddy:443
	mu           sync.Mutex
	backend      map[string]cached[bool]
	certs        map[string]cached[CertInfo]
}

type cached[T any] struct {
	v  T
	at time.Time
}

// CertInfo is what a TLS handshake against Caddy reveals.
type CertInfo struct {
	OK        bool
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	Error     string
}

// RenewalOverdue reports whether less than 1/6 of the certificate lifetime
// is left. Caddy renews at 1/3 remaining, so this only fires when renewal
// is failing. A fixed "N days" threshold would always fire for the built-in
// CA, whose certificates live 12 hours.
func (c CertInfo) RenewalOverdue() bool {
	if !c.OK {
		return false
	}
	life := c.NotAfter.Sub(c.NotBefore)
	return life > 0 && time.Until(c.NotAfter) < life/6
}

// NewChecker creates a checker.
func NewChecker(caddyTLSAddr string) *Checker {
	return &Checker{CaddyTLSAddr: caddyTLSAddr, backend: map[string]cached[bool]{}, certs: map[string]cached[CertInfo]{}}
}

// BackendUp dials addr with a short timeout (cached for 15s).
func (c *Checker) BackendUp(ctx context.Context, addr string) bool {
	c.mu.Lock()
	if v, ok := c.backend[addr]; ok && time.Since(v.at) < 15*time.Second {
		c.mu.Unlock()
		return v.v
	}
	c.mu.Unlock()
	d := net.Dialer{Timeout: 1500 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", addr)
	up := err == nil
	if up {
		conn.Close()
	}
	c.mu.Lock()
	c.backend[addr] = cached[bool]{up, time.Now()}
	c.mu.Unlock()
	return up
}

// Cert performs a TLS handshake with Caddy using host as SNI (cached 60s).
func (c *Checker) Cert(ctx context.Context, host string) CertInfo {
	if c.CaddyTLSAddr == "" || strings.HasPrefix(host, "*.") {
		return CertInfo{Error: "n/a"}
	}
	c.mu.Lock()
	if v, ok := c.certs[host]; ok && time.Since(v.at) < time.Minute {
		c.mu.Unlock()
		return v.v
	}
	c.mu.Unlock()
	info := CertInfo{}
	d := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", c.CaddyTLSAddr, &tls.Config{ServerName: host, InsecureSkipVerify: true}) //nolint:gosec // inspection only
	if err != nil {
		info.Error = err.Error()
	} else {
		certs := conn.ConnectionState().PeerCertificates
		if len(certs) > 0 {
			leaf := certs[0]
			info.OK = leaf.VerifyHostname(host) == nil
			info.Issuer = leaf.Issuer.CommonName
			info.NotAfter = leaf.NotAfter
			info.NotBefore = leaf.NotBefore
			if !info.OK {
				info.Error = "certificate does not match host"
			}
		}
		conn.Close()
	}
	c.mu.Lock()
	c.certs[host] = cached[CertInfo]{info, time.Now()}
	c.mu.Unlock()
	return info
}

// Forget clears cached results for hosts/addresses after a change.
func (c *Checker) Forget(keys ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range keys {
		delete(c.backend, k)
		delete(c.certs, k)
	}
}
