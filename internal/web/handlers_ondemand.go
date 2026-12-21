package web

import (
	"net/http"
	"strings"
)

// tlsAsk answers Caddy's on-demand TLS permission check
// (tls.automation.on_demand.permission, module http): Caddy sends
// GET <endpoint>?domain=<name> and issues only on 200 OK.
//
// Allowed: a host of an enabled site, or one label under a wildcard host
// of an enabled site that has on-demand TLS turned on. Everything else is
// refused, so nobody can make Caddy fetch certificates for random names.
// The endpoint is meant for Caddy on the internal network: requests that
// came through a reverse proxy (X-Forwarded-For) are refused.
func (s *Server) tlsAsk(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Forwarded-For") != "" {
		http.Error(w, "not via proxy", http.StatusForbidden)
		return
	}
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain"))), ".")
	if d == "" || strings.ContainsAny(d, "*/ ") {
		http.Error(w, "bad domain", http.StatusBadRequest)
		return
	}
	sites, err := s.st.Sites(r.Context())
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	for _, site := range sites {
		if !site.Enabled {
			continue
		}
		for _, h := range site.Hosts {
			if h == d {
				_, _ = w.Write([]byte("ok"))
				return
			}
			if suffix, ok := strings.CutPrefix(h, "*."); ok && site.Opts.OnDemandTLS {
				if label, ok := strings.CutSuffix(d, "."+suffix); ok && label != "" && !strings.Contains(label, ".") {
					_, _ = w.Write([]byte("ok"))
					return
				}
			}
		}
	}
	http.Error(w, "unknown domain", http.StatusNotFound)
}
