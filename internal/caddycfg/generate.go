// Package caddycfg turns the panel model into a complete Caddy JSON config.
// Build is a pure function: same model in, same bytes out (golden-tested).
package caddycfg

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"sort"

	"github.com/zqpmv/Berth/internal/model"
)

type obj = map[string]any

// PrivateRanges are the networks allowed by "LAN only" (same set as Caddy's
// private_ranges shorthand, written out so the JSON is explicit).
var PrivateRanges = []string{
	"192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8", "127.0.0.1/8",
	"fd00::/8", "::1",
}

const (
	ServerHTTPS = "https"
	ServerHTTP  = "http"
	// IDs used with Caddy's /id/ endpoint.
	IDServerHTTPS   = "server-https"
	IDServerHTTP    = "server-http"
	IDRoutePanel    = "route-panel"
	IDRouteRootCA   = "route-root-ca"
	IDRouteACME     = "route-acme-server"
	LocalCAID       = model.LocalCAID
	DefaultFilesDir = "/var/lib/caddy-panel/files"

	LEStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// RouteID returns the @id of a site's route.
func RouteID(siteID string) string { return "route-" + siteID }

// BlobPath is where a blob is materialized (same path in both containers).
func BlobPath(filesDir, id string) string {
	if filesDir == "" {
		filesDir = DefaultFilesDir
	}
	return filesDir + "/" + id + ".pem"
}

// CertTag is the certificate_selection tag of an uploaded certificate.
func CertTag(id string) string { return "cp-" + id }

// policyGroup collects hosts that share one automation policy.
type policyGroup struct {
	choice   model.TLSChoice
	onDemand bool
	subjects []string
}

func (c *builder) policyKey(ch model.TLSChoice) string {
	switch ch.Mode {
	case model.TLSInternal:
		return "internal-" + ch.CAID
	default:
		k := "acme-" + ch.Issuer
		if ch.Issuer == "" {
			k = "acme-letsencrypt"
		}
		if ch.Fallback {
			k += "-fallback"
		}
		return k
	}
}

type builder struct {
	d                   model.Desired
	pki                 model.PKI
	groups              map[string]*policyGroup
	seen                map[string]string
	custom              []model.Site // enabled sites with uploaded certs
	tlsSites            []model.Site // enabled HTTPS sites that need their own TLS connection policy
	clientAuth          bool         // some site asks for client certificates
	usedCert            map[string]bool
	named               map[string]json.RawMessage // named routes from compiled fragments
	httpPort, httpsPort int
}

func (c *builder) addSubjects(ch model.TLSChoice, hosts ...string) {
	c.addPolicySubjects(ch, false, hosts...)
}

func (c *builder) addPolicySubjects(ch model.TLSChoice, onDemand bool, hosts ...string) {
	k := c.policyKey(ch)
	if onDemand {
		k += "-ondemand"
	}
	g := c.groups[k]
	if g == nil {
		g = &policyGroup{choice: ch, onDemand: onDemand}
		c.groups[k] = g
	}
	g.subjects = append(g.subjects, hosts...)
}

func (c *builder) claim(host, owner string) error {
	if other, ok := c.seen[host]; ok {
		return fmt.Errorf("host %s is used by both %s and %s", host, other, owner)
	}
	c.seen[host] = owner
	return nil
}

func (c *builder) wildcardFor(host string) bool {
	for _, w := range c.pki.Wildcards {
		if w.Covers(host) {
			return true
		}
	}
	return false
}

// Build generates the full Caddy JSON for the desired state.
func Build(d model.Desired) ([]byte, error) {
	st := d.Settings
	pki := d.PKI
	if len(pki.CAs) == 0 {
		pki = model.DefaultPKI(st.CAName)
	}
	if err := pki.Validate(); err != nil {
		return nil, err
	}
	c := &builder{d: d, pki: pki, groups: map[string]*policyGroup{}, seen: map[string]string{}, usedCert: map[string]bool{}}
	sites := append([]model.Site(nil), d.Sites...)
	sort.SliceStable(sites, func(i, j int) bool { return sites[i].ID < sites[j].ID })

	var httpsRoutes, httpRoutes []any
	var logged []model.Site
	hostsOf := map[string]map[string]bool{ServerHTTPS: {}, ServerHTTP: {}}
	addSite := func(s model.Site, r obj) error {
		ch := s.ResolveTLS(st, &pki)
		if err := ch.CheckRefs(&pki); err != nil {
			return fmt.Errorf("site %s: %w", s.Name, err)
		}
		srvName := ServerHTTPS
		if ch.Mode == model.TLSNone {
			srvName = ServerHTTP
		}
		for _, h := range s.Hosts {
			hostsOf[srvName][h] = true
		}
		switch ch.Mode {
		case model.TLSNone:
			if s.Opts.TLS.Any() {
				return fmt.Errorf("site %s: TLS versions and client certificates need HTTPS, and the site is served over plain HTTP", s.Name)
			}
			httpRoutes = append(httpRoutes, r)
			return nil
		case model.TLSCustom:
			s.CertID = ch.Cert
			c.custom = append(c.custom, s)
			c.usedCert[ch.Cert] = true
		default:
			s.CertID = ""
		}
		if ch.Mode == model.TLSCustom || s.Opts.TLS.Any() {
			c.tlsSites = append(c.tlsSites, s)
			c.clientAuth = c.clientAuth || s.Opts.TLS.ClientAuth != ""
		}
		switch ch.Mode {
		case model.TLSCustom:
		default:
			var own []string
			for _, h := range s.Hosts {
				if !c.wildcardFor(h) {
					own = append(own, h)
				}
			}
			if len(own) > 0 {
				c.addPolicySubjects(ch, s.Opts.OnDemandTLS, own...)
			}
		}
		httpsRoutes = append(httpsRoutes, r)
		return nil
	}

	for _, s := range sites {
		if !s.Enabled {
			continue
		}
		if err := s.Validate(); err != nil {
			return nil, fmt.Errorf("site %s: %w", s.Name, err)
		}
		for _, h := range s.Hosts {
			if err := c.claim(h, s.Name); err != nil {
				return nil, err
			}
		}
		if err := c.checkCompiled(s); err != nil {
			return nil, err
		}
		if s.Opts.Log.Enabled {
			if d.LogDir == "" {
				return nil, fmt.Errorf("site %s: access logs need a log directory (CADDY_LOG_DIR)", s.Name)
			}
			logged = append(logged, s)
		}
		filled, err := withSecrets(s, d.Secrets)
		if err != nil {
			return nil, err
		}
		if err := addSite(s, siteRoute(filled, d.FilesDir)); err != nil {
			return nil, err
		}
	}

	// The panel itself, LAN-only by default.
	if st.PanelHost != "" && st.PanelUpstream != "" {
		if err := c.claim(st.PanelHost, "panel"); err != nil {
			return nil, fmt.Errorf("panel host: %w", err)
		}
		ps := model.Site{
			ID: "panel", Name: "panel", Hosts: []string{st.PanelHost}, LANOnly: true,
			Upstreams: []model.Upstream{{Dial: st.PanelUpstream, Scheme: model.SchemeHTTP}},
		}
		r := siteRoute(ps, d.FilesDir)
		r["@id"] = IDRoutePanel
		if err := addSite(ps, r); err != nil {
			return nil, err
		}
	}

	// Caddy as an ACME CA for the LAN.
	if as := pki.ACMEServer; as.Enabled {
		if err := c.claim(as.Host, "ACME server"); err != nil {
			return nil, fmt.Errorf("ACME server: %w", err)
		}
		httpsRoutes = append(httpsRoutes, acmeServerRoute(as))
		ca := as.CAID
		if ca == "" {
			ca = LocalCAID
		}
		c.addSubjects(model.TLSChoice{Mode: model.TLSInternal, CAID: ca}, as.Host)
	}

	// Public root-certificate page over plain HTTP, proxied to the panel's
	// unauthenticated /public/ca/ handler.
	if st.RootPublishing && st.RootHost != "" && st.PanelUpstream != "" {
		if err := c.claim(st.RootHost, "root CA page"); err != nil {
			return nil, fmt.Errorf("root CA host: %w", err)
		}
		httpRoutes = append(httpRoutes, obj{
			"@id":   IDRouteRootCA,
			"match": []any{obj{"host": []string{st.RootHost}}},
			"handle": []any{
				obj{"handler": "rewrite", "uri": "/public/ca{http.request.uri.path}"},
				obj{"handler": "reverse_proxy", "upstreams": []any{obj{"dial": st.PanelUpstream}}},
			},
			"terminal": true,
		})
	}

	// Wildcards: a catch-all *.domain route (last, after the specific host
	// routes) makes Caddy manage *.domain; since Caddy 2.10 subdomain sites
	// then use that certificate instead of getting their own.
	for _, w := range pki.Wildcards {
		host := "*." + w.Domain
		if err := c.claim(host, "wildcard"); err != nil {
			return nil, err
		}
		httpsRoutes = append(httpsRoutes, obj{
			"@id":   "route-wildcard-" + w.Domain,
			"match": []any{obj{"host": []string{host}}},
			"handle": []any{obj{
				"handler": "static_response", "status_code": 404, "body": "Unknown site",
			}},
			"terminal": true,
		})
		ch := model.TLSChoice{Mode: w.Mode, CAID: w.CAID, Issuer: w.Issuer}
		if ch.Mode == model.TLSInternal && ch.CAID == "" {
			ch.CAID = LocalCAID
		}
		if st.Offline && ch.NeedsInternet(&pki) {
			return nil, fmt.Errorf("wildcard %s uses a public CA, which is not allowed in offline mode", host)
		}
		c.addSubjects(ch, host)
	}

	httpPort, httpsPort := st.HTTPPort, st.HTTPSPort
	if httpPort == 0 {
		httpPort = 80
	}
	if httpsPort == 0 {
		httpsPort = 443
	}
	c.httpPort, c.httpsPort = httpPort, httpsPort
	if err := st.Server.Validate(); err != nil {
		return nil, fmt.Errorf("server options: %w", err)
	}
	if oc := st.Server.Compiled; oc != nil && len(oc.Handler) > 0 {
		return nil, fmt.Errorf("server options: default error pages may only contain handle_errors")
	}
	if len(st.Server.ErrorPages) > 0 {
		frag := SiteFragment(ServerErrorSite(st.Server), nil, st.Server.Order...)
		sum := sha256.Sum256([]byte(frag))
		if st.Server.Compiled == nil || st.Server.Compiled.Hash != hex.EncodeToString(sum[:]) {
			return nil, fmt.Errorf("default error pages changed since they were checked by Caddy; save the Server page again")
		}
	}
	for _, l := range st.Server.Logs {
		if l.Output == "file" && d.LogDir == "" {
			return nil, fmt.Errorf("log %s: file logs need a log directory (CADDY_LOG_DIR)", l.Name)
		}
	}

	servers := obj{}
	if len(httpsRoutes) > 0 {
		srv := obj{
			"@id":    IDServerHTTPS,
			"listen": []string{fmt.Sprintf(":%d", httpsPort)},
			"routes": httpsRoutes,
		}
		if len(c.tlsSites) > 0 {
			var pols []any
			var skip []string
			for _, s := range c.tlsSites {
				pol, err := sitePolicy(s, c.d.Clients)
				if err != nil {
					return nil, err
				}
				pols = append(pols, pol)
				if s.CertID != "" {
					skip = append(skip, s.Hosts...)
				}
			}
			// The empty policy keeps TLS working for every other host.
			srv["tls_connection_policies"] = append(pols, obj{})
			if len(skip) > 0 {
				srv["automatic_https"] = obj{"skip_certificates": uniqSorted(skip)}
			}
		}
		// A policy is chosen by the SNI of the handshake, a site by the Host
		// header. Caddy refuses requests where the two differ once client
		// certificates are in use (strict_sni_host); switching that off
		// would let anyone reach a protected site through another name.
		if c.clientAuth && st.Server.HTTPS.StrictSNIHost == "insecure_off" {
			return nil, fmt.Errorf("a site asks for client certificates, so strict_sni_host must not be insecure_off (Server page): the protection could be bypassed")
		}
		if len(c.named) > 0 {
			srv["named_routes"] = c.named
		}
		servers[ServerHTTPS] = srv
	}
	if len(httpRoutes) > 0 {
		srv := obj{
			"@id":    IDServerHTTP,
			"listen": []string{fmt.Sprintf(":%d", httpPort)},
			"routes": httpRoutes,
		}
		if len(c.named) > 0 {
			srv["named_routes"] = c.named
		}
		servers[ServerHTTP] = srv
	}

	apps := obj{"pki": c.pkiApp()}
	if len(servers) > 0 {
		httpApp := obj{"http_port": httpPort, "https_port": httpsPort, "servers": servers}
		c.applyServer(httpApp, servers, logged, hostsOf)
		apps["http"] = httpApp
	}
	// Extra names managed by the TLS app use the default certificate source.
	// ECH public names belong here too: Caddy obtains a certificate for each
	// of them by itself, and without a policy it would ask the public ACME
	// CAs, even in offline mode.
	var extra []string
	for _, n := range slices.Concat(st.AutomateNames, st.Server.ECH) {
		if err := model.ValidHost(n); err != nil {
			return nil, fmt.Errorf("automated certificate name %q: %w", n, err)
		}
		if _, served := c.seen[n]; !served && !c.wildcardFor(n) {
			extra = append(extra, n)
		}
	}
	if len(extra) > 0 {
		def := (&model.Site{TLSMode: model.TLSInherit}).ResolveTLS(st, &pki)
		if def.Mode == model.TLSNone || def.Mode == model.TLSCustom {
			def = model.TLSChoice{Mode: model.TLSInternal, CAID: LocalCAID}
		}
		c.addSubjects(def, extra...)
	}
	tlsApp, err := c.tlsApp()
	if err != nil {
		return nil, err
	}
	tlsApp = c.applyTLSGlobals(tlsApp)
	if id := st.Server.ECHDNS; id != "" {
		// Caddy publishes the ECH configs as HTTPS records of every site
		// name through the tls app's DNS provider.
		is := pki.Issuer(id)
		if is == nil || is.Challenge != model.ChallengeDNS {
			return nil, fmt.Errorf("ECH publication: certificate source %q is missing or does not use DNS-01", id)
		}
		if st.Offline && is.Public {
			return nil, fmt.Errorf("ECH publication through %s needs the internet, which offline mode forbids", is.Name)
		}
		prov, err := c.dnsProvider(is)
		if err != nil {
			return nil, err
		}
		if tlsApp == nil {
			tlsApp = obj{}
		}
		tlsApp["dns"] = prov
	}
	if tlsApp != nil {
		apps["tls"] = tlsApp
	}
	if len(st.RawApps) > 0 {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(st.RawApps, &raw); err != nil {
			return nil, fmt.Errorf("raw apps: %w", err)
		}
		for k, v := range raw {
			if _, taken := apps[k]; taken || k == "http" || k == "tls" || k == "pki" {
				return nil, fmt.Errorf("raw apps: %q is generated by the panel", k)
			}
			apps[k] = v
		}
	}

	cfg := obj{
		"admin": obj{
			"listen": orDefault(st.AdminListen, "unix//run/caddy/admin.sock|0660"),
			"config": obj{"persist": true},
		},
		"apps": apps,
	}
	if lg := c.loggingJSON(logged); lg != nil {
		cfg["logging"] = lg
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// checkCompiled makes sure a site's stored handlers were adapted from its
// current fragment (rules, snippets) and collects its named routes.
func (c *builder) checkCompiled(s model.Site) error {
	frag := SiteFragment(s, c.d.Snippets, c.d.Settings.Server.Order...)
	if frag == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(frag))
	if s.Opts.Compiled == nil || s.Opts.Compiled.Hash != hex.EncodeToString(sum[:]) {
		return fmt.Errorf("site %s: its rules changed since they were checked by Caddy; open the site and save it again", s.Name)
	}
	for name, r := range s.Opts.Compiled.NamedRoutes {
		if c.named == nil {
			c.named = map[string]json.RawMessage{}
		}
		if old, ok := c.named[name]; ok && !bytes.Equal(old, r) {
			return fmt.Errorf("named route %s is defined differently by two sites", name)
		}
		c.named[name] = r
	}
	return nil
}

func (c *builder) path(id string) string { return BlobPath(c.d.FilesDir, id) }

func (c *builder) pkiApp() obj {
	cas := obj{}
	for _, ca := range c.pki.CAs {
		o := obj{"install_trust": false}
		name := ca.Name
		if ca.ID == LocalCAID && name == "" {
			name = orDefault(c.d.Settings.CAName, "Berth Local CA")
		}
		if name != "" {
			o["name"] = name
		}
		if ca.RootCN != "" {
			o["root_common_name"] = ca.RootCN
		}
		if ca.IntermediateCN != "" {
			o["intermediate_common_name"] = ca.IntermediateCN
		}
		if ca.IntermediateLifetime != "" {
			o["intermediate_lifetime"] = ca.IntermediateLifetime
		}
		if ca.MaintenanceInterval != "" {
			o["maintenance_interval"] = ca.MaintenanceInterval
		}
		if ca.RenewalWindowRatio > 0 {
			o["renewal_window_ratio"] = ca.RenewalWindowRatio
		}
		if ca.RootCert != "" {
			o["root"] = obj{"certificate": c.path(ca.RootCert), "private_key": c.path(ca.RootKey)}
		}
		if ca.IntermediateCert != "" {
			o["intermediate"] = obj{"certificate": c.path(ca.IntermediateCert), "private_key": c.path(ca.IntermediateKey)}
		}
		cas[ca.ID] = o
	}
	return obj{"certificate_authorities": cas}
}

func (c *builder) secret(id, what string) (string, error) {
	v, ok := c.d.Secrets[id]
	if !ok {
		return "", fmt.Errorf("%s: stored secret is missing, enter it again", what)
	}
	return v, nil
}

// sitePolicy is the TLS connection policy of one site: it applies to the
// handshakes whose SNI is one of the site's host names.
func sitePolicy(s model.Site, trust model.ClientTrust) (obj, error) {
	pol := obj{"match": obj{"sni": uniqSorted(s.Hosts)}}
	if s.CertID != "" {
		pol["certificate_selection"] = obj{"any_tag": []string{CertTag(s.CertID)}}
	}
	t := s.Opts.TLS
	if t.ProtocolMin != "" {
		pol["protocol_min"] = t.ProtocolMin
	}
	if t.ProtocolMax != "" {
		pol["protocol_max"] = t.ProtocolMax
	}
	if len(t.Ciphers) > 0 {
		pol["cipher_suites"] = t.Ciphers
	}
	if len(t.Curves) > 0 {
		pol["curves"] = t.Curves
	}
	if t.ClientAuth != "" {
		ca := obj{"mode": t.ClientAuth}
		cas, err := t.ClientCACerts()
		if err != nil {
			return nil, fmt.Errorf("site %s: %w", s.Name, err)
		}
		if len(cas) > 0 {
			der := make([]string, len(cas))
			for i, c := range cas {
				der[i] = base64.StdEncoding.EncodeToString(c.Raw)
			}
			ca["ca"] = obj{"provider": "inline", "trusted_ca_certs": der}
		}
		if t.PanelClients {
			// The panel's own client CA, narrowed to the certificates that
			// are issued and not revoked: Caddy has no revocation lists, so
			// the leaf verifier is what makes a revocation take effect.
			blk, _ := pem.Decode([]byte(trust.CACert))
			if blk == nil {
				return nil, fmt.Errorf("site %s: it accepts client certificates issued by the panel, and none has been issued yet (Certificates → Client certificates)", s.Name)
			}
			leaves := trust.Leaves
			if leaves == nil {
				leaves = []string{}
			}
			roots := []string{base64.StdEncoding.EncodeToString(blk.Bytes)}
			for _, old := range trust.OldCAs {
				if b, _ := pem.Decode([]byte(old)); b != nil {
					roots = append(roots, base64.StdEncoding.EncodeToString(b.Bytes))
				}
			}
			ca["ca"] = obj{"provider": "inline", "trusted_ca_certs": roots}
			ca["verifiers"] = []obj{{"verifier": "leaf", "leaf_certs_loaders": []obj{{"loader": "pem", "certificates": leaves}}}}
		}
		pol["client_authentication"] = ca
	}
	return pol, nil
}

// dnsProvider is the dns.providers.* module of a DNS-01 issuer with its
// credentials.
func (c *builder) dnsProvider(is *model.Issuer) (obj, error) {
	prov := obj{}
	if is.DNSCredentials != "" {
		raw, err := c.secret(is.DNSCredentials, "issuer "+is.Name+" DNS credentials")
		if err != nil {
			return nil, err
		}
		var params map[string]string
		if err := json.Unmarshal([]byte(raw), &params); err != nil {
			return nil, fmt.Errorf("issuer %s: DNS credentials are not a JSON object", is.Name)
		}
		for k, v := range params {
			prov[k] = v
		}
	}
	prov["name"] = is.DNSProvider
	return prov, nil
}

func (c *builder) acmeIssuer(id string) (obj, string, error) {
	st := c.d.Settings
	if id == "" { // built-in Let's Encrypt
		iss := obj{"module": "acme"}
		if st.ACMEEmail != "" {
			iss["email"] = st.ACMEEmail
		}
		if st.ACMEStaging {
			iss["ca"] = LEStaging
		}
		return iss, "", nil
	}
	is := c.pki.Issuer(id)
	iss := obj{"module": "acme", "ca": is.Directory}
	if is.Email != "" {
		iss["email"] = is.Email
	}
	if is.RootCert != "" {
		iss["trusted_roots_pem_files"] = []string{c.path(is.RootCert)}
	}
	if is.EABKeyID != "" {
		mac, err := c.secret(is.EABMacKey, "issuer "+is.Name+" EAB MAC key")
		if err != nil {
			return nil, "", err
		}
		iss["external_account"] = obj{"key_id": is.EABKeyID, "mac_key": mac}
	}
	disabled := obj{"disabled": true}
	switch is.Challenge {
	case model.ChallengeHTTP:
		iss["challenges"] = obj{"tls-alpn": disabled}
	case model.ChallengeALPN:
		iss["challenges"] = obj{"http": disabled}
	case model.ChallengeDNS:
		prov, err := c.dnsProvider(is)
		if err != nil {
			return nil, "", err
		}
		dns := obj{"provider": prov}
		if len(is.DNSResolvers) > 0 {
			dns["resolvers"] = is.DNSResolvers
		}
		iss["challenges"] = obj{"http": disabled, "tls-alpn": disabled, "dns": dns}
	}
	if len(is.PreferredRootCN) > 0 {
		iss["preferred_chains"] = obj{"root_common_name": is.PreferredRootCN}
	}
	return iss, is.KeyType, nil
}

func (c *builder) tlsApp() (obj, error) {
	keys := make([]string, 0, len(c.groups))
	for k := range c.groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var policies []any
	onDemand := false
	for _, k := range keys {
		g := c.groups[k]
		p := obj{"@id": "policy-" + k, "subjects": uniqSorted(g.subjects)}
		switch g.choice.Mode {
		case model.TLSInternal:
			p["issuers"] = []any{obj{"module": "internal", "ca": g.choice.CAID}}
		default:
			iss, keyType, err := c.acmeIssuer(g.choice.Issuer)
			if err != nil {
				return nil, err
			}
			list := []any{iss}
			if g.choice.Fallback {
				list = append(list, obj{"module": "internal", "ca": LocalCAID})
			}
			p["issuers"] = list
			if keyType != "" {
				p["key_type"] = keyType
			}
		}
		if c.d.Settings.Offline {
			p["disable_ocsp_stapling"] = true
		}
		if g.onDemand {
			p["on_demand"] = true
			onDemand = true
		}
		policies = append(policies, p)
	}
	app := obj{}
	if len(policies) > 0 {
		auto := obj{"policies": policies}
		if onDemand {
			ask := c.d.Settings.OnDemandAsk
			if ask == "" {
				return nil, fmt.Errorf("on-demand TLS needs the panel's ask URL (PANEL_ASK_URL)")
			}
			auto["on_demand"] = obj{"permission": obj{"module": "http", "endpoint": ask}}
		}
		app["automation"] = auto
	}
	var files []any
	for _, cert := range c.pki.Certs {
		if c.usedCert[cert.ID] {
			files = append(files, obj{
				"certificate": c.path(cert.CertBlob),
				"key":         c.path(cert.KeyBlob),
				"tags":        []string{CertTag(cert.ID)},
			})
		}
	}
	certs := obj{}
	if len(files) > 0 {
		certs["load_files"] = files
	}
	if names := uniqSorted(c.d.Settings.AutomateNames); len(names) > 0 {
		certs["automate"] = names
	}
	if len(certs) > 0 {
		app["certificates"] = certs
	}
	if len(app) == 0 {
		return nil, nil
	}
	return app, nil
}

func acmeServerRoute(as model.ACMEServer) obj {
	h := obj{"handler": "acme_server"}
	if as.CAID != "" {
		h["ca"] = as.CAID
	}
	if as.Lifetime != "" {
		h["lifetime"] = as.Lifetime
	}
	if len(as.Resolvers) > 0 {
		h["resolvers"] = as.Resolvers
	}
	if len(as.Challenges) > 0 {
		h["challenges"] = as.Challenges
	}
	pol := obj{}
	if as.AllowWildcard {
		pol["allow_wildcard_names"] = true
	}
	allow := obj{}
	if len(as.AllowDomains) > 0 {
		allow["domains"] = as.AllowDomains
	}
	if len(as.AllowIPRanges) > 0 {
		allow["ip_ranges"] = as.AllowIPRanges
	}
	if len(allow) > 0 {
		pol["allow"] = allow
	}
	if len(as.DenyDomains) > 0 {
		pol["deny"] = obj{"domains": as.DenyDomains}
	}
	if len(pol) > 0 {
		h["policy"] = pol
	}
	var inner []any
	if as.LANOnly {
		inner = append(inner, lanGuard())
	}
	inner = append(inner, obj{"handle": []any{h}})
	return obj{
		"@id":      IDRouteACME,
		"match":    []any{obj{"host": []string{as.Host}}},
		"handle":   []any{obj{"handler": "subroute", "routes": inner}},
		"terminal": true,
	}
}

func lanGuard() obj {
	return obj{
		"match": []any{obj{"not": []any{obj{"remote_ip": obj{"ranges": PrivateRanges}}}}},
		"handle": []any{obj{
			"handler": "static_response", "status_code": 403, "body": "Forbidden: LAN only",
		}},
		"terminal": true,
	}
}

func siteRoute(s model.Site, filesDir string) obj {
	var inner []any
	if l := s.Opts.Log; l.Enabled && len(l.SkipPaths) > 0 {
		inner = append(inner, logSkipRoute(l.SkipPaths))
	}
	if s.LANOnly {
		inner = append(inner, lanGuard())
	}
	if ips := s.Opts.Access.AllowIPs; len(ips) > 0 {
		inner = append(inner, obj{
			"match": []any{obj{"not": []any{obj{"remote_ip": obj{"ranges": expandRanges(ips)}}}}},
			"handle": []any{obj{
				"handler": "static_response", "status_code": 403, "body": "Forbidden",
			}},
			"terminal": true,
		})
	}
	var errRoutes []any
	if c := s.Opts.Compiled; c != nil {
		if len(c.Handler) > 0 {
			inner = append(inner, obj{"handle": []any{c.Handler}})
		}
		if len(c.Errors) > 0 {
			var er []json.RawMessage
			_ = json.Unmarshal(c.Errors, &er) // written by CompileFragment, checked there
			for _, r := range er {
				errRoutes = append(errRoutes, r)
			}
		}
	}
	if len(s.Upstreams) > 0 {
		inner = append(inner, obj{"handle": []any{proxyHandler(s.Upstreams, s.Opts.Proxy, filesDir)}})
	}

	sub := obj{"handler": "subroute", "routes": inner}
	if s.MaintenancePage {
		errRoutes = append(errRoutes, obj{
			"match": []any{obj{"expression": "{http.error.status_code} in [502, 503, 504]"}},
			"handle": []any{obj{
				"handler":     "static_response",
				"status_code": 503,
				"headers":     obj{"Content-Type": []string{"text/html; charset=utf-8"}, "Retry-After": []string{"30"}},
				"body":        maintenanceHTML,
			}},
		})
	}
	if len(errRoutes) > 0 {
		sub["errors"] = obj{"routes": errRoutes}
	}
	return obj{
		"@id":      RouteID(s.ID),
		"match":    []any{obj{"host": uniqSorted(s.Hosts)}},
		"handle":   []any{sub},
		"terminal": true,
	}
}

func uniqSorted(in []string) []string {
	m := map[string]bool{}
	var out []string
	for _, s := range in {
		if !m[s] {
			m[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

const maintenanceHTML = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Maintenance</title><style>body{font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#f6f7f9;color:#1f2328}main{text-align:center;padding:2rem}h1{font-size:1.4rem}</style></head><body><main><h1>Service temporarily unavailable</h1><p>Сервис временно недоступен. Попробуйте позже.</p></main></body></html>`
