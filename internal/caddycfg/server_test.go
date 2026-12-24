package caddycfg

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/zqpmv/Berth/internal/model"
	"github.com/zqpmv/Berth/internal/testpki"
)

type jmap = map[string]any

func parseJSON(t *testing.T, b []byte) jmap {
	t.Helper()
	var m jmap
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("json: %v\n%s", err, b)
	}
	return m
}

func dig(m any, keys ...string) any {
	for _, k := range keys {
		mm, ok := m.(jmap)
		if !ok {
			return nil
		}
		m = mm[k]
	}
	return m
}

// serverByPort finds the server listening on port (any bind address).
func serverByPort(cfg jmap, port string) jmap {
	srvs, _ := dig(cfg, "apps", "http", "servers").(jmap)
	for _, v := range srvs {
		s := v.(jmap)
		for _, l := range s["listen"].([]any) {
			if strings.HasSuffix(l.(string), ":"+port) {
				return s
			}
		}
	}
	return nil
}

// renameLogs replaces logger names (log0 → ours) everywhere in v.
func renameLogs(v any, from, to string) any {
	b, _ := json.Marshal(v)
	s := strings.ReplaceAll(string(b), `"`+from+`"`, `"`+to+`"`)
	s = strings.ReplaceAll(s, "http.log.access."+from+`"`, "http.log.access."+to+`"`)
	var out any
	json.Unmarshal([]byte(s), &out)
	return out
}

func sortedStrings(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		out = append(out, x.(string))
	}
	sort.Strings(out)
	return out
}

func eq(t *testing.T, what string, got, want any) {
	t.Helper()
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	var gv, wv any
	json.Unmarshal(g, &gv)
	json.Unmarshal(w, &wv)
	if !reflect.DeepEqual(gv, wv) {
		t.Errorf("%s:\n panel: %s\n caddy: %s", what, g, w)
	}
}

var serverKeys = []string{"listen", "listener_wrappers", "read_timeout", "read_header_timeout", "write_timeout",
	"idle_timeout", "keepalive_interval", "keepalive_idle", "keepalive_count", "max_header_bytes",
	"enable_full_duplex", "strict_sni_host", "trusted_proxies", "client_ip_headers", "trusted_proxies_strict",
	"trusted_proxies_unix", "protocols", "allow_0rtt", "automatic_https"}

func serverCases() map[string]model.ServerOptions {
	full := model.ServerOptions{
		Debug: true, GracePeriod: "10s", ShutdownDelay: "5s", StorageCleanInterval: "24h",
		DefaultBind: []string{"0.0.0.0", "::"},
		AutoHTTPS:   "disable_redirects",
		DefaultLog:  model.NamedLog{Output: "stderr", Format: "console", Level: "INFO"},
		Logs: []model.NamedLog{{Name: "errlog", Output: "file", File: "errors.log",
			Roll: model.LogRoll{SizeMB: 10, Keep: 5, KeepDays: 30}, Format: "json", Level: "WARN",
			Incl: []string{"http"}, Excl: []string{"http.log.access"}}},
		Metrics: true, MetricsPerHost: true, MetricsCatchall: true, MetricsOTLP: true,
		RenewInterval: "30m", OCSPInterval: "2h", OCSPStaplingOff: true, RenewalWindowRatio: "0.5",
		KeyType: "p256", CertLifetime: "72h", TLSResolvers: []string{"1.1.1.1", "9.9.9.9"},
		PreferredRootCN: []string{"ISRG Root X1"}, ECH: []string{"ech.home.lan"},
		HTTPS: model.ServerConf{ProxyProtocol: true, ProxyProtocolTimeout: "2s",
			ProxyProtocolAllow: []string{"10.0.0.0/8"}, ProxyProtocolPolicy: "skip",
			ReadBody: "10s", ReadHeader: "5s", Write: "30s", Idle: "2m",
			KeepaliveInterval: "30s", KeepaliveIdle: "1m", KeepaliveCount: 5,
			TrustedProxies: []string{"private_ranges", "100.64.0.0/10"}, TrustedStrict: true, TrustedUnix: true,
			ClientIPHeaders: []string{"X-Forwarded-For", "X-Real-IP"}, MaxHeaderSize: "1MB",
			Protocols: []string{"h1", "h2", "h3"}, StrictSNIHost: "on", ZeroRTTOff: true,
			EnableFullDuplex: true},
		HTTP: model.ServerConf{ProxyProtocol: true, ReadHeader: "3s", MaxHeaderSize: "512KiB", Protocols: []string{"h1", "h2c"}},
	}
	return map[string]model.ServerOptions{
		"empty":          {},
		"full":           full,
		"auto_https_off": {AutoHTTPS: "off"},
		"ignore_loaded":  {AutoHTTPS: "ignore_loaded_certs", Metrics: true},
		"disable_certs":  {AutoHTTPS: "disable_certs", PreferredSmallest: true, MetricsPerHost: true},
		"strict_off":     {HTTPS: model.ServerConf{StrictSNIHost: "insecure_off", LogCredentials: true, Trace: true}},
	}
}

func TestServerMatchesCaddyfile(t *testing.T) {
	bin := caddyBin(t)
	for name, o := range serverCases() {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := o.Validate(); err != nil {
				t.Fatal(err)
			}
			st := model.DefaultSettings()
			st.ACMEEmail = "admin@example.com"
			st.Server = o
			a := site("app", "app.home.lan")
			a.TLSMode = model.TLSInternal
			a.Opts.Log = model.SiteLog{Enabled: true, Roll: model.LogRoll{SizeMB: 50, Keep: 3},
				Filters: []model.LogFilter{
					{Field: "request>headers>Authorization", Op: "delete"},
					{Field: "request>remote_ip", Op: "ip_mask", Value: "16 32"},
					{Field: "request>uri", Op: "query_delete", Value: "token"},
					{Field: "request>uri", Op: "query_delete", Value: "key"},
					{Field: "request>headers>Cookie", Op: "cookie_delete", Value: "session"},
					{Field: "request>host", Op: "replace", Value: "x y"},
					{Field: "request>headers>X-Api", Op: "hash"},
				},
				SkipPaths: []string{"/health", "/metrics"}}
			pub := site("blog", "blog.example.com")
			pub.TLSMode = model.TLSPublicACME
			ours, err := Build(model.Desired{Settings: st, Sites: []model.Site{a, pub}, LogDir: dir})
			if err != nil {
				t.Fatal(err)
			}
			validate(t, bin, ours)

			cf := ServerCaddyfile(o, 80, 443, dir) +
				"app.home.lan {\n\ttls internal\n" + indent(SiteLogCaddyfile(a, dir), "\t") + "\treverse_proxy app:3000\n}\n" +
				"blog.example.com {\n\treverse_proxy blog:3000\n}\n"
			theirsB, err := adaptCLI(t, bin, cf)
			if err != nil {
				t.Fatalf("%v\n%s", err, cf)
			}
			our, their := parseJSON(t, ours), parseJSON(t, theirsB)
			their = renameLogs(their, "log0", AccessLogger("app")).(jmap)

			for _, k := range []string{"grace_period", "shutdown_delay", "metrics"} {
				eq(t, "http."+k, dig(our, "apps", "http", k), dig(their, "apps", "http", k))
			}
			for _, port := range []string{"443", "80"} {
				os, ts := serverByPort(our, port), serverByPort(their, port)
				if ts == nil {
					if port == "80" && o.AutoHTTPS == "" {
						continue // no Caddyfile site on :80 without auto_https's redirect server
					}
					continue
				}
				for _, k := range serverKeys {
					want := ts[k]
					if k == "automatic_https" && port == "80" {
						continue // only the HTTPS server carries it in the panel
					}
					eq(t, port+"."+k, os[k], want)
				}
				if port == "443" {
					ol, tl := dig(os, "logs").(jmap), dig(ts, "logs").(jmap)
					delete(ol, "skip_unmapped_hosts")
					delete(tl, "skip_hosts")
					eq(t, "443.logs", ol, tl)
				}
			}
			// Logging: the site log, named logs and the default logger.
			eq(t, "site log", dig(our, "logging", "logs", AccessLogger("app")), dig(their, "logging", "logs", AccessLogger("app")))
			for _, l := range o.Logs {
				ol := dig(our, "logging", "logs", l.Name).(jmap)
				eq(t, "log "+l.Name, ol, dig(their, "logging", "logs", l.Name))
			}
			od, td := dig(our, "logging", "logs", "default").(jmap), dig(their, "logging", "logs", "default").(jmap)
			eq(t, "default.exclude", sortedStrings(od["exclude"]), sortedStrings(td["exclude"]))
			delete(od, "exclude")
			delete(td, "exclude")
			eq(t, "default", od, td)
			if dig(our, "logging", "logs", PanelLogger) == nil {
				t.Error("panel log missing")
			}
			// TLS app.
			for _, k := range []string{"disable_ocsp_stapling", "resolvers", "encrypted_client_hello"} {
				eq(t, "tls."+k, dig(our, "apps", "tls", k), dig(their, "apps", "tls", k))
			}
			for _, k := range []string{"ocsp_interval", "renew_interval", "storage_clean_interval"} {
				eq(t, "tls.automation."+k, dig(our, "apps", "tls", "automation", k), dig(their, "apps", "tls", "automation", k))
			}
			ourPol := policyFor(our, "blog.example.com")
			theirPol := policyFor(their, "")
			for _, k := range []string{"renewal_window_ratio", "key_type", "disable_ocsp_stapling"} {
				eq(t, "policy."+k, ourPol[k], theirPol[k])
			}
			if ti, ok := theirPol["issuers"].([]any); ok {
				oi := ourPol["issuers"].([]any)[0].(jmap)
				for _, k := range []string{"certificate_lifetime", "preferred_chains"} {
					eq(t, "issuer."+k, oi[k], ti[0].(jmap)[k])
				}
			}
			// log_skip route.
			want := findLogSkip(their)
			eq(t, "log_skip", findLogSkip(our), want)
		})
	}
}

func policyFor(cfg jmap, subject string) jmap {
	pols, _ := dig(cfg, "apps", "tls", "automation", "policies").([]any)
	for _, p := range pols {
		pm := p.(jmap)
		subs := sortedStrings(pm["subjects"])
		if (subject == "" && len(subs) == 0) || (len(subs) > 0 && subs[0] == subject) {
			return pm
		}
	}
	return jmap{}
}

func findLogSkip(cfg jmap) any {
	var found any
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case jmap:
			if h, ok := x["handle"].([]any); ok && len(h) == 1 {
				if hm, ok := h[0].(jmap); ok && hm["handler"] == "vars" && hm["log_skip"] == true {
					found = x["match"]
				}
			}
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(cfg)
	return found
}

func TestServerOptionsValidate(t *testing.T) {
	bad := []model.ServerOptions{
		{GracePeriod: "soon"},
		{Order: []string{"foo; rm"}},
		{AutoHTTPS: "maybe"},
		{RenewalWindowRatio: "2"},
		{Logs: []model.NamedLog{{Name: "x", Output: "file", File: "../etc/passwd"}}},
		{Logs: []model.NamedLog{{Name: "x", Output: "file", File: "caddy.log"}}},
		{Logs: []model.NamedLog{{Name: "x", Output: "file", File: "access-abc.log"}}},
		{Logs: []model.NamedLog{{Name: "default"}}},
		{HTTPS: model.ServerConf{TrustedProxies: []string{"evil"}}},
		{HTTPS: model.ServerConf{Protocols: []string{"h4"}}},
		{DefaultSNI: "bad host"},
		{Logs: []model.NamedLog{{Name: "x", Incl: []string{"http.handlers"}, Excl: []string{"tls"}}}},
	}
	for i, o := range bad {
		if err := o.Validate(); err == nil {
			t.Errorf("case %d accepted: %+v", i, o)
		}
	}
	badLog := []model.SiteLog{
		{Filters: []model.LogFilter{{Field: "request>uri", Op: "delete"}, {Field: "request>uri", Op: "hash"}}},
		{Filters: []model.LogFilter{{Field: "a b", Op: "delete"}}},
		{Filters: []model.LogFilter{{Field: "request>remote_ip", Op: "ip_mask", Value: "40"}}},
		{SkipPaths: []string{"health"}},
	}
	for i, l := range badLog {
		if err := l.Validate(); err == nil {
			t.Errorf("site log %d accepted", i)
		}
	}
}

func TestLogNeedsDir(t *testing.T) {
	a := site("app", "app.home.lan")
	a.Opts.Log.Enabled = true
	if _, err := Build(model.Desired{Settings: model.DefaultSettings(), Sites: []model.Site{a}}); err == nil {
		t.Fatal("site log without a log directory accepted")
	}
}

// Caddy obtains a certificate for every ECH public name on its own. The name
// needs an automation policy of ours, otherwise Caddy falls back to the
// public ACME CAs — which offline mode promises never to contact.
func TestECHPublicNameUsesDefaultSource(t *testing.T) {
	st := model.DefaultSettings()
	st.Offline = true
	st.Server.ECH = []string{"ech.home.lan"}
	s := site("app", "app.home.lan")
	s.TLSMode = model.TLSInternal
	out, err := Build(model.Desired{Settings: st, Sites: []model.Site{s}})
	if err != nil {
		t.Fatal(err)
	}
	var pol jmap
	pols, _ := dig(parseJSON(t, out), "apps", "tls", "automation", "policies").([]any)
	for _, p := range pols {
		if slices.Contains(sortedStrings(p.(jmap)["subjects"]), "ech.home.lan") {
			pol = p.(jmap)
		}
	}
	if pol == nil {
		t.Fatalf("no automation policy covers the ECH public name:\n%s", out)
	}
	issuers, _ := pol["issuers"].([]any)
	if len(issuers) != 1 || dig(issuers[0], "module") != "internal" {
		t.Fatalf("ECH public name is not issued by the local CA: %v", pol["issuers"])
	}
}

// ECH is published through the DNS provider of a DNS-01 certificate source:
// the provider and its credentials go to the tls app, and the stored copy
// of the config does not show the token.
func TestECHPublication(t *testing.T) {
	d := cases()["dns01_ech"]
	out, err := Build(d)
	if err != nil {
		t.Fatal(err)
	}
	dns, _ := dig(parseJSON(t, out), "apps", "tls", "dns").(jmap)
	if dns["name"] != "cloudflare" || dns["api_token"] != "Zx9kQ2mN7pR4tV8wY1aB3cD5eF6gH0jK2lM4nP6q" {
		t.Fatalf("tls.dns = %v", dns)
	}
	// No ECH DNS source: no global DNS provider.
	plain := cases()["dns01_public"]
	out, _ = Build(plain)
	if dig(parseJSON(t, out), "apps", "tls", "dns") != nil {
		t.Fatal("tls.dns without ECH publication")
	}

	for want, change := range map[string]func(*model.Desired){
		"does not use DNS-01":   func(d *model.Desired) { d.Settings.Server.ECHDNS = "stepca" },
		"is missing":            func(d *model.Desired) { d.Settings.Server.ECHDNS = "gone" },
		"needs an ECH public":   func(d *model.Desired) { d.Settings.Server.ECH = nil },
		"offline mode forbids":  func(d *model.Desired) { d.Settings.Offline = true; d.Sites = nil },
		"stored secret is miss": func(d *model.Desired) { d.Secrets = nil; d.Sites = nil },
	} {
		d := cases()["dns01_ech"]
		change(&d)
		if _, err := Build(d); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
	if cf := ServerCaddyfile(d.Settings.Server, 80, 443, ""); !strings.Contains(cf, "ech ech.example.com") || !strings.Contains(cf, "certificate source cf") {
		t.Errorf("Caddyfile view:\n%s", cf)
	}
}

// A site's handshake options become its own TLS connection policy, matched
// by the site's names, in front of the catch-all policy.
func TestSiteTLSPolicies(t *testing.T) {
	d := cases()["site_tls"]
	out, err := Build(d)
	if err != nil {
		t.Fatal(err)
	}
	srv := dig(parseJSON(t, out), "apps", "http", "servers", ServerHTTPS).(jmap)
	pols := srv["tls_connection_policies"].([]any)
	if len(pols) != 3 || len(pols[2].(jmap)) != 0 {
		t.Fatalf("want two site policies and the catch-all, got %v", pols)
	}
	// Policies follow the sites, which are ordered by name.
	legacy, vault := pols[0].(jmap), pols[1].(jmap)
	if got := sortedStrings(dig(vault, "match", "sni")); !slices.Equal(got, []string{"*.vault.home.lan", "vault.home.lan"}) {
		t.Fatalf("vault sni = %v", got)
	}
	if vault["protocol_min"] != "tls1.3" || vault["protocol_max"] != nil || dig(vault, "client_authentication", "mode") != "require" ||
		dig(vault, "client_authentication", "ca") != nil || vault["certificate_selection"] != nil {
		t.Fatalf("vault policy = %v", vault)
	}
	// The uploaded certificate and the options share one policy.
	if legacy["protocol_max"] != "tls1.2" || len(legacy["cipher_suites"].([]any)) != 2 || legacy["certificate_selection"] == nil {
		t.Fatalf("legacy policy = %v", legacy)
	}
	// Only the site with an uploaded certificate is taken out of automation.
	if got := sortedStrings(dig(srv, "automatic_https", "skip_certificates")); !slices.Equal(got, []string{"legacy.home.lan"}) {
		t.Fatalf("skip_certificates = %v", got)
	}

	// Verified client certificates: the authorities travel inline as DER.
	root := testpki.Root("Clients Root")
	d = cases()["site_tls"]
	d.Sites[0].Opts.TLS = model.SiteTLS{ClientAuth: "require_and_verify", ClientCAs: string(root.CertPEM)}
	out, err = Build(d)
	if err != nil {
		t.Fatal(err)
	}
	ca := dig(parseJSON(t, out), "apps", "http", "servers", ServerHTTPS, "tls_connection_policies").([]any)[1].(jmap)["client_authentication"].(jmap)
	certs, _ := dig(ca, "ca", "trusted_ca_certs").([]any)
	if ca["mode"] != "require_and_verify" || dig(ca, "ca", "provider") != "inline" || len(certs) != 1 ||
		certs[0] != base64.StdEncoding.EncodeToString(root.Cert.Raw) {
		t.Fatalf("client_authentication = %v", ca)
	}
	if bin := os.Getenv("CADDY_BIN"); bin != "" {
		// Caddy accepts the inline authorities (a config without the
		// imported CA of the golden case, whose files are not on disk).
		one, err := Build(model.Desired{Settings: model.DefaultSettings(), Sites: []model.Site{d.Sites[0]}})
		if err != nil {
			t.Fatal(err)
		}
		validate(t, bin, one)
	}
	if cf := SiteCaddyfile(d.Sites[0], d.Settings, d.PKI); !strings.Contains(cf, "mode require_and_verify") || !strings.Contains(cf, "# Clients Root") {
		t.Errorf("Caddyfile view:\n%s", cf)
	}

	// Protecting a site with client certificates and letting SNI and Host
	// differ do not go together.
	d.Settings.Server.HTTPS.StrictSNIHost = "insecure_off"
	if _, err := Build(d); err == nil || !strings.Contains(err.Error(), "strict_sni_host") {
		t.Errorf("insecure_off with client certificates: %v", err)
	}
	// Plain HTTP has no handshake to configure.
	d = cases()["site_tls"]
	d.Sites[0].TLSMode = model.TLSNone
	if _, err := Build(d); err == nil || !strings.Contains(err.Error(), "need HTTPS") {
		t.Errorf("TLS options on an HTTP site: %v", err)
	}
}

// A site that accepts the certificates issued by the panel trusts the
// panel's client authority and, through the leaf verifier, only the
// certificates in the list: that list is how a revocation takes effect.
func TestPanelClientPolicy(t *testing.T) {
	root := testpki.Root("Berth client CA")
	alice, bob := root.Client("alice"), root.Client("bob")
	site := cases()["site_tls"].Sites[0]
	site.Opts.TLS = model.SiteTLS{ClientAuth: "require_and_verify", PanelClients: true}
	d := model.Desired{Settings: model.DefaultSettings(), Sites: []model.Site{site}}

	if _, err := Build(d); err == nil || !strings.Contains(err.Error(), "none has been issued yet") {
		t.Fatalf("without a client authority: %v", err)
	}
	policy := func(leaves []string) jmap {
		t.Helper()
		d.Clients = model.ClientTrust{CACert: string(root.CertPEM), Leaves: leaves}
		out, err := Build(d)
		if err != nil {
			t.Fatal(err)
		}
		if bin := os.Getenv("CADDY_BIN"); bin != "" {
			validate(t, bin, out)
		}
		return dig(parseJSON(t, out), "apps", "http", "servers", ServerHTTPS, "tls_connection_policies").([]any)[0].(jmap)["client_authentication"].(jmap)
	}
	ca := policy([]string{string(alice.CertPEM), string(bob.CertPEM)})
	certs, _ := dig(ca, "ca", "trusted_ca_certs").([]any)
	if ca["mode"] != "require_and_verify" || len(certs) != 1 || certs[0] != base64.StdEncoding.EncodeToString(root.Cert.Raw) {
		t.Fatalf("client_authentication = %v", ca)
	}
	ver := ca["verifiers"].([]any)[0].(jmap)
	loader := ver["leaf_certs_loaders"].([]any)[0].(jmap)
	if ver["verifier"] != "leaf" || loader["loader"] != "pem" || len(loader["certificates"].([]any)) != 2 {
		t.Fatalf("verifiers = %v", ca["verifiers"])
	}
	// Every certificate revoked: the list is empty, not absent. Without the
	// verifier the authority alone would let the revoked certificates in.
	ca = policy(nil)
	loader = ca["verifiers"].([]any)[0].(jmap)["leaf_certs_loaders"].([]any)[0].(jmap)
	if list, ok := loader["certificates"].([]any); !ok || len(list) != 0 {
		t.Fatalf("empty list = %v", loader["certificates"])
	}
	if cf := SiteCaddyfile(site, d.Settings, d.PKI); !strings.Contains(cf, "verifier leaf") || !strings.Contains(cf, "# Berth client CA") {
		t.Errorf("Caddyfile view:\n%s", cf)
	}
}
