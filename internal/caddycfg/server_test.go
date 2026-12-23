package caddycfg

import (
	"encoding/json"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/zqpmv/Berth/internal/model"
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
