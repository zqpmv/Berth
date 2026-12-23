package caddycfg

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/zqpmv/Berth/internal/model"
)

// Global options (Server page) and logs. The JSON mirrors what Caddy's own
// Caddyfile adapter produces for the same global options; TestServerMatches
// Caddyfile compares both for every option.

// PanelLogger is the panel-managed logger that writes model.PanelLogName.
const PanelLogger = "cp_panel"

// AccessLogger is the logger name of a site's access log.
func AccessLogger(siteID string) string {
	return "cp_access_" + strings.ReplaceAll(siteID, "-", "_")
}

func writerJSON(output, file string, r model.LogRoll) obj {
	switch output {
	case "", "stderr", "stdout", "discard":
		if output == "" {
			return nil
		}
		return obj{"output": output}
	}
	w := obj{"output": "file", "filename": file}
	if r.Disabled {
		w["roll"] = false
	}
	if r.SizeMB > 0 {
		w["roll_size_mb"] = r.SizeMB
	}
	if r.Keep > 0 {
		w["roll_keep"] = r.Keep
	}
	if r.KeepDays > 0 {
		w["roll_keep_days"] = r.KeepDays
	}
	return w
}

func namedLogJSON(l model.NamedLog, dir string) obj {
	o := obj{}
	if w := writerJSON(l.Output, path.Join(dir, l.File), l.Roll); w != nil {
		o["writer"] = w
	}
	if l.Format != "" {
		o["encoder"] = obj{"format": l.Format}
	}
	if l.Level != "" {
		o["level"] = l.Level
	}
	if len(l.Incl) > 0 {
		o["include"] = l.Incl
	}
	if len(l.Excl) > 0 {
		o["exclude"] = l.Excl
	}
	return o
}

func filterJSON(fs []model.LogFilter) obj {
	fields := obj{}
	for _, f := range fs {
		switch f.Op {
		case "delete", "hash":
			fields[f.Field] = obj{"filter": f.Op}
		case "replace":
			fields[f.Field] = obj{"filter": "replace", "value": f.Value}
		case "ip_mask":
			v4, v6, _ := model.IPMask(f.Value)
			fields[f.Field] = obj{"filter": "ip_mask", "ipv4_cidr": v4, "ipv6_cidr": v6}
		case "query_delete", "cookie_delete":
			kind, key := "query", "parameter"
			if f.Op == "cookie_delete" {
				kind, key = "cookie", "name"
			}
			cur, _ := fields[f.Field].(obj)
			if cur == nil {
				cur = obj{"filter": kind}
			}
			acts, _ := cur["actions"].([]any)
			cur["actions"] = append(acts, obj{"type": "delete", key: f.Value})
			fields[f.Field] = cur
		}
	}
	return fields
}

// siteLogJSON is the logger of a site's access log.
func siteLogJSON(s model.Site, dir string) obj {
	l := s.Opts.Log
	o := obj{
		"writer":  writerJSON("file", path.Join(dir, model.AccessLogName(s.ID)), l.Roll),
		"include": []string{"http.log.access." + AccessLogger(s.ID)},
	}
	format := l.Format
	if format == "" {
		format = "json"
	}
	if len(l.Filters) > 0 {
		o["encoder"] = obj{"format": "filter", "wrap": obj{"format": format}, "fields": filterJSON(l.Filters)}
	} else if l.Format != "" {
		o["encoder"] = obj{"format": l.Format}
	}
	return o
}

// logSkipRoute marks requests to the given paths as not logged (log_skip).
func logSkipRoute(paths []string) obj {
	return obj{
		"match":  []any{obj{"path": paths}},
		"handle": []any{obj{"handler": "vars", "log_skip": true}},
	}
}

// loggingJSON builds the top-level "logging" object.
func (c *builder) loggingJSON(logged []model.Site) obj {
	o := c.d.Settings.Server
	dir := c.d.LogDir
	logs := obj{}
	def := namedLogJSON(o.DefaultLog, dir)
	if o.Debug && o.DefaultLog.Level == "" {
		def["level"] = "DEBUG"
	}
	var excl []string
	excl = append(excl, o.DefaultLog.Excl...)
	for _, s := range logged {
		name := AccessLogger(s.ID)
		sl := siteLogJSON(s, dir)
		if o.Debug {
			sl["level"] = "DEBUG"
		}
		logs[name] = sl
		excl = append(excl, "http.log.access."+name)
	}
	// Like the Caddyfile adapter: what a named log includes is excluded from
	// the default log, so entries are not written twice.
	for _, l := range o.Logs {
		excl = append(excl, l.Incl...)
	}
	if len(excl) > 0 {
		def["exclude"] = excl
	}
	if len(def) > 0 {
		logs["default"] = def
	}
	for _, l := range o.Logs {
		nl := namedLogJSON(l, dir)
		if o.Debug && l.Level == "" {
			nl["level"] = "DEBUG"
		}
		logs[l.Name] = nl
	}
	if dir != "" {
		// Warnings, errors and certificate events for the Overview and Logs
		// pages; access logs have their own files.
		logs[PanelLogger] = obj{
			"writer":  obj{"output": "file", "filename": path.Join(dir, model.PanelLogName), "roll_size_mb": 10, "roll_keep": 5},
			"encoder": obj{"format": "json"},
			"level":   "INFO",
			"exclude": []string{"http.log.access", "admin.api"},
		}
	}
	if len(logs) == 0 {
		return nil
	}
	return obj{"logs": logs}
}

func listen(binds []string, port int) []string {
	if len(binds) == 0 {
		return []string{fmt.Sprintf(":%d", port)}
	}
	out := make([]string, 0, len(binds))
	for _, b := range binds {
		h := strings.TrimSuffix(strings.TrimPrefix(b, "["), "]")
		if a, err := netip.ParseAddr(h); err == nil && a.Is6() {
			h = "[" + h + "]"
		}
		out = append(out, fmt.Sprintf("%s:%d", h, port))
	}
	return out
}

// applyServerConf adds a `servers` block's options to one server.
func applyServerConf(srv obj, sc model.ServerConf, https bool) {
	if sc.ProxyProtocol {
		pp := obj{"wrapper": "proxy_protocol"}
		if sc.ProxyProtocolTimeout != "" {
			pp["timeout"] = durNS(sc.ProxyProtocolTimeout)
		}
		if len(sc.ProxyProtocolAllow) > 0 {
			pp["allow"] = sc.ProxyProtocolAllow
		}
		if len(sc.ProxyProtocolDeny) > 0 {
			pp["deny"] = sc.ProxyProtocolDeny
		}
		if sc.ProxyProtocolPolicy != "" {
			pp["fallback_policy"] = strings.ToUpper(sc.ProxyProtocolPolicy)
		}
		wr := []any{pp}
		if https {
			wr = append(wr, obj{"wrapper": "tls"})
		}
		srv["listener_wrappers"] = wr
	}
	for k, v := range map[string]string{"read_timeout": sc.ReadBody, "read_header_timeout": sc.ReadHeader,
		"write_timeout": sc.Write, "idle_timeout": sc.Idle, "keepalive_interval": sc.KeepaliveInterval,
		"keepalive_idle": sc.KeepaliveIdle} {
		if v != "" {
			srv[k] = durNS(v)
		}
	}
	if sc.KeepaliveCount > 0 {
		srv["keepalive_count"] = sc.KeepaliveCount
	}
	if len(sc.TrustedProxies) > 0 {
		srv["trusted_proxies"] = obj{"source": "static", "ranges": expandRanges(sc.TrustedProxies)}
	}
	if sc.TrustedStrict {
		srv["trusted_proxies_strict"] = 1
	}
	if sc.TrustedUnix {
		srv["trusted_proxies_unix"] = true
	}
	if len(sc.ClientIPHeaders) > 0 {
		srv["client_ip_headers"] = sc.ClientIPHeaders
	}
	if sc.MaxHeaderSize != "" {
		srv["max_header_bytes"] = sizeBytes(sc.MaxHeaderSize)
	}
	if len(sc.Protocols) > 0 {
		srv["protocols"] = sc.Protocols
	}
	switch sc.StrictSNIHost {
	case "on":
		srv["strict_sni_host"] = true
	case "insecure_off":
		srv["strict_sni_host"] = false
	}
	if sc.ZeroRTTOff {
		srv["allow_0rtt"] = false
	}
	if sc.EnableFullDuplex {
		srv["enable_full_duplex"] = true
	}
	if sc.LogCredentials || sc.Trace {
		lg, _ := srv["logs"].(obj)
		if lg == nil {
			lg = obj{"skip_unmapped_hosts": true}
		}
		if sc.LogCredentials {
			lg["should_log_credentials"] = true
		}
		if sc.Trace {
			lg["trace"] = true
		}
		srv["logs"] = lg
	}
}

// serverLogs maps hosts to their access loggers on one server.
func serverLogs(srv obj, logged []model.Site, hosts map[string]bool) {
	names := obj{}
	for _, s := range logged {
		for _, h := range s.Hosts {
			if hosts[h] {
				names[h] = []string{AccessLogger(s.ID)}
			}
		}
	}
	if len(names) == 0 {
		return
	}
	lg, _ := srv["logs"].(obj)
	if lg == nil {
		lg = obj{}
	}
	lg["logger_names"] = names
	lg["skip_unmapped_hosts"] = true
	srv["logs"] = lg
}

func autoHTTPS(srv obj, mode string) {
	key := map[string]string{"off": "disable", "disable_redirects": "disable_redirects",
		"ignore_loaded_certs": "ignore_loaded_certificates", "disable_certs": "disable_certificates"}[mode]
	if key == "" {
		return
	}
	ah, _ := srv["automatic_https"].(obj)
	if ah == nil {
		ah = obj{}
	}
	ah[key] = true
	srv["automatic_https"] = ah
}

// sniPolicies adds default_sni / fallback_sni to the connection policies.
func sniPolicies(srv obj, o model.ServerOptions) {
	if o.DefaultSNI == "" && o.FallbackSNI == "" {
		return
	}
	pols, _ := srv["tls_connection_policies"].([]any)
	if len(pols) == 0 {
		pols = []any{obj{}}
	}
	for i, p := range pols {
		po := p.(obj)
		if o.DefaultSNI != "" {
			po["default_sni"] = o.DefaultSNI
		}
		if i == len(pols)-1 && o.FallbackSNI != "" {
			po["fallback_sni"] = o.FallbackSNI
		}
	}
	srv["tls_connection_policies"] = pols
}

// applyServer adds the global options to the http app and its servers.
func (c *builder) applyServer(httpApp obj, servers obj, logged []model.Site, hostsOf map[string]map[string]bool) {
	o := c.d.Settings.Server
	if o.GracePeriod != "" {
		httpApp["grace_period"] = durNS(o.GracePeriod)
	}
	if o.ShutdownDelay != "" {
		httpApp["shutdown_delay"] = durNS(o.ShutdownDelay)
	}
	if o.Metrics || o.MetricsPerHost || o.MetricsCatchall || o.MetricsOTLP {
		m := obj{}
		if o.MetricsPerHost {
			m["per_host"] = true
		}
		if o.MetricsCatchall {
			m["observe_catchall_hosts"] = true
		}
		if o.MetricsOTLP {
			m["otlp"] = true
		}
		httpApp["metrics"] = m
	}
	var errRoutes []json.RawMessage
	if o.Compiled != nil && len(o.Compiled.Errors) > 0 {
		_ = json.Unmarshal(o.Compiled.Errors, &errRoutes) // written by CompileFragment, checked there
	}
	for name, v := range servers {
		srv := v.(obj)
		https := name == ServerHTTPS
		port := c.httpPort
		sc := o.HTTP
		if https {
			port, sc = c.httpsPort, o.HTTPS
		}
		srv["listen"] = listen(o.DefaultBind, port)
		applyServerConf(srv, sc, https)
		serverLogs(srv, logged, hostsOf[name])
		autoHTTPS(srv, o.AutoHTTPS)
		if https {
			sniPolicies(srv, o)
		}
		if len(errRoutes) > 0 {
			srv["errors"] = obj{"routes": errRoutes}
		}
	}
}

func durOrNil(s string) any {
	if s == "" {
		return nil
	}
	return durNS(s)
}

// applyTLSGlobals adds global TLS options to the tls app.
func (c *builder) applyTLSGlobals(app obj) obj {
	o := c.d.Settings.Server
	if app == nil {
		app = obj{}
	}
	auto, _ := app["automation"].(obj)
	if auto == nil {
		auto = obj{}
	}
	for k, v := range map[string]string{"renew_interval": o.RenewInterval, "ocsp_interval": o.OCSPInterval,
		"storage_clean_interval": o.StorageCleanInterval} {
		if v != "" {
			auto[k] = durOrNil(v)
		}
	}
	pols, _ := auto["policies"].([]any)
	ratio, _ := strconv.ParseFloat(o.RenewalWindowRatio, 64)
	for _, p := range pols {
		po := p.(obj)
		if ratio > 0 {
			po["renewal_window_ratio"] = ratio
		}
		if o.KeyType != "" {
			if _, set := po["key_type"]; !set {
				po["key_type"] = o.KeyType
			}
		}
		if o.OCSPStaplingOff {
			po["disable_ocsp_stapling"] = true
		}
		iss, _ := po["issuers"].([]any)
		for _, i := range iss {
			io, ok := i.(obj)
			if !ok || io["module"] != "acme" {
				continue
			}
			if o.CertLifetime != "" {
				io["certificate_lifetime"] = durNS(o.CertLifetime)
			}
			if o.PreferredSmallest || len(o.PreferredRootCN) > 0 || len(o.PreferredAnyCN) > 0 {
				pc := obj{}
				if o.PreferredSmallest {
					pc["smallest"] = true
				}
				if len(o.PreferredRootCN) > 0 {
					pc["root_common_name"] = o.PreferredRootCN
				}
				if len(o.PreferredAnyCN) > 0 {
					pc["any_common_name"] = o.PreferredAnyCN
				}
				io["preferred_chains"] = pc
			}
		}
	}
	if len(auto) > 0 {
		app["automation"] = auto
	}
	if o.OCSPStaplingOff {
		app["disable_ocsp_stapling"] = true
	}
	if len(o.TLSResolvers) > 0 {
		app["resolvers"] = o.TLSResolvers
	}
	if len(o.ECH) > 0 {
		var cfgs []any
		for _, n := range o.ECH {
			cfgs = append(cfgs, obj{"public_name": n})
		}
		app["encrypted_client_hello"] = obj{"configs": cfgs}
	}
	if len(app) == 0 {
		return nil
	}
	return app
}

// ---------- the same options as a Caddyfile ----------

func q(s string) string { return Quote(s) }

// ServerCaddyfile renders the global options as a Caddyfile global block
// (the Server page's "Show as Caddyfile"; also the reference in tests).
// dir is the log directory.
func ServerCaddyfile(o model.ServerOptions, httpPort, httpsPort int, dir string) string {
	var b strings.Builder
	line := func(depth int, f string, a ...any) {
		b.WriteString(strings.Repeat("\t", depth))
		fmt.Fprintf(&b, f, a...)
		b.WriteByte('\n')
	}
	b.WriteString("{\n")
	if o.Debug {
		line(1, "debug")
	}
	if httpPort != 0 && httpPort != 80 {
		line(1, "http_port %d", httpPort)
	}
	if httpsPort != 0 && httpsPort != 443 {
		line(1, "https_port %d", httpsPort)
	}
	if len(o.DefaultBind) > 0 {
		line(1, "default_bind %s", strings.Join(o.DefaultBind, " "))
	}
	for _, l := range o.Order {
		line(1, "order %s", l)
	}
	for k, v := range [][2]string{{"grace_period", o.GracePeriod}, {"shutdown_delay", o.ShutdownDelay},
		{"storage_clean_interval", o.StorageCleanInterval}} {
		_ = k
		if v[1] != "" {
			line(1, "%s %s", v[0], v[1])
		}
	}
	writeLog := func(name string, l model.NamedLog) {
		head := "log"
		if name != "" {
			head += " " + name
		}
		line(1, "%s {", head)
		switch l.Output {
		case "":
		case "file":
			r := l.Roll
			if r == (model.LogRoll{}) {
				line(2, "output file %s", q(path.Join(dir, l.File)))
			} else {
				line(2, "output file %s {", q(path.Join(dir, l.File)))
				if r.Disabled {
					line(3, "roll_disabled")
				}
				if r.SizeMB > 0 {
					line(3, "roll_size %dMiB", r.SizeMB)
				}
				if r.Keep > 0 {
					line(3, "roll_keep %d", r.Keep)
				}
				if r.KeepDays > 0 {
					line(3, "roll_keep_for %dd", r.KeepDays)
				}
				line(2, "}")
			}
		default:
			line(2, "output %s", l.Output)
		}
		if l.Format != "" {
			line(2, "format %s", l.Format)
		}
		if l.Level != "" {
			line(2, "level %s", l.Level)
		}
		if len(l.Incl) > 0 {
			line(2, "include %s", strings.Join(l.Incl, " "))
		}
		if len(l.Excl) > 0 {
			line(2, "exclude %s", strings.Join(l.Excl, " "))
		}
		line(1, "}")
	}
	if o.DefaultLog.Any() {
		writeLog("", o.DefaultLog)
	}
	for _, l := range o.Logs {
		writeLog(l.Name, l)
	}
	if o.Metrics || o.MetricsPerHost || o.MetricsCatchall || o.MetricsOTLP {
		if !o.MetricsPerHost && !o.MetricsCatchall && !o.MetricsOTLP {
			line(1, "metrics")
		} else {
			line(1, "metrics {")
			if o.MetricsPerHost {
				line(2, "per_host")
			}
			if o.MetricsCatchall {
				line(2, "observe_catchall_hosts")
			}
			if o.MetricsOTLP {
				line(2, "otlp")
			}
			line(1, "}")
		}
	}
	if o.AutoHTTPS != "" {
		line(1, "auto_https %s", o.AutoHTTPS)
	}
	for _, v := range [][2]string{{"renew_interval", o.RenewInterval}, {"ocsp_interval", o.OCSPInterval},
		{"renewal_window_ratio", o.RenewalWindowRatio}, {"default_sni", o.DefaultSNI},
		{"fallback_sni", o.FallbackSNI}, {"key_type", o.KeyType}, {"cert_lifetime", o.CertLifetime}} {
		if v[1] != "" {
			line(1, "%s %s", v[0], v[1])
		}
	}
	if o.OCSPStaplingOff {
		line(1, "ocsp_stapling off")
	}
	if len(o.TLSResolvers) > 0 {
		line(1, "tls_resolvers %s", strings.Join(o.TLSResolvers, " "))
	}
	if o.PreferredSmallest && len(o.PreferredRootCN) == 0 && len(o.PreferredAnyCN) == 0 {
		line(1, "preferred_chains smallest")
	} else if len(o.PreferredRootCN) > 0 || len(o.PreferredAnyCN) > 0 {
		line(1, "preferred_chains {")
		if len(o.PreferredRootCN) > 0 {
			line(2, "root_common_name %s", quoteJoin(o.PreferredRootCN))
		}
		if len(o.PreferredAnyCN) > 0 {
			line(2, "any_common_name %s", quoteJoin(o.PreferredAnyCN))
		}
		line(1, "}")
	}
	if len(o.ECH) > 0 {
		line(1, "ech %s", strings.Join(o.ECH, " "))
		if o.ECHDNS != "" {
			line(1, "# dns <provider> ...: the DNS provider and credentials of certificate source %s", o.ECHDNS)
		}
	}
	writeServer := func(addr string, sc model.ServerConf) {
		var body strings.Builder
		bl := func(depth int, f string, a ...any) {
			body.WriteString(strings.Repeat("\t", depth))
			fmt.Fprintf(&body, f, a...)
			body.WriteByte('\n')
		}
		if sc.ProxyProtocol {
			bl(2, "listener_wrappers {")
			bl(3, "proxy_protocol {")
			if sc.ProxyProtocolTimeout != "" {
				bl(4, "timeout %s", sc.ProxyProtocolTimeout)
			}
			if len(sc.ProxyProtocolAllow) > 0 {
				bl(4, "allow %s", strings.Join(sc.ProxyProtocolAllow, " "))
			}
			if len(sc.ProxyProtocolDeny) > 0 {
				bl(4, "deny %s", strings.Join(sc.ProxyProtocolDeny, " "))
			}
			if sc.ProxyProtocolPolicy != "" {
				bl(4, "fallback_policy %s", sc.ProxyProtocolPolicy)
			}
			bl(3, "}")
			if addr == "https" {
				bl(3, "tls")
			}
			bl(2, "}")
		}
		if sc.ReadBody != "" || sc.ReadHeader != "" || sc.Write != "" || sc.Idle != "" {
			bl(2, "timeouts {")
			for _, v := range [][2]string{{"read_body", sc.ReadBody}, {"read_header", sc.ReadHeader}, {"write", sc.Write}, {"idle", sc.Idle}} {
				if v[1] != "" {
					bl(3, "%s %s", v[0], v[1])
				}
			}
			bl(2, "}")
		}
		if sc.KeepaliveInterval != "" {
			bl(2, "keepalive_interval %s", sc.KeepaliveInterval)
		}
		if sc.KeepaliveIdle != "" {
			bl(2, "keepalive_idle %s", sc.KeepaliveIdle)
		}
		if sc.KeepaliveCount > 0 {
			bl(2, "keepalive_count %d", sc.KeepaliveCount)
		}
		if len(sc.TrustedProxies) > 0 {
			bl(2, "trusted_proxies static %s", strings.Join(sc.TrustedProxies, " "))
		}
		if sc.TrustedStrict {
			bl(2, "trusted_proxies_strict")
		}
		if sc.TrustedUnix {
			bl(2, "trusted_proxies_unix")
		}
		if len(sc.ClientIPHeaders) > 0 {
			bl(2, "client_ip_headers %s", strings.Join(sc.ClientIPHeaders, " "))
		}
		if sc.MaxHeaderSize != "" {
			bl(2, "max_header_size %s", strings.ReplaceAll(sc.MaxHeaderSize, " ", ""))
		}
		if len(sc.Protocols) > 0 {
			bl(2, "protocols %s", strings.Join(sc.Protocols, " "))
		}
		if sc.StrictSNIHost != "" {
			bl(2, "strict_sni_host %s", sc.StrictSNIHost)
		}
		if sc.ZeroRTTOff {
			bl(2, "0rtt off")
		}
		if sc.LogCredentials {
			bl(2, "log_credentials")
		}
		if sc.EnableFullDuplex {
			bl(2, "enable_full_duplex")
		}
		if sc.Trace {
			bl(2, "trace")
		}
		if body.Len() == 0 {
			return
		}
		port := httpsPort
		if addr == "http" {
			port = httpPort
		}
		if port == 0 {
			port = map[string]int{"http": 80, "https": 443}[addr]
		}
		// The address must equal one of the server's listen addresses.
		line(1, "servers %s {", listen(o.DefaultBind, port)[0])
		b.WriteString(body.String())
		line(1, "}")
	}
	writeServer("https", o.HTTPS)
	writeServer("http", o.HTTP)
	b.WriteString("}\n")
	return b.String()
}

func quoteJoin(list []string) string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = q(s)
	}
	return strings.Join(out, " ")
}

// SiteLogCaddyfile renders a site's access log as Caddyfile directives.
func SiteLogCaddyfile(s model.Site, dir string) string {
	l := s.Opts.Log
	if !l.Enabled {
		return ""
	}
	var b strings.Builder
	b.WriteString("log {\n")
	file := q(path.Join(dir, model.AccessLogName(s.ID)))
	if l.Roll == (model.LogRoll{}) {
		fmt.Fprintf(&b, "\toutput file %s\n", file)
	} else {
		fmt.Fprintf(&b, "\toutput file %s {\n", file)
		if l.Roll.Disabled {
			b.WriteString("\t\troll_disabled\n")
		}
		if l.Roll.SizeMB > 0 {
			fmt.Fprintf(&b, "\t\troll_size %dMiB\n", l.Roll.SizeMB)
		}
		if l.Roll.Keep > 0 {
			fmt.Fprintf(&b, "\t\troll_keep %d\n", l.Roll.Keep)
		}
		if l.Roll.KeepDays > 0 {
			fmt.Fprintf(&b, "\t\troll_keep_for %dd\n", l.Roll.KeepDays)
		}
		b.WriteString("\t}\n")
	}
	format := l.Format
	if format == "" {
		format = "json"
	}
	if len(l.Filters) > 0 {
		b.WriteString("\tformat filter {\n")
		fmt.Fprintf(&b, "\t\twrap %s\n", format)
		// One line per field; query/cookie deletes are merged into one block.
		type blk struct{ kind, lines string }
		order := []string{}
		blocks := map[string]*blk{}
		for _, f := range l.Filters {
			switch f.Op {
			case "query_delete", "cookie_delete":
				kind := "query"
				if f.Op == "cookie_delete" {
					kind = "cookie"
				}
				bk := blocks[f.Field]
				if bk == nil {
					bk = &blk{kind: kind}
					blocks[f.Field] = bk
					order = append(order, f.Field)
				}
				bk.lines += "\t\t\tdelete " + f.Value + "\n"
			case "replace":
				fmt.Fprintf(&b, "\t\t%s replace %s\n", f.Field, q(f.Value))
			case "ip_mask":
				fmt.Fprintf(&b, "\t\t%s ip_mask %s\n", f.Field, f.Value)
			default:
				fmt.Fprintf(&b, "\t\t%s %s\n", f.Field, f.Op)
			}
		}
		sort.Strings(order)
		for _, fld := range order {
			bk := blocks[fld]
			fmt.Fprintf(&b, "\t\t%s %s {\n%s\t\t}\n", fld, bk.kind, bk.lines)
		}
		b.WriteString("\t}\n")
	} else if l.Format != "" {
		fmt.Fprintf(&b, "\tformat %s\n", l.Format)
	}
	b.WriteString("}\n")
	if len(l.SkipPaths) > 0 {
		fmt.Fprintf(&b, "@cp_log_skip path %s\nlog_skip @cp_log_skip\n", strings.Join(l.SkipPaths, " "))
	}
	return b.String()
}
