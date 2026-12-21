package caddycfg

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/caddy-panel/caddy-panel/internal/model"
)

// The reverse_proxy handler of a site, in JSON (proxyHandler) and as the
// equivalent Caddyfile (proxyCaddyfile). TestProxyMatchesCaddyfile adapts
// the Caddyfile with the real Caddy and compares, so both stay in step with
// what Caddy itself produces.

func durNS(s string) int64 {
	d, err := model.ParseDuration(s)
	if err != nil {
		return 0
	}
	return int64(d)
}

// sizeBytes parses "1MB" / "512KiB" like Caddy (humanize: KB = 1000).
func sizeBytes(s string) int64 {
	s = strings.TrimSpace(s)
	units := []struct {
		suf string
		mul float64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"KB", 1e3}, {"MB", 1e6}, {"GB", 1e9}, {"B", 1}}
	mul := 1.0
	for _, u := range units {
		if v, ok := strings.CutSuffix(s, u.suf); ok {
			s, mul = strings.TrimSpace(v), u.mul
			break
		}
	}
	f, _ := strconv.ParseFloat(s, 64)
	return int64(f * mul)
}

func upstreamAddr(u model.Upstream) string {
	switch u.Scheme {
	case model.SchemeHTTPS:
		return "https://" + u.Dial
	case model.SchemeH2C:
		return "h2c://" + u.Dial
	}
	return u.Dial
}

func headerOpsJSON(ops []model.HeaderOp) obj {
	o := obj{}
	set, add := obj{}, obj{}
	var del []string
	for _, h := range ops {
		switch h.Op {
		case "set":
			set[h.Name] = []string{expandShorthands(h.Value)}
		case "add":
			add[h.Name] = []string{expandShorthands(h.Value)}
		case "delete":
			del = append(del, h.Name)
		}
	}
	if len(add) > 0 {
		o["add"] = add
	}
	if len(set) > 0 {
		o["set"] = set
	}
	if len(del) > 0 {
		o["delete"] = del
	}
	return o
}

func expandRanges(in []string) []string {
	var out []string
	for _, r := range in {
		if r == "private_ranges" {
			out = append(out, PrivateRanges...)
		} else {
			out = append(out, r)
		}
	}
	return out
}

// healthStatus turns "2xx" into 2 and "200" into 200, like the Caddyfile.
func healthStatus(s string) int {
	if len(s) == 3 && strings.HasSuffix(s, "xx") {
		n, _ := strconv.Atoi(s[:1])
		return n
	}
	n, _ := strconv.Atoi(s)
	return n
}

func proxyHandler(ups []model.Upstream, p model.ProxyOptions, filesDir string) obj {
	var list []any
	for _, u := range ups {
		list = append(list, obj{"dial": u.Dial})
	}
	h := obj{"handler": "reverse_proxy", "upstreams": list}
	if lb := lbJSON(p); len(lb) > 0 {
		h["load_balancing"] = lb
	}
	active := obj{}
	if p.HealthURI != "" {
		active["uri"] = p.HealthURI
	}
	if p.HealthPort != 0 {
		active["port"] = p.HealthPort
	}
	if p.HealthInterval != "" {
		active["interval"] = durNS(p.HealthInterval)
	}
	if p.HealthTimeout != "" {
		active["timeout"] = durNS(p.HealthTimeout)
	}
	if p.HealthStatus != "" {
		active["expect_status"] = healthStatus(p.HealthStatus)
	}
	if p.HealthBody != "" {
		active["expect_body"] = p.HealthBody
	}
	if len(p.HealthHeaders) > 0 {
		hh := obj{}
		for _, kv := range p.HealthHeaders {
			hh[kv.Name] = []string{expandShorthands(kv.Value)}
		}
		active["headers"] = hh
	}
	passive := obj{}
	if p.FailDuration != "" {
		passive["fail_duration"] = durNS(p.FailDuration)
	}
	if p.MaxFails != 0 {
		passive["max_fails"] = p.MaxFails
	}
	if len(p.UnhealthyStatus) > 0 {
		passive["unhealthy_status"] = p.UnhealthyStatus
	}
	if p.UnhealthyLatency != "" {
		passive["unhealthy_latency"] = durNS(p.UnhealthyLatency)
	}
	if p.UnhealthyRequestCount != 0 {
		passive["unhealthy_request_count"] = p.UnhealthyRequestCount
	}
	if len(active) > 0 || len(passive) > 0 {
		hc := obj{}
		if len(active) > 0 {
			hc["active"] = active
		}
		if len(passive) > 0 {
			hc["passive"] = passive
		}
		h["health_checks"] = hc
	}
	up := append([]model.HeaderOp{}, p.HeaderUp...)
	if p.PassHost {
		up = append(up, model.HeaderOp{Op: "set", Name: "Host", Value: "{http.request.host}"})
	}
	headers := obj{}
	if len(up) > 0 {
		headers["request"] = headerOpsJSON(up)
	}
	if len(p.HeaderDown) > 0 {
		headers["response"] = headerOpsJSON(p.HeaderDown)
	}
	if len(headers) > 0 {
		h["headers"] = headers
	}
	if len(p.TrustedProxies) > 0 {
		h["trusted_proxies"] = expandRanges(p.TrustedProxies)
	}
	switch {
	case p.FlushInterval == "-1":
		h["flush_interval"] = -1
	case p.FlushInterval != "":
		h["flush_interval"] = durNS(p.FlushInterval)
	}
	if p.BufferRequests {
		h["request_buffers"] = bufSize(p)
	}
	if p.BufferResponses {
		h["response_buffers"] = bufSize(p)
	}
	if p.StreamTimeout != "" {
		h["stream_timeout"] = durNS(p.StreamTimeout)
	}
	if p.StreamCloseDelay != "" {
		h["stream_close_delay"] = durNS(p.StreamCloseDelay)
	}
	if t := transportJSON(ups, p, filesDir); t != nil {
		h["transport"] = t
	}
	return h
}

// bufSize: buffering on with no limit is Caddy's "unlimited" (-1).
func bufSize(p model.ProxyOptions) int64 {
	if p.MaxBufferSize == "" {
		return -1
	}
	return sizeBytes(p.MaxBufferSize)
}

func lbJSON(p model.ProxyOptions) obj {
	lb := obj{}
	if p.LBPolicy != "" {
		sp := obj{"policy": p.LBPolicy}
		switch p.LBPolicy {
		case "header":
			sp["field"] = p.LBPolicyArg
		case "cookie":
			sp["name"] = p.LBPolicyArg
		case "query":
			sp["key"] = p.LBPolicyArg
		case "random_choose":
			n, _ := strconv.Atoi(p.LBPolicyArg)
			if n == 0 {
				n = 2
			}
			sp["choose"] = n
		case "weighted_round_robin":
			var w []int
			for _, f := range strings.Fields(p.LBPolicyArg) {
				n, _ := strconv.Atoi(f)
				w = append(w, n)
			}
			sp["weights"] = w
		}
		lb["selection_policy"] = sp
	}
	if p.LBRetries != 0 {
		lb["retries"] = p.LBRetries
	}
	if p.LBTryDuration != "" {
		lb["try_duration"] = durNS(p.LBTryDuration)
	}
	if p.LBTryInterval != "" {
		lb["try_interval"] = durNS(p.LBTryInterval)
	}
	return lb
}

func transportJSON(ups []model.Upstream, p model.ProxyOptions, filesDir string) obj {
	t := obj{}
	https := len(ups) > 0 && ups[0].Scheme == model.SchemeHTTPS
	if https {
		tls := obj{}
		if ups[0].InsecureSkipVerify {
			tls["insecure_skip_verify"] = true
		}
		if ups[0].TLSServerName != "" {
			tls["server_name"] = ups[0].TLSServerName
		}
		if p.TrustPoolPEM != "" {
			tls["ca"] = obj{"provider": "file", "pem_files": []string{BlobPath(filesDir, p.TrustPoolPEM)}}
		}
		t["tls"] = tls
	}
	versions := p.Versions
	if len(ups) > 0 && ups[0].Scheme == model.SchemeH2C && len(versions) == 0 {
		versions = []string{"h2c", "2"}
	}
	if len(versions) > 0 {
		t["versions"] = versions
	}
	if p.DialTimeout != "" {
		t["dial_timeout"] = durNS(p.DialTimeout)
	}
	if p.ResponseHeaderTimeout != "" {
		t["response_header_timeout"] = durNS(p.ResponseHeaderTimeout)
	}
	if p.ReadTimeout != "" {
		t["read_timeout"] = durNS(p.ReadTimeout)
	}
	if p.WriteTimeout != "" {
		t["write_timeout"] = durNS(p.WriteTimeout)
	}
	switch {
	case p.KeepAlive == "off":
		t["keep_alive"] = obj{"enabled": false}
	case p.KeepAlive != "":
		t["keep_alive"] = obj{"idle_timeout": durNS(p.KeepAlive)}
	}
	if p.NoCompression {
		t["compression"] = false
	}
	if len(t) == 0 {
		return nil
	}
	t["protocol"] = "http"
	return t
}

// proxyCaddyfile renders the same handler as a reverse_proxy block, indented
// with ind (one tab per level).
func proxyCaddyfile(ups []model.Upstream, p model.ProxyOptions, filesDir, ind string) string {
	var addrs []string
	for _, u := range ups {
		addrs = append(addrs, upstreamAddr(u))
	}
	var sub []string
	line := func(f string, a ...any) { sub = append(sub, fmt.Sprintf(f, a...)) }
	if p.LBPolicy != "" {
		line("lb_policy %s", strings.TrimSpace(p.LBPolicy+" "+p.LBPolicyArg))
	}
	if p.LBRetries != 0 {
		line("lb_retries %d", p.LBRetries)
	}
	if p.LBTryDuration != "" {
		line("lb_try_duration %s", p.LBTryDuration)
	}
	if p.LBTryInterval != "" {
		line("lb_try_interval %s", p.LBTryInterval)
	}
	if p.HealthURI != "" {
		line("health_uri %s", p.HealthURI)
	}
	if p.HealthPort != 0 {
		line("health_port %d", p.HealthPort)
	}
	if p.HealthInterval != "" {
		line("health_interval %s", p.HealthInterval)
	}
	if p.HealthTimeout != "" {
		line("health_timeout %s", p.HealthTimeout)
	}
	if p.HealthStatus != "" {
		line("health_status %s", p.HealthStatus)
	}
	if p.HealthBody != "" {
		line("health_body %s", Quote(p.HealthBody))
	}
	if len(p.HealthHeaders) > 0 {
		var hh []string
		for _, kv := range p.HealthHeaders {
			hh = append(hh, "\t"+kv.Name+" "+Quote(kv.Value))
		}
		line("health_headers {\n%s\n}", strings.Join(hh, "\n"))
	}
	if p.FailDuration != "" {
		line("fail_duration %s", p.FailDuration)
	}
	if p.MaxFails != 0 {
		line("max_fails %d", p.MaxFails)
	}
	if len(p.UnhealthyStatus) > 0 {
		var s []string
		for _, c := range p.UnhealthyStatus {
			s = append(s, strconv.Itoa(c))
		}
		line("unhealthy_status %s", strings.Join(s, " "))
	}
	if p.UnhealthyLatency != "" {
		line("unhealthy_latency %s", p.UnhealthyLatency)
	}
	if p.UnhealthyRequestCount != 0 {
		line("unhealthy_request_count %d", p.UnhealthyRequestCount)
	}
	for _, h := range p.HeaderUp {
		line("header_up %s", headerOpCaddyfile(h))
	}
	if p.PassHost {
		line("header_up Host {host}")
	}
	for _, h := range p.HeaderDown {
		line("header_down %s", headerOpCaddyfile(h))
	}
	if len(p.TrustedProxies) > 0 {
		line("trusted_proxies %s", strings.Join(p.TrustedProxies, " "))
	}
	if p.FlushInterval != "" {
		line("flush_interval %s", p.FlushInterval)
	}
	buf := "unlimited"
	if p.MaxBufferSize != "" {
		buf = p.MaxBufferSize
	}
	if p.BufferRequests {
		line("request_buffers %s", buf)
	}
	if p.BufferResponses {
		line("response_buffers %s", buf)
	}
	if p.StreamTimeout != "" {
		line("stream_timeout %s", p.StreamTimeout)
	}
	if p.StreamCloseDelay != "" {
		line("stream_close_delay %s", p.StreamCloseDelay)
	}
	var tr []string
	tline := func(f string, a ...any) { tr = append(tr, fmt.Sprintf(f, a...)) }
	if p.DialTimeout != "" {
		tline("dial_timeout %s", p.DialTimeout)
	}
	if p.ResponseHeaderTimeout != "" {
		tline("response_header_timeout %s", p.ResponseHeaderTimeout)
	}
	if p.ReadTimeout != "" {
		tline("read_timeout %s", p.ReadTimeout)
	}
	if p.WriteTimeout != "" {
		tline("write_timeout %s", p.WriteTimeout)
	}
	if p.KeepAlive != "" {
		tline("keepalive %s", p.KeepAlive)
	}
	if len(p.Versions) > 0 {
		tline("versions %s", strings.Join(p.Versions, " "))
	}
	if p.NoCompression {
		tline("compression off")
	}
	if len(ups) > 0 && ups[0].Scheme == model.SchemeHTTPS {
		if ups[0].TLSServerName != "" {
			tline("tls_server_name %s", ups[0].TLSServerName)
		}
		if p.TrustPoolPEM != "" {
			tline("tls_trust_pool file %s", BlobPath(filesDir, p.TrustPoolPEM))
		}
		if ups[0].InsecureSkipVerify {
			tline("tls_insecure_skip_verify")
		}
	}
	if len(tr) > 0 {
		line("transport http {\n%s\n}", indent(strings.Join(tr, "\n"), "\t"))
	}
	head := ind + "reverse_proxy " + strings.Join(addrs, " ")
	if len(sub) == 0 {
		return head + "\n"
	}
	return head + " {\n" + indent(strings.Join(sub, "\n"), ind+"\t") + "\n" + ind + "}\n"
}

func headerOpCaddyfile(h model.HeaderOp) string {
	switch h.Op {
	case "add":
		return "+" + h.Name + " " + Quote(h.Value)
	case "delete":
		return "-" + h.Name
	}
	return h.Name + " " + Quote(h.Value)
}

// indent prefixes every line of s with ind.
func indent(s, ind string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = ind + l
		}
	}
	return strings.Join(lines, "\n")
}

// Quote renders a Caddyfile token: bare when safe, else double-quoted.
// Multi-line text must go through heredoc (see fragment.go).
func Quote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\"'`{}#\\;") && !strings.HasPrefix(s, "@") {
		return s
	}
	if s != "" && !strings.ContainsAny(s, "\"\\") {
		return `"` + s + `"`
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// Caddyfile shorthand placeholders (caddyconfig/httpcaddyfile/shorthands),
// expanded the same way for values the panel writes straight into JSON.
var shorthands = strings.NewReplacer(
	"{host}", "{http.request.host}",
	"{hostport}", "{http.request.hostport}",
	"{port}", "{http.request.port}",
	"{method}", "{http.request.method}",
	"{path}", "{http.request.uri.path}",
	"{query}", "{http.request.uri.query}",
	"{uri}", "{http.request.uri}",
	"{remote}", "{http.request.remote}",
	"{remote_host}", "{http.request.remote.host}",
	"{remote_port}", "{http.request.remote.port}",
	"{client_ip}", "{http.vars.client_ip}",
	"{scheme}", "{http.request.scheme}",
	"{dir}", "{http.request.uri.path.dir}",
	"{file}", "{http.request.uri.path.file}",
	"{upstream_hostport}", "{http.reverse_proxy.upstream.hostport}",
	"{tls_cipher}", "{http.request.tls.cipher_suite}",
	"{tls_version}", "{http.request.tls.version}",
	"{tls_client_subject}", "{http.request.tls.client.subject}",
	"{err.status_code}", "{http.error.status_code}",
	"{err.status_text}", "{http.error.status_text}",
	"{err.message}", "{http.error.message}",
)

var shorthandPrefix = []struct{ from, to string }{
	{"{header.", "{http.request.header."},
	{"{cookie.", "{http.request.cookie."},
	{"{query.", "{http.request.uri.query."},
	{"{labels.", "{http.request.host.labels."},
	{"{path.", "{http.request.uri.path."},
	{"{vars.", "{http.vars."},
	{"{rp.", "{http.reverse_proxy."},
	{"{resp.", "{http.intercept."},
}

func expandShorthands(s string) string {
	if !strings.Contains(s, "{") {
		return s
	}
	s = shorthands.Replace(s)
	for _, p := range shorthandPrefix {
		s = strings.ReplaceAll(s, p.from, p.to)
	}
	return s
}
