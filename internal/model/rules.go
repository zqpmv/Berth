package model

import (
	"encoding/json"
	"fmt"
	"net/textproto"
	"path"
	"regexp"
	"strings"
)

// SiteOptions are the stage-4 settings of a site: reverse proxy tuning,
// ordered rules, site-wide directives, snippets and the raw Caddyfile
// fragment. Everything except Proxy is rendered as one Caddyfile fragment,
// adapted by Caddy itself (POST /adapt) when the site is saved, and kept as
// Compiled JSON so the generator stays a pure function.
type SiteOptions struct {
	Proxy      ProxyOptions   `json:"proxy,omitempty"`
	Matchers   []NamedMatcher `json:"matchers,omitempty"`
	Rules      []Rule         `json:"rules,omitempty"`
	Headers    HeaderOptions  `json:"headers,omitempty"`
	Access     AccessOptions  `json:"access,omitempty"`
	ErrorPages []ErrorPage    `json:"error_pages,omitempty"`
	Snippets   []SnippetUse   `json:"snippets,omitempty"`
	Extra      string         `json:"extra,omitempty"` // Caddyfile directives (escape hatch)
	Log        SiteLog        `json:"log,omitempty"`
	// OnDemandTLS obtains certificates at the first TLS handshake for a
	// name instead of at config load (automation policy "on_demand").
	// Caddy asks the panel first; it allows only names of enabled sites.
	OnDemandTLS bool      `json:"on_demand_tls,omitempty"`
	TLS         SiteTLS   `json:"tls,omitempty"`
	Compiled    *Compiled `json:"compiled,omitempty"`
}

// HasFragment reports whether the site needs a Caddyfile fragment.
func (o SiteOptions) HasFragment() bool {
	return len(o.Rules) > 0 || len(o.Matchers) > 0 || o.Headers.Any() || o.Access.Any() ||
		len(o.ErrorPages) > 0 || len(o.Snippets) > 0 || strings.TrimSpace(o.Extra) != ""
}

// Compiled is the adapted fragment: one subroute handler, error routes and
// named routes it defines. Hash is the SHA-256 of the fragment text it came from.
type Compiled struct {
	Hash        string                     `json:"hash"`
	Handler     json.RawMessage            `json:"handler,omitempty"`
	Errors      json.RawMessage            `json:"errors,omitempty"` // []route
	NamedRoutes map[string]json.RawMessage `json:"named_routes,omitempty"`
}

// ---------- reverse proxy ----------

// ProxyOptions are reverse_proxy subdirectives beyond the upstream list.
// Durations are Caddy duration strings ("10s", "1m").
type ProxyOptions struct {
	LBPolicy      string `json:"lb_policy,omitempty"`       // random, round_robin, ...
	LBPolicyArg   string `json:"lb_policy_arg,omitempty"`   // header name / cookie name / weights
	LBRetries     int    `json:"lb_retries,omitempty"`      //
	LBTryDuration string `json:"lb_try_duration,omitempty"` //
	LBTryInterval string `json:"lb_try_interval,omitempty"` //

	HealthURI      string `json:"health_uri,omitempty"`
	HealthPort     int    `json:"health_port,omitempty"`
	HealthInterval string `json:"health_interval,omitempty"`
	HealthTimeout  string `json:"health_timeout,omitempty"`
	HealthStatus   string `json:"health_status,omitempty"` // 200, 2xx
	HealthBody     string `json:"health_body,omitempty"`   // regexp
	HealthHeaders  []KV   `json:"health_headers,omitempty"`

	FailDuration          string `json:"fail_duration,omitempty"`
	MaxFails              int    `json:"max_fails,omitempty"`
	UnhealthyStatus       []int  `json:"unhealthy_status,omitempty"`
	UnhealthyLatency      string `json:"unhealthy_latency,omitempty"`
	UnhealthyRequestCount int    `json:"unhealthy_request_count,omitempty"`

	HeaderUp       []HeaderOp `json:"header_up,omitempty"`
	HeaderDown     []HeaderOp `json:"header_down,omitempty"`
	PassHost       bool       `json:"pass_host,omitempty"` // header_up Host {upstream_hostport} is the default; this keeps the client Host explicitly
	TrustedProxies []string   `json:"trusted_proxies,omitempty"`

	DialTimeout           string   `json:"dial_timeout,omitempty"`
	ResponseHeaderTimeout string   `json:"response_header_timeout,omitempty"`
	ReadTimeout           string   `json:"read_timeout,omitempty"`
	WriteTimeout          string   `json:"write_timeout,omitempty"`
	KeepAlive             string   `json:"keepalive,omitempty"` // "off" or idle duration
	Versions              []string `json:"versions,omitempty"`  // 1.1 2 h2c 3
	NoCompression         bool     `json:"no_compression,omitempty"`
	TrustPoolPEM          string   `json:"trust_pool_pem,omitempty"` // blob id of a CA PEM for https upstreams

	FlushInterval    string `json:"flush_interval,omitempty"`
	BufferRequests   bool   `json:"buffer_requests,omitempty"`
	BufferResponses  bool   `json:"buffer_responses,omitempty"`
	MaxBufferSize    string `json:"max_buffer_size,omitempty"`
	StreamTimeout    string `json:"stream_timeout,omitempty"`
	StreamCloseDelay string `json:"stream_close_delay,omitempty"`
}

// LBPolicies are the documented reverse_proxy lb_policy values.
var LBPolicies = []string{"random", "random_choose", "round_robin", "weighted_round_robin", "least_conn",
	"ip_hash", "client_ip_hash", "uri_hash", "query", "header", "cookie", "first"}

// KV is a name/value pair.
type KV struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HeaderOp sets (Op "set"), adds ("add") or deletes ("delete") a header.
type HeaderOp struct {
	Op    string `json:"op"`
	Name  string `json:"name"`
	Value string `json:"value,omitempty"`
}

// ---------- rules ----------

// Cond is one matcher condition. Several conditions in a matcher are ANDed;
// several values of one condition are ORed (as in Caddy).
type Cond struct {
	Type  string `json:"type"`           // path, path_regexp, host, method, header, header_regexp, query, protocol, remote_ip, client_ip, expression, file
	Name  string `json:"name,omitempty"` // header field / query key
	Value string `json:"value"`          // space-separated values (expression: the CEL text)
	Not   bool   `json:"not,omitempty"`
}

// CondTypes are the supported matcher types.
var CondTypes = []string{"path", "path_regexp", "host", "method", "header", "header_regexp", "query",
	"protocol", "remote_ip", "client_ip", "expression", "file"}

// NamedMatcher is a reusable @name matcher of a site.
type NamedMatcher struct {
	Name  string `json:"name"`
	Conds []Cond `json:"conds"`
}

// Rule = condition + action.
type Rule struct {
	ID       string `json:"id"`
	Disabled bool   `json:"disabled,omitempty"`
	Comment  string `json:"comment,omitempty"`
	// Group: handle (mutually exclusive, first match wins), route (runs in
	// order, falls through) or handle_path (handle + strip the path prefix).
	Group   string `json:"group"`
	Matcher string `json:"matcher,omitempty"` // @name of a named matcher
	Conds   []Cond `json:"conds,omitempty"`   // inline conditions (handle_path: one path prefix)
	Action  string `json:"action"`
	// Action parameters.
	Upstreams string `json:"upstreams,omitempty"` // proxy: "app:80 app2:80"
	To        string `json:"to,omitempty"`        // redir, rewrite
	Code      int    `json:"code,omitempty"`      // redir code, respond/error status
	Body      string `json:"body,omitempty"`      // respond body, error message
	Root      string `json:"root,omitempty"`      // file_server, php
	Browse    bool   `json:"browse,omitempty"`    // file_server
	SPA       bool   `json:"spa,omitempty"`       // file_server: try_files {path} /index.html
	URIOp     string `json:"uri_op,omitempty"`    // strip_prefix, strip_suffix, replace, path_regexp
	URIArgs   string `json:"uri_args,omitempty"`  //
	Raw       string `json:"raw,omitempty"`       // caddyfile action: directives
}

// Rule groups and actions.
const (
	GroupHandle     = "handle"
	GroupRoute      = "route"
	GroupHandlePath = "handle_path"
)

// RuleActions are the actions offered in the rule editor.
var RuleActions = []string{"proxy", "redir", "respond", "file_server", "php", "rewrite", "uri", "abort", "error", "caddyfile"}

// ---------- site-wide directives ----------

// HeaderOptions: response/request headers, compression, body limit.
type HeaderOptions struct {
	Security       bool       `json:"security,omitempty"` // HSTS, nosniff, Referrer-Policy, frame options
	CSP            string     `json:"csp,omitempty"`
	Response       []HeaderOp `json:"response,omitempty"`
	Request        []HeaderOp `json:"request,omitempty"`
	Encode         []string   `json:"encode,omitempty"` // zstd gzip
	EncodeMinimum  string     `json:"encode_minimum,omitempty"`
	RequestMaxSize string     `json:"request_max_size,omitempty"` // request_body max_size
}

// Any reports whether any header option is set.
func (h HeaderOptions) Any() bool {
	return h.Security || h.CSP != "" || len(h.Response) > 0 || len(h.Request) > 0 || len(h.Encode) > 0 || h.RequestMaxSize != ""
}

// AccessOptions: authentication and IP allow lists (LANOnly stays on Site).
type AccessOptions struct {
	BasicAuth   []BasicUser  `json:"basic_auth,omitempty"`
	BasicRealm  string       `json:"basic_realm,omitempty"`
	ForwardAuth *ForwardAuth `json:"forward_auth,omitempty"`
	AllowIPs    []string     `json:"allow_ips,omitempty"` // CIDR or private_ranges; others get 403
}

// Any reports whether any access option is set.
func (a AccessOptions) Any() bool {
	return len(a.BasicAuth) > 0 || a.ForwardAuth != nil || len(a.AllowIPs) > 0
}

// BasicUser is a basic_auth account; the bcrypt hash is a secret blob.
type BasicUser struct {
	Name     string `json:"name"`
	HashBlob string `json:"hash_blob"`
}

// ForwardAuth delegates authentication (Authelia, Authentik, ...).
type ForwardAuth struct {
	Preset      string   `json:"preset,omitempty"` // authelia, authentik, tinyauth, oauth2-proxy, custom
	Upstream    string   `json:"upstream"`
	URI         string   `json:"uri"`
	CopyHeaders []string `json:"copy_headers,omitempty"`
	// PassPrefix is proxied to the auth server before the check (the login
	// endpoints of authentik's outpost and oauth2-proxy).
	PassPrefix     string     `json:"pass_prefix,omitempty"`
	PassHeaderUp   []HeaderOp `json:"pass_header_up,omitempty"`
	HeaderUp       []HeaderOp `json:"header_up,omitempty"`
	TrustedProxies bool       `json:"trusted_proxies,omitempty"`
	Redirect401    string     `json:"redirect_401,omitempty"` // e.g. /oauth2/sign_in?rd={scheme}://{host}{uri}
}

// ForwardAuthPresets are taken from the projects' own Caddy guides:
// caddyserver.com (Authelia), docs.goauthentik.io, tinyauth.app,
// oauth2-proxy.github.io.
var ForwardAuthPresets = map[string]ForwardAuth{
	"authelia": {Preset: "authelia", Upstream: "authelia:9091", URI: "/api/authz/forward-auth",
		CopyHeaders: []string{"Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email"}},
	"authentik": {Preset: "authentik", Upstream: "http://authentik-outpost:9000", URI: "/outpost.goauthentik.io/auth/caddy",
		PassPrefix: "/outpost.goauthentik.io/*", TrustedProxies: true,
		CopyHeaders: []string{"X-Authentik-Username", "X-Authentik-Groups", "X-Authentik-Entitlements", "X-Authentik-Email",
			"X-Authentik-Name", "X-Authentik-Uid", "X-Authentik-Jwt", "X-Authentik-Meta-Jwks", "X-Authentik-Meta-Outpost",
			"X-Authentik-Meta-Provider", "X-Authentik-Meta-App", "X-Authentik-Meta-Version"}},
	"tinyauth": {Preset: "tinyauth", Upstream: "tinyauth:3000", URI: "/api/auth/caddy",
		CopyHeaders: []string{"Remote-User", "Remote-Name", "Remote-Email", "Remote-Groups"}},
	"oauth2-proxy": {Preset: "oauth2-proxy", Upstream: "oauth2-proxy:4180", URI: "/oauth2/auth", //nolint:gosec // G101: a preset name, not a credential
		PassPrefix:   "/oauth2/*",
		PassHeaderUp: []HeaderOp{{Op: "set", Name: "X-Real-IP", Value: "{remote_host}"}, {Op: "set", Name: "X-Forwarded-Uri", Value: "{uri}"}},
		HeaderUp:     []HeaderOp{{Op: "set", Name: "X-Real-IP", Value: "{remote_host}"}},
		CopyHeaders:  []string{"X-Auth-Request-User", "X-Auth-Request-Email"},
		Redirect401:  "/oauth2/sign_in?rd={scheme}://{host}{uri}"},
}

// ErrorPage replaces responses with these status codes (handle_errors).
type ErrorPage struct {
	Codes string `json:"codes"` // "404" or "502 503 504" or "5xx"
	HTML  string `json:"html"`
}

// ---------- snippets ----------

// Snippet is a reusable Caddyfile fragment (import) or named route (invoke).
type Snippet struct {
	ID          string `json:"id"`   // also the Caddyfile name
	Kind        string `json:"kind"` // snippet | route
	Description string `json:"description,omitempty"`
	Body        string `json:"body"`
}

// SnippetUse imports a snippet into a site with optional arguments.
type SnippetUse struct {
	ID   string   `json:"id"`
	Args []string `json:"args,omitempty"`
}

// Snippet kinds.
const (
	SnippetImport = "snippet"
	SnippetRoute  = "route"
)

// ---------- validation ----------

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
	sizeRe   = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?\s*(B|KB|KiB|MB|MiB|GB|GiB)?$`)
	codesRe  = regexp.MustCompile(`^([1-5][0-9x]{2})( [1-5][0-9x]{2})*$`)
	methodRe = regexp.MustCompile(`^[A-Z]+$`)
)

// ValidName checks a snippet / matcher / rule identifier.
func ValidName(s string) bool { return nameRe.MatchString(s) }

// ForbiddenPaths are directories of the Caddy container that sites must never
// expose or dial into: the admin socket, certificates and keys, config.
var ForbiddenPaths = []string{"/run/caddy", "/data", "/config", "/var/lib/caddy-panel", "/etc", "/proc", "/sys", "/root"}

// secretRefs are the ways text in a Caddy config can pull in what a site
// editor must not see: Caddy's environment, files of the Caddy container and
// the panel's stored secrets.
var secretRefs = []string{"{env.", "{file.", "{$", "cp-secret:"}

// NoSecretRefs rejects text that refers to Caddy's environment ({env.*},
// {$VAR}), to files ({file.*}) or to a stored secret (cp-secret:).
func NoSecretRefs(what, text string) error {
	for _, ref := range secretRefs {
		if strings.Contains(text, ref) {
			return fmt.Errorf("%s: %q is not allowed (it would expose Caddy's environment, files or stored secrets)", what, ref)
		}
	}
	return nil
}

var blobIDRe = regexp.MustCompile(`^[0-9a-f-]{8,36}$`)

// SafePath reports whether p is a clean absolute path outside ForbiddenPaths.
func SafePath(p string) error {
	if p == "" || !strings.HasPrefix(p, "/") || path.Clean(p) != p && path.Clean(p)+"/" != p {
		return fmt.Errorf("path %q must be absolute and clean (no ..)", p)
	}
	if p == "/" {
		return fmt.Errorf("path %q exposes the whole file system", p)
	}
	for _, f := range ForbiddenPaths {
		if p == f || strings.HasPrefix(p, f+"/") {
			return fmt.Errorf("path %q is inside %s, which holds Caddy's own data", p, f)
		}
	}
	return nil
}

// ValidUpstreamAddr accepts host:port, scheme://host:port and unix//path.
func ValidUpstreamAddr(a string) error {
	if rest, ok := strings.CutPrefix(a, "unix/"); ok {
		return SafePath(rest)
	}
	for _, p := range []string{"http://", "https://", "h2c://"} {
		a = strings.TrimPrefix(a, p)
	}
	return ValidDial(a)
}

// Validate checks the options; it does not check the compiled result
// (Caddy's adapter and the fragment policy do that).
func (o *SiteOptions) Validate() error {
	if err := o.Log.Validate(); err != nil {
		return err
	}
	if err := o.TLS.Validate(); err != nil {
		return err
	}
	p := o.Proxy
	for _, d := range [][2]string{{"lb_try_duration", p.LBTryDuration}, {"lb_try_interval", p.LBTryInterval},
		{"health_interval", p.HealthInterval}, {"health_timeout", p.HealthTimeout}, {"fail_duration", p.FailDuration},
		{"unhealthy_latency", p.UnhealthyLatency}, {"dial_timeout", p.DialTimeout},
		{"response_header_timeout", p.ResponseHeaderTimeout}, {"read_timeout", p.ReadTimeout},
		{"write_timeout", p.WriteTimeout}, {"stream_timeout", p.StreamTimeout}, {"stream_close_delay", p.StreamCloseDelay}} {
		if err := validDuration(d[0], d[1]); err != nil {
			return err
		}
	}
	if p.FlushInterval != "" && p.FlushInterval != "-1" {
		if err := validDuration("flush_interval", p.FlushInterval); err != nil {
			return err
		}
	}
	if p.KeepAlive != "" && p.KeepAlive != "off" {
		if err := validDuration("keepalive", p.KeepAlive); err != nil {
			return err
		}
	}
	if p.LBPolicy != "" && !contains(LBPolicies, p.LBPolicy) {
		return fmt.Errorf("unknown lb_policy %q", p.LBPolicy)
	}
	if (p.LBPolicy == "header" || p.LBPolicy == "cookie" || p.LBPolicy == "query" || p.LBPolicy == "weighted_round_robin") && p.LBPolicyArg == "" {
		return fmt.Errorf("lb_policy %s needs a parameter", p.LBPolicy)
	}
	if p.HealthURI != "" && !strings.HasPrefix(p.HealthURI, "/") {
		return fmt.Errorf("health_uri must start with /")
	}
	if p.MaxBufferSize != "" && !sizeRe.MatchString(p.MaxBufferSize) {
		return fmt.Errorf("max_buffer_size: invalid size %q", p.MaxBufferSize)
	}
	for _, v := range p.Versions {
		if !contains([]string{"1.1", "2", "h2c", "3"}, v) {
			return fmt.Errorf("invalid HTTP version %q", v)
		}
	}
	for _, h := range append(append([]HeaderOp{}, p.HeaderUp...), p.HeaderDown...) {
		if err := h.validate(); err != nil {
			return err
		}
	}

	names := map[string]bool{}
	for _, m := range o.Matchers {
		if !ValidName(m.Name) {
			return fmt.Errorf("invalid matcher name %q (a-z, 0-9, - _)", m.Name)
		}
		if names[m.Name] {
			return fmt.Errorf("matcher @%s defined twice", m.Name)
		}
		names[m.Name] = true
		if len(m.Conds) == 0 {
			return fmt.Errorf("matcher @%s has no conditions", m.Name)
		}
		for _, c := range m.Conds {
			if err := c.validate(); err != nil {
				return fmt.Errorf("@%s: %w", m.Name, err)
			}
		}
	}
	for i, r := range o.Rules {
		if err := r.validate(names); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	h := o.Headers
	for _, op := range append(append([]HeaderOp{}, h.Response...), h.Request...) {
		if err := op.validate(); err != nil {
			return err
		}
	}
	for _, e := range h.Encode {
		if e != "zstd" && e != "gzip" {
			return fmt.Errorf("encode: unknown format %q", e)
		}
	}
	if h.EncodeMinimum != "" && !sizeRe.MatchString(h.EncodeMinimum) {
		return fmt.Errorf("encode minimum_length: invalid size %q", h.EncodeMinimum)
	}
	if h.RequestMaxSize != "" && !sizeRe.MatchString(h.RequestMaxSize) {
		return fmt.Errorf("request_body max_size: invalid size %q", h.RequestMaxSize)
	}
	if strings.ContainsAny(h.CSP, "\n\r`") {
		return fmt.Errorf("Content-Security-Policy must be one line")
	}
	a := o.Access
	for _, u := range a.BasicAuth {
		if u.Name == "" || strings.ContainsAny(u.Name, " \t\n{}\"`") || !blobIDRe.MatchString(u.HashBlob) {
			return fmt.Errorf("basic_auth: invalid user %q", u.Name)
		}
	}
	if f := a.ForwardAuth; f != nil {
		if err := ValidUpstreamAddr(f.Upstream); err != nil {
			return fmt.Errorf("forward_auth: %w", err)
		}
		if !strings.HasPrefix(f.URI, "/") || strings.ContainsAny(f.URI, " \n{}") {
			return fmt.Errorf("forward_auth: uri must be a path, e.g. /api/verify")
		}
		for _, hname := range f.CopyHeaders {
			if !validHeaderName(strings.ReplaceAll(hname, ">", "")) {
				return fmt.Errorf("forward_auth: invalid header %q", hname)
			}
		}
		if f.PassPrefix != "" && (!strings.HasPrefix(f.PassPrefix, "/") || strings.ContainsAny(f.PassPrefix, " \n{}\"")) {
			return fmt.Errorf("forward_auth: invalid path %q", f.PassPrefix)
		}
		if strings.ContainsAny(f.Redirect401, " \n\"`") {
			return fmt.Errorf("forward_auth: redirect target must not contain spaces or quotes")
		}
		for _, h := range append(append([]HeaderOp{}, f.HeaderUp...), f.PassHeaderUp...) {
			if err := h.validate(); err != nil {
				return fmt.Errorf("forward_auth: %w", err)
			}
		}
	}
	for _, ip := range a.AllowIPs {
		if ip != "private_ranges" && !cidrRe.MatchString(ip) {
			return fmt.Errorf("invalid IP range %q", ip)
		}
	}
	for _, e := range o.ErrorPages {
		if !codesRe.MatchString(e.Codes) {
			return fmt.Errorf("error page: invalid status codes %q (e.g. 404 or 502 503 or 5xx)", e.Codes)
		}
	}
	for _, s := range o.Snippets {
		if !ValidName(s.ID) {
			return fmt.Errorf("invalid snippet %q", s.ID)
		}
		for _, a := range s.Args {
			if strings.ContainsAny(a, "\n\r{}`\"") {
				return fmt.Errorf("snippet %s: argument %q contains forbidden characters", s.ID, a)
			}
		}
	}
	return nil
}

var cidrRe = regexp.MustCompile(`^[0-9a-fA-F:.]+(/[0-9]{1,3})?$`)

func validHeaderName(n string) bool {
	return n != "" && textproto.CanonicalMIMEHeaderKey(n) != "" && !strings.ContainsAny(n, " \t\n:{}\"`")
}

func (h HeaderOp) validate() error {
	if !contains([]string{"set", "add", "delete"}, h.Op) {
		return fmt.Errorf("header %s: unknown operation %q", h.Name, h.Op)
	}
	if !validHeaderName(h.Name) {
		return fmt.Errorf("invalid header name %q", h.Name)
	}
	if strings.ContainsAny(h.Value, "\n\r`") {
		return fmt.Errorf("header %s: value must be one line", h.Name)
	}
	return NoSecretRefs("header "+h.Name, h.Value)
}

func (c Cond) validate() error {
	if !contains(CondTypes, c.Type) {
		return fmt.Errorf("unknown matcher type %q", c.Type)
	}
	if strings.ContainsAny(c.Value, "\n\r`") || strings.TrimSpace(c.Value) == "" {
		return fmt.Errorf("%s: value must be one non-empty line", c.Type)
	}
	switch c.Type {
	case "header", "header_regexp":
		if !validHeaderName(c.Name) {
			return fmt.Errorf("%s: invalid header name %q", c.Type, c.Name)
		}
	case "method":
		for _, m := range strings.Fields(c.Value) {
			if !methodRe.MatchString(m) {
				return fmt.Errorf("method: invalid %q", m)
			}
		}
	case "protocol":
		if !contains([]string{"http", "https", "grpc", "http/1.0", "http/1.1", "http/2", "http/3"}, c.Value) &&
			!strings.HasPrefix(c.Value, "http/") {
			return fmt.Errorf("protocol: invalid %q", c.Value)
		}
	case "remote_ip", "client_ip":
		for _, ip := range strings.Fields(c.Value) {
			if ip != "private_ranges" && !cidrRe.MatchString(ip) {
				return fmt.Errorf("%s: invalid range %q", c.Type, ip)
			}
		}
	case "path", "path_regexp", "file":
		if strings.Contains(c.Value, "{file.") || strings.Contains(c.Value, "{$") {
			return fmt.Errorf("%s: placeholder not allowed", c.Type)
		}
	}
	return nil
}

func (r Rule) validate(named map[string]bool) error {
	if !contains([]string{GroupHandle, GroupRoute, GroupHandlePath}, r.Group) {
		return fmt.Errorf("unknown group %q", r.Group)
	}
	if r.Matcher != "" && !named[r.Matcher] {
		return fmt.Errorf("unknown matcher @%s", r.Matcher)
	}
	if r.Group == GroupHandlePath {
		if r.Matcher != "" || len(r.Conds) != 1 || r.Conds[0].Type != "path" || r.Conds[0].Not ||
			len(strings.Fields(r.Conds[0].Value)) != 1 {
			return fmt.Errorf("handle_path needs exactly one path prefix, e.g. /api/*")
		}
	}
	for _, c := range r.Conds {
		if err := c.validate(); err != nil {
			return err
		}
	}
	switch r.Action {
	case "proxy":
		ups := strings.Fields(r.Upstreams)
		if len(ups) == 0 {
			return fmt.Errorf("proxy: at least one upstream")
		}
		for _, u := range ups {
			if err := ValidUpstreamAddr(u); err != nil {
				return err
			}
		}
	case "redir":
		if r.To == "" || strings.ContainsAny(r.To, " \n\t`\"") {
			return fmt.Errorf("redir: target must be a URL or path without spaces")
		}
		if r.Code != 0 && !contains([]string{"301", "302", "303", "307", "308"}, fmt.Sprint(r.Code)) {
			return fmt.Errorf("redir: code must be 301, 302, 303, 307 or 308")
		}
	case "respond", "error":
		if r.Code != 0 && (r.Code < 100 || r.Code > 599) {
			return fmt.Errorf("%s: invalid status %d", r.Action, r.Code)
		}
		if r.Action == "error" && r.Code != 0 && r.Code < 400 {
			return fmt.Errorf("error: status must be 4xx or 5xx")
		}
	case "file_server", "php":
		if err := SafePath(r.Root); err != nil {
			return err
		}
		if r.Action == "php" {
			if err := ValidUpstreamAddr(r.Upstreams); err != nil {
				return err
			}
		}
	case "rewrite":
		if r.To == "" || strings.ContainsAny(r.To, " \n\t`\"") {
			return fmt.Errorf("rewrite: target must be a path without spaces")
		}
	case "uri":
		if !contains([]string{"strip_prefix", "strip_suffix", "replace", "path_regexp"}, r.URIOp) {
			return fmt.Errorf("uri: unknown operation %q", r.URIOp)
		}
		n := len(strings.Fields(r.URIArgs))
		if (r.URIOp == "strip_prefix" || r.URIOp == "strip_suffix") && n != 1 ||
			(r.URIOp == "replace" || r.URIOp == "path_regexp") && n != 2 {
			return fmt.Errorf("uri %s: wrong number of arguments", r.URIOp)
		}
		if strings.ContainsAny(r.URIArgs, "\n`\"") {
			return fmt.Errorf("uri: arguments must be one line without quotes")
		}
	case "abort":
	case "caddyfile":
		if strings.TrimSpace(r.Raw) == "" {
			return fmt.Errorf("caddyfile: empty")
		}
	default:
		return fmt.Errorf("unknown action %q", r.Action)
	}
	return nil
}

// Validate checks a snippet (its body is checked by adapting it).
func (s Snippet) Validate() error {
	if !ValidName(s.ID) {
		return fmt.Errorf("invalid snippet name %q (a-z, 0-9, - _)", s.ID)
	}
	if s.Kind != SnippetImport && s.Kind != SnippetRoute {
		return fmt.Errorf("unknown snippet kind %q", s.Kind)
	}
	if strings.TrimSpace(s.Body) == "" {
		return fmt.Errorf("snippet %s is empty", s.ID)
	}
	return nil
}
