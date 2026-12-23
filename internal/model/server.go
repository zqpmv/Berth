package model

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// DefaultLogDir is where Caddy writes log files in the Docker stack; the
// directory is a volume shared read-only with the panel (Logs page). File
// outputs are names inside it, never paths.
const DefaultLogDir = "/var/log/caddy"

// PanelLogName is the panel-managed Caddy log (warnings, errors and
// certificate events) the Overview and Logs pages read.
const PanelLogName = "caddy.log"

// AccessLogName is the access log file of one site.
func AccessLogName(siteID string) string { return "access-" + siteID + ".log" }

// ServerOptions are Caddy's global options (Server page). Everything maps to
// the Caddyfile global options documented at caddyserver.com/docs/caddyfile/options;
// admin, persist_config and storage stay panel-managed (shown read-only).
type ServerOptions struct {
	// General.
	Debug                bool     `json:"debug,omitempty"`
	DefaultBind          []string `json:"default_bind,omitempty"`
	GracePeriod          string   `json:"grace_period,omitempty"`
	ShutdownDelay        string   `json:"shutdown_delay,omitempty"`
	StorageCleanInterval string   `json:"storage_clean_interval,omitempty"`
	// Order lines ("my_directive before respond") are put in front of every
	// Caddyfile fragment the panel adapts; they matter for plugin directives.
	Order []string `json:"order,omitempty"`
	// AutoHTTPS: "", off, disable_redirects, ignore_loaded_certs, disable_certs.
	AutoHTTPS string `json:"auto_https,omitempty"`

	// Logging: the default logger and extra named loggers.
	DefaultLog NamedLog   `json:"default_log,omitempty"`
	Logs       []NamedLog `json:"logs,omitempty"`

	// Metrics.
	Metrics         bool `json:"metrics,omitempty"`
	MetricsPerHost  bool `json:"metrics_per_host,omitempty"`
	MetricsCatchall bool `json:"metrics_catchall,omitempty"`
	MetricsOTLP     bool `json:"metrics_otlp,omitempty"`

	// TLS (global).
	RenewInterval      string   `json:"renew_interval,omitempty"`
	OCSPInterval       string   `json:"ocsp_interval,omitempty"`
	OCSPStaplingOff    bool     `json:"ocsp_stapling_off,omitempty"`
	RenewalWindowRatio string   `json:"renewal_window_ratio,omitempty"`
	DefaultSNI         string   `json:"default_sni,omitempty"`
	FallbackSNI        string   `json:"fallback_sni,omitempty"`
	KeyType            string   `json:"key_type,omitempty"`
	CertLifetime       string   `json:"cert_lifetime,omitempty"`
	TLSResolvers       []string `json:"tls_resolvers,omitempty"`
	PreferredSmallest  bool     `json:"preferred_smallest,omitempty"`
	PreferredRootCN    []string `json:"preferred_root_cn,omitempty"`
	PreferredAnyCN     []string `json:"preferred_any_cn,omitempty"`
	ECH                []string `json:"ech,omitempty"` // public names
	// ECHDNS is the certificate source (a DNS-01 issuer) whose DNS provider
	// and credentials publish the ECH configs as HTTPS records (tls app
	// "dns"). Without it ECH works only for clients configured by hand.
	ECHDNS string `json:"ech_dns,omitempty"`

	// Per listener: the HTTPS server (:443) and the HTTP server (:80).
	HTTPS ServerConf `json:"https,omitempty"`
	HTTP  ServerConf `json:"http,omitempty"`

	// ErrorPages are the default error pages of every site (handle_errors at
	// server level); a site's own pages take precedence.
	ErrorPages []ErrorPage `json:"error_pages,omitempty"`
	Compiled   *Compiled   `json:"compiled,omitempty"`
}

// AutoHTTPSModes are the documented auto_https values.
var AutoHTTPSModes = []string{"off", "disable_redirects", "ignore_loaded_certs", "disable_certs"}

// ServerConf is the `servers` block of one listener.
type ServerConf struct {
	ProxyProtocol        bool     `json:"proxy_protocol,omitempty"`
	ProxyProtocolTimeout string   `json:"proxy_protocol_timeout,omitempty"`
	ProxyProtocolAllow   []string `json:"proxy_protocol_allow,omitempty"`
	ProxyProtocolDeny    []string `json:"proxy_protocol_deny,omitempty"`
	ProxyProtocolPolicy  string   `json:"proxy_protocol_policy,omitempty"` // fallback_policy

	ReadBody   string `json:"read_body,omitempty"`
	ReadHeader string `json:"read_header,omitempty"`
	Write      string `json:"write,omitempty"`
	Idle       string `json:"idle,omitempty"`

	KeepaliveInterval string `json:"keepalive_interval,omitempty"`
	KeepaliveIdle     string `json:"keepalive_idle,omitempty"`
	KeepaliveCount    int    `json:"keepalive_count,omitempty"`

	TrustedProxies  []string `json:"trusted_proxies,omitempty"` // CIDRs or private_ranges
	TrustedStrict   bool     `json:"trusted_strict,omitempty"`
	TrustedUnix     bool     `json:"trusted_unix,omitempty"`
	ClientIPHeaders []string `json:"client_ip_headers,omitempty"`

	MaxHeaderSize    string   `json:"max_header_size,omitempty"`
	Protocols        []string `json:"protocols,omitempty"` // h1 h2 h2c h3
	StrictSNIHost    string   `json:"strict_sni_host,omitempty"`
	ZeroRTTOff       bool     `json:"zero_rtt_off,omitempty"`
	LogCredentials   bool     `json:"log_credentials,omitempty"`
	EnableFullDuplex bool     `json:"enable_full_duplex,omitempty"`
	Trace            bool     `json:"trace,omitempty"`
}

// ProxyProtocolPolicies are the documented fallback_policy values.
var ProxyProtocolPolicies = []string{"ignore", "use", "reject", "require", "skip"}

// NamedLog is one Caddy logger (the `log` global option).
type NamedLog struct {
	Name   string   `json:"name,omitempty"`
	Output string   `json:"output,omitempty"` // stderr, stdout, file, discard
	File   string   `json:"file,omitempty"`   // file name inside the log directory
	Roll   LogRoll  `json:"roll,omitempty"`
	Format string   `json:"format,omitempty"` // json, console
	Level  string   `json:"level,omitempty"`
	Incl   []string `json:"include,omitempty"`
	Excl   []string `json:"exclude,omitempty"`
}

// Any reports whether the logger differs from Caddy's defaults.
func (l NamedLog) Any() bool {
	return l.Output != "" || l.Format != "" || l.Level != "" || len(l.Incl) > 0 || len(l.Excl) > 0
}

// LogRoll is the rotation of a file output.
type LogRoll struct {
	SizeMB   int  `json:"roll_size_mb,omitempty"`
	Keep     int  `json:"roll_keep,omitempty"`
	KeepDays int  `json:"roll_keep_days,omitempty"`
	Disabled bool `json:"roll_disabled,omitempty"`
}

var (
	LogOutputs = []string{"stderr", "stdout", "file", "discard"}
	LogFormats = []string{"json", "console"}
	LogLevels  = []string{"DEBUG", "INFO", "WARN", "ERROR"}
)

// SiteLog is the access log of a site (the `log` directive). The file is
// always AccessLogName(site) so the Logs page can read it.
type SiteLog struct {
	Enabled bool        `json:"enabled,omitempty"`
	Format  string      `json:"format,omitempty"` // json (default), console
	Roll    LogRoll     `json:"roll,omitempty"`
	Filters []LogFilter `json:"filters,omitempty"`
	// SkipPaths are not logged (log_skip with a path matcher).
	SkipPaths []string `json:"skip_paths,omitempty"`
}

// LogFilter changes one field of the access log (format filter).
type LogFilter struct {
	Field string `json:"field"` // e.g. request>headers>Authorization
	Op    string `json:"op"`    // delete, replace, hash, ip_mask, query_delete, cookie_delete
	Value string `json:"value,omitempty"`
}

// LogFilterOps are the supported filter operations.
var LogFilterOps = []string{"delete", "replace", "hash", "ip_mask", "query_delete", "cookie_delete"}

var (
	fieldRe   = regexp.MustCompile(`^[A-Za-z0-9_-]+(>[A-Za-z0-9_-]+)*$`)
	logNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	nsRe      = regexp.MustCompile(`^[a-z0-9_.-]+$`)
	orderRe   = regexp.MustCompile(`^[a-z][a-z0-9_]* (first|last|(before|after) [a-z][a-z0-9_]*)$`)
	headerRe  = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	ratioRe   = regexp.MustCompile(`^0?\.[0-9]+$|^1(\.0+)?$`)
)

// Validate checks a site's access log settings.
func (l SiteLog) Validate() error {
	if l.Format != "" && !contains(LogFormats, l.Format) {
		return fmt.Errorf("log format %q is not supported", l.Format)
	}
	if err := l.Roll.validate(); err != nil {
		return err
	}
	ops := map[string]string{}
	for _, f := range l.Filters {
		if prev, ok := ops[f.Field]; ok && (prev != f.Op || (f.Op != "query_delete" && f.Op != "cookie_delete")) {
			return fmt.Errorf("log filter: field %s has two filters; Caddy allows one per field", f.Field)
		}
		ops[f.Field] = f.Op
		if !fieldRe.MatchString(f.Field) {
			return fmt.Errorf("log filter: invalid field %q (use request>headers>Name)", f.Field)
		}
		switch f.Op {
		case "delete", "hash":
		case "replace":
		case "ip_mask":
			if _, err := ipMask(f.Value); err != nil {
				return err
			}
		case "query_delete", "cookie_delete":
			if f.Value == "" {
				return fmt.Errorf("log filter %s on %s needs a name", f.Op, f.Field)
			}
		default:
			return fmt.Errorf("unknown log filter %q", f.Op)
		}
	}
	for _, p := range l.SkipPaths {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t\n{}") {
			return fmt.Errorf("skip path %q must start with / and have no spaces", p)
		}
	}
	return nil
}

// IPMask parses "16" or "16 32" (IPv4 and IPv6 prefix lengths).
func IPMask(v string) (int, int, error) {
	m, err := ipMask(v)
	return m[0], m[1], err
}

func ipMask(v string) ([2]int, error) {
	f := strings.Fields(v)
	out := [2]int{24, 64}
	if len(f) == 0 || len(f) > 2 {
		return out, fmt.Errorf("ip_mask needs an IPv4 prefix length and an optional IPv6 one, e.g. 24 64")
	}
	for i, s := range f {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || (i == 0 && n > 32) || n > 128 {
			return out, fmt.Errorf("ip_mask: invalid prefix length %q", s)
		}
		out[i] = n
	}
	return out, nil
}

func (r LogRoll) validate() error {
	if r.SizeMB < 0 || r.Keep < 0 || r.KeepDays < 0 || r.SizeMB > 10240 || r.Keep > 1000 || r.KeepDays > 3650 {
		return fmt.Errorf("log rotation values are out of range")
	}
	return nil
}

func (l NamedLog) validate(def bool) error {
	if !def && !logNameRe.MatchString(l.Name) {
		return fmt.Errorf("log name %q: use lowercase letters, digits and _", l.Name)
	}
	if !def && (l.Name == "default" || strings.HasPrefix(l.Name, "cp_")) {
		return fmt.Errorf("log name %q is reserved", l.Name)
	}
	if l.Output != "" && !contains(LogOutputs, l.Output) {
		return fmt.Errorf("log %s: unknown output %q", l.Name, l.Output)
	}
	if l.Output == "file" {
		if l.File == "" {
			return fmt.Errorf("log %s: file name is required", l.Name)
		}
		if err := LogFileName(l.File); err != nil {
			return err
		}
	}
	if l.Format != "" && !contains(LogFormats, l.Format) {
		return fmt.Errorf("log %s: unknown format %q", l.Name, l.Format)
	}
	if l.Level != "" && !contains(LogLevels, l.Level) {
		return fmt.Errorf("log %s: unknown level %q", l.Name, l.Level)
	}
	for _, ns := range append(append([]string{}, l.Incl...), l.Excl...) {
		if !nsRe.MatchString(ns) {
			return fmt.Errorf("log %s: invalid logger name %q", l.Name, ns)
		}
	}
	// Caddy: with both lists set, every element must be a superspace or
	// subspace of one in the other list.
	if len(l.Incl) > 0 && len(l.Excl) > 0 {
		for _, e := range l.Excl {
			ok := false
			for _, i := range l.Incl {
				ok = ok || e == i || strings.HasPrefix(e, i+".") || strings.HasPrefix(i, e+".")
			}
			if !ok {
				return fmt.Errorf("log %s: exclude %q must be inside one of the included loggers", l.Name, e)
			}
		}
		for _, i := range l.Incl {
			ok := false
			for _, e := range l.Excl {
				ok = ok || e == i || strings.HasPrefix(e, i+".") || strings.HasPrefix(i, e+".")
			}
			if !ok {
				return fmt.Errorf("log %s: include %q must contain or be inside one of the excluded loggers", l.Name, i)
			}
		}
	}
	return l.Roll.validate()
}

var logFileRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}\.log$`)

// LogFileName checks a log file name (no directories) and keeps the files
// the panel manages out of reach.
func LogFileName(n string) error {
	if !logFileRe.MatchString(n) || strings.Contains(n, "..") {
		return fmt.Errorf("log file %q must be a plain name like errors.log (it is written to the log directory)", n)
	}
	if n == PanelLogName || strings.HasPrefix(n, "access-") {
		return fmt.Errorf("log file %q is managed by the panel", n)
	}
	return nil
}

func validCIDRs(what string, list []string, allowPrivate bool) error {
	for _, c := range list {
		if allowPrivate && c == "private_ranges" {
			continue
		}
		if _, err := netip.ParsePrefix(c); err != nil {
			if _, err2 := netip.ParseAddr(c); err2 != nil {
				return fmt.Errorf("%s: %q is not an IP range", what, c)
			}
		}
	}
	return nil
}

func (c ServerConf) validate(name string) error {
	for _, d := range [][2]string{{"proxy_protocol timeout", c.ProxyProtocolTimeout}, {"read_body", c.ReadBody},
		{"read_header", c.ReadHeader}, {"write", c.Write}, {"idle", c.Idle},
		{"keepalive_interval", c.KeepaliveInterval}, {"keepalive_idle", c.KeepaliveIdle}} {
		if err := validDuration(name+": "+d[0], d[1]); err != nil {
			return err
		}
	}
	if c.KeepaliveCount < 0 || c.KeepaliveCount > 1000 {
		return fmt.Errorf("%s: keepalive_count is out of range", name)
	}
	if err := validCIDRs(name+": proxy_protocol allow", c.ProxyProtocolAllow, false); err != nil {
		return err
	}
	if err := validCIDRs(name+": proxy_protocol deny", c.ProxyProtocolDeny, false); err != nil {
		return err
	}
	if c.ProxyProtocolPolicy != "" && !contains(ProxyProtocolPolicies, c.ProxyProtocolPolicy) {
		return fmt.Errorf("%s: unknown fallback_policy %q", name, c.ProxyProtocolPolicy)
	}
	if err := validCIDRs(name+": trusted_proxies", c.TrustedProxies, true); err != nil {
		return err
	}
	for _, h := range c.ClientIPHeaders {
		if !headerRe.MatchString(h) {
			return fmt.Errorf("%s: invalid header %q", name, h)
		}
	}
	if c.MaxHeaderSize != "" && !sizeRe.MatchString(c.MaxHeaderSize) {
		return fmt.Errorf("%s: max_header_size: invalid size %q", name, c.MaxHeaderSize)
	}
	for _, p := range c.Protocols {
		if !contains([]string{"h1", "h2", "h2c", "h3"}, p) {
			return fmt.Errorf("%s: unknown protocol %q", name, p)
		}
	}
	if c.StrictSNIHost != "" && c.StrictSNIHost != "on" && c.StrictSNIHost != "insecure_off" {
		return fmt.Errorf("%s: strict_sni_host must be on or insecure_off", name)
	}
	return nil
}

// Validate checks the global options.
func (o *ServerOptions) Validate() error {
	for _, d := range [][2]string{{"grace_period", o.GracePeriod}, {"shutdown_delay", o.ShutdownDelay},
		{"storage_clean_interval", o.StorageCleanInterval}, {"renew_interval", o.RenewInterval},
		{"ocsp_interval", o.OCSPInterval}, {"cert_lifetime", o.CertLifetime}} {
		if err := validDuration(d[0], d[1]); err != nil {
			return err
		}
	}
	for _, b := range o.DefaultBind {
		h := strings.TrimSuffix(strings.TrimPrefix(b, "["), "]")
		if _, err := netip.ParseAddr(h); err != nil && ValidHost(b) != nil {
			return fmt.Errorf("default_bind: %q is not an address", b)
		}
	}
	for _, l := range o.Order {
		if !orderRe.MatchString(l) {
			return fmt.Errorf("order: %q must be \"<directive> first|last|before <d>|after <d>\"", l)
		}
	}
	if o.AutoHTTPS != "" && !contains(AutoHTTPSModes, o.AutoHTTPS) {
		return fmt.Errorf("unknown auto_https %q", o.AutoHTTPS)
	}
	if o.RenewalWindowRatio != "" && !ratioRe.MatchString(o.RenewalWindowRatio) {
		return fmt.Errorf("renewal_window_ratio must be between 0 and 1, e.g. 0.33")
	}
	if o.KeyType != "" && !contains(KeyTypes, o.KeyType) {
		return fmt.Errorf("unknown key_type %q", o.KeyType)
	}
	for _, h := range append([]string{o.DefaultSNI, o.FallbackSNI}, o.ECH...) {
		if h != "" && ValidHost(h) != nil {
			return fmt.Errorf("invalid host name %q", h)
		}
	}
	if o.ECHDNS != "" && len(o.ECH) == 0 {
		return fmt.Errorf("ECH publication needs an ECH public name")
	}
	for _, r := range o.TLSResolvers {
		if strings.ContainsAny(r, " \t{}\"") || r == "" {
			return fmt.Errorf("tls_resolvers: invalid resolver %q", r)
		}
	}
	if err := o.DefaultLog.validate(true); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, l := range o.Logs {
		if err := l.validate(false); err != nil {
			return err
		}
		if seen[l.Name] {
			return fmt.Errorf("log %q is defined twice", l.Name)
		}
		seen[l.Name] = true
	}
	if err := o.HTTPS.validate("https"); err != nil {
		return err
	}
	if err := o.HTTP.validate("http"); err != nil {
		return err
	}
	for _, p := range o.ErrorPages {
		if !codesRe.MatchString(p.Codes) {
			return fmt.Errorf("error page: invalid status codes %q", p.Codes)
		}
	}
	return nil
}
