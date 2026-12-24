// Package model holds the panel's desired configuration. The panel's database
// is the source of truth; the Caddy JSON is always derived from these types.
package model

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// TLSMode is how a site obtains its certificate.
type TLSMode string

const (
	TLSInternal   TLSMode = "internal"    // Caddy's built-in CA (PKI app)
	TLSLocalACME  TLSMode = "local_acme"  // external local ACME (step-ca, another Caddy)
	TLSPublicACME TLSMode = "public_acme" // Let's Encrypt / ZeroSSL
	TLSCustom     TLSMode = "custom"      // uploaded certificate files
	TLSNone       TLSMode = "none"        // plain http://
	TLSInherit    TLSMode = ""            // use base domain / global default
)

// AllTLSModes lists the modes in UI order.
var AllTLSModes = []TLSMode{TLSInternal, TLSLocalACME, TLSPublicACME, TLSCustom, TLSNone}

// Implemented reports whether the generator supports the mode in this build.
func (m TLSMode) Implemented() bool { return m.Valid() }

// Valid reports whether m is a known mode.
func (m TLSMode) Valid() bool {
	if m == TLSInherit {
		return true
	}
	for _, x := range AllTLSModes {
		if x == m {
			return true
		}
	}
	return false
}

// NeedsInternet reports whether the mode requires outbound internet access.
func (m TLSMode) NeedsInternet() bool { return m == TLSPublicACME }

// Scheme of an upstream.
type Scheme string

const (
	SchemeHTTP  Scheme = "http"
	SchemeHTTPS Scheme = "https"
	SchemeH2C   Scheme = "h2c"
)

// Upstream is one backend of a reverse_proxy.
type Upstream struct {
	Dial   string `json:"dial"`   // host:port, e.g. grafana:3000
	Scheme Scheme `json:"scheme"` // http | https | h2c
	// For https upstreams with self-signed certs. Shown with a warning in UI.
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	TLSServerName      string `json:"tls_server_name,omitempty"`
}

// Site is one published site: hosts + rules + TLS mode.
type Site struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Hosts   []string `json:"hosts"` // full host names, e.g. grafana.home.lan
	Enabled bool     `json:"enabled"`
	TLSMode TLSMode  `json:"tls_mode"`
	// TLS mode parameters: CA for internal, issuer for ACME, uploaded
	// certificate for custom; FallbackInternal adds the built-in CA as a
	// second issuer ("if ACME fails, use the local CA").
	CAID             string     `json:"ca_id,omitempty"`
	IssuerID         string     `json:"issuer_id,omitempty"`
	CertID           string     `json:"cert_id,omitempty"`
	FallbackInternal bool       `json:"fallback_internal,omitempty"`
	LANOnly          bool       `json:"lan_only"`
	Upstreams        []Upstream `json:"upstreams"`
	// Container binding (optional): the route was created from a container.
	ContainerName string `json:"container_name,omitempty"`
	FromLabels    bool   `json:"from_labels,omitempty"`
	// Show a maintenance page when the backend is unreachable (502/503/504).
	MaintenancePage bool        `json:"maintenance_page"`
	Opts            SiteOptions `json:"opts"`
	CreatedAt       time.Time   `json:"created_at"`
	UpdatedAt       time.Time   `json:"updated_at"`
}

// BaseDomain is a domain suffix offered when publishing (e.g. home.lan).
type BaseDomain struct {
	ID         int64   `json:"id"`
	Domain     string  `json:"domain"`
	DefaultTLS TLSMode `json:"default_tls"`
	IsDefault  bool    `json:"is_default"`
}

// Settings are the global options managed by the panel.
type Settings struct {
	Offline        bool    `json:"offline"`
	DefaultTLS     TLSMode `json:"default_tls"`
	DefaultCA      string  `json:"default_ca,omitempty"`     // for internal
	DefaultIssuer  string  `json:"default_issuer,omitempty"` // for ACME modes
	ACMEEmail      string  `json:"acme_email"`
	ACMEStaging    bool    `json:"acme_staging"`
	PanelHost      string  `json:"panel_host"`      // e.g. panel.home.lan; empty = not published
	PanelUpstream  string  `json:"panel_upstream"`  // e.g. panel:8080
	CAName         string  `json:"ca_name"`         // display name of the local CA
	RootPublishing bool    `json:"root_publishing"` // serve root cert on http://ca.<base>
	RootHost       string  `json:"root_host"`       // e.g. ca.home.lan
	ActiveProbe    bool    `json:"active_probe"`
	AutoPublish    bool    `json:"auto_publish"` // berth.enable=true label
	// History retention: versions beyond the newest HistoryKeep, and versions
	// older than HistoryDays, are deleted together with the certificates,
	// keys and credentials only they still referred to. 0 means no limit.
	HistoryKeep int    `json:"history_keep"`
	HistoryDays int    `json:"history_days"`
	HTTPPort    int    `json:"http_port"`
	HTTPSPort   int    `json:"https_port"`
	AdminListen string `json:"admin_listen"` // read-only in UI
	// OnDemandAsk is the panel URL Caddy asks before an on-demand
	// certificate (tls.automation.on_demand.permission, module http).
	// Set from PANEL_ASK_URL; read-only in UI.
	OnDemandAsk string `json:"on_demand_ask,omitempty"`
	// AutomateNames are extra names Caddy keeps certificates for
	// (tls.certificates.automate), e.g. for services outside the HTTP app.
	AutomateNames []string `json:"automate_names,omitempty"`
	// RawApps are extra Caddy apps in JSON ({"layer4": {...}}), merged into
	// the generated config as-is (the escape hatch for whole apps).
	RawApps json.RawMessage `json:"raw_apps,omitempty"`
	// Server holds Caddy's global options (Server page).
	Server ServerOptions `json:"server,omitempty"`
}

// ReservedApps are generated by the panel and cannot be overridden.
var ReservedApps = []string{"http", "tls", "pki"}

// ParseRawApps checks the raw apps object.
func ParseRawApps(text string) (json.RawMessage, error) {
	text = strings.TrimSpace(text)
	if text == "" || text == "{}" {
		return nil, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	for k, v := range m {
		for _, r := range ReservedApps {
			if k == r {
				return nil, fmt.Errorf("app %q is generated by the panel; use its pages instead", k)
			}
		}
		if len(v) == 0 || v[0] != '{' {
			return nil, fmt.Errorf("app %q must be a JSON object", k)
		}
	}
	return json.RawMessage(text), nil
}

// DefaultSettings returns safe offline-friendly defaults.
func DefaultSettings() Settings {
	return Settings{
		Offline:       false,
		DefaultTLS:    TLSInternal,
		PanelUpstream: "panel:8080",
		CAName:        "Berth Local CA",
		ActiveProbe:   true,
		HTTPPort:      80,
		HTTPSPort:     443,
		AdminListen:   "unix//run/caddy/admin.sock|0660",
		HistoryKeep:   DefaultHistoryKeep,
	}
}

// DefaultHistoryKeep is how many config versions are kept unless the
// administrator chooses otherwise.
const DefaultHistoryKeep = 500

// Desired is the complete model the generator turns into Caddy JSON.
type Desired struct {
	Settings Settings
	Sites    []Site
	PKI      PKI
	// FilesDir is where uploaded PEM files are materialized; the path must be
	// the same inside the Caddy container.
	FilesDir string
	// Secrets maps secret blob IDs to their decrypted values (EAB MAC keys,
	// DNS provider parameters, basic_auth hashes). Build inlines them.
	Secrets map[string]string
	// Snippets are the reusable Caddyfile fragments sites import.
	Snippets []Snippet
	// LogDir is Caddy's log directory (same path inside the Caddy
	// container). Empty disables file logs: the panel log and access logs.
	LogDir string
	// Clients is the panel's client authority and its accepted certificates,
	// for the sites that ask for them. It is not part of the versioned model.
	Clients ClientTrust
}

var (
	labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	dialRe  = regexp.MustCompile(`^[A-Za-z0-9._-]+:[0-9]{1,5}$`)
)

// ValidHost validates a host name (optionally a leading "*." wildcard) or IP.
func ValidHost(h string) error {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return fmt.Errorf("empty host")
	}
	if len(h) > 253 {
		return fmt.Errorf("host too long: %s", h)
	}
	labels := strings.Split(h, ".")
	for i, l := range labels {
		if i == 0 && l == "*" && len(labels) > 1 {
			continue
		}
		if !labelRe.MatchString(l) {
			return fmt.Errorf("invalid host %q", h)
		}
	}
	return nil
}

// ValidDial validates an upstream host:port.
func ValidDial(d string) error {
	if !dialRe.MatchString(d) {
		return fmt.Errorf("invalid upstream %q (expected host:port)", d)
	}
	return nil
}

var nonDNS = regexp.MustCompile(`[^a-z0-9-]+`)

// SanitizeLabel turns a container/service name into a valid DNS label.
func SanitizeLabel(s string) string {
	s = strings.ToLower(strings.TrimPrefix(s, "/"))
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.ReplaceAll(s, ".", "-")
	s = nonDNS.ReplaceAllString(s, "")
	s = strings.Trim(s, "-")
	if len(s) > 63 {
		s = strings.Trim(s[:63], "-")
	}
	if s == "" {
		s = "app"
	}
	return s
}

// Validate checks a site before saving.
func (s *Site) Validate() error {
	if len(s.Hosts) == 0 {
		return fmt.Errorf("at least one host is required")
	}
	for _, h := range s.Hosts {
		if err := ValidHost(h); err != nil {
			return err
		}
	}
	if len(s.Upstreams) == 0 && !s.Opts.HasFragment() {
		return fmt.Errorf("at least one upstream is required (or rules that answer every request)")
	}
	for _, u := range s.Upstreams {
		if u.Scheme != s.Upstreams[0].Scheme {
			return fmt.Errorf("all upstreams of a site must use the same scheme")
		}
		if err := ValidDial(u.Dial); err != nil {
			return err
		}
		switch u.Scheme {
		case SchemeHTTP, SchemeHTTPS, SchemeH2C:
		default:
			return fmt.Errorf("invalid scheme %q", u.Scheme)
		}
	}
	if !s.TLSMode.Valid() {
		return fmt.Errorf("invalid TLS mode %q", s.TLSMode)
	}
	if err := s.Opts.Validate(); err != nil {
		return err
	}
	// Proxy and log options go into Caddy's JSON as they are, without the
	// fragment policy, so no field of them may carry a secret reference.
	for _, part := range []struct {
		what string
		v    any
	}{{"proxy options", s.Opts.Proxy}, {"log options", s.Opts.Log}, {"upstreams", s.Upstreams}} {
		raw, err := json.Marshal(part.v)
		if err != nil {
			return err
		}
		if err := NoSecretRefs(part.what, string(raw)); err != nil {
			return err
		}
	}
	if !s.TLSMode.Implemented() {
		return fmt.Errorf("TLS mode %q is not available yet", s.TLSMode)
	}
	return nil
}

// TLSChoice is a resolved TLS mode with its parameters.
type TLSChoice struct {
	Mode     TLSMode
	CAID     string
	Issuer   string // "" with public_acme = built-in Let's Encrypt
	Cert     string
	Fallback bool
}

// EffectiveTLS resolves the inherited mode against global settings.
func (s *Site) EffectiveTLS(st Settings) TLSMode { return s.ResolveTLS(st, nil).Mode }

// ResolveTLS resolves inheritance and offline mode. pki may be nil (then
// issuer "publicness" is judged by mode only).
func (s *Site) ResolveTLS(st Settings, pki *PKI) TLSChoice {
	c := TLSChoice{Mode: s.TLSMode, CAID: s.CAID, Issuer: s.IssuerID, Cert: s.CertID, Fallback: s.FallbackInternal}
	if c.Mode == TLSInherit {
		c = TLSChoice{Mode: st.DefaultTLS, CAID: st.DefaultCA, Issuer: st.DefaultIssuer}
		if c.Mode == TLSInherit {
			c.Mode = TLSInternal
		}
	}
	if c.Mode != TLSInternal {
		c.CAID = ""
	} else if c.CAID == "" {
		c.CAID = LocalCAID
	}
	if c.Mode != TLSLocalACME && c.Mode != TLSPublicACME {
		c.Issuer, c.Fallback = "", false
	}
	if c.Mode != TLSCustom {
		c.Cert = ""
	}
	if st.Offline && c.NeedsInternet(pki) {
		c = TLSChoice{Mode: TLSInternal, CAID: LocalCAID}
	}
	return c
}

// NeedsInternet reports whether the choice requires outbound access.
func (c TLSChoice) NeedsInternet(pki *PKI) bool {
	if c.Mode == TLSPublicACME {
		return true
	}
	if c.Mode == TLSLocalACME && pki != nil {
		if i := pki.Issuer(c.Issuer); i != nil && i.Public {
			return true
		}
	}
	return false
}

// CheckRefs verifies the choice against the PKI (issuer kinds, CA and
// certificate existence).
func (c TLSChoice) CheckRefs(p *PKI) error {
	switch c.Mode {
	case TLSInternal:
		if p.CA(c.CAID) == nil {
			return fmt.Errorf("unknown CA %q", c.CAID)
		}
	case TLSLocalACME:
		i := p.Issuer(c.Issuer)
		if i == nil {
			return fmt.Errorf("choose a local ACME source")
		}
		if i.Public {
			return fmt.Errorf("source %s is public: use the public ACME mode", i.Name)
		}
	case TLSPublicACME:
		if c.Issuer != "" {
			i := p.Issuer(c.Issuer)
			if i == nil {
				return fmt.Errorf("unknown certificate source %q", c.Issuer)
			}
			if !i.Public {
				return fmt.Errorf("source %s is local: use the local ACME mode", i.Name)
			}
		}
	case TLSCustom:
		if p.Cert(c.Cert) == nil {
			return fmt.Errorf("choose an uploaded certificate")
		}
	}
	return nil
}
