package model

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// LocalCAID is Caddy's default PKI authority.
const LocalCAID = "local"

// PKI is the certificate part of the model: authorities, ACME sources,
// uploaded certificates, the ACME server and wildcard rules. It is stored as
// one JSON document and versioned with the rest of the model. Private keys,
// certificate files and credentials are not stored here: they live in the
// encrypted blob store and are referenced by ID.
type PKI struct {
	CAs        []CA         `json:"cas"`
	Issuers    []Issuer     `json:"issuers"`
	Certs      []CustomCert `json:"certs"`
	ACMEServer ACMEServer   `json:"acme_server"`
	Wildcards  []Wildcard   `json:"wildcards"`
	// CertWarnDays: warn this many days before an uploaded certificate expires.
	CertWarnDays int `json:"cert_warn_days"`
}

// CA is one authority of Caddy's pki app (apps.pki.certificate_authorities).
type CA struct {
	ID                   string  `json:"id"`
	Name                 string  `json:"name"`
	RootCN               string  `json:"root_cn,omitempty"`
	IntermediateCN       string  `json:"intermediate_cn,omitempty"`
	IntermediateLifetime string  `json:"intermediate_lifetime,omitempty"` // Go duration, e.g. 168h
	MaintenanceInterval  string  `json:"maintenance_interval,omitempty"`
	RenewalWindowRatio   float64 `json:"renewal_window_ratio,omitempty"`
	// Imported key pairs (blob IDs). Empty = Caddy generates its own.
	RootCert         string `json:"root_cert,omitempty"`
	RootKey          string `json:"root_key,omitempty"`
	IntermediateCert string `json:"intermediate_cert,omitempty"`
	IntermediateKey  string `json:"intermediate_key,omitempty"`
}

// Challenge types an ACME issuer may use.
const (
	ChallengeDefault = ""
	ChallengeHTTP    = "http-01"
	ChallengeALPN    = "tls-alpn-01"
	ChallengeDNS     = "dns-01"
)

// KeyTypes accepted by tls.automation.policies[].key_type.
var KeyTypes = []string{"ed25519", "p256", "p384", "rsa2048", "rsa4096"}

// Issuer is an entry of the "certificate sources" directory: an ACME server
// (step-ca, another Caddy, Let's Encrypt, ZeroSSL…).
type Issuer struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Public    bool   `json:"public"`    // needs internet; refused in offline mode
	Directory string `json:"directory"` // ACME directory URL
	RootCert  string `json:"root_cert,omitempty"`
	Email     string `json:"email,omitempty"`
	EABKeyID  string `json:"eab_key_id,omitempty"`
	EABMacKey string `json:"eab_mac_key,omitempty"` // secret blob ID
	Challenge string `json:"challenge,omitempty"`
	// DNS-01: provider module name (dns.providers.<name>) and a secret blob
	// holding its parameters as a JSON object of strings.
	DNSProvider     string   `json:"dns_provider,omitempty"`
	DNSCredentials  string   `json:"dns_credentials,omitempty"`
	DNSResolvers    []string `json:"dns_resolvers,omitempty"`
	PreferredRootCN []string `json:"preferred_root_cn,omitempty"`
	KeyType         string   `json:"key_type,omitempty"`
}

// CustomCert is an uploaded certificate + key pair.
type CustomCert struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	CertBlob string    `json:"cert_blob"`
	KeyBlob  string    `json:"key_blob"`
	Subjects []string  `json:"subjects"`
	Issuer   string    `json:"issuer"`
	NotAfter time.Time `json:"not_after"`
}

// ACMEServer turns Caddy into an ACME CA for the LAN (acme_server handler).
type ACMEServer struct {
	Enabled       bool     `json:"enabled"`
	Host          string   `json:"host"`
	CAID          string   `json:"ca_id"`
	Lifetime      string   `json:"lifetime,omitempty"`
	Resolvers     []string `json:"resolvers,omitempty"`
	Challenges    []string `json:"challenges,omitempty"`
	AllowWildcard bool     `json:"allow_wildcard"`
	AllowDomains  []string `json:"allow_domains,omitempty"`
	AllowIPRanges []string `json:"allow_ip_ranges,omitempty"`
	DenyDomains   []string `json:"deny_domains,omitempty"`
	LANOnly       bool     `json:"lan_only"`
}

// DirectoryURL is what ACME clients point at.
func (a ACMEServer) DirectoryURL() string {
	ca := a.CAID
	if ca == "" {
		ca = LocalCAID
	}
	return "https://" + a.Host + "/acme/" + ca + "/directory"
}

// Wildcard issues one *.domain certificate used by every subdomain site.
type Wildcard struct {
	Domain string  `json:"domain"` // home.lan → *.home.lan
	Mode   TLSMode `json:"mode"`   // internal | local_acme | public_acme
	CAID   string  `json:"ca_id,omitempty"`
	Issuer string  `json:"issuer,omitempty"`
}

// Covers reports whether host is a direct subdomain of the wildcard.
func (w Wildcard) Covers(host string) bool {
	rest, ok := strings.CutSuffix(host, "."+w.Domain)
	return ok && rest != "" && !strings.Contains(rest, ".")
}

// DefaultPKI is the initial PKI: only Caddy's local CA.
func DefaultPKI(caName string) PKI {
	if caName == "" {
		caName = "Berth Local CA"
	}
	return PKI{
		CAs:          []CA{{ID: LocalCAID, Name: caName}},
		ACMEServer:   ACMEServer{CAID: LocalCAID, LANOnly: true, Lifetime: "12h"},
		CertWarnDays: 14,
	}
}

// CA returns the authority with id.
func (p *PKI) CA(id string) *CA {
	for i := range p.CAs {
		if p.CAs[i].ID == id {
			return &p.CAs[i]
		}
	}
	return nil
}

// Issuer returns the issuer with id.
func (p *PKI) Issuer(id string) *Issuer {
	for i := range p.Issuers {
		if p.Issuers[i].ID == id {
			return &p.Issuers[i]
		}
	}
	return nil
}

// Cert returns the uploaded certificate with id.
func (p *PKI) Cert(id string) *CustomCert {
	for i := range p.Certs {
		if p.Certs[i].ID == id {
			return &p.Certs[i]
		}
	}
	return nil
}

// Blobs lists every blob ID the PKI references.
func (p *PKI) Blobs() []string {
	var out []string
	add := func(ids ...string) {
		for _, id := range ids {
			if id != "" {
				out = append(out, id)
			}
		}
	}
	for _, c := range p.CAs {
		add(c.RootCert, c.RootKey, c.IntermediateCert, c.IntermediateKey)
	}
	for _, i := range p.Issuers {
		add(i.RootCert, i.EABMacKey, i.DNSCredentials)
	}
	for _, c := range p.Certs {
		add(c.CertBlob, c.KeyBlob)
	}
	return out
}

var (
	idRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	providerRe = regexp.MustCompile(`^[a-z0-9_]+$`)
)

// ValidID checks a CA/issuer identifier (used in Caddy JSON and URLs).
func ValidID(id string) error {
	if !idRe.MatchString(id) {
		return fmt.Errorf("invalid id %q: use a-z, 0-9, - and _ (max 32)", id)
	}
	return nil
}

func validDuration(name, s string) error {
	if s == "" {
		return nil
	}
	if _, err := ParseDuration(s); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// ParseDuration accepts Go durations plus a "d" (day) suffix, like Caddy.
func ParseDuration(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseFloat(d, 64)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n * 24 * float64(time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

// Validate checks the CA.
func (c *CA) Validate() error {
	if err := ValidID(c.ID); err != nil {
		return err
	}
	if err := validDuration("intermediate_lifetime", c.IntermediateLifetime); err != nil {
		return err
	}
	if err := validDuration("maintenance_interval", c.MaintenanceInterval); err != nil {
		return err
	}
	if c.RenewalWindowRatio < 0 || c.RenewalWindowRatio >= 1 {
		return fmt.Errorf("renewal_window_ratio must be between 0 and 1")
	}
	if (c.RootCert == "") != (c.RootKey == "") {
		return fmt.Errorf("root certificate and key must be imported together")
	}
	if (c.IntermediateCert == "") != (c.IntermediateKey == "") {
		return fmt.Errorf("intermediate certificate and key must be imported together")
	}
	return nil
}

// Validate checks the issuer.
func (i *Issuer) Validate() error {
	if err := ValidID(i.ID); err != nil {
		return err
	}
	u, err := url.Parse(i.Directory)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("directory must be an https:// URL")
	}
	switch i.Challenge {
	case ChallengeDefault, ChallengeHTTP, ChallengeALPN:
	case ChallengeDNS:
		if !providerRe.MatchString(i.DNSProvider) {
			return fmt.Errorf("dns-01 needs a DNS provider")
		}
	default:
		return fmt.Errorf("invalid challenge %q", i.Challenge)
	}
	if i.KeyType != "" && !contains(KeyTypes, i.KeyType) {
		return fmt.Errorf("invalid key type %q", i.KeyType)
	}
	if (i.EABKeyID == "") != (i.EABMacKey == "") {
		return fmt.Errorf("EAB needs both key ID and MAC key")
	}
	for _, r := range i.DNSResolvers {
		if err := validResolver(r); err != nil {
			return err
		}
	}
	return nil
}

// Validate checks the ACME server settings.
func (a *ACMEServer) Validate() error {
	if !a.Enabled {
		return nil
	}
	if err := ValidHost(a.Host); err != nil || strings.HasPrefix(a.Host, "*") {
		return fmt.Errorf("ACME server host: invalid %q", a.Host)
	}
	if err := validDuration("lifetime", a.Lifetime); err != nil {
		return err
	}
	for _, c := range a.Challenges {
		if c != ChallengeHTTP && c != ChallengeALPN && c != ChallengeDNS {
			return fmt.Errorf("invalid challenge %q", c)
		}
	}
	for _, r := range a.Resolvers {
		if err := validResolver(r); err != nil {
			return err
		}
	}
	for _, d := range append(append([]string{}, a.AllowDomains...), a.DenyDomains...) {
		if err := ValidHost(d); err != nil {
			return err
		}
	}
	for _, r := range a.AllowIPRanges {
		if _, _, err := net.ParseCIDR(r); err != nil {
			return fmt.Errorf("invalid IP range %q", r)
		}
	}
	return nil
}

func validResolver(r string) error {
	h := r
	if host, _, err := net.SplitHostPort(r); err == nil {
		h = host
	}
	if net.ParseIP(h) == nil && ValidHost(h) != nil {
		return fmt.Errorf("invalid resolver %q", r)
	}
	return nil
}

// Validate checks the whole PKI for internal consistency.
func (p *PKI) Validate() error {
	ids := map[string]bool{}
	for i := range p.CAs {
		if err := p.CAs[i].Validate(); err != nil {
			return fmt.Errorf("CA %s: %w", p.CAs[i].ID, err)
		}
		if ids[p.CAs[i].ID] {
			return fmt.Errorf("duplicate CA %s", p.CAs[i].ID)
		}
		ids[p.CAs[i].ID] = true
	}
	if !ids[LocalCAID] {
		return fmt.Errorf("the local CA cannot be removed")
	}
	iss := map[string]bool{}
	for i := range p.Issuers {
		if err := p.Issuers[i].Validate(); err != nil {
			return fmt.Errorf("issuer %s: %w", p.Issuers[i].ID, err)
		}
		if iss[p.Issuers[i].ID] {
			return fmt.Errorf("duplicate issuer %s", p.Issuers[i].ID)
		}
		iss[p.Issuers[i].ID] = true
	}
	if err := p.ACMEServer.Validate(); err != nil {
		return err
	}
	if p.ACMEServer.Enabled && p.CA(p.ACMEServer.CAID) == nil && p.ACMEServer.CAID != "" {
		return fmt.Errorf("ACME server: unknown CA %s", p.ACMEServer.CAID)
	}
	seen := map[string]bool{}
	for _, w := range p.Wildcards {
		if err := ValidHost(w.Domain); err != nil || strings.HasPrefix(w.Domain, "*") {
			return fmt.Errorf("wildcard: invalid domain %q", w.Domain)
		}
		if seen[w.Domain] {
			return fmt.Errorf("duplicate wildcard *.%s", w.Domain)
		}
		seen[w.Domain] = true
		switch w.Mode {
		case TLSInternal:
			if w.CAID != "" && p.CA(w.CAID) == nil {
				return fmt.Errorf("wildcard *.%s: unknown CA %s", w.Domain, w.CAID)
			}
		case TLSLocalACME, TLSPublicACME:
			i := p.Issuer(w.Issuer)
			if i == nil {
				return fmt.Errorf("wildcard *.%s: choose a certificate source", w.Domain)
			}
			if i.Public && i.Challenge != ChallengeDNS {
				return fmt.Errorf("wildcard *.%s: public CAs issue wildcards only via DNS-01", w.Domain)
			}
		default:
			return fmt.Errorf("wildcard *.%s: mode must be internal or ACME", w.Domain)
		}
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
