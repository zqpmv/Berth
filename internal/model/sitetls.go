package model

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
)

// SiteTLS are the per-site options of the TLS handshake (the site's TLS
// connection policy in Caddy): protocol versions, cipher suites, curves and
// client certificates. Empty fields keep Caddy's defaults.
type SiteTLS struct {
	ProtocolMin string   `json:"protocol_min,omitempty"` // tls1.2 | tls1.3
	ProtocolMax string   `json:"protocol_max,omitempty"`
	Ciphers     []string `json:"ciphers,omitempty"` // TLS 1.2 only
	Curves      []string `json:"curves,omitempty"`
	// ClientAuth is the client_auth mode; ClientCAs are the PEM certificates
	// of the authorities whose client certificates are accepted.
	ClientAuth string `json:"client_auth,omitempty"`
	ClientCAs  string `json:"client_cas,omitempty"`
	// PanelClients accepts the client certificates the panel issued (and has
	// not revoked) instead of the certificates of ClientCAs.
	PanelClients bool `json:"panel_clients,omitempty"`
}

// ClientTrust is what a site with PanelClients trusts: the panel's client
// authority (PEM) and the certificates it issued that are still accepted.
type ClientTrust struct {
	CACert string
	// OldCAs are replaced authorities whose certificates were left working.
	OldCAs []string
	Leaves []string
}

// The values Caddy documents for the tls directive.
var (
	TLSProtocols = []string{"tls1.2", "tls1.3"}
	// TLS 1.3 suites are not configurable, so only TLS 1.2 ones are offered.
	TLSCiphers = []string{
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
		"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
		"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
		"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
	}
	TLSCurves       = []string{"x25519mlkem768", "x25519", "secp256r1", "secp384r1", "secp521r1"}
	ClientAuthModes = []string{"request", "require", "verify_if_given", "require_and_verify"}
)

const maxClientCAs = 20

// Any reports whether anything differs from Caddy's defaults.
func (t SiteTLS) Any() bool {
	return t.ProtocolMin != "" || t.ProtocolMax != "" || len(t.Ciphers) > 0 || len(t.Curves) > 0 ||
		t.ClientAuth != "" || strings.TrimSpace(t.ClientCAs) != "" || t.PanelClients
}

// Verifies reports whether client certificates are checked against ClientCAs.
func (t SiteTLS) Verifies() bool {
	return t.ClientAuth == "verify_if_given" || t.ClientAuth == "require_and_verify"
}

// ClientCACerts parses ClientCAs.
func (t SiteTLS) ClientCACerts() ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(strings.TrimSpace(t.ClientCAs))
	for len(rest) > 0 {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, fmt.Errorf("client CAs: not PEM (expected -----BEGIN CERTIFICATE----- blocks)")
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("client CAs: a %s block instead of a certificate", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("client CAs: %w", err)
		}
		if !c.IsCA {
			return nil, fmt.Errorf("client CAs: %q is not a CA certificate; paste the authority that signs the client certificates, not a client certificate", c.Subject.CommonName)
		}
		out = append(out, c)
		rest = []byte(strings.TrimSpace(string(rest)))
	}
	if len(out) > maxClientCAs {
		return nil, fmt.Errorf("client CAs: at most %d certificates", maxClientCAs)
	}
	return out, nil
}

// Validate checks the values against what Caddy documents.
func (t SiteTLS) Validate() error {
	for _, p := range []string{t.ProtocolMin, t.ProtocolMax} {
		if p != "" && !contains(TLSProtocols, p) {
			return fmt.Errorf("unknown TLS protocol %q", p)
		}
	}
	if t.ProtocolMin == "tls1.3" && t.ProtocolMax == "tls1.2" {
		return fmt.Errorf("the minimum TLS version is above the maximum")
	}
	for _, c := range t.Ciphers {
		if !contains(TLSCiphers, c) {
			return fmt.Errorf("unknown cipher suite %q", c)
		}
	}
	if len(t.Ciphers) > 0 && t.ProtocolMin == "tls1.3" {
		return fmt.Errorf("cipher suites apply to TLS 1.2 only, and the minimum version is TLS 1.3")
	}
	for _, c := range t.Curves {
		if !contains(TLSCurves, c) {
			return fmt.Errorf("unknown curve %q", c)
		}
	}
	if t.ClientAuth != "" && !contains(ClientAuthModes, t.ClientAuth) {
		return fmt.Errorf("unknown client_auth mode %q", t.ClientAuth)
	}
	cas, err := t.ClientCACerts()
	if err != nil {
		return err
	}
	switch {
	case t.PanelClients && !t.Verifies():
		return fmt.Errorf("certificates issued by the panel are accepted only in the modes require_and_verify and verify_if_given")
	case t.PanelClients && len(cas) > 0:
		return fmt.Errorf("choose one: certificates issued by the panel or your own client CAs")
	case t.PanelClients:
	case t.Verifies() && len(cas) == 0:
		return fmt.Errorf("client_auth %s needs the CA certificates that sign the client certificates", t.ClientAuth)
	case !t.Verifies() && len(cas) > 0:
		return fmt.Errorf("client CAs are given, but the mode %q does not verify certificates: choose require_and_verify or verify_if_given", t.ClientAuth)
	}
	return nil
}
