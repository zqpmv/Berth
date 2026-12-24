package caddycfg

import (
	"fmt"
	"strings"

	"github.com/zqpmv/Berth/internal/model"
)

// SiteCaddyfile renders a site as an equivalent Caddyfile block. It is for
// learning and migration only; the panel never feeds it back into Caddy.
func SiteCaddyfile(s model.Site, st model.Settings, pki model.PKI) string {
	var b strings.Builder
	ch := s.ResolveTLS(st, &pki)
	mode := ch.Mode
	addrs := make([]string, len(s.Hosts))
	for i, h := range s.Hosts {
		if mode == model.TLSNone {
			addrs[i] = "http://" + h
		} else {
			addrs[i] = h
		}
	}
	fmt.Fprintf(&b, "%s {\n", strings.Join(addrs, ", "))
	b.WriteString(tlsCaddyfile(ch, st, pki))
	b.WriteString(siteTLSCaddyfile(s.Opts.TLS))
	if s.LANOnly {
		b.WriteString("\t@outside not remote_ip private_ranges\n\trespond @outside \"Forbidden: LAN only\" 403\n")
	}
	if ips := s.Opts.Access.AllowIPs; len(ips) > 0 {
		fmt.Fprintf(&b, "\t@denied not remote_ip %s\n\trespond @denied \"Forbidden\" 403\n", strings.Join(ips, " "))
	}
	if s.Opts.HasFragment() {
		b.WriteString(fragmentBody(s))
	}
	if len(s.Upstreams) > 0 {
		b.WriteString(proxyCaddyfile(s.Upstreams, s.Opts.Proxy, "", "\t"))
	}
	if s.MaintenancePage {
		b.WriteString("\thandle_errors 502 503 504 {\n\t\trespond \"Service temporarily unavailable\" 503\n\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// tlsCaddyfile renders the tls directive for a resolved choice.
func tlsCaddyfile(ch model.TLSChoice, st model.Settings, pki model.PKI) string {
	var b strings.Builder
	switch ch.Mode {
	case model.TLSInternal:
		if ch.CAID == "" || ch.CAID == LocalCAID {
			return "\ttls internal\n"
		}
		fmt.Fprintf(&b, "\ttls {\n\t\tissuer internal {\n\t\t\tca %s\n\t\t}\n\t}\n", ch.CAID)
	case model.TLSCustom:
		if c := pki.Cert(ch.Cert); c != nil {
			fmt.Fprintf(&b, "\ttls %s %s\n", BlobPath("", c.CertBlob), BlobPath("", c.KeyBlob))
		}
	case model.TLSPublicACME, model.TLSLocalACME:
		is := pki.Issuer(ch.Issuer)
		if is == nil && !ch.Fallback && !st.ACMEStaging {
			if st.ACMEEmail != "" {
				fmt.Fprintf(&b, "\ttls %s\n", st.ACMEEmail)
			}
			return b.String()
		}
		b.WriteString("\ttls {\n")
		if is != nil && is.KeyType != "" {
			fmt.Fprintf(&b, "\t\tkey_type %s\n", is.KeyType)
		}
		b.WriteString("\t\tissuer acme {\n")
		if is == nil {
			if st.ACMEStaging {
				fmt.Fprintf(&b, "\t\t\tdir %s\n", LEStaging)
			}
			if st.ACMEEmail != "" {
				fmt.Fprintf(&b, "\t\t\temail %s\n", st.ACMEEmail)
			}
		} else {
			fmt.Fprintf(&b, "\t\t\tdir %s\n", is.Directory)
			if is.RootCert != "" {
				fmt.Fprintf(&b, "\t\t\ttrusted_roots %s\n", BlobPath("", is.RootCert))
			}
			if is.Email != "" {
				fmt.Fprintf(&b, "\t\t\temail %s\n", is.Email)
			}
			if is.EABKeyID != "" {
				fmt.Fprintf(&b, "\t\t\teab %s <mac_key>\n", is.EABKeyID)
			}
			switch is.Challenge {
			case model.ChallengeHTTP:
				b.WriteString("\t\t\tdisable_tlsalpn_challenge\n")
			case model.ChallengeALPN:
				b.WriteString("\t\t\tdisable_http_challenge\n")
			case model.ChallengeDNS:
				fmt.Fprintf(&b, "\t\t\tdns %s <credentials>\n", is.DNSProvider)
				if len(is.DNSResolvers) > 0 {
					fmt.Fprintf(&b, "\t\t\tresolvers %s\n", strings.Join(is.DNSResolvers, " "))
				}
			}
			if len(is.PreferredRootCN) > 0 {
				fmt.Fprintf(&b, "\t\t\tpreferred_chains {\n\t\t\t\troot_common_name %s\n\t\t\t}\n", strings.Join(quoteAll(is.PreferredRootCN), " "))
			}
		}
		b.WriteString("\t\t}\n")
		if ch.Fallback {
			b.WriteString("\t\tissuer internal\n")
		}
		b.WriteString("\t}\n")
	}
	return b.String()
}

func quoteAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = fmt.Sprintf("%q", s)
	}
	return out
}

// siteTLSCaddyfile renders the handshake options as a second tls directive
// (Caddy merges it with the one that chooses the certificate).
func siteTLSCaddyfile(t model.SiteTLS) string {
	if !t.Any() {
		return ""
	}
	var b strings.Builder
	b.WriteString("\ttls {\n")
	switch {
	case t.ProtocolMin != "" && t.ProtocolMax != "":
		fmt.Fprintf(&b, "\t\tprotocols %s %s\n", t.ProtocolMin, t.ProtocolMax)
	case t.ProtocolMin != "":
		fmt.Fprintf(&b, "\t\tprotocols %s\n", t.ProtocolMin)
	case t.ProtocolMax != "":
		fmt.Fprintf(&b, "\t\tprotocols tls1.2 %s\n", t.ProtocolMax)
	}
	if len(t.Ciphers) > 0 {
		fmt.Fprintf(&b, "\t\tciphers %s\n", strings.Join(t.Ciphers, " "))
	}
	if len(t.Curves) > 0 {
		fmt.Fprintf(&b, "\t\tcurves %s\n", strings.Join(t.Curves, " "))
	}
	if t.ClientAuth != "" {
		fmt.Fprintf(&b, "\t\tclient_auth {\n\t\t\tmode %s\n", t.ClientAuth)
		if cas, err := t.ClientCACerts(); err == nil && len(cas) > 0 {
			b.WriteString("\t\t\ttrust_pool inline {\n")
			for _, c := range cas {
				fmt.Fprintf(&b, "\t\t\t\t# %s\n\t\t\t\ttrust_der <base64 DER>\n", c.Subject.CommonName)
			}
			b.WriteString("\t\t\t}\n")
		}
		if t.PanelClients {
			b.WriteString("\t\t\ttrust_pool inline {\n\t\t\t\t# Berth client CA\n\t\t\t\ttrust_der <base64 DER>\n\t\t\t}\n")
			b.WriteString("\t\t\t# the certificates issued by the panel and not revoked\n\t\t\tverifier leaf {\n\t\t\t\tfile <issued certificates>\n\t\t\t}\n")
		}
		b.WriteString("\t\t}\n")
	}
	b.WriteString("\t}\n")
	return b.String()
}
