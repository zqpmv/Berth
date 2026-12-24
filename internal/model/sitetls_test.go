package model

import (
	"strings"
	"testing"

	"github.com/zqpmv/Berth/internal/testpki"
)

func TestSiteTLSValidate(t *testing.T) {
	root := testpki.Root("Clients Root")
	ca := string(root.CertPEM)
	leaf := string(root.Leaf(3600e9, "someone").CertPEM)
	ok := []SiteTLS{
		{},
		{ProtocolMin: "tls1.3"},
		{ProtocolMin: "tls1.2", ProtocolMax: "tls1.2", Ciphers: []string{TLSCiphers[0]}, Curves: []string{"x25519"}},
		{ClientAuth: "require"},
		{ClientAuth: "require_and_verify", ClientCAs: ca + "\n" + ca},
		{ClientAuth: "verify_if_given", ClientCAs: "\n  " + ca + "  \n"},
		{ClientAuth: "require_and_verify", PanelClients: true},
		{ClientAuth: "verify_if_given", PanelClients: true},
	}
	for _, c := range ok {
		if err := c.Validate(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	bad := map[string]SiteTLS{
		"unknown TLS protocol":                   {ProtocolMin: "tls1.1"},
		"above the maximum":                      {ProtocolMin: "tls1.3", ProtocolMax: "tls1.2"},
		"unknown cipher":                         {Ciphers: []string{"TLS_AES_128_GCM_SHA256"}}, // a TLS 1.3 suite
		"apply to TLS 1.2 only":                  {ProtocolMin: "tls1.3", Ciphers: []string{TLSCiphers[0]}},
		"unknown curve":                          {Curves: []string{"secp224r1"}},
		"unknown client_auth":                    {ClientAuth: "always"},
		"needs the CA certificates":              {ClientAuth: "require_and_verify"},
		"does not verify":                        {ClientAuth: "require", ClientCAs: ca},
		"does not verify ":                       {ClientCAs: ca}, // CAs without a mode protect nothing
		"issued by the panel are accepted only":  {ClientAuth: "require", PanelClients: true},
		"issued by the panel are accepted only ": {PanelClients: true},
		"choose one":                             {ClientAuth: "require_and_verify", PanelClients: true, ClientCAs: ca},
		"not PEM":                                {ClientAuth: "require_and_verify", ClientCAs: "MIIB..."},
		"instead of a certificate":               {ClientAuth: "require_and_verify", ClientCAs: string(root.KeyPEM)},
		"is not a CA certificate":                {ClientAuth: "require_and_verify", ClientCAs: leaf},
		"at most":                                {ClientAuth: "require_and_verify", ClientCAs: strings.Repeat(ca+"\n", 21)},
	}
	for want, c := range bad {
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), strings.TrimSpace(want)) {
			t.Errorf("%s: got %v", want, err)
		}
	}
	if (SiteTLS{}).Any() || !(SiteTLS{ClientCAs: ca}).Any() {
		t.Error("Any")
	}
}
