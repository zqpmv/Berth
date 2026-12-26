// Package clientpki issues the client certificates the panel hands out for
// mutual TLS: a self-signed authority of its own (never Caddy's site CA) and
// leaf certificates for client authentication.
package clientpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

const (
	caLifetime = 10 * 365 * 24 * time.Hour
	// MaxDays is the longest validity of a client certificate.
	MaxDays = 3650
	// DefaultDays is offered in the form.
	DefaultDays = 365
)

var nameRe = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._@-]{0,62}[\p{L}\p{N}]$|^[\p{L}\p{N}]$`)

// ValidName checks the name that becomes the certificate's common name.
func ValidName(name string) error {
	if !nameRe.MatchString(name) {
		return errors.New("name: 1-64 letters, digits, spaces and . _ @ - ; it must start and end with a letter or digit")
	}
	return nil
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

func pemBlock(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

// NewCA creates the client authority: an ECDSA P-256 root that may sign leaf
// certificates only.
func NewCA(now time.Time) (certPEM string, keyDER []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, err
	}
	sn, err := serial()
	if err != nil {
		return "", nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: "Berth client CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return "", nil, err
	}
	keyDER, err = x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", nil, err
	}
	return pemBlock("CERTIFICATE", der), keyDER, nil
}

// ParseCert reads one PEM certificate.
func ParseCert(certPEM string) (*x509.Certificate, error) {
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, errors.New("not a PEM certificate")
	}
	return x509.ParseCertificate(b.Bytes)
}

// Issued is a new client certificate with its private key. The key exists
// only here: the caller hands it to the user and forgets it.
type Issued struct {
	Cert    *x509.Certificate
	CertPEM string
	KeyPEM  string
	Serial  string // hex
	key     *ecdsa.PrivateKey
	ca      *x509.Certificate
}

// Issue signs a client certificate for name, valid for the given number of
// days but never beyond the authority itself.
func Issue(caCertPEM string, caKeyDER []byte, name string, days int, now time.Time) (*Issued, error) {
	if err := ValidName(name); err != nil {
		return nil, err
	}
	if days < 1 || days > MaxDays {
		return nil, fmt.Errorf("validity: 1 to %d days", MaxDays)
	}
	ca, err := ParseCert(caCertPEM)
	if err != nil {
		return nil, fmt.Errorf("client CA: %w", err)
	}
	k, err := x509.ParsePKCS8PrivateKey(caKeyDER)
	if err != nil {
		return nil, fmt.Errorf("client CA key: %w", err)
	}
	caKey, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("client CA key: not an ECDSA key")
	}
	if !now.Before(ca.NotAfter) {
		return nil, errors.New("the client CA has expired")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(time.Duration(days) * 24 * time.Hour)
	if notAfter.After(ca.NotAfter) {
		notAfter = ca.NotAfter
	}
	tpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &Issued{Cert: cert, CertPEM: pemBlock("CERTIFICATE", der), KeyPEM: pemBlock("PRIVATE KEY", keyDER),
		Serial: hex.EncodeToString(sn.Bytes()), key: key, ca: ca}, nil
}

// P12 packs the certificate, its key and the authority into a PKCS #12 file
// for browsers and operating systems (AES-256, PBKDF2: the format OpenSSL 3
// writes by default).
func (i *Issued) P12(password string) ([]byte, error) {
	return pkcs12.Modern.Encode(i.key, i.Cert, []*x509.Certificate{i.ca}, password)
}

// P12Legacy is P12 in the old format (3DES, SHA-1). It protects the key
// poorly, and exists because Apple's keychain on many macOS and iOS versions
// rejects the modern format with "MAC verification failed".
func (i *Issued) P12Legacy(password string) ([]byte, error) {
	return pkcs12.Legacy.Encode(i.key, i.Cert, []*x509.Certificate{i.ca}, password)
}

// LiveAuthorities returns those of the replaced authorities cas (PEM) that
// have not expired and signed at least one of leaves (PEM): the rest no
// longer need to be trusted.
func LiveAuthorities(cas, leaves []string, now time.Time) []string {
	var parsed []*x509.Certificate
	for _, l := range leaves {
		if c, err := ParseCert(l); err == nil {
			parsed = append(parsed, c)
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, p := range cas {
		ca, err := ParseCert(p)
		if err != nil || !now.Before(ca.NotAfter) || seen[p] {
			continue
		}
		for _, l := range parsed {
			if l.CheckSignatureFrom(ca) == nil {
				seen[p] = true
				out = append(out, p)
				break
			}
		}
	}
	return out
}
