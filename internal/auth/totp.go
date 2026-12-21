package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: RFC 6238 TOTP uses HMAC-SHA1; authenticator apps expect it
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"image/png"
	"net/url"
	"strings"
	"time"

	"rsc.io/qr"
)

// TOTP (RFC 6238): SHA-1, 6 digits, 30-second steps, as every authenticator
// app expects. One step of clock drift is accepted either way.
const (
	totpDigits = 6
	totpPeriod = 30
	totpSkew   = 1
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns 20 random bytes (160 bits, the RFC 4226 recommendation).
func NewTOTPSecret() []byte {
	b := make([]byte, 20)
	rand.Read(b)
	return b
}

// TOTPSecretText is the base32 form typed into an app by hand.
func TOTPSecretText(secret []byte) string { return b32.EncodeToString(secret) }

// TOTPURI is the otpauth:// URI encoded in the QR code.
func TOTPURI(issuer, account string, secret []byte) string {
	v := url.Values{}
	v.Set("secret", TOTPSecretText(secret))
	v.Set("issuer", issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", fmt.Sprint(totpDigits))
	v.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + v.Encode()
}

// TOTPQR renders the URI as a PNG.
func TOTPQR(uri string) ([]byte, error) {
	c, err := qr.Encode(uri, qr.M)
	if err != nil {
		return nil, err
	}
	c.Scale = 6
	return c.PNG(), nil
}

func totpAt(secret []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, code%1000000)
}

// TOTPCode returns the code for time t (tests and enrolment hints).
func TOTPCode(secret []byte, t time.Time) string {
	return totpAt(secret, stepCounter(t.Unix()/totpPeriod))
}

// stepCounter turns a time step into the HOTP counter; steps before 1970
// do not occur.
func stepCounter(step int64) uint64 {
	if step < 0 {
		return 0
	}
	return uint64(step)
}

// VerifyTOTP checks a code and returns the time step it matched, so callers
// can refuse a code that was already used (replay).
func VerifyTOTP(secret []byte, code string, t time.Time, lastStep int64) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return 0, false
	}
	now := t.Unix() / totpPeriod
	for d := -totpSkew; d <= totpSkew; d++ {
		step := now + int64(d)
		if step <= lastStep || step < 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(totpAt(secret, stepCounter(step))), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// NewRecoveryCodes returns n one-time codes (shown once) and their hashes.
func NewRecoveryCodes(n int) (codes, hashes []string) {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	for i := 0; i < n; i++ {
		b := make([]byte, 10)
		rand.Read(b)
		var sb strings.Builder
		for j, x := range b {
			if j == 5 {
				sb.WriteByte('-')
			}
			sb.WriteByte(alphabet[int(x)%len(alphabet)])
		}
		codes = append(codes, sb.String())
		hashes = append(hashes, HashToken(sb.String()))
	}
	return codes, hashes
}

// UseRecoveryCode removes a matching code and reports whether it matched.
func UseRecoveryCode(hashes []string, code string) ([]string, bool) {
	h := HashToken(strings.ToLower(strings.TrimSpace(code)))
	for i, x := range hashes {
		if subtle.ConstantTimeCompare([]byte(x), []byte(h)) == 1 {
			return append(append([]string{}, hashes[:i]...), hashes[i+1:]...), true
		}
	}
	return hashes, false
}

// pngOK makes sure the QR package's PNG output decodes (used in tests).
func pngOK(b []byte) bool { _, err := png.Decode(bytes.NewReader(b)); return err == nil }
