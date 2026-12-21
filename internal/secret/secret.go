// Package secret encrypts private keys and credentials stored in the
// database (AES-256-GCM). The key comes from a Docker secret file.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrNoKey is returned when encryption is needed but no key is configured.
var ErrNoKey = errors.New("no encryption key configured (PANEL_SECRET_KEY_FILE): private keys and credentials cannot be stored")

// Box seals and opens values.
type Box struct{ aead cipher.AEAD }

// New derives a box from key material: 32 bytes base64 are used as-is, any
// other text is hashed with SHA-256.
func New(material []byte) (*Box, error) {
	text := strings.TrimSpace(string(material))
	if text == "" {
		return nil, errors.New("empty encryption key")
	}
	key, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(key) != 32 {
		sum := sha256.Sum256([]byte(text))
		key = sum[:]
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// FromFile loads key material from path ("" → nil box, no error).
func FromFile(path string) (*Box, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading encryption key: %w", err)
	}
	return New(b)
}

// Seal encrypts plain; the nonce is prepended.
func (b *Box) Seal(plain []byte) ([]byte, error) {
	if b == nil {
		return nil, ErrNoKey
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return b.aead.Seal(nonce, nonce, plain, nil), nil
}

// Open decrypts a value produced by Seal.
func (b *Box) Open(sealed []byte) ([]byte, error) {
	if b == nil {
		return nil, ErrNoKey
	}
	n := b.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("ciphertext too short")
	}
	out, err := b.aead.Open(nil, sealed[:n], sealed[n:], nil)
	if err != nil {
		return nil, errors.New("decryption failed: wrong PANEL_SECRET_KEY_FILE?")
	}
	return out, nil
}
