// Package backup exports the whole panel (database and the CA keys Caddy
// generated) into one password-encrypted file and restores it, possibly on
// another machine with another panel key.
package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/argon2"
)

// File layout:
//
//	"BERTHBK1\n" | uint32 header length | header JSON | AES-256-GCM(tar.gz)
//
// The key is argon2id(password, salt); the header is the GCM additional
// data, so it cannot be altered either.
const magic = "BERTHBK1\n"

// Ext is the file extension of backups.
const Ext = ".berthbak"

type header struct {
	Format    int       `json:"format"`
	Created   time.Time `json:"created"`
	KDF       string    `json:"kdf"`
	Salt      []byte    `json:"salt"`
	Time      uint32    `json:"time"`
	MemoryKiB uint32    `json:"memory_kib"`
	Threads   uint8     `json:"threads"`
	Nonce     []byte    `json:"nonce"`
}

// MinPasswordLen protects the archive, which holds every secret.
const MinPasswordLen = 12

// ErrPassword is returned for a wrong password or a damaged file.
var ErrPassword = errors.New("wrong password or damaged backup")

func seal(plain []byte, password string) ([]byte, error) {
	if len([]rune(password)) < MinPasswordLen {
		return nil, fmt.Errorf("the backup password needs at least %d characters", MinPasswordLen)
	}
	h := header{Format: 1, Created: time.Now().UTC(), KDF: "argon2id", Time: 3, MemoryKiB: 64 * 1024, Threads: 2,
		Salt: make([]byte, 16), Nonce: make([]byte, 12)}
	rand.Read(h.Salt)
	rand.Read(h.Nonce)
	hb, _ := json.Marshal(h)
	aead, err := gcm(password, h)
	if err != nil {
		return nil, err
	}
	out := append([]byte(magic), 0, 0, 0, 0)
	binary.BigEndian.PutUint32(out[len(magic):], uint32(len(hb))) //nolint:gosec // G115: the header is a few hundred bytes
	out = append(out, hb...)
	return aead.Seal(out, h.Nonce, plain, hb), nil
}

func open(data []byte, password string) ([]byte, header, error) {
	var h header
	if len(data) < len(magic)+4 || string(data[:len(magic)]) != magic {
		return nil, h, errors.New("not a Berth backup file")
	}
	rest := data[len(magic):]
	n := binary.BigEndian.Uint32(rest[:4])
	if int(n) > len(rest)-4 || n > 4096 {
		return nil, h, errors.New("damaged backup header")
	}
	hb := rest[4 : 4+n]
	if err := json.Unmarshal(hb, &h); err != nil || h.Format != 1 || h.KDF != "argon2id" {
		return nil, h, errors.New("unsupported backup format")
	}
	if h.MemoryKiB > 1024*1024 || h.Time > 20 || len(h.Nonce) != 12 {
		return nil, h, errors.New("unsupported backup parameters")
	}
	aead, err := gcm(password, h)
	if err != nil {
		return nil, h, err
	}
	plain, err := aead.Open(nil, h.Nonce, rest[4+n:], hb)
	if err != nil {
		return nil, h, ErrPassword
	}
	return plain, h, nil
}

func gcm(password string, h header) (cipher.AEAD, error) {
	key := argon2.IDKey([]byte(password), h.Salt, h.Time, h.MemoryKiB, h.Threads, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// readAll reads at most max bytes.
func readAll(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("backup larger than %d MiB", max>>20)
	}
	return b, nil
}
