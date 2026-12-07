// Package psk generates WireGuard preshared keys and encrypts them at rest.
//
// A preshared key is a 32-byte secret shared by the two ends of one WireGuard
// peer pair and mixed into the handshake. Unlike a private key it has to be
// known to the portal, which writes it into both the machine's and the
// concentrator's configuration, so the database only ever holds it encrypted
// with a key that lives in the configuration, not next to the data.
package psk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// keyLen is the size of both a WireGuard preshared key and the AES-256 key that
// encrypts it.
const keyLen = 32

// sealedPrefix versions the stored format so the scheme can change later
// without guessing what an existing row holds.
const sealedPrefix = "v1:"

// Generate returns a fresh preshared key in the format of "wg genpsk": 32
// random bytes, standard base64.
func Generate() (string, error) {
	b := make([]byte, keyLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// Valid reports whether s is a well-formed preshared key. Every key is checked
// before it is written into a config, so a damaged value can never inject a
// directive into the line it is written on.
func Valid(s string) bool {
	if len(s) != 44 {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == keyLen
}

// Cipher seals and opens preshared keys with AES-256-GCM.
type Cipher struct {
	aead cipher.AEAD
}

// ParseKey decodes the encryption key from the configuration: 32 bytes written
// as 64 hex characters or as standard base64 (what "openssl rand -hex 32" and
// "openssl rand -base64 32" print).
func ParseKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := hex.DecodeString(s); err == nil && len(b) == keyLen {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == keyLen {
		return b, nil
	}
	return nil, fmt.Errorf("the key must be %d bytes, as 64 hex characters or base64 (openssl rand -base64 32)", keyLen)
}

// NewCipher builds a Cipher from a 32-byte key.
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != keyLen {
		return nil, fmt.Errorf("psk encryption key must be %d bytes, got %d", keyLen, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead}, nil
}

// Seal encrypts a preshared key. context is authenticated but not stored: the
// caller passes what identifies the row (the machine-endpoint link), so a
// ciphertext copied onto another link fails to open instead of silently
// handing one link's key to another.
func (c *Cipher) Seal(key, context string) (string, error) {
	if !Valid(key) {
		return "", errors.New("refusing to seal a malformed preshared key")
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := c.aead.Seal(nonce, nonce, []byte(key), []byte(context))
	return sealedPrefix + base64.StdEncoding.EncodeToString(out), nil
}

// ErrUndecryptable is returned when a stored key cannot be opened: the wrong
// encryption key is configured, or the row was tampered with or moved. The
// error deliberately carries nothing of the stored value.
var ErrUndecryptable = errors.New("preshared key cannot be decrypted (wrong psk_key, or a damaged row)")

// Open decrypts a value produced by Seal with the same context.
func (c *Cipher) Open(sealed, context string) (string, error) {
	raw, ok := strings.CutPrefix(sealed, sealedPrefix)
	if !ok {
		return "", ErrUndecryptable
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(b) < c.aead.NonceSize() {
		return "", ErrUndecryptable
	}
	n := c.aead.NonceSize()
	plain, err := c.aead.Open(nil, b[:n], b[n:], []byte(context))
	if err != nil || !Valid(string(plain)) {
		return "", ErrUndecryptable
	}
	return string(plain), nil
}
