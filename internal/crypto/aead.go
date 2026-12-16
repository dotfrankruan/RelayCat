// Package crypto contains RelayCat's small, audited surface of cryptographic
// primitives. RelayCat does not invent its own cryptography: it only composes
// XChaCha20-Poly1305, Argon2id and HKDF-SHA256 from golang.org/x/crypto.
package crypto

import (
	"crypto/rand"
	"errors"
	"fmt"

	"crypto/sha256"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"io"
)

const (
	// KeySize is the size of all symmetric keys used by RelayCat (256 bits).
	KeySize = 32
	// NonceSize is the XChaCha20-Poly1305 nonce size (192 bits).
	NonceSize = chacha20poly1305.NonceSizeX
	// Overhead is the Poly1305 authentication tag size.
	Overhead = chacha20poly1305.Overhead
	// CiphertextVersion is the first byte of every RelayCat AEAD ciphertext.
	CiphertextVersion byte = 1
)

var (
	// ErrDecrypt is returned for every authentication/decryption failure. It is
	// deliberately indistinguishable from "wrong key" or "corrupted data".
	ErrDecrypt = errors.New("relaycat: authentication failed")
	// ErrInvalidCiphertext indicates a structurally invalid ciphertext blob.
	ErrInvalidCiphertext = errors.New("relaycat: invalid ciphertext")
	// ErrInvalidKey indicates an invalid symmetric key length.
	ErrInvalidKey = errors.New("relaycat: invalid key length")
)

// NewKey returns a fresh cryptographically random 256-bit key.
func NewKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	return key, nil
}

// RandomBytes returns n cryptographically random bytes.
func RandomBytes(n int) ([]byte, error) {
	if n <= 0 {
		return nil, errors.New("relaycat: invalid random byte count")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("read random bytes: %w", err)
	}
	return b, nil
}

// Encrypt seals plaintext with XChaCha20-Poly1305 and a fresh random 192-bit
// nonce. The returned blob is: version(1) || nonce(24) || ciphertext || tag(16).
// The caller must supply a unique AAD binding record type, ID and format version.
func Encrypt(key, plaintext, aad []byte) ([]byte, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, ErrInvalidKey
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("init xchacha20poly1305: %w", err)
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	blob := make([]byte, 0, 1+NonceSize+len(plaintext)+Overhead)
	blob = append(blob, CiphertextVersion)
	blob = append(blob, nonce...)
	blob = aead.Seal(blob, nonce, plaintext, aad)
	return blob, nil
}

// Decrypt opens a blob produced by Encrypt. Any modification of the blob, key
// or AAD fails authentication with ErrDecrypt.
func Decrypt(key, blob, aad []byte) ([]byte, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, ErrInvalidKey
	}
	if len(blob) < 1+NonceSize+Overhead {
		return nil, ErrInvalidCiphertext
	}
	if blob[0] != CiphertextVersion {
		return nil, ErrInvalidCiphertext
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("init xchacha20poly1305: %w", err)
	}
	nonce := blob[1 : 1+NonceSize]
	ciphertext := blob[1+NonceSize:]
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// DeriveSubkey derives a 256-bit subkey using HKDF-SHA256.
func DeriveSubkey(secret, salt []byte, info string) ([]byte, error) {
	if len(secret) == 0 {
		return nil, errors.New("relaycat: empty hkdf secret")
	}
	out := make([]byte, KeySize)
	r := hkdf.New(sha256.New, secret, salt, []byte(info))
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, fmt.Errorf("hkdf: %w", err)
	}
	return out, nil
}

// Zero overwrites a byte slice. In Go this is best effort: the runtime may
// have made copies on the heap, in stack spills or in swap. See SECURITY.md.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
