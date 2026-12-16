package sshmgr

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net"

	xssh "golang.org/x/crypto/ssh"
)

// HostKeyChangedError indicates the server presented a different host key than
// the one pinned at registration. RelayCat stops immediately and surfaces this
// error to the user; it never auto-trusts the new key.
type HostKeyChangedError struct {
	Host                string
	ExpectedFingerprint string
	ActualFingerprint   string
	ActualType          string
}

func (e *HostKeyChangedError) Error() string {
	return fmt.Sprintf("SSH host key changed for %s: expected %s, got %s (%s); connection refused. Verify the server out-of-band before re-registering it.",
		e.Host, e.ExpectedFingerprint, e.ActualFingerprint, e.ActualType)
}

// IsHostKeyChanged reports whether err is a host-key change error.
func IsHostKeyChanged(err error) bool {
	var target *HostKeyChangedError
	return errors.As(err, &target)
}

// ParseHostKey parses an authorized_keys-style public key line.
func ParseHostKey(line string) (xssh.PublicKey, error) {
	pub, _, _, _, err := xssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, fmt.Errorf("parse host key: %w", err)
	}
	return pub, nil
}

// AuthorizedKeyLine renders a public key in single-line authorized_keys form
// without options or comment.
func AuthorizedKeyLine(pub xssh.PublicKey) string {
	return string(bytes.TrimSpace(xssh.MarshalAuthorizedKey(pub)))
}

// Fingerprint returns the OpenSSH SHA256 fingerprint.
func Fingerprint(pub xssh.PublicKey) string {
	return xssh.FingerprintSHA256(pub)
}

// FixedHostKey returns a HostKeyCallback that accepts only the exact pinned
// key. It never uses InsecureIgnoreHostKey. A mismatch returns a
// *HostKeyChangedError so callers can notify the user and audit the event.
func FixedHostKey(host string, expected xssh.PublicKey) xssh.HostKeyCallback {
	expectedFP := Fingerprint(expected)
	expectedMarshaled := expected.Marshal()
	return func(hostname string, remote net.Addr, key xssh.PublicKey) error {
		return checkPinnedHostKey(host, hostname, expectedFP, expectedMarshaled, key)
	}
}

func checkPinnedHostKey(host, hostname, expectedFP string, expectedMarshaled []byte, key xssh.PublicKey) error {
	if key != nil && bytes.Equal(key.Marshal(), expectedMarshaled) {
		return nil
	}
	actualFP, actualType := "unknown", "unknown"
	if key != nil {
		actualFP = Fingerprint(key)
		actualType = key.Type()
	}
	return &HostKeyChangedError{Host: host, ExpectedFingerprint: expectedFP, ActualFingerprint: actualFP, ActualType: actualType}
}

// HostKeyAlgorithmsFor restricts negotiation to the algorithm family of the
// pinned key, so the server presents the same key type for comparison.
func HostKeyAlgorithmsFor(pub xssh.PublicKey) []string {
	if pub == nil {
		return nil
	}
	switch pub.Type() {
	case xssh.KeyAlgoRSA:
		return []string{xssh.KeyAlgoRSASHA512, xssh.KeyAlgoRSASHA256, xssh.KeyAlgoRSA}
	case xssh.KeyAlgoED25519, xssh.KeyAlgoECDSA256, xssh.KeyAlgoECDSA384, xssh.KeyAlgoECDSA521:
		return []string{pub.Type()}
	default:
		return []string{pub.Type()}
	}
}

// GenerateHostSigner is a test/server helper that creates an ed25519 host key.
func GenerateHostSigner() (xssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return xssh.NewSignerFromKey(priv)
}

// GenerateRSAHostSigner is a test helper for RSA host-key algorithm handling.
func GenerateRSAHostSigner(bits int) (xssh.Signer, error) {
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, err
	}
	return xssh.NewSignerFromKey(key)
}
