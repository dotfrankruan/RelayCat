// Package ss2022 implements Shadowsocks 2022 key handling for the two supported
// AEAD methods and SIP023 multi-user identities. Key material is generated only
// with crypto/rand and validated strictly against the algorithm's key length.
package ss2022

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const (
	MethodAES128 = "2022-blake3-aes-128-gcm"
	MethodAES256 = "2022-blake3-aes-256-gcm"
)

var (
	ErrUnsupportedMethod = errors.New("unsupported shadowsocks 2022 method")
	ErrInvalidKey        = errors.New("invalid shadowsocks 2022 key")
	ErrInvalidUserName   = errors.New("invalid sip023 user name")
	userNameRe           = regexp.MustCompile(`^[a-z][a-z0-9_]{2,31}$`)
)

// KeyLength returns the exact PSK length in bytes for a supported method.
func KeyLength(method string) (int, error) {
	switch method {
	case MethodAES128:
		return 16, nil
	case MethodAES256:
		return 32, nil
	default:
		return 0, fmt.Errorf("%w: %q", ErrUnsupportedMethod, method)
	}
}

// SupportedMethod reports whether method is one of the phase-1 methods.
func SupportedMethod(method string) bool {
	_, err := KeyLength(method)
	return err == nil
}

// GenerateKey creates a fresh PSK with crypto/rand and returns standard padded
// base64 (as required by SS2022 / sing-box).
func GenerateKey(method string) (string, error) {
	n, err := KeyLength(method)
	if err != nil {
		return "", err
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", fmt.Errorf("generate ss2022 key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// ValidateKey enforces canonical standard base64 and the exact decoded key
// length for method. It rejects whitespace, URL-safe base64 and wrong lengths.
func ValidateKey(method, key string) error {
	n, err := KeyLength(method)
	if err != nil {
		return err
	}
	if key == "" || len(key) > 64 || strings.TrimSpace(key) != key {
		return fmt.Errorf("%w: key must be canonical base64", ErrInvalidKey)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(key)
	if err != nil {
		return fmt.Errorf("%w: key is not valid standard base64", ErrInvalidKey)
	}
	if len(raw) != n {
		return fmt.Errorf("%w: %s requires %d bytes, got %d", ErrInvalidKey, method, n, len(raw))
	}
	if base64.StdEncoding.EncodeToString(raw) != key {
		return fmt.Errorf("%w: key is not canonical base64", ErrInvalidKey)
	}
	return nil
}

// CompositePassword builds the SIP023 client password "serverPSK:userPSK".
func CompositePassword(method, serverPSK, userPSK string) (string, error) {
	if err := ValidateKey(method, serverPSK); err != nil {
		return "", err
	}
	if err := ValidateKey(method, userPSK); err != nil {
		return "", err
	}
	return serverPSK + ":" + userPSK, nil
}

// ParseCompositePassword validates and splits a SIP023 client password. It is
// used to verify exported configuration and fuzzed against malformed input.
func ParseCompositePassword(method, password string) (serverPSK, userPSK string, err error) {
	parts := strings.Split(password, ":")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("%w: expected serverPSK:userPSK", ErrInvalidKey)
	}
	if err := ValidateKey(method, parts[0]); err != nil {
		return "", "", err
	}
	if err := ValidateKey(method, parts[1]); err != nil {
		return "", "", err
	}
	if parts[0] == parts[1] {
		return "", "", fmt.Errorf("%w: server and user keys must differ", ErrInvalidKey)
	}
	return parts[0], parts[1], nil
}

// ValidateUserName checks a SIP023 identity name safe for sing-box logs/config.
func ValidateUserName(name string) error {
	if !userNameRe.MatchString(name) {
		return ErrInvalidUserName
	}
	return nil
}

// NewUserName deterministically derives a short, unique, lowercase identity from
// the device and credential IDs.
func NewUserName(deviceID, credentialID string) (string, error) {
	clean := func(s string) string {
		var b strings.Builder
		for _, r := range strings.ToLower(s) {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	d, c := clean(deviceID), clean(credentialID)
	if len(d) < 6 || len(c) < 6 {
		return "", ErrInvalidUserName
	}
	name := "d" + d[:5] + "_" + c[:6]
	if err := ValidateUserName(name); err != nil {
		return "", err
	}
	return name, nil
}
