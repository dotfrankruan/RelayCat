package sshmgr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	xssh "golang.org/x/crypto/ssh"
)

// ManagementKey is a newly generated per-server management credential.
type ManagementKey struct {
	PrivateKeyPEM string `json:"-"`
	PublicKey     string `json:"public_key"`
	Fingerprint   string `json:"fingerprint"`
	Type          string `json:"type"`
}

// GenerateManagementKey creates an independent ECDSA P-521 key pair for one
// server. The private key is returned as OpenSSH PEM and is immediately stored
// encrypted in the Vault by the caller.
func GenerateManagementKey(comment string) (ManagementKey, error) {
	if strings.ContainsAny(comment, "\r\n") || len(comment) > 128 {
		return ManagementKey{}, errors.New("invalid key comment")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		return ManagementKey{}, fmt.Errorf("generate ecdsa p-521 key: %w", err)
	}
	block, err := xssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return ManagementKey{}, fmt.Errorf("marshal openssh private key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(block)
	pub, err := xssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		return ManagementKey{}, err
	}
	line := AuthorizedKeyLine(pub)
	if comment != "" {
		line += " " + comment
	}
	return ManagementKey{
		PrivateKeyPEM: string(pemBytes),
		PublicKey:     line,
		Fingerprint:   Fingerprint(pub),
		Type:          pub.Type(),
	}, nil
}

// ParseManagementPrivateKey parses an unencrypted OpenSSH private key stored in
// the Vault. Key material never touches disk in plaintext.
func ParseManagementPrivateKey(privateKeyPEM, publicKeyLine string) (xssh.Signer, xssh.PublicKey, error) {
	signer, err := xssh.ParsePrivateKey([]byte(privateKeyPEM))
	if err != nil {
		return nil, nil, fmt.Errorf("parse management private key: %w", err)
	}
	pub, _, _, _, err := xssh.ParseAuthorizedKey([]byte(publicKeyLine))
	if err != nil {
		return nil, nil, fmt.Errorf("parse management public key: %w", err)
	}
	if !strings.EqualFold(signer.PublicKey().Type(), pub.Type()) || !bytesEqual(signer.PublicKey().Marshal(), pub.Marshal()) {
		return nil, nil, errors.New("management key pair mismatch")
	}
	return signer, pub, nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// EnsurePublicKeyLine validates an authorized_keys-style public key line.
func EnsurePublicKeyLine(line string) error {
	if strings.ContainsAny(line, "\r\n") {
		return errors.New("public key line contains newline")
	}
	_, _, _, _, err := xssh.ParseAuthorizedKey([]byte(line))
	return err
}
