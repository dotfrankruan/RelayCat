package sshmgr

import (
	"context"
	"errors"
	"fmt"
	"time"

	xssh "golang.org/x/crypto/ssh"
)

// PinnedClient talks to RelayCat's management account using that server's
// dedicated ECDSA P-521 key and the pinned host key. Agent forwarding is never
// requested or enabled.
type PinnedClient struct {
	Host    string
	Port    int
	User    string
	HostKey xssh.PublicKey
	Signer  xssh.Signer
}

// NewPinnedClient builds a client from the Vault-decrypted management key and
// the server's pinned host key line.
func NewPinnedClient(host string, port int, user, hostKeyLine, privateKeyPEM, publicKeyLine string) (*PinnedClient, error) {
	if err := ValidateHost(host); err != nil {
		return nil, err
	}
	if err := ValidatePort(port); err != nil {
		return nil, err
	}
	if err := ValidateUsername(user); err != nil {
		return nil, err
	}
	hostKey, err := ParseHostKey(hostKeyLine)
	if err != nil {
		return nil, err
	}
	signer, _, err := ParseManagementPrivateKey(privateKeyPEM, publicKeyLine)
	if err != nil {
		return nil, err
	}
	return &PinnedClient{Host: host, Port: port, User: user, HostKey: hostKey, Signer: signer}, nil
}

// Call runs the forced-command remote handler with a structured request on
// stdin and returns its stdout. The command string is fixed and ignored by the
// server's authorized_keys forced command; no caller input is passed as a shell
// command. Host key mismatch is returned as *HostKeyChangedError.
func (c *PinnedClient) Call(ctx context.Context, request []byte) ([]byte, error) {
	cfg := &xssh.ClientConfig{
		User:              c.User,
		Auth:              []xssh.AuthMethod{xssh.PublicKeys(c.Signer)},
		HostKeyCallback:   FixedHostKey(c.Host, c.HostKey),
		HostKeyAlgorithms: HostKeyAlgorithmsFor(c.HostKey),
		Timeout:           15 * time.Second,
		ClientVersion:     clientVersion,
	}
	client, err := dialSSH(ctx, HostPort(c.Host, c.Port), cfg)
	if err != nil {
		return nil, fmt.Errorf("SSH connection to %s@%s failed: %w", c.User, HostPort(c.Host, c.Port), err)
	}
	defer client.Close()
	// The remote authorized_keys forced command replaces this fixed marker.
	stdout, stderr, err := runSSHCommand(ctx, client, "relaycat-remote", request, 2<<20, 16<<10)
	if err != nil {
		msg := sanitizeStderr(stderr)
		if msg != "" {
			return nil, fmt.Errorf("remote relaycat command failed: %w (%s)", err, msg)
		}
		return nil, fmt.Errorf("remote relaycat command failed: %w", err)
	}
	if len(stdout) == 0 {
		return nil, errors.New("remote relaycat command returned an empty response")
	}
	return stdout, nil
}
