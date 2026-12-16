package bootstrap

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"relaycat/internal/ssh"
)

// Artifacts are the Linux helper and remote handler binaries for one arch.
type Artifacts struct {
	RemoteGzip []byte
	HelperGzip []byte
}

// Runner performs the bootstrap over a pinned SSH connection authenticated with
// the initial admin credentials from the system SSH Agent.
type Runner struct {
	Artifacts func(arch string) (Artifacts, error)
	AgentAuth func() (xssh.AuthMethod, func(), error)
	Timeout   time.Duration
	// BackupKey is optional (tests); when nil a random 32-byte key is generated.
	BackupKey []byte
}

// Result summarizes a successful bootstrap. It contains no secret material.
type Result struct {
	Arch            string `json:"arch"`
	ScriptCompleted bool   `json:"script_completed"`
}

func (r *Runner) agentAuth() (xssh.AuthMethod, func(), error) {
	if r.AgentAuth != nil {
		return r.AgentAuth()
	}
	return sshmgr.AgentAuth()
}

// Bootstrap runs the static bootstrap script via the initial admin account. The
// caller must already have explicit user confirmation for sudo and for the
// host key captured by Probe.
func (r *Runner) Bootstrap(ctx context.Context, probe sshmgr.ProbeResult, publicKey string) (Result, error) {
	if probe.Arch != "amd64" && probe.Arch != "arm64" {
		return Result{}, fmt.Errorf("unsupported server architecture %q (linux/amd64 and linux/arm64 only)", probe.Arch)
	}
	if !probe.Systemd {
		return Result{}, errors.New("systemd is required on RelayCat-managed servers")
	}
	if !probe.SudoAvailable {
		return Result{}, errors.New("initial account has no passwordless sudo capability; cannot bootstrap")
	}
	if err := sshmgr.ValidateHost(probe.Host); err != nil {
		return Result{}, err
	}
	if err := sshmgr.ValidatePort(probe.Port); err != nil {
		return Result{}, err
	}
	if err := sshmgr.ValidateUsername(probe.User); err != nil {
		return Result{}, err
	}
	hostKey, err := sshmgr.ParseHostKey(probe.HostKey)
	if err != nil {
		return Result{}, err
	}
	if sshmgr.Fingerprint(hostKey) != probe.HostKeyFingerprint {
		return Result{}, errors.New("probe host key fingerprint mismatch")
	}
	if r.Artifacts == nil {
		return Result{}, errors.New("bootstrap runner is not configured")
	}
	arts, err := r.Artifacts(probe.Arch)
	if err != nil {
		return Result{}, err
	}
	backupKey := r.BackupKey
	if backupKey == nil {
		backupKey = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, backupKey); err != nil {
			return Result{}, err
		}
	}
	script, err := BuildScript(ScriptInput{
		Arch:       probe.Arch,
		PublicKey:  publicKey,
		BackupKey:  backupKey,
		RemoteGzip: arts.RemoteGzip,
		HelperGzip: arts.HelperGzip,
	})
	if err != nil {
		return Result{}, err
	}
	auth, cleanup, err := r.agentAuth()
	if err != nil {
		return Result{}, err
	}
	defer cleanup()

	cfg := &xssh.ClientConfig{
		User:              probe.User,
		Auth:              []xssh.AuthMethod{auth},
		HostKeyCallback:   sshmgr.FixedHostKey(probe.Host, hostKey),
		HostKeyAlgorithms: sshmgr.HostKeyAlgorithmsFor(hostKey),
		Timeout:           15 * time.Second,
		ClientVersion:     "SSH-2.0-RelayCat_0.1",
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 4 * time.Minute
	}
	bctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client, err := sshmgr.DialWithConfig(bctx, sshmgr.HostPort(probe.Host, probe.Port), cfg)
	if err != nil {
		return Result{}, fmt.Errorf("SSH connection for bootstrap failed: %w", err)
	}
	defer client.Close()
	command := "sudo -n bash -s"
	if probe.IsRoot {
		command = "bash -s"
	}
	stdout, stderr, err := sshmgr.RunFixedCommand(bctx, client, command, []byte(script), 64<<10, 32<<10)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if len(msg) > 500 {
			msg = msg[:500]
		}
		if msg != "" {
			return Result{}, fmt.Errorf("bootstrap script failed: %w: %s", err, msg)
		}
		return Result{}, fmt.Errorf("bootstrap script failed: %w", err)
	}
	if !strings.Contains(string(stdout), "RC_BOOTSTRAP_OK") {
		return Result{}, errors.New("bootstrap script did not report completion")
	}
	return Result{Arch: probe.Arch, ScriptCompleted: true}, nil
}
