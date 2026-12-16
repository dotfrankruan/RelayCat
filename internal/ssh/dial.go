package sshmgr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	xssh "golang.org/x/crypto/ssh"
)

const clientVersion = "SSH-2.0-RelayCat_0.1"

// limitedWriter stores at most limit bytes and records overflow.
type limitedWriter struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.limit {
		remaining := w.limit - w.buf.Len()
		if remaining > 0 {
			w.buf.Write(p[:remaining])
		}
		w.overflow = true
		return len(p), nil
	}
	return w.buf.Write(p)
}

// DialWithConfig opens a context-aware SSH connection with a strict client
// configuration. Callers must supply a host-key verification callback.
func DialWithConfig(ctx context.Context, addr string, cfg *xssh.ClientConfig) (*xssh.Client, error) {
	return dialSSH(ctx, addr, cfg)
}

// RunFixedCommand executes a hardcoded command (never built from user input)
// with optional stdin bytes. Outputs are bounded.
func RunFixedCommand(ctx context.Context, client *xssh.Client, command string, stdin []byte, maxStdout, maxStderr int) ([]byte, []byte, error) {
	return runSSHCommand(ctx, client, command, stdin, maxStdout, maxStderr)
}

func dialSSH(ctx context.Context, addr string, cfg *xssh.ClientConfig) (*xssh.Client, error) {
	d := net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", addr, err)
	}
	deadline := time.Now().Add(30 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = raw.SetDeadline(deadline)
	c, chans, reqs, err := xssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return xssh.NewClient(c, chans, reqs), nil
}

// runSSHCommand executes a fixed, hardcoded command through a new SSH session.
// Callers must never interpolate untrusted input into command or stdin scripts.
func runSSHCommand(ctx context.Context, client *xssh.Client, command string, stdin []byte, maxStdout, maxStderr int) ([]byte, []byte, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, nil, fmt.Errorf("open ssh session: %w", err)
	}
	defer session.Close()
	var stdout, stderr limitedWriter
	stdout.limit = maxStdout
	stderr.limit = maxStderr
	session.Stdout = &stdout
	session.Stderr = &stderr
	if stdin != nil {
		session.Stdin = bytes.NewReader(stdin)
	}
	done := make(chan struct{})
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = session.Close()
			case <-done:
			}
		}()
	}
	err = session.Run(command)
	close(done)
	if stdout.overflow {
		return nil, nil, errors.New("remote stdout exceeded size limit")
	}
	if stderr.overflow {
		return nil, nil, errors.New("remote stderr exceeded size limit")
	}
	return stdout.buf.Bytes(), stderr.buf.Bytes(), err
}

func sanitizeStderr(stderr []byte) string {
	s := strings.ToValidUTF8(string(stderr), "?")
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

var _ = io.EOF
