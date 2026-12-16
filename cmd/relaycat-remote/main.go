// Command relaycat-remote is the forced command installed in the RelayCat
// management account's authorized_keys. It is unprivileged: it validates the
// request envelope, forwards the raw JSON to the root-owned helper through the
// single sudoers-allowed command, and returns the helper's JSON response.
// It never executes caller-supplied shell commands.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"relaycat/internal/protocol"
)

const helperPath = "/usr/local/libexec/relaycat/relaycat-helper"

func writeResponse(resp protocol.Response) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(resp)
}

func sudoPath() string {
	if _, err := os.Stat("/usr/bin/sudo"); err == nil {
		return "/usr/bin/sudo"
	}
	if _, err := os.Stat("/bin/sudo"); err == nil {
		return "/bin/sudo"
	}
	return "sudo"
}

func sanitizeStderr(b []byte) string {
	s := strings.ToValidUTF8(string(b), "?")
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

func main() {
	if len(os.Args) != 1 {
		writeResponse(protocol.ErrResponse(protocol.ErrInvalidRequest, "relaycat-remote accepts no arguments"))
		return
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, protocol.MaxRequestBytes+1))
	if err != nil {
		writeResponse(protocol.ErrResponse(protocol.ErrInvalidRequest, "failed to read request"))
		return
	}
	if _, err := protocol.DecodeRequestBytes(raw); err != nil {
		writeResponse(protocol.ErrResponse(protocol.ErrInvalidRequest, err.Error()))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, sudoPath(), "-n", "--", helperPath)
	cmd.Stdin = bytes.NewReader(raw)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	if err := cmd.Run(); err != nil {
		msg := sanitizeStderr(stderr.Bytes())
		if msg == "" {
			msg = err.Error()
		}
		writeResponse(protocol.ErrResponse(protocol.ErrHelperFailed, "privileged helper failed: "+msg))
		return
	}
	if stdout.Len() == 0 {
		writeResponse(protocol.ErrResponse(protocol.ErrHelperFailed, "privileged helper returned an empty response"))
		return
	}
	_, _ = os.Stdout.Write(stdout.Bytes())
}
