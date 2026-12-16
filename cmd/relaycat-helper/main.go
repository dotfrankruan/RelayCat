// Command relaycat-helper is the root-owned privileged helper installed on
// RelayCat-managed servers. It is invoked only through the restricted sudoers
// rule for the relaycat management account and speaks the structured JSON
// protocol on stdin/stdout. It accepts no command-line arguments.
package main

import (
	"context"
	"encoding/json"
	"io"
	"os"

	"relaycat/internal/protocol"
	"relaycat/internal/remotehelper"
)

func writeResponse(resp protocol.Response) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(resp)
}

func main() {
	if len(os.Args) != 1 {
		writeResponse(protocol.ErrResponse(protocol.ErrInvalidRequest, "relaycat-helper accepts no arguments"))
		return
	}
	if os.Geteuid() != 0 {
		writeResponse(protocol.ErrResponse(protocol.ErrInternal, "relaycat-helper must run as root through the restricted sudoers rule"))
		return
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, protocol.MaxRequestBytes+1))
	if err != nil {
		writeResponse(protocol.ErrResponse(protocol.ErrInvalidRequest, "failed to read request"))
		return
	}
	if len(raw) > protocol.MaxRequestBytes {
		writeResponse(protocol.ErrResponse(protocol.ErrInvalidRequest, "request too large"))
		return
	}
	helper := remotehelper.NewProduction()
	resp := helper.HandleRaw(context.Background(), raw)
	// Structured errors are returned with exit status zero so the SSH transport
	// can present them to the manager; no secrets are logged.
	writeResponse(resp)
}
