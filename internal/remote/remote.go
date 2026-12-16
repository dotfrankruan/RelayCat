// Package remote calls the RelayCat forced-command handler on a managed server
// using that server's dedicated management key and pinned host key.
package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"relaycat/internal/model"
	"relaycat/internal/protocol"
	"relaycat/internal/ssh"
	"relaycat/internal/store"
)

// Error is a structured error returned by the remote helper.
type Error struct {
	Code             string
	Message          string
	RolledBack       bool
	PreviousRestored bool
}

func (e *Error) Error() string {
	if e == nil {
		return "remote error"
	}
	return e.Message
}

// AsError extracts a *remote.Error from err.
func AsError(err error) (*Error, bool) {
	var re *Error
	if errors.As(err, &re) {
		return re, true
	}
	return nil, false
}

// Caller executes protocol requests on servers.
type Caller struct {
	Store *store.Store
}

// Call sends a typed request to the server's forced-command handler. params may
// be nil, a struct or a map; it is JSON-encoded. Arbitrary shell commands are
// not representable through this API.
func (c *Caller) Call(ctx context.Context, srv *model.Server, op string, params any) (json.RawMessage, error) {
	if c == nil || c.Store == nil {
		return nil, errors.New("remote caller is not configured")
	}
	if !protocol.ValidOp(op) {
		return nil, fmt.Errorf("remote operation %q is not allowed", op)
	}
	if params == nil {
		params = struct{}{}
	}
	paramBytes, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("encode remote params: %w", err)
	}
	reqBytes, err := json.Marshal(protocol.Request{Version: protocol.Version, Op: op, Params: paramBytes})
	if err != nil {
		return nil, fmt.Errorf("encode remote request: %w", err)
	}
	key, err := c.Store.GetSSHKey(ctx, srv.ID)
	if err != nil {
		return nil, fmt.Errorf("load management key: %w", err)
	}
	client, err := sshmgr.NewPinnedClient(srv.Host, srv.Port, srv.RelaycatUser, srv.HostKey, key.PrivateKeyPEM, key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("prepare pinned ssh client: %w", err)
	}
	raw, err := client.Call(ctx, reqBytes)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var resp protocol.Response
	if err := dec.Decode(&resp); err != nil {
		return nil, fmt.Errorf("invalid remote response: %w", err)
	}
	if resp.Version != protocol.Version {
		return nil, fmt.Errorf("unsupported remote response version %d", resp.Version)
	}
	if !resp.OK {
		if resp.Error != nil {
			return nil, &Error{Code: resp.Error.Code, Message: resp.Error.Message, RolledBack: resp.Error.RolledBack, PreviousRestored: resp.Error.PreviousRestored}
		}
		return nil, &Error{Code: protocol.ErrInternal, Message: "remote helper reported failure without details"}
	}
	if len(resp.Data) == 0 {
		return json.RawMessage(`{}`), nil
	}
	return resp.Data, nil
}

// CallInto sends a request and decodes the response data into out.
func (c *Caller) CallInto(ctx context.Context, srv *model.Server, op string, params any, out any) error {
	data, err := c.Call(ctx, srv, op, params)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode remote response data: %w", err)
	}
	return nil
}

// WithTimeout derives a bounded context for a remote operation.
func WithTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, d)
}
