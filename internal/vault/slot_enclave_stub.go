//go:build !darwin || !cgo

package vault

import (
	"context"
	"encoding/json"
	"fmt"
)

// secureEnclaveProvider is unavailable on non-macOS platforms and in builds
// without cgo. It truthfully reports why instead of pretending to support the
// Secure Enclave.
type secureEnclaveProvider struct {
	reason string
}

func newSecureEnclaveProvider() SlotProvider {
	return &secureEnclaveProvider{reason: "Secure Enclave 仅在 macOS（Apple Silicon 或配备 T2 的 Mac）且启用 CGO 的构建中可用；当前平台/构建不支持。"}
}

func (p *secureEnclaveProvider) Kind() string { return SlotSecureEnclave }

func (p *secureEnclaveProvider) Capability(context.Context) Capability {
	return Capability{Kind: SlotSecureEnclave, Name: "Secure Enclave", Available: false, Reason: p.reason}
}

func (p *secureEnclaveProvider) Wrap(context.Context, WrapRequest) (WrapResult, error) {
	return WrapResult{}, fmt.Errorf("%w: %s", ErrHardwareUnavailable, p.reason)
}

func (p *secureEnclaveProvider) Unwrap(context.Context, UnwrapRequest) ([]byte, error) {
	return nil, fmt.Errorf("%w: %s", ErrHardwareUnavailable, p.reason)
}

func (p *secureEnclaveProvider) Delete(context.Context, json.RawMessage) error { return nil }
