package vault

import (
	"context"
	"encoding/json"

	"relaycat/internal/crypto"
)

// Key slot kinds. New kinds can be added by implementing SlotProvider.
const (
	SlotPassword      = "password"
	SlotYubiKey       = "yubikey"
	SlotSecureEnclave = "secure_enclave"
	SlotRecovery      = "recovery"
)

// Capability describes whether an unlock method can actually be used at
// runtime. Unsupported hardware is reported explicitly with a reason; RelayCat
// never pretends a hardware slot exists when the hardware/API is unavailable.
type Capability struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// WrapRequest asks a provider to protect the Vault master key with a new slot.
type WrapRequest struct {
	SlotID    string
	Label     string
	MasterKey []byte
	// Password is only used by the password slot.
	Password string
	// KDF is an optional calibrated parameter template for the password slot.
	// A fresh random salt is always generated regardless of the template.
	KDF *crypto.KDFParams
}

// WrapResult is the provider output persisted in key_slots.
type WrapResult struct {
	Params           json.RawMessage
	WrappedMasterKey []byte
	// OneTimeSecret is returned exactly once by slots that generate a secret
	// (currently the recovery slot). It is never persisted.
	OneTimeSecret string
	Notice        string
}

// UnwrapRequest asks a provider to recover the master key from a stored slot.
type UnwrapRequest struct {
	SlotID           string
	Params           json.RawMessage
	WrappedMasterKey []byte
	Password         string
	Secret           string // recovery code, unused by hardware slots
}

// SlotProvider is the extensible key-slot interface. Hardware providers MUST
// perform the actual wrap/unwrap operation with hardware-protected key
// material; they must not merely authenticate the user and then read an
// unprotected master key from disk.
type SlotProvider interface {
	Kind() string
	Capability(ctx context.Context) Capability
	Wrap(ctx context.Context, req WrapRequest) (WrapResult, error)
	Unwrap(ctx context.Context, req UnwrapRequest) ([]byte, error)
	// Delete releases external resources associated with a slot (for example a
	// Secure Enclave key). It is called when a slot is revoked.
	Delete(ctx context.Context, params json.RawMessage) error
}
