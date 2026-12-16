package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"relaycat/internal/crypto"
)

const (
	// MinPasswordLength is the minimum number of characters for the vault password.
	MinPasswordLength = 12
	// MaxPasswordLength bounds Argon2id input to prevent abuse.
	MaxPasswordLength = 256
)

// Password slot errors.
var (
	ErrWeakPassword      = errors.New("password does not meet policy")
	ErrInvalidCredential = errors.New("invalid credentials or corrupted vault slot")
)

type passwordSlotParams struct {
	Version int              `json:"version"`
	KDF     crypto.KDFParams `json:"kdf"`
}

// ValidatePassword enforces RelayCat's password policy. A 12+ character
// passphrase is accepted; login rate limiting handles online guessing.
func ValidatePassword(password string) error {
	if !utf8.ValidString(password) {
		return fmt.Errorf("%w: password must be valid UTF-8", ErrWeakPassword)
	}
	n := utf8.RuneCountInString(password)
	if n < MinPasswordLength {
		return fmt.Errorf("%w: 至少需要 %d 个字符", ErrWeakPassword, MinPasswordLength)
	}
	if len(password) > MaxPasswordLength {
		return fmt.Errorf("%w: 不能超过 %d 字节", ErrWeakPassword, MaxPasswordLength)
	}
	if strings.TrimSpace(password) == "" {
		return fmt.Errorf("%w: 不能只包含空白字符", ErrWeakPassword)
	}
	return nil
}

// PasswordProvider is the fully implemented password key slot. It derives a
// KEK with Argon2id and wraps the random master key with XChaCha20-Poly1305.
type PasswordProvider struct {
	kdfFactory func() crypto.KDFParams
}

// NewPasswordProvider creates a password provider. If kdfFactory is nil, device
// KDF calibration is used for every new wrap.
func NewPasswordProvider(kdfFactory func() crypto.KDFParams) *PasswordProvider {
	return &PasswordProvider{kdfFactory: kdfFactory}
}

func (p *PasswordProvider) Kind() string { return SlotPassword }

func (p *PasswordProvider) Capability(context.Context) Capability {
	return Capability{Kind: SlotPassword, Name: "密码", Available: true, Detail: "Argon2id + XChaCha20-Poly1305"}
}

func (p *PasswordProvider) Wrap(ctx context.Context, req WrapRequest) (WrapResult, error) {
	if err := ValidatePassword(req.Password); err != nil {
		return WrapResult{}, err
	}
	var kdf crypto.KDFParams
	switch {
	case req.KDF != nil:
		kdf = *req.KDF
	case p.kdfFactory != nil:
		kdf = p.kdfFactory()
	default:
		kdf = crypto.NewKDFParams(crypto.DefaultKDFTarget)
	}
	kdf.Algorithm = crypto.KDFAlgorithmArgon2id
	kdf.KeyLen = crypto.KeySize
	if kdf.MemoryKiB == 0 {
		kdf.MemoryKiB = crypto.DefaultKDFMemoryKiB
	}
	if kdf.Threads == 0 {
		kdf.Threads = crypto.DefaultKDFThreads
	}
	if kdf.Time == 0 {
		kdf.Time = 3
	}
	// Always use a fresh salt; never reuse a template's salt.
	salt, err := crypto.RandomBytes(16)
	if err != nil {
		return WrapResult{}, err
	}
	kdf.Salt = salt
	if err := kdf.Validate(); err != nil {
		return WrapResult{}, fmt.Errorf("invalid kdf parameters: %w", err)
	}
	params, err := mustJSON(passwordSlotParams{Version: 1, KDF: kdf})
	if err != nil {
		return WrapResult{}, err
	}
	kek, err := crypto.DeriveKey(req.Password, kdf)
	if err != nil {
		return WrapResult{}, err
	}
	defer crypto.Zero(kek)
	wrapped, err := crypto.Encrypt(kek, req.MasterKey, slotAAD(req.SlotID))
	if err != nil {
		return WrapResult{}, err
	}
	return WrapResult{Params: params, WrappedMasterKey: wrapped}, nil
}

func (p *PasswordProvider) Unwrap(ctx context.Context, req UnwrapRequest) ([]byte, error) {
	if req.Password == "" {
		return nil, ErrInvalidCredential
	}
	var params passwordSlotParams
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Version != 1 {
		return nil, ErrCorruptSlot
	}
	if err := params.KDF.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptSlot, err)
	}
	kek, err := crypto.DeriveKey(req.Password, params.KDF)
	if err != nil {
		return nil, fmt.Errorf("%w: kdf failure", ErrCorruptSlot)
	}
	defer crypto.Zero(kek)
	mk, err := crypto.Decrypt(kek, req.WrappedMasterKey, slotAAD(req.SlotID))
	if err != nil {
		return nil, ErrInvalidCredential
	}
	return mk, nil
}

func (p *PasswordProvider) Delete(context.Context, json.RawMessage) error { return nil }

// KDFDescription returns a human-readable summary for the Security page.
func (p *PasswordProvider) KDFDescription(params json.RawMessage) (string, bool) {
	var sp passwordSlotParams
	if err := json.Unmarshal(params, &sp); err != nil {
		return "", false
	}
	return fmt.Sprintf("Argon2id time=%d memory=%dMiB threads=%d", sp.KDF.Time, sp.KDF.MemoryKiB/1024, sp.KDF.Threads), true
}
