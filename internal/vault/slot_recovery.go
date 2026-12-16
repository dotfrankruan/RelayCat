package vault

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"strings"

	"relaycat/internal/crypto"
)

const recoveryPrefix = "RC1"

// RecoveryProvider wraps the master key with a random 256-bit recovery code
// shown once to the user. It is optional and can be revoked like any slot.
type RecoveryProvider struct{}

func (p *RecoveryProvider) Kind() string { return SlotRecovery }

func (p *RecoveryProvider) Capability(context.Context) Capability {
	return Capability{Kind: SlotRecovery, Name: "恢复码", Available: true, Detail: "一次性显示的 256-bit 离线恢复码"}
}

func formatRecoveryCode(raw []byte) string {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	var b strings.Builder
	b.WriteString(recoveryPrefix)
	for i := 0; i < len(enc); i += 4 {
		b.WriteByte('-')
		end := i + 4
		if end > len(enc) {
			end = len(enc)
		}
		b.WriteString(enc[i:end])
	}
	return b.String()
}

func parseRecoveryCode(code string) ([]byte, error) {
	s := strings.ToUpper(strings.TrimSpace(code))
	s = strings.NewReplacer("-", "", " ", "", "\n", "", "\t", "").Replace(s)
	if !strings.HasPrefix(s, recoveryPrefix) {
		return nil, ErrInvalidCredential
	}
	s = strings.TrimPrefix(s, recoveryPrefix)
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil || len(raw) != crypto.KeySize {
		return nil, ErrInvalidCredential
	}
	return raw, nil
}

func recoveryKEK(codeRaw []byte, slotID string) ([]byte, error) {
	return crypto.DeriveSubkey(codeRaw, []byte("relaycat-recovery-slot:"+slotID), "relaycat:vault:recovery:v1")
}

func (p *RecoveryProvider) Wrap(ctx context.Context, req WrapRequest) (WrapResult, error) {
	if len(req.MasterKey) != crypto.KeySize {
		return WrapResult{}, crypto.ErrInvalidKey
	}
	raw, err := crypto.RandomBytes(crypto.KeySize)
	if err != nil {
		return WrapResult{}, err
	}
	defer crypto.Zero(raw)
	kek, err := recoveryKEK(raw, req.SlotID)
	if err != nil {
		return WrapResult{}, err
	}
	defer crypto.Zero(kek)
	wrapped, err := crypto.Encrypt(kek, req.MasterKey, slotAAD(req.SlotID))
	if err != nil {
		return WrapResult{}, err
	}
	params, err := mustJSON(struct {
		Version int `json:"version"`
	}{Version: 1})
	if err != nil {
		return WrapResult{}, err
	}
	return WrapResult{
		Params:           params,
		WrappedMasterKey: wrapped,
		OneTimeSecret:    formatRecoveryCode(raw),
		Notice:           "恢复码只显示这一次，请离线妥善保存。它可以直接解锁 Vault。",
	}, nil
}

func (p *RecoveryProvider) Unwrap(ctx context.Context, req UnwrapRequest) ([]byte, error) {
	var params struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Version != 1 {
		return nil, ErrCorruptSlot
	}
	raw, err := parseRecoveryCode(req.Secret)
	if err != nil {
		return nil, ErrInvalidCredential
	}
	defer crypto.Zero(raw)
	kek, err := recoveryKEK(raw, req.SlotID)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(kek)
	mk, err := crypto.Decrypt(kek, req.WrappedMasterKey, slotAAD(req.SlotID))
	if err != nil {
		return nil, ErrInvalidCredential
	}
	return mk, nil
}

func (p *RecoveryProvider) Delete(context.Context, json.RawMessage) error { return nil }
