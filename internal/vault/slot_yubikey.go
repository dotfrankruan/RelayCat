package vault

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"relaycat/internal/crypto"
)

// YubiKeyProvider uses a YubiKey HMAC-SHA1 challenge-response credential in
// OTP slot 2 as a hardware-protected PRF. The YubiKey computes
// HMAC-SHA1(slot_secret, challenge); the 160-bit response never leaves the
// device and is expanded with HKDF-SHA256 into a KEK that wraps the master key.
//
// RelayCat never programs or modifies the YubiKey. The user must provision
// slot 2 beforehand (for example: ykman otp chalresp --generate --touch 2).
type YubiKeyProvider struct {
	// run executes ykman without a shell and returns combined stdout.
	run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// lookPath checks whether ykman is installed.
	lookPath func(name string) (string, error)
	// touchTimeout bounds a challenge-response call (the user may need to touch).
	touchTimeout time.Duration
}

// NewYubiKeyProvider returns the production ykman-backed provider.
func NewYubiKeyProvider() *YubiKeyProvider {
	return &YubiKeyProvider{
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			out, err := cmd.Output()
			return out, err
		},
		lookPath:     exec.LookPath,
		touchTimeout: 45 * time.Second,
	}
}

func (p *YubiKeyProvider) Kind() string { return SlotYubiKey }

func (p *YubiKeyProvider) withDefaultTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func (p *YubiKeyProvider) Capability(ctx context.Context) Capability {
	cap := Capability{Kind: SlotYubiKey, Name: "YubiKey"}
	if p.lookPath == nil {
		cap.Reason = "当前构建未启用 YubiKey 探测"
		return cap
	}
	if _, err := p.lookPath("ykman"); err != nil {
		cap.Reason = "未找到 ykman（YubiKey Manager CLI）。请安装 ykman 后重试。"
		return cap
	}
	cctx, cancel := p.withDefaultTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := p.run(cctx, "ykman", "list", "--serials")
	if err != nil {
		cap.Reason = "未检测到可访问的 YubiKey（ykman 无法连接到设备）。"
		return cap
	}
	serials := strings.Fields(string(out))
	if len(serials) == 0 {
		cap.Reason = "未检测到 YubiKey。"
		return cap
	}
	cap.Available = true
	cap.Detail = "已检测到 YubiKey 序列号 " + serials[0] + "；使用 OTP 槽位 2 的 HMAC-SHA1 challenge-response（需预先配置，RelayCat 不会写入或修改 YubiKey）。"
	return cap
}

type yubikeySlotParams struct {
	Version      int    `json:"version"`
	OTPSlot      int    `json:"otp_slot"`
	ChallengeHex string `json:"challenge_hex"`
	Serial       string `json:"serial,omitempty"`
}

func (p *YubiKeyProvider) calculate(ctx context.Context, slot int, challengeHex string) ([]byte, error) {
	if slot != 1 && slot != 2 {
		return nil, fmt.Errorf("invalid yubikey otp slot")
	}
	if len(challengeHex) == 0 || len(challengeHex) > 128 || len(challengeHex)%2 != 0 {
		return nil, fmt.Errorf("invalid yubikey challenge")
	}
	if _, err := hex.DecodeString(challengeHex); err != nil {
		return nil, fmt.Errorf("invalid yubikey challenge encoding")
	}
	cctx, cancel := p.withDefaultTimeout(ctx, p.touchTimeout)
	defer cancel()
	out, err := p.run(cctx, "ykman", "otp", "calculate", fmt.Sprintf("%d", slot), challengeHex)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 180 {
			msg = msg[:180]
		}
		if msg != "" {
			return nil, fmt.Errorf("YubiKey challenge-response 失败（请确认已插入 YubiKey、槽位 2 已配置为 HMAC-SHA1 challenge-response，并在提示时触摸）：%s", msg)
		}
		return nil, errors.New("YubiKey challenge-response 失败（请确认已插入 YubiKey、槽位 2 已配置为 HMAC-SHA1 challenge-response，并在提示时触摸）")
	}
	// ykman prints the 40 hex character HMAC-SHA1 response, possibly with extra lines.
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if len(line) != 40 {
			continue
		}
		resp, err := hex.DecodeString(line)
		if err == nil && len(resp) == 20 {
			return resp, nil
		}
	}
	return nil, errors.New("YubiKey 返回了无法识别的 challenge-response 响应")
}

func (p *YubiKeyProvider) Wrap(ctx context.Context, req WrapRequest) (WrapResult, error) {
	if len(req.MasterKey) != crypto.KeySize {
		return WrapResult{}, errors.New("invalid master key length")
	}
	// Detect device availability before prompting.
	cap := p.Capability(ctx)
	if !cap.Available {
		return WrapResult{}, fmt.Errorf("%w: %s", ErrHardwareUnavailable, cap.Reason)
	}
	challenge, err := crypto.RandomBytes(32)
	if err != nil {
		return WrapResult{}, err
	}
	challengeHex := hex.EncodeToString(challenge)
	resp, err := p.calculate(ctx, 2, challengeHex)
	if err != nil {
		return WrapResult{}, err
	}
	defer crypto.Zero(resp)
	kek, err := crypto.DeriveSubkey(resp, []byte("relaycat-yubikey-slot:"+req.SlotID), "relaycat:vault:yubikey:v1")
	if err != nil {
		return WrapResult{}, err
	}
	defer crypto.Zero(kek)
	wrapped, err := crypto.Encrypt(kek, req.MasterKey, slotAAD(req.SlotID))
	if err != nil {
		return WrapResult{}, err
	}
	params, err := mustJSON(yubikeySlotParams{Version: 1, OTPSlot: 2, ChallengeHex: challengeHex})
	if err != nil {
		return WrapResult{}, err
	}
	return WrapResult{Params: params, WrappedMasterKey: wrapped, Notice: "YubiKey 槽位已注册。解锁时需要插入同一支 YubiKey 并触摸。"}, nil
}

func (p *YubiKeyProvider) Unwrap(ctx context.Context, req UnwrapRequest) ([]byte, error) {
	var params yubikeySlotParams
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Version != 1 || params.OTPSlot != 2 {
		return nil, ErrCorruptSlot
	}
	if _, err := hex.DecodeString(params.ChallengeHex); err != nil || len(params.ChallengeHex) != 64 {
		return nil, ErrCorruptSlot
	}
	resp, err := p.calculate(ctx, params.OTPSlot, params.ChallengeHex)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(resp)
	kek, err := crypto.DeriveSubkey(resp, []byte("relaycat-yubikey-slot:"+req.SlotID), "relaycat:vault:yubikey:v1")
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

func (p *YubiKeyProvider) Delete(context.Context, json.RawMessage) error { return nil }
