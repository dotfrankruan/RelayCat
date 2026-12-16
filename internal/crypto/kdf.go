package crypto

import (
	"errors"
	"fmt"
	"math"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	KDFAlgorithmArgon2id = "argon2id"
	// Production KDF defaults. Parameters are calibrated per device at vault
	// creation and stored alongside the wrapped master key.
	DefaultKDFMemoryKiB = 64 * 1024
	DefaultKDFThreads   = 4
	DefaultKDFTarget    = 500 * time.Millisecond
	MinKDFMemoryKiB     = 64
	MaxKDFMemoryKiB     = 1024 * 1024
	MaxKDFTime          = 20
	MaxKDFThreads       = 16
)

// KDFParams records the exact password-derivation parameters for a key slot.
// They are not secret and are stored in the key_slots table.
type KDFParams struct {
	Algorithm string `json:"algorithm"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
	KeyLen    uint32 `json:"key_len"`
	Salt      []byte `json:"salt"`
}

// Validate rejects unsafe or nonsensical parameters loaded from storage or
// supplied by tests. Bounds also protect against memory-exhaustion DoS.
func (p KDFParams) Validate() error {
	if p.Algorithm != KDFAlgorithmArgon2id {
		return fmt.Errorf("unsupported kdf algorithm %q", p.Algorithm)
	}
	if p.Time == 0 || p.Time > MaxKDFTime {
		return fmt.Errorf("kdf time out of range: %d", p.Time)
	}
	if p.MemoryKiB < MinKDFMemoryKiB || p.MemoryKiB > MaxKDFMemoryKiB {
		return fmt.Errorf("kdf memory out of range: %d KiB", p.MemoryKiB)
	}
	if p.Threads == 0 || p.Threads > MaxKDFThreads {
		return fmt.Errorf("kdf threads out of range: %d", p.Threads)
	}
	if p.KeyLen != KeySize {
		return fmt.Errorf("kdf key length must be %d", KeySize)
	}
	if len(p.Salt) < 16 || len(p.Salt) > 64 {
		return errors.New("kdf salt must be 16..64 bytes")
	}
	return nil
}

// DeriveKey runs Argon2id with the recorded parameters.
func DeriveKey(password string, p KDFParams) ([]byte, error) {
	if password == "" {
		return nil, errors.New("empty password")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	key := argon2.IDKey([]byte(password), p.Salt, p.Time, p.MemoryKiB, p.Threads, p.KeyLen)
	return key, nil
}

// CalibrateKDF measures Argon2id on this device and chooses the time cost that
// gets closest to target while keeping 64 MiB memory and 4 lanes. The result is
// clamped to [2, 10] iterations and must be recorded in the key slot.
func CalibrateKDF(target time.Duration) KDFParams {
	if target <= 0 {
		target = DefaultKDFTarget
	}
	salt, err := RandomBytes(16)
	if err != nil {
		// crypto/rand failing is not recoverable; fall back to conservative defaults.
		return KDFParams{Algorithm: KDFAlgorithmArgon2id, Time: 3, MemoryKiB: DefaultKDFMemoryKiB, Threads: DefaultKDFThreads, KeyLen: KeySize, Salt: make([]byte, 16)}
	}
	base := KDFParams{
		Algorithm: KDFAlgorithmArgon2id,
		Time:      1,
		MemoryKiB: DefaultKDFMemoryKiB,
		Threads:   DefaultKDFThreads,
		KeyLen:    KeySize,
		Salt:      salt,
	}
	start := time.Now()
	_ = argon2.IDKey([]byte("relaycat-kdf-calibration"), base.Salt, base.Time, base.MemoryKiB, base.Threads, base.KeyLen)
	elapsed := time.Since(start)
	if elapsed <= 0 {
		elapsed = time.Millisecond
	}
	t := int(math.Ceil(float64(target) / float64(elapsed)))
	if t < 2 {
		t = 2
	}
	if t > 10 {
		t = 10
	}
	base.Time = uint32(t)
	return base
}

// NewKDFParams creates calibrated parameters with a fresh random salt.
func NewKDFParams(target time.Duration) KDFParams {
	p := CalibrateKDF(target)
	if s, err := RandomBytes(16); err == nil {
		p.Salt = s
	}
	return p
}
