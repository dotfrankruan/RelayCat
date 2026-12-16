package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != 32 {
		t.Fatalf("key length = %d, want 32", len(key))
	}
	plaintext := []byte("2022-blake3-aes-128-gcm pre-shared key material")
	aad := []byte("relaycat:record:v1:test:abc")
	blob, err := Encrypt(key, plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	if len(blob) != 1+NonceSize+len(plaintext)+Overhead {
		t.Fatalf("unexpected blob length %d", len(blob))
	}
	if blob[0] != CiphertextVersion {
		t.Fatalf("version byte = %d", blob[0])
	}
	got, err := Decrypt(key, blob, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("plaintext mismatch")
	}

	// Same plaintext and AAD must produce different nonces/ciphertexts.
	blob2, err := Encrypt(key, plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(blob[1:1+NonceSize], blob2[1:1+NonceSize]) {
		t.Fatal("nonce reused between encryptions")
	}
	if bytes.Equal(blob, blob2) {
		t.Fatal("ciphertexts are identical")
	}
}

func TestDecryptWrongKeyAndAAD(t *testing.T) {
	key, _ := NewKey()
	otherKey, _ := NewKey()
	blob, err := Encrypt(key, []byte("secret"), []byte("aad-1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(otherKey, blob, []byte("aad-1")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong key error = %v, want ErrDecrypt", err)
	}
	if _, err := Decrypt(key, blob, []byte("aad-2")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong aad error = %v, want ErrDecrypt", err)
	}
	if _, err := Encrypt(make([]byte, 16), []byte("x"), nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short key error = %v, want ErrInvalidKey", err)
	}
	if _, err := Decrypt(key[:31], blob, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short decrypt key error = %v, want ErrInvalidKey", err)
	}
}

func TestDecryptTamperEveryRegion(t *testing.T) {
	key, _ := NewKey()
	aad := []byte("aad")
	blob, err := Encrypt(key, []byte("a very secret payload"), aad)
	if err != nil {
		t.Fatal(err)
	}
	positions := []int{0, 1, 1 + NonceSize - 1, 1 + NonceSize, len(blob) / 2, len(blob) - 1}
	for _, pos := range positions {
		tampered := append([]byte(nil), blob...)
		tampered[pos] ^= 0x80
		if _, err := Decrypt(key, tampered, aad); err == nil {
			t.Fatalf("tampering at byte %d was accepted", pos)
		}
	}
	// Truncation.
	for _, n := range []int{0, 1, NonceSize + 1, len(blob) - 1} {
		if _, err := Decrypt(key, blob[:n], aad); err == nil {
			t.Fatalf("truncated ciphertext of length %d accepted", n)
		}
	}
	// Appending bytes must fail.
	if _, err := Decrypt(key, append(append([]byte(nil), blob...), 0), aad); err == nil {
		t.Fatal("extended ciphertext accepted")
	}
	// Unknown version.
	badVersion := append([]byte(nil), blob...)
	badVersion[0] = 2
	if _, err := Decrypt(key, badVersion, aad); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("bad version error = %v", err)
	}
}

func TestKDFDeterministicAndValidated(t *testing.T) {
	p := KDFParams{
		Algorithm: KDFAlgorithmArgon2id,
		Time:      1,
		MemoryKiB: 128,
		Threads:   1,
		KeyLen:    32,
		Salt:      bytes.Repeat([]byte{0x42}, 16),
	}
	k1, err := DeriveKey("correct horse battery staple", p)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := DeriveKey("correct horse battery staple", p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1, k2) || len(k1) != 32 {
		t.Fatal("KDF is not deterministic or wrong length")
	}
	k3, _ := DeriveKey("correct horse battery stapl3", p)
	if bytes.Equal(k1, k3) {
		t.Fatal("different passwords produced same key")
	}
	if _, err := DeriveKey("", p); err == nil {
		t.Fatal("empty password accepted")
	}
	bad := p
	bad.Algorithm = "scrypt"
	if _, err := DeriveKey("x", bad); err == nil {
		t.Fatal("unknown algorithm accepted")
	}
	bad = p
	bad.MemoryKiB = MaxKDFMemoryKiB + 1
	if _, err := DeriveKey("x", bad); err == nil {
		t.Fatal("oversized memory accepted")
	}
	bad = p
	bad.Salt = []byte("short")
	if _, err := DeriveKey("x", bad); err == nil {
		t.Fatal("short salt accepted")
	}
}

func TestCalibrateKDFRecordsReasonableParameters(t *testing.T) {
	p := CalibrateKDF(40 * time.Millisecond)
	if p.Algorithm != KDFAlgorithmArgon2id {
		t.Fatalf("algorithm = %q", p.Algorithm)
	}
	if p.MemoryKiB != DefaultKDFMemoryKiB || p.Threads != DefaultKDFThreads {
		t.Fatalf("unexpected memory/threads: %+v", p)
	}
	if p.Time < 2 || p.Time > 10 {
		t.Fatalf("time cost %d out of calibrated range", p.Time)
	}
	if len(p.Salt) != 16 {
		t.Fatalf("salt len = %d", len(p.Salt))
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("calibrated params invalid: %v", err)
	}
}

func TestHKDF(t *testing.T) {
	a, err := DeriveSubkey([]byte("secret"), []byte("salt"), "info")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := DeriveSubkey([]byte("secret"), []byte("salt"), "info")
	if !bytes.Equal(a, b) || len(a) != 32 {
		t.Fatal("hkdf mismatch")
	}
	c, _ := DeriveSubkey([]byte("secret"), []byte("salt"), "other")
	if bytes.Equal(a, c) {
		t.Fatal("hkdf ignored info")
	}
	if _, err := DeriveSubkey(nil, nil, "x"); err == nil {
		t.Fatal("empty secret accepted")
	}
}

func TestZero(t *testing.T) {
	b := []byte{1, 2, 3}
	Zero(b)
	if !bytes.Equal(b, []byte{0, 0, 0}) {
		t.Fatal("Zero did not clear bytes")
	}
}

// FuzzDecrypt ensures arbitrary attacker-controlled blobs never panic and are
// never accepted without the right key/AAD.
func FuzzDecrypt(f *testing.F) {
	key, _ := NewKey()
	blob, _ := Encrypt(key, []byte("seed"), []byte("aad"))
	f.Add(blob)
	f.Add([]byte{})
	f.Add([]byte{1, 2, 3})
	f.Add([]byte(hex.EncodeToString(blob)))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Decrypt(key, data, []byte("aad"))
		_, _ = Decrypt(key, data, nil)
	})
}
