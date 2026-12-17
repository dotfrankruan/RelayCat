package vault

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"relaycat/internal/crypto"
	"relaycat/internal/database"
)

const testPassword = "correct horse battery staple"

func fastKDF() crypto.KDFParams {
	return crypto.KDFParams{
		Algorithm: crypto.KDFAlgorithmArgon2id,
		Time:      1,
		MemoryKiB: 64,
		Threads:   1,
		KeyLen:    32,
	}
}

func newTestManager(t *testing.T) (*Manager, *database.DB) {
	t.Helper()
	ctx := context.Background()
	db, err := database.OpenMemory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	m, err := NewManagerWithOptions(ctx, db, Options{
		KDFParams: fastKDF,
		Now:       func() time.Time { return time.Unix(1_700_000_000, 0) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return m, db
}

func TestVaultStartsLockedAndInitializes(t *testing.T) {
	ctx := context.Background()
	m, db := newTestManager(t)
	st := m.Status(ctx)
	if st.Initialized || !st.Locked {
		t.Fatalf("fresh vault status = %+v", st)
	}
	if _, err := m.Seal("server", "abc", []byte("x")); !errors.Is(err, ErrLocked) {
		t.Fatalf("seal while locked error = %v", err)
	}
	if err := m.Initialize(ctx, "short"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("weak password error = %v", err)
	}
	if err := m.UnlockPassword(ctx, testPassword); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("unlock uninitialized error = %v", err)
	}
	if err := m.Initialize(ctx, testPassword); err != nil {
		t.Fatal(err)
	}
	if err := m.Initialize(ctx, testPassword); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("second init error = %v", err)
	}
	st = m.Status(ctx)
	if !st.Initialized || st.Locked || st.SlotCount != 1 || st.FormatVersion != 1 {
		t.Fatalf("initialized status = %+v", st)
	}
	// A new Manager over the same database must start locked again.
	m2, err := NewManagerWithOptions(ctx, db, Options{KDFParams: fastKDF})
	if err != nil {
		t.Fatal(err)
	}
	st2 := m2.Status(ctx)
	if !st2.Initialized || !st2.Locked {
		t.Fatalf("reopened manager status = %+v", st2)
	}
	if _, err := m2.Seal("server", "a", []byte("x")); !errors.Is(err, ErrLocked) {
		t.Fatalf("reopened manager seal error = %v", err)
	}
}

func TestVaultUnlockWrongPasswordAndLockHooks(t *testing.T) {
	ctx := context.Background()
	m, _ := newTestManager(t)
	if err := m.Initialize(ctx, testPassword); err != nil {
		t.Fatal(err)
	}
	hooks := 0
	m.OnLock(func() { hooks++ })
	m.Lock()
	if hooks != 1 {
		t.Fatalf("onLock hooks = %d, want 1", hooks)
	}
	if m.IsUnlocked() || m.masterKey != nil {
		t.Fatal("lock did not clear master key")
	}
	// Locking again is a no-op.
	m.Lock()
	if hooks != 1 {
		t.Fatalf("second lock ran hooks again")
	}
	if err := m.UnlockPassword(ctx, "wrong password that is long enough"); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("wrong password error = %v", err)
	}
	if m.IsUnlocked() {
		t.Fatal("vault unlocked after wrong password")
	}
	if err := m.UnlockPassword(ctx, testPassword); err != nil {
		t.Fatal(err)
	}
	if !m.IsUnlocked() {
		t.Fatal("vault did not unlock")
	}
	if err := m.UnlockPassword(ctx, testPassword); !errors.Is(err, ErrAlreadyUnlocked) {
		t.Fatalf("unlock while unlocked error = %v", err)
	}
}

func TestVaultRecordSealingBindsAADAndNeverStoresPlaintext(t *testing.T) {
	ctx := context.Background()
	m, db := newTestManager(t)
	if err := m.Initialize(ctx, testPassword); err != nil {
		t.Fatal(err)
	}
	secret := "top-secret-psk-marker-9f3a"
	if err := m.SealJSON(ctx, "server", "s1", map[string]string{"psk": secret}); err != nil {
		t.Fatal(err)
	}
	if err := m.SealJSON(ctx, "server", "s2", map[string]string{"psk": "other"}); err != nil {
		t.Fatal(err)
	}
	var out map[string]string
	if err := m.OpenJSON(ctx, "server", "s1", &out); err != nil {
		t.Fatal(err)
	}
	if out["psk"] != secret {
		t.Fatalf("decrypted = %q", out["psk"])
	}

	row1, _ := db.GetRecord(ctx, "server", "s1")
	row2, _ := db.GetRecord(ctx, "server", "s2")
	if bytes.Contains(row1.Ciphertext, []byte(secret)) {
		t.Fatal("plaintext secret found in stored ciphertext")
	}
	// Ciphertext substitution between record IDs must fail.
	if err := db.PutRecord(ctx, database.RecordRow{RecordType: "server", RecordID: "s1", Ciphertext: row2.Ciphertext}); err != nil {
		t.Fatal(err)
	}
	if err := m.OpenJSON(ctx, "server", "s1", &out); err == nil {
		t.Fatal("ciphertext substitution between record IDs was accepted")
	}
	// Substitution between record types must fail.
	if err := db.PutRecord(ctx, database.RecordRow{RecordType: "device", RecordID: "s1", Ciphertext: row1.Ciphertext}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Open("device", "s1", row1.Ciphertext); err == nil {
		t.Fatal("ciphertext substitution between record types was accepted")
	}
	// Tampering must fail.
	tampered := append([]byte(nil), row1.Ciphertext...)
	tampered[len(tampered)-1] ^= 1
	if _, err := m.Open("server", "s1", tampered); err == nil {
		t.Fatal("tampered record accepted")
	}
	if _, err := m.Seal("Bad-Type", "id", []byte("x")); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("invalid record type error = %v", err)
	}
	if _, err := m.Seal("server", "bad:id", []byte("x")); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("invalid record id error = %v", err)
	}
}

func TestChangePasswordRewrapsMasterKeyOnly(t *testing.T) {
	ctx := context.Background()
	m, db := newTestManager(t)
	if err := m.Initialize(ctx, testPassword); err != nil {
		t.Fatal(err)
	}
	if err := m.SealJSON(ctx, "server", "s1", map[string]string{"secret": "value"}); err != nil {
		t.Fatal(err)
	}
	beforeRecord, _ := db.GetRecord(ctx, "server", "s1")
	slotsBefore, _ := db.ListKeySlots(ctx)
	if len(slotsBefore) != 1 {
		t.Fatalf("slots = %d", len(slotsBefore))
	}

	newPassword := "a completely new vault passphrase"
	if err := m.ChangePassword(ctx, "wrong old password", newPassword); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("wrong old password error = %v", err)
	}
	if err := m.ChangePassword(ctx, testPassword, "too short"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("weak new password error = %v", err)
	}
	if err := m.ChangePassword(ctx, testPassword, newPassword); err != nil {
		t.Fatal(err)
	}
	afterRecord, _ := db.GetRecord(ctx, "server", "s1")
	if !bytes.Equal(beforeRecord.Ciphertext, afterRecord.Ciphertext) {
		t.Fatal("business record was re-encrypted during password change")
	}
	slotsAfter, _ := db.ListKeySlots(ctx)
	if len(slotsAfter) != 1 || slotsAfter[0].ID != slotsBefore[0].ID {
		t.Fatal("password change replaced the slot identity")
	}
	if bytes.Equal(slotsBefore[0].WrappedMasterKey, slotsAfter[0].WrappedMasterKey) {
		t.Fatal("wrapped master key was not replaced")
	}
	var p1, p2 passwordSlotParams
	_ = json.Unmarshal(slotsBefore[0].Params, &p1)
	_ = json.Unmarshal(slotsAfter[0].Params, &p2)
	if bytes.Equal(p1.KDF.Salt, p2.KDF.Salt) {
		t.Fatal("KDF salt was reused across password change")
	}

	m.Lock()
	if err := m.UnlockPassword(ctx, testPassword); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("old password still works: %v", err)
	}
	if err := m.UnlockPassword(ctx, newPassword); err != nil {
		t.Fatal(err)
	}
	var out map[string]string
	if err := m.OpenJSON(ctx, "server", "s1", &out); err != nil || out["secret"] != "value" {
		t.Fatalf("record after password change: %v, %v", out, err)
	}
}

func TestSlotsRecoveryAndLastSlotProtection(t *testing.T) {
	ctx := context.Background()
	m, _ := newTestManager(t)
	if err := m.Initialize(ctx, testPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddSlot(ctx, SlotPassword, "another"); !errors.Is(err, ErrUnsupportedSlot) {
		t.Fatalf("adding password slot error = %v", err)
	}
	if _, err := m.AddSlot(ctx, "unknown_kind", "x"); !errors.Is(err, ErrUnsupportedSlot) {
		t.Fatalf("unknown slot error = %v", err)
	}
	res, err := m.AddSlot(ctx, SlotRecovery, "Recovery")
	if err != nil {
		t.Fatal(err)
	}
	if res.OneTimeSecret == "" || !strings.HasPrefix(res.OneTimeSecret, "RC1-") {
		t.Fatalf("missing recovery code: %+v", res)
	}
	slots, _ := m.ListSlots(ctx)
	if len(slots) != 2 {
		t.Fatalf("slots = %d", len(slots))
	}
	// The recovery code must not be recoverable from storage metadata.
	rawSlots, _ := m.db.ListKeySlots(ctx)
	for _, s := range rawSlots {
		if bytes.Contains([]byte(s.Label), []byte(res.OneTimeSecret)) || bytes.Contains(s.WrappedMasterKey, []byte(res.OneTimeSecret)) {
			t.Fatal("recovery code stored in plaintext")
		}
	}

	m.Lock()
	if err := m.UnlockSlot(ctx, res.Slot.ID, "RC1-WRONG-WRONG-WRONG"); err == nil {
		t.Fatal("wrong recovery code accepted")
	}
	if m.IsUnlocked() {
		t.Fatal("unlocked with wrong recovery code")
	}
	if err := m.UnlockSlot(ctx, res.Slot.ID, res.OneTimeSecret); err != nil {
		t.Fatalf("recovery unlock failed: %v", err)
	}
	if !m.IsUnlocked() {
		t.Fatal("vault not unlocked by recovery")
	}
	// Removing the recovery slot leaves only the password slot.
	if err := m.RemoveSlot(ctx, res.Slot.ID); err != nil {
		t.Fatal(err)
	}
	var passwordSlotID string
	for _, s := range slots {
		if s.Kind == SlotPassword {
			passwordSlotID = s.ID
		}
	}
	if passwordSlotID == "" {
		t.Fatal("password slot not found")
	}
	if err := m.RemoveSlot(ctx, passwordSlotID); !errors.Is(err, ErrLastSlot) {
		t.Fatalf("removing last slot error = %v", err)
	}

	// Replace/unlock methods: remove password while recovery exists.
	res2, err := m.AddSlot(ctx, SlotRecovery, "Recovery 2")
	if err != nil {
		t.Fatal(err)
	}
	slots, _ = m.ListSlots(ctx)
	for _, s := range slots {
		if s.Kind == SlotPassword {
			if err := m.RemoveSlot(ctx, s.ID); err != nil {
				t.Fatalf("remove password slot: %v", err)
			}
		}
	}
	m.Lock()
	if err := m.UnlockPassword(ctx, testPassword); !errors.Is(err, ErrNoPasswordSlot) {
		t.Fatalf("password unlock without password slot error = %v", err)
	}
	if err := m.UnlockSlot(ctx, res2.Slot.ID, res2.OneTimeSecret); err != nil {
		t.Fatalf("unlock with remaining recovery slot: %v", err)
	}
	if err := m.RemoveSlot(ctx, res2.Slot.ID); !errors.Is(err, ErrLastSlot) {
		t.Fatalf("removing final recovery slot error = %v", err)
	}
}

func fakeYubiKey() (*YubiKeyProvider, []byte) {
	secret := bytes.Repeat([]byte{0x5a}, 20)
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if len(args) == 2 && args[0] == "list" {
			return []byte("12345678\n"), nil
		}
		if len(args) == 4 && args[0] == "otp" && args[1] == "calculate" && args[2] == "2" {
			challenge, _ := hex.DecodeString(args[3])
			mac := hmac.New(sha1.New, secret)
			mac.Write(challenge)
			return []byte(hex.EncodeToString(mac.Sum(nil)) + "\n"), nil
		}
		return nil, errors.New("unexpected ykman invocation")
	}
	return &YubiKeyProvider{
		run:          run,
		lookPath:     func(string) (string, error) { return "/usr/bin/ykman", nil },
		touchTimeout: time.Second,
	}, secret
}

func TestYubiKeySlotWrapsAndUnwrapsWithHardwareResponse(t *testing.T) {
	ctx := context.Background()
	m, _ := newTestManager(t)
	fake, _ := fakeYubiKey()
	m.providers[SlotYubiKey] = fake
	if err := m.Initialize(ctx, testPassword); err != nil {
		t.Fatal(err)
	}
	// Without a usable YubiKey, capability advertises the truth.
	unavailable := &YubiKeyProvider{lookPath: func(string) (string, error) { return "", errors.New("not found") }}
	if cap := unavailable.Capability(ctx); cap.Available || cap.Reason == "" {
		t.Fatalf("missing ykman capability = %+v", cap)
	}
	noDevice := &YubiKeyProvider{
		lookPath: func(string) (string, error) { return "/usr/bin/ykman", nil },
		run:      func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("no device") },
	}
	if cap := noDevice.Capability(ctx); cap.Available || cap.Reason == "" {
		t.Fatalf("missing device capability = %+v", cap)
	}
	cap := fake.Capability(ctx)
	if !cap.Available {
		t.Fatalf("fake yubikey capability = %+v", cap)
	}
	res, err := m.AddSlot(ctx, SlotYubiKey, "YubiKey 5")
	if err != nil {
		t.Fatal(err)
	}
	if res.OneTimeSecret != "" {
		t.Fatal("yubikey slot unexpectedly returned a one-time secret")
	}
	m.Lock()
	if err := m.UnlockSlot(ctx, res.Slot.ID, ""); err != nil {
		t.Fatalf("yubikey unlock failed: %v", err)
	}
	if !m.IsUnlocked() {
		t.Fatal("vault not unlocked by yubikey")
	}

	// A different YubiKey secret produces a different response and must fail.
	otherSecret := bytes.Repeat([]byte{0x11}, 20)
	bad := &YubiKeyProvider{
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			challenge, _ := hex.DecodeString(args[3])
			mac := hmac.New(sha1.New, otherSecret)
			mac.Write(challenge)
			return []byte(hex.EncodeToString(mac.Sum(nil))), nil
		},
		lookPath:     func(string) (string, error) { return "/usr/bin/ykman", nil },
		touchTimeout: time.Second,
	}
	m.providers[SlotYubiKey] = bad
	m.Lock()
	if err := m.UnlockSlot(ctx, res.Slot.ID, ""); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("wrong yubikey response error = %v", err)
	}
}

func TestYubiKeyProviderRejectsMalformedParams(t *testing.T) {
	ctx := context.Background()
	p, _ := fakeYubiKey()
	if _, err := p.Unwrap(ctx, UnwrapRequest{SlotID: "abc", Params: json.RawMessage(`{"version":1,"otp_slot":1,"challenge_hex":"00"}`), WrappedMasterKey: []byte("x")}); !errors.Is(err, ErrCorruptSlot) {
		t.Fatalf("wrong otp slot error = %v", err)
	}
	if _, err := p.Wrap(ctx, WrapRequest{SlotID: "abc"}); err == nil {
		t.Fatal("missing master key accepted")
	}
}

func TestSecureEnclaveCapabilityIsHonestAndSlotWorksWhenAvailable(t *testing.T) {
	ctx := context.Background()
	m, _ := newTestManager(t)
	if err := m.Initialize(ctx, testPassword); err != nil {
		t.Fatal(err)
	}
	var cap Capability
	for _, c := range m.Capabilities(ctx) {
		if c.Kind == SlotSecureEnclave {
			cap = c
		}
	}
	if cap.Kind != SlotSecureEnclave {
		t.Fatal("secure enclave capability missing")
	}
	if !cap.Available {
		if cap.Reason == "" {
			t.Fatal("unavailable Secure Enclave has no reason")
		}
		t.Skipf("Secure Enclave unavailable on this machine/build: %s", cap.Reason)
	}
	res, err := m.AddSlot(ctx, SlotSecureEnclave, "Built-in Secure Enclave")
	if err != nil {
		t.Fatalf("add secure enclave slot: %v", err)
	}
	if res.OneTimeSecret != "" {
		t.Fatal("secure enclave slot returned a one-time secret")
	}
	if err := m.SealJSON(ctx, "server", "se-test", map[string]string{"k": "v"}); err != nil {
		t.Fatal(err)
	}
	// Verify the stored slot params record the UserPresence policy.
	slotRow, err := m.db.GetKeySlot(ctx, res.Slot.ID)
	if err != nil {
		t.Fatal(err)
	}
	var sp enclaveSlotParams
	if err := json.Unmarshal(slotRow.Params, &sp); err != nil || !sp.UserPresence {
		t.Fatalf("Secure Enclave slot params missing user_presence policy: %s", string(slotRow.Params))
	}
	m.Lock()

	// Non-interactive enforcement check: with interaction disabled the Secure
	// Enclave private-key operation must fail immediately (errSecInteractionNotAllowed)
	// rather than silently deriving the shared secret. This proves the
	// UserPresence access control is enforced by the system, without needing a
	// physical Touch ID interaction in automated tests.
	provider := m.providers[SlotSecureEnclave].(*secureEnclaveProvider)
	req := UnwrapRequest{SlotID: slotRow.ID, Params: slotRow.Params, WrappedMasterKey: slotRow.WrappedMasterKey}
	if mk, err := provider.unwrapWithInteraction(req, false); err == nil {
		crypto.Zero(mk)
		t.Fatal("Secure Enclave operation succeeded with interaction disabled; UserPresence is not enforced")
	} else {
		t.Logf("non-interactive Secure Enclave operation correctly refused: %v", err)
	}

	if os.Getenv("RELAYCAT_TEST_SE_UNLOCK") == "1" {
		// Interactive test: requires the user to approve Touch ID / macOS login
		// password for the Secure Enclave prompt.
		if err := m.UnlockSlot(ctx, res.Slot.ID, ""); err != nil {
			t.Fatalf("interactive secure enclave unlock failed: %v", err)
		}
		var out map[string]string
		if err := m.OpenJSON(ctx, "server", "se-test", &out); err != nil || out["k"] != "v" {
			t.Fatalf("record after enclave unlock = %v, %v", out, err)
		}
	} else {
		// Automated tests avoid prompting for Touch ID; unlock via password to
		// finish cleanup and verify records are still readable.
		if err := m.UnlockPassword(ctx, testPassword); err != nil {
			t.Fatal(err)
		}
		var out map[string]string
		if err := m.OpenJSON(ctx, "server", "se-test", &out); err != nil || out["k"] != "v" {
			t.Fatalf("record after password unlock = %v, %v", out, err)
		}
	}
	if err := m.RemoveSlot(ctx, res.Slot.ID); err != nil {
		t.Fatalf("remove secure enclave slot: %v", err)
	}
	m.Lock()
	if err := m.UnlockSlot(ctx, res.Slot.ID, ""); !errors.Is(err, ErrSlotNotFound) {
		t.Fatalf("removed enclave slot unlock error = %v", err)
	}
}
