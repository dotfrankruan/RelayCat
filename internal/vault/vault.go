// Package vault implements RelayCat's envelope-encrypted local vault.
//
// A random 256-bit Master Key protects every sensitive record with
// XChaCha20-Poly1305. One or more key slots wrap that same Master Key. The
// password slot derives a KEK with Argon2id; hardware and recovery slots use
// their own wrapping mechanisms. All ciphertexts use fresh nonces and bind the
// slot/record identity and format version as AEAD associated data.
package vault

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"relaycat/internal/crypto"
	"relaycat/internal/database"
)

const (
	// FormatVersion is the vault envelope/format version bound into every AAD.
	FormatVersion    = 1
	formatVersionStr = "1"
)

var (
	ErrLocked             = errors.New("vault is locked")
	ErrNotInitialized     = errors.New("vault is not initialized")
	ErrAlreadyInitialized = errors.New("vault is already initialized")
	ErrAlreadyUnlocked    = errors.New("vault is already unlocked")
	ErrCorruptSlot        = errors.New("vault key slot is corrupted or unsupported")
	ErrLastSlot           = errors.New("cannot remove the last unlock method")
	ErrUnsupportedSlot    = errors.New("unsupported key slot kind")
	ErrNoPasswordSlot     = errors.New("no password key slot is registered")
	ErrSlotNotFound       = errors.New("key slot not found")
	ErrInvalidRecord      = errors.New("invalid record type or id")
)

var (
	recordTypeRe = regexp.MustCompile(`^[a-z_]{1,32}$`)
	recordIDRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	slotIDRe     = regexp.MustCompile(`^[a-f0-9]{16}$`)
)

func slotAAD(slotID string) []byte {
	return []byte(fmt.Sprintf("relaycat:vault:slot:v%d:%s", FormatVersion, slotID))
}

func recordAAD(recordType, recordID string) ([]byte, error) {
	if !recordTypeRe.MatchString(recordType) || !recordIDRe.MatchString(recordID) {
		return nil, ErrInvalidRecord
	}
	return []byte(fmt.Sprintf("relaycat:record:v%d:%s:%s", FormatVersion, recordType, recordID)), nil
}

// Options allows tests and embedders to inject a fast KDF template or clock.
type Options struct {
	// KDFParams, when set, is used instead of device calibration for new password
	// wraps. A fresh salt is still generated. Production code must leave it nil.
	KDFParams func() crypto.KDFParams
	// Now defaults to time.Now.
	Now func() time.Time
}

// Status summarizes vault state for display.
type Status struct {
	Initialized   bool `json:"initialized"`
	Locked        bool `json:"locked"`
	FormatVersion int  `json:"format_version"`
	SlotCount     int  `json:"slot_count"`
}

// SlotInfo is safe metadata about a key slot (never includes wrapped material).
type SlotInfo struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	KindName   string `json:"kind_name"`
	Label      string `json:"label"`
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt *int64 `json:"last_used_at"`
	KDF        string `json:"kdf,omitempty"`
}

// AddSlotResult is returned when registering a new unlock method.
type AddSlotResult struct {
	Slot          SlotInfo `json:"slot"`
	OneTimeSecret string   `json:"one_time_secret,omitempty"`
	Notice        string   `json:"notice,omitempty"`
}

// Manager is RelayCat's vault state machine. It is safe for concurrent use.
type Manager struct {
	db          *database.DB
	mu          sync.RWMutex
	masterKey   []byte
	unlocked    bool
	initialized bool
	now         func() time.Time
	providers   map[string]SlotProvider
	order       []string
	onLock      []func()
}

// NewManager loads vault metadata and starts locked.
func NewManager(ctx context.Context, db *database.DB) (*Manager, error) {
	return NewManagerWithOptions(ctx, db, Options{})
}

// NewManagerWithOptions is NewManager with injectable test options.
func NewManagerWithOptions(ctx context.Context, db *database.DB, opts Options) (*Manager, error) {
	if db == nil {
		return nil, errors.New("vault: nil database")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	m := &Manager{db: db, now: now, providers: map[string]SlotProvider{}}
	m.registerProvider(NewPasswordProvider(opts.KDFParams))
	m.registerProvider(NewYubiKeyProvider())
	m.registerProvider(newSecureEnclaveProvider())
	m.registerProvider(&RecoveryProvider{})

	count, err := db.CountKeySlots(ctx)
	if err != nil {
		return nil, fmt.Errorf("count key slots: %w", err)
	}
	if count > 0 {
		m.initialized = true
		if v, err := db.GetMeta(ctx, "format_version"); err == nil {
			if v != formatVersionStr {
				return nil, fmt.Errorf("vault format version %q is not supported by this build (supported: %s)", v, formatVersionStr)
			}
		} else if !errors.Is(err, database.ErrNotFound) {
			return nil, fmt.Errorf("read vault format version: %w", err)
		}
	}
	return m, nil
}

func (m *Manager) registerProvider(p SlotProvider) {
	m.providers[p.Kind()] = p
	m.order = append(m.order, p.Kind())
}

// OnLock registers a callback invoked after the vault transitions to locked.
// Callbacks run outside internal locks. They must not block indefinitely.
func (m *Manager) OnLock(fn func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onLock = append(m.onLock, fn)
}

// Status returns the current vault state.
func (m *Manager) Status(ctx context.Context) Status {
	m.mu.RLock()
	init, unlocked := m.initialized, m.unlocked
	m.mu.RUnlock()
	count, err := m.db.CountKeySlots(ctx)
	if err != nil {
		count = 0
	}
	return Status{Initialized: init, Locked: !unlocked, FormatVersion: FormatVersion, SlotCount: count}
}

// Initialized reports whether a vault exists.
func (m *Manager) Initialized() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.initialized
}

// IsUnlocked reports whether the master key is currently in memory.
func (m *Manager) IsUnlocked() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.unlocked
}

// Initialize creates a brand-new vault: random master key + password slot. The
// vault ends up unlocked. New password KDF parameters are calibrated once on
// this device and recorded in the slot.
func (m *Manager) Initialize(ctx context.Context, password string) error {
	if err := ValidatePassword(password); err != nil {
		return err
	}
	m.mu.Lock()
	if m.initialized {
		m.mu.Unlock()
		return ErrAlreadyInitialized
	}
	m.mu.Unlock()

	mk, err := crypto.NewKey()
	if err != nil {
		return err
	}
	defer crypto.Zero(mk)
	slotID, err := newID(8)
	if err != nil {
		return err
	}
	provider, ok := m.providers[SlotPassword].(*PasswordProvider)
	if !ok {
		return ErrNoPasswordSlot
	}
	res, err := provider.Wrap(ctx, WrapRequest{SlotID: slotID, Label: "Vault Password", MasterKey: mk, Password: password})
	if err != nil {
		return err
	}
	meta := map[string]string{
		"format_version": formatVersionStr,
		"created_at":     m.now().UTC().Format(time.RFC3339),
		"kdf_policy":     "argon2id-calibrated",
	}
	slot := database.KeySlotRow{
		ID:               slotID,
		Kind:             SlotPassword,
		Label:            "Vault Password",
		Params:           res.Params,
		WrappedMasterKey: res.WrappedMasterKey,
		CreatedAt:        m.now().Unix(),
	}
	if err := m.db.InitializeVault(ctx, slot, meta); err != nil {
		if errors.Is(err, database.ErrAlreadyInitialized) {
			return ErrAlreadyInitialized
		}
		return err
	}
	m.mu.Lock()
	m.masterKey = append([]byte(nil), mk...)
	m.unlocked = true
	m.initialized = true
	m.mu.Unlock()
	return nil
}

// UnlockPassword tries every password slot (normally exactly one). On success
// the vault master key is loaded into memory. Errors are deliberately generic.
func (m *Manager) UnlockPassword(ctx context.Context, password string) error {
	if password == "" {
		return ErrInvalidCredential
	}
	m.mu.RLock()
	init, unlocked := m.initialized, m.unlocked
	m.mu.RUnlock()
	if !init {
		return ErrNotInitialized
	}
	if unlocked {
		return ErrAlreadyUnlocked
	}
	slots, err := m.db.ListKeySlots(ctx)
	if err != nil {
		return err
	}
	provider, ok := m.providers[SlotPassword].(*PasswordProvider)
	if !ok {
		return ErrNoPasswordSlot
	}
	foundPasswordSlot := false
	for _, slot := range slots {
		if slot.Kind != SlotPassword {
			continue
		}
		foundPasswordSlot = true
		mk, err := provider.Unwrap(ctx, UnwrapRequest{SlotID: slot.ID, Params: slot.Params, WrappedMasterKey: slot.WrappedMasterKey, Password: password})
		if err == nil {
			if err := m.activate(ctx, mk, slot.ID); err != nil {
				crypto.Zero(mk)
				return err
			}
			return nil
		}
		if !errors.Is(err, ErrInvalidCredential) {
			return err
		}
	}
	if !foundPasswordSlot {
		return ErrNoPasswordSlot
	}
	return ErrInvalidCredential
}

// UnlockSlot unlocks using a non-password slot (hardware or recovery). For
// recovery slots, secret must contain the recovery code.
func (m *Manager) UnlockSlot(ctx context.Context, slotID, secret string) error {
	m.mu.RLock()
	init, unlocked := m.initialized, m.unlocked
	m.mu.RUnlock()
	if !init {
		return ErrNotInitialized
	}
	if unlocked {
		return ErrAlreadyUnlocked
	}
	slot, err := m.db.GetKeySlot(ctx, slotID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return ErrSlotNotFound
		}
		return err
	}
	if slot.Kind == SlotPassword {
		return ErrUnsupportedSlot
	}
	provider, ok := m.providers[slot.Kind]
	if !ok {
		return ErrUnsupportedSlot
	}
	mk, err := provider.Unwrap(ctx, UnwrapRequest{SlotID: slot.ID, Params: slot.Params, WrappedMasterKey: slot.WrappedMasterKey, Secret: secret})
	if err != nil {
		return err
	}
	if err := m.activate(ctx, mk, slot.ID); err != nil {
		crypto.Zero(mk)
		return err
	}
	return nil
}

func (m *Manager) activate(ctx context.Context, mk []byte, slotID string) error {
	if len(mk) != crypto.KeySize {
		return ErrCorruptSlot
	}
	m.mu.Lock()
	if m.unlocked {
		m.mu.Unlock()
		return ErrAlreadyUnlocked
	}
	m.masterKey = append([]byte(nil), mk...)
	m.unlocked = true
	m.mu.Unlock()
	_ = m.db.TouchKeySlot(ctx, slotID, m.now())
	return nil
}

// Lock clears the in-memory master key and runs registered lock hooks (which
// tear down sessions and SSH connections). Memory wiping in Go is best effort;
// see SECURITY.md.
func (m *Manager) Lock() {
	m.mu.Lock()
	wasUnlocked := m.unlocked
	if m.masterKey != nil {
		crypto.Zero(m.masterKey)
		m.masterKey = nil
	}
	m.unlocked = false
	hooks := append([]func(){}, m.onLock...)
	m.mu.Unlock()
	if wasUnlocked {
		for _, fn := range hooks {
			fn()
		}
	}
}

// VerifyPassword checks a password against the password slot and the currently
// loaded master key without changing vault state. It is used to re-authenticate
// when the process is already unlocked but a browser session was lost.
func (m *Manager) VerifyPassword(ctx context.Context, password string) error {
	if password == "" {
		return ErrInvalidCredential
	}
	m.mu.RLock()
	unlocked := m.unlocked
	var mkCopy []byte
	if unlocked {
		mkCopy = append([]byte(nil), m.masterKey...)
	}
	m.mu.RUnlock()
	if !unlocked {
		return ErrLocked
	}
	defer crypto.Zero(mkCopy)
	slots, err := m.db.ListKeySlots(ctx)
	if err != nil {
		return err
	}
	pp, ok := m.providers[SlotPassword].(*PasswordProvider)
	if !ok {
		return ErrNoPasswordSlot
	}
	found := false
	for _, slot := range slots {
		if slot.Kind != SlotPassword {
			continue
		}
		found = true
		candidate, err := pp.Unwrap(ctx, UnwrapRequest{SlotID: slot.ID, Params: slot.Params, WrappedMasterKey: slot.WrappedMasterKey, Password: password})
		if err != nil {
			if errors.Is(err, ErrInvalidCredential) {
				continue
			}
			return err
		}
		same := len(candidate) == len(mkCopy) && subtle.ConstantTimeCompare(candidate, mkCopy) == 1
		crypto.Zero(candidate)
		if same {
			return nil
		}
	}
	if !found {
		return ErrNoPasswordSlot
	}
	return ErrInvalidCredential
}

// VerifySlot checks a non-password unlock method against the currently loaded
// master key without changing vault state.
func (m *Manager) VerifySlot(ctx context.Context, slotID, secret string) error {
	m.mu.RLock()
	unlocked := m.unlocked
	var mkCopy []byte
	if unlocked {
		mkCopy = append([]byte(nil), m.masterKey...)
	}
	m.mu.RUnlock()
	if !unlocked {
		return ErrLocked
	}
	defer crypto.Zero(mkCopy)
	slot, err := m.db.GetKeySlot(ctx, slotID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return ErrSlotNotFound
		}
		return err
	}
	if slot.Kind == SlotPassword {
		return ErrUnsupportedSlot
	}
	provider, ok := m.providers[slot.Kind]
	if !ok {
		return ErrUnsupportedSlot
	}
	candidate, err := provider.Unwrap(ctx, UnwrapRequest{SlotID: slot.ID, Params: slot.Params, WrappedMasterKey: slot.WrappedMasterKey, Secret: secret})
	if err != nil {
		return err
	}
	defer crypto.Zero(candidate)
	if len(candidate) != len(mkCopy) || subtle.ConstantTimeCompare(candidate, mkCopy) != 1 {
		return ErrInvalidCredential
	}
	return nil
}

// ChangePassword re-wraps the existing master key with a new password-derived
// KEK. It never re-encrypts business records. The current password must be
// verified against the existing password slot.
func (m *Manager) ChangePassword(ctx context.Context, oldPassword, newPassword string) error {
	if err := ValidatePassword(newPassword); err != nil {
		return err
	}
	m.mu.RLock()
	unlocked := m.unlocked
	var mkCopy []byte
	if unlocked {
		mkCopy = append([]byte(nil), m.masterKey...)
	}
	m.mu.RUnlock()
	if !unlocked {
		return ErrLocked
	}
	defer crypto.Zero(mkCopy)
	if oldPassword == "" {
		return ErrInvalidCredential
	}
	slots, err := m.db.ListKeySlots(ctx)
	if err != nil {
		return err
	}
	pp, ok := m.providers[SlotPassword].(*PasswordProvider)
	if !ok {
		return ErrNoPasswordSlot
	}
	var target *database.KeySlotRow
	for i := range slots {
		if slots[i].Kind != SlotPassword {
			continue
		}
		candidate := slots[i]
		oldMK, err := pp.Unwrap(ctx, UnwrapRequest{SlotID: candidate.ID, Params: candidate.Params, WrappedMasterKey: candidate.WrappedMasterKey, Password: oldPassword})
		if err != nil {
			if errors.Is(err, ErrInvalidCredential) {
				continue
			}
			return err
		}
		same := len(oldMK) == len(mkCopy) && subtle.ConstantTimeCompare(oldMK, mkCopy) == 1
		crypto.Zero(oldMK)
		if same {
			target = &slots[i]
			break
		}
	}
	if target == nil {
		return ErrInvalidCredential
	}
	res, err := pp.Wrap(ctx, WrapRequest{SlotID: target.ID, Label: target.Label, MasterKey: mkCopy, Password: newPassword})
	if err != nil {
		return err
	}
	if err := m.db.UpdateKeySlot(ctx, target.ID, target.Label, res.Params, res.WrappedMasterKey); err != nil {
		return err
	}
	return nil
}

// AddSlot registers a new unlock method while the vault is unlocked. Adding a
// password slot is intentionally unsupported; use ChangePassword instead.
func (m *Manager) AddSlot(ctx context.Context, kind, label string) (AddSlotResult, error) {
	if kind == SlotPassword {
		return AddSlotResult{}, fmt.Errorf("%w: password slots are managed with ChangePassword", ErrUnsupportedSlot)
	}
	provider, ok := m.providers[kind]
	if !ok {
		return AddSlotResult{}, ErrUnsupportedSlot
	}
	m.mu.RLock()
	unlocked := m.unlocked
	var mkCopy []byte
	if unlocked {
		mkCopy = append([]byte(nil), m.masterKey...)
	}
	m.mu.RUnlock()
	if !unlocked {
		return AddSlotResult{}, ErrLocked
	}
	defer crypto.Zero(mkCopy)
	label = strings.TrimSpace(label)
	if label == "" {
		label = provider.Capability(ctx).Name
	}
	if err := validateSlotLabel(label); err != nil {
		return AddSlotResult{}, err
	}
	slotID, err := newID(8)
	if err != nil {
		return AddSlotResult{}, err
	}
	res, err := provider.Wrap(ctx, WrapRequest{SlotID: slotID, Label: label, MasterKey: mkCopy})
	if err != nil {
		return AddSlotResult{}, err
	}
	row := database.KeySlotRow{
		ID:               slotID,
		Kind:             kind,
		Label:            label,
		Params:           res.Params,
		WrappedMasterKey: res.WrappedMasterKey,
		CreatedAt:        m.now().Unix(),
	}
	if err := m.db.InsertKeySlot(ctx, row); err != nil {
		_ = provider.Delete(ctx, res.Params)
		return AddSlotResult{}, err
	}
	info := SlotInfo{ID: slotID, Kind: kind, KindName: kindDisplayName(kind), Label: label, CreatedAt: row.CreatedAt}
	return AddSlotResult{Slot: info, OneTimeSecret: res.OneTimeSecret, Notice: res.Notice}, nil
}

func validateSlotLabel(label string) error {
	if label == "" || len(label) > 128 {
		return errors.New("slot label must be 1..128 bytes")
	}
	for _, r := range label {
		if unicode.IsControl(r) {
			return errors.New("slot label contains control characters")
		}
	}
	return nil
}

// RemoveSlot revokes an unlock method. Removing the last remaining slot is
// refused so the vault can never be made permanently inaccessible.
func (m *Manager) RemoveSlot(ctx context.Context, slotID string) error {
	m.mu.RLock()
	unlocked := m.unlocked
	m.mu.RUnlock()
	if !unlocked {
		return ErrLocked
	}
	slot, err := m.db.GetKeySlot(ctx, slotID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return ErrSlotNotFound
		}
		return err
	}
	count, err := m.db.CountKeySlots(ctx)
	if err != nil {
		return err
	}
	if count <= 1 {
		return ErrLastSlot
	}
	provider, ok := m.providers[slot.Kind]
	if !ok {
		return ErrUnsupportedSlot
	}
	if err := provider.Delete(ctx, slot.Params); err != nil {
		return fmt.Errorf("release key slot resources: %w", err)
	}
	if err := m.db.DeleteKeySlot(ctx, slotID); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return ErrSlotNotFound
		}
		return err
	}
	return nil
}

// HasSlotKind reports whether at least one slot of a kind is registered.
func (m *Manager) HasSlotKind(ctx context.Context, kind string) (bool, error) {
	slots, err := m.db.ListKeySlots(ctx)
	if err != nil {
		return false, err
	}
	for _, s := range slots {
		if s.Kind == kind {
			return true, nil
		}
	}
	return false, nil
}

// ListSlots returns metadata for all stored unlock methods.
func (m *Manager) ListSlots(ctx context.Context) ([]SlotInfo, error) {
	slots, err := m.db.ListKeySlots(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]SlotInfo, 0, len(slots))
	for _, s := range slots {
		info := SlotInfo{
			ID:         s.ID,
			Kind:       s.Kind,
			KindName:   kindDisplayName(s.Kind),
			Label:      s.Label,
			CreatedAt:  s.CreatedAt,
			LastUsedAt: s.LastUsedAt,
		}
		if pp, ok := m.providers[SlotPassword].(*PasswordProvider); ok && s.Kind == SlotPassword {
			if desc, ok := pp.KDFDescription(s.Params); ok {
				info.KDF = desc
			}
		}
		out = append(out, info)
	}
	return out, nil
}

// UnlockMethods returns minimal metadata for the locked unlock screen.
func (m *Manager) UnlockMethods(ctx context.Context) ([]SlotInfo, error) {
	slots, err := m.ListSlots(ctx)
	if err != nil {
		return nil, err
	}
	// KDF description is harmless but unnecessary while locked.
	for i := range slots {
		slots[i].KDF = ""
	}
	return slots, nil
}

// Capabilities probes each unlock method at runtime, including hardware
// availability. Unsupported methods include an explicit reason.
func (m *Manager) Capabilities(ctx context.Context) []Capability {
	caps := make([]Capability, 0, len(m.order))
	for _, kind := range m.order {
		caps = append(caps, m.providers[kind].Capability(ctx))
	}
	return caps
}

func kindDisplayName(kind string) string {
	switch kind {
	case SlotPassword:
		return "密码"
	case SlotYubiKey:
		return "YubiKey"
	case SlotSecureEnclave:
		return "Secure Enclave"
	case SlotRecovery:
		return "恢复码"
	default:
		return kind
	}
}

// Seal encrypts a record with the current master key. AAD binds format
// version, record type and record ID. The vault must be unlocked.
func (m *Manager) Seal(recordType, recordID string, plaintext []byte) ([]byte, error) {
	aad, err := recordAAD(recordType, recordID)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	if !m.unlocked {
		m.mu.RUnlock()
		return nil, ErrLocked
	}
	key := append([]byte(nil), m.masterKey...)
	m.mu.RUnlock()
	defer crypto.Zero(key)
	blob, err := crypto.Encrypt(key, plaintext, aad)
	if err != nil {
		return nil, err
	}
	return blob, nil
}

// Open decrypts and authenticates a record sealed by Seal.
func (m *Manager) Open(recordType, recordID string, ciphertext []byte) ([]byte, error) {
	aad, err := recordAAD(recordType, recordID)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	if !m.unlocked {
		m.mu.RUnlock()
		return nil, ErrLocked
	}
	key := append([]byte(nil), m.masterKey...)
	m.mu.RUnlock()
	defer crypto.Zero(key)
	pt, err := crypto.Decrypt(key, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("open record %s/%s: %w", recordType, recordID, err)
	}
	return pt, nil
}

// SealJSON marshals and encrypts a JSON-serializable value.
func (m *Manager) SealJSON(ctx context.Context, recordType, recordID string, value any) error {
	plaintext, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("marshal record: %w", err)
	}
	defer crypto.Zero(plaintext)
	blob, err := m.Seal(recordType, recordID, plaintext)
	if err != nil {
		return err
	}
	return m.db.PutRecord(ctx, database.RecordRow{RecordType: recordType, RecordID: recordID, Ciphertext: blob})
}

// OpenJSON fetches, decrypts and unmarshals a record into out.
func (m *Manager) OpenJSON(ctx context.Context, recordType, recordID string, out any) error {
	row, err := m.db.GetRecord(ctx, recordType, recordID)
	if err != nil {
		return err
	}
	pt, err := m.Open(recordType, recordID, row.Ciphertext)
	if err != nil {
		return err
	}
	defer crypto.Zero(pt)
	if err := json.Unmarshal(pt, out); err != nil {
		return fmt.Errorf("unmarshal record %s/%s: %w", recordType, recordID, err)
	}
	return nil
}
