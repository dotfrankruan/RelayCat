package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var (
	// ErrNotFound is returned when a row does not exist.
	ErrNotFound = errors.New("not found")
	// ErrAlreadyInitialized is returned by InitializeVault if slots exist.
	ErrAlreadyInitialized = errors.New("vault already initialized")
)

// KeySlotRow is the persisted representation of a vault key slot. Params is
// JSON; WrappedMasterKey is AEAD or hardware-bound ciphertext.
type KeySlotRow struct {
	ID               string
	Kind             string
	Label            string
	Params           []byte
	WrappedMasterKey []byte
	CreatedAt        int64
	LastUsedAt       *int64
}

// RecordRow is an encrypted application record.
type RecordRow struct {
	RecordType string
	RecordID   string
	Ciphertext []byte
	CreatedAt  int64
	UpdatedAt  int64
}

// AuditRow is a non-secret audit event.
type AuditRow struct {
	ID           int64           `json:"id"`
	Timestamp    int64           `json:"ts"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id"`
	Outcome      string          `json:"outcome"`
	Details      json.RawMessage `json:"details"`
}

func scanSlot(scanner interface{ Scan(...any) error }) (*KeySlotRow, error) {
	var r KeySlotRow
	var last sql.NullInt64
	if err := scanner.Scan(&r.ID, &r.Kind, &r.Label, &r.Params, &r.WrappedMasterKey, &r.CreatedAt, &last); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if last.Valid {
		v := last.Int64
		r.LastUsedAt = &v
	}
	return &r, nil
}

// ListKeySlots returns all key slots ordered by creation time.
func (db *DB) ListKeySlots(ctx context.Context) ([]KeySlotRow, error) {
	rows, err := db.sql.QueryContext(ctx, `SELECT id, kind, label, params, wrapped_master_key, created_at, last_used_at FROM key_slots ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KeySlotRow
	for rows.Next() {
		slot, err := scanSlot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *slot)
	}
	return out, rows.Err()
}

// GetKeySlot fetches one key slot.
func (db *DB) GetKeySlot(ctx context.Context, id string) (*KeySlotRow, error) {
	return scanSlot(db.sql.QueryRowContext(ctx, `SELECT id, kind, label, params, wrapped_master_key, created_at, last_used_at FROM key_slots WHERE id = ?`, id))
}

// CountKeySlots returns the number of registered unlock methods.
func (db *DB) CountKeySlots(ctx context.Context) (int, error) {
	var n int
	err := db.sql.QueryRowContext(ctx, `SELECT COUNT(*) FROM key_slots`).Scan(&n)
	return n, err
}

// InitializeVault atomically stores the first slot and vault metadata. It fails
// if any slot already exists.
func (db *DB) InitializeVault(ctx context.Context, slot KeySlotRow, meta map[string]string) error {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM key_slots`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrAlreadyInitialized
	}
	now := slot.CreatedAt
	if now == 0 {
		now = time.Now().Unix()
		slot.CreatedAt = now
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO key_slots(id, kind, label, params, wrapped_master_key, created_at, last_used_at) VALUES(?,?,?,?,?,?,NULL)`,
		slot.ID, slot.Kind, slot.Label, string(slot.Params), slot.WrappedMasterKey, slot.CreatedAt); err != nil {
		return fmt.Errorf("insert initial key slot: %w", err)
	}
	for k, v := range meta {
		if _, err := tx.ExecContext(ctx, `INSERT INTO vault_meta(key, value) VALUES(?, ?)`, k, v); err != nil {
			return fmt.Errorf("insert vault meta %q: %w", k, err)
		}
	}
	return tx.Commit()
}

// InsertKeySlot adds another unlock method.
func (db *DB) InsertKeySlot(ctx context.Context, slot KeySlotRow) error {
	if slot.CreatedAt == 0 {
		slot.CreatedAt = time.Now().Unix()
	}
	_, err := db.sql.ExecContext(ctx,
		`INSERT INTO key_slots(id, kind, label, params, wrapped_master_key, created_at, last_used_at) VALUES(?,?,?,?,?,?,NULL)`,
		slot.ID, slot.Kind, slot.Label, string(slot.Params), slot.WrappedMasterKey, slot.CreatedAt)
	return err
}

// UpdateKeySlot replaces the wrapping material of an existing slot (password
// change or hardware state refresh) without touching the master key or records.
func (db *DB) UpdateKeySlot(ctx context.Context, id, label string, params []byte, wrapped []byte) error {
	res, err := db.sql.ExecContext(ctx, `UPDATE key_slots SET label = ?, params = ?, wrapped_master_key = ? WHERE id = ?`, label, string(params), wrapped, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// TouchKeySlot records the last successful use of an unlock method.
func (db *DB) TouchKeySlot(ctx context.Context, id string, at time.Time) error {
	_, err := db.sql.ExecContext(ctx, `UPDATE key_slots SET last_used_at = ? WHERE id = ?`, at.Unix(), id)
	return err
}

// DeleteKeySlot removes an unlock method.
func (db *DB) DeleteKeySlot(ctx context.Context, id string) error {
	res, err := db.sql.ExecContext(ctx, `DELETE FROM key_slots WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetMeta reads a vault_meta value.
func (db *DB) GetMeta(ctx context.Context, key string) (string, error) {
	var v string
	err := db.sql.QueryRowContext(ctx, `SELECT value FROM vault_meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return v, err
}

// SetMeta inserts or replaces a vault_meta value.
func (db *DB) SetMeta(ctx context.Context, key, value string) error {
	_, err := db.sql.ExecContext(ctx, `INSERT INTO vault_meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// PutRecord inserts or replaces an encrypted record. updated_at is refreshed.
func (db *DB) PutRecord(ctx context.Context, row RecordRow) error {
	now := time.Now().Unix()
	if row.CreatedAt == 0 {
		var existing int64
		err := db.sql.QueryRowContext(ctx, `SELECT created_at FROM records WHERE record_type = ? AND record_id = ?`, row.RecordType, row.RecordID).Scan(&existing)
		if err == nil {
			row.CreatedAt = existing
		} else {
			row.CreatedAt = now
		}
	}
	row.UpdatedAt = now
	_, err := db.sql.ExecContext(ctx, `
INSERT INTO records(record_type, record_id, ciphertext, created_at, updated_at)
VALUES(?,?,?,?,?)
ON CONFLICT(record_type, record_id) DO UPDATE SET ciphertext = excluded.ciphertext, updated_at = excluded.updated_at`,
		row.RecordType, row.RecordID, row.Ciphertext, row.CreatedAt, row.UpdatedAt)
	return err
}

// GetRecord fetches one encrypted record.
func (db *DB) GetRecord(ctx context.Context, recordType, recordID string) (*RecordRow, error) {
	var r RecordRow
	err := db.sql.QueryRowContext(ctx, `SELECT record_type, record_id, ciphertext, created_at, updated_at FROM records WHERE record_type = ? AND record_id = ?`, recordType, recordID).
		Scan(&r.RecordType, &r.RecordID, &r.Ciphertext, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// DeleteRecord removes an encrypted record.
func (db *DB) DeleteRecord(ctx context.Context, recordType, recordID string) error {
	_, err := db.sql.ExecContext(ctx, `DELETE FROM records WHERE record_type = ? AND record_id = ?`, recordType, recordID)
	return err
}

// ListRecords returns all encrypted records of a type, ordered by ID.
func (db *DB) ListRecords(ctx context.Context, recordType string) ([]RecordRow, error) {
	rows, err := db.sql.QueryContext(ctx, `SELECT record_type, record_id, ciphertext, created_at, updated_at FROM records WHERE record_type = ? ORDER BY record_id`, recordType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RecordRow
	for rows.Next() {
		var r RecordRow
		if err := rows.Scan(&r.RecordType, &r.RecordID, &r.Ciphertext, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AppendAudit stores a non-secret audit event.
func (db *DB) AppendAudit(ctx context.Context, ts time.Time, action, resourceType, resourceID, outcome string, details []byte) (int64, error) {
	if len(details) == 0 {
		details = []byte("{}")
	}
	if !json.Valid(details) {
		return 0, errors.New("audit details must be valid JSON")
	}
	res, err := db.sql.ExecContext(ctx,
		`INSERT INTO audit_events(ts, action, resource_type, resource_id, outcome, details) VALUES(?,?,?,?,?,?)`,
		ts.Unix(), action, resourceType, resourceID, outcome, string(details))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListAudit returns newest-first audit events. beforeID is exclusive (0 = no cursor).
func (db *DB) ListAudit(ctx context.Context, limit, beforeID int) ([]AuditRow, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	var rows *sql.Rows
	var err error
	if beforeID > 0 {
		rows, err = db.sql.QueryContext(ctx, `SELECT id, ts, action, resource_type, resource_id, outcome, details FROM audit_events WHERE id < ? ORDER BY id DESC LIMIT ?`, beforeID, limit)
	} else {
		rows, err = db.sql.QueryContext(ctx, `SELECT id, ts, action, resource_type, resource_id, outcome, details FROM audit_events ORDER BY id DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditRow
	for rows.Next() {
		var r AuditRow
		var details string
		if err := rows.Scan(&r.ID, &r.Timestamp, &r.Action, &r.ResourceType, &r.ResourceID, &r.Outcome, &details); err != nil {
			return nil, err
		}
		r.Details = json.RawMessage(details)
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecordCounts returns counts per record type. Only opaque record types and
// counts are exposed; this does not decrypt anything.
func (db *DB) RecordCounts(ctx context.Context) (map[string]int, error) {
	rows, err := db.sql.QueryContext(ctx, `SELECT record_type, COUNT(*) FROM records GROUP BY record_type`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var t string
		var n int
		if err := rows.Scan(&t, &n); err != nil {
			return nil, err
		}
		out[t] = n
	}
	return out, rows.Err()
}
