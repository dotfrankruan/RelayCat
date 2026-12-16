package database

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Migration is one forward-only, transactional schema change.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

// migrations must never be edited after release. Add a new numbered migration
// instead so existing vaults upgrade predictably.
var migrations = []Migration{
	{
		Version: 1,
		Name:    "core_vault_tables",
		SQL: `
CREATE TABLE vault_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE key_slots (
    id                 TEXT PRIMARY KEY,
    kind               TEXT NOT NULL,
    label              TEXT NOT NULL,
    params             TEXT NOT NULL,
    wrapped_master_key BLOB NOT NULL,
    created_at         INTEGER NOT NULL,
    last_used_at       INTEGER
);
CREATE TABLE records (
    record_type TEXT NOT NULL,
    record_id   TEXT NOT NULL,
    ciphertext  BLOB NOT NULL,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (record_type, record_id)
);
`,
	},
	{
		Version: 2,
		Name:    "audit_events",
		SQL: `
CREATE TABLE audit_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            INTEGER NOT NULL,
    action        TEXT NOT NULL,
    resource_type TEXT NOT NULL DEFAULT '',
    resource_id   TEXT NOT NULL DEFAULT '',
    outcome       TEXT NOT NULL,
    details       TEXT NOT NULL DEFAULT '{}'
);
`,
	},
	{
		Version: 3,
		Name:    "query_indexes",
		SQL: `
CREATE INDEX idx_audit_events_ts ON audit_events(ts DESC, id DESC);
CREATE INDEX idx_audit_events_action ON audit_events(action);
CREATE INDEX idx_records_type_updated ON records(record_type, updated_at DESC);
`,
	},
}

// LatestSchemaVersion returns the schema version this binary understands.
func LatestSchemaVersion() int {
	if len(migrations) == 0 {
		return 0
	}
	return migrations[len(migrations)-1].Version
}

// MigrationStatus describes the database schema before/after a migrate call.
type MigrationStatus struct {
	From int
	To   int
}

// Migrate brings the database up to the latest schema version. It is
// idempotent and refuses to open databases created by a newer RelayCat.
func (db *DB) Migrate(ctx context.Context) (MigrationStatus, error) {
	return db.migrateTo(ctx, LatestSchemaVersion())
}

// migrateTo is also used by tests to construct databases at older schema
// versions and verify forward upgrades.
func (db *DB) migrateTo(ctx context.Context, target int) (MigrationStatus, error) {
	if target < 0 || target > LatestSchemaVersion() {
		return MigrationStatus{}, fmt.Errorf("invalid migration target %d", target)
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return MigrationStatus{}, fmt.Errorf("begin migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var current int
	if err := tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&current); err != nil {
		return MigrationStatus{}, fmt.Errorf("read user_version: %w", err)
	}
	if current > LatestSchemaVersion() {
		return MigrationStatus{}, fmt.Errorf("database schema version %d is newer than supported version %d", current, LatestSchemaVersion())
	}
	if _, err := tx.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    applied_at INTEGER NOT NULL
)`); err != nil {
		return MigrationStatus{}, fmt.Errorf("create schema_migrations: %w", err)
	}
	if target < current {
		return MigrationStatus{}, fmt.Errorf("schema downgrade from %d to %d is not supported", current, target)
	}
	from := current
	for _, m := range migrations {
		if m.Version <= current || m.Version > target {
			continue
		}
		if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
			return MigrationStatus{}, fmt.Errorf("apply migration %d (%s): %w", m.Version, m.Name, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations(version, name, applied_at) VALUES(?,?,?)`,
			m.Version, m.Name, time.Now().Unix()); err != nil {
			return MigrationStatus{}, fmt.Errorf("record migration %d: %w", m.Version, err)
		}
		// PRAGMA does not accept a bound parameter. m.Version is an internal int.
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, m.Version)); err != nil {
			return MigrationStatus{}, fmt.Errorf("set user_version %d: %w", m.Version, err)
		}
		current = m.Version
	}
	if err := tx.Commit(); err != nil {
		return MigrationStatus{}, fmt.Errorf("commit migration: %w", err)
	}
	return MigrationStatus{From: from, To: current}, nil
}

// CurrentVersion returns the schema version recorded in PRAGMA user_version.
func (db *DB) CurrentVersion(ctx context.Context) (int, error) {
	var v int
	if err := db.sql.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&v); err != nil {
		return 0, err
	}
	return v, nil
}

// AppliedMigrations lists the recorded migration history.
func (db *DB) AppliedMigrations(ctx context.Context) ([]Migration, error) {
	rows, err := db.sql.QueryContext(ctx, `SELECT version, name FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Migration
	for rows.Next() {
		var m Migration
		if err := rows.Scan(&m.Version, &m.Name); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

var _ = sql.ErrNoRows
