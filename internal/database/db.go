// Package database owns the SQLite schema and low-level persistence. It has no
// knowledge of plaintext secrets: records are stored as opaque ciphertext and
// audit events are explicitly non-secret.
package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

// DB wraps a single-connection SQLite database. A single connection avoids
// SQLITE_BUSY surprises and keeps PRAGMA settings deterministic.
type DB struct {
	sql  *sql.DB
	path string
}

// Open opens (creating if needed) a file-backed database with 0600 permissions.
// Callers should call Migrate before using repositories.
func Open(ctx context.Context, path string) (*DB, error) {
	if path == "" {
		return nil, errors.New("database path is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	// Pre-create with 0600 so SQLite and its WAL/SHM siblings inherit owner-only perms.
	f, err := os.OpenFile(abs, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create database file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.Chmod(abs, 0o600); err != nil {
		return nil, fmt.Errorf("chmod database file: %w", err)
	}
	u := &url.URL{Scheme: "file", Path: abs}
	q := u.Query()
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(FULL)")
	q.Add("_pragma", "secure_delete(ON)")
	u.RawQuery = q.Encode()
	db, err := openDSN(ctx, u.String(), abs)
	if err != nil {
		return nil, err
	}
	// Best-effort tighten WAL/SHM permissions if they were created during PRAGMA setup.
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Chmod(abs+suffix, 0o600)
	}
	return db, nil
}

// OpenMemory opens an ephemeral in-memory database (for tests).
func OpenMemory(ctx context.Context) (*DB, error) {
	return openDSN(ctx, ":memory:", ":memory:")
}

func openDSN(ctx context.Context, dsn, path string) (*DB, error) {
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	if err := sqlDB.PingContext(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	// Explicit PRAGMAs as a belt-and-braces measure (especially for :memory:).
	for _, p := range []string{
		`PRAGMA busy_timeout = 5000`,
		`PRAGMA foreign_keys = ON`,
		`PRAGMA secure_delete = ON`,
		`PRAGMA synchronous = FULL`,
	} {
		if _, err := sqlDB.ExecContext(ctx, p); err != nil {
			_ = sqlDB.Close()
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	if path != ":memory:" {
		if _, err := sqlDB.ExecContext(ctx, `PRAGMA journal_mode = WAL`); err != nil {
			_ = sqlDB.Close()
			return nil, fmt.Errorf("enable WAL: %w", err)
		}
	}
	return &DB{sql: sqlDB, path: path}, nil
}

// Close closes the database.
func (db *DB) Close() error {
	if db == nil || db.sql == nil {
		return nil
	}
	return db.sql.Close()
}

// Path returns the database path (or ":memory:").
func (db *DB) Path() string { return db.path }

// SQL exposes the underlying handle for backup tooling and tests. Callers must
// not store plaintext secrets through it.
func (db *DB) SQL() *sql.DB { return db.sql }

// IntegrityCheck runs SQLite's quick_check and returns nil when healthy.
func (db *DB) IntegrityCheck(ctx context.Context) error {
	rows, err := db.sql.QueryContext(ctx, `PRAGMA quick_check`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			return err
		}
		if result != "ok" {
			return fmt.Errorf("sqlite integrity check: %s", result)
		}
	}
	return rows.Err()
}

// CheckpointWAL flushes the WAL into the main database file.
func (db *DB) CheckpointWAL(ctx context.Context) error {
	if db.path == ":memory:" {
		return nil
	}
	_, err := db.sql.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// VacuumInto writes a consistent copy of the database to dest. dest must not
// exist. It is used by backup/restore tooling and never includes plaintext
// beyond what SQLite already holds (which is only ciphertext for secrets).
func (db *DB) VacuumInto(ctx context.Context, dest string) error {
	if dest == "" {
		return errors.New("vacuum destination is empty")
	}
	if _, err := os.Stat(dest); err == nil {
		return fmt.Errorf("destination already exists: %s", dest)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	// VACUUM INTO does not accept a bound parameter in all SQLite builds; use a
	// single-quoted literal with doubled quotes. dest is a local filesystem path,
	// never remote input.
	quoted := "'" + replaceAll(dest, "'", "''") + "'"
	if _, err := db.sql.ExecContext(ctx, "VACUUM INTO "+quoted); err != nil {
		return fmt.Errorf("vacuum into: %w", err)
	}
	return os.Chmod(dest, 0o600)
}

func replaceAll(s, old, new string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if i+len(old) <= len(s) && s[i:i+len(old)] == old {
			out = append(out, new...)
			i += len(old) - 1
			continue
		}
		out = append(out, s[i])
	}
	return string(out)
}

func nowUnix() int64 { return time.Now().Unix() }

var _ = sql.ErrNoRows
