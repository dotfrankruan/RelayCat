// Package backup implements consistent, permission-safe SQLite backup and
// restore for RelayCat. Databases contain only ciphertext for sensitive records;
// backups never include decrypted credentials, the Vault password or the
// Master Key.
package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"relaycat/internal/database"
)

func validateSQLite(ctx context.Context, path string) (int, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return 0, err
	}
	u := &url.URL{Scheme: "file", Path: abs}
	q := u.Query()
	q.Set("mode", "ro")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "query_only(1)")
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return 0, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		return 0, fmt.Errorf("not a readable SQLite database: %w", err)
	}
	rows, err := db.QueryContext(ctx, `PRAGMA quick_check`)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var res string
		if err := rows.Scan(&res); err != nil {
			rows.Close()
			return 0, err
		}
		if res != "ok" {
			rows.Close()
			return 0, fmt.Errorf("sqlite integrity check failed: %s", res)
		}
	}
	rows.Close()
	var version int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return 0, err
	}
	if version == 0 {
		return 0, errors.New("not a RelayCat database (schema version 0)")
	}
	// Required core tables must exist.
	for _, table := range []string{"vault_meta", "key_slots", "records", "schema_migrations"} {
		var name string
		err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		if err != nil {
			return 0, fmt.Errorf("backup is missing required table %q", table)
		}
	}
	if version > database.LatestSchemaVersion() {
		return 0, fmt.Errorf("backup schema version %d is newer than supported version %d", version, database.LatestSchemaVersion())
	}
	return version, nil
}

func copyFile0600(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

// Create produces a consistent SQLite snapshot at dest with mode 0600. It
// refuses to overwrite an existing file unless force is true, and never prints
// or embeds plaintext credentials.
func Create(ctx context.Context, dbPath, dest string, force bool) (int64, error) {
	if _, err := os.Stat(dbPath); err != nil {
		return 0, fmt.Errorf("database not found: %w", err)
	}
	if dest == "" {
		return 0, errors.New("output path is empty")
	}
	destAbs, err := filepath.Abs(dest)
	if err != nil {
		return 0, err
	}
	srcAbs, _ := filepath.Abs(dbPath)
	if destAbs == srcAbs {
		return 0, errors.New("backup destination must differ from the live database")
	}
	if _, err := os.Stat(destAbs); err == nil && !force {
		return 0, fmt.Errorf("destination already exists: %s (use --force to overwrite)", dest)
	}
	if err := os.MkdirAll(filepath.Dir(destAbs), 0o700); err != nil {
		return 0, err
	}
	db, err := database.Open(ctx, dbPath)
	if err != nil {
		return 0, fmt.Errorf("open source database: %w", err)
	}
	defer db.Close()
	if err := db.IntegrityCheck(ctx); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(destAbs), ".relaycat-backup-*")
	if err != nil {
		return 0, err
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(tmpPath) // VACUUM INTO requires a non-existent path
	defer os.Remove(tmpPath)
	if err := db.VacuumInto(ctx, tmpPath); err != nil {
		return 0, fmt.Errorf("create backup snapshot: %w", err)
	}
	if _, err := validateSQLite(ctx, tmpPath); err != nil {
		return 0, fmt.Errorf("backup validation failed: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return 0, err
	}
	if force {
		_ = os.Remove(destAbs)
	}
	if err := os.Rename(tmpPath, destAbs); err != nil {
		return 0, err
	}
	_ = os.Chmod(destAbs, 0o600)
	fi, err := os.Stat(destAbs)
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

// Restore validates backupPath and installs it at dbPath. If a database already
// exists, force must be true and the old database (plus WAL/SHM siblings) is
// preserved as a timestamped pre-restore copy instead of being deleted.
func Restore(ctx context.Context, backupPath, dbPath string, force bool) (oldBackup string, err error) {
	if backupPath == "" || dbPath == "" {
		return "", errors.New("backup and database paths are required")
	}
	srcAbs, err := filepath.Abs(backupPath)
	if err != nil {
		return "", err
	}
	dstAbs, err := filepath.Abs(dbPath)
	if err != nil {
		return "", err
	}
	if srcAbs == dstAbs {
		return "", errors.New("backup path and database path must differ")
	}
	version, err := validateSQLite(ctx, srcAbs)
	if err != nil {
		return "", fmt.Errorf("invalid backup: %w", err)
	}
	if version > database.LatestSchemaVersion() {
		return "", fmt.Errorf("backup schema version %d is newer than supported", version)
	}
	if err := os.MkdirAll(filepath.Dir(dstAbs), 0o700); err != nil {
		return "", err
	}
	if _, statErr := os.Stat(dstAbs); statErr == nil && !force {
		return "", fmt.Errorf("target database already exists: %s (use --force to preserve and replace it)", dstAbs)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dstAbs), ".relaycat-restore-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(tmpPath)
	if err := copyFile0600(srcAbs, tmpPath); err != nil {
		return "", err
	}
	defer os.Remove(tmpPath)
	if _, err := validateSQLite(ctx, tmpPath); err != nil {
		return "", fmt.Errorf("restored copy validation failed: %w", err)
	}

	// Preserve any existing database and its WAL/SHM siblings.
	stamp := time.Now().UTC().Format("20060102-150405")
	suffix := ".pre-restore-" + stamp
	type moved struct{ from, to string }
	var movedFiles []moved
	rollbackMoves := func() {
		for i := len(movedFiles) - 1; i >= 0; i-- {
			_ = os.Rename(movedFiles[i].to, movedFiles[i].from)
		}
	}
	for _, sibling := range []string{"", "-wal", "-shm"} {
		from := dstAbs + sibling
		if _, err := os.Stat(from); err != nil {
			continue
		}
		to := from + suffix
		if err := os.Rename(from, to); err != nil {
			rollbackMoves()
			return "", fmt.Errorf("preserve existing database: %w", err)
		}
		movedFiles = append(movedFiles, moved{from, to})
		if sibling == "" {
			oldBackup = to
		}
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		rollbackMoves()
		return "", err
	}
	if err := os.Rename(tmpPath, dstAbs); err != nil {
		rollbackMoves()
		return "", err
	}
	_ = os.Chmod(dstAbs, 0o600)
	if err := syncDir(filepath.Dir(dstAbs)); err != nil {
		return oldBackup, err
	}
	return oldBackup, nil
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// DefaultPath returns a timestamped default backup path in the current directory.
func DefaultPath(dir string) string {
	name := "relaycat-backup-" + time.Now().UTC().Format("20060102-150405") + ".rcbackup"
	if strings.TrimSpace(dir) == "" {
		return name
	}
	return filepath.Join(dir, name)
}
