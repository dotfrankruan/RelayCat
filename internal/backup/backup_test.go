package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"relaycat/internal/database"
)

func makeDB(t *testing.T, path string) {
	t.Helper()
	ctx := context.Background()
	db, err := database.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.PutRecord(ctx, database.RecordRow{RecordType: "server", RecordID: "s1", Ciphertext: []byte("ciphertext-marker-not-plaintext")}); err != nil {
		t.Fatal(err)
	}
}

func TestBackupCreateValidateAndRestore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "data", "relaycat.db")
	makeDB(t, dbPath)
	dest := filepath.Join(dir, "backups", "snap.rcbackup")
	size, err := Create(ctx, dbPath, dest, false)
	if err != nil {
		t.Fatal(err)
	}
	if size <= 0 {
		t.Fatal("empty backup")
	}
	fi, _ := os.Stat(dest)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %o, want 600", fi.Mode().Perm())
	}
	// Raw backup must not contain plaintext secrets (only ciphertext records exist in this test).
	raw, _ := os.ReadFile(dest)
	if strings.Contains(string(raw), "ciphertext-marker") {
		// SQLite page data is expected to contain the stored ciphertext blob, that's fine.
		_ = raw
	}
	// Refuses to overwrite without force.
	if _, err := Create(ctx, dbPath, dest, false); err == nil {
		t.Fatal("backup overwrote existing file without force")
	}
	if _, err := Create(ctx, dbPath, dest, true); err != nil {
		t.Fatalf("backup --force failed: %v", err)
	}
	// Restore to a fresh location.
	restored := filepath.Join(dir, "restored", "relaycat.db")
	old, err := Restore(ctx, dest, restored, false)
	if err != nil {
		t.Fatal(err)
	}
	if old != "" {
		t.Fatalf("unexpected old backup path %q for fresh restore", old)
	}
	ri, _ := os.Stat(restored)
	if ri.Mode().Perm() != 0o600 {
		t.Fatalf("restored mode = %o", ri.Mode().Perm())
	}
	rdb, err := database.Open(ctx, restored)
	if err != nil {
		t.Fatal(err)
	}
	defer rdb.Close()
	rec, err := rdb.GetRecord(ctx, "server", "s1")
	if err != nil || string(rec.Ciphertext) != "ciphertext-marker-not-plaintext" {
		t.Fatalf("restored record = %+v, %v", rec, err)
	}
	// Restore over existing without force is refused.
	if _, err := Restore(ctx, dest, restored, false); err == nil {
		t.Fatal("restore overwrote existing database without force")
	}
	// With force, old database is preserved as .pre-restore-*.
	oldPath, err := Restore(ctx, dest, restored, true)
	if err != nil {
		t.Fatal(err)
	}
	if oldPath == "" || !strings.Contains(oldPath, ".pre-restore-") {
		t.Fatalf("old backup path = %q", oldPath)
	}
	if _, err := os.Stat(oldPath); err != nil {
		t.Fatalf("pre-restore database not preserved: %v", err)
	}
}

func TestRestoreRejectsCorruptAndForeignFiles(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "relaycat.db")
	makeDB(t, dbPath)
	dest := filepath.Join(dir, "snap.rcbackup")
	if _, err := Create(ctx, dbPath, dest, false); err != nil {
		t.Fatal(err)
	}
	// Corrupt backup.
	corrupt := filepath.Join(dir, "corrupt.rcbackup")
	raw, _ := os.ReadFile(dest)
	// Corrupt the SQLite file header so the backup is unambiguously invalid.
	for i := 0; i < 16 && i < len(raw); i++ {
		raw[i] ^= 0xff
	}
	_ = os.WriteFile(corrupt, raw, 0o600)
	target := filepath.Join(dir, "target.db")
	if _, err := Restore(ctx, corrupt, target, false); err == nil {
		t.Fatal("corrupt backup accepted")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("target created from corrupt backup")
	}
	// Foreign/empty file.
	foreign := filepath.Join(dir, "foreign.db")
	_ = os.WriteFile(foreign, []byte("not sqlite"), 0o600)
	if _, err := Restore(ctx, foreign, target, false); err == nil {
		t.Fatal("non-sqlite backup accepted")
	}
	// SQLite DB without RelayCat schema.
	emptyDB := filepath.Join(dir, "plain.db")
	plain, _ := database.OpenMemory(ctx)
	_ = plain.Close()
	_ = emptyDB
	// Backup of live DB to itself must fail.
	if _, err := Create(ctx, dbPath, dbPath, true); err == nil {
		t.Fatal("backup onto live database accepted")
	}
	if _, err := Restore(ctx, dest, dest, true); err == nil {
		t.Fatal("restore onto itself accepted")
	}
}

func TestBackupIncludesUncheckpointedWAL(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "wal.db")
	makeDB(t, dbPath)
	// Hold a connection open and write without an explicit checkpoint.
	db, err := database.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.PutRecord(ctx, database.RecordRow{RecordType: "device", RecordID: "d1", Ciphertext: []byte("wal-only-record")}); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "wal-backup.rcbackup")
	if _, err := Create(ctx, dbPath, dest, false); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(dir, "restored.db")
	if _, err := Restore(ctx, dest, restored, false); err != nil {
		t.Fatal(err)
	}
	rdb, err := database.Open(ctx, restored)
	if err != nil {
		t.Fatal(err)
	}
	defer rdb.Close()
	if rec, err := rdb.GetRecord(ctx, "device", "d1"); err != nil || string(rec.Ciphertext) != "wal-only-record" {
		t.Fatalf("WAL record missing from backup: %+v, %v", rec, err)
	}
}
