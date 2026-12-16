package database

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMigrateFreshDatabase(t *testing.T) {
	ctx := context.Background()
	db, err := OpenMemory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st, err := db.Migrate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.From != 0 || st.To != LatestSchemaVersion() {
		t.Fatalf("migration status = %+v", st)
	}
	v, err := db.CurrentVersion(ctx)
	if err != nil || v != LatestSchemaVersion() {
		t.Fatalf("current version = %d, err %v", v, err)
	}
	applied, err := db.AppliedMigrations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != len(migrations) {
		t.Fatalf("applied %d migrations, want %d", len(applied), len(migrations))
	}
	for i, m := range migrations {
		if applied[i].Version != m.Version || applied[i].Name != m.Name {
			t.Fatalf("migration %d mismatch: %+v", i, applied[i])
		}
	}
	// Idempotent.
	st2, err := db.Migrate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st2.From != LatestSchemaVersion() || st2.To != LatestSchemaVersion() {
		t.Fatalf("second migration status = %+v", st2)
	}
	if err := db.IntegrityCheck(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateFromOlderVersion(t *testing.T) {
	ctx := context.Background()
	db, err := OpenMemory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Build a v1 database, write data, then upgrade to latest.
	if _, err := db.migrateTo(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO vault_meta(key,value) VALUES('format_version','1')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO records(record_type,record_id,ciphertext,created_at,updated_at) VALUES('test','a',X'0102',1,1)`); err != nil {
		t.Fatal(err)
	}
	// Audit table does not exist yet at v1.
	if _, err := db.SQL().ExecContext(ctx, `SELECT COUNT(*) FROM audit_events`); err == nil {
		t.Fatal("audit_events unexpectedly exists at v1")
	}
	st, err := db.Migrate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.From != 1 || st.To != LatestSchemaVersion() {
		t.Fatalf("upgrade status = %+v", st)
	}
	rec, err := db.GetRecord(ctx, "test", "a")
	if err != nil || !bytes.Equal(rec.Ciphertext, []byte{1, 2}) {
		t.Fatalf("existing data lost during migration: %+v, %v", rec, err)
	}
	if _, err := db.AppendAudit(ctx, time.Now(), "x", "y", "z", "ok", []byte(`{}`)); err != nil {
		t.Fatalf("audit table missing after upgrade: %v", err)
	}
	if err := db.IntegrityCheck(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateRejectsNewerSchemaAndDowngrade(t *testing.T) {
	ctx := context.Background()
	db, err := OpenMemory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.SQL().ExecContext(ctx, `PRAGMA user_version = 999`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(ctx); err == nil {
		t.Fatal("newer schema version was accepted")
	}
}

func TestMigrateToOlderTargetAfterLatestRejected(t *testing.T) {
	ctx := context.Background()
	db, err := OpenMemory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.migrateTo(ctx, 1); err == nil {
		t.Fatal("downgrade was accepted")
	}
}

func TestKeySlotAndRecordRepositories(t *testing.T) {
	ctx := context.Background()
	db, err := OpenMemory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.InitializeVault(ctx, KeySlotRow{ID: "s1", Kind: "password", Label: "Password", Params: []byte(`{}`), WrappedMasterKey: []byte{1, 2, 3}}, map[string]string{"format_version": "1"}); err != nil {
		t.Fatal(err)
	}
	if err := db.InitializeVault(ctx, KeySlotRow{ID: "s2", Kind: "password", Label: "x", Params: []byte(`{}`), WrappedMasterKey: []byte{4}}, nil); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("second init error = %v", err)
	}
	slots, err := db.ListKeySlots(ctx)
	if err != nil || len(slots) != 1 || slots[0].ID != "s1" {
		t.Fatalf("list slots = %+v, %v", slots, err)
	}
	if err := db.UpdateKeySlot(ctx, "s1", "New", []byte(`{"v":2}`), []byte{9, 9}); err != nil {
		t.Fatal(err)
	}
	slot, err := db.GetKeySlot(ctx, "s1")
	if err != nil || slot.Label != "New" || !bytes.Equal(slot.WrappedMasterKey, []byte{9, 9}) {
		t.Fatalf("updated slot = %+v, %v", slot, err)
	}
	if err := db.TouchKeySlot(ctx, "s1", time.Unix(1234, 0)); err != nil {
		t.Fatal(err)
	}
	slot, _ = db.GetKeySlot(ctx, "s1")
	if slot.LastUsedAt == nil || *slot.LastUsedAt != 1234 {
		t.Fatalf("last used = %v", slot.LastUsedAt)
	}

	if err := db.PutRecord(ctx, RecordRow{RecordType: "server", RecordID: "a", Ciphertext: []byte("ct1")}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutRecord(ctx, RecordRow{RecordType: "server", RecordID: "a", Ciphertext: []byte("ct2")}); err != nil {
		t.Fatal(err)
	}
	rec, err := db.GetRecord(ctx, "server", "a")
	if err != nil || string(rec.Ciphertext) != "ct2" {
		t.Fatalf("record = %+v, %v", rec, err)
	}
	if _, err := db.GetRecord(ctx, "server", "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing record err = %v", err)
	}
	if err := db.DeleteRecord(ctx, "server", "a"); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteKeySlot(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetKeySlot(ctx, "s1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted slot err = %v", err)
	}
}

func TestAuditRepositoryOrderingAndCursor(t *testing.T) {
	ctx := context.Background()
	db, err := OpenMemory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := db.AppendAudit(ctx, time.Unix(int64(100+i), 0), "test.event", "server", "s1", "ok", []byte(`{"n":1}`)); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := db.ListAudit(ctx, 3, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0].Timestamp != 104 || rows[2].Timestamp != 102 {
		t.Fatalf("unexpected ordering: %+v", rows)
	}
	rows2, err := db.ListAudit(ctx, 3, int(rows[2].ID))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows2) != 2 || rows2[0].Timestamp != 101 {
		t.Fatalf("cursor page = %+v", rows2)
	}
	if _, err := db.AppendAudit(ctx, time.Now(), "x", "", "", "ok", []byte("not-json")); err == nil {
		t.Fatal("invalid audit details accepted")
	}
}

func TestFileDatabasePermissionsAndBackupCopy(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "relaycat.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.PutRecord(ctx, RecordRow{RecordType: "test", RecordID: "id", Ciphertext: []byte("ciphertext-only")}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("db mode = %o, want 600", perm)
	}
	dest := filepath.Join(t.TempDir(), "backup.db")
	if err := db.VacuumInto(ctx, dest); err != nil {
		t.Fatal(err)
	}
	bi, _ := os.Stat(dest)
	if bi.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %o, want 600", bi.Mode().Perm())
	}
	if err := db.VacuumInto(ctx, dest); err == nil {
		t.Fatal("backup overwrote existing destination")
	}
	copyDB, err := Open(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer copyDB.Close()
	if _, err := copyDB.Migrate(ctx); err != nil {
		t.Fatalf("backup migrate/idempotency failed: %v", err)
	}
	rec, err := copyDB.GetRecord(ctx, "test", "id")
	if err != nil || string(rec.Ciphertext) != "ciphertext-only" {
		t.Fatalf("backup record = %+v, %v", rec, err)
	}
	if err := copyDB.IntegrityCheck(ctx); err != nil {
		t.Fatal(err)
	}
}
