// Package store is RelayCat's encrypted repository on top of the Vault and
// SQLite. Every entity that contains secrets or sensitive topology is stored
// as a Vault-encrypted record and bound to its type/ID through AEAD AAD.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"relaycat/internal/database"
	"relaycat/internal/model"
	"relaycat/internal/vault"
)

const (
	TypeServer        = "server"
	TypeSSHKey        = "ssh_key"
	TypeDevice        = "device"
	TypeCredential    = "credential"
	TypeConfigVersion = "config_version"
	TypeTask          = "task"
	TypeSetting       = "setting"
	TypeExistingNode  = "existing_node"
)

const settingsID = "security"

// Store wraps the Vault + database.
type Store struct {
	db    *database.DB
	vault *vault.Manager
	now   func() time.Time
}

// New creates an encrypted store.
func New(db *database.DB, v *vault.Manager) *Store {
	return &Store{db: db, vault: v, now: time.Now}
}

// DB exposes the underlying database for maintenance/backup tooling.
func (s *Store) DB() *database.DB      { return s.db }
func (s *Store) Vault() *vault.Manager { return s.vault }

func (s *Store) save(ctx context.Context, recordType, id string, v any) error {
	return s.vault.SealJSON(ctx, recordType, id, v)
}

func (s *Store) load(ctx context.Context, recordType, id string, out any) error {
	return s.vault.OpenJSON(ctx, recordType, id, out)
}

func (s *Store) list(ctx context.Context, recordType string, newFn func() any, each func(any) error) error {
	rows, err := s.db.ListRecords(ctx, recordType)
	if err != nil {
		return err
	}
	for _, row := range rows {
		val := newFn()
		raw, err := s.vault.Open(recordType, row.RecordID, row.Ciphertext)
		if err != nil {
			return fmt.Errorf("open %s/%s: %w", recordType, row.RecordID, err)
		}
		if err := json.Unmarshal(raw, val); err != nil {
			return fmt.Errorf("decode %s/%s: %w", recordType, row.RecordID, err)
		}
		if err := each(val); err != nil {
			return err
		}
	}
	return nil
}

// --- Servers ---

func (s *Store) SaveServer(ctx context.Context, srv *model.Server) error {
	srv.UpdatedAt = s.now().UTC()
	if srv.CreatedAt.IsZero() {
		srv.CreatedAt = srv.UpdatedAt
	}
	return s.save(ctx, TypeServer, srv.ID, srv)
}

func (s *Store) GetServer(ctx context.Context, id string) (*model.Server, error) {
	var srv model.Server
	if err := s.load(ctx, TypeServer, id, &srv); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil, database.ErrNotFound
		}
		return nil, err
	}
	return &srv, nil
}

func (s *Store) ListServers(ctx context.Context) ([]model.Server, error) {
	out := []model.Server{}
	err := s.list(ctx, TypeServer, func() any { return &model.Server{} }, func(v any) error {
		out = append(out, *v.(*model.Server))
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, err
}

// --- SSH keys ---

func (s *Store) SaveSSHKey(ctx context.Context, serverID string, key *model.SSHKey) error {
	return s.save(ctx, TypeSSHKey, serverID, key)
}

func (s *Store) GetSSHKey(ctx context.Context, serverID string) (*model.SSHKey, error) {
	var k model.SSHKey
	if err := s.load(ctx, TypeSSHKey, serverID, &k); err != nil {
		return nil, err
	}
	return &k, nil
}

// --- Devices ---

func (s *Store) SaveDevice(ctx context.Context, d *model.Device) error {
	d.UpdatedAt = s.now().UTC()
	if d.CreatedAt.IsZero() {
		d.CreatedAt = d.UpdatedAt
	}
	return s.save(ctx, TypeDevice, d.ID, d)
}

func (s *Store) GetDevice(ctx context.Context, id string) (*model.Device, error) {
	var d model.Device
	if err := s.load(ctx, TypeDevice, id, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

func (s *Store) ListDevices(ctx context.Context) ([]model.Device, error) {
	out := []model.Device{}
	err := s.list(ctx, TypeDevice, func() any { return &model.Device{} }, func(v any) error {
		out = append(out, *v.(*model.Device))
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, err
}

// DeleteDevice hard-deletes a device record. Used only to clean up a failed
// initial creation; normal lifecycle uses status=revoked.
func (s *Store) DeleteDevice(ctx context.Context, id string) error {
	return s.db.DeleteRecord(ctx, TypeDevice, id)
}

// --- Existing / unmanaged nodes ---

func (s *Store) SaveExistingNode(ctx context.Context, n *model.ExistingNode) error {
	n.UpdatedAt = s.now().UTC()
	if n.CreatedAt.IsZero() {
		n.CreatedAt = n.UpdatedAt
	}
	return s.save(ctx, TypeExistingNode, n.ID, n)
}

func (s *Store) GetExistingNode(ctx context.Context, id string) (*model.ExistingNode, error) {
	var n model.ExistingNode
	if err := s.load(ctx, TypeExistingNode, id, &n); err != nil {
		return nil, err
	}
	return &n, nil
}

func (s *Store) ListExistingNodes(ctx context.Context) ([]model.ExistingNode, error) {
	out := []model.ExistingNode{}
	err := s.list(ctx, TypeExistingNode, func() any { return &model.ExistingNode{} }, func(v any) error {
		out = append(out, *v.(*model.ExistingNode))
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].Name < out[j].Name
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, err
}

func (s *Store) DeleteExistingNode(ctx context.Context, id string) error {
	return s.db.DeleteRecord(ctx, TypeExistingNode, id)
}

// --- Credentials ---

func (s *Store) SaveCredential(ctx context.Context, c *model.Credential) error {
	c.UpdatedAt = s.now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = c.UpdatedAt
	}
	return s.save(ctx, TypeCredential, c.ID, c)
}

func (s *Store) GetCredential(ctx context.Context, id string) (*model.Credential, error) {
	var c model.Credential
	if err := s.load(ctx, TypeCredential, id, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) ListCredentials(ctx context.Context) ([]model.Credential, error) {
	out := []model.Credential{}
	err := s.list(ctx, TypeCredential, func() any { return &model.Credential{} }, func(v any) error {
		out = append(out, *v.(*model.Credential))
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, err
}

// DeleteCredential hard-deletes a credential record (rollback of a failed grant).
func (s *Store) DeleteCredential(ctx context.Context, id string) error {
	return s.db.DeleteRecord(ctx, TypeCredential, id)
}

// --- Config versions ---

func (s *Store) SaveConfigVersion(ctx context.Context, v *model.ConfigVersion) error {
	return s.save(ctx, TypeConfigVersion, v.ID, v)
}

func (s *Store) ListConfigVersions(ctx context.Context, serverID string) ([]model.ConfigVersion, error) {
	out := []model.ConfigVersion{}
	err := s.list(ctx, TypeConfigVersion, func() any { return &model.ConfigVersion{} }, func(v any) error {
		cv := *v.(*model.ConfigVersion)
		if cv.ServerID == serverID {
			out = append(out, cv)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].Version == out[j].Version {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].Version > out[j].Version
	})
	return out, err
}

func (s *Store) CountConfigVersions(ctx context.Context, serverID string) (int, error) {
	rows, err := s.db.ListRecords(ctx, TypeConfigVersion)
	if err != nil {
		return 0, err
	}
	// Record IDs are "<serverID>.<suffix>"; no decryption needed for counting a server.
	n := 0
	prefix := serverID + "."
	for _, r := range rows {
		if strings.HasPrefix(r.RecordID, prefix) {
			n++
		}
	}
	return n, nil
}

// --- Tasks ---

func (s *Store) SaveTask(ctx context.Context, t *model.TaskInfo) error {
	return s.save(ctx, TypeTask, t.ID, t)
}

func (s *Store) ListTasks(ctx context.Context) ([]model.TaskInfo, error) {
	out := []model.TaskInfo{}
	err := s.list(ctx, TypeTask, func() any { return &model.TaskInfo{} }, func(v any) error {
		out = append(out, *v.(*model.TaskInfo))
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, err
}

// --- Settings ---

func (s *Store) GetSecuritySettings(ctx context.Context) (model.SecuritySettings, error) {
	var st model.SecuritySettings
	err := s.load(ctx, TypeSetting, settingsID, &st)
	if errors.Is(err, database.ErrNotFound) {
		return model.SecuritySettings{AutoLockSeconds: model.DefaultAutoLockSeconds}, nil
	}
	if err != nil {
		return st, err
	}
	if st.AutoLockSeconds < 60 {
		st.AutoLockSeconds = model.DefaultAutoLockSeconds
	}
	return st, nil
}

func (s *Store) SaveSecuritySettings(ctx context.Context, st model.SecuritySettings) error {
	st.UpdatedAt = s.now().UTC()
	return s.save(ctx, TypeSetting, settingsID, &st)
}
