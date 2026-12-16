package remotehelper

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"relaycat/internal/protocol"
)

const (
	backupMagic      = "RCB1"
	maxBackups       = 10
	backupKeySize    = 32
	aesGCMNonceSize  = 12
	backupFileSuffix = ".rcb"
)

var backupIDRe = regexp.MustCompile(`^[a-f0-9]{16}$`)

var errBackupNotFound = errors.New("backup not found")

// backupStore stores AES-256-GCM encrypted config backups with a root-only key.
// Backups never contain plaintext PSKs on disk.
type backupStore struct {
	dir     string
	keyPath string
	now     func() time.Time
}

func (b *backupStore) loadKey() ([]byte, error) {
	key, err := os.ReadFile(b.keyPath)
	if err != nil {
		return nil, fmt.Errorf("read backup key: %w", err)
	}
	if len(key) != backupKeySize {
		return nil, errors.New("backup key must be 32 bytes")
	}
	return key, nil
}

func backupAAD(id string) []byte {
	return []byte("relaycat:config-backup:v1:" + id)
}

func randomBackupID() (string, error) {
	raw := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// save encrypts plaintext and writes backup-<id>.rcb atomically. It prunes old
// backups beyond maxBackups (10). Returns the backup ID.
func (b *backupStore) save(plaintext []byte) (string, error) {
	key, err := b.loadKey()
	if err != nil {
		return "", err
	}
	defer zero(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	id, err := randomBackupID()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, plaintext, backupAAD(id))
	blob := make([]byte, 0, len(backupMagic)+len(nonce)+len(sealed))
	blob = append(blob, backupMagic...)
	blob = append(blob, nonce...)
	blob = append(blob, sealed...)
	if err := os.MkdirAll(b.dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(b.dir, "backup-"+id+backupFileSuffix)
	tmp, err := os.OpenFile(path+".tmp", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(blob); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return "", err
	}
	cleanup = false
	_ = syncDir(b.dir)
	_ = b.prune()
	return id, nil
}

func (b *backupStore) path(id string) (string, error) {
	if !backupIDRe.MatchString(id) {
		return "", errors.New("invalid backup id")
	}
	return filepath.Join(b.dir, "backup-"+id+backupFileSuffix), nil
}

// load reads and authenticates a backup by ID.
func (b *backupStore) load(id string) ([]byte, error) {
	p, err := b.path(id)
	if err != nil {
		return nil, err
	}
	blob, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errBackupNotFound
		}
		return nil, err
	}
	if len(blob) < len(backupMagic)+aesGCMNonceSize+16 || string(blob[:len(backupMagic)]) != backupMagic {
		return nil, errors.New("corrupted backup file")
	}
	key, err := b.loadKey()
	if err != nil {
		return nil, err
	}
	defer zero(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := blob[len(backupMagic) : len(backupMagic)+aesGCMNonceSize]
	ciphertext := blob[len(backupMagic)+aesGCMNonceSize:]
	plain, err := gcm.Open(nil, nonce, ciphertext, backupAAD(id))
	if err != nil {
		return nil, errors.New("backup authentication failed")
	}
	return plain, nil
}

func (b *backupStore) listIDs() ([]string, error) {
	entries, err := os.ReadDir(b.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var ids []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "backup-") || !strings.HasSuffix(name, backupFileSuffix) {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, "backup-"), backupFileSuffix)
		if backupIDRe.MatchString(id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// list returns newest-first backup metadata.
func (b *backupStore) list() ([]protocol.BackupInfo, error) {
	ids, err := b.listIDs()
	if err != nil {
		return nil, err
	}
	type backupEntry struct {
		info protocol.BackupInfo
		mod  time.Time
	}
	entries := make([]backupEntry, 0, len(ids))
	for _, id := range ids {
		p, _ := b.path(id)
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		entries = append(entries, backupEntry{
			info: protocol.BackupInfo{ID: id, CreatedAt: st.ModTime().Unix(), Size: st.Size()},
			mod:  st.ModTime(),
		})
	}
	// Sort by full-precision modification time (sub-second) so multiple backups
	// created within the same second are pruned in true creation order.
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].mod.Equal(entries[j].mod) {
			return entries[i].info.ID > entries[j].info.ID
		}
		return entries[i].mod.After(entries[j].mod)
	})
	out := make([]protocol.BackupInfo, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.info)
	}
	return out, nil
}

func (b *backupStore) prune() error {
	infos, err := b.list()
	if err != nil {
		return err
	}
	for i := maxBackups; i < len(infos); i++ {
		p, err := b.path(infos[i].ID)
		if err == nil {
			_ = os.Remove(p)
		}
	}
	return nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
