package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockDataDir takes an exclusive, non-blocking advisory lock on a data
// directory so two RelayCat processes cannot serve or restore the same Vault
// simultaneously. The kernel releases the lock if the process exits or crashes.
func lockDataDir(dataDir string) (*os.File, error) {
	lockPath := filepath.Join(dataDir, ".relaycat.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open data directory lock: %w", err)
	}
	_ = os.Chmod(lockPath, 0o600)
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("data directory %s is already in use by another RelayCat process; stop it first", dataDir)
		}
		return nil, fmt.Errorf("lock data directory: %w", err)
	}
	return f, nil
}
