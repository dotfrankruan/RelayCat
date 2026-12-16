package remotehelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"relaycat/internal/protocol"
	"relaycat/internal/singbox"
)

// HandleRaw decodes and executes one request from raw JSON.
func (s *Server) HandleRaw(ctx context.Context, raw []byte) protocol.Response {
	req, err := protocol.DecodeRequestBytes(raw)
	if err != nil {
		return protocol.ErrResponse(protocol.ErrInvalidRequest, err.Error())
	}
	return s.Handle(ctx, req)
}

// Handle executes one validated request. Every operation re-validates its own
// typed parameters; no caller-controlled paths, commands or shell strings exist.
func (s *Server) Handle(ctx context.Context, req protocol.Request) protocol.Response {
	if req.Version != protocol.Version {
		return protocol.ErrResponse(protocol.ErrInvalidRequest, "unsupported protocol version")
	}
	switch req.Op {
	case protocol.OpSystemInfo:
		var p protocol.EmptyParams
		if err := protocol.DecodeParams(req.Params, &p); err != nil {
			return protocol.ErrResponse(protocol.ErrInvalidParams, err.Error())
		}
		return s.opSystemInfo(ctx)
	case protocol.OpSingBoxInstall:
		var p protocol.InstallParams
		if err := protocol.DecodeParams(req.Params, &p); err != nil {
			return protocol.ErrResponse(protocol.ErrInvalidParams, err.Error())
		}
		if p.Version != singbox.PinnedVersion {
			return protocol.ErrResponse(protocol.ErrInvalidParams, "only pinned sing-box version "+singbox.PinnedVersion+" can be installed")
		}
		return s.opInstall(ctx, p)
	case protocol.OpConfigApply:
		var p protocol.ApplyParams
		if err := protocol.DecodeParams(req.Params, &p); err != nil {
			return protocol.ErrResponse(protocol.ErrInvalidParams, err.Error())
		}
		if err := protocol.ValidateID(p.VersionID); err != nil {
			return protocol.ErrResponse(protocol.ErrInvalidParams, "invalid version_id")
		}
		if len(p.Config) == 0 || p.Config[0] != '{' {
			return protocol.ErrResponse(protocol.ErrInvalidParams, "config must be a JSON object")
		}
		return s.opConfigApply(ctx, p)
	case protocol.OpConfigRollback:
		var p protocol.RollbackParams
		if err := protocol.DecodeParams(req.Params, &p); err != nil {
			return protocol.ErrResponse(protocol.ErrInvalidParams, err.Error())
		}
		if err := protocol.ValidateID(p.BackupID); err != nil {
			return protocol.ErrResponse(protocol.ErrInvalidParams, "invalid backup_id")
		}
		return s.opConfigRollback(ctx, p)
	case protocol.OpBackupsList:
		var p protocol.EmptyParams
		if err := protocol.DecodeParams(req.Params, &p); err != nil {
			return protocol.ErrResponse(protocol.ErrInvalidParams, err.Error())
		}
		return s.opBackupsList()
	case protocol.OpServiceStatus, protocol.OpServiceStart, protocol.OpServiceStop, protocol.OpServiceRestart:
		var p protocol.EmptyParams
		if err := protocol.DecodeParams(req.Params, &p); err != nil {
			return protocol.ErrResponse(protocol.ErrInvalidParams, err.Error())
		}
		return s.opService(ctx, req.Op)
	default:
		return protocol.ErrResponse(protocol.ErrUnsupportedOp, "operation is not allowed")
	}
}

func (s *Server) requireManaged() *protocol.Error {
	raw, err := os.ReadFile(s.Paths.OwnedMarker)
	if err != nil {
		return &protocol.Error{Code: protocol.ErrNotManaged, Message: "host is not marked as RelayCat-managed"}
	}
	var marker struct {
		ManagedBy string `json:"managed_by"`
		Schema    int    `json:"schema"`
	}
	if err := json.Unmarshal(raw, &marker); err != nil || marker.ManagedBy != "relaycat" || marker.Schema != 1 {
		return &protocol.Error{Code: protocol.ErrNotManaged, Message: "RelayCat ownership marker is invalid"}
	}
	return nil
}

func (s *Server) opInstall(ctx context.Context, p protocol.InstallParams) protocol.Response {
	if perr := s.requireManaged(); perr != nil {
		return protocol.Response{Version: protocol.Version, Error: perr}
	}
	asset, err := singbox.PinnedRelease(goarch())
	if err != nil {
		return protocol.ErrResponse(protocol.ErrInstallFailed, err.Error())
	}
	// Idempotent fast path: exact pinned version already installed and runnable.
	if v, err := s.binaryVersion(ctx); err == nil && v == singbox.PinnedVersion {
		_ = s.runSystemctl(ctx, "enable", s.Paths.ServiceName)
		return protocol.OKResponse(protocol.InstallResult{
			Version: singbox.PinnedVersion, Path: s.Paths.SingBoxBin, SHA256: asset.SHA256,
			AlreadyInstalled: true, VerifiedVersion: v,
		})
	}

	req, err := newHTTPGet(ctx, asset.URL)
	if err != nil {
		return protocol.ErrResponse(protocol.ErrInstallFailed, "invalid release URL")
	}
	resp, err := s.Runtime.HTTPClient.Do(req)
	if err != nil {
		return protocol.ErrResponse(protocol.ErrInstallFailed, "download failed: "+err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return protocol.ErrResponse(protocol.ErrInstallFailed, fmt.Sprintf("download failed: upstream HTTP %d", resp.StatusCode))
	}
	// Bound the body to the larger of pinned size + small allowance.
	limit := int64(singbox.MaxArchiveSize)
	archive, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return protocol.ErrResponse(protocol.ErrInstallFailed, "download interrupted")
	}
	if int64(len(archive)) > limit {
		return protocol.ErrResponse(protocol.ErrInstallFailed, "release archive exceeds size limit")
	}
	sum := sha256.Sum256(archive)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, asset.SHA256) {
		return protocol.ErrResponse(protocol.ErrInstallFailed, "SHA-256 verification failed; archive rejected")
	}
	if asset.Size > 0 && int64(len(archive)) != asset.Size {
		return protocol.ErrResponse(protocol.ErrInstallFailed, "release archive size does not match pinned metadata")
	}
	binaryData, err := singbox.ExtractSingBoxBinary(bytes.NewReader(archive))
	if err != nil {
		return protocol.ErrResponse(protocol.ErrInstallFailed, "release archive rejected: "+err.Error())
	}
	if err := s.installBinary(binaryData); err != nil {
		return protocol.ErrResponse(protocol.ErrInstallFailed, "install binary: "+err.Error())
	}
	v, err := s.binaryVersion(ctx)
	if err != nil {
		return protocol.ErrResponse(protocol.ErrInstallFailed, "installed sing-box failed version check: "+err.Error())
	}
	if v != singbox.PinnedVersion {
		return protocol.ErrResponse(protocol.ErrInstallFailed, fmt.Sprintf("installed version %q does not match pinned %s", v, singbox.PinnedVersion))
	}
	_, _ = s.Runtime.Run(ctx, "systemctl", "daemon-reload")
	if err := s.runSystemctl(ctx, "enable", s.Paths.ServiceName); err != nil {
		return protocol.ErrResponse(protocol.ErrInstallFailed, "failed to enable RelayCat proxy service: "+err.Error())
	}
	return protocol.OKResponse(protocol.InstallResult{
		Version: singbox.PinnedVersion, Path: s.Paths.SingBoxBin, SHA256: asset.SHA256, VerifiedVersion: v,
	})
}

func (s *Server) installBinary(data []byte) error {
	dir := filepath.Dir(s.Paths.SingBoxBin)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".sing-box-install-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(tmpName, 0, 0); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpName, s.Paths.SingBoxBin); err != nil {
		return err
	}
	cleanup = false
	return syncDir(dir)
}

func (s *Server) binaryVersion(ctx context.Context) (string, error) {
	if _, err := os.Stat(s.Paths.SingBoxBin); err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := s.Runtime.Run(cctx, s.Paths.SingBoxBin, "version")
	if err != nil {
		return "", fmt.Errorf("version command failed: %s", singbox.SanitizeOutput(out, nil))
	}
	return parseSingBoxVersion(string(out)), nil
}

func parseSingBoxVersion(out string) string {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 3 && fields[0] == "sing-box" && fields[1] == "version" {
			return fields[2]
		}
	}
	return ""
}

func (s *Server) runSystemctl(ctx context.Context, args ...string) error {
	cctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	out, err := s.Runtime.Run(cctx, "systemctl", args...)
	if err != nil {
		msg := singbox.SanitizeOutput(out, nil)
		if msg != "" {
			return fmt.Errorf("systemctl %s failed: %s", strings.Join(args, " "), msg)
		}
		return fmt.Errorf("systemctl %s failed: %v", strings.Join(args, " "), err)
	}
	return nil
}

// serviceState returns ActiveState and SubState for the RelayCat unit.
func (s *Server) serviceState(ctx context.Context) (string, string, error) {
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, err := s.Runtime.Run(cctx, "systemctl", "show", s.Paths.ServiceName, "--property=ActiveState,SubState", "--value")
	if err != nil {
		if len(out) > 0 {
			return "inactive", "unknown", nil
		}
		return "unknown", "unknown", err
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	active, sub := "unknown", "unknown"
	if len(lines) > 0 {
		active = strings.TrimSpace(lines[0])
	}
	if len(lines) > 1 {
		sub = strings.TrimSpace(lines[1])
	}
	if active == "" {
		active = "inactive"
	}
	return active, sub, nil
}

func (s *Server) waitActive(ctx context.Context, timeout time.Duration) (string, string, error) {
	deadline := time.Now().Add(timeout)
	for {
		active, sub, err := s.serviceState(ctx)
		if err == nil && active == "active" {
			return active, sub, nil
		}
		if time.Now().After(deadline) {
			if err != nil {
				return active, sub, err
			}
			return active, sub, fmt.Errorf("service did not become active (state=%s/%s)", active, sub)
		}
		select {
		case <-ctx.Done():
			return active, sub, ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func (s *Server) opService(ctx context.Context, op string) protocol.Response {
	if perr := s.requireManaged(); perr != nil {
		return protocol.Response{Version: protocol.Version, Error: perr}
	}
	action := "status"
	switch op {
	case protocol.OpServiceStart:
		action = "start"
	case protocol.OpServiceStop:
		action = "stop"
	case protocol.OpServiceRestart:
		action = "restart"
	}
	if action == "status" {
		active, sub, err := s.serviceState(ctx)
		if err != nil {
			return protocol.ErrResponse(protocol.ErrServiceFailed, err.Error())
		}
		return protocol.OKResponse(protocol.ServiceResult{Action: "status", Status: active + "/" + sub, Active: active == "active"})
	}
	if action == "start" || action == "restart" {
		if _, err := os.Stat(s.Paths.ConfigPath); err != nil {
			return protocol.ErrResponse(protocol.ErrServiceFailed, "no deployed config exists; deploy a config first")
		}
	}
	if err := s.runSystemctl(ctx, action, s.Paths.ServiceName); err != nil {
		return protocol.ErrResponse(protocol.ErrServiceFailed, err.Error())
	}
	if action == "stop" {
		return protocol.OKResponse(protocol.ServiceResult{Action: action, Status: "inactive", Active: false})
	}
	active, sub, err := s.waitActive(ctx, 10*time.Second)
	if err != nil {
		return protocol.ErrResponse(protocol.ErrServiceFailed, err.Error())
	}
	return protocol.OKResponse(protocol.ServiceResult{Action: action, Status: active + "/" + sub, Active: true})
}

func (s *Server) opBackupsList() protocol.Response {
	if perr := s.requireManaged(); perr != nil {
		return protocol.Response{Version: protocol.Version, Error: perr}
	}
	infos, err := s.Backups.list()
	if err != nil {
		return protocol.ErrResponse(protocol.ErrInternal, "failed to list backups")
	}
	return protocol.OKResponse(protocol.BackupsResult{Backups: infos})
}

// configOwner returns root and the relaycat-sb gid when running as root.
// In unit tests (non-root) ownership changes are skipped.
func (s *Server) configOwner() (int, int, error) {
	if os.Geteuid() != 0 {
		return -1, -1, nil
	}
	grp, err := user.LookupGroup("relaycat-sb")
	if err != nil {
		return -1, -1, fmt.Errorf("relaycat-sb group missing: %w", err)
	}
	gid, err := strconv.Atoi(grp.Gid)
	if err != nil {
		return -1, -1, err
	}
	return 0, gid, nil
}

func (s *Server) ensureConfigDirs() error {
	uid, gid, err := s.configOwner()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Paths.BackupDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(s.Paths.ConfigDir, 0o750); err != nil {
		return err
	}
	if uid >= 0 {
		if err := os.Chown(s.Paths.ConfigDir, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) chownConfigFile(path string, mode os.FileMode) error {
	uid, gid, err := s.configOwner()
	if err != nil {
		return err
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	if uid >= 0 {
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
	}
	return nil
}
