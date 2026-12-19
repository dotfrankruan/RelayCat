package remotehelper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"relaycat/internal/protocol"
	"relaycat/internal/singbox"
)

func (s *Server) opConfigApply(ctx context.Context, p protocol.ApplyParams) protocol.Response {
	if perr := s.requireManaged(); perr != nil {
		return protocol.Response{Version: protocol.Version, Error: perr}
	}
	cfg, err := singbox.ParseServerConfig(p.Config)
	if err != nil {
		return protocol.ErrResponse(protocol.ErrInvalidParams, "配置未通过 RelayCat 严格校验："+err.Error())
	}
	canonical, err := singbox.MarshalServerConfig(cfg)
	if err != nil {
		return protocol.ErrResponse(protocol.ErrInternal, "failed to normalize config")
	}
	res, perr := s.deploy(ctx, p.VersionID, canonical, cfg)
	if perr != nil {
		return protocol.Response{Version: protocol.Version, Error: perr}
	}
	return protocol.OKResponse(res)
}

func (s *Server) opConfigRollback(ctx context.Context, p protocol.RollbackParams) protocol.Response {
	if perr := s.requireManaged(); perr != nil {
		return protocol.Response{Version: protocol.Version, Error: perr}
	}
	plain, err := s.Backups.load(p.BackupID)
	if err != nil {
		if errors.Is(err, errBackupNotFound) {
			return protocol.ErrResponse(protocol.ErrBackupNotFound, "backup not found")
		}
		return protocol.ErrResponse(protocol.ErrInvalidParams, "backup could not be decrypted or authenticated")
	}
	cfg, err := singbox.ParseServerConfig(plain)
	if err != nil {
		return protocol.ErrResponse(protocol.ErrInvalidParams, "backup does not contain a valid RelayCat config")
	}
	canonical, err := singbox.MarshalServerConfig(cfg)
	if err != nil {
		return protocol.ErrResponse(protocol.ErrInternal, "failed to normalize config")
	}
	res, perr := s.deploy(ctx, p.BackupID, canonical, cfg)
	if perr != nil {
		return protocol.Response{Version: protocol.Version, Error: perr}
	}
	res.Note = "已从加密备份 " + p.BackupID + " 恢复配置"
	return protocol.OKResponse(res)
}

func (s *Server) writeTempConfig(prefix string, data []byte, mode os.FileMode) (string, error) {
	tmp, err := os.CreateTemp(s.Paths.ConfigDir, prefix)
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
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
	cleanup = false
	return name, nil
}

func (s *Server) writeAtomicConfig(data []byte) error {
	path, err := s.writeTempConfig(".config-atomic-*", data, 0o600)
	if err != nil {
		return err
	}
	if err := s.chownConfigFile(path, 0o640); err != nil {
		_ = os.Remove(path)
		return err
	}
	if err := os.Rename(path, s.Paths.ConfigPath); err != nil {
		_ = os.Remove(path)
		return err
	}
	return syncDir(s.Paths.ConfigDir)
}

func (s *Server) waitListener(ctx context.Context, port int, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	for {
		for _, host := range []string{"127.0.0.1", "::1"} {
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 250*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				return host, nil
			}
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("proxy listener did not become ready on port %d", port)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

// restartAndVerify restarts the RelayCat proxy unit and verifies both the
// listener and (when users exist) real TCP+UDP SS2022 proxy connectivity.
func (s *Server) restartAndVerify(ctx context.Context, cfg *singbox.ServerConfig, port int) (VerifyOutcome, error) {
	if err := s.runSystemctl(ctx, "restart", s.Paths.ServiceName); err != nil {
		return VerifyOutcome{}, err
	}
	if _, _, err := s.waitActive(ctx, 10*time.Second); err != nil {
		return VerifyOutcome{}, err
	}
	host, err := s.waitListener(ctx, port, 8*time.Second)
	if err != nil {
		return VerifyOutcome{}, err
	}
	out := VerifyOutcome{Listener: true}
	if len(cfg.Inbounds[0].Users) == 0 {
		out.Note = "无活跃用户，仅验证服务状态与监听端口"
		return out, nil
	}
	vctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	verifier := s.Runtime.Verify
	if verifier == nil {
		verifier = func(ctx context.Context, cfg *singbox.ServerConfig, host string) (VerifyOutcome, error) {
			return s.verifyProxyWithSingBox(ctx, cfg, host)
		}
	}
	vout, err := verifier(vctx, cfg, host)
	if err != nil {
		return VerifyOutcome{}, err
	}
	if !vout.Proxy {
		return VerifyOutcome{}, errors.New("proxy connectivity verification did not pass")
	}
	vout.Listener = true
	return vout, nil
}

// deploy implements the transactional config update:
// check candidate -> backup current (encrypted) -> atomic replace -> restart ->
// verify connectivity -> automatic rollback on any failure.
func (s *Server) deploy(ctx context.Context, versionID string, newBytes []byte, cfg *singbox.ServerConfig) (protocol.ApplyResult, *protocol.Error) {
	if err := s.ensureConfigDirs(); err != nil {
		return protocol.ApplyResult{}, &protocol.Error{Code: protocol.ErrInternal, Message: "prepare config directory: " + err.Error()}
	}
	prev, prevErr := os.ReadFile(s.Paths.ConfigPath)
	prevExists := prevErr == nil
	if prevErr != nil && !errors.Is(prevErr, os.ErrNotExist) {
		return protocol.ApplyResult{}, &protocol.Error{Code: protocol.ErrInternal, Message: "read current config failed"}
	}
	var prevCfg *singbox.ServerConfig
	if prevExists {
		if parsed, err := singbox.ParseServerConfig(prev); err == nil {
			prevCfg = parsed
		} else {
			return protocol.ApplyResult{}, &protocol.Error{Code: protocol.ErrInternal, Message: "existing RelayCat config is invalid; refusing to overwrite without a restorable backup"}
		}
	}

	// 1. Write candidate to a private temp file and run `sing-box check`.
	candidatePath, err := s.writeTempConfig(".config-candidate-*", newBytes, 0o600)
	if err != nil {
		return protocol.ApplyResult{}, &protocol.Error{Code: protocol.ErrInternal, Message: "write candidate config failed: " + err.Error()}
	}
	defer os.Remove(candidatePath)
	checkCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	checkOut, checkErr := s.Runtime.Run(checkCtx, s.Paths.SingBoxBin, "check", "-c", candidatePath)
	cancel()
	if checkErr != nil {
		msg := singbox.SanitizeOutput(checkOut, cfg.Secrets())
		if msg == "" {
			msg = checkErr.Error()
		}
		return protocol.ApplyResult{}, &protocol.Error{
			Code:    protocol.ErrConfigCheckFailed,
			Message: "sing-box check 未通过，当前配置未被修改：" + msg,
		}
	}

	// 2. Make the proxy port reachable when an active UFW is detected. This is
	// done before touching the running config so a firewall failure leaves the
	// current deployment untouched.
	fw, fwErr := s.ensureProxyFirewallRules(ctx, cfg.Inbounds[0].ListenPort)
	if fwErr != nil {
		return protocol.ApplyResult{}, &protocol.Error{
			Code:    protocol.ErrFirewallFailed,
			Message: "防火墙处理失败，当前配置未被修改：" + fwErr.Error(),
		}
	}

	// 3. Encrypted backup of the currently running config before touching it.
	backupID := ""
	if prevExists {
		id, err := s.Backups.save(prev)
		if err != nil {
			return protocol.ApplyResult{}, &protocol.Error{Code: protocol.ErrInternal, Message: "failed to create encrypted backup; aborting before any change"}
		}
		backupID = id
	}

	// 4. Atomic replacement with minimum necessary permissions.
	if err := s.chownConfigFile(candidatePath, 0o640); err != nil {
		return protocol.ApplyResult{}, &protocol.Error{Code: protocol.ErrInternal, Message: "set config permissions failed: " + err.Error()}
	}
	if err := os.Rename(candidatePath, s.Paths.ConfigPath); err != nil {
		return protocol.ApplyResult{}, &protocol.Error{Code: protocol.ErrInternal, Message: "atomic config replace failed: " + err.Error()}
	}
	_ = syncDir(s.Paths.ConfigDir)

	// 5. Restart and verify.
	out, verifyErr := s.restartAndVerify(ctx, cfg, cfg.Inbounds[0].ListenPort)
	if verifyErr == nil {
		out.Listener = true
		return protocol.ApplyResult{
			Status:           "deployed",
			VersionID:        versionID,
			BackupID:         backupID,
			ServiceStatus:    "active",
			ListenerVerified: out.Listener,
			ProxyVerified:    out.Proxy,
			TCPVerified:      out.TCP,
			UDPVerified:      out.UDP,
			FirewallStatus:   fw.Status,
			FirewallNote:     fw.Note,
			Note:             out.Note,
		}, nil
	}
	failReason := verifyErr.Error()

	// 6. Roll back automatically.
	if prevExists {
		restoreErr := s.restorePrevious(ctx, prev, prevCfg)
		if restoreErr != nil {
			return protocol.ApplyResult{}, &protocol.Error{
				Code:       protocol.ErrApplyFailedRollbackFailed,
				Message:    "新配置应用失败（" + failReason + "），且自动回滚失败：" + restoreErr.Error(),
				RolledBack: true, PreviousRestored: false,
			}
		}
		return protocol.ApplyResult{}, &protocol.Error{
			Code:             protocol.ErrApplyFailedRolledBack,
			Message:          "新配置应用失败，已自动回滚到上一版本：" + failReason,
			RolledBack:       true,
			PreviousRestored: true,
		}
	}
	// Initial deployment failed: leave nothing running or on disk.
	_ = s.runSystemctl(ctx, "stop", s.Paths.ServiceName)
	_ = os.Remove(s.Paths.ConfigPath)
	return protocol.ApplyResult{}, &protocol.Error{
		Code:             protocol.ErrApplyFailedNoPrev,
		Message:          "首次部署失败，已停止服务并移除失败的配置：" + failReason,
		RolledBack:       true,
		PreviousRestored: false,
	}
}

func (s *Server) restorePrevious(ctx context.Context, prev []byte, prevCfg *singbox.ServerConfig) error {
	if prevCfg == nil {
		return errors.New("previous config is not valid")
	}
	if _, err := s.ensureProxyFirewallRules(ctx, prevCfg.Inbounds[0].ListenPort); err != nil {
		return fmt.Errorf("restore firewall rules for previous port: %w", err)
	}
	if err := s.writeAtomicConfig(prev); err != nil {
		return fmt.Errorf("rewrite previous config: %w", err)
	}
	if _, err := s.restartAndVerify(ctx, prevCfg, prevCfg.Inbounds[0].ListenPort); err != nil {
		return fmt.Errorf("restart previous config: %w", err)
	}
	return nil
}

var _ = filepath.Join
