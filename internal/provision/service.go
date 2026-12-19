// Package provision orchestrates server bootstrap, pinned sing-box
// installation, verified configuration deployment, and transactional key and
// access changes. Remote effects happen through the restricted helper; local
// Vault state is committed only after remote verification succeeds.
package provision

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"relaycat/internal/audit"
	"relaycat/internal/bootstrap"
	"relaycat/internal/model"
	"relaycat/internal/protocol"
	"relaycat/internal/remote"
	"relaycat/internal/singbox"
	"relaycat/internal/ssh"
	"relaycat/internal/store"
)

// RemoteCaller executes fixed protocol operations on servers.
type RemoteCaller interface {
	Call(ctx context.Context, srv *model.Server, op string, params any) (json.RawMessage, error)
}

// Service coordinates all remote management. A single mutex serializes
// configuration-changing operations so concurrent tasks cannot interleave
// remote configs and local state.
type Service struct {
	Store     *store.Store
	Remote    RemoteCaller
	Artifacts func(arch string) (bootstrap.Artifacts, error)
	AgentAuth func() (xssh.AuthMethod, func(), error)
	Audit     *audit.Logger
	Now       func() time.Time

	opMu sync.Mutex
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func newHexID(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Service) auditLog(ctx context.Context, action, resourceType, resourceID, outcome string, details map[string]any) {
	if s.Audit != nil {
		s.Audit.Log(ctx, action, resourceType, resourceID, outcome, details)
	}
}

func (s *Service) saveServerError(ctx context.Context, srv *model.Server, err error) {
	if srv == nil {
		return
	}
	if err != nil {
		srv.LastError = truncate(err.Error(), 800)
	}
	_ = s.Store.SaveServer(ctx, srv)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func (s *Service) agentAuth() (xssh.AuthMethod, func(), error) {
	if s.AgentAuth != nil {
		return s.AgentAuth()
	}
	return sshmgr.AgentAuth()
}

// BootstrapServer creates the restricted relaycat account, installs the
// management public key and root helper, then verifies the new credential by
// calling system.info over the forced-command channel.
func (s *Service) BootstrapServer(ctx context.Context, serverID string, progress func(string)) (map[string]any, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	srv, err := s.Store.GetServer(ctx, serverID)
	if err != nil {
		return nil, fmt.Errorf("load server: %w", err)
	}
	if progress != nil {
		progress("正在通过初始管理员 SSH 会话创建受限 relaycat 账户并安装 helper…")
	}
	probe := sshmgr.ProbeResult{
		Host: srv.Host, Port: srv.Port, User: srv.InitialUser,
		HostKey: srv.HostKey, HostKeyType: srv.HostKeyType, HostKeyFingerprint: srv.HostKeyFingerprint,
		OS: srv.OS, OSVersion: srv.OSVersion, Arch: srv.Arch,
		SudoAvailable: srv.SudoConfirmed, IsRoot: srv.InitialIsRoot, Systemd: srv.Systemd,
	}
	runner := &bootstrap.Runner{Artifacts: s.Artifacts, AgentAuth: s.agentAuth, Timeout: 4 * time.Minute}
	if _, err := runner.Bootstrap(ctx, probe, srv.SSHPublicKey); err != nil {
		srv.Status = model.ServerStatusError
		s.saveServerError(ctx, srv, err)
		s.auditLog(ctx, "server.bootstrap", "server", srv.ID, "failure", map[string]any{"error": truncate(err.Error(), 200)})
		return nil, err
	}
	if progress != nil {
		progress("正在使用新的 RelayCat 专用 ECDSA P-521 密钥验证受限远程凭据…")
	}
	vctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var info protocol.SystemInfo
	if err := s.callInto(vctx, srv, protocol.OpSystemInfo, nil, &info); err != nil {
		srv.Status = model.ServerStatusError
		s.saveServerError(ctx, srv, err)
		s.auditLog(ctx, "server.bootstrap", "server", srv.ID, "failure", map[string]any{"error": "new credential verification failed"})
		return nil, fmt.Errorf("新 RelayCat 管理凭据验证失败：%w", err)
	}
	if !info.RelaycatHelperOK {
		err := errors.New("root helper verification failed")
		srv.Status = model.ServerStatusError
		s.saveServerError(ctx, srv, err)
		return nil, err
	}
	if info.Arch != "" {
		srv.Arch = info.Arch
	}
	srv.OS = info.OS
	srv.OSVersion = info.OSVersion
	srv.Systemd = info.Systemd
	srv.SingBoxVersion = info.SingBoxVersion
	srv.ServiceStatus = info.ServiceStatus
	srv.Status = model.ServerStatusBootstrapped
	srv.LastError = ""
	if err := s.Store.SaveServer(ctx, srv); err != nil {
		return nil, err
	}
	s.auditLog(ctx, "server.bootstrapped", "server", srv.ID, "success", map[string]any{
		"host": srv.Host, "arch": srv.Arch, "user": srv.RelaycatUser,
	})
	return map[string]any{
		"status":               srv.Status,
		"arch":                 srv.Arch,
		"os":                   srv.OS,
		"host_key_fingerprint": srv.HostKeyFingerprint,
		"relaycat_user":        srv.RelaycatUser,
	}, nil
}

func (s *Service) callInto(ctx context.Context, srv *model.Server, op string, params, out any) error {
	data, err := s.Remote.Call(ctx, srv, op, params)
	if err != nil {
		return err
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode %s response: %w", op, err)
		}
	}
	return nil
}

// InstallSingBox installs the pinned official sing-box release, verifies its
// checksum, then deploys the initial server config.
func (s *Service) InstallSingBox(ctx context.Context, serverID string, progress func(string)) (map[string]any, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	srv, err := s.Store.GetServer(ctx, serverID)
	if err != nil {
		return nil, err
	}
	if srv.Status != model.ServerStatusBootstrapped && srv.Status != model.ServerStatusReady && srv.Status != model.ServerStatusError {
		return nil, fmt.Errorf("服务器当前状态 %q 不允许安装 sing-box（需要已通过引导）", srv.Status)
	}
	if progress != nil {
		progress("正在下载并校验 sing-box " + singbox.PinnedVersion + " 官方发行包…")
	}
	var ir protocol.InstallResult
	if err := s.callInto(ctx, srv, protocol.OpSingBoxInstall, protocol.InstallParams{Version: singbox.PinnedVersion}, &ir); err != nil {
		srv.Status = model.ServerStatusError
		s.saveServerError(ctx, srv, err)
		return nil, err
	}
	srv.SingBoxVersion = ir.Version
	srv.Status = model.ServerStatusInstalling
	if err := s.Store.SaveServer(ctx, srv); err != nil {
		return nil, err
	}
	creds, devices, err := s.serverCredentials(ctx, srv.ID)
	if err != nil {
		return nil, err
	}
	effective := effectiveCredentials(creds, devices)
	dep, err := s.applyRemote(ctx, srv, srv.ServerPSK, effective, progress)
	if err != nil {
		srv.Status = model.ServerStatusError
		s.saveServerError(ctx, srv, err)
		return nil, err
	}
	version, err := s.recordDeployment(ctx, srv, dep, "安装 sing-box 并首次部署")
	if err != nil {
		return nil, err
	}
	s.auditLog(ctx, "singbox.installed", "server", srv.ID, "success", map[string]any{
		"version": ir.Version, "sha256": ir.SHA256, "already_installed": ir.AlreadyInstalled, "config_version": version,
	})
	return map[string]any{
		"version":           ir.Version,
		"sha256":            ir.SHA256,
		"already_installed": ir.AlreadyInstalled,
		"config_version":    version,
		"backup_id":         dep.Result.BackupID,
		"proxy_verified":    dep.Result.ProxyVerified,
		"firewall_status":   dep.Result.FirewallStatus,
		"firewall_note":     dep.Result.FirewallNote,
	}, nil
}

// ApplyCurrentConfig builds and deploys the desired config from current Vault
// state, using the verified check/backup/restart/rollback pipeline.
func (s *Service) ApplyCurrentConfig(ctx context.Context, serverID string, progress func(string)) (map[string]any, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	srv, err := s.Store.GetServer(ctx, serverID)
	if err != nil {
		return nil, err
	}
	return s.applyCurrentLocked(ctx, srv, "手动重新部署当前配置", progress)
}

func (s *Service) applyCurrentLocked(ctx context.Context, srv *model.Server, note string, progress func(string)) (map[string]any, error) {
	if srv.Status != model.ServerStatusReady {
		return nil, fmt.Errorf("服务器状态为 %q，尚未完成 sing-box 安装", srv.Status)
	}
	creds, devices, err := s.serverCredentials(ctx, srv.ID)
	if err != nil {
		return nil, err
	}
	effective := effectiveCredentials(creds, devices)
	dep, err := s.applyRemote(ctx, srv, srv.ServerPSK, effective, progress)
	if err != nil {
		return nil, err
	}
	version, err := s.recordDeployment(ctx, srv, dep, note)
	if err != nil {
		return nil, err
	}
	s.auditLog(ctx, "config.deployed", "server", srv.ID, "success", map[string]any{
		"config_version": version, "users": len(dep.Users), "backup_id": dep.Result.BackupID,
	})
	return map[string]any{
		"config_version": version, "users": len(dep.Users), "backup_id": dep.Result.BackupID,
		"proxy_verified": dep.Result.ProxyVerified, "tcp_verified": dep.Result.TCPVerified, "udp_verified": dep.Result.UDPVerified,
		"firewall_status": dep.Result.FirewallStatus, "firewall_note": dep.Result.FirewallNote,
	}, nil
}

// ServiceAction starts, stops or restarts the RelayCat sing-box unit.
func (s *Service) ServiceAction(ctx context.Context, serverID, action string, progress func(string)) (map[string]any, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	var op string
	switch action {
	case "start":
		op = protocol.OpServiceStart
	case "stop":
		op = protocol.OpServiceStop
	case "restart":
		op = protocol.OpServiceRestart
	default:
		return nil, errors.New("invalid service action")
	}
	srv, err := s.Store.GetServer(ctx, serverID)
	if err != nil {
		return nil, err
	}
	if srv.Status != model.ServerStatusReady && action != "stop" {
		return nil, fmt.Errorf("服务器尚未完成部署（状态 %q）", srv.Status)
	}
	if progress != nil {
		progress("正在执行服务操作：" + action)
	}
	var sr protocol.ServiceResult
	if err := s.callInto(ctx, srv, op, nil, &sr); err != nil {
		return nil, err
	}
	if sr.Active {
		srv.ServiceStatus = "active"
	} else {
		srv.ServiceStatus = "inactive"
	}
	if err := s.Store.SaveServer(ctx, srv); err != nil {
		return nil, err
	}
	s.auditLog(ctx, "server.service_"+action, "server", srv.ID, "success", map[string]any{"status": sr.Status})
	return map[string]any{"action": action, "status": sr.Status, "active": sr.Active}, nil
}

// RefreshServer queries live system info through the helper and updates cached
// non-secret server fields. Host key changes fail and are recorded verbatim in
// LastError so the UI can notify the user.
func (s *Service) RefreshServer(ctx context.Context, serverID string) (protocol.SystemInfo, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	srv, err := s.Store.GetServer(ctx, serverID)
	if err != nil {
		return protocol.SystemInfo{}, err
	}
	var info protocol.SystemInfo
	if err := s.callInto(ctx, srv, protocol.OpSystemInfo, nil, &info); err != nil {
		if sshmgr.IsHostKeyChanged(err) {
			srv.LastError = truncate(err.Error(), 800)
			_ = s.Store.SaveServer(ctx, srv)
			s.auditLog(ctx, "ssh.host_key_changed", "server", srv.ID, "failure", map[string]any{"operation": "system.info"})
		}
		return protocol.SystemInfo{}, err
	}
	srv.OS = info.OS
	srv.OSVersion = info.OSVersion
	if info.Arch != "" {
		srv.Arch = info.Arch
	}
	srv.Systemd = info.Systemd
	srv.SingBoxVersion = info.SingBoxVersion
	srv.ServiceStatus = info.ServiceStatus
	srv.LastError = ""
	if err := s.Store.SaveServer(ctx, srv); err != nil {
		return info, err
	}
	s.auditLog(ctx, "server.queried", "server", srv.ID, "success", map[string]any{
		"service_status": info.ServiceStatus, "singbox_version": info.SingBoxVersion,
	})
	return info, nil
}

// --- internal deployment helpers ---

type deployment struct {
	Result protocol.ApplyResult
	Config *singbox.ServerConfig
	Users  []model.ConfigUser
}

func (s *Service) applyRemote(ctx context.Context, srv *model.Server, serverPSK string, creds []model.Credential, progress func(string)) (deployment, error) {
	credsByName := make(map[string]model.Credential, len(creds))
	cs := make([]singbox.CredentialSpec, 0, len(creds))
	for _, c := range creds {
		credsByName[c.UserName] = c
		cs = append(cs, singbox.CredentialSpec{UserName: c.UserName, PSK: c.PSK})
	}
	cfg, err := singbox.BuildServerConfig(singbox.ServerSpec{
		Method: srv.Method, ProxyPort: srv.ProxyPort, ServerPSK: serverPSK, Credentials: cs,
	})
	if err != nil {
		return deployment{}, fmt.Errorf("build candidate config: %w", err)
	}
	raw, err := singbox.MarshalServerConfig(cfg)
	if err != nil {
		return deployment{}, err
	}
	versionID, err := newHexID(8)
	if err != nil {
		return deployment{}, err
	}
	if progress != nil {
		progress("正在上传候选配置并执行 sing-box check、原子替换、重启与连通性验证…")
	}
	var res protocol.ApplyResult
	if err := s.callInto(ctx, srv, protocol.OpConfigApply, protocol.ApplyParams{Config: raw, VersionID: versionID}, &res); err != nil {
		return deployment{}, err
	}
	if res.Status != "deployed" || !res.ListenerVerified {
		return deployment{}, errors.New("远端未确认部署与监听验证成功")
	}
	if len(cfg.Inbounds[0].Users) > 0 && (!res.ProxyVerified || !res.TCPVerified || !res.UDPVerified) {
		return deployment{}, errors.New("远端未完成 TCP/UDP 代理连通性验证")
	}
	users := make([]model.ConfigUser, 0, len(cfg.Inbounds[0].Users))
	for _, u := range cfg.Inbounds[0].Users {
		c, ok := credsByName[u.Name]
		if !ok {
			return deployment{}, errors.New("internal snapshot mismatch")
		}
		users = append(users, model.ConfigUser{CredentialID: c.ID, DeviceID: c.DeviceID, UserName: c.UserName, PSK: c.PSK})
	}
	return deployment{Result: res, Config: cfg, Users: users}, nil
}

func (s *Service) recordDeployment(ctx context.Context, srv *model.Server, dep deployment, note string) (int, error) {
	version := srv.ConfigVersion + 1
	now := s.now()
	sbVersion := srv.SingBoxVersion
	if sbVersion == "" {
		sbVersion = singbox.PinnedVersion
	}
	cv := &model.ConfigVersion{
		ID:               fmt.Sprintf("%s.%06d", srv.ID, version),
		ServerID:         srv.ID,
		Version:          version,
		Status:           "deployed",
		Note:             note,
		SingBoxVersion:   sbVersion,
		Method:           srv.Method,
		ProxyPort:        srv.ProxyPort,
		ServerPSK:        srv.ServerPSK,
		Users:            dep.Users,
		BackupID:         dep.Result.BackupID,
		ServiceStatus:    "active",
		ProxyVerified:    dep.Result.ProxyVerified,
		ListenerVerified: dep.Result.ListenerVerified,
		CreatedAt:        now,
	}
	if err := s.Store.SaveConfigVersion(ctx, cv); err != nil {
		return 0, fmt.Errorf("save config version: %w", err)
	}
	srv.ConfigVersion = version
	srv.ServiceStatus = "active"
	srv.LastDeployedAt = &now
	srv.LastError = ""
	srv.Status = model.ServerStatusReady
	if srv.SingBoxVersion == "" {
		srv.SingBoxVersion = singbox.PinnedVersion
	}
	if err := s.Store.SaveServer(ctx, srv); err != nil {
		return 0, fmt.Errorf("save server after deployment: %w", err)
	}
	return version, nil
}

func (s *Service) loadDevices(ctx context.Context) (map[string]*model.Device, error) {
	devices, err := s.Store.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*model.Device, len(devices))
	for i := range devices {
		d := devices[i]
		out[d.ID] = &d
	}
	return out, nil
}

// serverCredentials returns all non-revoked (state active/pending) credentials
// for a server plus all devices.
func (s *Service) serverCredentials(ctx context.Context, serverID string) ([]model.Credential, map[string]*model.Device, error) {
	all, err := s.Store.ListCredentials(ctx)
	if err != nil {
		return nil, nil, err
	}
	devices, err := s.loadDevices(ctx)
	if err != nil {
		return nil, nil, err
	}
	var creds []model.Credential
	for _, c := range all {
		if c.ServerID == serverID && (c.State == model.CredentialActive || c.State == model.CredentialPending) {
			creds = append(creds, c)
		}
	}
	return creds, devices, nil
}

func effectiveCredentials(creds []model.Credential, devices map[string]*model.Device) []model.Credential {
	out := make([]model.Credential, 0, len(creds))
	for _, c := range creds {
		if c.State != model.CredentialActive {
			continue
		}
		d, ok := devices[c.DeviceID]
		if !ok || d.Status != model.DeviceStatusActive {
			continue
		}
		out = append(out, c)
	}
	return out
}

func sameCredentialSet(a, b []model.Credential) bool {
	if len(a) != len(b) {
		return false
	}
	am := make(map[string]string, len(a))
	for _, c := range a {
		am[c.ID] = c.PSK
	}
	for _, c := range b {
		if psk, ok := am[c.ID]; !ok || psk != c.PSK {
			return false
		}
	}
	return true
}

var _ = remote.AsError
