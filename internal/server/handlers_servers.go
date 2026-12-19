package server

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"relaycat/internal/auth"
	"relaycat/internal/database"
	"relaycat/internal/model"
	"relaycat/internal/remote"
	"relaycat/internal/singbox"
	"relaycat/internal/ss2022"
	"relaycat/internal/ssh"
	"relaycat/internal/tasks"
)

type pendingProbe struct {
	ID        string
	Probe     sshmgr.ProbeResult
	CreatedAt time.Time
	ExpiresAt time.Time
	Used      bool
}

func (s *Server) pruneProbesLocked(now time.Time) {
	for id, p := range s.probes {
		if p.Used || now.After(p.ExpiresAt) {
			delete(s.probes, id)
		}
	}
	if len(s.probes) > 32 {
		type kv struct {
			id string
			t  time.Time
		}
		var items []kv
		for id, p := range s.probes {
			items = append(items, kv{id, p.CreatedAt})
		}
		sort.Slice(items, func(i, j int) bool { return items[i].t.Before(items[j].t) })
		for i := 0; i < len(items)-32; i++ {
			delete(s.probes, items[i].id)
		}
	}
}

func (s *Server) saveProbe(p sshmgr.ProbeResult) (string, error) {
	id, err := randomHex(16)
	if err != nil {
		return "", err
	}
	now := s.now()
	s.probesMu.Lock()
	defer s.probesMu.Unlock()
	s.pruneProbesLocked(now)
	s.probes[id] = &pendingProbe{ID: id, Probe: p, CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
	return id, nil
}

func (s *Server) getProbe(id string) (*pendingProbe, bool) {
	s.probesMu.Lock()
	defer s.probesMu.Unlock()
	now := s.now()
	s.pruneProbesLocked(now)
	p, ok := s.probes[id]
	if !ok || p.Used || now.After(p.ExpiresAt) {
		return nil, false
	}
	cp := *p
	cp.Probe.Tools = append([]string(nil), p.Probe.Tools...)
	cp.Probe.ListeningTCP = append([]int(nil), p.Probe.ListeningTCP...)
	cp.Probe.ListeningUDP = append([]int(nil), p.Probe.ListeningUDP...)
	cp.Probe.ExistingRelayCatPaths = append([]string(nil), p.Probe.ExistingRelayCatPaths...)
	return &cp, true
}

func (s *Server) consumeProbe(id string) {
	s.probesMu.Lock()
	if p, ok := s.probes[id]; ok {
		p.Used = true
	}
	s.probesMu.Unlock()
}

func suggestProxyPort(p sshmgr.ProbeResult) int {
	for port := 18443; port <= 18543; port++ {
		if !p.PortListening(port) {
			return port
		}
	}
	return 0
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	var req struct {
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Username string `json:"username"`
	}
	if err := decodeJSONBody(w, r, &req, maxSmallBody); err != nil {
		s.failDecode(w, err)
		return
	}
	req.Host = strings.TrimSpace(req.Host)
	req.Username = strings.TrimSpace(req.Username)
	if err := sshmgr.ValidateHost(req.Host); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_host", err.Error())
		return
	}
	if err := sshmgr.ValidatePort(req.Port); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_port", err.Error())
		return
	}
	if err := sshmgr.ValidateUsername(req.Username); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_username", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	probe, err := sshmgr.Probe(ctx, req.Host, req.Port, req.Username)
	if err != nil {
		s.Audit.Log(r.Context(), "server.probe", "server", req.Host, "failure", map[string]any{"port": req.Port, "error": truncateMsg(err.Error(), 200)})
		writeErr(w, http.StatusBadRequest, "probe_failed", err.Error())
		return
	}
	probeID, err := s.saveProbe(probe)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "probe_failed", "无法保存探测结果")
		return
	}
	warnings := []string{}
	if len(probe.ExistingRelayCatPaths) > 0 {
		warnings = append(warnings, "检测到服务器上已存在 RelayCat 路径；如果这是之前引导过的服务器，重新注册会替换其管理公钥并重新部署。")
	}
	if len(probe.ExistingRelayCatPaths) == 0 && probe.Arch != "amd64" && probe.Arch != "arm64" {
		warnings = append(warnings, "不支持的系统架构："+probe.Arch+"（仅支持 linux/amd64 与 linux/arm64）。")
	}
	if !probe.Systemd {
		warnings = append(warnings, "未检测到 systemd；RelayCat 需要 systemd 管理代理服务。")
	}
	if !probe.SudoAvailable {
		warnings = append(warnings, "初始账户没有免密 sudo 权限；首次引导需要管理员明确授权 sudo。")
	}
	suggested := suggestProxyPort(probe)
	s.Audit.Log(r.Context(), "server.probe", "server", req.Host, "success", map[string]any{
		"port": req.Port, "arch": probe.Arch, "host_key_type": probe.HostKeyType, "fingerprint": probe.HostKeyFingerprint,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"probe_id":                probeID,
		"host":                    probe.Host,
		"port":                    probe.Port,
		"username":                probe.User,
		"host_key_fingerprint":    probe.HostKeyFingerprint,
		"host_key_type":           probe.HostKeyType,
		"os":                      probe.OS,
		"os_version":              probe.OSVersion,
		"arch":                    probe.Arch,
		"sudo_available":          probe.SudoAvailable,
		"is_root":                 probe.IsRoot,
		"systemd":                 probe.Systemd,
		"tools":                   probe.Tools,
		"disk_avail_kb":           probe.DiskAvailKB,
		"listening_tcp":           probe.ListeningTCP,
		"listening_udp":           probe.ListeningUDP,
		"existing_relaycat_paths": probe.ExistingRelayCatPaths,
		"suggested_proxy_port":    suggested,
		"warnings":                warnings,
		"expires_in_seconds":      600,
	})
}

func validDisplayName(name string) bool {
	if name == "" || utf8.RuneCountInString(name) > 64 || strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func truncateMsg(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func hasTools(probe sshmgr.ProbeResult, required ...string) (string, bool) {
	for _, t := range required {
		if !probe.HasTool(t) {
			return t, false
		}
	}
	return "", true
}

func (s *Server) handleRegisterServer(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	var req struct {
		Name               string `json:"name"`
		ProbeID            string `json:"probe_id"`
		Method             string `json:"method"`
		ProxyPort          int    `json:"proxy_port"`
		PublicHost         string `json:"public_host"`
		HostKeyFingerprint string `json:"host_key_fingerprint"`
		ConfirmHostKey     bool   `json:"confirm_host_key"`
		ConfirmSudo        bool   `json:"confirm_sudo"`
	}
	if err := decodeJSONBody(w, r, &req, maxSmallBody); err != nil {
		s.failDecode(w, err)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.ProbeID = strings.TrimSpace(req.ProbeID)
	req.Method = strings.TrimSpace(req.Method)
	req.PublicHost = strings.TrimSpace(req.PublicHost)
	req.HostKeyFingerprint = strings.TrimSpace(req.HostKeyFingerprint)
	if !validDisplayName(req.Name) {
		writeErr(w, http.StatusBadRequest, "invalid_name", "服务器名称必须为 1..64 个字符且不能包含控制字符")
		return
	}
	if !ss2022.SupportedMethod(req.Method) {
		writeErr(w, http.StatusBadRequest, "invalid_method", "仅支持 2022-blake3-aes-128-gcm 与 2022-blake3-aes-256-gcm")
		return
	}
	if err := singbox.ValidateProxyPort(req.ProxyPort); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_proxy_port", err.Error())
		return
	}
	if !req.ConfirmHostKey {
		writeErr(w, http.StatusBadRequest, "host_key_unconfirmed", "必须明确确认 SSH Host Key 指纹后才能注册")
		return
	}
	if !req.ConfirmSudo {
		writeErr(w, http.StatusBadRequest, "sudo_unconfirmed", "必须明确确认允许使用 sudo 进行首次引导")
		return
	}
	pp, ok := s.getProbe(req.ProbeID)
	if !ok {
		writeErr(w, http.StatusBadRequest, "probe_expired", "探测结果不存在或已过期，请重新探测")
		return
	}
	probe := pp.Probe
	if req.HostKeyFingerprint != probe.HostKeyFingerprint {
		writeErr(w, http.StatusBadRequest, "host_key_mismatch", "Host Key 指纹与探测结果不一致，请重新探测并核对")
		return
	}
	if req.ProxyPort == probe.Port {
		writeErr(w, http.StatusBadRequest, "proxy_port_conflict", "代理端口不能与 SSH 端口相同")
		return
	}
	if probe.PortListening(req.ProxyPort) {
		writeErr(w, http.StatusConflict, "proxy_port_in_use", "所选代理端口已被占用，请选择其他端口")
		return
	}
	if probe.Arch != "amd64" && probe.Arch != "arm64" {
		writeErr(w, http.StatusBadRequest, "unsupported_arch", "仅支持 linux/amd64 与 linux/arm64，探测到 "+probe.Arch)
		return
	}
	if !probe.Systemd {
		writeErr(w, http.StatusBadRequest, "systemd_required", "目标服务器必须使用 systemd")
		return
	}
	if !probe.SudoAvailable {
		writeErr(w, http.StatusBadRequest, "sudo_required", "初始账户没有免密 sudo，无法完成首次引导")
		return
	}
	if missing, ok := hasTools(probe, "base64", "gzip", "systemctl", "visudo"); !ok {
		writeErr(w, http.StatusBadRequest, "missing_tools", "服务器缺少首次引导所需命令："+missing)
		return
	}
	if probe.DiskAvailKB < 50*1024 {
		writeErr(w, http.StatusBadRequest, "disk_too_small", "服务器可用磁盘空间不足 50 MiB")
		return
	}
	if req.PublicHost == "" {
		req.PublicHost = probe.Host
	}
	if err := sshmgr.ValidateHost(req.PublicHost); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_public_host", "客户端连接地址无效："+err.Error())
		return
	}

	serverID, err := randomHex(16)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", "无法生成服务器 ID")
		return
	}
	mgmtKey, err := sshmgr.GenerateManagementKey("relaycat@" + serverID[:8])
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "keygen_failed", "无法生成 ECDSA P-521 管理密钥")
		return
	}
	psk, err := ss2022.GenerateKey(req.Method)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "keygen_failed", "无法生成 SS2022 服务器密钥")
		return
	}
	now := s.now().UTC()
	srv := &model.Server{
		ID: serverID, Name: req.Name, Host: probe.Host, Port: probe.Port, InitialUser: probe.User,
		PublicHost: req.PublicHost, HostKeyFingerprint: probe.HostKeyFingerprint, HostKeyType: probe.HostKeyType,
		HostKey: probe.HostKey, RelaycatUser: "relaycat", OS: probe.OS, OSVersion: probe.OSVersion,
		Arch: probe.Arch, Systemd: probe.Systemd, SudoConfirmed: true, InitialIsRoot: probe.IsRoot,
		Method: req.Method, ProxyPort: req.ProxyPort, ServerPSK: psk,
		SSHPublicKey: mgmtKey.PublicKey, SSHKeyFingerprint: mgmtKey.Fingerprint,
		Status: model.ServerStatusBootstrapping, CreatedAt: now, UpdatedAt: now,
	}
	sshKey := &model.SSHKey{PrivateKeyPEM: mgmtKey.PrivateKeyPEM, PublicKey: mgmtKey.PublicKey, Fingerprint: mgmtKey.Fingerprint, CreatedAt: now}
	if err := s.Store.SaveSSHKey(r.Context(), serverID, sshKey); err != nil {
		writeErr(w, http.StatusInternalServerError, "save_failed", "无法保存加密管理密钥")
		return
	}
	if err := s.Store.SaveServer(r.Context(), srv); err != nil {
		_ = s.Store.DB().DeleteRecord(r.Context(), storeTypeSSHKey, serverID)
		writeErr(w, http.StatusInternalServerError, "save_failed", "无法保存服务器记录")
		return
	}
	s.consumeProbe(req.ProbeID)
	s.Audit.Log(r.Context(), "server.registered", "server", serverID, "success", map[string]any{
		"host": probe.Host, "port": probe.Port, "arch": probe.Arch, "method": req.Method, "proxy_port": req.ProxyPort,
		"host_key_fingerprint": probe.HostKeyFingerprint,
	})
	task, err := s.Tasks.Enqueue(r.Context(), &model.TaskInfo{
		Type: tasks.TypeBootstrapServer, Title: "注册并引导服务器 " + srv.Name, ServerID: srv.ID,
	})
	if err != nil {
		srv.Status = model.ServerStatusError
		srv.LastError = "无法加入部署队列：" + err.Error()
		_ = s.Store.SaveServer(r.Context(), srv)
		writeErr(w, http.StatusInternalServerError, "enqueue_failed", "服务器已保存，但无法加入部署队列："+err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"server": srv.Redacted(), "task": task})
}

const storeTypeSSHKey = "ssh_key"

func (s *Server) handleListServers(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	servers, err := s.Store.ListServers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list_failed", "无法读取服务器列表")
		return
	}
	out := make([]model.ServerView, 0, len(servers))
	for _, srv := range servers {
		out = append(out, srv.Redacted())
	}
	writeJSON(w, http.StatusOK, map[string]any{"servers": out})
}

func (s *Server) handleRenameServer(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	srv, ok := s.loadServerOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSONBody(w, r, &req, maxSmallBody); err != nil {
		s.failDecode(w, err)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if !validDisplayName(req.Name) {
		writeErr(w, http.StatusBadRequest, "invalid_name", "服务器名称必须为 1..64 个字符且不能包含控制字符")
		return
	}
	if req.Name == srv.Name {
		writeJSON(w, http.StatusOK, map[string]any{"server": srv.Redacted()})
		return
	}
	oldName := srv.Name
	srv.Name = req.Name
	if err := s.Store.SaveServer(r.Context(), srv); err != nil {
		writeErr(w, http.StatusInternalServerError, "save_failed", "无法保存服务器名称")
		return
	}
	s.Audit.Log(r.Context(), "server.renamed", "server", srv.ID, "success", map[string]any{
		"old_name": oldName, "new_name": srv.Name,
	})
	writeJSON(w, http.StatusOK, map[string]any{"server": srv.Redacted()})
}

func (s *Server) handleGetServer(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	id := r.PathValue("id")
	srv, err := s.Store.GetServer(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "server_not_found", "服务器不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "load_failed", "无法读取服务器")
		return
	}
	versions, _ := s.Store.ListConfigVersions(r.Context(), id)
	redacted := make([]model.ConfigVersionView, 0, len(versions))
	for _, v := range versions {
		redacted = append(redacted, v.Redacted())
	}
	views, _ := s.credentialViews(r.Context(), id, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"server": srv.Redacted(), "config_history": redacted, "authorized_devices": views,
	})
}

func (s *Server) enqueueServerTask(ctx context.Context, srv *model.Server, taskType, action, title string) (*model.TaskInfo, error) {
	return s.Tasks.Enqueue(ctx, &model.TaskInfo{Type: taskType, Title: title, ServerID: srv.ID, Action: action})
}

func (s *Server) loadServerOr404(w http.ResponseWriter, r *http.Request) (*model.Server, bool) {
	srv, err := s.Store.GetServer(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "server_not_found", "服务器不存在")
		} else {
			writeErr(w, http.StatusInternalServerError, "load_failed", "无法读取服务器")
		}
		return nil, false
	}
	return srv, true
}

func (s *Server) handleInstallServer(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	srv, ok := s.loadServerOr404(w, r)
	if !ok {
		return
	}
	if srv.Status != model.ServerStatusBootstrapped && srv.Status != model.ServerStatusReady && srv.Status != model.ServerStatusError {
		writeErr(w, http.StatusConflict, "invalid_state", "服务器当前状态不允许安装 sing-box，请先完成引导")
		return
	}
	task, err := s.enqueueServerTask(r.Context(), srv, tasks.TypeInstallSingBox, "", "安装 sing-box 并首次部署 "+srv.Name)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "enqueue_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task": task})
}

func (s *Server) handleApplyServer(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	srv, ok := s.loadServerOr404(w, r)
	if !ok {
		return
	}
	if srv.Status != model.ServerStatusReady {
		writeErr(w, http.StatusConflict, "invalid_state", "服务器尚未完成首次部署")
		return
	}
	task, err := s.enqueueServerTask(r.Context(), srv, tasks.TypeApplyConfig, "", "重新部署配置 "+srv.Name)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "enqueue_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task": task})
}

func (s *Server) handleRefreshServer(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	srv, ok := s.loadServerOr404(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	info, err := s.Provision.RefreshServer(ctx, srv.ID)
	if err != nil {
		if sshmgr.IsHostKeyChanged(err) {
			writeErr(w, http.StatusConflict, "host_key_changed", err.Error())
			return
		}
		if re, ok := remote.AsError(err); ok {
			writeErr(w, http.StatusBadGateway, re.Code, re.Message)
			return
		}
		writeErr(w, http.StatusBadGateway, "remote_failed", err.Error())
		return
	}
	updated, _ := s.Store.GetServer(r.Context(), srv.ID)
	writeJSON(w, http.StatusOK, map[string]any{"info": info, "server": updated.Redacted()})
}

func (s *Server) handleServiceAction(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSONBody(w, r, &req, maxSmallBody); err != nil {
		s.failDecode(w, err)
		return
	}
	switch req.Action {
	case "start", "stop", "restart":
	default:
		writeErr(w, http.StatusBadRequest, "invalid_action", "action 必须为 start、stop 或 restart")
		return
	}
	srv, ok := s.loadServerOr404(w, r)
	if !ok {
		return
	}
	if srv.Status != model.ServerStatusReady {
		writeErr(w, http.StatusConflict, "invalid_state", "服务器尚未完成部署")
		return
	}
	task, err := s.enqueueServerTask(r.Context(), srv, tasks.TypeServiceAction, req.Action, "服务操作 "+req.Action+"："+srv.Name)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "enqueue_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task": task})
}

func (s *Server) handleRotateServerKey(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	srv, ok := s.loadServerOr404(w, r)
	if !ok {
		return
	}
	if srv.Status != model.ServerStatusReady {
		writeErr(w, http.StatusConflict, "invalid_state", "服务器尚未完成部署，无法轮换服务器密钥")
		return
	}
	task, err := s.enqueueServerTask(r.Context(), srv, tasks.TypeRotateServerKey, "", "轮换服务器密钥 "+srv.Name)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "enqueue_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task": task})
}
