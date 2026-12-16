package server

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"relaycat/internal/auth"
	"relaycat/internal/database"
	"relaycat/internal/export"
	"relaycat/internal/model"
	"relaycat/internal/tasks"
)

func effectiveState(c model.Credential, d *model.Device) string {
	switch c.State {
	case model.CredentialRevoked:
		return model.CredentialRevoked
	case model.CredentialPending:
		return model.CredentialPending
	}
	if d == nil {
		return c.State
	}
	switch d.Status {
	case model.DeviceStatusActive:
		return "active"
	case model.DeviceStatusDisabled:
		return "disabled"
	case model.DeviceStatusRevoked:
		return "revoked"
	}
	return c.State
}

// credentialViews returns redacted credential list items, optionally filtered
// by serverID and/or deviceID.
func (s *Server) credentialViews(ctx context.Context, serverID, deviceID string) ([]model.CredentialView, error) {
	creds, err := s.Store.ListCredentials(ctx)
	if err != nil {
		return nil, err
	}
	devs, err := s.Store.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	srvs, err := s.Store.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	devMap := map[string]*model.Device{}
	for i := range devs {
		d := devs[i]
		devMap[d.ID] = &d
	}
	srvMap := map[string]*model.Server{}
	for i := range srvs {
		srv := srvs[i]
		srvMap[srv.ID] = &srv
	}
	out := make([]model.CredentialView, 0, len(creds))
	for _, c := range creds {
		if serverID != "" && c.ServerID != serverID {
			continue
		}
		if deviceID != "" && c.DeviceID != deviceID {
			continue
		}
		dev := devMap[c.DeviceID]
		srv := srvMap[c.ServerID]
		view := model.CredentialView{
			ID: c.ID, DeviceID: c.DeviceID, ServerID: c.ServerID, UserName: c.UserName,
			State: c.State, Effective: effectiveState(c, dev), CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
			RotatedAt: c.RotatedAt, RevokedAt: c.RevokedAt,
		}
		if dev != nil {
			view.DeviceName = dev.Name
			view.DeviceStatus = dev.Status
		}
		if srv != nil {
			view.ServerName = srv.Name
			view.Method = srv.Method
		}
		out = append(out, view)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ServerName != out[j].ServerName {
			return out[i].ServerName < out[j].ServerName
		}
		if out[i].DeviceName != out[j].DeviceName {
			return out[i].DeviceName < out[j].DeviceName
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (s *Server) deviceViews(ctx context.Context) ([]model.DeviceView, error) {
	devs, err := s.Store.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	creds, err := s.Store.ListCredentials(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]model.DeviceView, 0, len(devs))
	for _, d := range devs {
		dv := model.DeviceView{Device: d}
		for _, c := range creds {
			if c.DeviceID != d.ID {
				continue
			}
			if c.State == model.CredentialActive || c.State == model.CredentialPending {
				dv.TotalGrants++
				if effectiveState(c, &d) == "active" {
					dv.ActiveGrants++
				}
			}
		}
		out = append(out, dv)
	}
	return out, nil
}

func validateDeviceFields(name, typ, notes string) (string, error) {
	name = strings.TrimSpace(name)
	if !validDisplayName(name) {
		return "", errors.New("设备名称必须为 1..64 个字符且不能包含控制字符")
	}
	okType := false
	for _, t := range model.AllowedDeviceTypes {
		if t == typ {
			okType = true
			break
		}
	}
	if !okType {
		return "", errors.New("不支持的设备类型")
	}
	notes = strings.TrimSpace(notes)
	if utf8.RuneCountInString(notes) > 500 {
		return "", errors.New("备注不能超过 500 个字符")
	}
	for _, r := range notes {
		if r == 0 {
			return "", errors.New("备注包含非法字符")
		}
	}
	return notes, nil
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	views, err := s.deviceViews(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list_failed", "无法读取设备列表")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": views})
}

func (s *Server) handleCreateDevice(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	var req struct {
		Name  string `json:"name"`
		Type  string `json:"type"`
		Notes string `json:"notes"`
	}
	if err := decodeJSONBody(w, r, &req, maxSmallBody); err != nil {
		s.failDecode(w, err)
		return
	}
	req.Type = strings.TrimSpace(req.Type)
	if req.Type == "" {
		req.Type = "other"
	}
	notes, err := validateDeviceFields(req.Name, req.Type, req.Notes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_device", err.Error())
		return
	}
	id, err := randomHex(16)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", "无法生成设备 ID")
		return
	}
	now := s.now().UTC()
	d := &model.Device{ID: id, Name: strings.TrimSpace(req.Name), Type: req.Type, Notes: notes, Status: model.DeviceStatusActive, CreatedAt: now, UpdatedAt: now}
	if err := s.Store.SaveDevice(r.Context(), d); err != nil {
		writeErr(w, http.StatusInternalServerError, "save_failed", "无法保存设备")
		return
	}
	s.Audit.Log(r.Context(), "device.created", "device", d.ID, "success", map[string]any{"name": d.Name, "type": d.Type})
	writeJSON(w, http.StatusCreated, map[string]any{"device": model.DeviceView{Device: *d}})
}

func (s *Server) loadDeviceOr404(w http.ResponseWriter, r *http.Request) (*model.Device, bool) {
	d, err := s.Store.GetDevice(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "device_not_found", "设备不存在")
		} else {
			writeErr(w, http.StatusInternalServerError, "load_failed", "无法读取设备")
		}
		return nil, false
	}
	return d, true
}

func (s *Server) handleUpdateDevice(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	d, ok := s.loadDeviceOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		Name  string `json:"name"`
		Type  string `json:"type"`
		Notes string `json:"notes"`
	}
	if err := decodeJSONBody(w, r, &req, maxSmallBody); err != nil {
		s.failDecode(w, err)
		return
	}
	req.Type = strings.TrimSpace(req.Type)
	if req.Type == "" {
		req.Type = d.Type
	}
	notes, err := validateDeviceFields(req.Name, req.Type, req.Notes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_device", err.Error())
		return
	}
	d.Name = strings.TrimSpace(req.Name)
	d.Type = req.Type
	d.Notes = notes
	if err := s.Store.SaveDevice(r.Context(), d); err != nil {
		writeErr(w, http.StatusInternalServerError, "save_failed", "无法保存设备")
		return
	}
	s.Audit.Log(r.Context(), "device.updated", "device", d.ID, "success", map[string]any{"name": d.Name, "type": d.Type})
	writeJSON(w, http.StatusOK, map[string]any{"device": model.DeviceView{Device: *d}})
}

func (s *Server) enqueueDeviceTask(ctx context.Context, d *model.Device, taskType, title string) (*model.TaskInfo, error) {
	return s.Tasks.Enqueue(ctx, &model.TaskInfo{Type: taskType, Title: title, DeviceID: d.ID})
}

func (s *Server) handleDeviceStatus(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	d, ok := s.loadDeviceOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSONBody(w, r, &req, maxSmallBody); err != nil {
		s.failDecode(w, err)
		return
	}
	var taskType, title string
	switch req.Action {
	case "disable":
		if d.Status != model.DeviceStatusActive {
			writeErr(w, http.StatusConflict, "invalid_state", "只有启用中的设备可以停用")
			return
		}
		taskType, title = tasks.TypeDeviceDisable, "停用设备 "+d.Name
	case "enable":
		if d.Status != model.DeviceStatusDisabled {
			writeErr(w, http.StatusConflict, "invalid_state", "只有已停用的设备可以启用")
			return
		}
		taskType, title = tasks.TypeDeviceEnable, "启用设备 "+d.Name
	default:
		writeErr(w, http.StatusBadRequest, "invalid_action", "action 必须为 disable 或 enable")
		return
	}
	task, err := s.enqueueDeviceTask(r.Context(), d, taskType, title)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "enqueue_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task": task})
}

func (s *Server) handleDeviceRevoke(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	d, ok := s.loadDeviceOr404(w, r)
	if !ok {
		return
	}
	if d.Status == model.DeviceStatusRevoked {
		writeErr(w, http.StatusConflict, "already_revoked", "设备已经撤销")
		return
	}
	task, err := s.enqueueDeviceTask(r.Context(), d, tasks.TypeDeviceRevoke, "撤销设备 "+d.Name)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "enqueue_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task": task})
}

func (s *Server) handleListCredentials(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	views, err := s.credentialViews(r.Context(), "", "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list_failed", "无法读取代理凭据")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": views})
}

func (s *Server) handleGrantAccess(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	var req struct {
		DeviceID string `json:"device_id"`
		ServerID string `json:"server_id"`
	}
	if err := decodeJSONBody(w, r, &req, maxSmallBody); err != nil {
		s.failDecode(w, err)
		return
	}
	req.DeviceID = strings.TrimSpace(req.DeviceID)
	req.ServerID = strings.TrimSpace(req.ServerID)
	d, err := s.Store.GetDevice(r.Context(), req.DeviceID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "device_not_found", "设备不存在")
		return
	}
	if d.Status != model.DeviceStatusActive {
		writeErr(w, http.StatusConflict, "device_inactive", "只有启用中的设备可以获得新授权")
		return
	}
	srv, err := s.Store.GetServer(r.Context(), req.ServerID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "server_not_found", "服务器不存在")
		return
	}
	if srv.Status != model.ServerStatusReady {
		writeErr(w, http.StatusConflict, "server_not_ready", "服务器尚未完成 sing-box 安装与首次部署")
		return
	}
	creds, _ := s.Store.ListCredentials(r.Context())
	for _, c := range creds {
		if c.DeviceID == d.ID && c.ServerID == srv.ID && (c.State == model.CredentialActive || c.State == model.CredentialPending) {
			writeErr(w, http.StatusConflict, "already_granted", "该设备已拥有此服务器的访问权限")
			return
		}
	}
	task, err := s.Tasks.Enqueue(r.Context(), &model.TaskInfo{
		Type: tasks.TypeGrantAccess, Title: "授权 " + d.Name + " 访问 " + srv.Name, DeviceID: d.ID, ServerID: srv.ID,
	})
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "enqueue_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task": task})
}

func (s *Server) handleRotateCredential(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	cred, err := s.Store.GetCredential(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "credential_not_found", "代理凭据不存在")
		} else {
			writeErr(w, http.StatusInternalServerError, "load_failed", "无法读取代理凭据")
		}
		return
	}
	if cred.State != model.CredentialActive {
		writeErr(w, http.StatusConflict, "invalid_state", "只有生效中的凭据可以轮换密钥")
		return
	}
	task, err := s.Tasks.Enqueue(r.Context(), &model.TaskInfo{
		Type: tasks.TypeRotateDeviceKey, Title: "轮换设备密钥", CredentialID: cred.ID, DeviceID: cred.DeviceID, ServerID: cred.ServerID,
	})
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "enqueue_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task": task})
}

func (s *Server) handleRevokeCredential(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	cred, err := s.Store.GetCredential(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "credential_not_found", "代理凭据不存在")
		} else {
			writeErr(w, http.StatusInternalServerError, "load_failed", "无法读取代理凭据")
		}
		return
	}
	if cred.State == model.CredentialRevoked {
		writeJSON(w, http.StatusOK, map[string]any{"already_revoked": true})
		return
	}
	task, err := s.Tasks.Enqueue(r.Context(), &model.TaskInfo{
		Type: tasks.TypeRevokeCredential, Title: "撤销代理凭据", CredentialID: cred.ID, DeviceID: cred.DeviceID, ServerID: cred.ServerID,
	})
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "enqueue_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task": task})
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	var req struct {
		DeviceID    string            `json:"device_id"`
		Format      string            `json:"format"`
		ServerIDs   []string          `json:"server_ids"`
		EntryPolicy map[string]string `json:"entry_policy"`
		Confirm     string            `json:"confirm"`
	}
	if err := decodeJSONBody(w, r, &req, maxExportBody); err != nil {
		s.failDecode(w, err)
		return
	}
	if req.Confirm != "EXPORT" {
		writeErr(w, http.StatusBadRequest, "confirmation_required", "导出明文代理凭据前必须再次确认（输入 EXPORT）")
		return
	}
	format := export.Format(strings.TrimSpace(req.Format))
	if !export.ValidFormat(format) {
		writeErr(w, http.StatusBadRequest, "invalid_format", "不支持的导出格式")
		return
	}
	device, err := s.Store.GetDevice(r.Context(), req.DeviceID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "device_not_found", "设备不存在")
		return
	}
	if device.Status != model.DeviceStatusActive {
		writeErr(w, http.StatusConflict, "device_inactive", "只有启用中的设备可以导出配置")
		return
	}
	if len(req.ServerIDs) == 0 || len(req.ServerIDs) > 64 {
		writeErr(w, http.StatusBadRequest, "invalid_servers", "请选择至少一台、最多 64 台已授权服务器")
		return
	}
	selected := map[string]bool{}
	for _, id := range req.ServerIDs {
		if selected[id] {
			writeErr(w, http.StatusBadRequest, "duplicate_server", "服务器列表包含重复项")
			return
		}
		selected[id] = true
	}
	creds, err := s.Store.ListCredentials(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load_failed", "无法读取授权信息")
		return
	}
	// Pick unique active credential per (device, server).
	credByServer := map[string]model.Credential{}
	for _, c := range creds {
		if c.DeviceID == device.ID && c.State == model.CredentialActive {
			if _, exists := credByServer[c.ServerID]; !exists {
				credByServer[c.ServerID] = c
			}
		}
	}
	usedNames := map[string]bool{}
	serverName := map[string]string{}
	nodes := make([]export.Node, 0, len(req.ServerIDs))
	for _, sid := range req.ServerIDs {
		srv, err := s.Store.GetServer(r.Context(), sid)
		if err != nil {
			writeErr(w, http.StatusNotFound, "server_not_found", "所选服务器不存在")
			return
		}
		if srv.Status != model.ServerStatusReady {
			writeErr(w, http.StatusConflict, "server_not_ready", "服务器 "+srv.Name+" 尚未完成部署")
			return
		}
		cred, ok := credByServer[sid]
		if !ok {
			writeErr(w, http.StatusForbidden, "not_authorized", "设备没有服务器 "+srv.Name+" 的有效授权")
			return
		}
		name := export.MakeUniqueName(srv.Name, usedNames)
		serverName[sid] = name
		host := srv.PublicHost
		if host == "" {
			host = srv.Host
		}
		nodes = append(nodes, export.Node{
			Name: name, ServerName: srv.Name, Host: host, Port: srv.ProxyPort,
			Method: srv.Method, ServerPSK: srv.ServerPSK, UserPSK: cred.PSK,
		})
	}
	if len(req.EntryPolicy) > 64 {
		writeErr(w, http.StatusBadRequest, "invalid_entry_policy", "入口策略数量过多")
		return
	}
	for landing, entry := range req.EntryPolicy {
		if !selected[landing] || !selected[entry] {
			writeErr(w, http.StatusBadRequest, "invalid_entry_policy", "入口策略与落地节点都必须在本次导出的服务器列表中")
			return
		}
		if landing == entry {
			writeErr(w, http.StatusBadRequest, "invalid_entry_policy", "落地节点不能将自己指定为入口策略")
			return
		}
	}
	for i := range nodes {
		sid := req.ServerIDs[i]
		if entry, ok := req.EntryPolicy[sid]; ok {
			nodes[i].EntryName = serverName[entry]
		}
	}
	res, err := export.Generate(export.Options{DeviceName: device.Name, Format: format, Nodes: nodes, Now: s.now()})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "export_failed", err.Error())
		return
	}
	policySummary := map[string]string{}
	for k, v := range req.EntryPolicy {
		policySummary[serverName[k]] = serverName[v]
	}
	s.Audit.Log(r.Context(), "config.export", "device", device.ID, "success", map[string]any{
		"format": string(format), "server_count": len(nodes), "servers": serverName, "entry_policy": policySummary,
		"plaintext_secret_exported": true,
	})
	writeJSON(w, http.StatusOK, res)
}
