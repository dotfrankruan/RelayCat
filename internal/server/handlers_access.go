package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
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

type exportPolicyRequest struct {
	Enabled          bool     `json:"enabled"`
	Name             string   `json:"name"`
	Mode             string   `json:"mode"`
	EntryServerIDs   []string `json:"entry_server_ids"`
	LandingServerIDs []string `json:"landing_server_ids"`
}

type exportItemRequest struct {
	DeviceID  string   `json:"device_id"`
	Format    string   `json:"format"`
	ServerIDs []string `json:"server_ids"`
}

type exportReqError struct {
	status  int
	code    string
	message string
}

func (e *exportReqError) Error() string { return e.message }

func newExportErr(status int, code, message string) *exportReqError {
	return &exportReqError{status: status, code: code, message: message}
}

func chainExportFormat(f export.Format) bool {
	return f == export.FormatMihomo || f == export.FormatSurge
}

func normalizeExportPolicyMode(raw string) (export.EntryMode, *exportReqError) {
	switch export.EntryMode(strings.TrimSpace(raw)) {
	case "", export.EntryModeIncludeAll:
		return export.EntryModeIncludeAll, nil
	case export.EntryModeSelected:
		return export.EntryModeSelected, nil
	default:
		return "", newExportErr(http.StatusBadRequest, "invalid_entry_policy", "入口策略模式必须为 include_all（Cathrix 风格）或 selected（指定入口节点）")
	}
}

// validatePolicyIDList trims, rejects duplicates, and optionally checks server
// IDs against an allowed set. Order is preserved.
func validatePolicyIDList(raw []string, label string, allowed map[string]bool) ([]string, *exportReqError) {
	if len(raw) > 64 {
		return nil, newExportErr(http.StatusBadRequest, "invalid_entry_policy", label+"数量过多")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		id := strings.TrimSpace(r)
		if id == "" {
			return nil, newExportErr(http.StatusBadRequest, "invalid_entry_policy", label+" ID 不能为空")
		}
		if seen[id] {
			return nil, newExportErr(http.StatusBadRequest, "invalid_entry_policy", "入口策略包含重复的"+label)
		}
		if allowed != nil && !allowed[id] {
			return nil, newExportErr(http.StatusBadRequest, "invalid_entry_policy", label+"必须来自本次可应用入口策略的已选服务器")
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

func validateExportServerIDs(raw []string) ([]string, *exportReqError) {
	if len(raw) > 64 {
		return nil, newExportErr(http.StatusBadRequest, "invalid_servers", "服务器数量过多（最多 64 台）")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		id := strings.TrimSpace(r)
		if id == "" {
			return nil, newExportErr(http.StatusBadRequest, "invalid_servers", "服务器 ID 不能为空")
		}
		if seen[id] {
			return nil, newExportErr(http.StatusBadRequest, "invalid_servers", "服务器列表包含重复项")
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, newExportErr(http.StatusBadRequest, "invalid_servers", "请选择至少一台、最多 64 台已授权服务器")
	}
	return out, nil
}

// validatePolicyAgainstServers validates an enabled entry policy against the
// union of servers to which it can apply. Disabled policies ignore all fields.
func validatePolicyAgainstServers(policy *exportPolicyRequest, allowed map[string]bool) *exportReqError {
	if policy == nil || !policy.Enabled {
		return nil
	}
	mode, perr := normalizeExportPolicyMode(policy.Mode)
	if perr != nil {
		return perr
	}
	if err := export.ValidateTransitName(policy.Name); err != nil {
		return newExportErr(http.StatusBadRequest, "invalid_entry_policy", "入口策略无效："+err.Error())
	}
	landing, perr := validatePolicyIDList(policy.LandingServerIDs, "落地节点", allowed)
	if perr != nil {
		return perr
	}
	if len(landing) == 0 {
		return newExportErr(http.StatusBadRequest, "invalid_entry_policy", "启用入口策略时至少需要选择一个落地节点")
	}
	if mode == export.EntryModeSelected {
		entries, perr := validatePolicyIDList(policy.EntryServerIDs, "入口候选节点", allowed)
		if perr != nil {
			return perr
		}
		if len(entries) == 0 {
			return newExportErr(http.StatusBadRequest, "invalid_entry_policy", "selected 入口策略至少需要选择一个入口候选节点")
		}
		landingSet := make(map[string]bool, len(landing))
		for _, id := range landing {
			landingSet[id] = true
		}
		for _, id := range entries {
			if landingSet[id] {
				return newExportErr(http.StatusBadRequest, "invalid_entry_policy", "落地节点不能同时作为入口候选（会形成代理环）")
			}
		}
	}
	return nil
}

func policyAuditSummary(policy *exportPolicyRequest) map[string]any {
	if policy == nil || !policy.Enabled {
		return map[string]any{"enabled": false}
	}
	mode := policy.Mode
	if mode == "" {
		mode = string(export.EntryModeIncludeAll)
	}
	name := strings.TrimSpace(policy.Name)
	if name == "" {
		name = export.DefaultTransitName
	}
	return map[string]any{
		"enabled": true, "name": name, "mode": mode,
		"landing_count": len(policy.LandingServerIDs), "entry_count": len(policy.EntryServerIDs),
	}
}

// buildDeviceExport resolves one device's authorized credentials and exported
// nodes, then applies the transit/entry policy restricted to this item's
// servers. In strict mode (single export) every policy server ID must be part
// of serverIDs; in batch mode policy sets are intersected per device.
func (s *Server) buildDeviceExport(ctx context.Context, deviceID string, format export.Format, serverIDs []string, policy *exportPolicyRequest, strict bool) (export.Result, *model.Device, bool, *exportReqError) {
	if !export.ValidFormat(format) {
		return export.Result{}, nil, false, newExportErr(http.StatusBadRequest, "invalid_format", "不支持的导出格式")
	}
	device, err := s.Store.GetDevice(ctx, deviceID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return export.Result{}, nil, false, newExportErr(http.StatusNotFound, "device_not_found", "设备不存在")
		}
		return export.Result{}, nil, false, newExportErr(http.StatusInternalServerError, "load_failed", "无法读取设备")
	}
	if device.Status != model.DeviceStatusActive {
		return export.Result{}, device, false, newExportErr(http.StatusConflict, "device_inactive", "只有启用中的设备可以导出配置")
	}
	ids, perr := validateExportServerIDs(serverIDs)
	if perr != nil {
		return export.Result{}, device, false, perr
	}
	selectedSet := make(map[string]bool, len(ids))
	for _, id := range ids {
		selectedSet[id] = true
	}
	creds, err := s.Store.ListCredentials(ctx)
	if err != nil {
		return export.Result{}, device, false, newExportErr(http.StatusInternalServerError, "load_failed", "无法读取授权信息")
	}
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
	nodes := make([]export.Node, 0, len(ids))
	for _, sid := range ids {
		srv, err := s.Store.GetServer(ctx, sid)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return export.Result{}, device, false, newExportErr(http.StatusNotFound, "server_not_found", "所选服务器不存在")
			}
			return export.Result{}, device, false, newExportErr(http.StatusInternalServerError, "load_failed", "无法读取服务器")
		}
		if srv.Status != model.ServerStatusReady {
			return export.Result{}, device, false, newExportErr(http.StatusConflict, "server_not_ready", "服务器 "+srv.Name+" 尚未完成部署")
		}
		cred, ok := credByServer[sid]
		if !ok {
			return export.Result{}, device, false, newExportErr(http.StatusForbidden, "not_authorized", "设备 "+device.Name+" 没有服务器 "+srv.Name+" 的有效授权")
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
	if policy != nil && policy.Enabled && chainExportFormat(format) {
		mode, perr := normalizeExportPolicyMode(policy.Mode)
		if perr != nil {
			return export.Result{}, device, false, perr
		}
		landingReq, perr := validatePolicyIDList(policy.LandingServerIDs, "落地节点", nil)
		if perr != nil {
			return export.Result{}, device, false, perr
		}
		if len(landingReq) == 0 {
			return export.Result{}, device, false, newExportErr(http.StatusBadRequest, "invalid_entry_policy", "启用入口策略时至少需要选择一个落地节点")
		}
		var entryReq []string
		if mode == export.EntryModeSelected {
			entryReq, perr = validatePolicyIDList(policy.EntryServerIDs, "入口候选节点", nil)
			if perr != nil {
				return export.Result{}, device, false, perr
			}
			if len(entryReq) == 0 {
				return export.Result{}, device, false, newExportErr(http.StatusBadRequest, "invalid_entry_policy", "selected 入口策略至少需要选择一个入口候选节点")
			}
		}
		if strict {
			for _, id := range landingReq {
				if !selectedSet[id] {
					return export.Result{}, device, false, newExportErr(http.StatusBadRequest, "invalid_entry_policy", "落地节点必须是本次导出的服务器")
				}
			}
			if mode == export.EntryModeSelected {
				for _, id := range entryReq {
					if !selectedSet[id] {
						return export.Result{}, device, false, newExportErr(http.StatusBadRequest, "invalid_entry_policy", "入口候选节点必须是本次导出的服务器")
					}
				}
			}
		}
		landingReqSet := make(map[string]bool, len(landingReq))
		for _, id := range landingReq {
			landingReqSet[id] = true
		}
		entryReqSet := make(map[string]bool, len(entryReq))
		for _, id := range entryReq {
			if landingReqSet[id] {
				return export.Result{}, device, false, newExportErr(http.StatusBadRequest, "invalid_entry_policy", "落地节点不能同时作为入口候选（会形成代理环）")
			}
			entryReqSet[id] = true
		}
		var landingNames, entryNames []string
		for _, sid := range ids {
			if landingReqSet[sid] {
				landingNames = append(landingNames, serverName[sid])
			}
			if mode == export.EntryModeSelected && entryReqSet[sid] {
				entryNames = append(entryNames, serverName[sid])
			}
		}
		var transit *export.TransitPolicy
		if len(landingNames) > 0 {
			if mode == export.EntryModeSelected && len(entryNames) == 0 {
				return export.Result{}, device, false, newExportErr(http.StatusBadRequest, "invalid_entry_policy", "设备 "+device.Name+" 的落地节点没有可用的入口候选节点（需同样存在于本次导出且已授权）")
			}
			if mode == export.EntryModeIncludeAll && len(landingNames) >= len(nodes) {
				return export.Result{}, device, false, newExportErr(http.StatusBadRequest, "invalid_entry_policy", "设备 "+device.Name+" 的 include_all 入口策略至少需要一个非落地节点作为入口候选")
			}
			transit = &export.TransitPolicy{Name: policy.Name, Mode: mode, EntryNames: entryNames, LandingNames: landingNames}
		}
		res, gerr := export.Generate(export.Options{DeviceName: device.Name, Format: format, Nodes: nodes, Transit: transit, Now: s.now()})
		if gerr != nil {
			code := "export_failed"
			if transit != nil {
				code = "invalid_entry_policy"
			}
			return export.Result{}, device, false, newExportErr(http.StatusBadRequest, code, gerr.Error())
		}
		if transit == nil {
			res.Warnings = append(res.Warnings, "设备「"+device.Name+"」的已选节点不包含入口策略的落地节点，未应用入口策略。")
		}
		return res, device, transit != nil, nil
	}
	res, gerr := export.Generate(export.Options{DeviceName: device.Name, Format: format, Nodes: nodes, Now: s.now()})
	if gerr != nil {
		return export.Result{}, device, false, newExportErr(http.StatusBadRequest, "export_failed", gerr.Error())
	}
	if policy != nil && policy.Enabled {
		res.Warnings = append(res.Warnings, "SIP002 / Shadowrocket 分享链接不包含入口策略（dialer-proxy / underlying-proxy）信息，已忽略入口策略配置。")
	}
	return res, device, false, nil
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	var req struct {
		DeviceID    string               `json:"device_id"`
		Format      string               `json:"format"`
		ServerIDs   []string             `json:"server_ids"`
		EntryPolicy *exportPolicyRequest `json:"entry_policy"`
		Confirm     string               `json:"confirm"`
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
	policy := req.EntryPolicy
	if policy == nil {
		policy = &exportPolicyRequest{}
	}
	// Single-device export is strict: all policy server IDs must be selected.
	ids, perr := validateExportServerIDs(req.ServerIDs)
	if perr != nil {
		writeErr(w, perr.status, perr.code, perr.message)
		return
	}
	if chainExportFormat(format) && policy.Enabled {
		allowed := make(map[string]bool, len(ids))
		for _, id := range ids {
			allowed[id] = true
		}
		if perr := validatePolicyAgainstServers(policy, allowed); perr != nil {
			writeErr(w, perr.status, perr.code, perr.message)
			return
		}
	}
	res, device, applied, xerr := s.buildDeviceExport(r.Context(), req.DeviceID, format, ids, policy, true)
	if xerr != nil {
		writeErr(w, xerr.status, xerr.code, xerr.message)
		return
	}
	s.Audit.Log(r.Context(), "config.export", "device", device.ID, "success", map[string]any{
		"format": string(format), "server_count": len(ids), "servers": ids,
		"entry_policy": policyAuditSummary(policy), "entry_applied": applied,
		"plaintext_secret_exported": true,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"format": res.Format, "filename": res.Filename, "content_type": res.ContentType,
		"content": res.Content, "warnings": res.Warnings, "entry_applied": applied,
	})
}

type batchExportFile struct {
	DeviceID     string   `json:"device_id"`
	DeviceName   string   `json:"device_name"`
	Filename     string   `json:"filename"`
	Format       string   `json:"format"`
	ServerCount  int      `json:"server_count"`
	EntryApplied bool     `json:"entry_applied"`
	Warnings     []string `json:"warnings"`
}

func uniqueArchiveName(name string, used map[string]bool) string {
	if !used[name] {
		used[name] = true
		return name
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 2; ; i++ {
		candidate := fmt.Sprintf("%s-%d%s", stem, i, ext)
		if !used[candidate] {
			used[candidate] = true
			return candidate
		}
	}
}

func (s *Server) handleBatchExport(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	var req struct {
		Items       []exportItemRequest  `json:"items"`
		EntryPolicy *exportPolicyRequest `json:"entry_policy"`
		Confirm     string               `json:"confirm"`
	}
	if err := decodeJSONBody(w, r, &req, maxExportBody); err != nil {
		s.failDecode(w, err)
		return
	}
	if req.Confirm != "EXPORT" {
		writeErr(w, http.StatusBadRequest, "confirmation_required", "批量导出明文代理凭据前必须再次确认（输入 EXPORT）")
		return
	}
	if len(req.Items) == 0 || len(req.Items) > 32 {
		writeErr(w, http.StatusBadRequest, "invalid_items", "批量导出需要 1..32 个设备/格式导出项")
		return
	}
	policy := req.EntryPolicy
	if policy == nil {
		policy = &exportPolicyRequest{}
	}
	seenPairs := map[string]bool{}
	chainUnion := map[string]bool{}
	hasChainItem := false
	type preparedItem struct {
		deviceID string
		format   export.Format
		ids      []string
	}
	items := make([]preparedItem, 0, len(req.Items))
	for _, it := range req.Items {
		did := strings.TrimSpace(it.DeviceID)
		if did == "" {
			writeErr(w, http.StatusBadRequest, "invalid_items", "批量导出项缺少设备 ID")
			return
		}
		format := export.Format(strings.TrimSpace(it.Format))
		if !export.ValidFormat(format) {
			writeErr(w, http.StatusBadRequest, "invalid_format", "不支持的导出格式")
			return
		}
		pair := did + "\x00" + string(format)
		if seenPairs[pair] {
			writeErr(w, http.StatusBadRequest, "duplicate_export_item", "批量导出项包含重复的设备与格式组合")
			return
		}
		seenPairs[pair] = true
		ids, perr := validateExportServerIDs(it.ServerIDs)
		if perr != nil {
			writeErr(w, perr.status, perr.code, perr.message)
			return
		}
		if chainExportFormat(format) {
			hasChainItem = true
			for _, id := range ids {
				chainUnion[id] = true
			}
		}
		items = append(items, preparedItem{deviceID: did, format: format, ids: ids})
	}
	if hasChainItem && policy.Enabled {
		if perr := validatePolicyAgainstServers(policy, chainUnion); perr != nil {
			writeErr(w, perr.status, perr.code, perr.message)
			return
		}
	}

	now := s.now()
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	usedNames := map[string]bool{}
	files := make([]batchExportFile, 0, len(items))
	auditDevices := make([]string, 0, len(items))
	auditFormats := make([]string, 0, len(items))
	totalServers := 0
	for _, it := range items {
		res, device, applied, xerr := s.buildDeviceExport(r.Context(), it.deviceID, it.format, it.ids, policy, false)
		if xerr != nil {
			writeErr(w, xerr.status, xerr.code, xerr.message)
			return
		}
		name := uniqueArchiveName(res.Filename, usedNames)
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
		hdr.SetMode(0o600)
		fw, err := zw.CreateHeader(hdr)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "archive_failed", "无法创建批量导出压缩包")
			return
		}
		if _, err := fw.Write([]byte(res.Content)); err != nil {
			writeErr(w, http.StatusInternalServerError, "archive_failed", "无法写入批量导出压缩包")
			return
		}
		warnings := res.Warnings
		if warnings == nil {
			warnings = []string{}
		}
		files = append(files, batchExportFile{
			DeviceID: device.ID, DeviceName: device.Name, Filename: name, Format: string(it.format),
			ServerCount: len(it.ids), EntryApplied: applied, Warnings: warnings,
		})
		auditDevices = append(auditDevices, device.ID)
		auditFormats = append(auditFormats, string(it.format))
		totalServers += len(it.ids)
	}
	if err := zw.Close(); err != nil {
		writeErr(w, http.StatusInternalServerError, "archive_failed", "无法完成批量导出压缩包")
		return
	}
	filename := "relaycat-batch-" + now.UTC().Format("20060102-150405") + ".zip"
	raw := zipBuf.Bytes()
	s.Audit.Log(r.Context(), "config.export.batch", "batch", filename, "success", map[string]any{
		"device_count": len(files), "formats": auditFormats, "server_count": totalServers,
		"devices": auditDevices, "entry_policy": policyAuditSummary(policy),
		"archive_bytes": len(raw), "plaintext_secret_exported": true,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"filename": filename, "content_type": "application/zip",
		"content_base64": base64.StdEncoding.EncodeToString(raw), "size": len(raw), "files": files,
	})
}
