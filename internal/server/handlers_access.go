package server

import (
	"context"
	"errors"
	"fmt"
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

type exportPolicyRequest struct {
	Enabled          bool     `json:"enabled"`
	Name             string   `json:"name"`
	Mode             string   `json:"mode"`
	EntryServerIDs   []string `json:"entry_server_ids"`
	LandingServerIDs []string `json:"landing_server_ids"`
}

type exportItemRequest struct {
	DeviceID  string   `json:"device_id"`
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

func normalizeIDList(raw []string, label, code string, max int) ([]string, *exportReqError) {
	if len(raw) > max {
		return nil, newExportErr(http.StatusBadRequest, code, fmt.Sprintf("%s最多 %d 个", label, max))
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		id := strings.TrimSpace(r)
		if id == "" {
			return nil, newExportErr(http.StatusBadRequest, code, label+" ID 不能为空")
		}
		if seen[id] {
			return nil, newExportErr(http.StatusBadRequest, code, label+"列表包含重复项")
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

func validatePolicyIDList(raw []string, label string, allowed map[string]bool) ([]string, *exportReqError) {
	out, perr := normalizeIDList(raw, label, "invalid_entry_policy", 64)
	if perr != nil {
		return nil, perr
	}
	for _, id := range out {
		if allowed != nil && !allowed[id] {
			return nil, newExportErr(http.StatusBadRequest, "invalid_entry_policy", label+"必须来自本次可应用入口策略的已选节点")
		}
	}
	return out, nil
}

// validatePolicyAgainstServers validates an enabled entry policy against the
// union of selected node keys (managed server IDs and existing node IDs).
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

func validateOutputOptions(format export.Format, outputOverride bool, overrideGroup string) *exportReqError {
	if !outputOverride {
		return nil
	}
	if format != export.FormatMihomo {
		return newExportErr(http.StatusBadRequest, "invalid_override", "输出覆写配置仅支持 Mihomo YAML")
	}
	if err := export.ValidateOverrideGroup(overrideGroup); err != nil {
		return newExportErr(http.StatusBadRequest, "invalid_override", "输出覆写配置无效："+err.Error())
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

func overrideAuditGroup(raw string) string {
	group := strings.TrimSpace(raw)
	if group == "" {
		return "Proxies"
	}
	return group
}

func (s *Server) loadDeviceForExport(ctx context.Context, deviceID string) (*model.Device, *exportReqError) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return nil, newExportErr(http.StatusBadRequest, "invalid_device", "缺少设备 ID")
	}
	device, err := s.Store.GetDevice(ctx, deviceID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil, newExportErr(http.StatusNotFound, "device_not_found", "设备不存在")
		}
		return nil, newExportErr(http.StatusInternalServerError, "load_failed", "无法读取设备")
	}
	if device.Status != model.DeviceStatusActive {
		return nil, newExportErr(http.StatusConflict, "device_inactive", "只有启用中的设备可以导出配置")
	}
	return device, nil
}

// buildManagedNodes resolves one device's authorized server credentials into
// export nodes. namePrefix disambiguates nodes when combining multiple devices.
func (s *Server) buildManagedNodes(ctx context.Context, device *model.Device, ids []string, namePrefix bool, usedNames map[string]bool) ([]export.Node, []string, *exportReqError) {
	if len(ids) == 0 {
		return nil, nil, nil
	}
	creds, err := s.Store.ListCredentials(ctx)
	if err != nil {
		return nil, nil, newExportErr(http.StatusInternalServerError, "load_failed", "无法读取授权信息")
	}
	credByServer := map[string]model.Credential{}
	for _, c := range creds {
		if c.DeviceID == device.ID && c.State == model.CredentialActive {
			if _, exists := credByServer[c.ServerID]; !exists {
				credByServer[c.ServerID] = c
			}
		}
	}
	nodes := make([]export.Node, 0, len(ids))
	keys := make([]string, 0, len(ids))
	for _, sid := range ids {
		srv, err := s.Store.GetServer(ctx, sid)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return nil, nil, newExportErr(http.StatusNotFound, "server_not_found", "所选服务器不存在")
			}
			return nil, nil, newExportErr(http.StatusInternalServerError, "load_failed", "无法读取服务器")
		}
		if srv.Status != model.ServerStatusReady {
			return nil, nil, newExportErr(http.StatusConflict, "server_not_ready", "服务器 "+srv.Name+" 尚未完成部署")
		}
		cred, ok := credByServer[sid]
		if !ok {
			return nil, nil, newExportErr(http.StatusForbidden, "not_authorized", "设备 "+device.Name+" 没有服务器 "+srv.Name+" 的有效授权")
		}
		base := srv.Name
		if namePrefix {
			base = device.Name + " - " + srv.Name
		}
		name := export.MakeUniqueName(base, usedNames)
		host := srv.PublicHost
		if host == "" {
			host = srv.Host
		}
		nodes = append(nodes, export.Node{
			Name: name, ServerName: srv.Name, Host: host, Port: srv.ProxyPort,
			Method: srv.Method, ServerPSK: srv.ServerPSK, UserPSK: cred.PSK,
		})
		keys = append(keys, sid)
	}
	return nodes, keys, nil
}

func (s *Server) buildExistingNodes(ctx context.Context, ids []string, usedNames map[string]bool) ([]export.Node, []string, *exportReqError) {
	if len(ids) == 0 {
		return nil, nil, nil
	}
	nodes := make([]export.Node, 0, len(ids))
	keys := make([]string, 0, len(ids))
	for _, id := range ids {
		stored, err := s.Store.GetExistingNode(ctx, id)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return nil, nil, newExportErr(http.StatusNotFound, "existing_node_not_found", "所选的已有节点不存在")
			}
			return nil, nil, newExportErr(http.StatusInternalServerError, "load_failed", "无法读取已有节点")
		}
		name := export.MakeUniqueName(stored.Name, usedNames)
		nodes = append(nodes, export.Node{
			Name: name, ServerName: stored.Name, Host: stored.Host, Port: stored.Port,
			Method: stored.Method, Password: stored.Password,
		})
		keys = append(keys, id)
	}
	return nodes, keys, nil
}

func (s *Server) setNodeIPVersions(ctx context.Context, nodes []export.Node) {
	cache := map[string]string{}
	for i := range nodes {
		host := nodes[i].Host
		v, ok := cache[host]
		if !ok {
			if s.resolveIPVersion != nil {
				v = s.resolveIPVersion(ctx, host)
			} else {
				v = export.DetectIPVersion(ctx, host)
			}
			if v == "" {
				v = export.IPVersionDual
			}
			cache[host] = v
		}
		nodes[i].IPVersion = v
	}
}

func buildTransitPolicy(nodes []export.Node, keys []string, policy *exportPolicyRequest) (*export.TransitPolicy, error) {
	mode, perr := normalizeExportPolicyMode(policy.Mode)
	if perr != nil {
		return nil, errors.New(perr.message)
	}
	landing, perr := validatePolicyIDList(policy.LandingServerIDs, "落地节点", nil)
	if perr != nil {
		return nil, errors.New(perr.message)
	}
	if len(landing) == 0 {
		return nil, errors.New("启用入口策略时至少需要选择一个落地节点")
	}
	var entries []string
	if mode == export.EntryModeSelected {
		entries, perr = validatePolicyIDList(policy.EntryServerIDs, "入口候选节点", nil)
		if perr != nil {
			return nil, errors.New(perr.message)
		}
		if len(entries) == 0 {
			return nil, errors.New("selected 入口策略至少需要选择一个入口候选节点")
		}
	}
	landingSet := make(map[string]bool, len(landing))
	for _, id := range landing {
		landingSet[id] = true
	}
	entrySet := make(map[string]bool, len(entries))
	for _, id := range entries {
		if landingSet[id] {
			return nil, errors.New("落地节点不能同时作为入口候选（会形成代理环）")
		}
		entrySet[id] = true
	}
	var landingNames, entryNames []string
	for i, key := range keys {
		if landingSet[key] {
			landingNames = append(landingNames, nodes[i].Name)
		}
		if mode == export.EntryModeSelected && entrySet[key] {
			entryNames = append(entryNames, nodes[i].Name)
		}
	}
	if len(landingNames) == 0 {
		return nil, errors.New("已选节点中不包含入口策略的落地节点")
	}
	if mode == export.EntryModeSelected && len(entryNames) == 0 {
		return nil, errors.New("落地节点缺少可用的入口候选节点")
	}
	if mode == export.EntryModeIncludeAll && len(landingNames) >= len(nodes) {
		return nil, errors.New("include_all 入口策略至少需要一个非落地入口候选节点")
	}
	return &export.TransitPolicy{Name: policy.Name, Mode: mode, EntryNames: entryNames, LandingNames: landingNames}, nil
}

func (s *Server) generateExport(ctx context.Context, deviceName string, format export.Format, nodes []export.Node, keys []string, policy *exportPolicyRequest, outputOverride bool, overrideGroup string) (export.Result, bool, *exportReqError) {
	s.setNodeIPVersions(ctx, nodes)
	var transit *export.TransitPolicy
	var warnings []string
	applied := false
	if outputOverride {
		applied = true
		if policy != nil && policy.Enabled {
			warnings = append(warnings, "输出覆写配置会自动为每个节点生成独立 Transit 组，手动入口策略设置已忽略。")
		}
	} else if chainExportFormat(format) && policy != nil && policy.Enabled {
		t, err := buildTransitPolicy(nodes, keys, policy)
		if err != nil {
			return export.Result{}, false, newExportErr(http.StatusBadRequest, "invalid_entry_policy", err.Error())
		}
		transit = t
		applied = t != nil
	} else if policy != nil && policy.Enabled && (format == export.FormatSIP002 || format == export.FormatShadowrocket) {
		warnings = append(warnings, "SIP002 / Shadowrocket 分享链接不包含入口策略（dialer-proxy / underlying-proxy）信息，已忽略入口策略配置。")
	}
	res, err := export.Generate(export.Options{
		DeviceName: deviceName, Format: format, Nodes: nodes, Transit: transit,
		OutputOverride: outputOverride, OverrideGroup: overrideGroup, Now: s.now(),
	})
	if err != nil {
		code := "export_failed"
		if transit != nil {
			code = "invalid_entry_policy"
		}
		return export.Result{}, false, newExportErr(http.StatusBadRequest, code, err.Error())
	}
	if len(warnings) > 0 {
		res.Warnings = append(warnings, res.Warnings...)
	}
	return res, applied, nil
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	var req struct {
		DeviceID        string               `json:"device_id"`
		Format          string               `json:"format"`
		ServerIDs       []string             `json:"server_ids"`
		ExistingNodeIDs []string             `json:"existing_node_ids"`
		EntryPolicy     *exportPolicyRequest `json:"entry_policy"`
		OutputOverride  bool                 `json:"output_override"`
		OverrideGroup   string               `json:"override_group"`
		Confirm         string               `json:"confirm"`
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
	if perr := validateOutputOptions(format, req.OutputOverride, req.OverrideGroup); perr != nil {
		writeErr(w, perr.status, perr.code, perr.message)
		return
	}
	serverIDs, perr := normalizeIDList(req.ServerIDs, "服务器", "invalid_servers", 64)
	if perr != nil {
		writeErr(w, perr.status, perr.code, perr.message)
		return
	}
	existingIDs, perr := normalizeIDList(req.ExistingNodeIDs, "已有节点", "invalid_existing_nodes", 64)
	if perr != nil {
		writeErr(w, perr.status, perr.code, perr.message)
		return
	}
	if len(serverIDs) == 0 && len(existingIDs) == 0 {
		writeErr(w, http.StatusBadRequest, "invalid_servers", "请至少选择一台已授权服务器或一个已有节点")
		return
	}
	policy := req.EntryPolicy
	if policy == nil {
		policy = &exportPolicyRequest{}
	}
	allowed := make(map[string]bool, len(serverIDs)+len(existingIDs))
	for _, id := range serverIDs {
		allowed[id] = true
	}
	for _, id := range existingIDs {
		allowed[id] = true
	}
	if !req.OutputOverride && chainExportFormat(format) && policy.Enabled {
		if perr := validatePolicyAgainstServers(policy, allowed); perr != nil {
			writeErr(w, perr.status, perr.code, perr.message)
			return
		}
	}
	device, perr := s.loadDeviceForExport(r.Context(), req.DeviceID)
	if perr != nil {
		writeErr(w, perr.status, perr.code, perr.message)
		return
	}
	usedNames := map[string]bool{}
	nodes := make([]export.Node, 0, len(serverIDs)+len(existingIDs))
	keys := make([]string, 0, len(serverIDs)+len(existingIDs))
	if len(serverIDs) > 0 {
		mn, mk, perr := s.buildManagedNodes(r.Context(), device, serverIDs, false, usedNames)
		if perr != nil {
			writeErr(w, perr.status, perr.code, perr.message)
			return
		}
		nodes = append(nodes, mn...)
		keys = append(keys, mk...)
	}
	if len(existingIDs) > 0 {
		en, ek, perr := s.buildExistingNodes(r.Context(), existingIDs, usedNames)
		if perr != nil {
			writeErr(w, perr.status, perr.code, perr.message)
			return
		}
		nodes = append(nodes, en...)
		keys = append(keys, ek...)
	}
	res, applied, perr := s.generateExport(r.Context(), device.Name, format, nodes, keys, policy, req.OutputOverride, req.OverrideGroup)
	if perr != nil {
		writeErr(w, perr.status, perr.code, perr.message)
		return
	}
	details := map[string]any{
		"format": string(format), "server_count": len(serverIDs), "servers": serverIDs,
		"existing_count": len(existingIDs), "existing_nodes": existingIDs,
		"entry_policy": policyAuditSummary(policy), "entry_applied": applied,
		"output_override": req.OutputOverride, "plaintext_secret_exported": true,
	}
	if req.OutputOverride {
		details["override_group"] = overrideAuditGroup(req.OverrideGroup)
	}
	s.Audit.Log(r.Context(), "config.export", "device", device.ID, "success", details)
	writeJSON(w, http.StatusOK, map[string]any{
		"format": res.Format, "filename": res.Filename, "content_type": res.ContentType,
		"content": res.Content, "warnings": res.Warnings, "entry_applied": applied, "node_count": len(nodes),
	})
}

func (s *Server) handleBatchExport(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	var req struct {
		Format          string               `json:"format"`
		Items           []exportItemRequest  `json:"items"`
		ExistingNodeIDs []string             `json:"existing_node_ids"`
		EntryPolicy     *exportPolicyRequest `json:"entry_policy"`
		OutputOverride  bool                 `json:"output_override"`
		OverrideGroup   string               `json:"override_group"`
		Confirm         string               `json:"confirm"`
	}
	if err := decodeJSONBody(w, r, &req, maxExportBody); err != nil {
		s.failDecode(w, err)
		return
	}
	if req.Confirm != "EXPORT" {
		writeErr(w, http.StatusBadRequest, "confirmation_required", "批量导出明文代理凭据前必须再次确认（输入 EXPORT）")
		return
	}
	formatRaw := strings.TrimSpace(req.Format)
	if formatRaw == "" {
		formatRaw = string(export.FormatMihomo)
	}
	format := export.Format(formatRaw)
	if !export.ValidFormat(format) {
		writeErr(w, http.StatusBadRequest, "invalid_format", "不支持的导出格式")
		return
	}
	if perr := validateOutputOptions(format, req.OutputOverride, req.OverrideGroup); perr != nil {
		writeErr(w, perr.status, perr.code, perr.message)
		return
	}
	existingIDs, perr := normalizeIDList(req.ExistingNodeIDs, "已有节点", "invalid_existing_nodes", 64)
	if perr != nil {
		writeErr(w, perr.status, perr.code, perr.message)
		return
	}
	if len(req.Items) > 32 {
		writeErr(w, http.StatusBadRequest, "invalid_items", "批量导出最多选择 32 台设备")
		return
	}
	if len(req.Items) == 0 && len(existingIDs) == 0 {
		writeErr(w, http.StatusBadRequest, "invalid_items", "批量导出需要至少一台设备或一个已有节点")
		return
	}
	policy := req.EntryPolicy
	if policy == nil {
		policy = &exportPolicyRequest{}
	}
	allowed := make(map[string]bool, len(existingIDs)+8)
	for _, id := range existingIDs {
		allowed[id] = true
	}
	type preparedItem struct {
		device *model.Device
		ids    []string
	}
	seenDevices := map[string]bool{}
	prepared := make([]preparedItem, 0, len(req.Items))
	for _, it := range req.Items {
		did := strings.TrimSpace(it.DeviceID)
		if did == "" {
			writeErr(w, http.StatusBadRequest, "invalid_items", "批量导出项缺少设备 ID")
			return
		}
		if seenDevices[did] {
			writeErr(w, http.StatusBadRequest, "duplicate_device", "批量导出项包含重复设备")
			return
		}
		seenDevices[did] = true
		ids, perr := normalizeIDList(it.ServerIDs, "服务器", "invalid_servers", 64)
		if perr != nil {
			writeErr(w, perr.status, perr.code, perr.message)
			return
		}
		if len(ids) == 0 {
			writeErr(w, http.StatusBadRequest, "invalid_servers", "请为所选设备至少选择一台已授权服务器")
			return
		}
		device, perr := s.loadDeviceForExport(r.Context(), did)
		if perr != nil {
			writeErr(w, perr.status, perr.code, perr.message)
			return
		}
		for _, id := range ids {
			allowed[id] = true
		}
		prepared = append(prepared, preparedItem{device: device, ids: ids})
	}
	if !req.OutputOverride && chainExportFormat(format) && policy.Enabled {
		if perr := validatePolicyAgainstServers(policy, allowed); perr != nil {
			writeErr(w, perr.status, perr.code, perr.message)
			return
		}
	}
	usedNames := map[string]bool{}
	nodes := make([]export.Node, 0, len(allowed))
	keys := make([]string, 0, len(allowed))
	totalServers := 0
	deviceIDs := make([]string, 0, len(prepared))
	namePrefix := len(prepared) > 1
	for _, it := range prepared {
		deviceIDs = append(deviceIDs, it.device.ID)
		totalServers += len(it.ids)
		mn, mk, perr := s.buildManagedNodes(r.Context(), it.device, it.ids, namePrefix, usedNames)
		if perr != nil {
			writeErr(w, perr.status, perr.code, perr.message)
			return
		}
		nodes = append(nodes, mn...)
		keys = append(keys, mk...)
	}
	if len(existingIDs) > 0 {
		en, ek, perr := s.buildExistingNodes(r.Context(), existingIDs, usedNames)
		if perr != nil {
			writeErr(w, perr.status, perr.code, perr.message)
			return
		}
		nodes = append(nodes, en...)
		keys = append(keys, ek...)
	}
	res, applied, perr := s.generateExport(r.Context(), "batch", format, nodes, keys, policy, req.OutputOverride, req.OverrideGroup)
	if perr != nil {
		writeErr(w, perr.status, perr.code, perr.message)
		return
	}
	details := map[string]any{
		"format": string(format), "device_count": len(prepared), "devices": deviceIDs,
		"server_count": totalServers, "existing_count": len(existingIDs), "existing_nodes": existingIDs,
		"entry_policy": policyAuditSummary(policy), "entry_applied": applied,
		"output_override": req.OutputOverride, "node_count": len(nodes),
		"plaintext_secret_exported": true,
	}
	if req.OutputOverride {
		details["override_group"] = overrideAuditGroup(req.OverrideGroup)
	}
	s.Audit.Log(r.Context(), "config.export.batch", "batch", res.Filename, "success", details)
	writeJSON(w, http.StatusOK, map[string]any{
		"format": res.Format, "filename": res.Filename, "content_type": res.ContentType,
		"content": res.Content, "warnings": res.Warnings, "entry_applied": applied, "node_count": len(nodes),
	})
}
