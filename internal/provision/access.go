package provision

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"relaycat/internal/model"
	"relaycat/internal/ss2022"
)

// GrantAccess creates a unique SIP023 identity and SS2022 PSK for one device
// on one server, deploys and verifies the new config, then commits the
// credential to the Vault. A failed deployment leaves no credential behind.
func (s *Service) GrantAccess(ctx context.Context, deviceID, serverID string, progress func(string)) (map[string]any, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	device, err := s.Store.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, fmt.Errorf("load device: %w", err)
	}
	if device.Status != model.DeviceStatusActive {
		return nil, fmt.Errorf("设备状态为 %q，只有启用中的设备可以授权", device.Status)
	}
	srv, err := s.Store.GetServer(ctx, serverID)
	if err != nil {
		return nil, fmt.Errorf("load server: %w", err)
	}
	if srv.Status != model.ServerStatusReady {
		return nil, fmt.Errorf("服务器状态为 %q，请先完成 sing-box 安装与首次部署", srv.Status)
	}
	creds, devices, err := s.serverCredentials(ctx, srv.ID)
	if err != nil {
		return nil, err
	}
	for _, c := range creds {
		if c.DeviceID == device.ID && (c.State == model.CredentialActive || c.State == model.CredentialPending) {
			return nil, errors.New("该设备已拥有此服务器的访问权限")
		}
	}
	effective := effectiveCredentials(creds, devices)
	now := s.now()
	var cred model.Credential
	for attempt := 0; attempt < 4; attempt++ {
		id, err := newHexID(16)
		if err != nil {
			return nil, err
		}
		userName, err := ss2022.NewUserName(device.ID, id)
		if err != nil {
			return nil, err
		}
		collision := false
		for _, c := range creds {
			if c.UserName == userName {
				collision = true
				break
			}
		}
		if collision {
			continue
		}
		psk, err := ss2022.GenerateKey(srv.Method)
		if err != nil {
			return nil, err
		}
		cred = model.Credential{
			ID: id, DeviceID: device.ID, ServerID: srv.ID, UserName: userName, PSK: psk,
			State: model.CredentialPending, CreatedAt: now, UpdatedAt: now,
		}
		break
	}
	if cred.ID == "" {
		return nil, errors.New("failed to allocate unique user name")
	}
	// Persist as pending first so an unexpected crash leaves no untracked user.
	if err := s.Store.SaveCredential(ctx, &cred); err != nil {
		return nil, err
	}
	desired := append(append([]model.Credential(nil), effective...), cred)
	if progress != nil {
		progress("正在部署并验证设备 " + device.Name + " 的独立 SIP023 用户凭据…")
	}
	dep, err := s.applyRemote(ctx, srv, srv.ServerPSK, desired, progress)
	if err != nil {
		_ = s.Store.DeleteCredential(ctx, cred.ID)
		return nil, err
	}
	cred.State = model.CredentialActive
	cred.UpdatedAt = s.now()
	if err := s.Store.SaveCredential(ctx, &cred); err != nil {
		return nil, err
	}
	version, err := s.recordDeployment(ctx, srv, dep, "为设备 "+device.Name+" 授权")
	if err != nil {
		return nil, err
	}
	s.auditLog(ctx, "credential.granted", "credential", cred.ID, "success", map[string]any{
		"device_id": device.ID, "server_id": srv.ID, "user_name": cred.UserName, "config_version": version,
	})
	return map[string]any{
		"credential_id": cred.ID, "user_name": cred.UserName, "server_id": srv.ID, "device_id": device.ID,
		"config_version": version, "backup_id": dep.Result.BackupID, "proxy_verified": dep.Result.ProxyVerified,
		"firewall_status": dep.Result.FirewallStatus, "firewall_note": dep.Result.FirewallNote,
	}, nil
}

// RevokeCredential removes one credential from the server config. Local state
// changes only after the remote deployment and connectivity verification pass.
func (s *Service) RevokeCredential(ctx context.Context, credentialID string, progress func(string)) (map[string]any, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	cred, err := s.Store.GetCredential(ctx, credentialID)
	if err != nil {
		return nil, fmt.Errorf("load credential: %w", err)
	}
	if cred.State == model.CredentialRevoked {
		return map[string]any{"credential_id": cred.ID, "state": cred.State, "already_revoked": true}, nil
	}
	now := s.now()
	if cred.State == model.CredentialPending {
		cred.State = model.CredentialRevoked
		cred.RevokedAt = &now
		cred.UpdatedAt = now
		if err := s.Store.SaveCredential(ctx, cred); err != nil {
			return nil, err
		}
		return map[string]any{"credential_id": cred.ID, "state": cred.State}, nil
	}
	srv, err := s.Store.GetServer(ctx, cred.ServerID)
	if err != nil {
		return nil, fmt.Errorf("load server: %w", err)
	}
	device, _ := s.Store.GetDevice(ctx, cred.DeviceID)
	creds, devices, err := s.serverCredentials(ctx, srv.ID)
	if err != nil {
		return nil, err
	}
	effective := effectiveCredentials(creds, devices)
	desired := make([]model.Credential, 0, len(effective))
	wasEffective := false
	for _, c := range effective {
		if c.ID == cred.ID {
			wasEffective = true
			continue
		}
		desired = append(desired, c)
	}
	// A disabled device is already absent from the running config: no deploy needed.
	if wasEffective {
		if srv.Status != model.ServerStatusReady {
			return nil, fmt.Errorf("服务器状态为 %q，无法部署撤销后的配置", srv.Status)
		}
		if progress != nil {
			progress("正在从服务器配置中移除用户并验证连通性…")
		}
		dep, err := s.applyRemote(ctx, srv, srv.ServerPSK, desired, progress)
		if err != nil {
			return nil, err
		}
		cred.State = model.CredentialRevoked
		cred.RevokedAt = &now
		cred.UpdatedAt = now
		if err := s.Store.SaveCredential(ctx, cred); err != nil {
			return nil, err
		}
		note := "撤销代理凭据"
		if device != nil {
			note = "撤销设备 " + device.Name + " 的访问凭据"
		}
		version, err := s.recordDeployment(ctx, srv, dep, note)
		if err != nil {
			return nil, err
		}
		s.auditLog(ctx, "credential.revoked", "credential", cred.ID, "success", map[string]any{
			"device_id": cred.DeviceID, "server_id": cred.ServerID, "config_version": version,
		})
		return map[string]any{"credential_id": cred.ID, "state": cred.State, "config_version": version}, nil
	}
	cred.State = model.CredentialRevoked
	cred.RevokedAt = &now
	cred.UpdatedAt = now
	if err := s.Store.SaveCredential(ctx, cred); err != nil {
		return nil, err
	}
	s.auditLog(ctx, "credential.revoked", "credential", cred.ID, "success", map[string]any{
		"device_id": cred.DeviceID, "server_id": cred.ServerID,
	})
	return map[string]any{"credential_id": cred.ID, "state": cred.State}, nil
}

// RotateDeviceKey atomically generates and deploys a new per-device user PSK.
// The old key remains valid if deployment or verification fails (the helper
// rolls back), because local state is only updated after success.
func (s *Service) RotateDeviceKey(ctx context.Context, credentialID string, progress func(string)) (map[string]any, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	cred, err := s.Store.GetCredential(ctx, credentialID)
	if err != nil {
		return nil, fmt.Errorf("load credential: %w", err)
	}
	if cred.State != model.CredentialActive {
		return nil, fmt.Errorf("凭据状态为 %q，不能轮换", cred.State)
	}
	device, err := s.Store.GetDevice(ctx, cred.DeviceID)
	if err != nil {
		return nil, fmt.Errorf("load device: %w", err)
	}
	if device.Status != model.DeviceStatusActive {
		return nil, errors.New("设备已停用，无法轮换密钥；请先启用设备")
	}
	srv, err := s.Store.GetServer(ctx, cred.ServerID)
	if err != nil {
		return nil, fmt.Errorf("load server: %w", err)
	}
	if srv.Status != model.ServerStatusReady {
		return nil, fmt.Errorf("服务器状态为 %q，无法部署轮换后的配置", srv.Status)
	}
	newPSK, err := ss2022.GenerateKey(srv.Method)
	if err != nil {
		return nil, err
	}
	creds, devices, err := s.serverCredentials(ctx, srv.ID)
	if err != nil {
		return nil, err
	}
	effective := effectiveCredentials(creds, devices)
	desired := make([]model.Credential, len(effective))
	found := false
	for i, c := range effective {
		desired[i] = c
		if c.ID == cred.ID {
			desired[i].PSK = newPSK
			found = true
		}
	}
	if !found {
		return nil, errors.New("凭据未在当前生效配置中")
	}
	if progress != nil {
		progress("正在部署并验证新的设备密钥…")
	}
	dep, err := s.applyRemote(ctx, srv, srv.ServerPSK, desired, progress)
	if err != nil {
		return nil, err
	}
	now := s.now()
	cred.PSK = newPSK
	cred.RotatedAt = &now
	cred.UpdatedAt = now
	if err := s.Store.SaveCredential(ctx, cred); err != nil {
		return nil, err
	}
	version, err := s.recordDeployment(ctx, srv, dep, "轮换设备 "+device.Name+" 的密钥")
	if err != nil {
		return nil, err
	}
	s.auditLog(ctx, "credential.key_rotated", "credential", cred.ID, "success", map[string]any{
		"device_id": cred.DeviceID, "server_id": cred.ServerID, "config_version": version,
	})
	return map[string]any{"credential_id": cred.ID, "config_version": version, "backup_id": dep.Result.BackupID}, nil
}

// RotateServerKey rotates the server PSK and every non-revoked user PSK in one
// verified deployment. If anything fails, the helper restores the previous
// configuration and the Vault keeps the old keys, so existing exports keep
// working until a rotation actually succeeds.
func (s *Service) RotateServerKey(ctx context.Context, serverID string, progress func(string)) (map[string]any, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	srv, err := s.Store.GetServer(ctx, serverID)
	if err != nil {
		return nil, fmt.Errorf("load server: %w", err)
	}
	if srv.Status != model.ServerStatusReady {
		return nil, fmt.Errorf("服务器状态为 %q，无法轮换服务器密钥", srv.Status)
	}
	newServerPSK, err := ss2022.GenerateKey(srv.Method)
	if err != nil {
		return nil, err
	}
	creds, devices, err := s.serverCredentials(ctx, srv.ID)
	if err != nil {
		return nil, err
	}
	newByID := map[string]string{}
	rotated := make([]model.Credential, 0, len(creds))
	for _, c := range creds {
		if c.State != model.CredentialActive {
			continue
		}
		psk, err := ss2022.GenerateKey(srv.Method)
		if err != nil {
			return nil, err
		}
		newByID[c.ID] = psk
		nc := c
		nc.PSK = psk
		rotated = append(rotated, nc)
	}
	effective := effectiveCredentials(creds, devices)
	desired := make([]model.Credential, len(effective))
	for i, c := range effective {
		desired[i] = c
		desired[i].PSK = newByID[c.ID]
	}
	if progress != nil {
		progress("正在轮换服务器 PSK 及全部未撤销用户 PSK，并验证代理连通性…")
	}
	dep, err := s.applyRemote(ctx, srv, newServerPSK, desired, progress)
	if err != nil {
		return nil, err
	}
	now := s.now()
	for i := range rotated {
		original, err := s.Store.GetCredential(ctx, rotated[i].ID)
		if err != nil {
			return nil, err
		}
		original.PSK = newByID[original.ID]
		original.RotatedAt = &now
		original.UpdatedAt = now
		if err := s.Store.SaveCredential(ctx, original); err != nil {
			return nil, err
		}
	}
	srv.ServerPSK = newServerPSK
	version, err := s.recordDeployment(ctx, srv, dep, "轮换服务器密钥及全部用户密钥")
	if err != nil {
		return nil, err
	}
	s.auditLog(ctx, "server.key_rotated", "server", srv.ID, "success", map[string]any{
		"rotated_credentials": len(newByID), "config_version": version,
	})
	return map[string]any{
		"server_id": srv.ID, "rotated_credentials": len(newByID), "config_version": version, "backup_id": dep.Result.BackupID,
	}, nil
}

// ChangeDeviceStatus disables, enables or revokes a device. Changes across all
// affected servers are compensated (restored) if any server deployment fails;
// local device state commits only after every server succeeds.
func (s *Service) ChangeDeviceStatus(ctx context.Context, deviceID, action string, progress func(string)) (map[string]any, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	device, err := s.Store.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, fmt.Errorf("load device: %w", err)
	}
	var targetStatus string
	var wantIncluded bool
	switch action {
	case "disable":
		if device.Status != model.DeviceStatusActive {
			return nil, fmt.Errorf("只有启用中的设备可以停用（当前 %q）", device.Status)
		}
		targetStatus, wantIncluded = model.DeviceStatusDisabled, false
	case "enable":
		if device.Status != model.DeviceStatusDisabled {
			return nil, fmt.Errorf("只有已停用的设备可以启用（当前 %q）", device.Status)
		}
		targetStatus, wantIncluded = model.DeviceStatusActive, true
	case "revoke":
		if device.Status == model.DeviceStatusRevoked {
			return map[string]any{"device_id": device.ID, "status": device.Status, "already_revoked": true}, nil
		}
		targetStatus, wantIncluded = model.DeviceStatusRevoked, false
	default:
		return nil, errors.New("invalid device action")
	}

	// Collect all servers where this device holds an active/pending credential.
	allCreds, err := s.Store.ListCredentials(ctx)
	if err != nil {
		return nil, err
	}
	serverSet := map[string]bool{}
	for _, c := range allCreds {
		if c.DeviceID == device.ID && (c.State == model.CredentialActive || c.State == model.CredentialPending) {
			serverSet[c.ServerID] = true
		}
	}
	serverIDs := make([]string, 0, len(serverSet))
	for id := range serverSet {
		serverIDs = append(serverIDs, id)
	}
	sort.Strings(serverIDs)

	type change struct {
		srv    *model.Server
		before []model.Credential
		after  []model.Credential
		dep    deployment
	}
	var applied []change
	compensate := func() error {
		var errs []string
		for i := len(applied) - 1; i >= 0; i-- {
			ch := applied[i]
			if _, err := s.applyRemote(ctx, ch.srv, ch.srv.ServerPSK, ch.before, nil); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", ch.srv.Name, err))
			}
		}
		if len(errs) > 0 {
			return fmt.Errorf("补偿部署失败（请立即检查相关服务器）：%v", errs)
		}
		return nil
	}
	for _, sid := range serverIDs {
		srv, err := s.Store.GetServer(ctx, sid)
		if err != nil {
			return nil, fmt.Errorf("load server: %w", err)
		}
		creds, devices, err := s.serverCredentials(ctx, sid)
		if err != nil {
			return nil, err
		}
		before := effectiveCredentials(creds, devices)
		after := make([]model.Credential, 0, len(creds))
		for _, c := range creds {
			if c.State != model.CredentialActive {
				continue
			}
			d, ok := devices[c.DeviceID]
			included := ok && d.Status == model.DeviceStatusActive
			if c.DeviceID == device.ID {
				included = wantIncluded
			}
			if included {
				after = append(after, c)
			}
		}
		if sameCredentialSet(before, after) {
			continue
		}
		if srv.Status != model.ServerStatusReady {
			return nil, fmt.Errorf("服务器 %s 当前状态为 %q，无法部署设备状态变更；未修改任何状态", srv.Name, srv.Status)
		}
		if progress != nil {
			progress("正在更新服务器 " + srv.Name + " 的授权用户并验证连通性…")
		}
		dep, err := s.applyRemote(ctx, srv, srv.ServerPSK, after, progress)
		if err != nil {
			if cerr := compensate(); cerr != nil {
				return nil, fmt.Errorf("%w；%v", err, cerr)
			}
			return nil, err
		}
		applied = append(applied, change{srv: srv, before: before, after: after, dep: dep})
	}

	// All remote changes succeeded; commit local state.
	now := s.now()
	revokedCount := 0
	if action == "revoke" {
		device.Status = model.DeviceStatusRevoked
		// Mark every non-revoked credential of this device revoked.
		for _, c := range allCreds {
			if c.DeviceID != device.ID || c.State == model.CredentialRevoked {
				continue
			}
			c.State = model.CredentialRevoked
			c.RevokedAt = &now
			c.UpdatedAt = now
			if err := s.Store.SaveCredential(ctx, &c); err != nil {
				return nil, err
			}
			revokedCount++
		}
	} else {
		device.Status = targetStatus
	}
	device.UpdatedAt = now
	if err := s.Store.SaveDevice(ctx, device); err != nil {
		return nil, err
	}
	note := map[string]string{"disable": "停用设备", "enable": "启用设备", "revoke": "撤销设备"}[action] + " " + device.Name
	versions := map[string]int{}
	for _, ch := range applied {
		v, err := s.recordDeployment(ctx, ch.srv, ch.dep, note)
		if err != nil {
			return nil, err
		}
		versions[ch.srv.ID] = v
	}
	auditAction := map[string]string{"disable": "device.disabled", "enable": "device.enabled", "revoke": "device.revoked"}[action]
	s.auditLog(ctx, auditAction, "device", device.ID, "success", map[string]any{
		"servers_updated": len(applied), "credentials_revoked": revokedCount,
	})
	return map[string]any{
		"device_id": device.ID, "status": device.Status, "servers_updated": len(applied),
		"credentials_revoked": revokedCount, "config_versions": versions,
	}, nil
}

var _ = time.Second
