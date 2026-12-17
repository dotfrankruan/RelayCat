package server

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"relaycat/internal/auth"
	"relaycat/internal/database"
	"relaycat/internal/model"
	"relaycat/internal/singbox"
	"relaycat/internal/vault"
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := s.Vault.Status(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"app_version":            s.AppVersion,
		"singbox_pinned_version": singbox.PinnedVersion,
		"initialized":            st.Initialized,
		"locked":                 st.Locked,
		"slot_count":             st.SlotCount,
		"vault_format_version":   st.FormatVersion,
		"latest_schema_version":  database.LatestSchemaVersion(),
	})
}

func (s *Server) handleUnlockMethods(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	st := s.Vault.Status(ctx)
	methods, _ := s.Vault.UnlockMethods(ctx)
	caps := s.Vault.Capabilities(ctx)
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized": st.Initialized, "locked": st.Locked, "slots": methods, "capabilities": caps,
	})
}

func (s *Server) sessionPayload(ctx context.Context, csrf string) map[string]any {
	st := s.Vault.Status(ctx)
	settings, err := s.Store.GetSecuritySettings(ctx)
	if err != nil {
		settings = model.SecuritySettings{AutoLockSeconds: model.DefaultAutoLockSeconds}
	}
	return map[string]any{
		"csrf_token": csrf, "vault": st, "auto_lock_seconds": settings.AutoLockSeconds,
		"app_version": s.AppVersion, "singbox_pinned_version": singbox.PinnedVersion,
	}
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password              string `json:"password"`
		Confirm               string `json:"confirm"`
		RegisterSecureEnclave bool   `json:"register_secure_enclave"`
		RegisterYubiKey       bool   `json:"register_yubikey"`
	}
	if err := decodeJSONBody(w, r, &req, maxAuthBody); err != nil {
		s.failDecode(w, err)
		return
	}
	if s.Vault.Initialized() {
		writeErr(w, http.StatusConflict, "already_initialized", "Vault 已经初始化")
		return
	}
	if req.Password != req.Confirm {
		writeErr(w, http.StatusBadRequest, "password_mismatch", "两次输入的密码不一致")
		return
	}
	if err := vault.ValidatePassword(req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	if err := s.Vault.Initialize(r.Context(), req.Password); err != nil {
		if errors.Is(err, vault.ErrAlreadyInitialized) {
			writeErr(w, http.StatusConflict, "already_initialized", "Vault 已经初始化")
			return
		}
		writeErr(w, http.StatusBadRequest, "setup_failed", err.Error())
		return
	}
	s.limiter.Reset()
	s.touch()
	// Optional hardware unlock methods can be registered immediately after the
	// initial password slot is created. Failures (for example no YubiKey touch
	// within the timeout) never invalidate the newly created password slot; they
	// are returned as explicit warnings so the user can retry from Security.
	type hardwareOutcome struct {
		Kind   string `json:"kind"`
		Name   string `json:"name"`
		SlotID string `json:"slot_id"`
		Label  string `json:"label"`
		Notice string `json:"notice,omitempty"`
	}
	hardware := []hardwareOutcome{}
	warnings := []string{}
	register := func(kind, label, display string) {
		hctx, cancel := context.WithTimeout(r.Context(), 55*time.Second)
		defer cancel()
		res, addErr := s.Vault.AddSlot(hctx, kind, label)
		if addErr != nil {
			msg := display + " 注册失败：" + addErr.Error()
			warnings = append(warnings, msg)
			s.Audit.Log(r.Context(), "vault.slot_add", "vault", kind, "failure", map[string]any{"kind": kind, "phase": "setup"})
			return
		}
		hardware = append(hardware, hardwareOutcome{Kind: kind, Name: display, SlotID: res.Slot.ID, Label: res.Slot.Label, Notice: res.Notice})
		s.Audit.Log(r.Context(), "vault.slot_added", "vault", res.Slot.ID, "success", map[string]any{"kind": kind, "label": res.Slot.Label, "phase": "setup"})
	}
	if req.RegisterSecureEnclave {
		register(vault.SlotSecureEnclave, "内置 Secure Enclave", "Secure Enclave")
	}
	if req.RegisterYubiKey {
		register(vault.SlotYubiKey, "YubiKey", "YubiKey")
	}
	if s.Tasks != nil {
		_ = s.Tasks.Load(r.Context())
	}
	token, sess, err := s.sessions.Create()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "session_failed", "无法创建会话")
		return
	}
	s.setSessionCookie(w, r, token)
	s.Audit.Log(r.Context(), "vault.initialized", "vault", "local", "success", map[string]any{"hardware_slots": len(hardware), "hardware_warnings": len(warnings)})
	payload := s.sessionPayload(r.Context(), sess.CSRF)
	payload["created"] = true
	payload["hardware_slots"] = hardware
	payload["hardware_warnings"] = warnings
	writeJSON(w, http.StatusCreated, payload)
}

func (s *Server) handleUnlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Method   string `json:"method"`
		Password string `json:"password"`
		SlotID   string `json:"slot_id"`
		Secret   string `json:"secret"`
	}
	if err := decodeJSONBody(w, r, &req, maxAuthBody); err != nil {
		s.failDecode(w, err)
		return
	}
	if !s.Vault.Initialized() {
		writeErr(w, http.StatusConflict, "not_initialized", "Vault 尚未初始化")
		return
	}
	alreadyUnlocked := s.Vault.IsUnlocked()
	if ok, retry := s.limiter.Allow(); !ok {
		secs := int(math.Ceil(retry.Seconds()))
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "尝试次数过多，请在 "+strconv.Itoa(secs)+" 秒后重试")
		return
	}
	method := strings.TrimSpace(req.Method)
	if method == "" && req.Password != "" {
		method = "password"
	}
	var err error
	switch method {
	case "password":
		if alreadyUnlocked {
			err = s.Vault.VerifyPassword(r.Context(), req.Password)
		} else {
			err = s.Vault.UnlockPassword(r.Context(), req.Password)
		}
	case "slot":
		req.SlotID = strings.TrimSpace(req.SlotID)
		if req.SlotID == "" {
			err = vault.ErrSlotNotFound
		} else if alreadyUnlocked {
			err = s.Vault.VerifySlot(r.Context(), req.SlotID, req.Secret)
		} else {
			err = s.Vault.UnlockSlot(r.Context(), req.SlotID, req.Secret)
		}
	default:
		writeErr(w, http.StatusBadRequest, "invalid_method", "不支持的解锁方式")
		return
	}
	if err != nil {
		s.limiter.Fail()
		s.Audit.Log(r.Context(), "vault.unlock", "vault", "local", "failure", map[string]any{"method": method})
		switch {
		case errors.Is(err, vault.ErrInvalidCredential), errors.Is(err, vault.ErrSlotNotFound):
			writeErr(w, http.StatusUnauthorized, "invalid_credentials", "解锁凭据无效")
		case errors.Is(err, vault.ErrNoPasswordSlot):
			writeErr(w, http.StatusBadRequest, "no_password_slot", "Vault 未注册密码解锁方式，请使用其他解锁方式")
		case errors.Is(err, vault.ErrCorruptSlot):
			writeErr(w, http.StatusBadRequest, "corrupt_slot", "解锁槽位数据损坏或格式不受支持")
		default:
			writeErr(w, http.StatusBadRequest, "unlock_failed", err.Error())
		}
		return
	}
	s.limiter.Reset()
	s.touch()
	if s.Tasks != nil && !alreadyUnlocked {
		if err := s.Tasks.Load(r.Context()); err != nil {
			s.Logger.Warn("load tasks after unlock failed", "error", err.Error())
		}
	}
	token, sess, err := s.sessions.Create()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "session_failed", "无法创建会话")
		return
	}
	s.setSessionCookie(w, r, token)
	s.Audit.Log(r.Context(), "vault.unlocked", "vault", "local", "success", map[string]any{"method": method, "already_unlocked": alreadyUnlocked})
	writeJSON(w, http.StatusOK, s.sessionPayload(r.Context(), sess.CSRF))
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, sess *auth.Session, _ string) {
	writeJSON(w, http.StatusOK, s.sessionPayload(r.Context(), sess.CSRF))
}

func (s *Server) handleLock(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	if s.Tasks != nil && s.Tasks.HasActive() {
		writeErr(w, http.StatusConflict, "tasks_running", "有部署任务正在运行，请等待任务完成后再手动锁定 Vault")
		return
	}
	s.Audit.Log(r.Context(), "vault.locked", "vault", "local", "success", nil)
	s.Vault.Lock()
	s.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"locked": true})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, _ *auth.Session, oldToken string) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
		ConfirmPassword string `json:"confirm_password"`
	}
	if err := decodeJSONBody(w, r, &req, maxAuthBody); err != nil {
		s.failDecode(w, err)
		return
	}
	if req.NewPassword != req.ConfirmPassword {
		writeErr(w, http.StatusBadRequest, "password_mismatch", "两次输入的新密码不一致")
		return
	}
	err := s.Vault.ChangePassword(r.Context(), req.CurrentPassword, req.NewPassword)
	if err != nil {
		s.Audit.Log(r.Context(), "vault.password_change", "vault", "local", "failure", nil)
		switch {
		case errors.Is(err, vault.ErrInvalidCredential):
			writeErr(w, http.StatusBadRequest, "invalid_current_password", "当前密码不正确")
		case errors.Is(err, vault.ErrWeakPassword):
			writeErr(w, http.StatusBadRequest, "weak_password", err.Error())
		case errors.Is(err, vault.ErrNoPasswordSlot):
			writeErr(w, http.StatusConflict, "no_password_slot", "Vault 未注册密码解锁槽位")
		default:
			writeErr(w, http.StatusBadRequest, "change_password_failed", err.Error())
		}
		return
	}
	// Rotate the current session and invalidate every other session.
	s.sessions.Clear()
	s.sessions.Delete(oldToken)
	token, sess, err := s.sessions.Create()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "session_failed", "密码已修改，但无法创建新会话，请重新解锁")
		return
	}
	s.setSessionCookie(w, r, token)
	s.touch()
	s.Audit.Log(r.Context(), "vault.password_changed", "vault", "local", "success", map[string]any{"records_reencrypted": false})
	payload := s.sessionPayload(r.Context(), sess.CSRF)
	payload["changed"] = true
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleListSlots(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	slots, err := s.Vault.ListSlots(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "slots_failed", "无法读取解锁方式")
		return
	}
	if slots == nil {
		slots = []vault.SlotInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"slots": slots})
}

func (s *Server) handleAddSlot(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	var req struct {
		Kind  string `json:"kind"`
		Label string `json:"label"`
	}
	if err := decodeJSONBody(w, r, &req, maxAuthBody); err != nil {
		s.failDecode(w, err)
		return
	}
	switch req.Kind {
	case vault.SlotYubiKey, vault.SlotSecureEnclave, vault.SlotRecovery:
	default:
		writeErr(w, http.StatusBadRequest, "unsupported_slot", "不支持的解锁方式类型")
		return
	}
	if len(strings.TrimSpace(req.Label)) > 128 {
		writeErr(w, http.StatusBadRequest, "label_too_long", "标签过长")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res, err := s.Vault.AddSlot(ctx, req.Kind, req.Label)
	if err != nil {
		s.Audit.Log(r.Context(), "vault.slot_add", "vault", req.Kind, "failure", map[string]any{"kind": req.Kind})
		switch {
		case errors.Is(err, vault.ErrUnsupportedSlot), errors.Is(err, vault.ErrHardwareUnavailable):
			writeErr(w, http.StatusBadRequest, "slot_unavailable", err.Error())
		default:
			writeErr(w, http.StatusBadRequest, "slot_add_failed", err.Error())
		}
		return
	}
	s.Audit.Log(r.Context(), "vault.slot_added", "vault", res.Slot.ID, "success", map[string]any{"kind": req.Kind, "label": res.Slot.Label})
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleRemoveSlot(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	id := r.PathValue("id")
	if err := s.Vault.RemoveSlot(r.Context(), id); err != nil {
		s.Audit.Log(r.Context(), "vault.slot_removed", "vault", id, "failure", nil)
		switch {
		case errors.Is(err, vault.ErrLastSlot):
			writeErr(w, http.StatusConflict, "last_slot", "不能删除最后一个有效解锁方式，否则 Vault 将永久无法解锁")
		case errors.Is(err, vault.ErrSlotNotFound):
			writeErr(w, http.StatusNotFound, "slot_not_found", "解锁方式不存在")
		default:
			writeErr(w, http.StatusBadRequest, "slot_remove_failed", err.Error())
		}
		return
	}
	s.Audit.Log(r.Context(), "vault.slot_removed", "vault", id, "success", nil)
	slots, _ := s.Vault.ListSlots(r.Context())
	if slots == nil {
		slots = []vault.SlotInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": id, "slots": slots})
}

func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	caps := s.Vault.Capabilities(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"capabilities": caps})
}

func (s *Server) handleGetSecurity(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	st, err := s.Store.GetSecuritySettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "settings_failed", "无法读取安全设置")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"auto_lock_seconds": st.AutoLockSeconds, "min_auto_lock_seconds": 60, "max_auto_lock_seconds": 86400,
		"updated_at": st.UpdatedAt,
	})
}

func (s *Server) handlePutSecurity(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	var req struct {
		AutoLockSeconds int `json:"auto_lock_seconds"`
	}
	if err := decodeJSONBody(w, r, &req, maxSmallBody); err != nil {
		s.failDecode(w, err)
		return
	}
	if req.AutoLockSeconds < 60 || req.AutoLockSeconds > 86400 {
		writeErr(w, http.StatusBadRequest, "invalid_timeout", "自动锁定时间必须在 60 到 86400 秒之间")
		return
	}
	st := model.SecuritySettings{AutoLockSeconds: req.AutoLockSeconds}
	if err := s.Store.SaveSecuritySettings(r.Context(), st); err != nil {
		writeErr(w, http.StatusInternalServerError, "settings_failed", "无法保存安全设置")
		return
	}
	s.Audit.Log(r.Context(), "vault.settings_updated", "vault", "local", "success", map[string]any{"auto_lock_seconds": req.AutoLockSeconds})
	s.touch()
	writeJSON(w, http.StatusOK, map[string]any{"auto_lock_seconds": req.AutoLockSeconds})
}
