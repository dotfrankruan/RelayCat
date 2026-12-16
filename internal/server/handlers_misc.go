package server

import (
	"net/http"
	"strconv"

	"relaycat/internal/auth"
	"relaycat/internal/model"
)

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	servers, _ := s.Store.ListServers(r.Context())
	devices, _ := s.Store.ListDevices(r.Context())
	creds, _ := s.Store.ListCredentials(r.Context())
	ready := 0
	for _, srv := range servers {
		if srv.Status == model.ServerStatusReady {
			ready++
		}
	}
	devActive := 0
	devMap := map[string]*model.Device{}
	for i := range devices {
		d := devices[i]
		devMap[d.ID] = &d
		if d.Status == model.DeviceStatusActive {
			devActive++
		}
	}
	activeCreds := 0
	revokedCreds := 0
	for _, c := range creds {
		switch effectiveState(c, devMap[c.DeviceID]) {
		case "active":
			activeCreds++
		case "revoked":
			revokedCreds++
		}
	}
	var recentTasks []model.TaskInfo
	if s.Tasks != nil {
		recentTasks = s.Tasks.List(5)
		if recentTasks == nil {
			recentTasks = []model.TaskInfo{}
		}
	}
	recentAudit, _ := s.Audit.List(r.Context(), 8, 0)
	if recentAudit == nil {
		recentAudit = nil
	}
	st := s.Vault.Status(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"counts": map[string]any{
			"servers": len(servers), "servers_ready": ready, "devices": len(devices),
			"devices_active": devActive, "credentials_active": activeCreds, "credentials_revoked": revokedCreds,
		},
		"vault":          st,
		"recent_tasks":   recentTasks,
		"recent_audit":   recentAudit,
		"app_version":    s.AppVersion,
		"pinned_version": "1.14.9",
	})
}

func parseLimit(r *http.Request, def, max int) int {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	limit := parseLimit(r, 200, 500)
	out := []model.TaskInfo{}
	if s.Tasks != nil {
		out = s.Tasks.List(limit)
		if out == nil {
			out = []model.TaskInfo{}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": out, "active": s.Tasks != nil && s.Tasks.HasActive()})
}

func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	if s.Tasks == nil {
		writeErr(w, http.StatusNotFound, "task_not_found", "任务不存在")
		return
	}
	t, ok := s.Tasks.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task_not_found", "任务不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task": t})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	limit := parseLimit(r, 200, 500)
	beforeID := 0
	if raw := r.URL.Query().Get("before_id"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			beforeID = n
		}
	}
	rows, err := s.Audit.List(r.Context(), limit, beforeID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "audit_failed", "无法读取审计日志")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": rows})
}
