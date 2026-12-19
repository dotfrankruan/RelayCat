package server

import (
	"errors"
	"net/http"
	"strings"

	"relaycat/internal/auth"
	"relaycat/internal/database"
	"relaycat/internal/export"
	"relaycat/internal/model"
)

func (s *Server) handleListExistingNodes(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	nodes, err := s.Store.ListExistingNodes(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list_failed", "无法读取已有节点列表")
		return
	}
	out := make([]model.ExistingNodeView, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, n.Redacted())
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
}

func (s *Server) handleCreateExistingNode(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	var req struct {
		Name     string `json:"name"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Method   string `json:"method"`
		Password string `json:"password"`
	}
	if err := decodeJSONBody(w, r, &req, maxSmallBody); err != nil {
		s.failDecode(w, err)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Host = strings.TrimSpace(req.Host)
	req.Method = strings.TrimSpace(req.Method)
	if err := export.ValidateExistingNodeInput(req.Name, req.Host, req.Method, req.Password, req.Port); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_existing_node", err.Error())
		return
	}
	id, err := randomHex(16)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", "无法生成节点 ID")
		return
	}
	now := s.now().UTC()
	node := &model.ExistingNode{
		ID: id, Name: req.Name, Host: req.Host, Port: req.Port, Method: req.Method, Password: req.Password,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := s.Store.SaveExistingNode(r.Context(), node); err != nil {
		writeErr(w, http.StatusInternalServerError, "save_failed", "无法保存已有节点")
		return
	}
	s.Audit.Log(r.Context(), "existing_node.created", "existing_node", node.ID, "success", map[string]any{
		"name": node.Name, "method": node.Method, "port": node.Port, "managed": false,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"node": node.Redacted()})
}

func (s *Server) handleDeleteExistingNode(w http.ResponseWriter, r *http.Request, _ *auth.Session, _ string) {
	id := strings.TrimSpace(r.PathValue("id"))
	node, err := s.Store.GetExistingNode(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "existing_node_not_found", "已有节点不存在")
		} else {
			writeErr(w, http.StatusInternalServerError, "load_failed", "无法读取已有节点")
		}
		return
	}
	if err := s.Store.DeleteExistingNode(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "delete_failed", "无法删除已有节点")
		return
	}
	s.Audit.Log(r.Context(), "existing_node.deleted", "existing_node", id, "success", map[string]any{
		"name": node.Name, "method": node.Method, "port": node.Port,
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}
