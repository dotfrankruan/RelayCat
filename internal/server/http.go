// Package server exposes RelayCat's loopback-only HTTP Dashboard and JSON API.
// It enforces Host/Origin validation, CSRF tokens, HttpOnly SameSite=Strict
// cookies, strict CSP, vault-lock gating, request limits and idle auto-lock.
package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"relaycat/internal/audit"
	"relaycat/internal/auth"
	"relaycat/internal/export"
	"relaycat/internal/model"
	"relaycat/internal/provision"
	"relaycat/internal/store"
	"relaycat/internal/tasks"
	"relaycat/internal/vault"
	"relaycat/internal/web"
)

const (
	maxAuthBody   = 8 << 10
	maxSmallBody  = 32 << 10
	maxNormalBody = 128 << 10
	maxExportBody = 256 << 10
)

// Deps are the collaborators of the HTTP server.
type Deps struct {
	Vault            *vault.Manager
	Store            *store.Store
	Audit            *audit.Logger
	Tasks            *tasks.Manager
	Provision        *provision.Service
	AllowedHosts     []string
	AppVersion       string
	Now              func() time.Time
	Logger           *slog.Logger
	ResolveIPVersion func(ctx context.Context, host string) string
}

// Server is the RelayCat Dashboard HTTP server.
type Server struct {
	Vault      *vault.Manager
	Store      *store.Store
	Audit      *audit.Logger
	Tasks      *tasks.Manager
	Provision  *provision.Service
	AppVersion string
	Logger     *slog.Logger

	allowedHosts     map[string]struct{}
	sessions         *auth.SessionStore
	limiter          *auth.UnlockLimiter
	static           http.Handler
	now              func() time.Time
	resolveIPVersion func(ctx context.Context, host string) string

	probesMu sync.Mutex
	probes   map[string]*pendingProbe

	lastActivity atomic.Int64
}

type authedHandler func(w http.ResponseWriter, r *http.Request, sess *auth.Session, token string)

// New creates the server and wires lock hooks.
func New(deps Deps) (*Server, error) {
	if deps.Vault == nil || deps.Store == nil || deps.Audit == nil || deps.Provision == nil {
		return nil, errors.New("server dependencies incomplete")
	}
	if len(deps.AllowedHosts) == 0 {
		return nil, errors.New("allowed hosts must be configured")
	}
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	resolveIPVersion := deps.ResolveIPVersion
	if resolveIPVersion == nil {
		resolveIPVersion = export.DetectIPVersion
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := &Server{
		Vault: deps.Vault, Store: deps.Store, Audit: deps.Audit, Tasks: deps.Tasks, Provision: deps.Provision,
		AppVersion: deps.AppVersion, Logger: logger,
		allowedHosts: map[string]struct{}{}, sessions: auth.NewSessionStore(now),
		limiter: auth.NewUnlockLimiter(now), static: web.Handler(), now: now, resolveIPVersion: resolveIPVersion,
		probes: map[string]*pendingProbe{},
	}
	for _, h := range deps.AllowedHosts {
		s.allowedHosts[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	s.Vault.OnLock(func() {
		s.sessions.Clear()
		s.lastActivity.Store(0)
	})
	if s.Tasks != nil {
		s.Tasks.SetOnActivity(func() { s.touch() })
	}
	return s, nil
}

// LoopbackAllowedHosts returns the Host/Origin allowlist for a loopback-only
// listener. It accepts canonical loopback names plus the exact configured host.
func LoopbackAllowedHosts(host string, port int) []string {
	hosts := map[string]struct{}{}
	add := func(h string) {
		hosts[strings.ToLower(net.JoinHostPort(h, fmt.Sprintf("%d", port)))] = struct{}{}
	}
	add(host)
	add("127.0.0.1")
	add("localhost")
	add("::1")
	if port == 80 {
		for _, h := range []string{"127.0.0.1", "localhost", "[::1]"} {
			hosts[h] = struct{}{}
		}
	}
	out := make([]string, 0, len(hosts))
	for h := range hosts {
		out = append(out, h)
	}
	return out
}

// Handler returns the fully wrapped HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/vault/unlock-methods", s.handleUnlockMethods)
	mux.HandleFunc("POST /api/vault/setup", s.handleSetup)
	mux.HandleFunc("POST /api/vault/unlock", s.handleUnlock)

	mux.HandleFunc("GET /api/session", s.protected(s.handleSession))
	mux.HandleFunc("POST /api/vault/lock", s.protected(s.handleLock))
	mux.HandleFunc("POST /api/vault/change-password", s.protected(s.handleChangePassword))
	mux.HandleFunc("GET /api/vault/slots", s.protected(s.handleListSlots))
	mux.HandleFunc("POST /api/vault/slots", s.protected(s.handleAddSlot))
	mux.HandleFunc("DELETE /api/vault/slots/{id}", s.protected(s.handleRemoveSlot))
	mux.HandleFunc("GET /api/vault/capabilities", s.protected(s.handleCapabilities))
	mux.HandleFunc("GET /api/settings/security", s.protected(s.handleGetSecurity))
	mux.HandleFunc("PUT /api/settings/security", s.protected(s.handlePutSecurity))

	mux.HandleFunc("GET /api/overview", s.protected(s.handleOverview))
	mux.HandleFunc("POST /api/servers/probe", s.protected(s.handleProbe))
	mux.HandleFunc("POST /api/servers/register", s.protected(s.handleRegisterServer))
	mux.HandleFunc("GET /api/servers", s.protected(s.handleListServers))
	mux.HandleFunc("GET /api/servers/{id}", s.protected(s.handleGetServer))
	mux.HandleFunc("PATCH /api/servers/{id}", s.protected(s.handleRenameServer))
	mux.HandleFunc("POST /api/servers/{id}/install", s.protected(s.handleInstallServer))
	mux.HandleFunc("POST /api/servers/{id}/apply", s.protected(s.handleApplyServer))
	mux.HandleFunc("POST /api/servers/{id}/refresh", s.protected(s.handleRefreshServer))
	mux.HandleFunc("POST /api/servers/{id}/service", s.protected(s.handleServiceAction))
	mux.HandleFunc("POST /api/servers/{id}/rotate-server-key", s.protected(s.handleRotateServerKey))

	mux.HandleFunc("GET /api/devices", s.protected(s.handleListDevices))
	mux.HandleFunc("POST /api/devices", s.protected(s.handleCreateDevice))
	mux.HandleFunc("PATCH /api/devices/{id}", s.protected(s.handleUpdateDevice))
	mux.HandleFunc("POST /api/devices/{id}/status", s.protected(s.handleDeviceStatus))
	mux.HandleFunc("POST /api/devices/{id}/revoke", s.protected(s.handleDeviceRevoke))

	mux.HandleFunc("GET /api/credentials", s.protected(s.handleListCredentials))
	mux.HandleFunc("POST /api/credentials", s.protected(s.handleGrantAccess))
	mux.HandleFunc("POST /api/credentials/{id}/rotate", s.protected(s.handleRotateCredential))
	mux.HandleFunc("DELETE /api/credentials/{id}", s.protected(s.handleRevokeCredential))

	mux.HandleFunc("GET /api/existing-nodes", s.protected(s.handleListExistingNodes))
	mux.HandleFunc("POST /api/existing-nodes", s.protected(s.handleCreateExistingNode))
	mux.HandleFunc("DELETE /api/existing-nodes/{id}", s.protected(s.handleDeleteExistingNode))

	mux.HandleFunc("POST /api/exports", s.protected(s.handleExport))
	mux.HandleFunc("POST /api/exports/batch", s.protected(s.handleBatchExport))

	mux.HandleFunc("GET /api/tasks", s.protected(s.handleListTasks))
	mux.HandleFunc("GET /api/tasks/{id}", s.protected(s.handleGetTask))
	mux.HandleFunc("GET /api/audit", s.protected(s.handleListAudit))

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "not_found", "API endpoint not found")
	})
	mux.Handle("/", s.static)
	return s.secure(mux)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.now()
		rec := &statusRecorder{ResponseWriter: w}
		setSecurityHeaders(rec)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			rec.Header().Set("Cache-Control", "no-store")
		}
		defer func() {
			if rv := recover(); rv != nil {
				s.Logger.Error("http handler panic", "panic", fmt.Sprint(rv), "stack", string(debug.Stack()))
				if rec.status == 0 {
					writeErr(rec, http.StatusInternalServerError, "internal_error", "internal error")
				}
			}
			s.Logger.Info("http request", "method", r.Method, "path", r.URL.Path, "status", rec.status, "duration_ms", s.now().Sub(start).Milliseconds())
		}()

		host := strings.ToLower(strings.TrimSpace(r.Host))
		if _, ok := s.allowedHosts[host]; !ok {
			writeErr(rec, http.StatusBadRequest, "invalid_host", "Host header is not allowed; RelayCat only accepts loopback hosts")
			return
		}
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
			writeErr(rec, http.StatusForbidden, "cross_site_blocked", "cross-site requests are not allowed")
			return
		}
		if r.Method == http.MethodOptions {
			writeErr(rec, http.StatusMethodNotAllowed, "method_not_allowed", "CORS preflight is not supported")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !s.allowedOrigin(r.Header.Get("Origin")) {
				writeErr(rec, http.StatusForbidden, "invalid_origin", "Origin header is missing or not allowed")
				return
			}
		}
		next.ServeHTTP(rec, r)
	})
}

func (s *Server) allowedOrigin(origin string) bool {
	if origin == "" || origin == "null" || len(origin) > 256 {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	_, ok := s.allowedHosts[strings.ToLower(u.Host)]
	return ok
}

// protected gates an API handler on an unlocked Vault, valid session and
// (for mutating methods) the per-session CSRF token.
func (s *Server) protected(h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.Vault.IsUnlocked() {
			writeErr(w, http.StatusLocked, "vault_locked", "Vault 已锁定，请先解锁")
			return
		}
		cookie, err := r.Cookie(auth.SessionCookieName)
		if err != nil || cookie.Value == "" {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "未登录或会话已失效")
			return
		}
		sess, ok := s.sessions.Lookup(cookie.Value)
		if !ok {
			s.clearSessionCookie(w, r)
			writeErr(w, http.StatusUnauthorized, "unauthorized", "未登录或会话已失效")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			provided := r.Header.Get("X-CSRF-Token")
			if len(provided) == 0 || subtle.ConstantTimeCompare([]byte(provided), []byte(sess.CSRF)) != 1 {
				writeErr(w, http.StatusForbidden, "csrf_invalid", "CSRF 校验失败")
				return
			}
		}
		s.touch()
		h(w, r, sess, cookie.Value)
	}
}

func (s *Server) touch() { s.lastActivity.Store(s.now().UnixNano()) }

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: auth.SessionCookieName, Value: token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(auth.SessionAbsoluteTTL.Seconds()),
		Secure: r.TLS != nil,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: auth.SessionCookieName, Value: "", Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1, Secure: r.TLS != nil,
	})
}

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorEnvelope{Error: errorBody{Code: code, Message: message}})
}

var errBodyTooLarge = errors.New("request body too large")

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return errors.New("Content-Type must be application/json")
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil || mt != "application/json" {
		return errors.New("Content-Type must be application/json")
	}
	body := http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return errBodyTooLarge
		}
		if errors.Is(err, io.EOF) {
			return errors.New("empty request body")
		}
		return fmt.Errorf("invalid JSON: %v", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("unexpected trailing JSON data")
		}
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return errBodyTooLarge
		}
		return errors.New("unexpected trailing data")
	}
	return nil
}

func (s *Server) failDecode(w http.ResponseWriter, err error) {
	if errors.Is(err, errBodyTooLarge) {
		writeErr(w, http.StatusRequestEntityTooLarge, "body_too_large", "请求体过大")
		return
	}
	writeErr(w, http.StatusBadRequest, "invalid_request", "请求格式无效："+err.Error())
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// StartBackground runs idle auto-lock checks until ctx is canceled.
func (s *Server) StartBackground(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.autoLockOnce(ctx)
			}
		}
	}()
}

func (s *Server) autoLockOnce(ctx context.Context) {
	if !s.Vault.IsUnlocked() {
		return
	}
	if s.Tasks != nil && s.Tasks.ActiveCount() > 0 {
		s.touch()
		return
	}
	st, err := s.Store.GetSecuritySettings(ctx)
	if err != nil {
		return
	}
	last := s.lastActivity.Load()
	if last == 0 {
		s.touch()
		return
	}
	idle := s.now().UnixNano() - last
	if idle >= int64(st.AutoLockSeconds)*int64(time.Second) {
		s.Audit.Log(ctx, "vault.auto_locked", "vault", "local", "success", map[string]any{"idle_seconds": st.AutoLockSeconds})
		s.Vault.Lock()
	}
}

// RegisterTaskRunners binds task types to provision operations.
func (s *Server) RegisterTaskRunners() error {
	if s.Tasks == nil || s.Provision == nil {
		return errors.New("tasks or provision service missing")
	}
	p := s.Provision
	s.Tasks.Register(tasks.TypeBootstrapServer, func(ctx context.Context, t *model.TaskInfo, set func(string)) (map[string]any, error) {
		return p.BootstrapServer(ctx, t.ServerID, set)
	})
	s.Tasks.Register(tasks.TypeInstallSingBox, func(ctx context.Context, t *model.TaskInfo, set func(string)) (map[string]any, error) {
		return p.InstallSingBox(ctx, t.ServerID, set)
	})
	s.Tasks.Register(tasks.TypeApplyConfig, func(ctx context.Context, t *model.TaskInfo, set func(string)) (map[string]any, error) {
		return p.ApplyCurrentConfig(ctx, t.ServerID, set)
	})
	s.Tasks.Register(tasks.TypeServiceAction, func(ctx context.Context, t *model.TaskInfo, set func(string)) (map[string]any, error) {
		return p.ServiceAction(ctx, t.ServerID, t.Action, set)
	})
	s.Tasks.Register(tasks.TypeGrantAccess, func(ctx context.Context, t *model.TaskInfo, set func(string)) (map[string]any, error) {
		return p.GrantAccess(ctx, t.DeviceID, t.ServerID, set)
	})
	s.Tasks.Register(tasks.TypeRevokeCredential, func(ctx context.Context, t *model.TaskInfo, set func(string)) (map[string]any, error) {
		return p.RevokeCredential(ctx, t.CredentialID, set)
	})
	s.Tasks.Register(tasks.TypeRotateDeviceKey, func(ctx context.Context, t *model.TaskInfo, set func(string)) (map[string]any, error) {
		return p.RotateDeviceKey(ctx, t.CredentialID, set)
	})
	s.Tasks.Register(tasks.TypeRotateServerKey, func(ctx context.Context, t *model.TaskInfo, set func(string)) (map[string]any, error) {
		return p.RotateServerKey(ctx, t.ServerID, set)
	})
	s.Tasks.Register(tasks.TypeDeviceDisable, func(ctx context.Context, t *model.TaskInfo, set func(string)) (map[string]any, error) {
		return p.ChangeDeviceStatus(ctx, t.DeviceID, "disable", set)
	})
	s.Tasks.Register(tasks.TypeDeviceEnable, func(ctx context.Context, t *model.TaskInfo, set func(string)) (map[string]any, error) {
		return p.ChangeDeviceStatus(ctx, t.DeviceID, "enable", set)
	})
	s.Tasks.Register(tasks.TypeDeviceRevoke, func(ctx context.Context, t *model.TaskInfo, set func(string)) (map[string]any, error) {
		return p.ChangeDeviceStatus(ctx, t.DeviceID, "revoke", set)
	})
	return nil
}
