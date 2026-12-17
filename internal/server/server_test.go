package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"relaycat/internal/audit"
	"relaycat/internal/auth"
	"relaycat/internal/crypto"
	"relaycat/internal/database"
	"relaycat/internal/export"
	"relaycat/internal/model"
	"relaycat/internal/protocol"
	"relaycat/internal/provision"
	"relaycat/internal/remote"
	"relaycat/internal/singbox"
	"relaycat/internal/ss2022"
	"relaycat/internal/store"
	"relaycat/internal/tasks"
	"relaycat/internal/vault"
)

const testVaultPassword = "correct horse battery staple"

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type noopRemote struct{}

func (noopRemote) Call(ctx context.Context, srv *model.Server, op string, params any) (json.RawMessage, error) {
	return nil, &remote.Error{Code: protocol.ErrServiceFailed, Message: "remote not available in HTTP unit test"}
}

type testEnv struct {
	t      *testing.T
	srv    *Server
	clock  *testClock
	db     *database.DB
	store  *store.Store
	vault  *vault.Manager
	audit  *audit.Logger
	tasks  *tasks.Manager
	client *testClient
}

type testClient struct {
	env    *testEnv
	cookie *http.Cookie
	csrf   string
}

func fastKDF() crypto.KDFParams {
	return crypto.KDFParams{Algorithm: crypto.KDFAlgorithmArgon2id, Time: 1, MemoryKiB: 64, Threads: 1, KeyLen: 32}
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()
	db, err := database.OpenMemory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	clock := &testClock{now: time.Unix(1_800_000_000, 0).UTC()}
	v, err := vault.NewManagerWithOptions(ctx, db, vault.Options{KDFParams: fastKDF, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db, v)
	al := audit.New(db)
	al.Now = clock.Now
	tm := tasks.NewManager(st, al, 2)
	tm.Start()
	t.Cleanup(tm.Stop)
	prov := &provision.Service{Store: st, Remote: noopRemote{}, Audit: al, Now: clock.Now}
	srv, err := New(Deps{
		Vault: v, Store: st, Audit: al, Tasks: tm, Provision: prov,
		AllowedHosts: LoopbackAllowedHosts("127.0.0.1", 8787), AppVersion: "test", Now: clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.RegisterTaskRunners(); err != nil {
		t.Fatal(err)
	}
	env := &testEnv{t: t, srv: srv, clock: clock, db: db, store: st, vault: v, audit: al, tasks: tm}
	env.client = &testClient{env: env}
	return env
}

type reqOpts struct {
	host     string
	origin   *string
	cookie   *http.Cookie
	csrf     string
	noOrigin bool
	ct       string
}

func strPtr(s string) *string { return &s }

func (e *testEnv) do(client *testClient, method, path string, body any, opts reqOpts) *httptest.ResponseRecorder {
	e.t.Helper()
	var reader *bytes.Reader
	if body != nil {
		switch b := body.(type) {
		case string:
			reader = bytes.NewReader([]byte(b))
		case []byte:
			reader = bytes.NewReader(b)
		default:
			raw, err := json.Marshal(body)
			if err != nil {
				e.t.Fatal(err)
			}
			reader = bytes.NewReader(raw)
		}
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, "http://127.0.0.1:8787"+path, reader)
	req.Host = "127.0.0.1:8787"
	if opts.host != "" {
		req.Host = opts.host
	}
	if opts.ct != "" {
		req.Header.Set("Content-Type", opts.ct)
	} else if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && method != http.MethodHead {
		if opts.origin != nil {
			if *opts.origin != "" {
				req.Header.Set("Origin", *opts.origin)
			}
		} else if !opts.noOrigin {
			req.Header.Set("Origin", "http://127.0.0.1:8787")
		}
	}
	var cookie *http.Cookie
	if opts.cookie != nil {
		cookie = opts.cookie
	} else if client != nil {
		cookie = client.cookie
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	csrf := opts.csrf
	if csrf == "" && client != nil && opts.csrf == "" {
		csrf = client.csrf
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) setup(password string) map[string]any {
	e.t.Helper()
	rec := e.do(e.client, http.MethodPost, "/api/vault/setup", map[string]any{"password": password, "confirm": password}, reqOpts{})
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("setup status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			e.client.cookie = c
		}
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	e.client.csrf, _ = out["csrf_token"].(string)
	return out
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("invalid JSON response (status %d): %v\n%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func errCode(m map[string]any) string {
	e, _ := m["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

func TestHostOriginAndSecurityHeaders(t *testing.T) {
	e := newTestEnv(t)
	// Valid host and health/status.
	rec := e.do(nil, http.MethodGet, "/api/status", nil, reqOpts{})
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := decodeMap(t, rec)
	if body["initialized"] != false || body["locked"] != true {
		t.Fatalf("fresh status = %+v", body)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "script-src 'self'", "frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("CSP missing %q: %q", want, csp)
		}
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("missing security headers")
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("cache/CORS headers wrong")
	}
	// Host header / DNS rebinding protection.
	for _, host := range []string{"evil.example", "attacker.example:8787", "127.0.0.1:8787.evil.com", "127.0.0.1:9999", "192.168.1.10:8787"} {
		rec = e.do(nil, http.MethodGet, "/api/status", nil, reqOpts{host: host})
		if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_host" {
			t.Fatalf("Host %q status=%d body=%s", host, rec.Code, rec.Body.String())
		}
	}
	for _, host := range []string{"localhost:8787", "[::1]:8787", "127.0.0.1:8787"} {
		rec = e.do(nil, http.MethodGet, "/api/status", nil, reqOpts{host: host})
		if rec.Code != 200 {
			t.Fatalf("loopback Host %q rejected: %d", host, rec.Code)
		}
	}
	// Origin validation: missing, null, evil, wrong port rejected before setup.
	for _, origin := range []string{"", "null", "http://evil.example", "http://127.0.0.1:9999", "https://127.0.0.1:8787", "http://127.0.0.1:8787/path", "http://user@127.0.0.1:8787"} {
		rec = e.do(nil, http.MethodPost, "/api/vault/setup", map[string]any{"password": testVaultPassword, "confirm": testVaultPassword}, reqOpts{origin: strPtr(origin), noOrigin: origin == ""})
		if rec.Code != http.StatusForbidden || errCode(decodeMap(t, rec)) != "invalid_origin" {
			t.Fatalf("Origin %q status=%d body=%s", origin, rec.Code, rec.Body.String())
		}
	}
	// Cross-site fetch metadata is rejected even for GET.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/status", nil)
	req.Host = "127.0.0.1:8787"
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rr := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("cross-site fetch status=%d", rr.Code)
	}
	// OPTIONS preflight rejected; no CORS support.
	rec = e.do(nil, http.MethodOptions, "/api/status", nil, reqOpts{})
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("OPTIONS status=%d", rec.Code)
	}
}

func TestVaultSetupUnlockLockAndCookieSecurity(t *testing.T) {
	e := newTestEnv(t)
	// Protected API is rejected with 423 while uninitialized/locked.
	rec := e.do(e.client, http.MethodGet, "/api/servers", nil, reqOpts{})
	if rec.Code != http.StatusLocked || errCode(decodeMap(t, rec)) != "vault_locked" {
		t.Fatalf("locked servers status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Mismatch and weak password rejected.
	rec = e.do(e.client, http.MethodPost, "/api/vault/setup", map[string]any{"password": testVaultPassword, "confirm": "different password value"}, reqOpts{})
	if rec.Code != 400 {
		t.Fatalf("mismatch setup status=%d", rec.Code)
	}
	rec = e.do(e.client, http.MethodPost, "/api/vault/setup", map[string]any{"password": "short", "confirm": "short"}, reqOpts{})
	if rec.Code != 400 {
		t.Fatalf("weak setup status=%d", rec.Code)
	}
	rec = e.do(e.client, http.MethodPost, "/api/vault/setup", map[string]any{"password": testVaultPassword, "confirm": testVaultPassword, "extra": true}, reqOpts{})
	if rec.Code != 400 {
		t.Fatalf("unknown field accepted: %d", rec.Code)
	}

	out := e.setup(testVaultPassword)
	if out["csrf_token"] == "" || out["csrf_token"] == nil {
		t.Fatal("setup did not return csrf token")
	}
	c := e.client.cookie
	if c == nil || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || len(c.Value) < 40 {
		t.Fatalf("session cookie insecure: %+v", c)
	}
	if strings.Contains(rec.Body.String(), testVaultPassword) {
		t.Fatal("setup response echoed password")
	}
	// Setup twice rejected.
	rec = e.do(e.client, http.MethodPost, "/api/vault/setup", map[string]any{"password": testVaultPassword, "confirm": testVaultPassword}, reqOpts{})
	if rec.Code != http.StatusConflict {
		t.Fatalf("second setup status=%d", rec.Code)
	}
	// Session endpoint works with cookie; response does not expose secrets.
	rec = e.do(e.client, http.MethodGet, "/api/session", nil, reqOpts{})
	if rec.Code != 200 {
		t.Fatalf("session status=%d body=%s", rec.Code, rec.Body.String())
	}
	sess := decodeMap(t, rec)
	if sess["csrf_token"] != e.client.csrf {
		t.Fatal("csrf token mismatch")
	}

	// Missing/wrong CSRF rejected on mutation.
	rec = e.do(e.client, http.MethodPost, "/api/devices", map[string]any{"name": "Laptop", "type": "laptop"}, reqOpts{csrf: "wrong"})
	if rec.Code != http.StatusForbidden || errCode(decodeMap(t, rec)) != "csrf_invalid" {
		t.Fatalf("bad csrf status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Wrong CSRF explicitly empty on a fresh client with cookie.
	c2 := &testClient{env: e, cookie: e.client.cookie}
	rec = e.do(c2, http.MethodPost, "/api/devices", map[string]any{"name": "Laptop", "type": "laptop"}, reqOpts{csrf: ""})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing csrf status=%d", rec.Code)
	}
	// Valid creation.
	rec = e.do(e.client, http.MethodPost, "/api/devices", map[string]any{"name": "Laptop", "type": "laptop", "notes": "main"}, reqOpts{})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create device status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Lock clears session and all protected APIs return 423.
	oldCookie := e.client.cookie
	oldCSRF := e.client.csrf
	rec = e.do(e.client, http.MethodPost, "/api/vault/lock", map[string]any{}, reqOpts{})
	if rec.Code != 200 {
		t.Fatalf("lock status=%d body=%s", rec.Code, rec.Body.String())
	}
	foundExpired := false
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == auth.SessionCookieName && ck.MaxAge < 0 {
			foundExpired = true
		}
	}
	if !foundExpired {
		t.Fatal("lock did not clear session cookie")
	}
	rec = e.do(e.client, http.MethodGet, "/api/overview", nil, reqOpts{cookie: oldCookie})
	if rec.Code != http.StatusLocked || errCode(decodeMap(t, rec)) != "vault_locked" {
		t.Fatalf("locked overview status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = e.do(e.client, http.MethodPost, "/api/devices", map[string]any{"name": "X", "type": "other"}, reqOpts{cookie: oldCookie, csrf: oldCSRF})
	if rec.Code != http.StatusLocked {
		t.Fatalf("locked mutation status=%d", rec.Code)
	}

	// Unlock with wrong password fails; right password issues new session.
	rec = e.do(nil, http.MethodPost, "/api/vault/unlock", map[string]any{"password": "wrong password value"}, reqOpts{})
	if rec.Code != http.StatusUnauthorized || errCode(decodeMap(t, rec)) != "invalid_credentials" {
		t.Fatalf("wrong unlock status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = e.do(nil, http.MethodPost, "/api/vault/unlock", map[string]any{"password": testVaultPassword}, reqOpts{})
	if rec.Code != 200 {
		t.Fatalf("unlock status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == auth.SessionCookieName {
			e.client.cookie = ck
		}
	}
	var unlockOut map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &unlockOut)
	e.client.csrf, _ = unlockOut["csrf_token"].(string)
	// Old session must remain invalid after lock.
	rec = e.do(c2, http.MethodGet, "/api/devices", nil, reqOpts{cookie: oldCookie})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("old session after lock status=%d", rec.Code)
	}
	// New session works and device persisted encrypted.
	rec = e.do(e.client, http.MethodGet, "/api/devices", nil, reqOpts{})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Laptop") {
		t.Fatalf("devices after unlock status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestUnlockRateLimitAndRecoveryAfterBlock(t *testing.T) {
	e := newTestEnv(t)
	e.setup(testVaultPassword)
	rec := e.do(e.client, http.MethodPost, "/api/vault/lock", map[string]any{}, reqOpts{})
	if rec.Code != 200 {
		t.Fatalf("lock: %d", rec.Code)
	}
	for i := 0; i < 5; i++ {
		rec = e.do(nil, http.MethodPost, "/api/vault/unlock", map[string]any{"password": fmt.Sprintf("wrong password attempt %d", i)}, reqOpts{})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status=%d", i, rec.Code)
		}
	}
	// 6th attempt is blocked even with the correct password.
	rec = e.do(nil, http.MethodPost, "/api/vault/unlock", map[string]any{"password": testVaultPassword}, reqOpts{})
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("rate limit status=%d retry=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	e.clock.Advance(31 * time.Second)
	rec = e.do(nil, http.MethodPost, "/api/vault/unlock", map[string]any{"password": testVaultPassword}, reqOpts{})
	if rec.Code != 200 {
		t.Fatalf("unlock after block expiry status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestBodyLimitsAndInputValidation(t *testing.T) {
	e := newTestEnv(t)
	e.setup(testVaultPassword)
	// Oversized unlock body -> 413.
	big := `{"password":"` + strings.Repeat("a", maxAuthBody+100) + `"}`
	rec := e.do(nil, http.MethodPost, "/api/vault/unlock", big, reqOpts{})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Wrong content type.
	rec = e.do(e.client, http.MethodPost, "/api/devices", `{"name":"x","type":"other"}`, reqOpts{ct: "text/plain"})
	if rec.Code != 400 {
		t.Fatalf("text/plain accepted: %d", rec.Code)
	}
	// Invalid device fields.
	rec = e.do(e.client, http.MethodPost, "/api/devices", map[string]any{"name": "", "type": "other"}, reqOpts{})
	if rec.Code != 400 {
		t.Fatalf("empty device name accepted: %d", rec.Code)
	}
	rec = e.do(e.client, http.MethodPost, "/api/devices", map[string]any{"name": "X", "type": "toaster"}, reqOpts{})
	if rec.Code != 400 {
		t.Fatalf("bad device type accepted: %d", rec.Code)
	}
	// Server registration validations happen before any probe/SSH.
	rec = e.do(e.client, http.MethodPost, "/api/servers/register", map[string]any{
		"name": "s", "probe_id": "x", "method": ss2022.MethodAES128, "proxy_port": 18443,
		"host_key_fingerprint": "SHA256:x", "confirm_host_key": false, "confirm_sudo": true,
	}, reqOpts{})
	if rec.Code != 400 {
		t.Fatalf("unconfirmed host key accepted: %d", rec.Code)
	}
	rec = e.do(e.client, http.MethodPost, "/api/servers/register", map[string]any{
		"name": "s", "probe_id": "x", "method": ss2022.MethodAES128, "proxy_port": 18443,
		"host_key_fingerprint": "SHA256:x", "confirm_host_key": true, "confirm_sudo": false,
	}, reqOpts{})
	if rec.Code != 400 {
		t.Fatalf("unconfirmed sudo accepted: %d", rec.Code)
	}
	// Invalid server probe parameters never touch network.
	rec = e.do(e.client, http.MethodPost, "/api/servers/probe", map[string]any{"host": "127.0.0.1;id", "port": 22, "username": "root"}, reqOpts{})
	if rec.Code != 400 {
		t.Fatalf("host injection accepted: %d", rec.Code)
	}
}

func TestExportEndpointConfirmScopeAndSecrets(t *testing.T) {
	e := newTestEnv(t)
	e.setup(testVaultPassword)
	ctx := context.Background()
	now := e.clock.Now().UTC()
	// Create device through API.
	rec := e.do(e.client, http.MethodPost, "/api/devices", map[string]any{"name": "MacBook", "type": "laptop", "notes": ""}, reqOpts{})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create device: %d %s", rec.Code, rec.Body.String())
	}
	devOut := decodeMap(t, rec)["device"].(map[string]any)
	devID := devOut["id"].(string)

	srvPSK, _ := ss2022.GenerateKey(ss2022.MethodAES128)
	userPSK, _ := ss2022.GenerateKey(ss2022.MethodAES128)
	srvID := strings.Repeat("a", 32)
	srv := &model.Server{
		ID: srvID, Name: "Tokyo, Exit", Host: "203.0.113.10", PublicHost: "proxy.example.test", Port: 2200,
		HostKey: "ssh-ed25519 AAAA", HostKeyFingerprint: "SHA256:x", RelaycatUser: "relaycat",
		Method: ss2022.MethodAES128, ProxyPort: 18443, ServerPSK: srvPSK, Status: model.ServerStatusReady,
		SingBoxVersion: singbox.PinnedVersion, ServiceStatus: "active", ConfigVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
	if err := e.store.SaveServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	srv2ID := strings.Repeat("b", 32)
	srv2PSK, _ := ss2022.GenerateKey(ss2022.MethodAES128)
	user2PSK, _ := ss2022.GenerateKey(ss2022.MethodAES128)
	srv2 := &model.Server{
		ID: srv2ID, Name: "Osaka", Host: "203.0.113.11", PublicHost: "", Port: 2200,
		HostKey: "ssh-ed25519 AAAA", HostKeyFingerprint: "SHA256:x", RelaycatUser: "relaycat",
		Method: ss2022.MethodAES128, ProxyPort: 18444, ServerPSK: srv2PSK, Status: model.ServerStatusReady,
		SingBoxVersion: singbox.PinnedVersion, ServiceStatus: "active", ConfigVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
	if err := e.store.SaveServer(ctx, srv2); err != nil {
		t.Fatal(err)
	}
	cred1 := &model.Credential{ID: strings.Repeat("1", 32), DeviceID: devID, ServerID: srvID, UserName: "dmacbo_111111", PSK: userPSK, State: model.CredentialActive, CreatedAt: now, UpdatedAt: now}
	cred2 := &model.Credential{ID: strings.Repeat("2", 32), DeviceID: devID, ServerID: srv2ID, UserName: "dmacbo_222222", PSK: user2PSK, State: model.CredentialActive, CreatedAt: now, UpdatedAt: now}
	_ = e.store.SaveCredential(ctx, cred1)
	_ = e.store.SaveCredential(ctx, cred2)

	exportReq := func(over map[string]any) *httptest.ResponseRecorder {
		body := map[string]any{
			"device_id": devID, "format": "mihomo", "server_ids": []string{srvID, srv2ID},
			"entry_policy": map[string]string{srv2ID: srvID}, "confirm": "EXPORT",
		}
		for k, v := range over {
			if v == nil {
				delete(body, k)
			} else {
				body[k] = v
			}
		}
		return e.do(e.client, http.MethodPost, "/api/exports", body, reqOpts{})
	}
	// Confirmation required.
	rec = exportReq(map[string]any{"confirm": "yes"})
	if rec.Code != 400 || errCode(decodeMap(t, rec)) != "confirmation_required" {
		t.Fatalf("unconfirmed export: %d %s", rec.Code, rec.Body.String())
	}
	// Valid export.
	rec = exportReq(nil)
	if rec.Code != 200 {
		t.Fatalf("export status=%d body=%s", rec.Code, rec.Body.String())
	}
	out := decodeMap(t, rec)
	content, _ := out["content"].(string)
	if !strings.Contains(content, userPSK) || !strings.Contains(content, user2PSK) || !strings.Contains(content, "proxy.example.test") {
		t.Fatalf("export content missing credentials/host:\n%s", content)
	}
	if !strings.Contains(content, "dialer-proxy") || !strings.Contains(content, "Tokyo Exit") {
		t.Fatalf("entry policy not applied:\n%s", content)
	}
	if strings.Contains(content, "203.0.113.11") == false {
		t.Fatal("second node missing")
	}
	// Audit log records export without leaking PSKs.
	auditRows, _ := e.audit.List(ctx, 50, 0)
	auditJSON, _ := json.Marshal(auditRows)
	if !strings.Contains(string(auditJSON), "config.export") {
		t.Fatal("export not audited")
	}
	if strings.Contains(string(auditJSON), srvPSK) || strings.Contains(string(auditJSON), userPSK) || strings.Contains(string(auditJSON), user2PSK) {
		t.Fatal("audit log leaked export secrets")
	}
	// Scope: server without an active grant for the device is refused.
	srv3 := *srv2
	srv3.ID = strings.Repeat("e", 32)
	srv3.Name = "Unauthorized"
	_ = e.store.SaveServer(ctx, &srv3)
	rec = exportReq(map[string]any{"server_ids": []string{srv3.ID}, "entry_policy": map[string]string{}})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unauthorized server export status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Invalid entry policy: self reference.
	rec = exportReq(map[string]any{"entry_policy": map[string]string{srvID: srvID}})
	if rec.Code != 400 {
		t.Fatalf("self entry policy accepted: %d", rec.Code)
	}
	// Invalid entry policy: entry not selected.
	rec = exportReq(map[string]any{"server_ids": []string{srv2ID}, "entry_policy": map[string]string{srv2ID: srvID}})
	if rec.Code != 400 {
		t.Fatalf("entry outside selection accepted: %d", rec.Code)
	}
	// Empty server list rejected (never default-export all nodes).
	rec = exportReq(map[string]any{"server_ids": []string{}, "entry_policy": map[string]string{}})
	if rec.Code != 400 {
		t.Fatalf("empty server list accepted: %d", rec.Code)
	}
	// SIP002 export parse.
	rec = exportReq(map[string]any{"format": "sip002", "server_ids": []string{srvID}, "entry_policy": map[string]string{}})
	if rec.Code != 200 {
		t.Fatalf("sip002 export status=%d body=%s", rec.Code, rec.Body.String())
	}
	uri := strings.TrimSpace(decodeMap(t, rec)["content"].(string))
	parsed, err := export.ParseSSURI(uri)
	if err != nil || parsed.Encoding != "sip022" || parsed.Method != ss2022.MethodAES128 {
		t.Fatalf("exported SIP022 URI invalid: %+v, %v", parsed, err)
	}
	// Disabled device cannot export.
	dev, _ := e.store.GetDevice(ctx, devID)
	dev.Status = model.DeviceStatusDisabled
	_ = e.store.SaveDevice(ctx, dev)
	rec = exportReq(map[string]any{"entry_policy": map[string]string{}})
	if rec.Code != http.StatusConflict {
		t.Fatalf("disabled device export status=%d", rec.Code)
	}
	// Invalid format.
	rec = exportReq(map[string]any{"format": "subconverter"})
	if rec.Code != 400 {
		t.Fatalf("invalid format accepted: %d", rec.Code)
	}
}

func TestChangePasswordAndSlotAPIs(t *testing.T) {
	e := newTestEnv(t)
	e.setup(testVaultPassword)
	ctx := context.Background()
	if err := e.vault.SealJSON(ctx, "server", "rec1", map[string]string{"secret": "value"}); err != nil {
		t.Fatal(err)
	}
	rowBefore, _ := e.db.GetRecord(ctx, "server", "rec1")
	oldCookie, oldCSRF := e.client.cookie, e.client.csrf

	rec := e.do(e.client, http.MethodPost, "/api/vault/change-password", map[string]any{
		"current_password": "wrong current password", "new_password": "new vault passphrase 2", "confirm_password": "new vault passphrase 2",
	}, reqOpts{})
	if rec.Code != 400 {
		t.Fatalf("wrong current password status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = e.do(e.client, http.MethodPost, "/api/vault/change-password", map[string]any{
		"current_password": testVaultPassword, "new_password": "new vault passphrase 2", "confirm_password": "new vault passphrase 2",
	}, reqOpts{})
	if rec.Code != 200 {
		t.Fatalf("change password status=%d body=%s", rec.Code, rec.Body.String())
	}
	out := decodeMap(t, rec)
	newCSRF, _ := out["csrf_token"].(string)
	if newCSRF == "" || newCSRF == oldCSRF {
		t.Fatal("password change did not rotate CSRF/session")
	}
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == auth.SessionCookieName {
			e.client.cookie = ck
		}
	}
	e.client.csrf = newCSRF
	rowAfter, _ := e.db.GetRecord(ctx, "server", "rec1")
	if !bytes.Equal(rowBefore.Ciphertext, rowAfter.Ciphertext) {
		t.Fatal("business record re-encrypted during password change")
	}
	// Old session invalid, new session works.
	rec = e.do(e.client, http.MethodGet, "/api/session", nil, reqOpts{cookie: oldCookie, csrf: ""})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("old session after password change status=%d", rec.Code)
	}
	rec = e.do(e.client, http.MethodGet, "/api/session", nil, reqOpts{})
	if rec.Code != 200 {
		t.Fatalf("new session after password change status=%d", rec.Code)
	}

	// Add recovery slot; one-time code returned once.
	rec = e.do(e.client, http.MethodPost, "/api/vault/slots", map[string]any{"kind": "recovery", "label": "Offline code"}, reqOpts{})
	if rec.Code != http.StatusCreated {
		t.Fatalf("add recovery slot status=%d body=%s", rec.Code, rec.Body.String())
	}
	out = decodeMap(t, rec)
	code, _ := out["one_time_secret"].(string)
	slotObj := out["slot"].(map[string]any)
	if !strings.HasPrefix(code, "RC1-") || slotObj["id"] == "" {
		t.Fatalf("bad recovery slot response: %+v", out)
	}
	// Password slot attempt rejected.
	rec = e.do(e.client, http.MethodPost, "/api/vault/slots", map[string]any{"kind": "password", "label": "x"}, reqOpts{})
	if rec.Code != 400 {
		t.Fatalf("adding password slot via API accepted: %d", rec.Code)
	}
	// Slots list never contains wrapped material or the code.
	rec = e.do(e.client, http.MethodGet, "/api/vault/slots", nil, reqOpts{})
	if rec.Code != 200 || strings.Contains(rec.Body.String(), code) || strings.Contains(rec.Body.String(), "wrapped") {
		t.Fatalf("slots list leaks or failed: %d %s", rec.Code, rec.Body.String())
	}
	slotsOut := decodeMap(t, rec)["slots"].([]any)
	var passwordSlotID, recoverySlotID string
	for _, raw := range slotsOut {
		sm := raw.(map[string]any)
		if sm["kind"] == "password" {
			passwordSlotID = sm["id"].(string)
		}
		if sm["kind"] == "recovery" {
			recoverySlotID = sm["id"].(string)
		}
	}
	if passwordSlotID == "" || recoverySlotID == "" {
		t.Fatalf("missing slots: %s", rec.Body.String())
	}
	// Capabilities endpoint reports hardware truthfully with reasons.
	rec = e.do(e.client, http.MethodGet, "/api/vault/capabilities", nil, reqOpts{})
	if rec.Code != 200 {
		t.Fatalf("capabilities status=%d", rec.Code)
	}
	caps := decodeMap(t, rec)["capabilities"].([]any)
	foundSE := false
	for _, c := range caps {
		cm := c.(map[string]any)
		if cm["kind"] == "secure_enclave" {
			foundSE = true
			if cm["available"] == false && cm["reason"] == "" {
				t.Fatal("unavailable Secure Enclave has no reason")
			}
		}
	}
	if !foundSE {
		t.Fatal("secure_enclave capability missing")
	}

	// Delete recovery slot, then test last-slot protection by trying to delete password slot via a second recovery slot setup.
	rec = e.do(e.client, http.MethodDelete, "/api/vault/slots/"+recoverySlotID, nil, reqOpts{})
	if rec.Code != 200 {
		t.Fatalf("remove recovery slot status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = e.do(e.client, http.MethodDelete, "/api/vault/slots/"+passwordSlotID, nil, reqOpts{})
	if rec.Code != http.StatusConflict || errCode(decodeMap(t, rec)) != "last_slot" {
		t.Fatalf("last slot removal status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Recovery unlock via API: add a new recovery slot, lock, unlock with code.
	rec = e.do(e.client, http.MethodPost, "/api/vault/slots", map[string]any{"kind": "recovery", "label": "Recovery 2"}, reqOpts{})
	if rec.Code != http.StatusCreated {
		t.Fatalf("add second recovery status=%d", rec.Code)
	}
	out = decodeMap(t, rec)
	code2 := out["one_time_secret"].(string)
	slot2 := out["slot"].(map[string]any)["id"].(string)
	rec = e.do(e.client, http.MethodPost, "/api/vault/lock", map[string]any{}, reqOpts{})
	if rec.Code != 200 {
		t.Fatal("lock failed")
	}
	rec = e.do(nil, http.MethodPost, "/api/vault/unlock", map[string]any{"method": "slot", "slot_id": slot2, "secret": "RC1-WRONG"}, reqOpts{})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong recovery code status=%d body=%s", rec.Code, rec.Body.String())
	}
	// One failed attempt happened; limiter allows up to 5.
	rec = e.do(nil, http.MethodPost, "/api/vault/unlock", map[string]any{"method": "slot", "slot_id": slot2, "secret": code2}, reqOpts{})
	if rec.Code != 200 {
		t.Fatalf("recovery unlock status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSetupCanRegisterHardwareSlot(t *testing.T) {
	e := newTestEnv(t)
	// Capability probe is public before initialization.
	rec := e.do(nil, http.MethodGet, "/api/vault/unlock-methods", nil, reqOpts{})
	if rec.Code != 200 {
		t.Fatalf("unlock-methods status=%d", rec.Code)
	}
	methods := decodeMap(t, rec)
	seAvailable := false
	for _, raw := range methods["capabilities"].([]any) {
		cm := raw.(map[string]any)
		if cm["kind"] == "secure_enclave" && cm["available"] == true {
			seAvailable = true
		}
	}
	rec = e.do(nil, http.MethodPost, "/api/vault/setup", map[string]any{
		"password": testVaultPassword, "confirm": testVaultPassword,
		"register_secure_enclave": true, "register_yubikey": false,
	}, reqOpts{})
	if rec.Code != http.StatusCreated {
		t.Fatalf("setup with hardware status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == auth.SessionCookieName {
			e.client.cookie = ck
		}
	}
	out := decodeMap(t, rec)
	e.client.csrf, _ = out["csrf_token"].(string)
	slotsAdded, _ := out["hardware_slots"].([]any)
	warnings, _ := out["hardware_warnings"].([]any)
	if seAvailable {
		if len(slotsAdded) != 1 || len(warnings) != 0 {
			t.Fatalf("expected Secure Enclave slot: added=%v warnings=%v", slotsAdded, warnings)
		}
		slot := slotsAdded[0].(map[string]any)
		if slot["kind"] != "secure_enclave" || slot["slot_id"] == "" {
			t.Fatalf("unexpected hardware slot: %+v", slot)
		}
		// Lock and confirm the new slot is exposed as an unlock method.
		rec = e.do(e.client, http.MethodPost, "/api/vault/lock", map[string]any{}, reqOpts{})
		if rec.Code != 200 {
			t.Fatalf("lock status=%d", rec.Code)
		}
		rec = e.do(nil, http.MethodGet, "/api/vault/unlock-methods", nil, reqOpts{})
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), slot["slot_id"].(string)) {
			t.Fatalf("hardware slot missing from unlock methods: %d %s", rec.Code, rec.Body.String())
		}
		if os.Getenv("RELAYCAT_TEST_SE_UNLOCK") == "1" {
			// Interactive hardware unlock requires approving the Touch ID /
			// macOS login-password prompt, so it is opt-in for live testing.
			rec = e.do(nil, http.MethodPost, "/api/vault/unlock", map[string]any{"method": "slot", "slot_id": slot["slot_id"]}, reqOpts{})
			if rec.Code != 200 {
				t.Fatalf("hardware unlock status=%d body=%s", rec.Code, rec.Body.String())
			}
			if !e.vault.IsUnlocked() {
				t.Fatal("vault not unlocked by Secure Enclave slot")
			}
		} else {
			// Automated tests avoid the interactive prompt; unlock with the
			// password slot to verify the vault remains usable.
			rec = e.do(nil, http.MethodPost, "/api/vault/unlock", map[string]any{"method": "password", "password": testVaultPassword}, reqOpts{})
			if rec.Code != 200 {
				t.Fatalf("password unlock after hardware setup status=%d body=%s", rec.Code, rec.Body.String())
			}
		}
	} else {
		if len(slotsAdded) != 0 || len(warnings) != 1 {
			t.Fatalf("unavailable Secure Enclave should yield explicit warning: added=%v warnings=%v", slotsAdded, warnings)
		}
		// Password slot still works after optional hardware registration failure.
		rec = e.do(e.client, http.MethodGet, "/api/session", nil, reqOpts{})
		if rec.Code != 200 {
			t.Fatalf("session after setup with hardware warning status=%d", rec.Code)
		}
	}
}

func TestAutoLockAndSettingsAPI(t *testing.T) {
	e := newTestEnv(t)
	e.setup(testVaultPassword)
	// Update auto-lock setting to 120 seconds.
	rec := e.do(e.client, http.MethodPut, "/api/settings/security", map[string]any{"auto_lock_seconds": 120}, reqOpts{})
	if rec.Code != 200 {
		t.Fatalf("settings update status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = e.do(e.client, http.MethodPut, "/api/settings/security", map[string]any{"auto_lock_seconds": 5}, reqOpts{})
	if rec.Code != 400 {
		t.Fatalf("too-short auto-lock accepted: %d", rec.Code)
	}
	oldCookie := e.client.cookie
	// No lock before timeout.
	e.clock.Advance(100 * time.Second)
	e.srv.autoLockOnce(context.Background())
	if !e.vault.IsUnlocked() {
		t.Fatal("vault auto-locked before timeout")
	}
	// Lock at timeout.
	e.clock.Advance(30 * time.Second)
	e.srv.autoLockOnce(context.Background())
	if e.vault.IsUnlocked() {
		t.Fatal("vault not auto-locked after idle timeout")
	}
	rec = e.do(e.client, http.MethodGet, "/api/overview", nil, reqOpts{cookie: oldCookie})
	if rec.Code != http.StatusLocked {
		t.Fatalf("auto-locked protected API status=%d", rec.Code)
	}
	rows, _ := e.audit.List(context.Background(), 50, 0)
	raw, _ := json.Marshal(rows)
	if !strings.Contains(string(raw), "vault.auto_locked") {
		t.Fatal("auto-lock not audited")
	}
}
