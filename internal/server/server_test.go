package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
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

	"gopkg.in/yaml.v3"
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
		ResolveIPVersion: func(_ context.Context, host string) string {
			host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
			if ip := net.ParseIP(host); ip != nil {
				if ip.To4() != nil {
					return export.IPVersionIPv4
				}
				return export.IPVersionIPv6
			}
			if host == "osaka.example.test" {
				return export.IPVersionIPv4
			}
			return export.IPVersionDual
		},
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

type exportFixture struct {
	devID, dev2ID            string
	srvID, srv2ID            string
	srv1PSK, srv2PSK         string
	dev1Srv1PSK, dev1Srv2PSK string
	dev2Srv1PSK, dev2Srv2PSK string
}

func seedExportFixtures(t *testing.T, e *testEnv) exportFixture {
	t.Helper()
	ctx := context.Background()
	now := e.clock.Now().UTC()
	rec := e.do(e.client, http.MethodPost, "/api/devices", map[string]any{"name": "MacBook", "type": "laptop", "notes": ""}, reqOpts{})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create device: %d %s", rec.Code, rec.Body.String())
	}
	var fx exportFixture
	fx.devID = decodeMap(t, rec)["device"].(map[string]any)["id"].(string)
	rec = e.do(e.client, http.MethodPost, "/api/devices", map[string]any{"name": "iPhone", "type": "phone", "notes": ""}, reqOpts{})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create device 2: %d %s", rec.Code, rec.Body.String())
	}
	fx.dev2ID = decodeMap(t, rec)["device"].(map[string]any)["id"].(string)

	fx.srv1PSK, _ = ss2022.GenerateKey(ss2022.MethodAES128)
	fx.srv2PSK, _ = ss2022.GenerateKey(ss2022.MethodAES128)
	fx.dev1Srv1PSK, _ = ss2022.GenerateKey(ss2022.MethodAES128)
	fx.dev1Srv2PSK, _ = ss2022.GenerateKey(ss2022.MethodAES128)
	fx.dev2Srv1PSK, _ = ss2022.GenerateKey(ss2022.MethodAES128)
	fx.dev2Srv2PSK, _ = ss2022.GenerateKey(ss2022.MethodAES128)
	fx.srvID = strings.Repeat("a", 32)
	fx.srv2ID = strings.Repeat("b", 32)
	srv1 := &model.Server{
		ID: fx.srvID, Name: "Tokyo, Exit", Host: "203.0.113.10", PublicHost: "tokyo.example.test", Port: 2200,
		HostKey: "ssh-ed25519 AAAA", HostKeyFingerprint: "SHA256:x", RelaycatUser: "relaycat",
		Method: ss2022.MethodAES128, ProxyPort: 18443, ServerPSK: fx.srv1PSK, Status: model.ServerStatusReady,
		SingBoxVersion: singbox.PinnedVersion, ServiceStatus: "active", ConfigVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
	srv2 := &model.Server{
		ID: fx.srv2ID, Name: "Osaka", Host: "203.0.113.11", PublicHost: "", Port: 2200,
		HostKey: "ssh-ed25519 AAAA", HostKeyFingerprint: "SHA256:x", RelaycatUser: "relaycat",
		Method: ss2022.MethodAES128, ProxyPort: 18444, ServerPSK: fx.srv2PSK, Status: model.ServerStatusReady,
		SingBoxVersion: singbox.PinnedVersion, ServiceStatus: "active", ConfigVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
	_ = e.store.SaveServer(ctx, srv1)
	_ = e.store.SaveServer(ctx, srv2)
	creds := []*model.Credential{
		{ID: strings.Repeat("1", 32), DeviceID: fx.devID, ServerID: fx.srvID, UserName: "dmacbo_111111", PSK: fx.dev1Srv1PSK, State: model.CredentialActive, CreatedAt: now, UpdatedAt: now},
		{ID: strings.Repeat("2", 32), DeviceID: fx.devID, ServerID: fx.srv2ID, UserName: "dmacbo_222222", PSK: fx.dev1Srv2PSK, State: model.CredentialActive, CreatedAt: now, UpdatedAt: now},
		{ID: strings.Repeat("3", 32), DeviceID: fx.dev2ID, ServerID: fx.srvID, UserName: "diphone_333333", PSK: fx.dev2Srv1PSK, State: model.CredentialActive, CreatedAt: now, UpdatedAt: now},
		{ID: strings.Repeat("4", 32), DeviceID: fx.dev2ID, ServerID: fx.srv2ID, UserName: "diphone_444444", PSK: fx.dev2Srv2PSK, State: model.CredentialActive, CreatedAt: now, UpdatedAt: now},
	}
	for _, c := range creds {
		if err := e.store.SaveCredential(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	return fx
}

func (fx exportFixture) allSecrets() []string {
	return []string{fx.srv1PSK, fx.srv2PSK, fx.dev1Srv1PSK, fx.dev1Srv2PSK, fx.dev2Srv1PSK, fx.dev2Srv2PSK}
}

type parsedExportProxy struct {
	Name        string `yaml:"name"`
	Type        string `yaml:"type"`
	Server      string `yaml:"server"`
	Port        int    `yaml:"port"`
	Cipher      string `yaml:"cipher"`
	Password    string `yaml:"password"`
	IPVersion   string `yaml:"ip-version"`
	UDP         bool   `yaml:"udp"`
	DialerProxy string `yaml:"dialer-proxy"`
}

type parsedExportGroup struct {
	Name          string   `yaml:"name"`
	Type          string   `yaml:"type"`
	IncludeAll    bool     `yaml:"include-all"`
	ExcludeFilter string   `yaml:"exclude-filter"`
	Proxies       []string `yaml:"proxies"`
}

type parsedMihomoExport struct {
	DNS struct {
		Enable       bool     `yaml:"enable"`
		IPv6         bool     `yaml:"ipv6"`
		EnhancedMode string   `yaml:"enhanced-mode"`
		FakeIPRange  string   `yaml:"fake-ip-range"`
		FakeIPFilter []string `yaml:"fake-ip-filter"`
	} `yaml:"dns"`
	Proxies     []parsedExportProxy `yaml:"proxies"`
	ProxyGroups []parsedExportGroup `yaml:"proxy-groups"`
}

func parseMihomoExport(t *testing.T, content string) parsedMihomoExport {
	t.Helper()
	var cfg parsedMihomoExport
	if err := yaml.Unmarshal([]byte(content), &cfg); err != nil {
		t.Fatalf("exported YAML invalid: %v\n%s", err, content)
	}
	return cfg
}

type parsedOverrideExport struct {
	ProxiesPlus []parsedExportProxy `yaml:"proxies+"`
	GroupsPlus  []parsedExportGroup `yaml:"proxy-groups+"`
	GroupsStar  struct {
		Where struct {
			Name string `yaml:"name"`
		} `yaml:"where"`
		Set struct {
			PlusProxies []string `yaml:"+proxies"`
		} `yaml:"set"`
	} `yaml:"proxy-groups*"`
	DNS struct {
		FakeIPFilterPlus []string `yaml:"fake-ip-filter+"`
	} `yaml:"dns"`
}

func parseOverrideExport(t *testing.T, content string) parsedOverrideExport {
	t.Helper()
	const prefix = "[YAML]\n"
	if !strings.HasPrefix(content, prefix) {
		t.Fatalf("override export must start with [YAML]: %q", content[:min(len(content), 40)])
	}
	var cfg parsedOverrideExport
	if err := yaml.Unmarshal([]byte(strings.TrimPrefix(content, prefix)), &cfg); err != nil {
		t.Fatalf("override YAML invalid: %v\n%s", err, content)
	}
	return cfg
}

func createExistingNode(t *testing.T, e *testEnv, name, host, method, password string, port int) map[string]any {
	t.Helper()
	rec := e.do(e.client, http.MethodPost, "/api/existing-nodes", map[string]any{
		"name": name, "host": host, "port": port, "method": method, "password": password,
	}, reqOpts{})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create existing node %q: %d %s", name, rec.Code, rec.Body.String())
	}
	out := decodeMap(t, rec)
	return out["node"].(map[string]any)
}

func TestExportEndpointConfirmScopeSecretsAndTransit(t *testing.T) {
	e := newTestEnv(t)
	e.setup(testVaultPassword)
	ctx := context.Background()
	fx := seedExportFixtures(t, e)

	policy := func(mode, name string, landing, entries []string) map[string]any {
		body := map[string]any{"enabled": true, "name": name, "mode": mode, "landing_server_ids": landing}
		if entries != nil {
			body["entry_server_ids"] = entries
		}
		return body
	}
	exportReq := func(over map[string]any) *httptest.ResponseRecorder {
		body := map[string]any{
			"device_id": fx.devID, "format": "mihomo", "server_ids": []string{fx.srvID, fx.srv2ID},
			"entry_policy": map[string]any{"enabled": false}, "confirm": "EXPORT",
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

	rec := exportReq(map[string]any{"confirm": "yes"})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "confirmation_required" {
		t.Fatalf("unconfirmed export: %d %s", rec.Code, rec.Body.String())
	}

	// Disabled policy ignores unused fields and emits DNS + auto ip-version.
	rec = exportReq(map[string]any{"entry_policy": map[string]any{"enabled": false, "mode": "bogus", "name": "DIRECT", "landing_server_ids": []string{"missing"}}})
	if rec.Code != http.StatusOK {
		t.Fatalf("disabled policy export status=%d body=%s", rec.Code, rec.Body.String())
	}
	out := decodeMap(t, rec)
	if out["entry_applied"] != false {
		t.Fatalf("disabled policy entry_applied = %v", out["entry_applied"])
	}
	disabledCfg := parseMihomoExport(t, out["content"].(string))
	if !disabledCfg.DNS.Enable || !disabledCfg.DNS.IPv6 || disabledCfg.DNS.EnhancedMode != "fake-ip" || disabledCfg.DNS.FakeIPRange != "198.18.0.1/16" {
		t.Fatalf("DNS fake-ip block wrong: %+v", disabledCfg.DNS)
	}
	foundHost := false
	for _, f := range disabledCfg.DNS.FakeIPFilter {
		if f == "tokyo.example.test" {
			foundHost = true
		}
		if f == "203.0.113.11" || f == "203.0.113.10" {
			t.Fatalf("IP literal should not be in fake-ip-filter: %v", disabledCfg.DNS.FakeIPFilter)
		}
	}
	if !foundHost {
		t.Fatalf("fake-ip-filter missing proxy hostname: %v", disabledCfg.DNS.FakeIPFilter)
	}
	if len(disabledCfg.Proxies) != 2 || disabledCfg.Proxies[0].IPVersion != "dual" || disabledCfg.Proxies[1].IPVersion != "ipv4" {
		t.Fatalf("proxy ip-version wrong: %+v", disabledCfg.Proxies)
	}
	if len(disabledCfg.ProxyGroups) != 1 || disabledCfg.ProxyGroups[0].Name != "RelayCat" {
		t.Fatalf("unexpected groups without policy: %+v", disabledCfg.ProxyGroups)
	}
	for _, p := range disabledCfg.Proxies {
		if p.DialerProxy != "" {
			t.Fatalf("unexpected dialer-proxy without policy: %+v", p)
		}
	}

	// Selected entry mode.
	rec = exportReq(map[string]any{"entry_policy": policy("selected", "Transit", []string{fx.srv2ID}, []string{fx.srvID})})
	if rec.Code != http.StatusOK {
		t.Fatalf("selected export status=%d body=%s", rec.Code, rec.Body.String())
	}
	out = decodeMap(t, rec)
	if out["entry_applied"] != true {
		t.Fatalf("selected entry_applied = %v", out["entry_applied"])
	}
	selCfg := parseMihomoExport(t, out["content"].(string))
	if len(selCfg.Proxies) != 2 {
		t.Fatalf("proxies = %+v", selCfg.Proxies)
	}
	if selCfg.Proxies[0].Name != "Tokyo Exit" || selCfg.Proxies[0].Server != "tokyo.example.test" || selCfg.Proxies[0].Password != fx.srv1PSK+":"+fx.dev1Srv1PSK || selCfg.Proxies[0].DialerProxy != "" {
		t.Fatalf("proxy 0 = %+v", selCfg.Proxies[0])
	}
	if selCfg.Proxies[1].Name != "Osaka" || selCfg.Proxies[1].Server != "203.0.113.11" || selCfg.Proxies[1].Password != fx.srv2PSK+":"+fx.dev1Srv2PSK || selCfg.Proxies[1].DialerProxy != "Transit" {
		t.Fatalf("proxy 1 = %+v", selCfg.Proxies[1])
	}
	if len(selCfg.ProxyGroups) != 2 {
		t.Fatalf("proxy groups = %+v", selCfg.ProxyGroups)
	}
	transit := selCfg.ProxyGroups[0]
	if transit.Name != "Transit" || transit.Type != "select" || transit.IncludeAll || transit.ExcludeFilter != "" || strings.Join(transit.Proxies, ",") != "Tokyo Exit,DIRECT" {
		t.Fatalf("selected transit group = %+v", transit)
	}
	if mainGroup := selCfg.ProxyGroups[1]; mainGroup.Name != "RelayCat" || strings.Join(mainGroup.Proxies, ",") != "Tokyo Exit,Osaka,DIRECT" {
		t.Fatalf("main group = %+v", mainGroup)
	}

	// Cathrix-style include_all and default name.
	rec = exportReq(map[string]any{"entry_policy": policy("include_all", "Canada Transit", []string{fx.srv2ID}, nil)})
	if rec.Code != http.StatusOK {
		t.Fatalf("include_all export status=%d body=%s", rec.Code, rec.Body.String())
	}
	out = decodeMap(t, rec)
	incCfg := parseMihomoExport(t, out["content"].(string))
	transit = incCfg.ProxyGroups[0]
	if transit.Name != "Canada Transit" || !transit.IncludeAll || transit.ExcludeFilter == "" || strings.Join(transit.Proxies, ",") != "DIRECT" {
		t.Fatalf("include_all transit group = %+v", transit)
	}
	re, err := regexp.Compile(transit.ExcludeFilter)
	if err != nil {
		t.Fatalf("exclude-filter is not valid regexp: %v", err)
	}
	if !re.MatchString("Osaka") || re.MatchString("Tokyo Exit") || re.MatchString("Osaka 2") {
		t.Fatalf("exclude-filter %q did not match landing names exactly", transit.ExcludeFilter)
	}
	rec = exportReq(map[string]any{"entry_policy": map[string]any{"enabled": true, "mode": "include_all", "landing_server_ids": []string{fx.srv2ID}}})
	if rec.Code != http.StatusOK {
		t.Fatalf("default transit name export status=%d body=%s", rec.Code, rec.Body.String())
	}
	defCfg := parseMihomoExport(t, decodeMap(t, rec)["content"].(string))
	if len(defCfg.ProxyGroups) != 2 || defCfg.ProxyGroups[0].Name != "RelayCat Transit" {
		t.Fatalf("default transit group = %+v", defCfg.ProxyGroups)
	}

	// Audit records no PSKs.
	auditRows, _ := e.audit.List(ctx, 100, 0)
	auditJSON, _ := json.Marshal(auditRows)
	if !strings.Contains(string(auditJSON), "config.export") {
		t.Fatal("single export not audited")
	}
	for _, secret := range fx.allSecrets() {
		if strings.Contains(string(auditJSON), secret) {
			t.Fatal("audit log leaked export secrets")
		}
	}

	// Scope: unauthorized server refused.
	now := e.clock.Now().UTC()
	srv3 := &model.Server{
		ID: strings.Repeat("e", 32), Name: "Unauthorized", Host: "203.0.113.12", Port: 2200,
		HostKey: "ssh-ed25519 AAAA", HostKeyFingerprint: "SHA256:x", RelaycatUser: "relaycat",
		Method: ss2022.MethodAES128, ProxyPort: 18445, ServerPSK: fx.srv1PSK, Status: model.ServerStatusReady,
		SingBoxVersion: singbox.PinnedVersion, ServiceStatus: "active", ConfigVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
	_ = e.store.SaveServer(ctx, srv3)
	rec = exportReq(map[string]any{"server_ids": []string{srv3.ID}, "entry_policy": map[string]any{"enabled": false}})
	if rec.Code != http.StatusForbidden || errCode(decodeMap(t, rec)) != "not_authorized" {
		t.Fatalf("unauthorized server export status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Invalid entry policies.
	badPolicies := []map[string]any{
		policy("selected", "Transit", []string{fx.srv2ID}, []string{fx.srv2ID}),
		policy("selected", "Transit", []string{fx.srv2ID}, []string{srv3.ID}),
		policy("selected", "Transit", []string{fx.srv2ID}, nil),
		policy("include_all", "Transit", []string{fx.srvID, fx.srv2ID}, nil),
		policy("include_all", "RelayCat", []string{fx.srv2ID}, nil),
		policy("include_all", "DIRECT", []string{fx.srv2ID}, nil),
		policy("relay", "Transit", []string{fx.srv2ID}, []string{fx.srvID}),
		map[string]any{"enabled": true, "name": "Transit", "mode": "selected"},
		policy("include_all", "Transit", []string{fx.srv2ID, fx.srv2ID}, nil),
		policy("include_all", "Osaka", []string{fx.srv2ID}, nil),
		policy("include_all", "Bad, Name", []string{fx.srv2ID}, nil),
	}
	for i, bp := range badPolicies {
		rec = exportReq(map[string]any{"entry_policy": bp})
		if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_entry_policy" {
			t.Fatalf("bad entry policy %d status=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}
	rec = exportReq(map[string]any{"server_ids": []string{fx.srvID}, "entry_policy": policy("selected", "Transit", []string{fx.srv2ID}, []string{fx.srvID})})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_entry_policy" {
		t.Fatalf("landing outside selection status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = exportReq(map[string]any{"server_ids": []string{fx.srvID}, "entry_policy": policy("selected", "Transit", []string{fx.srvID}, []string{fx.srv2ID})})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_entry_policy" {
		t.Fatalf("entry outside selection status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Input validation.
	rec = exportReq(map[string]any{"server_ids": []string{}, "existing_node_ids": []string{}})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_servers" {
		t.Fatalf("empty selection status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = exportReq(map[string]any{"server_ids": []string{fx.srvID, fx.srvID}})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_servers" {
		t.Fatalf("duplicate server list status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = exportReq(map[string]any{"format": "subconverter"})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_format" {
		t.Fatalf("invalid format status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = exportReq(map[string]any{"server_ids": []string{fx.srvID}, "existing_node_ids": []string{"unknown-node"}})
	if rec.Code != http.StatusNotFound || errCode(decodeMap(t, rec)) != "existing_node_not_found" {
		t.Fatalf("unknown existing node status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Non-chain formats ignore policy with warnings.
	rec = exportReq(map[string]any{"format": "sip002", "server_ids": []string{fx.srvID}, "entry_policy": policy("selected", "Transit", []string{fx.srv2ID}, []string{fx.srvID})})
	if rec.Code != http.StatusOK {
		t.Fatalf("sip002 export status=%d body=%s", rec.Code, rec.Body.String())
	}
	out = decodeMap(t, rec)
	if out["entry_applied"] != false {
		t.Fatalf("sip002 entry_applied = %v", out["entry_applied"])
	}
	warnings, _ := json.Marshal(out["warnings"])
	if !strings.Contains(string(warnings), "入口策略") {
		t.Fatalf("sip002 missing entry policy warning: %s", warnings)
	}
	parsed, err := export.ParseSSURI(strings.TrimSpace(out["content"].(string)))
	if err != nil || parsed.Encoding != "sip022" || parsed.Method != ss2022.MethodAES128 || parsed.Password != fx.srv1PSK+":"+fx.dev1Srv1PSK {
		t.Fatalf("exported SIP022 URI invalid: %+v, %v", parsed, err)
	}
	rec = exportReq(map[string]any{"format": "shadowrocket", "server_ids": []string{fx.srvID}, "entry_policy": policy("include_all", "Transit", []string{fx.srv2ID}, nil)})
	if rec.Code != http.StatusOK || decodeMap(t, rec)["entry_applied"] != false {
		t.Fatalf("shadowrocket export status=%d body=%s", rec.Code, rec.Body.String())
	}
	srParsed, err := export.ParseSSURI(strings.TrimSpace(decodeMap(t, rec)["content"].(string)))
	if err != nil || srParsed.Encoding != "shadowrocket-base64" || srParsed.Password != fx.srv1PSK+":"+fx.dev1Srv1PSK {
		t.Fatalf("exported Shadowrocket URI invalid: %+v, %v", srParsed, err)
	}

	// Override option validation.
	rec = exportReq(map[string]any{"format": "surge", "output_override": true})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_override" {
		t.Fatalf("override on surge status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = exportReq(map[string]any{"output_override": true, "override_group": "Bad\nGroup"})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_override" {
		t.Fatalf("override bad group status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Disabled device cannot export.
	dev, _ := e.store.GetDevice(ctx, fx.devID)
	dev.Status = model.DeviceStatusDisabled
	_ = e.store.SaveDevice(ctx, dev)
	rec = exportReq(nil)
	if rec.Code != http.StatusConflict || errCode(decodeMap(t, rec)) != "device_inactive" {
		t.Fatalf("disabled device export status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestExistingNodeCRUDEncryptionAndExport(t *testing.T) {
	e := newTestEnv(t)
	e.setup(testVaultPassword)
	ctx := context.Background()
	fx := seedExportFixtures(t, e)

	serverKey, _ := ss2022.GenerateKey(ss2022.MethodAES128)
	userKey, _ := ss2022.GenerateKey(ss2022.MethodAES128)
	existingPwd := serverKey + ":" + userKey
	nodeView := createExistingNode(t, e, "Legacy Node", "legacy.example.test", ss2022.MethodAES128, existingPwd, 8388)
	existingID := nodeView["id"].(string)
	if nodeView["managed"] != false || nodeView["unmanaged"] != true || nodeView["name"] != "Legacy Node" {
		t.Fatalf("existing node view = %+v", nodeView)
	}
	// Responses, list and audit never expose the password.
	rec := e.do(e.client, http.MethodGet, "/api/existing-nodes", nil, reqOpts{})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), existingPwd) || strings.Contains(rec.Body.String(), serverKey) {
		t.Fatalf("list existing nodes status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), existingID) || !strings.Contains(rec.Body.String(), "无法") && !strings.Contains(rec.Body.String(), "unmanaged") {
		t.Fatalf("list missing existing node view: %s", rec.Body.String())
	}
	rows, _ := e.store.DB().ListRecords(ctx, "existing_node")
	if len(rows) != 1 || bytes.Contains(rows[0].Ciphertext, []byte(existingPwd)) || bytes.Contains(rows[0].Ciphertext, []byte(serverKey)) {
		t.Fatal("existing node password stored in plaintext")
	}
	auditRows, _ := e.audit.List(ctx, 100, 0)
	auditJSON, _ := json.Marshal(auditRows)
	if !strings.Contains(string(auditJSON), "existing_node.created") || strings.Contains(string(auditJSON), existingPwd) || strings.Contains(string(auditJSON), serverKey) {
		t.Fatalf("existing node audit leak/missing: %s", auditJSON)
	}

	// Validation failures.
	badBodies := []map[string]any{
		{"name": "X", "host": "legacy.example.test", "port": 8388, "method": ss2022.MethodAES128, "password": ""},
		{"name": "X", "host": "legacy.example.test", "port": 0, "method": ss2022.MethodAES128, "password": existingPwd},
		{"name": "Bad, Name", "host": "legacy.example.test", "port": 8388, "method": ss2022.MethodAES128, "password": existingPwd},
		{"name": "DIRECT", "host": "legacy.example.test", "port": 8388, "method": ss2022.MethodAES128, "password": existingPwd},
		{"name": "X", "host": "bad host", "port": 8388, "method": ss2022.MethodAES128, "password": existingPwd},
		{"name": "X", "host": "legacy.example.test", "port": 8388, "method": "bad method", "password": existingPwd},
		{"name": "X", "host": "legacy.example.test", "port": 8388, "method": "aes-256-gcm", "password": "bad,password"},
		{"name": "X", "host": "legacy.example.test", "port": 8388, "method": ss2022.MethodAES128, "password": "short"},
	}
	for i, body := range badBodies {
		rec = e.do(e.client, http.MethodPost, "/api/existing-nodes", body, reqOpts{})
		if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_existing_node" {
			t.Fatalf("invalid existing node %d status=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}

	classicView := createExistingNode(t, e, "Legacy Classic", "198.51.100.20", "aes-256-gcm", "legacy-pass_123", 8388)
	classicID := classicView["id"].(string)

	exportReq := func(over map[string]any) *httptest.ResponseRecorder {
		body := map[string]any{
			"device_id": fx.devID, "format": "mihomo",
			"server_ids": []string{fx.srvID}, "existing_node_ids": []string{existingID, classicID},
			"entry_policy": map[string]any{"enabled": false}, "confirm": "EXPORT",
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

	// Full Mihomo YAML includes managed and existing nodes normally.
	rec = exportReq(nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("export with existing nodes status=%d body=%s", rec.Code, rec.Body.String())
	}
	out := decodeMap(t, rec)
	if int(out["node_count"].(float64)) != 3 {
		t.Fatalf("node_count = %v", out["node_count"])
	}
	cfg := parseMihomoExport(t, out["content"].(string))
	if len(cfg.Proxies) != 3 {
		t.Fatalf("proxies = %+v", cfg.Proxies)
	}
	byName := map[string]parsedExportProxy{}
	for _, p := range cfg.Proxies {
		byName[p.Name] = p
	}
	if p, ok := byName["Legacy Node"]; !ok || p.Password != existingPwd || p.IPVersion != "dual" || p.Server != "legacy.example.test" {
		t.Fatalf("existing SS2022 proxy = %+v (ok=%v)", p, ok)
	}
	if p, ok := byName["Legacy Classic"]; !ok || p.Password != "legacy-pass_123" || p.IPVersion != "ipv4" || p.Cipher != "aes-256-gcm" {
		t.Fatalf("existing classic proxy = %+v (ok=%v)", p, ok)
	}
	if !containsStr(cfg.DNS.FakeIPFilter, "legacy.example.test") || !containsStr(cfg.DNS.FakeIPFilter, "tokyo.example.test") {
		t.Fatalf("fake-ip-filter missing existing domain: %v", cfg.DNS.FakeIPFilter)
	}
	if len(cfg.ProxyGroups) != 1 || len(cfg.ProxyGroups[0].Proxies) != 4 {
		t.Fatalf("main proxy group = %+v", cfg.ProxyGroups)
	}

	// Existing-only export works across formats.
	rec = exportReq(map[string]any{"server_ids": []string{}, "existing_node_ids": []string{existingID, classicID}})
	if rec.Code != http.StatusOK {
		t.Fatalf("existing-only yaml status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = exportReq(map[string]any{"format": "surge", "server_ids": []string{}, "existing_node_ids": []string{existingID}})
	if rec.Code != http.StatusOK {
		t.Fatalf("existing-only surge status=%d body=%s", rec.Code, rec.Body.String())
	}
	surgeContent := decodeMap(t, rec)["content"].(string)
	if !strings.Contains(surgeContent, "Legacy Node = ss, legacy.example.test, 8388, encrypt-method="+ss2022.MethodAES128+", password=\""+existingPwd+"\", udp-relay=true") {
		t.Fatalf("surge existing node missing:\n%s", surgeContent)
	}
	rec = exportReq(map[string]any{"format": "sip002", "server_ids": []string{}, "existing_node_ids": []string{existingID}})
	if rec.Code != http.StatusOK {
		t.Fatalf("existing-only sip002 status=%d body=%s", rec.Code, rec.Body.String())
	}
	parsed, err := export.ParseSSURI(strings.TrimSpace(decodeMap(t, rec)["content"].(string)))
	if err != nil || parsed.Method != ss2022.MethodAES128 || parsed.Password != existingPwd || parsed.Encoding != "sip022" {
		t.Fatalf("existing node SIP002 parse = %+v, %v", parsed, err)
	}
	rec = exportReq(map[string]any{"format": "shadowrocket", "server_ids": []string{}, "existing_node_ids": []string{classicID}})
	if rec.Code != http.StatusOK {
		t.Fatalf("existing-only shadowrocket status=%d body=%s", rec.Code, rec.Body.String())
	}
	parsedClassic, err := export.ParseSSURI(strings.TrimSpace(decodeMap(t, rec)["content"].(string)))
	if err != nil || parsedClassic.Method != "aes-256-gcm" || parsedClassic.Password != "legacy-pass_123" {
		t.Fatalf("classic shadowrocket parse = %+v, %v", parsedClassic, err)
	}

	// Entry policy accepts existing node IDs as landing/entry keys.
	rec = exportReq(map[string]any{
		"server_ids": []string{}, "existing_node_ids": []string{existingID, classicID},
		"entry_policy": map[string]any{"enabled": true, "name": "Existing Transit", "mode": "include_all", "landing_server_ids": []string{existingID}},
	})
	if rec.Code != http.StatusOK || decodeMap(t, rec)["entry_applied"] != true {
		t.Fatalf("existing node policy status=%d body=%s", rec.Code, rec.Body.String())
	}
	policyCfg := parseMihomoExport(t, decodeMap(t, rec)["content"].(string))
	if len(policyCfg.ProxyGroups) != 2 || !policyCfg.ProxyGroups[0].IncludeAll || !regexp.MustCompile(policyCfg.ProxyGroups[0].ExcludeFilter).MatchString("Legacy Node") {
		t.Fatalf("existing node policy groups = %+v", policyCfg.ProxyGroups)
	}

	// Override patch includes managed + existing nodes and custom target group.
	rec = exportReq(map[string]any{"output_override": true, "override_group": "My Proxies"})
	if rec.Code != http.StatusOK {
		t.Fatalf("override export status=%d body=%s", rec.Code, rec.Body.String())
	}
	overrideOut := decodeMap(t, rec)
	if overrideOut["entry_applied"] != true {
		t.Fatalf("override entry_applied = %v", overrideOut["entry_applied"])
	}
	overrideCfg := parseOverrideExport(t, overrideOut["content"].(string))
	if len(overrideCfg.ProxiesPlus) != 3 || len(overrideCfg.GroupsPlus) != 3 || overrideCfg.GroupsStar.Where.Name != "My Proxies" || len(overrideCfg.GroupsStar.Set.PlusProxies) != 3 {
		t.Fatalf("override cfg counts wrong: %+v", overrideCfg)
	}
	groupNames := map[string]bool{}
	for _, p := range overrideCfg.ProxiesPlus {
		if p.DialerProxy == "" || !strings.HasSuffix(p.DialerProxy, " Transit") || p.IPVersion == "" {
			t.Fatalf("override proxy missing transit/ip-version: %+v", p)
		}
	}
	for _, g := range overrideCfg.GroupsPlus {
		if g.Name == "" || g.Type != "select" || !g.IncludeAll || g.ExcludeFilter == "" || strings.Join(g.Proxies, ",") != "DIRECT" {
			t.Fatalf("override group = %+v", g)
		}
		if groupNames[g.Name] {
			t.Fatalf("duplicate override group name %q", g.Name)
		}
		groupNames[g.Name] = true
	}
	for _, p := range overrideCfg.ProxiesPlus {
		if !groupNames[p.DialerProxy] {
			t.Fatalf("dialer-proxy %q has no matching group", p.DialerProxy)
		}
	}
	if !containsStr(overrideCfg.DNS.FakeIPFilterPlus, "legacy.example.test") || !containsStr(overrideCfg.DNS.FakeIPFilterPlus, "tokyo.example.test") {
		t.Fatalf("override fake-ip-filter+ = %v", overrideCfg.DNS.FakeIPFilterPlus)
	}
	rec = exportReq(map[string]any{"output_override": true, "override_group": ""})
	if rec.Code != http.StatusOK || parseOverrideExport(t, decodeMap(t, rec)["content"].(string)).GroupsStar.Where.Name != "Proxies" {
		t.Fatalf("default override group status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Override ignores manual entry policy with a warning.
	rec = exportReq(map[string]any{
		"output_override": true,
		"entry_policy":    map[string]any{"enabled": true, "mode": "include_all", "landing_server_ids": []string{fx.srv2ID}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("override+policy status=%d body=%s", rec.Code, rec.Body.String())
	}
	warningsJSON, _ := json.Marshal(decodeMap(t, rec)["warnings"])
	if !strings.Contains(string(warningsJSON), "忽略") {
		t.Fatalf("override+policy missing ignore warning: %s", warningsJSON)
	}

	// Delete removes the stored node; export then fails clearly.
	rec = e.do(e.client, http.MethodDelete, "/api/existing-nodes/"+classicID, nil, reqOpts{})
	if rec.Code != http.StatusOK {
		t.Fatalf("delete existing node status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = e.do(e.client, http.MethodDelete, "/api/existing-nodes/"+classicID, nil, reqOpts{})
	if rec.Code != http.StatusNotFound || errCode(decodeMap(t, rec)) != "existing_node_not_found" {
		t.Fatalf("delete missing existing node status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = exportReq(map[string]any{"server_ids": []string{}, "existing_node_ids": []string{classicID}})
	if rec.Code != http.StatusNotFound || errCode(decodeMap(t, rec)) != "existing_node_not_found" {
		t.Fatalf("export deleted existing node status=%d body=%s", rec.Code, rec.Body.String())
	}
	auditRows, _ = e.audit.List(ctx, 100, 0)
	auditJSON, _ = json.Marshal(auditRows)
	if !strings.Contains(string(auditJSON), "existing_node.deleted") || strings.Contains(string(auditJSON), existingPwd) || strings.Contains(string(auditJSON), serverKey) || strings.Contains(string(auditJSON), "legacy-pass_123") {
		t.Fatalf("existing node audit leak/missing: %s", auditJSON)
	}
}

func containsStr(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestBatchExportCombinedSingleFile(t *testing.T) {
	e := newTestEnv(t)
	e.setup(testVaultPassword)
	ctx := context.Background()
	fx := seedExportFixtures(t, e)
	serverKey, _ := ss2022.GenerateKey(ss2022.MethodAES128)
	userKey, _ := ss2022.GenerateKey(ss2022.MethodAES128)
	existingPwd := serverKey + ":" + userKey
	extView := createExistingNode(t, e, "Legacy Node", "legacy.example.test", ss2022.MethodAES128, existingPwd, 8388)
	extID := extView["id"].(string)

	batchReq := func(body map[string]any) *httptest.ResponseRecorder {
		return e.do(e.client, http.MethodPost, "/api/exports/batch", body, reqOpts{})
	}
	item := func(deviceID string, serverIDs ...string) map[string]any {
		return map[string]any{"device_id": deviceID, "server_ids": serverIDs}
	}
	base := func() map[string]any {
		return map[string]any{
			"format": "mihomo",
			"items": []map[string]any{
				item(fx.devID, fx.srvID, fx.srv2ID),
				item(fx.dev2ID, fx.srvID),
			},
			"existing_node_ids": []string{extID},
			"confirm":           "EXPORT",
		}
	}

	// Validation matrix.
	rec := batchReq(map[string]any{"confirm": "yes", "items": []map[string]any{item(fx.devID, fx.srvID)}})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "confirmation_required" {
		t.Fatalf("unconfirmed batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = batchReq(map[string]any{"format": "mihomo", "confirm": "EXPORT"})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_items" {
		t.Fatalf("empty batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = batchReq(map[string]any{"format": "subconverter", "items": []map[string]any{item(fx.devID, fx.srvID)}, "confirm": "EXPORT"})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_format" {
		t.Fatalf("invalid format batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = batchReq(map[string]any{"format": "mihomo", "items": []map[string]any{item(fx.devID, fx.srvID), item(fx.devID, fx.srv2ID)}, "confirm": "EXPORT"})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "duplicate_device" {
		t.Fatalf("duplicate device batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = batchReq(map[string]any{"format": "mihomo", "items": []map[string]any{item(fx.devID)}, "confirm": "EXPORT"})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_servers" {
		t.Fatalf("empty servers batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = batchReq(map[string]any{"format": "mihomo", "existing_node_ids": []string{"missing-node"}, "confirm": "EXPORT"})
	if rec.Code != http.StatusNotFound || errCode(decodeMap(t, rec)) != "existing_node_not_found" {
		t.Fatalf("missing existing node batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = batchReq(map[string]any{"format": "surge", "output_override": true, "items": []map[string]any{item(fx.devID, fx.srvID)}, "confirm": "EXPORT"})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_override" {
		t.Fatalf("override surge batch status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Main combined Mihomo YAML: all nodes from multiple devices + existing in one file.
	body := base()
	body["entry_policy"] = map[string]any{"enabled": true, "name": "Transit", "mode": "include_all", "landing_server_ids": []string{fx.srv2ID}}
	rec = batchReq(body)
	if rec.Code != http.StatusOK {
		t.Fatalf("combined batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	out := decodeMap(t, rec)
	if out["format"] != "mihomo" || out["content_type"] != "text/yaml; charset=utf-8" || out["entry_applied"] != true || int(out["node_count"].(float64)) != 4 {
		t.Fatalf("combined batch metadata = %+v", out)
	}
	filename := out["filename"].(string)
	if !strings.HasPrefix(filename, "relaycat-batch-mihomo-") || !strings.HasSuffix(filename, ".yaml") {
		t.Fatalf("combined filename = %q", filename)
	}
	if _, hasZip := out["content_base64"]; hasZip {
		t.Fatal("batch export must return one YAML file, not ZIP/base64")
	}
	content := out["content"].(string)
	cfg := parseMihomoExport(t, content)
	if len(cfg.Proxies) != 4 {
		t.Fatalf("combined proxies = %+v", cfg.Proxies)
	}
	byName := map[string]parsedExportProxy{}
	for _, p := range cfg.Proxies {
		byName[p.Name] = p
	}
	want := map[string]string{
		"MacBook - Tokyo Exit": fx.srv1PSK + ":" + fx.dev1Srv1PSK,
		"MacBook - Osaka":      fx.srv2PSK + ":" + fx.dev1Srv2PSK,
		"iPhone - Tokyo Exit":  fx.srv1PSK + ":" + fx.dev2Srv1PSK,
		"Legacy Node":          existingPwd,
	}
	for name, pwd := range want {
		p, ok := byName[name]
		if !ok || p.Password != pwd {
			t.Fatalf("combined proxy %q = %+v (ok=%v), want password match", name, p, ok)
		}
	}
	if byName["MacBook - Osaka"].DialerProxy != "Transit" || byName["iPhone - Tokyo Exit"].DialerProxy != "" {
		t.Fatalf("combined transit dialer-proxy wrong: %+v", cfg.Proxies)
	}
	if byName["MacBook - Tokyo Exit"].IPVersion != "dual" || byName["MacBook - Osaka"].IPVersion != "ipv4" || byName["Legacy Node"].IPVersion != "dual" {
		t.Fatalf("combined ip-version wrong: %+v", cfg.Proxies)
	}
	if !containsStr(cfg.DNS.FakeIPFilter, "tokyo.example.test") || !containsStr(cfg.DNS.FakeIPFilter, "legacy.example.test") || containsStr(cfg.DNS.FakeIPFilter, "203.0.113.11") {
		t.Fatalf("combined fake-ip-filter wrong: %v", cfg.DNS.FakeIPFilter)
	}
	if len(cfg.ProxyGroups) != 2 || cfg.ProxyGroups[0].Name != "Transit" || !cfg.ProxyGroups[0].IncludeAll || len(cfg.ProxyGroups[1].Proxies) != 5 {
		t.Fatalf("combined proxy groups = %+v", cfg.ProxyGroups)
	}
	// The successful intermediate structured audit was for batch combined.
	rows, _ := e.audit.List(ctx, 100, 0)
	auditJSON, _ := json.Marshal(rows)
	if !strings.Contains(string(auditJSON), "config.export.batch") {
		t.Fatal("batch export not audited")
	}
	for _, secret := range append(fx.allSecrets(), existingPwd, serverKey, userKey) {
		if strings.Contains(string(auditJSON), secret) {
			t.Fatal("audit log leaked batch export secrets")
		}
	}

	// Same request without explicit format defaults to Mihomo.
	rec = batchReq(map[string]any{
		"items": []map[string]any{item(fx.devID, fx.srvID)}, "existing_node_ids": []string{extID}, "confirm": "EXPORT",
	})
	if rec.Code != http.StatusOK || decodeMap(t, rec)["format"] != "mihomo" {
		t.Fatalf("default batch format status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Existing-only combined export (no devices/items).
	rec = batchReq(map[string]any{"format": "mihomo", "existing_node_ids": []string{extID}, "confirm": "EXPORT"})
	if rec.Code != http.StatusOK {
		t.Fatalf("existing-only batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	onlyCfg := parseMihomoExport(t, decodeMap(t, rec)["content"].(string))
	if len(onlyCfg.Proxies) != 1 || onlyCfg.Proxies[0].Name != "Legacy Node" || onlyCfg.Proxies[0].Password != existingPwd {
		t.Fatalf("existing-only batch proxies = %+v", onlyCfg.Proxies)
	}

	// Combined Surge output works for the same multi-device selection.
	rec = batchReq(map[string]any{
		"format":            "surge",
		"items":             []map[string]any{item(fx.devID, fx.srvID, fx.srv2ID), item(fx.dev2ID, fx.srvID)},
		"existing_node_ids": []string{extID}, "entry_policy": map[string]any{"enabled": true, "name": "Transit", "mode": "include_all", "landing_server_ids": []string{fx.srv2ID}},
		"confirm": "EXPORT",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("combined surge status=%d body=%s", rec.Code, rec.Body.String())
	}
	surgeOut := decodeMap(t, rec)
	if surgeOut["entry_applied"] != true || !strings.HasSuffix(surgeOut["filename"].(string), ".conf") {
		t.Fatalf("combined surge metadata = %+v", surgeOut)
	}
	for _, wantLine := range []string{
		"MacBook - Tokyo Exit = ss, tokyo.example.test, 18443,",
		"iPhone - Tokyo Exit = ss, tokyo.example.test, 18443,",
		"MacBook - Osaka = ss, 203.0.113.11, 18444,",
		"Legacy Node = ss, legacy.example.test, 8388,",
		"Transit = select, MacBook - Tokyo Exit, iPhone - Tokyo Exit, Legacy Node, DIRECT",
	} {
		if !strings.Contains(surgeOut["content"].(string), wantLine) {
			t.Fatalf("combined surge missing %q:\n%s", wantLine, surgeOut["content"].(string))
		}
	}

	// Selected policy with duplicate server IDs across devices applies to all matching nodes.
	rec = batchReq(map[string]any{
		"format": "mihomo",
		"items": []map[string]any{
			item(fx.devID, fx.srvID, fx.srv2ID),
			item(fx.dev2ID, fx.srvID, fx.srv2ID),
		},
		"entry_policy": map[string]any{"enabled": true, "name": "Entry Policy", "mode": "selected", "landing_server_ids": []string{fx.srv2ID}, "entry_server_ids": []string{fx.srvID}},
		"confirm":      "EXPORT",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("combined selected policy status=%d body=%s", rec.Code, rec.Body.String())
	}
	selCfg := parseMihomoExport(t, decodeMap(t, rec)["content"].(string))
	for _, p := range selCfg.Proxies {
		if strings.Contains(p.Name, "Osaka") && p.DialerProxy != "Entry Policy" {
			t.Fatalf("landing proxy %q missing dialer-proxy: %+v", p.Name, p)
		}
		if strings.Contains(p.Name, "Tokyo") && p.DialerProxy != "" {
			t.Fatalf("entry proxy %q unexpectedly has dialer-proxy: %+v", p.Name, p)
		}
	}
	if len(selCfg.ProxyGroups) != 2 || len(selCfg.ProxyGroups[0].Proxies) != 3 {
		t.Fatalf("selected combined groups = %+v", selCfg.ProxyGroups)
	}

	// Invalid combined policy cases.
	rec = batchReq(map[string]any{
		"format": "mihomo", "items": []map[string]any{item(fx.devID, fx.srvID)},
		"entry_policy": map[string]any{"enabled": true, "name": "Transit", "mode": "include_all", "landing_server_ids": []string{fx.srvID}},
		"confirm":      "EXPORT",
	})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_entry_policy" {
		t.Fatalf("all-landing combined status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = batchReq(map[string]any{
		"format": "mihomo", "items": []map[string]any{item(fx.devID, fx.srvID)},
		"entry_policy": map[string]any{"enabled": true, "name": "Transit", "mode": "selected", "landing_server_ids": []string{fx.srvID}, "entry_server_ids": []string{fx.srvID}},
		"confirm":      "EXPORT",
	})
	if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_entry_policy" {
		t.Fatalf("overlap combined status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Combined override patch.
	body = base()
	body["items"] = []map[string]any{item(fx.devID, fx.srvID)}
	body["format"] = "mihomo"
	body["output_override"] = true
	body["override_group"] = "Main Group"
	body["entry_policy"] = map[string]any{"enabled": true, "mode": "include_all", "landing_server_ids": []string{fx.srvID}}
	rec = batchReq(body)
	if rec.Code != http.StatusOK {
		t.Fatalf("combined override status=%d body=%s", rec.Code, rec.Body.String())
	}
	ovOut := decodeMap(t, rec)
	if ovOut["entry_applied"] != true {
		t.Fatalf("combined override entry_applied = %v", ovOut["entry_applied"])
	}
	ovCfg := parseOverrideExport(t, ovOut["content"].(string))
	if len(ovCfg.ProxiesPlus) != 2 || len(ovCfg.GroupsPlus) != 2 || ovCfg.GroupsStar.Where.Name != "Main Group" || len(ovCfg.GroupsStar.Set.PlusProxies) != 2 {
		t.Fatalf("combined override cfg wrong: %+v", ovCfg)
	}
	if !containsStr(ovCfg.DNS.FakeIPFilterPlus, "tokyo.example.test") || !containsStr(ovCfg.DNS.FakeIPFilterPlus, "legacy.example.test") {
		t.Fatalf("combined override fake-ip-filter+ = %v", ovCfg.DNS.FakeIPFilterPlus)
	}

	// Non-chain combined formats ignore enabled policy with warning.
	rec = batchReq(map[string]any{
		"format": "sip002", "items": []map[string]any{item(fx.devID, fx.srvID)}, "existing_node_ids": []string{extID},
		"entry_policy": map[string]any{"enabled": true, "mode": "selected"},
		"confirm":      "EXPORT",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("sip002 combined status=%d body=%s", rec.Code, rec.Body.String())
	}
	sipOut := decodeMap(t, rec)
	if sipOut["entry_applied"] != false {
		t.Fatalf("sip002 combined entry_applied = %v", sipOut["entry_applied"])
	}
	if lines := strings.Split(strings.TrimSpace(sipOut["content"].(string)), "\n"); len(lines) != 2 {
		t.Fatalf("sip002 combined lines = %d: %q", len(lines), sipOut["content"])
	}
	warningsJSON, _ := json.Marshal(sipOut["warnings"])
	if !strings.Contains(string(warningsJSON), "入口策略") {
		t.Fatalf("sip002 combined missing warning: %s", warningsJSON)
	}

	// Unauthorized server and disabled device remain enforced.
	rec = batchReq(map[string]any{"format": "mihomo", "items": []map[string]any{item(fx.dev2ID, fx.srv2ID)}, "confirm": "EXPORT"})
	if rec.Code != http.StatusOK {
		t.Fatalf("authorized dev2 batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	now := e.clock.Now().UTC()
	srv3 := &model.Server{
		ID: strings.Repeat("f", 32), Name: "NoGrant", Host: "203.0.113.13", Port: 2200,
		HostKey: "ssh-ed25519 AAAA", HostKeyFingerprint: "SHA256:x", RelaycatUser: "relaycat",
		Method: ss2022.MethodAES128, ProxyPort: 18446, ServerPSK: fx.srv1PSK, Status: model.ServerStatusReady,
		SingBoxVersion: singbox.PinnedVersion, ServiceStatus: "active", ConfigVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
	_ = e.store.SaveServer(ctx, srv3)
	rec = batchReq(map[string]any{"format": "mihomo", "items": []map[string]any{item(fx.devID, srv3.ID)}, "confirm": "EXPORT"})
	if rec.Code != http.StatusForbidden || errCode(decodeMap(t, rec)) != "not_authorized" {
		t.Fatalf("unauthorized batch server status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = batchReq(map[string]any{"format": "mihomo", "items": []map[string]any{item("missing-device", fx.srvID)}, "confirm": "EXPORT"})
	if rec.Code != http.StatusNotFound || errCode(decodeMap(t, rec)) != "device_not_found" {
		t.Fatalf("missing device batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	dev, _ := e.store.GetDevice(ctx, fx.devID)
	dev.Status = model.DeviceStatusDisabled
	_ = e.store.SaveDevice(ctx, dev)
	rec = batchReq(map[string]any{"format": "mihomo", "items": []map[string]any{item(fx.devID, fx.srvID)}, "confirm": "EXPORT"})
	if rec.Code != http.StatusConflict || errCode(decodeMap(t, rec)) != "device_inactive" {
		t.Fatalf("disabled device batch status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestRenameServerEndpointAndUnicodeExport(t *testing.T) {
	e := newTestEnv(t)
	e.setup(testVaultPassword)
	ctx := context.Background()
	fx := seedExportFixtures(t, e)

	newName := "🇨🇦 Tokyo Exit 东京"
	rec := e.do(e.client, http.MethodPatch, "/api/servers/"+fx.srvID, map[string]any{"name": newName}, reqOpts{})
	if rec.Code != http.StatusOK {
		t.Fatalf("rename server status=%d body=%s", rec.Code, rec.Body.String())
	}
	out := decodeMap(t, rec)
	if out["server"].(map[string]any)["name"] != newName {
		t.Fatalf("renamed server response = %+v", out)
	}
	rec = e.do(e.client, http.MethodGet, "/api/servers/"+fx.srvID, nil, reqOpts{})
	if rec.Code != http.StatusOK || decodeMap(t, rec)["server"].(map[string]any)["name"] != newName {
		t.Fatalf("get renamed server status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Credentials views resolve the updated server name.
	rec = e.do(e.client, http.MethodGet, "/api/credentials", nil, reqOpts{})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), newName) {
		t.Fatalf("credentials after rename status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Exported YAML keeps the flag/emoji as literal UTF-8, not \U escapes.
	rec = e.do(e.client, http.MethodPost, "/api/exports", map[string]any{
		"device_id": fx.devID, "format": "mihomo", "server_ids": []string{fx.srvID},
		"entry_policy": map[string]any{"enabled": false}, "confirm": "EXPORT",
	}, reqOpts{})
	if rec.Code != http.StatusOK {
		t.Fatalf("export after rename status=%d body=%s", rec.Code, rec.Body.String())
	}
	content := decodeMap(t, rec)["content"].(string)
	if !strings.Contains(content, newName) || strings.Contains(content, `\U0001F1E8`) {
		t.Fatalf("renamed server export escaped unicode:\n%s", content)
	}
	cfg := parseMihomoExport(t, content)
	if len(cfg.Proxies) != 1 || cfg.Proxies[0].Name != newName {
		t.Fatalf("renamed server export proxies = %+v", cfg.Proxies)
	}
	// Missing/unchanged/invalid cases.
	rec = e.do(e.client, http.MethodPatch, "/api/servers/"+fx.srvID, map[string]any{"name": newName}, reqOpts{})
	if rec.Code != http.StatusOK {
		t.Fatalf("same-name rename status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, bad := range []string{"", "   ", strings.Repeat("x", 65), "bad\nname", "bad\tname"} {
		rec = e.do(e.client, http.MethodPatch, "/api/servers/"+fx.srvID, map[string]any{"name": bad}, reqOpts{})
		if rec.Code != http.StatusBadRequest || errCode(decodeMap(t, rec)) != "invalid_name" {
			t.Fatalf("invalid server name %q status=%d body=%s", bad, rec.Code, rec.Body.String())
		}
	}
	rec = e.do(e.client, http.MethodPatch, "/api/servers/"+strings.Repeat("0", 32), map[string]any{"name": "Missing"}, reqOpts{})
	if rec.Code != http.StatusNotFound || errCode(decodeMap(t, rec)) != "server_not_found" {
		t.Fatalf("rename missing server status=%d body=%s", rec.Code, rec.Body.String())
	}
	rows, _ := e.audit.List(ctx, 100, 0)
	auditJSON, _ := json.Marshal(rows)
	if !strings.Contains(string(auditJSON), "server.renamed") || !strings.Contains(string(auditJSON), newName) {
		t.Fatal("server rename not audited")
	}
	for _, secret := range fx.allSecrets() {
		if strings.Contains(string(auditJSON), secret) {
			t.Fatal("audit log leaked secrets after rename")
		}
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
