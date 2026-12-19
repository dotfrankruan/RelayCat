package provision

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"relaycat/internal/audit"
	"relaycat/internal/crypto"
	"relaycat/internal/database"
	"relaycat/internal/model"
	"relaycat/internal/protocol"
	"relaycat/internal/remote"
	"relaycat/internal/singbox"
	"relaycat/internal/ss2022"
	"relaycat/internal/store"
	"relaycat/internal/vault"
)

type remoteCall struct {
	ServerID string
	Op       string
	Params   string
	OK       bool
}

type fakeRemote struct {
	mu       sync.Mutex
	current  map[string]string
	calls    []remoteCall
	failNext map[string]bool
	applyN   int
}

func newFakeRemote() *fakeRemote {
	return &fakeRemote{current: map[string]string{}, failNext: map[string]bool{}}
}

func (f *fakeRemote) failNextApply(serverID string) {
	f.mu.Lock()
	f.failNext[serverID] = true
	f.mu.Unlock()
}

func (f *fakeRemote) currentConfig(serverID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.current[serverID]
}

func (f *fakeRemote) Call(ctx context.Context, srv *model.Server, op string, params any) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	pb, _ := json.Marshal(params)
	if params == nil {
		pb = []byte("{}")
	}
	call := remoteCall{ServerID: srv.ID, Op: op, Params: string(pb)}
	switch op {
	case protocol.OpSystemInfo:
		f.calls = append(f.calls, call)
		return json.Marshal(protocol.SystemInfo{Hostname: "test", OS: "Debian", OSVersion: "13", Arch: "amd64", Systemd: true, SingBoxInstalled: true, SingBoxVersion: singbox.PinnedVersion, ServiceStatus: "active", RelaycatHelperOK: true})
	case protocol.OpSingBoxInstall:
		call.OK = true
		f.calls = append(f.calls, call)
		return json.Marshal(protocol.InstallResult{Version: singbox.PinnedVersion, Path: "/x", SHA256: strings.Repeat("a", 64), VerifiedVersion: singbox.PinnedVersion})
	case protocol.OpConfigApply:
		var p protocol.ApplyParams
		if err := json.Unmarshal(pb, &p); err != nil {
			return nil, err
		}
		cfg, err := singbox.ParseServerConfig(p.Config)
		if err != nil {
			return nil, &remote.Error{Code: protocol.ErrInvalidParams, Message: err.Error()}
		}
		f.applyN++
		if f.failNext[srv.ID] {
			delete(f.failNext, srv.ID)
			f.calls = append(f.calls, call)
			return nil, &remote.Error{Code: protocol.ErrApplyFailedRolledBack, Message: "simulated remote apply failure; rolled back", RolledBack: true, PreviousRestored: true}
		}
		raw, _ := singbox.MarshalServerConfig(cfg)
		f.current[srv.ID] = string(raw)
		call.OK = true
		f.calls = append(f.calls, call)
		hasUsers := len(cfg.Inbounds[0].Users) > 0
		return json.Marshal(protocol.ApplyResult{
			Status: "deployed", VersionID: p.VersionID, BackupID: fmt.Sprintf("%016x", f.applyN),
			ServiceStatus: "active", ListenerVerified: true, ProxyVerified: hasUsers, TCPVerified: hasUsers, UDPVerified: hasUsers,
			FirewallStatus: "ufw-allowed", FirewallNote: "已确保 ufw 放行代理端口",
		})
	case protocol.OpServiceStart, protocol.OpServiceRestart:
		call.OK = true
		f.calls = append(f.calls, call)
		return json.Marshal(protocol.ServiceResult{Action: "start", Status: "active/running", Active: true})
	case protocol.OpServiceStop:
		call.OK = true
		f.calls = append(f.calls, call)
		return json.Marshal(protocol.ServiceResult{Action: "stop", Status: "inactive/dead", Active: false})
	case protocol.OpServiceStatus:
		return json.Marshal(protocol.ServiceResult{Action: "status", Status: "active/running", Active: true})
	default:
		return nil, &remote.Error{Code: protocol.ErrUnsupportedOp, Message: "unsupported"}
	}
}

type testEnv struct {
	ctx    context.Context
	svc    *Service
	store  *store.Store
	vault  *vault.Manager
	audit  *audit.Logger
	remote *fakeRemote
	db     *database.DB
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
	v, err := vault.NewManagerWithOptions(ctx, db, vault.Options{KDFParams: fastKDF})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Initialize(ctx, "correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	st := store.New(db, v)
	al := audit.New(db)
	fr := newFakeRemote()
	fixedNow := time.Unix(1_750_000_000, 0).UTC()
	svc := &Service{Store: st, Remote: fr, Audit: al, Now: func() time.Time { return fixedNow }}
	return &testEnv{ctx: ctx, svc: svc, store: st, vault: v, audit: al, remote: fr, db: db}
}

func (e *testEnv) addServer(t *testing.T, name string, port int) *model.Server {
	t.Helper()
	id, _ := newHexID(16)
	psk, err := ss2022.GenerateKey(ss2022.MethodAES128)
	if err != nil {
		t.Fatal(err)
	}
	srv := &model.Server{
		ID: id, Name: name, Host: "192.0.2.10", Port: 2200, InitialUser: "deploy", PublicHost: "proxy.example.test",
		HostKey: "ssh-ed25519 AAAA", HostKeyFingerprint: "SHA256:test", HostKeyType: "ssh-ed25519",
		RelaycatUser: "relaycat", Method: ss2022.MethodAES128, ProxyPort: port, ServerPSK: psk,
		Status: model.ServerStatusReady, SingBoxVersion: singbox.PinnedVersion, ServiceStatus: "active",
		CreatedAt: e.svc.Now(), UpdatedAt: e.svc.Now(),
	}
	if err := e.store.SaveServer(e.ctx, srv); err != nil {
		t.Fatal(err)
	}
	return srv
}

func (e *testEnv) addDevice(t *testing.T, name string) *model.Device {
	t.Helper()
	id, _ := newHexID(16)
	d := &model.Device{ID: id, Name: name, Type: "laptop", Status: model.DeviceStatusActive, CreatedAt: e.svc.Now(), UpdatedAt: e.svc.Now()}
	if err := e.store.SaveDevice(e.ctx, d); err != nil {
		t.Fatal(err)
	}
	return d
}

func (e *testEnv) credentials(t *testing.T) []model.Credential {
	t.Helper()
	cs, err := e.store.ListCredentials(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func TestGrantAccessRollbackLeavesNoCredentialAndSuccessDeploys(t *testing.T) {
	e := newTestEnv(t)
	srv := e.addServer(t, "tokyo", 18443)
	dev := e.addDevice(t, "MacBook")

	// Failure path: pending credential must be removed, version untouched.
	e.remote.failNextApply(srv.ID)
	_, err := e.svc.GrantAccess(e.ctx, dev.ID, srv.ID, nil)
	if err == nil {
		t.Fatal("grant succeeded despite remote apply failure")
	}
	re, ok := remote.AsError(err)
	if !ok || !re.RolledBack {
		t.Fatalf("expected rolled-back remote error, got %v", err)
	}
	if cs := e.credentials(t); len(cs) != 0 {
		t.Fatalf("credential left behind after failed grant: %+v", cs)
	}
	if got, _ := e.store.GetServer(e.ctx, srv.ID); got.ConfigVersion != 0 {
		t.Fatalf("config version advanced after failed grant: %d", got.ConfigVersion)
	}
	if e.remote.currentConfig(srv.ID) != "" {
		t.Fatal("remote config changed after failed grant")
	}

	// Success path.
	res, err := e.svc.GrantAccess(e.ctx, dev.ID, srv.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	credID, _ := res["credential_id"].(string)
	cs := e.credentials(t)
	if len(cs) != 1 || cs[0].ID != credID || cs[0].State != model.CredentialActive {
		t.Fatalf("credentials after grant: %+v", cs)
	}
	if err := ss2022.ValidateKey(srv.Method, cs[0].PSK); err != nil {
		t.Fatalf("generated credential key invalid: %v", err)
	}
	if cs[0].PSK == srv.ServerPSK {
		t.Fatal("credential reused server PSK")
	}
	if err := ss2022.ValidateUserName(cs[0].UserName); err != nil {
		t.Fatal(err)
	}
	got, _ := e.store.GetServer(e.ctx, srv.ID)
	if got.ConfigVersion != 1 || got.LastDeployedAt == nil || got.Status != model.ServerStatusReady {
		t.Fatalf("server after grant: %+v", got)
	}
	remoteCfg, err := singbox.ParseServerConfig([]byte(e.remote.currentConfig(srv.ID)))
	if err != nil {
		t.Fatal(err)
	}
	if len(remoteCfg.Inbounds[0].Users) != 1 || remoteCfg.Inbounds[0].Users[0].Name != cs[0].UserName || remoteCfg.Inbounds[0].Password != srv.ServerPSK {
		t.Fatalf("remote config mismatch: %+v", remoteCfg.Inbounds[0])
	}
	versions, _ := e.store.ListConfigVersions(e.ctx, srv.ID)
	if len(versions) != 1 || versions[0].Version != 1 || len(versions[0].Users) != 1 || versions[0].ServerPSK != srv.ServerPSK {
		t.Fatalf("config versions: %+v", versions)
	}
	// Duplicate grant rejected.
	if _, err := e.svc.GrantAccess(e.ctx, dev.ID, srv.ID, nil); err == nil {
		t.Fatal("duplicate grant allowed")
	}
	// Audit log must never contain PSK or user secret material.
	rows, _ := e.audit.List(e.ctx, 100, 0)
	raw, _ := json.Marshal(rows)
	for _, secret := range []string{cs[0].PSK, srv.ServerPSK} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("audit log leaked key material")
		}
	}
}

func TestRotateDeviceKeyFailureKeepsOldKey(t *testing.T) {
	e := newTestEnv(t)
	srv := e.addServer(t, "tokyo", 18443)
	dev := e.addDevice(t, "MacBook")
	res, err := e.svc.GrantAccess(e.ctx, dev.ID, srv.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	credID := res["credential_id"].(string)
	oldCred, _ := e.store.GetCredential(e.ctx, credID)
	oldCfg := e.remote.currentConfig(srv.ID)

	e.remote.failNextApply(srv.ID)
	if _, err := e.svc.RotateDeviceKey(e.ctx, credID, nil); err == nil {
		t.Fatal("rotation succeeded despite remote failure")
	}
	afterFail, _ := e.store.GetCredential(e.ctx, credID)
	if afterFail.PSK != oldCred.PSK {
		t.Fatal("local PSK changed after failed rotation")
	}
	if e.remote.currentConfig(srv.ID) != oldCfg {
		t.Fatal("remote config changed after failed rotation")
	}
	if s, _ := e.store.GetServer(e.ctx, srv.ID); s.ConfigVersion != 1 {
		t.Fatalf("version advanced after failed rotation: %d", s.ConfigVersion)
	}

	if _, err := e.svc.RotateDeviceKey(e.ctx, credID, nil); err != nil {
		t.Fatal(err)
	}
	rotated, _ := e.store.GetCredential(e.ctx, credID)
	if rotated.PSK == oldCred.PSK || ss2022.ValidateKey(srv.Method, rotated.PSK) != nil || rotated.RotatedAt == nil {
		t.Fatalf("rotated credential invalid: %+v", rotated)
	}
	newCfg, _ := singbox.ParseServerConfig([]byte(e.remote.currentConfig(srv.ID)))
	if len(newCfg.Inbounds[0].Users) != 1 || newCfg.Inbounds[0].Users[0].Password != rotated.PSK || newCfg.Inbounds[0].Password != srv.ServerPSK {
		t.Fatalf("remote config not updated with rotated key: %+v", newCfg.Inbounds[0])
	}
	if s, _ := e.store.GetServer(e.ctx, srv.ID); s.ConfigVersion != 2 {
		t.Fatalf("version after rotation = %d, want 2", s.ConfigVersion)
	}
}

func TestRotateServerKeyFailureKeepsAllKeysAndSuccessRotatesAll(t *testing.T) {
	e := newTestEnv(t)
	srv := e.addServer(t, "tokyo", 18443)
	dev1 := e.addDevice(t, "MacBook")
	dev2 := e.addDevice(t, "iPhone")
	r1, err := e.svc.GrantAccess(e.ctx, dev1.ID, srv.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := e.svc.GrantAccess(e.ctx, dev2.ID, srv.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	c1, _ := e.store.GetCredential(e.ctx, r1["credential_id"].(string))
	c2, _ := e.store.GetCredential(e.ctx, r2["credential_id"].(string))
	oldServer, _ := e.store.GetServer(e.ctx, srv.ID)
	oldCfg := e.remote.currentConfig(srv.ID)

	e.remote.failNextApply(srv.ID)
	if _, err := e.svc.RotateServerKey(e.ctx, srv.ID, nil); err == nil {
		t.Fatal("server rotation succeeded despite remote failure")
	}
	srvAfterFail, _ := e.store.GetServer(e.ctx, srv.ID)
	c1f, _ := e.store.GetCredential(e.ctx, c1.ID)
	c2f, _ := e.store.GetCredential(e.ctx, c2.ID)
	if srvAfterFail.ServerPSK != oldServer.ServerPSK || c1f.PSK != c1.PSK || c2f.PSK != c2.PSK {
		t.Fatal("keys changed locally after failed server rotation")
	}
	if e.remote.currentConfig(srv.ID) != oldCfg {
		t.Fatal("remote config changed after failed server rotation")
	}
	if srvAfterFail.ConfigVersion != oldServer.ConfigVersion {
		t.Fatal("version advanced after failed server rotation")
	}

	res, err := e.svc.RotateServerKey(e.ctx, srv.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res["rotated_credentials"].(int) != 2 {
		t.Fatalf("rotated_credentials = %v", res["rotated_credentials"])
	}
	srvNew, _ := e.store.GetServer(e.ctx, srv.ID)
	c1n, _ := e.store.GetCredential(e.ctx, c1.ID)
	c2n, _ := e.store.GetCredential(e.ctx, c2.ID)
	if srvNew.ServerPSK == oldServer.ServerPSK {
		t.Fatal("server PSK not rotated")
	}
	if c1n.PSK == c1.PSK || c2n.PSK == c2.PSK || c1n.PSK == c2n.PSK || c1n.PSK == srvNew.ServerPSK {
		t.Fatal("user PSKs not uniquely rotated")
	}
	for _, c := range []*model.Credential{c1n, c2n} {
		if err := ss2022.ValidateKey(srvNew.Method, c.PSK); err != nil {
			t.Fatal(err)
		}
	}
	cfg, _ := singbox.ParseServerConfig([]byte(e.remote.currentConfig(srv.ID)))
	if cfg.Inbounds[0].Password != srvNew.ServerPSK || len(cfg.Inbounds[0].Users) != 2 {
		t.Fatalf("new remote config mismatch: %+v", cfg.Inbounds[0])
	}
	for _, u := range cfg.Inbounds[0].Users {
		if u.Name == c1n.UserName && u.Password != c1n.PSK {
			t.Fatal("remote config user 1 key mismatch")
		}
		if u.Name == c2n.UserName && u.Password != c2n.PSK {
			t.Fatal("remote config user 2 key mismatch")
		}
	}
}

func TestDeviceDisableAcrossServersCompensatesOnFailure(t *testing.T) {
	e := newTestEnv(t)
	srvA := e.addServer(t, "tokyo", 18443)
	srvB := e.addServer(t, "osaka", 18444)
	// Deterministic IDs so srvA is processed before srvB (sorted by ID).
	oldA, oldB := srvA.ID, srvB.ID
	srvA.ID = strings.Repeat("1", 32)
	srvB.ID = strings.Repeat("2", 32)
	_ = e.db.DeleteRecord(e.ctx, store.TypeServer, oldA)
	_ = e.db.DeleteRecord(e.ctx, store.TypeServer, oldB)
	if err := e.store.SaveServer(e.ctx, srvA); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SaveServer(e.ctx, srvB); err != nil {
		t.Fatal(err)
	}
	dev := e.addDevice(t, "MacBook")
	other := e.addDevice(t, "iPad")
	if _, err := e.svc.GrantAccess(e.ctx, dev.ID, srvA.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.GrantAccess(e.ctx, dev.ID, srvB.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.GrantAccess(e.ctx, other.ID, srvA.ID, nil); err != nil {
		t.Fatal(err)
	}
	// Server B fails when disabling. Server A must be compensated back to the old config.
	e.remote.failNextApply(srvB.ID)
	if _, err := e.svc.ChangeDeviceStatus(e.ctx, dev.ID, "disable", nil); err == nil {
		t.Fatal("disable succeeded despite server B failure")
	}
	d, _ := e.store.GetDevice(e.ctx, dev.ID)
	if d.Status != model.DeviceStatusActive {
		t.Fatalf("device status changed after failed disable: %s", d.Status)
	}
	sa, _ := e.store.GetServer(e.ctx, srvA.ID)
	sb, _ := e.store.GetServer(e.ctx, srvB.ID)
	if sa.ConfigVersion != 2 || sb.ConfigVersion != 1 {
		t.Fatalf("versions changed after compensation: A=%d B=%d", sa.ConfigVersion, sb.ConfigVersion)
	}
	cfgA, _ := singbox.ParseServerConfig([]byte(e.remote.currentConfig(srvA.ID)))
	cfgB, _ := singbox.ParseServerConfig([]byte(e.remote.currentConfig(srvB.ID)))
	if len(cfgA.Inbounds[0].Users) != 2 || len(cfgB.Inbounds[0].Users) != 1 {
		t.Fatalf("remote configs not restored after compensation: A users=%d B users=%d", len(cfgA.Inbounds[0].Users), len(cfgB.Inbounds[0].Users))
	}
	// Verify compensation actually re-applied with the device credential present on A.
	foundComp := false
	for _, c := range e.remote.calls {
		if c.ServerID == srvA.ID && c.Op == protocol.OpConfigApply {
			var p protocol.ApplyParams
			_ = json.Unmarshal([]byte(c.Params), &p)
			cfg, err := singbox.ParseServerConfig(p.Config)
			if err == nil && len(cfg.Inbounds[0].Users) == 2 {
				foundComp = true
			}
		}
	}
	if !foundComp {
		t.Fatal("no compensating deployment with original config observed")
	}

	// Successful disable.
	if _, err := e.svc.ChangeDeviceStatus(e.ctx, dev.ID, "disable", nil); err != nil {
		t.Fatal(err)
	}
	d, _ = e.store.GetDevice(e.ctx, dev.ID)
	if d.Status != model.DeviceStatusDisabled {
		t.Fatalf("device status = %s", d.Status)
	}
	cfgA, _ = singbox.ParseServerConfig([]byte(e.remote.currentConfig(srvA.ID)))
	cfgB, _ = singbox.ParseServerConfig([]byte(e.remote.currentConfig(srvB.ID)))
	if len(cfgA.Inbounds[0].Users) != 1 || len(cfgB.Inbounds[0].Users) != 0 {
		t.Fatalf("after disable: A users=%d B users=%d", len(cfgA.Inbounds[0].Users), len(cfgB.Inbounds[0].Users))
	}
	// Credentials remain active in Vault but disabled device is excluded.
	for _, c := range e.credentials(t) {
		if c.DeviceID == dev.ID && c.State != model.CredentialActive {
			t.Fatalf("credential state changed on disable: %+v", c)
		}
	}
	// Rotating a key of a disabled device is refused.
	for _, c := range e.credentials(t) {
		if c.DeviceID == dev.ID && c.ServerID == srvA.ID {
			if _, err := e.svc.RotateDeviceKey(e.ctx, c.ID, nil); err == nil {
				t.Fatal("rotated key for disabled device")
			}
		}
	}
	// Re-enable.
	if _, err := e.svc.ChangeDeviceStatus(e.ctx, dev.ID, "enable", nil); err != nil {
		t.Fatal(err)
	}
	cfgA, _ = singbox.ParseServerConfig([]byte(e.remote.currentConfig(srvA.ID)))
	cfgB, _ = singbox.ParseServerConfig([]byte(e.remote.currentConfig(srvB.ID)))
	if len(cfgA.Inbounds[0].Users) != 2 || len(cfgB.Inbounds[0].Users) != 1 {
		t.Fatalf("after enable: A users=%d B users=%d", len(cfgA.Inbounds[0].Users), len(cfgB.Inbounds[0].Users))
	}
	// Revoke device: removed from both servers, all its credentials revoked; other device unaffected.
	if _, err := e.svc.ChangeDeviceStatus(e.ctx, dev.ID, "revoke", nil); err != nil {
		t.Fatal(err)
	}
	d, _ = e.store.GetDevice(e.ctx, dev.ID)
	if d.Status != model.DeviceStatusRevoked {
		t.Fatalf("device status = %s", d.Status)
	}
	cfgA, _ = singbox.ParseServerConfig([]byte(e.remote.currentConfig(srvA.ID)))
	cfgB, _ = singbox.ParseServerConfig([]byte(e.remote.currentConfig(srvB.ID)))
	if len(cfgA.Inbounds[0].Users) != 1 || len(cfgB.Inbounds[0].Users) != 0 {
		t.Fatalf("after revoke: A users=%d B users=%d", len(cfgA.Inbounds[0].Users), len(cfgB.Inbounds[0].Users))
	}
	for _, c := range e.credentials(t) {
		if c.DeviceID == dev.ID && c.State != model.CredentialRevoked {
			t.Fatalf("credential not revoked: %+v", c)
		}
		if c.DeviceID == other.ID && c.State != model.CredentialActive {
			t.Fatalf("unrelated credential affected: %+v", c)
		}
	}
	// Revoking again is idempotent; granting to revoked device is refused.
	if _, err := e.svc.ChangeDeviceStatus(e.ctx, dev.ID, "revoke", nil); err != nil {
		t.Fatalf("idempotent revoke failed: %v", err)
	}
	if _, err := e.svc.GrantAccess(e.ctx, dev.ID, srvA.ID, nil); err == nil {
		t.Fatal("granted access to revoked device")
	}
}

func TestRevokeCredentialFailureKeepsAccessThenSucceeds(t *testing.T) {
	e := newTestEnv(t)
	srv := e.addServer(t, "tokyo", 18443)
	dev := e.addDevice(t, "MacBook")
	res, err := e.svc.GrantAccess(e.ctx, dev.ID, srv.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	credID := res["credential_id"].(string)
	oldCfg := e.remote.currentConfig(srv.ID)
	e.remote.failNextApply(srv.ID)
	if _, err := e.svc.RevokeCredential(e.ctx, credID, nil); err == nil {
		t.Fatal("revoke succeeded despite remote failure")
	}
	cred, _ := e.store.GetCredential(e.ctx, credID)
	if cred.State != model.CredentialActive || cred.RevokedAt != nil {
		t.Fatal("credential revoked locally after failed deployment")
	}
	if e.remote.currentConfig(srv.ID) != oldCfg {
		t.Fatal("remote config changed after failed revoke")
	}
	if _, err := e.svc.RevokeCredential(e.ctx, credID, nil); err != nil {
		t.Fatal(err)
	}
	cred, _ = e.store.GetCredential(e.ctx, credID)
	if cred.State != model.CredentialRevoked || cred.RevokedAt == nil {
		t.Fatalf("credential not revoked: %+v", cred)
	}
	cfg, _ := singbox.ParseServerConfig([]byte(e.remote.currentConfig(srv.ID)))
	if len(cfg.Inbounds[0].Users) != 0 {
		t.Fatal("revoked user still present in remote config")
	}
	if s, _ := e.store.GetServer(e.ctx, srv.ID); s.ConfigVersion != 2 {
		t.Fatalf("config version = %d, want 2", s.ConfigVersion)
	}
}

func TestInstallAndServiceActionsWithFakeRemote(t *testing.T) {
	e := newTestEnv(t)
	srv := e.addServer(t, "fresh", 18443)
	srv.Status = model.ServerStatusBootstrapped
	srv.SingBoxVersion = ""
	srv.ServiceStatus = "inactive"
	if err := e.store.SaveServer(e.ctx, srv); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.InstallSingBox(e.ctx, srv.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res["version"] != singbox.PinnedVersion {
		t.Fatalf("install result = %+v", res)
	}
	if res["firewall_status"] != "ufw-allowed" || !strings.Contains(fmt.Sprint(res["firewall_note"]), "ufw") {
		t.Fatalf("install result missing firewall metadata: %+v", res)
	}
	got, _ := e.store.GetServer(e.ctx, srv.ID)
	if got.Status != model.ServerStatusReady || got.SingBoxVersion != singbox.PinnedVersion || got.ConfigVersion != 1 || got.ServiceStatus != "active" {
		t.Fatalf("server after install: %+v", got)
	}
	if _, err := e.svc.ServiceAction(e.ctx, srv.ID, "stop", nil); err != nil {
		t.Fatal(err)
	}
	got, _ = e.store.GetServer(e.ctx, srv.ID)
	if got.ServiceStatus != "inactive" {
		t.Fatalf("service status after stop = %q", got.ServiceStatus)
	}
	if _, err := e.svc.ServiceAction(e.ctx, srv.ID, "reboot", nil); err == nil {
		t.Fatal("invalid service action accepted")
	}
	info, err := e.svc.RefreshServer(e.ctx, srv.ID)
	if err != nil || info.Arch != "amd64" {
		t.Fatalf("refresh: %+v, %v", info, err)
	}
	// Applying config on a server that is not ready must fail without remote call.
	notReady := e.addServer(t, "not-ready", 18445)
	notReady.Status = model.ServerStatusError
	_ = e.store.SaveServer(e.ctx, notReady)
	if _, err := e.svc.ApplyCurrentConfig(e.ctx, notReady.ID, nil); err == nil {
		t.Fatal("config applied on non-ready server")
	}
}
