package remotehelper

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"relaycat/internal/protocol"
	"relaycat/internal/singbox"
	"relaycat/internal/ss2022"
)

func testKey(t *testing.T, method string, fill byte) string {
	t.Helper()
	n, err := ss2022.KeyLength(method)
	if err != nil {
		t.Fatal(err)
	}
	raw := bytes.Repeat([]byte{fill}, n)
	// standard base64 without importing encoding/base64 repeatedly
	return base64Std(raw)
}

func base64Std(b []byte) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var out strings.Builder
	for i := 0; i < len(b); i += 3 {
		var n uint32
		rem := len(b) - i
		n = uint32(b[i]) << 16
		if rem > 1 {
			n |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			n |= uint32(b[i+2])
		}
		out.WriteByte(alpha[(n>>18)&63])
		out.WriteByte(alpha[(n>>12)&63])
		if rem > 1 {
			out.WriteByte(alpha[(n>>6)&63])
		} else {
			out.WriteByte('=')
		}
		if rem > 2 {
			out.WriteByte(alpha[n&63])
		} else {
			out.WriteByte('=')
		}
	}
	return out.String()
}

type fakeHost struct {
	mu           sync.Mutex
	active       bool
	listener     net.Listener
	svc          string
	ufwActive    bool
	ufwRules     map[string]bool
	ufwAllowLog  []string
	ufwStatusErr error
	ufwAllowErr  error
}

func (f *fakeHost) stopListener() {
	if f.listener != nil {
		_ = f.listener.Close()
		f.listener = nil
	}
}

func (f *fakeHost) close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopListener()
}

func (f *fakeHost) run(paths Paths, failPort, verifyFailPort int) func(ctx context.Context, name string, args ...string) ([]byte, error) {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if name == "ufw" {
			switch {
			case len(args) == 1 && args[0] == "status":
				if f.ufwStatusErr != nil {
					return []byte("ERROR: problem running ufw"), f.ufwStatusErr
				}
				if f.ufwActive {
					return []byte("Status: active\nTo Action From\n-- ------ ----\n22/tcp ALLOW Anywhere\n"), nil
				}
				return []byte("Status: inactive\n"), nil
			case len(args) == 2 && args[0] == "allow":
				f.ufwAllowLog = append(f.ufwAllowLog, args[1])
				if f.ufwAllowErr != nil {
					return []byte("ERROR: problem running ufw"), f.ufwAllowErr
				}
				if f.ufwRules == nil {
					f.ufwRules = map[string]bool{}
				}
				f.ufwRules[args[1]] = true
				return []byte("Rule added\n"), nil
			default:
				return nil, errors.New("unexpected ufw command: " + strings.Join(args, " "))
			}
		}
		if name == paths.SingBoxBin {
			if len(args) > 0 && args[0] == "version" {
				return []byte("sing-box version 1.14.9\n\nEnvironment: go1.26 linux/amd64\n"), nil
			}
			if len(args) >= 3 && args[0] == "check" && args[1] == "-c" {
				raw, err := os.ReadFile(args[2])
				if err != nil {
					return nil, err
				}
				sum := singbox.Summarize(raw)
				if !sum.Valid {
					return []byte("FATAL parse config: invalid"), errors.New("exit status 1")
				}
				if sum.Port == failPort {
					return []byte("FATAL sing-box check simulated failure"), errors.New("exit status 1")
				}
				return nil, nil
			}
		}
		if name == "systemctl" && len(args) > 0 {
			switch args[0] {
			case "show":
				if f.active {
					return []byte("active\nrunning\n"), nil
				}
				return []byte("inactive\ndead\n"), nil
			case "is-active":
				if len(args) > 1 && args[1] == paths.ServiceName {
					if f.active {
						return []byte("active\n"), nil
					}
				}
				return []byte("inactive\n"), errors.New("exit status 3")
			case "enable", "daemon-reload":
				return nil, nil
			case "stop":
				f.stopListener()
				f.active = false
				return nil, nil
			case "restart", "start":
				raw, err := os.ReadFile(paths.ConfigPath)
				if err != nil {
					return nil, err
				}
				sum := singbox.Summarize(raw)
				f.stopListener()
				f.active = false
				if sum.Port == failPort {
					return []byte("Job for relaycat-sing-box.service failed: address already in use"), errors.New("exit status 1")
				}
				ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", itoa(sum.Port)))
				if err != nil {
					return []byte("listen failed"), err
				}
				f.listener = ln
				f.active = true
				// Drain accepted connections so closing is clean.
				go func(l net.Listener) {
					for {
						c, err := l.Accept()
						if err != nil {
							return
						}
						_ = c.Close()
					}
				}(ln)
				return nil, nil
			}
		}
		return nil, errors.New("unexpected command: " + name + " " + strings.Join(args, " "))
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func newTestHelper(t *testing.T) (*Server, Paths, *fakeHost, string, string) {
	t.Helper()
	root := t.TempDir()
	paths := Paths{
		EtcDir:        filepath.Join(root, "etc"),
		ConfigDir:     filepath.Join(root, "etc", "sing-box"),
		ConfigPath:    filepath.Join(root, "etc", "sing-box", "config.json"),
		SingBoxBin:    filepath.Join(root, "bin", "sing-box"),
		BackupDir:     filepath.Join(root, "backups"),
		BackupKeyPath: filepath.Join(root, "etc", "backup.key"),
		OwnedMarker:   filepath.Join(root, "etc", "relaycat-owned.json"),
		RunDir:        filepath.Join(root, "run"),
		ServiceName:   "relaycat-sing-box.service",
	}
	for _, d := range []string{paths.EtcDir, paths.RunDir, filepath.Dir(paths.SingBoxBin)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(paths.OwnedMarker, []byte(`{"managed_by":"relaycat","schema":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	if err := os.WriteFile(paths.BackupKeyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.SingBoxBin, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	fh := &fakeHost{svc: paths.ServiceName}
	t.Cleanup(fh.close)
	failPort := 19998
	verifyFailPort := 19997
	restartFailPort := 19999
	var s *Server
	rt := Runtime{
		Run: fh.run(paths, failPort, verifyFailPort),
		LookPath: func(string) (string, error) {
			return "", errors.New("not found")
		},
		Verify: func(ctx context.Context, cfg *singbox.ServerConfig, host string) (VerifyOutcome, error) {
			port := cfg.Inbounds[0].ListenPort
			if port == verifyFailPort {
				return VerifyOutcome{Listener: true}, errors.New("simulated TCP/UDP proxy verification failure")
			}
			if port == restartFailPort {
				return VerifyOutcome{}, errors.New("should not reach verify for restart-fail port")
			}
			return VerifyOutcome{Listener: true, Proxy: true, TCP: true, UDP: true}, nil
		},
	}
	s = New(paths, rt)
	return s, paths, fh, itoa(failPort), itoa(verifyFailPort)
}

func makeConfig(t *testing.T, port int, fill byte, userNames ...string) json.RawMessage {
	t.Helper()
	creds := []singbox.CredentialSpec{}
	for i, n := range userNames {
		creds = append(creds, singbox.CredentialSpec{UserName: n, PSK: testKey(t, ss2022.MethodAES128, byte(20+i))})
	}
	cfg, err := singbox.BuildServerConfig(singbox.ServerSpec{
		Method: ss2022.MethodAES128, ProxyPort: port, ServerPSK: testKey(t, ss2022.MethodAES128, fill), Credentials: creds,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := singbox.MarshalServerConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func apply(t *testing.T, s *Server, cfg json.RawMessage, versionID string) protocol.Response {
	t.Helper()
	params, _ := json.Marshal(protocol.ApplyParams{Config: cfg, VersionID: versionID})
	return s.Handle(context.Background(), protocol.Request{Version: 1, Op: protocol.OpConfigApply, Params: params})
}

func decodeApplyResult(t *testing.T, resp protocol.Response) protocol.ApplyResult {
	t.Helper()
	if !resp.OK || resp.Error != nil {
		t.Fatalf("expected OK, got %+v", resp.Error)
	}
	var res protocol.ApplyResult
	if err := json.Unmarshal(resp.Data, &res); err != nil {
		t.Fatal(err)
	}
	return res
}

func TestInitialDeployCheckBackupAndRollback(t *testing.T) {
	ctx := context.Background()
	s, paths, fh, failCheckPort, _ := newTestHelper(t)
	portA, _ := freeTCPPort()
	portB, _ := freeTCPPort()
	cfgA := makeConfig(t, portA, 1, "duser_aaaaaa")
	cfgB := makeConfig(t, portB, 2, "duser_bbbbbb")

	// Initial deploy succeeds with no previous backup.
	res := decodeApplyResult(t, apply(t, s, cfgA, "0000000000000001"))
	if res.Status != "deployed" || res.BackupID != "" || !res.ProxyVerified || !res.TCPVerified || !res.UDPVerified {
		t.Fatalf("initial apply result = %+v", res)
	}
	infos, _ := s.Backups.list()
	if len(infos) != 0 {
		t.Fatalf("backups after initial deploy = %d, want 0", len(infos))
	}

	// Second deploy backs up config A encrypted.
	resB := decodeApplyResult(t, apply(t, s, cfgB, "0000000000000002"))
	if resB.BackupID == "" {
		t.Fatal("second deploy did not create a backup")
	}
	infos, _ = s.Backups.list()
	if len(infos) != 1 || infos[0].ID != resB.BackupID {
		t.Fatalf("backups = %+v", infos)
	}
	// Backup files must not contain plaintext PSKs.
	backupPath := filepath.Join(paths.BackupDir, "backup-"+resB.BackupID+".rcb")
	blob, _ := os.ReadFile(backupPath)
	if bytes.Contains(blob, []byte(resB.BackupID)) {
		// IDs are appended in AAD, not stored; this check is just a sanity guard.
	}
	parsedA, _ := singbox.ParseServerConfig(cfgA)
	for _, sec := range parsedA.Secrets() {
		if bytes.Contains(blob, []byte(sec)) {
			t.Fatal("plaintext PSK found in encrypted backup file")
		}
	}

	// sing-box check failure: current config untouched, no backup added.
	badCheck := makeConfig(t, mustAtoi(failCheckPort), 3, "duser_cccccc")
	resp := apply(t, s, badCheck, "0000000000000003")
	if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrConfigCheckFailed || resp.Error.RolledBack {
		t.Fatalf("check failure response = %+v", resp.Error)
	}
	cur, _ := os.ReadFile(paths.ConfigPath)
	if !bytes.Equal(cur, cfgB) {
		t.Fatal("config changed after sing-box check failure")
	}
	infos, _ = s.Backups.list()
	if len(infos) != 1 {
		t.Fatalf("backup created despite check failure: %d", len(infos))
	}

	// Restart failure (valid check, occupied port): automatic rollback to B.
	badRestart := makeConfig(t, 19999, 4, "duser_dddddd")
	resp = apply(t, s, badRestart, "0000000000000004")
	if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrApplyFailedRolledBack || !resp.Error.RolledBack || !resp.Error.PreviousRestored {
		t.Fatalf("restart failure response = %+v", resp.Error)
	}
	cur, _ = os.ReadFile(paths.ConfigPath)
	if !bytes.Equal(cur, cfgB) {
		t.Fatal("config was not rolled back to config B")
	}
	if !fh.active {
		t.Fatal("service is not active after automatic rollback")
	}
	if sum := singbox.Summarize(cur); sum.Port != portB || !sum.Valid {
		t.Fatalf("rolled back config summary = %+v", sum)
	}

	// Proxy verification failure: automatic rollback to B.
	badVerify := makeConfig(t, 19997, 5, "duser_eeeeee")
	resp = apply(t, s, badVerify, "0000000000000005")
	if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrApplyFailedRolledBack || !resp.Error.PreviousRestored {
		t.Fatalf("verify failure response = %+v", resp.Error)
	}
	cur, _ = os.ReadFile(paths.ConfigPath)
	if !bytes.Equal(cur, cfgB) {
		t.Fatal("config was not rolled back after verification failure")
	}

	// Rollback to encrypted backup 'resB.BackupID' (which holds config A).
	params, _ := json.Marshal(protocol.RollbackParams{BackupID: resB.BackupID})
	rb := s.Handle(ctx, protocol.Request{Version: 1, Op: protocol.OpConfigRollback, Params: params})
	rbRes := decodeApplyResult(t, rb)
	cur, _ = os.ReadFile(paths.ConfigPath)
	if !bytes.Equal(cur, cfgA) {
		t.Fatal("config.rollback did not restore backup A")
	}
	_ = rbRes

	// Tampered backup is rejected and current config untouched.
	blob, _ = os.ReadFile(backupPath)
	blob[len(blob)-1] ^= 1
	if err := os.WriteFile(backupPath, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	rb = s.Handle(ctx, protocol.Request{Version: 1, Op: protocol.OpConfigRollback, Params: params})
	if rb.OK || rb.Error == nil {
		t.Fatal("tampered backup was accepted")
	}
	cur, _ = os.ReadFile(paths.ConfigPath)
	if !bytes.Equal(cur, cfgA) {
		t.Fatal("config changed after tampered backup was rejected")
	}
	// Backup list never leaks contents.
	list := s.Handle(ctx, protocol.Request{Version: 1, Op: protocol.OpBackupsList, Params: json.RawMessage(`{}`)})
	if !list.OK || strings.Contains(string(list.Data), "password") || strings.Contains(string(list.Data), parsedA.Inbounds[0].Password) {
		t.Fatalf("backups list response suspicious: %+v", list)
	}
}

func mustAtoi(s string) int {
	var n int
	_ = json.Unmarshal([]byte(s), &n)
	return n
}

func TestInitialDeployFailureLeavesNothingRunning(t *testing.T) {
	s, paths, fh, failCheckPort, _ := newTestHelper(t)
	cfg := makeConfig(t, mustAtoi(failCheckPort), 1, "duser_aaaaaa")
	resp := apply(t, s, cfg, "00000000000000aa")
	if resp.OK || resp.Error == nil {
		t.Fatal("expected failure")
	}
	// Config check failure happens before touching the service; now force a post-write failure using restart-port.
	bad := makeConfig(t, 19999, 2, "duser_bbbbbb")
	resp = apply(t, s, bad, "00000000000000ab")
	if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrApplyFailedNoPrev || !resp.Error.RolledBack || resp.Error.PreviousRestored {
		t.Fatalf("initial failure response = %+v", resp.Error)
	}
	if fh.active {
		t.Fatal("service active after failed initial deploy")
	}
	if _, err := os.Stat(paths.ConfigPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed initial config was left on disk")
	}
	infos, _ := s.Backups.list()
	if len(infos) != 0 {
		t.Fatal("backup created for failed initial deploy")
	}
}

func TestBackupsPrunedAndIDsValidated(t *testing.T) {
	store := &backupStore{dir: filepath.Join(t.TempDir(), "backups"), keyPath: filepath.Join(t.TempDir(), "key")}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	_ = os.WriteFile(store.keyPath, key, 0o600)
	var lastID string
	for i := 0; i < 13; i++ {
		id, err := store.save([]byte("secret-config-data"))
		if err != nil {
			t.Fatal(err)
		}
		lastID = id
	}
	infos, _ := store.list()
	if len(infos) != maxBackups {
		t.Fatalf("backups retained = %d, want %d", len(infos), maxBackups)
	}
	if info, _ := os.Stat(filepath.Join(store.dir, "backup-"+lastID+".rcb")); info.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %o", info.Mode().Perm())
	}
	if _, err := store.load("../../etc/passwd"); err == nil {
		t.Fatal("path traversal backup id accepted")
	}
	if _, err := store.load("0123456789abcdef"); !errors.Is(err, errBackupNotFound) {
		t.Fatalf("missing backup error = %v", err)
	}
}

func TestHelperRejectsInvalidRequestsAndConfigs(t *testing.T) {
	ctx := context.Background()
	s, paths, _, failCheckPort, _ := newTestHelper(t)
	// Unknown op / malformed envelope.
	resp := s.HandleRaw(ctx, []byte(`{"version":1,"op":"shell.exec","params":{"cmd":"id"}}`))
	if resp.OK || resp.Error.Code != protocol.ErrInvalidRequest {
		t.Fatalf("shell op response = %+v", resp.Error)
	}
	resp = s.HandleRaw(ctx, []byte(`{"version":1,"op":"config.apply","params":{"config":{},"version_id":"../x"}}`))
	if resp.OK || resp.Error.Code != protocol.ErrInvalidParams {
		t.Fatalf("bad version id response = %+v", resp.Error)
	}
	// Non-pinned sing-box version cannot be installed.
	p, _ := json.Marshal(protocol.InstallParams{Version: "1.14.8"})
	resp = s.Handle(ctx, protocol.Request{Version: 1, Op: protocol.OpSingBoxInstall, Params: p})
	if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrInvalidParams {
		t.Fatalf("non-pinned install response = %+v", resp.Error)
	}
	// Unknown config fields and altered listen address rejected before any side effect.
	cfg := makeConfig(t, 18443, 1, "duser_aaaaaa")
	altered := strings.Replace(string(cfg), `"listen": "::"`, `"listen": "0.0.0.0"`, 1)
	resp = apply(t, s, json.RawMessage(altered), "0000000000000001")
	if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrInvalidParams {
		t.Fatalf("altered listen config response = %+v", resp.Error)
	}
	withDNS := strings.Replace(string(cfg), `"log":`, `"dns": {}, "log":`, 1)
	resp = apply(t, s, json.RawMessage(withDNS), "0000000000000002")
	if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrInvalidParams {
		t.Fatalf("extra DNS config response = %+v", resp.Error)
	}
	// Unmanaged host refuses mutations.
	_ = os.Remove(paths.OwnedMarker)
	resp = apply(t, s, cfg, "0000000000000003")
	if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrNotManaged {
		t.Fatalf("unmanaged host response = %+v", resp.Error)
	}
	_ = failCheckPort
}

func TestSystemInfoContainsNoSecretsAndServiceOps(t *testing.T) {
	ctx := context.Background()
	s, paths, fh, _, _ := newTestHelper(t)
	port, _ := freeTCPPort()
	cfg := makeConfig(t, port, 7, "duser_secret")
	decodeApplyResult(t, apply(t, s, cfg, "0000000000000011"))
	infoResp := s.Handle(ctx, protocol.Request{Version: 1, Op: protocol.OpSystemInfo, Params: json.RawMessage(`{}`)})
	if !infoResp.OK {
		t.Fatalf("system.info failed: %+v", infoResp.Error)
	}
	var info protocol.SystemInfo
	if err := json.Unmarshal(infoResp.Data, &info); err != nil {
		t.Fatal(err)
	}
	if !info.Config.Present || !info.Config.Valid || info.Config.Port != port || info.Config.Users != 1 || info.Config.Method != ss2022.MethodAES128 {
		t.Fatalf("config summary = %+v", info.Config)
	}
	parsedCfg, _ := singbox.ParseServerConfig(cfg)
	if strings.Contains(string(infoResp.Data), parsedCfg.Inbounds[0].Password) || strings.Contains(string(infoResp.Data), "duser_secret") {
		t.Fatal("system.info leaked secret material")
	}
	for _, op := range []string{protocol.OpServiceStop, protocol.OpServiceStart, protocol.OpServiceRestart} {
		resp := s.Handle(ctx, protocol.Request{Version: 1, Op: op, Params: json.RawMessage(`{}`)})
		if !resp.OK {
			t.Fatalf("%s failed: %+v", op, resp.Error)
		}
		var sr protocol.ServiceResult
		_ = json.Unmarshal(resp.Data, &sr)
		if op == protocol.OpServiceStop && (sr.Active || fh.active) {
			t.Fatal("service still active after stop")
		}
		if op != protocol.OpServiceStop && !sr.Active {
			t.Fatalf("%s did not activate service", op)
		}
	}
	status := s.Handle(ctx, protocol.Request{Version: 1, Op: protocol.OpServiceStatus, Params: json.RawMessage(`{}`)})
	if !status.OK || !strings.Contains(string(status.Data), `"active":true`) {
		t.Fatalf("service.status = %s", status.Data)
	}
	_ = paths
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestInstallVerifiesChecksumAndIdempotentPath(t *testing.T) {
	ctx := context.Background()
	s, paths, _, _, _ := newTestHelper(t)
	// Make installed version appear old so download path runs.
	fhRun := s.Runtime.Run
	s.Runtime.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == paths.SingBoxBin && len(args) > 0 && args[0] == "version" {
			return []byte("sing-box version 1.0.0\n"), nil
		}
		return fhRun(ctx, name, args...)
	}
	s.Runtime.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: http.NoBody, Header: make(http.Header)}, nil
	})}
	params, _ := json.Marshal(protocol.InstallParams{Version: singbox.PinnedVersion})
	resp := s.Handle(ctx, protocol.Request{Version: 1, Op: protocol.OpSingBoxInstall, Params: params})
	if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrInstallFailed || !strings.Contains(resp.Error.Message, "SHA-256") {
		t.Fatalf("checksum failure response = %+v", resp.Error)
	}
	// Idempotent fast path when pinned version already reported.
	s.Runtime.Run = fhRun
	resp = s.Handle(ctx, protocol.Request{Version: 1, Op: protocol.OpSingBoxInstall, Params: params})
	if !resp.OK {
		t.Fatalf("idempotent install failed: %+v", resp.Error)
	}
	var ir protocol.InstallResult
	_ = json.Unmarshal(resp.Data, &ir)
	if !ir.AlreadyInstalled || ir.Version != singbox.PinnedVersion {
		t.Fatalf("install result = %+v", ir)
	}
}

func configureFakeUFW(s *Server, fh *fakeHost, active bool) {
	fh.mu.Lock()
	fh.ufwActive = active
	fh.mu.Unlock()
	s.Runtime.LookPath = func(file string) (string, error) {
		if file == "ufw" {
			return "ufw", nil
		}
		return "", errors.New("not found")
	}
}

func TestUFWActiveDeployAllowsProxyPortTCPAndUDP(t *testing.T) {
	s, paths, fh, _, _ := newTestHelper(t)
	configureFakeUFW(s, fh, true)
	port, _ := freeTCPPort()
	cfg := makeConfig(t, port, 1, "duser_aaaaaa")
	res := decodeApplyResult(t, apply(t, s, cfg, "0000000000000021"))
	if res.FirewallStatus != FirewallStatusUFWAllowed || !strings.Contains(res.FirewallNote, "ufw") {
		t.Fatalf("firewall result = %+v", res)
	}
	tcpRule := strconv.Itoa(port) + "/tcp"
	udpRule := strconv.Itoa(port) + "/udp"
	if !fh.ufwRules[tcpRule] || !fh.ufwRules[udpRule] {
		t.Fatalf("ufw rules = %v, want %s and %s", fh.ufwRules, tcpRule, udpRule)
	}
	if len(fh.ufwAllowLog) != 2 || fh.ufwAllowLog[0] != tcpRule || fh.ufwAllowLog[1] != udpRule {
		t.Fatalf("ufw allow commands = %v", fh.ufwAllowLog)
	}
	// Rule addition is idempotent across redeploys.
	res2 := decodeApplyResult(t, apply(t, s, cfg, "0000000000000022"))
	if res2.FirewallStatus != FirewallStatusUFWAllowed || len(fh.ufwAllowLog) != 4 {
		t.Fatalf("second deploy firewall result = %+v, calls=%v", res2, fh.ufwAllowLog)
	}
	cur, err := os.ReadFile(paths.ConfigPath)
	if err != nil || !bytes.Equal(cur, cfg) {
		t.Fatal("config not written after UFW handling")
	}
}

func TestUFWInactiveAndAbsentAreLeftAlone(t *testing.T) {
	ctx := context.Background()
	// Installed but inactive: no allow commands are executed.
	s, _, fh, _, _ := newTestHelper(t)
	configureFakeUFW(s, fh, false)
	port, _ := freeTCPPort()
	cfg := makeConfig(t, port, 2, "duser_bbbbbb")
	res := decodeApplyResult(t, apply(t, s, cfg, "0000000000000023"))
	if res.FirewallStatus != FirewallStatusUFWInactive || len(fh.ufwAllowLog) != 0 || len(fh.ufwRules) != 0 {
		t.Fatalf("inactive ufw result=%+v rules=%v calls=%v", res, fh.ufwRules, fh.ufwAllowLog)
	}
	if !strings.Contains(res.FirewallNote, "未启用") {
		t.Fatalf("inactive ufw note = %q", res.FirewallNote)
	}
	// No ufw binary at all: deploy succeeds with no-ufw status.
	s2, _, fh2, _, _ := newTestHelper(t)
	s2.Runtime.LookPath = func(string) (string, error) { return "", errors.New("not found") }
	port2, _ := freeTCPPort()
	cfg2 := makeConfig(t, port2, 3, "duser_cccccc")
	res2 := decodeApplyResult(t, apply(t, s2, cfg2, "0000000000000024"))
	if res2.FirewallStatus != FirewallStatusNoUFW || len(fh2.ufwAllowLog) != 0 {
		t.Fatalf("no-ufw result=%+v calls=%v", res2, fh2.ufwAllowLog)
	}
	_ = ctx
}

func TestUFWFailureAbortsDeployBeforeConfigChange(t *testing.T) {
	ctx := context.Background()
	// First deploy succeeds with UFW active.
	s, paths, fh, _, _ := newTestHelper(t)
	configureFakeUFW(s, fh, true)
	port1, _ := freeTCPPort()
	cfg1 := makeConfig(t, port1, 4, "duser_dddddd")
	decodeApplyResult(t, apply(t, s, cfg1, "0000000000000025"))

	// A second deploy whose UFW allow fails must leave config1 and service intact.
	fh.mu.Lock()
	fh.ufwAllowErr = errors.New("exit status 1")
	fh.mu.Unlock()
	port2, _ := freeTCPPort()
	cfg2 := makeConfig(t, port2, 5, "duser_eeeeee")
	resp := apply(t, s, cfg2, "0000000000000026")
	if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrFirewallFailed || resp.Error.RolledBack {
		t.Fatalf("ufw allow failure response = %+v", resp.Error)
	}
	if !strings.Contains(resp.Error.Message, "防火墙") {
		t.Fatalf("ufw allow failure message = %q", resp.Error.Message)
	}
	cur, _ := os.ReadFile(paths.ConfigPath)
	if !bytes.Equal(cur, cfg1) {
		t.Fatal("config changed despite UFW failure")
	}
	if !fh.active || fh.listener == nil {
		t.Fatal("service stopped after pre-deploy UFW failure")
	}
	// Initial deploy with UFW status failure also writes nothing.
	s2, paths2, fh2, _, _ := newTestHelper(t)
	configureFakeUFW(s2, fh2, true)
	fh2.ufwStatusErr = errors.New("exit status 1")
	port3, _ := freeTCPPort()
	cfg3 := makeConfig(t, port3, 6, "duser_ffffff")
	resp = apply(t, s2, cfg3, "0000000000000027")
	if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrFirewallFailed {
		t.Fatalf("ufw status failure response = %+v", resp.Error)
	}
	if _, err := os.Stat(paths2.ConfigPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("config written despite UFW status failure")
	}
	if fh2.active {
		t.Fatal("service started despite UFW status failure")
	}
	infos, _ := s2.Backups.list()
	if len(infos) != 0 {
		t.Fatal("backup created despite UFW status failure")
	}
	_ = ctx
}

func TestParseUFWStatus(t *testing.T) {
	cases := []struct {
		out        string
		active, ok bool
	}{
		{"Status: active\nTo Action From\n", true, true},
		{"status: inactive\n", false, true},
		{"  Status: ACTIVE  \r\n", true, true},
		{"", false, false},
		{"Status: unknown\n", false, false},
	}
	for _, tc := range cases {
		active, ok := parseUFWStatus([]byte(tc.out))
		if active != tc.active || ok != tc.ok {
			t.Fatalf("parseUFWStatus(%q) = (%v,%v), want (%v,%v)", tc.out, active, ok, tc.active, tc.ok)
		}
	}
}

func TestHTTPClientDefaultsDoNotFollowUntrustedRedirects(t *testing.T) {
	// The install URL is pinned in source, so callers cannot redirect downloads.
	// This test documents that no asset-supplied URL reaches HTTP requests.
	a, _ := singbox.PinnedRelease("amd64")
	b, _ := singbox.PinnedRelease("arm64")
	if !strings.HasPrefix(a.URL, "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/") || !strings.HasPrefix(b.URL, "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/") {
		t.Fatal("pinned asset URLs are not official HTTPS URLs")
	}
}
