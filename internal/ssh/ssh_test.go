package sshmgr

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type testSSHServer struct {
	ln       net.Listener
	hostKey  xssh.Signer
	clientPK xssh.PublicKey
	handler  func(cmd string, stdin []byte) (string, uint32)
	wg       sync.WaitGroup
	port     int
}

func startTestSSHServer(t *testing.T, hostKey xssh.Signer, clientPK xssh.PublicKey, handler func(cmd string, stdin []byte) (string, uint32)) *testSSHServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testSSHServer{ln: ln, hostKey: hostKey, clientPK: clientPK, handler: handler, port: ln.Addr().(*net.TCPAddr).Port}
	cfg := &xssh.ServerConfig{
		PublicKeyCallback: func(conn xssh.ConnMetadata, key xssh.PublicKey) (*xssh.Permissions, error) {
			if s.clientPK != nil && bytes.Equal(key.Marshal(), s.clientPK.Marshal()) {
				return &xssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized key")
		},
	}
	cfg.AddHostKey(hostKey)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveConn(conn, cfg)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *testSSHServer) serveConn(raw net.Conn, cfg *xssh.ServerConfig) {
	defer raw.Close()
	conn, chans, reqs, err := xssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go xssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(xssh.UnknownChannelType, "only session")
			continue
		}
		ch, requests, err := newCh.Accept()
		if err != nil {
			continue
		}
		go func(ch xssh.Channel, requests <-chan *xssh.Request) {
			defer ch.Close()
			for req := range requests {
				if req.Type != "exec" {
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
					continue
				}
				var payload struct{ Command string }
				if err := xssh.Unmarshal(req.Payload, &payload); err != nil {
					_ = req.Reply(false, nil)
					continue
				}
				_ = req.Reply(true, nil)
				stdin, _ := io.ReadAll(ch)
				out, code := s.handler(payload.Command, stdin)
				_, _ = ch.Write([]byte(out))
				_, _ = ch.SendRequest("exit-status", false, xssh.Marshal(struct{ Status uint32 }{code}))
				return
			}
		}(ch, requests)
	}
}

func testProbeOutput() string {
	return strings.Join([]string{
		"RC_BEGIN",
		"UNAME_S=Linux",
		"ARCH_RAW=x86_64",
		"OS=Debian GNU/Linux 13 (trixie)",
		"VERSION_ID=13",
		"UID=1000",
		"SUDO=yes",
		"SYSTEMD=yes",
		"TOOL=curl",
		"TOOL=tar",
		"TOOL=sha256sum",
		"TOOL=base64",
		"TOOL=bash",
		"TOOL=systemctl",
		"TOOL=visudo",
		"TOOL=ss",
		"DISK_AVAIL_KB=60123456",
		"LISTEN_TCP=0.0.0.0:2200,[::]:22,127.0.0.1:20241,0.0.0.0:2200",
		"LISTEN_UDP=*:41641,10.0.0.1:5353,",
		"RC_END",
	}, "\n")
}

func TestProbeCapturesHostKeyAndPreflight(t *testing.T) {
	hostSigner, _ := GenerateHostSigner()
	clientKey, err := GenerateManagementKey("relaycat@test")
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, clientPub, err := ParseManagementPrivateKey(clientKey.PrivateKeyPEM, clientKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var gotCommand string
	var gotScript string
	srv := startTestSSHServer(t, hostSigner, clientPub, func(cmd string, stdin []byte) (string, uint32) {
		gotCommand = cmd
		gotScript = string(stdin)
		return testProbeOutput() + "\n", 0
	})
	res, err := probeWithAuth(context.Background(), "127.0.0.1", srv.port, "deploy", xssh.PublicKeys(clientSigner))
	if err != nil {
		t.Fatal(err)
	}
	if gotCommand != "sh -s" || !strings.Contains(gotScript, "echo RC_BEGIN") {
		t.Fatalf("probe command/script unexpected: %q", gotCommand)
	}
	if res.HostKeyFingerprint != Fingerprint(hostSigner.PublicKey()) || res.HostKeyType != hostSigner.PublicKey().Type() {
		t.Fatalf("host key capture mismatch: %+v", res)
	}
	if res.HostKey != AuthorizedKeyLine(hostSigner.PublicKey()) {
		t.Fatalf("host key line mismatch")
	}
	if res.Arch != "amd64" || res.OS != "Debian GNU/Linux 13 (trixie)" || res.OSVersion != "13" {
		t.Fatalf("system fields: %+v", res)
	}
	if !res.SudoAvailable || !res.Systemd || res.IsRoot || res.DiskAvailKB != 60123456 {
		t.Fatalf("flags/disk: %+v", res)
	}
	if !res.HasTool("systemctl") || res.HasTool("jq") {
		t.Fatalf("tools: %+v", res.Tools)
	}
	if !res.PortListening(2200) || res.PortListening(18443) || !res.PortListening(41641) || !res.PortListening(5353) {
		t.Fatalf("port parsing: tcp=%v udp=%v", res.ListeningTCP, res.ListeningUDP)
	}
	if res.Host != "127.0.0.1" || res.Port != srv.port || res.User != "deploy" {
		t.Fatalf("endpoint fields: %+v", res)
	}
}

func TestProbeAuthFailureDoesNotReturnHostKey(t *testing.T) {
	hostSigner, _ := GenerateHostSigner()
	other, _ := GenerateManagementKey("other")
	allowed, _ := GenerateManagementKey("allowed")
	_, allowedPub, _ := ParseManagementPrivateKey(allowed.PrivateKeyPEM, allowed.PublicKey)
	otherSigner, _, _ := ParseManagementPrivateKey(other.PrivateKeyPEM, other.PublicKey)
	srv := startTestSSHServer(t, hostSigner, allowedPub, func(string, []byte) (string, uint32) { return testProbeOutput(), 0 })
	res, err := probeWithAuth(context.Background(), "127.0.0.1", srv.port, "deploy", xssh.PublicKeys(otherSigner))
	if err == nil {
		t.Fatalf("probe with unauthorized key succeeded: %+v", res)
	}
	if strings.Contains(err.Error(), "SHA256:") {
		t.Fatalf("auth failure leaked host key fingerprint: %v", err)
	}
}

func TestPinnedClientHostKeyVerificationAndChangeDetection(t *testing.T) {
	ctx := context.Background()
	hostA, _ := GenerateHostSigner()
	hostB, _ := GenerateHostSigner()
	mgmt, _ := GenerateManagementKey("relaycat@server")
	_, mgmtPub, _ := ParseManagementPrivateKey(mgmt.PrivateKeyPEM, mgmt.PublicKey)
	var seenCmd string
	var seenReq []byte
	handler := func(cmd string, stdin []byte) (string, uint32) {
		seenCmd = cmd
		seenReq = append([]byte(nil), stdin...)
		return `{"version":1,"ok":true,"data":{"pong":true}}` + "\n", 0
	}
	srvA := startTestSSHServer(t, hostA, mgmtPub, handler)
	srvB := startTestSSHServer(t, hostB, mgmtPub, handler)
	hostLineA := AuthorizedKeyLine(hostA.PublicKey())
	hostLineB := AuthorizedKeyLine(hostB.PublicKey())

	// Pinned key A connects to server A.
	clientA, err := NewPinnedClient("127.0.0.1", srvA.port, "relaycat", hostLineA, mgmt.PrivateKeyPEM, mgmt.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	req := []byte(`{"version":1,"op":"system.info","params":{}}`)
	out, err := clientA.Call(ctx, req)
	if err != nil {
		t.Fatalf("pinned client call failed: %v", err)
	}
	if !strings.Contains(string(out), `"pong":true`) {
		t.Fatalf("unexpected response %q", out)
	}
	if seenCmd != "relaycat-remote" || !bytes.Equal(seenReq, req) {
		t.Fatalf("forced command/request mismatch: cmd=%q req=%s", seenCmd, seenReq)
	}

	// Same pinned key A against server B must refuse and notify.
	clientWrongKey, err := NewPinnedClient("127.0.0.1", srvB.port, "relaycat", hostLineA, mgmt.PrivateKeyPEM, mgmt.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	_, err = clientWrongKey.Call(ctx, req)
	if err == nil {
		t.Fatal("host key change was accepted")
	}
	if !IsHostKeyChanged(err) {
		t.Fatalf("expected HostKeyChangedError, got %v", err)
	}
	var hkErr *HostKeyChangedError
	if !errors.As(err, &hkErr) {
		t.Fatal("errors.As HostKeyChangedError failed")
	}
	if hkErr.ExpectedFingerprint != Fingerprint(hostA.PublicKey()) || hkErr.ActualFingerprint != Fingerprint(hostB.PublicKey()) {
		t.Fatalf("fingerprints in error: %+v", hkErr)
	}
	if !strings.Contains(err.Error(), "host key changed") || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("error message not actionable: %v", err)
	}
	if seenReq == nil {
		t.Fatal("test handler never invoked")
	}
	// Explicitly trusting server B's host key works.
	clientB, err := NewPinnedClient("127.0.0.1", srvB.port, "relaycat", hostLineB, mgmt.PrivateKeyPEM, mgmt.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientB.Call(ctx, req); err != nil {
		t.Fatalf("explicitly pinned host B failed: %v", err)
	}
}

func TestFixedHostKeyCallbackDirectly(t *testing.T) {
	keyA, _ := GenerateHostSigner()
	keyB, _ := GenerateHostSigner()
	cb := FixedHostKey("example.test", keyA.PublicKey())
	if err := cb("example.test:22", &net.TCPAddr{}, keyA.PublicKey()); err != nil {
		t.Fatalf("matching key rejected: %v", err)
	}
	err := cb("example.test:22", &net.TCPAddr{}, keyB.PublicKey())
	if !IsHostKeyChanged(err) {
		t.Fatalf("mismatched key error = %v", err)
	}
	algos := HostKeyAlgorithmsFor(keyA.PublicKey())
	if len(algos) != 1 || algos[0] != xssh.KeyAlgoED25519 {
		t.Fatalf("ed25519 algorithms = %v", algos)
	}
	rsaSigner, err := GenerateRSAHostSigner(2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaAlgos := HostKeyAlgorithmsFor(rsaSigner.PublicKey())
	if len(rsaAlgos) < 2 || rsaAlgos[0] != xssh.KeyAlgoRSASHA512 {
		t.Fatalf("rsa algorithms = %v", rsaAlgos)
	}
}

func TestManagementKeysAreP521UniqueAndValidated(t *testing.T) {
	k1, err := GenerateManagementKey("relaycat@one")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := GenerateManagementKey("relaycat@two")
	if err != nil {
		t.Fatal(err)
	}
	if k1.Type != "ecdsa-sha2-nistp521" || !strings.HasPrefix(k1.PublicKey, "ecdsa-sha2-nistp521 ") {
		t.Fatalf("key type = %q", k1.Type)
	}
	if k1.PrivateKeyPEM == k2.PrivateKeyPEM || k1.PublicKey == k2.PublicKey || k1.Fingerprint == k2.Fingerprint {
		t.Fatal("management keys are not independent")
	}
	if !strings.Contains(k1.PrivateKeyPEM, "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatal("private key is not OpenSSH PEM")
	}
	if !strings.HasPrefix(k1.Fingerprint, "SHA256:") {
		t.Fatalf("fingerprint = %q", k1.Fingerprint)
	}
	signer, pub, err := ParseManagementPrivateKey(k1.PrivateKeyPEM, k1.PublicKey)
	if err != nil || signer == nil || Fingerprint(pub) != k1.Fingerprint {
		t.Fatalf("parse management key: %v", err)
	}
	if _, _, err := ParseManagementPrivateKey(k1.PrivateKeyPEM, k2.PublicKey); err == nil {
		t.Fatal("mismatched key pair accepted")
	}
	if _, err := GenerateManagementKey("bad\ncomment"); err == nil {
		t.Fatal("newline comment accepted")
	}
}

func TestAgentAuth(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SSH_AUTH_SOCK", "")
	if _, _, err := AgentAuth(); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("missing agent error = %v", err)
	}
	// Empty agent.
	sock := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	keyring := agent.NewKeyring()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = agent.ServeAgent(keyring, c) }()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sock)
	if _, _, err := AgentAuth(); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("empty agent error = %v", err)
	}
	// Add a key to the agent.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := keyring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	auth, cleanup, err := AgentAuth()
	if err != nil || auth == nil {
		t.Fatalf("agent auth failed: %v", err)
	}
	cleanup()
	_ = ctx
}

func TestValidateHostPortUser(t *testing.T) {
	validHosts := []string{"example.com", "node-1.example.net", "127.0.0.1", "10.0.0.5", "::1", "2001:db8::1", "a-b.c"}
	for _, h := range validHosts {
		if err := ValidateHost(h); err != nil {
			t.Fatalf("valid host %q rejected: %v", h, err)
		}
	}
	badHosts := []string{"", " ", "example.com;id", "-oProxyCommand=id", "user@host", "host name", "/etc/passwd", "a..b", "-bad.com", "host:22", "`id`", "$(id)", "host\nname", "foo/bar", strings.Repeat("a", 64) + ".com"}
	for _, h := range badHosts {
		if err := ValidateHost(h); err == nil {
			t.Fatalf("bad host %q accepted", h)
		}
	}
	for _, p := range []int{0, -1, 65536} {
		if err := ValidatePort(p); err == nil {
			t.Fatalf("bad port %d accepted", p)
		}
	}
	for _, u := range []string{"deploy", "root", "_svc", "user-1"} {
		if err := ValidateUsername(u); err != nil {
			t.Fatalf("valid user %q rejected: %v", u, err)
		}
	}
	for _, u := range []string{"", "BadUser", "1user", "-o", "a b", "a;b", "root$(id)", strings.Repeat("a", 33)} {
		if err := ValidateUsername(u); err == nil {
			t.Fatalf("bad user %q accepted", u)
		}
	}
}

func TestParseProbeOutputRobustness(t *testing.T) {
	if _, err := parseProbeOutput("garbage"); err == nil {
		t.Fatal("incomplete probe output accepted")
	}
	res, err := parseProbeOutput("RC_BEGIN\nARCH_RAW=aarch64\nUID=0\nSUDO=yes\nSYSTEMD=no\nLISTEN_TCP=::1:18443\ngarbage\nRC_END\n")
	if err != nil {
		t.Fatal(err)
	}
	if res.Arch != "arm64" || !res.IsRoot || res.Systemd {
		t.Fatalf("parsed edge probe = %+v", res)
	}
}
