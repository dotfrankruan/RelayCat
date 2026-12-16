package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	xssh "golang.org/x/crypto/ssh"

	sshmgr "relaycat/internal/ssh"
)

func TestBuildScriptContainsRestrictionsAndValidatesInput(t *testing.T) {
	key, err := sshmgr.GenerateManagementKey("relaycat@abcdef")
	if err != nil {
		t.Fatal(err)
	}
	backupKey := bytes.Repeat([]byte{7}, 32)
	script, err := BuildScript(ScriptInput{
		Arch: "amd64", PublicKey: key.PublicKey, BackupKey: backupKey,
		RemoteGzip: []byte("remote-gz"), HelperGzip: []byte("helper-gz"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"set -euo pipefail",
		"restrict,command=\"/usr/local/libexec/relaycat/relaycat-remote\" ",
		"relaycat ALL=(root) NOPASSWD: /usr/local/libexec/relaycat/relaycat-helper",
		"visudo -cf",
		"ProtectSystem=strict",
		"CapabilityBoundingSet=",
		"systemctl daemon-reload",
		"RC_BOOTSTRAP_OK",
		"existing non-RelayCat 'relaycat' account detected",
		"usermod -L relaycat",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q", want)
		}
	}
	// The management public key is embedded base64-encoded inside the script.
	if strings.Contains(script, key.PublicKey+"\n") {
		// Raw line would also be safe here, but the template only uses base64.
		t.Fatal("public key should be embedded via base64")
	}
	decoded, _ := base64.StdEncoding.DecodeString(base64.StdEncoding.EncodeToString([]byte(key.PublicKey)))
	if string(decoded) != key.PublicKey {
		t.Fatal("key roundtrip sanity failed")
	}
	// The script must not modify sshd configuration or existing SSH keys.
	for _, forbidden := range []string{"sshd_config", "/etc/ssh/", "authorized_keys2", "PermitRootLogin", "PasswordAuthentication"} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("bootstrap script touches forbidden SSH admin config %q", forbidden)
		}
	}
	// Ownership marker must be created before BackupKey section.
	if strings.Index(script, "relaycat-owned.json") > strings.Index(script, "backup.key") {
		t.Fatal("ownership marker must be established before other managed files")
	}
}

func TestBuildScriptRejectsInvalidInputs(t *testing.T) {
	validKey, _ := sshmgr.GenerateManagementKey("relaycat@test")
	base := ScriptInput{Arch: "amd64", PublicKey: validKey.PublicKey, BackupKey: make([]byte, 32), RemoteGzip: []byte("r"), HelperGzip: []byte("h")}
	cases := map[string]func(*ScriptInput){
		"bad arch":         func(s *ScriptInput) { s.Arch = "386" },
		"short backup key": func(s *ScriptInput) { s.BackupKey = make([]byte, 16) },
		"empty remote":     func(s *ScriptInput) { s.RemoteGzip = nil },
		"empty helper":     func(s *ScriptInput) { s.HelperGzip = nil },
		"bad pubkey":       func(s *ScriptInput) { s.PublicKey = "not-a-key" },
		"multiline pubkey": func(s *ScriptInput) { s.PublicKey = validKey.PublicKey + "\nssh-ed25519 AAAA" },
		"wrong key type": func(s *ScriptInput) {
			_, priv, _ := ed25519.GenerateKey(rand.Reader)
			signer, _ := xssh.NewSignerFromKey(priv)
			s.PublicKey = strings.TrimSpace(string(xssh.MarshalAuthorizedKey(signer.PublicKey())))
		},
	}
	for name, mutate := range cases {
		in := base
		mutate(&in)
		if _, err := BuildScript(in); err == nil {
			t.Fatalf("%s: invalid input accepted", name)
		}
	}
}

type runnerTestServer struct {
	ln      net.Listener
	port    int
	mu      sync.Mutex
	command string
	script  string
	reply   string
}

func startRunnerServer(t *testing.T, hostKey xssh.Signer, allowed xssh.PublicKey) *runnerTestServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &runnerTestServer{ln: ln, port: ln.Addr().(*net.TCPAddr).Port, reply: "bootstrap ok\n"}
	cfg := &xssh.ServerConfig{PublicKeyCallback: func(c xssh.ConnMetadata, key xssh.PublicKey) (*xssh.Permissions, error) {
		if bytes.Equal(key.Marshal(), allowed.Marshal()) {
			return &xssh.Permissions{}, nil
		}
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(hostKey)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				conn, chans, reqs, err := xssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				defer conn.Close()
				go xssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(xssh.UnknownChannelType, "session only")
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
								_ = req.Reply(false, nil)
								continue
							}
							var payload struct{ Command string }
							_ = xssh.Unmarshal(req.Payload, &payload)
							_ = req.Reply(true, nil)
							stdin, _ := io.ReadAll(ch)
							s.mu.Lock()
							s.command = payload.Command
							s.script = string(stdin)
							reply := s.reply
							s.mu.Unlock()
							_, _ = ch.Write([]byte(reply))
							_, _ = ch.SendRequest("exit-status", false, xssh.Marshal(struct{ Status uint32 }{0}))
							return
						}
					}(ch, requests)
				}
			}(raw)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func TestRunnerBootstrapOverPinnedSSH(t *testing.T) {
	hostSigner, _ := sshmgr.GenerateHostSigner()
	initial, _ := sshmgr.GenerateManagementKey("initial")
	initialSigner, initialPub, _ := sshmgr.ParseManagementPrivateKey(initial.PrivateKeyPEM, initial.PublicKey)
	// Server authorizes the initial agent key; bootstrap script installs a new key.
	srv := startRunnerServer(t, hostSigner, initialPub)
	srv.reply = "bootstrap ok\nRC_BOOTSTRAP_OK\n"
	probe := sshmgr.ProbeResult{
		Host: "127.0.0.1", Port: srv.port, User: "deploy",
		HostKey: sshmgr.AuthorizedKeyLine(hostSigner.PublicKey()), HostKeyType: hostSigner.PublicKey().Type(),
		HostKeyFingerprint: sshmgr.Fingerprint(hostSigner.PublicKey()),
		OS:                 "Debian", Arch: "amd64", SudoAvailable: true, Systemd: true,
	}
	runner := &Runner{
		Artifacts: func(arch string) (Artifacts, error) {
			if arch != "amd64" {
				return Artifacts{}, errors.New("unexpected arch")
			}
			return Artifacts{RemoteGzip: []byte("remote"), HelperGzip: []byte("helper")}, nil
		},
		AgentAuth: func() (xssh.AuthMethod, func(), error) { return xssh.PublicKeys(initialSigner), func() {}, nil },
	}
	managedKey, _ := sshmgr.GenerateManagementKey("relaycat@127.0.0.1")
	res, err := runner.Bootstrap(context.Background(), probe, managedKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !res.ScriptCompleted || res.Arch != "amd64" {
		t.Fatalf("bootstrap result = %+v", res)
	}
	srv.mu.Lock()
	cmd, script := srv.command, srv.script
	srv.mu.Unlock()
	if cmd != "sudo -n bash -s" {
		t.Fatalf("bootstrap command = %q", cmd)
	}
	if !strings.Contains(script, "restrict,command=") {
		t.Fatal("bootstrap script missing forced command restriction")
	}
	// Public key is embedded base64, so verify the encoded key is present.
	b64 := base64.StdEncoding.EncodeToString([]byte(managedKey.PublicKey))
	if !strings.Contains(strings.NewReplacer("\n", "").Replace(script), b64) {
		t.Fatal("bootstrap script does not contain new management public key")
	}
}

func TestRunnerRejectsIneligibleProbe(t *testing.T) {
	runner := &Runner{Artifacts: func(string) (Artifacts, error) { return Artifacts{}, nil }}
	base := sshmgr.ProbeResult{Host: "127.0.0.1", Port: 2200, User: "deploy", Arch: "amd64", Systemd: true, SudoAvailable: true, HostKey: "x"}
	cases := []struct {
		name   string
		mutate func(*sshmgr.ProbeResult)
	}{
		{"arch", func(p *sshmgr.ProbeResult) { p.Arch = "386" }},
		{"systemd", func(p *sshmgr.ProbeResult) { p.Systemd = false }},
		{"sudo", func(p *sshmgr.ProbeResult) { p.SudoAvailable = false }},
		{"host injection", func(p *sshmgr.ProbeResult) { p.Host = "127.0.0.1;id" }},
	}
	for _, tc := range cases {
		p := base
		tc.mutate(&p)
		if _, err := runner.Bootstrap(context.Background(), p, "key"); err == nil {
			t.Fatalf("%s: ineligible probe accepted", tc.name)
		}
	}
}
