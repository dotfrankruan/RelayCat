package sshmgr

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// ErrNoAgent indicates SSH_AUTH_SOCK is missing or unusable.
var ErrNoAgent = errors.New("SSH Agent 不可用")

// AgentAuth connects to the local system SSH Agent and returns an auth method
// plus a cleanup function. RelayCat asks the agent to sign during the handshake
// only; it never reads, exports or forwards private keys and never enables
// agent forwarding.
func AgentAuth() (xssh.AuthMethod, func(), error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, nil, fmt.Errorf("%w: 环境变量 SSH_AUTH_SOCK 未设置，请先启动 ssh-agent 并加载初始登录密钥", ErrNoAgent)
	}
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: 无法连接 SSH Agent (%s)", ErrNoAgent, sock)
	}
	client := agent.NewClient(conn)
	keys, err := client.List()
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("%w: 无法枚举 Agent 密钥", ErrNoAgent)
	}
	if len(keys) == 0 {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("%w: SSH Agent 中没有可用密钥，请使用 ssh-add 加载", ErrNoAgent)
	}
	// agent.Client.Signers preserves certificate identities as well as plain keys.
	signers, err := client.Signers()
	if err != nil || len(signers) == 0 {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("%w: 无法读取 Agent 签名器", ErrNoAgent)
	}
	return xssh.PublicKeys(signers...), func() { _ = conn.Close() }, nil
}
