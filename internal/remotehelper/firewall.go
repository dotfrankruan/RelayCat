package remotehelper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Firewall outcome statuses reported in protocol.ApplyResult.
const (
	FirewallStatusUFWAllowed  = "ufw-allowed"
	FirewallStatusUFWInactive = "ufw-inactive"
	FirewallStatusNoUFW       = "no-ufw"
)

type firewallOutcome struct {
	Status string
	Note   string
}

// defaultLookPath resolves commands with a small fallback for Debian's sbin
// directories when the helper is invoked with a restricted PATH.
func defaultLookPath(file string) (string, error) {
	if p, err := exec.LookPath(file); err == nil {
		return p, nil
	}
	if file == "ufw" {
		for _, p := range []string{"/usr/sbin/ufw", "/sbin/ufw", "/usr/bin/ufw"} {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p, nil
			}
		}
	}
	return "", exec.ErrNotFound
}

// ensureProxyFirewallRules makes the RelayCat proxy port reachable when the
// host has an active UFW firewall. It only adds allow rules for the single
// validated proxy port (TCP and UDP); it never enables, disables or resets UFW
// and never touches SSH or unrelated rules. Inactive/absent UFW is left alone.
func (s *Server) ensureProxyFirewallRules(ctx context.Context, port int) (firewallOutcome, error) {
	if port < 1 || port > 65535 {
		return firewallOutcome{}, fmt.Errorf("invalid proxy port %d", port)
	}
	lookPath := s.Runtime.LookPath
	if lookPath == nil {
		lookPath = defaultLookPath
	}
	ufwPath, err := lookPath("ufw")
	if err != nil || strings.TrimSpace(ufwPath) == "" {
		return firewallOutcome{Status: FirewallStatusNoUFW, Note: "未检测到 ufw，未修改主机防火墙"}, nil
	}
	statusCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	statusOut, statusErr := s.Runtime.Run(statusCtx, ufwPath, "status")
	cancel()
	if statusErr != nil {
		return firewallOutcome{}, fmt.Errorf("ufw status 执行失败：%s", firewallCommandError(statusOut, statusErr))
	}
	active, ok := parseUFWStatus(statusOut)
	if !ok {
		return firewallOutcome{}, errors.New("无法识别 ufw status 输出，未修改防火墙")
	}
	if !active {
		return firewallOutcome{
			Status: FirewallStatusUFWInactive,
			Note:   fmt.Sprintf("检测到 ufw 但未启用，未修改防火墙规则；启用 ufw 前请手动放行代理端口 %d/tcp 与 %d/udp", port, port),
		}, nil
	}
	for _, proto := range []string{"tcp", "udp"} {
		rule := strconv.Itoa(port) + "/" + proto
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		out, err := s.Runtime.Run(cctx, ufwPath, "allow", rule)
		cancel()
		if err != nil {
			// UFW normally exits 0 for an existing rule; tolerate builds that
			// return a non-zero exit alongside the explicit duplicate message.
			if strings.Contains(strings.ToLower(string(out)), "skipping adding existing rule") {
				continue
			}
			return firewallOutcome{}, fmt.Errorf("ufw allow %s 执行失败：%s", rule, firewallCommandError(out, err))
		}
	}
	return firewallOutcome{
		Status: FirewallStatusUFWAllowed,
		Note:   fmt.Sprintf("已确保 ufw 放行代理端口 %d/tcp 与 %d/udp", port, port),
	}, nil
}

func parseUFWStatus(out []byte) (active bool, ok bool) {
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		if !strings.HasPrefix(line, "status:") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, "status:"))
		switch value {
		case "active":
			return true, true
		case "inactive":
			return false, true
		default:
			return false, false
		}
	}
	return false, false
}

func firewallCommandError(out []byte, err error) string {
	msg := strings.TrimSpace(string(out))
	if len(msg) > 300 {
		msg = msg[:300]
	}
	if msg == "" {
		return err.Error()
	}
	return msg
}
