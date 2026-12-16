package sshmgr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	xssh "golang.org/x/crypto/ssh"
)

// ProbeResult is the non-destructive preflight collected over the initial
// admin SSH connection (using the system SSH Agent). It contains no secrets.
type ProbeResult struct {
	Host                  string   `json:"host"`
	Port                  int      `json:"port"`
	User                  string   `json:"user"`
	HostKey               string   `json:"host_key"`
	HostKeyType           string   `json:"host_key_type"`
	HostKeyFingerprint    string   `json:"host_key_fingerprint"`
	OS                    string   `json:"os"`
	OSVersion             string   `json:"os_version"`
	Arch                  string   `json:"arch"`
	ArchRaw               string   `json:"arch_raw,omitempty"`
	SudoAvailable         bool     `json:"sudo_available"`
	IsRoot                bool     `json:"is_root,omitempty"`
	Systemd               bool     `json:"systemd"`
	Tools                 []string `json:"tools"`
	DiskAvailKB           int64    `json:"disk_avail_kb"`
	ListeningTCP          []int    `json:"listening_tcp"`
	ListeningUDP          []int    `json:"listening_udp"`
	ExistingRelayCatPaths []string `json:"existing_relaycat_paths"`
}

const probeScript = `#!/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
echo RC_BEGIN
echo "UNAME_S=$(uname -s 2>/dev/null)"
echo "ARCH_RAW=$(uname -m 2>/dev/null)"
if [ -r /etc/os-release ]; then . /etc/os-release 2>/dev/null; fi
printf 'OS=%s\n' "${PRETTY_NAME:-${NAME:-Linux}}"
printf 'VERSION_ID=%s\n' "${VERSION_ID:-}"
echo "UID=$(id -u 2>/dev/null)"
if [ "$(id -u 2>/dev/null)" = "0" ] || sudo -n true >/dev/null 2>&1; then echo "SUDO=yes"; else echo "SUDO=no"; fi
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then echo "SYSTEMD=yes"; else echo "SYSTEMD=no"; fi
for c in curl tar sha256sum base64 bash systemctl visudo ss gzip; do if command -v "$c" >/dev/null 2>&1; then echo "TOOL=$c"; fi; done
echo "DISK_AVAIL_KB=$(df -Pk / 2>/dev/null | awk 'NR==2 {print $4}')"
for f in /usr/local/libexec/relaycat /etc/relaycat /var/lib/relaycat /usr/local/libexec/relaycat/sing-box; do if [ -e "$f" ]; then echo "EXISTS=$f"; fi; done
if command -v ss >/dev/null 2>&1; then
  echo "LISTEN_TCP=$(ss -H -lnt 2>/dev/null | awk '{print $4}' | tr '\n' ',')"
  echo "LISTEN_UDP=$(ss -H -lnu 2>/dev/null | awk '{print $4}' | tr '\n' ',')"
fi
if command -v systemctl >/dev/null 2>&1; then if systemctl is-active relaycat-sing-box.service >/dev/null 2>&1; then echo "RC_SERVICE_ACTIVE=relaycat-sing-box.service"; fi; fi
echo RC_END
`

// Probe connects with the system SSH Agent, captures the offered host key
// fingerprint for explicit user confirmation, and runs the fixed read-only
// preflight script. It does not modify the server and does not mark the host
// key as trusted; management connections always require a confirmed pin.
func Probe(ctx context.Context, host string, port int, user string) (ProbeResult, error) {
	if err := ValidateHost(host); err != nil {
		return ProbeResult{}, err
	}
	if err := ValidatePort(port); err != nil {
		return ProbeResult{}, err
	}
	if err := ValidateUsername(user); err != nil {
		return ProbeResult{}, err
	}
	auth, cleanup, err := AgentAuth()
	if err != nil {
		return ProbeResult{}, err
	}
	defer cleanup()
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return probeWithAuth(pctx, host, port, user, auth)
}

func probeWithAuth(ctx context.Context, host string, port int, user string, auth xssh.AuthMethod) (ProbeResult, error) {
	var captured xssh.PublicKey
	// captureOnlyCallback captures the offered key for explicit confirmation in
	// the registration UI. It is used ONLY for this read-only probe; no request
	// or secret is sent before the user confirms the fingerprint. All management
	// connections use FixedHostKey and reject unconfirmed keys.
	capture := func(hostname string, remote net.Addr, key xssh.PublicKey) error {
		if key == nil {
			return errors.New("server offered no host key")
		}
		captured = key
		return nil
	}
	cfg := &xssh.ClientConfig{
		User:            user,
		Auth:            []xssh.AuthMethod{auth},
		HostKeyCallback: capture,
		Timeout:         15 * time.Second,
		ClientVersion:   clientVersion,
	}
	client, err := dialSSH(ctx, HostPort(host, port), cfg)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("SSH 初始连接或认证失败（使用系统 SSH Agent）：%w", err)
	}
	defer client.Close()
	if captured == nil {
		return ProbeResult{}, errors.New("SSH 握手未获得 Host Key")
	}
	stdout, stderr, err := runSSHCommand(ctx, client, "sh -s", []byte(probeScript), 256<<10, 16<<10)
	if err != nil {
		msg := sanitizeStderr(stderr)
		if msg != "" {
			return ProbeResult{}, fmt.Errorf("preflight 探测失败：%v (%s)", err, msg)
		}
		return ProbeResult{}, fmt.Errorf("preflight 探测失败：%w", err)
	}
	res, err := parseProbeOutput(string(stdout))
	if err != nil {
		return ProbeResult{}, err
	}
	res.Host = host
	res.Port = port
	res.User = user
	res.HostKey = AuthorizedKeyLine(captured)
	res.HostKeyType = captured.Type()
	res.HostKeyFingerprint = Fingerprint(captured)
	return res, nil
}

func parseProbeOutput(out string) (ProbeResult, error) {
	var res ProbeResult
	started, ended := false, false
	fields := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		switch line {
		case "RC_BEGIN":
			started = true
			continue
		case "RC_END":
			ended = true
			continue
		}
		if !started || ended || line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "TOOL="):
			res.Tools = append(res.Tools, strings.TrimPrefix(line, "TOOL="))
		case strings.HasPrefix(line, "EXISTS="):
			res.ExistingRelayCatPaths = append(res.ExistingRelayCatPaths, strings.TrimPrefix(line, "EXISTS="))
		default:
			k, v, ok := strings.Cut(line, "=")
			if ok {
				fields[k] = v
			}
		}
	}
	if !started || !ended {
		return ProbeResult{}, errors.New("preflight 输出不完整")
	}
	res.OS = fields["OS"]
	if res.OS == "" {
		res.OS = "Linux"
	}
	res.OSVersion = fields["VERSION_ID"]
	res.ArchRaw = fields["ARCH_RAW"]
	switch strings.ToLower(strings.TrimSpace(fields["ARCH_RAW"])) {
	case "x86_64", "amd64":
		res.Arch = "amd64"
	case "aarch64", "arm64":
		res.Arch = "arm64"
	default:
		res.Arch = strings.ToLower(strings.TrimSpace(fields["ARCH_RAW"]))
	}
	res.SudoAvailable = fields["SUDO"] == "yes"
	res.IsRoot = fields["UID"] == "0"
	res.Systemd = fields["SYSTEMD"] == "yes"
	res.DiskAvailKB, _ = strconv.ParseInt(strings.TrimSpace(fields["DISK_AVAIL_KB"]), 10, 64)
	res.ListeningTCP = parsePortList(fields["LISTEN_TCP"])
	res.ListeningUDP = parsePortList(fields["LISTEN_UDP"])
	if res.Tools == nil {
		res.Tools = []string{}
	}
	if res.ListeningTCP == nil {
		res.ListeningTCP = []int{}
	}
	if res.ListeningUDP == nil {
		res.ListeningUDP = []int{}
	}
	if res.ExistingRelayCatPaths == nil {
		res.ExistingRelayCatPaths = []string{}
	}
	return res, nil
}

func parsePortList(raw string) []int {
	seen := map[int]bool{}
	var out []int
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		idx := strings.LastIndex(item, ":")
		if idx < 0 || idx == len(item)-1 {
			continue
		}
		p, err := strconv.Atoi(item[idx+1:])
		if err != nil || p < 1 || p > 65535 || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// PortListening reports whether port appears in the probe's TCP or UDP lists.
func (p ProbeResult) PortListening(port int) bool {
	for _, x := range p.ListeningTCP {
		if x == port {
			return true
		}
	}
	for _, x := range p.ListeningUDP {
		if x == port {
			return true
		}
	}
	return false
}

// HasTool reports whether a required command was found by the probe.
func (p ProbeResult) HasTool(name string) bool {
	for _, t := range p.Tools {
		if t == name {
			return true
		}
	}
	return false
}
