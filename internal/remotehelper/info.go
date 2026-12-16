package remotehelper

import (
	"bufio"
	"context"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"relaycat/internal/protocol"
	"relaycat/internal/singbox"
)

func goarch() string { return runtime.GOARCH }

func newHTTPGet(ctx context.Context, url string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "RelayCat/0.1 (+https://github.com/frandustry/relaycat)")
	req.Header.Set("Accept", "application/octet-stream")
	return req, nil
}

func readOSRelease() (name, version string) {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return "Linux", ""
	}
	defer f.Close()
	vals := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		vals[k] = v
	}
	name = vals["PRETTY_NAME"]
	if name == "" {
		name = vals["NAME"]
	}
	if name == "" {
		name = "Linux"
	}
	return name, vals["VERSION_ID"]
}

func readKernel() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

var inspectedServices = []string{
	"nginx", "caddy", "apache2", "httpd", "haproxy", "bind9", "named", "dnsmasq",
	"coredns", "unbound", "sing-box", "xray", "v2ray", "tailscaled", "docker", "ssh", "sshd",
}

func (s *Server) activeServices(ctx context.Context) []protocol.ExistingService {
	out := make([]protocol.ExistingService, 0, 4)
	for _, name := range inspectedServices {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		raw, _ := s.Runtime.Run(cctx, "systemctl", "is-active", name)
		cancel()
		state := strings.TrimSpace(string(raw))
		if state == "active" || state == "reloading" {
			out = append(out, protocol.ExistingService{Name: name, Active: true})
		}
	}
	return out
}

func installedFirewallTools() []string {
	var out []string
	for _, name := range []string{"ufw", "nft", "firewall-cmd", "iptables"} {
		if _, err := exec.LookPath(name); err == nil {
			out = append(out, name)
		}
	}
	return out
}

func (s *Server) opSystemInfo(ctx context.Context) protocol.Response {
	hostname, _ := os.Hostname()
	osName, osVersion := readOSRelease()
	info := protocol.SystemInfo{
		Hostname:         hostname,
		OS:               osName,
		OSVersion:        osVersion,
		Arch:             runtime.GOARCH,
		Kernel:           readKernel(),
		RelaycatHelperOK: true,
		FirewallTools:    installedFirewallTools(),
		ExistingServices: s.activeServices(ctx),
	}
	// systemd detection: binary plus /run/systemd/system.
	if _, err := exec.LookPath("systemctl"); err == nil {
		if st, err := os.Stat("/run/systemd/system"); err == nil && st.IsDir() {
			info.Systemd = true
			info.ServiceManager = "systemd"
		}
	}
	if !info.Systemd {
		info.ServiceManager = "unknown"
	}
	if v, err := s.binaryVersion(ctx); err == nil {
		info.SingBoxInstalled = true
		info.SingBoxVersion = v
	}
	if info.Systemd {
		active, sub, err := s.serviceState(ctx)
		if err == nil {
			info.ServiceStatus = active
			info.ServiceSubState = sub
		}
	}
	if raw, err := os.ReadFile(s.Paths.ConfigPath); err == nil {
		sum := singbox.Summarize(raw)
		info.Config = protocol.ConfigSummary{Present: true, Valid: sum.Valid, Method: sum.Method, Port: sum.Port, Users: sum.Users}
	} else {
		info.Config = protocol.ConfigSummary{Present: false}
	}
	if infos, err := s.Backups.list(); err == nil {
		info.BackupsCount = len(infos)
	}
	return protocol.OKResponse(info)
}
