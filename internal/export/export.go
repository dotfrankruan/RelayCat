// Package export renders per-device client configurations for Mihomo, Surge,
// SIP002 / SIP022 share URIs and Shadowrocket-compatible links. Everything is
// generated locally; RelayCat never uploads configurations to subscription
// converters or any third-party service.
package export

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"relaycat/internal/ss2022"
)

// DefaultTransitName is the default entry/transit policy group name used by
// Mihomo dialer-proxy and Surge underlying-proxy chains.
const DefaultTransitName = "RelayCat Transit"

// EntryMode selects how the transit/entry policy group is populated.
type EntryMode string

const (
	// EntryModeIncludeAll follows the Cathrix mixin style: the transit group
	// uses include-all: true, excludes every landing node via exclude-filter,
	// and offers DIRECT. All non-landing exported nodes can be chosen as entry.
	EntryModeIncludeAll EntryMode = "include_all"
	// EntryModeSelected lists explicit entry candidate node names in the
	// transit group, followed by DIRECT.
	EntryModeSelected EntryMode = "selected"
)

// TransitPolicy configures an entry/transit policy group. Landing nodes get
// dialer-proxy (Mihomo) or underlying-proxy (Surge) pointing at Name, so the
// client connects to the landing node through whichever entry the user selects
// in the transit group.
type TransitPolicy struct {
	Name         string    `json:"name"`
	Mode         EntryMode `json:"mode"`
	EntryNames   []string  `json:"entry_names,omitempty"`
	LandingNames []string  `json:"landing_names"`
}

// Format identifies an export format.
type Format string

const (
	FormatMihomo       Format = "mihomo"
	FormatSurge        Format = "surge"
	FormatSIP002       Format = "sip002"
	FormatShadowrocket Format = "shadowrocket"
)

// ValidFormat reports whether f is supported.
func ValidFormat(f Format) bool {
	switch f {
	case FormatMihomo, FormatSurge, FormatSIP002, FormatShadowrocket:
		return true
	}
	return false
}

// Node is one server/device credential ready for export. Secrets stay in memory.
type Node struct {
	Name       string `json:"name"`
	ServerName string `json:"server_name"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Method     string `json:"method"`
	ServerPSK  string `json:"-"`
	UserPSK    string `json:"-"`
}

// Options configures an export.
type Options struct {
	DeviceName string
	Format     Format
	Nodes      []Node
	Transit    *TransitPolicy
	Now        time.Time
}

// Result is the generated plaintext configuration. Callers must treat it as a
// secret and never log or persist it unencrypted.
type Result struct {
	Format      Format   `json:"format"`
	Filename    string   `json:"filename"`
	ContentType string   `json:"content_type"`
	Content     string   `json:"content"`
	Warnings    []string `json:"warnings"`
}

// SanitizePolicyName normalizes a server name for proxy policy syntax. It is
// safe for Mihomo YAML quoting and Surge's comma/equals-delimited format.
func SanitizePolicyName(name string) string {
	name = strings.ToValidUTF8(name, "")
	var b strings.Builder
	lastSpace := false
	for _, r := range name {
		switch {
		case r == ',' || r == '=' || r == '"' || r == '\'' || r == '#' || r == ';' || r == '\n' || r == '\r' || r == '\t':
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
		case unicode.IsControl(r):
			continue
		case r == ' ':
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
		default:
			b.WriteRune(r)
			lastSpace = false
		}
	}
	out := strings.TrimSpace(b.String())
	runes := []rune(out)
	if len(runes) > 48 {
		out = string(runes[:48])
	}
	out = strings.TrimSpace(out)
	if out == "" || out == "DIRECT" || out == "REJECT" || out == "RelayCat" {
		out = "node-" + out
	}
	return out
}

// MakeUniqueName returns base or base-2, base-3... so policy names stay unique.
func MakeUniqueName(base string, used map[string]bool) string {
	base = SanitizePolicyName(base)
	name := base
	for i := 2; used[name]; i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	used[name] = true
	return name
}

func slug(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 24 {
		out = strings.Trim(out[:24], "-")
	}
	if out == "" {
		out = "device"
	}
	return out
}

func cleanComment(s string) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	if len([]rune(s)) > 64 {
		s = string([]rune(s)[:64])
	}
	return strings.TrimSpace(s)
}

func validateNodes(nodes []Node) error {
	if len(nodes) == 0 {
		return errors.New("at least one node is required")
	}
	if len(nodes) > 256 {
		return errors.New("too many nodes")
	}
	byName := map[string]Node{}
	for _, n := range nodes {
		if strings.TrimSpace(n.Name) == "" || strings.ContainsAny(n.Name, "\r\n") {
			return errors.New("node name must be non-empty and single-line")
		}
		if _, dup := byName[n.Name]; dup {
			return fmt.Errorf("duplicate node name %q", n.Name)
		}
		byName[n.Name] = n
	}
	for _, n := range nodes {
		if _, _, err := ss2022.ParseCompositePassword(n.Method, n.ServerPSK+":"+n.UserPSK); err != nil {
			return fmt.Errorf("node %q has invalid SS2022 credentials: %w", n.Name, err)
		}
		if err := validateHostPort(n.Host, n.Port); err != nil {
			return fmt.Errorf("node %q: %w", n.Name, err)
		}
	}
	return nil
}

func normalizeTransitName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		name = DefaultTransitName
	}
	switch name {
	case "DIRECT", "REJECT", "GLOBAL", "RelayCat", "COMPATIBLE", "PASS":
		return "", fmt.Errorf("入口策略名称 %q 是保留名称", name)
	}
	if SanitizePolicyName(name) != name {
		return "", errors.New("入口策略名称包含不允许的字符、超过 48 个字符或使用了保留名称")
	}
	return name, nil
}

// ValidateTransitName validates an entry/transit policy group name. An empty
// name is valid and selects DefaultTransitName.
func ValidateTransitName(raw string) error {
	_, err := normalizeTransitName(raw)
	return err
}

// normalizeTransit validates and canonicalizes an entry/transit policy.
func normalizeTransit(p *TransitPolicy, nodes []Node) (*TransitPolicy, error) {
	if p == nil {
		return nil, nil
	}
	name, err := normalizeTransitName(p.Name)
	if err != nil {
		return nil, err
	}
	nodeSet := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		nodeSet[n.Name] = true
	}
	if nodeSet[name] {
		return nil, fmt.Errorf("入口策略名称 %q 与节点名称冲突", name)
	}
	mode := p.Mode
	if mode == "" {
		mode = EntryModeIncludeAll
	}
	if mode != EntryModeIncludeAll && mode != EntryModeSelected {
		return nil, fmt.Errorf("不支持的入口策略模式 %q", mode)
	}
	landing, err := uniqueNames(p.LandingNames, "落地节点", nodeSet)
	if err != nil {
		return nil, err
	}
	if len(landing) == 0 {
		return nil, errors.New("启用入口策略时至少需要选择一个落地节点")
	}
	landingSet := make(map[string]bool, len(landing))
	for _, n := range landing {
		landingSet[n] = true
	}
	var entries []string
	switch mode {
	case EntryModeIncludeAll:
		// Cathrix style: every selected node except landing nodes can be an
		// entry candidate. Explicit entries are ignored in this mode.
		if len(landing) >= len(nodes) {
			return nil, errors.New("include_all 入口策略至少需要一个非落地节点作为入口候选")
		}
	case EntryModeSelected:
		entries, err = uniqueNames(p.EntryNames, "入口候选节点", nodeSet)
		if err != nil {
			return nil, err
		}
		if len(entries) == 0 {
			return nil, errors.New("selected 入口策略至少需要选择一个入口候选节点")
		}
		for _, n := range entries {
			if landingSet[n] {
				return nil, fmt.Errorf("落地节点 %q 不能同时作为入口候选（会形成代理环）", n)
			}
		}
	}
	return &TransitPolicy{Name: name, Mode: mode, EntryNames: entries, LandingNames: landing}, nil
}

func uniqueNames(in []string, what string, allowed map[string]bool) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		name := strings.TrimSpace(raw)
		if name == "" {
			return nil, fmt.Errorf("%s名称不能为空", what)
		}
		if seen[name] {
			return nil, fmt.Errorf("%s %q 重复", what, name)
		}
		if !allowed[name] {
			return nil, fmt.Errorf("%s %q 不在本次导出节点中", what, name)
		}
		seen[name] = true
		out = append(out, name)
	}
	return out, nil
}

// excludeFilterRegex builds an anchored alternation matching exactly the
// landing node names. Mihomo evaluates exclude-filter with Go regexp.
func excludeFilterRegex(names []string) string {
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = regexp.QuoteMeta(n)
	}
	return "^(" + strings.Join(parts, "|") + ")$"
}

func validateHostPort(host string, port int) error {
	if host == "" || strings.ContainsAny(host, " \t\r\n/@#?&;|") || len(host) > 253 {
		return fmt.Errorf("invalid server host %q", host)
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid server port %d", port)
	}
	return nil
}

// Generate renders the requested format.
func Generate(opts Options) (Result, error) {
	if !ValidFormat(opts.Format) {
		return Result{}, fmt.Errorf("unsupported export format %q", opts.Format)
	}
	if err := validateNodes(opts.Nodes); err != nil {
		return Result{}, err
	}
	transit, err := normalizeTransit(opts.Transit, opts.Nodes)
	if err != nil {
		return Result{}, fmt.Errorf("入口策略无效：%w", err)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	device := cleanComment(opts.DeviceName)
	if device == "" {
		device = "device"
	}
	var (
		content  string
		ext      string
		ctype    string
		warnings []string
	)
	hasChain := transit != nil
	switch opts.Format {
	case FormatMihomo:
		content, err = renderMihomo(device, opts.Nodes, transit)
		ext, ctype = "yaml", "text/yaml; charset=utf-8"
	case FormatSurge:
		content, err = renderSurge(device, opts.Nodes, transit)
		ext, ctype = "conf", "text/plain; charset=utf-8"
	case FormatSIP002:
		content, warnings = renderURIs(opts.Nodes, false)
		ext, ctype = "txt", "text/plain; charset=utf-8"
		if hasChain {
			warnings = append(warnings, "SIP002 / SIP022 分享链接不包含入口策略/链式代理（dialer-proxy / underlying-proxy）信息。")
		}
	case FormatShadowrocket:
		content, warnings = renderURIs(opts.Nodes, true)
		ext, ctype = "txt", "text/plain; charset=utf-8"
		warnings = append(warnings, "Shadowrocket 兼容格式使用 URL-safe Base64 userinfo，以绕过部分 Shadowrocket 版本对百分号编码 SS2022 链接的兼容问题；导入后请验证连通性。")
		if hasChain {
			warnings = append(warnings, "Shadowrocket 链接不包含入口策略/链式代理信息。")
		}
	}
	if err != nil {
		return Result{}, err
	}
	if warnings == nil {
		warnings = []string{}
	}
	filename := fmt.Sprintf("relaycat-%s-%s-%s.%s", slug(device), opts.Format, now.UTC().Format("20060102-150405"), ext)
	return Result{Format: opts.Format, Filename: filename, ContentType: ctype, Content: content, Warnings: warnings}, nil
}

type quotedString string

func (q quotedString) MarshalYAML() (any, error) {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: string(q), Style: yaml.DoubleQuotedStyle}, nil
}

type mihomoProxy struct {
	Name        quotedString `yaml:"name"`
	Type        string       `yaml:"type"`
	Server      quotedString `yaml:"server"`
	Port        int          `yaml:"port"`
	Cipher      string       `yaml:"cipher"`
	Password    quotedString `yaml:"password"`
	UDP         bool         `yaml:"udp"`
	DialerProxy quotedString `yaml:"dialer-proxy,omitempty"`
}

type mihomoDNS struct {
	Enable                bool           `yaml:"enable"`
	IPv6                  bool           `yaml:"ipv6"`
	EnhancedMode          string         `yaml:"enhanced-mode"`
	FakeIPRange           string         `yaml:"fake-ip-range"`
	FakeIPFilter          []quotedString `yaml:"fake-ip-filter"`
	DefaultNameserver     []string       `yaml:"default-nameserver"`
	Nameserver            []string       `yaml:"nameserver"`
	ProxyServerNameserver []string       `yaml:"proxy-server-nameserver"`
}

type mihomoGroup struct {
	Name          quotedString   `yaml:"name"`
	Type          string         `yaml:"type"`
	IncludeAll    bool           `yaml:"include-all,omitempty"`
	ExcludeFilter quotedString   `yaml:"exclude-filter,omitempty"`
	Proxies       []quotedString `yaml:"proxies,omitempty"`
}

type mihomoConfig struct {
	MixedPort   int           `yaml:"mixed-port"`
	AllowLAN    bool          `yaml:"allow-lan"`
	Mode        string        `yaml:"mode"`
	LogLevel    string        `yaml:"log-level"`
	IPv6        bool          `yaml:"ipv6"`
	DNS         mihomoDNS     `yaml:"dns"`
	Proxies     []mihomoProxy `yaml:"proxies"`
	ProxyGroups []mihomoGroup `yaml:"proxy-groups"`
	Rules       []string      `yaml:"rules"`
}

// buildFakeIPFilter mirrors the important part of the Cathrix-style Mihomo
// mixin: the proxy servers' own domains must never be answered with a fake IP,
// otherwise dialing the upstream proxy loops back into the local TUN.
func buildFakeIPFilter(nodes []Node) []quotedString {
	seen := map[string]bool{}
	out := make([]quotedString, 0, len(nodes)+6)
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, quotedString(v))
	}
	for _, base := range []string{"localhost", "*.lan", "*.local", "+.local", "+.msftconnecttest.com", "+.msftncsi.com"} {
		add(base)
	}
	for _, n := range nodes {
		// IP literals are not resolved through fake-IP DNS; adding them is harmless but noisy.
		if net.ParseIP(n.Host) == nil {
			add(n.Host)
		}
	}
	return out
}

func renderMihomo(device string, nodes []Node, transit *TransitPolicy) (string, error) {
	cfg := mihomoConfig{
		MixedPort: 7890, AllowLAN: false, Mode: "rule", LogLevel: "info", IPv6: true,
		DNS: mihomoDNS{
			Enable: true, IPv6: true, EnhancedMode: "fake-ip", FakeIPRange: "198.18.0.1/16",
			FakeIPFilter:          buildFakeIPFilter(nodes),
			DefaultNameserver:     []string{"223.5.5.5", "1.1.1.1"},
			Nameserver:            []string{"223.5.5.5", "1.1.1.1"},
			ProxyServerNameserver: []string{"223.5.5.5", "1.1.1.1"},
		},
		Proxies: make([]mihomoProxy, 0, len(nodes)),
		Rules:   []string{"MATCH,RelayCat"},
	}
	landing := map[string]bool{}
	if transit != nil {
		for _, name := range transit.LandingNames {
			landing[name] = true
		}
	}
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		proxy := mihomoProxy{
			Name: quotedString(n.Name), Type: "ss", Server: quotedString(n.Host), Port: n.Port,
			Cipher: n.Method, Password: quotedString(n.ServerPSK + ":" + n.UserPSK), UDP: true,
		}
		if landing[n.Name] {
			proxy.DialerProxy = quotedString(transit.Name)
		}
		cfg.Proxies = append(cfg.Proxies, proxy)
		names = append(names, n.Name)
	}
	groups := make([]mihomoGroup, 0, 2)
	if transit != nil {
		tg := mihomoGroup{Name: quotedString(transit.Name), Type: "select"}
		if transit.Mode == EntryModeIncludeAll {
			// Cathrix-style transit group: all non-landing proxies plus DIRECT,
			// with landing nodes excluded by anchored regex to avoid a dialer loop.
			tg.IncludeAll = true
			tg.ExcludeFilter = quotedString(excludeFilterRegex(transit.LandingNames))
			tg.Proxies = []quotedString{"DIRECT"}
		} else {
			for _, n := range transit.EntryNames {
				tg.Proxies = append(tg.Proxies, quotedString(n))
			}
			tg.Proxies = append(tg.Proxies, "DIRECT")
		}
		groups = append(groups, tg)
	}
	mainProxies := make([]quotedString, 0, len(names)+1)
	for _, n := range names {
		mainProxies = append(mainProxies, quotedString(n))
	}
	mainProxies = append(mainProxies, "DIRECT")
	groups = append(groups, mihomoGroup{Name: quotedString("RelayCat"), Type: "select", Proxies: mainProxies})
	cfg.ProxyGroups = groups
	body, err := yaml.Marshal(&cfg)
	if err != nil {
		return "", err
	}
	header := fmt.Sprintf("# RelayCat configuration for %s\n# WARNING: contains plaintext proxy credentials. Keep this file private (chmod 600) and never upload it to subscription converters.\n", device)
	return header + string(body), nil
}

func renderSurge(device string, nodes []Node, transit *TransitPolicy) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "# RelayCat Surge profile for %s\n", device)
	b.WriteString("# WARNING: contains plaintext proxy credentials. Keep this file private (chmod 600).\n")
	b.WriteString("[General]\n")
	b.WriteString("loglevel = notify\n")
	b.WriteString("ipv6 = true\n")
	b.WriteString("skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local\n")
	b.WriteString("dns-server = system, 1.1.1.1\n\n")
	b.WriteString("[Proxy]\n")
	names := make([]string, 0, len(nodes))
	landing := map[string]bool{}
	if transit != nil {
		for _, name := range transit.LandingNames {
			landing[name] = true
		}
	}
	for _, n := range nodes {
		names = append(names, n.Name)
		line := fmt.Sprintf("%s = ss, %s, %d, encrypt-method=%s, password=\"%s:%s\", udp-relay=true", n.Name, surgeHost(n.Host), n.Port, n.Method, n.ServerPSK, n.UserPSK)
		if landing[n.Name] {
			line += ", underlying-proxy=" + transit.Name
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteString("\n[Proxy Group]\n")
	if transit != nil {
		var entries []string
		if transit.Mode == EntryModeIncludeAll {
			for _, n := range nodes {
				if !landing[n.Name] {
					entries = append(entries, n.Name)
				}
			}
		} else {
			entries = append(entries, transit.EntryNames...)
		}
		entries = append(entries, "DIRECT")
		fmt.Fprintf(&b, "%s = select, %s\n", transit.Name, strings.Join(entries, ", "))
	}
	b.WriteString("RelayCat = select, ")
	b.WriteString(strings.Join(append(names, "DIRECT"), ", "))
	b.WriteString("\n\n[Rule]\n")
	b.WriteString("FINAL,RelayCat\n")
	return b.String(), nil
}

func surgeHost(host string) string {
	if ip := net.ParseIP(host); ip != nil && strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func percentEncode(s string) string {
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0f])
		}
	}
	return b.String()
}

func renderURIs(nodes []Node, shadowrocket bool) (string, []string) {
	var b strings.Builder
	for _, n := range nodes {
		hostPort := net.JoinHostPort(n.Host, strconv.Itoa(n.Port))
		composite := n.ServerPSK + ":" + n.UserPSK
		tag := percentEncode(n.Name)
		if shadowrocket {
			userinfo := base64RawURL([]byte(n.Method + ":" + composite))
			fmt.Fprintf(&b, "ss://%s@%s#%s\n", userinfo, hostPort, tag)
		} else {
			// SIP022: for 2022 methods the userinfo MUST be percent-encoded plain text, never base64.
			fmt.Fprintf(&b, "ss://%s:%s@%s#%s\n", percentEncode(n.Method), percentEncode(composite), hostPort, tag)
		}
	}
	return b.String(), nil
}

// ParsedURI is the decoded form of a share URI, used for verification and fuzzing.
type ParsedURI struct {
	Method   string
	Password string
	Host     string
	Port     int
	Name     string
	Encoding string // "sip022" | "shadowrocket-base64"
}

// ParseSSURI parses the SIP002/SIP022 and Shadowrocket URI forms emitted by
// RelayCat. It never panics on malformed input.
func ParseSSURI(uri string) (ParsedURI, error) {
	var out ParsedURI
	if !strings.HasPrefix(uri, "ss://") {
		return out, errors.New("not an ss:// URI")
	}
	rest := strings.TrimPrefix(uri, "ss://")
	rest = strings.TrimSpace(rest)
	if idx := strings.Index(rest, "#"); idx >= 0 {
		name, err := url.PathUnescape(rest[idx+1:])
		if err != nil {
			return out, fmt.Errorf("invalid URI fragment: %w", err)
		}
		out.Name = name
		rest = rest[:idx]
	}
	if idx := strings.Index(rest, "?"); idx >= 0 {
		return out, errors.New("plugins are not supported in RelayCat exports")
	}
	at := strings.LastIndex(rest, "@")
	if at <= 0 || at == len(rest)-1 {
		return out, errors.New("missing userinfo or host")
	}
	userinfo, hostport := rest[:at], rest[at+1:]
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return out, fmt.Errorf("invalid host:port: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return out, errors.New("invalid port")
	}
	out.Host, out.Port = host, port
	if strings.HasPrefix(userinfo, "2022-") {
		method, pwd, ok := strings.Cut(userinfo, ":")
		if !ok {
			return out, errors.New("missing password")
		}
		decodedMethod, err := url.PathUnescape(method)
		if err != nil {
			return out, err
		}
		decodedPwd, err := url.PathUnescape(pwd)
		if err != nil {
			return out, err
		}
		if _, _, err := ss2022.ParseCompositePassword(decodedMethod, decodedPwd); err != nil {
			return out, fmt.Errorf("invalid SS2022 credentials in URI: %w", err)
		}
		out.Method, out.Password, out.Encoding = decodedMethod, decodedPwd, "sip022"
		return out, nil
	}
	// Shadowrocket-compatible base64url userinfo.
	decoded, err := decodeBase64Flexible(userinfo)
	if err != nil {
		return out, fmt.Errorf("invalid userinfo encoding: %w", err)
	}
	method, pwd, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return out, errors.New("decoded userinfo missing method separator")
	}
	if _, _, err := ss2022.ParseCompositePassword(method, pwd); err != nil {
		return out, fmt.Errorf("invalid SS2022 credentials in URI: %w", err)
	}
	out.Method, out.Password, out.Encoding = method, pwd, "shadowrocket-base64"
	return out, nil
}

func base64RawURL(b []byte) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var out strings.Builder
	for i := 0; i < len(b); i += 3 {
		n := len(b) - i
		v := uint32(b[i]) << 16
		if n > 1 {
			v |= uint32(b[i+1]) << 8
		}
		if n > 2 {
			v |= uint32(b[i+2])
		}
		out.WriteByte(alpha[(v>>18)&63])
		out.WriteByte(alpha[(v>>12)&63])
		if n > 1 {
			out.WriteByte(alpha[(v>>6)&63])
		}
		if n > 2 {
			out.WriteByte(alpha[v&63])
		}
	}
	return out.String()
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	s = strings.NewReplacer("+", "-", "/", "_").Replace(s)
	if len(s) > 4096 {
		return nil, errors.New("userinfo too long")
	}
	var out []byte
	var buf, bits uint32
	for i := 0; i < len(s); i++ {
		c := s[i]
		var v uint32
		switch {
		case c >= 'A' && c <= 'Z':
			v = uint32(c - 'A')
		case c >= 'a' && c <= 'z':
			v = uint32(c-'a') + 26
		case c >= '0' && c <= '9':
			v = uint32(c-'0') + 52
		case c == '-':
			v = 62
		case c == '_':
			v = 63
		default:
			return nil, errors.New("invalid base64 character")
		}
		buf = (buf << 6) | v
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(buf>>bits))
			buf &= (1 << bits) - 1
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty base64")
	}
	return out, nil
}
