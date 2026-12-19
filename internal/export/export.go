// Package export renders per-device client configurations for Mihomo, Surge,
// SIP002 / SIP022 share URIs and Shadowrocket-compatible links. Everything is
// generated locally; RelayCat never uploads configurations to subscription
// converters or any third-party service.
package export

import (
	"context"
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

// IPVersion values emitted for Mihomo proxies.
const (
	IPVersionDual = "dual"
	IPVersionIPv4 = "ipv4"
	IPVersionIPv6 = "ipv6"
)

// IPLookup resolves a hostname to IP addresses. It exists so IP stack
// detection can be deterministic in tests.
type IPLookup func(ctx context.Context, host string) ([]net.IP, error)

// DetectIPVersionWith classifies a proxy host as dual-stack, IPv4-only or
// IPv6-only using lookup. Unknown/unresolvable hosts default to dual so the
// client can choose either family at connect time.
func DetectIPVersionWith(ctx context.Context, host string, lookup IPLookup) string {
	host = strings.TrimSpace(host)
	unbracketed := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if ip := net.ParseIP(unbracketed); ip != nil {
		if ip.To4() != nil {
			return IPVersionIPv4
		}
		return IPVersionIPv6
	}
	if lookup == nil {
		lookup = func(ctx context.Context, h string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", h)
		}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ips, err := lookup(lookupCtx, host)
	if err != nil || len(ips) == 0 {
		return IPVersionDual
	}
	fakeRange4 := &net.IPNet{IP: net.IPv4(198, 18, 0, 0), Mask: net.CIDRMask(15, 32)}
	fakeRange6 := &net.IPNet{IP: net.ParseIP("fdfe:dcba:9876::"), Mask: net.CIDRMask(48, 128)}
	has4, has6 := false, false
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		// Local fake-IP/TUN DNS intercepts proxy domains with 198.18.0.0/15
		// (or the default Mihomo fake-ip-range6). That says nothing about the
		// server's real stack, so keep dual instead of misclassifying it.
		if fakeRange4.Contains(ip) || fakeRange6.Contains(ip) {
			return IPVersionDual
		}
		if ip.To4() != nil {
			has4 = true
		} else {
			has6 = true
		}
	}
	switch {
	case has4 && has6:
		return IPVersionDual
	case has4:
		return IPVersionIPv4
	case has6:
		return IPVersionIPv6
	default:
		return IPVersionDual
	}
}

// DetectIPVersion classifies host using the system resolver.
func DetectIPVersion(ctx context.Context, host string) string {
	return DetectIPVersionWith(ctx, host, nil)
}

// Node is one proxy node credential ready for export. Secrets stay in memory.
// Managed RelayCat nodes carry ServerPSK/UserPSK (composite SIP023 password);
// existing/unmanaged nodes carry a complete Password instead.
type Node struct {
	Name       string `json:"name"`
	ServerName string `json:"server_name"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Method     string `json:"method"`
	ServerPSK  string `json:"-"`
	UserPSK    string `json:"-"`
	Password   string `json:"-"`
	IPVersion  string `json:"ip_version,omitempty"`
}

// Options configures an export.
type Options struct {
	DeviceName     string
	Format         Format
	Nodes          []Node
	Transit        *TransitPolicy
	OutputOverride bool
	OverrideGroup  string
	Now            time.Time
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

var ssMethodPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,39}$`)

func validateNodeMethod(method string) error {
	if !ssMethodPattern.MatchString(method) {
		return fmt.Errorf("invalid shadowsocks cipher %q", method)
	}
	return nil
}

// validateStandalonePassword enforces a printable, single-line password that is
// safe to interpolate into Mihomo YAML, Surge INI-style lines and share URIs.
func validateStandalonePassword(password string) error {
	if password == "" || len(password) > 256 || strings.TrimSpace(password) != password {
		return errors.New("password must be 1..256 characters without surrounding whitespace")
	}
	for _, r := range password {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' || r == ',' {
			return errors.New("password must be single-line and must not contain double quotes, backslashes or commas")
		}
	}
	return nil
}

// ValidateExistingNodeInput validates a manually added/unmanaged node before
// it is stored. Passwords are never logged or returned by callers.
func ValidateExistingNodeInput(name, host, method, password string, port int) error {
	if name == "" || SanitizePolicyName(name) != name {
		return errors.New("节点名称必须为 1..48 个字符，且不能包含逗号、等号、引号、#、; 或换行")
	}
	if err := validateHostPort(host, port); err != nil {
		return err
	}
	if err := validateNodeMethod(method); err != nil {
		return err
	}
	if err := validateStandalonePassword(password); err != nil {
		return err
	}
	if ss2022.SupportedMethod(method) {
		if _, _, err := ss2022.ParseCompositePassword(method, password); err == nil {
			return nil
		}
		if err := ss2022.ValidateKey(method, password); err != nil {
			return errors.New("SS2022 节点密码必须为 Base64 密钥或 serverPSK:userPSK 组合密码")
		}
	}
	return nil
}

func normalizeNodeIPVersion(v string) string {
	switch v {
	case IPVersionDual, IPVersionIPv4, IPVersionIPv6:
		return v
	default:
		if strings.TrimSpace(v) == "" {
			return IPVersionDual
		}
		return v
	}
}

func nodePassword(n Node) string {
	if n.Password != "" {
		return n.Password
	}
	return n.ServerPSK + ":" + n.UserPSK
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
		switch normalizeNodeIPVersion(n.IPVersion) {
		case IPVersionDual, IPVersionIPv4, IPVersionIPv6:
		default:
			return fmt.Errorf("node %q has invalid ip-version %q", n.Name, n.IPVersion)
		}
		if err := validateHostPort(n.Host, n.Port); err != nil {
			return fmt.Errorf("node %q: %w", n.Name, err)
		}
		if n.Password != "" {
			if n.ServerPSK != "" || n.UserPSK != "" {
				return fmt.Errorf("node %q cannot combine full Password with ServerPSK/UserPSK", n.Name)
			}
			if err := validateNodeMethod(n.Method); err != nil {
				return fmt.Errorf("node %q: %w", n.Name, err)
			}
			if err := validateStandalonePassword(n.Password); err != nil {
				return fmt.Errorf("node %q: %w", n.Name, err)
			}
			if ss2022.SupportedMethod(n.Method) {
				if _, _, err := ss2022.ParseCompositePassword(n.Method, n.Password); err != nil {
					if kerr := ss2022.ValidateKey(n.Method, n.Password); kerr != nil {
						return fmt.Errorf("node %q has invalid SS2022 password", n.Name)
					}
				}
			}
			continue
		}
		if _, _, err := ss2022.ParseCompositePassword(n.Method, n.ServerPSK+":"+n.UserPSK); err != nil {
			return fmt.Errorf("node %q has invalid SS2022 credentials: %w", n.Name, err)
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
	if opts.OutputOverride && opts.Format != FormatMihomo {
		return Result{}, errors.New("输出覆写配置仅支持 Mihomo YAML")
	}
	var transit *TransitPolicy
	var err error
	if !opts.OutputOverride {
		transit, err = normalizeTransit(opts.Transit, opts.Nodes)
		if err != nil {
			return Result{}, fmt.Errorf("入口策略无效：%w", err)
		}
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
	hasChain := transit != nil || opts.OutputOverride
	if opts.OutputOverride {
		content, err = renderMihomoOverride(device, opts.Nodes, opts.OverrideGroup)
		ext, ctype = "yaml", "text/yaml; charset=utf-8"
		if opts.Transit != nil {
			warnings = append(warnings, "输出覆写配置会自动为每个节点生成独立 Transit 组，入口策略设置已忽略。")
		}
	} else {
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

// yaml.v3's emitter treats 4-byte UTF-8 (emoji, flags, supplementary CJK) as
// non-printable and escapes it as \UXXXXXXXX inside double-quoted scalars.
// We keep all user strings in double quotes, so restore those escapes to
// literal UTF-8 after marshalling. Single backslashes from user data are
// already emitted as \\ and are preserved; only printable >= U+10000 code
// points inside double-quoted scalars are decoded.
func restoreYAMLUnicode(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	inDouble := false
	for i := 0; i < len(raw); {
		b := raw[i]
		if !inDouble {
			out = append(out, b)
			if b == '"' {
				inDouble = true
			}
			i++
			continue
		}
		if b == '"' {
			inDouble = false
			out = append(out, b)
			i++
			continue
		}
		if b != '\\' {
			out = append(out, b)
			i++
			continue
		}
		if i+1 < len(raw) && raw[i+1] == '\\' {
			out = append(out, raw[i], raw[i+1])
			i += 2
			continue
		}
		if i+9 < len(raw) && raw[i+1] == 'U' {
			if v, err := strconv.ParseUint(string(raw[i+2:i+10]), 16, 32); err == nil {
				r := rune(v)
				if r >= 0x10000 && r <= 0x10FFFF {
					out = append(out, string(r)...)
					i += 10
					continue
				}
			}
		}
		out = append(out, b)
		i++
		if i < len(raw) {
			out = append(out, raw[i])
			i++
		}
	}
	return out
}

func marshalYAML(v any) ([]byte, error) {
	raw, err := yaml.Marshal(v)
	if err != nil {
		return nil, err
	}
	return restoreYAMLUnicode(raw), nil
}

type mihomoProxy struct {
	Name        quotedString `yaml:"name"`
	Type        string       `yaml:"type"`
	Server      quotedString `yaml:"server"`
	Port        int          `yaml:"port"`
	Cipher      string       `yaml:"cipher"`
	Password    quotedString `yaml:"password"`
	IPVersion   string       `yaml:"ip-version"`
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
func buildProxyDomainFilter(nodes []Node) []quotedString {
	seen := map[string]bool{}
	out := make([]quotedString, 0, len(nodes))
	for _, n := range nodes {
		host := strings.TrimSpace(n.Host)
		// IP literals are not resolved through fake-IP DNS.
		if host == "" || net.ParseIP(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")) != nil || seen[host] {
			continue
		}
		seen[host] = true
		out = append(out, quotedString(host))
	}
	return out
}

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
	for _, q := range buildProxyDomainFilter(nodes) {
		add(string(q))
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
			Cipher: n.Method, Password: quotedString(nodePassword(n)), IPVersion: normalizeNodeIPVersion(n.IPVersion), UDP: true,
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
	body, err := marshalYAML(&cfg)
	if err != nil {
		return "", err
	}
	header := fmt.Sprintf("# RelayCat configuration for %s\n# WARNING: contains plaintext proxy credentials. Keep this file private (chmod 600) and never upload it to subscription converters.\n", device)
	return header + string(body), nil
}

type mihomoOverrideGroupSet struct {
	PlusProxies []quotedString `yaml:"+proxies"`
}

type mihomoOverrideStar struct {
	Where struct {
		Name quotedString `yaml:"name"`
	} `yaml:"where"`
	Set mihomoOverrideGroupSet `yaml:"set"`
}

type mihomoOverrideDNS struct {
	FakeIPFilterPlus []quotedString `yaml:"fake-ip-filter+"`
}

type mihomoOverrideConfig struct {
	ProxiesPlus []mihomoProxy      `yaml:"proxies+"`
	GroupsPlus  []mihomoGroup      `yaml:"proxy-groups+"`
	GroupsStar  mihomoOverrideStar `yaml:"proxy-groups*"`
	DNS         *mihomoOverrideDNS `yaml:"dns,omitempty"`
}

func uniqueOverrideTransitName(nodeName string, used map[string]bool) string {
	base := []rune(strings.TrimSpace(nodeName))
	if len(base) > 32 {
		base = base[:32]
	}
	prefix := strings.TrimSpace(string(base))
	if prefix == "" {
		prefix = "Node"
	}
	full := SanitizePolicyName(prefix + " Transit")
	name := full
	for i := 2; used[name]; i++ {
		suffix := fmt.Sprintf("-%d", i)
		room := 48 - len([]rune(suffix))
		head := []rune(full)
		if len(head) > room {
			head = head[:room]
		}
		name = SanitizePolicyName(strings.TrimSpace(string(head)) + suffix)
	}
	used[name] = true
	return name
}

// ValidateOverrideGroup validates a user-supplied target proxy-group name.
func ValidateOverrideGroup(raw string) error {
	_, err := cleanOverrideGroup(raw)
	return err
}

func cleanOverrideGroup(raw string) (string, error) {
	group := strings.TrimSpace(raw)
	if group == "" {
		group = "Proxies"
	}
	if len([]rune(group)) > 128 {
		return "", errors.New("覆写目标策略组名称不能超过 128 个字符")
	}
	for _, r := range group {
		if r == '\r' || r == '\n' || unicode.IsControl(r) {
			return "", errors.New("覆写目标策略组名称不能包含控制字符或换行")
		}
	}
	return group, nil
}

// renderMihomoOverride renders a [YAML] patch/mixin targeting an existing
// Mihomo profile: proxies+ appends RelayCat nodes, proxy-groups+ adds one
// self-excluding Transit group per landing node, proxy-groups* appends those
// nodes to the user's target group, and dns.fake-ip-filter+ keeps proxy
// domains on real DNS.
func renderMihomoOverride(device string, nodes []Node, targetGroup string) (string, error) {
	target, err := cleanOverrideGroup(targetGroup)
	if err != nil {
		return "", err
	}
	used := make(map[string]bool, len(nodes)*2)
	for _, n := range nodes {
		used[n.Name] = true
	}
	cfg := mihomoOverrideConfig{
		ProxiesPlus: make([]mihomoProxy, 0, len(nodes)),
		GroupsPlus:  make([]mihomoGroup, 0, len(nodes)),
	}
	names := make([]quotedString, 0, len(nodes))
	for _, n := range nodes {
		groupName := uniqueOverrideTransitName(n.Name, used)
		cfg.ProxiesPlus = append(cfg.ProxiesPlus, mihomoProxy{
			Name: quotedString(n.Name), Type: "ss", Server: quotedString(n.Host), Port: n.Port,
			Cipher: n.Method, Password: quotedString(nodePassword(n)), IPVersion: normalizeNodeIPVersion(n.IPVersion),
			UDP: true, DialerProxy: quotedString(groupName),
		})
		cfg.GroupsPlus = append(cfg.GroupsPlus, mihomoGroup{
			Name: quotedString(groupName), Type: "select", IncludeAll: true,
			ExcludeFilter: quotedString(excludeFilterRegex([]string{n.Name})),
			Proxies:       []quotedString{"DIRECT"},
		})
		names = append(names, quotedString(n.Name))
	}
	cfg.GroupsStar.Where.Name = quotedString(target)
	cfg.GroupsStar.Set.PlusProxies = names
	if domains := buildProxyDomainFilter(nodes); len(domains) > 0 {
		cfg.DNS = &mihomoOverrideDNS{FakeIPFilterPlus: domains}
	}
	body, err := marshalYAML(&cfg)
	if err != nil {
		return "", err
	}
	return "[YAML]\n" + string(body), nil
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
		line := fmt.Sprintf("%s = ss, %s, %d, encrypt-method=%s, password=\"%s\", udp-relay=true", n.Name, surgeHost(n.Host), n.Port, n.Method, nodePassword(n))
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
		composite := nodePassword(n)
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
	// SIP002 plaintext userinfo: percent-encoded method:password. SS2022
	// methods require either a composite serverPSK:userPSK or a single key.
	plain, plainErr := url.PathUnescape(userinfo)
	if plainErr == nil && strings.Contains(plain, ":") {
		method, pwd, _ := strings.Cut(plain, ":")
		if strings.HasPrefix(method, "2022-") {
			if _, _, err := ss2022.ParseCompositePassword(method, pwd); err != nil && ss2022.ValidateKey(method, pwd) != nil {
				return out, fmt.Errorf("invalid SS2022 credentials in URI: %w", err)
			}
		} else if method == "" || pwd == "" {
			return out, errors.New("missing method or password")
		}
		out.Method, out.Password, out.Encoding = method, pwd, "sip022"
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
	if strings.HasPrefix(method, "2022-") {
		if _, _, err := ss2022.ParseCompositePassword(method, pwd); err != nil && ss2022.ValidateKey(method, pwd) != nil {
			return out, fmt.Errorf("invalid SS2022 credentials in URI: %w", err)
		}
	} else if method == "" || pwd == "" {
		return out, errors.New("missing method or password")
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
