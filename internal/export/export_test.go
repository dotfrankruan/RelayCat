package export

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"relaycat/internal/ss2022"
)

func testNodes(t *testing.T) []Node {
	t.Helper()
	s1, _ := ss2022.GenerateKey(ss2022.MethodAES128)
	u1, _ := ss2022.GenerateKey(ss2022.MethodAES128)
	s2, _ := ss2022.GenerateKey(ss2022.MethodAES256)
	u2, _ := ss2022.GenerateKey(ss2022.MethodAES256)
	return []Node{
		{Name: "Tokyo Exit", ServerName: "Tokyo", Host: "203.0.113.10", Port: 18443, Method: ss2022.MethodAES128, ServerPSK: s1, UserPSK: u1},
		{Name: "Osaka Exit", ServerName: "Osaka", Host: "proxy.example.test", Port: 18444, Method: ss2022.MethodAES256, ServerPSK: s2, UserPSK: u2, EntryName: "Tokyo Exit"},
	}
}

func TestMihomoYAMLExport(t *testing.T) {
	nodes := testNodes(t)
	res, err := Generate(Options{DeviceName: "MacBook", Format: FormatMihomo, Nodes: nodes, Now: time.Unix(1_760_000_000, 0)})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(res.Filename, "relaycat-macbook-mihomo-") || !strings.HasSuffix(res.Filename, ".yaml") {
		t.Fatalf("filename = %q", res.Filename)
	}
	if !strings.Contains(res.Content, "chmod 600") || !strings.Contains(res.Content, "WARNING") {
		t.Fatal("missing secret handling warning header")
	}
	var parsed struct {
		MixedPort int  `yaml:"mixed-port"`
		AllowLAN  bool `yaml:"allow-lan"`
		Proxies   []struct {
			Name        string `yaml:"name"`
			Type        string `yaml:"type"`
			Server      string `yaml:"server"`
			Port        int    `yaml:"port"`
			Cipher      string `yaml:"cipher"`
			Password    string `yaml:"password"`
			UDP         bool   `yaml:"udp"`
			DialerProxy string `yaml:"dialer-proxy"`
		} `yaml:"proxies"`
		ProxyGroups []struct {
			Name    string   `yaml:"name"`
			Type    string   `yaml:"type"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal([]byte(res.Content), &parsed); err != nil {
		t.Fatalf("invalid YAML: %v\n%s", err, res.Content)
	}
	if parsed.MixedPort != 7890 || parsed.AllowLAN || len(parsed.Proxies) != 2 {
		t.Fatalf("parsed Mihomo config = %+v", parsed)
	}
	p0, p1 := parsed.Proxies[0], parsed.Proxies[1]
	if p0.Name != "Tokyo Exit" || p0.Type != "ss" || p0.Server != "203.0.113.10" || p0.Port != 18443 || p0.Cipher != ss2022.MethodAES128 || !p0.UDP {
		t.Fatalf("proxy 0 = %+v", p0)
	}
	if p0.Password != nodes[0].ServerPSK+":"+nodes[0].UserPSK {
		t.Fatalf("proxy 0 password mismatch: %q", p0.Password)
	}
	if p0.DialerProxy != "" {
		t.Fatalf("proxy 0 unexpectedly chained via %q", p0.DialerProxy)
	}
	if p1.Password != nodes[1].ServerPSK+":"+nodes[1].UserPSK || p1.DialerProxy != "Tokyo Exit" {
		t.Fatalf("proxy 1 chain/password mismatch: %+v", p1)
	}
	if p1.Cipher != ss2022.MethodAES256 || p1.Port != 18444 {
		t.Fatalf("proxy 1 = %+v", p1)
	}
	if len(parsed.ProxyGroups) != 1 || parsed.ProxyGroups[0].Name != "RelayCat" || len(parsed.ProxyGroups[0].Proxies) != 3 {
		t.Fatalf("proxy groups = %+v", parsed.ProxyGroups)
	}
	if len(parsed.Rules) != 1 || parsed.Rules[0] != "MATCH,RelayCat" {
		t.Fatalf("rules = %v", parsed.Rules)
	}
}

func TestSurgeExport(t *testing.T) {
	nodes := testNodes(t)
	res, err := Generate(Options{DeviceName: "iPhone 17", Format: FormatSurge, Nodes: nodes})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(res.Filename, ".conf") || !strings.Contains(res.Filename, "iphone-17") {
		t.Fatalf("filename = %q", res.Filename)
	}
	for _, want := range []string{
		"[General]", "[Proxy]", "[Proxy Group]", "[Rule]", "FINAL,RelayCat",
		"Tokyo Exit = ss, 203.0.113.10, 18443, encrypt-method=2022-blake3-aes-128-gcm, password=\"" + nodes[0].ServerPSK + ":" + nodes[0].UserPSK + "\", udp-relay=true",
		"Osaka Exit = ss, proxy.example.test, 18444, encrypt-method=2022-blake3-aes-256-gcm, password=\"" + nodes[1].ServerPSK + ":" + nodes[1].UserPSK + "\", udp-relay=true, underlying-proxy=Tokyo Exit",
		"RelayCat = select, Tokyo Exit, Osaka Exit, DIRECT",
	} {
		if !strings.Contains(res.Content, want) {
			t.Fatalf("Surge output missing %q\n%s", want, res.Content)
		}
	}
	if !strings.Contains(res.Content, "Tokyo Exit = ss") || strings.Contains(res.Content, "Tokyo Exit, underlying") {
		t.Fatal("unexpected Surge proxy syntax")
	}
}

func TestSIP002AndShadowrocketExports(t *testing.T) {
	nodes := testNodes(t)
	res, err := Generate(Options{DeviceName: "MacBook", Format: FormatSIP002, Nodes: nodes[:1]})
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(res.Content)
	if !strings.HasPrefix(line, "ss://2022-blake3-aes-128-gcm:") {
		t.Fatalf("SIP022 userinfo must be percent-encoded plain text: %q", line)
	}
	if strings.Contains(line, nodes[0].ServerPSK) || !strings.Contains(line, "%3D") && strings.Contains(nodes[0].ServerPSK, "=") {
		t.Fatalf("SIP022 userinfo not percent-encoded: %q", line)
	}
	parsed, err := ParseSSURI(line)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Encoding != "sip022" || parsed.Method != nodes[0].Method || parsed.Password != nodes[0].ServerPSK+":"+nodes[0].UserPSK || parsed.Host != "203.0.113.10" || parsed.Port != 18443 || parsed.Name != "Tokyo Exit" {
		t.Fatalf("parsed SIP022 URI = %+v", parsed)
	}
	// Chained nodes must produce a compatibility warning for URI formats.
	chainRes, err := Generate(Options{DeviceName: "MacBook", Format: FormatSIP002, Nodes: nodes})
	if err != nil {
		t.Fatal(err)
	}
	if len(chainRes.Warnings) == 0 || !strings.Contains(strings.Join(chainRes.Warnings, " "), "入口链式代理") {
		t.Fatalf("missing chain warning: %v", chainRes.Warnings)
	}
	if err := ss2022.ValidateKey(parsed.Method, strings.Split(parsed.Password, ":")[0]); err != nil {
		t.Fatal(err)
	}

	sr, err := Generate(Options{DeviceName: "iPhone", Format: FormatShadowrocket, Nodes: nodes[:1]})
	if err != nil {
		t.Fatal(err)
	}
	srLine := strings.TrimSpace(sr.Content)
	if !strings.HasPrefix(srLine, "ss://") || strings.Contains(srLine, "%2F") || strings.Contains(srLine, "%2B") {
		t.Fatalf("Shadowrocket userinfo should be base64url, got %q", srLine)
	}
	parsedSR, err := ParseSSURI(srLine)
	if err != nil {
		t.Fatal(err)
	}
	if parsedSR.Encoding != "shadowrocket-base64" || parsedSR.Method != nodes[0].Method || parsedSR.Password != nodes[0].ServerPSK+":"+nodes[0].UserPSK {
		t.Fatalf("parsed Shadowrocket URI = %+v", parsedSR)
	}
	if len(sr.Warnings) == 0 || !strings.Contains(strings.Join(sr.Warnings, " "), "Shadowrocket") {
		t.Fatalf("missing Shadowrocket compatibility notice: %v", sr.Warnings)
	}
	if res.Content == sr.Content {
		t.Fatal("SIP002 and Shadowrocket outputs should differ")
	}
}

func TestIPv6URIAndSpecialNameEncoding(t *testing.T) {
	n := testNodes(t)[0]
	n.Host = "2001:db8::1"
	n.Name = "Tokyo #1 / 東京"
	res, err := Generate(Options{Format: FormatSIP002, Nodes: []Node{n}})
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(res.Content)
	if !strings.Contains(line, "@[2001:db8::1]:18443#") || strings.Contains(line, "#Tokyo #1") {
		t.Fatalf("IPv6/tag encoding wrong: %q", line)
	}
	parsed, err := ParseSSURI(line)
	if err != nil || parsed.Host != "2001:db8::1" || parsed.Name != "Tokyo #1 / 東京" {
		t.Fatalf("parsed = %+v, %v", parsed, err)
	}
}

func TestPolicyNameSanitizationAndUniqueNames(t *testing.T) {
	used := map[string]bool{}
	n1 := MakeUniqueName("Tokyo, Exit = 1", used)
	n2 := MakeUniqueName("Tokyo, Exit = 1", used)
	if n1 != "Tokyo Exit 1" || n2 != "Tokyo Exit 1-2" {
		t.Fatalf("unique names = %q, %q", n1, n2)
	}
	if SanitizePolicyName("DIRECT") == "DIRECT" || SanitizePolicyName("   ") == "" || strings.ContainsAny(MakeUniqueName("a,b=c\"d", map[string]bool{}), ",=\"") {
		t.Fatal("policy name sanitization failed")
	}
}

func TestExportValidationErrors(t *testing.T) {
	nodes := testNodes(t)
	base := Options{DeviceName: "d", Format: FormatMihomo, Nodes: nodes}
	if _, err := Generate(Options{Format: "clash-subconverter", Nodes: nodes}); err == nil {
		t.Fatal("unknown format accepted")
	}
	if _, err := Generate(Options{Format: FormatMihomo, Nodes: nil}); err == nil {
		t.Fatal("empty node list accepted")
	}
	// Unknown entry policy.
	opts := base
	opts.Nodes = []Node{nodes[0], nodes[1]}
	opts.Nodes[1].EntryName = "Missing"
	if _, err := Generate(opts); err == nil {
		t.Fatal("unknown entry policy accepted")
	}
	// Self entry.
	opts.Nodes = []Node{nodes[0]}
	opts.Nodes[0].EntryName = nodes[0].Name
	if _, err := Generate(opts); err == nil {
		t.Fatal("self entry accepted")
	}
	// Cycle.
	a, b := nodes[0], nodes[1]
	a.EntryName = b.Name
	b.EntryName = a.Name
	if _, err := Generate(Options{DeviceName: "d", Format: FormatMihomo, Nodes: []Node{a, b}}); err == nil {
		t.Fatal("entry cycle accepted")
	}
	// Duplicate names.
	if _, err := Generate(Options{DeviceName: "d", Format: FormatMihomo, Nodes: []Node{nodes[0], nodes[0]}}); err == nil {
		t.Fatal("duplicate names accepted")
	}
	// Invalid key / wrong key length / invalid host/port.
	bad := nodes[0]
	bad.UserPSK = base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := Generate(Options{DeviceName: "d", Format: FormatMihomo, Nodes: []Node{bad}}); err == nil {
		t.Fatal("wrong key length accepted")
	}
	bad = nodes[0]
	bad.Host = "evil host\n"
	if _, err := Generate(Options{DeviceName: "d", Format: FormatMihomo, Nodes: []Node{bad}}); err == nil {
		t.Fatal("invalid host accepted")
	}
	bad = nodes[0]
	bad.Port = 0
	if _, err := Generate(Options{DeviceName: "d", Format: FormatMihomo, Nodes: []Node{bad}}); err == nil {
		t.Fatal("invalid port accepted")
	}
}

func TestParseSSURIMalformed(t *testing.T) {
	bad := []string{
		"", "http://x", "ss://", "ss://@", "ss://abc@", "ss://abc@host", "ss://abc@host:0",
		"ss://2022-blake3-aes-128-gcm:short@host:1", "ss://%%%@host:1", "ss://abc@host:1?plugin=x",
		"ss://!!!!@host:1", "ss://" + strings.Repeat("A", 5000) + "@host:1",
	}
	for _, u := range bad {
		if p, err := ParseSSURI(u); err == nil {
			t.Fatalf("malformed URI %q accepted: %+v", u, p)
		}
	}
}

func FuzzParseSSURI(f *testing.F) {
	f.Add("ss://2022-blake3-aes-128-gcm:abcd%3D%3D:efgh%3D%3D@203.0.113.1:18443#node")
	f.Add("ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206YTpi@203.0.113.1:18443#node")
	f.Add("ss://")
	f.Fuzz(func(t *testing.T, uri string) {
		p, err := ParseSSURI(uri)
		if err == nil && (p.Port < 1 || p.Port > 65535 || p.Method == "") {
			t.Fatalf("accepted invalid parsed URI: %+v", p)
		}
	})
}
