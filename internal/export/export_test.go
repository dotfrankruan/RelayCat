package export

import (
	"encoding/base64"
	"regexp"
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
		{Name: "Osaka Exit", ServerName: "Osaka", Host: "proxy.example.test", Port: 18444, Method: ss2022.MethodAES256, ServerPSK: s2, UserPSK: u2},
	}
}

type parsedMihomo struct {
	MixedPort int  `yaml:"mixed-port"`
	AllowLAN  bool `yaml:"allow-lan"`
	DNS       struct {
		Enable                bool     `yaml:"enable"`
		IPv6                  bool     `yaml:"ipv6"`
		EnhancedMode          string   `yaml:"enhanced-mode"`
		FakeIPRange           string   `yaml:"fake-ip-range"`
		FakeIPFilter          []string `yaml:"fake-ip-filter"`
		DefaultNameserver     []string `yaml:"default-nameserver"`
		Nameserver            []string `yaml:"nameserver"`
		ProxyServerNameserver []string `yaml:"proxy-server-nameserver"`
	} `yaml:"dns"`
	Proxies []struct {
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
		Name          string   `yaml:"name"`
		Type          string   `yaml:"type"`
		IncludeAll    bool     `yaml:"include-all"`
		ExcludeFilter string   `yaml:"exclude-filter"`
		Proxies       []string `yaml:"proxies"`
	} `yaml:"proxy-groups"`
	Rules []string `yaml:"rules"`
}

func parseMihomo(t *testing.T, content string) parsedMihomo {
	t.Helper()
	var parsed parsedMihomo
	if err := yaml.Unmarshal([]byte(content), &parsed); err != nil {
		t.Fatalf("invalid YAML: %v\n%s", err, content)
	}
	return parsed
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestMihomoYAMLExportIncludesFakeIPFilterAndDNS(t *testing.T) {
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
	parsed := parseMihomo(t, res.Content)
	if parsed.MixedPort != 7890 || parsed.AllowLAN || len(parsed.Proxies) != 2 {
		t.Fatalf("parsed Mihomo config = %+v", parsed)
	}
	// DNS: fake-ip must be explicitly enabled and every proxy server domain must
	// be excluded from fake-IP so dialing the proxy does not loop into the TUN.
	dns := parsed.DNS
	if !dns.Enable || !dns.IPv6 || dns.EnhancedMode != "fake-ip" || dns.FakeIPRange != "198.18.0.1/16" {
		t.Fatalf("dns block not fake-ip ready: %+v", dns)
	}
	for _, want := range []string{"localhost", "*.lan", "*.local", "proxy.example.test"} {
		if !containsString(dns.FakeIPFilter, want) {
			t.Fatalf("fake-ip-filter missing %q: %v", want, dns.FakeIPFilter)
		}
	}
	if containsString(dns.FakeIPFilter, "203.0.113.10") {
		t.Fatalf("IP literal should not be in fake-ip-filter: %v", dns.FakeIPFilter)
	}
	for _, want := range []string{"223.5.5.5", "1.1.1.1"} {
		if !containsString(dns.DefaultNameserver, want) || !containsString(dns.Nameserver, want) || !containsString(dns.ProxyServerNameserver, want) {
			t.Fatalf("dns nameserver missing %q: %+v", want, dns)
		}
	}
	p0, p1 := parsed.Proxies[0], parsed.Proxies[1]
	if p0.Name != "Tokyo Exit" || p0.Type != "ss" || p0.Server != "203.0.113.10" || p0.Port != 18443 || p0.Cipher != ss2022.MethodAES128 || !p0.UDP {
		t.Fatalf("proxy 0 = %+v", p0)
	}
	if p0.Password != nodes[0].ServerPSK+":"+nodes[0].UserPSK {
		t.Fatalf("proxy 0 password mismatch: %q", p0.Password)
	}
	if p0.DialerProxy != "" || p1.DialerProxy != "" {
		t.Fatalf("unexpected dialer-proxy without transit policy: %q %q", p0.DialerProxy, p1.DialerProxy)
	}
	if p1.Password != nodes[1].ServerPSK+":"+nodes[1].UserPSK || p1.Cipher != ss2022.MethodAES256 || p1.Port != 18444 {
		t.Fatalf("proxy 1 = %+v", p1)
	}
	if len(parsed.ProxyGroups) != 1 || parsed.ProxyGroups[0].Name != "RelayCat" || len(parsed.ProxyGroups[0].Proxies) != 3 {
		t.Fatalf("proxy groups = %+v", parsed.ProxyGroups)
	}
	if parsed.ProxyGroups[0].IncludeAll || parsed.ProxyGroups[0].ExcludeFilter != "" {
		t.Fatalf("RelayCat group unexpectedly has include-all/exclude-filter: %+v", parsed.ProxyGroups[0])
	}
	if len(parsed.Rules) != 1 || parsed.Rules[0] != "MATCH,RelayCat" {
		t.Fatalf("rules = %v", parsed.Rules)
	}
}

func TestMihomoTransitIncludeAllCathrixStyle(t *testing.T) {
	nodes := testNodes(t)
	res, err := Generate(Options{
		DeviceName: "TR3000", Format: FormatMihomo, Nodes: nodes,
		Transit: &TransitPolicy{Name: "Canada Transit", Mode: EntryModeIncludeAll, LandingNames: []string{"Osaka Exit"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed := parseMihomo(t, res.Content)
	if parsed.Proxies[0].DialerProxy != "" || parsed.Proxies[1].DialerProxy != "Canada Transit" {
		t.Fatalf("dialer-proxy not applied to landing node only: %+v", parsed.Proxies)
	}
	if len(parsed.ProxyGroups) != 2 {
		t.Fatalf("expected transit + RelayCat groups, got %+v", parsed.ProxyGroups)
	}
	transit := parsed.ProxyGroups[0]
	if transit.Name != "Canada Transit" || transit.Type != "select" || !transit.IncludeAll {
		t.Fatalf("transit group = %+v", transit)
	}
	if len(transit.Proxies) != 1 || transit.Proxies[0] != "DIRECT" {
		t.Fatalf("transit group proxies = %v, want [DIRECT]", transit.Proxies)
	}
	if transit.ExcludeFilter == "" {
		t.Fatal("include_all transit group missing exclude-filter")
	}
	re, err := regexp.Compile(transit.ExcludeFilter)
	if err != nil {
		t.Fatalf("exclude-filter is not valid regexp: %v", err)
	}
	if !re.MatchString("Osaka Exit") || re.MatchString("Tokyo Exit") || re.MatchString("Osaka Exit 2") {
		t.Fatalf("exclude-filter %q did not match landing names exactly", transit.ExcludeFilter)
	}
	main := parsed.ProxyGroups[1]
	if main.Name != "RelayCat" || strings.Join(main.Proxies, ",") != "Tokyo Exit,Osaka Exit,DIRECT" {
		t.Fatalf("main group = %+v", main)
	}
	// Fake-IP filter still covers all node domains with a transit policy.
	for _, host := range []string{"proxy.example.test"} {
		if !containsString(parsed.DNS.FakeIPFilter, host) {
			t.Fatalf("fake-ip-filter missing %q: %v", host, parsed.DNS.FakeIPFilter)
		}
	}
	// Default name when empty.
	def, err := Generate(Options{DeviceName: "d", Format: FormatMihomo, Nodes: nodes, Transit: &TransitPolicy{LandingNames: []string{"Osaka Exit"}}})
	if err != nil {
		t.Fatal(err)
	}
	if defParsed := parseMihomo(t, def.Content); defParsed.ProxyGroups[0].Name != DefaultTransitName {
		t.Fatalf("default transit name = %q, want %q", defParsed.ProxyGroups[0].Name, DefaultTransitName)
	}
}

func TestMihomoTransitSelectedExplicitEntries(t *testing.T) {
	nodes := testNodes(t)
	res, err := Generate(Options{
		DeviceName: "TR3000", Format: FormatMihomo, Nodes: nodes,
		Transit: &TransitPolicy{Name: "Entry Policy", Mode: EntryModeSelected, EntryNames: []string{"Tokyo Exit"}, LandingNames: []string{"Osaka Exit"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed := parseMihomo(t, res.Content)
	if parsed.Proxies[1].DialerProxy != "Entry Policy" || parsed.Proxies[0].DialerProxy != "" {
		t.Fatalf("unexpected dialer-proxy: %+v", parsed.Proxies)
	}
	transit := parsed.ProxyGroups[0]
	if transit.Name != "Entry Policy" || transit.IncludeAll || transit.ExcludeFilter != "" {
		t.Fatalf("selected transit group = %+v", transit)
	}
	if strings.Join(transit.Proxies, ",") != "Tokyo Exit,DIRECT" {
		t.Fatalf("selected transit proxies = %v", transit.Proxies)
	}
}

func TestTransitIncludeAllEscapesRegexAndRejectsOverlap(t *testing.T) {
	nodes := testNodes(t)
	// Third landing name has regex metacharacters; it must be quoted in exclude-filter.
	extra := nodes[0]
	extra.Name = "Landing [A] (test)+"
	extra.Host = "extra.example.test"
	nodes = append(nodes, extra)
	res, err := Generate(Options{DeviceName: "d", Format: FormatMihomo, Nodes: nodes, Transit: &TransitPolicy{
		Name: "Transit", Mode: EntryModeIncludeAll, LandingNames: []string{"Osaka Exit", "Landing [A] (test)+"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	parsed := parseMihomo(t, res.Content)
	re, err := regexp.Compile(parsed.ProxyGroups[0].ExcludeFilter)
	if err != nil {
		t.Fatalf("invalid escaped regex: %v (%s)", err, parsed.ProxyGroups[0].ExcludeFilter)
	}
	if !re.MatchString("Landing [A] (test)+") || re.MatchString("Landing A test") || !re.MatchString("Osaka Exit") || re.MatchString("Tokyo Exit") {
		t.Fatalf("escaped exclude-filter mismatch: %s", parsed.ProxyGroups[0].ExcludeFilter)
	}
	if parsed.Proxies[0].DialerProxy != "" || parsed.Proxies[1].DialerProxy != "Transit" || parsed.Proxies[2].DialerProxy != "Transit" {
		t.Fatalf("landing dialer-proxy mismatch: %+v", parsed.Proxies)
	}
	// Mixing a landing node into explicit entries must be refused.
	if _, err := Generate(Options{DeviceName: "d", Format: FormatMihomo, Nodes: nodes, Transit: &TransitPolicy{
		Name: "Transit", Mode: EntryModeSelected, EntryNames: []string{"Osaka Exit"}, LandingNames: []string{"Osaka Exit"},
	}}); err == nil {
		t.Fatal("landing node accepted as explicit entry")
	}
}

func TestSurgeExportWithTransitPolicy(t *testing.T) {
	nodes := testNodes(t)
	res, err := Generate(Options{
		DeviceName: "iPhone 17", Format: FormatSurge, Nodes: nodes,
		Transit: &TransitPolicy{Name: "Entry Policy", Mode: EntryModeSelected, EntryNames: []string{"Tokyo Exit"}, LandingNames: []string{"Osaka Exit"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(res.Filename, ".conf") || !strings.Contains(res.Filename, "iphone-17") {
		t.Fatalf("filename = %q", res.Filename)
	}
	for _, want := range []string{
		"[General]", "[Proxy]", "[Proxy Group]", "[Rule]", "FINAL,RelayCat",
		"Tokyo Exit = ss, 203.0.113.10, 18443, encrypt-method=2022-blake3-aes-128-gcm, password=\"" + nodes[0].ServerPSK + ":" + nodes[0].UserPSK + "\", udp-relay=true\n",
		"Osaka Exit = ss, proxy.example.test, 18444, encrypt-method=2022-blake3-aes-256-gcm, password=\"" + nodes[1].ServerPSK + ":" + nodes[1].UserPSK + "\", udp-relay=true, underlying-proxy=Entry Policy",
		"Entry Policy = select, Tokyo Exit, DIRECT",
		"RelayCat = select, Tokyo Exit, Osaka Exit, DIRECT",
	} {
		if !strings.Contains(res.Content, want) {
			t.Fatalf("Surge output missing %q\n%s", want, res.Content)
		}
	}
	// include_all mode expands non-landing nodes for Surge.
	res2, err := Generate(Options{DeviceName: "iPhone", Format: FormatSurge, Nodes: nodes, Transit: &TransitPolicy{Name: "Transit", Mode: EntryModeIncludeAll, LandingNames: []string{"Osaka Exit"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res2.Content, "Transit = select, Tokyo Exit, DIRECT") || !strings.Contains(res2.Content, "underlying-proxy=Transit") {
		t.Fatalf("Surge include_all transit output wrong:\n%s", res2.Content)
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
	// Transit policy cannot be represented in share URIs; a compatibility warning is required.
	chainRes, err := Generate(Options{DeviceName: "MacBook", Format: FormatSIP002, Nodes: nodes, Transit: &TransitPolicy{Name: "Transit", LandingNames: []string{"Osaka Exit"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(chainRes.Warnings) == 0 || !strings.Contains(strings.Join(chainRes.Warnings, " "), "入口策略") {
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
	srChain, err := Generate(Options{DeviceName: "iPhone", Format: FormatShadowrocket, Nodes: nodes, Transit: &TransitPolicy{Name: "Transit", LandingNames: []string{"Osaka Exit"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(srChain.Warnings) == 0 || !strings.Contains(strings.Join(srChain.Warnings, " "), "入口策略") {
		t.Fatalf("missing Shadowrocket entry policy warning: %v", srChain.Warnings)
	}
}

func TestMihomoFakeIPFilterCoversEveryProxyDomain(t *testing.T) {
	nodes := testNodes(t)
	extra := nodes[0]
	extra.Name = "London Exit"
	extra.Host = "london.example.test"
	nodes = append(nodes, extra)
	dup := extra
	dup.Name = "London 2"
	nodes = append(nodes, dup)
	res, err := Generate(Options{DeviceName: "Router", Format: FormatMihomo, Nodes: nodes})
	if err != nil {
		t.Fatal(err)
	}
	parsed := parseMihomo(t, res.Content)
	for _, host := range []string{"proxy.example.test", "london.example.test"} {
		if !containsString(parsed.DNS.FakeIPFilter, host) {
			t.Fatalf("fake-ip-filter missing proxy domain %q: %v", host, parsed.DNS.FakeIPFilter)
		}
	}
	// Duplicate proxy hostnames appear once; IP literals are omitted.
	seen := map[string]int{}
	for _, f := range parsed.DNS.FakeIPFilter {
		seen[f]++
		if seen[f] > 1 {
			t.Fatalf("fake-ip-filter contains duplicate %q: %v", f, parsed.DNS.FakeIPFilter)
		}
	}
	if containsString(parsed.DNS.FakeIPFilter, "203.0.113.10") {
		t.Fatalf("fake-ip-filter contains IP literal: %v", parsed.DNS.FakeIPFilter)
	}
	// Empty device names still produce a safely slugged filename.
	resNoName, err := Generate(Options{Format: FormatMihomo, Nodes: nodes})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(resNoName.Filename, "relaycat-device-mihomo-") {
		t.Fatalf("default filename = %q", resNoName.Filename)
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
	// IPv6 literal is not added to fake-ip-filter, while DNS domain nodes are.
	resM, err := Generate(Options{Format: FormatMihomo, Nodes: []Node{n, {Name: "Domain", Host: "node.example.test", Port: 18444, Method: n.Method, ServerPSK: n.ServerPSK, UserPSK: n.UserPSK}}})
	if err != nil {
		t.Fatal(err)
	}
	parsedM := parseMihomo(t, resM.Content)
	if containsString(parsedM.DNS.FakeIPFilter, "2001:db8::1") || !containsString(parsedM.DNS.FakeIPFilter, "node.example.test") {
		t.Fatalf("IPv6/domain fake-ip-filter handling wrong: %v", parsedM.DNS.FakeIPFilter)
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
	if name, err := normalizeTransitName("   "); err != nil || name != DefaultTransitName {
		t.Fatalf("empty transit name = %q, %v; want default", name, err)
	}
	if name, err := normalizeTransitName("  My Transit  "); err != nil || name != "My Transit" {
		t.Fatalf("trimmed transit name = %q, %v", name, err)
	}
}

func TestExportValidationErrors(t *testing.T) {
	nodes := testNodes(t)
	if _, err := Generate(Options{Format: "clash-subconverter", Nodes: nodes}); err == nil {
		t.Fatal("unknown format accepted")
	}
	if _, err := Generate(Options{Format: FormatMihomo, Nodes: nil}); err == nil {
		t.Fatal("empty node list accepted")
	}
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
	// Transit policy validation matrix.
	invalidTransit := map[string]*TransitPolicy{
		"no landing":             {Name: "Transit", LandingNames: nil},
		"unknown landing":        {Name: "Transit", LandingNames: []string{"Missing"}},
		"duplicate landing":      {Name: "Transit", LandingNames: []string{"Osaka Exit", "Osaka Exit"}},
		"all nodes landing":      {Name: "Transit", Mode: EntryModeIncludeAll, LandingNames: []string{"Tokyo Exit", "Osaka Exit"}},
		"selected no entries":    {Name: "Transit", Mode: EntryModeSelected, LandingNames: []string{"Osaka Exit"}},
		"selected unknown entry": {Name: "Transit", Mode: EntryModeSelected, EntryNames: []string{"Missing"}, LandingNames: []string{"Osaka Exit"}},
		"selected landing entry": {Name: "Transit", Mode: EntryModeSelected, EntryNames: []string{"Osaka Exit"}, LandingNames: []string{"Osaka Exit"}},
		"unsupported mode":       {Name: "Transit", Mode: "relay", LandingNames: []string{"Osaka Exit"}},
		"name collides node":     {Name: "Tokyo Exit", LandingNames: []string{"Osaka Exit"}},
		"name collides group":    {Name: "RelayCat", LandingNames: []string{"Osaka Exit"}},
		"name reserved direct":   {Name: "DIRECT", LandingNames: []string{"Osaka Exit"}},
		"name reserved global":   {Name: "GLOBAL", LandingNames: []string{"Osaka Exit"}},
		"name reserved pass":     {Name: "PASS", LandingNames: []string{"Osaka Exit"}},
		"name comma sanitized":   {Name: "My, Transit", LandingNames: []string{"Osaka Exit"}},
		"name too long":          {Name: strings.Repeat("x", 60), LandingNames: []string{"Osaka Exit"}},
	}
	for name, tp := range invalidTransit {
		if _, err := Generate(Options{DeviceName: "d", Format: FormatMihomo, Nodes: nodes, Transit: tp}); err == nil {
			t.Fatalf("invalid transit policy %q accepted", name)
		}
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
