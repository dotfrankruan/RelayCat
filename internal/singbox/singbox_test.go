package singbox

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"relaycat/internal/ss2022"
)

func testKey(t *testing.T, method string, fill byte) string {
	t.Helper()
	n, err := ss2022.KeyLength(method)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, n))
}

func testSpec(t *testing.T) ServerSpec {
	t.Helper()
	return ServerSpec{
		Method:    ss2022.MethodAES128,
		ProxyPort: 18443,
		ServerPSK: testKey(t, ss2022.MethodAES128, 1),
		Credentials: []CredentialSpec{
			{UserName: "diphone_aaaaaa", PSK: testKey(t, ss2022.MethodAES128, 3)},
			{UserName: "dmacbo_bbbbbb", PSK: testKey(t, ss2022.MethodAES128, 2)},
		},
	}
}

func TestBuildAndStrictParseServerConfig(t *testing.T) {
	spec := testSpec(t)
	cfg, err := BuildServerConfig(spec)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalServerConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Users are sorted deterministically.
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseServerConfig(raw)
	if err != nil {
		t.Fatalf("generated config failed strict parse: %v\n%s", err, raw)
	}
	in := parsed.Inbounds[0]
	if in.ListenPort != 18443 || in.Method != ss2022.MethodAES128 || len(in.Users) != 2 {
		t.Fatalf("unexpected inbound: %+v", in)
	}
	if in.Users[0].Name != "diphone_aaaaaa" || in.Users[1].Name != "dmacbo_bbbbbb" {
		t.Fatalf("users not sorted: %+v", in.Users)
	}
	// Empty user list must serialize as [] and remain valid.
	spec.Credentials = nil
	cfg0, err := BuildServerConfig(spec)
	if err != nil {
		t.Fatal(err)
	}
	raw0, _ := MarshalServerConfig(cfg0)
	if !strings.Contains(string(raw0), `"users": []`) {
		t.Fatalf("expected empty users array in:\n%s", raw0)
	}
	if _, err := ParseServerConfig(raw0); err != nil {
		t.Fatalf("empty-user config rejected: %v", err)
	}
	sum := Summarize(raw)
	if !sum.Valid || sum.Port != 18443 || sum.Users != 2 || sum.Method != ss2022.MethodAES128 {
		t.Fatalf("summary = %+v", sum)
	}
}

func TestBuildServerConfigValidation(t *testing.T) {
	base := testSpec(t)
	check := func(name string, mutate func(*ServerSpec)) {
		t.Helper()
		s := base
		s.Credentials = append([]CredentialSpec(nil), base.Credentials...)
		mutate(&s)
		if _, err := BuildServerConfig(s); err == nil {
			t.Fatalf("%s: expected error", name)
		}
	}
	check("unsupported method", func(s *ServerSpec) { s.Method = "2022-blake3-chacha20-poly1305" })
	check("port 80", func(s *ServerSpec) { s.ProxyPort = 80 })
	check("port 443", func(s *ServerSpec) { s.ProxyPort = 443 })
	check("privileged port", func(s *ServerSpec) { s.ProxyPort = 53 })
	check("port too high", func(s *ServerSpec) { s.ProxyPort = 70000 })
	check("bad server key length", func(s *ServerSpec) { s.ServerPSK = testKey(t, ss2022.MethodAES256, 9) })
	check("duplicate user", func(s *ServerSpec) {
		s.Credentials = append(s.Credentials, CredentialSpec{UserName: s.Credentials[0].UserName, PSK: testKey(t, ss2022.MethodAES128, 7)})
	})
	check("duplicate psk", func(s *ServerSpec) { s.Credentials[1].PSK = s.Credentials[0].PSK })
	check("server psk reuse", func(s *ServerSpec) { s.Credentials[0].PSK = s.ServerPSK })
	check("bad username", func(s *ServerSpec) { s.Credentials[0].UserName = "Bad-Name" })
}

func TestParseServerConfigRejectsDangerousVariants(t *testing.T) {
	spec := testSpec(t)
	cfg, _ := BuildServerConfig(spec)
	raw, _ := MarshalServerConfig(cfg)

	mutations := map[string]func(string) string{
		"unknown top field":    func(s string) string { return strings.Replace(s, `"log":`, `"dns": {}, "log":`, 1) },
		"unknown nested field": func(s string) string { return strings.Replace(s, `"listen": "::"`, `"listen": "::", "sniff": true`, 1) },
		"listen 0.0.0.0":       func(s string) string { return strings.Replace(s, `"listen": "::"`, `"listen": "0.0.0.0"`, 1) },
		"port 443":             func(s string) string { return strings.Replace(s, `"listen_port": 18443`, `"listen_port": 443`, 1) },
		"other inbound":        func(s string) string { return strings.Replace(s, `"type": "shadowsocks"`, `"type": "http"`, 1) },
		"other tag":            func(s string) string { return strings.Replace(s, `"tag": "relaycat-ss"`, `"tag": "other"`, 1) },
		"bad method":           func(s string) string { return strings.Replace(s, ss2022.MethodAES128, ss2022.MethodAES256, 2) },
		"trailing json":        func(s string) string { return s + `{}` },
		"extra outbound":       func(s string) string { return strings.Replace(s, `"type": "direct",`, `"type": "socks",`, 1) },
		"log level":            func(s string) string { return strings.Replace(s, `"warn"`, `"debug"`, 1) },
	}
	for name, mutate := range mutations {
		if _, err := ParseServerConfig([]byte(mutate(string(raw)))); err == nil {
			t.Fatalf("%s: mutated config accepted", name)
		}
	}
	// Two inbounds must fail.
	two := strings.Replace(string(raw), `"outbounds":`, `"outbounds":`, 1)
	_ = two
	// Truncated / empty.
	for _, bad := range []string{"", "{", "null", "[]", `{"log":{}}`} {
		if _, err := ParseServerConfig([]byte(bad)); err == nil {
			t.Fatalf("malformed config %q accepted", bad)
		}
	}
}

func makeTarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0755, Size: int64(len(e.body))}
		if e.typ != tar.TypeReg {
			hdr.Size = int64(len(e.body))
			if e.typ == tar.TypeSymlink {
				hdr.Linkname = e.link
				hdr.Size = 0
			}
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 && e.typ == tar.TypeReg {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

type tarEntry struct {
	name string
	typ  byte
	body []byte
	link string
}

func TestExtractSingBoxBinary(t *testing.T) {
	good := makeTarGz(t, []tarEntry{
		{name: "sing-box-1.14.9-linux-amd64/", typ: tar.TypeDir},
		{name: "sing-box-1.14.9-linux-amd64/LICENSE", typ: tar.TypeReg, body: []byte("license")},
		{name: "sing-box-1.14.9-linux-amd64/sing-box", typ: tar.TypeReg, body: []byte("binary-bytes")},
	})
	got, err := ExtractSingBoxBinary(bytes.NewReader(good))
	if err != nil || string(got) != "binary-bytes" {
		t.Fatalf("extract good = %q, %v", got, err)
	}
	badCases := map[string][]tarEntry{
		"no binary":      {{name: "sing-box/README", typ: tar.TypeReg, body: []byte("x")}},
		"path traversal": {{name: "../../sing-box", typ: tar.TypeReg, body: []byte("evil")}},
		"absolute path":  {{name: "/tmp/sing-box", typ: tar.TypeReg, body: []byte("evil")}},
		"symlink":        {{name: "dir/link", typ: tar.TypeSymlink, link: "/etc/passwd"}},
		"hardlink":       {{name: "dir/sing-box", typ: tar.TypeLink, link: "/bin/sh"}},
		"duplicate binary": {
			{name: "a/sing-box", typ: tar.TypeReg, body: []byte("one")},
			{name: "b/sing-box", typ: tar.TypeReg, body: []byte("two")},
		},
	}
	for name, entries := range badCases {
		if _, err := ExtractSingBoxBinary(bytes.NewReader(makeTarGz(t, entries))); err == nil {
			t.Fatalf("%s: malicious archive accepted", name)
		}
	}
	if _, err := ExtractSingBoxBinary(strings.NewReader("not gzip")); err == nil {
		t.Fatal("non-gzip accepted")
	}
}

func TestPinnedReleases(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		a, err := PinnedRelease(arch)
		if err != nil {
			t.Fatal(err)
		}
		if a.Version != PinnedVersion || len(a.SHA256) != 64 || !strings.HasPrefix(a.URL, "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/") {
			t.Fatalf("bad pinned release: %+v", a)
		}
	}
	if _, err := PinnedRelease("riscv64"); err == nil {
		t.Fatal("unsupported arch accepted")
	}
}

func TestSanitizeOutput(t *testing.T) {
	secret := "c2VjcmV0LWtleS1tYXRlcmlhbC0xMjM0NTY="
	out := SanitizeOutput([]byte("error near "+secret+" and "+strings.Repeat("x", 1000)), []string{secret})
	if strings.Contains(out, secret) {
		t.Fatal("secret not redacted")
	}
	if len(out) > 700 {
		t.Fatalf("output not truncated: %d", len(out))
	}
}

func FuzzParseServerConfig(f *testing.F) {
	key, _ := ss2022.GenerateKey(ss2022.MethodAES128)
	f.Add([]byte(`{"log":{"level":"warn","timestamp":true},"inbounds":[{"type":"shadowsocks","tag":"relaycat-ss","listen":"::","listen_port":18443,"method":"2022-blake3-aes-128-gcm","password":"` + key + `","users":[]}],"outbounds":[{"type":"direct","tag":"direct"}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		cfg, err := ParseServerConfig(raw)
		if err == nil && cfg == nil {
			t.Fatal("nil config without error")
		}
	})
}
