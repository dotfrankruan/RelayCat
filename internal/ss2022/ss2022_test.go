package ss2022

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestKeyLengthsStrict(t *testing.T) {
	cases := []struct {
		method string
		bytes  int
		b64len int
	}{
		{MethodAES128, 16, 24},
		{MethodAES256, 32, 44},
	}
	for _, tc := range cases {
		k, err := GenerateKey(tc.method)
		if err != nil {
			t.Fatal(err)
		}
		if len(k) != tc.b64len {
			t.Fatalf("%s key base64 len = %d, want %d", tc.method, len(k), tc.b64len)
		}
		raw, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(raw) != tc.bytes {
			t.Fatalf("%s decoded length = %d, want %d (err %v)", tc.method, len(raw), tc.bytes, err)
		}
		if err := ValidateKey(tc.method, k); err != nil {
			t.Fatalf("generated key rejected: %v", err)
		}
	}
	// Cross-method lengths must be rejected.
	k128, _ := GenerateKey(MethodAES128)
	k256, _ := GenerateKey(MethodAES256)
	if err := ValidateKey(MethodAES256, k128); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("16-byte key accepted for aes-256: %v", err)
	}
	if err := ValidateKey(MethodAES128, k256); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("32-byte key accepted for aes-128: %v", err)
	}
	for _, bad := range []string{"", "short", k128 + " ", " " + k128, strings.TrimRight(k128, "=")} {
		if err := ValidateKey(MethodAES128, bad); err == nil {
			t.Fatalf("invalid key %q accepted", bad)
		}
	}
	// URL-safe base64 is not standard base64.
	urlSafe := base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 16))
	if err := ValidateKey(MethodAES128, urlSafe); err == nil {
		t.Fatalf("URL-safe key %q accepted", urlSafe)
	}
	for _, m := range []string{"", "aes-256-gcm", "2022-blake3-chacha20-poly1305", "none"} {
		if _, err := GenerateKey(m); !errors.Is(err, ErrUnsupportedMethod) {
			t.Fatalf("unsupported method %q error = %v", m, err)
		}
	}
}

func TestCompositePasswordParsing(t *testing.T) {
	s, _ := GenerateKey(MethodAES256)
	u, _ := GenerateKey(MethodAES256)
	combo, err := CompositePassword(MethodAES256, s, u)
	if err != nil {
		t.Fatal(err)
	}
	if combo != s+":"+u {
		t.Fatal("unexpected composite password")
	}
	gs, gu, err := ParseCompositePassword(MethodAES256, combo)
	if err != nil || gs != s || gu != u {
		t.Fatalf("parse failed: %q %q %v", gs, gu, err)
	}
	for _, bad := range []string{s, s + ":", ":" + u, s + ":" + u + ":" + u, s + ":" + s, s + ":" + u + "\n"} {
		if _, _, err := ParseCompositePassword(MethodAES256, bad); err == nil {
			t.Fatalf("bad composite password %q accepted", bad)
		}
	}
	if _, err := CompositePassword(MethodAES256, s, s); err != nil {
		// Provider-level check for equality happens at parse; generation may reuse test values.
		_ = err
	}
}

func TestUserName(t *testing.T) {
	cases := []struct {
		device, cred, want string
		ok                 bool
	}{
		{"aabbccdd11223344", "ffeeddcc55667788", "daabbc_ffeedd", true},
		{"AAAAAA", "BBBBBB", "daaaaa_bbbbbb", true},
		{"short", "bbbbbb", "", false},
		{"aabbcc", "short", "", false},
	}
	for _, tc := range cases {
		got, err := NewUserName(tc.device, tc.cred)
		if tc.ok != (err == nil) || got != tc.want {
			t.Fatalf("NewUserName(%q,%q) = %q, %v", tc.device, tc.cred, got, err)
		}
	}
	for _, bad := range []string{"", "ab", "UPPER", "has-dash", "has space", "a" + strings.Repeat("b", 40), "1startsdigit"} {
		if err := ValidateUserName(bad); err == nil {
			t.Fatalf("bad username %q accepted", bad)
		}
	}
}

func FuzzValidateKey(f *testing.F) {
	f.Add(MethodAES128, "MTIzNDU2Nzg5MDEyMzQ1Ng==")
	f.Add(MethodAES256, "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=")
	f.Add("unknown", "")
	f.Fuzz(func(t *testing.T, method, key string) {
		_ = ValidateKey(method, key)
	})
}

func FuzzParseCompositePassword(f *testing.F) {
	f.Add(MethodAES128, "MTIzNDU2Nzg5MDEyMzQ1Ng==:MTIzNDU2Nzg5MDEyMzQ1Ng==")
	f.Add(MethodAES256, "::::")
	f.Fuzz(func(t *testing.T, method, password string) {
		_, _, _ = ParseCompositePassword(method, password)
	})
}
