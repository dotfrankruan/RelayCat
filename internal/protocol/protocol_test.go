package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodeRequestStrict(t *testing.T) {
	valid := `{"version":1,"op":"system.info","params":{}}`
	req, err := DecodeRequestBytes([]byte(valid))
	if err != nil || req.Op != OpSystemInfo {
		t.Fatalf("valid request rejected: %+v, %v", req, err)
	}
	// Params omitted is allowed and defaults to {}.
	req, err = DecodeRequestBytes([]byte(`{"version":1,"op":"service.status"}`))
	if err != nil || string(req.Params) != "{}" {
		t.Fatalf("omitted params: %+v, %v", req, err)
	}
	bad := []string{
		``,
		`not json`,
		`[]`,
		`{"version":2,"op":"system.info"}`,
		`{"version":1,"op":"shell.exec","params":{}}`,
		`{"version":1,"op":"system.info; rm -rf /"}`,
		`{"version":1,"op":"system.info","extra":true}`,
		`{"version":1,"op":"system.info"}{"version":1,"op":"system.info"}`,
		`{"version":1,"op":"config.apply","params":"string"}`,
	}
	// The last case is valid at the envelope level; params are checked per-op.
	for i, raw := range bad[:len(bad)-1] {
		if _, err := DecodeRequestBytes([]byte(raw)); err == nil {
			t.Fatalf("case %d (%q) accepted", i, raw)
		}
	}
}

func TestDecodeRequestTooLarge(t *testing.T) {
	big := `{"version":1,"op":"system.info","params":{"x":"` + strings.Repeat("a", MaxRequestBytes+10) + `"}}`
	if _, err := DecodeRequest(bigReader{strings.NewReader(big)}); err == nil {
		t.Fatal("oversized request accepted")
	}
}

type bigReader struct{ r *strings.Reader }

func (b bigReader) Read(p []byte) (int, error) { return b.r.Read(p) }

func TestDecodeParamsStrict(t *testing.T) {
	var p ApplyParams
	raw := json.RawMessage(`{"config":{"a":1},"version_id":"0123456789abcdef"}`)
	if err := DecodeParams(raw, &p); err != nil {
		t.Fatal(err)
	}
	if err := ValidateID(p.VersionID); err != nil {
		t.Fatal(err)
	}
	cases := []string{
		`{"config":{},"version_id":"0123456789abcdef","verify":false}`,
		`{"config":{},"version_id":"0123456789abcdef"} {}`,
		`[]`,
		`"x"`,
		`{"config":{},"version_id":123}`,
	}
	for _, c := range cases {
		if err := DecodeParams(json.RawMessage(c), &ApplyParams{}); err == nil {
			t.Fatalf("params %s accepted", c)
		}
	}
	var e EmptyParams
	if err := DecodeParams(nil, &e); err != nil {
		t.Fatal(err)
	}
	if err := DecodeParams(json.RawMessage(`{"unexpected":1}`), &e); err == nil {
		t.Fatal("unexpected empty params field accepted")
	}
	for _, id := range []string{"", "0123456789ABCDEF", "0123456789abcde", "../../../etc/passwd", "0123456789abcdef0"} {
		if err := ValidateID(id); err == nil {
			t.Fatalf("invalid id %q accepted", id)
		}
	}
}

func TestResponses(t *testing.T) {
	r := OKResponse(SystemInfo{Hostname: "h"})
	if !r.OK || r.Version != 1 || r.Error != nil || !strings.Contains(string(r.Data), `"hostname":"h"`) {
		t.Fatalf("bad ok response: %+v", r)
	}
	e := ErrResponseRolledBack(ErrApplyFailedRolledBack, "failed", true, true)
	if e.OK || e.Error == nil || !e.Error.RolledBack || !e.Error.PreviousRestored {
		t.Fatalf("bad error response: %+v", e)
	}
}

func FuzzDecodeRequest(f *testing.F) {
	f.Add([]byte(`{"version":1,"op":"system.info","params":{}}`))
	f.Add([]byte(`{"version":1,"op":"config.apply","params":{"config":{"log":{"level":"warn"}},"version_id":"0123456789abcdef"}}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		req, err := DecodeRequestBytes(raw)
		if err != nil {
			return
		}
		if req.Version != Version || !ValidOp(req.Op) {
			t.Fatalf("accepted invalid request %+v", req)
		}
	})
}

func FuzzDecodeParams(f *testing.F) {
	f.Add([]byte(`{"config":{},"version_id":"0123456789abcdef"}`))
	f.Add([]byte(`{"version":"1.14.9"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var a ApplyParams
		_ = DecodeParams(raw, &a)
		var b InstallParams
		_ = DecodeParams(raw, &b)
		var c RollbackParams
		_ = DecodeParams(raw, &c)
	})
}
