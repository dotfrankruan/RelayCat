// Package audit records append-only, non-secret security events in SQLite.
// Details are defensively redacted so callers cannot accidentally persist
// PSKs, passwords, private keys or tokens through an audit event.
package audit

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"relaycat/internal/database"
)

var sensitiveKeyFragments = []string{
	"password", "passwd", "psk", "secret", "private", "token", "recovery",
	"authorization", "cookie", "credential_value", "master_key", "wrapper", "code",
}

// Logger writes audit events.
type Logger struct {
	DB  *database.DB
	Now func() time.Time
}

// New creates an audit logger.
func New(db *database.DB) *Logger {
	return &Logger{DB: db, Now: time.Now}
}

// Log appends an event. outcome is typically "success", "failure" or "denied".
func (l *Logger) Log(ctx context.Context, action, resourceType, resourceID, outcome string, details map[string]any) {
	if l == nil || l.DB == nil {
		return
	}
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	if details == nil {
		details = map[string]any{}
	}
	safe := Redact(details)
	raw, err := json.Marshal(safe)
	if err != nil || len(raw) > 4096 {
		raw = []byte(`{"note":"details omitted"}`)
	}
	_, _ = l.DB.AppendAudit(ctx, now(), cleanToken(action, 64), cleanToken(resourceType, 32), cleanToken(resourceID, 128), cleanToken(outcome, 16), raw)
}

func cleanToken(s string, max int) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}

func isSensitiveKey(k string) bool {
	lk := strings.ToLower(k)
	for _, frag := range sensitiveKeyFragments {
		if strings.Contains(lk, frag) {
			return true
		}
	}
	return false
}

// Redact returns a deep copy of v with sensitive keys replaced by "[REDACTED]".
func Redact(v any) map[string]any {
	switch m := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(m))
		for k, val := range m {
			if isSensitiveKey(k) {
				out[k] = "[REDACTED]"
				continue
			}
			out[k] = redactValue(val)
		}
		return out
	case map[string]string:
		out := make(map[string]any, len(m))
		for k, val := range m {
			if isSensitiveKey(k) {
				out[k] = "[REDACTED]"
			} else {
				out[k] = cleanToken(val, 512)
			}
		}
		return out
	default:
		raw, _ := json.Marshal(v)
		var obj map[string]any
		if json.Unmarshal(raw, &obj) == nil && obj != nil {
			return Redact(obj)
		}
		return map[string]any{}
	}
}

func redactValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return Redact(x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = redactValue(x[i])
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i := range x {
			out[i] = cleanToken(x[i], 256)
		}
		return out
	case string:
		return cleanToken(x, 512)
	default:
		return v
	}
}

// List returns newest-first audit rows.
func (l *Logger) List(ctx context.Context, limit, beforeID int) ([]database.AuditRow, error) {
	rows, err := l.DB.ListAudit(ctx, limit, beforeID)
	if err != nil {
		return nil, err
	}
	if rows == nil {
		rows = []database.AuditRow{}
	}
	return rows, nil
}
