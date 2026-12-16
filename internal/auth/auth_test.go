package auth

import (
	"strings"
	"testing"
	"time"
)

func TestSessionStoreLifecycle(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	store := NewSessionStore(func() time.Time { return now })
	tok, sess, err := store.Create()
	if err != nil {
		t.Fatal(err)
	}
	if len(tok) < 40 || len(sess.CSRF) < 40 || tok == sess.CSRF {
		t.Fatalf("tokens too short or identical: token=%d csrf=%d", len(tok), len(sess.CSRF))
	}
	got, ok := store.Lookup(tok)
	if !ok || got.CSRF != sess.CSRF {
		t.Fatal("session lookup failed")
	}
	if _, ok := store.Lookup("wrong"); ok {
		t.Fatal("wrong token accepted")
	}
	if _, ok := store.Lookup(""); ok {
		t.Fatal("empty token accepted")
	}
	// Two sessions have distinct high-entropy tokens.
	tok2, sess2, _ := store.Create()
	if tok2 == tok || sess2.CSRF == sess.CSRF {
		t.Fatal("tokens reused")
	}
	store.Delete(tok)
	if _, ok := store.Lookup(tok); ok {
		t.Fatal("deleted session still valid")
	}
	store.Clear()
	if store.Count() != 0 {
		t.Fatal("clear did not remove sessions")
	}
	// Expiry.
	tok3, _, _ := store.Create()
	now = now.Add(SessionAbsoluteTTL + time.Second)
	if _, ok := store.Lookup(tok3); ok {
		t.Fatal("expired session accepted")
	}
	_ = strings.Builder{}
}

func TestUnlockLimiterEscalatesAndResets(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := NewUnlockLimiter(func() time.Time { return now })
	for i := 0; i < 4; i++ {
		if ok, _ := l.Allow(); !ok {
			t.Fatalf("blocked too early at attempt %d", i)
		}
		l.Fail()
	}
	if ok, _ := l.Allow(); !ok {
		t.Fatal("blocked before reaching max failures")
	}
	l.Fail() // 5th failure -> 30s block
	if ok, retry := l.Allow(); ok || retry != 30*time.Second {
		t.Fatalf("after 5 failures: allow=%v retry=%v", ok, retry)
	}
	now = now.Add(30 * time.Second)
	if ok, _ := l.Allow(); !ok {
		t.Fatal("still blocked after block expired")
	}
	// Next batch escalates to 60s.
	for i := 0; i < 5; i++ {
		l.Fail()
	}
	if ok, retry := l.Allow(); ok || retry != 60*time.Second {
		t.Fatalf("escalated block: allow=%v retry=%v", ok, retry)
	}
	now = now.Add(60 * time.Second)
	l.Reset()
	if ok, _ := l.Allow(); !ok {
		t.Fatal("reset did not clear limiter")
	}
	// Reset clears block escalation; a new batch starts at 30s.
	for i := 0; i < 5; i++ {
		l.Fail()
	}
	if ok, retry := l.Allow(); ok || retry != 30*time.Second {
		t.Fatalf("after reset block: allow=%v retry=%v", ok, retry)
	}
}
