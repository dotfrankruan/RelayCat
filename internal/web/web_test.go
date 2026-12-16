package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedAssetsServedAndRestricted(t *testing.T) {
	h := Handler()
	get := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1:8787"+path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := get(http.MethodGet, "/")
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("GET / = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	body, _ := io.ReadAll(rec.Body)
	html := string(body)
	if !strings.Contains(html, `<script src="/assets/app.js" defer></script>`) || !strings.Contains(html, `href="/assets/styles.css"`) {
		t.Fatalf("index.html does not reference local assets: %s", html[:200])
	}
	for _, bad := range []string{"<script>", "onload=", "onclick=", "https://", "cdn."} {
		if strings.Contains(html, bad) {
			t.Fatalf("index.html contains forbidden inline/external pattern %q", bad)
		}
	}
	js := get(http.MethodGet, "/assets/app.js")
	if js.Code != 200 || !strings.HasPrefix(js.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("app.js = %d %q", js.Code, js.Header().Get("Content-Type"))
	}
	jsBody := js.Body.String()
	for _, forbidden := range []string{"innerHTML", "localStorage", "sessionStorage", "eval(", "new Function", "https://", "http://cdn"} {
		if strings.Contains(jsBody, forbidden) {
			t.Fatalf("app.js contains forbidden API/external reference %q", forbidden)
		}
	}
	css := get(http.MethodGet, "/assets/styles.css")
	if css.Code != 200 || !strings.HasPrefix(css.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("styles.css = %d %q", css.Code, css.Header().Get("Content-Type"))
	}
	cssBody := css.Body.String()
	if strings.Contains(cssBody, "url(http") || strings.Contains(cssBody, "@import") {
		t.Fatal("styles.css loads external resources")
	}
	// Old broken FileServer paths / traversal / directories are not served.
	for _, p := range []string{"/index.html", "/assets/", "/assets", "/assets/../assets/app.js", "/assets/styles.css/", "/favicon.ico", "/../relaycat.db"} {
		rec := get(http.MethodGet, p)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("path %q returned %d, want 404", p, rec.Code)
		}
	}
	// Only GET/HEAD.
	if rec := get(http.MethodPost, "/"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST / returned %d", rec.Code)
	}
	head := get(http.MethodHead, "/assets/app.js")
	if head.Code != 200 || head.Body.Len() != 0 {
		t.Fatalf("HEAD app.js = %d bodylen=%d", head.Code, head.Body.Len())
	}
}
