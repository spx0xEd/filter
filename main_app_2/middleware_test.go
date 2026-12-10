package main

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAllowlistProtection(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	checks := 0
	decision := `{"allowed":true}`
	http.DefaultTransport = testTransport(func(r *http.Request) (*http.Response, error) {
		checks++
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer site-token" || string(body) != `{"id":"allowed-id"}` {
			t.Fatalf("unexpected authorization request: %s %s", r.Method, body)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(decision)), Header: make(http.Header)}, nil
	})
	protect, err := AllowlistMiddleware("https://filter.example/api/authorize", "site-token")
	if err != nil {
		t.Fatal(err)
	}
	handler := protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for _, path := range []string{"/", "/static/app.js", "/health", "/api/access-file"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("unprotected path %s: %d", path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/?smn=allowed-id", nil))
	if w.Code != http.StatusNoContent || len(w.Result().Cookies()) != 1 {
		t.Fatalf("allowed link did not set access cookie: %d", w.Code)
	}
	cookie := w.Result().Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.Value != base64.RawURLEncoding.EncodeToString([]byte("allowed-id")) {
		t.Fatal("invalid access cookie")
	}
	for _, body := range []string{`{"allowed":true}`, `{"allowed":false}`, `invalid`} {
		decision = body
		r := httptest.NewRequest("POST", "/api/access-file", nil)
		r.AddCookie(cookie)
		w = httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		want := http.StatusNotFound
		if body == `{"allowed":true}` {
			want = http.StatusNoContent
		}
		if w.Code != want {
			t.Fatalf("decision %q: got %d, want %d", body, w.Code, want)
		}
	}
	if checks != 4 {
		t.Fatalf("expected every ID-bearing request to be checked, got %d", checks)
	}
}
