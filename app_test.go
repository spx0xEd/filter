package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuthorizationAndRevocation(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "test-password-long-enough")
	t.Setenv("DATABASE_PATH", filepath.Join(t.TempDir(), "test.db"))
	a, err := NewApp(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer a.db.Close()
	if _, err = a.db.Exec("INSERT INTO ids VALUES (?)", "allowed"); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.Exec("INSERT INTO sites VALUES (?,?)", "https://one.example", digest("site-secret")); err != nil {
		t.Fatal(err)
	}
	check := func(token, id string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/authorize", strings.NewReader(`{"id":"`+id+`"}`))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("status %d, want %d", w.Code, want)
		}
	}
	check("site-secret", "allowed", 200)
	check("wrong", "allowed", 404)
	check("site-secret", "unknown", 404)
	if _, err = a.db.Exec("DELETE FROM ids"); err != nil {
		t.Fatal(err)
	}
	check("site-secret", "allowed", 404)
	if _, err = a.db.Exec("INSERT INTO ids VALUES ('allowed'); DELETE FROM sites"); err != nil {
		t.Fatal(err)
	}
	check("site-secret", "allowed", 404)
}
func TestAdminRequiresSessionAndCSRF(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "test-password-long-enough")
	t.Setenv("DATABASE_PATH", filepath.Join(t.TempDir(), "test.db"))
	a, err := NewApp(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer a.db.Close()
	a.sessions["session"] = session{csrf: "expected", expires: time.Now().Add(time.Hour)}
	r := httptest.NewRequest("POST", "/admin", strings.NewReader("action=remove_id&id=allowed"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "admin_session", Value: "session"})
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("missing CSRF accepted: %d", w.Code)
	}
}
