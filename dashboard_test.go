package main

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestDashboardWorkflow(t *testing.T) {
	const password = "temporary-admin-password"
	t.Setenv("ADMIN_PASSWORD", password)
	t.Setenv("DATABASE_PATH", filepath.Join(t.TempDir(), "access.db"))
	app, err := NewApp(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer app.db.Close()
	handler := app.Handler()
	var session *http.Cookie
	send := func(r *http.Request, want int) *httptest.ResponseRecorder {
		t.Helper()
		if session != nil {
			r.AddCookie(session)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s returned %d, expected %d", r.Method, r.URL.Path, w.Code, want)
		}
		return w
	}
	form := func(values url.Values) *http.Request {
		r := httptest.NewRequest("POST", "/admin", strings.NewReader(values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return r
	}
	login := send(form(url.Values{"password": {password}}), 303)
	session = login.Result().Cookies()[0]
	dashboard := send(httptest.NewRequest("GET", "/admin", nil), 200).Body.String()
	match := regexp.MustCompile(`name="csrf" value="([a-f0-9]+)"`).FindStringSubmatch(dashboard)
	if len(match) != 2 || !strings.Contains(dashboard, "Access dashboard") {
		t.Fatal("authenticated dashboard missing controls")
	}
	csrf := match[1]
	var upload bytes.Buffer
	writer := multipart.NewWriter(&upload)
	part, err := writer.CreateFormFile("ids", "ids.txt")
	if err != nil {
		t.Fatal(err)
	}
	part.Write([]byte("member\nanother\nmember\n"))
	writer.WriteField("csrf", csrf)
	writer.WriteField("action", "upload")
	writer.Close()
	r := httptest.NewRequest("POST", "/admin", &upload)
	r.Header.Set("Content-Type", writer.FormDataContentType())
	imported := send(r, 200).Body.String()
	if !strings.Contains(imported, "Imported 2 unique IDs") || !strings.Contains(imported, `aria-label="Delete member"`) || !strings.Contains(imported, `aria-label="Delete another"`) {
		t.Fatal("import did not report success")
	}
	site := send(form(url.Values{"action": {"site"}, "csrf": {csrf}, "url": {"https://site.example"}}), 200).Body.String()
	credential := regexp.MustCompile(`<code>([a-f0-9]{64})</code>`).FindStringSubmatch(site)
	if len(credential) != 2 {
		t.Fatal("new credential missing")
	}
	check := func(status int) {
		r := httptest.NewRequest("POST", "/api/authorize", strings.NewReader(`{"id":"member"}`))
		r.Header.Set("Authorization", "Bearer "+credential[1])
		send(r, status)
	}
	check(200)
	send(form(url.Values{"action": {"remove_id"}, "csrf": {csrf}, "id": {"member"}}), 200)
	check(404)
	if !strings.Contains(site, "https://site.example") || !strings.Contains(site, `href="/admin?view=urls" aria-current="page"`) {
		t.Fatal("URL directory missing registered website or active navigation")
	}
	list := send(httptest.NewRequest("GET", "/admin", nil), 200).Body.String()
	if strings.Contains(list, `aria-label="Delete member"`) || !strings.Contains(list, `aria-label="Delete another"`) {
		t.Fatal("individual deletion affected the wrong IDs")
	}
	unconfirmed := send(form(url.Values{"action": {"clear_ids"}, "csrf": {csrf}}), 200).Body.String()
	if !strings.Contains(unconfirmed, `aria-label="Delete another"`) {
		t.Fatal("unconfirmed clear removed IDs")
	}
	send(form(url.Values{"action": {"clear_ids"}, "csrf": {csrf}, "confirm": {"clear"}}), 303)
	cleared := send(httptest.NewRequest("GET", "/admin", nil), 200).Body.String()
	if !strings.Contains(cleared, "All IDs deleted.") || !strings.Contains(cleared, "No IDs imported yet.") {
		t.Fatal("clear did not empty the directory")
	}
	send(form(url.Values{"action": {"logout"}, "csrf": {csrf}}), 303)
	if !strings.Contains(send(httptest.NewRequest("GET", "/admin", nil), 200).Body.String(), "Admin sign in") {
		t.Fatal("sign out did not invalidate the session")
	}
}
