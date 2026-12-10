package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type session struct {
	flash   string
	csrf    string
	expires time.Time
}
type App struct {
	ctx           context.Context
	port          uint
	mux           *http.ServeMux
	db            *sql.DB
	password      string
	secure        bool
	mu            sync.Mutex
	sessions      map[string]session
	attempts      int
	attemptWindow time.Time
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
func digest(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func NewApp(ctx context.Context, port uint) (*App, error) {
	password := os.Getenv("ADMIN_PASSWORD")
	if len(password) < 16 {
		return nil, errors.New("ADMIN_PASSWORD must contain at least 16 characters")
	}
	path := os.Getenv("DATABASE_PATH")
	if path == "" {
		path = "filter.db"
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL;
 CREATE TABLE IF NOT EXISTS ids (id TEXT PRIMARY KEY);
 CREATE TABLE IF NOT EXISTS sites (url TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE);`)
	if err != nil {
		db.Close()
		return nil, err
	}
	a := &App{ctx: ctx, port: port, mux: http.NewServeMux(), db: db, password: password, secure: os.Getenv("COOKIE_SECURE") != "false", sessions: map[string]session{}}
	a.mux.HandleFunc("/admin", a.admin)
	a.mux.HandleFunc("POST /api/authorize", a.authorize)
	a.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	return a, nil
}
func (a *App) Handler() http.Handler {
	return RequestLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
		a.mux.ServeHTTP(w, r)
	}))
}
func (a *App) Run() error {
	server := &http.Server{Addr: fmt.Sprintf(":%d", a.port), Handler: a.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
	ch := make(chan error, 1)
	go func() {
		fmt.Printf("server running on 127.0.0.1:%d \n", a.port)
		ch <- server.ListenAndServe()
	}()
	select {
	case err := <-ch:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-a.ctx.Done():
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(ctx)
	}
}
func (a *App) authorize(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	var site string
	if token == r.Header.Get("Authorization") || a.db.QueryRowContext(r.Context(), "SELECT url FROM sites WHERE token_hash=?", digest(token)).Scan(&site) != nil {
		w.WriteHeader(404)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var in struct {
		ID string `json:"id"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || in.ID == "" {
		w.WriteHeader(404)
		return
	}
	var exists int
	if a.db.QueryRowContext(r.Context(), "SELECT 1 FROM ids WHERE id=?", in.ID).Scan(&exists) != nil {
		w.WriteHeader(404)
		return
	}
	if in.ID == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"allowed": true})
}

type siteRow struct{ URL string }
type pageData struct {
	Login                       bool
	CSRF, Error, Success, Token string
	Count                       int
	Sites                       []siteRow
	IDs                         []string
	URLsView                    bool
	Page, Pages, Previous, Next int
}

func (a *App) render(w http.ResponseWriter, status int, d pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = page.Execute(w, d)
}
func (a *App) admin(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" && r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	cookie, _ := r.Cookie("admin_session")
	a.mu.Lock()
	for key, s := range a.sessions {
		if time.Now().After(s.expires) {
			delete(a.sessions, key)
		}
	}
	var s session
	var ok bool
	if cookie != nil {
		s, ok = a.sessions[cookie.Value]
		if ok && s.flash != "" {
			stored := s
			stored.flash = ""
			a.sessions[cookie.Value] = stored
		}
	}
	a.mu.Unlock()
	if !ok {
		d := pageData{Login: true}
		if r.Method == "POST" {
			if r.ParseForm() != nil {
				a.render(w, 400, pageData{Login: true, Error: "Invalid request."})
				return
			}
			a.mu.Lock()
			if time.Since(a.attemptWindow) > time.Minute {
				a.attemptWindow = time.Now()
				a.attempts = 0
			}
			a.attempts++
			limited := a.attempts > 10
			a.mu.Unlock()
			if limited {
				a.render(w, 429, pageData{Login: true, Error: "Too many attempts. Try again in a minute."})
				return
			}
			actual, expected := sha256.Sum256([]byte(r.FormValue("password"))), sha256.Sum256([]byte(a.password))
			if subtle.ConstantTimeCompare(actual[:], expected[:]) == 1 {
				key := randomToken()
				a.mu.Lock()
				a.sessions[key] = session{csrf: randomToken(), expires: time.Now().Add(8 * time.Hour)}
				a.mu.Unlock()
				http.SetCookie(w, &http.Cookie{Name: "admin_session", Value: key, Path: "/admin", HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteStrictMode, MaxAge: 28800})
				http.Redirect(w, r, "/admin", 303)
				return
			}
			d.Error = "Incorrect password."
		}
		a.render(w, 200, d)
		return
	}
	d := pageData{CSRF: s.csrf, Success: s.flash, URLsView: r.URL.Query().Get("view") == "urls"}
	if r.Method == "POST" {
		err := r.ParseMultipartForm(2 << 20)
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll()
		}
		if err != nil && !errors.Is(err, http.ErrNotMultipart) {
			a.render(w, 400, pageData{CSRF: s.csrf, Error: "Invalid form or upload exceeds 2 MB."})
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(s.csrf)) != 1 {
			w.WriteHeader(403)
			return
		}
		switch r.FormValue("action") {
		case "logout":
			a.mu.Lock()
			delete(a.sessions, cookie.Value)
			a.mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "admin_session", Path: "/admin", MaxAge: -1, HttpOnly: true, Secure: a.secure})
			http.Redirect(w, r, "/admin", 303)
			return
		case "upload":
			file, header, err := r.FormFile("ids")
			if err != nil {
				d.Error = "Choose a text file."
				break
			}
			defer file.Close()
			if !strings.HasSuffix(strings.ToLower(header.Filename), ".txt") {
				d.Error = "Choose a .txt file."
				break
			}
			ids := map[string]bool{}
			scanner := bufio.NewScanner(file)
			for scanner.Scan() {
				id := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
				if len(id) > 512 {
					d.Error = "IDs must be at most 512 bytes."
					break
				}
				if id != "" {
					ids[id] = true
				}
			}
			if scanner.Err() != nil {
				d.Error = "Could not read the file."
			}
			if d.Error != "" {
				break
			}
			if len(ids) == 0 {
				d.Error = "The file contains no IDs."
				break
			}
			tx, err := a.db.BeginTx(r.Context(), nil)
			if err == nil {
				if r.FormValue("mode") == "replace" {
					_, err = tx.Exec("DELETE FROM ids")
				}
				for id := range ids {
					if err != nil {
						break
					}
					_, err = tx.Exec("INSERT OR IGNORE INTO ids(id) VALUES(?)", id)
				}
				if err == nil {
					err = tx.Commit()
				} else {
					_ = tx.Rollback()
				}
			}
			if err != nil {
				d.Error = "Could not save IDs."
			} else {
				d.Success = fmt.Sprintf("Imported %d unique IDs.", len(ids))
			}
		case "remove_id":
			_, err := a.db.ExecContext(r.Context(), "DELETE FROM ids WHERE id=?", r.FormValue("id"))
			if err != nil {
				d.Error = "Could not remove ID."
			} else {
				d.Success = "ID removed."
			}
		case "clear_ids":
			if r.PostForm.Get("confirm") != "clear" {
				d.Error = "Confirm that you want to delete every ID."
				break
			}
			if _, err := a.db.ExecContext(r.Context(), "DELETE FROM ids"); err != nil {
				d.Error = "Could not clear IDs."
			} else {
				a.mu.Lock()
				if current, exists := a.sessions[cookie.Value]; exists {
					current.flash = "All IDs deleted."
					a.sessions[cookie.Value] = current
				}
				a.mu.Unlock()
				http.Redirect(w, r, "/admin", http.StatusSeeOther)
				return
			}
		case "site":
			d.URLsView = true
			raw := strings.TrimSpace(r.FormValue("url"))
			u, err := url.Parse(raw)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				d.Error = "Enter an HTTPS website URL without credentials, query or fragment."
				break
			}
			token := randomToken()
			_, err = a.db.ExecContext(r.Context(), "INSERT INTO sites(url,token_hash) VALUES(?,?)", u.String(), digest(token))
			if err != nil {
				d.Error = "Could not add website. It may already exist."
			} else {
				d.Token = token
				d.Success = "Website added. Copy its credential now; it is shown only once."
			}
		case "remove_site":
			d.URLsView = true
			_, err := a.db.ExecContext(r.Context(), "DELETE FROM sites WHERE url=?", r.FormValue("url"))
			if err != nil {
				d.Error = "Could not remove website."
			} else {
				d.Success = "Website removed and credential revoked."
			}
		default:
			d.Error = "Unknown action."
		}
	}
	if err := a.db.QueryRowContext(r.Context(), "SELECT count(*) FROM ids").Scan(&d.Count); err != nil {
		a.render(w, 500, pageData{Error: "Database unavailable."})
		return
	}
	if !d.URLsView {
		const perPage = 50
		d.Pages = max(1, (d.Count+perPage-1)/perPage)
		requested, _ := strconv.Atoi(r.URL.Query().Get("page"))
		d.Page = min(max(requested, 1), d.Pages)
		d.Previous, d.Next = d.Page-1, d.Page+1
		rows, err := a.db.QueryContext(r.Context(), "SELECT id FROM ids ORDER BY id LIMIT ? OFFSET ?", perPage, (d.Page-1)*perPage)
		if err != nil {
			a.render(w, 500, pageData{Error: "Could not load IDs."})
			return
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				a.render(w, 500, pageData{Error: "Could not read ID."})
				return
			}
			d.IDs = append(d.IDs, id)
		}
		if rows.Err() != nil {
			a.render(w, 500, pageData{Error: "Could not load IDs."})
			return
		}
		a.render(w, 200, d)
		return
	}
	rows, err := a.db.QueryContext(r.Context(), "SELECT url FROM sites ORDER BY url")
	if err != nil {
		a.render(w, 500, pageData{Error: "Database unavailable."})
		return
	}
	defer rows.Close()
	for rows.Next() {
		var site siteRow
		if rows.Scan(&site.URL) == nil {
			d.Sites = append(d.Sites, site)
		}
	}
	a.render(w, 200, d)
}

//go:embed admin.html
var adminHTML string

var page = template.Must(template.New("admin").Parse(adminHTML))
