package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"runtime/debug"
	"time"
)

type MiddlewareFunc func(http.Handler) http.Handler

func CreateMiddlewareStack(handler http.Handler, middlewares ...MiddlewareFunc) http.Handler {
	for i := len(middlewares) - 1; i >= 0; i-- {
		handler = middlewares[i](handler)
	}
	return handler
}

const accessCookie = "__Host-filter-id"

//go:embed 404.html
var notFoundHTML string

func serveNotFound(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusNotFound)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, notFoundHTML)
	}
}

func AllowlistMiddleware(endpoint, token string) (MiddlewareFunc, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || token == "" {
		return nil, errors.New("set FILTER_AUTHORIZE_URL to the HTTPS authorization endpoint and FILTER_SITE_TOKEN to the website credential")
	}
	client := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			id, fromLink := requestID(r)
			if id == "" || len(id) > 512 || !allowedID(r.Context(), client, endpoint, token, id) {
				serveNotFound(w, r)
				return
			}
			if fromLink && r.Method == http.MethodGet {
				// Carry the same bearer ID to relative links, assets, and form submissions.
				// The cookie is only an ID source; every request still requires approval.
				http.SetCookie(w, &http.Cookie{Name: accessCookie, Value: base64.RawURLEncoding.EncodeToString([]byte(id)), Path: "/", MaxAge: 3600, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
			}
			next.ServeHTTP(w, r)
		})
	}, nil
}

func requestID(r *http.Request) (string, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", false
	}
	if ids, ok := query["smn"]; ok {
		if len(ids) != 1 {
			return "", false
		}
		return ids[0], true
	}
	cookie, err := r.Cookie(accessCookie)
	if err != nil {
		return "", false
	}
	id, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil {
		return "", false
	}
	return string(id), false
}

func allowedID(ctx context.Context, client *http.Client, endpoint, token, id string) bool {
	body, err := json.Marshal(map[string]string{"id": id})
	if err != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		slog.WarnContext(ctx, "authorization backend request failed", "error", err)
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		slog.WarnContext(ctx, "authorization backend rejected request", "status", resp.StatusCode)
		return false
	}
	const limit = 4096
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var decision struct {
		Allowed bool `json:"allowed"`
	}
	if err != nil || len(data) > limit || json.Unmarshal(data, &decision) != nil {
		slog.WarnContext(ctx, "authorization backend returned an invalid response")
		return false
	}
	return decision.Allowed
}

type respWriter struct {
	http.ResponseWriter
	statusCode int
}

func (w *respWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *respWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != 101 {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	if w.statusCode != 0 {
		return
	}
	w.statusCode = code
	w.ResponseWriter.WriteHeader(code)
}
func (w *respWriter) Write(b []byte) (int, error) {
	if w.statusCode == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

func LogMiddleware(logger *slog.Logger) MiddlewareFunc {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rw := &respWriter{ResponseWriter: w}
			next.ServeHTTP(rw, r)
			status := rw.statusCode
			if status == 0 {
				status = http.StatusOK
			}
			level := slog.LevelInfo
			switch {
			case status >= 500:
				level = slog.LevelError
			case status >= 400:
				level = slog.LevelWarn
			}
			logger.LogAttrs(r.Context(), level, "request", slog.String("method", r.Method), slog.String("path", r.URL.Path), slog.Int("status", status), slog.Duration("duration", time.Since(start)), slog.String("remote_addr", r.RemoteAddr))
		})
	}
}
func RecoverMiddleware(logger *slog.Logger) MiddlewareFunc {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if err := recover(); err != nil {
					logger.ErrorContext(r.Context(), "panic recovered", slog.Any("error", err), slog.String("path", r.URL.Path), slog.String("method", r.Method), slog.String("stack", string(debug.Stack())))
					http.Error(w, http.StatusText(500), 500)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}
