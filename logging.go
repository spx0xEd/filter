package main

import (
	"log"
	"net"
	"net/http"
	"time"
)

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *statusWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	if w.status != 0 {
		return
	}
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}
func (w *statusWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}

// RequestLog records the direct peer IP. Forwarded headers are deliberately
// ignored: accepting them requires an explicit trusted proxy configuration.
func RequestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ip = r.RemoteAddr
		}
		response := &statusWriter{ResponseWriter: w}
		defer func() {
			code := response.status
			if code == 0 {
				code = http.StatusOK
			}
			log.Printf("ip=%q time=%s code=%d", ip, started.UTC().Format(time.RFC3339Nano), code)
		}()
		next.ServeHTTP(response, r)
	})
}
