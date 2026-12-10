package main

import (
	"bytes"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestLog(t *testing.T) {
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(previous)
	for _, code := range []int{200, 302, 404, 500} {
		output.Reset()
		handler := RequestLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if code != 200 {
				w.WriteHeader(code)
			} else {
				_, _ = w.Write([]byte("ok"))
			}
		}))
		req := httptest.NewRequest("GET", "/?smn=secret", nil)
		req.RemoteAddr = "192.0.2.1:1234"
		req.Header.Set("X-Forwarded-For", "spoofed")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		line := output.String()
		if !strings.Contains(line, `ip="192.0.2.1"`) || !strings.Contains(line, "time=") || !strings.Contains(line, fmt.Sprintf("code=%d", code)) || strings.Contains(line, "secret") || strings.Contains(line, "spoofed") {
			t.Fatalf("unexpected log: %s", line)
		}
	}
}
