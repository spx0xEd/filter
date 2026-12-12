package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNotFoundPage(t *testing.T) {
	middleware, err := AllowlistMiddleware("https://filter.example/api/authorize", "test-token")
	if err != nil {
		t.Fatal(err)
	}
	handler := middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("protected handler reached") }))
	for _, method := range []string{"GET", "HEAD"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(method, "/", nil))
		if response.Code != 404 || response.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Fatal("incorrect error response")
		}
		if method == "GET" && !strings.Contains(response.Body.String(), "These files are not intended for you.") {
			t.Fatal("missing error page")
		}
		if method == "HEAD" && response.Body.Len() != 0 {
			t.Fatal("HEAD response has body")
		}
	}
}
