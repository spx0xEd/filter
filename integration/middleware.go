// Package integration provides middleware for the protected website servers.
package integration

import (
	"bytes"
	"encoding/json"
	"net/http"
	"time"
)

// Protect checks every request against the central service. endpoint must be the
// trusted HTTPS URL ending in /api/authorize. token belongs to this website.
func Protect(endpoint, token string, next http.Handler) http.Handler {
	client := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		ids := r.URL.Query()["smn"]
		if len(ids) != 1 || ids[0] == "" {
			w.WriteHeader(404)
			return
		}
		body, _ := json.Marshal(map[string]string{"id": ids[0]})
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			w.WriteHeader(404)
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response, err := client.Do(req)
		if err != nil {
			w.WriteHeader(404)
			return
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			w.WriteHeader(404)
			return
		}
		var result struct {
			Allowed bool `json:"allowed"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, response.Body, 4096)).Decode(&result) != nil || !result.Allowed {
			w.WriteHeader(404)
			return
		}
		next.ServeHTTP(w, r)
	})
}
