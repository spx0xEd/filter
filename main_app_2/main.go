package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

const (
	testSiteKey   = "1x00000000000000000000AA"
	testSecretKey = "1x0000000000000000000000000000000AA"
	verifyURL     = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
)

type accessRequest struct {
	Email          string `json:"email"`
	TurnstileToken string `json:"turnstileToken"`
}

type verificationResult struct {
	Success  bool     `json:"success"`
	Hostname string   `json:"hostname"`
	Errors   []string `json:"error-codes"`
}

// settingsFile contains the hostnames Cloudflare may report for this widget.
type settingsFile struct {
	ExpectedHostnames []string `json:"expectedHostnames"`
}

func loadExpectedHostnames(filename string) (map[string]bool, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	var settings settingsFile
	if err := json.Unmarshal(data, &settings); err != nil {
		return nil, fmt.Errorf("invalid settings JSON: %w", err)
	}

	hosts := make(map[string]bool, len(settings.ExpectedHostnames))
	for _, raw := range settings.ExpectedHostnames {
		host := strings.ToLower(strings.TrimSpace(raw))
		if host == "" || strings.ContainsAny(host, "/: \t\r\n") {
			return nil, fmt.Errorf("invalid expected hostname %q (use hostname only, no scheme or port)", raw)
		}
		hosts[host] = true
	}
	return hosts, nil
}

func jsonReply(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func validEmail(value string) bool {
	if len(value) > 254 || strings.TrimSpace(value) != value {
		return false
	}
	parsed, err := mail.ParseAddress(value)
	return err == nil && parsed.Address == value && strings.Contains(value, "@")
}

// A redirect destination is configured by the server operator, never by the request.
// Supports root-relative paths and absolute HTTP(S) URLs, including external hosts.
func configuredAccessURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("ACCESS_URL must be set")
	}
	if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") && !strings.Contains(raw, "\\") {
		return raw, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
		return "", errors.New("ACCESS_URL must be a root-relative path or an absolute HTTP(S) URL")
	}
	return raw, nil
}

func main() {
	_ = godotenv.Load()
	protect, err := AllowlistMiddleware(os.Getenv("FILTER_AUTHORIZE_URL"), os.Getenv("FILTER_SITE_TOKEN"))
	if err != nil {
		log.Fatal(err)
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	secret := os.Getenv("TURNSTILE_SECRET_KEY")
	if secret == "" {
		secret = testSecretKey
		log.Print("DEVELOPMENT: using Cloudflare Turnstile test secret; do not use for production")
	}
	settingsPath := os.Getenv("SETTINGS_FILE")
	if settingsPath == "" {
		settingsPath = "settins.json"
	}
	expectedHosts, err := loadExpectedHostnames(settingsPath)
	if err != nil {
		log.Fatalf("Cannot load %s: %v", settingsPath, err)
	}
	if secret != testSecretKey && len(expectedHosts) == 0 {
		log.Fatalf("%s must contain at least one expectedHostnames entry for real Turnstile keys", settingsPath)
	}
	log.Printf("Turnstile expected hostnames: %v", expectedHosts)

	accessURL, err := configuredAccessURL(os.Getenv("ACCESS_URL"))
	if err != nil {
		log.Fatal(err)
	}

	client := &http.Client{Timeout: 8 * time.Second}
	mux := http.NewServeMux()

	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.ServeFile(w, r, filepath.Join(".", "index.html"))
	})
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.Dir("./static"))))
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		jsonReply(w, http.StatusOK, map[string]any{"status": "ok"})
	})

	mux.HandleFunc("POST /api/access-file", func(w http.ResponseWriter, r *http.Request) {
		contentType := r.Header.Get("Content-Type")
		if !strings.HasPrefix(contentType, "application/json") {
			jsonReply(w, http.StatusUnsupportedMediaType, map[string]any{"success": false, "error": "Expected application/json"})
			return
		}

		if origin := r.Header.Get("Origin"); origin != "" {
			parsed, err := url.Parse(origin)
			if err != nil || parsed.Host != r.Host || (parsed.Scheme != "http" && parsed.Scheme != "https") {
				jsonReply(w, http.StatusForbidden, map[string]any{"success": false, "error": "Invalid origin"})
				return
			}
		}

		defer r.Body.Close()
		var input accessRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			jsonReply(w, http.StatusBadRequest, map[string]any{"success": false, "error": "Invalid JSON"})
			return
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			jsonReply(w, http.StatusBadRequest, map[string]any{"success": false, "error": "Unexpected JSON content"})
			return
		}

		input.Email = strings.TrimSpace(input.Email)
		if !validEmail(input.Email) || len(input.TurnstileToken) == 0 || len(input.TurnstileToken) > 2048 {
			jsonReply(w, http.StatusBadRequest, map[string]any{"success": false, "error": "Valid email and Turnstile token required"})
			return
		}

		values := url.Values{}
		values.Set("secret", secret)
		values.Set("response", input.TurnstileToken)
		request, err := http.NewRequestWithContext(r.Context(), http.MethodPost, verifyURL, strings.NewReader(values.Encode()))
		if err != nil {
			jsonReply(w, http.StatusInternalServerError, map[string]any{"success": false, "error": "Verification setup failed"})
			return
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		response, err := client.Do(request)
		if err != nil {
			log.Printf("Turnstile request failed: %v", err)
			jsonReply(w, http.StatusBadGateway, map[string]any{"success": false, "error": "Verification unavailable"})
			return
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			jsonReply(w, http.StatusBadGateway, map[string]any{"success": false, "error": "Verification service error"})
			return
		}

		var result verificationResult
		if err := json.NewDecoder(io.LimitReader(response.Body, 8192)).Decode(&result); err != nil {
			jsonReply(w, http.StatusBadGateway, map[string]any{"success": false, "error": "Invalid verification response"})
			return
		}
		verifiedHost := strings.ToLower(strings.TrimSpace(result.Hostname))
		if !result.Success || (secret != testSecretKey && !expectedHosts[verifiedHost]) {
			log.Printf("Turnstile rejected: success=%v hostname=%q errors=%v", result.Success, result.Hostname, result.Errors)
			jsonReply(w, http.StatusForbidden, map[string]any{"success": false, "error": "Human verification failed"})
			return
		}

		log.Print("Turnstile verification passed")
		parsedURL, err := url.Parse(accessURL)
		if err != nil {
			jsonReply(w, http.StatusInternalServerError, map[string]any{
				"success": false,
				"error":   "Invalid access URL",
			})
			return
		}

		query := parsedURL.Query()
		query.Set("smn", input.Email)
		parsedURL.RawQuery = query.Encode()

		jsonReply(w, http.StatusOK, map[string]any{
			"success":   true,
			"message":   "Verification successful",
			"accessUrl": parsedURL.String(),
		})
	})

	addr := "127.0.0.1:" + port
	log.Printf("Serving http://%s/ (working directory: %s)", addr, mustGetwd())
	log.Printf("Local Turnstile test site key: %s", testSiteKey)
	log.Fatal(http.ListenAndServe(addr, protect(mux)))
}

func mustGetwd() string {
	wd, err := os.Getwd()
	if err != nil {
		return fmt.Sprintf("unknown: %v", err)
	}
	return wd
}
