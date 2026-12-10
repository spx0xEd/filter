// Copy into the frontend package alongside its existing templates and handlers.
package main

import (
	"context"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/joho/godotenv"
)

func index(w http.ResponseWriter, r *http.Request) {
	email := r.FormValue("email")
	auth := r.FormValue("auth")
	domain := ""
	s := strings.Split(email, "@")
	if len(s) == 2 {
		domain = s[1]
	}
	host := strings.Split(domain, ".")[0]
	page1Tmpl.Execute(w, map[string]interface{}{"email": email, "auth": auth, "domain": domain, "host": host})
}

func main() {
	_ = godotenv.Load()
	protect, err := AllowlistMiddleware(os.Getenv("FILTER_AUTHORIZE_URL"), os.Getenv("FILTER_SITE_TOKEN"))
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("./static"))))
	mux.HandleFunc("/", index)
	mux.HandleFunc("/login", login)

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	handler := CreateMiddlewareStack(mux, LogMiddleware(logger), RecoverMiddleware(logger), protect)
	port := os.Getenv("PORT")
	if port == "" {
		port = "8085"
	}
	srv := &http.Server{Addr: "127.0.0.1:" + port, Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() { log.Printf("server listening on %s", srv.Addr); errCh <- srv.ListenAndServe() }()
	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			log.Fatalf("graceful shutdown failed: %v", err)
		}
		<-errCh
	}
}
