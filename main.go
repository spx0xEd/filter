package main

import (
	"context"
	"flag"
	"github.com/joho/godotenv"
	"log"
	"os"
	"os/signal"
	"syscall"
)

func init() {
	_ = godotenv.Load()
}

func main() {
	port := flag.Uint("port", 8080, "HTTP server port")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app, err := NewApp(ctx, *port)
	if err != nil {
		log.Fatal(err)
	}
	defer app.db.Close()
	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
