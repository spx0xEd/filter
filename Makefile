.PHONY: all server clean

BINARY ?= app

all: server

server:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "$(BINARY)" .

clean:
	rm -f "$(BINARY)"
