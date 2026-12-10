# Central authorization filter

Go server using SQLite. Requires Go 1.26.4. SQLite uses the pure Go modernc.org/sqlite driver; no C compiler or CGO is needed.

## Run

Set environment variables from `.env.example` in your process manager or shell. The app does not automatically load .env files. ADMIN_PASSWORD is required and must be at least 16 characters. For local HTTP only, set COOKIE_SECURE=false.

```
go run . -port 8080
```

Open `/admin`. Production should sit behind an HTTPS reverse proxy. Keep the SQLite database on persistent storage and restrict access to the database file and directory. Sessions are in memory and expire after eight hours; restarting signs admins out. Login attempts are globally limited to ten per minute.

Upload a .txt file, one ID per line. Empty lines are ignored, whitespace is trimmed, duplicate IDs are ignored. Imports default to adding IDs; selecting replace removes the previous list atomically. Upload limit: 2 MiB; maximum ID length: 512 bytes. All IDs apply to all registered websites. Remove an ID to revoke access.

Add each website using its HTTPS URL. Copy its generated server credential immediately; only the hash is stored. Removing the website revokes the credential. To rotate a credential, remove and register that website again.

## Server API

All external API routes are under `/api/`. The endpoint is:

```
POST /api/authorize
Authorization: Bearer <website credential>
Content-Type: application/json

{"id":"user_xxxx"}
```

Allowed: `200 {"allowed":true}`. Missing/unknown ID or invalid website credential: empty `404`. Database errors also withhold access. Website credentials must stay on the backend. Registering a URL does not automatically change that server or its DNS.

## Protect each website

The `integration` package contains Go middleware:

```go
protected := integration.Protect(
    "https://example-admin.com/api/authorize",
    os.Getenv("FILTER_SITE_TOKEN"),
    websiteHandler,
)
```

Wrap the entire protected handler, including files and API endpoints. Other languages should implement the same server-side POST and serve content only after an explicit allowed response. Timeouts, invalid responses and service errors must deny access. Do not expose an alternate unprotected origin.

Email links such as `https://example-one.com/?smn=user_xxxx`. This middleware requires smn on every request: protected asset URLs, navigation and API calls must carry it too. It deliberately does not create a separate login session. IDs are access keys: anyone possessing a valid link can use it. Use unpredictable IDs, HTTPS, avoid query-string logging, and avoid third-party resources that could disclose links.

## Checks

```
go test ./...
go vet ./...
```

## Request logs

Every request logs `ip`, UTC request start `time`, and response `code` through Go's standard logger (stderr). The IP is the direct connection peer; behind a reverse proxy this is the proxy's IP. Forwarded headers are ignored to prevent spoofing. Query strings, IDs, request bodies and credentials are not logged.

## Deploy to AlmaLinux

Run `./deploy.sh`. It builds a Linux amd64 binary locally using Go with CGO disabled,
then uploads the binary and local `.env` through
SSH alias `filter`. No compiler or source code is installed on the server.
The server needs systemd and curl.

The script installs `/opt/filter/app`, `/opt/filter/app.env`, and the
`filter-app` systemd service running as the dedicated `filter` user on port 8080.
The HTML template is embedded; no separate static directory is required.
The server database persists across deployments; local database files are never uploaded.

A temporary service checks startup and `/admin` using an in-memory database before
installation, followed by an HTTP check of the installed service.
Use `journalctl -u filter-app` for logs. Configure an HTTPS reverse proxy before
using the admin interface publicly. The script does not configure TLS or firewall rules.

Overrides: `SSH_TARGET`, `SSH_CONFIG`, `REMOTE_APP_DIR`, `SERVICE_NAME`,
`SERVICE_RUN_USER`, `ENV_FILE`, `BINARY`, and `PORT`. SSH access must be root or have
passwordless sudo. Local builds require access to Go toolchain and module downloads.
