# Deployment

One binary + SQLite + three folders. No PHP, no Node, no database server.

## Build and run

```sh
cd core
cargo build --release        # target/release/rustywp-core (~26 MB, wasmtime)
RUSTYWP_ADMIN_USER=you RUSTYWP_ADMIN_PASS='a-long-password' \
  PORT=8080 ./target/release/rustywp-core
```

The binary binds `127.0.0.1:$PORT`. Put a reverse proxy (Caddy/Nginx/
Cloudflare) in front for TLS and public traffic; set
`RUSTYWP_SECURE_COOKIE=1` behind HTTPS. Health check: `GET /up` → `ok`.

## Environment variables

| Variable | Default | What |
|---|---|---|
| `PORT` | `8080` | Listen port |
| `RUSTYWP_BIND` | `127.0.0.1` | Bind address (containers: `0.0.0.0`) |
| `RUSTYWP_DB_POOL` | `8` | SQLite pool size (1–32, WAL) |
| `RUSTYWP_DB` | `rustywp.db` | SQLite database file |
| `RUSTYWP_UPLOADS` | `uploads/` | Media files |
| `RUSTYWP_THEMES` | `themes/` | Installed themes (folder drop-ins) |
| `RUSTYWP_PLUGINS` | `plugins/` | Installed WASM plugins |
| `RUSTYWP_ADMIN_USER` / `RUSTYWP_ADMIN_PASS` | `admin` / `rusty-admin` | First-run admin seed only (no users yet) — set before first run |
| `RUSTYWP_SECURE_COOKIE` | unset | `1` adds `Secure` to the session cookie |

## State to back up

The DB file + `uploads/` + `themes/` + `plugins/`. **Admin → Backup**
exports content + media as one zip (contains password hashes — keep it
secret); themes/plugins folders are not in that zip, copy them separately.
Schedule exports from the host (cron/systemd timer); no built-in scheduler
yet. Restore is in the same admin page and preserves your admin session.

## Upgrades

Replace the binary and restart. Schema migrations run on boot and upgrade
older databases in place. Take a backup first; keep the old binary for
rollback. There is no built-in auto-updater yet.

## Docker

```sh
docker compose up -d   # builds the image, data in a named volume
```

## Releases

Tagging `v*` builds prebuilt binaries
(`rustywp-{linux|macos}-{x86_64|aarch64}` + `.sha256`) via
`.github/workflows/release.yml` — what `install.sh` downloads.

## Scaling

See [scaling.md](scaling.md): connection pool, HTTP caching, measured
load numbers, and the honest PostgreSQL roadmap. SQLite single-node is
the launch target; do not plan a multi-node corporate rollout yet.
