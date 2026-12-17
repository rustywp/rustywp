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
| `PORT` | `8080` | Listen port (127.0.0.1) |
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

## Scaling notes, honestly

SQLite with a single-writer model suits blogs/company/docs sites — the
launch target. Scheduled posts and comment/form rate limits need no cron
(checked on read). PostgreSQL, Redis cache/queue, S3 media and multisite
are in the spec (`docs/core-spec.md`), not built yet; do not plan a
corporate rollout on them today.
