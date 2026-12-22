# Deployment

One binary + SQLite + three folders. No PHP, no Node, no database server.

## Build and run

```sh
cd core
cargo build --release        # target/release/rustywp (~33 MB, wasmtime)
RUSTYWP_ADMIN_USER=you RUSTYWP_ADMIN_PASS='a-long-password' \
  PORT=8080 ./target/release/rustywp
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
| `RUSTYWP_ADMIN_USER` / `RUSTYWP_ADMIN_PASS` | `admin` / *(generated)* | First-run admin seed only (no users yet). Without `RUSTYWP_ADMIN_PASS`, a random one-time password is printed to the console once; there is no default password |
| `RUSTYWP_SECURE_COOKIE` | unset | Only the exact value `1` adds `Secure` to the session cookie. Any other value (`true`, `yes`, `0`) does not, even though `rustywp doctor` reports the check as on whenever the variable is set at all — trust the `1`, not doctor, here |
| `RUSTYWP_SMTP_HOST` | unset | SMTP server. Overrides the matching Admin → Settings field; see [account, mail, updates, languages](account-mail-updates-i18n.md) |
| `RUSTYWP_SMTP_PORT` | by TLS mode | 587 STARTTLS, 465 implicit TLS, 25 off |
| `RUSTYWP_SMTP_USER` / `RUSTYWP_SMTP_PASS` | unset | Set both or neither. Prefer env for the password: a password saved in Settings is plain text in the DB and in backups |
| `RUSTYWP_SMTP_FROM` | SMTP user, if it is an email | From address, bare or `Name <addr>` |
| `RUSTYWP_SMTP_TLS` | by port | `starttls`, `implicit` or `off`. Blank: implicit on port 465, STARTTLS otherwise |
| `RUSTYWP_REGISTRY_URL` | `https://rustywp.com/registry.json` | Plugin/theme registry index. HTTPS URL, or a local file path / `file://` for a self-hosted or air-gapped registry. The Admin → Registry source form and CLI `--registry` also set this |
| `RUSTYWP_REGISTRY_ALLOW_INSECURE_LOCAL` | unset | Dev/test only: `1` also allows `http://` registry fetches to loopback. Never set it in production |

## State to back up

The DB file + `uploads/` + `themes/` + `plugins/`. Copying those four is
the only complete backup. **Admin → Backup** exports content + media as
one zip, and that zip is a secret: it holds every setting (including a
plain-text SMTP password saved in Settings), password hashes, comment
author emails and all form submissions. Themes/plugins folders are not
in it, and restore is lossy — featured images, post
language/translation group, menu nesting, media alt text and
thumbnails, 2FA and revisions do not come back, and API keys are not in
the zip. Full list in
[security model](security-model.md). Schedule exports from the host
(cron/systemd timer); no built-in scheduler yet. Restore is in the same
admin page and preserves your admin session.

## Upgrades

Admin → Updates offers one-click update when a newer release publishes
a checksum-verified binary for your platform: it downloads only from
the official GitHub release, verifies the SHA-256, swaps the binary
atomically, and keeps `rustywp.bak-<version>` for rollback. You restart
the process yourself to finish (under systemd/Docker, restart the
service/container; in Docker, updating the image is the durable path,
since an in-container swap is lost on recreate). Manual path: replace
the binary and restart. Schema migrations run on boot and upgrade
older databases in place. Take a backup first either way.

## Docker

```sh
docker compose up -d   # builds the image, data in a named volume
```

The included `Dockerfile` sets `RUSTYWP_BIND=0.0.0.0` (required in a
container; the loopback default is unreachable through a published
port). The compose file sets no admin password, so first run prints
a random one-time password to `docker compose logs`; set
`RUSTYWP_ADMIN_PASS` there before first run to choose your own.

## Releases

Tagging `v*` builds prebuilt binaries
(`rustywp-{linux|macos}-{x86_64|aarch64}` and
`rustywp-windows-x86_64.exe`, each + `.sha256`) via
`.github/workflows/release.yml` — what `install.sh` downloads on
Linux/macOS; Windows users download the `.exe` directly.

## Scaling

See [scaling.md](scaling.md): connection pool, HTTP caching, measured
load numbers, and the honest PostgreSQL roadmap. SQLite single-node is
the launch target; do not plan a multi-node corporate rollout yet.
