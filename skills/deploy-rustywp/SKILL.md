---
name: rustywp-deploy
description: Deploy a RustyWP site — single binary, env vars, reverse proxy, backups, upgrades. Use when a user wants RustyWP running on a server or wants to update/backup it.
---

# Deploy RustyWP 🦀

One binary + SQLite + folders (`themes/`, `plugins/`, `uploads/`).
Read `docs/deployment.md` + `docs/install.md` first; prebuilt release
binaries are published for Linux/macOS (x86_64/aarch64) and Windows
(x86_64 `.exe`) — or build from source / use Docker per docs.

## Steps

1. Scaffold or clone: `rustywp new site <name>` for the folder layout,
   or build core: `cd core && cargo build --release`
   (binary: `target/release/rustywp`).
2. Configure via environment only (no wp-config.php):
   `PORT`, `RUSTYWP_DB`, `RUSTYWP_UPLOADS`, `RUSTYWP_THEMES`,
   `RUSTYWP_PLUGINS`, `RUSTYWP_ADMIN_USER`, `RUSTYWP_ADMIN_PASS`
   (set before first run), `RUSTYWP_SECURE_COOKIE=1` behind HTTPS.
3. Run under a process manager (systemd/Docker) behind a TLS reverse
   proxy (Caddy/nginx). Health check: `GET /up` → `ok`.
4. Set Site URL in Admin → Settings (canonical/sitemap), create MCP
   API keys only if agents need them (read scope by default).
5. Backups: Admin → Backup export (content + media zip; contains
   password hashes — treat as secret) on a host cron schedule, plus
   filesystem copies of `themes/` + `plugins/`. Test a restore.
6. Upgrades: back up first, then Admin → Updates one-click update
   (checksum-verified, keeps `rustywp.bak-<version>`) or replace the
   binary manually; restart the process yourself — migrations run in
   place. Verify `/up`, home, admin login, one single page.

## QA

- HTTPS works, admin login works, the one-time first password has been changed.
- Draft invisible publicly, sitemap lists only visible entries.
- Restore-from-backup tested on a throwaway copy, not just exported.

## Hand back

URL, version (`rustywp version`), env vars set (names only, never
secret values), backup location/schedule, and rollback steps.
