# Install RustyWP 🦀

Honest status first: **prebuilt release binaries are published**
(first release v0.10.0, 2026-12-17). The install script downloads the
matching binary from GitHub Releases and verifies its checksum.

## Option 1 — install script (recommended)

```sh
curl -fsSL https://rustywp.com/install.sh | sh
```

The script detects your OS/architecture, downloads the matching release
binary from GitHub, verifies its SHA-256 checksum when one is published,
and installs it to `~/.local/bin/rustywp`. Read it before piping it into
a shell — it is short on purpose.

Installing does not start the site. Run it, then open the admin:

```sh
rustywp            # serves http://127.0.0.1:8080
# browser: http://127.0.0.1:8080/admin  (first login: admin + the one-time
# password printed in this terminal on first run — change it after logging in)
```

The server runs in that terminal window; closing it (or Ctrl+C) stops
the site.

## Windows

Download `rustywp-windows-x86_64.exe` from the
[latest release](https://github.com/rustywp/rustywp/releases/latest),
put it in a folder of its own, and run it from PowerShell or Command
Prompt in that folder:

```powershell
.\rustywp-windows-x86_64.exe   # serves http://127.0.0.1:8080
```

Then open http://127.0.0.1:8080/admin (first login: `admin` + the
one-time password printed in the terminal). Windows SmartScreen may
warn about an unsigned binary — choose "More info" → "Run anyway" if
you downloaded it from the official release page. The database and
uploads are created next to where you run it, so keep it in its own
folder. Ctrl+C stops the server. One-click update in Admin → Updates
works on Windows too (restart the .exe after updating).

## Option 2 — build from source (works today)

Needs a Rust toolchain ([rustup.rs](https://rustup.rs)):

```sh
git clone https://github.com/rustywp/rustywp
cd rustywp/core
cargo run --release        # http://127.0.0.1:8080 · admin at /admin
```

First run seeds a site and one admin (`admin` + a random one-time password printed to the server console on first run (shown once — log in and change it)).
There is no default password. To choose your own, set the admin
before first run:

```sh
RUSTYWP_ADMIN_USER=you RUSTYWP_ADMIN_PASS='a-long-password' cargo run --release
```

## Option 3 — Docker

No official image is published yet. Build one from source:

```dockerfile
FROM rust:1-slim AS build
WORKDIR /src
COPY core/ .
RUN cargo build --release

FROM debian:bookworm-slim
COPY --from=build /src/target/release/rustywp /usr/local/bin/rustywp
ENV PORT=8080 RUSTYWP_BIND=0.0.0.0 RUSTYWP_DB=/data/rustywp.db \
    RUSTYWP_UPLOADS=/data/uploads RUSTYWP_THEMES=/data/themes \
    RUSTYWP_PLUGINS=/data/plugins
VOLUME /data
EXPOSE 8080
CMD ["rustywp"]
```

The binary is `rustywp` (`[[bin]]` in `core/Cargo.toml`).
`RUSTYWP_BIND=0.0.0.0` is required in a container — the default
loopback bind is unreachable through a published port. First run
prints the admin one-time password to the container logs
(`docker logs`), unless you set `RUSTYWP_ADMIN_USER/PASS`.

## After install

1. Log in at `/admin`, set site title + **Site URL** in Settings.
2. Write a post, publish, view it at `/<slug>`.
3. Coming from WordPress? [migration-from-wordpress.md](migration-from-wordpress.md)
4. Want an AI agent to help? Create an MCP key at **Admin → API Keys** —
   [mcp-and-ai-agents.md](mcp-and-ai-agents.md)
5. WordPress developer? [wordpress-developers.md](wordpress-developers.md)

Deployment details (env vars, backups, upgrades):
[deployment.md](deployment.md).
