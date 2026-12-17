# Install RustyWP 🦀

Honest status first: **prebuilt release binaries are not published yet.**
The install script checks GitHub Releases and, until the first release
exists, tells you so and points you at the source build. No fake
one-liner that silently fails.

## Option 1 — install script (release binary, when published)

```sh
curl -fsSL https://rustywp.com/install.sh | sh
```

The script detects your OS/architecture, downloads the matching release
binary from GitHub, verifies its SHA-256 checksum when one is published,
and installs it to `~/.local/bin/rustywp`. Read it before piping it into
a shell — it is short on purpose.

## Option 2 — build from source (works today)

Needs a Rust toolchain ([rustup.rs](https://rustup.rs)):

```sh
git clone https://github.com/rustywp/rustywp
cd rustywp/core
cargo run --release        # http://127.0.0.1:8080 · admin at /admin
```

First run seeds a site and one admin. In production set the admin
before first run — the dev default `admin` / `rusty-admin` must never
ship:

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
COPY --from=build /src/target/release/rustywp-core /usr/local/bin/rustywp
ENV PORT=8080 RUSTYWP_DB=/data/rustywp.db
VOLUME /data
EXPOSE 8080
CMD ["rustywp"]
```

The binary is `rustywp-core` (package name in `core/Cargo.toml`).

## After install

1. Log in at `/admin`, set site title + **Site URL** in Settings.
2. Write a post, publish, view it at `/<slug>`.
3. Coming from WordPress? [migration-from-wordpress.md](migration-from-wordpress.md)
4. Want an AI agent to help? Create an MCP key at **Admin → API Keys** —
   [mcp-and-ai-agents.md](mcp-and-ai-agents.md)
5. WordPress developer? [wordpress-developers.md](wordpress-developers.md)

Deployment details (env vars, backups, upgrades):
[deployment.md](deployment.md).
