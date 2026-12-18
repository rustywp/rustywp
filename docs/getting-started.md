# Getting started 🦀

RustyWP core is a WordPress-familiar, Rust-native CMS: one binary, SQLite,
server-rendered admin, themes as templates, plugins as sandboxed WASM.
Not affiliated with WordPress or Automattic.

## Scaffold (optional)

```sh
rustywp new site my-site     # folder layout + README
rustywp new plugin my-plugin # working WASM plugin starter
rustywp new theme my-theme   # child theme starter
```

See [cli.md](cli.md). Or run core directly:

## Run it

```sh
cd core
cargo run --release          # http://127.0.0.1:8080 · admin at /admin
```

First run seeds a site — six sample posts with covers (Hello Rusty and friends, all deletable; deleted samples never come back), an About page, categories, tags and a primary menu — and one admin user.
Set the admin before first run in production:

```sh
RUSTYWP_ADMIN_USER=you RUSTYWP_ADMIN_PASS='a-long-password' cargo run --release
```

Dev default is `admin` / `rusty-admin` — never ship that.

## First five minutes

1. Log in at `/admin`, change the site title in **Settings**, set **Site URL**
   (used for canonical links + sitemap).
2. Write a post (**Posts → New**), publish, view it at `/<slug>`.
3. Upload an image in **Media**, set logo/accent in **Customizer**.
4. Coming from WordPress? **Import** takes a WXR export — see
   [migration-from-wordpress.md](migration-from-wordpress.md).
5. Want an AI agent to help? **API Keys** creates an MCP key — see
   [mcp-and-ai-agents.md](mcp-and-ai-agents.md).

## Where things live

| Path | What |
|---|---|
| `core/` | The CMS (Axum + Tokio + rusqlite, single binary) |
| `core/themes/rusty/` | Built-in theme (embedded in the binary) |
| `core/examples/hello-rusty/` | Example WASM plugin |
| `core/docs/plugin-sdk.md` | Plugin SDK guide |
| `docs/` | These developer docs |
| `scanner/` | WP2Rust migration scanner (assesses, does not convert yet) |

Next: [content-model.md](content-model.md) ·
[themes.md](themes.md) · [plugins.md](plugins.md) ·
[rest-api.md](rest-api.md) · [deployment.md](deployment.md)
