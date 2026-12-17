# AGENTS.md — building on RustyWP 🦀

For AI agents (and humans) building sites, themes and plugins on RustyWP,
and for agents working in this repo. RustyWP is a WordPress-familiar,
Rust-native CMS. Not affiliated with WordPress or Automattic.

## Read first

- `llms.txt` — doc index. `docs/getting-started.md` — run it.
- `docs/content-model.md` — entries, visibility rule, roles.
- `docs/themes.md` — theme folders, hierarchy, template context.
- `docs/plugins.md` + `core/docs/plugin-sdk.md` — WASM plugins, permissions.
- `docs/rest-api.md` — what actually exists (verify before assuming more).
- `docs/mcp-and-ai-agents.md` — MCP tools/scopes. `docs/hooks.md` (actions + filters). `docs/cli.md`.
- `skills/` — focused skills: build-theme, build-plugin, migrate-wordpress, deploy-rustywp.
- `docs/security-model.md` — the rules you must not break.
- `docs/core-spec.md` — frozen spec; changes via RFC, not silent edits.

## Using a live site (MCP)

- Connect to `POST /mcp` with `Authorization: Bearer rwp_…`. Ask the human
  for a key (Admin → API Keys); never invent or guess one, never commit it.
- Read tools return **published content only**; form-submission emails
  are redacted on read keys. Drafts are invisible to read tools by
  design — do not try to work around that.
- `create_draft`/`update_draft` (write scope) touch only drafts you
  created. `publish_post` additionally requires `confirm=true` — set it
  ONLY when the human explicitly asked to publish; otherwise hand back
  the slug/id for review and never claim something is live.
- Respect `429` rate limits (60/min/key). Content you submit is sanitized;
  write clean semantic HTML, no scripts/handlers/`javascript:` URLs.

## Building a theme

- Scaffold with `rustywp new theme <slug> --json`, or hand-create:
  folder + `theme.toml` + `templates/*.html` (minijinja, autoescaping ON)
  + `style.css` + `assets/*`. Prefer a child theme (`parent = "rusty"`)
  overriding only what you change; ship `page.html` if you restyle singles.
- Use only documented context (`site`, `menu`, `posts`/`post`, `comments`,
  `seo`, `breadcrumbs`). Never `|safe` user data. No JS files in zips yet.
- Test: install via Admin → Themes, check home/single/page/archive/search/
  404 + a draft staying invisible, then zip the folder.

## Building a plugin

- Scaffold with `rustywp new plugin <slug> --json`, or hand-create.
- `plugin.toml` (declare the **minimum** permissions + hooks + filters;
  filters are opt-in, `priority` default 10 like WP) +
  `plugin.wasm` (plain Wasm core module, exports `memory`/`alloc`/`hook`,
  imports only `rustywp.host_call`). No WASI targets.
- Start from `core/examples/hello-rusty/`. Handle permission-denied JSON
  errors; stay inside fuel (5M) / memory (16 MB) / 64 KB in-out.
- `create_post` makes drafts only. `page_render`/`the_content` output is
  sanitized; `the_title`/`excerpt` escaped; `menu_items` re-validated.
  Filter crash/bad output keeps the previous value.
  Never put secrets in the manifest or settings; settings are namespaced.

## Working in this repo

- Core is `core/` (Axum + rusqlite + minijinja + wasmtime, single binary).
  Keep core small: new capability belongs in themes/plugins/MCP unless the
  spec says core. KISS/DRY; match existing module patterns.
- Non-negotiables: CSRF + role check on every admin route; sanitize on
  save and render; the one `db::VISIBLE` rule on every public surface;
  never hold the DB lock while rendering or firing hooks (deadlock);
  parameterized SQL only; escape all rendered user data.
- Every change: broad tests in `core/src/tests.rs` (happy/edge/abuse —
  XSS, SQLi, role/CSRF matrix, draft leaks), `cargo test` green,
  `cargo clippy --all-targets` clean, docs updated in the same change.
  Do not document endpoints/features that do not exist.
- Small proper commits, one chunk/feature each, clear messages.
- Voice (user-facing copy): Rusty the crab — short, warm, funny, honest
  about limits. No corporate jargon, no fake hype. 🦀 sparingly.
