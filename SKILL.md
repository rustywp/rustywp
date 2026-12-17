---
name: rustywp
description: Build sites, themes and WASM plugins on RustyWP, and use its MCP server to read published content and create drafts for human review.
---

# RustyWP skill 🦀

Use when: scaffolding a RustyWP theme/plugin, migrating a WordPress site
(WXR), or working with a live RustyWP site through MCP/REST.

## Orient (always first)

Read `llms.txt`, then the doc for your task: `docs/themes.md`,
`docs/plugins.md` (+ `core/docs/plugin-sdk.md`), `docs/rest-api.md`,
`docs/mcp-and-ai-agents.md`, `docs/migration-from-wordpress.md`.
Verify endpoints/features against docs/code — never invent API surface.

## Scaffold a theme

1. Create `<slug>/theme.toml` (`name`, `version`, `author`, `description`;
   add `parent = "rusty"` for a child theme — preferred).
2. Add only the templates you override (`templates/home.html`,
   `single.html`, `page.html`, `archive.html`, `search.html`, `404.html`,
   partials `header/footer/post-card/comments/breadcrumbs.html`) plus
   `style.css` / `assets/*`.
3. Use documented context only; autoescaping stays on; never `|safe`
   user data; expose customizer values via CSS variables.
4. Zip the folder → human installs at Admin → Themes → activates.
   QA: home/single/page/archive/search/404, mobile + dark mode,
   draft entry still invisible, menu/search/comments render.

## Scaffold a plugin

1. Copy `core/examples/hello-rusty/` as the starting point.
2. `plugin.toml`: minimum `permissions`, explicit `hooks`,
   `http_domains` iff `http_fetch`.
3. Implement `memory`/`alloc`/`hook` exports; call host methods via
   `rustywp.host_call` JSON; handle `{"ok":false,...}` gracefully.
4. Build: `rustup target add wasm32-unknown-unknown`, then
   `cargo build --release --target wasm32-unknown-unknown`, copy the
   `.wasm` to `plugin.wasm`, zip with `plugin.toml`.
5. Human installs at Admin → Plugins, reviews permissions, activates.
   QA: hook fires, denied permissions fail soft, crash/loop cannot
   break a page, drafts only from `create_post`.

## Use MCP on a live site

1. Ask the human for an API key (Admin → API Keys; read scope unless
   drafting is required). Keep it in secret config, never in git/chat logs.
2. `POST /mcp` JSON-RPC 2.0, `Authorization: Bearer rwp_…`:
   `initialize` → `tools/list` → `tools/call`.
3. Read: `list_posts`, `get_post`, `search`, `list_media`, `site_info`
   (published content only). Write: `create_draft` — always a draft;
   hand back the slug/id and ask the human to review + publish.
4. Handle `401` (bad/revoked key — stop, ask human), `429` (slow down),
   tool `isError` results (fix args, do not retry blindly).

## Migrate from WordPress

Scanner first (`scanner/`) for an honest score; WXR export → Admin →
Import dry-run → confirm; then theme/redirects/media checklist in
`docs/migration-from-wordpress.md`. State plainly what does not migrate
(plugins, attachments, menus) — partial means partial.
