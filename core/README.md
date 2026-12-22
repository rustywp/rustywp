# RustyWP Core 🦀
WordPress-familiar, Rust-native CMS — the target WP2Rust converts into.
Axum + Tokio + rusqlite (SQLite), single binary.

> The chunk sections below are a historical build log: versions and
> test counts are as of each chunk. Current release: see
> `../CHANGELOG.md` (v0.20.0); current roadmap: `../ROADMAP.md`.

## Run
```sh
cargo run --release          # http://127.0.0.1:8080  ·  admin at /admin
```
Env: `PORT` (8080), `RUSTYWP_DB` (rustywp.db), `RUSTYWP_UPLOADS` (uploads/),
`RUSTYWP_THEMES` (themes/), `RUSTYWP_PLUGINS` (plugins/),
`RUSTYWP_ADMIN_USER` / `RUSTYWP_ADMIN_PASS` (first-run admin seed;
without a pass env var, a random one-time password is printed to the
console once — there is no default password).

## Chunk 1 (done)
- Users with roles (admin/editor/author), argon2id password hashing,
  DB session cookies (HttpOnly, SameSite=Lax, 7 days) + CSRF on all forms
- Admin dashboard (coral/ink, Baloo 2/Nunito), posts/pages CRUD with
  draft/publish, slug auto-generation + uniqueness
- Categories + tags (manage pages + assignment from post form)
- Media upload (allowlist ext, 10 MB, safe stored names) + library + serving
- Settings (site title), user management (admin only)
- Role rules: authors edit only own posts; settings/users admin-only
- Public site + WP-style REST `/wp-json/wp/v2/posts|pages`, health `/up`

## Chunk 2 (done)
- Menus: admin CRUD (editor+), primary menu rendered in the public header,
  items link posts/pages/CPT entries or custom URLs (scheme-allowlisted);
  draft/scheduled/deleted targets are hidden publicly
- Search: `/search?q=` over title/content of visible posts/pages/CPT
  entries, LIKE-wildcard-safe, plain-text excerpts
- Comments: public submit (CSRF cookie + honeypot + 5/10min per-email rate
  limit), pending by default, moderation queue (approve/spam/delete);
  authors moderate comments on their own posts, editors/admins all
- Revisions: previous version snapshotted on every content change
  (latest 50), listed on the edit screen, restore is itself undoable
- Scheduled publishing: `publish_at` (UTC) on the post form; future-dated
  published posts are invisible on every public surface until due
  (checked on read — no cron needed)
- Custom post types: admin registers slug+label (reserved-route and
  slug-collision guards), entries via the normal editor, public archive
  `/type/{slug}`, single at `/{slug}` and `/type/{slug}/{entry}`,
  REST `/wp-json/wp/v2/{slug}`
- Custom fields: `key=value` lines on the post form, shown on the single
  page + REST `meta`; `_`-prefixed keys are private (admin-only)
- One visibility rule (`db::VISIBLE`) drives home/single/search/REST/
  archives/menus/comments so drafts and scheduled posts cannot leak

## Chunk 3 (done) — theme system
- Themes are folders in `RUSTYWP_THEMES` (default `themes/`): `theme.toml`
  manifest (name/version/author/description/`parent` for child themes),
  `templates/*.html` (minijinja, autoescaping ON, fuel + recursion limits —
  templates are logic-only, no code execution), `style.css`, `assets/*`
  (served at `/theme-assets/...`, child wins, symlink/traversal refused)
- WP-familiar hierarchy, per template name child → parent → built-in:
  home/index, single-{type}/single/index, page/single/index,
  archive-{type}/archive/index, search/index, 404/index, plus
  header/footer/post-card/comments partials via `{% include %}`.
  Context: `site` (title/tagline/accent/logo/footer), `menu`, `posts`/`post`
  (title/url/categories/tags/excerpt/sanitized `content`/public `fields`+`meta`),
  `comments` (never email), `query`, `archive_label`, `page_title`
- Built-in **Rusty** theme embedded in the binary (files in `themes/rusty/`):
  fresh white/coral/teal, Baloo 2 + Nunito, responsive grid, dark mode,
  skip link, focus-visible, reduced-motion. It is the final fallback for
  every template — a deleted/broken active theme never takes the site down
- Admin (admin-only, CSRF): Themes page (list incl. invalid themes with
  errors, activate, zip install), Customizer (title/tagline/accent hex/
  logo from media/footer, applied via CSS variables, re-validated on render)
- Zip install: root or single-folder layout; zip-slip/absolute/backslash/
  symlink entries, scripts/executables, oversize (>10 MB zip, >5 MB file,
  >25 MB expanded, >500 entries), bad manifest/template syntax and
  existing slugs rejected; staging-dir extraction, then rename into place

## Layout
`src/main.rs` public site + routing · `src/rest.rs` REST API ·
`src/db.rs` schema/state · `src/auth.rs` hashing/sessions ·
`src/account.rs` password reset/2FA · `src/mail.rs` SMTP/outbox ·
`src/admin.rs` admin UI · `src/blocks.rs` block editor model ·
`src/theme.rs` theme engine · `src/plugin.rs` WASM plugin runtime ·
`src/wxr.rs` WXR importer · `src/tools.rs` import/redirects/forms/backup admin ·
`src/backup.rs` backup export/restore · `src/mcp.rs` MCP server + API keys ·
`src/cli.rs` CLI/scaffolds · `src/registry.rs` plugin/theme registry ·
`src/updates.rs` one-click self-update · `src/icons.rs` embedded icons ·
`themes/rusty/` built-in theme · `examples/hello-rusty/` example plugin ·
`docs/plugin-sdk.md` plugin guide.
## Next
Validation first, then the priorities in `../ROADMAP.md`.
Full spec: `../docs/core-spec.md`.

## Tests & security
`cargo test` — 100 tests (in-process router integration + unit): auth/CSRF,
role matrix, CRUD edges, terms, media, settings, REST, XSS, SQL injection,
plus chunk 2: menus, search, comment moderation/rate-limit/honeypot,
revisions, scheduling visibility on every surface, CPT slug guards,
custom fields, chunk-1 DB migration, plus chunk 3: hierarchy/child/built-in
fallback, manifest/discovery errors, symlink refusal, theme role/CSRF matrix,
customizer validation + DB-poisoning, zip install layouts + attack rejects,
template escaping/visibility, asset traversal, hostile-template bounds.
`cargo clippy --all-targets` clean.
Content HTML is sanitized (ammonia allowlist) on save and render; session
tokens are SHA-256-hashed at rest; login is throttled (10 failures/15 min)
and CSRF-protected; uploads are extension-allowlisted, size-capped while
streaming, served with `Content-Security-Policy: sandbox` + `nosniff`.
Set `RUSTYWP_SECURE_COOKIE=1` behind HTTPS.

## Chunk 4 (done) — WASM plugin system
- Plugins are folders in `RUSTYWP_PLUGINS` (default `plugins/`):
  `plugin.toml` manifest + `plugin.wasm`. Admin → Plugins lists them with
  their declared permissions; install via zip (traversal/symlink/oversize/
  bad-manifest/bad-wasm rejected, staged extraction, no overwrite) or
  folder drop-in. Plugins start inactive; activation compile-checks first.
- Sandbox: wasmtime, 5M fuel + 16 MB memory per hook call, no filesystem,
  no network, no WASI — the only import is `rustywp.host_call` (JSON).
  Crashing/looping plugins are isolated and logged (`plugin_logs`, shown
  in admin); they can never break a request.
- Permissions (declared in manifest, shown to admin, enforced per call):
  `read_posts`, `write_posts` (drafts only — a human publishes),
  `read_media`, `send_email` (outbox queue), `http_fetch` (GET, exact-host
  `http_domains` allowlist, private IPs refused, https not yet),
  `settings` (own namespace only). `log` is free.
- Hooks: `post_published`, `comment_submitted` (no email in payload),
  `page_render` (appended HTML, ammonia-sanitized), `form_submitted`
  (reserved). Example plugin + prebuilt wasm in `examples/hello-rusty/`;
  full guide in `docs/plugin-sdk.md`.
- Tests: 100 passing (12 new plugin tests: permission matrix, namespace
  escape, SSRF guards, fuel/memory/crash isolation, zip attacks, admin
  role/CSRF matrix, hook firing, example plugin end-to-end).

## Chunk 5 (done) — WXR import, SEO, forms, backups
- **WXR importer** (`/admin/import`, admin-only): upload a WordPress
  export → dry-run report → confirm. Posts/pages/CPTs (auto-registered),
  categories/tags, comments (approved/pending; spam dropped), custom
  fields (serialized PHP dropped), Yoast/RankMath SEO meta mapped,
  authors created as `author` with random passwords (cannot log in until
  reset), private/pending → draft, future → scheduled, slug collisions
  suffixed. Idempotent via guid tracking (`import_map`); single
  transaction, rollback on error. Purpose-built XML reader: DOCTYPE/
  ENTITY rejected (XXE/entity-expansion), only predefined + numeric
  entities decoded, 10 MB / 5000-item caps. Attachments not imported.
- **SEO built-in**: per-post SEO title/description (post form), canonical
  + Open Graph + Twitter card in the default theme (all escaped),
  `/sitemap.xml` (visible content only), `/robots.txt`, redirects
  manager (`/admin/redirects`: 301/302, loop + open-redirect +
  reserved-route + live-slug guards), breadcrumbs on single/archive.
  Set **Site URL** in Settings for absolute canonical/sitemap URLs.
- **Forms built-in** (`/admin/forms`, admin-only): field types
  text/email/textarea/select/checkbox, required flags, embed anywhere
  with `[form slug]`, public submit with CSRF cookie + honeypot +
  rate limit, inbox + CSV export (formula-injection neutralized).
  Fires the `form_submitted` plugin hook with
  `{form:{slug,name}, fields:{...}}` — including an email field's value
  if the form asks for one (submitted to this site; only admin-activated
  plugins see it).
- **Backups** (`/admin/backup`, admin-only): export one zip
  (`backup.json` = all content tables incl. password hashes — treat as a
  secret; sessions excluded — plus `media/` files). Restore validates
  everything first (traversal/symlink/unknown entries, version, row
  sanity, FK integrity), swaps content in one transaction, re-sanitizes
  post HTML, then swaps media files. The restoring admin's account +
  session are preserved. No built-in scheduler yet — schedule exports
  from the host.

## Chunk 6 (done) — docs + AI skills + MCP
- **Developer docs** in `../docs/`: getting-started, content-model, themes,
  plugins, REST API (implemented endpoints only, test-verified against the
  router), hooks, migration from WordPress, security model, deployment,
  architecture, MCP + AI agents.
- **AI-agent files** at repo root: `AGENTS.md` (conventions + safety rules),
  `SKILL.md` (scaffold theme/plugin, use MCP, migrate), `llms.txt` (index).
- **MCP server** `POST /mcp` (JSON-RPC 2.0, no anonymous access): API keys
  created in **Admin → API Keys**, shown once, SHA-256-hashed at rest,
  read/write scopes, revoke, 60 calls/min/key, audit log (admin page shows
  recent activity). Tools: `list_posts`, `get_post`, `search`, `list_media`,
  `site_info` (published content only, private fields stripped) and
  `create_draft` (write scope, always a draft — a human publishes).
- Tests: 120 passing (8 new: auth missing/bad/revoked, JSON-RPC errors,
  scope enforcement, draft-only creation, draft-leak checks, XSS/SQLi tool
  args, rate limit, admin key UI role/CSRF/revoke, docs accuracy).

## Chunk 7b: filters, CLI, extended MCP

WP-style filters (`the_content`, `the_title`, `excerpt`, `menu_items`)
declared in `plugin.toml` with `priority` (default 10); crash/bad output
keeps the previous value. CLI: `rustywp new site|plugin|theme <name>`
(`--json` for agents), `rustywp dev`, `rustywp version`. MCP adds
`list_themes`, `list_plugins`, `list_menus`, `form_submissions`
(emails redacted on read keys), `update_draft` (own drafts) and
`publish_post` (write scope + `confirm=true` only). Skills pack in
repo-root `skills/`. Version 0.8.0.

## Chunk 9: block editor, REST write, CLI content

Block editor in the post form (paragraph/heading/image/list/quote/code/
button/columns/form; vanilla JS, keyboard-friendly ↑/↓, raw-HTML
fallback, existing posts open as paragraphs). Blocks stored as JSON in
`posts.blocks_json`, rendered HTML cached in `content`, sanitized at
render. REST write: POST/PUT/PATCH/DELETE `/wp-json/wp/v2/{type}[/{id}]`
with MCP API keys (write scope), draft by default, WP-shaped
responses/errors, ownership rules, rate limit + audit. CLI content:
`post list/create/publish`, `user list`, `plugin/theme list/activate`,
`cache clear` — all `--json`. Version 0.17.0.

Chunk 10: plugin/theme registry — Admin → Registry + `rustywp registry
list|install`, HTTPS-only sha256-verified downloads, SSRF guards,
seed `registry.json` (hello-rusty + rusty-starter). See docs/registry.md.

## Chunk 14: Editor.js visual editor + Lucide icons

Visual block editing with vendored Editor.js (Apache-2.0) + official
tools and custom image/button/gallery/form/columns tools; server-side
conversion to the stored block model with sanitization. New delimiter
and table blocks. Admin emoji icons replaced with embedded Lucide SVG
icons (ISC). See THIRD-PARTY-LICENSES.md. Version 0.17.0.
