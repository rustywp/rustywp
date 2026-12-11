# RustyWP Core 🦀
WordPress-familiar, Rust-native CMS — the target WP2Rust converts into.
Axum + Tokio + rusqlite (SQLite), single binary.

## Run
```sh
cargo run --release          # http://127.0.0.1:8080  ·  admin at /admin
```
Env: `PORT` (8080), `RUSTYWP_DB` (rustywp.db), `RUSTYWP_UPLOADS` (uploads/),
`RUSTYWP_ADMIN_USER` / `RUSTYWP_ADMIN_PASS` (first-run admin seed;
dev default `admin` / `rusty-admin` — set env before first run in production).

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

## Layout
`src/main.rs` public site + REST + routing · `src/db.rs` schema/state ·
`src/auth.rs` hashing/sessions · `src/admin.rs` admin UI.
Tests: `cargo test` (slugify, schema/seed/terms, roles, argon2, session flow).

## Next chunks
WXR importer → menus/search/comments → theme system → WASM plugin SDK →
docs + AI skills. Full spec: `../docs/core-spec.md`.

## Tests & security
`cargo test` — 46 tests (in-process router integration + unit): auth/CSRF,
role matrix, CRUD edges, terms, media, settings, REST, XSS, SQL injection.
Content HTML is sanitized (ammonia allowlist) on save and render; session
tokens are SHA-256-hashed at rest; login is throttled (10 failures/15 min)
and CSRF-protected; uploads are extension-allowlisted, size-capped while
streaming, served with `Content-Security-Policy: sandbox` + `nosniff`.
Set `RUSTYWP_SECURE_COOKIE=1` behind HTTPS.
