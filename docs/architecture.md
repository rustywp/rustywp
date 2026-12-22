# Architecture

Axum + Tokio + rusqlite (SQLite), minijinja templates, wasmtime plugins.
Single binary; migrations compiled in; the built-in theme is embedded.
Laravel Rust was evaluated and deferred (beta; Axum underneath either way)
— see `docs/core-spec.md` for the decision and the full frozen spec.

## Modules (`core/src/`)

| Module | Job |
|---|---|
| `main.rs` | Router, public site, sitemap/robots/redirects, security headers, page cache |
| `db.rs` | Schema/migrations/seed, content queries, the one `VISIBLE` rule, sanitize/escape/slug helpers |
| `auth.rs` | argon2id, sessions (hashed tokens), CSRF helpers, login throttle |
| `account.rs` | Password reset tokens, TOTP 2FA and recovery codes |
| `admin.rs` | Server-rendered admin UI + handlers (brand: coral/ink, Baloo 2/Nunito) |
| `blocks.rs` | Block editor model: validate block JSON, render sanitized HTML, Editor.js conversion |
| `theme.rs` | Theme discovery/manifest/hierarchy/customizer/zip install, template context |
| `plugin.rs` | WASM runtime, manifest permissions, host API, hooks/filters, zip install |
| `registry.rs` | Registry index fetch/install, SSRF guards, sha256 check |
| `updates.rs` | Release check, one-click self-update with checksum + rollback file |
| `mail.rs` | SMTP client (STARTTLS/implicit TLS) and outbox drain |
| `rest.rs` | REST write API, single-entry read, discovery/media/terms/users/search/settings |
| `wxr.rs` | WordPress export parser (XXE-safe) + importer |
| `tools.rs` | Import/redirects/forms/backup admin + form rendering/submit |
| `backup.rs` | Backup export/restore (validate-then-swap) |
| `mcp.rs` | MCP JSON-RPC endpoint, API keys, scopes, audit log |
| `cli.rs` | CLI commands: scaffolds, content, registry, status/doctor, backup |
| `icons.rs` | Admin icon set (Lucide paths) |
| `tests.rs` | In-process router integration tests (tower oneshot) |

## Principles that keep it safe

- **One visibility rule** (`db::VISIBLE`) for drafts/scheduled on every
  public surface — home, single, search, REST, sitemap, menus, comments, MCP.
- **Sanitize on save and render**; escape everything else; templates
  autoescape; only core-sanitized HTML is marked safe.
- **Extension territory stays out of core**: themes are templates, plugins
  are sandboxed WASM with declared permissions + WP-style hooks/filters,
  agents get scoped MCP keys (own-draft writes; publish needs explicit
  human confirm).
- **Never hold the DB lock while rendering/firing hooks** (they lock it
  again — a real deadlock we caught in tests; the warning lives in code).
- Every change ships with broad tests (happy/edge/abuse), clippy clean,
  and its own commit. `cargo test` in `core/` is the gate.

## Data

SQLite tables: posts, post_types, post_meta, categories/tags
(+ post_categories/post_tags joins), menus/menu_items, comments,
revisions, media, users, sessions, login_attempts, settings,
plugin_state/plugin_logs/plugin_outbox, import_map, redirects,
forms/form_submissions, api_keys, mcp_audit, password_resets,
reset_attempts, totp_pending, totp_attempts, totp_recovery_codes.
Files: uploads, themes, plugins folders (env-configurable).
