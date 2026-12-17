# Security model

Design rule: core is small and safe; everything else runs in a box or
behind a permission. Honest limits at the bottom.

## Accounts and admin

- argon2id password hashing; login throttled (10 failures/15 min per
  username) with timing-equalized unknown-user handling; login CSRF.
- Sessions: DB-backed, HttpOnly + SameSite=Lax cookies, 7 days, token
  SHA-256-hashed at rest. Set `RUSTYWP_SECURE_COOKIE=1` behind HTTPS.
- CSRF token on every admin form (constant-time compare); role checks on
  every route (admin/editor/author); authors see/touch only their own
  entries and media; others' items return 404, not 403 (no existence leak).

## Content and uploads

- Author HTML sanitized with an ammonia allowlist on save **and** render;
  titles/terms/settings escaped; templates autoescape.
- Media: extension allowlist, 10 MB streaming cap, server-generated
  filenames, served with `Content-Security-Policy: sandbox` + `nosniff`,
  symlink/traversal refused. Client MIME is ignored.
- Global headers: CSP (`script-src 'self'`), `X-Frame-Options: DENY`,
  nosniff, referrer-policy. Public forms (comments, built-in forms):
  CSRF cookie + honeypot + rate limits.
- One visibility rule for drafts/scheduled across every public surface,
  including REST, sitemap, menus and MCP.

## Themes and plugins

- Themes are logic-only templates (minijinja, autoescaping, fuel/recursion
  limits). Zip install rejects traversal/symlink/script/oversize entries.
  Built-in theme fallback means a broken theme cannot down the site.
- Plugins are WASM (wasmtime): 5M fuel + 16 MB memory per hook, no
  filesystem/network/WASI, one gated host import. Permissions are declared
  in the manifest, shown to the admin, enforced per call. Plugins can
  only create drafts; `page_render` HTML is sanitized; `http_fetch` is
  GET-only, exact-host allowlist, private/loopback IPs refused, no
  redirects (https not yet); settings are namespaced per plugin.

## AI agents (MCP)

API keys: admin-created, shown once, SHA-256-hashed at rest, read/write
scopes, revocable, 60 calls/min, full audit log. Read = published content
only; write = create drafts only. No anonymous access.
See [mcp-and-ai-agents.md](mcp-and-ai-agents.md).

## Imports and backups

- WXR: DOCTYPE/ENTITY rejected (XXE + entity expansion impossible),
  size/item caps, single transaction, idempotent.
- Backup zip contains password hashes — treat it as a secret. Restore
  validates everything before swapping; content is re-sanitized; the
  restoring admin's session is preserved. API keys/audit are **not** in
  backups (keys stay per-install).

## Honest limits (today)

- Password reset + TOTP 2FA shipped (chunk 11); TOTP secret is not encrypted at rest. No SSO yet. Login lockout is per-username, not
  per-IP. Single SQLite writer (fine for small/medium sites; PostgreSQL
  path is spec'd, not built). No signed plugin/theme packages or registry
  yet — install only from sources you trust. `send_email` queues to an
  outbox; no delivery transport yet. Theme authors are trusted once an
  admin installs (templates may link out; CSP still blocks inline script).
