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
  entries, and other people's entries return 404, not 403 (no existence
  leak). Media is the exception: every logged-in user can see the whole
  media library, including other people's uploads. Only deleting a file
  or editing its alt text is limited to its owner (editors/admins can
  manage anyone's). Do not upload anything to media that other logged-in
  users must not see.

## Content and uploads

- Author HTML sanitized with an ammonia allowlist on save **and** render;
  titles/terms/settings escaped; templates autoescape.
- Media: extension allowlist, 10 MB streaming cap, server-generated
  filenames, served with `Content-Security-Policy: sandbox` + `nosniff`,
  symlink/traversal refused. Client MIME is ignored.
- Global headers: `X-Frame-Options: SAMEORIGIN` (your own site may frame
  its pages, other sites may not), nosniff, referrer-policy
  `same-origin`, and a CSP of `default-src 'self'; script-src 'self'`
  with two openings: styles/fonts may load from Google Fonts
  (`fonts.googleapis.com` / `fonts.gstatic.com`, which the admin pages
  use), and images may load from any `https:` address plus `data:`.
  Uploaded files are stricter: `Content-Security-Policy: sandbox`.
  Public forms (comments, built-in forms): CSRF cookie + honeypot +
  rate limits.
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
only; write = create/update own drafts, and publish with
`confirm=true` — a flag the agent can set itself, so a write key is not
draft-only. Give an agent a read key, or review what it does, if it must
never publish. No anonymous access.
See [mcp-and-ai-agents.md](mcp-and-ai-agents.md).

## Imports and backups

- WXR: DOCTYPE/ENTITY rejected (XXE + entity expansion impossible),
  size/item caps, single transaction, idempotent.
- A backup zip is a secret, not just a content export. It holds every
  setting (including a plain-text SMTP password saved in Settings, and
  plugin settings), user password hashes and emails, comment author
  emails, and all form submissions. Anyone with the zip has all of that.
  Store it like a password file.
- Restore is lossy, so a restored site is not an exact copy. These do
  not survive a backup/restore round trip: featured images, post
  language and translation group, comments on/off per entry, menu
  nesting and sort order (items come back flat, in position order),
  media alt text, dimensions and thumbnails, 2FA secrets, revisions,
  queued/failed mail, plugin logs, and sessions. API keys and the MCP
  audit log are not in the zip either, so a restore onto a new install
  needs new keys. Theme and plugin folders are not in the zip; copy
  those separately.
- Restore validates everything before swapping; content is
  re-sanitized; the restoring admin's account and session are preserved,
  so a restore cannot lock that admin out. API keys stay per-install:
  after a restore to a new install, create new keys.

## Honest limits (today)

- Password reset and TOTP 2FA are built in; the TOTP secret is not
  encrypted at rest. No SSO yet. Login lockout is per-username, not
  per-IP. Single SQLite writer (fine for small/medium sites; PostgreSQL
  is a roadmap item, not built). Registry packages are SHA-256-verified
  but not signed — install only from sources you trust. `send_email`
  queues to an outbox and the built-in SMTP mailer sends it once SMTP is
  configured (without SMTP it stays queued); an SMTP password saved in
  Settings is plain text in the database and in backups. Theme authors
  are trusted once an
  admin installs (templates may link out; CSP still blocks inline script).
