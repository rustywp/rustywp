# Content model

## Entries: posts, pages, custom types

Everything is an *entry* with a `kind`: `post`, `page`, or a custom type you
register in **Admin → Types** (slug + label, e.g. `product` / "Products").
Entries have: title, slug (unique across all kinds, auto-generated,
reserved route names like `admin`/`search`/`mcp` are suffixed), HTML content
(sanitized on save and render), status (`draft` / `publish`), optional
`publish_at` (UTC; future + publish = scheduled, invisible everywhere until
due — checked on read, no cron), author, categories, tags, custom fields,
SEO title/description.

Public URLs: `/<slug>` for any entry, `/category/<slug>` and `/tag/<slug>` archives, RSS at `/feed` (also `/feed.xml`), `/type/<kind>` archive and
`/type/<kind>/<slug>` for custom types. Home (`/`) lists posts only.

**Visibility rule (one, everywhere):** an entry is public iff
`status='publish'` and `publish_at` is null or past. Home, single, search,
REST, sitemap, menus, comments and MCP all use the same rule — drafts and
scheduled entries cannot leak.

## Categories, tags, menus

Categories/tags are assigned from the post form (comma-separated, created if
new, max 50 each). Menus (**Admin → Menus**, editor+) link entries or custom
URLs (scheme-allowlisted: `/path`, `#frag`, http/https/mailto/tel). The
primary menu renders in the header; items pointing at drafts/scheduled/
deleted entries are hidden publicly.

## Custom fields

`key=value` lines on the post form. Public fields show on the single page,
in REST `meta`, and to themes (`post.meta` / `post.fields`). Keys starting
with `_` are **private**: admin-only, stripped from REST, themes and MCP.

## Comments, revisions, search

- Comments: public form on single entries, pending by default, moderation
  queue (approve/spam/delete). Honeypot + rate limit + CSRF cookie. Author
  email is never shown publicly or sent to plugins.
- Revisions: previous version snapshotted on every content change (latest
  50); restore from the edit screen, and restore itself is undoable.
- Search: `/search?q=` over title/content of visible entries (max 50,
  LIKE-wildcards escaped).

## Forms, SEO, redirects (built in)

- Forms (**Admin → Forms**): text/email/textarea/select/checkbox fields,
  embed with `[form <slug>]` in content, submissions inbox + CSV export
  (formula-injection neutralized), honeypot + rate limit.
- SEO: per-entry SEO title/description, canonical + Open Graph + Twitter
  card in the default theme, `/sitemap.xml` (visible only), `/robots.txt`,
  breadcrumbs. Set Site URL in Settings for absolute URLs.
- Redirects (**Admin → Redirects**): 301/302 with loop, open-redirect,
  reserved-route and live-slug guards.

## Users and roles

`admin` (everything), `editor` (any entry, terms, menus, comment moderation),
`author` (own entries only, comments on own posts). Passwords are argon2id;
sessions are DB-backed cookies (HttpOnly, SameSite=Lax, 7 days, token hashed
at rest); every admin form is CSRF-protected; login is throttled.
Password reset and TOTP 2FA are built in (see
[account, mail, updates, languages](account-mail-updates-i18n.md)).
Not yet: social login, SSO. One exception to "authors see only their
own": the media library lists every upload to any logged-in user. Only
deleting a file or editing its alt text is owner-only for authors.

## Block editor

The post form's **visual editor** is Editor.js (Apache-2.0, vendored in
the binary, served same-origin at `/admin-assets/editorjs.js`): click
and type, `+`/`/` adds blocks, selecting text shows bold/italic/link/
inline-code/highlight. Blocks: paragraph, heading (H2–H4), list,
quote, code, delimiter, table, image (media-library picker or URL),
button, gallery, columns, and form-embed. Editor.js JSON is only the
editing surface — the server converts it to our block model, validates
it, and renders sanitized HTML cached in `posts.content` (client HTML
is never trusted; a `javascript:` button/image URL renders nothing).
Blocks are stored as structured JSON in `posts.blocks_json`. **Raw
HTML** tab is the fallback editor and works with JavaScript off (the
older form-block editor also remains as a no-Editor.js fallback);
existing (pre-block) posts open as paragraph blocks, and corrupt block
JSON falls back to the raw HTML instead of losing words. REST write
accepts the same `blocks` array. Admin icons are Lucide (ISC).
Licences: `THIRD-PARTY-LICENSES.md`. Honest limits: columns edit as
block JSON (advanced), no reusable blocks/patterns yet, no drag
reorder inside columns.
