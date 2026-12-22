# REST API reference

Checked against the router in `core/src/main.rs`. This page covers the
REST endpoints and the main public ones. It is not a full list of every
route: admin pages, login, password reset, 2FA, updates, registry and
other `/admin/...` routes also exist and are not listed here. There is
no GraphQL. Agents may also use [MCP](mcp-and-ai-agents.md).

## Public read API (no auth, visible content only)

### `GET /wp-json/wp/v2/posts`
### `GET /wp-json/wp/v2/pages`
### `GET /wp-json/wp/v2/<custom-type-slug>`

WordPress-familiar collection endpoints. Return a JSON array of visible
entries (drafts/scheduled excluded), newest first. Unknown type →
`404 {"error":"unknown type"}`.

Collection entry shape (plain fields, not the WordPress
`title.rendered` style — that style is used by the single-entry and
write responses below):

```json
{
  "id": 1, "slug": "hello-rusty", "title": "Hello Rusty 🦀",
  "content": "<p>Sanitized HTML</p>", "kind": "post", "status": "publish",
  "author_id": 1, "author_name": "admin", "categories": ["News"],
  "tags": ["cms"], "publish_at": null,
  "meta": {"public_field": "value"},
  "seo_title": "", "seo_description": "",
  "lang": "en", "translation_group": "",
  "featured_image": "", "comments_open": true,
  "created_at": "2026-12-22 10:00:00"
}
```

Private (`_`-prefixed) custom fields are stripped from `meta`. There is
no pagination or filtering on these collections: every visible entry of
that type comes back in one response, so a large site returns a large
payload. Two nearby endpoints do cap their results: search takes
`per_page` (default 20, clamped to 1–100) and media returns at most the
latest 100 files.

### Discovery + collections

- `GET /wp-json` — site index: name, description, namespaces, routes.
- `GET /wp-json/wp/v2/media` — attachments with `source_url`,
  `media_details` width/height and thumbnail size. Latest 100 only, no
  pagination.
- `GET /wp-json/wp/v2/categories` / `tags` — terms with visible counts.
- `GET /wp-json/wp/v2/users` — authors of visible posts only
  (id/name/slug; no emails or roles).
- `GET /wp-json/wp/v2/search?search=…&per_page=20` — visible entries as
  `{id, title, url, type, subtype}`. `per_page` defaults to 20 and is
  clamped to 1–100.
- `GET /wp-json/wp/v2/settings` — site settings; needs an API key
  created by an admin (401 anonymous, 403 non-admin key).

### `GET /wp-json/wp/v2/posts/<id>` (also `pages`, custom types)

Single entry, WordPress-shaped. Note this shape differs from the
collection shape above:

```json
{
  "id": 1, "slug": "hello-rusty", "status": "publish", "type": "post",
  "link": "https://example.com/hello-rusty",
  "title": {"rendered": "Hello Rusty 🦀"},
  "content": {"rendered": "<p>Sanitized HTML</p>", "protected": false},
  "excerpt": {"rendered": "Sanitized HTML", "protected": false},
  "author": 1, "categories": ["News"], "tags": ["cms"],
  "meta": {"public_field": "value"},
  "seo_title": "", "seo_description": "",
  "lang": "en", "translation_group": ""
}
```

`link` is built from the Site URL setting, so it is just `/hello-rusty`
when Site URL is blank. There is no `featured_image`, `author_name` or
`publish_at` in this shape. Published entries are public; drafts return
`404` unless the request carries a **write-scope** API key whose creator
may touch the entry. Create/update/delete responses use this same
shape.

## Write API (API key, write scope)

Same keys as MCP (Admin → API Keys), sent as
`Authorization: Bearer rwp_…`. Read keys get `403 rest_forbidden`;
no/bad key `401 rest_not_logged_in`. Rate limit 60/min/key, every call
audit-logged. Errors are WP-shaped: `{code, message, data:{status}}`.

| Endpoint | What |
|---|---|
| `POST /wp-json/wp/v2/posts` | Create (also `pages`, custom types) → `201` |
| `PUT`/`PATCH /wp-json/wp/v2/posts/<id>` | Update (revision saved) |
| `DELETE /wp-json/wp/v2/posts/<id>` | Delete → `{deleted:true, previous:{…}}` |

Body fields: `title` (string or `{raw}`), `content` (string or
`{rendered}`, sanitized), `blocks` (block-editor JSON array — rendered
and stored, wins over `content`), `status`, `slug`, `categories`/`tags`
(name arrays). **Draft by default** — publish only with explicit
`"status":"publish"`. Author is the key's creator; authors can only
update/delete their own entries, editors/admins any (others get `404`,
no existence leak).

## Other public endpoints

| Endpoint | What |
|---|---|
| `GET /` | Home (posts list, themed HTML) |
| `GET /<slug>` | Single entry (any kind); redirect rules checked on miss |
| `GET /category/<slug>` / `GET /tag/<slug>` | Category / tag archive |
| `GET /feed` (also `/feed.xml`) | RSS feed, latest 20 posts in the default language |
| `GET /type/<kind>` | Custom type archive |
| `GET /type/<kind>/<slug>` | Custom type single |
| `GET /search?q=<text>` | Search visible entries (HTML) |
| `GET /sitemap.xml` | Sitemap, visible entries only |
| `GET /robots.txt` | Robots (disallows `/admin`, `/wp-json/`) |
| `GET /up` | Health check → `ok` |
| `GET /favicon.ico` / `GET /favicon.png` | Built-in favicon |
| `GET /uploads/<name>` | Media file (sandbox CSP + nosniff) |
| `GET /theme-assets/<path>` | Active theme `style.css` / `assets/*` |
| `POST /<slug>/comments` | Submit comment (form-encoded, CSRF cookie + honeypot; pending moderation) |
| `POST /forms/<slug>/submit` | Submit a built-in form (form-encoded, CSRF cookie + honeypot) |
| `POST /mcp` | MCP JSON-RPC for AI agents (API key required) — [mcp-and-ai-agents.md](mcp-and-ai-agents.md) |

## Admin (session cookie + CSRF, HTML)

/admin` dashboard · `/admin/login` (+`/admin/login/totp`) ·
`/admin/forgot-password` · `/admin/reset-password` · `/admin/profile`
(+ 2FA setup) · `/admin/updates` (+`/apply`) · `/admin/logout` ·
`/admin/posts` (+`/new`, `/<id>/edit`, `/<id>/delete`,
`/<id>/revisions/<rev>/restore`) · `/admin/categories` · `/admin/tags` ·
`/admin/media` · `/admin/comments` (+approve/spam/delete) · `/admin/menus` ·
`/admin/types` · `/admin/themes` (+upload/activate) · `/admin/customizer` ·
`/admin/plugins` (+upload/activate/deactivate) · `/admin/forms`
(+edit/delete/submissions, `submissions.csv`) · `/admin/redirects` ·
`/admin/import` (+`/confirm`) · `/admin/backup` (+export/restore) ·
`/admin/registry` (+install/source) · `/admin/users` (+edit/delete) ·
`/admin/settings` (+SMTP save/test, drain mail) · `/admin/api-keys`
(+revoke). Media also has `/admin/media/<id>/alt` for alt text.
Role rules: see [content-model.md](content-model.md#users-and-roles).
