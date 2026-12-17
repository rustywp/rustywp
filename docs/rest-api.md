# REST API reference

Verified against the router in `core/src/main.rs`. Everything below is
implemented today; anything not listed does not exist yet (no GraphQL,
no pagination/filtering yet — agents may also use
[MCP](mcp-and-ai-agents.md)).

## Public read API (no auth, visible content only)

### `GET /wp-json/wp/v2/posts`
### `GET /wp-json/wp/v2/pages`
### `GET /wp-json/wp/v2/<custom-type-slug>`

WordPress-familiar collection endpoints. Return a JSON array of visible
entries (drafts/scheduled excluded), newest first. Unknown type →
`404 {"error":"unknown type"}`.

Entry shape:

```json
{
  "id": 1, "slug": "hello-rusty", "title": "Hello Rusty 🦀",
  "content": "<p>Sanitized HTML</p>", "kind": "post", "status": "publish",
  "author_id": 1, "categories": ["News"], "tags": ["cms"],
  "publish_at": null, "meta": {"public_field": "value"},
  "seo_title": "", "seo_description": ""
}
```

Private (`_`-prefixed) custom fields are stripped. No pagination or
filtering yet.

### Discovery + collections (chunk 11)

- `GET /wp-json` — site index: name, description, namespaces, routes.
- `GET /wp-json/wp/v2/media` — attachments with `source_url`,
  `media_details` width/height and thumbnail size.
- `GET /wp-json/wp/v2/categories` / `tags` — terms with visible counts.
- `GET /wp-json/wp/v2/users` — authors of visible posts only
  (id/name/slug; no emails or roles).
- `GET /wp-json/wp/v2/search?search=…&per_page=20` — visible entries.
- `GET /wp-json/wp/v2/settings` — site settings; needs an API key
  created by an admin (401 anonymous, 403 non-admin key).

### `GET /wp-json/wp/v2/posts/<id>` (also `pages`, custom types)

Single entry, WP-shaped (`title.rendered`, `content.rendered`, …).
Published entries are public; drafts return `404` unless the request
carries a **write-scope** API key whose creator may touch the entry.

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
| `GET /type/<kind>` | Custom type archive |
| `GET /type/<kind>/<slug>` | Custom type single |
| `GET /search?q=<text>` | Search visible entries (HTML) |
| `GET /sitemap.xml` | Sitemap, visible entries only |
| `GET /robots.txt` | Robots (disallows `/admin`, `/wp-json/`) |
| `GET /up` | Health check → `ok` |
| `GET /uploads/<name>` | Media file (sandbox CSP + nosniff) |
| `GET /theme-assets/<path>` | Active theme `style.css` / `assets/*` |
| `POST /<slug>/comments` | Submit comment (form-encoded, CSRF cookie + honeypot; pending moderation) |
| `POST /forms/<slug>/submit` | Submit a built-in form (form-encoded, CSRF cookie + honeypot) |
| `POST /mcp` | MCP JSON-RPC for AI agents (API key required) — [mcp-and-ai-agents.md](mcp-and-ai-agents.md) |

## Admin (session cookie + CSRF, HTML)

`/admin` dashboard · `/admin/login` · `/admin/logout` ·
`/admin/posts` (+`/new`, `/<id>/edit`, `/<id>/delete`,
`/<id>/revisions/<rev>/restore`) · `/admin/categories` · `/admin/tags` ·
`/admin/media` · `/admin/comments` (+approve/spam/delete) · `/admin/menus` ·
`/admin/types` · `/admin/themes` (+upload/activate) · `/admin/customizer` ·
`/admin/plugins` (+upload/activate/deactivate) · `/admin/forms`
(+edit/delete/submissions, `submissions.csv`) · `/admin/redirects` ·
`/admin/import` (+`/confirm`) · `/admin/backup` (+export/restore) ·
`/admin/users` · `/admin/settings` · `/admin/api-keys` (+revoke).
Role rules: see [content-model.md](content-model.md#users-and-roles).
