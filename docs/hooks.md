# Hooks & filters reference

WordPress-familiar: **actions** (hooks) react to events, **filters**
transform a value. Both run in your WASM plugin; declare them in
`plugin.toml`. Errors are isolated and logged in **Admin → Plugins** —
a crashing plugin never breaks a request or a page.

## Actions (hooks)

Plugins receive `{"hook": "...", "payload": {...}}` as JSON. Declare
`hooks = [...]` to receive only some; omit it to receive all. Return
`0` for no output, or write UTF-8 into the output buffer and return its
length (64 KB cap; `page_render` HTML is ammonia-sanitized).

| Hook | When | Payload |
|---|---|---|
| `post_published` | an entry becomes visible through the post form, REST, MCP publish, or `rustywp post create/publish`; not drafts, scheduled entries, or edits while already live. Bulk publish in Admin and restoring a revision do **not** fire it (see below) | `post{id,slug,title,kind}` |
| `comment_submitted` | a comment is stored (pending moderation) | `comment{id,author_name,body,status}`, `post{id,slug,title}` — **no email** |
| `page_render` | a single entry page is rendered | `post{id,slug,title,kind}` — return HTML to append |
| `form_submitted` | a built-in form submission is stored | `form{slug,name}`, `fields{...}` — includes an email field's value if the form asks for one |

Two ways an entry can go live without firing `post_published` today:
**bulk publish** on the Admin posts list, and **restoring a revision**
that was published. If a plugin must see every publish, do not use those
two, or publish the entry again through the post form / CLI afterwards —
`rustywp post publish <id|slug>` fires the hook even for an entry that
is already live, so it can also fire it twice for the same entry. Plan
for that: make the hook handler safe to run more than once.

## Filters

Declare them explicitly — unlike hooks, empty means **none**:

```toml
filters = ["the_content", "the_title"]
priority = 10   # optional, default 10, lower runs first (WP-style)
```

Your `hook` export receives
`{"hook":"filter:the_title","payload":{"value":…,"context":{…}}}` and
returns JSON `{"value":…}` with the **same type** (a bare JSON value of
the same type also works), or `0` to decline. Plugins run in priority
order (slug breaks ties), each seeing the previous plugin's value.
Crash, timeout, bad JSON or wrong type keeps the previous value.

| Filter | Value | Where | Safety after filtering |
|---|---|---|---|
| `the_content` | HTML string | single entry pages | ammonia-sanitized again; `[form slug]` embeds still expand |
| `the_title` | plain-text string | single pages + list cards | autoescaped, capped at 500 chars on singles |
| `excerpt` | plain-text string | list cards (home/archive/search) | autoescaped |
| `menu_items` | `[{label,url}, …]` | primary menu, every page | each item re-validated (label ≤200 chars, URL scheme allowlist, max 50 items); bad items dropped |

Context: `the_*`/`excerpt` get `context.post{id,slug,kind}`;
`menu_items` gets `{}`. Filters apply to rendered pages/lists/menu —
not to REST, MCP, admin, sitemap or feeds (honest scope today).

Host methods a plugin can call back (`rustywp.host_call`) are documented
in the [plugin SDK](../core/docs/plugin-sdk.md): `log` (free),
`get_posts`, `create_post` (draft only), `list_media`,
`get_setting`/`set_setting` (own namespace), `send_email` (outbox),
`http_fetch` (allowlisted GET). Each is gated by the matching manifest
permission; a denied call returns
`{"ok":false,"error":"permission denied: ..."}` instead of trapping.
