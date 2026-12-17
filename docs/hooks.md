# Hooks reference

Plugins receive hooks as JSON: `{"hook": "...", "payload": {...}}`.
Declare `hooks = [...]` in `plugin.toml` to receive only some; omit it to
receive all. Return `0` for no output, or write UTF-8 into the output
buffer and return its length (64 KB cap; `page_render` HTML is
ammonia-sanitized). Errors are isolated and logged in **Admin → Plugins**.

| Hook | When | Payload |
|---|---|---|
| `post_published` | an entry becomes visible (create/update to published-and-due; not drafts, scheduled, or edits while already live) | `post{id,slug,title,kind}` |
| `comment_submitted` | a comment is stored (pending moderation) | `comment{id,author_name,body,status}`, `post{id,slug,title}` — **no email** |
| `page_render` | a single entry page is rendered | `post{id,slug,title,kind}` — return HTML to append |
| `form_submitted` | a built-in form submission is stored | `form{slug,name}`, `fields{...}` — includes an email field's value if the form asks for one |

Host methods a plugin can call back (`rustywp.host_call`) are documented in
the [plugin SDK](../core/docs/plugin-sdk.md): `log` (free), `get_posts`,
`create_post` (draft only), `list_media`, `get_setting`/`set_setting`
(own namespace), `send_email` (outbox), `http_fetch` (allowlisted GET).
Each is gated by the matching manifest permission; a denied call returns
`{"ok":false,"error":"permission denied: ..."}` instead of trapping.
