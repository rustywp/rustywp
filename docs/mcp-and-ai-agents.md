# MCP + AI agents

RustyWP speaks MCP (Model Context Protocol) so AI agents can read the site
and draft content — safely. Publishing needs write scope **and** an
explicit `confirm=true` that only a human instruction should produce.

## Connect

1. Admin → **API Keys** → create a key (name it after the agent/tool).
   - **Read** scope: content/themes/plugins/menus/site info (published
     content only; form-submission emails redacted).
   - **Write** scope: read + create/update own drafts, publish own draft
     with `confirm=true`, unredacted form submissions.
2. Copy the key — shown once, stored hashed, revocable any time.
3. Point your MCP client at `POST /mcp` with header
   `Authorization: Bearer rwp_…` (`X-API-Key: rwp_…` also works).

Transport is streamable-HTTP style request/response JSON-RPC 2.0
(`initialize`, `ping`, `tools/list`, `tools/call`); no SSE/`GET` stream.
No anonymous access: missing/bad/revoked key → `401`. Rate limit:
60 calls/minute per key → `429`. Every call is audit-logged
(**Admin → API Keys → Recent MCP activity**, latest 10k kept).

## Tools

| Tool | Scope | Args | Returns |
|---|---|---|---|
| `list_posts` | read | `kind?`, `limit?` (1–50) | visible entries, no content body |
| `get_post` | read | `slug` or `id` | one visible entry with sanitized content; drafts/scheduled/missing all read as "not found" |
| `search` | read | `query`, `limit?` | visible matches |
| `list_media` | read | `limit?` | media files newest first |
| `site_info` | read | — | title, tagline, URL, types, visible count, version |
| `create_draft` | write | `title`, `content?`, `kind?`, `categories?[]`, `tags?[]` | `{id, slug, status:"draft"}` |
| `list_themes` | read | — | installed themes, active flag, validity errors |
| `list_plugins` | read | — | installed plugins, permissions/hooks/filters/priority |
| `list_menus` | read | — | menus + items; draft-linked items expose no slug/title |
| `form_submissions` | read | `form?` (slug), `limit?` | submissions newest first; **emails redacted unless write scope** |
| `update_draft` | write | `id`, `title?`, `content?`, `categories?[]`, `tags?[]` | own drafts only; revision saved; stays draft |
| `publish_post` | write | `id`, `confirm` (must be `true`) | publishes own draft, fires `post_published` |

Tool results come back as MCP `content` (JSON text) plus
`structuredContent`. Tool errors return `isError: true`; protocol errors
(unknown method/tool, scope denied) are JSON-RPC errors.

Example:

```sh
curl -s https://your-site.example/mcp \
  -H "Authorization: Bearer rwp_…" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call",
       "params":{"name":"create_draft",
                 "arguments":{"title":"Hello from my agent",
                              "content":"<p>Draft body</p>"}}}'
```

## Safety model

- Read tools only ever see publicly visible content; private
  (`_`-prefixed) custom fields are stripped.
- `create_draft` cannot publish or schedule. `update_draft` and
  `publish_post` touch only drafts created by the key's creator —
  published posts and other authors' drafts read as "not found".
- `publish_post` without boolean `confirm=true` is refused and changes
  nothing. Agents must only set it on explicit human instruction.
- Form-submission emails are redacted for read keys (field name or
  email-looking value); write keys see real values — scope accordingly.
- Content HTML is sanitized exactly like admin-authored content.
- Keys are scoped, hashed at rest, rate-limited, audit-logged, revocable.
- Treat keys like passwords: agent secret config, never git. Use read
  scope unless the agent genuinely needs to draft.

Building plugins/themes with an agent? Start from `AGENTS.md`,
`SKILL.md` and the `skills/` pack in the repo root.
