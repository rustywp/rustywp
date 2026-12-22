# RustyWP Plugin SDK 🦀

Licence: MIT — see `LICENSE-MIT` in the repo root. Copyright (c) 2026 RustyWP contributors.

Plugins are WebAssembly modules that run in a sandbox: **no filesystem, no
network, no WASI**. The only door to the site is one host function,
`rustywp.host_call`, and every method behind it is gated by the permissions
you declare in your manifest. Admins see those permissions before activating
you. A crashing or looping plugin is killed by fuel/memory limits and logged
— it can never take the site down.

## Package layout

```
my-plugin/
  plugin.toml     # manifest
  plugin.wasm     # compiled module
  README.md       # optional
```

Install by zipping the folder (or its contents) and uploading at
**Admin → Plugins**, or by dropping the folder into the plugins directory
(`RUSTYWP_PLUGINS`, default `plugins/`). Plugins start **inactive**.

## Manifest (`plugin.toml`)

```toml
name = "Hello Rusty"
slug = "hello-rusty"          # optional; must match the folder name
version = "0.1.0"
author = "You"
description = "What it does, in one line."
permissions = ["settings"]    # see table below; omit for none
hooks = ["page_render"]       # optional; omit to receive every hook
filters = ["the_title"]       # optional; declare to filter (empty = none)
priority = 10                 # filter order, lower first (WP-style)
# http_domains = ["api.example.com"]  # required iff http_fetch
```

### Permissions

| Permission    | Unlocks host methods                          |
|---------------|------------------------------------------------|
| `read_posts`  | `get_posts` (published only)                   |
| `write_posts` | `create_post` (**always a draft** — a human publishes) |
| `read_media`  | `list_media`                                   |
| `send_email`  | `send_email` (queued to the outbox)            |
| `http_fetch`  | `http_fetch` to `http_domains` only (GET, http; https not yet) |
| `settings`    | `get_setting` / `set_setting` in your own namespace |

`log` needs no permission. Calling a method without its permission returns
`{"ok":false,"error":"permission denied: ..."}` — it does not trap.

## Hooks

Your `hook` export receives `{"hook": "...", "payload": {...}}` as JSON.

| Hook                | When                                   | Payload |
|---------------------|----------------------------------------|---------|
| `post_published`    | a post/page/CPT entry becomes visible  | `post{id,slug,title,kind}` |
| `comment_submitted` | a comment is stored (pending)          | `comment{id,author_name,body,status}`, `post{...}` (no email — privacy) |
| `page_render`       | a single post/page is rendered         | `post{id,slug,title,kind}` — return HTML to append (sanitized by core) |
| `form_submitted`    | a form submission is stored            | `form{slug,name}`, `fields{...}` |

Return `0` for no output, or write UTF-8 (HTML for `page_render`) into the
output buffer and return its length. Negative = error. Output is capped at
64 KB and HTML is ammonia-sanitized: scripts and event handlers are stripped.

## Filters (WP-style)

Declare `filters = [...]` in the manifest (opt-in; empty = none) and an
optional `priority` (default 10, lower runs first, slug breaks ties).
Your `hook` export receives
`{"hook":"filter:the_title","payload":{"value":…,"context":{…}}}` and
returns JSON `{"value":…}` of the same type, or `0` to decline. Each
plugin sees the previous plugin's value; crash/timeout/bad JSON/wrong
type keeps the previous value and logs — filters never break a page.

| Filter | Value | Safety after filtering |
|---|---|---|
| `the_content` | HTML string (single pages) | ammonia-sanitized again |
| `the_title` | plain text (singles + list cards) | autoescaped |
| `excerpt` | plain text (list cards) | autoescaped |
| `menu_items` | `[{label,url},…]` (primary menu) | items re-validated, bad ones dropped |

Scaffold a working plugin with `rustywp new plugin <slug>`.

## Host API (`rustywp.host_call`)

Request: `{"method": "...", "params": {...}}`
Response: `{"ok": true, "result": {...}}` or `{"ok": false, "error": "..."}`

| Method | Params | Result |
|--------|--------|--------|
| `log` | `message` | `{logged}` |
| `get_posts` | `limit` (1–20) | `{posts:[{id,slug,title,kind,url}]}` |
| `create_post` | `title`, `content` (HTML, sanitized) | `{id,slug,status:"draft"}` |
| `list_media` | — | `{media:[{url,name,mime,size}]}` (latest 50) |
| `get_setting` | `key` `[a-z0-9_-]{1,64}` | `{key,value}` (null if unset) |
| `set_setting` | `key`, `value` (≤4 KB) | `{key,saved}` |
| `send_email` | `to`, `subject`, `body` | `{queued,id}` |
| `http_fetch` | `url` (http, allowlisted host) | `{status,body}` |

Settings are namespaced per plugin by core — you cannot read core settings
or another plugin's, whatever key you ask for.

## Guest ABI

Your module must export:

- `memory`
- `alloc(len: i32) -> i32` — allocate `len` bytes, return pointer
- `hook(ptr: i32, len: i32, out_ptr: i32, out_cap: i32) -> i32`

and may import only:

- `rustywp.host_call(ptr, len, out_ptr, out_cap) -> i32` — returns bytes
  written, or `-(bytes needed)` if your buffer was too small.

Any other import (including WASI) is rejected at install time.
Limits: 16 MB memory, 5,000,000 fuel per hook call, 64 KB in/out.

## Build the example (Rust)

```sh
rustup target add wasm32-unknown-unknown
cd examples/hello-rusty
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/hello_rusty.wasm plugin.wasm
zip -r hello-rusty.zip plugin.toml plugin.wasm
# upload at Admin → Plugins, review permissions, Activate
```

Any language that compiles to a plain Wasm core module works (Rust, Go with
TinyGo, AssemblyScript, C). Avoid WASI targets (`wasm32-wasip1`) — core
provides no WASI imports, by design.

## Security model, honestly

- Sandbox: wasmtime, fuel + memory caps, one gated host import.
- Permissions are declared, shown to the admin, and enforced per call.
- `create_post` can only make drafts. `page_render` HTML is sanitized.
- `http_fetch` is GET-only, exact-host allowlist, private/loopback IPs
  refused, no redirects. https is not supported yet.
- `send_email` queues to an outbox table. The built-in SMTP mailer
  drains it (Admin → Settings, or `RUSTYWP_SMTP_*` env vars); with no
  SMTP configured the mail stays queued. Plain text, one recipient, and
  a failed message is not retried.
- The registry is shipped (Admin → Registry / `rustywp registry
  install`): zips install over HTTPS after a sha256 check, but packages
  are **not signed yet**, so that checksum is the only gate. Updating an
  installed plugin means removing its old folder first; the installer
  will not overwrite it.
- Not yet: signed packages, per-plugin rate limits.
