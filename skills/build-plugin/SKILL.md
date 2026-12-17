---
name: rustywp-build-plugin
description: Build a sandboxed WASM plugin for RustyWP with declared permissions, WP-style hooks and filters. Use when a user asks for a RustyWP plugin or to rebuild a WordPress plugin's behaviour.
---

# Build a RustyWP plugin 🦀

WordPress mapping: `add_action()`→hooks (`post_published`,
`comment_submitted`, `page_render`, `form_submitted`),
`add_filter('the_content',…)`→filters (`the_content`, `the_title`,
`excerpt`, `menu_items`) with `priority` (default 10, lower first).
Unlike WP, the plugin runs in a WASM sandbox: no filesystem, no network,
no WASI — only `rustywp.host_call`, gated by manifest permissions.

## Steps

1. Scaffold: `rustywp new plugin <slug> --json` — working starter
   (`page_render` greeting + `the_title` filter, no dependencies).
   Or copy `core/examples/hello-rusty/`.
2. Read `core/docs/plugin-sdk.md` + `docs/hooks.md` before coding.
3. `plugin.toml`: declare the **minimum** `permissions`, explicit
   `hooks`, explicit `filters` (filters are opt-in; empty = none),
   `priority` if ordering matters, `http_domains` iff `http_fetch`.
4. Guest ABI: export `memory`/`alloc`/`hook`, import only
   `rustywp.host_call`. Hooks get `{"hook":"…","payload":{…}}`; filters
   get `{"hook":"filter:the_title","payload":{"value":…,"context":…}}`
   and return JSON `{"value":…}` (same type) or `0` to decline.
5. Handle `{"ok":false,"error":"permission denied…"}` gracefully.
   Stay inside fuel 5M / memory 16 MB / 64 KB in-out per call.
6. Build: `rustup target add wasm32-unknown-unknown`, then
   `cargo build --release --target wasm32-unknown-unknown`, copy the
   `.wasm` to `plugin.wasm`, zip `plugin.toml plugin.wasm`.

## Safety rules

- `create_post` makes **drafts only**. `page_render`/`the_content`
  output is ammonia-sanitized; `the_title`/`excerpt` are escaped;
  `menu_items` URLs are re-validated. Do not fight the sanitizer.
- Never put secrets in the manifest or settings; settings are
  namespaced per plugin. Comment payloads never contain email.
- A crash/loop/bad filter output keeps the previous value and logs —
  design for it, do not rely on trapping.

## QA (all must pass)

- Human installs at Admin → Plugins, reviews permissions/filters, activates.
- Each declared hook/filter visibly fires; undeclared ones do not.
- Denied permission fails soft; plugin deactivated = site fully normal.
- Filter order vs another plugin at a different priority is correct.

## Hand back

Plugin slug, permissions + hooks + filters declared, build commands,
zip path, QA results. Never claim active until the human activates it.
