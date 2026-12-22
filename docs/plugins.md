# Plugins guide

Plugins are WebAssembly modules in a sandbox: no filesystem, no direct
network, no WASI. The only door to the site is one host function, gated by the
permissions declared in `plugin.toml` and shown to the admin before
activation. A crashing/looping plugin is killed by fuel/memory limits and
logged — it can never take the site down.

**Full SDK reference: [`core/docs/plugin-sdk.md`](../core/docs/plugin-sdk.md)**
(manifest, permissions table, hooks, host API, guest ABI, build steps).

The short version:

```toml
# plugin.toml
name = "Hello Rusty"
version = "0.1.0"
author = "You"
description = "What it does, in one line."
permissions = ["settings"]   # read_posts, write_posts, read_media,
                             # send_email, http_fetch, settings
hooks = ["page_render"]      # optional; omit for every hook
filters = ["the_title"]      # optional; declare to filter (empty = none)
priority = 10                # filter order, lower first (WP-style)
```

- Hooks: `post_published`, `comment_submitted` (no email in payload),
  `page_render` (return HTML to append; sanitized by core),
  `form_submitted`. Filters (WP-style, priority order): `the_content`,
  `the_title`, `excerpt`, `menu_items`. See [hooks.md](hooks.md).
- Scaffold one: `rustywp new plugin my-plugin` (working starter with a
  hook + filter). See [cli.md](cli.md).
- `write_posts` can only create **drafts** — a human publishes.
- Settings are namespaced per plugin; `http_fetch` is GET-only to an
  exact-host allowlist with private IPs refused (https not yet);
  `send_email` queues to an outbox; the built-in SMTP mailer sends it
  once SMTP is set up in Admin → Settings (plain text, one recipient,
  failed mail is not retried — see
  [account, mail, updates, languages](account-mail-updates-i18n.md)).
  Registry packages are not signed yet: installs rely on HTTPS plus a
  sha256 checksum, so only install from sources you trust.
- Install: zip `plugin.toml` + `plugin.wasm`, upload at **Admin → Plugins**,
  review permissions, activate. Plugins start inactive.
- Example: `core/examples/hello-rusty/` (Rust, `wasm32-unknown-unknown`).
  Avoid WASI targets — core provides no WASI imports, by design.
