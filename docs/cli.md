# CLI 🦀

WordPress developers know WP-CLI. RustyWP's CLI is smaller: scaffolds
that work, dev mode, and `--json` output AI agents can parse. The same
binary serves the CMS — no subcommand means run the site.

```sh
rustywp                      # run the CMS (env vars configure it)
rustywp dev                  # dev defaults, http://127.0.0.1:8080
rustywp new site my-site     # site folder: themes/ plugins/ uploads/
rustywp new plugin my-plugin # WASM plugin starter (hooks + the_title filter)
rustywp new theme my-theme   # child theme of the built-in Rusty
rustywp version
rustywp help
```

Add `--json` to `new …` / `version` / `help` for machine-readable
output: `{ok, kind, name, path, files, next_steps}` on success,
`{ok:false, error}` with exit code 2 on failure.

Rules: names are slugs (lowercase, numbers, `-`, `_`, max 64) — they
become folder + plugin/theme slug. Scaffolding refuses a non-empty
existing folder and never overwrites. The plugin starter builds with
`cargo build --release --target wasm32-unknown-unknown`; the theme
starter activates as-is. Each scaffold's README has the exact next steps.

Install from the registry: `rustywp registry list|install <slug>`
(see [registry](registry.md)).

## status / doctor / backup

```sh
rustywp status --json    # counts, theme, pool size, active plugins
rustywp doctor --json    # DB integrity, WAL, dirs, themes/plugins, cookie
rustywp backup export site.zip
rustywp backup restore site.zip --force
```

All commands accept `--json`. Restore refuses without `--force`.
A backup zip is a secret: it holds every setting (including a plain-text
SMTP password saved in Settings), password hashes, comment author
emails and all form submissions. Restore is also lossy — featured
images, post language/translation group, menu nesting, media alt text
and thumbnails, 2FA and revisions do not come back, and API keys are
not in the zip. See
[security model](security-model.md) for the full list. Restore always
preserves the existing admin login (converter bundles carry placeholder
hashes, never your password); if no admin exists yet, restore creates one
and prints a one-time password.

## Content commands

WP-CLI-style daily jobs against the local DB/dirs (same env vars as the
server: `RUSTYWP_DB`, `RUSTYWP_THEMES`, `RUSTYWP_PLUGINS`, …):

```sh
rustywp post list [--kind post] [--status draft|publish] [--limit 20] [--json]
rustywp post create --title "Hello" [--content "<p>…</p>"] [--kind post]
                    [--status draft|publish] [--author username]
                    [--categories News,Rust] [--tags cms,wasm] [--json]
rustywp post publish <id|slug> [--json]
rustywp user list [--json]            # never prints password hashes
rustywp plugin list [--json]
rustywp plugin activate <slug>        # compile-checked, like Admin
rustywp plugin deactivate <slug>
rustywp theme list [--json]
rustywp theme activate <slug>         # invalid/missing themes refuse
rustywp cache clear [--json]          # see the note below: limited effect
```

`post create` is **draft by default** (publish is explicit), content is
sanitized, author defaults to the first admin.

`cache clear` is weaker than it looks, so do not rely on it. It bumps a
`cache_epoch` setting in the database, but a running server does not
read that value when it decides whether a cached page is still good, so
its in-memory page cache usually keeps serving the old page. Cached
pages expire on their own within about 30 seconds, and any write made
through the server (saving a post, a comment, a form submit) clears the
cache at once. If you changed the database directly and need the change
live now, restart the server.

## Registry

```sh
rustywp registry list [--type plugin|theme] [--search q] [--json]
rustywp registry install <slug> [--type plugin|theme] [--json]
rustywp registry list --registry ./registry.json
```

Downloads are HTTPS-only and sha256-verified; installed plugins start
inactive. See [registry](registry.md).
