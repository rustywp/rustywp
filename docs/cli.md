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

Not yet (honest): no `rustywp plugin install`, no DB/content commands —
use Admin, MCP, or REST today. Content commands are spec'd for later.

## status / doctor / backup (chunk 8)

```sh
rustywp status --json    # counts, theme, pool size, active plugins
rustywp doctor --json    # DB integrity, WAL, dirs, themes/plugins, cookie
rustywp backup export site.zip
rustywp backup restore site.zip --force
```

All commands accept `--json`. Restore refuses without `--force`.
Backup zips contain password hashes — keep them secret.
