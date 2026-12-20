# Changelog

All notable changes to RustyWP. Format loosely follows
[Keep a Changelog](https://keepachangelog.com). Versions are early
(0.x): expect breaking changes, keep backups.

Install or update: `curl -fsSL https://rustywp.com/install.sh | sh`

## v0.20.0 — 2026-12-20

- Windows support: prebuilt `rustywp-windows-x86_64.exe` in releases,
  one-click self-update on Windows, Windows install docs.

## v0.19.0 — 2026-12-20

- One-click self-update in Admin → Updates: current vs latest GitHub
  release, "Update to latest" (admin + CSRF) downloads the official
  platform binary, verifies its published SHA-256 (mandatory), swaps
  atomically, keeps `rustywp.bak-<version>` for rollback, and asks you
  to restart — it never restarts itself. Dev builds, read-only install
  folders and releases without a checksum get manual instructions.

- Favicon: every install now shows the Rusty mascot in the browser tab.
  Embedded in the binary, served at `/favicon.ico` + `/favicon.png`, and
  linked from the built-in theme, admin and login pages.

## v0.18.1 — 2026-12-19

- Admin sidebar logo reads as one word, **RustyWP**.
- Built-in theme marquee strip runs full width, edge to edge.

## v0.18.0 — 2026-12-19

- Restore fix: restoring a backup no longer locks the admin out.
  Verified end to end on the downloaded release (227 tests).

## v0.17.0 — 2026-12-19

- Fresh install now seeds 6 sample posts with covers, an About page,
  categories/tags and a menu, so a new site looks alive on day one.
  Sample content is deletable and never re-seeds after deletion.
- Theme footer pinned to the page bottom (no stray band below it).

## v0.16.0 — 2026-12-19

- New design everywhere: animated homepage (rustywp.com), redesigned
  docs (docs.rustywp.com), built-in theme v2, polished admin backend.
- Self-hosted theme fonts (no Google Fonts on the public theme).
- Licence decided and added: AGPL-3.0 core, MIT plugin SDK/example
  plugins/skills/converter scaffolds. See LICENSING.md.
- WordPress vs RustyWP benchmark published on the homepage with full
  methodology and caveats (test WordPress had no OPcache/cache, so
  ratios are inflated vs production WordPress — direction is real).

## v0.15.0 — 2026-12-18

- Editor.js visual block editor (vendored, same-origin), with custom
  image/button/gallery/form/columns tools; stored format unchanged,
  client HTML never trusted.
- Lucide icons across the admin; emoji icons removed (🦀 stays).
- WP2Rust converter v1 (separate repo): WordPress backup/WXR/SQL in,
  converted RustyWP bundle + compatibility score report out. Known
  plugins map to native equivalents; unknown plugins get WASM
  scaffolds; Elementor/WooCommerce honestly labelled manual.
  Realistic test site: 77/100, restored and serving.

## v0.14.0 — 2026-12-18

- QA P1/P2 fixes: editor toolbar/inserter, category checkboxes, tag
  autocomplete, featured-image picker, customizer live preview, media
  grid search/alt text, posts search/status tabs/bulk actions, SMTP
  settings form, menu drag/nesting, plain-language errors, 404 search.

## v0.13.0 — 2026-12-18

- QA P0 fixes: category/tag archives, RSS feed, featured images,
  date/author/category on cards, first-run onboarding, grouped sidebar
  admin, actionable dashboard.

## v0.12.0 — 2026-12-17

- Password reset, TOTP 2FA, SMTP mailer, media thumbnails + gallery
  block, updates page, i18n (hreflang/language switcher), REST
  completeness. Honest limits: TOTP secret stored plain in DB, SMTP
  plain-text only, no auto self-update yet.

## v0.11.0 — 2026-12-17

- Plugin/theme registry: admin Registry page, CLI
  `rustywp registry list|install`, HTTPS-only fetch, SHA-256 verified
  before install, seed registry live at rustywp.com/registry.json.

## v0.10.0 — 2026-12-17

- First published release with prebuilt binaries (Linux/macOS,
  x86_64/aarch64) and the one-line installer.
- Basic block editor, REST write endpoints, CLI content commands.

## Before v0.10.0 (development, Dec 2026)

- Core CMS: posts/pages, users/roles, categories/tags, menus, media,
  comments, revisions, scheduled publishing, custom post types/fields.
- Themes with child themes and customizer; sandboxed WASM plugins
  with declared permissions; WordPress-style hooks and filters.
- WXR importer, built-in SEO, forms, backups/restore.
- MCP server + API keys for AI agents; developer docs and skills.
- Scale work: DB pool, WAL, HTTP caching, compression; CI + release
  workflows; Dockerfile and docker-compose.
- Free public migration scan and waitlist at rustywp.com.
