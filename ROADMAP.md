# RustyWP Roadmap 🦀

Hi, I'm Rusty. This is where I'm carrying your site next — in order,
honestly. Partial means partial, and dates are intentions, not promises.

## Now: validation first

Before building more, we need real users telling us what hurts.
Current phase: directory listings, community feedback, free migration
scans, and watching which plugins real sites actually use. Feature
order below can change based on that feedback.

## Next, in priority order

1. **PostgreSQL support** — today RustyWP runs on SQLite (great for one
   server). PostgreSQL unlocks multiple servers, heavier traffic, and
   agency hosting.
2. **Elementor converter** — most WordPress sites use a page builder.
   Converting common Elementor widgets is what makes a 92+ migration
   score real for those sites. Until then Elementor is labelled manual.
3. **WooCommerce basics** — products, cart, checkout. Without this,
   shop sites cannot move. Until then WooCommerce is labelled manual.
4. **Multisite** — one install, many sites. Agencies need this.
5. **Automatic self-update** — today updating is one click in
   Admin → Updates (checksum-verified, previous binary kept as
   `rustywp.bak-<version>` for rollback), but it is never automatic and
   you restart the process yourself. Scheduled/background updates, if
   ever, need an opt-in and a safe restart story first.
6. **Registry signatures and ratings** — signed plugin/theme packages,
   verified before install, plus community ratings for trust.
7. **Secrets encryption** — 2FA secrets and SMTP passwords are stored
   plain in the database today (documented honestly). Encrypt at rest.
8. **Columns block visual editing** — columns currently edit as raw
   block JSON inside the visual editor.
9. **Menu dropdowns and archive pagination** — frontend polish gaps
   found in QA.
10. **Published Docker image** — a Dockerfile exists; a maintained,
    versioned image makes one-command deploys real.

## Later / exploring

- AI-assisted plugin conversion beyond deterministic scaffolds, with
  parity tests against the original PHP.
- Membership/LMS equivalents.
- SSO/SAML for teams.
- Hosted RustyWP (paid) — only after validation proves demand.

## Not planned

- Running PHP plugins or themes natively. Plugins are sandboxed
  WebAssembly with declared permissions; that is the point.
- Claiming to be WordPress. RustyWP is WordPress-familiar, not
  affiliated with WordPress or Automattic.

## Done recently

See [CHANGELOG.md](CHANGELOG.md). Highlights: single-binary CMS with
visual block editor, WASM plugins, themes, forms, SEO, MCP server for
AI agents, WP2Rust converter, free migration scan at
https://rustywp.com, docs at https://docs.rustywp.com.

Licence: AGPL-3.0 core, MIT plugin SDK — see [LICENSING.md](LICENSING.md).
