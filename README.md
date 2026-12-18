# RustyWP 🦀

Hi, I'm Rusty. I carry your WordPress site home.

**Your WordPress site, rebuilt in Rust.**
Bring your WordPress site. Keep your site. Lose PHP.

## What is this?

Paste/upload a WordPress site → get a working Rust preview, a migration
score out of 100, plugin-by-plugin honesty, and a rollback if Rusty drops
something. Partial means partial. Rusty never lies about your score.

> Your site has 47 plugins. I counted twice. I'm still scared.

## Status

Early. Very early. WooCommerce? Not yet — Rusty is brave, not stupid.

Working today: single-binary CMS (posts/pages, visual block editor,
themes, sandboxed WASM plugins, forms, SEO, MCP server for AI agents),
the WP2Rust converter (WordPress backup in, converted site + score
report out), and a free migration scan at https://rustywp.com.
Elementor/WooCommerce conversion is honestly labelled manual for now.

Install: `curl -fsSL https://rustywp.com/install.sh | sh`, then run
`rustywp` and open http://127.0.0.1:8080/admin
Docs: https://docs.rustywp.com

- [ROADMAP.md](ROADMAP.md) — what's next, validation first
- [CHANGELOG.md](CHANGELOG.md) — what shipped, release by release
- [LICENSING.md](LICENSING.md) — AGPL-3.0 core, MIT plugin SDK

## Try the scanner

```bash
python3 scanner/rustywp_scanner.py <site-dir> --out <report-dir>
```

## Brand

Meet Rusty, the plush crab. Voice, colours and rules: `docs/BRAND.md`.
Website: https://rustywp.com

---
Not affiliated with WordPress or Automattic.
