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

Working today:
- **WP2Rust scanner** (`scanner/`) — checks a WordPress site and reports
  what migrates easily, what needs review, and what is manual.
  It assesses only; it does not convert yet.

Planned: importer, core CMS preview, theme conversion, WASM plugin SDK,
AI converter with parity tests, deploy + rollback. See `docs/mvp-build-spec.md`.

## Try the scanner

```bash
python3 scanner/rustywp_scanner.py <site-dir> --out <report-dir>
```

## Brand

Meet Rusty, the plush crab. Voice, colours and rules: `docs/BRAND.md`.
Website: https://rustywp.com

---
Not affiliated with WordPress or Automattic.
