# RustyWP 🦀

<p align="center">
  <img src="https://rustywp.com/rusty-holding.webp" alt="Rusty, the plush crab, holding a website" width="220">
</p>

<p align="center">
  <a href="https://github.com/rustywp/rustywp/actions/workflows/ci.yml"><img src="https://github.com/rustywp/rustywp/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/rustywp/rustywp/releases"><img src="https://img.shields.io/github/v/release/rustywp/rustywp?label=release" alt="Latest release"></a>
  <a href="LICENSING.md"><img src="https://img.shields.io/badge/licence-AGPL--3.0%20core%20%2F%20MIT%20SDK-blue" alt="Licence: AGPL-3.0 core, MIT plugin SDK"></a>
  <a href="https://docs.rustywp.com"><img src="https://img.shields.io/badge/docs-docs.rustywp.com-orange" alt="Documentation"></a>
</p>

Hi, I'm Rusty. I carry your WordPress site home.

**Your WordPress site, rebuilt in Rust.**
Bring your WordPress site. Keep your site. Lose PHP.

Paste/upload a WordPress site → get a working Rust preview, a migration
score out of 100, plugin-by-plugin honesty, and a rollback if Rusty drops
something. Partial means partial. Rusty never lies about your score.

> Your site has 47 plugins. I counted twice. I'm still scared.

## Status

Early. Very early. Versions are 0.x: expect breaking changes, keep
backups. WooCommerce? Not yet — Rusty is brave, not stupid.

| Area | Today |
|---|---|
| CMS | ✅ Single binary, SQLite: posts/pages/custom types, categories/tags, menus, media, comments, revisions, scheduled publishing |
| Editor | ✅ Visual block editor (Editor.js) with image/button/gallery/form/columns tools |
| Themes | ✅ Template themes + child themes + customizer; built-in Rusty theme embedded in the binary |
| Plugins | ✅ Sandboxed WASM plugins, declared permissions, WordPress-style hooks and filters — no PHP, no filesystem or direct network access (optional host-mediated `http_fetch`, see limits below) |
| Built-ins | ✅ SEO (sitemap, canonical, Open Graph), redirects, forms, backups/restore, WXR import |
| Accounts | ✅ Roles (admin/editor/author), password reset, TOTP 2FA, SMTP mail |
| API + AI agents | ✅ WordPress-shaped REST API; MCP server with scoped API keys (read = published only, publish needs explicit confirm) |
| CLI | ✅ `rustywp new site\|plugin\|theme`, content commands, registry, `--json` for agents |
| Registry | ✅ Plugin/theme registry, HTTPS-only, SHA-256 verified before install |
| Migration | ✅ Free scan at [rustywp.com](https://rustywp.com); WP2Rust converter (separate repo): WordPress backup/WXR/SQL in, converted bundle + score report out |
| Elementor / WooCommerce | ⚠️ Honestly labelled **manual** for now — see [ROADMAP.md](ROADMAP.md) |
| PostgreSQL / multisite | ❌ Not yet — SQLite, one site per install today |

Known honest limits: TOTP secrets and SMTP passwords are not yet
encrypted at rest; plugin `http_fetch` is GET-only with an exact-host
allowlist (https not yet); registry packages are checksum-verified but
not signed; self-update is one-click in Admin → Updates but never automatic, and you restart the process yourself. Full list:
[docs/security-model.md](docs/security-model.md).

## Install

Prebuilt binaries are published on GitHub Releases: Linux/macOS
(x86_64/aarch64) and Windows (x86_64, `rustywp-windows-x86_64.exe`).
On Linux/macOS the installer downloads the matching binary and verifies
its SHA-256 checksum. Read it before piping it into a shell — it is
short on purpose. On Windows, download the `.exe` from the
[latest release](https://github.com/rustywp/rustywp/releases/latest),
put it in a folder of its own, and run it from PowerShell or Command
Prompt (`docs/install.md` has the step-by-step, including the
SmartScreen warning for unsigned binaries).

```sh
curl -fsSL https://rustywp.com/install.sh | sh
rustywp            # serves http://127.0.0.1:8080
# browser: http://127.0.0.1:8080/admin
```

First login is `admin` with a random one-time password printed to the server console on first run (shown once — log in and change it).
There is no default password. To choose your own, set the admin
before first run:

```sh
RUSTYWP_ADMIN_USER=you RUSTYWP_ADMIN_PASS='a-long-password' rustywp
```

Build from source instead (needs a Rust toolchain,
[rustup.rs](https://rustup.rs)):

```sh
git clone https://github.com/rustywp/rustywp
cd rustywp/core
cargo run --release        # http://127.0.0.1:8080 · admin at /admin
```

Or Docker (no official image published yet; build from the included
[Dockerfile](Dockerfile)):

```sh
docker compose up --build  # http://127.0.0.1:8080 · first-run password in `docker compose logs`
```

Full guide: [docs/install.md](docs/install.md) ·
[docs/getting-started.md](docs/getting-started.md)

## Try the scanner

Score a WordPress site before you switch with the free public scan at
https://rustywp.com — or run the scanner/converter locally from the
separate [WP2Rust repo](https://github.com/rustywp/wp2rust) (static
analysis only — it never executes PHP from the scanned site).

## Docs

- 🌐 Website: https://rustywp.com — free migration scan + waitlist
- 📚 Docs: https://docs.rustywp.com
- [For WordPress developers](docs/wordpress-developers.md) — WP concept → RustyWP map
- [Themes](docs/themes.md) · [Plugins](docs/plugins.md) · [Plugin SDK](core/docs/plugin-sdk.md)
- [REST API](docs/rest-api.md) · [MCP + AI agents](docs/mcp-and-ai-agents.md) · [CLI](docs/cli.md)
- [Migration from WordPress](docs/migration-from-wordpress.md) · [Deployment](docs/deployment.md)
- [AGENTS.md](AGENTS.md) — conventions for AI agents (and humans) building on RustyWP
- [llms.txt](llms.txt) — doc index for language models

## Project

- [ROADMAP.md](ROADMAP.md) — what's next, validation first
- [CHANGELOG.md](CHANGELOG.md) — what shipped, release by release
- [CONTRIBUTING.md](CONTRIBUTING.md) — how to help, checks that must pass
- [SECURITY.md](SECURITY.md) — report vulnerabilities privately, never in a public issue
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — be kind

## Brand

Meet Rusty, the plush crab. Voice, colours and rules: `docs/BRAND.md`.

## Licence

Core is **AGPL-3.0**; the plugin SDK, example plugins, skills, and
converter scaffolds are **MIT**, so anyone can build and sell plugins
without copyleft obligations. See
[LICENSING.md](LICENSING.md), [LICENSE](LICENSE) (AGPL-3.0 core) and
[LICENSE-MIT](LICENSE-MIT) (plugin SDK/examples/skills).
Third-party components: [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md).

---

Not affiliated with WordPress or Automattic.
