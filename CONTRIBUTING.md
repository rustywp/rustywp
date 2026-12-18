# Contributing to RustyWP 🦀

Thanks for helping Rusty carry sites home. RustyWP is early (0.x), so
small, honest, well-tested changes beat big rewrites.

## Before you start

- Read [AGENTS.md](AGENTS.md) — repo conventions and the safety rules
  that must not break (CSRF + role checks, sanitization, the one
  visibility rule for drafts/scheduled content, parameterized SQL).
- Read [docs/security-model.md](docs/security-model.md) and, for core
  changes, [docs/core-spec.md](docs/core-spec.md). The core spec is
  frozen: spec changes need discussion in an issue first, not silent
  edits in a pull request.
- Check [ROADMAP.md](ROADMAP.md) and open issues so you do not build
  something already planned differently. For anything large, open an
  issue and agree the approach before writing code.

## Set up

Needs a Rust toolchain ([rustup.rs](https://rustup.rs)):

```sh
git clone https://github.com/rustywp/rustywp
cd rustywp/core
cargo run --release        # http://127.0.0.1:8080 · admin at /admin
```

First run seeds a site and one admin: `admin` plus a random
one-time password printed to the console once. There is no default
password. Set `RUSTYWP_ADMIN_USER` / `RUSTYWP_ADMIN_PASS` before
first run to choose your own. See [docs/install.md](docs/install.md)
and [docs/getting-started.md](docs/getting-started.md).

The migration scanner/converter lives in the separate
[WP2Rust repo](https://github.com/rustywp/wp2rust), not here.

## Making a change

- Keep core small. New capability belongs in a theme, a sandboxed WASM
  plugin, or the MCP layer unless the spec says core.
- Match existing module patterns. KISS/DRY; no new dependency without
  explaining why in the pull request.
- Every change ships with tests: happy path, edge cases, and abuse
  cases where relevant (XSS, SQL injection, role/CSRF matrix, draft
  leaks). Core tests live in `core/src/tests.rs` and alongside modules.
- Update the docs in the same change. Do not document endpoints or
  features that do not exist — partial means partial, labelled honestly.
- User-facing copy keeps Rusty's voice: short, warm, honest about
  limits. No corporate jargon, no fake hype.

## Checks that must pass

These mirror CI (`.github/workflows/ci.yml`):

```sh
cd core
cargo test
cargo clippy --all-targets -- -D warnings
```

CI also builds the example plugin first, because tests use it:

```sh
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown \
  --manifest-path core/examples/hello-rusty/Cargo.toml
cp core/examples/hello-rusty/target/wasm32-unknown-unknown/release/*.wasm \
  core/examples/hello-rusty/plugin.wasm
```

## Pull requests

- One chunk/feature per pull request, with a clear title and a short
  description of what changed, why, and how you tested it.
- Fill in the pull request template, including the security checklist
  for anything touching auth, admin routes, uploads, imports, plugins,
  or rendering user data.
- Note any breaking change and any docs/changelog update. Versions are
  0.x: breaking changes happen, but they must be called out, never
  slipped in.
- Never commit secrets, API keys, a real site's database, uploads, or
  backup zips (backups contain password hashes — treat them as secrets).

## Reporting bugs and ideas

Use the issue templates. A good bug report has: RustyWP version
(`rustywp version`), how you installed it, OS/architecture, exact steps
to reproduce, what you expected, what happened, and relevant logs with
secrets removed.

Security problems do **not** go in public issues — see
[SECURITY.md](SECURITY.md).

## Licence of contributions

By contributing, you agree your contribution is licensed under the same
terms as the part of the project you touched: AGPL-3.0 for the core,
MIT for the plugin SDK, example plugins, skills, and converter
scaffolds. See [LICENSING.md](LICENSING.md).

## Code of conduct

Be kind. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

---

Not affiliated with WordPress or Automattic.
