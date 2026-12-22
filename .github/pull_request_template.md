<!--
Thanks for helping Rusty 🦀
One chunk/feature per PR. Read CONTRIBUTING.md and AGENTS.md first.
Never commit secrets, API keys, a real database, uploads, or backup zips.
-->

## What changed

<!-- Short summary, and why. Link the issue it fixes, if any: Fixes #… -->

## How I tested it

- [ ] `cd core && cargo test` passes
- [ ] `cargo clippy --all-targets -- -D warnings` is clean
- [ ] New/changed behaviour has tests (happy path + edge cases)
- [ ] I tried it manually (describe what you clicked/ran):

## Security checklist

Tick what applies; delete the rest. See docs/security-model.md.

- [ ] Admin routes keep CSRF + role checks; authors cannot touch
      other people's content/media
- [ ] User data is sanitized on save and render; templates escape
      (no `|safe` on user data)
- [ ] Drafts/scheduled content cannot leak on any public surface
      (home, single, search, REST, sitemap, menus, MCP)
- [ ] SQL is parameterized; no DB lock held while rendering/firing hooks
- [ ] Uploads/imports/zips keep traversal, symlink, and size guards
- [ ] Plugin permissions are minimal and enforced; MCP keys stay
      scoped (read = published only, publish needs explicit confirm)

## Docs and honesty

- [ ] Docs updated in this PR (or no docs change needed — say why)
- [ ] Nothing is documented that does not exist yet; known limits are
      labelled honestly
- [ ] Breaking change? Called out here and in CHANGELOG.md if so:

## Screenshots (UI changes)

<!-- Before/after, if the admin, editor, or built-in theme changed. -->
