---
name: rustywp-build-theme
description: Build a RustyWP theme (preferably a child theme) with WP-familiar template hierarchy, minijinja templates and safe context. Use when a user asks for a RustyWP theme, redesign, or converting a WordPress theme's look.
---

# Build a RustyWP theme 🦀

WordPress mapping: `single.php`→`templates/single.html`, `page.php`→`page.html`,
`archive.php`→`archive.html`, `search.php`→`search.html`, `404.php`→`404.html`,
`index.php`/`home.php`→`home.html`/`index.html`, child theme = `parent = "rusty"`
in `theme.toml`. No `functions.php` — logic belongs in a plugin.

## Steps

1. Scaffold: `rustywp new theme <slug> --json` (child of built-in Rusty,
   `single.html` + `page.html` included). Or hand-create the folder.
2. Read `docs/themes.md` for the exact template context (`site`, `menu`,
   `posts`/`post`, `comments`, `seo`, `breadcrumbs`). Never invent fields.
3. Override only what you change; child → parent → built-in fallback is
   per template, so a broken template falls back instead of breaking the site.
   Ship `page.html` if you restyle singles (built-in `page.html` otherwise wins).
4. Autoescaping is ON. Never `|safe` user data; `post.content` is already
   sanitized HTML. No JS files in theme zips yet; CSS in `style.css`,
   images/fonts in `assets/` (served at `/theme-assets/assets/…`).
5. Customizer values (title, tagline, accent, logo, footer) come via
   `site.*` — expose accent as a CSS variable, do not hardcode branding.

## QA (all must pass)

- Zip (`theme.toml style.css templates assets`) → human installs at
  Admin → Themes → activates; or drop folder into site `themes/`.
- Check home, single, page, archive, search, 404, CPT archive/single.
- Mobile + dark mode, keyboard focus visible, skip link present.
- A draft/scheduled entry stays invisible; menu, search, comments render;
  comment + form embeds still work on single pages.
- Titles with `<script>` in them render escaped, not executed.

## Hand back

Theme slug, files changed, install steps, QA results, and anything you
could not verify. Do not claim it is live until the human activates it.
