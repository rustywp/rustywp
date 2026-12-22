# Themes guide

A theme is a folder — templates only, no code execution:

```
my-theme/
  theme.toml          # manifest
  templates/*.html    # minijinja templates, autoescaping ON
  style.css           # served at /theme-assets/style.css
  assets/*            # served at /theme-assets/assets/*
```

Install by zipping the folder (or its contents) and uploading at
**Admin → Themes**, or drop the folder into the themes directory
(`RUSTYWP_THEMES`, default `themes/`). Admin activates; invalid themes are
listed with their error, never silently used.

Every install ships a favicon out of the box: the Rusty mascot is embedded
in the binary and served at `/favicon.ico` and `/favicon.png` (also the
admin/login icon). The built-in theme's header links to it; a custom theme
that forgets the `<link rel="icon">` still gets it, because browsers fetch
`/favicon.ico` by default.

## Manifest (`theme.toml`)

```toml
name = "My Theme"        # required, max 100 chars
version = "1.0.0"
author = "You"
description = "One line."
# parent = "rusty"       # child theme: override only what you ship
```

The folder name is the slug (lowercase letters/numbers/`-`/`_`). Slug
`rusty` is reserved by the built-in theme — make a child of it instead.

## Template hierarchy

Per template name, resolution is **child → parent → built-in Rusty theme**.
The built-in theme is embedded in the binary and is the final fallback for
every template, so a deleted/broken active theme never takes the site down.

| Page | Templates tried |
|---|---|
| Home | `home.html`, `index.html` |
| Post | `single.html`, `index.html` |
| Page | `page.html`, `single.html`, `index.html` |
| Custom type entry | `single-<kind>.html`, `single.html`, `index.html` |
| Custom type archive | `archive-<kind>.html`, `archive.html`, `index.html` |
| Category / tag archive | `archive-category.html` / `archive-tag.html`, `archive.html`, `index.html` |
| Search | `search.html`, `index.html` |
| Not found | `404.html`, `index.html` |

Partials via `{% include "header.html" %}`: `header`, `footer`, `post-card`,
`comments`, `breadcrumbs` ship with the built-in theme; override any of
them in a child theme. Note the hierarchy is per-name: the built-in
`page.html` beats a child's `single.html` for pages — ship `page.html` too
if you restyle singles.

## Template context

Always: `site` (`title`, `tagline`, `accent`, `logo`, `footer` — there
is no `site.url`), `menu` (list of `{label, url}`), `page_title`, plus
`seo` and `breadcrumbs`. On list pages `seo` describes the site
(title/tagline, canonical = Site URL + `/`, or `/` when Site URL is
blank, type `website`, image = logo) and `breadcrumbs` is empty except
on archives.
Lists (home/archive/search): `posts`, plus `query` (search) or
`archive_label` (archive, with `breadcrumbs` Home → archive label).
Single: `post`, `comments`, `comment_csrf`, `notice`, `seo`
(`title`, `description`, `canonical`, `type`, `image`), `breadcrumbs`
(list of `{label, url}`; the last item is the entry title with an empty
url), `page_lang`, and `translations` (list of
`{lang, url, path, current}` for the other language versions of this
entry; empty when it has no translation group).

`post` fields: `id`, `slug`, `title`, `url` (`/<slug>`), `kind`, `status`,
`categories`, `tags`, `excerpt`, `content` (sanitized HTML), `fields`
(list of `{key, value}`), `meta` (map), `featured_image`,
`comments_open`, `date` (`YYYY-MM-DD`), `author` (username),
`category_links` and `tag_links` (lists of `{name, url}`), `seo_title`,
`seo_description`. In `fields`, underscores in the key are shown as
spaces, so a field saved as `reading_time` appears with key
`reading time`; `meta` keeps the real key, so use
`post.meta.reading_time` when you need the value by name.
Private `_`-prefixed custom fields never reach templates. Comment author
email never reaches templates; a comment gives `author_name`,
`created_at`, `body` and `body_html`.

## Safety rules for theme authors

- Autoescaping is on; only core-sanitized HTML (post content, comment
  bodies) is marked safe. Do not add `|safe` to user data.
- Templates are logic-only (minijinja): no filesystem, no code execution,
  fuel + recursion limits — a hostile template cannot hang the server.
- Zip install rejects zip-slip/symlink/script entries and oversize files;
  no JavaScript files in theme zips yet. (A theme folder an admin placed
  on disk may serve `assets/*.js` — server access is already trust, as
  with WordPress themes. The built-in Rusty theme ships its own
  `assets/theme.js` motion script plus self-hosted Baloo 2 / Nunito
  woff2 subsets, embedded in the binary and inherited by child themes
  that ship no `assets/` of their own — no CDN, fonts included.)
- Customizer (title/tagline/accent hex/logo/footer) is admin-controlled and
  re-validated at render; expose it via CSS variables like the built-in
  theme does.
