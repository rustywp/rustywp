# For WordPress developers 🦀

RustyWP keeps the concepts you know and drops the parts that hurt.
Same mental model, safer machinery. Not affiliated with WordPress or
Automattic; your PHP code does not run here — you rebuild it, usually
smaller.

## Concept map

| WordPress | RustyWP | Honest difference |
|---|---|---|
| `add_action('publish_post', …)` | `post_published` hook in a WASM plugin | JSON payload, sandboxed, declare it in `plugin.toml` |
| `add_filter('the_content', …)` | `the_content` filter (+ `the_title`, `excerpt`, `menu_items`), `priority` in manifest | Value in → JSON value out, priority order; content re-sanitized, titles escaped, menu URLs re-validated. `page_render` hook still appends HTML |
| Other actions/filters | `comment_submitted`, `form_submitted` + 4 filters | 4 hooks + 4 filters today — see [hooks.md](hooks.md); more via RFC |
| Plugin = PHP folder, full server access | Plugin = `plugin.toml` + `plugin.wasm`, declared permissions | No filesystem/network/WASI; crash or loop = killed + logged, site stays up |
| `register_post_type()` | Custom post types in Admin → Types | Same idea: own archive `/type/{slug}`, own REST collection |
| Custom fields / post meta | Custom fields (`key=value`, `_key` = private) | Private keys never reach public pages or REST |
| Theme hierarchy (`single.php`, `page.php`…) | `single.html`, `page.html`, `archive.html`, `search.html`, `404.html`, `home.html` | minijinja templates, autoescaping on; child → parent → built-in fallback per template |
| Child themes | `parent = "rusty"` in `theme.toml` | Override only what you change |
| `functions.php` | Nothing — by design | Logic belongs in a plugin, presentation in the theme |
| Shortcodes `[contact-form]` | `[form slug]` built-in embed | One built-in embed today; no general shortcode API yet |
| `wp-json/wp/v2/posts` | Same paths: `/wp-json/wp/v2/posts`, `/pages`, `/{type}` | Read collections + single; write POST/PUT/PATCH/DELETE with API key (write scope), draft by default, WP-shaped errors |
| Options API (`get_option`) | Settings + per-plugin namespaced settings | Plugins cannot read each other's or core's settings |
| Transients / object cache | Not yet | Single binary + SQLite is fast; cache layer is on the spec, not shipped |
| `wp_remote_get()` | `http_fetch` host call | GET-only, exact-host allowlist in manifest, private IPs refused, https not yet |
| `wp_mail()` | `send_email` host call | Queues to an outbox; the built-in SMTP mailer drains it (Admin → Settings, or env vars). Plain text, one recipient, failed mail is not retried |
| Roles & capabilities | admin / editor / author + ownership rules | Fewer roles, enforced on every route |
| Media library | Media library, extension allowlist, safe filenames | WebP uploads allowed; raster images get a max-400px JPEG thumbnail and recorded dimensions. No image editing/cropping UI, no other resized sizes |
| Menus, widgets | Menus yes; widgets no | One level of nesting can be saved in Admin, but the public menu renders flat — children show as normal items, no dropdowns. Use theme templates + customizer instead of widgets |
| Revisions, scheduling | Both built in | Scheduled posts invisible everywhere until due |
| Comments + moderation | Built in, pending by default | Honeypot + rate limit; email never public |
| SEO plugins (Yoast/RankMath) | SEO built in; Yoast/RankMath meta imported from WXR | Meta/OG/Twitter, sitemap, robots, redirects, breadcrumbs |
| Form plugins (CF7 etc.) | Forms built in | Fields, inbox, CSV export, `form_submitted` hook |
| Backup plugins | Backup export/restore built in | Content + media zip; themes/plugins folders not included. The zip holds secrets (settings incl. plain-text SMTP password, password hashes, form submissions) and restore is lossy — see [security model](security-model.md) |
| `wp-config.php` | Environment variables | `RUSTYWP_ADMIN_USER/PASS`, `PORT`, `RUSTYWP_DB`… see [deployment.md](deployment.md) |
| WP-CLI | `rustywp new …`, `post list/create/publish`, `user list`, `plugin/theme list/activate`, `cache clear` | Scaffolds + content commands + `--json` for agents. See [cli.md](cli.md) |
| Gutenberg block editor | Block editor in the post form | Paragraph/heading/image/list/quote/code/button/columns/form/gallery/table/delimiter blocks, stored as JSON, HTML cached; raw-HTML fallback; existing posts open as paragraphs |
| Multisite | Not yet | One binary = one site; run several binaries. See docs/account-mail-updates-i18n.md |
| WooCommerce / Elementor | Not supported | Honest no. Converter labels these manual today |

## How a plugin differs, concretely

WordPress: drop PHP in `wp-content/plugins`, it runs with full access.
RustyWP: compile to WebAssembly, declare minimum permissions, admin
reviews them before activation:

```toml
name = "Hello Rusty"
version = "0.1.0"
permissions = ["settings"]        # read_posts, write_posts, read_media,
                                  # send_email, http_fetch, settings
hooks = ["page_render"]
filters = ["the_title"]   # the_content, the_title, excerpt, menu_items
priority = 10             # lower runs first, like WP
```

`write_posts` can only create **drafts** — a human publishes, always.
Full reference: [plugins.md](plugins.md) and the
[plugin SDK](../core/docs/plugin-sdk.md). Start from
`core/examples/hello-rusty/`.

## How a theme differs, concretely

No PHP in templates. `templates/single.html` with documented context
(`site`, `menu`, `post`, `comments`, `seo`, `breadcrumbs`), autoescaping
on, never `|safe` user data. A broken theme cannot take the site down —
the built-in Rusty theme is the final fallback for every template.
Guide: [themes.md](themes.md).

## Moving a site over

Scan first at [rustywp.com](https://rustywp.com) for a migration score,
then export WXR from WordPress and import at **Admin → Import**
(dry-run report before anything changes). Limits are listed honestly in
[migration-from-wordpress.md](migration-from-wordpress.md).

## For your AI agent

Point it at `llms.txt` on the docs site, `AGENTS.md` + `SKILL.md` +
`skills/` in the repo, and give it an MCP key (Admin → API Keys). It
can read published content, draft/update its own drafts, and publish
only with write scope + explicit `confirm=true` from you. See
[mcp-and-ai-agents.md](mcp-and-ai-agents.md).


## Also built in

Category/tag archives (`/category/{slug}`, `/tag/{slug}`), RSS at
`/feed`, featured images (cards, single page, `og:image`),
date/author/category links on cards, comments on/off per entry (pages
off by default), homepage and feed filtered to the default language.
The admin has a grouped sidebar, dashboard widgets (recent, pending,
quick draft, site health) and a dismissible onboarding checklist.

Rich-text toolbar in the block editor (bold/italic/link, sanitized
inline HTML), block inserter between blocks, sticky save bar, category
checkboxes + tag suggestions, featured image picked by thumbnail.
Media grid with search, alt-text editing and copy-URL. Posts list with
search, status tabs and bulk publish/draft/delete — note bulk publish
does not fire the `post_published` hook. SMTP can be set in
Admin → Settings (env `RUSTYWP_SMTP_*` still overrides; password never
shown back) with a test-send button. Menus: drag to reorder, one level
of nesting saved (rendered flat, no dropdowns), edit items,
duplicate/broken-link warnings. Customizer has a live preview, color
picker and logo preview. Users can be edited, deleted and
password-reset by admins (last admin protected). Fresh installs seed
six sample posts with embedded SVG covers, demo categories/tags, an
About page and a primary menu (deleted samples never re-seed). Theme
folders may ship `screenshot.png|jpg` shown in Admin → Themes.
