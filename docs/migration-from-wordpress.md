# Migration from WordPress

Two tools, honest about what they do:

- **WP2Rust** ([separate repo](https://github.com/rustywp/wp2rust)):
  scanner assesses a WordPress site/backup and reports a migration
  score + per-plugin classification; the converter turns a backup,
  WXR, SQL dump or theme/plugin zip into a restorable RustyWP bundle
  with a score report. Elementor/WooCommerce/membership stay manual.
- **WXR importer** (built into core): moves content only. Partial
  means partial, Rusty never lies about your score.

## Import content (WXR)

1. In WordPress: **Tools → Export → All content** → download the XML.
2. In RustyWP: **Admin → Import** → upload → read the **dry-run report**
   (counts + warnings, nothing changed yet) → confirm.

What imports: posts/pages/custom types (types auto-registered),
categories/tags, comments (approved/pending; spam dropped), custom fields
(serialized PHP values dropped), Yoast/RankMath SEO title/description,
authors (created as `author` with random passwords — an admin must reset
before they can log in). Private/pending entries become drafts; future
dates become scheduled; slug collisions get `-2`, `-3`… suffixes.

Guarantees: single transaction (rollback on error), **idempotent**
re-import via guid tracking, XXE/entity-expansion rejected by a
purpose-built XML reader, caps of 10 MB / 5000 items (split bigger
exports). Attachments/media files, menus and custom taxonomies do **not**
import yet — re-upload media and rebuild menus in admin.

## After import

- Set **Site URL** in Settings so canonical/sitemap URLs are absolute.
- Add **Redirects** for any URL shape that changed.
- Pick/rebuild a theme ([themes.md](themes.md)); plugins do not carry
  over — check the scanner report for native equivalents vs manual work
  ([plugins.md](plugins.md)).
- Take a **Backup** export before you point DNS at the new site.
