---
name: rustywp-migrate-wordpress
description: Migrate a WordPress site to RustyWP — scan for a compatibility score, WXR import with dry-run, theme/redirect/media checklist. Use when a user wants to move a WP site over.
---

# Migrate WordPress → RustyWP 🦀

Honest framing first: content migrates; PHP plugins/themes do not run.
WooCommerce/Elementor/LMS/membership sites are manual rebuilds today —
say so plainly, with the scan score as evidence.

## Steps

1. **Scan.** Use the free scan at rustywp.com (or the
   [WP2Rust repo](https://github.com/rustywp/wp2rust)) for a migration score + per-plugin verdicts:
   built-in / auto-convert / review / partial / manual.
2. **Decide scope with the human.** Blog/company/docs/landing sites:
   proceed. Heavy plugin sites: list what must be rebuilt as RustyWP
   plugins (see `skills/build-plugin`) or dropped.
3. **Export.** WordPress → Tools → Export → All content (WXR).
   Split exports over 10 MB. Also download `wp-content/uploads` —
   attachments are not imported by WXR.
4. **Import.** RustyWP Admin → Import → upload → read the dry-run
   report (counts + warnings) → confirm. Re-import is idempotent
   (guid-tracked); slug collisions are suffixed, private/pending
   become drafts, Yoast/RankMath SEO meta maps over.
5. **Rebuild the shell.** Theme (child theme, `skills/build-theme`),
   menus (not imported), redirects for changed URLs
   (Admin → Redirects), forms (built-in, `[form slug]` embeds),
   media re-upload + fix image URLs in content.
6. **Verify.** Spot-check top pages, sitemap.xml, robots.txt, SEO
   titles/descriptions, comments moderation state, search, 404s.
   Imported authors need admin password resets before they can log in.

## QA

- Page count + top-10 URLs match the old site (or 301 to the new one).
- No draft/private content became public; scheduled posts still scheduled.
- Forms submit, comments queue for moderation, menu has no draft links.

## Hand back

Scan score, what migrated, what did not (named honestly), redirect list,
and the remaining manual work. Partial means partial — never round up.
