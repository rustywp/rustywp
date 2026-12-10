# MVP Build Spec — WordPress-to-Rust Clone & Converter

Name: **RustyWP** (chosen by Shayan 2026-12-09; initial check 2026-12-09: RDAP returned 404 for rustywp.com/.dev/.app and wp2rust.dev, no DNS records found, GitHub rustywp/wp2rust users and repo-name search returned none, crates.io/npm names returned 404; domains rustywp.com, rustywp.dev and wp2rust.dev bought on Namecheap 2026-12-09 (order 221809203, $31.23, 1 year, auto-renew on, expire 2027-12-09); trademark check still required)
Converter feature: **WP2Rust**
Date: 2026-12-09
Owner: Shayan
Status: MVP spec v1 — for build planning, not a public promise

## 1. Product in one line

**Bring your WordPress site. Keep your site. Lose PHP.**

Upload a WordPress backup (or a theme/plugin zip, name or link) and get:
1. a compatibility report,
2. a working Rust preview of the same site,
3. AI-converted theme/plugins as sandboxed Rust/WASM,
4. visual, URL/SEO and behaviour diffs,
5. a shareable speed/security report,
6. deploy with rollback.

The converter is the engine. The instant clone preview + report is the viral surface.

## 2. Target user and wedge

### Primary
- WordPress developers/agencies maintaining many small client sites.
- Site owners with blogs, company/brochure sites, docs, landing pages, small publisher sites.
- Users tired of PHP/plugin security updates, slow hosting and cache-plugin stacks.

### Explicitly not MVP
- WooCommerce stores, Elementor/Divi-heavy sites, LMS/membership platforms, complex multisite networks.
- Sites whose value depends on a large premium plugin that cannot be converted or replaced.
- "Any WordPress site converts 100% automatically" — never claim this.

### MVP success demo
A real simple WordPress site owner uploads a backup and, without developer help, sees:
- their content, media, menus and URLs in a Rust preview,
- each theme/plugin labelled converted / native-equivalent / partial / manual,
- side-by-side screenshots and SEO/URL diffs,
- before/after speed and security-surface report,
- a safe rollback path.

## 3. Scope

### In scope (MVP v0.1)
1. **Ingest**
   - WordPress backup zip: database dump + `wp-content` (uploads/themes/plugins).
   - WXR export import as fallback.
   - Single theme/plugin by zip upload, WordPress.org slug/link, or GitHub repo link.
2. **Scanner + compatibility report**
   - Inventory: WordPress version, theme, plugins + versions, post types, taxonomies, users/roles, media, menus, options, custom tables.
   - Static analysis: hooks/filters, shortcodes, blocks, CPT/taxonomies, options/meta, SQL/tables, REST/AJAX routes, cron, assets, admin screens, external HTTP, filesystem use.
   - Usage analysis: which plugin features the site actually uses (shortcodes/blocks in content, active widgets/menus, settings present).
   - Score per item: `native` / `auto` / `review` / `partial` / `manual`, with reasons.
3. **Core CMS (compatibility mode)**
   - Import into RustyWP schema mapped from WordPress tables; preserve IDs where feasible, slugs/permalinks, authors, dates, status, taxonomies, meta, menus, media attachments.
   - Public rendering: home, single post/page, archives, category/tag, search, 404, RSS, sitemap, robots.
   - Admin basics: login, dashboard, posts/pages list+edit (block-content preserving editor), media library, comments moderation, users/roles, settings, plugins/themes screens, redirects.
   - REST API subset with WordPress-shaped responses for posts/pages/media/taxonomies/users/search.
   - Built-ins replacing common simple plugins: SEO meta + sitemap, redirects, contact form, cache headers/page cache, image sizes/WebP, login rate-limit, backups/export.
4. **Theme conversion**
   - Block themes: deterministic conversion of `theme.json`, templates, parts, patterns, global styles, navigation, query loops (core blocks first).
   - Simple classic themes: keep CSS/JS/assets; convert PHP templates to Tera-style templates + Rust view components; template hierarchy preserved.
   - Conversion report listing anything dropped/partial.
5. **Plugin SDK + WASM host**
   - Rust SDK mirroring common WordPress APIs: hooks/filters, shortcodes, blocks (server-rendered), CPT/taxonomies, options/meta, enqueue assets, admin pages/settings, REST routes, cron, mail, HTTP client (allow-listed), plugin tables via guarded data API.
   - Plugins compile to sandboxed WebAssembly components; manifest permissions approved by admin; CPU/memory/time limits; signed packages.
6. **AI converter pipeline**
   - Deterministic transpiler for common patterns first; AI agent loop for remaining logic; compile/test/repair iterations in cloud sandbox.
   - Parity harness: run original in isolated PHP WordPress, record outputs/DB changes, replay against converted version.
   - Security gate: permission inference, secret/SSRF/XSS/SQLi scan, dependency audit.
   - Registry/cache keyed by slug+version+source hash; premium/custom code stays private.
7. **Preview, report, deploy**
   - Private preview URL per conversion job; screenshot diffs (desktop/mobile), URL/SEO diff, broken-link check.
   - Shareable report card: compatibility %, converted/partial/manual list, TTFB/memory before-after, PHP surface removed.
   - Deploy target MVP: Docker/VPS single binary + SQLite; export/backup; rollback to previous package/site snapshot.

### Out of scope (post-MVP)
- Direct drop-in on live MySQL WordPress DB with switch-back (Phase 2; MVP imports a backup into preview).
- WooCommerce/Elementor/Divi/LMS/membership parity.
- Multisite, XML-RPC, full Gutenberg site-editor parity, plugin marketplace payments.
- PHP sidecar fallback (only if validation shows it is required; it weakens security story).
- Hosted SaaS billing, agency multi-client dashboard (design for it, build later).

## 4. Architecture

```text
Browser / CLI
    |
    v
RustyWP Cloud (control plane)
  - auth, jobs, billing-ready usage metering
  - ingest + scanner
  - converter orchestrator (deterministic transpiler + AI agents)
  - parity harness (isolated PHP WordPress oracle)
  - package registry (signed WASM, cache by source hash)
  - preview hosting + report generator
    |
    v
RustyWP Runtime (single Rust binary, self-host or preview)
  - Axum HTTP server, admin, REST API
  - content engine, theme renderer (Tera), block renderer
  - Wasmtime plugin host (sandbox, permissions, limits)
  - SQLite default; PostgreSQL/MySQL later
  - media storage local/S3-compatible, page cache, cron, mail
```

### Stack decisions
| Area | Choice | Reason |
|---|---|---|
| Language/runtime | Rust + Tokio | Performance, safety, single binary |
| HTTP | Axum | Ecosystem standard; competitors use it; avoid beta framework dependency |
| DB | SQLite (MVP), SQLx | Zero-setup preview/self-host; Postgres/MySQL after MVP |
| Templates | Tera | Zola-proven, familiar syntax for theme conversion |
| Admin UI | Server-rendered + HTMX/Alpine, Tailwind | Fast to build, no heavy SPA; editor preserves block HTML |
| Plugins | Rust SDK -> WASM components, Wasmtime | Sandbox, permissions, language-neutral later |
| Converter | PHP AST analysis + deterministic rules + AI agent loop | Rules for common patterns, AI for logic, tests decide |
| Parity oracle | Dockerised PHP WordPress, recorded fixtures | Behaviour is the spec |
| Packaging | Signed `.rustywp` package (WASM + manifest + assets) | Trust, registry, rollback |
| Deploy | Docker + single binary; Caddy/HTTPS guide | Simple VPS story first |

Do not build core on Laravel Rust beta. Revisit if it stabilises; keep SDK/docs agent-readable like Laravel does.

### Repo layout
```text
rustywp/
  crates/
    rustywp-core/        # content model, hooks, rendering, auth
    rustywp-server/      # Axum app, admin, REST
    rustywp-sdk/         # plugin SDK (guest, WASM)
    rustywp-host/        # Wasmtime plugin host, permissions
    rustywp-import/      # backup/WXR import, WP schema mapping
    rustywp-scan/        # inventory + static/usage analysis, scoring
    rustywp-convert/     # deterministic transpiler + AI orchestration
    rustywp-parity/      # PHP oracle recording/replay, diffs
    rustywp-cli/         # scan/import/convert/serve/deploy commands
  themes/starter/      # bundled fallback theme
  plugins/builtin/     # seo, forms, redirects, security basics
  fixtures/            # sample WP sites/plugins/themes for tests
  docs/                # SDK, converter, security model, ADRs
```

## 5. Data model (MVP)

Compatibility-first logical model, clean physical schema:
- `sites`, `users`, `roles/capabilities` (map WordPress roles; verify imported password hashes where format allows, otherwise force reset)
- `posts` (post/page/CPT/attachment/revision), `post_meta`, `terms`, `term_taxonomy`, `term_relationships`
- `comments`, `options`, `menus/menu_items`, `media` (+ sizes), `redirects`
- `plugins` (installed package, manifest grants, status), `plugin_data` (namespaced key-value + declared tables)
- `jobs` (scan/convert/preview), `reports`, `packages` (registry cache)
- Preserve: original WP IDs in `wp_id` fields, GUIDs, slugs, dates, author mapping, serialized meta decoded safely (never PHP-unserialize untrusted objects).

Phase 2 option: direct MySQL compatibility mode on original tables with switch-back, if MVP validation demands it.

## 6. Plugin SDK surface (MVP)

Must cover the patterns small/medium plugins actually use:
- `hooks::add_action/add_filter/do_action/apply_filters` with WordPress names, priority, accepted args
- `shortcodes::register`, server-rendered `blocks::register`
- `post_types::register`, `taxonomies::register`, meta boxes (simple fields)
- `options::get/update`, `meta::get/update` (post/term/user), transients
- `assets::enqueue_script/style`, admin pages + settings API (fields, sections, sanitizers)
- `rest::register_route` with permission callback, `ajax` handlers
- `cron::schedule`, `mail::send`, `http::get/post` (allow-listed hosts only)
- `db` guarded API: declared plugin tables, parameterized queries only, row/time limits
- `users::current/can`, nonces, escaping helpers, i18n strings
- Lifecycle: activate/deactivate/uninstall, version migrations, data ownership + cleanup choice

Manifest (`rustywp.toml`) declares: hooks, shortcodes, routes, post types, options/meta keys, tables, outbound hosts, mail, filesystem areas, capabilities. Deny by default; admin approves grants; every call checked; CPU/memory/time budget per call; repeated failure auto-disables plugin with admin notice.

## 7. Converter pipeline (detail)

1. **Ingest safely:** size limits, zip-slip protection, malware/secret scan, licence detection. Premium/custom source is private, never registry-published.
2. **Analyse:** PHP AST + file inventory; extract hooks, shortcodes, blocks, CPT/taxonomies, options/meta, SQL, routes, cron, assets, admin UI, external calls.
3. **Score:** native equivalent? deterministic patterns coverage? risky APIs (eval, raw SQL, filesystem, shell, dynamic includes)? Output score + reasons before conversion.
4. **Scaffold:** generate Rust crate from SDK template, manifest with inferred permissions, assets copied, JS/CSS kept where safe.
5. **Transpile deterministically:** registration calls, settings, shortcode shells, enqueue, options/meta, simple queries, template tags.
6. **AI port loop:** agent ports remaining logic file-by-file against SDK docs + fixtures; compiler errors and parity failures feed back; max rounds/cost cap per job; human-review flag if unresolved.
7. **Build:** compile to WASM in sandbox (no network, allow-listed crates), sign package, record source hash + converter/model versions.
8. **Parity test:** original plugin/theme in PHP WordPress oracle vs converted in RustyWP; compare HTML output, REST/AJAX responses, DB/option/meta changes, emails queued, cron registration; screenshot diff for themes/admin.
9. **Security gate:** permission diff, SSRF/XSS/SQLi/secret scan, dependency audit; sensitive grants require explicit approval.
10. **Publish to preview:** install in preview site, generate report, keep rollback snapshot.
11. **Registry/update loop:** cache by slug+version+hash; on new upstream version, diff-convert changed files, retest, propose update.

Theme conversion follows the same pipeline, with visual diff as the main parity signal.

## 8. Built-in replacements (so plugins are not needed)

SEO meta/OpenGraph/sitemap/robots, redirects manager, contact form + spam honeypot, page cache + cache headers, image resize/WebP, login protection, backups/export, analytics snippet injection, cookie notice (simple). Each built-in also acts as a `native` answer in the scanner for corresponding plugin categories.

## 9. Milestones (12-week MVP, solo + AI agents)

### Weeks 1-2: Scanner + fixtures
- Backup/WXR ingest, inventory, static/usage analysis, compatibility scoring + report UI/CLI.
- Fixture corpus: 3 sample sites (blog, company, docs), 10 small plugins, 3 themes (1 block, 2 classic).
- Accept: scanner correctly inventories fixtures; scores with reasons; no code execution from uploads.

### Weeks 3-5: Core CMS preview
- Importer (content/users/media/menus/meta), public rendering, starter theme, admin basics, REST subset, built-ins (SEO/redirects/form/cache).
- Accept: fixture blog/company site imports and renders with same URLs; admin can edit post/page, upload media, moderate comment; RSS/sitemap valid.

### Weeks 6-7: Theme conversion
- Block-theme deterministic converter; simple classic-theme converter; screenshot diff tool.
- Accept: bundled block theme + 1 simple classic theme convert with visual diff report; dropped features listed, not silent.

### Weeks 8-10: Plugin SDK + converter
- WASM host, manifest permissions/limits, SDK surface above, deterministic transpiler, AI port loop, parity harness.
- Accept: 3 reference plugin types convert and pass parity: (a) shortcode+filter+settings, (b) CPT+taxonomy+meta box, (c) REST/form+cron+mail. Sandbox escape/permission tests pass.

### Weeks 11-12: Preview, report, deploy, polish
- Job pipeline end-to-end, private preview URLs, shareable report card, Docker/VPS deploy, backup/rollback, docs + demo site.
- Accept: full demo flow on a real simple WordPress backup in under 15 minutes; report shows converted/partial/manual honestly; rollback restores previous state.

Post-MVP Phase 2 candidates: live DB drop-in/switch-back, top-50 plugin registry, update autopilot, agency dashboard, Postgres/MySQL, static publishing, MCP interface, hosted plans.

## 10. Acceptance tests (release gates)

- Import: posts/pages/CPT/media/menus/users/taxonomies/meta preserved; permalinks unchanged; internal links rewritten to preview domain only in preview.
- Rendering: home/single/archive/search/404/RSS/sitemap match fixture expectations; block content preserved.
- Admin: auth, roles/capabilities enforced, CSRF/nonces, upload type/size limits.
- Plugins: deny-by-default permissions, resource limits, auto-disable on repeated failure, signed package verification, uninstall data choice.
- Converter: deterministic patterns unit-tested; AI output never installs without compile + parity + security gates; cost/round caps enforced.
- Security: zip-slip, SSRF, XSS, SQLi, secret leakage tests; no PHP execution in runtime; dependency audit in CI.
- Performance: cached page TTFB and memory reported honestly with method; no benchmark claim without reproducible script.
- Rollback: site snapshot + package rollback tested.

## 11. Metrics / validation

- Activation: % of scans that reach preview; median scan-to-preview time; conversion cost per site/plugin.
- Quality: % plugins auto/review/partial/manual; parity pass rate; visual diff score; post-deploy bug reports.
- Demand: report shares, waitlist/agency interviews, willingness to pay for conversion/hosting.
- Kill/pivot signals: simple sites cannot preview reliably; converter cost/time too high; users only want free scanner with no migration intent.

Validate before building everything: landing page + manual concierge conversion for 5 real simple sites; interview 10 agency/dev users; publish scanner report sample.

## 12. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Plugin long tail / Woo/Elementor expectations | Narrow wedge, honest scores, native equivalents, manual-port service later |
| AI conversion subtle bugs | Deterministic first, parity oracle, security gate, human approval, rollback |
| Licensing/trademark | Own brand; GPL compliance; premium code private; no WordPress name in product/domain |
| Security of converted code | WASM sandbox, permissions, limits, signed packages, audits |
| Competitors shipping fast (HyScribe/WPRS/RustPress) | Differentiate on clone preview + registry + agency workflow, not CMS alone |
| Scope explosion | MVP gates above; Phase 2 list is not MVP |
| Conversion compute cost | Registry cache, diff reconversion, cost caps, paid conversion/hosting later |

## 13. Decisions needed from Shayan

1. Public name/brand direction (RustyWP, with WP2Rust as converter feature) + domain/trademark check.
2. Licence: AGPL (competitor-like, protects hosted forks) vs MIT/Apache (adoption) vs open-core.
3. Converter runs cloud-first (recommended for registry/cache) vs local-first.
4. First 10 target plugins/themes for fixture corpus (choose from real client/agency sites).
5. Business model test: free scan/preview, paid conversion, paid hosting/agency plan, manual porting service.

## 14. Build instructions for coding agents

- Build in milestone order; do not start marketplace/hosting/billing in MVP.
- Every module ships with tests + fixtures; converter changes require parity fixtures.
- SDK docs are part of the product: agent-readable, with WordPress-to-RustyWP mapping table.
- No silent feature drops: every converter/importer limitation appears in the report.
- Security defaults deny-by-default; any new permission needs manifest + admin approval + test.
- Keep runtime single-binary friendly; cloud control plane separate from self-host runtime.

## Sources

- Competitor research: `competitor-features-and-ai-converter.md` in this folder.
- HyScribe: https://github.com/hyscaler/HyScribe
- WPRS: https://github.com/cullenwebber/wprs
- RustPress: https://github.com/Witsberry/RustPress
- Rustango-CMS: https://cms.rustango.com/blog/why-rustango-cms
- Rust CMS comparison: https://pushword.piedweb.com/blog/best-rust-cms
