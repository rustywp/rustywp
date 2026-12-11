# RustyWP Core — Full CMS Specification 🦀
Goal: production-ready, corporate/large-site capable, developer + AI-agent friendly.

## Architecture decision
- Base: **Axum + Tokio + Tower** (stable, largest Rust ecosystem), SQLx (SQLite dev/small, PostgreSQL corporate), Wasmtime for plugins.
- Laravel Rust: beta (1 Dec 2026), near Laravel parity, Axum/Tokio underneath, stable expected Jan 2027. NOT base yet: 0.x breaking changes risk. Borrow its conventions (routing, validation, queues, mail, testing, AGENTS.md/skills). Re-evaluate at 1.0; our Axum base keeps migration path open.
- Single binary deploy, migrations compiled in, health check /up, graceful shutdown, structured logging (tracing), OpenTelemetry-ready.
- Multi-site ready data model (site_id everywhere), Redis optional cache/queue, S3-compatible media storage.

## User features
Content: posts, pages, custom post types, categories/tags/custom taxonomies, media library (resize/WebP), menus, widgets/blocks editor, revisions, drafts/scheduling, search, comments (spam guard), forms built-in, SEO built-in (meta/sitemap/redirects), multilingual-ready, RSS.
Admin: dashboard, role-based UI, settings, theme customizer, plugin manager with permission prompts, updates, backups, import/export (WXR), audit log.
Users: roles/capabilities (admin/editor/author/contributor/subscriber + custom), 2FA, sessions, password reset, social login.
Corporate: multisite, SSO/OIDC, granular permissions, staging/preview, approval workflow, content locking, activity/audit, GDPR tools (export/erase), accessibility.

## Developer features
REST API (WP-compatible subset + native v1), GraphQL-ready, hooks/events, CLI, migrations, seeders, queues/jobs, cron/scheduler, mail, cache API, validation, i18n.
Themes: template engine, child themes, template hierarchy (WP-familiar), customizer settings, block patterns.
Plugins: WASM sandbox (Wasmtime), manifest permissions, SDK (Rust first, Go/TS later), signed packages, registry.
AI-agent: AGENTS.md + SKILL.md in repo, llms.txt on docs, typed APIs, examples repo, `rustywp new plugin/theme` generators.

## Quality gates
Tests per module, parity tests for converter, security review, load test target, docs for every public API.
