# RustyWP Core — Full CMS Specification 🦀

> **Read this first: this is a spec, not a feature list.** Much of what
> follows is planned, not built. Do not assume a thing exists because it
> is named here. In particular, these are **not built today**: SQLx,
> PostgreSQL, multi-site / `site_id`, Redis, S3 media storage, GraphQL,
> custom roles/capabilities, SSO/OIDC/SAML, multisite, signed packages,
> queues/cron, and most of the corporate, commerce and AI-platform items
> below. What actually ships today is one binary, SQLite only, three
> roles (admin/editor/author), template themes, sandboxed WASM plugins,
> a registry with sha256 checks, SMTP mail, REST + MCP. For the real
> surface, read the other docs pages — [content model](content-model.md),
> [REST API](rest-api.md), [security model](security-model.md) and
> [deployment](deployment.md) describe what exists, including honest
> limits. Agents: never code against this page as if it were an API.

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

## Spec review additions (2026-12-12)
Missed items now included:
- Installer/onboarding wizard, one-click updates with rollback, backup + restore (tested), health/site diagnostics page.
- Security: CSP + security headers, rate limiting, login lockout, API keys + OAuth2 for apps, webhook signing, file-upload scanning, dependency/audit updates.
- Performance: page/object cache, CDN headers, image CDN/responsive srcset, lazy load, critical CSS hooks, database indexing + query monitor.
- SEO/marketing: schema.org, Open Graph, XML sitemaps, redirects manager, analytics (privacy-first, optional), A/B testing hooks.
- Content depth: custom fields (ACF-like) + relationships, reusable blocks/patterns, shortcode compatibility layer, oEmbed, RSS/Atom, content versioning API.
- Accessibility: WCAG 2.2 AA admin + default theme, keyboard navigation, RTL + full i18n, dark mode admin.
- Operations: structured logs, metrics, error tracking hooks, uptime/health endpoints, queue dashboard, cron manager, email deliverability (SMTP/API, DKIM guidance), data retention + GDPR erase/export.
- Ecosystem: plugin/theme registry with signing + reviews, licensing for paid extensions, telemetry strictly opt-in, marketplace update channel.
- Headless: API-first, preview tokens, webhook events for every content change, GraphQL schema.

## Spec review round 2 (2026-12-12)
Compared against WordPress, Drupal, Strapi, Ghost and corporate CMS checklists. Added:
- Editorial: content calendar, editorial workflow states, translation management workflow, content locking, scheduled publishing, bulk edit, duplicate/clone, trash/restore.
- Media/DAM: folders/tags, focal point, alt-text enforcement, video embeds + transcoding hooks, file versioning, usage tracking (where used).
- Commerce/membership readiness: payment hooks (Stripe), memberships/subscriptions extension points, paywall, donations — core hooks, not core bloat.
- Integrations: CRM/email (HubSpot, Mailchimp), Zapier/webhooks with retry + dead-letter, ActivityPub/fediverse, social auto-post hooks, Algolia/Elasticsearch search drivers, faceted search.
- Enterprise identity: SAML SSO, SCIM provisioning, IP allowlist, session management/revoke, audit export to SIEM, secrets management, encryption at rest for sensitive fields.
- Config/devops: config-as-code export/import (staging↔production sync), feature flags, environment indicators, disaster-recovery runbook, point-in-time restore, blue-green deploy guidance.
- AI (optional, opt-in): content assist, alt-text generation, translation assist, semantic search embeddings — provider-agnostic, off by default.
- Compliance: cookie consent built-in, accessibility checker in editor, privacy dashboard, data-retention policies, SOC2-ready audit trails.
- API completeness: API versioning policy, rate-limit headers, GraphQL subscriptions, preview tokens, signed webhooks, OpenAPI spec generated from code.
- Developer experience: `rustywp new plugin/theme/site` generators, test factories/fixtures, local dev server with hot reload, error pages with helpful diagnostics (dev only), profiler/query monitor.

## Spec review round 3 — AI + final gaps (2026-12-12)
AI platform (all opt-in, provider-agnostic: OpenAI/Anthropic/local models):
- MCP server: AI agents can read/write content, manage media, run migrations with scoped permissions + full audit log.
- Agent skills: SKILL.md + AGENTS.md + llms.txt; AI can scaffold plugins/themes, tests run in sandbox before install.
- Site AI: semantic search + RAG chat over site content, auto-tagging, summarization, related content, AI spam/moderation, alt-text + image generation hooks, translation with SEO (hreflang), accessibility fixes.
- AI safety: prompt-injection guards on plugin/agent inputs, cost budgets per site/user, model/provider abstraction, content provenance (C2PA) hooks, AI-crawler controls (robots/llms.txt policy).
- Personalization: AI A/B testing, recommendation blocks, smart forms.
Final non-AI gaps:
- Events calendar, maps, directory/listing, booking and LMS extension points; forums/community hooks; push notifications + PWA offline; email template builder; conditional-logic forms; breadcrumbs, TOC, related posts, code syntax highlighting, math rendering; hreflang/canonical/pagination SEO completeness; print styles.
Verdict: three review rounds complete. Remaining items are extension territory, not core. Spec frozen for build; changes via RFC in repo.
