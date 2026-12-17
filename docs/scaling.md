# Scaling RustyWP 🦀

Honest architecture: what handles millions of *readers*, what does not
yet, and the path between. No fake claims.

## The shape that scales

```
visitors ──▶ CDN / reverse proxy (TLS, cache, rate limit)
                │  Cache-Control + ETag from core (chunk 8)
                ▼
           RustyWP binary × N   (stateless except SQLite file)
                │
           SQLite (WAL) ── single node today
                │
           PostgreSQL ──── multi-node roadmap (not built yet)
```

Most CMS traffic is reads. Reads scale by caching at the edge and by
concurrent readers in WAL mode; writes are rare and queue briefly.

## Built (chunk 8)

- **Connection pool**: `RUSTYWP_DB_POOL` connections (default 8, max 32),
  each tuned: `journal_mode=WAL`, `busy_timeout=5000`,
  `synchronous=NORMAL`, `foreign_keys=ON`, page cache, temp in memory.
  Readers no longer queue behind one global mutex; writers still
  serialize inside SQLite (one writer at a time is a SQLite fact) but
  wait up to 5s instead of failing with `SQLITE_BUSY`.
- **Deadlock rule**: never hold a pooled connection while rendering,
  firing plugin hooks, or awaiting. Handlers fetch data, drop the
  connection, then render. Regression-tested (comment on a draft,
  filter crash, concurrent reads+writes).
- **HTTP caching**: public GETs get a strong `ETag` (body hash) +
  `Cache-Control: public, max-age=60, s-maxage=300,
  stale-while-revalidate=600`; uploads/theme assets `max-age=3600`.
  `If-None-Match` returns `304` with no body. Admin, MCP, non-200 and
  `Set-Cookie` responses are never cached.
- **Compression**: gzip + brotli via tower-http.
- **Page cache**: fingerprint-validated in-process cache for public
  pages (30s TTL, any content/settings/menu/comment/plugin change or
  write request invalidates). Cookie requests bypass; singles with a
  comment-form CSRF cookie are never shared between visitors.
- **Graceful shutdown** on Ctrl-C/SIGINT: in-flight requests finish.
- **Load shedding basics**: body-size caps per route, plugin fuel/memory
  limits, MCP/login/comment/form rate limits, bounded everything.

## Measured (local, debug build, 24 concurrent, this repo's script)

`scripts/load_test.py` — before chunk 8 (single mutex, no cache):
home 366 req/s p95 114ms · single 297 req/s p95 125ms ·
REST 690 req/s p95 76ms. After chunk 8 (pool + page cache + gzip):
home 684 req/s p95 89ms · single 275 req/s (comment-form CSRF cookie
makes singles uncacheable by design) · REST 613 req/s. The big win is
repeat readers: ETag 304s + CDN `s-maxage` + the fingerprint-validated
page cache, not raw render speed.
Debug builds understate production; measure `--release` on your host.
A CDN in front multiplies effective read capacity far beyond one node.

## Not built yet — the honest roadmap

1. **PostgreSQL** for multi-node writes: sqlx pool + PgBouncer
   (transaction pooling), migrations per dialect, `DATABASE_URL`.
   Until then: one node writes; scale reads with CDN + cache.
   SQLite WAL is the right call for single-node blogs/company/docs
   sites (the launch target) — it is not a multi-writer database.
2. **Redis** object cache + queue when a second node appears.
3. **S3-compatible media** so nodes share uploads.
4. **Read replicas / Litestream** for SQLite backup + read scaling.
5. **Metrics**: pool wait time, cache hit ratio, p95 per route —
   alert on saturation, not on averages.

## Production checklist

- Reverse proxy (Caddy/Nginx/Cloudflare) for TLS; `RUSTYWP_SECURE_COOKIE=1`.
- `rustywp doctor` clean; scheduled `rustywp backup export` off-box.
- Pool sized to cores (8 default; more readers ≠ more writers).
- Load test at 2–3× expected peak before launch; watch p95 + 503s.

## Sources

- Axum/Tokio production practice (timeouts, body limits, load shedding,
  graceful shutdown): https://404human.dev/posts/rust-axum-production-checklist/
  and https://cyfora.in/blog/scaling-axum-services
- SQLite WAL + reader/writer pools, when PostgreSQL wins:
  https://404human.dev/posts/sqlite-vs-postgresql-in-production/
  and https://6amdev.com/en/blog/sqlite-in-production/
- PgBouncer transaction pooling for Axum + Postgres:
  https://www.gurdeep.net/blog/optimizing-rust-axum-services-with-pgbouncer-connection-pooling
