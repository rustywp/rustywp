//! Database layer: schema, migrations, seed data, shared state.
//! Later chunks (themes/plugins/WXR) build on these tables; keep names stable.
use rusqlite::Connection;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// Connection pool (chunk 8): N SQLite connections in WAL mode so readers
/// run concurrently instead of queueing on one global mutex. SQLite still
/// allows exactly one writer at a time — `busy_timeout` makes writers queue
/// briefly instead of failing with SQLITE_BUSY. This is the single-node
/// scale story; multi-node needs PostgreSQL (docs/scaling.md, honest).
#[derive(Clone)]
pub struct DbPool {
    conns: Arc<Vec<Mutex<Connection>>>,
    next: Arc<AtomicUsize>,
}

/// A checked-out connection. Derefs to `Connection`, so call sites read
/// exactly like the old single-mutex guard.
pub struct PooledConn<'a>(MutexGuard<'a, Connection>);
impl std::ops::Deref for PooledConn<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection { &self.0 }
}
impl std::ops::DerefMut for PooledConn<'_> {
    fn deref_mut(&mut self) -> &mut Connection { &mut self.0 }
}

fn tune(c: &Connection) {
    // WAL: readers never block the writer and vice versa. busy_timeout:
    // queue for the single writer instead of erroring. synchronous=NORMAL
    // is the WAL-safe fast setting. foreign_keys is per-connection.
    c.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;
         PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;
         PRAGMA temp_store=MEMORY; PRAGMA cache_size=-16000;",
    ).ok();
}

impl DbPool {
    /// Pool over a database file. Size from RUSTYWP_DB_POOL (default 8,
    /// clamped 1..=32). Migrations + seed run once on the first connection.
    pub fn open(path: &Path) -> DbPool {
        let size = std::env::var("RUSTYWP_DB_POOL").ok()
            .and_then(|v| v.parse::<usize>().ok()).unwrap_or(8).clamp(1, 32);
        let mut conns = Vec::with_capacity(size);
        for i in 0..size {
            let c = Connection::open(path).expect("open db");
            tune(&c);
            if i == 0 { migrate(&c); let _ = seed(&c); }
            conns.push(Mutex::new(c));
        }
        DbPool { conns: Arc::new(conns), next: Arc::new(AtomicUsize::new(0)) }
    }
    /// Single-connection pool (tests, in-memory).
    #[cfg(test)]
    pub fn single(c: Connection) -> DbPool {
        tune(&c);
        DbPool { conns: Arc::new(vec![Mutex::new(c)]),
                 next: Arc::new(AtomicUsize::new(0)) }
    }
    pub fn size(&self) -> usize { self.conns.len() }
    /// Check out a connection: prefer a free one (try_lock scan from a
    /// rotating start), else wait on the next in rotation. Poison-recovering
    /// so one handler panic cannot cascade into a permanent outage.
    pub fn get(&self) -> PooledConn<'_> {
        let n = self.conns.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed) % n;
        for i in 0..n {
            if let Ok(g) = self.conns[(start + i) % n].try_lock() {
                return PooledConn(g);
            }
        }
        PooledConn(self.conns[start].lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// One cached public page: (etag, cache-control, body, content-type, at).
pub type CachedPage = (String, String, Vec<u8>, String, std::time::Instant, String);

#[derive(Clone)]
pub struct AppState {
    pub db: DbPool,
    /// Short-TTL public page cache (per site instance, never shared).
    pub page_cache: Arc<Mutex<std::collections::HashMap<String, CachedPage>>>,
    pub page_cache_enabled: bool,
    pub uploads: PathBuf,
    /// Directory holding installed themes (folder drop-ins + zip uploads).
    pub themes: PathBuf,
    /// Directory holding installed WASM plugins.
    pub plugins: PathBuf,
}

impl AppState {
    pub fn new(db: DbPool, uploads: PathBuf, themes: PathBuf, plugins: PathBuf) -> AppState {
        AppState { db, page_cache: Arc::new(Mutex::new(Default::default())), page_cache_enabled: true,
                   uploads, themes, plugins }
    }
    /// Cheap content fingerprint for page-cache validation: any post,
    /// settings, menu, comment or plugin change (incl. a scheduled post
    /// becoming visible) changes it, so cached pages never go stale
    /// beyond the TTL even for direct DB writes.
    pub fn content_fingerprint(&self) -> String {
        let c = self.db();
        c.query_row(
            "SELECT (SELECT COUNT(*) FROM posts) || ':' ||
                    (SELECT COALESCE(MAX(updated_at),'') FROM posts) || ':' ||
                    (SELECT COUNT(*) FROM posts WHERE status='publish'
                       AND (publish_at IS NULL OR publish_at <= datetime('now'))) || ':' ||
                    (SELECT COUNT(*) FROM settings) || ':' ||
                    (SELECT COALESCE(SUM(LENGTH(value)),0) FROM settings) || ':' ||
                    (SELECT COALESCE(SUM(LENGTH(title)+LENGTH(content)),0) FROM posts) || ':' ||
                    (SELECT COUNT(*) FROM menu_items) || ':' ||
                    (SELECT COALESCE(SUM(sort_order),0) FROM menu_items) || ':' ||
                    (SELECT COALESCE(SUM(parent_id),0) FROM menu_items) || ':' ||
                    (SELECT COALESCE(SUM(position),0) FROM menu_items) || ':' ||
                    (SELECT COUNT(*) FROM comments WHERE status='approved') || ':' ||
                    (SELECT COUNT(*) FROM plugin_state WHERE active=1)",
            [], |r| r.get::<_, String>(0)).unwrap_or_default()
    }
    /// Check out a pooled DB connection. NEVER hold it while rendering,
    /// firing plugin hooks, or awaiting — that was the chunk-2 deadlock.
    pub fn db(&self) -> PooledConn<'_> { self.db.get() }
}

/// Sanitize author-supplied HTML (stored-XSS defence). Allowlist of safe
/// formatting tags; scripts, event handlers and javascript: URLs are stripped.
pub fn sanitize_html(html: &str) -> String {
    ammonia::Builder::default()
        .add_tags(["h1","h2","h3","h4","pre","code","blockquote","figure","figcaption","mark","hr"])
        .add_tag_attributes("a", ["href","title","class"])
        .add_tag_attributes("div", ["class"])
        .add_tag_attributes("img", ["src","alt","title","width","height","loading"])
        .url_schemes(["http","https","mailto"].into_iter().collect())
        .clean(html).to_string()
}

#[derive(Serialize, Clone, Debug)]
pub struct Post {
    pub id: i64,
    pub slug: String,
    pub title: String,
    pub content: String,
    pub kind: String,
    pub status: String,
    pub author_id: Option<i64>,
    pub categories: Vec<String>,
    pub tags: Vec<String>,
    /// UTC `YYYY-MM-DD HH:MM:SS`; future + status=publish means scheduled.
    pub publish_at: Option<String>,
    /// Custom fields. Keys starting with `_` are private (never public/REST).
    pub meta: std::collections::BTreeMap<String, String>,
    pub seo_title: String,
    pub seo_description: String,
    /// Structured block-editor JSON (chunk 9); '' for raw-HTML posts.
    /// Rendered HTML is cached in `content`. Not part of public REST.
    #[serde(skip_serializing)]
    pub blocks_json: String,
    /// i18n (chunk 11): BCP47-ish language code + translation group id.
    pub lang: String,
    pub translation_group: String,
    pub featured_image: String,
    pub comments_open: bool,
    pub created_at: String,
    pub author_name: String,
}

impl Post {
    /// Display status: a published post with a future date is "scheduled".
    pub fn display_status(&self, now: &str) -> &str {
        if self.status == "publish"
            && self.publish_at.as_deref().is_some_and(|d| d > now) {
            "scheduled"
        } else { &self.status }
    }
}

/// SQL fragment: post row (alias-less `posts`) is publicly visible right now.
/// Single source of truth so drafts/scheduled posts cannot leak via any
/// public surface (home, single, search, REST, archives, menus, comments).
pub const VISIBLE: &str =
    "status='publish' AND (publish_at IS NULL OR publish_at <= datetime('now'))";

pub fn now_utc(c: &Connection) -> String {
    c.query_row("SELECT datetime('now')", [], |r| r.get(0)).unwrap_or_default()
}

#[derive(Clone, Debug)]
pub struct PostType { pub id: i64, pub slug: String, pub label: String }

#[derive(Clone, Debug)]
pub struct Comment {
    pub id: i64, pub post_title: String, pub post_slug: String,
    pub author_name: String, pub author_email: String, pub body: String,
    pub status: String, pub created_at: String,
}

#[derive(Clone, Debug)]
pub struct Revision {
    pub id: i64, pub title: String, pub content: String,
    pub slug: String, pub status: String, pub publish_at: Option<String>,
    pub created_at: String,
}

#[derive(Clone, Debug)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub email: String,
    pub role: String, // admin | editor | author
}

impl User {
    pub fn is_admin(&self) -> bool { self.role == "admin" }
    pub fn can_manage_terms(&self) -> bool { self.role == "admin" || self.role == "editor" }
    /// Authors may only touch their own posts; editors/admins any post.
    pub fn can_edit_post(&self, author_id: Option<i64>) -> bool {
        self.can_manage_terms() || author_id == Some(self.id)
    }
}

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        .replace('"', "&quot;").replace('\'', "&#39;")
}

pub fn slugify(s: &str) -> String {
    let mut out = String::new();
    let mut last_dash = true; // trims leading dashes
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let out = out.trim_end_matches('-').to_string();
    if out.is_empty() { "untitled".into() } else { out }
}

/// Make `base` unique in posts.slug by appending -2, -3, ... (excluding `exclude_id`).
/// Slugs that would shadow real routes (/{slug} is the catch-all).
const RESERVED_SLUGS: &[&str] = &["admin","up","uploads","wp-json","admin.js","favicon.ico","favicon.png",
    "search","type","menus","comments","types","login","logout","api","feed",
    "category","tag","categories","tags","media","users","settings","posts","pages","robots.txt","sitemap.xml",
    "themes","customizer","theme-assets","plugins","forms","redirects","import","backup","sitemap","robots","mcp","api-keys","registry","updates","profile","forgot-password","reset-password"];

/// Slugs a custom post type may never take (routes + built-in kinds).
pub fn is_reserved_slug(slug: &str) -> bool {
    RESERVED_SLUGS.contains(&slug) || slug == "post" || slug == "page"
}

pub fn unique_slug(c: &Connection, base: &str, exclude_id: i64) -> String {
    let base = if RESERVED_SLUGS.contains(&base) { &format!("{base}-page") } else { base };
    let base: &str = base;
    let mut slug = base.to_string();
    let mut n = 2;
    loop {
        let taken: bool = c.query_row(
            "SELECT EXISTS(SELECT 1 FROM posts WHERE slug=?1 AND id<>?2)
                  OR EXISTS(SELECT 1 FROM post_types WHERE slug=?1)",
            rusqlite::params![slug, exclude_id], |r| r.get(0)).unwrap_or(false);
        if !taken { return slug; }
        slug = format!("{base}-{n}");
        n += 1;
    }
}

pub fn migrate(c: &Connection) {
    c.execute_batch(
        "PRAGMA foreign_keys=ON;
         CREATE TABLE IF NOT EXISTS posts(
           id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, title TEXT NOT NULL,
           content TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT 'post',
           status TEXT NOT NULL DEFAULT 'publish', author_id INTEGER,
           created_at TEXT NOT NULL DEFAULT (datetime('now')),
           updated_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE TABLE IF NOT EXISTS users(
           id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT NOT NULL DEFAULT '',
           password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'author'
             CHECK(role IN ('admin','editor','author')),
           created_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE TABLE IF NOT EXISTS sessions(
           token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
           csrf TEXT NOT NULL, expires_at TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS categories(
           id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, name TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS tags(
           id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, name TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS post_categories(
           post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
           category_id INTEGER NOT NULL REFERENCES categories(id) ON DELETE CASCADE,
           PRIMARY KEY(post_id, category_id));
         CREATE TABLE IF NOT EXISTS post_tags(
           post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
           tag_id INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
           PRIMARY KEY(post_id, tag_id));
         CREATE TABLE IF NOT EXISTS media(
           id INTEGER PRIMARY KEY, filename TEXT NOT NULL, original_name TEXT NOT NULL,
           mime TEXT NOT NULL DEFAULT '', size INTEGER NOT NULL DEFAULT 0,
           uploaded_by INTEGER, created_at TEXT NOT NULL DEFAULT (datetime('now')),
           alt_text TEXT NOT NULL DEFAULT '');
         CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS login_attempts(
           username TEXT NOT NULL, attempted_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE TABLE IF NOT EXISTS post_types(
           id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, label TEXT NOT NULL,
           created_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE TABLE IF NOT EXISTS post_meta(
           post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
           key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(post_id, key));
         CREATE TABLE IF NOT EXISTS menus(
           id INTEGER PRIMARY KEY, name TEXT NOT NULL,
           is_primary INTEGER NOT NULL DEFAULT 0,
           created_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE TABLE IF NOT EXISTS menu_items(
           id INTEGER PRIMARY KEY,
           menu_id INTEGER NOT NULL REFERENCES menus(id) ON DELETE CASCADE,
           label TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '',
           post_id INTEGER REFERENCES posts(id) ON DELETE SET NULL,
           position INTEGER NOT NULL DEFAULT 0,
           parent_id INTEGER NOT NULL DEFAULT 0,
           sort_order INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE IF NOT EXISTS comments(
           id INTEGER PRIMARY KEY,
           post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
           author_name TEXT NOT NULL, author_email TEXT NOT NULL,
           body TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending'
             CHECK(status IN ('pending','approved','spam')),
           created_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id, status);
         CREATE INDEX IF NOT EXISTS idx_comments_email ON comments(author_email, created_at);
         CREATE TABLE IF NOT EXISTS plugin_state(
           slug TEXT PRIMARY KEY, active INTEGER NOT NULL DEFAULT 0,
           created_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE TABLE IF NOT EXISTS plugin_logs(
           id INTEGER PRIMARY KEY, slug TEXT NOT NULL, level TEXT NOT NULL,
           message TEXT NOT NULL,
           created_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE TABLE IF NOT EXISTS plugin_outbox(
           id INTEGER PRIMARY KEY, plugin_slug TEXT NOT NULL, to_addr TEXT NOT NULL,
           subject TEXT NOT NULL, body TEXT NOT NULL,
           status TEXT NOT NULL DEFAULT 'queued',
           created_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE TABLE IF NOT EXISTS import_map(
           guid TEXT PRIMARY KEY,
           post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
           source TEXT NOT NULL DEFAULT 'wxr',
           imported_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE TABLE IF NOT EXISTS redirects(
           id INTEGER PRIMARY KEY, source TEXT UNIQUE NOT NULL,
           target TEXT NOT NULL, code INTEGER NOT NULL DEFAULT 301 CHECK(code IN (301,302)),
           created_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE TABLE IF NOT EXISTS forms(
           id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
           fields_json TEXT NOT NULL DEFAULT '[]',
           created_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE TABLE IF NOT EXISTS form_submissions(
           id INTEGER PRIMARY KEY,
           form_id INTEGER NOT NULL REFERENCES forms(id) ON DELETE CASCADE,
           data_json TEXT NOT NULL, submitter_key TEXT NOT NULL DEFAULT '',
           created_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE INDEX IF NOT EXISTS idx_submissions_form
           ON form_submissions(form_id, submitter_key, created_at);
         CREATE TABLE IF NOT EXISTS api_keys(
           id INTEGER PRIMARY KEY, name TEXT NOT NULL, prefix TEXT NOT NULL,
           key_hash TEXT UNIQUE NOT NULL, scope TEXT NOT NULL DEFAULT 'read'
             CHECK(scope IN ('read','write')),
           created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
           created_at TEXT NOT NULL DEFAULT (datetime('now')),
           last_used_at TEXT, revoked_at TEXT);
         CREATE TABLE IF NOT EXISTS mcp_audit(
           id INTEGER PRIMARY KEY,
           key_id INTEGER REFERENCES api_keys(id) ON DELETE SET NULL,
           method TEXT NOT NULL DEFAULT '', tool TEXT NOT NULL DEFAULT '',
           ok INTEGER NOT NULL DEFAULT 1, detail TEXT NOT NULL DEFAULT '',
           created_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE INDEX IF NOT EXISTS idx_mcp_audit_key ON mcp_audit(key_id, created_at);
         CREATE TABLE IF NOT EXISTS password_resets(
           token_hash TEXT PRIMARY KEY,
           user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
           expires_at TEXT NOT NULL, used_at TEXT,
           created_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE TABLE IF NOT EXISTS reset_attempts(
           email_key TEXT NOT NULL,
           attempted_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE INDEX IF NOT EXISTS idx_reset_attempts ON reset_attempts(email_key, attempted_at);
         CREATE TABLE IF NOT EXISTS totp_pending(
           token_hash TEXT PRIMARY KEY,
           user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
           expires_at TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS totp_attempts(
           user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
           attempted_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE INDEX IF NOT EXISTS idx_totp_attempts ON totp_attempts(user_id, attempted_at);
         CREATE TABLE IF NOT EXISTS totp_recovery_codes(
           id INTEGER PRIMARY KEY,
           user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
           code_hash TEXT NOT NULL, used_at TEXT);
         CREATE TABLE IF NOT EXISTS revisions(
           id INTEGER PRIMARY KEY,
           post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
           title TEXT NOT NULL, content TEXT NOT NULL, slug TEXT NOT NULL,
           status TEXT NOT NULL, publish_at TEXT,
           created_at TEXT NOT NULL DEFAULT (datetime('now')));",
    ).expect("migrate");
    // Upgrade path for the chunk-0 skeleton DB (posts without author/timestamps).
    let column_exists = |table: &str, name: &str| -> bool {
        c.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name=?1)"),
            [name], |r| r.get(0)).unwrap_or(false)
    };
    // Chunk 13: sort_order replaces position as the menu ordering key;
    // remember whether it is new so existing rows can be backfilled once
    // (below) without later migrations clobbering an intentional 0.
    let sort_order_is_new = !column_exists("menu_items", "sort_order");
    for (table, col) in [
        ("posts", "author_id INTEGER"), ("posts", "created_at TEXT"),
        ("posts", "updated_at TEXT"), ("posts", "publish_at TEXT"),
        ("posts", "seo_title TEXT NOT NULL DEFAULT ''"),
        ("posts", "seo_description TEXT NOT NULL DEFAULT ''"),
        ("posts", "blocks_json TEXT NOT NULL DEFAULT ''"),
        ("posts", "lang TEXT NOT NULL DEFAULT 'en'"),
        ("posts", "translation_group TEXT NOT NULL DEFAULT ''"),
        ("users", "totp_secret TEXT NOT NULL DEFAULT ''"),
        ("users", "totp_enabled INTEGER NOT NULL DEFAULT 0"),
        ("media", "width INTEGER NOT NULL DEFAULT 0"),
        ("media", "height INTEGER NOT NULL DEFAULT 0"),
        ("media", "thumb_filename TEXT NOT NULL DEFAULT ''"),
        ("plugin_outbox", "sent_at TEXT"),
        ("plugin_outbox", "error TEXT NOT NULL DEFAULT ''"),
        ("posts", "featured_image TEXT NOT NULL DEFAULT ''"),
        ("posts", "comments_open INTEGER NOT NULL DEFAULT 1"),
        // Chunk 13: nested menus (parent_id 0 = top level, WP-style) +
        // explicit ordering, and media alt text for accessibility/SEO.
        ("menu_items", "parent_id INTEGER NOT NULL DEFAULT 0"),
        ("menu_items", "sort_order INTEGER NOT NULL DEFAULT 0"),
        ("media", "alt_text TEXT NOT NULL DEFAULT ''"),
    ] {
        let name = col.split(' ').next().unwrap();
        if !column_exists(table, name) {
            c.execute(&format!("ALTER TABLE {table} ADD COLUMN {col}"), []).ok();
        }
    }
    if sort_order_is_new {
        // One-time backfill so pre-chunk-13 menus keep their order.
        // `position` stays as the legacy mirror (backup/MCP read it);
        // writers must keep position = sort_order until it is dropped.
        c.execute("UPDATE menu_items SET sort_order=position", []).ok();
    }
}

/// Admin created by `seed` on a fresh install. `generated_password`
/// is `Some` only when no `RUSTYWP_ADMIN_PASS` was set: it is printed
/// to the console once and never stored in plaintext anywhere.
#[allow(dead_code)] // read by tests/embedders; operator path is the console print
pub struct SeededAdmin {
    pub username: String,
    pub generated_password: Option<String>,
}

pub fn seed(c: &Connection) -> Option<SeededAdmin> {
    seed_with(c,
        std::env::var("RUSTYWP_ADMIN_USER").ok(),
        std::env::var("RUSTYWP_ADMIN_PASS").ok())
}

/// `seed` with explicit first-admin credentials (env in production,
/// direct values in tests — env vars are process-global and racy).
pub(crate) fn seed_with(c: &Connection, admin_user: Option<String>,
                        admin_pass: Option<String>) -> Option<SeededAdmin> {
    // Chunk 12: pages get comments off by default (existing installs once).
    if get_setting(c, "chunk12_pages_comments").is_none() {
        c.execute("UPDATE posts SET comments_open=0 WHERE kind='page'", []).ok();
        set_setting(c, "chunk12_pages_comments", "1");
    }
    c.execute_batch(
        "INSERT OR IGNORE INTO settings(key,value) VALUES
           ('site_title','RustyWP 🦀'),
           ('tagline','Your WordPress site, rebuilt in Rust.'),
           ('accent_color','#FF6B4A'),
           ('logo_url',''),
           ('footer_text','Carried home by Rusty. 🦀'),
           ('active_theme','rusty'),
           ('site_url',''),('admin_email',''),('site_languages','en'),('default_language','en');").ok();
    // Sample content: fresh installs only — no posts at all yet AND
    // the seeded marker absent. The marker is what stops resurrection:
    // deleting every sample post (even all posts) must never bring
    // them back on restart. Existing sites get the marker stamped
    // here too, so emptying an old site later cannot seed either.
    // Fail closed if the count query itself fails.
    let empty = c.query_row("SELECT COUNT(*) FROM posts", [], |r| r.get::<_, i64>(0))
        .unwrap_or(1) == 0;
    let fresh = empty && get_setting(c, "sample_content_seeded").is_none();
    if fresh {
        seed_sample_content(c);
    } else if get_setting(c, "sample_content_seeded").is_none() {
        set_setting(c, "sample_content_seeded", "1");
    }
    // First admin, only when no users exist. Env password if set;
    // otherwise a random one-time password printed to the console
    // once — there is no known/default password, ever.
    let count: i64 = c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0)).unwrap_or(0);
    let mut seeded_admin = None;
    if count == 0 {
        let user = admin_user.unwrap_or_else(|| "admin".into()).trim().to_ascii_lowercase();
        let user = if user.is_empty() { "admin".to_string() } else { user };
        let (pass, generated) = match admin_pass.filter(|p| !p.is_empty()) {
            Some(p) => (p, None),
            None => { let p = crate::auth::generate_password(); (p.clone(), Some(p)) }
        };
        let hash = crate::auth::hash_password(&pass).expect("hash admin password");
        c.execute("INSERT INTO users(username,email,password_hash,role) VALUES(?1,'',?2,'admin')",
                  rusqlite::params![user, hash]).expect("seed admin");
        #[cfg(not(test))]
        match &generated {
            Some(p) => eprintln!(
                "[rustywp] ============================================================\n\
                 [rustywp] First admin created — username: {user}\n\
                 [rustywp] One-time password: {p}\n\
                 [rustywp] Shown once. Log in at /admin and change it.\n\
                 [rustywp] (Set RUSTYWP_ADMIN_USER/PASS before first run to choose your own.)\n\
                 [rustywp] ============================================================"),
            None => eprintln!("[rustywp] seeded admin user '{user}' from RUSTYWP_ADMIN_USER/PASS"),
        }
        seeded_admin = Some(SeededAdmin { username: user, generated_password: generated });
    }
    if fresh {
        // Byline for the sample posts: the first admin, once one exists.
        c.execute(
            "UPDATE posts SET author_id=(SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1)
             WHERE author_id IS NULL AND slug IN
               ('hello-rusty','designing-in-the-open-one-shell-at-a-time',
                'your-migration-score-explained-honestly','no-more-white-screen-fridays',
                'themes-without-tears-child-themes-101','your-agent-drafts-you-publish')",
            []).ok();
    }
    seeded_admin
}

/// Fresh-install sample content: six published sample posts (the set
/// Shayan approved on the theme homepage), an About page, and a primary
/// menu (Home / News category / About page). Categories News/Guides/
/// Design (+ Uncategorized), tags Rust/Themes. There is no excerpt
/// column — excerpts derive from content — so each post opens with its
/// excerpt paragraph and repeats it as `seo_description`.
/// Featured covers are geometric SVGs in the theme palette, embedded
/// in the built-in theme (`themes/rusty/assets/cover-*.svg`, served at
/// /theme-assets/assets/… with the built-in as fallback in the theme
/// chain, so they survive a theme switch and need no uploads seeding).
/// Posts are inserted oldest-first (Hello Rusty first) because lists
/// order by id DESC — that puts "Your agent drafts" on top, matching
/// the approved homepage. Every insert is OR IGNORE / existence-
/// checked, so re-running on a partially seeded DB is safe; the
/// caller stamps `sample_content_seeded` so deleted samples (even
/// deleting every post) never come back.
fn seed_sample_content(c: &Connection) {
    c.execute_batch(
        "INSERT OR IGNORE INTO categories(slug,name) VALUES
           ('uncategorized','Uncategorized'),('news','News'),
           ('guides','Guides'),('design','Design');",
    ).ok();
    c.execute(
        "INSERT OR IGNORE INTO posts(slug,title,content,kind,comments_open)
         VALUES('about','About','<p>Tell your visitors who you are. Carried home by Rusty.</p>','page',0)",
        [],
    ).ok();
    // (slug, title, category, tag, cover, excerpt, body-after-excerpt)
    let samples: [(&str, &str, &str, &str, &str, &str, &str); 6] = [
        ("hello-rusty", "Hello Rusty 🦀", "News", "Themes", "cover-hello.svg",
         "Welcome to your new site — your WordPress site, rebuilt in Rust.           This sample post shows how a published post looks on the home page,           in the News category, and in search and RSS. Edit it, replace it,           or delete it whenever you are ready; Rusty will not bring it back.",
         "<p>Categories like News, Guides and Design keep posts organised,           the primary menu links Home, News and your About page, and every           post gets a cover, an excerpt and a byline like the ones on these           cards. The other five sample posts are a quick tour — keep the           ones you like, delete the rest. Carried home by Rusty. 🦀</p>"),
        ("designing-in-the-open-one-shell-at-a-time",
         "Designing in the open, one shell at a time", "Design", "Rust",
         "cover-designing.svg",
         "Flat ground, one accent, real type hierarchy. How the new Rusty           theme got its ink edges and hard shadows — and why there are no           gradient blobs anywhere near it.",
         "<p>The built-in theme is deliberately plain-spoken: warm cream,           one coral accent you can change in the Customizer, and cards with           honest borders instead of soft blur. Dark mode follows your           visitor, motion respects reduced-motion settings, and the page           reads fine with JavaScript off.</p>          <p>Want your own look? Make a child theme and override only the           templates you touch — the next sample post shows how.</p>"),
        ("your-migration-score-explained-honestly",
         "Your migration score, explained honestly", "Guides", "Rust",
         "cover-migration.svg",
         "92/100 means almost home, not home. Plugin by plugin: built-in,           auto-converted, needs review, or manual. Partial means partial.",
         "<p>WP2Rust reads a WordPress backup and scores every plugin and           the theme before anything moves. Built-in equivalents and clean           conversions score high; page builders, shops and membership           plugins are labelled manual, in the open, not hidden in fine           print.</p>          <p>The score is a planning tool, not a promise: a heavy homepage           builder hurts more than a quiet spam filter, and the report says           which is which so you can decide with eyes open.</p>"),
        ("no-more-white-screen-fridays", "No more white-screen Fridays",
         "News", "Rust", "cover-white-screen.svg",
         "PHP called. It wants its updates back. We said no — politely,           with a rollback ready.",
         "<p>One binary, one database file, no plugin update roulette on a           Friday afternoon. Plugins run in a sandboxed box with declared           permissions, so a bad plugin gets logged and isolated instead of           taking the whole site down with it.</p>          <p>Before any big change, export a backup from Admin → Backup.           If the change goes sideways, restore it and you are back where           you started — that is the rollback, no drama.</p>"),
        ("themes-without-tears-child-themes-101",
         "Themes without tears: child themes 101", "Design", "Rust",
         "cover-themes.svg",
         "Override only what you change. The built-in theme is the final           fallback, so a broken template never takes the site down.",
         "<p>A child theme is a folder with a theme.toml that names its           parent, plus the templates you actually want to change.           Everything else — header, footer, archives, search — keeps           coming from the parent, so updates stay painless.</p>          <p>Templates are minijinja with autoescaping on: familiar loops           and conditionals for WordPress developers, without PHP in the           theme. Scaffold one with <code>rustywp new theme my-theme</code>           and edit away.</p>"),
        ("your-agent-drafts-you-publish", "Your agent drafts. You publish.",
         "Guides", "Rust", "cover-agent.svg",
         "MCP read tools return published content only, and publish needs           your explicit confirm. That is the whole deal.",
         "<p>RustyWP speaks MCP, so an AI agent can search your published           posts, draft new ones and tidy up — with a scoped API key you           create in Admin → API Keys. Read keys never see drafts; write           keys touch only their own drafts.</p>          <p>Publishing is the one step an agent cannot take alone: it           needs your explicit confirm, every time. Your agent drafts.           You publish. That is the whole deal.</p>"),
    ];
    for (slug, title, category, tag, cover, excerpt, body) in samples {
        let content = format!("<p>{excerpt}</p>{body}");
        c.execute(
            "INSERT OR IGNORE INTO posts
               (slug,title,content,kind,seo_description,featured_image,comments_open)
             VALUES(?1,?2,?3,'post',?4,?5,1)",
            rusqlite::params![slug, title, content, excerpt,
                              format!("/theme-assets/assets/{cover}")],
        ).ok();
        if let Ok(id) = c.query_row::<i64, _, _>(
            "SELECT id FROM posts WHERE slug=?1", [slug], |r| r.get(0)) {
            assign_terms(c, id, category, tag);
        }
    }
    // Primary menu, only when the site has no menu at all — never steal
    // or duplicate a menu someone already made.
    let menus: i64 = c.query_row("SELECT COUNT(*) FROM menus", [], |r| r.get(0)).unwrap_or(1);
    if menus == 0
        && c.execute("INSERT INTO menus(name,is_primary) VALUES('Primary',1)", []).is_ok() {
            let menu_id = c.last_insert_rowid();
            let about_id: Option<i64> = c.query_row(
                "SELECT id FROM posts WHERE slug='about'", [], |r| r.get(0)).ok();
            // position mirrors sort_order (legacy readers: backup/MCP).
            for (label, url, post_id, order) in [
                ("Home", "/", None, 0i64),
                ("News", "/category/news", None, 1),
                ("About", "", about_id, 2),
            ] {
                c.execute(
                    "INSERT INTO menu_items(menu_id,label,url,post_id,position,parent_id,sort_order)
                     VALUES(?1,?2,?3,?4,?5,0,?5)",
                    rusqlite::params![menu_id, label, url, post_id, order],
                ).ok();
            }
    }
    set_setting(c, "sample_content_seeded", "1");
}

pub fn get_setting(c: &Connection, key: &str) -> Option<String> {
    c.query_row("SELECT value FROM settings WHERE key=?1", [key], |r| r.get(0)).ok()
}

pub fn set_setting(c: &Connection, key: &str, value: &str) {
    c.execute("INSERT INTO settings(key,value) VALUES(?1,?2)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value",
              rusqlite::params![key, value]).ok();
}

pub fn site_title(c: &Connection) -> String {
    get_setting(c, "site_title").unwrap_or_else(|| "RustyWP 🦀".into())
}

fn terms_for(c: &Connection, table: &str, join: &str, fk: &str, post_id: i64) -> Vec<String> {
    let sql = format!("SELECT t.name FROM {table} t JOIN {join} j ON j.{fk}=t.id WHERE j.post_id=?1 ORDER BY t.name");
    let mut st = match c.prepare(&sql) { Ok(s) => s, Err(_) => return vec![] };
    st.query_map([post_id], |r| r.get(0)).map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default()
}

pub fn post_terms(c: &Connection, post_id: i64) -> (Vec<String>, Vec<String>) {
    (terms_for(c, "categories", "post_categories", "category_id", post_id),
     terms_for(c, "tags", "post_tags", "tag_id", post_id))
}

const POST_COLS: &str = "id,slug,title,content,kind,status,author_id,publish_at,seo_title,seo_description,blocks_json,lang,translation_group,featured_image,comments_open,COALESCE(created_at,'')";

fn row_post(r: &rusqlite::Row) -> rusqlite::Result<Post> {
    Ok(Post {
        id: r.get(0)?, slug: r.get(1)?, title: r.get(2)?, content: r.get(3)?,
        kind: r.get(4)?, status: r.get(5)?, author_id: r.get(6)?,
        categories: vec![], tags: vec![], publish_at: r.get(7)?,
        meta: Default::default(), seo_title: r.get(8)?, seo_description: r.get(9)?,
        blocks_json: r.get(10)?, lang: r.get(11)?, translation_group: r.get(12)?,
        featured_image: r.get(13)?, comments_open: r.get::<_, i64>(14)? != 0,
        created_at: r.get(15)?, author_name: String::new(),
    })
}

fn hydrate(c: &Connection, p: &mut Post) {
    if let Some(aid) = p.author_id {
        p.author_name = c.query_row("SELECT username FROM users WHERE id=?1", [aid], |r| r.get(0)).unwrap_or_default();
    }
    let (cats, tags) = post_terms(c, p.id);
    p.categories = cats;
    p.tags = tags;
    p.meta = post_meta(c, p.id);
}

pub fn list_posts(c: &Connection, published_only: bool) -> Vec<Post> {
    let sql = if published_only {
        format!("SELECT {POST_COLS} FROM posts WHERE {VISIBLE} ORDER BY id DESC")
    } else {
        format!("SELECT {POST_COLS} FROM posts ORDER BY id DESC")
    };
    let mut st = c.prepare(&sql).unwrap();
    let mut posts: Vec<Post> = st.query_map([], row_post)
        .unwrap().filter_map(|x| x.ok()).collect();
    for p in &mut posts { hydrate(c, p); }
    posts
}

/// Publicly visible post by slug (drafts/scheduled return None).
pub fn visible_post_by_slug(c: &Connection, slug: &str) -> Option<Post> {
    let mut p = c.query_row(
        &format!("SELECT {POST_COLS} FROM posts WHERE slug=?1 AND {VISIBLE}"),
        [slug], row_post).ok()?;
    hydrate(c, &mut p);
    Some(p)
}

/// Search visible posts/pages/CPT entries by title/content. LIKE wildcards
/// in the query are escaped so `%`/`_` search literally.
pub fn search_posts(c: &Connection, q: &str) -> Vec<Post> {
    let escaped = q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
    let pattern = format!("%{escaped}%");
    let sql = format!(
        "SELECT {POST_COLS} FROM posts WHERE {VISIBLE}
         AND (title LIKE ?1 ESCAPE '\\' OR content LIKE ?1 ESCAPE '\\')
         ORDER BY id DESC LIMIT 50");
    let mut st = match c.prepare(&sql) { Ok(s) => s, Err(_) => return vec![] };
    let mut posts: Vec<Post> = st.query_map([&pattern], row_post)
        .map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default();
    for p in &mut posts { hydrate(c, p); }
    posts
}

pub fn get_post(c: &Connection, id: i64) -> Option<Post> {
    let mut p = c.query_row(
        &format!("SELECT {POST_COLS} FROM posts WHERE id=?1"), [id], row_post).ok()?;
    hydrate(c, &mut p);
    Some(p)
}

/// Visible posts in a category/tag (by slug), newest first.
pub fn term_archive(c: &Connection, taxonomy: &str, slug: &str) -> Option<(String, Vec<Post>)> {
    let (table, join, fk) = if taxonomy == "category" {
        ("categories", "post_categories", "category_id")
    } else { ("tags", "post_tags", "tag_id") };
    let name: String = c.query_row(&format!("SELECT name FROM {table} WHERE slug=?1"), [slug], |r| r.get(0)).ok()?;
    let cols = "posts.id,posts.slug,posts.title,posts.content,posts.kind,posts.status,posts.author_id,posts.publish_at,posts.seo_title,posts.seo_description,posts.blocks_json,posts.lang,posts.translation_group,posts.featured_image,posts.comments_open,COALESCE(posts.created_at,'')";
    let sql = format!("SELECT {cols} FROM posts JOIN {join} ON {join}.post_id=posts.id
        JOIN {table} ON {table}.id={join}.{fk}
        WHERE {table}.slug=?1 AND kind='post' AND {VISIBLE} ORDER BY posts.id DESC");
    let mut st = c.prepare(&sql).ok()?;
    let mut posts: Vec<Post> = st.query_map([slug], row_post).ok()?
        .filter_map(|x| x.ok()).collect();
    for p in &mut posts { hydrate(c, p); }
    Some((name, posts))
}
pub fn list_terms(c: &Connection, taxonomy: &str) -> Vec<(String,String,i64)> {
    let (table, join, fk) = if taxonomy=="category" {("categories","post_categories","category_id")} else {("tags","post_tags","tag_id")};
    let sql=format!("SELECT t.slug,t.name,COUNT(j.post_id) FROM {table} t LEFT JOIN {join} j ON j.{fk}=t.id GROUP BY t.id ORDER BY t.name");
    let mut st=match c.prepare(&sql){Ok(s)=>s,Err(_)=>return vec![]};
    st.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map(|x|x.filter_map(|y|y.ok()).collect()).unwrap_or_default()
}
pub fn default_language(c:&Connection)->String{ get_setting(c,"default_language").filter(|v|valid_lang(v)).unwrap_or_else(||"en".into()) }

// ---------- custom fields ----------
pub fn post_meta(c: &Connection, post_id: i64) -> std::collections::BTreeMap<String, String> {
    let mut st = match c.prepare("SELECT key,value FROM post_meta WHERE post_id=?1 ORDER BY key") {
        Ok(s) => s, Err(_) => return Default::default(),
    };
    st.query_map([post_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default()
}

/// Replace all custom fields for a post.
pub fn set_meta(c: &Connection, post_id: i64, meta: &std::collections::BTreeMap<String, String>) {
    c.execute("DELETE FROM post_meta WHERE post_id=?1", [post_id]).ok();
    for (k, v) in meta {
        c.execute("INSERT INTO post_meta(post_id,key,value) VALUES(?1,?2,?3)",
                  rusqlite::params![post_id, k, v]).ok();
    }
}

// ---------- custom post types ----------
pub fn list_types(c: &Connection) -> Vec<PostType> {
    let mut st = match c.prepare("SELECT id,slug,label FROM post_types ORDER BY label") {
        Ok(s) => s, Err(_) => return vec![],
    };
    st.query_map([], |r| Ok(PostType { id: r.get(0)?, slug: r.get(1)?, label: r.get(2)? }))
        .map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default()
}

/// A kind is valid if built-in (post/page) or a registered custom type.
pub fn kind_exists(c: &Connection, kind: &str) -> bool {
    kind == "post" || kind == "page" || c.query_row(
        "SELECT EXISTS(SELECT 1 FROM post_types WHERE slug=?1)", [kind],
        |r| r.get::<_, bool>(0)).unwrap_or(false)
}

pub fn kind_label(c: &Connection, kind: &str) -> String {
    match kind {
        "post" => "Posts".into(),
        "page" => "Pages".into(),
        _ => c.query_row("SELECT label FROM post_types WHERE slug=?1", [kind],
                         |r| r.get(0)).unwrap_or_else(|_| kind.to_string()),
    }
}

// ---------- menus ----------
/// One menu item row (chunk 13). `parent_id` 0 = top level (WP-style);
/// a child points at its parent item's id in the same menu. `sort_order`
/// is the ordering key; `position` is its legacy mirror — writers must
/// set both to the same value until backup/MCP stop reading `position`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub struct MenuItem {
    pub id: i64,
    pub menu_id: i64,
    pub label: String,
    pub url: String,
    pub post_id: Option<i64>,
    pub parent_id: i64,
    pub sort_order: i64,
    pub position: i64,
}

/// All items of one menu, flat, in display order
/// (`sort_order`, then legacy `position`, then id). Nesting is the
/// caller's job: group by `parent_id` (0 = top level).
#[allow(dead_code)]
pub fn list_menu_items(c: &Connection, menu_id: i64) -> Vec<MenuItem> {
    let mut st = match c.prepare(
        "SELECT id,menu_id,label,url,post_id,parent_id,sort_order,position
         FROM menu_items WHERE menu_id=?1 ORDER BY sort_order, position, id") {
        Ok(s) => s, Err(_) => return vec![],
    };
    st.query_map([menu_id], |r| Ok(MenuItem {
        id: r.get(0)?, menu_id: r.get(1)?, label: r.get(2)?, url: r.get(3)?,
        post_id: r.get(4)?, parent_id: r.get(5)?, sort_order: r.get(6)?,
        position: r.get(7)?,
    })).map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default()
}

/// Items of the primary menu (else earliest menu) that are safe to show
/// publicly: custom-URL items always; post-linked items only while the
/// target is visible, so draft/scheduled titles never leak via the header.
/// Flat list in `sort_order` order (children inline after their parent
/// when sort_order says so); nested rendering groups by `parent_id`
/// via [`list_menu_items`] instead.
pub fn public_menu_items(c: &Connection) -> Vec<(String, String)> {
    let menu_id: Option<i64> = c.query_row(
        "SELECT id FROM menus ORDER BY is_primary DESC, id ASC LIMIT 1", [],
        |r| r.get(0)).ok();
    let Some(menu_id) = menu_id else { return vec![] };
    let mut st = match c.prepare(
        "SELECT mi.label, mi.url, mi.post_id, p.slug, p.title,
                (p.id IS NOT NULL AND p.status='publish'
                 AND (p.publish_at IS NULL OR p.publish_at <= datetime('now')))
         FROM menu_items mi LEFT JOIN posts p ON p.id = mi.post_id
         WHERE mi.menu_id=?1 ORDER BY mi.sort_order, mi.position, mi.id") {
        Ok(s) => s, Err(_) => return vec![],
    };
    type MenuRow = (String, String, Option<i64>, Option<String>, Option<String>, bool);
    let rows: Vec<MenuRow> =
        st.query_map([menu_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?,
                                        r.get(3)?, r.get(4)?, r.get(5)?)))
          .map(|x| x.filter_map(|y| y.ok()).collect()).unwrap_or_default();
    rows.into_iter().filter_map(|(label, url, post_id, slug, title, visible)| {
        if post_id.is_some() {
            if !visible { return None; }
            let label = if label.trim().is_empty() { title.unwrap_or_default() } else { label };
            Some((label, format!("/{}", slug.unwrap_or_default())))
        } else if url.is_empty() {
            None
        } else {
            Some((label, url))
        }
    }).collect()
}

// ---------- comments ----------
pub fn approved_comments(c: &Connection, post_id: i64) -> Vec<Comment> {
    let mut st = match c.prepare(
        "SELECT cm.id,p.title,p.slug,cm.author_name,cm.author_email,
                cm.body,cm.status,cm.created_at
         FROM comments cm JOIN posts p ON p.id=cm.post_id
         WHERE cm.post_id=?1 AND cm.status='approved' ORDER BY cm.id") {
        Ok(s) => s, Err(_) => return vec![],
    };
    st.query_map([post_id], |r| Ok(Comment {
        id: r.get(0)?, post_title: r.get(1)?, post_slug: r.get(2)?,
        author_name: r.get(3)?, author_email: r.get(4)?, body: r.get(5)?,
        status: r.get(6)?, created_at: r.get(7)?,
    })).map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default()
}

// ---------- revisions ----------
/// Snapshot the current version before an update/restore. Keeps latest 50.
pub fn save_revision(c: &Connection, p: &Post) {
    c.execute(
        "INSERT INTO revisions(post_id,title,content,slug,status,publish_at)
         VALUES(?1,?2,?3,?4,?5,?6)",
        rusqlite::params![p.id, p.title, p.content, p.slug, p.status, p.publish_at]).ok();
    c.execute(
        "DELETE FROM revisions WHERE post_id=?1 AND id NOT IN
         (SELECT id FROM revisions WHERE post_id=?1 ORDER BY id DESC LIMIT 50)",
        [p.id]).ok();
}

pub fn list_revisions(c: &Connection, post_id: i64) -> Vec<Revision> {
    let mut st = match c.prepare(
        "SELECT id,title,content,slug,status,publish_at,created_at
         FROM revisions WHERE post_id=?1 ORDER BY id DESC") {
        Ok(s) => s, Err(_) => return vec![],
    };
    st.query_map([post_id], |r| Ok(Revision {
        id: r.get(0)?, title: r.get(1)?, content: r.get(2)?,
        slug: r.get(3)?, status: r.get(4)?, publish_at: r.get(5)?, created_at: r.get(6)?,
    })).map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default()
}

/// Canonical base URL from settings (no trailing slash), '' if unset.
/// Re-validated so a poisoned DB value cannot inject into SEO tags.
pub fn site_url(c: &Connection) -> String {
    let raw = get_setting(c, "site_url").unwrap_or_default();
    let raw = raw.trim().trim_end_matches('/');
    if valid_site_url(raw) { raw.to_string() } else { String::new() }
}

pub fn valid_site_url(s: &str) -> bool {
    if s.is_empty() { return true; }
    if s.len() > 500 || s.chars().any(|c| c.is_whitespace() || c.is_control()
        || matches!(c, '"' | '\'' | '<' | '>' | '\\')) { return false; }
    let rest = match s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")) {
        Some(r) => r, None => return false,
    };
    let host = rest.split('/').next().unwrap_or("");
    !host.is_empty() && !host.contains('@')
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
}

/// Redirect lookup for a normalized path (no query, leading slash).
pub fn redirect_for(c: &Connection, path: &str) -> Option<(String, i64)> {
    c.query_row("SELECT target,code FROM redirects WHERE source=?1", [path],
                |r| Ok((r.get(0)?, r.get(1)?))).ok()
}

/// Valid language code: 2-3 letter primary + optional -XX region (en, fi, pt-BR).
pub fn valid_lang(s: &str) -> bool {
    let mut parts = s.split('-');
    let primary = parts.next().unwrap_or("");
    (2..=3).contains(&primary.len()) && primary.bytes().all(|b| b.is_ascii_lowercase())
        && match parts.next() {
            None => true,
            Some(r) => parts.next().is_none() && r.len() == 2
                && r.bytes().all(|b| b.is_ascii_uppercase()),
        }
}
pub fn site_languages(c: &Connection) -> Vec<String> {
    get_setting(c, "site_languages").unwrap_or_else(|| "en".into())
        .split(',').map(|s| s.trim().to_string())
        .filter(|s| valid_lang(s)).take(20).collect()
}
/// Visible translations of a post (same group, incl. itself), lang -> slug.
pub fn translations(c: &Connection, p: &Post) -> Vec<(String, String, String)> {
    if p.translation_group.is_empty() {
        return vec![(p.lang.clone(), p.slug.clone(), p.title.clone())];
    }
    let mut st = match c.prepare(&format!(
        "SELECT lang,slug,title FROM posts WHERE translation_group=?1 AND {VISIBLE} ORDER BY lang")) {
        Ok(s) => s, Err(_) => return vec![],
    };
    st.query_map([&p.translation_group], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default()
}

/// Replace a post's categories/tags from comma-separated names (created if new).
pub fn assign_terms(c: &Connection, post_id: i64, categories_csv: &str, tags_csv: &str) {
    assign(c, post_id, "categories", "post_categories", "category_id", categories_csv);
    assign(c, post_id, "tags", "post_tags", "tag_id", tags_csv);
}

fn assign(c: &Connection, post_id: i64, table: &str, join: &str, fk: &str, csv: &str) {
    c.execute(&format!("DELETE FROM {join} WHERE post_id=?1"), [post_id]).ok();
    let mut seen = std::collections::HashSet::new();
    // Cap count/length so a giant CSV cannot flood the terms tables.
    for name in csv.split(',').map(|s| s.trim()).filter(|s| !s.is_empty() && s.chars().count() <= 100)
        .filter(|s| seen.insert(slugify(s))).take(50) {
        let slug = slugify(name);
        c.execute(&format!("INSERT OR IGNORE INTO {table}(slug,name) VALUES(?1,?2)"),
                  rusqlite::params![slug, name]).ok();
        if let Ok(term_id) = c.query_row::<i64, _, _>(
            &format!("SELECT id FROM {table} WHERE slug=?1"), [&slug], |r| r.get(0)) {
            c.execute(&format!("INSERT OR IGNORE INTO {join}(post_id,{fk}) VALUES(?1,?2)"),
                      rusqlite::params![post_id, term_id]).ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn slugify_basic() {
        assert_eq!(slugify("Hello Rusty! 🦀"), "hello-rusty");
        assert_eq!(slugify("  --Weird__Title-- "), "weird-title");
        assert_eq!(slugify("🦀🦀"), "untitled");
    }
    #[test]
    fn seed_admin_generated_password_no_default() {
        let c = Connection::open_in_memory().unwrap();
        migrate(&c);
        let seeded = seed_with(&c, None, None).expect("first seed creates admin");
        assert_eq!(seeded.username, "admin");
        let pass = seeded.generated_password.expect("generated when no env pass");
        assert_eq!(pass.len(), 23, "20 chars + 3 group dashes: {pass}");
        assert_ne!(pass, "rusty-admin");
        assert!(crate::auth::login(&c, "admin", &pass).is_some(), "generated password logs in");
        assert!(crate::auth::login(&c, "admin", "rusty-admin").is_none(), "old default is dead");
        assert!(seed_with(&c, None, None).is_none(), "restart creates no second admin");
        // A different fresh install gets a different password.
        let c2 = Connection::open_in_memory().unwrap();
        migrate(&c2);
        let pass2 = seed_with(&c2, None, None).unwrap().generated_password.unwrap();
        assert_ne!(pass, pass2);
    }
    #[test]
    fn seed_admin_env_password_kept() {
        let c = Connection::open_in_memory().unwrap();
        migrate(&c);
        let seeded = seed_with(&c, Some("You".into()), Some("a-long-password".into()))
            .expect("env seed");
        assert_eq!(seeded.username, "you");
        assert!(seeded.generated_password.is_none(), "env pass: nothing generated/printed");
        assert!(crate::auth::login(&c, "you", "a-long-password").is_some());
        // Empty env pass counts as unset -> generated, never empty/default.
        let c2 = Connection::open_in_memory().unwrap();
        migrate(&c2);
        let seeded2 = seed_with(&c2, None, Some(String::new())).unwrap();
        assert!(seeded2.generated_password.is_some());
    }
    #[test]
    fn schema_seed_and_terms() {
        let c = Connection::open_in_memory().unwrap();
        migrate(&c);
        let _ = seed(&c);
        assert_eq!(site_title(&c), "RustyWP 🦀");
        let posts = list_posts(&c, true);
        assert_eq!(posts.len(), 7); // 6 sample posts + About page
        let id = posts[0].id;
        assign_terms(&c, id, "News, Rust", "cms, wasm");
        let (cats, tags) = post_terms(&c, id);
        assert_eq!(cats, vec!["News", "Rust"]);
        assert_eq!(tags, vec!["cms", "wasm"]);
        // admin seeded exactly once
        let _ = seed(&c);
        let n: i64 = c.query_row("SELECT COUNT(*) FROM users WHERE role='admin'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
    }
    #[test]
    fn fresh_seed_sample_content_idempotent() {
        let c = Connection::open_in_memory().unwrap();
        migrate(&c);
        let _ = seed(&c);
        // Categories: News + Guides + Design (+ legacy Uncategorized).
        let cats: Vec<String> = {
            let mut st = c.prepare("SELECT slug FROM categories ORDER BY slug").unwrap();
            st.query_map([], |r| r.get(0)).unwrap().filter_map(|x| x.ok()).collect()
        };
        assert_eq!(cats, vec!["design", "guides", "news", "uncategorized"]);
        // Six sample posts, newest first = approved homepage order,
        // each with category, tag, embedded cover, excerpt, byline.
        let posts: Vec<Post> = list_posts(&c, true).into_iter()
            .filter(|p| p.kind == "post").collect();
        assert_eq!(posts.iter().map(|p| p.title.as_str()).collect::<Vec<_>>(), vec![
            "Your agent drafts. You publish.",
            "Themes without tears: child themes 101",
            "No more white-screen Fridays",
            "Your migration score, explained honestly",
            "Designing in the open, one shell at a time",
            "Hello Rusty 🦀",
        ]);
        let expect_terms = [
            (vec!["Guides"], vec!["Rust"], "cover-agent.svg"),
            (vec!["Design"], vec!["Rust"], "cover-themes.svg"),
            (vec!["News"], vec!["Rust"], "cover-white-screen.svg"),
            (vec!["Guides"], vec!["Rust"], "cover-migration.svg"),
            (vec!["Design"], vec!["Rust"], "cover-designing.svg"),
            (vec!["News"], vec!["Themes"], "cover-hello.svg"),
        ];
        for (post, (cats, tags, cover)) in posts.iter().zip(expect_terms) {
            assert_eq!(post.categories, cats, "{}", post.slug);
            assert_eq!(post.tags, tags, "{}", post.slug);
            assert_eq!(post.featured_image,
                       format!("/theme-assets/assets/{cover}"), "{}", post.slug);
            assert!(!post.seo_description.is_empty(), "excerpt: {}", post.slug);
            assert!(post.content.contains(&post.seo_description[..40]),
                    "excerpt opens content: {}", post.slug);
            assert!(post.author_id.is_some(), "admin byline: {}", post.slug);
            assert_eq!(post.status, "publish");
        }
        let hello = visible_post_by_slug(&c, "hello-rusty").unwrap();
        assert!(hello.content.contains("sample post"), "derived excerpt source");
        let about = visible_post_by_slug(&c, "about").unwrap();
        assert!(!about.comments_open, "pages ship comments-off");
        // Primary menu: Home / News category / About page, in order.
        assert_eq!(public_menu_items(&c), vec![
            ("Home".to_string(), "/".to_string()),
            ("News".to_string(), "/category/news".to_string()),
            ("About".to_string(), "/about".to_string()),
        ]);
        let menu_id: i64 = c.query_row(
            "SELECT id FROM menus WHERE is_primary=1", [], |r| r.get(0)).unwrap();
        let items = list_menu_items(&c, menu_id);
        assert_eq!(items.len(), 3);
        assert!(items.iter().all(|i| i.parent_id == 0));
        assert_eq!(items.iter().map(|i| i.sort_order).collect::<Vec<_>>(), vec![0, 1, 2]);
        assert_eq!(items.iter().map(|i| i.position).collect::<Vec<_>>(), vec![0, 1, 2],
                   "position mirrors sort_order");
        assert_eq!(items[2].post_id, Some(about.id));
        // Idempotent: seeding again (restart) duplicates nothing.
        let _ = seed(&c);
        let _ = seed(&c);
        for (table, want) in [("posts", 7), ("categories", 4), ("tags", 2),
                              ("menus", 1), ("menu_items", 3), ("users", 1)] {
            let n: i64 = c.query_row(
                &format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0)).unwrap();
            assert_eq!(n, want, "{table} after re-seed");
        }
    }
    #[test]
    fn deleted_sample_content_never_reseeds() {
        let c = Connection::open_in_memory().unwrap();
        migrate(&c);
        let _ = seed(&c);
        // Delete one sample, restart: it stays deleted, others untouched.
        c.execute("DELETE FROM posts WHERE slug='hello-rusty'", []).unwrap();
        let _ = seed(&c);
        assert!(visible_post_by_slug(&c, "hello-rusty").is_none());
        assert_eq!(c.query_row::<i64, _, _>(
            "SELECT COUNT(*) FROM posts WHERE kind='post'", [], |r| r.get(0)).unwrap(), 5);
        // Delete EVERYTHING (posts + page + menu), restart: still no
        // resurrection — the seeded marker, not emptiness, decides.
        c.execute_batch("DELETE FROM menu_items; DELETE FROM menus; DELETE FROM posts;").unwrap();
        let _ = seed(&c);
        let _ = seed(&c);
        for table in ["posts", "menus", "menu_items"] {
            let n: i64 = c.query_row(
                &format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0)).unwrap();
            assert_eq!(n, 0, "{table} must stay empty after delete-all + restart");
        }
    }
    #[test]
    fn seed_never_backfills_existing_site() {
        let c = Connection::open_in_memory().unwrap();
        migrate(&c);
        c.execute("INSERT INTO posts(slug,title,kind) VALUES('mine','Mine','post')", []).unwrap();
        let _ = seed(&c);
        // No sample post/page/categories/menu on a site that has content.
        for (sql, want) in [
            ("SELECT COUNT(*) FROM posts", 1),
            ("SELECT COUNT(*) FROM categories", 0),
            ("SELECT COUNT(*) FROM menus", 0),
            ("SELECT COUNT(*) FROM menu_items", 0),
        ] {
            let n: i64 = c.query_row(sql, [], |r| r.get(0)).unwrap();
            assert_eq!(n, want, "{sql}");
        }
        assert!(visible_post_by_slug(&c, "mine").is_some());
        // Emptying an established site later must not trigger seeding.
        c.execute("DELETE FROM posts", []).unwrap();
        let _ = seed(&c);
        assert_eq!(c.query_row::<i64, _, _>(
            "SELECT COUNT(*) FROM posts", [], |r| r.get(0)).unwrap(), 0);
    }
    #[test]
    fn chunk13_columns_migrate_and_backfill_once() {
        // Pre-chunk-13 menu_items/media (no parent_id/sort_order/alt_text).
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE menus(id INTEGER PRIMARY KEY, name TEXT NOT NULL,
               is_primary INTEGER NOT NULL DEFAULT 0,
               created_at TEXT NOT NULL DEFAULT (datetime('now')));
             CREATE TABLE menu_items(id INTEGER PRIMARY KEY,
               menu_id INTEGER NOT NULL, label TEXT NOT NULL DEFAULT '',
               url TEXT NOT NULL DEFAULT '', post_id INTEGER,
               position INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE media(id INTEGER PRIMARY KEY, filename TEXT NOT NULL,
               original_name TEXT NOT NULL, mime TEXT NOT NULL DEFAULT '',
               size INTEGER NOT NULL DEFAULT 0, uploaded_by INTEGER,
               created_at TEXT NOT NULL DEFAULT (datetime('now')));
             INSERT INTO menus(id,name,is_primary) VALUES(1,'Main',1);
             INSERT INTO menu_items(menu_id,label,url,position) VALUES(1,'B','/b',7),(1,'A','/a',3);
             INSERT INTO media(filename,original_name) VALUES('x.png','x.png');",
        ).unwrap();
        migrate(&c);
        let items = list_menu_items(&c, 1);
        assert_eq!(items.iter().map(|i| i.label.as_str()).collect::<Vec<_>>(),
                   vec!["A", "B"], "sort_order backfilled from position");
        assert_eq!(items.iter().map(|i| (i.parent_id, i.sort_order)).collect::<Vec<_>>(),
                   vec![(0, 3), (0, 7)]);
        let alt: String = c.query_row("SELECT alt_text FROM media", [], |r| r.get(0)).unwrap();
        assert_eq!(alt, "");
        // Backfill is one-time: an intentional sort_order=0 survives
        // later migrations, and new rows default parent_id/sort_order/alt.
        c.execute("UPDATE menu_items SET sort_order=0 WHERE label='B'", []).unwrap();
        migrate(&c);
        let b = list_menu_items(&c, 1).into_iter().find(|i| i.label == "B").unwrap();
        assert_eq!(b.sort_order, 0);
        c.execute("INSERT INTO menu_items(menu_id,label,url) VALUES(1,'C','/c')", []).unwrap();
        let items = list_menu_items(&c, 1);
        let child_parent = items[0].id;
        c.execute("UPDATE menu_items SET parent_id=?1 WHERE label='C'",
                  [child_parent]).unwrap();
        let items = list_menu_items(&c, 1);
        assert_eq!(items.iter().find(|i| i.label == "C").unwrap().parent_id, child_parent);
    }
    #[test]
    fn role_rules() {
        let author = User { id: 7, username: "a".into(), email: "".into(), role: "author".into() };
        assert!(author.can_edit_post(Some(7)));
        assert!(!author.can_edit_post(Some(8)));
        assert!(!author.can_edit_post(None));
        let editor = User { role: "editor".into(), ..author.clone() };
        assert!(editor.can_edit_post(Some(8)) && !editor.is_admin());
    }
}
