//! Database layer: schema, migrations, seed data, shared state.
//! Later chunks (themes/plugins/WXR) build on these tables; keep names stable.
use rusqlite::Connection;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Mutex<Connection>>,
    pub uploads: PathBuf,
}

impl AppState {
    /// Lock the DB, recovering from mutex poisoning instead of cascading
    /// one handler panic into a permanent outage.
    pub fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Sanitize author-supplied HTML (stored-XSS defence). Allowlist of safe
/// formatting tags; scripts, event handlers and javascript: URLs are stripped.
pub fn sanitize_html(html: &str) -> String {
    ammonia::Builder::default()
        .add_tags(["h1","h2","h3","h4","pre","code","blockquote","figure","figcaption"])
        .add_tag_attributes("a", ["href","title"])
        .add_tag_attributes("img", ["src","alt","title","width","height"])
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
const RESERVED_SLUGS: &[&str] = &["admin","up","uploads","wp-json","admin.js","favicon.ico"];

pub fn unique_slug(c: &Connection, base: &str, exclude_id: i64) -> String {
    let base = if RESERVED_SLUGS.contains(&base) { &format!("{base}-page") } else { base };
    let base: &str = base;
    let mut slug = base.to_string();
    let mut n = 2;
    loop {
        let taken: bool = c.query_row(
            "SELECT EXISTS(SELECT 1 FROM posts WHERE slug=?1 AND id<>?2)",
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
           uploaded_by INTEGER, created_at TEXT NOT NULL DEFAULT (datetime('now')));
         CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS login_attempts(
           username TEXT NOT NULL, attempted_at TEXT NOT NULL DEFAULT (datetime('now')));",
    ).expect("migrate");
    // Upgrade path for the chunk-0 skeleton DB (posts without author/timestamps).
    for col in ["author_id INTEGER", "created_at TEXT", "updated_at TEXT"] {
        let name = col.split(' ').next().unwrap();
        let exists: bool = c.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('posts') WHERE name=?1)",
            [name], |r| r.get(0)).unwrap_or(false);
        if !exists {
            c.execute(&format!("ALTER TABLE posts ADD COLUMN {col}"), []).ok();
        }
    }
}

pub fn seed(c: &Connection) {
    c.execute(
        "INSERT OR IGNORE INTO settings(key,value) VALUES('site_title','RustyWP 🦀')", []).ok();
    c.execute_batch(
        "INSERT OR IGNORE INTO posts(slug,title,content,kind) VALUES
           ('hello-rusty','Hello Rusty 🦀','<p>Your WordPress site, rebuilt in Rust.</p>','post'),
           ('about','About','<p>Carried home by Rusty.</p>','page');
         INSERT OR IGNORE INTO categories(slug,name) VALUES('uncategorized','Uncategorized');",
    ).ok();
    // First admin: env override, else documented dev default. Only when no users exist.
    let count: i64 = c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0)).unwrap_or(0);
    if count == 0 {
        let user = std::env::var("RUSTYWP_ADMIN_USER").unwrap_or_else(|_| "admin".into()).trim().to_ascii_lowercase();
        let pass = std::env::var("RUSTYWP_ADMIN_PASS").unwrap_or_else(|_| "rusty-admin".into());
        let hash = crate::auth::hash_password(&pass).expect("hash admin password");
        c.execute("INSERT INTO users(username,email,password_hash,role) VALUES(?1,'',?2,'admin')",
                  rusqlite::params![user, hash]).expect("seed admin");
        eprintln!("[rustywp] seeded admin user '{user}' (set RUSTYWP_ADMIN_USER/PASS before first run to change)");
    }
}

pub fn site_title(c: &Connection) -> String {
    c.query_row("SELECT value FROM settings WHERE key='site_title'", [], |r| r.get(0))
        .unwrap_or_else(|_| "RustyWP 🦀".into())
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

pub fn list_posts(c: &Connection, published_only: bool) -> Vec<Post> {
    let sql = if published_only {
        "SELECT id,slug,title,content,kind,status,author_id FROM posts WHERE status='publish' ORDER BY id DESC"
    } else {
        "SELECT id,slug,title,content,kind,status,author_id FROM posts ORDER BY id DESC"
    };
    let mut st = c.prepare(sql).unwrap();
    let mut posts: Vec<Post> = st.query_map([], |r| Ok(Post {
        id: r.get(0)?, slug: r.get(1)?, title: r.get(2)?, content: r.get(3)?,
        kind: r.get(4)?, status: r.get(5)?, author_id: r.get(6)?,
        categories: vec![], tags: vec![],
    })).unwrap().filter_map(|x| x.ok()).collect();
    for p in &mut posts {
        let (cats, tags) = post_terms(c, p.id);
        p.categories = cats;
        p.tags = tags;
    }
    posts
}

pub fn get_post(c: &Connection, id: i64) -> Option<Post> {
    let mut p = c.query_row(
        "SELECT id,slug,title,content,kind,status,author_id FROM posts WHERE id=?1",
        [id], |r| Ok(Post {
            id: r.get(0)?, slug: r.get(1)?, title: r.get(2)?, content: r.get(3)?,
            kind: r.get(4)?, status: r.get(5)?, author_id: r.get(6)?,
            categories: vec![], tags: vec![],
        })).ok()?;
    let (cats, tags) = post_terms(c, p.id);
    p.categories = cats;
    p.tags = tags;
    Some(p)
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
    fn schema_seed_and_terms() {
        let c = Connection::open_in_memory().unwrap();
        migrate(&c);
        seed(&c);
        assert_eq!(site_title(&c), "RustyWP 🦀");
        let posts = list_posts(&c, true);
        assert_eq!(posts.len(), 2);
        let id = posts[0].id;
        assign_terms(&c, id, "News, Rust", "cms, wasm");
        let (cats, tags) = post_terms(&c, id);
        assert_eq!(cats, vec!["News", "Rust"]);
        assert_eq!(tags, vec!["cms", "wasm"]);
        // admin seeded exactly once
        seed(&c);
        let n: i64 = c.query_row("SELECT COUNT(*) FROM users WHERE role='admin'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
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
