//! Full-site backup export/restore — chunk 5.
//!
//! A backup is a zip: `backup.json` (every content table; user password
//! hashes included, sessions/login attempts excluded) + `media/{file}`
//! for each uploaded file. Treat backups as secrets.
//! Restore validates everything before touching the DB, then swaps
//! content in one transaction (FK-checked) and only then swaps media
//! files. The restoring admin's account + session are preserved so a
//! restore can never lock the operator out.
use crate::db::AppState;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::PathBuf;

pub const MAX_BACKUP_BYTES: usize = 50 * 1024 * 1024;
const MAX_JSON_BYTES: u64 = 32 * 1024 * 1024;
const MAX_MEDIA_FILE: u64 = 10 * 1024 * 1024;
const MAX_ENTRIES: usize = 2000;
const MEDIA_EXT: &[&str] = &["png", "jpg", "jpeg", "gif", "webp", "svg", "pdf", "txt"];

#[derive(Serialize, Deserialize, Default)]
pub struct Backup {
    pub version: u32,
    #[serde(default)] pub exported_at: String,
    #[serde(default)] pub settings: Vec<(String, String)>,
    #[serde(default)] pub users: Vec<UserRow>,
    #[serde(default)] pub post_types: Vec<TypeRow>,
    #[serde(default)] pub posts: Vec<PostRow>,
    #[serde(default)] pub categories: Vec<TermRow>,
    #[serde(default)] pub tags: Vec<TermRow>,
    #[serde(default)] pub post_categories: Vec<(i64, i64)>,
    #[serde(default)] pub post_tags: Vec<(i64, i64)>,
    #[serde(default)] pub post_meta: Vec<(i64, String, String)>,
    #[serde(default)] pub media: Vec<MediaRow>,
    #[serde(default)] pub menus: Vec<MenuRow>,
    #[serde(default)] pub menu_items: Vec<MenuItemRow>,
    #[serde(default)] pub comments: Vec<CommentRow>,
    #[serde(default)] pub redirects: Vec<RedirectRow>,
    #[serde(default)] pub forms: Vec<FormRow>,
    #[serde(default)] pub form_submissions: Vec<SubmissionRow>,
    #[serde(default)] pub plugin_state: Vec<(String, i64)>,
    #[serde(default)] pub import_map: Vec<(String, i64)>,
}

#[derive(Serialize, Deserialize)]
pub struct UserRow { pub id: i64, pub username: String, pub email: String,
                     pub password_hash: String, pub role: String }
#[derive(Serialize, Deserialize)]
pub struct TypeRow { pub id: i64, pub slug: String, pub label: String }
#[derive(Serialize, Deserialize)]
pub struct PostRow { pub id: i64, pub slug: String, pub title: String, pub content: String,
                     pub kind: String, pub status: String, pub author_id: Option<i64>,
                     pub publish_at: Option<String>,
                     #[serde(default)] pub seo_title: String,
                     #[serde(default)] pub seo_description: String,
                     #[serde(default)] pub blocks_json: String }
#[derive(Serialize, Deserialize)]
pub struct TermRow { pub id: i64, pub slug: String, pub name: String }
#[derive(Serialize, Deserialize)]
pub struct MediaRow { pub id: i64, pub filename: String, pub original_name: String,
                      pub mime: String, pub size: i64, pub uploaded_by: Option<i64> }
#[derive(Serialize, Deserialize)]
pub struct MenuRow { pub id: i64, pub name: String, pub is_primary: i64 }
#[derive(Serialize, Deserialize)]
pub struct MenuItemRow { pub id: i64, pub menu_id: i64, pub label: String, pub url: String,
                         pub post_id: Option<i64>, pub position: i64 }
#[derive(Serialize, Deserialize)]
pub struct CommentRow { pub id: i64, pub post_id: i64, pub author_name: String,
                        pub author_email: String, pub body: String, pub status: String,
                        pub created_at: String }
#[derive(Serialize, Deserialize)]
pub struct RedirectRow { pub id: i64, pub source: String, pub target: String, pub code: i64 }
#[derive(Serialize, Deserialize)]
pub struct FormRow { pub id: i64, pub slug: String, pub name: String, pub fields_json: String }
#[derive(Serialize, Deserialize)]
pub struct SubmissionRow { pub id: i64, pub form_id: i64, pub data_json: String,
                           pub submitter_key: String, pub created_at: String }

fn rows<T, F: FnMut(&rusqlite::Row) -> rusqlite::Result<T>>(
    c: &Connection, sql: &str, mut f: F) -> Vec<T> {
    let mut st = match c.prepare(sql) { Ok(s) => s, Err(_) => return vec![] };
    st.query_map([], |r| f(r)).map(|x| x.filter_map(|y| y.ok()).collect())
        .unwrap_or_default()
}

pub fn export(state: &AppState) -> Result<Vec<u8>, String> {
    let (backup, media_files) = {
        let c = state.db();
        let backup = Backup {
            version: 1,
            exported_at: crate::db::now_utc(&c),
            settings: rows(&c, "SELECT key,value FROM settings ORDER BY key",
                |r| Ok((r.get(0)?, r.get(1)?))),
            users: rows(&c, "SELECT id,username,email,password_hash,role FROM users ORDER BY id",
                |r| Ok(UserRow { id: r.get(0)?, username: r.get(1)?, email: r.get(2)?,
                                 password_hash: r.get(3)?, role: r.get(4)? })),
            post_types: rows(&c, "SELECT id,slug,label FROM post_types ORDER BY id",
                |r| Ok(TypeRow { id: r.get(0)?, slug: r.get(1)?, label: r.get(2)? })),
            posts: rows(&c, "SELECT id,slug,title,content,kind,status,author_id,publish_at,seo_title,seo_description,blocks_json FROM posts ORDER BY id",
                |r| Ok(PostRow { id: r.get(0)?, slug: r.get(1)?, title: r.get(2)?,
                    content: r.get(3)?, kind: r.get(4)?, status: r.get(5)?,
                    author_id: r.get(6)?, publish_at: r.get(7)?,
                    seo_title: r.get(8)?, seo_description: r.get(9)?, blocks_json: r.get(10)? })),
            categories: rows(&c, "SELECT id,slug,name FROM categories ORDER BY id",
                |r| Ok(TermRow { id: r.get(0)?, slug: r.get(1)?, name: r.get(2)? })),
            tags: rows(&c, "SELECT id,slug,name FROM tags ORDER BY id",
                |r| Ok(TermRow { id: r.get(0)?, slug: r.get(1)?, name: r.get(2)? })),
            post_categories: rows(&c, "SELECT post_id,category_id FROM post_categories",
                |r| Ok((r.get(0)?, r.get(1)?))),
            post_tags: rows(&c, "SELECT post_id,tag_id FROM post_tags",
                |r| Ok((r.get(0)?, r.get(1)?))),
            post_meta: rows(&c, "SELECT post_id,key,value FROM post_meta",
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))),
            media: rows(&c, "SELECT id,filename,original_name,mime,size,uploaded_by FROM media ORDER BY id",
                |r| Ok(MediaRow { id: r.get(0)?, filename: r.get(1)?, original_name: r.get(2)?,
                                  mime: r.get(3)?, size: r.get(4)?, uploaded_by: r.get(5)? })),
            menus: rows(&c, "SELECT id,name,is_primary FROM menus ORDER BY id",
                |r| Ok(MenuRow { id: r.get(0)?, name: r.get(1)?, is_primary: r.get(2)? })),
            menu_items: rows(&c, "SELECT id,menu_id,label,url,post_id,position FROM menu_items ORDER BY id",
                |r| Ok(MenuItemRow { id: r.get(0)?, menu_id: r.get(1)?, label: r.get(2)?,
                                     url: r.get(3)?, post_id: r.get(4)?, position: r.get(5)? })),
            comments: rows(&c, "SELECT id,post_id,author_name,author_email,body,status,created_at FROM comments ORDER BY id",
                |r| Ok(CommentRow { id: r.get(0)?, post_id: r.get(1)?, author_name: r.get(2)?,
                    author_email: r.get(3)?, body: r.get(4)?, status: r.get(5)?,
                    created_at: r.get(6)? })),
            redirects: rows(&c, "SELECT id,source,target,code FROM redirects ORDER BY id",
                |r| Ok(RedirectRow { id: r.get(0)?, source: r.get(1)?, target: r.get(2)?, code: r.get(3)? })),
            forms: rows(&c, "SELECT id,slug,name,fields_json FROM forms ORDER BY id",
                |r| Ok(FormRow { id: r.get(0)?, slug: r.get(1)?, name: r.get(2)?, fields_json: r.get(3)? })),
            form_submissions: rows(&c, "SELECT id,form_id,data_json,submitter_key,created_at FROM form_submissions ORDER BY id",
                |r| Ok(SubmissionRow { id: r.get(0)?, form_id: r.get(1)?, data_json: r.get(2)?,
                                       submitter_key: r.get(3)?, created_at: r.get(4)? })),
            plugin_state: rows(&c, "SELECT slug,active FROM plugin_state",
                |r| Ok((r.get(0)?, r.get(1)?))),
            import_map: rows(&c, "SELECT guid,post_id FROM import_map",
                |r| Ok((r.get(0)?, r.get(1)?))),
        };
        let files: Vec<String> = backup.media.iter().map(|m| m.filename.clone()).collect();
        (backup, files)
    };
    let json = serde_json::to_vec_pretty(&backup).map_err(|e| e.to_string())?;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    zip.start_file("backup.json", opts).map_err(|e| e.to_string())?;
    zip.write_all(&json).map_err(|e| e.to_string())?;
    for name in &media_files {
        if !safe_media_name(name) { continue; }
        if let Ok(bytes) = std::fs::read(state.uploads.join(name)) {
            zip.start_file(format!("media/{name}"), opts).map_err(|e| e.to_string())?;
            zip.write_all(&bytes).map_err(|e| e.to_string())?;
        }
    }
    let cursor = zip.finish().map_err(|e| e.to_string())?;
    Ok(cursor.into_inner())
}

pub fn safe_media_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 200
        && !name.contains('/') && !name.contains('\\') && !name.contains("..")
        && name.rsplit('.').next().is_some_and(|ext| {
            MEDIA_EXT.contains(&ext.to_ascii_lowercase().as_str())
        })
}

fn validate(b: &Backup) -> Result<(), String> {
    if b.version != 1 {
        return Err(format!("Unsupported backup version {}.", b.version));
    }
    let caps = [b.users.len() > 1000, b.posts.len() > 20000, b.comments.len() > 100000,
                b.media.len() > 5000, b.form_submissions.len() > 100000];
    if caps.iter().any(|x| *x) { return Err("Backup is implausibly large.".into()); }
    let mut slugs = std::collections::HashSet::new();
    for p in &b.posts {
        if p.title.trim().is_empty() || p.title.chars().count() > 300
            || p.content.len() > 1_000_000
            || !matches!(p.status.as_str(), "publish" | "draft")
            || p.slug.is_empty() || p.slug.len() > 200
            || !p.slug.bytes().all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == b'-')
            || !slugs.insert(p.slug.clone()) {
            return Err(format!("Backup post '{}' is invalid.", p.slug));
        }
    }
    let mut usernames = std::collections::HashSet::new();
    for u in &b.users {
        if !matches!(u.role.as_str(), "admin" | "editor" | "author")
            || u.username.len() < 3 || u.username.len() > 64
            || !u.username.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            || !usernames.insert(u.username.clone())
            || u.password_hash.len() > 512 {
            return Err(format!("Backup user '{}' is invalid.", u.username));
        }
    }
    for m in &b.media {
        if !safe_media_name(&m.filename) {
            return Err(format!("Backup media name '{}' is unsafe.", m.filename));
        }
    }
    for r in &b.redirects {
        if !matches!(r.code, 301 | 302) || !r.source.starts_with('/')
            || r.source.contains(char::is_whitespace) {
            return Err("Backup contains an invalid redirect.".into());
        }
    }
    for f in &b.forms {
        crate::tools::parse_form_fields(&f.fields_json)
            .map_err(|e| format!("Backup form '{}': {e}", f.slug))?;
    }
    Ok(())
}

pub struct RestoreOutcome {
    pub posts: usize,
    pub media: usize,
    /// Username the operator can log in with after the restore.
    pub admin_username: String,
    /// Set only when no existing admin could be preserved and a new
    /// admin was created: its one-time password (shown once).
    pub created_password: Option<String>,
}

/// Restore a backup zip. `keep_user_id`/`keep_session` preserve the
/// restoring admin — even when the backup (e.g. a WP2Rust converter
/// bundle, whose user hashes are random placeholders) contains a
/// different user under the same id or username. If there is no
/// existing admin to preserve, one is created with a random one-time
/// password, printed to the console and returned for the success page.
pub fn restore(state: &AppState, bytes: &[u8], keep_user_id: i64,
               keep_session: Option<(String, String, String)>) -> Result<RestoreOutcome, String> {
    if bytes.len() > MAX_BACKUP_BYTES {
        return Err("Backup zip is over 50 MB.".into());
    }
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|_| "That file is not a valid zip archive.".to_string())?;
    if archive.is_empty() || archive.len() > MAX_ENTRIES {
        return Err("Backup zip has an implausible number of files.".into());
    }
    // First pass: names only — traversal/symlink/unknown entries rejected
    // before anything is extracted or written.
    let mut json_index = None;
    let mut media_entries: Vec<(String, usize)> = Vec::new();
    for i in 0..archive.len() {
        let entry = archive.by_index(i)
            .map_err(|_| "Backup zip is corrupt.".to_string())?;
        let name = entry.name().to_string();
        if entry.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000) {
            return Err("Backup zip contains a symlink.".into());
        }
        if entry.is_dir() { continue; }
        if name == "backup.json" {
            if entry.size() > MAX_JSON_BYTES { return Err("backup.json is over 32 MB.".into()); }
            json_index = Some(i);
        } else if let Some(file) = name.strip_prefix("media/") {
            if !safe_media_name(file) || entry.size() > MAX_MEDIA_FILE {
                return Err(format!("Backup media entry '{name}' is unsafe or over 10 MB."));
            }
            media_entries.push((file.to_string(), i));
        } else {
            return Err(format!("Unexpected file in backup zip: {name}"));
        }
    }
    let json_index = json_index.ok_or("Backup zip has no backup.json.")?;
    let backup: Backup = {
        let mut entry = archive.by_index(json_index)
            .map_err(|_| "Backup zip is corrupt.".to_string())?;
        let mut data = Vec::new();
        entry.by_ref().take(MAX_JSON_BYTES + 1).read_to_end(&mut data)
            .map_err(|_| "Backup zip is corrupt.".to_string())?;
        if data.len() as u64 > MAX_JSON_BYTES { return Err("backup.json is over 32 MB.".into()); }
        serde_json::from_slice(&data)
            .map_err(|e| format!("backup.json is invalid: {e}"))?
    };
    validate(&backup)?;
    // Extract media into staging (streamed caps; declared sizes can lie).
    std::fs::create_dir_all(&state.uploads).ok();
    let staging: PathBuf = state.uploads.join(
        format!(".restore-{}", &crate::auth::random_token()[..12]));
    let extract = |archive: &mut zip::ZipArchive<std::io::Cursor<&[u8]>>|
        -> Result<Vec<String>, String> {
        std::fs::create_dir_all(&staging).map_err(|_| "Uploads dir is not writable.".to_string())?;
        let mut names = Vec::new();
        for (file, index) in &media_entries {
            let mut entry = archive.by_index(*index)
                .map_err(|_| "Backup zip is corrupt.".to_string())?;
            let mut data = Vec::new();
            entry.by_ref().take(MAX_MEDIA_FILE + 1).read_to_end(&mut data)
                .map_err(|_| "Backup zip is corrupt.".to_string())?;
            if data.len() as u64 > MAX_MEDIA_FILE {
                return Err(format!("Media file {file} is over 10 MB."));
            }
            std::fs::write(staging.join(file), &data)
                .map_err(|_| "Could not stage media files.".to_string())?;
            names.push(file.clone());
        }
        Ok(names)
    };
    let staged = match extract(&mut archive) {
        Ok(n) => n,
        Err(e) => { std::fs::remove_dir_all(&staging).ok(); return Err(e); }
    };
    // Swap DB content in one FK-checked transaction.
    let (admin_username, created_password) =
        match restore_db(state, &backup, keep_user_id, keep_session) {
            Ok(v) => v,
            Err(e) => { std::fs::remove_dir_all(&staging).ok(); return Err(e); }
        };
    // DB committed: swap media files (remove old uploads, move staged in).
    if let Ok(entries) = std::fs::read_dir(&state.uploads) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if e.path().is_file() && safe_media_name(&name) {
                std::fs::remove_file(e.path()).ok();
            }
        }
    }
    for name in &staged {
        std::fs::rename(staging.join(name), state.uploads.join(name)).ok();
    }
    std::fs::remove_dir_all(&staging).ok();
    if let Some(pw) = &created_password {
        println!("\n🦀 Restore created an admin account (no existing admin to preserve).");
        println!("   Username: {admin_username}");
        println!("   One-time password: {pw}");
        println!("   Log in and change it now — it is shown only once.\n");
    }
    Ok(RestoreOutcome { posts: backup.posts.len(), media: staged.len(),
                        admin_username, created_password })
}

fn restore_db(state: &AppState, b: &Backup, keep_user_id: i64,
              keep_session: Option<(String, String, String)>)
    -> Result<(String, Option<String>), String> {
    let c = state.db();
    // Snapshot the restoring admin so we can re-add them if the backup
    // does not contain their account.
    let keeper: Option<UserRow> = c.query_row(
        "SELECT id,username,email,password_hash,role FROM users WHERE id=?1",
        [keep_user_id],
        |r| Ok(UserRow { id: r.get(0)?, username: r.get(1)?, email: r.get(2)?,
                         password_hash: r.get(3)?, role: r.get(4)? })).ok();
    c.execute_batch("PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE")
        .map_err(|e| e.to_string())?;
    let inner = (|| -> Result<(String, Option<String>), String> {
        for table in ["form_submissions", "forms", "redirects", "comments",
                      "menu_items", "menus", "media", "post_meta", "post_tags",
                      "post_categories", "tags", "categories", "import_map",
                      "revisions", "posts", "post_types", "plugin_state",
                      "plugin_logs", "plugin_outbox", "sessions", "login_attempts",
                      "users", "settings"] {
            c.execute(&format!("DELETE FROM {table}"), []).map_err(|e| e.to_string())?;
        }
        let ins = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> Result<(), String> {
            c.execute(sql, params).map(|_| ()).map_err(|e| e.to_string())
        };
        for (k, v) in &b.settings {
            ins("INSERT INTO settings(key,value) VALUES(?1,?2)", &[k, v])?;
        }
        for u in &b.users {
            ins("INSERT INTO users(id,username,email,password_hash,role) VALUES(?1,?2,?3,?4,?5)",
                &[&u.id, &u.username, &u.email, &u.password_hash, &u.role])?;
        }
        // Guarantee a login the operator actually knows. A converter
        // bundle carries random placeholder hashes, and its first user
        // often shares id 1 with the fresh-install admin — matching on
        // id alone would silently replace the operator's password.
        let taken: std::collections::HashSet<&str> =
            b.users.iter().map(|u| u.username.as_str()).collect();
        let unique_name = |base: &str| -> String {
            if !taken.contains(base) { return base.to_string(); }
            for n in 1.. {
                let cand = if n == 1 { format!("{base}-restored") }
                           else { format!("{base}-restored{n}") };
                if !taken.contains(cand.as_str()) { return cand; }
            }
            unreachable!()
        };
        let next_id = b.users.iter().map(|u| u.id).max().unwrap_or(0) + 1;
        let (session_user_id, admin_username, created_password) = match &keeper {
            Some(k) if b.users.iter().any(|u| u.id == k.id && u.username == k.username) => {
                // Same account in the backup: keep the operator's own
                // credentials/role, not the backup's hash.
                ins("UPDATE users SET email=?1,password_hash=?2,role='admin' WHERE id=?3",
                    &[&k.email, &k.password_hash, &k.id])?;
                (k.id, k.username.clone(), None)
            }
            Some(k) => {
                // Backup user(s) collide on id and/or username: keep
                // them (content authorship stays intact) and re-add the
                // operator alongside, suffixing the username if needed.
                let id = if b.users.iter().any(|u| u.id == k.id) { next_id } else { k.id };
                let username = unique_name(&k.username);
                ins("INSERT INTO users(id,username,email,password_hash,role) VALUES(?1,?2,?3,?4,'admin')",
                    &[&id, &username, &k.email, &k.password_hash])?;
                (id, username, None)
            }
            None => {
                // Nobody to preserve (e.g. CLI restore into a DB with no
                // admin): create one with a random one-time password.
                let username = unique_name("admin");
                let password = crate::auth::generate_password();
                let hash = crate::auth::hash_password(&password)?;
                ins("INSERT INTO users(id,username,email,password_hash,role) VALUES(?1,?2,'',?3,'admin')",
                    &[&next_id, &username, &hash])?;
                (next_id, username, Some(password))
            }
        };
        if let Some((token_hash, csrf, expires)) = &keep_session {
            ins("INSERT INTO sessions(token,user_id,csrf,expires_at) VALUES(?1,?2,?3,?4)",
                &[token_hash, &session_user_id, csrf, expires])?;
        }
        for t in &b.post_types {
            ins("INSERT INTO post_types(id,slug,label) VALUES(?1,?2,?3)",
                &[&t.id, &t.slug, &t.label])?;
        }
        for p in &b.posts {
            // Content is re-sanitized on restore: a tampered backup
            // cannot smuggle stored XSS past the editor rules.
            let content = crate::db::sanitize_html(&p.content);
            let blocks_json = if crate::blocks::parse_blocks(&p.blocks_json).is_ok() {
                p.blocks_json.clone() } else { String::new() };
            ins("INSERT INTO posts(id,slug,title,content,kind,status,author_id,publish_at,seo_title,seo_description,blocks_json)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                &[&p.id, &p.slug, &p.title, &content, &p.kind, &p.status,
                  &p.author_id, &p.publish_at, &p.seo_title, &p.seo_description, &blocks_json])?;
        }
        for t in &b.categories {
            ins("INSERT INTO categories(id,slug,name) VALUES(?1,?2,?3)", &[&t.id, &t.slug, &t.name])?;
        }
        for t in &b.tags {
            ins("INSERT INTO tags(id,slug,name) VALUES(?1,?2,?3)", &[&t.id, &t.slug, &t.name])?;
        }
        for (a, b2) in &b.post_categories {
            ins("INSERT INTO post_categories(post_id,category_id) VALUES(?1,?2)", &[a, b2])?;
        }
        for (a, b2) in &b.post_tags {
            ins("INSERT INTO post_tags(post_id,tag_id) VALUES(?1,?2)", &[a, b2])?;
        }
        for (a, k, v) in &b.post_meta {
            ins("INSERT INTO post_meta(post_id,key,value) VALUES(?1,?2,?3)", &[a, k, v])?;
        }
        for m in &b.media {
            ins("INSERT INTO media(id,filename,original_name,mime,size,uploaded_by) VALUES(?1,?2,?3,?4,?5,?6)",
                &[&m.id, &m.filename, &m.original_name, &m.mime, &m.size, &m.uploaded_by])?;
        }
        for m in &b.menus {
            ins("INSERT INTO menus(id,name,is_primary) VALUES(?1,?2,?3)", &[&m.id, &m.name, &m.is_primary])?;
        }
        for m in &b.menu_items {
            ins("INSERT INTO menu_items(id,menu_id,label,url,post_id,position) VALUES(?1,?2,?3,?4,?5,?6)",
                &[&m.id, &m.menu_id, &m.label, &m.url, &m.post_id, &m.position])?;
        }
        for cm in &b.comments {
            let status = if matches!(cm.status.as_str(), "approved" | "spam") { &cm.status } else { "pending" };
            ins("INSERT INTO comments(id,post_id,author_name,author_email,body,status,created_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                &[&cm.id, &cm.post_id, &cm.author_name, &cm.author_email, &cm.body, &status, &cm.created_at])?;
        }
        for r in &b.redirects {
            ins("INSERT INTO redirects(id,source,target,code) VALUES(?1,?2,?3,?4)",
                &[&r.id, &r.source, &r.target, &r.code])?;
        }
        for f in &b.forms {
            ins("INSERT INTO forms(id,slug,name,fields_json) VALUES(?1,?2,?3,?4)",
                &[&f.id, &f.slug, &f.name, &f.fields_json])?;
        }
        for s in &b.form_submissions {
            ins("INSERT INTO form_submissions(id,form_id,data_json,submitter_key,created_at)
                 VALUES(?1,?2,?3,?4,?5)",
                &[&s.id, &s.form_id, &s.data_json, &s.submitter_key, &s.created_at])?;
        }
        for (slug, active) in &b.plugin_state {
            ins("INSERT INTO plugin_state(slug,active) VALUES(?1,?2)", &[slug, active])?;
        }
        for (guid, post_id) in &b.import_map {
            ins("INSERT INTO import_map(guid,post_id) VALUES(?1,?2)", &[guid, post_id])?;
        }
        // FK integrity gate: any dangling reference aborts the restore.
        let violations: i64 = c.query_row(
            "SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| r.get(0))
            .unwrap_or(1);
        if violations > 0 {
            return Err("Backup failed integrity check (dangling references).".into());
        }
        Ok((admin_username, created_password))
    })();
    match inner {
        Ok(v) => {
            c.execute_batch("COMMIT; PRAGMA foreign_keys=ON").map_err(|e| e.to_string())?;
            Ok(v)
        }
        Err(e) => {
            c.execute_batch("ROLLBACK; PRAGMA foreign_keys=ON").ok();
            Err(e)
        }
    }
}

