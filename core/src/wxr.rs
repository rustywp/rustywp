//! WXR (WordPress eXtended RSS) importer — chunk 5.
//!
//! Security: a small purpose-built XML reader, not a general parser.
//! DOCTYPE/ENTITY declarations are rejected outright (XXE + entity
//! expansion / "billion laughs" cannot start), only the five predefined
//! XML entities plus numeric character references are decoded, CDATA is
//! literal, and every count/size is capped. Import is transactional and
//! idempotent: each item's guid is recorded in `import_map`, so
//! re-importing the same export skips everything already imported.
use crate::db::{self, AppState};
use rusqlite::Connection;
use std::collections::{BTreeMap, HashMap, HashSet};

pub const MAX_WXR_BYTES: usize = 10 * 1024 * 1024;
const MAX_ITEMS: usize = 5000;
const MAX_AUTHORS: usize = 50;
const MAX_COMMENTS_PER_ITEM: usize = 500;
const MAX_DEPTH: usize = 32;

// ---------- minimal secure XML reader ----------
#[derive(Debug, Clone)]
struct Node {
    name: String,
    attrs: Vec<(String, String)>,
    text: String,
    children: Vec<Node>,
}

impl Node {
    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }
    fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }
    fn text_of(&self, name: &str) -> String {
        self.child(name).map(|n| n.text.trim().to_string()).unwrap_or_default()
    }
    fn attr(&self, name: &str) -> String {
        self.attrs.iter().find(|(k, _)| k == name)
            .map(|(_, v)| v.clone()).unwrap_or_default()
    }
}

/// Decode the five predefined entities + numeric refs. Unknown entities
/// are an error (never resolved, never expanded).
fn decode_entities(s: &str) -> Result<String, String> {
    if !s.contains('&') { return Ok(s.to_string()); }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 1..];
        let Some(end) = tail.find(';') else {
            return Err("WXR contains a bare & (malformed XML).".into());
        };
        if end > 10 { return Err("WXR contains an unknown entity.".into()); }
        let ent = &tail[..end];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                let n = u32::from_str_radix(&ent[2..], 16)
                    .map_err(|_| "Bad numeric entity in WXR.".to_string())?;
                out.push(char::from_u32(n).ok_or("Bad numeric entity in WXR.")?);
            }
            _ if ent.starts_with('#') => {
                let n: u32 = ent[1..].parse()
                    .map_err(|_| "Bad numeric entity in WXR.".to_string())?;
                out.push(char::from_u32(n).ok_or("Bad numeric entity in WXR.")?);
            }
            _ => return Err(format!("WXR uses entity &{ent}; which is not allowed.")),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn parse_xml(input: &str) -> Result<Node, String> {
    let lower = input.to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        return Err("WXR files with DOCTYPE/ENTITY declarations are rejected (XXE protection).".into());
    }
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    let err = |m: &str| m.to_string();
    while pos < bytes.len() {
        if bytes[pos] == b'<' {
            if input[pos..].starts_with("<!--") {
                let end = input[pos..].find("-->").ok_or_else(|| err("Unterminated XML comment."))?;
                pos += end + 3;
            } else if input[pos..].starts_with("<![CDATA[") {
                let start = pos + 9;
                let end = input[start..].find("]]>").ok_or_else(|| err("Unterminated CDATA."))?;
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&input[start..start + end]);
                }
                pos = start + end + 3;
            } else if input[pos..].starts_with("<?") {
                let end = input[pos..].find("?>").ok_or_else(|| err("Unterminated processing instruction."))?;
                pos += end + 2;
            } else if input[pos..].starts_with("</") {
                let end = input[pos..].find('>').ok_or_else(|| err("Unterminated closing tag."))?;
                let name = input[pos + 2..pos + end].trim().to_string();
                let node = stack.pop().ok_or_else(|| err("Malformed XML: stray closing tag."))?;
                if node.name != name {
                    return Err(format!("Malformed XML: </{name}> closes <{}>.", node.name));
                }
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None => {
                        if root.is_some() { return Err(err("Malformed XML: multiple roots.")); }
                        root = Some(node);
                    }
                }
                pos += end + 1;
            } else if input[pos..].starts_with("<!") {
                return Err(err("WXR contains a forbidden <! declaration."));
            } else {
                // Opening / self-closing tag: find '>' outside quotes.
                let mut i = pos + 1;
                let mut quote: Option<u8> = None;
                while i < bytes.len() {
                    match (quote, bytes[i]) {
                        (Some(q), b) if b == q => quote = None,
                        (None, b'"' | b'\'') => quote = Some(bytes[i]),
                        (None, b'>') => break,
                        _ => {}
                    }
                    i += 1;
                }
                if i >= bytes.len() { return Err(err("Unterminated tag.")); }
                let inner = &input[pos + 1..i];
                let (inner, self_closing) = match inner.strip_suffix('/') {
                    Some(s) => (s.trim_end(), true),
                    None => (inner, false),
                };
                let (name, attrs) = parse_tag(inner)?;
                if stack.len() >= MAX_DEPTH {
                    return Err(err("WXR nesting is too deep."));
                }
                let node = Node { name, attrs, text: String::new(), children: vec![] };
                if self_closing {
                    match stack.last_mut() {
                        Some(parent) => parent.children.push(node),
                        None => {
                            if root.is_some() { return Err(err("Malformed XML: multiple roots.")); }
                            root = Some(node);
                        }
                    }
                } else {
                    stack.push(node);
                }
                pos = i + 1;
            }
        } else {
            let end = input[pos..].find('<').map(|i| pos + i).unwrap_or(bytes.len());
            let text = decode_entities(&input[pos..end])?;
            if let Some(top) = stack.last_mut() {
                if top.text.len() + text.len() > 2 * 1024 * 1024 {
                    return Err(err("A WXR field is over 2 MB."));
                }
                top.text.push_str(&text);
            } else if !text.trim().is_empty() {
                return Err(err("Malformed XML: text outside the root element."));
            }
            pos = end;
        }
    }
    if !stack.is_empty() { return Err(err("Malformed XML: unclosed tags.")); }
    root.ok_or_else(|| err("Empty XML document."))
}

fn parse_tag(inner: &str) -> Result<(String, Vec<(String, String)>), String> {
    let mut parts = inner.splitn(2, char::is_whitespace);
    let name = parts.next().unwrap_or("").trim().to_string();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | '.')) {
        return Err("Malformed XML tag name.".into());
    }
    let mut attrs = Vec::new();
    let mut rest = parts.next().unwrap_or("").trim();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else {
            return Err("Malformed XML attribute.".into());
        };
        let key = rest[..eq].trim().to_string();
        let after = rest[eq + 1..].trim_start();
        let mut chars = after.chars();
        let q = chars.next().ok_or("Malformed XML attribute.")?;
        if q != '"' && q != '\'' { return Err("XML attribute values must be quoted.".into()); }
        let value_end = after[1..].find(q).ok_or("Unterminated XML attribute.")?;
        let value = decode_entities(&after[1..1 + value_end])?;
        attrs.push((key, value));
        rest = after[1 + value_end + 1..].trim();
    }
    Ok((name, attrs))
}

// ---------- WXR model ----------
#[derive(Debug, Default, Clone)]
pub struct WxrAuthor { pub login: String, pub email: String }

#[derive(Debug, Default, Clone)]
pub struct WxrComment {
    pub author: String, pub email: String, pub body: String,
    pub approved: String, pub date: String,
}

#[derive(Debug, Default, Clone)]
pub struct WxrItem {
    pub title: String, pub content: String, pub slug: String,
    pub status: String, pub kind: String, pub creator: String,
    pub guid: String, pub date_gmt: String,
    pub categories: Vec<String>, pub tags: Vec<String>,
    pub meta: BTreeMap<String, String>,
    pub comments: Vec<WxrComment>,
}

#[derive(Debug, Default)]
pub struct WxrDoc {
    pub site_title: String,
    pub authors: Vec<WxrAuthor>,
    pub items: Vec<WxrItem>,
}

pub fn parse_wxr(bytes: &[u8]) -> Result<WxrDoc, String> {
    if bytes.len() > MAX_WXR_BYTES {
        return Err("WXR file is over 10 MB.".into());
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "WXR file is not valid UTF-8 text.".to_string())?;
    let root = parse_xml(text.strip_prefix('\u{feff}').unwrap_or(text))?;
    let channel = if root.name == "rss" {
        root.child("channel").ok_or("WXR has no <channel> — is this a WordPress export?")?
    } else if root.name == "channel" {
        &root
    } else {
        return Err("Not a WXR file (expected an RSS export from WordPress).".into());
    };
    let mut doc = WxrDoc { site_title: channel.text_of("title"), ..Default::default() };
    for a in channel.children_named("wp:author").take(MAX_AUTHORS) {
        let login = a.text_of("wp:author_login").to_ascii_lowercase();
        if !login.is_empty() {
            doc.authors.push(WxrAuthor { login, email: a.text_of("wp:author_email") });
        }
    }
    for item in channel.children_named("item") {
        if doc.items.len() >= MAX_ITEMS {
            return Err(format!("WXR has over {MAX_ITEMS} items; split the export."));
        }
        let mut it = WxrItem {
            title: item.text_of("title"),
            content: item.child("content:encoded").map(|n| n.text.clone()).unwrap_or_default(),
            slug: item.text_of("wp:post_name"),
            status: item.text_of("wp:status"),
            kind: item.text_of("wp:post_type"),
            creator: item.text_of("dc:creator").to_ascii_lowercase(),
            guid: item.text_of("guid"),
            date_gmt: item.text_of("wp:post_date_gmt"),
            ..Default::default()
        };
        if it.guid.is_empty() {
            let id = item.text_of("wp:post_id");
            it.guid = if id.is_empty() {
                format!("wxr:{}:{}", it.kind, if it.slug.is_empty() { db::slugify(&it.title) } else { it.slug.clone() })
            } else { format!("wxr:post:{id}") };
        }
        for cat in item.children_named("category") {
            let name = cat.text.trim().to_string();
            if name.is_empty() || name.chars().count() > 100 { continue; }
            match cat.attr("domain").as_str() {
                "post_tag" => it.tags.push(name),
                "category" | "" => it.categories.push(name),
                _ => {} // custom taxonomies are not imported as terms
            }
        }
        for m in item.children_named("wp:postmeta") {
            let key = m.text_of("wp:meta_key");
            let value = m.child("wp:meta_value").map(|n| n.text.clone()).unwrap_or_default();
            // Serialized PHP arrays/objects are dropped, never interpreted.
            if value.starts_with("a:") || value.starts_with("O:") { continue; }
            if key.chars().count() <= 64 && value.chars().count() <= 10_000
                && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                it.meta.insert(key, value);
            }
            if it.meta.len() >= 50 { break; }
        }
        for cm in item.children_named("wp:comment").take(MAX_COMMENTS_PER_ITEM) {
            it.comments.push(WxrComment {
                author: cm.text_of("wp:comment_author"),
                email: cm.text_of("wp:comment_author_email").to_ascii_lowercase(),
                body: cm.child("wp:comment_content").map(|n| n.text.clone()).unwrap_or_default(),
                approved: cm.text_of("wp:comment_approved"),
                date: cm.text_of("wp:comment_date_gmt"),
            });
        }
        doc.items.push(it);
    }
    Ok(doc)
}

// ---------- import ----------
#[derive(Debug, Default, Clone)]
pub struct ImportReport {
    pub dry_run: bool,
    pub posts: usize, pub pages: usize, pub custom: usize,
    pub comments: usize, pub authors_created: usize, pub types_created: usize,
    pub skipped_duplicates: usize, pub skipped_other: usize,
    pub warnings: Vec<String>,
}

fn valid_datetime(s: &str) -> Option<String> {
    // WXR dates: "YYYY-MM-DD HH:MM:SS" (GMT). Reuse strict validation.
    let t = s.trim().replace(' ', "T");
    crate::admin::parse_publish_at(&t).ok().flatten()
}

fn kind_label(slug: &str) -> String {
    slug.split('-').map(|w| {
        let mut c = w.chars();
        c.next().map(|f| f.to_ascii_uppercase().to_string() + c.as_str()).unwrap_or_default()
    }).collect::<Vec<_>>().join(" ")
}

/// Dry-run (report only) or real import (single transaction).
/// `fallback_author` owns items whose creator cannot be mapped/created.
pub fn import_wxr(state: &AppState, doc: &WxrDoc, dry_run: bool,
                  fallback_author: i64) -> Result<ImportReport, String> {
    let mut report = ImportReport { dry_run, ..Default::default() };
    // Pre-hash passwords for authors we may create (argon2 is slow; keep
    // it outside the transaction). Random passwords: imported users
    // cannot log in until an admin resets them — by design.
    let mut new_author_hashes: HashMap<String, String> = HashMap::new();
    {
        let c = state.db();
        for a in &doc.authors {
            let exists: bool = c.query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE username=?1)", [&a.login],
                |r| r.get(0)).unwrap_or(false);
            let valid = (3..=64).contains(&a.login.len())
                && a.login.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'));
            if !exists && valid && !dry_run {
                let pass = crate::auth::random_token();
                if let Ok(h) = crate::auth::hash_password(&pass) {
                    new_author_hashes.insert(a.login.clone(), h);
                }
            }
        }
    }
    let c = state.db();
    if !dry_run {
        c.execute_batch("BEGIN IMMEDIATE").map_err(|e| e.to_string())?;
    }
    let result = import_inner(&c, doc, dry_run, fallback_author,
                              &new_author_hashes, &mut report);
    if !dry_run {
        match &result {
            Ok(()) => { c.execute_batch("COMMIT").map_err(|e| e.to_string())?; }
            Err(_) => { c.execute_batch("ROLLBACK").ok(); }
        }
    }
    result.map(|_| report)
}

fn import_inner(c: &Connection, doc: &WxrDoc, dry_run: bool,
                fallback_author: i64,
                new_author_hashes: &HashMap<String, String>,
                report: &mut ImportReport) -> Result<(), String> {
    // Authors: map login -> user id (existing, created, or fallback).
    let mut author_ids: HashMap<String, i64> = HashMap::new();
    for a in &doc.authors {
        if let Ok(id) = c.query_row::<i64, _, _>(
            "SELECT id FROM users WHERE username=?1", [&a.login], |r| r.get(0)) {
            author_ids.insert(a.login.clone(), id);
        } else if dry_run && new_author_hashes.is_empty() {
            // Count only authors that would actually be created.
            let valid = (3..=64).contains(&a.login.len())
                && a.login.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'));
            if valid { report.authors_created += 1; }
            author_ids.insert(a.login.clone(), fallback_author);
        } else if let Some(hash) = new_author_hashes.get(&a.login) {
            let email = if a.email.len() <= 254 && a.email.contains('@')
                && !a.email.contains(char::is_whitespace) { &a.email } else { "" };
            c.execute("INSERT INTO users(username,email,password_hash,role) VALUES(?1,?2,?3,'author')",
                      rusqlite::params![a.login, email, hash])
                .map_err(|e| e.to_string())?;
            author_ids.insert(a.login.clone(), c.last_insert_rowid());
            report.authors_created += 1;
        }
    }
    let mut seen_guids: HashSet<String> = HashSet::new();
    let mut seen_new_types: HashSet<String> = HashSet::new();
    for it in &doc.items {
        // Skip non-content types honestly instead of mangling them.
        if matches!(it.kind.as_str(), "attachment" | "nav_menu_item" | "revision"
                    | "custom_css" | "customize_changeset" | "oembed_cache" | "trash")
            || it.status == "trash" || it.status == "auto-draft" {
            report.skipped_other += 1;
            continue;
        }
        if it.title.trim().is_empty() {
            report.skipped_other += 1;
            report.warnings.push("Skipped an item with no title.".into());
            continue;
        }
        let already: bool = c.query_row(
            "SELECT EXISTS(SELECT 1 FROM import_map WHERE guid=?1)", [&it.guid],
            |r| r.get(0)).unwrap_or(false);
        if already || !seen_guids.insert(it.guid.clone()) {
            report.skipped_duplicates += 1;
            continue;
        }
        // Kind: post/page as-is; other types registered as CPTs.
        let kind = match it.kind.as_str() {
            "post" | "" => "post".to_string(),
            "page" => "page".to_string(),
            other => {
                let slug = db::slugify(other);
                if slug.len() < 2 || db::is_reserved_slug(&slug) {
                    report.skipped_other += 1;
                    report.warnings.push(format!("Skipped type '{other}' (reserved/invalid slug)."));
                    continue;
                }
                if !db::kind_exists(c, &slug) && seen_new_types.insert(slug.clone()) {
                    report.types_created += 1;
                    if !dry_run {
                        c.execute("INSERT INTO post_types(slug,label) VALUES(?1,?2)",
                                  rusqlite::params![slug, kind_label(&slug)])
                            .map_err(|e| e.to_string())?;
                    }
                }
                slug
            }
        };
        let (status, publish_at) = match it.status.as_str() {
            "publish" => ("publish", valid_datetime(&it.date_gmt)),
            "future" => ("publish", valid_datetime(&it.date_gmt)),
            // private/pending/draft all become drafts: never publish
            // something WordPress kept non-public.
            _ => ("draft", valid_datetime(&it.date_gmt)),
        };
        let title: String = it.title.trim().chars().take(300).collect();
        let content = db::sanitize_html(&it.content.chars().take(1_000_000).collect::<String>());
        let author_id = author_ids.get(&it.creator).copied().unwrap_or(fallback_author);
        let seo_title = it.meta.get("_yoast_wpseo_title")
            .or_else(|| it.meta.get("_rank_math_title")).cloned().unwrap_or_default();
        let seo_desc = it.meta.get("_yoast_wpseo_metadesc")
            .or_else(|| it.meta.get("_rank_math_description")).cloned().unwrap_or_default();
        match kind.as_str() {
            "post" => report.posts += 1,
            "page" => report.pages += 1,
            _ => report.custom += 1,
        }
        let importable_comments: Vec<&WxrComment> = it.comments.iter()
            .filter(|cm| matches!(cm.approved.as_str(), "1" | "0")
                && !cm.author.trim().is_empty() && !cm.body.trim().is_empty())
            .collect();
        report.comments += importable_comments.len();
        if dry_run { continue; }
        let base = if it.slug.trim().is_empty() { db::slugify(&title) }
                   else { db::slugify(&it.slug) };
        let slug = db::unique_slug(c, &base, 0);
        c.execute(
            "INSERT INTO posts(slug,title,content,kind,status,author_id,publish_at,seo_title,seo_description)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            rusqlite::params![slug, title, content, kind, status, author_id, publish_at,
                              seo_title.chars().take(300).collect::<String>(),
                              seo_desc.chars().take(500).collect::<String>()])
            .map_err(|e| e.to_string())?;
        let post_id = c.last_insert_rowid();
        db::assign_terms(c, post_id, &it.categories.join(","), &it.tags.join(","));
        let meta: BTreeMap<String, String> = it.meta.iter()
            .filter(|(k, _)| !matches!(k.as_str(),
                "_edit_lock" | "_edit_last" | "_wp_old_slug" | "_wp_old_date"
                | "_yoast_wpseo_title" | "_yoast_wpseo_metadesc"
                | "_rank_math_title" | "_rank_math_description"))
            .map(|(k, v)| (k.clone(), v.chars().take(2000).collect()))
            .collect();
        db::set_meta(c, post_id, &meta);
        for cm in importable_comments {
            let email = if cm.email.len() <= 254 && cm.email.contains('@') {
                cm.email.as_str()
            } else { "" };
            let date = valid_datetime(&cm.date);
            c.execute(
                "INSERT INTO comments(post_id,author_name,author_email,body,status,created_at)
                 VALUES(?1,?2,?3,?4,?5,COALESCE(?6,datetime('now')))",
                rusqlite::params![post_id,
                    cm.author.trim().chars().take(100).collect::<String>(),
                    email,
                    cm.body.trim().chars().take(5000).collect::<String>(),
                    if cm.approved == "1" { "approved" } else { "pending" },
                    date])
                .map_err(|e| e.to_string())?;
        }
        c.execute("INSERT INTO import_map(guid,post_id) VALUES(?1,?2)",
                  rusqlite::params![it.guid, post_id]).map_err(|e| e.to_string())?;
    }
    report.warnings.truncate(20);
    Ok(())
}
