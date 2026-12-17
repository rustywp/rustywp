//! MCP server (chunk 6): POST /mcp, JSON-RPC 2.0 (streamable-HTTP style,
//! request/response only — no SSE). API-key auth, no anonymous access.
//! Keys are created by an admin (Admin → API Keys), shown once, stored
//! SHA-256-hashed. Scopes: `read` (content/themes/plugins/menus/form
//! submissions with emails redacted) and `write` (read + create/update
//! own drafts + publish own draft with explicit confirm=true — the
//! human's instruction, never the agent's whim). Every call is
//! audit-logged and rate-limited.
use crate::auth;
use crate::db::{self, AppState, Post};
use crate::{plugin, theme};
use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};

pub const RATE_LIMIT_PER_MIN: i64 = 60;
const MAX_BODY: usize = 256 * 1024;

#[derive(Clone, Debug)]
pub struct ApiKey {
    pub id: i64,
    pub name: String,
    pub prefix: String,
    pub scope: String, // read | write
    pub created_by: Option<i64>,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
}

impl ApiKey {
    pub fn can_write(&self) -> bool { self.scope == "write" }
}

/// Create a key; returns (id, plaintext). Plaintext is shown once in admin
/// and never stored — only its SHA-256 hash and a display prefix.
pub fn create_key(c: &rusqlite::Connection, name: &str, scope: &str,
                  created_by: i64) -> Result<(i64, String), String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err("Key name is required (max 80 characters).".into());
    }
    if scope != "read" && scope != "write" {
        return Err("Scope must be read or write.".into());
    }
    let plain = format!("rwp_{}", auth::random_token());
    let prefix: String = plain.chars().take(12).collect();
    c.execute(
        "INSERT INTO api_keys(name,prefix,key_hash,scope,created_by) VALUES(?1,?2,?3,?4,?5)",
        rusqlite::params![name, prefix, auth::token_hash(&plain), scope, created_by],
    ).map_err(|_| "Could not create the API key.".to_string())?;
    Ok((c.last_insert_rowid(), plain))
}

pub fn list_keys(c: &rusqlite::Connection) -> Vec<ApiKey> {
    let mut st = match c.prepare(
        "SELECT id,name,prefix,scope,created_by,created_at,last_used_at,revoked_at
         FROM api_keys ORDER BY id DESC") {
        Ok(s) => s, Err(_) => return vec![],
    };
    st.query_map([], |r| Ok(ApiKey {
        id: r.get(0)?, name: r.get(1)?, prefix: r.get(2)?, scope: r.get(3)?,
        created_by: r.get(4)?, created_at: r.get(5)?, last_used_at: r.get(6)?,
        revoked_at: r.get(7)?,
    })).map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default()
}

pub fn revoke_key(c: &rusqlite::Connection, id: i64) -> bool {
    c.execute("UPDATE api_keys SET revoked_at=datetime('now')
               WHERE id=?1 AND revoked_at IS NULL", [id])
        .map(|n| n > 0).unwrap_or(false)
}

pub struct AuditRow {
    pub key_name: String, pub method: String, pub tool: String,
    pub ok: bool, pub detail: String, pub created_at: String,
}

pub fn recent_audit(c: &rusqlite::Connection, limit: i64) -> Vec<AuditRow> {
    let mut st = match c.prepare(
        "SELECT COALESCE(k.name,'(unknown key)'),a.method,a.tool,a.ok,a.detail,a.created_at
         FROM mcp_audit a LEFT JOIN api_keys k ON k.id=a.key_id
         ORDER BY a.id DESC LIMIT ?1") {
        Ok(s) => s, Err(_) => return vec![],
    };
    st.query_map([limit], |r| Ok(AuditRow {
        key_name: r.get(0)?, method: r.get(1)?, tool: r.get(2)?,
        ok: r.get::<_, i64>(3)? != 0, detail: r.get(4)?, created_at: r.get(5)?,
    })).map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default()
}

pub(crate) fn audit(c: &rusqlite::Connection, key_id: Option<i64>, method: &str,
         tool: &str, ok: bool, detail: &str) {
    let detail: String = detail.chars().take(300).collect();
    c.execute(
        "INSERT INTO mcp_audit(key_id,method,tool,ok,detail) VALUES(?1,?2,?3,?4,?5)",
        rusqlite::params![key_id, method, tool, ok as i64, detail]).ok();
    // Keep the log bounded (latest 10k rows).
    c.execute("DELETE FROM mcp_audit WHERE id NOT IN
               (SELECT id FROM mcp_audit ORDER BY id DESC LIMIT 10000)", []).ok();
}

/// Resolve the Authorization header to a live (non-revoked) key.
pub(crate) fn authenticate(c: &rusqlite::Connection, headers: &HeaderMap) -> Option<ApiKey> {
    let raw = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(|s| s.trim().to_string())
        .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string()))?;
    if raw.len() < 20 || raw.len() > 200 { return None; }
    c.query_row(
        "SELECT id,name,prefix,scope,created_by,created_at,last_used_at,revoked_at
         FROM api_keys WHERE key_hash=?1 AND revoked_at IS NULL",
        [auth::token_hash(&raw)],
        |r| Ok(ApiKey {
            id: r.get(0)?, name: r.get(1)?, prefix: r.get(2)?, scope: r.get(3)?,
            created_by: r.get(4)?, created_at: r.get(5)?, last_used_at: r.get(6)?,
            revoked_at: r.get(7)?,
        })).ok()
}

/// Shared per-key rate limit (MCP + REST write), counted from audit log.
pub(crate) fn rate_ok(c: &rusqlite::Connection, key_id: i64) -> bool {
    let recent: i64 = c.query_row(
        "SELECT COUNT(*) FROM mcp_audit WHERE key_id=?1
         AND created_at > datetime('now','-1 minute')",
        [key_id], |r| r.get(0)).unwrap_or(0);
    recent < RATE_LIMIT_PER_MIN
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id,
           "error": {"code": code, "message": message}})
}
fn rpc_result(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// Public post shape for MCP tools. Private (_-prefixed) fields stripped,
/// same rule as REST/templates.
fn post_json(p: &Post, with_content: bool) -> Value {
    let meta: serde_json::Map<String, Value> = p.meta.iter()
        .filter(|(k, _)| !k.starts_with('_'))
        .map(|(k, v)| (k.clone(), json!(v))).collect();
    let mut v = json!({
        "id": p.id, "slug": p.slug, "title": p.title, "kind": p.kind,
        "status": p.status, "url": format!("/{}", p.slug),
        "categories": p.categories, "tags": p.tags, "meta": meta,
        "seo_title": p.seo_title, "seo_description": p.seo_description,
    });
    if with_content {
        v["content"] = json!(db::sanitize_html(&p.content));
    }
    v
}

fn tool_defs() -> Value {
    json!([
        {"name": "list_posts",
         "description": "List publicly visible posts/pages/custom-type entries (drafts and scheduled posts are never returned).",
         "inputSchema": {"type": "object", "properties": {
             "kind": {"type": "string", "description": "post, page, or a custom type slug; omit for all"},
             "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20}}}},
        {"name": "get_post",
         "description": "Get one publicly visible entry by slug or id, including sanitized HTML content.",
         "inputSchema": {"type": "object", "properties": {
             "slug": {"type": "string"}, "id": {"type": "integer"}}}},
        {"name": "search",
         "description": "Search visible content by title/body text.",
         "inputSchema": {"type": "object", "required": ["query"], "properties": {
             "query": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20}}}},
        {"name": "list_media",
         "description": "List media library files (newest first).",
         "inputSchema": {"type": "object", "properties": {
             "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20}}}},
        {"name": "site_info",
         "description": "Site title, tagline, URL, content types and visible-content counts.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "create_draft",
         "description": "Create a DRAFT post/page/custom-type entry (write scope). Always a draft — a human reviews and publishes in admin. Content HTML is sanitized.",
         "inputSchema": {"type": "object", "required": ["title"], "properties": {
             "title": {"type": "string"}, "content": {"type": "string"},
             "kind": {"type": "string", "default": "post"},
             "categories": {"type": "array", "items": {"type": "string"}},
             "tags": {"type": "array", "items": {"type": "string"}}}}},
        {"name": "list_themes",
         "description": "Installed themes (built-in + folders), which is active, validity errors.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "list_plugins",
         "description": "Installed WASM plugins: active state, declared permissions, hooks, filters, priority.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "list_menus",
         "description": "Menus and their items (label/url/order). Draft-linked items show no target title.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "form_submissions",
         "description": "Built-in form submissions, newest first. Email values are redacted unless the key has write scope.",
         "inputSchema": {"type": "object", "properties": {
             "form": {"type": "string", "description": "form slug; omit for all forms"},
             "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20}}}},
        {"name": "update_draft",
         "description": "Update a draft YOU created (write scope): title, content, categories, tags. Published posts and other authors' drafts cannot be touched.",
         "inputSchema": {"type": "object", "required": ["id"], "properties": {
             "id": {"type": "integer"}, "title": {"type": "string"},
             "content": {"type": "string"},
             "categories": {"type": "array", "items": {"type": "string"}},
             "tags": {"type": "array", "items": {"type": "string"}}}}},
        {"name": "publish_post",
         "description": "Publish a draft YOU created (write scope). Requires confirm=true — only pass it when the human explicitly asked to publish.",
         "inputSchema": {"type": "object", "required": ["id", "confirm"], "properties": {
             "id": {"type": "integer"},
             "confirm": {"type": "boolean", "description": "must be true, set only on explicit human instruction"}}}}
    ])
}

fn str_arg(args: &Value, name: &str) -> Option<String> {
    args.get(name).and_then(|v| v.as_str()).map(|s| s.to_string())
}
fn limit_arg(args: &Value) -> usize {
    args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20).clamp(1, 50) as usize
}
fn csv_arg(args: &Value, name: &str) -> String {
    args.get(name).and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str()).take(50)
            .collect::<Vec<_>>().join(","))
        .unwrap_or_default()
}

/// A draft this key's creator owns. Published posts, scheduled posts and
/// other authors' drafts are all the same error — no existence leak.
fn own_draft(c: &rusqlite::Connection, key: &ApiKey, id: i64) -> Result<Post, String> {
    db::get_post(c, id)
        .filter(|p| p.status == "draft" && p.author_id.is_some()
                    && p.author_id == key.created_by)
        .ok_or_else(|| "not found: no draft with that id owned by this key's creator".to_string())
}

/// Redact email-looking values (field name mentions mail, or the value
/// itself looks like an address) for read-scope keys.
fn redact_emails(fields: &mut Value) {
    if let Value::Object(map) = fields {
        for (k, v) in map.iter_mut() {
            if let Value::String(s) = v {
                let key_says_email = k.to_ascii_lowercase().contains("mail");
                let value_is_email = !s.contains(char::is_whitespace)
                    && s.split_once('@').is_some_and(|(a, b)| !a.is_empty() && b.contains('.'));
                if key_says_email || value_is_email {
                    *s = "[redacted]".into();
                } else if s.contains('@') {
                    // Scrub email-looking substrings inside free text too.
                    *s = s.split_whitespace().map(|word| {
                        let trimmed = word.trim_matches(|c: char| !c.is_alphanumeric()
                            && !matches!(c, '@' | '.' | '-' | '_' | '+'));
                        if trimmed.split_once('@').is_some_and(|(a, b)|
                            !a.is_empty() && b.contains('.')) {
                            "[redacted]"
                        } else { word }
                    }).collect::<Vec<_>>().join(" ");
                }
            }
        }
    }
}

/// Run one tool. Err(message) becomes a JSON-RPC error; scope denial is
/// checked by the caller so it can use its own error code.
fn run_tool(state: &AppState, key: &ApiKey, name: &str, args: &Value)
    -> Result<Value, String> {
    match name {
        "list_posts" => {
            let kind = str_arg(args, "kind");
            let c = state.db();
            if let Some(k) = &kind {
                if !db::kind_exists(&c, k) {
                    return Err(format!("unknown kind '{k}'"));
                }
            }
            let posts: Vec<Value> = db::list_posts(&c, true).into_iter()
                .filter(|p| kind.as_deref().is_none_or(|k| p.kind == k))
                .take(limit_arg(args))
                .map(|p| post_json(&p, false)).collect();
            Ok(json!({"posts": posts}))
        }
        "get_post" => {
            let c = state.db();
            let post = if let Some(slug) = str_arg(args, "slug") {
                db::visible_post_by_slug(&c, slug.trim())
            } else if let Some(id) = args.get("id").and_then(|v| v.as_i64()) {
                db::get_post(&c, id).filter(|p| {
                    p.status == "publish" && p.publish_at.as_deref()
                        .is_none_or(|d| d <= db::now_utc(&c).as_str())
                })
            } else {
                return Err("get_post needs a slug or an id".into());
            };
            // Drafts/scheduled/missing are indistinguishable: no leak.
            post.map(|p| post_json(&p, true))
                .ok_or_else(|| "not found".to_string())
        }
        "search" => {
            let query = str_arg(args, "query").unwrap_or_default();
            let query: String = query.trim().chars().take(200).collect();
            if query.is_empty() { return Err("search needs a non-empty query".into()); }
            let c = state.db();
            let posts: Vec<Value> = db::search_posts(&c, &query).into_iter()
                .take(limit_arg(args))
                .map(|p| post_json(&p, false)).collect();
            Ok(json!({"query": query, "posts": posts}))
        }
        "list_media" => {
            let c = state.db();
            let mut st = c.prepare(
                "SELECT filename,original_name,mime,size,created_at FROM media
                 ORDER BY id DESC LIMIT ?1")
                .map_err(|_| "media unavailable".to_string())?;
            let items: Vec<Value> = st.query_map([limit_arg(args) as i64], |r| Ok(json!({
                "url": format!("/uploads/{}", r.get::<_, String>(0)?),
                "name": r.get::<_, String>(1)?,
                "mime": r.get::<_, String>(2)?,
                "size": r.get::<_, i64>(3)?,
                "created_at": r.get::<_, String>(4)?,
            }))).map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default();
            Ok(json!({"media": items}))
        }
        "site_info" => {
            let c = state.db();
            let types: Vec<Value> = db::list_types(&c).iter()
                .map(|t| json!({"slug": t.slug, "label": t.label})).collect();
            let visible: i64 = c.query_row(
                &format!("SELECT COUNT(*) FROM posts WHERE {}", db::VISIBLE),
                [], |r| r.get(0)).unwrap_or(0);
            Ok(json!({
                "title": db::site_title(&c),
                "tagline": db::get_setting(&c, "tagline").unwrap_or_default(),
                "url": db::site_url(&c),
                "types": types,
                "visible_entries": visible,
                "server": "rustywp-core",
                "version": env!("CARGO_PKG_VERSION"),
            }))
        }
        "create_draft" => {
            let title = str_arg(args, "title").unwrap_or_default();
            let title = title.trim();
            if title.is_empty() || title.chars().count() > 300 {
                return Err("title is required (max 300 characters)".into());
            }
            let content = str_arg(args, "content").unwrap_or_default();
            if content.len() > 200_000 {
                return Err("content is too large (max 200 KB)".into());
            }
            let kind = str_arg(args, "kind").unwrap_or_else(|| "post".into());
            let c = state.db();
            if !db::kind_exists(&c, &kind) {
                return Err(format!("unknown kind '{kind}'"));
            }
            // Agents can only ever create drafts — a human publishes.
            let slug = db::unique_slug(&c, &db::slugify(title), 0);
            c.execute(
                "INSERT INTO posts(slug,title,content,kind,status,author_id)
                 VALUES(?1,?2,?3,?4,'draft',?5)",
                rusqlite::params![slug, title, db::sanitize_html(&content), kind,
                                  key.created_by],
            ).map_err(|_| "could not create draft".to_string())?;
            let id = c.last_insert_rowid();
            db::assign_terms(&c, id, &csv_arg(args, "categories"), &csv_arg(args, "tags"));
            Ok(json!({"id": id, "slug": slug, "kind": kind, "status": "draft",
                      "note": "Draft created. A human must review and publish it in admin."}))
        }
        "list_themes" => {
            let active = theme::active_slug(state);
            let themes: Vec<Value> = theme::discover(&state.themes).iter().map(|t| json!({
                "slug": t.slug, "name": t.display_name(),
                "version": t.manifest.as_ref().map(|m| m.version.clone()).unwrap_or_default(),
                "parent": t.manifest.as_ref().and_then(|m| m.parent.clone()),
                "builtin": t.builtin, "active": t.slug == active && t.is_valid(),
                "valid": t.is_valid(), "error": t.error,
            })).collect();
            Ok(json!({"active_theme": active, "themes": themes}))
        }
        "list_plugins" => {
            let plugins: Vec<Value> = plugin::discover(state).iter().map(|p| json!({
                "slug": p.slug, "name": p.display_name(),
                "version": p.manifest.as_ref().map(|m| m.version.clone()).unwrap_or_default(),
                "active": p.active, "valid": p.is_valid(), "error": p.error,
                "permissions": p.manifest.as_ref().map(|m| m.permissions.clone()).unwrap_or_default(),
                "hooks": p.manifest.as_ref().map(|m| m.hooks.clone()).unwrap_or_default(),
                "filters": p.manifest.as_ref().map(|m| m.filters.clone()).unwrap_or_default(),
                "priority": p.manifest.as_ref().map(|m| m.priority).unwrap_or(10),
            })).collect();
            Ok(json!({"plugins": plugins}))
        }
        "list_menus" => {
            let c = state.db();
            let mut st = c.prepare(
                "SELECT id,name,is_primary FROM menus ORDER BY is_primary DESC, id")
                .map_err(|_| "menus unavailable".to_string())?;
            let menus: Vec<(i64, String, bool)> = st.query_map([], |r| Ok((
                r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)))
                .map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default();
            drop(st);
            let menus: Vec<Value> = menus.into_iter().map(|(id, name, primary)| {
                let mut st = c.prepare(
                    "SELECT mi.label,mi.url,mi.position,p.slug,
                            (p.id IS NOT NULL AND p.status='publish'
                             AND (p.publish_at IS NULL OR p.publish_at <= datetime('now')))
                     FROM menu_items mi LEFT JOIN posts p ON p.id=mi.post_id
                     WHERE mi.menu_id=?1 ORDER BY mi.position, mi.id").unwrap();
                let items: Vec<Value> = st.query_map([id], |r| {
                    let label: String = r.get(0)?;
                    let url: String = r.get(1)?;
                    let position: i64 = r.get(2)?;
                    let slug: Option<String> = r.get(3)?;
                    let visible: bool = r.get(4)?;
                    // Linked item: public URL only while target is visible;
                    // never leak a draft's slug/title through MCP either.
                    let url = match (&slug, visible) {
                        (Some(s), true) => format!("/{s}"),
                        (Some(_), false) => String::new(),
                        _ => url,
                    };
                    Ok(json!({"label": label, "url": url, "position": position}))
                }).map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default();
                json!({"id": id, "name": name, "primary": primary, "items": items})
            }).collect();
            Ok(json!({"menus": menus}))
        }
        "form_submissions" => {
            let form_slug = str_arg(args, "form");
            let c = state.db();
            let mut st = c.prepare(
                "SELECT s.id,f.slug,f.name,s.data_json,s.created_at
                 FROM form_submissions s JOIN forms f ON f.id=s.form_id
                 WHERE (?1 IS NULL OR f.slug=?1)
                 ORDER BY s.id DESC LIMIT ?2")
                .map_err(|_| "submissions unavailable".to_string())?;
            let rows: Vec<(i64, String, String, String, String)> = st.query_map(
                rusqlite::params![form_slug, limit_arg(args) as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
                .map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default();
            let submissions: Vec<Value> = rows.into_iter().map(|(id, slug, name, data, at)| {
                let mut fields: Value = serde_json::from_str(&data).unwrap_or_else(|_| json!({}));
                if !key.can_write() {
                    redact_emails(&mut fields);
                }
                json!({"id": id, "form": slug, "form_name": name,
                       "fields": fields, "created_at": at})
            }).collect();
            Ok(json!({"submissions": submissions,
                      "emails_redacted": !key.can_write()}))
        }
        "update_draft" => {
            let id = args.get("id").and_then(|v| v.as_i64())
                .ok_or("update_draft needs the draft id")?;
            let c = state.db();
            let post = own_draft(&c, key, id)?;
            let title = str_arg(args, "title").unwrap_or_else(|| post.title.clone());
            let title = title.trim();
            if title.is_empty() || title.chars().count() > 300 {
                return Err("title is required (max 300 characters)".into());
            }
            let content = str_arg(args, "content").unwrap_or_else(|| post.content.clone());
            if content.len() > 200_000 {
                return Err("content is too large (max 200 KB)".into());
            }
            db::save_revision(&c, &post);
            c.execute(
                "UPDATE posts SET title=?1,content=?2,updated_at=datetime('now')
                 WHERE id=?3 AND status='draft'",
                rusqlite::params![title, db::sanitize_html(&content), id])
                .map_err(|_| "could not update draft".to_string())?;
            if args.get("categories").is_some() || args.get("tags").is_some() {
                let cats = if args.get("categories").is_some() {
                    csv_arg(args, "categories") } else { post.categories.join(",") };
                let tags = if args.get("tags").is_some() {
                    csv_arg(args, "tags") } else { post.tags.join(",") };
                db::assign_terms(&c, id, &cats, &tags);
            }
            Ok(json!({"id": id, "slug": post.slug, "status": "draft",
                      "note": "Draft updated. Still unpublished."}))
        }
        "publish_post" => {
            // Explicit human confirmation, enforced server-side: anything
            // but boolean true is a refusal, and nothing changes.
            if args.get("confirm").and_then(|v| v.as_bool()) != Some(true) {
                return Err("publish_post requires confirm=true. Only set it when                             the human explicitly asked you to publish.".into());
            }
            let id = args.get("id").and_then(|v| v.as_i64())
                .ok_or("publish_post needs the draft id")?;
            let (slug, title, kind) = {
                let c = state.db();
                let post = own_draft(&c, key, id)?;
                c.execute(
                    "UPDATE posts SET status='publish',publish_at=NULL,
                     updated_at=datetime('now') WHERE id=?1 AND status='draft'", [id])
                    .map_err(|_| "could not publish".to_string())?;
                (post.slug, post.title, post.kind)
            }; // lock released before hooks
            plugin::fire_hook(state, "post_published", json!({
                "post": {"id": id, "slug": slug, "title": title, "kind": kind}}));
            Ok(json!({"id": id, "slug": slug, "status": "publish",
                      "url": format!("/{slug}")}))
        }
        _ => Err(format!("unknown tool '{name}'")),
    }
}

const KNOWN_TOOLS: &[&str] = &["list_posts", "get_post", "search",
                               "list_media", "site_info", "create_draft",
                               "list_themes", "list_plugins", "list_menus",
                               "form_submissions", "update_draft", "publish_post"];
const WRITE_TOOLS: &[&str] = &["create_draft", "update_draft", "publish_post"];

/// POST /mcp — the whole MCP surface. Auth first, then JSON-RPC dispatch.
pub async fn mcp_endpoint(State(state): State<AppState>, headers: HeaderMap,
                          body: Bytes) -> Response {
    let key = {
        let c = state.db();
        authenticate(&c, &headers)
    };
    let Some(key) = key else {
        let c = state.db();
        audit(&c, None, "auth", "", false, "missing/bad/revoked API key");
        return (StatusCode::UNAUTHORIZED,
                Json(rpc_error(Value::Null, -32001,
                    "unauthorized: send a valid API key as 'Authorization: Bearer rwp_…' (Admin → API Keys)")))
            .into_response();
    };
    if body.len() > MAX_BODY {
        let c = state.db();
        audit(&c, Some(key.id), "parse", "", false, "body too large");
        return (StatusCode::PAYLOAD_TOO_LARGE,
                Json(rpc_error(Value::Null, -32700, "request body too large (max 256 KB)")))
            .into_response();
    }
    let req: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            let c = state.db();
            audit(&c, Some(key.id), "parse", "", false, "invalid JSON");
            return (StatusCode::BAD_REQUEST,
                    Json(rpc_error(Value::Null, -32700, "parse error: body is not valid JSON")))
                .into_response();
        }
    };
    // Rate limit per key, counted from the audit log (single source).
    {
        let c = state.db();
        if !rate_ok(&c, key.id) {
            audit(&c, Some(key.id), "rate_limit", "", false, "rate limit exceeded");
            return (StatusCode::TOO_MANY_REQUESTS,
                    Json(rpc_error(req.get("id").cloned().unwrap_or(Value::Null),
                        -32000, "rate limit exceeded (60 calls/minute per key)")))
                .into_response();
        }
        c.execute("UPDATE api_keys SET last_used_at=datetime('now') WHERE id=?1",
                  [key.id]).ok();
    }

    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let is_notification = req.get("id").is_none();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    if req.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") || method.is_empty() {
        let c = state.db();
        audit(&c, Some(key.id), method, "", false, "invalid JSON-RPC request");
        return (StatusCode::BAD_REQUEST,
                Json(rpc_error(id, -32600,
                    "invalid request: expected {\"jsonrpc\":\"2.0\",\"id\":…,\"method\":…}")))
            .into_response();
    }

    let (status, payload, tool_name, ok, detail) = dispatch(&state, &key, &req, id.clone());
    {
        let c = state.db();
        audit(&c, Some(key.id), method, &tool_name, ok, &detail);
    }
    if is_notification {
        return StatusCode::ACCEPTED.into_response();
    }
    (status, Json(payload)).into_response()
}

fn dispatch(state: &AppState, key: &ApiKey, req: &Value, id: Value)
    -> (StatusCode, Value, String, bool, String) {
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
    match method {
        "initialize" => {
            let version = params.get("protocolVersion").and_then(|v| v.as_str())
                .unwrap_or("2025-03-26").to_string();
            (StatusCode::OK, rpc_result(id, json!({
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "rustywp-core",
                               "version": env!("CARGO_PKG_VERSION")},
                "instructions": "RustyWP CMS. Read tools return published content only; form emails are redacted for read keys. create_draft/update_draft (write scope) touch only your own drafts. publish_post needs write scope AND confirm=true, set only on explicit human instruction.",
            })), String::new(), true, String::new())
        }
        "ping" => (StatusCode::OK, rpc_result(id, json!({})),
                   String::new(), true, String::new()),
        "notifications/initialized" | "notifications/cancelled" =>
            (StatusCode::ACCEPTED, Value::Null, String::new(), true, String::new()),
        "tools/list" => (StatusCode::OK,
                         rpc_result(id, json!({"tools": tool_defs()})),
                         String::new(), true, String::new()),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            if !KNOWN_TOOLS.contains(&name) {
                return (StatusCode::OK,
                        rpc_error(id, -32602, &format!("unknown tool '{name}'")),
                        name.to_string(), false, "unknown tool".into());
            }
            if WRITE_TOOLS.contains(&name) && !key.can_write() {
                return (StatusCode::OK,
                        rpc_error(id, -32003,
                            &format!("scope denied: {name} needs a write-scope API key")),
                        name.to_string(), false, "scope denied".into());
            }
            match run_tool(state, key, name, &args) {
                Ok(result) => (StatusCode::OK, rpc_result(id, json!({
                    "content": [{"type": "text",
                                 "text": serde_json::to_string(&result).unwrap_or_default()}],
                    "structuredContent": result,
                    "isError": false,
                })), name.to_string(), true, String::new()),
                Err(e) => (StatusCode::OK, rpc_result(id, json!({
                    "content": [{"type": "text", "text": e}],
                    "isError": true,
                })), name.to_string(), false, e),
            }
        }
        _ => (StatusCode::OK,
              rpc_error(id, -32601, &format!("method not found: {method}")),
              String::new(), false, "method not found".into()),
    }
}

/// GET /mcp is not a thing (no SSE stream); say so plainly.
pub async fn mcp_get() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED,
     Json(rpc_error(Value::Null, -32600,
         "POST JSON-RPC to /mcp with an API key; GET/SSE is not supported")))
        .into_response()
}
