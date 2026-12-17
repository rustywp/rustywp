//! REST write (chunk 9): POST/PUT/PATCH/DELETE /wp-json/wp/v2/{type}[/{id}]
//! with the same API keys/scopes as MCP (write scope required). Draft by
//! default; publish only when status:"publish" is explicit. Author is the
//! key's creator; authors touch only their own entries, editors/admins any.
//! WP-shaped responses and errors ({code,message,data:{status}}).
use crate::blocks;
use crate::db::{self, AppState, Post};
use crate::{mcp, plugin, theme};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};

const MAX_BODY: usize = 1024 * 1024;

fn wp_error(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({"code": code, "message": message,
                         "data": {"status": status.as_u16()}}))).into_response()
}

fn post_json(state: &AppState, p: &Post) -> Value {
    let base = { let c = state.db(); db::site_url(&c) };
    let meta: serde_json::Map<String, Value> = p.meta.iter()
        .filter(|(k, _)| !k.starts_with('_'))
        .map(|(k, v)| (k.clone(), json!(v))).collect();
    json!({
        "id": p.id, "slug": p.slug, "status": p.status, "type": p.kind,
        "link": format!("{base}/{}", p.slug),
        "title": {"rendered": p.title},
        "content": {"rendered": db::sanitize_html(&p.content), "protected": false},
        "excerpt": {"rendered": theme::excerpt(&p.content), "protected": false},
        "author": p.author_id,
        "categories": p.categories, "tags": p.tags, "meta": meta,
        "seo_title": p.seo_title, "seo_description": p.seo_description,
        "lang": p.lang, "translation_group": p.translation_group,
    })
}

/// Authenticate + scope + rate-limit. Err is a ready WP-shaped response.
fn guard(state: &AppState, headers: &HeaderMap, write: bool)
    -> Result<mcp::ApiKey, Response> {
    let key = { let c = state.db(); mcp::authenticate(&c, headers) };
    let Some(key) = key else {
        let c = state.db();
        mcp::audit(&c, None, "rest", "", false, "missing/bad/revoked API key");
        return Err(wp_error(StatusCode::UNAUTHORIZED, "rest_not_logged_in",
            "You are not currently logged in. Send an API key as 'Authorization: Bearer rwp_…' (Admin → API Keys)."));
    };
    if write && !key.can_write() {
        let c = state.db();
        mcp::audit(&c, Some(key.id), "rest", "", false, "scope denied");
        return Err(wp_error(StatusCode::FORBIDDEN, "rest_forbidden",
            "This API key is read-only. Writing needs a write-scope key."));
    }
    {
        let c = state.db();
        if !mcp::rate_ok(&c, key.id) {
            mcp::audit(&c, Some(key.id), "rest", "", false, "rate limit exceeded");
            return Err(wp_error(StatusCode::TOO_MANY_REQUESTS, "rest_rate_limit",
                "Rate limit exceeded (60 calls/minute per key)."));
        }
        c.execute("UPDATE api_keys SET last_used_at=datetime('now') WHERE id=?1",
                  [key.id]).ok();
    }
    Ok(key)
}

fn audit(state: &AppState, key: &mcp::ApiKey, tool: &str, ok: bool, detail: &str) {
    let c = state.db();
    mcp::audit(&c, Some(key.id), "rest", tool, ok, detail);
}

/// Resolve route kind: posts/pages/custom slug, else WP 404.
fn resolve_kind(state: &AppState, kind: &str) -> Result<String, Response> {
    let c = state.db();
    match kind {
        "posts" => Ok("post".into()),
        "pages" => Ok("page".into()),
        other if db::kind_exists(&c, other) && other != "post" && other != "page" =>
            Ok(other.to_string()),
        _ => Err(wp_error(StatusCode::NOT_FOUND, "rest_no_route",
                          "No route was found matching the URL and request method.")),
    }
}

/// WP accepts "title": "x" or {"raw"|"rendered": "x"}.
fn text_field(body: &Value, name: &str) -> Option<String> {
    match body.get(name) {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Object(o)) => o.get("raw").or_else(|| o.get("rendered"))
            .and_then(|v| v.as_str()).map(|s| s.to_string()),
        _ => None,
    }
}

fn csv_field(body: &Value, name: &str) -> Option<String> {
    body.get(name).and_then(|v| v.as_array()).map(|a| {
        a.iter().filter_map(|v| v.as_str()).take(50)
            .collect::<Vec<_>>().join(",")
    })
}

struct Parsed {
    title: Option<String>,
    content: Option<String>,
    blocks_json: Option<String>,
    status: Option<String>,
    slug: Option<String>,
}

fn parse_body(body: &Value) -> Result<Parsed, Response> {
    let bad = |msg: &str| wp_error(StatusCode::BAD_REQUEST, "rest_invalid_param", msg);
    let title = text_field(body, "title");
    if let Some(t) = &title {
        if t.trim().is_empty() || t.chars().count() > 300 {
            return Err(bad("title is required (max 300 characters)"));
        }
    }
    let status = body.get("status").and_then(|v| v.as_str()).map(|s| s.to_string());
    if let Some(s) = &status {
        if s != "draft" && s != "publish" {
            return Err(bad("status must be draft or publish"));
        }
    }
    // Blocks win over raw content when both are sent (editor parity).
    let (content, blocks_json) = if let Some(raw) = body.get("blocks") {
        let text = if raw.is_string() { raw.as_str().unwrap().to_string() }
                   else { raw.to_string() };
        match blocks::parse_blocks(&text) {
            Ok(parsed) => (Some(blocks::render_blocks(&parsed)),
                           Some(serde_json::to_string(&parsed).unwrap_or_default())),
            Err(e) => return Err(bad(&e)),
        }
    } else {
        (text_field(body, "content").map(|c| db::sanitize_html(&c)), None)
    };
    if content.as_deref().is_some_and(|c| c.len() > 1_000_000) {
        return Err(bad("content is too large (max 1 MB)"));
    }
    Ok(Parsed { title, content, blocks_json, status,
                slug: body.get("slug").and_then(|v| v.as_str()).map(|s| s.to_string()) })
}

fn parse_json(bytes: &Bytes) -> Result<Value, Response> {
    if bytes.len() > MAX_BODY {
        return Err(wp_error(StatusCode::PAYLOAD_TOO_LARGE, "rest_too_large",
                            "Request body too large (max 1 MB)."));
    }
    if bytes.is_empty() { return Ok(json!({})); }
    serde_json::from_slice(bytes).map_err(|_| wp_error(
        StatusCode::BAD_REQUEST, "rest_invalid_json", "Invalid JSON body passed."))
}

/// Can this key's creator touch this entry? Authors: own only.
fn can_touch(state: &AppState, key: &mcp::ApiKey, p: &Post) -> bool {
    let Some(creator) = key.created_by else { return false };
    if p.author_id == Some(creator) { return true; }
    let c = state.db();
    c.query_row("SELECT role FROM users WHERE id=?1", [creator],
                |r| r.get::<_, String>(0))
        .is_ok_and(|role| role == "admin" || role == "editor")
}

fn fire_if_published(state: &AppState, was_visible: bool, p: &Post) {
    let now = { let c = state.db(); db::now_utc(&c) };
    let visible = p.status == "publish"
        && p.publish_at.as_deref().is_none_or(|d| d <= now.as_str());
    if !was_visible && visible {
        plugin::fire_hook(state, "post_published", json!({
            "post": {"id": p.id, "slug": p.slug, "title": p.title, "kind": p.kind}}));
    }
}

pub async fn create(State(state): State<AppState>, headers: HeaderMap,
                    Path(kind): Path<String>, body: Bytes) -> Response {
    let key = match guard(&state, &headers, true) { Ok(k) => k, Err(r) => return r };
    let kind = match resolve_kind(&state, &kind) { Ok(k) => k, Err(r) => return r };
    let body = match parse_json(&body) { Ok(b) => b, Err(r) => return r };
    let parsed = match parse_body(&body) { Ok(p) => p, Err(r) => return r };
    let Some(title) = parsed.title else {
        return wp_error(StatusCode::BAD_REQUEST, "rest_missing_callback_param",
                        "Missing parameter(s): title");
    };
    // Draft by default — publish only on explicit status:"publish".
    let status = parsed.status.as_deref().unwrap_or("draft");
    let id = {
        let c = state.db();
        let base = parsed.slug.as_deref().filter(|s| !s.trim().is_empty())
            .map(db::slugify).unwrap_or_else(|| db::slugify(&title));
        let slug = db::unique_slug(&c, &base, 0);
        if c.execute(
            "INSERT INTO posts(slug,title,content,kind,status,author_id,blocks_json)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            rusqlite::params![slug, title.trim(),
                parsed.content.as_deref().unwrap_or(""), kind, status,
                key.created_by, parsed.blocks_json.as_deref().unwrap_or("")]).is_err() {
            audit(&state, &key, "create", false, "insert failed");
            return wp_error(StatusCode::INTERNAL_SERVER_ERROR, "rest_cannot_create",
                            "Could not create the entry.");
        }
        let id = c.last_insert_rowid();
        if body.get("categories").is_some() || body.get("tags").is_some() {
            db::assign_terms(&c, id,
                csv_field(&body, "categories").as_deref().unwrap_or(""),
                csv_field(&body, "tags").as_deref().unwrap_or(""));
        }
        id
    };
    let post = { let c = state.db(); db::get_post(&c, id) };
    let Some(post) = post else {
        return wp_error(StatusCode::INTERNAL_SERVER_ERROR, "rest_cannot_create",
                        "Could not create the entry.");
    };
    fire_if_published(&state, false, &post);
    audit(&state, &key, "create", true, &format!("{kind}/{} {status}", post.id));
    (StatusCode::CREATED, Json(post_json(&state, &post))).into_response()
}

pub async fn update(State(state): State<AppState>, headers: HeaderMap,
                    Path((kind, id)): Path<(String, i64)>, body: Bytes) -> Response {
    let key = match guard(&state, &headers, true) { Ok(k) => k, Err(r) => return r };
    let kind = match resolve_kind(&state, &kind) { Ok(k) => k, Err(r) => return r };
    let body = match parse_json(&body) { Ok(b) => b, Err(r) => return r };
    let parsed = match parse_body(&body) { Ok(p) => p, Err(r) => return r };
    let existing = { let c = state.db(); db::get_post(&c, id) };
    // Wrong kind, missing, or someone else's entry: same 404, no leak.
    let Some(existing) = existing.filter(|p| p.kind == kind && can_touch(&state, &key, p))
        else {
            audit(&state, &key, "update", false, "not found");
            return wp_error(StatusCode::NOT_FOUND, "rest_post_invalid_id",
                            "Invalid post ID.");
        };
    let now = { let c = state.db(); db::now_utc(&c) };
    let was_visible = existing.status == "publish"
        && existing.publish_at.as_deref().is_none_or(|d| d <= now.as_str());
    {
        let c = state.db();
        db::save_revision(&c, &existing);
        let title = parsed.title.as_deref().map(|t| t.trim().to_string())
            .unwrap_or_else(|| existing.title.clone());
        let slug = match parsed.slug.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(s) => db::unique_slug(&c, &db::slugify(s), id),
            None => existing.slug.clone(),
        };
        let content = parsed.content.unwrap_or_else(|| existing.content.clone());
        // Raw-content update clears stale blocks; blocks update replaces.
        let blocks_json = match (&parsed.blocks_json, body.get("content")) {
            (Some(b), _) => b.clone(),
            (None, Some(_)) => String::new(),
            (None, None) => existing.blocks_json.clone(),
        };
        let status = parsed.status.as_deref().unwrap_or(&existing.status);
        if c.execute(
            "UPDATE posts SET slug=?1,title=?2,content=?3,status=?4,blocks_json=?5,
             updated_at=datetime('now') WHERE id=?6",
            rusqlite::params![slug, title, content, status, blocks_json, id]).is_err() {
            audit(&state, &key, "update", false, "update failed");
            return wp_error(StatusCode::INTERNAL_SERVER_ERROR, "rest_cannot_update",
                            "Could not update the entry.");
        }
        if body.get("categories").is_some() || body.get("tags").is_some() {
            let cats = csv_field(&body, "categories")
                .unwrap_or_else(|| existing.categories.join(","));
            let tags = csv_field(&body, "tags")
                .unwrap_or_else(|| existing.tags.join(","));
            db::assign_terms(&c, id, &cats, &tags);
        }
    }
    let post = { let c = state.db(); db::get_post(&c, id) };
    let Some(post) = post else {
        return wp_error(StatusCode::INTERNAL_SERVER_ERROR, "rest_cannot_update",
                        "Could not update the entry.");
    };
    fire_if_published(&state, was_visible, &post);
    audit(&state, &key, "update", true, &format!("{kind}/{id} {}", post.status));
    Json(post_json(&state, &post)).into_response()
}

pub async fn delete(State(state): State<AppState>, headers: HeaderMap,
                    Path((kind, id)): Path<(String, i64)>) -> Response {
    let key = match guard(&state, &headers, true) { Ok(k) => k, Err(r) => return r };
    let kind = match resolve_kind(&state, &kind) { Ok(k) => k, Err(r) => return r };
    let existing = { let c = state.db(); db::get_post(&c, id) };
    let Some(existing) = existing.filter(|p| p.kind == kind && can_touch(&state, &key, p))
        else {
            audit(&state, &key, "delete", false, "not found");
            return wp_error(StatusCode::NOT_FOUND, "rest_post_invalid_id",
                            "Invalid post ID.");
        };
    let previous = post_json(&state, &existing);
    { let c = state.db(); c.execute("DELETE FROM posts WHERE id=?1", [id]).ok(); }
    audit(&state, &key, "delete", true, &format!("{kind}/{id}"));
    Json(json!({"deleted": true, "previous": previous})).into_response()
}

/// GET one entry: visible to everyone; drafts only with a write key whose
/// creator may touch it (same rule as update — no existence leak).
pub async fn get_one(State(state): State<AppState>, headers: HeaderMap,
                     Path((kind, id)): Path<(String, i64)>) -> Response {
    let kind = match resolve_kind(&state, &kind) { Ok(k) => k, Err(r) => return r };
    let post = { let c = state.db(); db::get_post(&c, id) };
    let Some(post) = post.filter(|p| p.kind == kind) else {
        return wp_error(StatusCode::NOT_FOUND, "rest_post_invalid_id", "Invalid post ID.");
    };
    let now = { let c = state.db(); db::now_utc(&c) };
    let visible = post.status == "publish"
        && post.publish_at.as_deref().is_none_or(|d| d <= now.as_str());
    if !visible {
        let key = match guard(&state, &headers, true) { Ok(k) => k, Err(_) => {
            return wp_error(StatusCode::NOT_FOUND, "rest_post_invalid_id",
                            "Invalid post ID.");
        }};
        if !can_touch(&state, &key, &post) {
            return wp_error(StatusCode::NOT_FOUND, "rest_post_invalid_id",
                            "Invalid post ID.");
        }
    }
    Json(post_json(&state, &post)).into_response()
}

// ---------- chunk 11: REST completeness ----------
use axum::extract::Query;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct SearchQ { #[serde(default)] pub search: String,
                     #[serde(default)] pub per_page: Option<usize> }

fn term_json(c: &rusqlite::Connection, table: &str, join: &str, fk: &str) -> Vec<Value> {
    let sql = format!("SELECT t.id,t.slug,t.name,(SELECT COUNT(*) FROM {join} j
        JOIN posts p ON p.id=j.post_id WHERE j.{fk}=t.id AND p.{})
        FROM {table} t ORDER BY t.name", db::VISIBLE);
    let mut st = match c.prepare(&sql) { Ok(s) => s, Err(_) => return vec![] };
    st.query_map([], |r| Ok(json!({"id": r.get::<_, i64>(0)?,
        "slug": r.get::<_, String>(1)?, "name": r.get::<_, String>(2)?,
        "count": r.get::<_, i64>(3)?,
        "taxonomy": if table == "categories" { "category" } else { "post_tag" }})))
        .map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default()
}

pub async fn index(State(state): State<AppState>) -> Response {
    let (name, desc, base, types) = { let c = state.db();
        (db::site_title(&c), db::get_setting(&c, "tagline").unwrap_or_default(),
         db::site_url(&c), db::list_types(&c)) };
    let mut routes = serde_json::Map::new();
    for r in ["/wp/v2/posts", "/wp/v2/pages", "/wp/v2/media", "/wp/v2/categories",
              "/wp/v2/tags", "/wp/v2/users", "/wp/v2/search", "/wp/v2/settings"] {
        routes.insert(r.into(), json!({"namespace": "wp/v2"}));
    }
    for t in &types { routes.insert(format!("/wp/v2/{}", t.slug), json!({"namespace": "wp/v2"})); }
    Json(json!({"name": name, "description": desc, "url": base, "home": base,
        "namespaces": ["wp/v2"], "routes": routes,
        "rustywp": {"version": env!("CARGO_PKG_VERSION")}})).into_response()
}

pub async fn media_list(State(state): State<AppState>) -> Response {
    let (base, items) = { let c = state.db();
        let base = db::site_url(&c);
        let mut st = match c.prepare("SELECT id,filename,original_name,mime,size,width,height,thumb_filename,created_at FROM media ORDER BY id DESC LIMIT 100") {
            Ok(s) => s, Err(_) => return Json(json!([])).into_response() };
        let items: Vec<Value> = st.query_map([], |r| {
            let file: String = r.get(1)?; let thumb: String = r.get(7)?;
            let (w, h): (i64, i64) = (r.get(5)?, r.get(6)?);
            Ok(json!({"id": r.get::<_, i64>(0)?, "slug": file.clone(),
                "type": "attachment", "mime_type": r.get::<_, String>(3)?,
                "source_url": format!("{base}/uploads/{file}"),
                "title": {"rendered": r.get::<_, String>(2)?},
                "date": r.get::<_, String>(8)?,
                "media_details": {"width": w, "height": h,
                    "sizes": if thumb.is_empty() { json!({}) } else {
                        json!({"thumbnail": {"file": thumb,
                            "source_url": format!("{base}/uploads/{thumb}")}})}}}))
        }).map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default();
        (base, items) };
    let _ = base;
    Json(items).into_response()
}

pub async fn categories_list(State(state): State<AppState>) -> Response {
    let c = state.db();
    Json(term_json(&c, "categories", "post_categories", "category_id")).into_response()
}
pub async fn tags_list(State(state): State<AppState>) -> Response {
    let c = state.db();
    Json(term_json(&c, "tags", "post_tags", "tag_id")).into_response()
}

/// Public users: only authors of visible posts, no email/role leak (WP parity).
pub async fn users_list(State(state): State<AppState>) -> Response {
    let c = state.db();
    let sql = format!("SELECT DISTINCT u.id,u.username FROM users u
        JOIN posts p ON p.author_id=u.id WHERE p.{} ORDER BY u.username", db::VISIBLE);
    let mut st = match c.prepare(&sql) { Ok(s) => s, Err(_) => return Json(json!([])).into_response() };
    let items: Vec<Value> = st.query_map([], |r| Ok(json!({
        "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
        "slug": r.get::<_, String>(1)?})))
        .map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default();
    Json(items).into_response()
}

pub async fn search_list(State(state): State<AppState>, Query(q): Query<SearchQ>) -> Response {
    let query: String = q.search.trim().chars().take(200).collect();
    if query.is_empty() { return Json(json!([])).into_response(); }
    let cap = q.per_page.unwrap_or(20).clamp(1, 100);
    let (base, posts) = { let c = state.db();
        (db::site_url(&c), db::search_posts(&c, &query)) };
    let items: Vec<Value> = posts.into_iter().take(cap).map(|p| json!({
        "id": p.id, "title": p.title, "url": format!("{base}/{}", p.slug),
        "type": "post", "subtype": p.kind})).collect();
    Json(items).into_response()
}

/// Settings read: admin-created key only (read or write scope).
pub async fn settings_read(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let key = match guard(&state, &headers, false) { Ok(k) => k, Err(r) => return r };
    let is_admin = { let c = state.db();
        key.created_by.is_some_and(|id| c.query_row(
            "SELECT role='admin' FROM users WHERE id=?1", [id],
            |r| r.get::<_, bool>(0)).unwrap_or(false)) };
    if !is_admin {
        audit(&state, &key, "settings", false, "admin key required");
        return wp_error(StatusCode::FORBIDDEN, "rest_forbidden",
            "Settings need an API key created by an admin.");
    }
    audit(&state, &key, "settings", true, "read");
    let c = state.db();
    Json(json!({
        "title": db::site_title(&c),
        "description": db::get_setting(&c, "tagline").unwrap_or_default(),
        "url": db::site_url(&c),
        "admin_email": db::get_setting(&c, "admin_email").unwrap_or_default(),
        "language": db::get_setting(&c, "default_language").unwrap_or_else(|| "en".into()),
        "languages": db::site_languages(&c),
    })).into_response()
}
