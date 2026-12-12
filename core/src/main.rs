//! RustyWP core CMS — chunk 1: users/roles, admin, posts/pages CRUD,
//! categories/tags, media, settings. Chunk 2: menus, search, comments,
//! revisions, scheduled publishing, custom post types, custom fields.
//! Single binary, SQLite.
//! This is the target the WP2Rust converter converts INTO.
//! Modules: db (schema/state), auth (argon2 + sessions), admin (UI).
mod admin;
#[cfg(test)]
mod tests;
mod auth;
mod db;

use axum::{
    extract::{DefaultBodyLimit, Form, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use db::{esc, AppState, Post};
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const PUBLIC_CSS: &str = r#"
body{font-family:Nunito,system-ui,sans-serif;background:#FFFBF7;color:#2B211F;max-width:760px;margin:40px auto;padding:0 20px;line-height:1.6}
h1,h2,h3{font-family:'Baloo 2',Nunito,sans-serif}a{color:#FF6B4A}
.meta{color:#8a7468;font-size:14px}article{border-bottom:1px solid #f0e2da;padding:18px 0}
header.site{border-bottom:2px solid #FFC9B3;padding-bottom:14px;margin-bottom:10px}
header.site .brand{font-family:'Baloo 2',sans-serif;font-size:26px;font-weight:800;color:#2B211F;text-decoration:none}
nav.menu{display:flex;gap:18px;flex-wrap:wrap;margin:10px 0}
nav.menu a{font-weight:700;text-decoration:none}
form.search{display:flex;gap:8px;margin:10px 0}
form.search input{flex:1;padding:9px 12px;border:1px solid #e8d5cb;border-radius:999px;font-family:inherit}
button,.btn{background:#FF6B4A;color:#fff;border:0;border-radius:999px;padding:9px 18px;font-weight:800;cursor:pointer;font-family:inherit}
.comment{border:1px solid #f0e2da;background:#fff;border-radius:14px;padding:14px 18px;margin:12px 0}
.comment-form input,.comment-form textarea{width:100%;padding:10px 12px;border:1px solid #e8d5cb;border-radius:10px;margin:5px 0 12px;font-family:inherit;box-sizing:border-box}
.comment-form label{font-weight:800;font-size:14px}
.hp{position:absolute;left:-9999px;top:-9999px;height:0;overflow:hidden}
dl.fields{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;background:#fff;border:1px solid #f0e2da;border-radius:14px;padding:14px 18px}
dl.fields dt{font-weight:800}dl.fields dd{margin:0}
.err{background:#fdecea;border:1px solid #f2b8b0;padding:12px;border-radius:12px}
.ok{background:#e6fbf5;border:1px solid #99e5d3;padding:12px;border-radius:12px}
"#;

fn header_html(site_title: &str, menu: &[(String, String)]) -> String {
    let items: String = menu.iter().map(|(label, url)| format!(
        r#"<a href="{}">{}</a>"#, esc(url), esc(label))).collect();
    let nav = if items.is_empty() { String::new() }
              else { format!(r#"<nav class="menu">{items}</nav>"#) };
    format!(r#"<header class="site"><a class="brand" href="/">{}</a>{nav}
        <form class="search" method="get" action="/search" role="search">
          <input type="search" name="q" placeholder="Search…" aria-label="Search">
          <button type="submit">Search</button></form></header>"#, esc(site_title))
}

fn page(site_title: &str, menu: &[(String, String)], title: &str, body: &str) -> Html<String> {
    Html(format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>{}</title>
        <link href="https://fonts.googleapis.com/css2?family=Baloo+2:wght@600;800&family=Nunito:wght@400;700&display=swap" rel="stylesheet">
        <style>{PUBLIC_CSS}</style></head><body>{}{body}
        <footer class="meta"><p>Powered by RustyWP 🦀 · <a href="/admin">Admin</a></p></footer>
        </body></html>"#, esc(title), header_html(site_title, menu)))
}

fn site_chrome(state: &AppState) -> (String, Vec<(String, String)>) {
    let c = state.db();
    (db::site_title(&c), db::public_menu_items(&c))
}

fn not_found(state: &AppState) -> Response {
    let (title, menu) = site_chrome(state);
    (StatusCode::NOT_FOUND, page(&title, &menu, "Not found",
        "<h1>404 🦀</h1><p>Rusty sniffed twice. Nothing here.</p>")).into_response()
}

/// Public custom fields (underscore-prefixed keys stay private).
fn fields_html(p: &Post) -> String {
    let rows: String = p.meta.iter().filter(|(k, _)| !k.starts_with('_'))
        .map(|(k, v)| format!("<dt>{}</dt><dd>{}</dd>", esc(k), esc(v))).collect();
    if rows.is_empty() { String::new() }
    else { format!(r#"<dl class="fields">{rows}</dl>"#) }
}

fn excerpt(content: &str) -> String {
    // Strip tags for a plain-text snippet, then escape on render.
    let mut out = String::new();
    let mut in_tag = false;
    for ch in content.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => { in_tag = false; out.push(' '); }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    let text = out.split_whitespace().collect::<Vec<_>>().join(" ");
    let short: String = text.chars().take(200).collect();
    if text.chars().count() > 200 { format!("{short}…") } else { short }
}

fn article_list(posts: &[Post]) -> String {
    posts.iter().map(|p| format!(
        r#"<article><h2><a href="/{}">{}</a></h2>{}<div>{}</div></article>"#,
        esc(&p.slug), esc(&p.title), meta_line(p), db::sanitize_html(&p.content))).collect()
}

fn meta_line(p: &Post) -> String {
    let mut parts = vec![];
    if !p.categories.is_empty() { parts.push(format!("in {}", esc(&p.categories.join(", ")))); }
    if !p.tags.is_empty() { parts.push(format!("tagged {}", esc(&p.tags.join(", ")))); }
    if parts.is_empty() { String::new() } else { format!(r#"<p class="meta">{}</p>"#, parts.join(" · ")) }
}

async fn home(State(state): State<AppState>) -> Html<String> {
    let (title, menu) = site_chrome(&state);
    let posts: Vec<Post> = {
        let c = state.db();
        db::list_posts(&c, true).into_iter().filter(|p| p.kind == "post").collect()
    };
    let items = if posts.is_empty() {
        "<p>No posts yet. Rusty is carrying the first one home.</p>".to_string()
    } else { article_list(&posts) };
    page(&title, &menu, &title, &format!("<h1>{}</h1>{items}", esc(&title)))
}

fn render_single(state: &AppState, p: &Post, notice: Option<&str>) -> Response {
    let (title, menu) = site_chrome(state);
    let comments = { let c = state.db(); db::approved_comments(&c, p.id) };
    let comment_html: String = comments.iter().map(|cm| format!(
        r#"<div class="comment"><p><strong>{}</strong> <span class="meta">{}</span></p><p>{}</p></div>"#,
        esc(&cm.author_name), esc(&cm.created_at),
        esc(&cm.body).replace('\n', "<br>"))).collect();
    // Comment CSRF: double-submit cookie (anonymous form, no session).
    let token = auth::random_token();
    let notice_html = notice.map(|n| format!(r#"<p class="ok">{}</p>"#, esc(n))).unwrap_or_default();
    let body = format!(
        r#"<p><a href="/">← {}</a></p><h1>{}</h1>{}<div>{}</div>{}
           <section id="comments"><h2>Comments ({})</h2>{comment_html}{notice_html}
           <form class="comment-form" method="post" action="/{}/comments">
             <input type="hidden" name="csrf" value="{token}">
             <p class="hp" aria-hidden="true"><label>Website
               <input name="website" tabindex="-1" autocomplete="off"></label></p>
             <label>Name</label><input name="author_name" required maxlength="100">
             <label>Email <span class="meta">(never shown)</span></label>
             <input name="author_email" type="email" required maxlength="254">
             <label>Comment</label><textarea name="body" rows="4" required maxlength="5000"></textarea>
             <button type="submit">Post comment</button>
             <p class="meta">Comments appear after moderation.</p>
           </form></section>"#,
        esc(&title), esc(&p.title), meta_line(p), db::sanitize_html(&p.content),
        fields_html(p), comments.len(), esc(&p.slug));
    let mut r = page(&title, &menu, &format!("{} · {title}", p.title), &body).into_response();
    r.headers_mut().insert(header::SET_COOKIE,
        format!("rustywp_comment_csrf={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600")
            .parse().unwrap());
    r
}

async fn single(State(state): State<AppState>, Path(slug): Path<String>,
                Query(q): Query<NoticeQuery>) -> Response {
    let post = { let c = state.db(); db::visible_post_by_slug(&c, &slug) };
    match post {
        Some(p) => render_single(&state, &p,
            if q.commented.is_some() {
                Some("Thanks! Your comment is waiting for moderation. 🦀")
            } else { None }),
        None => not_found(&state),
    }
}

#[derive(Deserialize)]
struct NoticeQuery { commented: Option<String> }

// ---------- search ----------
#[derive(Deserialize)]
struct SearchQuery { q: Option<String> }

async fn search(State(state): State<AppState>, Query(q): Query<SearchQuery>) -> Response {
    let (title, menu) = site_chrome(&state);
    let raw = q.q.unwrap_or_default();
    let query: String = raw.trim().chars().take(200).collect();
    if query.is_empty() {
        return page(&title, &menu, &format!("Search · {title}"),
            "<h1>Search</h1><p>Type something in the search box above. Rusty will sniff it out.</p>")
            .into_response();
    }
    let results = { let c = state.db(); db::search_posts(&c, &query) };
    let items: String = results.iter().map(|p| format!(
        r#"<article><h2><a href="/{}">{}</a></h2>
           <p class="meta">{}</p><p>{}</p></article>"#,
        esc(&p.slug), esc(&p.title), esc(&p.kind), esc(&excerpt(&p.content)))).collect();
    let body = if results.is_empty() {
        format!(r#"<h1>Search</h1><p>No results for “{}”. Rusty sniffed twice.</p>"#, esc(&query))
    } else {
        format!("<h1>Search results for “{}”</h1><p class=\"meta\">{} found</p>{items}",
                esc(&query), results.len())
    };
    page(&title, &menu, &format!("Search: {query} · {title}"), &body).into_response()
}

// ---------- custom post type archive / single ----------
async fn type_archive(State(state): State<AppState>, Path(kind): Path<String>) -> Response {
    let (title, menu) = site_chrome(&state);
    // NB: never call not_found()/site_chrome() while holding the DB lock —
    // they lock it again for the header menu and would deadlock.
    let found = {
        let c = state.db();
        if db::kind_exists(&c, &kind) && kind != "post" && kind != "page" {
            Some((db::kind_label(&c, &kind),
                  db::list_posts(&c, true).into_iter().filter(|p| p.kind == kind).collect::<Vec<_>>()))
        } else { None }
    };
    let Some((label, posts)) = found else { return not_found(&state) };
    let items = if posts.is_empty() {
        "<p>Nothing here yet.</p>".to_string()
    } else { article_list(&posts) };
    page(&title, &menu, &format!("{label} · {title}"),
         &format!("<h1>{}</h1>{items}", esc(&label))).into_response()
}

async fn type_single(State(state): State<AppState>,
                     Path((kind, slug)): Path<(String, String)>) -> Response {
    let post = { let c = state.db(); db::visible_post_by_slug(&c, &slug) };
    match post {
        Some(p) if p.kind == kind => render_single(&state, &p, None),
        _ => not_found(&state),
    }
}

// ---------- public comment submit ----------
#[derive(Deserialize)]
struct CommentForm {
    #[serde(default)] csrf: String,
    author_name: String, author_email: String, body: String,
    #[serde(default)] website: String, // honeypot: humans never fill this
}

async fn submit_comment(State(state): State<AppState>, headers: HeaderMap,
                        Path(slug): Path<String>, Form(f): Form<CommentForm>) -> Response {
    let cookie = auth::cookie(&headers, "rustywp_comment_csrf").unwrap_or_default();
    if cookie.is_empty() || !auth::ct_eq(&cookie, &f.csrf) {
        return (StatusCode::FORBIDDEN,
                Html("<h1>403</h1><p>Bad CSRF token. Reload the page and try again.</p>".to_string()))
            .into_response();
    }
    // Drafts/scheduled/missing posts accept no comments (and reveal nothing).
    // Lock released before not_found() (it re-locks for the header menu).
    let post = { let c = state.db(); db::visible_post_by_slug(&c, &slug) };
    let Some(post) = post else { return not_found(&state) };
    // Honeypot filled = bot. Pretend success, store nothing.
    if !f.website.trim().is_empty() {
        return Redirect::to(&format!("/{slug}?commented=1#comments")).into_response();
    }
    let name = f.author_name.trim();
    let email = f.author_email.trim().to_ascii_lowercase();
    let body = f.body.trim();
    let valid_email = email.len() <= 254 && !email.contains(char::is_whitespace)
        && email.split_once('@').is_some_and(|(a, b)| !a.is_empty() && b.contains('.'));
    if name.is_empty() || name.chars().count() > 100 || !valid_email
        || body.is_empty() || body.chars().count() > 5000 {
        return (StatusCode::BAD_REQUEST,
                Html("<h1>400</h1><p>Please give a name, a valid email, and a comment (max 5000 characters).</p>".to_string()))
            .into_response();
    }
    let c = state.db();
    // Basic rate limit: 5 comments per email per 10 minutes.
    let recent: i64 = c.query_row(
        "SELECT COUNT(*) FROM comments WHERE author_email=?1
         AND created_at > datetime('now','-10 minutes')", [&email], |r| r.get(0)).unwrap_or(0);
    if recent >= 5 {
        return (StatusCode::TOO_MANY_REQUESTS,
                Html("<h1>429</h1><p>Slow down — Rusty can only carry so many comments at once.</p>".to_string()))
            .into_response();
    }
    if c.execute(
        "INSERT INTO comments(post_id,author_name,author_email,body,status)
         VALUES(?1,?2,?3,?4,'pending')",
        rusqlite::params![post.id, name, email, body]).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR,
                Html("<h1>500</h1><p>Could not save the comment.</p>".to_string())).into_response();
    }
    Redirect::to(&format!("/{slug}?commented=1#comments")).into_response()
}

/// WP-style REST: /wp-json/wp/v2/posts | pages | {custom-type-slug}.
/// Visible entries only; private (_-prefixed) custom fields are stripped.
async fn api_kind(State(state): State<AppState>, Path(kind): Path<String>) -> Response {
    let c = state.db();
    let kind = match kind.as_str() {
        "posts" => "post".to_string(),
        "pages" => "page".to_string(),
        other if db::kind_exists(&c, other) && other != "post" && other != "page" => {
            other.to_string()
        }
        _ => return (StatusCode::NOT_FOUND,
                     Json(serde_json::json!({"error": "unknown type"}))).into_response(),
    };
    let mut posts: Vec<Post> = db::list_posts(&c, true).into_iter()
        .filter(|p| p.kind == kind).collect();
    for p in &mut posts { p.meta.retain(|k, _| !k.starts_with('_')); }
    Json(posts).into_response()
}

async fn health() -> &'static str { "ok" }

/// Confirm-before-delete without inline script (keeps CSP script-src 'self').
async fn admin_js() -> Response {
    ([(header::CONTENT_TYPE, "text/javascript")],
     "document.addEventListener('submit',function(e){var f=e.target;if(f.dataset&&f.dataset.confirm&&!confirm(f.dataset.confirm)){e.preventDefault();}});")
        .into_response()
}

async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut r = next.run(req).await;
    let h = r.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    h.insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
    h.insert(header::REFERRER_POLICY, "same-origin".parse().unwrap());
    // Only set CSP if the handler did not (uploads use the stricter sandbox).
    h.entry(header::CONTENT_SECURITY_POLICY).or_insert_with(|| {
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com;          font-src https://fonts.gstatic.com; img-src 'self' https: data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
            .parse().unwrap()
    });
    r
}

/// Serve an uploaded file. Stored filenames are server-generated; reject
/// anything with path separators or parent refs outright.
async fn serve_upload(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    // Canonical containment: symlinks inside uploads cannot escape it.
    let base = match std::fs::canonicalize(&state.uploads) { Ok(b) => b, Err(_) => return StatusCode::NOT_FOUND.into_response() };
    let path = match std::fs::canonicalize(base.join(&name)) {
        Ok(p) if p.parent() == Some(base.as_path()) => p,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    match std::fs::read(&path) {
        Ok(bytes) => {
            let mime = match name.rsplit('.').next().unwrap_or("").to_ascii_lowercase().as_str() {
                "png" => "image/png", "jpg" | "jpeg" => "image/jpeg",
                "gif" => "image/gif", "webp" => "image/webp",
                "svg" => "image/svg+xml", "pdf" => "application/pdf",
                _ => "text/plain; charset=utf-8",
            };
            ([(header::CONTENT_TYPE, mime),
              (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
              (header::CONTENT_SECURITY_POLICY, "sandbox")], bytes).into_response()
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/up", get(health))
        .route("/admin.js", get(admin_js))
        .route("/search", get(search))
        .route("/type/{kind}", get(type_archive))
        .route("/type/{kind}/{slug}", get(type_single))
        .route("/wp-json/wp/v2/{kind}", get(api_kind))
        .route("/uploads/{name}", get(serve_upload))
        .route("/admin/login", get(admin::login_form).post(admin::login))
        .route("/admin/logout", post(admin::logout))
        .route("/admin", get(admin::dashboard))
        .route("/admin/posts", get(admin::list_posts))
        .route("/admin/posts/new", get(admin::new_post_form).post(admin::create_post))
        .route("/admin/posts/{id}/edit", get(admin::edit_post_form).post(admin::update_post))
        .route("/admin/posts/{id}/delete", post(admin::delete_post))
        .route("/admin/categories", get(admin::categories).post(admin::create_category))
        .route("/admin/categories/{id}/delete", post(admin::delete_category))
        .route("/admin/tags", get(admin::tags).post(admin::create_tag))
        .route("/admin/tags/{id}/delete", post(admin::delete_tag))
        .route("/admin/media", get(admin::media_page).post(admin::upload_media))
        .route("/admin/media/{id}/delete", post(admin::delete_media))
        .route("/admin/users", get(admin::users_page).post(admin::create_user))
        .route("/admin/settings", get(admin::settings_page).post(admin::save_settings))
        .route("/admin/posts/{id}/revisions/{rev_id}/restore", post(admin::restore_revision))
        .route("/admin/menus", get(admin::menus_page).post(admin::create_menu))
        .route("/admin/menus/{id}/delete", post(admin::delete_menu))
        .route("/admin/menus/{id}/items", post(admin::create_menu_item))
        .route("/admin/menus/{menu_id}/items/{item_id}/delete", post(admin::delete_menu_item))
        .route("/admin/comments", get(admin::comments_page))
        .route("/admin/comments/{id}/approve", post(admin::approve_comment))
        .route("/admin/comments/{id}/spam", post(admin::spam_comment))
        .route("/admin/comments/{id}/delete", post(admin::delete_comment))
        .route("/admin/types", get(admin::types_page).post(admin::create_type))
        .route("/admin/types/{id}/delete", post(admin::delete_type))
        // Public slug routes last so they never shadow /admin, /search, etc.
        .route("/{slug}/comments", post(submit_comment))
        .route("/{slug}", get(single))
        .layer(DefaultBodyLimit::max(12 * 1024 * 1024))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state)
}

#[tokio::main]
async fn main() {
    let db_path = std::env::var("RUSTYWP_DB").unwrap_or_else(|_| "rustywp.db".into());
    let uploads = PathBuf::from(std::env::var("RUSTYWP_UPLOADS").unwrap_or_else(|_| "uploads".into()));
    std::fs::create_dir_all(&uploads).ok();
    let conn = Connection::open(&db_path).expect("open db");
    db::migrate(&conn);
    db::seed(&conn);
    let state = AppState { db: Arc::new(Mutex::new(conn)), uploads };
    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".into());
    println!("RustyWP core on http://127.0.0.1:{port}  (admin: /admin)");
    let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}")).await.unwrap();
    axum::serve(listener, router(state)).await.unwrap();
}
