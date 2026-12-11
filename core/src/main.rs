//! RustyWP core CMS — chunk 1: users/roles, admin, posts/pages CRUD,
//! categories/tags, media, settings. Single binary, SQLite.
//! This is the target the WP2Rust converter converts INTO.
//! Modules: db (schema/state), auth (argon2 + sessions), admin (UI).
mod admin;
#[cfg(test)]
mod tests;
mod auth;
mod db;

use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use db::{esc, AppState, Post};
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const PUBLIC_CSS: &str = r#"
body{font-family:Nunito,system-ui,sans-serif;background:#FFFBF7;color:#2B211F;max-width:760px;margin:40px auto;padding:0 20px;line-height:1.6}
h1,h2{font-family:'Baloo 2',Nunito,sans-serif}a{color:#FF6B4A}
.meta{color:#8a7468;font-size:14px}article{border-bottom:1px solid #f0e2da;padding:18px 0}
"#;

fn page(title: &str, body: &str) -> Html<String> {
    Html(format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>{}</title>
        <link href="https://fonts.googleapis.com/css2?family=Baloo+2:wght@600;800&family=Nunito:wght@400;700&display=swap" rel="stylesheet">
        <style>{PUBLIC_CSS}</style></head><body>{body}
        <footer class="meta"><p>Powered by RustyWP 🦀 · <a href="/admin">Admin</a></p></footer>
        </body></html>"#, esc(title)))
}

fn meta_line(p: &Post) -> String {
    let mut parts = vec![];
    if !p.categories.is_empty() { parts.push(format!("in {}", esc(&p.categories.join(", ")))); }
    if !p.tags.is_empty() { parts.push(format!("tagged {}", esc(&p.tags.join(", ")))); }
    if parts.is_empty() { String::new() } else { format!(r#"<p class="meta">{}</p>"#, parts.join(" · ")) }
}

async fn home(State(state): State<AppState>) -> Html<String> {
    let (title, posts) = {
        let c = state.db();
        (db::site_title(&c),
         db::list_posts(&c, true).into_iter().filter(|p| p.kind == "post").collect::<Vec<_>>())
    };
    let items: String = posts.iter().map(|p| format!(
        r#"<article><h2><a href="/{}">{}</a></h2>{}<div>{}</div></article>"#,
        esc(&p.slug), esc(&p.title), meta_line(p), db::sanitize_html(&p.content))).collect();
    page(&title, &format!("<h1>{}</h1>{items}", esc(&title)))
}

async fn single(State(state): State<AppState>, Path(slug): Path<String>) -> Response {
    let (title, post) = {
        let c = state.db();
        (db::site_title(&c),
         db::list_posts(&c, true).into_iter().find(|p| p.slug == slug))
    };
    match post {
        Some(p) => page(&format!("{} · {title}", p.title), &format!(
            r#"<p><a href="/">← {}</a></p><h1>{}</h1>{}<div>{}</div>"#,
            esc(&title), esc(&p.title), meta_line(&p), db::sanitize_html(&p.content))).into_response(),
        None => (StatusCode::NOT_FOUND, page("Not found",
            "<h1>404 🦀</h1><p>Rusty sniffed twice. Nothing here.</p>")).into_response(),
    }
}

async fn api_posts(State(state): State<AppState>) -> Json<Vec<Post>> {
    let c = state.db();
    Json(db::list_posts(&c, true).into_iter().filter(|p| p.kind == "post").collect())
}

async fn api_pages(State(state): State<AppState>) -> Json<Vec<Post>> {
    let c = state.db();
    Json(db::list_posts(&c, true).into_iter().filter(|p| p.kind == "page").collect())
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
        .route("/wp-json/wp/v2/posts", get(api_posts))
        .route("/wp-json/wp/v2/pages", get(api_pages))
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
        // Public slug route last so it never shadows /admin, /uploads, etc.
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
