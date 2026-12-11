//! Server-rendered admin: login, dashboard, posts/pages CRUD, terms, media,
//! users, settings. Brand: coral #FF6B4A / ink #2B211F, Baloo 2 + Nunito.
use crate::auth;
use crate::db::{self, esc, AppState, Post, User};
use axum::{
    extract::{Form, Multipart, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::Deserialize;

const CSS: &str = r#"
:root{--coral:#FF6B4A;--ink:#2B211F;--cream:#FFFBF7;--mist:#FFC9B3;--teal:#2DD4BF}
*{box-sizing:border-box}body{margin:0;font-family:Nunito,system-ui,sans-serif;background:var(--cream);color:var(--ink)}
h1,h2,.brand{font-family:'Baloo 2',Nunito,sans-serif}
header{background:var(--ink);color:#fff;padding:14px 24px;display:flex;gap:20px;align-items:center;flex-wrap:wrap}
header a{color:#fff;text-decoration:none;font-weight:700}header a:hover{color:var(--mist)}
.brand{font-size:22px;color:var(--coral)!important}.spacer{flex:1}
main{max-width:980px;margin:28px auto;padding:0 20px 60px}
.card{background:#fff;border:1px solid #f0e2da;border-radius:16px;padding:20px;margin:16px 0;box-shadow:0 2px 10px rgba(43,33,31,.05)}
table{width:100%;border-collapse:collapse}td,th{padding:9px 8px;border-bottom:1px solid #f3e7df;text-align:left}
.btn{display:inline-block;background:var(--coral);color:#fff;border:0;border-radius:999px;padding:9px 18px;font-weight:800;cursor:pointer;text-decoration:none;font-family:inherit}
.btn.ghost{background:#fff;color:var(--ink);border:1px solid var(--mist)}
.btn.danger{background:#fff;color:#c0392b;border:1px solid #e6b0aa;padding:5px 12px}
input,select,textarea{width:100%;padding:10px 12px;border:1px solid #e8d5cb;border-radius:10px;margin:5px 0 14px;font-family:inherit;font-size:15px}
label{font-weight:800;font-size:14px}.muted{color:#8a7468}.err{background:#fdecea;border:1px solid #f2b8b0;padding:12px;border-radius:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px}
.stat{font-size:36px;font-family:'Baloo 2',sans-serif;color:var(--coral)}
.login{max-width:400px;margin:10vh auto}.media-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:14px}
.media-grid img{width:100%;height:110px;object-fit:cover;border-radius:10px;background:#f6ece6}
"#;

fn layout(title: &str, user: Option<&User>, csrf: &str, body: &str) -> Html<String> {
    let nav = match user {
        Some(u) => format!(
            r#"<a href="/admin">Dashboard</a><a href="/admin/posts?kind=post">Posts</a>
               <a href="/admin/posts?kind=page">Pages</a><a href="/admin/categories">Categories</a>
               <a href="/admin/tags">Tags</a><a href="/admin/media">Media</a>
               {}<a href="/" target="_blank">View site ↗</a><span class="spacer"></span>
               <span title="{}">{} ({})</span>
               <form method="post" action="/admin/logout" style="display:inline">
                 <input type="hidden" name="csrf" value="{csrf}">
                 <button class="btn ghost" type="submit">Log out</button></form>"#,
            if u.is_admin() { r#"<a href="/admin/users">Users</a><a href="/admin/settings">Settings</a>"# } else { "" },
            esc(&u.email), esc(&u.username), esc(&u.role)),
        None => String::new(),
    };
    Html(format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>{} · RustyWP Admin 🦀</title>
        <link rel="preconnect" href="https://fonts.googleapis.com">
        <link href="https://fonts.googleapis.com/css2?family=Baloo+2:wght@600;800&family=Nunito:wght@400;700;800&display=swap" rel="stylesheet">
        <style>{CSS}</style></head><body>
        <header><a class="brand" href="/admin">RustyWP 🦀</a>{nav}</header>
        <main>{body}</main><script src="/admin.js"></script></body></html>"#, esc(title)))
}

fn redirect(to: &str) -> Response { Redirect::to(to).into_response() }
fn forbidden(msg: &str) -> Response {
    (StatusCode::FORBIDDEN, Html(format!("<h1>403</h1><p>{}</p><p><a href=\"/admin\">← Admin</a></p>", esc(msg)))).into_response()
}

/// Returns the session or a redirect-to-login response.
fn require(state: &AppState, headers: &HeaderMap) -> Result<auth::Session, Response> {
    let c = state.db();
    auth::current_session(&c, headers).ok_or_else(|| redirect("/admin/login"))
}
fn check_csrf(s: &auth::Session, given: &str) -> Result<(), Response> {
    if auth::ct_eq(given, &s.csrf) { Ok(()) } else { Err(forbidden("Bad CSRF token. Reload the form and try again.")) }
}

// ---------- login / logout ----------
// Login CSRF: double-submit cookie (no session exists yet to bind a token to).
fn login_page(error: bool) -> Response {
    let token = auth::random_token();
    let err = if error { r#"<p class="err">Wrong username or password. Rusty counted twice.</p>"# } else { "" };
    let mut r = layout("Log in", None, "", &format!(r#"<div class="card login"><h1>Welcome back 🦀</h1>{err}
        <form method="post" action="/admin/login">
        <input type="hidden" name="csrf" value="{token}">
        <label>Username</label><input name="username" required autocomplete="username">
        <label>Password</label><input name="password" type="password" required autocomplete="current-password">
        <button class="btn" type="submit">Log in</button></form></div>"#)).into_response();
    r.headers_mut().insert(header::SET_COOKIE,
        format!("rustywp_login_csrf={token}; Path=/admin; HttpOnly; SameSite=Lax; Max-Age=3600").parse().unwrap());
    r
}

pub async fn login_form(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if require(&state, &headers).is_ok() { return redirect("/admin"); }
    login_page(false)
}

#[derive(Deserialize)]
pub struct LoginForm { #[serde(default)] csrf: String, username: String, password: String }

pub async fn login(State(state): State<AppState>, headers: HeaderMap, Form(f): Form<LoginForm>) -> Response {
    let cookie = auth::cookie(&headers, "rustywp_login_csrf").unwrap_or_default();
    if cookie.is_empty() || !auth::ct_eq(&cookie, &f.csrf) {
        return forbidden("Bad CSRF token. Reload the form and try again.");
    }
    let c = state.db();
    match auth::login(&c, &f.username, &f.password) {
        Some((token, _)) => {
            let mut r = redirect("/admin");
            r.headers_mut().insert(header::SET_COOKIE, auth::session_cookie_header(&token).parse().unwrap());
            r
        }
        None => login_page(true),
    }
}

#[derive(Deserialize)]
pub struct CsrfForm { #[serde(default)] csrf: String }

pub async fn logout(State(state): State<AppState>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    if let Ok(s) = require(&state, &headers) {
        if check_csrf(&s, &f.csrf).is_err() { return forbidden("Bad CSRF token."); }
    }
    { let c = state.db(); auth::logout(&c, &headers); }
    let mut r = redirect("/admin/login");
    r.headers_mut().insert(header::SET_COOKIE, auth::CLEAR_COOKIE.parse().unwrap());
    r
}

// ---------- dashboard ----------
pub async fn dashboard(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let (title, counts) = {
        let c = state.db();
        let n = |sql: &str| c.query_row::<i64, _, _>(sql, [], |r| r.get(0)).unwrap_or(0);
        (db::site_title(&c), [
            ("Posts", n("SELECT COUNT(*) FROM posts WHERE kind='post'")),
            ("Pages", n("SELECT COUNT(*) FROM posts WHERE kind='page'")),
            ("Categories", n("SELECT COUNT(*) FROM categories")),
            ("Tags", n("SELECT COUNT(*) FROM tags")),
            ("Media", n("SELECT COUNT(*) FROM media")),
            ("Users", n("SELECT COUNT(*) FROM users")),
        ])
    };
    let cards: String = counts.iter().map(|(k, v)| format!(
        r#"<div class="card"><div class="stat">{v}</div><div class="muted">{k}</div></div>"#)).collect();
    layout("Dashboard", Some(&s.user), &s.csrf, &format!(
        r#"<h1>{}</h1><p class="muted">Hi {}. Your site, carried home.</p>
           <div class="grid">{cards}</div>
           <p><a class="btn" href="/admin/posts/new?kind=post">+ New post</a>
              <a class="btn ghost" href="/admin/posts/new?kind=page">+ New page</a>
              <a class="btn ghost" href="/admin/media">Upload media</a></p>"#,
        esc(&title), esc(&s.user.username))).into_response()
}

// ---------- posts / pages ----------
#[derive(Deserialize)]
pub struct KindQuery { kind: Option<String> }
fn kind_of(q: &KindQuery) -> String {
    if q.kind.as_deref() == Some("page") { "page".into() } else { "post".into() }
}

pub async fn list_posts(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<KindQuery>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let kind = kind_of(&q);
    let posts: Vec<Post> = {
        let c = state.db();
        db::list_posts(&c, false).into_iter()
            .filter(|p| p.kind == kind && s.user.can_edit_post(p.author_id)).collect()
    };
    let rows: String = posts.iter().map(|p| format!(
        r#"<tr><td><a href="/admin/posts/{}/edit"><strong>{}</strong></a><br>
           <span class="muted">/{}</span></td><td>{}</td><td>{}</td><td>{}</td>
           <td><form method="post" action="/admin/posts/{}/delete" data-confirm="Are you sure?">
             <input type="hidden" name="csrf" value="{}">
             <button class="btn danger" type="submit">Delete</button></form></td></tr>"#,
        p.id, esc(&p.title), esc(&p.slug), esc(&p.status),
        esc(&p.categories.join(", ")), esc(&p.tags.join(", ")), p.id, s.csrf)).collect();
    layout(&format!("{}s", capitalize(&kind)), Some(&s.user), &s.csrf, &format!(
        r#"<h1>{}s</h1><p><a class="btn" href="/admin/posts/new?kind={kind}">+ New {kind}</a></p>
           <div class="card"><table><tr><th>Title</th><th>Status</th><th>Categories</th><th>Tags</th><th></th></tr>
           {rows}</table>{}</div>"#,
        capitalize(&kind),
        if posts.is_empty() { "<p class=\"muted\">Nothing here yet. Rusty is waiting.</p>" } else { "" }
    )).into_response()
}

fn capitalize(s: &str) -> String {
    let mut ch = s.chars();
    ch.next().map(|c| c.to_ascii_uppercase().to_string() + ch.as_str()).unwrap_or_default()
}

fn post_form(s: &auth::Session, kind: &str, p: Option<&Post>) -> String {
    let (action, title, slug, content, status, cats, tags, heading) = match p {
        Some(p) => (format!("/admin/posts/{}/edit", p.id), p.title.clone(), p.slug.clone(),
                    p.content.clone(), p.status.clone(), p.categories.join(", "),
                    p.tags.join(", "), format!("Edit {kind}")),
        None => ("/admin/posts/new".into(), String::new(), String::new(), String::new(),
                 "publish".into(), String::new(), String::new(), format!("New {kind}")),
    };
    let sel = |v: &str| if status == v { " selected" } else { "" };
    format!(r#"<h1>{heading}</h1><div class="card">
      <form method="post" action="{action}">
      <input type="hidden" name="csrf" value="{}"><input type="hidden" name="kind" value="{kind}">
      <label>Title</label><input name="title" required value="{}">
      <label>Slug <span class="muted">(blank = from title)</span></label><input name="slug" value="{}">
      <label>Content <span class="muted">(HTML allowed)</span></label>
      <textarea name="content" rows="12">{}</textarea>
      <label>Status</label><select name="status">
        <option value="publish"{}>Publish</option><option value="draft"{}>Draft</option></select>
      <label>Categories <span class="muted">(comma separated)</span></label>
      <input name="categories" value="{}" placeholder="News, Rust">
      <label>Tags <span class="muted">(comma separated)</span></label>
      <input name="tags" value="{}" placeholder="cms, wasm">
      <button class="btn" type="submit">Save {kind}</button>
      <a class="btn ghost" href="/admin/posts?kind={kind}">Cancel</a>
      </form></div>"#,
        s.csrf, esc(&title), esc(&slug), esc(&content),
        sel("publish"), sel("draft"), esc(&cats), esc(&tags))
}

pub async fn new_post_form(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<KindQuery>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let kind = kind_of(&q);
    layout(&format!("New {kind}"), Some(&s.user), &s.csrf, &post_form(&s, &kind, None)).into_response()
}

#[derive(Deserialize)]
pub struct PostForm {
    #[serde(default)] csrf: String, kind: String, title: String, slug: String, content: String,
    status: String, categories: String, tags: String,
}

fn clean_kind(k: &str) -> &'static str { if k == "page" { "page" } else { "post" } }
fn clean_status(s: &str) -> &'static str { if s == "draft" { "draft" } else { "publish" } }

fn validate_post(f: &PostForm) -> Result<(), Response> {
    if f.title.trim().is_empty() { return Err(forbidden("Title is required.")); }
    if f.title.chars().count() > 300 { return Err(forbidden("Title is too long (max 300 characters).")); }
    if f.content.len() > 1_000_000 { return Err(forbidden("Content is too large (max 1 MB).")); }
    if f.slug.chars().count() > 200 { return Err(forbidden("Slug is too long.")); }
    Ok(())
}

pub async fn create_post(State(state): State<AppState>, headers: HeaderMap, Form(f): Form<PostForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let kind = clean_kind(&f.kind);
    if let Err(r) = validate_post(&f) { return r; }
    {
        let c = state.db();
        let base = if f.slug.trim().is_empty() { db::slugify(&f.title) } else { db::slugify(&f.slug) };
        let slug = db::unique_slug(&c, &base, 0);
        if c.execute("INSERT INTO posts(slug,title,content,kind,status,author_id) VALUES(?1,?2,?3,?4,?5,?6)",
                  rusqlite::params![slug, f.title.trim(), db::sanitize_html(&f.content), kind, clean_status(&f.status), s.user.id]).is_err() {
            return forbidden("Could not save the post.");
        }
        let id = c.last_insert_rowid();
        db::assign_terms(&c, id, &f.categories, &f.tags);
    }
    redirect(&format!("/admin/posts?kind={kind}"))
}

pub async fn edit_post_form(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let post = { let c = state.db(); db::get_post(&c, id) };
    match post {
        Some(p) if s.user.can_edit_post(p.author_id) =>
            layout("Edit", Some(&s.user), &s.csrf, &post_form(&s, &p.kind.clone(), Some(&p))).into_response(),
        Some(_) => (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response(),
        None => (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response(),
    }
}

pub async fn update_post(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, Form(f): Form<PostForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if let Err(r) = validate_post(&f) { return r; }
    let kind;
    {
        let c = state.db();
        let existing = match db::get_post(&c, id) {
            Some(p) if s.user.can_edit_post(p.author_id) => p,
            _ => return (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response(),
        };
        kind = existing.kind.clone(); // kind is immutable; ignore the form value
        let base = if f.slug.trim().is_empty() { db::slugify(&f.title) } else { db::slugify(&f.slug) };
        let slug = db::unique_slug(&c, &base, id);
        if c.execute("UPDATE posts SET slug=?1,title=?2,content=?3,status=?4,updated_at=datetime('now') WHERE id=?5",
                  rusqlite::params![slug, f.title.trim(), db::sanitize_html(&f.content), clean_status(&f.status), id]).is_err() {
            return forbidden("Could not save the post.");
        }
        db::assign_terms(&c, id, &f.categories, &f.tags);
    }
    redirect(&format!("/admin/posts?kind={kind}"))
}

pub async fn delete_post(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let kind = {
        let c = state.db();
        let existing = match db::get_post(&c, id) { Some(p) => p, None => return redirect("/admin/posts") };
        if !s.user.can_edit_post(existing.author_id) {
            return (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response();
        }
        c.execute("DELETE FROM posts WHERE id=?1", [id]).ok();
        existing.kind
    };
    redirect(&format!("/admin/posts?kind={kind}"))
}

// ---------- categories / tags ----------
fn terms_page(state: &AppState, headers: &HeaderMap, table: &str, label: &str) -> Response {
    let s = match require(state, headers) { Ok(s) => s, Err(r) => return r };
    let rows: String = {
        let c = state.db();
        let mut st = c.prepare(&format!("SELECT id,name,slug FROM {table} ORDER BY name")).unwrap();
        let items: Vec<(i64, String, String)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap().filter_map(|x| x.ok()).collect();
        items.iter().map(|(id, name, slug)| format!(
            r#"<tr><td><strong>{}</strong></td><td class="muted">{}</td>
               <td><form method="post" action="/admin/{table}/{id}/delete" data-confirm="Are you sure?">
                 <input type="hidden" name="csrf" value="{}">
                 <button class="btn danger" type="submit">Delete</button></form></td></tr>"#,
            esc(name), esc(slug), s.csrf)).collect()
    };
    let add_form = if s.user.can_manage_terms() { format!(
        r#"<div class="card"><form method="post" action="/admin/{table}">
             <input type="hidden" name="csrf" value="{}">
             <label>New {}</label><input name="name" required placeholder="Name">
             <button class="btn" type="submit">Add</button></form></div>"#,
        s.csrf, label.trim_end_matches('s').to_lowercase()) } else { String::new() };
    layout(label, Some(&s.user), &s.csrf, &format!(
        r#"<h1>{label}</h1>{add_form}
           <div class="card"><table><tr><th>Name</th><th>Slug</th><th></th></tr>{rows}</table></div>"#)).into_response()
}

#[derive(Deserialize)]
pub struct TermForm { #[serde(default)] csrf: String, name: String }

fn create_term(state: &AppState, headers: &HeaderMap, table: &str, f: &TermForm) -> Response {
    let s = match require(state, headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.can_manage_terms() { return forbidden("Only editors and admins manage terms here (authors add them via the post form)."); }
    let name = f.name.trim();
    if !name.is_empty() && name.chars().count() <= 100 {
        let c = state.db();
        c.execute(&format!("INSERT OR IGNORE INTO {table}(slug,name) VALUES(?1,?2)"),
                  rusqlite::params![db::slugify(name), name]).ok();
    }
    redirect(&format!("/admin/{table}"))
}

fn delete_term(state: &AppState, headers: &HeaderMap, table: &str, id: i64, f: &CsrfForm) -> Response {
    let s = match require(state, headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.can_manage_terms() { return forbidden("Only editors and admins manage terms."); }
    { let c = state.db();
      c.execute(&format!("DELETE FROM {table} WHERE id=?1"), [id]).ok(); }
    redirect(&format!("/admin/{table}"))
}

pub async fn categories(State(st): State<AppState>, h: HeaderMap) -> Response { terms_page(&st, &h, "categories", "Categories") }
pub async fn tags(State(st): State<AppState>, h: HeaderMap) -> Response { terms_page(&st, &h, "tags", "Tags") }
pub async fn create_category(State(st): State<AppState>, h: HeaderMap, Form(f): Form<TermForm>) -> Response { create_term(&st, &h, "categories", &f) }
pub async fn create_tag(State(st): State<AppState>, h: HeaderMap, Form(f): Form<TermForm>) -> Response { create_term(&st, &h, "tags", &f) }
pub async fn delete_category(State(st): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response { delete_term(&st, &h, "categories", id, &f) }
pub async fn delete_tag(State(st): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response { delete_term(&st, &h, "tags", id, &f) }

// ---------- media ----------
pub async fn media_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let items: Vec<(i64, String, String, String, i64, Option<i64>)> = {
        let c = state.db();
        let mut st = c.prepare("SELECT id,filename,original_name,mime,size,uploaded_by FROM media ORDER BY id DESC").unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
            .unwrap().filter_map(|x| x.ok()).collect()
    };
    let cards: String = items.iter().map(|(id, file, orig, mime, size, owner)| {
        let preview = if mime.starts_with("image/") {
            format!(r#"<img src="/uploads/{}" alt="{}">"#, esc(file), esc(orig))
        } else { r#"<div class="card" style="text-align:center">📄</div>"#.to_string() };
        let del = if s.user.can_edit_post(*owner) { format!(
            r#"<form method="post" action="/admin/media/{id}/delete" data-confirm="Are you sure?">
              <input type="hidden" name="csrf" value="{}">
              <button class="btn danger" type="submit">Delete</button></form>"#, s.csrf) } else { String::new() };
        format!(r#"<div>{preview}<div><a href="/uploads/{f}">{o}</a></div>
            <div class="muted">{mime} · {size} bytes</div>{del}</div>"#,
            f = esc(file), o = esc(orig))
    }).collect();
    layout("Media", Some(&s.user), &s.csrf, &format!(
        r#"<h1>Media library</h1><div class="card">
           <form method="post" action="/admin/media" enctype="multipart/form-data">
             <input type="hidden" name="csrf" value="{}">
             <label>Upload file <span class="muted">(images, PDF, text · max 10 MB)</span></label>
             <input type="file" name="file" required>
             <button class="btn" type="submit">Upload</button></form></div>
           <div class="card"><div class="media-grid">{cards}</div>{}</div>"#,
        s.csrf,
        if items.is_empty() { "<p class=\"muted\">No media yet.</p>" } else { "" }
    )).into_response()
}

const ALLOWED_EXT: &[&str] = &["png", "jpg", "jpeg", "gif", "webp", "svg", "pdf", "txt"];

fn mime_for_ext(ext: &str) -> &'static str {
    match ext {
        "png" => "image/png", "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif", "webp" => "image/webp",
        "svg" => "image/svg+xml", "pdf" => "application/pdf",
        _ => "text/plain; charset=utf-8",
    }
}

pub async fn upload_media(State(state): State<AppState>, headers: HeaderMap, mut mp: Multipart) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    // Buffer the file; only persist after CSRF is verified (field order is attacker-controlled).
    let (mut csrf_ok, mut pending): (bool, Option<(String, String, axum::body::Bytes)>) = (false, None);
    loop {
        let field = match mp.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(_) => return forbidden("Upload failed or file too large."),
        };
        match field.name() {
            Some("csrf") => { csrf_ok = field.text().await.map(|t| auth::ct_eq(&t, &s.csrf)).unwrap_or(false); }
            Some("file") => {
                if pending.is_some() { return forbidden("Upload one file at a time."); }
                let original: String = field.file_name().unwrap_or("upload").chars().take(200).collect();
                let ext = original.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
                if !original.contains('.') || !ALLOWED_EXT.contains(&ext.as_str()) {
                    return forbidden("That file type is not allowed.");
                }
                // Stream with a hard cap instead of buffering unbounded input.
                let mut field = field;
                let mut data = Vec::new();
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            if data.len() + chunk.len() > 10 * 1024 * 1024 {
                                return forbidden("File is over 10 MB.");
                            }
                            data.extend_from_slice(&chunk);
                        }
                        Ok(None) => break,
                        Err(_) => return forbidden("Upload failed."),
                    }
                }
                if data.is_empty() { return forbidden("That file is empty."); }
                // MIME is derived server-side from the extension, never trusted from the client.
                pending = Some((original, mime_for_ext(&ext).to_string(), data.into()));
            }
            _ => {}
        }
    }
    if !csrf_ok {
        return forbidden("Bad CSRF token. Reload the form and try again.");
    }
    let (original, mime, data) = match pending {
        Some(p) => p,
        None => return forbidden("No file was uploaded."),
    };
    let ext = original.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let stem = db::slugify(original.rsplit_once('.').map(|(a, _)| a).unwrap_or("file"));
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    // Random suffix: same-millisecond same-name uploads cannot overwrite each other.
    let filename = format!("{stamp}-{}-{stem}.{ext}", &auth::random_token()[..8]);
    std::fs::create_dir_all(&state.uploads).ok();
    if std::fs::write(state.uploads.join(&filename), &data).is_err() {
        return forbidden("Could not store the file.");
    }
    let c = state.db();
    if c.execute("INSERT INTO media(filename,original_name,mime,size,uploaded_by) VALUES(?1,?2,?3,?4,?5)",
              rusqlite::params![filename, original, mime, data.len() as i64, s.user.id]).is_err() {
        std::fs::remove_file(state.uploads.join(&filename)).ok();
        return forbidden("Could not store the file.");
    }
    redirect("/admin/media")
}

pub async fn delete_media(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let filename: Option<String> = {
        let c = state.db();
        let row: Option<(String, Option<i64>)> = c.query_row(
            "SELECT filename,uploaded_by FROM media WHERE id=?1", [id],
            |r| Ok((r.get(0)?, r.get(1)?))).ok();
        match row {
            Some((name, owner)) if s.user.can_edit_post(owner) => {
                c.execute("DELETE FROM media WHERE id=?1", [id]).ok();
                Some(name)
            }
            Some(_) => return (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response(),
            None => None,
        }
    };
    if let Some(name) = filename {
        // Defence in depth: never let a stored name escape the uploads dir.
        if !name.contains('/') && !name.contains('\\') && !name.contains("..") {
            std::fs::remove_file(state.uploads.join(name)).ok();
        }
    }
    redirect("/admin/media")
}

// ---------- users (admin only) ----------
pub async fn users_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if !s.user.is_admin() { return forbidden("Only admins manage users."); }
    let rows: String = {
        let c = state.db();
        let mut st = c.prepare("SELECT id,username,email,role FROM users ORDER BY id").unwrap();
        let items: Vec<(i64, String, String, String)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap().filter_map(|x| x.ok()).collect();
        items.iter().map(|(id, u, e, role)| format!(
            "<tr><td>{id}</td><td><strong>{}</strong></td><td>{}</td><td>{}</td></tr>",
            esc(u), esc(e), esc(role))).collect()
    };
    layout("Users", Some(&s.user), &s.csrf, &format!(
        r#"<h1>Users</h1><div class="card"><h2>Add user</h2>
           <form method="post" action="/admin/users">
             <input type="hidden" name="csrf" value="{}">
             <label>Username</label><input name="username" required>
             <label>Email</label><input name="email" type="email">
             <label>Password</label><input name="password" type="password" required minlength="8">
             <label>Role</label><select name="role">
               <option value="author">Author</option><option value="editor">Editor</option>
               <option value="admin">Admin</option></select>
             <button class="btn" type="submit">Create user</button></form></div>
           <div class="card"><table><tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th></tr>{rows}</table></div>"#,
        s.csrf)).into_response()
}

#[derive(Deserialize)]
pub struct UserForm { #[serde(default)] csrf: String, username: String, email: String, password: String, role: String }

pub async fn create_user(State(state): State<AppState>, headers: HeaderMap, Form(f): Form<UserForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.is_admin() { return forbidden("Only admins manage users."); }
    let role = match f.role.as_str() { "admin" => "admin", "editor" => "editor", _ => "author" };
    let username = f.username.trim().to_ascii_lowercase();
    if username.len() < 3 || username.len() > 64
        || !username.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
        return forbidden("Username must be 3-64 characters: letters, numbers, _ - .");
    }
    let email = f.email.trim();
    if !email.is_empty() && (email.len() > 254 || !email.contains('@') || email.contains(char::is_whitespace)) {
        return forbidden("That email address does not look valid.");
    }
    if f.password.chars().count() < 8 || f.password.len() > 256 {
        return forbidden("Password must be at least 8 characters.");
    }
    let hash = match auth::hash_password(&f.password) { Ok(h) => h, Err(_) => return forbidden("Hashing failed.") };
    let c = state.db();
    match c.execute("INSERT INTO users(username,email,password_hash,role) VALUES(?1,?2,?3,?4)",
                    rusqlite::params![username, email, hash, role]) {
        Ok(_) => redirect("/admin/users"),
        Err(_) => forbidden("Could not create user — username may already exist."),
    }
}

// ---------- settings (admin only) ----------
pub async fn settings_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if !s.user.is_admin() { return forbidden("Only admins change settings."); }
    let title = { let c = state.db(); db::site_title(&c) };
    layout("Settings", Some(&s.user), &s.csrf, &format!(
        r#"<h1>Settings</h1><div class="card">
           <form method="post" action="/admin/settings">
             <input type="hidden" name="csrf" value="{}">
             <label>Site title</label><input name="site_title" required value="{}">
             <button class="btn" type="submit">Save settings</button></form></div>"#,
        s.csrf, esc(&title))).into_response()
}

#[derive(Deserialize)]
pub struct SettingsForm { #[serde(default)] csrf: String, site_title: String }

pub async fn save_settings(State(state): State<AppState>, headers: HeaderMap, Form(f): Form<SettingsForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.is_admin() { return forbidden("Only admins change settings."); }
    let title = f.site_title.trim();
    if title.is_empty() || title.chars().count() > 200 {
        return forbidden("Site title is required (max 200 characters).");
    }
    let c = state.db();
    c.execute("INSERT INTO settings(key,value) VALUES('site_title',?1)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value",
              [title]).ok();
    redirect("/admin/settings")
}
