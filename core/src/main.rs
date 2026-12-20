//! RustyWP core CMS — chunk 1: users/roles, admin, posts/pages CRUD,
//! categories/tags, media, settings. Chunk 2: menus, search, comments,
//! revisions, scheduled publishing, custom post types, custom fields.
//! Chunk 3: theme system (hierarchy, child themes, customizer, zip install).
//! Chunk 4: WASM plugins (wasmtime sandbox, manifest permissions, hooks).
//! Chunk 5: WXR import, SEO (meta/canonical/OG/sitemap/robots/redirects/
//! breadcrumbs), built-in forms, full-site backup/restore.
//! Chunk 6: MCP server (/mcp, API keys) + developer docs + AI skills.
//! Chunk 7b: WP-style filters, CLI scaffolds, extended MCP, skills pack.
//! Chunk 8: DB connection pool (WAL), HTTP caching/compression, CLI
//! status/doctor/backup, release pipeline. See docs/scaling.md.
//! Chunk 9: block editor, REST write, CLI content commands.
//! Chunk 10: plugin/theme registry (sha256-verified installs).
//! Chunk 11: password reset, TOTP 2FA, SMTP mail, media thumbnails + gallery,
//! updates page, i18n translations/hreflang, REST completeness.
//! Chunk 12: category/tag archives, RSS, featured images, sidebar admin,
//! dashboard widgets, onboarding.
//! Chunk 13: P1/P2 QA fixes — rich-text editor, media grid, SMTP settings,
//! menu nesting/drag, customizer preview, user management, polish.
//! Single binary, SQLite.
//! This is the target the WP2Rust converter converts INTO.
//! Modules: db (schema/state), auth (argon2 + sessions), admin (UI),
//! theme (minijinja templates, autoescaping on).
mod account;
mod admin;
mod mail;
mod updates;
mod blocks;
mod icons;
mod rest;
mod cli;
mod mcp;
mod registry;
mod backup;
mod tools;
mod wxr;
#[cfg(test)]
mod tests;
mod auth;
mod db;
mod plugin;
mod theme;

use axum::{
    extract::{DefaultBodyLimit, Form, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use db::{AppState, Post};
use minijinja::context;
use std::path::PathBuf;

/// Post as list-card template data with the_title + excerpt filters
/// applied (WP-style). Title/excerpt stay plain strings — autoescaped.
fn filtered_card(state: &AppState, p: &Post) -> minijinja::Value {
    let ctx = serde_json::json!({"post": {"id": p.id, "slug": p.slug, "kind": p.kind}});
    let mut post = p.clone();
    post.title = plugin::apply_string_filter(state, "the_title", &p.title, ctx.clone());
    let excerpt = plugin::apply_string_filter(
        state, "excerpt", &theme::excerpt(&p.content), ctx);
    theme::post_value_excerpt(&post, Some(excerpt))
}

fn not_found(state: &AppState) -> Response {
    let recent: Vec<minijinja::Value> = {
        let c = state.db();
        let lang = db::default_language(&c);
        db::list_posts(&c, true).into_iter()
            .filter(|p| p.kind == "post" && p.lang == lang).take(5)
            .map(|p| theme::post_value(&p)).collect()
    };
    (StatusCode::NOT_FOUND, Html(theme::render(state, &theme::candidates_404(),
        context! { page_title => "Not found", posts => recent }))).into_response()
}

/// Theme assets: /theme-assets/style.css and /theme-assets/assets/{file}
/// (built-in theme.js + self-hosted fonts are embedded fallbacks).
async fn theme_assets(State(state): State<AppState>, Path(rel): Path<String>) -> Response {
    match theme::theme_asset(&state, &rel) {
        Some((mime, bytes)) => ([(header::CONTENT_TYPE, mime),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CONTENT_SECURITY_POLICY, "sandbox")], bytes).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Site-root favicon: the Rusty mascot, embedded in the binary
/// (theme::FAVICON_*). Served at the root — not only under
/// /theme-assets/ — because browsers fetch /favicon.ico by default
/// even when a custom theme's header has no <link rel="icon">, and
/// the admin/login pages link here too. ETag + Cache-Control come
/// from the http_cache middleware (long-cache branch, like assets).
fn favicon(mime: &'static str, bytes: &'static [u8]) -> Response {
    ([(header::CONTENT_TYPE, mime),
      (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
      (header::CONTENT_SECURITY_POLICY, "sandbox")], bytes).into_response()
}
async fn favicon_ico() -> Response { favicon("image/x-icon", theme::FAVICON_ICO) }
async fn favicon_png() -> Response { favicon("image/png", theme::FAVICON_PNG) }

async fn home(State(state): State<AppState>) -> Html<String> {
    let raw: Vec<Post> = {
        let c = state.db();
        let lang = db::default_language(&c);
        db::list_posts(&c, true).into_iter()
            .filter(|p| p.kind == "post" && p.lang == lang).collect()
    };
    let posts: Vec<minijinja::Value> =
        raw.iter().map(|p| filtered_card(&state, p)).collect();
    let title = { let c = state.db(); db::site_title(&c) };
    Html(theme::render(&state, &theme::candidates_home(),
        context! { page_title => title, posts => posts }))
}

/// SEO context for a single post. `excerpt_content` must be the clean,
/// pre-form-token content: deriving the meta description from tokenized
/// content would put a RUSTYWPFORM…END token in <head>, and the
/// post-render swap would then inject raw form HTML into the meta tag
/// while leaving the body token literal.
fn seo_value(state: &AppState, p: &Post, excerpt_content: &str) -> minijinja::Value {
    let (base, custom) = {
        let c = state.db();
        (db::site_url(&c), theme::load_customizer(&c))
    };
    let title = if p.seo_title.trim().is_empty() {
        format!("{} · {}", p.title, custom.title)
    } else { p.seo_title.clone() };
    let description = if p.seo_description.trim().is_empty() {
        theme::excerpt(excerpt_content)
    } else { p.seo_description.clone() };
    context! {
        title => title,
        description => description,
        canonical => minijinja::Value::from_safe_string(
            format!("{base}/{}", p.slug)),
        type => if p.kind == "page" { "website" } else { "article" },
        image => minijinja::Value::from_safe_string(
            if p.featured_image.is_empty() { custom.logo }
            else if p.featured_image.starts_with('/') && !base.is_empty() {
                format!("{base}{}", p.featured_image)
            } else { p.featured_image.clone() }),
    }
}

fn breadcrumbs_value(state: &AppState, p: &Post) -> Vec<minijinja::Value> {
    let mut crumbs = vec![context! {
        label => "Home", url => minijinja::Value::from_safe_string("/".to_string()) }];
    if p.kind != "post" && p.kind != "page" {
        let label = { let c = state.db(); db::kind_label(&c, &p.kind) };
        crumbs.push(context! {
            label => label,
            url => minijinja::Value::from_safe_string(format!("/type/{}", p.kind)) });
    }
    crumbs.push(context! { label => p.title.clone(), url => "" });
    crumbs
}

fn render_single(state: &AppState, p: &Post, notice: Option<&str>) -> Response {
    // WP-style filters first: the_title (plain text, autoescaped later)
    // and the_content (sanitized before AND after filtering).
    let ctx = serde_json::json!({"post": {"id": p.id, "slug": p.slug, "kind": p.kind}});
    let mut post = p.clone();
    post.title = plugin::apply_string_filter(state, "the_title", &p.title, ctx.clone())
        .chars().take(500).collect();
    let filtered_content = plugin::apply_string_filter(
        state, "the_content", &db::sanitize_html(&p.content), ctx);
    // page_render hook: active plugins may append sanitized HTML.
    let extra = plugin::page_render_extra(state, serde_json::json!({
        "post": {"id": p.id, "slug": p.slug, "title": post.title, "kind": p.kind}}));
    let form_token = auth::random_token();
    // Excerpt/meta derive from this clean content, never from the
    // tokenized version below (see seo_value).
    let clean_content = db::sanitize_html(&filtered_content);
    let excerpt = theme::excerpt(&clean_content);
    let (content, form_swaps) = tools::expand_form_embeds(
        state, &clean_content, &form_token);
    post.content = content;
    if !extra.is_empty() { post.content.push_str(&extra); }
    let p = &post;
    let translations: Vec<minijinja::Value> = {
        let c = state.db();
        let base = db::site_url(&c);
        db::translations(&c, p).into_iter().map(|(lang, slug, _)| context! {
            current => slug == p.slug,
            url => minijinja::Value::from_safe_string(format!("{base}/{slug}")),
            path => minijinja::Value::from_safe_string(format!("/{slug}")),
            lang => lang,
        }).collect()
    };
    let comments: Vec<minijinja::Value> = {
        let c = state.db();
        db::approved_comments(&c, p.id).iter().map(theme::comment_value).collect()
    };
    // Comment CSRF: double-submit cookie (anonymous form, no session).
    let token = auth::random_token();
    let mut html = theme::render(state, &theme::candidates_single(&p.kind), context! {
        page_title => p.title.clone(),
        post => theme::post_value_excerpt(p, Some(excerpt)),
        comments => comments,
        comment_csrf => token.clone(),
        notice => notice.unwrap_or(""),
        seo => seo_value(state, p, &clean_content),
        page_lang => p.lang.clone(),
        translations => translations,
        breadcrumbs => breadcrumbs_value(state, p),
    });
    // Swap every occurrence: a theme may print post.content more than
    // once, and no literal token may survive into the served page.
    // (Excerpt/meta are built from pre-token content, so the only
    // occurrences are in the body content itself.)
    for (token, form_html) in &form_swaps {
        html = html.replace(token, form_html);
    }
    let mut r = Html(html).into_response();
    r.headers_mut().insert(header::SET_COOKIE,
        format!("rustywp_comment_csrf={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600")
            .parse().unwrap());
    r.headers_mut().append(header::SET_COOKIE,
        format!("rustywp_form_csrf={form_token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600")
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
        None => redirect_response(&state, &format!("/{slug}"))
            .unwrap_or_else(|| not_found(&state)),
    }
}

#[derive(Deserialize)]
struct NoticeQuery { commented: Option<String> }

// ---------- search ----------
#[derive(Deserialize)]
struct SearchQuery { q: Option<String> }

async fn search(State(state): State<AppState>, Query(q): Query<SearchQuery>) -> Response {
    let raw = q.q.unwrap_or_default();
    let query: String = raw.trim().chars().take(200).collect();
    let results: Vec<minijinja::Value> = if query.is_empty() {
        vec![]
    } else {
        let raw = { let c = state.db(); db::search_posts(&c, &query) };
        raw.iter().map(|p| filtered_card(&state, p)).collect()
    };
    let page_title = if query.is_empty() { "Search".to_string() }
                     else { format!("Search: {query}") };
    Html(theme::render(&state, &theme::candidates_search(), context! {
        page_title => page_title,
        query => query,
        posts => results,
    })).into_response()
}

// ---------- category / tag archives + RSS (chunk 12) ----------
async fn term_archive(State(state): State<AppState>, Path(slug): Path<String>,
                      taxonomy: &'static str) -> Response {
    let found = { let c = state.db(); db::term_archive(&c, taxonomy, &slug) };
    let Some((name, raw)) = found else { return not_found(&state) };
    let label = format!("{}: {}", if taxonomy=="category" {"Category"} else {"Tag"}, name);
    let posts: Vec<minijinja::Value> = raw.iter().map(|p| filtered_card(&state, p)).collect();
    Html(theme::render(&state, &theme::candidates_archive(taxonomy), context! {
        page_title => label.clone(), archive_label => label.clone(), posts => posts,
        breadcrumbs => vec![
            context! { label => "Home", url => minijinja::Value::from_safe_string("/".to_string()) },
            context! { label => label, url => "" }],
    })).into_response()
}
async fn category_archive(State(state): State<AppState>, Path(slug): Path<String>) -> Response {
    term_archive(State(state), Path(slug), "category").await
}
async fn tag_archive(State(state): State<AppState>, Path(slug): Path<String>) -> Response {
    term_archive(State(state), Path(slug), "tag").await
}
fn rfc822(dt: &str) -> String {
    // "YYYY-MM-DD HH:MM:SS" UTC -> RFC822 via days-from-civil (no chrono dep)
    let (Ok(y),Ok(m),Ok(d)) = (dt.get(0..4).unwrap_or("1970").parse::<i64>(),
        dt.get(5..7).unwrap_or("1").parse::<i64>(), dt.get(8..10).unwrap_or("1").parse::<i64>()) else {
        return "Thu, 01 Jan 1970 00:00:00 GMT".into() };
    let yy = if m <= 2 { y-1 } else { y };
    let era = if yy >= 0 { yy } else { yy-399 } / 400;
    let yoe = yy - era*400;
    let mp = (m + 9) % 12;
    let doy = (153*mp+2)/5 + d-1;
    let doe = yoe*365 + yoe/4 - yoe/100 + doy;
    let days = era*146097 + doe - 719468;
    let wd = ["Thu","Fri","Sat","Sun","Mon","Tue","Wed"][days.rem_euclid(7) as usize];
    let mon = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]
        [(m.clamp(1,12)-1) as usize];
    format!("{wd}, {d:02} {mon} {y} {} GMT", dt.get(11..19).unwrap_or("00:00:00"))
}
async fn feed(State(state): State<AppState>) -> Response {
    let (title, tagline, base, posts) = {
        let c = state.db();
        let lang = db::default_language(&c);
        (db::site_title(&c), db::get_setting(&c,"tagline").unwrap_or_default(),
         db::site_url(&c),
         db::list_posts(&c, true).into_iter()
            .filter(|p| p.kind=="post" && p.lang==lang).take(20).collect::<Vec<_>>())
    };
    let mut xml = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rss version=\"2.0\"><channel>\n<title>{}</title><link>{}/</link><description>{}</description>\n",
        db::esc(&title), db::esc(&base), db::esc(&tagline));
    for p in &posts {
        xml += &format!("<item><title>{}</title><link>{}/{}</link><guid>{}/{}</guid><pubDate>{}</pubDate><description>{}</description>{}</item>\n",
            db::esc(&p.title), db::esc(&base), p.slug, db::esc(&base), p.slug,
            rfc822(if p.created_at.is_empty() {"1970-01-01 00:00:00"} else {&p.created_at}),
            db::esc(&theme::excerpt(&p.content)),
            p.categories.iter().map(|c|format!("<category>{}</category>",db::esc(c))).collect::<String>());
    }
    xml += "</channel></rss>\n";
    ([(header::CONTENT_TYPE, "application/rss+xml; charset=utf-8")], xml).into_response()
}

// ---------- custom post type archive / single ----------
async fn type_archive(State(state): State<AppState>, Path(kind): Path<String>) -> Response {
    // NB: never call not_found()/theme::render() while holding the DB lock —
    // they lock it again for the site context and would deadlock.
    let found = {
        let c = state.db();
        if db::kind_exists(&c, &kind) && kind != "post" && kind != "page" {
            Some((db::kind_label(&c, &kind),
                  db::list_posts(&c, true).into_iter()
                      .filter(|p| p.kind == kind).collect::<Vec<_>>()))
        } else { None }
    };
    let Some((label, raw)) = found else { return not_found(&state) };
    let posts: Vec<minijinja::Value> =
        raw.iter().map(|p| filtered_card(&state, p)).collect();
    Html(theme::render(&state, &theme::candidates_archive(&kind), context! {
        page_title => label.clone(),
        archive_label => label.clone(),
        posts => posts,
        breadcrumbs => vec![
            context! { label => "Home",
                       url => minijinja::Value::from_safe_string("/".to_string()) },
            context! { label => label, url => "" },
        ],
    })).into_response()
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
    if !post.comments_open { return not_found(&state); }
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
    let comment_id = c.last_insert_rowid();
    drop(c); // hooks lock the DB themselves; never fire while holding it
    // Email is deliberately not in the payload (privacy).
    plugin::fire_hook(&state, "comment_submitted", serde_json::json!({
        "comment": {"id": comment_id, "author_name": name, "body": body,
                    "status": "pending"},
        "post": {"id": post.id, "slug": post.slug, "title": post.title}}));
    Redirect::to(&format!("/{slug}?commented=1#comments")).into_response()
}

// ---------- SEO: sitemap, robots, redirects ----------
async fn sitemap(State(state): State<AppState>) -> Response {
    let (base, entries) = {
        let c = state.db();
        let base = db::site_url(&c);
        let mut entries: Vec<(String, String)> = vec![("/".into(), String::new())];
        for t in db::list_types(&c) {
            entries.push((format!("/type/{}", t.slug), String::new()));
        }
        // Visible only — drafts/scheduled never leak into the sitemap.
        let mut st = c.prepare(&format!(
            "SELECT slug,substr(updated_at,1,10) FROM posts WHERE {} ORDER BY id",
            db::VISIBLE)).unwrap();
        let rows: Vec<(String, String)> = st.query_map([],
            |r| Ok((format!("/{}", r.get::<_, String>(0)?), r.get::<_, String>(1)?)))
            .unwrap().filter_map(|x| x.ok()).collect();
        entries.extend(rows);
        (base, entries)
    };
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n");
    for (path, lastmod) in entries {
        xml += &format!("<url><loc>{}{}</loc>", db::esc(&base), db::esc(&path));
        if lastmod.len() == 10 {
            xml += &format!("<lastmod>{}</lastmod>", db::esc(&lastmod));
        }
        xml += "</url>\n";
    }
    xml += "</urlset>\n";
    ([(header::CONTENT_TYPE, "application/xml; charset=utf-8")], xml).into_response()
}

async fn robots(State(state): State<AppState>) -> Response {
    let base = { let c = state.db(); db::site_url(&c) };
    let mut body = "User-agent: *\nDisallow: /admin\nDisallow: /wp-json/\n".to_string();
    if !base.is_empty() {
        body += &format!("Sitemap: {base}/sitemap.xml\n");
    }
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response()
}

/// Redirect check for a request path; Some(response) if a rule matches.
fn redirect_response(state: &AppState, path: &str) -> Option<Response> {
    let normalized = tools::normalize_redirect_source(path)?;
    let (target, code) = { let c = state.db(); db::redirect_for(&c, &normalized)? };
    if !tools::valid_redirect_target(&target) { return None; }
    let status = if code == 302 { StatusCode::FOUND } else { StatusCode::MOVED_PERMANENTLY };
    let mut r = (status, "").into_response();
    if let Ok(loc) = target.parse() {
        r.headers_mut().insert(header::LOCATION, loc);
    }
    Some(r)
}

/// Fallback: redirects for multi-segment paths, else themed 404.
async fn fallback(State(state): State<AppState>, uri: axum::http::Uri) -> Response {
    if let Some(r) = redirect_response(&state, uri.path()) { return r; }
    not_found(&state)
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
     format!("{ADMIN_JS}\n{}", tools::FIELD_BUILDER_JS)).into_response()
}

const ADMIN_JS: &str = r#"
document.addEventListener('submit',function(e){var f=e.target;
  if(f.dataset&&f.dataset.confirm&&!confirm(f.dataset.confirm)){e.preventDefault();}});
document.addEventListener('click',function(e){
  if(e.target.id==='nav-toggle'){var s=document.getElementById('sidebar');
    var open=s.classList.toggle('open');e.target.setAttribute('aria-expanded',open);}
  var copy=e.target.closest?e.target.closest('[data-copy]'):null;
  if(copy){var url=location.origin+copy.dataset.copy;
    if(navigator.clipboard){navigator.clipboard.writeText(url);}
    copy.textContent='Copied!';setTimeout(function(){copy.textContent='Copy URL';},1500);}
});
document.addEventListener('input',function(e){
  if(e.target.id==='accent-picker'){var t=document.getElementById('accent-text');
    if(t){t.value=e.target.value.toUpperCase();}}
  if(e.target.id==='accent-text'){var pk=document.getElementById('accent-picker');
    if(pk&&/^#[0-9a-fA-F]{6}$/.test(e.target.value)){pk.value=e.target.value;}}
  if(e.target.id==='logo-select'){var img=document.getElementById('logo-preview');
    if(img){img.src=e.target.value;img.style.display=e.target.value?'':'none';}}
});
// Menu drag reorder: drag rows, then POST the new order (CSRF from page form).
var dragRow=null;
document.addEventListener('dragstart',function(e){
  dragRow=e.target.closest?e.target.closest('.menu-row'):null;});
document.addEventListener('dragover',function(e){
  var row=e.target.closest?e.target.closest('.menu-row'):null;
  if(dragRow&&row&&row!==dragRow&&row.dataset.menuId===dragRow.dataset.menuId){
    e.preventDefault();
    var rect=row.getBoundingClientRect();
    var after=(e.clientY-rect.top)>rect.height/2;
    row.parentNode.insertBefore(dragRow,after?row.nextSibling:row);}});
document.addEventListener('dragend',function(){
  if(!dragRow){return;}
  var menuId=dragRow.dataset.menuId;
  var rows=document.querySelectorAll('.menu-row[data-menu-id="'+menuId+'"]');
  var ids=[].map.call(rows,function(r){return r.dataset.itemId;}).join(',');
  var csrf=document.querySelector('input[name="csrf"]');
  var body=new URLSearchParams();body.set('csrf',csrf?csrf.value:'');body.set('ids',ids);
  fetch('/admin/menus/'+menuId+'/reorder',{method:'POST',
    headers:{'Content-Type':'application/x-www-form-urlencoded'},body:body})
    .then(function(){location.reload();});
  dragRow=null;});
"#;

async fn admin_editor_js() -> Response {
    ([(header::CONTENT_TYPE, "text/javascript")], admin::EDITOR_JS).into_response()
}
async fn editorjs_js() -> Response {
    ([(header::CONTENT_TYPE, "text/javascript"),
      (header::CACHE_CONTROL, "public, max-age=86400")], admin::EDITORJS_JS).into_response()
}

async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut r = next.run(req).await;
    let h = r.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    h.insert(header::X_FRAME_OPTIONS, "SAMEORIGIN".parse().unwrap());
    h.insert(header::REFERRER_POLICY, "same-origin".parse().unwrap());
    // Only set CSP if the handler did not (uploads use the stricter sandbox).
    h.entry(header::CONTENT_SECURITY_POLICY).or_insert_with(|| {
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com;          font-src 'self' https://fonts.gstatic.com; img-src 'self' https: data:; frame-ancestors 'self'; base-uri 'self'; form-action 'self'"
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


/// HTTP caching for public GETs (chunk 8): strong ETag from body hash,
/// If-None-Match -> 304, Cache-Control so browsers/CDNs absorb repeat
/// traffic. Never caches admin/MCP, non-200, or Set-Cookie responses —
/// a cached private page would be a leak, not an optimization.
async fn http_cache(State(state): State<AppState>, req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    use sha2::{Digest, Sha256};
    let path = req.uri().path().to_string();
    if req.method() != axum::http::Method::GET {
        // Any write (admin save, comment, form, MCP) invalidates cached
        // pages immediately — freshness beats the 5s TTL.
        if let Ok(mut map) = state.page_cache.lock() { map.clear(); }
    }
    let cacheable = req.method() == axum::http::Method::GET
        && !path.starts_with("/admin") && path != "/mcp";
    let if_none = req.headers().get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok()).map(|v| v.to_string());
    // Fingerprint-validated in-process response cache (30s TTL): a burst of readers for the
    // same page renders once. Cookie-bearing requests bypass it (personal
    // notices), admin/MCP never enter it, content changes invalidate via fingerprint.
    let cache_key = if cacheable && state.page_cache_enabled && !req.headers().contains_key(header::COOKIE) {
        Some(req.uri().to_string())
    } else { None };
    let fingerprint = if cache_key.is_some() {
        state.content_fingerprint()
    } else { String::new() };
    if let Some(key) = &cache_key {
        if let Some((etag, cc, bytes, ct)) =
            response_cache_get(&state, key, &fingerprint) {
            if if_none.as_deref() == Some(etag.as_str()) {
                return ([(header::ETAG, etag), (header::CACHE_CONTROL, cc)],
                        StatusCode::NOT_MODIFIED).into_response();
            }
            return ([(header::ETAG, etag), (header::CACHE_CONTROL, cc),
                     (header::CONTENT_TYPE, ct)],
                    bytes).into_response();
        }
    }
    let r = next.run(req).await;
    if !cacheable || r.status() != StatusCode::OK
        || r.headers().contains_key(header::SET_COOKIE) {
        return r;
    }
    let (mut parts, body) = r.into_parts();
    let bytes = match axum::body::to_bytes(body, 8 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let etag = format!("\"{}\"", hex::encode_short(&Sha256::digest(&bytes)));
    let cc = if path.starts_with("/uploads/") || path.starts_with("/theme-assets/")
        || path == "/admin.js" || path == "/favicon.ico" || path == "/favicon.png" {
        "public, max-age=3600"
    } else {
        "public, max-age=60, s-maxage=300, stale-while-revalidate=600"
    };
    parts.headers.insert(header::ETAG, etag.parse().unwrap());
    parts.headers.insert(header::CACHE_CONTROL, cc.parse().unwrap());
    if let Some(key) = &cache_key {
        // Only HTML/JSON/text bodies enter the cache (uploads stream fresh).
        let ct = parts.headers.get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()).unwrap_or("");
        if ct.starts_with("text/") || ct.starts_with("application/json") {
            response_cache_put(&state, key.clone(), etag.clone(), cc.to_string(),
                               bytes.to_vec(), ct.to_string(), fingerprint.clone());
        }
    }
    if if_none.as_deref() == Some(etag.as_str()) || if_none.as_deref() == Some("*") {
        parts.status = StatusCode::NOT_MODIFIED;
        return Response::from_parts(parts, axum::body::Body::empty());
    }
    Response::from_parts(parts, axum::body::Body::from(bytes))
}


fn response_cache_get(state: &AppState, key: &str, fingerprint: &str)
    -> Option<(String, String, Vec<u8>, String)> {
    let map = state.page_cache.lock().ok()?;
    let (etag, cc, bytes, ct, at, fp) = map.get(key)?;
    if fp != fingerprint
        || at.elapsed() > std::time::Duration::from_secs(30) { return None; }
    Some((etag.clone(), cc.clone(), bytes.clone(), ct.clone()))
}
fn response_cache_put(state: &AppState, key: String, etag: String, cc: String,
                      bytes: Vec<u8>, ct: String, fingerprint: String) {
    if bytes.len() > 2 * 1024 * 1024 { return; }
    if let Ok(mut map) = state.page_cache.lock() {
        if map.len() > 256 { map.clear(); }
        map.insert(key, (etag, cc, bytes, ct, std::time::Instant::now(), fingerprint));
    }
}

mod hex {
    pub fn encode_short(bytes: &[u8]) -> String {
        bytes.iter().take(16).map(|b| format!("{b:02x}")).collect()
    }
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/up", get(health))
        .route("/favicon.ico", get(favicon_ico))
        .route("/favicon.png", get(favicon_png))
        .route("/admin.js", get(admin_js))
        .route("/admin-editor.js", get(admin_editor_js))
        .route("/admin-assets/editorjs.js", get(editorjs_js))
        .route("/search", get(search))
        .route("/category/{slug}", get(category_archive))
        .route("/tag/{slug}", get(tag_archive))
        .route("/feed", get(feed))
        .route("/feed.xml", get(feed))
        .route("/sitemap.xml", get(sitemap))
        .route("/robots.txt", get(robots))
        .route("/forms/{slug}/submit", post(tools::submit_form))
        .route("/type/{kind}", get(type_archive))
        .route("/type/{kind}/{slug}", get(type_single))
        .route("/wp-json", get(rest::index))
        .route("/wp-json/", get(rest::index))
        .route("/wp-json/wp/v2/media", get(rest::media_list))
        .route("/wp-json/wp/v2/categories", get(rest::categories_list))
        .route("/wp-json/wp/v2/tags", get(rest::tags_list))
        .route("/wp-json/wp/v2/users", get(rest::users_list))
        .route("/wp-json/wp/v2/search", get(rest::search_list))
        .route("/wp-json/wp/v2/settings", get(rest::settings_read))
        .route("/wp-json/wp/v2/{kind}", get(api_kind).post(rest::create))
        .route("/wp-json/wp/v2/{kind}/{id}",
               get(rest::get_one).put(rest::update).patch(rest::update)
                   .delete(rest::delete))
        .route("/uploads/{name}", get(serve_upload))
        .route("/admin/login", get(admin::login_form).post(admin::login))
        .route("/admin/login/totp", post(admin::login_totp))
        .route("/admin/forgot-password", get(admin::forgot_form).post(admin::forgot_submit))
        .route("/admin/reset-password", get(admin::reset_form).post(admin::reset_submit))
        .route("/admin/profile", get(admin::profile_page).post(admin::profile_save))
        .route("/admin/profile/totp/begin", post(admin::totp_begin))
        .route("/admin/profile/totp/confirm", post(admin::totp_confirm))
        .route("/admin/profile/totp/disable", post(admin::totp_disable))
        .route("/admin/updates", get(admin::updates_page))
        .route("/admin/updates/apply", post(admin::updates_apply))
        .route("/admin/settings/drain-mail", post(admin::drain_mail))
        .route("/admin/settings/smtp", post(admin::save_smtp))
        .route("/admin/settings/smtp/test", post(admin::test_smtp))
        .route("/admin/logout", post(admin::logout))
        .route("/admin", get(admin::dashboard))
        .route("/admin/onboarding/dismiss", post(admin::dismiss_onboarding))
        .route("/admin/quick-draft", post(admin::quick_draft))
        .route("/admin/posts", get(admin::list_posts))
        .route("/admin/posts/new", get(admin::new_post_form).post(admin::create_post))
        .route("/admin/posts/{id}/edit", get(admin::edit_post_form).post(admin::update_post))
        .route("/admin/posts/{id}/delete", post(admin::delete_post))
        .route("/admin/posts/bulk", post(admin::bulk_posts))
        .route("/admin/categories", get(admin::categories).post(admin::create_category))
        .route("/admin/categories/{id}/delete", post(admin::delete_category))
        .route("/admin/tags", get(admin::tags).post(admin::create_tag))
        .route("/admin/tags/{id}/delete", post(admin::delete_tag))
        .route("/admin/media", get(admin::media_page).post(admin::upload_media))
        .route("/admin/media/{id}/delete", post(admin::delete_media))
        .route("/admin/media/{id}/alt", post(admin::save_media_alt))
        .route("/admin/users", get(admin::users_page).post(admin::create_user))
        .route("/admin/users/{id}/edit", post(admin::edit_user))
        .route("/admin/users/{id}/delete", post(admin::delete_user))
        .route("/admin/settings", get(admin::settings_page).post(admin::save_settings))
        .route("/admin/posts/{id}/revisions/{rev_id}/restore", post(admin::restore_revision))
        .route("/admin/menus", get(admin::menus_page).post(admin::create_menu))
        .route("/admin/menus/{id}/delete", post(admin::delete_menu))
        .route("/admin/menus/{id}/items", post(admin::create_menu_item))
        .route("/admin/menus/{menu_id}/items/{item_id}/delete", post(admin::delete_menu_item))
        .route("/admin/menus/{menu_id}/items/{item_id}/edit", post(admin::edit_menu_item))
        .route("/admin/menus/{menu_id}/reorder", post(admin::reorder_menu_items))
        .route("/admin/comments", get(admin::comments_page))
        .route("/admin/comments/{id}/approve", post(admin::approve_comment))
        .route("/admin/comments/{id}/spam", post(admin::spam_comment))
        .route("/admin/comments/{id}/delete", post(admin::delete_comment))
        .route("/admin/types", get(admin::types_page).post(admin::create_type))
        .route("/admin/types/{id}/delete", post(admin::delete_type))
        .route("/admin/themes", get(admin::themes_page))
        .route("/admin/themes/upload", post(admin::upload_theme))
        .route("/admin/themes/{slug}/activate", post(admin::activate_theme))
        .route("/admin/customizer", get(admin::customizer_page).post(admin::save_customizer))
        .route("/admin/plugins", get(admin::plugins_page))
        .route("/admin/plugins/upload", post(admin::upload_plugin))
        .route("/admin/plugins/{slug}/activate", post(admin::activate_plugin))
        .route("/admin/plugins/{slug}/deactivate", post(admin::deactivate_plugin))
        .route("/admin/import", get(tools::import_page).post(tools::import_upload))
        .route("/admin/import/confirm", post(tools::import_confirm))
        .route("/admin/redirects", get(tools::redirects_page).post(tools::create_redirect))
        .route("/admin/redirects/{id}/delete", post(tools::delete_redirect))
        .route("/admin/forms", get(tools::forms_page).post(tools::create_form))
        .route("/admin/forms/{id}/edit", get(tools::edit_form_page).post(tools::update_form))
        .route("/admin/forms/{id}/delete", post(tools::delete_form))
        .route("/admin/forms/{id}/submissions", get(tools::submissions_page))
        .route("/admin/forms/{id}/submissions.csv", get(tools::submissions_csv))
        .route("/admin/forms/{id}/submissions/{sid}/delete", post(tools::delete_submission))
        .route("/admin/backup", get(tools::backup_page))
        .route("/admin/backup/export", post(tools::backup_export))
        .route("/admin/backup/restore", post(tools::backup_restore))
        .route("/admin/registry", get(admin::registry_page))
        .route("/admin/registry/install", post(admin::registry_install))
        .route("/admin/registry/source", post(admin::registry_save_source))
        .route("/admin/api-keys", get(admin::api_keys_page).post(admin::create_api_key))
        .route("/admin/api-keys/{id}/revoke", post(admin::revoke_api_key))
        .route("/mcp", post(mcp::mcp_endpoint).get(mcp::mcp_get))
        .route("/theme-assets/{*rel}", get(theme_assets))
        .fallback(fallback)
        // Public slug routes last so they never shadow /admin, /search, etc.
        .route("/{slug}/comments", post(submit_comment))
        .route("/{slug}", get(single))
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024)) // handlers cap tighter per upload
        .layer(axum::middleware::from_fn_with_state(state.clone(), http_cache))
        .layer(tower_http::compression::CompressionLayer::new().gzip(true).br(true))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let cli::Action::Exit(code) = cli::run(&args) {
        std::process::exit(code);
    }
    let db_path = std::env::var("RUSTYWP_DB").unwrap_or_else(|_| "rustywp.db".into());
    let uploads = PathBuf::from(std::env::var("RUSTYWP_UPLOADS").unwrap_or_else(|_| "uploads".into()));
    std::fs::create_dir_all(&uploads).ok();
    let themes = PathBuf::from(std::env::var("RUSTYWP_THEMES").unwrap_or_else(|_| "themes".into()));
    std::fs::create_dir_all(&themes).ok();
    let plugins = plugin::plugins_dir_from_env();
    std::fs::create_dir_all(&plugins).ok();
    let pool = db::DbPool::open(std::path::Path::new(&db_path));
    println!("[rustywp] db pool: {} connections (WAL)", pool.size());
    let state = AppState::new(pool, uploads, themes, plugins);
    // Mail queue drainer: every 60s (chunk 11/13). Always spawned so
    // SMTP added later in Admin → Settings starts draining without a
    // restart; drain() no-ops while unconfigured.
    {
        let st = state.clone();
        tokio::spawn(async move {
            loop {
                let st2 = st.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let c = st2.db(); mail::drain(&c);
                }).await;
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            }
        });
    }
    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".into());
    // Default loopback (reverse proxy in front). Containers set
    // RUSTYWP_BIND=0.0.0.0 explicitly — never expose by accident.
    let bind = std::env::var("RUSTYWP_BIND").unwrap_or_else(|_| "127.0.0.1".into());
    println!("\n🦀 RustyWP is running!");
    println!("   Site:  http://{bind}:{port}");
    println!("   Admin: http://{bind}:{port}/admin");
    println!("   First run? The admin one-time password was printed above, once.");
    println!("   Keep this terminal open — closing it stops the site. Ctrl+C to stop.\n");
    let listener = tokio::net::TcpListener::bind(format!("{bind}:{port}")).await.unwrap();
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            println!("[rustywp] shutting down, finishing in-flight requests…");
        })
        .await.unwrap();
}
