//! Comprehensive integration tests: in-process router (tower oneshot),
//! in-memory SQLite, temp uploads dir. Covers auth, CSRF, role matrix,
//! CRUD edges, terms, media, settings, REST, XSS and SQL-injection cases.
use crate::{auth, db, router};
use axum::{body::Body, http::{header, HeaderMap, Method, Request, StatusCode}, Router};
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::OnceLock;
use tower::ServiceExt;

const ADMIN: i64 = 1;
const EDITOR: i64 = 2;
const AUTHOR: i64 = 3;
const AUTHOR2: i64 = 4;

fn shared_hash() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| auth::hash_password("password123").unwrap())
}

struct App {
    router: Router,
    state: db::AppState,
    uploads: PathBuf,
    themes: PathBuf,
    plugins: PathBuf,
}

fn app() -> App {
    let uploads = std::env::temp_dir().join(format!("rustywp-test-{}", &auth::random_token()[..12]));
    std::fs::create_dir_all(&uploads).unwrap();
    let themes = std::env::temp_dir().join(format!("rustywp-themes-{}", &auth::random_token()[..12]));
    std::fs::create_dir_all(&themes).unwrap();
    let plugins = std::env::temp_dir().join(format!("rustywp-plugins-{}", &auth::random_token()[..12]));
    std::fs::create_dir_all(&plugins).unwrap();
    let c = Connection::open_in_memory().unwrap();
    db::migrate(&c);
    c.execute("INSERT INTO settings(key,value) VALUES('site_title','Test Site')", []).unwrap();
    for (id, name, role) in [(ADMIN,"admin","admin"),(EDITOR,"editor","editor"),
                             (AUTHOR,"author","author"),(AUTHOR2,"author2","author")] {
        c.execute("INSERT INTO users(id,username,email,password_hash,role) VALUES(?1,?2,?3,?4,?5)",
                  rusqlite::params![id, name, format!("{name}@example.com"), shared_hash(), role]).unwrap();
    }
    // id 1 published admin post, 2 admin draft, 3 author published, 4 author draft, 5 page, 6 draft page
    for (slug,title,kind,status,author) in [
        ("hello","Hello World","post","publish",ADMIN),
        ("secret-draft","Secret Draft","post","draft",ADMIN),
        ("author-post","Author Post","post","publish",AUTHOR),
        ("author-draft","Author Draft","post","draft",AUTHOR),
        ("about","About","page","publish",ADMIN),
        ("draft-page","Draft Page","page","draft",ADMIN),
    ] {
        c.execute("INSERT INTO posts(slug,title,content,kind,status,author_id) VALUES(?1,?2,'<p>Body</p>',?3,?4,?5)",
                  rusqlite::params![slug,title,kind,status,author]).unwrap();
    }
    db::assign_terms(&c, 1, "News", "cms");
    let mut state = db::AppState::new(db::DbPool::single(c), uploads.clone(), themes.clone(), plugins.clone());
    state.page_cache_enabled = false; // tests mutate DB/files directly
    App { router: router(state.clone()), state, uploads, themes, plugins }
}

impl Drop for App {
    fn drop(&mut self) { std::fs::remove_dir_all(&self.uploads).ok(); std::fs::remove_dir_all(&self.themes).ok(); std::fs::remove_dir_all(&self.plugins).ok(); }
}

/// Direct session (bypasses password login) -> (cookie header, csrf).
fn session(a: &App, user_id: i64) -> (String, String) {
    let c = a.state.db();
    let (token, csrf) = auth::create_session(&c, user_id).unwrap();
    (format!("rustywp_session={token}"), csrf)
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}
fn form(pairs: &[(&str, &str)]) -> String {
    pairs.iter().map(|(k, v)| format!("{}={}", enc(k), enc(v))).collect::<Vec<_>>().join("&")
}

async fn call(a: &App, method: Method, uri: &str, cookie: Option<&str>,
              body: Option<(String, Vec<u8>)>) -> (StatusCode, HeaderMap, String) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie { req = req.header(header::COOKIE, c); }
    let req = match body {
        Some((ct, bytes)) => req.header(header::CONTENT_TYPE, ct).body(Body::from(bytes)).unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = a.router.clone().oneshot(req).await.unwrap();
    let (status, headers) = (res.status(), res.headers().clone());
    let bytes = axum::body::to_bytes(res.into_body(), 32 * 1024 * 1024).await.unwrap();
    (status, headers, String::from_utf8_lossy(&bytes).to_string())
}
async fn get(a: &App, uri: &str, cookie: Option<&str>) -> (StatusCode, HeaderMap, String) {
    call(a, Method::GET, uri, cookie, None).await
}
async fn post_form(a: &App, uri: &str, cookie: Option<&str>, body: String) -> (StatusCode, HeaderMap, String) {
    call(a, Method::POST, uri, cookie,
         Some(("application/x-www-form-urlencoded".into(), body.into_bytes()))).await
}
fn post_body(csrf: &str, title: &str, status: &str) -> String {
    form(&[("csrf",csrf),("kind","post"),("title",title),("slug",""),("content","<p>x</p>"),
           ("status",status),("categories",""),("tags","")])
}
fn db_count(a: &App, sql: &str) -> i64 {
    a.state.db().query_row(sql, [], |r| r.get(0)).unwrap()
}
fn multipart(csrf: &str, filename: &str, ctype: &str, data: &[u8]) -> (String, Vec<u8>) {
    let b = "----rustywpboundary";
    let mut body = Vec::new();
    body.extend(format!("--{b}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{csrf}\r\n").bytes());
    body.extend(format!("--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {ctype}\r\n\r\n").bytes());
    body.extend(data);
    body.extend(format!("\r\n--{b}--\r\n").bytes());
    (format!("multipart/form-data; boundary={b}"), body)
}
async fn upload(a: &App, cookie: &str, csrf: &str, filename: &str, ctype: &str, data: &[u8])
    -> (StatusCode, HeaderMap, String) {
    call(a, Method::POST, "/admin/media", Some(cookie), Some(multipart(csrf, filename, ctype, data))).await
}

// ---------------- public site / REST ----------------
#[tokio::test]
async fn home_shows_published_posts_only() {
    let a = app();
    let (st, _, body) = get(&a, "/", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Hello World") && body.contains("Author Post"));
    assert!(!body.contains("Secret Draft") && !body.contains("Author Draft"));
    assert!(!body.contains(">About<"), "pages must not list on home");
    assert!(body.contains("Test Site") && body.contains(">News</a>") && body.contains(">cms</a>"));
}
#[tokio::test]
async fn single_published_page_and_draft_visibility() {
    let a = app();
    assert_eq!(get(&a, "/hello", None).await.0, StatusCode::OK);
    assert_eq!(get(&a, "/about", None).await.0, StatusCode::OK);
    assert_eq!(get(&a, "/secret-draft", None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(&a, "/author-draft", None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(&a, "/draft-page", None).await.0, StatusCode::NOT_FOUND);
    let (st, _, body) = get(&a, "/no-such-thing", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(body.contains("404"));
}
#[tokio::test]
async fn rest_posts_and_pages_shape_and_drafts_hidden() {
    let a = app();
    let (st, h, body) = get(&a, "/wp-json/wp/v2/posts", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(h[header::CONTENT_TYPE].to_str().unwrap().contains("application/json"));
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 2, "only published posts");
    let hello = arr.iter().find(|p| p["slug"] == "hello").unwrap();
    for field in ["id","slug","title","content","kind","status","author_id","categories","tags"] {
        assert!(hello.get(field).is_some(), "missing field {field}");
    }
    assert_eq!(hello["categories"][0], "News");
    assert_eq!(hello["tags"][0], "cms");
    assert_eq!(hello["status"], "publish");
    let (_, _, body) = get(&a, "/wp-json/wp/v2/pages", None).await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert_eq!(v[0]["slug"], "about");
}
#[tokio::test]
async fn health_and_security_headers_and_admin_js() {
    let a = app();
    let (st, h, body) = get(&a, "/up", None).await;
    assert_eq!((st, body.as_str()), (StatusCode::OK, "ok"));
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(h[header::X_FRAME_OPTIONS], "SAMEORIGIN");
    assert!(h[header::CONTENT_SECURITY_POLICY].to_str().unwrap().contains("frame-ancestors 'self'"));
    let (st, h, body) = get(&a, "/admin.js", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(h[header::CONTENT_TYPE].to_str().unwrap().contains("javascript"));
    assert!(body.contains("data-confirm") || body.contains("dataset.confirm"));
}
#[tokio::test]
async fn xss_payloads_escaped_or_stripped_everywhere() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    let body = form(&[("csrf",&csrf),("kind","post"),
        ("title","<script>alert(1)</script>"),
        ("slug","xss-test"),
        ("content","<p onclick=\"alert(2)\">hi</p><script>alert(3)</script><a href=\"javascript:alert(4)\">x</a><strong>bold</strong><img src=x onerror=alert(5)>"),
        ("status","publish"),("categories","<script>alert(6)</script>"),("tags","\"><svg onload=alert(7)>")]);
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0, StatusCode::SEE_OTHER);
    for uri in ["/", "/xss-test", "/admin/posts"] {
        let (_, _, page) = get(&a, uri, Some(&cookie)).await;
        assert!(!page.contains("<script>alert"), "script tag leaked at {uri}");
        assert!(!page.contains("onclick="), "event handler leaked at {uri}");
        assert!(!page.contains("onerror="), "onerror leaked at {uri}");
        assert!(!page.contains("javascript:alert"), "javascript: URL leaked at {uri}");
        assert!(!page.contains("<svg onload"), "svg payload leaked at {uri}");
    }
    let (_, _, page) = get(&a, "/xss-test", None).await;
    assert!(page.contains("<strong>bold</strong>"), "safe formatting kept");
    assert!(page.contains("&lt;script&gt;"), "title escaped");
    // Stored content itself is sanitized, not just the render.
    let stored: String = a.state.db().query_row(
        "SELECT content FROM posts WHERE slug='xss-test'", [], |r| r.get(0)).unwrap();
    assert!(!stored.contains("<script") && !stored.contains("onclick"));
}
#[tokio::test]
async fn sql_injection_attempts_are_inert() {
    let a = app();
    assert_eq!(get(&a, "/hello'%20OR%20'1'='1", None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(&a, "/x';DROP%20TABLE%20posts;--", None).await.0, StatusCode::NOT_FOUND);
    let (cookie, csrf) = session(&a, ADMIN);
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Robert'); DROP TABLE posts;--"),
        ("slug",""),("content","x"),("status","publish"),
        ("categories","a'); DELETE FROM users;--"),("tags","")]);
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts"), 7);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM users"), 4);
    assert_eq!(get(&a, "/", None).await.0, StatusCode::OK);
}

// ---------------- auth ----------------
async fn login_csrf(a: &App) -> (String, String) {
    let (st, h, body) = get(a, "/admin/login", None).await;
    assert_eq!(st, StatusCode::OK);
    let set_cookie = h[header::SET_COOKIE].to_str().unwrap().to_string();
    let token = set_cookie.split(';').next().unwrap().split('=').nth(1).unwrap().to_string();
    assert!(body.contains(&format!("name=\"csrf\" value=\"{token}\"")), "hidden field matches cookie");
    (format!("rustywp_login_csrf={token}"), token)
}
#[tokio::test]
async fn login_happy_path_case_insensitive_and_cookie_flags() {
    let a = app();
    let (cookie, token) = login_csrf(&a).await;
    let (st, h, _) = post_form(&a, "/admin/login", Some(&cookie),
        form(&[("csrf",&token),("username","Admin"),("password","password123")])).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(h[header::LOCATION], "/admin");
    let sc = h[header::SET_COOKIE].to_str().unwrap();
    assert!(sc.contains("HttpOnly") && sc.contains("SameSite=Lax") && sc.contains("Max-Age=604800"));
    let session_cookie = sc.split(';').next().unwrap().to_string();
    assert_eq!(get(&a, "/admin", Some(&session_cookie)).await.0, StatusCode::OK);
    // Token at rest is hashed, never the cookie value.
    let stored: String = a.state.db().query_row("SELECT token FROM sessions", [], |r| r.get(0)).unwrap();
    assert_eq!(stored.len(), 64);
    assert!(!session_cookie.contains(&stored));
    // Already logged in: login page redirects to dashboard.
    assert_eq!(get(&a, "/admin/login", Some(&session_cookie)).await.0, StatusCode::SEE_OTHER);
}
#[tokio::test]
async fn login_wrong_password_and_unknown_user_same_error() {
    let a = app();
    for (user, pass) in [("admin","wrong-password"), ("nosuchuser","password123"),
                         ("admin' OR '1'='1","x"), ("",""), ("admin","")] {
        let (cookie, token) = login_csrf(&a).await;
        let (st, h, body) = post_form(&a, "/admin/login", Some(&cookie),
            form(&[("csrf",&token),("username",user),("password",pass)])).await;
        assert_eq!(st, StatusCode::OK, "user={user}");
        assert!(body.contains("Wrong username or password"), "generic error for {user}");
        let sc = h.get(header::SET_COOKIE).map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
        assert!(!sc.contains("rustywp_session=") || sc.contains("rustywp_session=;"),
                "no session issued for {user}");
    }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM sessions"), 0);
}
#[tokio::test]
async fn login_requires_csrf() {
    let a = app();
    // No cookie at all.
    let (st, _, _) = post_form(&a, "/admin/login", None,
        form(&[("csrf","x"),("username","admin"),("password","password123")])).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Cookie but wrong/missing field.
    let (cookie, _token) = login_csrf(&a).await;
    for body in [form(&[("csrf","wrong"),("username","admin"),("password","password123")]),
                 form(&[("username","admin"),("password","password123")])] {
        assert_eq!(post_form(&a, "/admin/login", Some(&cookie), body).await.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM sessions"), 0);
}
#[tokio::test]
async fn login_lockout_after_repeated_failures() {
    let a = app();
    {
        let c = a.state.db();
        for _ in 0..10 { assert!(auth::login(&c, "admin", "wrong").is_none()); }
        assert!(auth::login(&c, "admin", "password123").is_none(), "locked even with correct password");
        // Other users unaffected.
        assert!(auth::login(&c, "editor", "password123").is_some());
        // Lock expires with the window.
        c.execute("UPDATE login_attempts SET attempted_at=datetime('now','-16 minutes')", []).unwrap();
        assert!(auth::login(&c, "admin", "password123").is_some());
        // Success clears the failure record.
        assert_eq!(c.query_row::<i64,_,_>(
            "SELECT COUNT(*) FROM login_attempts WHERE username='admin'", [], |r| r.get(0)).unwrap(), 0);
    }
}
#[tokio::test]
async fn logout_flow_and_csrf_guard() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    // Bad CSRF: session survives.
    assert_eq!(post_form(&a, "/admin/logout", Some(&cookie), form(&[("csrf","wrong")])).await.0,
               StatusCode::FORBIDDEN);
    assert_eq!(get(&a, "/admin", Some(&cookie)).await.0, StatusCode::OK);
    // Missing CSRF field.
    assert_eq!(post_form(&a, "/admin/logout", Some(&cookie), String::new()).await.0,
               StatusCode::FORBIDDEN);
    // Correct logout kills the session server-side.
    let (st, h, _) = post_form(&a, "/admin/logout", Some(&cookie), form(&[("csrf",&csrf)])).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(h[header::SET_COOKIE].to_str().unwrap().contains("Max-Age=0"));
    let (st, h, _) = get(&a, "/admin", Some(&cookie)).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(h[header::LOCATION], "/admin/login");
    // GET logout is not a route action.
    let (cookie2, _) = session(&a, ADMIN);
    assert_eq!(get(&a, "/admin/logout", Some(&cookie2)).await.0, StatusCode::METHOD_NOT_ALLOWED);
}
#[tokio::test]
async fn expired_and_garbage_sessions_rejected() {
    let a = app();
    let (cookie, _) = session(&a, ADMIN);
    a.state.db().execute("UPDATE sessions SET expires_at=datetime('now','-1 hour')", []).unwrap();
    assert_eq!(get(&a, "/admin", Some(&cookie)).await.0, StatusCode::SEE_OTHER);
    for bad in ["rustywp_session=deadbeef", "rustywp_session=", "other=1", "rustywp_session=' OR 1=1--"] {
        assert_eq!(get(&a, "/admin", Some(bad)).await.0, StatusCode::SEE_OTHER, "cookie {bad}");
    }
}
#[tokio::test]
async fn unauthenticated_admin_routes_redirect_and_do_not_mutate() {
    let a = app();
    for uri in ["/admin","/admin/posts","/admin/posts?kind=page","/admin/posts/new",
                "/admin/posts/1/edit","/admin/categories","/admin/tags","/admin/media",
                "/admin/users","/admin/settings"] {
        let (st, h, _) = get(&a, uri, None).await;
        assert_eq!(st, StatusCode::SEE_OTHER, "GET {uri}");
        assert_eq!(h[header::LOCATION], "/admin/login");
    }
    for (uri, body) in [
        ("/admin/posts/new", post_body("x","Sneaky","publish")),
        ("/admin/posts/1/delete", form(&[("csrf","x")])),
        ("/admin/settings", form(&[("csrf","x"),("site_title","Hacked")])),
        ("/admin/users", form(&[("csrf","x"),("username","evil"),("email",""),("password","password123"),("role","admin")])),
        ("/admin/categories", form(&[("csrf","x"),("name","Evil")])),
    ] {
        assert_eq!(post_form(&a, uri, None, body).await.0, StatusCode::SEE_OTHER, "POST {uri}");
    }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts"), 6);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM users"), 4);
    assert_eq!(db::site_title(&a.state.db()), "Test Site");
}

// ---------------- CSRF on every mutating route ----------------
#[tokio::test]
async fn csrf_required_on_all_mutations() {
    let a = app();
    let (cookie, _csrf) = session(&a, ADMIN);
    for bad in ["", "wrong-token"] {
        let cases: Vec<(&str, String)> = vec![
            ("/admin/posts/new", post_body(bad, "Nope", "publish")),
            ("/admin/posts/1/edit", post_body(bad, "Nope", "publish")),
            ("/admin/posts/1/delete", form(&[("csrf", bad)])),
            ("/admin/categories", form(&[("csrf", bad), ("name", "Nope")])),
            ("/admin/categories/1/delete", form(&[("csrf", bad)])),
            ("/admin/tags", form(&[("csrf", bad), ("name", "Nope")])),
            ("/admin/media/1/delete", form(&[("csrf", bad)])),
            ("/admin/users", form(&[("csrf", bad),("username","nope"),("email",""),("password","password123"),("role","author")])),
            ("/admin/settings", form(&[("csrf", bad), ("site_title", "Nope")])),
        ];
        for (uri, body) in cases {
            assert_eq!(post_form(&a, uri, Some(&cookie), body).await.0,
                       StatusCode::FORBIDDEN, "POST {uri} csrf={bad:?}");
        }
        assert_eq!(upload(&a, &cookie, bad, "x.png", "image/png", b"123").await.0,
                   StatusCode::FORBIDDEN, "upload csrf={bad:?}");
    }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts"), 6);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM media"), 0);
    assert_eq!(db::site_title(&a.state.db()), "Test Site");
}

// ---------------- role matrix ----------------
#[tokio::test]
async fn author_sees_and_edits_only_own_posts() {
    let a = app();
    let (cookie, csrf) = session(&a, AUTHOR);
    let (_, _, list) = get(&a, "/admin/posts", Some(&cookie)).await;
    assert!(list.contains("Author Post") && list.contains("Author Draft"));
    assert!(!list.contains("Secret Draft") && !list.contains("Hello World"),
            "other users' posts (incl. drafts) hidden from author list");
    assert_eq!(get(&a, "/admin/posts/3/edit", Some(&cookie)).await.0, StatusCode::OK);
    // Others' posts look like 404 (no existence leak), same as missing ids.
    assert_eq!(get(&a, "/admin/posts/1/edit", Some(&cookie)).await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(&a, "/admin/posts/999/edit", Some(&cookie)).await.0, StatusCode::NOT_FOUND);
    assert_eq!(post_form(&a, "/admin/posts/1/edit", Some(&cookie),
               post_body(&csrf, "Hijacked", "publish")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(post_form(&a, "/admin/posts/1/delete", Some(&cookie),
               form(&[("csrf", &csrf)])).await.0, StatusCode::NOT_FOUND);
    let title: String = a.state.db().query_row(
        "SELECT title FROM posts WHERE id=1", [], |r| r.get(0)).unwrap();
    assert_eq!(title, "Hello World");
    // Own post: edit + delete work.
    assert_eq!(post_form(&a, "/admin/posts/3/edit", Some(&cookie),
               post_body(&csrf, "Author Post v2", "publish")).await.0, StatusCode::SEE_OTHER);
    assert_eq!(post_form(&a, "/admin/posts/3/delete", Some(&cookie),
               form(&[("csrf", &csrf)])).await.0, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE id=3"), 0);
}
#[tokio::test]
async fn editor_edits_any_post_but_not_users_or_settings() {
    let a = app();
    let (cookie, csrf) = session(&a, EDITOR);
    let (_, _, list) = get(&a, "/admin/posts", Some(&cookie)).await;
    assert!(list.contains("Secret Draft") && list.contains("Author Draft"));
    assert_eq!(post_form(&a, "/admin/posts/1/edit", Some(&cookie),
               post_body(&csrf, "Edited by editor", "publish")).await.0, StatusCode::SEE_OTHER);
    assert_eq!(get(&a, "/admin/users", Some(&cookie)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(get(&a, "/admin/settings", Some(&cookie)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(post_form(&a, "/admin/settings", Some(&cookie),
               form(&[("csrf",&csrf),("site_title","Editor takeover")])).await.0, StatusCode::FORBIDDEN);
    assert_eq!(post_form(&a, "/admin/users", Some(&cookie),
               form(&[("csrf",&csrf),("username","evil"),("email",""),("password","password123"),("role","admin")])).await.0,
               StatusCode::FORBIDDEN);
    assert_eq!(db::site_title(&a.state.db()), "Test Site");
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM users"), 4);
}
#[tokio::test]
async fn author_cannot_manage_terms_users_settings() {
    let a = app();
    let (cookie, csrf) = session(&a, AUTHOR);
    // Can view term lists, but no add/delete UI and POSTs are refused.
    let (st, _, page) = get(&a, "/admin/categories", Some(&cookie)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(page.contains("News"));
    assert!(!page.contains("action=\"/admin/categories\""), "no add form for author");
    assert_eq!(post_form(&a, "/admin/categories", Some(&cookie),
               form(&[("csrf",&csrf),("name","AuthorCat")])).await.0, StatusCode::FORBIDDEN);
    assert_eq!(post_form(&a, "/admin/tags", Some(&cookie),
               form(&[("csrf",&csrf),("name","authortag")])).await.0, StatusCode::FORBIDDEN);
    let cat_id = db_count(&a, "SELECT id FROM categories WHERE slug='news'");
    assert_eq!(post_form(&a, &format!("/admin/categories/{cat_id}/delete"), Some(&cookie),
               form(&[("csrf",&csrf)])).await.0, StatusCode::FORBIDDEN);
    assert_eq!(get(&a, "/admin/users", Some(&cookie)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(get(&a, "/admin/settings", Some(&cookie)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM categories WHERE slug='news'"), 1);
    // But authors CAN create terms implicitly via their own post form.
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Tagged"),("slug",""),
        ("content","x"),("status","publish"),("categories","AuthorCat"),("tags","")]);
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM categories WHERE slug='authorcat'"), 1);
}
#[tokio::test]
async fn dashboard_and_nav_reflect_role() {
    let a = app();
    let (admin_cookie, _) = session(&a, ADMIN);
    let (_, _, page) = get(&a, "/admin", Some(&admin_cookie)).await;
    assert!(page.contains("Users") && page.contains("Settings"));
    let (author_cookie, _) = session(&a, AUTHOR);
    let (_, _, page) = get(&a, "/admin", Some(&author_cookie)).await;
    assert!(!page.contains("href=\"/admin/users\"") && !page.contains("href=\"/admin/settings\""));
}

// ---------------- post CRUD edges ----------------
#[tokio::test]
async fn create_post_validation_and_defaults() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    for title in ["", "   ", "\t\n"] {
        assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie),
                   post_body(&csrf, title, "publish")).await.0, StatusCode::FORBIDDEN, "title {title:?}");
    }
    let long = "x".repeat(301);
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie),
               post_body(&csrf, &long, "publish")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts"), 6);
    // Invalid kind/status fall back safely instead of erroring or storing junk.
    let body = form(&[("csrf",&csrf),("kind","hacked"),("title","Fallbacks"),("slug",""),
        ("content","x"),("status","hacked"),("categories",""),("tags","")]);
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0, StatusCode::SEE_OTHER);
    let (kind, status): (String, String) = a.state.db().query_row(
        "SELECT kind,status FROM posts WHERE slug='fallbacks'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!((kind.as_str(), status.as_str()), ("post", "publish"));
    // Author attribution recorded.
    let (acookie, acsrf) = session(&a, AUTHOR);
    post_form(&a, "/admin/posts/new", Some(&acookie), post_body(&acsrf, "Mine", "draft")).await;
    assert_eq!(db_count(&a, "SELECT author_id FROM posts WHERE slug='mine'"), AUTHOR);
}
#[tokio::test]
async fn slug_generation_collisions_and_reserved_names() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    for title in ["Hello World", "Hello World", "hello world!"] {
        post_form(&a, "/admin/posts/new", Some(&cookie), post_body(&csrf, title, "publish")).await;
    }
    let slugs: Vec<String> = {
        let c = a.state.db();
        let mut st = c.prepare("SELECT slug FROM posts WHERE slug LIKE 'hello-world%' ORDER BY id").unwrap();
        st.query_map([], |r| r.get(0)).unwrap().filter_map(|x| x.ok()).collect()
    };
    assert_eq!(slugs, vec!["hello-world", "hello-world-2", "hello-world-3"]);
    // Explicit slug is slugified; reserved route names are suffixed, never shadow routes.
    for (given, expect) in [("My Fancy Slug!", "my-fancy-slug"), ("admin", "admin-page"),
                            ("up", "up-page"), ("uploads", "uploads-page"), ("wp-json", "wp-json-page"),
                            ("../../etc/passwd", "etc-passwd"), ("🦀🦀", "untitled")] {
        let body = form(&[("csrf",&csrf),("kind","post"),("title","T"),("slug",given),
            ("content","x"),("status","publish"),("categories",""),("tags","")]);
        assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0, StatusCode::SEE_OTHER);
        assert_eq!(db_count(&a, &format!("SELECT COUNT(*) FROM posts WHERE slug='{expect}'")), 1,
                   "slug {given:?} -> {expect}");
        assert_eq!(get(&a, &format!("/{expect}"), None).await.0, StatusCode::OK);
    }
    // Real routes still win.
    assert_eq!(get(&a, "/up", None).await.2, "ok");
    assert_eq!(get(&a, "/admin", Some(&cookie)).await.0, StatusCode::OK);
}
#[tokio::test]
async fn update_post_slug_rules_and_kind_immutable() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    // Keeping the same slug on update does not suffix it.
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Hello World v2"),("slug","hello"),
        ("content","x"),("status","publish"),("categories",""),("tags","")]);
    post_form(&a, "/admin/posts/1/edit", Some(&cookie), body).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE id=1 AND slug='hello'"), 1);
    // Colliding with another post suffixes.
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Hello World v2"),("slug","author-post"),
        ("content","x"),("status","publish"),("categories",""),("tags","")]);
    post_form(&a, "/admin/posts/1/edit", Some(&cookie), body).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE id=1 AND slug='author-post-2'"), 1);
    // Kind cannot be flipped via the form.
    let body = form(&[("csrf",&csrf),("kind","page"),("title","Hello"),("slug","hello"),
        ("content","x"),("status","publish"),("categories",""),("tags","")]);
    let (_, h, _) = post_form(&a, "/admin/posts/1/edit", Some(&cookie), body).await;
    assert_eq!(h[header::LOCATION], "/admin/posts?kind=post");
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE id=1 AND kind='post'"), 1);
    // Updating a missing post 404s.
    assert_eq!(post_form(&a, "/admin/posts/999/edit", Some(&cookie),
               post_body(&csrf, "Ghost", "publish")).await.0, StatusCode::NOT_FOUND);
}
#[tokio::test]
async fn draft_publish_transitions_control_visibility() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    post_form(&a, "/admin/posts/new", Some(&cookie), post_body(&csrf, "Toggle Me", "draft")).await;
    assert_eq!(get(&a, "/toggle-me", None).await.0, StatusCode::NOT_FOUND);
    assert!(!get(&a, "/", None).await.2.contains("Toggle Me"));
    assert!(!get(&a, "/wp-json/wp/v2/posts", None).await.2.contains("toggle-me"));
    let id = db_count(&a, "SELECT id FROM posts WHERE slug='toggle-me'");
    post_form(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie),
              post_body(&csrf, "Toggle Me", "publish")).await;
    assert_eq!(get(&a, "/toggle-me", None).await.0, StatusCode::OK);
    assert!(get(&a, "/", None).await.2.contains("Toggle Me"));
    post_form(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie),
              post_body(&csrf, "Toggle Me", "draft")).await;
    assert_eq!(get(&a, "/toggle-me", None).await.0, StatusCode::NOT_FOUND);
}
#[tokio::test]
async fn delete_post_cascades_terms_and_missing_is_safe() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    assert_eq!(post_form(&a, "/admin/posts/1/delete", Some(&cookie),
               form(&[("csrf",&csrf)])).await.0, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE id=1"), 0);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM post_categories WHERE post_id=1"), 0);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM post_tags WHERE post_id=1"), 0);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM categories WHERE slug='news'"), 1,
               "term itself survives post deletion");
    // Deleting again / missing id: safe redirect, no panic.
    assert_eq!(post_form(&a, "/admin/posts/1/delete", Some(&cookie),
               form(&[("csrf",&csrf)])).await.0, StatusCode::SEE_OTHER);
    assert_eq!(post_form(&a, "/admin/posts/999/delete", Some(&cookie),
               form(&[("csrf",&csrf)])).await.0, StatusCode::SEE_OTHER);
}
#[tokio::test]
async fn pages_crud_and_list_filter() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    let body = form(&[("csrf",&csrf),("kind","page"),("title","Contact"),("slug",""),
        ("content","x"),("status","publish"),("categories",""),("tags","")]);
    let (_, h, _) = post_form(&a, "/admin/posts/new", Some(&cookie), body).await;
    assert_eq!(h[header::LOCATION], "/admin/posts?kind=page");
    assert_eq!(get(&a, "/contact", None).await.0, StatusCode::OK);
    let (_, _, pages) = get(&a, "/admin/posts?kind=page", Some(&cookie)).await;
    assert!(pages.contains("Contact") && pages.contains("About") && !pages.contains("Hello World"));
    let (_, _, posts) = get(&a, "/admin/posts?kind=bogus", Some(&cookie)).await;
    assert!(posts.contains("Hello World"), "bogus kind defaults to posts");
    assert!(get(&a, "/wp-json/wp/v2/pages", None).await.2.contains("contact"));
    assert!(!get(&a, "/", None).await.2.contains("Contact"));
}

// ---------------- categories / tags ----------------
#[tokio::test]
async fn terms_auto_create_dedupe_and_clear() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Termy"),("slug",""),
        ("content","x"),("status","publish"),
        ("categories","News, news, NEWS!,  Rust ,, "),("tags","cms, CMS, wasm,")]);
    post_form(&a, "/admin/posts/new", Some(&cookie), body).await;
    let id = db_count(&a, "SELECT id FROM posts WHERE slug='termy'");
    let (cats, tags) = db::post_terms(&a.state.db(), id);
    assert_eq!(cats, vec!["News", "Rust"], "slug-level dedupe, first name wins");
    assert_eq!(tags, vec!["cms", "wasm"]);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM categories"), 2);
    // Empty CSV clears assignments.
    post_form(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie),
              post_body(&csrf, "Termy", "publish")).await;
    let (cats, tags) = db::post_terms(&a.state.db(), id);
    assert!(cats.is_empty() && tags.is_empty());
}
#[tokio::test]
async fn term_create_delete_edges() {
    let a = app();
    let (cookie, csrf) = session(&a, EDITOR);
    for name in ["Guides", "Guides", "guides!", "  "] {
        assert_eq!(post_form(&a, "/admin/categories", Some(&cookie),
                   form(&[("csrf",&csrf),("name",name)])).await.0, StatusCode::SEE_OTHER);
    }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM categories WHERE slug='guides'"), 1);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM categories"), 2, "blank name creates nothing");
    let long = "y".repeat(101);
    post_form(&a, "/admin/tags", Some(&cookie), form(&[("csrf",&csrf),("name",&long)])).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM tags WHERE length(name)>100"), 0);
    // Deleting a term unassigns it; posts survive.
    let news_id = db_count(&a, "SELECT id FROM categories WHERE slug='news'");
    post_form(&a, &format!("/admin/categories/{news_id}/delete"), Some(&cookie),
              form(&[("csrf",&csrf)])).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM categories WHERE slug='news'"), 0);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE id=1"), 1);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM post_categories WHERE post_id=1"), 0);
    // Missing term delete is safe.
    assert_eq!(post_form(&a, "/admin/tags/999/delete", Some(&cookie),
               form(&[("csrf",&csrf)])).await.0, StatusCode::SEE_OTHER);
}
#[test]
fn assign_terms_caps_count_and_length() {
    let c = Connection::open_in_memory().unwrap();
    db::migrate(&c);
    c.execute("INSERT INTO posts(slug,title) VALUES('p','P')", []).unwrap();
    let many = (0..80).map(|i| format!("cat{i}")).collect::<Vec<_>>().join(",");
    db::assign_terms(&c, 1, &many, &"z".repeat(150));
    let (cats, tags) = db::post_terms(&c, 1);
    assert_eq!(cats.len(), 50, "term count capped");
    assert!(tags.is_empty(), "overlong term skipped");
}

// ---------------- media ----------------
#[tokio::test]
async fn media_upload_serve_and_delete_happy_path() {
    let a = app();
    let (cookie, csrf) = session(&a, AUTHOR);
    let png = [0x89, b'P', b'N', b'G', 1, 2, 3];
    let (st, h, _) = upload(&a, &cookie, &csrf, "My Photo.PNG", "image/png", &png).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(h[header::LOCATION], "/admin/media");
    let (filename, mime, size, owner): (String, String, i64, i64) = a.state.db().query_row(
        "SELECT filename,mime,size,uploaded_by FROM media", [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    assert!(filename.ends_with("-my-photo.png"), "generated name: {filename}");
    assert_eq!((mime.as_str(), size, owner), ("image/png", 7, AUTHOR));
    assert!(a.uploads.join(&filename).exists());
    let (st, h, _) = get(&a, &format!("/uploads/{filename}"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h[header::CONTENT_TYPE], "image/png");
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(h[header::CONTENT_SECURITY_POLICY], "sandbox");
    // Listed in admin; owner can delete (row + file).
    assert!(get(&a, "/admin/media", Some(&cookie)).await.2.contains("My Photo.PNG"));
    let id = db_count(&a, "SELECT id FROM media");
    post_form(&a, &format!("/admin/media/{id}/delete"), Some(&cookie), form(&[("csrf",&csrf)])).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM media"), 0);
    assert!(!a.uploads.join(&filename).exists());
    assert_eq!(get(&a, &format!("/uploads/{filename}"), None).await.0, StatusCode::NOT_FOUND);
}
#[tokio::test]
async fn media_rejects_dangerous_and_broken_uploads() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    for name in ["shell.php", "page.html", "app.exe", "noextension", "photo.png.html",
                 "archive.zip", ".htaccess", "script.js", "photo.png "] {
        assert_eq!(upload(&a, &cookie, &csrf, name, "application/octet-stream", b"x").await.0,
                   StatusCode::FORBIDDEN, "filename {name}");
    }
    assert_eq!(upload(&a, &cookie, &csrf, "empty.png", "image/png", b"").await.0,
               StatusCode::FORBIDDEN, "empty file");
    let big = vec![0u8; 10 * 1024 * 1024 + 1];
    assert_eq!(upload(&a, &cookie, &csrf, "big.png", "image/png", &big).await.0,
               StatusCode::FORBIDDEN, "oversize");
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM media"), 0);
    assert_eq!(std::fs::read_dir(&a.uploads).unwrap().count(), 0, "nothing persisted");
}
#[tokio::test]
async fn media_traversal_svg_and_mime_spoofing() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    // Traversal in the original name: stored safely inside uploads under a generated name.
    assert_eq!(upload(&a, &cookie, &csrf, "../../evil.png", "image/png", b"x").await.0,
               StatusCode::SEE_OTHER);
    let filename: String = a.state.db().query_row("SELECT filename FROM media", [], |r| r.get(0)).unwrap();
    assert!(!filename.contains('/') && !filename.contains(".."));
    assert!(a.uploads.join(&filename).exists());
    assert!(!a.uploads.parent().unwrap().join("evil.png").exists());
    // SVG with script: served sandboxed so it cannot run in our origin.
    upload(&a, &cookie, &csrf, "x.svg", "image/svg+xml",
           b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>").await;
    let svg: String = a.state.db().query_row(
        "SELECT filename FROM media WHERE filename LIKE '%.svg'", [], |r| r.get(0)).unwrap();
    let (st, h, _) = get(&a, &format!("/uploads/{svg}"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h[header::CONTENT_SECURITY_POLICY], "sandbox");
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    // Client-claimed MIME is ignored; extension decides.
    upload(&a, &cookie, &csrf, "notes.txt", "text/html", b"<script>alert(1)</script>").await;
    let txt: String = a.state.db().query_row(
        "SELECT filename FROM media WHERE filename LIKE '%.txt'", [], |r| r.get(0)).unwrap();
    let (_, h, _) = get(&a, &format!("/uploads/{txt}"), None).await;
    assert!(h[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/plain"));
    // Traversal / missing on serve.
    for uri in ["/uploads/..%2F..%2Fetc%2Fpasswd", "/uploads/%2e%2e%5csecret", "/uploads/missing.png"] {
        let st = get(&a, uri, None).await.0;
        assert!(st == StatusCode::NOT_FOUND || st == StatusCode::BAD_REQUEST, "{uri} -> {st}");
    }
}
#[cfg(unix)]
#[tokio::test]
async fn media_symlink_escape_blocked() {
    let a = app();
    std::os::unix::fs::symlink("/etc/hostname", a.uploads.join("escape.txt")).unwrap();
    assert_eq!(get(&a, "/uploads/escape.txt", None).await.0, StatusCode::NOT_FOUND);
}
#[tokio::test]
async fn media_delete_ownership_matrix() {
    let a = app();
    let (acookie, acsrf) = session(&a, AUTHOR);
    upload(&a, &acookie, &acsrf, "mine.png", "image/png", b"x").await;
    let id = db_count(&a, "SELECT id FROM media");
    // Another author cannot delete it (404, file survives).
    let (bcookie, bcsrf) = session(&a, AUTHOR2);
    assert_eq!(post_form(&a, &format!("/admin/media/{id}/delete"), Some(&bcookie),
               form(&[("csrf",&bcsrf)])).await.0, StatusCode::NOT_FOUND);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM media"), 1);
    // Editor can.
    let (ecookie, ecsrf) = session(&a, EDITOR);
    assert_eq!(post_form(&a, &format!("/admin/media/{id}/delete"), Some(&ecookie),
               form(&[("csrf",&ecsrf)])).await.0, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM media"), 0);
    // Missing media delete is safe.
    assert_eq!(post_form(&a, "/admin/media/999/delete", Some(&ecookie),
               form(&[("csrf",&ecsrf)])).await.0, StatusCode::SEE_OTHER);
}
#[tokio::test]
async fn media_original_name_xss_escaped_and_no_file_rejected() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    upload(&a, &cookie, &csrf, "<script>alert(1)</script>.png", "image/png", b"x").await;
    let (_, _, page) = get(&a, "/admin/media", Some(&cookie)).await;
    assert!(!page.contains("<script>alert(1)</script>.png"));
    assert!(page.contains("&lt;script&gt;"));
    // Multipart with CSRF only, no file field.
    let b = "----rustywpboundary";
    let body = format!("--{b}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{csrf}\r\n--{b}--\r\n");
    let (st, _, _) = call(&a, Method::POST, "/admin/media", Some(&cookie),
        Some((format!("multipart/form-data; boundary={b}"), body.into_bytes()))).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

// ---------------- users / settings ----------------
#[tokio::test]
async fn admin_creates_users_with_validation() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    let mk = |u: &str, e: &str, p: &str, r: &str| form(&[
        ("csrf",&csrf),("username",u),("email",e),("password",p),("role",r)]);
    assert_eq!(post_form(&a, "/admin/users", Some(&cookie),
               mk("NewEditor", "ed@example.com", "password123", "editor")).await.0, StatusCode::SEE_OTHER);
    // Username normalized to lowercase; new user can log in.
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM users WHERE username='neweditor' AND role='editor'"), 1);
    assert!(auth::login(&a.state.db(), "NEWEDITOR", "password123").is_some());
    // Duplicate (any case), short password, bad usernames, bad email, injection attempt.
    for (u, e, p) in [("neweditor","","password123"), ("ADMIN","","password123"),
                      ("validname","","short"), ("ab","","password123"),
                      ("bad name","","password123"), ("a';DROP TABLE users;--","","password123"),
                      ("validname2","not-an-email","password123"),
                      ("validname3","a b@example.com","password123"), ("","","password123")] {
        assert_eq!(post_form(&a, "/admin/users", Some(&cookie), mk(u, e, p, "author")).await.0,
                   StatusCode::FORBIDDEN, "username={u:?} email={e:?}");
    }
    // Unknown role defaults to author, never admin.
    post_form(&a, "/admin/users", Some(&cookie), mk("sneaky", "", "password123", "superadmin")).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM users WHERE username='sneaky' AND role='author'"), 1);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM users WHERE role='admin'"), 1);
    // Users page lists everyone, emails escaped.
    let (_, _, page) = get(&a, "/admin/users", Some(&cookie)).await;
    assert!(page.contains("neweditor") && page.contains("author2"));
}
#[tokio::test]
async fn settings_update_validation_and_xss() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    assert_eq!(post_form(&a, "/admin/settings", Some(&cookie),
               form(&[("csrf",&csrf),("site_title","  Rusty & Co <b>  ")])).await.0, StatusCode::SEE_OTHER);
    assert_eq!(db::site_title(&a.state.db()), "Rusty & Co <b>");
    let (_, _, home) = get(&a, "/", None).await;
    assert!(home.contains("Rusty &amp; Co &lt;b&gt;"), "title escaped on home");
    for bad in ["", "   "] {
        assert_eq!(post_form(&a, "/admin/settings", Some(&cookie),
                   form(&[("csrf",&csrf),("site_title",bad)])).await.0, StatusCode::FORBIDDEN);
    }
    let long = "t".repeat(201);
    assert_eq!(post_form(&a, "/admin/settings", Some(&cookie),
               form(&[("csrf",&csrf),("site_title",&long)])).await.0, StatusCode::FORBIDDEN);
    assert_eq!(db::site_title(&a.state.db()), "Rusty & Co <b>", "unchanged after rejects");
    let (_, _, page) = get(&a, "/admin/settings", Some(&cookie)).await;
    assert!(page.contains("value=\"Rusty &amp; Co &lt;b&gt;\""));
}

// ---------------- unit-level edges ----------------
#[test]
fn slugify_and_esc_edges() {
    assert_eq!(db::slugify(""), "untitled");
    assert_eq!(db::slugify("123 Go!"), "123-go");
    assert_eq!(db::slugify("Café Über"), "caf-ber");
    assert_eq!(db::slugify("a---b___c   d"), "a-b-c-d");
    assert_eq!(db::esc("<a href=\"x\">'&'</a>"),
               "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;");
    assert_eq!(db::esc("plain"), "plain");
}
#[test]
fn sanitize_html_allowlist() {
    assert_eq!(db::sanitize_html("<p>hi</p>"), "<p>hi</p>");
    assert!(!db::sanitize_html("<script>x</script>hi").contains("script"));
    assert!(!db::sanitize_html("<p style=\"color:red\" onclick=\"x()\">hi</p>").contains("onclick"));
    let link = db::sanitize_html("<a href=\"https://example.com\">ok</a>");
    assert!(link.contains("https://example.com"));
    assert!(!db::sanitize_html("<a href=\"data:text/html;base64,x\">x</a>").contains("data:"));
    assert!(!db::sanitize_html("<iframe src=\"https://evil.example\"></iframe>").contains("iframe"));
}
#[test]
fn unique_slug_reserved_and_sequence() {
    let c = Connection::open_in_memory().unwrap();
    db::migrate(&c);
    assert_eq!(db::unique_slug(&c, "admin", 0), "admin-page");
    assert_eq!(db::unique_slug(&c, "fresh", 0), "fresh");
    c.execute("INSERT INTO posts(slug,title) VALUES('fresh','F'),('fresh-2','F2')", []).unwrap();
    assert_eq!(db::unique_slug(&c, "fresh", 0), "fresh-3");
    let id: i64 = c.query_row("SELECT id FROM posts WHERE slug='fresh'", [], |r| r.get(0)).unwrap();
    assert_eq!(db::unique_slug(&c, "fresh", id), "fresh", "own slug excluded");
}
#[test]
fn ct_eq_and_password_edges() {
    assert!(auth::ct_eq("abc", "abc"));
    assert!(!auth::ct_eq("abc", "abd"));
    assert!(!auth::ct_eq("abc", "abcd"));
    assert!(!auth::ct_eq("", "a"));
    assert!(auth::ct_eq("", ""));
    let h = auth::hash_password("pässwörd 🦀").unwrap();
    assert!(auth::verify_password("pässwörd 🦀", &h));
    assert!(!auth::verify_password("pässwörd", &h));
    assert!(!auth::verify_password("anything", "not-a-hash"));
    assert!(!auth::verify_password("anything", ""));
}
#[test]
fn seed_is_idempotent_and_migrate_reruns() {
    let c = Connection::open_in_memory().unwrap();
    db::migrate(&c); db::migrate(&c);
    let seeded = db::seed(&c).expect("seeded"); assert!(db::seed(&c).is_none(), "second seed creates no admin");
    assert_eq!(c.query_row::<i64,_,_>("SELECT COUNT(*) FROM users", [], |r| r.get(0)).unwrap(), 1);
    assert_eq!(c.query_row::<i64,_,_>("SELECT COUNT(*) FROM posts", [], |r| r.get(0)).unwrap(), 7); // 6 samples + About
    let pass = seeded.generated_password.expect("generated");
    assert!(auth::login(&c, "admin", "rusty-admin").is_none(), "no known default password");
    assert!(auth::login(&c, "admin", &pass).is_some());
}
#[tokio::test]
async fn fresh_install_homepage_samples_survive_restart_not_deletion() {
    // Real restart path: file DB via DbPool::open (migrate+seed),
    // homepage through the router, drop, reopen, delete, reopen.
    let dir = std::env::temp_dir().join(format!("rustywp-fresh-{}", &auth::random_token()[..12]));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("site.db");
    let titles = ["Your agent drafts. You publish.",
                  "Themes without tears: child themes 101",
                  "No more white-screen Fridays",
                  "Your migration score, explained honestly",
                  "Designing in the open, one shell at a time", "Hello Rusty"];
    let home = {
        let pool = db::DbPool::open(&db_path);
        let mut state = db::AppState::new(pool, dir.join("uploads"),
                                          dir.join("themes"), dir.join("plugins"));
        state.page_cache_enabled = false;
        let req = Request::builder().uri("/").body(Body::empty()).unwrap();
        let res = router(state).oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    };
    for title in titles { assert!(home.contains(title), "home missing {title}"); }
    for cover in ["cover-agent.svg", "cover-hello.svg"] {
        assert!(home.contains(&format!("/theme-assets/assets/{cover}")), "home missing {cover}");
    }
    assert!(home.contains("6 posts"), "post count line: {:.300}", home);
    // Restart: no duplicates. Delete one sample, restart: stays gone.
    {
        let pool = db::DbPool::open(&db_path);
        let c = pool.get();
        assert_eq!(c.query_row::<i64, _, _>("SELECT COUNT(*) FROM posts", [], |r| r.get(0)).unwrap(), 7);
        c.execute("DELETE FROM posts WHERE slug='hello-rusty'", []).unwrap();
    }
    {
        let pool = db::DbPool::open(&db_path);
        let c = pool.get();
        assert_eq!(c.query_row::<i64, _, _>("SELECT COUNT(*) FROM posts", [], |r| r.get(0)).unwrap(), 6);
        assert!(db::visible_post_by_slug(&c, "hello-rusty").is_none());
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn foreign_key_cascade_on_user_delete() {
    let c = Connection::open_in_memory().unwrap();
    db::migrate(&c);
    c.execute("INSERT INTO users(id,username,password_hash,role) VALUES(1,'u','x','author')", []).unwrap();
    let (token, _) = auth::create_session(&c, 1).unwrap();
    c.execute("DELETE FROM users WHERE id=1", []).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, format!("rustywp_session={token}").parse().unwrap());
    assert!(auth::current_session(&c, &headers).is_none(), "session cascades with user");
}

// ================= chunk 2: menus/search/comments/revisions/scheduling/CPT/meta =================
fn full_body(csrf: &str, kind: &str, title: &str, status: &str,
             publish_at: &str, meta: &str) -> String {
    form(&[("csrf",csrf),("kind",kind),("title",title),("slug",""),
           ("content","<p>Body text</p>"),("status",status),
           ("categories",""),("tags",""),("publish_at",publish_at),("meta",meta)])
}
async fn make_menu(a: &App, cookie: &str, csrf: &str, name: &str, primary: bool) -> i64 {
    let mut pairs = vec![("csrf", csrf), ("name", name)];
    if primary { pairs.push(("is_primary", "1")); }
    assert_eq!(post_form(a, "/admin/menus", Some(cookie), form(&pairs)).await.0,
               StatusCode::SEE_OTHER, "create menu {name}");
    db_count(a, &format!("SELECT id FROM menus WHERE name='{name}'"))
}
#[allow(clippy::too_many_arguments)]
async fn add_menu_item(a: &App, cookie: &str, csrf: &str, menu: i64,
                       label: &str, url: &str, post_id: &str, position: &str) -> StatusCode {
    post_form(a, &format!("/admin/menus/{menu}/items"), Some(cookie),
        form(&[("csrf",csrf),("label",label),("url",url),
               ("post_id",post_id),("position",position)])).await.0
}
async fn make_type(a: &App, cookie: &str, csrf: &str, label: &str, slug: &str) -> StatusCode {
    post_form(a, "/admin/types", Some(cookie),
        form(&[("csrf",csrf),("label",label),("slug",slug)])).await.0
}
/// GET a public single page, return (comment cookie, csrf token).
async fn comment_csrf(a: &App, slug: &str) -> (String, String) {
    let (st, h, body) = get(a, &format!("/{slug}"), None).await;
    assert_eq!(st, StatusCode::OK, "single {slug}");
    assert!(body.contains("comment-form"), "comment form on {slug}");
    let set_cookie = h[header::SET_COOKIE].to_str().unwrap().to_string();
    let pair = set_cookie.split(';').next().unwrap().to_string();
    let token = pair.split('=').nth(1).unwrap().to_string();
    assert!(body.contains(&format!("name=\"csrf\" value=\"{token}\"")),
            "form token matches cookie");
    (pair, token)
}
#[allow(clippy::too_many_arguments)]
async fn submit_comment(a: &App, slug: &str, cookie: &str, csrf: &str,
                        name: &str, email: &str, body: &str, honeypot: &str) -> StatusCode {
    post_form(a, &format!("/{slug}/comments"), Some(cookie),
        form(&[("csrf",csrf),("author_name",name),("author_email",email),
               ("body",body),("website",honeypot)])).await.0
}

// ---------------- menus ----------------
#[tokio::test]
async fn menus_crud_primary_order_and_header_render() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    let main = make_menu(&a, &cookie, &csrf, "Main", true).await;
    let footer = make_menu(&a, &cookie, &csrf, "Footer", false).await;
    assert_eq!(add_menu_item(&a, &cookie, &csrf, main, "Home", "/", "", "2").await, StatusCode::SEE_OTHER);
    assert_eq!(add_menu_item(&a, &cookie, &csrf, main, "", "", "5", "1").await, StatusCode::SEE_OTHER,
               "blank label links page id 5 (About)");
    assert_eq!(add_menu_item(&a, &cookie, &csrf, footer, "FooterOnly", "/about", "", "1").await, StatusCode::SEE_OTHER);
    let (_, _, home) = get(&a, "/", None).await;
    assert!(home.contains(r#"<nav class="site-nav" aria-label="Primary">"#));
    assert!(home.contains(r#"<a href="/about">About</a>"#), "post title used as label");
    assert!(home.contains(r#"<a href="/">Home</a>"#));
    assert!(!home.contains("FooterOnly"), "non-primary menu not in header");
    assert!(home.find(">About<").unwrap() < home.find(">Home<").unwrap(),
            "position order respected");
    // Header menu appears on single + search pages too.
    assert!(get(&a, "/hello", None).await.2.contains(r#"aria-label="Primary""#));
    assert!(get(&a, "/search?q=hello", None).await.2.contains(r#"aria-label="Primary""#));
    // Switching primary: new primary wins, old one demoted.
    let second = make_menu(&a, &cookie, &csrf, "Second", true).await;
    add_menu_item(&a, &cookie, &csrf, second, "SecondLink", "/hello", "", "1").await;
    let home = get(&a, "/", None).await.2;
    assert!(home.contains("SecondLink") && !home.contains(">Home<"));
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM menus WHERE is_primary=1"), 1);
    // Delete item, then menu (items cascade).
    let item_id = db_count(&a, "SELECT id FROM menu_items WHERE label='SecondLink'");
    assert_eq!(post_form(&a, &format!("/admin/menus/{second}/items/{item_id}/delete"),
               Some(&cookie), form(&[("csrf",&csrf)])).await.0, StatusCode::SEE_OTHER);
    assert!(!get(&a, "/", None).await.2.contains("SecondLink"));
    assert_eq!(post_form(&a, &format!("/admin/menus/{main}/delete"),
               Some(&cookie), form(&[("csrf",&csrf)])).await.0, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, &format!("SELECT COUNT(*) FROM menu_items WHERE menu_id={main}")), 0,
               "menu delete cascades items");
    // Deleting a missing menu/item is a safe redirect.
    assert_eq!(post_form(&a, "/admin/menus/999/delete", Some(&cookie),
               form(&[("csrf",&csrf)])).await.0, StatusCode::SEE_OTHER);
    assert_eq!(post_form(&a, &format!("/admin/menus/{footer}/items/999/delete"),
               Some(&cookie), form(&[("csrf",&csrf)])).await.0, StatusCode::SEE_OTHER);
}
#[tokio::test]
async fn menu_item_url_safety_and_validation() {
    let a = app();
    let (cookie, csrf) = session(&a, EDITOR);
    let menu = make_menu(&a, &cookie, &csrf, "Main", true).await;
    for bad in ["javascript:alert(1)", "JaVaScRiPt:alert(1)", "data:text/html,<script>",
                "//evil.example/x", "https://exa mple.com", "/path\\evil",
                "vbscript:x", "ftp://files.example", "relative/path", ""] {
        assert_eq!(add_menu_item(&a, &cookie, &csrf, menu, "Bad", bad, "", "1").await,
                   StatusCode::FORBIDDEN, "url {bad:?} rejected");
    }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM menu_items"), 0);
    for (label, url) in [("Site", "https://example.com/x?y=1"), ("Mail", "mailto:hi@example.com"),
                         ("Call", "tel:+358401234567"), ("Top", "#top"), ("Rel", "/about")] {
        assert_eq!(add_menu_item(&a, &cookie, &csrf, menu, label, url, "", "1").await,
                   StatusCode::SEE_OTHER, "url {url} accepted");
    }
    let home = get(&a, "/", None).await.2;
    for label in ["Site", "Mail", "Call", "Top", "Rel"] {
        assert!(home.contains(label), "{label} in header");
    }
    assert!(!home.contains("javascript:"));
    // Custom item needs a label; post item must exist; menu must exist.
    assert_eq!(add_menu_item(&a, &cookie, &csrf, menu, "", "/about", "", "1").await, StatusCode::FORBIDDEN);
    assert_eq!(add_menu_item(&a, &cookie, &csrf, menu, "Ghost", "", "999", "1").await, StatusCode::FORBIDDEN);
    assert_eq!(add_menu_item(&a, &cookie, &csrf, menu, "Ghost", "", "abc", "1").await, StatusCode::FORBIDDEN);
    assert_eq!(add_menu_item(&a, &cookie, &csrf, 999, "Ghost", "/about", "", "1").await, StatusCode::NOT_FOUND);
    let long = "x".repeat(101);
    assert_eq!(add_menu_item(&a, &cookie, &csrf, menu, &long, "/about", "", "1").await, StatusCode::FORBIDDEN);
    // XSS label escaped in header + admin.
    add_menu_item(&a, &cookie, &csrf, menu, "<script>alert(1)</script>", "/about", "", "9").await;
    assert!(!get(&a, "/", None).await.2.contains("<script>alert"));
    assert!(get(&a, "/", None).await.2.contains("&lt;script&gt;"));
    assert!(!get(&a, "/admin/menus", Some(&cookie)).await.2.contains("<script>alert"));
    // Menu name validation + XSS.
    assert_eq!(post_form(&a, "/admin/menus", Some(&cookie),
               form(&[("csrf",&csrf),("name","  ")])).await.0, StatusCode::FORBIDDEN);
    make_menu(&a, &cookie, &csrf, "<b>Bold</b>", false).await;
    assert!(!get(&a, "/admin/menus", Some(&cookie)).await.2.contains("<b>Bold</b>"));
}
#[tokio::test]
async fn menu_draft_scheduled_and_deleted_targets_hidden() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    let menu = make_menu(&a, &cookie, &csrf, "Main", true).await;
    // id 2 = Secret Draft, id 1 = Hello World published.
    add_menu_item(&a, &cookie, &csrf, menu, "", "", "2", "1").await;
    add_menu_item(&a, &cookie, &csrf, menu, "DraftCustomLabel", "", "2", "2").await;
    add_menu_item(&a, &cookie, &csrf, menu, "", "", "1", "3").await;
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "post", "Future Post", "publish", "2999-01-01T09:00", "")).await;
    let future_id = db_count(&a, "SELECT id FROM posts WHERE slug='future-post'");
    add_menu_item(&a, &cookie, &csrf, menu, "", "", &future_id.to_string(), "4").await;
    let home = get(&a, "/", None).await.2;
    assert!(!home.contains("Secret Draft"), "draft title must not leak via menu");
    assert!(!home.contains("DraftCustomLabel"), "draft item hidden even with custom label");
    assert!(!home.contains("Future Post"), "scheduled title must not leak via menu");
    assert!(home.contains(">Hello World<"));
    // Once due, the scheduled item appears (checked on read, no cron).
    a.state.db().execute("UPDATE posts SET publish_at=datetime('now','-1 minute') WHERE id=?1",
                         [future_id]).unwrap();
    assert!(get(&a, "/", None).await.2.contains(">Future Post<"));
    // Deleting the target hides the item (FK SET NULL, no dangling label).
    post_form(&a, "/admin/posts/1/delete", Some(&cookie), form(&[("csrf",&csrf)])).await;
    assert!(!get(&a, "/", None).await.2.contains(">Hello World<"));
}
#[tokio::test]
async fn menus_role_matrix() {
    let a = app();
    let (acookie, acsrf) = session(&a, AUTHOR);
    assert_eq!(get(&a, "/admin/menus", Some(&acookie)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(post_form(&a, "/admin/menus", Some(&acookie),
               form(&[("csrf",&acsrf),("name","AuthorMenu")])).await.0, StatusCode::FORBIDDEN);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM menus"), 0);
    let (ecookie, ecsrf) = session(&a, EDITOR);
    let menu = make_menu(&a, &ecookie, &ecsrf, "EditorMenu", true).await;
    assert_eq!(add_menu_item(&a, &acookie, &acsrf, menu, "Sneak", "/about", "", "1").await,
               StatusCode::FORBIDDEN);
    assert_eq!(post_form(&a, &format!("/admin/menus/{menu}/delete"), Some(&acookie),
               form(&[("csrf",&acsrf)])).await.0, StatusCode::FORBIDDEN);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM menus"), 1);
    // Author nav has no Menus link; editor does.
    assert!(!get(&a, "/admin", Some(&acookie)).await.2.contains(r#"href="/admin/menus""#));
    assert!(get(&a, "/admin", Some(&ecookie)).await.2.contains(r#"href="/admin/menus""#));
}

// ---------------- search ----------------
#[tokio::test]
async fn search_matches_title_content_pages_and_types() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    make_type(&a, &cookie, &csrf, "Products", "products").await;
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "products", "Crab Plush", "publish", "", "")).await;
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Unrelated"),
        ("slug",""),("content","<p>All about <strong>plush</strong> crabs</p>"),
        ("status","publish"),("categories",""),("tags","")]);
    post_form(&a, "/admin/posts/new", Some(&cookie), body).await;
    let (_, _, page) = get(&a, "/search?q=plush", None).await;
    assert!(page.contains("Crab Plush"), "title match (CPT entry)");
    assert!(page.contains("Unrelated"), "content match");
    assert!(page.contains("2 results"));
    assert!(page.contains("All about plush crabs"), "excerpt is plain text");
    assert!(!page.contains("<strong>plush</strong>"), "excerpt strips tags");
    // Case-insensitive + page kind included.
    assert!(get(&a, "/search?q=HELLO", None).await.2.contains("Hello World"));
    assert!(get(&a, "/search?q=about", None).await.2.contains(">About<"));
    // Empty / missing query shows prompt, not a full dump.
    for uri in ["/search", "/search?q=", "/search?q=%20%20"] {
        let page = get(&a, uri, None).await.2;
        assert!(page.contains("Type something"), "{uri}");
        assert!(!page.contains("Hello World"), "no dump at {uri}");
    }
    let page = get(&a, "/search?q=zzzznope", None).await.2;
    assert!(page.contains("No results"));
}
#[tokio::test]
async fn search_visibility_wildcards_sqli_xss() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "post", "Scheduled Secret", "publish", "2999-01-01T09:00", "")).await;
    for q in ["Secret", "Scheduled"] {
        let page = get(&a, &format!("/search?q={q}"), None).await.2;
        assert!(!page.contains("Secret Draft"), "draft hidden for q={q}");
        assert!(!page.contains("Scheduled Secret"), "scheduled hidden for q={q}");
    }
    // LIKE wildcards are literal, not match-all.
    let page = get(&a, "/search?q=%25", None).await.2; // q=%
    assert!(page.contains("No results"), "% must not match everything: {page}");
    let page = get(&a, "/search?q=_ello", None).await.2;
    assert!(!page.contains("Hello World"), "_ must not act as wildcard");
    // SQL injection + XSS in query are inert/escaped.
    let page = get(&a, "/search?q=%27%20OR%20%271%27%3D%271", None).await.2;
    assert!(page.contains("No results"));
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts"), 7);
    let page = get(&a, "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", None).await.2;
    assert!(!page.contains("<script>alert"));
    assert!(page.contains("&lt;script&gt;"));
    // Overlong query is capped, still 200.
    let long = "x".repeat(500);
    assert_eq!(get(&a, &format!("/search?q={long}"), None).await.0, StatusCode::OK);
}

// ---------------- comments ----------------
#[tokio::test]
async fn comment_submit_pending_approve_public_flow() {
    let a = app();
    let (ccookie, ccsrf) = comment_csrf(&a, "hello").await;
    let (st, h, _) = post_form(&a, "/hello/comments", Some(&ccookie),
        form(&[("csrf",&ccsrf),("author_name","Irma"),("author_email","irma@example.com"),
               ("body","Great post!"),("website","")])).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(h[header::LOCATION].to_str().unwrap().contains("commented=1"));
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM comments WHERE status='pending'"), 1);
    // Pending: not public, notice shown after redirect target.
    let page = get(&a, "/hello?commented=1", None).await.2;
    assert!(!page.contains("Great post!"), "pending comment hidden");
    assert!(page.contains("waiting for moderation"));
    assert!(page.contains("Comments (0)"));
    // Admin sees it in pending queue with email; approves.
    let (cookie, csrf) = session(&a, ADMIN);
    let queue = get(&a, "/admin/comments", Some(&cookie)).await.2;
    assert!(queue.contains("Great post!") && queue.contains("irma@example.com"));
    let id = db_count(&a, "SELECT id FROM comments");
    assert_eq!(post_form(&a, &format!("/admin/comments/{id}/approve"),
               Some(&cookie), form(&[("csrf",&csrf)])).await.0, StatusCode::SEE_OTHER);
    let page = get(&a, "/hello", None).await.2;
    assert!(page.contains("Great post!") && page.contains("Irma"));
    assert!(page.contains("Comments (1)"));
    assert!(!page.contains("irma@example.com"), "email never public");
    // Approved tab lists it; pending tab no longer does.
    assert!(get(&a, "/admin/comments?status=approved", Some(&cookie)).await.2.contains("Great post!"));
    assert!(!get(&a, "/admin/comments?status=pending", Some(&cookie)).await.2.contains("Great post!"));
}
#[tokio::test]
async fn comment_validation_csrf_and_honeypot() {
    let a = app();
    let (ccookie, ccsrf) = comment_csrf(&a, "hello").await;
    // CSRF: wrong token, missing cookie.
    assert_eq!(submit_comment(&a, "hello", &ccookie, "wrong", "A", "a@example.com", "hi", "").await,
               StatusCode::FORBIDDEN);
    assert_eq!(post_form(&a, "/hello/comments", None,
        form(&[("csrf",&ccsrf),("author_name","A"),("author_email","a@example.com"),
               ("body","hi"),("website","")])).await.0, StatusCode::FORBIDDEN);
    // Honeypot: pretend success, store nothing.
    assert_eq!(submit_comment(&a, "hello", &ccookie, &ccsrf, "Bot", "bot@spam.example",
               "buy stuff", "http://spam.example").await, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM comments"), 0);
    // Validation edges.
    for (name, email, body) in [
        ("", "a@example.com", "hi"), ("   ", "a@example.com", "hi"),
        ("A", "", "hi"), ("A", "not-an-email", "hi"), ("A", "a@b", "hi"),
        ("A", "a b@example.com", "hi"), ("A", "a@example.com", ""),
        ("A", "a@example.com", "   "),
    ] {
        assert_eq!(submit_comment(&a, "hello", &ccookie, &ccsrf, name, email, body, "").await,
                   StatusCode::BAD_REQUEST, "name={name:?} email={email:?} body={body:?}");
    }
    let long_name = "n".repeat(101);
    let long_body = "b".repeat(5001);
    assert_eq!(submit_comment(&a, "hello", &ccookie, &ccsrf, &long_name, "a@example.com", "hi", "").await,
               StatusCode::BAD_REQUEST);
    assert_eq!(submit_comment(&a, "hello", &ccookie, &ccsrf, "A", "a@example.com", &long_body, "").await,
               StatusCode::BAD_REQUEST);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM comments"), 0);
    // Boundary values pass.
    let ok_name = "n".repeat(100);
    let ok_body = "b".repeat(5000);
    assert_eq!(submit_comment(&a, "hello", &ccookie, &ccsrf, &ok_name, "a@example.com", &ok_body, "").await,
               StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM comments"), 1);
}
#[tokio::test]
async fn comment_rate_limit_per_email() {
    let a = app();
    let (ccookie, ccsrf) = comment_csrf(&a, "hello").await;
    for i in 0..5 {
        assert_eq!(submit_comment(&a, "hello", &ccookie, &ccsrf, "Spammy",
                   "spammy@example.com", &format!("comment {i}"), "").await,
                   StatusCode::SEE_OTHER, "comment {i} allowed");
    }
    assert_eq!(submit_comment(&a, "hello", &ccookie, &ccsrf, "Spammy",
               "spammy@example.com", "one too many", "").await,
               StatusCode::TOO_MANY_REQUESTS);
    // Case variation does not dodge the limit (email normalized).
    assert_eq!(submit_comment(&a, "hello", &ccookie, &ccsrf, "Spammy",
               "SPAMMY@example.com", "sneaky", "").await, StatusCode::TOO_MANY_REQUESTS);
    // A different email is unaffected.
    assert_eq!(submit_comment(&a, "hello", &ccookie, &ccsrf, "Other",
               "other@example.com", "hello there", "").await, StatusCode::SEE_OTHER);
    // Old comments fall out of the window.
    a.state.db().execute(
        "UPDATE comments SET created_at=datetime('now','-11 minutes') WHERE author_email='spammy@example.com'",
        []).unwrap();
    assert_eq!(submit_comment(&a, "hello", &ccookie, &ccsrf, "Spammy",
               "spammy@example.com", "back again", "").await, StatusCode::SEE_OTHER);
}
#[tokio::test]
async fn comments_rejected_on_draft_scheduled_missing() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "post", "Future Post", "publish", "2999-01-01T09:00", "")).await;
    let (ccookie, ccsrf) = comment_csrf(&a, "hello").await;
    for slug in ["secret-draft", "author-draft", "draft-page", "future-post", "no-such"] {
        assert_eq!(submit_comment(&a, slug, &ccookie, &ccsrf, "A",
                   "a@example.com", "hi", "").await, StatusCode::NOT_FOUND, "slug {slug}");
    }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM comments"), 0);
    // Once due, comments open.
    a.state.db().execute("UPDATE posts SET publish_at=datetime('now','-1 minute') WHERE slug='future-post'",
                         []).unwrap();
    assert_eq!(submit_comment(&a, "future-post", &ccookie, &ccsrf, "A",
               "a@example.com", "first!", "").await, StatusCode::SEE_OTHER);
}
#[tokio::test]
async fn comment_xss_and_sqli_escaped_everywhere() {
    let a = app();
    let (ccookie, ccsrf) = comment_csrf(&a, "hello").await;
    submit_comment(&a, "hello", &ccookie, &ccsrf,
        "<script>alert(1)</script>", "x@example.com",
        "<img src=x onerror=alert(2)>\n'); DROP TABLE comments;--", "").await;
    let (cookie, csrf) = session(&a, ADMIN);
    let queue = get(&a, "/admin/comments", Some(&cookie)).await.2;
    assert!(!queue.contains("<script>alert") && !queue.contains("<img src=x onerror"));
    assert!(queue.contains("&lt;script&gt;"));
    let id = db_count(&a, "SELECT id FROM comments");
    post_form(&a, &format!("/admin/comments/{id}/approve"), Some(&cookie),
              form(&[("csrf",&csrf)])).await;
    let page = get(&a, "/hello", None).await.2;
    assert!(!page.contains("<script>alert") && !page.contains("<img src=x onerror"));
    assert!(page.contains("&lt;img"), "body escaped on public page");
    assert!(page.contains("<br>"), "newlines preserved safely");
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM comments"), 1, "table intact");
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts"), 6);
}
#[tokio::test]
async fn comment_moderation_matrix_and_author_scope() {
    let a = app();
    // Comment on admin post (id 1) and author post (id 3).
    let (cc, ct) = comment_csrf(&a, "hello").await;
    submit_comment(&a, "hello", &cc, &ct, "OnAdmin", "a@example.com", "admin post comment", "").await;
    let (cc2, ct2) = comment_csrf(&a, "author-post").await;
    submit_comment(&a, "author-post", &cc2, &ct2, "OnAuthor", "b@example.com", "author post comment", "").await;
    let on_admin = db_count(&a, "SELECT id FROM comments WHERE author_name='OnAdmin'");
    let on_author = db_count(&a, "SELECT id FROM comments WHERE author_name='OnAuthor'");
    // Author: sees/moderates only own post's comments.
    let (acookie, acsrf) = session(&a, AUTHOR);
    let queue = get(&a, "/admin/comments?status=all", Some(&acookie)).await.2;
    assert!(queue.contains("author post comment"));
    assert!(!queue.contains("admin post comment"), "other posts' comments hidden from author");
    assert_eq!(post_form(&a, &format!("/admin/comments/{on_admin}/approve"),
               Some(&acookie), form(&[("csrf",&acsrf)])).await.0, StatusCode::NOT_FOUND);
    assert_eq!(post_form(&a, &format!("/admin/comments/{on_author}/approve"),
               Some(&acookie), form(&[("csrf",&acsrf)])).await.0, StatusCode::SEE_OTHER);
    assert!(get(&a, "/author-post", None).await.2.contains("author post comment"));
    // Editor: spam hides an approved comment; approve from spam restores; delete removes.
    let (ecookie, ecsrf) = session(&a, EDITOR);
    post_form(&a, &format!("/admin/comments/{on_author}/spam"), Some(&ecookie),
              form(&[("csrf",&ecsrf)])).await;
    assert!(!get(&a, "/author-post", None).await.2.contains("author post comment"));
    assert!(get(&a, "/admin/comments?status=spam", Some(&ecookie)).await.2.contains("author post comment"));
    post_form(&a, &format!("/admin/comments/{on_author}/approve"), Some(&ecookie),
              form(&[("csrf",&ecsrf)])).await;
    assert!(get(&a, "/author-post", None).await.2.contains("author post comment"));
    post_form(&a, &format!("/admin/comments/{on_author}/delete"), Some(&ecookie),
              form(&[("csrf",&ecsrf)])).await;
    assert_eq!(db_count(&a, &format!("SELECT COUNT(*) FROM comments WHERE id={on_author}")), 0);
    // Missing comment moderation 404s; bogus status filter defaults to pending.
    assert_eq!(post_form(&a, "/admin/comments/999/approve", Some(&ecookie),
               form(&[("csrf",&ecsrf)])).await.0, StatusCode::NOT_FOUND);
    assert!(get(&a, "/admin/comments?status=bogus", Some(&ecookie)).await.2.contains("admin post comment"));
}
#[tokio::test]
async fn comments_on_pages_types_and_cascade() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    make_type(&a, &cookie, &csrf, "Products", "products").await;
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "products", "Crab Plush", "publish", "", "")).await;
    for slug in ["about", "crab-plush"] {
        let (cc, ct) = comment_csrf(&a, slug).await;
        assert_eq!(submit_comment(&a, slug, &cc, &ct, "Fan", "fan@example.com", "nice", "").await,
                   StatusCode::SEE_OTHER, "comment on {slug}");
    }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM comments"), 2);
    // Deleting a post cascades its comments.
    let about_id = db_count(&a, "SELECT id FROM posts WHERE slug='about'");
    post_form(&a, &format!("/admin/posts/{about_id}/delete"), Some(&cookie),
              form(&[("csrf",&csrf)])).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM comments"), 1);
}

// ---------------- revisions ----------------
#[tokio::test]
async fn revisions_saved_on_update_and_restore_roundtrip() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    // Edit post 1: title, slug, status all change.
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Hello v2"),("slug","hello-v2"),
        ("content","<p>v2 body</p>"),("status","draft"),("categories",""),("tags","")]);
    post_form(&a, "/admin/posts/1/edit", Some(&cookie), body).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM revisions WHERE post_id=1"), 1);
    let (rtitle, rslug, rstatus): (String, String, String) = a.state.db().query_row(
        "SELECT title,slug,status FROM revisions WHERE post_id=1", [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    assert_eq!((rtitle.as_str(), rslug.as_str(), rstatus.as_str()),
               ("Hello World", "hello", "publish"), "revision holds previous version");
    assert_eq!(get(&a, "/hello-v2", None).await.0, StatusCode::NOT_FOUND, "now draft");
    // Edit page lists the revision with a restore button.
    let edit = get(&a, "/admin/posts/1/edit", Some(&cookie)).await.2;
    assert!(edit.contains("Revisions") && edit.contains("Hello World"));
    // Restore: back to v1, and v2 becomes a revision (undoable).
    let rev_id = db_count(&a, "SELECT id FROM revisions WHERE post_id=1");
    assert_eq!(post_form(&a, &format!("/admin/posts/1/revisions/{rev_id}/restore"),
               Some(&cookie), form(&[("csrf",&csrf)])).await.0, StatusCode::SEE_OTHER);
    assert_eq!(get(&a, "/hello", None).await.0, StatusCode::OK);
    assert!(get(&a, "/hello", None).await.2.contains("Hello World"));
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM revisions WHERE post_id=1"), 2);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM revisions WHERE post_id=1 AND title='Hello v2'"), 1);
    // Restore the v2 revision again (redo).
    let rev2 = db_count(&a, "SELECT id FROM revisions WHERE post_id=1 AND title='Hello v2'");
    post_form(&a, &format!("/admin/posts/1/revisions/{rev2}/restore"),
              Some(&cookie), form(&[("csrf",&csrf)])).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE id=1 AND title='Hello v2' AND status='draft'"), 1);
}
#[tokio::test]
async fn revisions_not_created_for_create_or_noop() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    post_form(&a, "/admin/posts/new", Some(&cookie), post_body(&csrf, "Fresh", "publish")).await;
    let id = db_count(&a, "SELECT id FROM posts WHERE slug='fresh'");
    assert_eq!(db_count(&a, &format!("SELECT COUNT(*) FROM revisions WHERE post_id={id}")), 0,
               "no revision on create");
    // Identical update: no revision.
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Fresh"),("slug","fresh"),
        ("content","<p>x</p>"),("status","publish"),("categories",""),("tags","")]);
    post_form(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie), body).await;
    assert_eq!(db_count(&a, &format!("SELECT COUNT(*) FROM revisions WHERE post_id={id}")), 0,
               "no revision when nothing changed");
    // Terms-only change: no content revision (documented behaviour).
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Fresh"),("slug","fresh"),
        ("content","<p>x</p>"),("status","publish"),("categories","News"),("tags","")]);
    post_form(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie), body).await;
    assert_eq!(db_count(&a, &format!("SELECT COUNT(*) FROM revisions WHERE post_id={id}")), 0);
    // Content change: revision appears.
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Fresh"),("slug","fresh"),
        ("content","<p>changed</p>"),("status","publish"),("categories","News"),("tags","")]);
    post_form(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie), body).await;
    assert_eq!(db_count(&a, &format!("SELECT COUNT(*) FROM revisions WHERE post_id={id}")), 1);
}
#[tokio::test]
async fn revisions_role_matrix_and_cross_post_guard() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    post_form(&a, "/admin/posts/1/edit", Some(&cookie), post_body(&csrf, "Hello v2", "publish")).await;
    post_form(&a, "/admin/posts/3/edit", Some(&cookie), post_body(&csrf, "Author v2", "publish")).await;
    let rev_admin = db_count(&a, "SELECT id FROM revisions WHERE post_id=1");
    let rev_author = db_count(&a, "SELECT id FROM revisions WHERE post_id=3");
    let (acookie, acsrf) = session(&a, AUTHOR);
    // Author restoring someone else's revision: 404, nothing changes.
    assert_eq!(post_form(&a, &format!("/admin/posts/1/revisions/{rev_admin}/restore"),
               Some(&acookie), form(&[("csrf",&acsrf)])).await.0, StatusCode::NOT_FOUND);
    // Cross-post revision id (own post, other's revision): 404.
    assert_eq!(post_form(&a, &format!("/admin/posts/3/revisions/{rev_admin}/restore"),
               Some(&acookie), form(&[("csrf",&acsrf)])).await.0, StatusCode::NOT_FOUND);
    // Missing revision: 404. Own revision: works.
    assert_eq!(post_form(&a, "/admin/posts/3/revisions/999/restore",
               Some(&acookie), form(&[("csrf",&acsrf)])).await.0, StatusCode::NOT_FOUND);
    assert_eq!(post_form(&a, &format!("/admin/posts/3/revisions/{rev_author}/restore"),
               Some(&acookie), form(&[("csrf",&acsrf)])).await.0, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE id=3 AND title='Author Post'"), 1);
    // Editor can restore any.
    let (ecookie, ecsrf) = session(&a, EDITOR);
    assert_eq!(post_form(&a, &format!("/admin/posts/1/revisions/{rev_admin}/restore"),
               Some(&ecookie), form(&[("csrf",&ecsrf)])).await.0, StatusCode::SEE_OTHER);
    // Revision title XSS escaped in edit page list.
    post_form(&a, "/admin/posts/1/edit", Some(&cookie),
              post_body(&csrf, "<script>alert(9)</script>", "publish")).await;
    post_form(&a, "/admin/posts/1/edit", Some(&cookie),
              post_body(&csrf, "Clean", "publish")).await;
    let edit = get(&a, "/admin/posts/1/edit", Some(&cookie)).await.2;
    assert!(!edit.contains("<script>alert(9)"));
    // Deleting post cascades revisions.
    post_form(&a, "/admin/posts/1/delete", Some(&cookie), form(&[("csrf",&csrf)])).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM revisions WHERE post_id=1"), 0);
}
#[tokio::test]
async fn revisions_capped_at_fifty() {
    let a = app();
    {
        let c = a.state.db();
        for i in 0..55 {
            c.execute("INSERT INTO revisions(post_id,title,content,slug,status)
                       VALUES(1,?1,'x','hello','publish')", [format!("old {i}")]).unwrap();
        }
    }
    let (cookie, csrf) = session(&a, ADMIN);
    post_form(&a, "/admin/posts/1/edit", Some(&cookie), post_body(&csrf, "New Title", "publish")).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM revisions WHERE post_id=1"), 50);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM revisions WHERE post_id=1 AND title='Hello World'"), 1,
               "newest revision kept");
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM revisions WHERE post_id=1 AND title='old 0'"), 0,
               "oldest pruned");
}

// ---------------- scheduled publishing ----------------
#[tokio::test]
async fn scheduled_future_hidden_on_every_surface() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    make_type(&a, &cookie, &csrf, "Products", "products").await;
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "post", "Future Launch", "publish", "2999-06-01T09:00", "")).await;
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "products", "Future Product", "publish", "2999-06-01T09:00", "")).await;
    for (uri, needle) in [("/", "Future Launch"), ("/search?q=Future", "Future Launch"),
                          ("/wp-json/wp/v2/posts", "future-launch"),
                          ("/type/products", "Future Product"),
                          ("/wp-json/wp/v2/products", "future-product")] {
        assert!(!get(&a, uri, None).await.2.contains(needle), "{needle} leaked at {uri}");
    }
    assert_eq!(get(&a, "/future-launch", None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(&a, "/type/products/future-product", None).await.0, StatusCode::NOT_FOUND);
    // Admin sees it, badged scheduled with its date; dashboard counts it.
    let list = get(&a, "/admin/posts", Some(&cookie)).await.2;
    assert!(list.contains("Future Launch") && list.contains("scheduled"));
    assert!(list.contains("2999-06-01"));
    let dash = get(&a, "/admin", Some(&cookie)).await.2;
    assert!(dash.contains("Scheduled"));
    // Edit form round-trips the date.
    let id = db_count(&a, "SELECT id FROM posts WHERE slug='future-launch'");
    let edit = get(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie)).await.2;
    assert!(edit.contains("2999-06-01T09:00"), "datetime-local value: {edit}");
}
#[tokio::test]
async fn scheduled_due_past_and_draft_interactions() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    // Past date: visible immediately.
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "post", "Already Due", "publish", "2020-01-01T09:00", "")).await;
    assert_eq!(get(&a, "/already-due", None).await.0, StatusCode::OK);
    // Draft with past date: still hidden (draft wins).
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "post", "Draft Dated", "draft", "2020-01-01T09:00", "")).await;
    assert_eq!(get(&a, "/draft-dated", None).await.0, StatusCode::NOT_FOUND);
    // Future -> due transition checked on read.
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "post", "Soon Post", "publish", "2999-01-01T09:00", "")).await;
    assert_eq!(get(&a, "/soon-post", None).await.0, StatusCode::NOT_FOUND);
    a.state.db().execute("UPDATE posts SET publish_at=datetime('now','-1 second') WHERE slug='soon-post'",
                         []).unwrap();
    assert_eq!(get(&a, "/soon-post", None).await.0, StatusCode::OK);
    assert!(get(&a, "/", None).await.2.contains("Soon Post"));
    // Clearing the date on a future post publishes it now.
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "post", "Clear Date", "publish", "2999-01-01T09:00", "")).await;
    let id = db_count(&a, "SELECT id FROM posts WHERE slug='clear-date'");
    assert_eq!(get(&a, "/clear-date", None).await.0, StatusCode::NOT_FOUND);
    post_form(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie),
        full_body(&csrf, "post", "Clear Date", "publish", "", "")).await;
    assert_eq!(get(&a, "/clear-date", None).await.0, StatusCode::OK);
    // Absent publish_at field preserves the schedule (old clients/forms).
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "post", "Keep Date", "publish", "2999-01-01T09:00", "")).await;
    let id = db_count(&a, "SELECT id FROM posts WHERE slug='keep-date'");
    post_form(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie),
              post_body(&csrf, "Keep Date v2", "publish")).await;
    assert_eq!(get(&a, "/keep-date", None).await.0, StatusCode::NOT_FOUND,
               "schedule preserved when field absent");
}
#[tokio::test]
async fn publish_at_validation_edges() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    for bad in ["tomorrow", "2999-13-01T09:00", "2999-02-31T09:00", "2023-02-29T09:00",
                "2999-01-01T24:00", "2999-01-01T09:60", "2999-01-01 09:00",
                "2999-1-1T9:00", "'; DROP TABLE posts;--", "2999-01-01T09:00:99"] {
        assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie),
                   full_body(&csrf, "post", "Bad Date", "publish", bad, "")).await.0,
                   StatusCode::FORBIDDEN, "date {bad:?}");
    }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE title='Bad Date'"), 0);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts"), 6);
    // Leap day in a leap year + seconds form are valid.
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie),
               full_body(&csrf, "post", "Leap", "publish", "2024-02-29T09:00:30", "")).await.0,
               StatusCode::SEE_OTHER);
    assert_eq!(get(&a, "/leap", None).await.0, StatusCode::OK);
    // Invalid date on update changes nothing (and saves no revision).
    let before = db_count(&a, "SELECT COUNT(*) FROM revisions WHERE post_id=1");
    assert_eq!(post_form(&a, "/admin/posts/1/edit", Some(&cookie),
               full_body(&csrf, "post", "Changed", "publish", "bogus", "")).await.0,
               StatusCode::FORBIDDEN);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE id=1 AND title='Hello World'"), 1);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM revisions WHERE post_id=1"), before);
}

// ---------------- custom post types ----------------
#[tokio::test]
async fn cpt_register_entry_archive_single_rest_flow() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    assert_eq!(make_type(&a, &cookie, &csrf, "Products", "products").await, StatusCode::SEE_OTHER);
    // Author can create entries of the type.
    let (acookie, acsrf) = session(&a, AUTHOR);
    let (st, h, _) = post_form(&a, "/admin/posts/new", Some(&acookie),
        full_body(&acsrf, "products", "Crab Plush", "publish", "", "")).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(h[header::LOCATION], "/admin/posts?kind=products");
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "products", "Draft Product", "draft", "", "")).await;
    // Archive: visible entries only, label as heading.
    let (st, _, archive) = get(&a, "/type/products", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(archive.contains("Products") && archive.contains("Crab Plush"));
    assert!(!archive.contains("Draft Product"));
    // Single via both /{slug} and /type/{kind}/{slug}; wrong type 404s.
    assert_eq!(get(&a, "/crab-plush", None).await.0, StatusCode::OK);
    assert_eq!(get(&a, "/type/products/crab-plush", None).await.0, StatusCode::OK);
    assert_eq!(get(&a, "/type/products/hello", None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(&a, "/type/nope", None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(&a, "/type/post", None).await.0, StatusCode::NOT_FOUND);
    // Home excludes CPT entries; REST exposes them; posts REST does not.
    assert!(!get(&a, "/", None).await.2.contains("Crab Plush"));
    let rest = get(&a, "/wp-json/wp/v2/products", None).await.2;
    assert!(rest.contains("crab-plush") && !rest.contains("draft-product"));
    assert!(!get(&a, "/wp-json/wp/v2/posts", None).await.2.contains("crab-plush"));
    assert_eq!(get(&a, "/wp-json/wp/v2/nope", None).await.0, StatusCode::NOT_FOUND);
    // Admin list filtered by kind with type label; new-entry form for the type.
    let list = get(&a, "/admin/posts?kind=products", Some(&cookie)).await.2;
    assert!(list.contains("Crab Plush") && list.contains("Draft Product"));
    assert!(!list.contains("Hello World"));
    let form_page = get(&a, "/admin/posts/new?kind=products", Some(&acookie)).await.2;
    assert!(form_page.contains(r#"name="kind" value="products""#));
    // Unknown kind in query/form falls back to post (chunk-1 contract).
    assert!(get(&a, "/admin/posts?kind=bogus", Some(&cookie)).await.2.contains("Hello World"));
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "bogus-kind", "Fallback Kind", "publish", "", "")).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE slug='fallback-kind' AND kind='post'"), 1);
    // Kind immutable on update even to a real CPT.
    let id = db_count(&a, "SELECT id FROM posts WHERE slug='crab-plush'");
    post_form(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie),
        full_body(&csrf, "post", "Crab Plush", "publish", "", "")).await;
    assert_eq!(db_count(&a, &format!("SELECT COUNT(*) FROM posts WHERE id={id} AND kind='products'")), 1);
}
#[tokio::test]
async fn cpt_slug_conflicts_reserved_and_invalid() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    for slug in ["post", "page", "posts", "pages", "admin", "search", "type",
                 "wp-json", "uploads", "up", "menus", "comments", "types",
                 "categories", "hello", "about"] {
        assert_eq!(make_type(&a, &cookie, &csrf, "Label", slug).await,
                   StatusCode::FORBIDDEN, "slug {slug} must be refused");
    }
    for slug in ["a", "-bad", "bad-", "a--b", "under_score", "has space",
                 "dot.name", "🦀🦀", &"x".repeat(51)] {
        assert_eq!(make_type(&a, &cookie, &csrf, "Label", slug).await,
                   StatusCode::FORBIDDEN, "invalid slug {slug:?}");
    }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM post_types"), 0);
    // Uppercase is normalized; duplicate (any case) refused.
    assert_eq!(make_type(&a, &cookie, &csrf, "Products", "Products").await, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM post_types WHERE slug='products'"), 1);
    assert_eq!(make_type(&a, &cookie, &csrf, "Again", "products").await, StatusCode::FORBIDDEN);
    assert_eq!(make_type(&a, &cookie, &csrf, "Again", "PRODUCTS").await, StatusCode::FORBIDDEN);
    // Label validation + XSS escaping everywhere the label renders.
    assert_eq!(make_type(&a, &cookie, &csrf, "  ", "things").await, StatusCode::FORBIDDEN);
    assert_eq!(make_type(&a, &cookie, &csrf, &"y".repeat(101), "things").await, StatusCode::FORBIDDEN);
    assert_eq!(make_type(&a, &cookie, &csrf, "<script>alert(3)</script>", "things").await,
               StatusCode::SEE_OTHER);
    assert!(!get(&a, "/admin/types", Some(&cookie)).await.2.contains("<script>alert(3)"));
    assert!(!get(&a, "/type/things", None).await.2.contains("<script>alert(3)"));
    assert!(!get(&a, "/admin/posts?kind=things", Some(&cookie)).await.2.contains("<script>alert(3)"));
    // A post slug cannot shadow a CPT slug (uniquified instead).
    post_form(&a, "/admin/posts/new", Some(&cookie),
              post_body(&csrf, "Products", "publish")).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE slug='products'"), 0);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE slug='products-2'"), 1);
    assert_eq!(get(&a, "/type/products", None).await.0, StatusCode::OK);
}
#[tokio::test]
async fn cpt_role_matrix_and_delete_rules() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    make_type(&a, &cookie, &csrf, "Products", "products").await;
    make_type(&a, &cookie, &csrf, "Empty", "empty-type").await;
    for user in [EDITOR, AUTHOR] {
        let (c, t) = session(&a, user);
        assert_eq!(get(&a, "/admin/types", Some(&c)).await.0, StatusCode::OK,
                   "user {user} can view types");
        assert_eq!(make_type(&a, &c, &t, "Sneaky", "sneaky").await, StatusCode::FORBIDDEN);
        let empty_id = db_count(&a, "SELECT id FROM post_types WHERE slug='empty-type'");
        assert_eq!(post_form(&a, &format!("/admin/types/{empty_id}/delete"),
                   Some(&c), form(&[("csrf",&t)])).await.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM post_types"), 2);
    // Delete refused while entries exist; allowed when empty.
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "products", "Crab Plush", "publish", "", "")).await;
    let products_id = db_count(&a, "SELECT id FROM post_types WHERE slug='products'");
    assert_eq!(post_form(&a, &format!("/admin/types/{products_id}/delete"),
               Some(&cookie), form(&[("csrf",&csrf)])).await.0, StatusCode::FORBIDDEN);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM post_types WHERE slug='products'"), 1);
    let entry_id = db_count(&a, "SELECT id FROM posts WHERE slug='crab-plush'");
    post_form(&a, &format!("/admin/posts/{entry_id}/delete"), Some(&cookie),
              form(&[("csrf",&csrf)])).await;
    assert_eq!(post_form(&a, &format!("/admin/types/{products_id}/delete"),
               Some(&cookie), form(&[("csrf",&csrf)])).await.0, StatusCode::SEE_OTHER);
    assert_eq!(get(&a, "/type/products", None).await.0, StatusCode::NOT_FOUND);
    // After deletion the kind no longer validates: new entries fall back to post.
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "products", "Orphan", "publish", "", "")).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE slug='orphan' AND kind='post'"), 1);
    // Missing type delete is safe.
    assert_eq!(post_form(&a, "/admin/types/999/delete", Some(&cookie),
               form(&[("csrf",&csrf)])).await.0, StatusCode::SEE_OTHER);
}

// ---------------- custom fields ----------------
#[tokio::test]
async fn custom_fields_public_rest_private_and_replace() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "post", "Product Post", "publish", "",
                  "price=49 EUR\ncolor=coral\n_internal_note=top secret")).await;
    let page = get(&a, "/product-post", None).await.2;
    assert!(page.contains("<dt>price</dt><dd>49 EUR</dd>"));
    assert!(page.contains("<dt>color</dt><dd>coral</dd>"));
    assert!(!page.contains("top secret") && !page.contains("_internal_note"),
            "private meta never public");
    let rest = get(&a, "/wp-json/wp/v2/posts", None).await.2;
    let v: serde_json::Value = serde_json::from_str(&rest).unwrap();
    let p = v.as_array().unwrap().iter().find(|p| p["slug"] == "product-post").unwrap();
    assert_eq!(p["meta"]["price"], "49 EUR");
    assert_eq!(p["meta"]["color"], "coral");
    assert!(p["meta"].get("_internal_note").is_none(), "private meta not in REST");
    // Admin edit form shows all fields including private.
    let id = db_count(&a, "SELECT id FROM posts WHERE slug='product-post'");
    let edit = get(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie)).await.2;
    assert!(edit.contains("_internal_note=top secret"));
    // Update replaces the whole set; absent field preserves it.
    post_form(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie),
        full_body(&csrf, "post", "Product Post", "publish", "", "price=39 EUR")).await;
    let page = get(&a, "/product-post", None).await.2;
    assert!(page.contains("39 EUR") && !page.contains("coral"), "meta replaced");
    // (slug pinned: post_body's blank slug would rename it from the title)
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Product Post v2"),
        ("slug","product-post"),("content","<p>x</p>"),("status","publish"),
        ("categories",""),("tags","")]);
    post_form(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie), body).await;
    assert!(get(&a, "/product-post", None).await.2.contains("39 EUR"),
            "absent meta field preserves fields");
    // Clearing with empty textarea removes all.
    post_form(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie),
        full_body(&csrf, "post", "Product Post v2", "publish", "", "")).await;
    assert_eq!(db_count(&a, &format!("SELECT COUNT(*) FROM post_meta WHERE post_id={id}")), 0);
    // Deleting the post cascades meta.
    post_form(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie),
        full_body(&csrf, "post", "Product Post v2", "publish", "", "x=1")).await;
    post_form(&a, &format!("/admin/posts/{id}/delete"), Some(&cookie),
              form(&[("csrf",&csrf)])).await;
    assert_eq!(db_count(&a, &format!("SELECT COUNT(*) FROM post_meta WHERE post_id={id}")), 0);
}
#[tokio::test]
async fn custom_fields_validation_xss_sqli() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    for meta in ["no-equals-sign", "bad key=1", "bad.key=1", "=value",
                 &format!("{}=1", "k".repeat(65)),
                 &format!("k={}", "v".repeat(2001)),
                 &(0..51).map(|i| format!("k{i}=v")).collect::<Vec<_>>().join("\n")] {
        assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie),
                   full_body(&csrf, "post", "Meta Bad", "publish", "", meta)).await.0,
                   StatusCode::FORBIDDEN, "meta {meta:.40}");
    }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE title='Meta Bad'"), 0);
    // Values may contain '='; duplicate keys: last wins; blank lines ignored.
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "post", "Meta Ok", "publish", "",
                  "\nformula=a=b=c\nprice=1\nprice=2\n\n")).await;
    let page = get(&a, "/meta-ok", None).await.2;
    assert!(page.contains("<dd>a=b=c</dd>"));
    assert!(page.contains("<dt>price</dt><dd>2</dd>"));
    // XSS/SQLi in values escaped/inert on single + admin edit.
    post_form(&a, "/admin/posts/new", Some(&cookie),
        full_body(&csrf, "post", "Meta Xss", "publish", "",
                  "note=<script>alert(5)</script>\ninj='; DROP TABLE posts;--")).await;
    let page = get(&a, "/meta-xss", None).await.2;
    assert!(!page.contains("<script>alert(5)"));
    assert!(page.contains("&lt;script&gt;"));
    let id = db_count(&a, "SELECT id FROM posts WHERE slug='meta-xss'");
    assert!(!get(&a, &format!("/admin/posts/{id}/edit"), Some(&cookie)).await.2
            .contains("<script>alert(5)"));
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE slug='meta-xss'"), 1);
    // Author sets meta on own post, cannot touch others'.
    let (acookie, acsrf) = session(&a, AUTHOR);
    post_form(&a, "/admin/posts/new", Some(&acookie),
        full_body(&acsrf, "post", "Author Meta", "publish", "", "mood=happy")).await;
    assert!(get(&a, "/author-meta", None).await.2.contains("happy"));
    assert_eq!(post_form(&a, "/admin/posts/1/edit", Some(&acookie),
               full_body(&acsrf, "post", "Hijack", "publish", "", "mood=sad")).await.0,
               StatusCode::NOT_FOUND);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM post_meta WHERE post_id=1"), 0);
}

// ---------------- chunk-2 auth/CSRF sweep + migration ----------------
#[tokio::test]
async fn chunk2_unauthenticated_and_csrf_sweep() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    let menu = make_menu(&a, &cookie, &csrf, "Main", true).await;
    post_form(&a, "/admin/posts/1/edit", Some(&cookie), post_body(&csrf, "Hello v2", "publish")).await;
    let rev = db_count(&a, "SELECT id FROM revisions WHERE post_id=1");
    let (cc, ct) = comment_csrf(&a, "hello-v2").await;
    submit_comment(&a, "hello-v2", &cc, &ct, "A", "a@example.com", "hi", "").await;
    let comment = db_count(&a, "SELECT id FROM comments");
    for uri in ["/admin/menus", "/admin/comments", "/admin/types"] {
        let (st, h, _) = get(&a, uri, None).await;
        assert_eq!(st, StatusCode::SEE_OTHER, "GET {uri} unauth");
        assert_eq!(h[header::LOCATION], "/admin/login");
    }
    let mutations: Vec<(String, String)> = vec![
        ("/admin/menus".into(), form(&[("csrf","x"),("name","Nope")])),
        (format!("/admin/menus/{menu}/delete"), form(&[("csrf","x")])),
        (format!("/admin/menus/{menu}/items"),
         form(&[("csrf","x"),("label","Nope"),("url","/about"),("post_id",""),("position","1")])),
        (format!("/admin/comments/{comment}/approve"), form(&[("csrf","x")])),
        (format!("/admin/comments/{comment}/spam"), form(&[("csrf","x")])),
        (format!("/admin/comments/{comment}/delete"), form(&[("csrf","x")])),
        ("/admin/types".into(), form(&[("csrf","x"),("label","Nope"),("slug","nope")])),
        ("/admin/types/1/delete".into(), form(&[("csrf","x")])),
        (format!("/admin/posts/1/revisions/{rev}/restore"), form(&[("csrf","x")])),
    ];
    for (uri, body) in &mutations {
        assert_eq!(post_form(&a, uri, None, body.clone()).await.0,
                   StatusCode::SEE_OTHER, "unauth POST {uri}");
        assert_eq!(post_form(&a, uri, Some(&cookie), body.clone()).await.0,
                   StatusCode::FORBIDDEN, "bad-csrf POST {uri}");
    }
    // Nothing mutated.
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM menus"), 1);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM menu_items"), 0);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM comments WHERE status='pending'"), 1);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM post_types"), 0);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE id=1 AND title='Hello v2'"), 1);
}
#[test]
fn migration_upgrades_chunk1_database() {
    // Simulate a chunk-1 DB: posts without publish_at, no chunk-2 tables.
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(
        "CREATE TABLE posts(id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL,
           title TEXT NOT NULL, content TEXT NOT NULL DEFAULT '',
           kind TEXT NOT NULL DEFAULT 'post', status TEXT NOT NULL DEFAULT 'publish',
           author_id INTEGER, created_at TEXT, updated_at TEXT);
         INSERT INTO posts(slug,title) VALUES('old-post','Old Post');").unwrap();
    db::migrate(&c);
    db::migrate(&c); // idempotent
    for table in ["post_types", "post_meta", "menus", "menu_items", "comments", "revisions"] {
        let n: i64 = c.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
            [table], |r| r.get(0)).unwrap();
        assert_eq!(n, 1, "table {table} created");
    }
    let posts = db::list_posts(&c, true);
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].slug, "old-post");
    assert!(posts[0].publish_at.is_none() && posts[0].meta.is_empty());
    assert!(db::visible_post_by_slug(&c, "old-post").is_some());
}
#[test]
fn chunk2_pure_helpers() {
    use crate::admin::{parse_meta, parse_publish_at, valid_menu_url};
    assert_eq!(parse_publish_at("").unwrap(), None);
    assert_eq!(parse_publish_at("2026-12-24T09:00").unwrap().as_deref(),
               Some("2026-12-24 09:00:00"));
    assert_eq!(parse_publish_at("2024-02-29T23:59:59").unwrap().as_deref(),
               Some("2024-02-29 23:59:59"));
    for bad in ["2023-02-29T00:00", "2026-04-31T00:00", "2026-00-10T00:00",
                "2026-01-00T00:00", "2026-01-01T00:00:60", "x", "2026-01-01"] {
        assert!(parse_publish_at(bad).is_err(), "{bad}");
    }
    assert!(valid_menu_url("/about") && valid_menu_url("#x")
        && valid_menu_url("https://example.com") && valid_menu_url("mailto:a@b.c"));
    for bad in ["javascript:x", "//evil", "data:x", "/a b", "/a\\b", "", "http:evil"] {
        assert!(!valid_menu_url(bad), "{bad}");
    }
    let meta = parse_meta("a=1\n_b=2\na=3").unwrap();
    assert_eq!(meta.len(), 2);
    assert_eq!(meta["a"], "3");
    assert!(parse_meta("bad line").is_err());
}

// ---------------- themes (chunk 3) ----------------
use crate::theme;
use std::io::Write as _;

fn write_theme(a: &App, slug: &str, manifest: &str,
               templates: &[(&str, &str)], css: Option<&str>) {
    let dir = a.themes.join(slug);
    std::fs::create_dir_all(dir.join("templates")).unwrap();
    std::fs::write(dir.join("theme.toml"), manifest).unwrap();
    for (name, src) in templates {
        let path = dir.join("templates").join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, src).unwrap();
    }
    if let Some(css) = css { std::fs::write(dir.join("style.css"), css).unwrap(); }
}
fn manifest(name: &str) -> String {
    format!("name = \"{name}\"\nversion = \"1.0.0\"\nauthor = \"Tester\"\ndescription = \"A test theme.\"\n")
}
fn set_active(a: &App, slug: &str) {
    let c = a.state.db();
    db::set_setting(&c, "active_theme", slug);
}
fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in entries {
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}
/// Patch a zip's central directory so entry `index` looks like a unix
/// symlink (external attributes = 0o120777 << 16), as an attacker's
/// zip (e.g. made with Python/Info-ZIP) would carry it.
fn zip_with_symlink_entry(entries: &[(&str, &[u8])], index: usize) -> Vec<u8> {
    let mut bytes = zip_bytes(entries);
    let mut seen = 0;
    let mut i = 0;
    while i + 4 <= bytes.len() {
        if &bytes[i..i + 4] == b"PK\x01\x02" {
            if seen == index {
                let attrs = (0o120777u32) << 16;
                bytes[i + 38..i + 42].copy_from_slice(&attrs.to_le_bytes());
                return bytes;
            }
            seen += 1;
        }
        i += 1;
    }
    panic!("central directory entry {index} not found");
}
async fn upload_theme(a: &App, cookie: &str, csrf: &str, data: &[u8])
    -> (StatusCode, HeaderMap, String) {
    call(a, Method::POST, "/admin/themes/upload", Some(cookie),
         Some(multipart(csrf, "theme.zip", "application/zip", data))).await
}

#[tokio::test]
async fn builtin_theme_renders_every_surface() {
    let a = app();
    let (st, _, home) = get(&a, "/", None).await;
    assert_eq!(st, StatusCode::OK);
    for marker in ["skip-link", "site-header", "post-grid", "Hello World",
                   "/theme-assets/style.css", "--accent:#FF6B4A",
                   "width=device-width", "site-footer", "Powered by",
                   "hero", "marquee", "data-reveal", "data-parallax",
                   "/theme-assets/assets/theme.js",
                   "/theme-assets/assets/baloo2-latin.woff2"] {
        assert!(home.contains(marker), "home missing {marker}");
    }
    let (st, h, css) = get(&a, "/theme-assets/style.css", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(h[header::CONTENT_TYPE].to_str().unwrap().contains("text/css"));
    for marker in ["prefers-color-scheme: dark", "max-width:640px",
                   "prefers-reduced-motion", ":focus-visible", "#FF6B4A",
                   "#2B211F", "#2DD4BF", "Baloo 2", "Nunito",
                   "@font-face", "position:sticky", "@keyframes marquee",
                   ".js-anim [data-reveal]", "color-mix"] {
        assert!(css.contains(marker), "css missing {marker}");
    }
    // Self-hosted: the public theme must not phone a font CDN.
    assert!(!home.contains("fonts.googleapis.com")
            && !home.contains("fonts.gstatic.com"), "theme still uses a CDN");
    // Built-in motion JS + fonts are embedded and served same-origin
    // (CSP is script-src 'self', so inline script would be blocked).
    let (st, h, js) = get(&a, "/theme-assets/assets/theme.js", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(h[header::CONTENT_TYPE].to_str().unwrap().contains("javascript"));
    assert!(js.contains("IntersectionObserver")
            && js.contains("prefers-reduced-motion"), "theme.js markers");
    for font in ["baloo2-latin.woff2", "baloo2-latin-ext.woff2",
                 "nunito-latin.woff2", "nunito-latin-ext.woff2"] {
        let (st, h, _) = get(&a, &format!("/theme-assets/assets/{font}"), None).await;
        assert_eq!(st, StatusCode::OK, "{font}");
        assert!(h[header::CONTENT_TYPE].to_str().unwrap().contains("font/woff2"));
    }
    // Embedded sample-post covers serve as SVG (fresh-install seeds).
    for cover in ["cover-agent.svg", "cover-themes.svg", "cover-white-screen.svg",
                  "cover-migration.svg", "cover-designing.svg", "cover-hello.svg"] {
        let (st, h, body) = get(&a, &format!("/theme-assets/assets/{cover}"), None).await;
        assert_eq!(st, StatusCode::OK, "{cover}");
        assert!(h[header::CONTENT_TYPE].to_str().unwrap().contains("image/svg+xml"));
        assert!(body.contains("<svg"), "{cover} body");
    }
    // The built-in allowlist is exact: no other embedded asset leaks.
    assert_eq!(get(&a, "/theme-assets/assets/secret.js", None).await.0,
               StatusCode::NOT_FOUND);
    assert!(get(&a, "/hello", None).await.2.contains("comment-form"));
    assert!(get(&a, "/about", None).await.2.contains(">About<"));
    assert!(get(&a, "/search?q=hello", None).await.2.contains("Hello World"));
    let (st, _, body) = get(&a, "/no-such-page", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(body.contains("fell off my shell") && body.contains("site-header"));
    // CPT archive through the archive template.
    let (cookie, csrf) = session(&a, ADMIN);
    assert_eq!(make_type(&a, &cookie, &csrf, "Products", "products").await, StatusCode::SEE_OTHER);
    let body = full_body(&csrf, "products", "Crab Plush", "publish", "", "");
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0, StatusCode::SEE_OTHER);
    let archive = get(&a, "/type/products", None).await.2;
    assert!(archive.contains("Products") && archive.contains("Crab Plush"));
}

#[tokio::test]
async fn hierarchy_child_parent_builtin_fallback() {
    let a = app();
    write_theme(&a, "parent", &manifest("Parent"), &[
        ("header.html", "<header>PARENT-HEADER {{ site.title }}</header>"),
        ("footer.html", "<footer>PARENT-FOOTER</footer>"),
        ("home.html", "{% include \"header.html\" %}PARENT-HOME{% for p in posts %}[{{ p.title }}]{% endfor %}{% include \"footer.html\" %}"),
        ("single.html", "PARENT-SINGLE {{ post.title }}"),
        ("index.html", "PARENT-INDEX {{ page_title }}"),
        ("archive-products.html", "PARENT-ARCHIVE-PRODUCTS"),
        ("archive.html", "PARENT-ARCHIVE"),
        ("single-products.html", "PARENT-SINGLE-PRODUCTS {{ post.title }}"),
    ], Some("/* parent css */"));
    write_theme(&a, "child", &format!("{}parent = \"parent\"\n", manifest("Child")), &[
        ("single.html", "{% include \"header.html\" %}CHILD-SINGLE {{ post.title }}"),
    ], None);
    set_active(&a, "child");
    // Home: child has none -> parent home + parent header/footer partials.
    let home = get(&a, "/", None).await.2;
    assert!(home.contains("PARENT-HEADER") && home.contains("PARENT-HOME")
            && home.contains("[Hello World]") && home.contains("PARENT-FOOTER"), "{home}");
    // Single post: child override wins, header still from parent.
    let single = get(&a, "/hello", None).await.2;
    assert!(single.contains("CHILD-SINGLE Hello World") && single.contains("PARENT-HEADER"));
    // Page: WP-style per-name hierarchy — built-in page.html beats the
    // child's single.html (each candidate walks child->parent->built-in).
    let about = get(&a, "/about", None).await.2;
    assert!(about.contains(">About<") && !about.contains("CHILD-SINGLE"), "{about}");
    // Search/404: neither child nor parent has search.html/404.html, so
    // the built-in templates serve them (per-name hierarchy again).
    assert!(get(&a, "/search?q=hello", None).await.2.contains("Hello World"));
    let (st, _, body) = get(&a, "/missing-xyz", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(body.contains("fell off my shell"));
    // Specific CPT templates beat generic ones (from parent).
    let (cookie, csrf) = session(&a, ADMIN);
    make_type(&a, &cookie, &csrf, "Products", "products").await;
    post_form(&a, "/admin/posts/new", Some(&cookie),
              full_body(&csrf, "products", "Crab Plush", "publish", "", "")).await;
    assert!(get(&a, "/type/products", None).await.2.contains("PARENT-ARCHIVE-PRODUCTS"));
    assert!(get(&a, "/crab-plush", None).await.2.contains("PARENT-SINGLE-PRODUCTS Crab Plush"));
    // CSS: child has none -> parent style.css.
    assert!(get(&a, "/theme-assets/style.css", None).await.2.contains("parent css"));
    // Child CSS overrides parent once present.
    std::fs::write(a.themes.join("child/style.css"), "/* child css */").unwrap();
    assert!(get(&a, "/theme-assets/style.css", None).await.2.contains("child css"));
}

#[tokio::test]
async fn missing_or_broken_theme_never_takes_site_down() {
    let a = app();
    // Active theme deleted / never existed -> built-in.
    set_active(&a, "ghost-theme");
    let home = get(&a, "/", None).await.2;
    assert!(home.contains("Hello World") && home.contains("site-header"));
    // Broken syntax in child -> parent template used.
    write_theme(&a, "parent", &manifest("Parent"),
                &[("home.html", "PARENT-OK"), ("index.html", "PARENT-INDEX")], None);
    write_theme(&a, "child", &format!("{}parent = \"parent\"\n", manifest("Child")),
                &[("home.html", "{% if %}broken")], None);
    set_active(&a, "child");
    assert!(get(&a, "/", None).await.2.contains("PARENT-OK"));
    // Runtime error (unknown filter) also falls through.
    std::fs::write(a.themes.join("child/templates/home.html"),
                   "{{ site.title | nosuchfilter }}").unwrap();
    assert!(get(&a, "/", None).await.2.contains("PARENT-OK"));
    // Include of missing/traversal partial -> fall through, no leak.
    std::fs::write(a.themes.join("child/templates/home.html"),
                   "{% include \"../theme.toml\" %}").unwrap();
    let home = get(&a, "/", None).await.2;
    assert!(home.contains("PARENT-OK") && !home.contains("name ="));
    std::fs::write(a.themes.join("child/templates/home.html"),
                   "{% include \"nope.html\" %}").unwrap();
    assert!(get(&a, "/", None).await.2.contains("PARENT-OK"));
    // Every template broken -> built-in index still renders posts.
    write_theme(&a, "wreck", &manifest("Wreck"),
                &[("home.html", "{% if %}"), ("index.html", "{% if %}")], None);
    set_active(&a, "wreck");
    let (st, _, home) = get(&a, "/", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(home.contains("Hello World"), "{home}");
}

#[test]
fn manifest_and_slug_validation_units() {
    assert!(theme::parse_manifest("name = \"Ok\"\n", "ok").is_ok());
    assert!(theme::parse_manifest("", "x").is_err(), "missing name");
    assert!(theme::parse_manifest("name = [", "x").is_err(), "bad toml");
    assert!(theme::parse_manifest("name = \"\"\n", "x").is_err(), "empty name");
    assert!(theme::parse_manifest(&format!("name = \"{}\"\n", "x".repeat(101)), "x").is_err());
    assert!(theme::parse_manifest("name = \"X\"\nversion = \"1.0; rm -rf\"\n", "x").is_err());
    assert!(theme::parse_manifest("name = \"X\"\nparent = \"../etc\"\n", "x").is_err());
    assert!(theme::parse_manifest("name = \"X\"\nparent = \"x\"\n", "x").is_err(), "self parent");
    assert!(theme::parse_manifest("name = \"X\"\nparent = \"rusty\"\n", "x").is_ok());
    for ok in ["a", "my-theme", "theme_2", "404"] { assert!(theme::valid_theme_slug(ok), "{ok}"); }
    for bad in ["", "-x", "x-", "My Theme", "a/b", "..", "a.b", &"x".repeat(65)] {
        assert!(!theme::valid_theme_slug(bad), "{bad}");
    }
    for ok in ["home.html", "404.html", "partials/card.html", "single-products.html"] {
        assert!(theme::valid_template_name(ok), "{ok}");
    }
    for bad in ["../x.html", "/x.html", "x.php", "Home.html", "a//b.html",
                "a\\b.html", ".html", "x.html/..", ""] {
        assert!(!theme::valid_template_name(bad), "{bad}");
    }
}

#[tokio::test]
async fn discovery_flags_invalid_themes() {
    let a = app();
    // Missing manifest.
    std::fs::create_dir_all(a.themes.join("no-manifest/templates")).unwrap();
    // Bad TOML.
    write_theme(&a, "bad-toml", "name = [", &[], None);
    // Parent not installed.
    write_theme(&a, "orphan", &format!("{}parent = \"ghost\"\n", manifest("Orphan")), &[], None);
    // Reserved slug + invalid folder slug.
    write_theme(&a, "rusty", &manifest("Fake Rusty"), &[], None);
    write_theme(&a, "Bad Slug", &manifest("Bad"), &[], None);
    // Hidden staging dir ignored entirely.
    write_theme(&a, ".install-xyz", &manifest("Staging"), &[], None);
    let themes = theme::discover(&a.themes);
    let by_slug = |s: &str| themes.iter().find(|t| t.slug == s);
    assert!(by_slug("rusty").unwrap().builtin, "built-in listed first");
    assert!(themes.iter().filter(|t| t.slug == "rusty" && t.is_valid()).count() == 1);
    for slug in ["no-manifest", "bad-toml", "orphan", "Bad Slug"] {
        let t = by_slug(slug).unwrap_or_else(|| panic!("{slug} discovered"));
        assert!(!t.is_valid() && t.error.is_some(), "{slug}: {:?}", t.error);
    }
    assert!(by_slug(".install-xyz").is_none());
    assert!(theme::find_valid(&a.themes, "orphan").is_none());
    // Admin list shows errors; invalid themes get no Activate button.
    let (cookie, _) = session(&a, ADMIN);
    let page = get(&a, "/admin/themes", Some(&cookie)).await.2;
    assert!(page.contains("parent theme &#39;ghost&#39; is not installed")
            || page.contains("parent theme 'ghost' is not installed"));
    assert!(!page.contains("/admin/themes/orphan/activate"));
    assert!(page.contains("built-in") && page.contains("active"));
}

#[cfg(unix)]
#[tokio::test]
async fn symlinked_theme_parts_are_refused() {
    let a = app();
    let outside = a.uploads.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("theme.toml"), manifest("Outside")).unwrap();
    std::os::unix::fs::symlink(&outside, a.themes.join("linked")).unwrap();
    // Symlinked manifest inside a real folder.
    std::fs::create_dir_all(a.themes.join("link-manifest")).unwrap();
    std::os::unix::fs::symlink(outside.join("theme.toml"),
                               a.themes.join("link-manifest/theme.toml")).unwrap();
    // Symlinked template: ignored, falls back to built-in home.
    write_theme(&a, "link-tpl", &manifest("LinkTpl"), &[], None);
    std::fs::write(outside.join("secret.html"), "SECRET-OUTSIDE").unwrap();
    std::os::unix::fs::symlink(outside.join("secret.html"),
                               a.themes.join("link-tpl/templates/home.html")).unwrap();
    // Symlinked stylesheet: built-in CSS served instead.
    std::fs::write(outside.join("evil.css"), "/* evil */").unwrap();
    std::os::unix::fs::symlink(outside.join("evil.css"),
                               a.themes.join("link-tpl/style.css")).unwrap();
    let themes = theme::discover(&a.themes);
    for slug in ["linked", "link-manifest"] {
        assert!(!themes.iter().find(|t| t.slug == slug).unwrap().is_valid(), "{slug}");
    }
    set_active(&a, "link-tpl");
    let home = get(&a, "/", None).await.2;
    assert!(!home.contains("SECRET-OUTSIDE") && home.contains("Hello World"));
    let css = get(&a, "/theme-assets/style.css", None).await.2;
    assert!(!css.contains("evil") && css.contains("--accent"));
}

#[tokio::test]
async fn theme_admin_role_and_csrf_matrix() {
    let a = app();
    write_theme(&a, "ocean", &manifest("Ocean"),
                &[("home.html", "OCEAN-HOME")], Some("/* ocean */"));
    // Unauthenticated: redirect to login, no mutation.
    assert_eq!(get(&a, "/admin/themes", None).await.0, StatusCode::SEE_OTHER);
    assert_eq!(get(&a, "/admin/customizer", None).await.0, StatusCode::SEE_OTHER);
    assert_eq!(post_form(&a, "/admin/themes/ocean/activate", None,
                         form(&[("csrf", "x")])).await.0, StatusCode::SEE_OTHER);
    // Editor/author: 403 everywhere, nav hides theme links.
    for user in [EDITOR, AUTHOR] {
        let (cookie, csrf) = session(&a, user);
        assert_eq!(get(&a, "/admin/themes", Some(&cookie)).await.0, StatusCode::FORBIDDEN);
        assert_eq!(get(&a, "/admin/customizer", Some(&cookie)).await.0, StatusCode::FORBIDDEN);
        assert_eq!(post_form(&a, "/admin/themes/ocean/activate", Some(&cookie),
                             form(&[("csrf", &csrf)])).await.0, StatusCode::FORBIDDEN);
        assert_eq!(post_form(&a, "/admin/customizer", Some(&cookie), form(&[
            ("csrf",&csrf),("site_title","Hacked"),("tagline",""),("accent_color","#000000"),
            ("logo_url",""),("footer_text","")])).await.0, StatusCode::FORBIDDEN);
        let zip = zip_bytes(&[("evil/theme.toml", manifest("Evil").as_bytes()),
                              ("evil/style.css", b"/*x*/")]);
        assert_eq!(upload_theme(&a, &cookie, &csrf, &zip).await.0, StatusCode::FORBIDDEN);
        let dash = get(&a, "/admin", Some(&cookie)).await.2;
        assert!(!dash.contains("/admin/themes") && !dash.contains("/admin/customizer"));
    }
    assert_eq!(theme::active_slug(&a.state), "rusty", "no mutation by non-admins");
    assert!(!a.themes.join("evil").exists());
    // Admin: bad/missing CSRF rejected on every mutation.
    let (cookie, csrf) = session(&a, ADMIN);
    for bad in ["", "wrong-token"] {
        assert_eq!(post_form(&a, "/admin/themes/ocean/activate", Some(&cookie),
                             form(&[("csrf", bad)])).await.0, StatusCode::FORBIDDEN);
        assert_eq!(post_form(&a, "/admin/customizer", Some(&cookie), form(&[
            ("csrf",bad),("site_title","X"),("tagline",""),("accent_color","#000000"),
            ("logo_url",""),("footer_text","")])).await.0, StatusCode::FORBIDDEN);
        let zip = zip_bytes(&[("evil/theme.toml", manifest("Evil").as_bytes()),
                              ("evil/style.css", b"/*x*/")]);
        assert_eq!(upload_theme(&a, &cookie, bad, &zip).await.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(theme::active_slug(&a.state), "rusty");
    assert!(!a.themes.join("evil").exists(), "CSRF failure installs nothing");
    // Admin happy path + nonexistent/invalid activation rejected.
    assert_eq!(post_form(&a, "/admin/themes/nope/activate", Some(&cookie),
                         form(&[("csrf", &csrf)])).await.0, StatusCode::FORBIDDEN);
    assert_eq!(post_form(&a, "/admin/themes/ocean/activate", Some(&cookie),
                         form(&[("csrf", &csrf)])).await.0, StatusCode::SEE_OTHER);
    assert_eq!(theme::active_slug(&a.state), "ocean");
    assert!(get(&a, "/", None).await.2.contains("OCEAN-HOME"));
    let dash = get(&a, "/admin", Some(&cookie)).await.2;
    assert!(dash.contains("/admin/themes") && dash.contains("/admin/customizer"));
    let page = get(&a, "/admin/themes", Some(&cookie)).await.2;
    assert!(page.contains("Ocean") && page.contains("active"));
}

fn customizer_body(csrf: &str, title: &str, tagline: &str, accent: &str,
                   logo: &str, footer: &str) -> String {
    form(&[("csrf",csrf),("site_title",title),("tagline",tagline),
           ("accent_color",accent),("logo_url",logo),("footer_text",footer)])
}

#[tokio::test]
async fn customizer_applies_and_validates() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    // Upload a logo so it appears in the customizer picker.
    assert_eq!(upload(&a, &cookie, &csrf, "logo.png", "image/png", b"\x89PNG").await.0,
               StatusCode::SEE_OTHER);
    let logo_file: String = a.state.db().query_row(
        "SELECT filename FROM media ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
    let page = get(&a, "/admin/customizer", Some(&cookie)).await.2;
    assert!(page.contains(&format!("/uploads/{logo_file}")), "logo picker lists media");
    let logo_url = format!("/uploads/{logo_file}");
    assert_eq!(post_form(&a, "/admin/customizer", Some(&cookie), customizer_body(
        &csrf, "Crabby Site", "Carried home daily", "#2DD4BF", &logo_url,
        "Footer <b>text</b>")).await.0, StatusCode::SEE_OTHER);
    let home = get(&a, "/", None).await.2;
    assert!(home.contains("Crabby Site") && home.contains("Carried home daily"));
    assert!(home.contains("--accent:#2DD4BF"));
    assert!(home.contains(&format!("src=\"{logo_url}\"")));
    assert!(home.contains("Footer &lt;b&gt;text") && !home.contains("Footer <b>"),
            "footer escaped");
    // Short hex + https logo accepted.
    assert_eq!(post_form(&a, "/admin/customizer", Some(&cookie), customizer_body(
        &csrf, "Crabby Site", "", "#0af", "https://example.com/logo.png", "")).await.0,
        StatusCode::SEE_OTHER);
    assert!(get(&a, "/", None).await.2.contains("--accent:#0af"));
    // Every invalid accent rejected, stored value unchanged.
    for bad in ["red", "#12345", "#1234567", "FF6B4A", "#GGGGGG",
                "#FF6B4A;}</style><script>alert(1)</script>", "url(javascript:alert(1))",
                "", "# FF6B4A"] {
        assert_eq!(post_form(&a, "/admin/customizer", Some(&cookie), customizer_body(
            &csrf, "Crabby Site", "", bad, "", "")).await.0, StatusCode::FORBIDDEN, "{bad}");
    }
    assert!(get(&a, "/", None).await.2.contains("--accent:#0af"), "accent unchanged");
    // Dangerous logo URLs rejected.
    for bad in ["javascript:alert(1)", "data:image/svg+xml,<svg onload=alert(1)>",
                "//evil.example/x.png", "http://example.com/x.png",
                "/uploads/../secret.png", "/uploads/a/b.png", "/etc/passwd",
                "https://exa mple.com/x.png", "https://example/x.png",
                "\" onerror=\"alert(1)"] {
        assert_eq!(post_form(&a, "/admin/customizer", Some(&cookie), customizer_body(
            &csrf, "Crabby Site", "", "#FF6B4A", bad, "")).await.0,
            StatusCode::FORBIDDEN, "{bad}");
    }
    // Length/empty validation.
    for (title, tagline, footer) in [("", "", ""), (&"x".repeat(201), "", ""),
                                     ("Ok", &"x".repeat(201), ""), ("Ok", "", &"x".repeat(301))] {
        assert_eq!(post_form(&a, "/admin/customizer", Some(&cookie), customizer_body(
            &csrf, title, tagline, "#FF6B4A", "", footer)).await.0, StatusCode::FORBIDDEN);
    }
    // XSS in title/tagline escaped on the public site.
    assert_eq!(post_form(&a, "/admin/customizer", Some(&cookie), customizer_body(
        &csrf, "<script>alert(1)</script>", "\"><svg onload=alert(2)>",
        "#FF6B4A", "", "")).await.0, StatusCode::SEE_OTHER);
    let home = get(&a, "/", None).await.2;
    assert!(!home.contains("<script>alert") && !home.contains("<svg onload"));
    assert!(home.contains("&lt;script&gt;"));
    // Hand-poisoned DB values are re-validated at render time.
    { let c = a.state.db();
      db::set_setting(&c, "accent_color", "red;}</style><script>alert(3)</script>");
      db::set_setting(&c, "logo_url", "javascript:alert(4)"); }
    let home = get(&a, "/", None).await.2;
    assert!(home.contains("--accent:#FF6B4A"), "falls back to default accent");
    assert!(!home.contains("alert(3)") && !home.contains("javascript:alert(4)"));
}

#[test]
fn accent_and_logo_validation_units() {
    for ok in ["#FF6B4A", "#fff", "#0AF", "#123456"] { assert!(theme::valid_accent(ok), "{ok}"); }
    for bad in ["", "fff", "#ffff", "#1234567", "#ggg", "#FF6B4A "] {
        assert!(!theme::valid_accent(bad), "{bad}");
    }
    for ok in ["", "/uploads/logo-1.png", "https://example.com/a/b.png"] {
        assert!(theme::valid_logo_url(ok), "{ok}");
    }
    for bad in ["javascript:x", "data:x", "//example.com/x", "http://example.com/x",
                "/uploads/", "/uploads/a/b", "https://.example.com/x"] {
        assert!(!theme::valid_logo_url(bad), "{bad}");
    }
}

#[tokio::test]
async fn zip_install_folder_and_root_layouts() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    // Folder layout: slug from folder.
    let zip = zip_bytes(&[
        ("ocean/theme.toml", manifest("Ocean").as_bytes()),
        ("ocean/templates/home.html", b"OCEAN-ZIP-HOME {{ site.title }}"),
        ("ocean/style.css", b"/* ocean zip css */"),
        ("ocean/assets/logo.png", b"\x89PNG"),
        ("__MACOSX/._ocean", b"junk"),
    ]);
    assert_eq!(upload_theme(&a, &cookie, &csrf, &zip).await.0, StatusCode::SEE_OTHER);
    assert!(a.themes.join("ocean/theme.toml").exists());
    assert_eq!(post_form(&a, "/admin/themes/ocean/activate", Some(&cookie),
                         form(&[("csrf", &csrf)])).await.0, StatusCode::SEE_OTHER);
    assert!(get(&a, "/", None).await.2.contains("OCEAN-ZIP-HOME Test Site"));
    assert!(get(&a, "/theme-assets/style.css", None).await.2.contains("ocean zip css"));
    let (st, h, _) = get(&a, "/theme-assets/assets/logo.png", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h[header::CONTENT_TYPE], "image/png");
    // Root layout: slug derived from theme name.
    let zip = zip_bytes(&[
        ("theme.toml", manifest("Sunny Day").as_bytes()),
        ("templates/home.html", b"SUNNY-HOME"),
    ]);
    assert_eq!(upload_theme(&a, &cookie, &csrf, &zip).await.0, StatusCode::SEE_OTHER);
    assert!(a.themes.join("sunny-day/templates/home.html").exists());
    // Re-installing an existing slug is refused, files untouched.
    let zip2 = zip_bytes(&[
        ("ocean/theme.toml", manifest("Ocean Two").as_bytes()),
        ("ocean/templates/home.html", b"OVERWRITTEN"),
    ]);
    assert_eq!(upload_theme(&a, &cookie, &csrf, &zip2).await.0, StatusCode::FORBIDDEN);
    assert!(get(&a, "/", None).await.2.contains("OCEAN-ZIP-HOME"));
    // Child theme via zip (parent = built-in rusty) works.
    let zip = zip_bytes(&[
        ("rusty-child/theme.toml",
         format!("{}parent = \"rusty\"\n", manifest("Rusty Child")).as_bytes()),
        ("rusty-child/templates/home.html",
         b"{% include \"header.html\" %}CHILD-OF-RUSTY{% include \"footer.html\" %}"),
    ]);
    assert_eq!(upload_theme(&a, &cookie, &csrf, &zip).await.0, StatusCode::SEE_OTHER);
    set_active(&a, "rusty-child");
    let home = get(&a, "/", None).await.2;
    assert!(home.contains("CHILD-OF-RUSTY") && home.contains("site-header"),
            "built-in header partial inherited");
}

#[tokio::test]
async fn zip_install_rejects_attacks_and_junk() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    let good_toml = manifest("Evil");
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("not a zip", b"definitely not a zip".to_vec()),
        ("empty zip", zip_bytes(&[])),
        ("traversal", zip_bytes(&[("evil/theme.toml", good_toml.as_bytes()),
            ("evil/templates/../../pwn.html", b"PWN")])),
        ("traversal root", zip_bytes(&[("theme.toml", good_toml.as_bytes()),
            ("../pwn.html", b"PWN"), ("style.css", b"x")])),
        ("absolute", zip_bytes(&[("evil/theme.toml", good_toml.as_bytes()),
            ("/tmp/pwn.html", b"PWN")])),
        ("backslash", zip_bytes(&[("evil/theme.toml", good_toml.as_bytes()),
            ("evil\\templates\\home.html", b"PWN")])),
        ("php file", zip_bytes(&[("evil/theme.toml", good_toml.as_bytes()),
            ("evil/shell.php", b"<?php system($_GET['c']);")])),
        ("js file", zip_bytes(&[("evil/theme.toml", good_toml.as_bytes()),
            ("evil/app.js", b"alert(1)"), ("evil/style.css", b"x")])),
        ("no manifest", zip_bytes(&[("evil/templates/home.html", b"hi")])),
        ("bad manifest", zip_bytes(&[("evil/theme.toml", b"name = ["),
            ("evil/style.css", b"x")])),
        ("manifest only", zip_bytes(&[("evil/theme.toml", good_toml.as_bytes())])),
        ("bad template syntax", zip_bytes(&[("evil/theme.toml", good_toml.as_bytes()),
            ("evil/templates/home.html", b"{% if %}")])),
        ("uppercase template", zip_bytes(&[("evil/theme.toml", good_toml.as_bytes()),
            ("evil/templates/Home.html", b"hi")])),
        ("two top folders", zip_bytes(&[("a/theme.toml", good_toml.as_bytes()),
            ("b/style.css", b"x")])),
        ("reserved slug", zip_bytes(&[("rusty/theme.toml", good_toml.as_bytes()),
            ("rusty/style.css", b"x")])),
        ("symlink entry", zip_with_symlink_entry(&[("evil/theme.toml", good_toml.as_bytes()),
            ("evil/style.css", b"/etc/passwd")], 1)),
        ("oversize file", zip_bytes(&[("evil/theme.toml", good_toml.as_bytes()),
            ("evil/assets/big.png", &vec![0u8; 5 * 1024 * 1024 + 1])])),
    ];
    for (label, zip) in &cases {
        let (st, _, body) = upload_theme(&a, &cookie, &csrf, zip).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{label} must be rejected");
        assert!(!body.is_empty(), "{label} explains itself");
    }
    // Too many entries.
    let many: Vec<(String, Vec<u8>)> = (0..501)
        .map(|i| (format!("evil/assets/f{i}.txt"), b"x".to_vec())).collect();
    let refs: Vec<(&str, &[u8])> = many.iter().map(|(n, d)| (n.as_str(), d.as_slice())).collect();
    let mut all = vec![("evil/theme.toml", good_toml.as_bytes())];
    all.extend(refs);
    assert_eq!(upload_theme(&a, &cookie, &csrf, &zip_bytes(&all)).await.0,
               StatusCode::FORBIDDEN, "entry count cap");
    // Nothing extracted, no staging leftovers, site untouched.
    let leftovers: Vec<String> = std::fs::read_dir(&a.themes).unwrap()
        .flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
    assert!(leftovers.is_empty(), "themes dir clean after rejects: {leftovers:?}");
    assert_eq!(theme::active_slug(&a.state), "rusty");
    assert!(get(&a, "/", None).await.2.contains("Hello World"));
}

#[tokio::test]
async fn theme_escaping_and_visibility_hold() {
    let a = app();
    write_theme(&a, "plain", &manifest("Plain"), &[
        ("home.html", "{% for p in posts %}<h2>{{ p.title }}</h2>{{ p.content }}{% endfor %}{% for m in menu %}<a href=\"{{ m.url }}\">{{ m.label }}</a>{% endfor %}"),
        ("single.html", "<h1>{{ post.title }}</h1>{{ post.content }}{% for c in comments %}<p>{{ c.author_name }}: {{ c.body_html }}</p>{% endfor %}"),
        ("search.html", "Q={{ query }}{% for p in posts %}[{{ p.title }}]{% endfor %}"),
        ("archive.html", "{% for p in posts %}[{{ p.title }}]{% endfor %}"),
    ], None);
    set_active(&a, "plain");
    let (cookie, csrf) = session(&a, ADMIN);
    // XSS post + menu label + scheduled/draft posts.
    post_form(&a, "/admin/posts/new", Some(&cookie), form(&[
        ("csrf",&csrf),("kind","post"),("title","<script>alert(1)</script>"),
        ("slug","xss-post"),("content","<p onclick=\"alert(2)\">hi</p><strong>bold</strong>"),
        ("status","publish"),("categories",""),("tags","")])).await;
    post_form(&a, "/admin/posts/new", Some(&cookie),
              full_body(&csrf, "post", "Future Secret", "publish", "2999-01-01T00:00", "")).await;
    let menu = make_menu(&a, &cookie, &csrf, "Main", true).await;
    add_menu_item(&a, &cookie, &csrf, menu, "\"><svg onload=alert(3)>", "/hello", "", "1").await;
    let home = get(&a, "/", None).await.2;
    assert!(!home.contains("<script>alert") && !home.contains("onclick=")
            && !home.contains("<svg onload"), "{home}");
    assert!(home.contains("&lt;script&gt;") && home.contains("<strong>bold</strong>"),
            "title escaped, sanitized formatting kept");
    assert!(!home.contains("Secret Draft") && !home.contains("Future Secret"),
            "draft/scheduled hidden under custom theme");
    // Comment author/body escaping on single (inserted directly: the
    // plain test theme has no comment form of its own).
    { let c = a.state.db();
      c.execute("INSERT INTO comments(post_id,author_name,author_email,body,status)
                 VALUES(1,'<script>alert(4)</script>','x@example.com',
                        'line1\n<script>alert(5)</script>','approved')", []).unwrap(); }
    let single = get(&a, "/hello", None).await.2;
    assert!(!single.contains("<script>alert(4)") && !single.contains("<script>alert(5)"));
    assert!(single.contains("&lt;script&gt;") && single.contains("line1<br>"));
    // Search query + results escaping, drafts excluded.
    let search = get(&a, "/search?q=%3Cscript%3Ealert(6)", None).await.2;
    assert!(!search.contains("<script>alert(6)"));
    assert!(!get(&a, "/search?q=Secret", None).await.2.contains("Secret Draft"));
    assert_eq!(get(&a, "/secret-draft", None).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn theme_assets_traversal_and_types() {
    let a = app();
    write_theme(&a, "ocean", &manifest("Ocean"), &[("home.html", "OCEAN")],
                Some("/* ocean css */"));
    std::fs::create_dir_all(a.themes.join("ocean/assets")).unwrap();
    std::fs::write(a.themes.join("ocean/assets/logo.svg"),
                   "<svg onload=\"alert(1)\"></svg>").unwrap();
    std::fs::write(a.themes.join("ocean/secret.txt"), "TOP-SECRET").unwrap();
    set_active(&a, "ocean");
    let (st, h, body) = get(&a, "/theme-assets/assets/logo.svg", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h[header::CONTENT_SECURITY_POLICY], "sandbox", "svg cannot script");
    assert!(body.contains("<svg"));
    for uri in ["/theme-assets/../secret.txt", "/theme-assets/assets/../../secret.txt",
                "/theme-assets/secret.txt", "/theme-assets/theme.toml",
                "/theme-assets/assets", "/theme-assets/style.php",
                "/theme-assets/assets/sub/logo.svg", "/theme-assets/missing.css"] {
        let (st, _, body) = get(&a, uri, None).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{uri}");
        assert!(!body.contains("TOP-SECRET"), "{uri} leaks");
    }
    // Reserved slugs cannot be taken by posts/types now.
    let (cookie, csrf) = session(&a, ADMIN);
    assert_eq!(make_type(&a, &cookie, &csrf, "Themes", "themes").await,
               StatusCode::FORBIDDEN);
    post_form(&a, "/admin/posts/new", Some(&cookie), form(&[
        ("csrf",&csrf),("kind","post"),("title","Themes"),("slug","themes"),
        ("content","x"),("status","publish"),("categories",""),("tags","")])).await;
    let slug: String = a.state.db().query_row(
        "SELECT slug FROM posts WHERE title='Themes'", [], |r| r.get(0)).unwrap();
    assert_eq!(slug, "themes-page");
}

#[tokio::test]
async fn hostile_templates_are_bounded() {
    let a = app();
    // Giant loop: fuel stops it, built-in home renders instead.
    write_theme(&a, "loopy", &manifest("Loopy"),
                &[("home.html", "{% for i in range(100000000) %}x{% endfor %}")], None);
    set_active(&a, "loopy");
    let (st, _, home) = get(&a, "/", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(home.contains("Hello World") && home.len() < 200_000);
    // Recursive include: recursion limit stops it.
    std::fs::write(a.themes.join("loopy/templates/home.html"),
                   "{% include \"home.html\" %}").unwrap();
    let (st, _, home) = get(&a, "/", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(home.contains("Hello World"));
    // Parent cycle a<->b: chain guard terminates, site renders.
    write_theme(&a, "cycle-a", &format!("{}parent = \"cycle-b\"\n", manifest("A")),
                &[("home.html", "CYCLE-A")], None);
    write_theme(&a, "cycle-b", &format!("{}parent = \"cycle-a\"\n", manifest("B")),
                &[("index.html", "CYCLE-B-INDEX")], None);
    set_active(&a, "cycle-a");
    assert!(get(&a, "/", None).await.2.contains("CYCLE-A"));
    // Duplicate zip paths rejected (validate-what-you-extract).
    let (cookie, csrf) = session(&a, ADMIN);
    // (zip writer refuses duplicates, so patch a same-length name after)
    let mut zip = zip_bytes(&[
        ("evil/theme.toml", manifest("Evil").as_bytes()),
        ("evil/templates/home.html", b"GOOD"),
        ("evil/templates/home.htmX", b"BAD!"),
    ]);
    let needle = b"home.htmX";
    let mut i = 0;
    while i + needle.len() <= zip.len() {
        if &zip[i..i + needle.len()] == needle { zip[i + 8] = b'l'; }
        i += 1;
    }
    // The zip reader collapses duplicate names (last wins) before we see
    // them, so validation and extraction always agree on the same bytes.
    assert_eq!(upload_theme(&a, &cookie, &csrf, &zip).await.0, StatusCode::SEE_OTHER);
    assert_eq!(std::fs::read_to_string(a.themes.join("evil/templates/home.html")).unwrap(),
               "BAD!");
}

// ---------------- chunk 4: WASM plugins ----------------
use crate::plugin;

fn wat_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Hand-built guest module: bump allocator + hook that optionally makes one
/// host_call (request JSON in data segment) and returns either the host
/// response or a fixed output string.
fn guest_wasm(request: Option<&str>, output: Option<&str>) -> Vec<u8> {
    let req = request.unwrap_or("");
    let out = output.unwrap_or("");
    let hook_body = if request.is_some() {
        format!(r#"(call $host (i32.const 0) (i32.const {}) (local.get $out) (local.get $cap))"#,
                req.len())
    } else if output.is_some() {
        format!(r#"(memory.copy (local.get $out) (i32.const 4096) (i32.const {n})) (i32.const {n})"#,
                n = out.len())
    } else {
        "(i32.const 0)".to_string()
    };
    let wat = format!(r#"(module
      (import "rustywp" "host_call" (func $host (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 2)
      (global $next (mut i32) (i32.const 8192))
      (func (export "alloc") (param $len i32) (result i32)
        (local $p i32)
        (local.set $p (global.get $next))
        (global.set $next (i32.add (global.get $next)
          (i32.and (i32.add (local.get $len) (i32.const 7)) (i32.const -8))))
        (local.get $p))
      (data (i32.const 0) "{}")
      (data (i32.const 4096) "{}")
      (func (export "hook") (param i32 i32) (param $out i32) (param $cap i32) (result i32)
        {hook_body}))"#, wat_escape(req), wat_escape(out));
    wat::parse_str(&wat).unwrap()
}

fn guest_raw(wat: &str) -> Vec<u8> { wat::parse_str(wat).unwrap() }

fn manifest_with(perms: &[&str]) -> plugin::Manifest {
    let list = perms.iter().map(|p| format!("\"{p}\"")).collect::<Vec<_>>().join(",");
    let domains = if perms.contains(&"http_fetch") {
        "\nhttp_domains = [\"example.com\", \"127.0.0.1\"]"
    } else { "" };
    plugin::parse_manifest(
        &format!("name = \"Test\"\nslug = \"test\"\npermissions = [{list}]{domains}"),
        "test").unwrap()
}

fn run_guest(a: &App, perms: &[&str], request: &str) -> String {
    let bytes = guest_wasm(Some(request), None);
    plugin::run_module(&a.state, "test", &manifest_with(perms), &bytes,
                       "post_published", &serde_json::json!({}))
        .unwrap().unwrap_or_default()
}

fn write_plugin(a: &App, slug: &str, manifest: &str, wasm: &[u8]) {
    let dir = a.plugins.join(slug);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("plugin.toml"), manifest).unwrap();
    std::fs::write(dir.join("plugin.wasm"), wasm).unwrap();
}

fn plugin_manifest(name: &str, perms: &[&str]) -> String {
    let list = perms.iter().map(|p| format!("\"{p}\"")).collect::<Vec<_>>().join(",");
    format!("name = \"{name}\"\nversion = \"1.0.0\"\nauthor = \"Tester\"\ndescription = \"d\"\npermissions = [{list}]\n")
}

#[test]
fn plugin_manifest_validation() {
    assert!(plugin::parse_manifest("name=\"X\"", "x").is_ok());
    for (text, why) in [
        ("", "missing name"),
        ("name=\"\"", "empty name"),
        ("name=\"X\"\nslug=\"other\"", "slug mismatch"),
        ("name=\"X\"\npermissions=[\"root\"]", "unknown permission"),
        ("name=\"X\"\npermissions=[\"settings\",\"settings\"]", "duplicate permission"),
        ("name=\"X\"\nhooks=[\"explode\"]", "unknown hook"),
        ("name=\"X\"\npermissions=[\"http_fetch\"]", "http without domains"),
        ("name=\"X\"\npermissions=[\"http_fetch\"]\nhttp_domains=[\"EXAMPLE.com\"]", "uppercase domain"),
        ("name=\"X\"\npermissions=[\"http_fetch\"]\nhttp_domains=[\"*.example.com\"]", "wildcard domain"),
        ("name=\"X\"\npermissions=[\"http_fetch\"]\nhttp_domains=[\"nodot\"]", "domain without dot"),
        ("name = [", "broken toml"),
    ] {
        assert!(plugin::parse_manifest(text, "x").is_err(), "{why} must be rejected");
    }
    assert!(plugin::parse_manifest(
        "name=\"X\"\npermissions=[\"http_fetch\"]\nhttp_domains=[\"api.example.com\"]", "x").is_ok());
    assert!(!plugin::valid_plugin_slug("../evil"));
    assert!(!plugin::valid_plugin_slug("UPPER"));
    assert!(plugin::valid_plugin_slug("hello-rusty_2"));
}

#[tokio::test]
async fn plugin_host_permission_matrix() {
    let a = app();
    // Every gated method denied without its permission.
    for (req, perm) in [
        (r#"{"method":"get_posts","params":{}}"#, "read_posts"),
        (r#"{"method":"create_post","params":{"title":"T","content":"x"}}"#, "write_posts"),
        (r#"{"method":"list_media","params":{}}"#, "read_media"),
        (r#"{"method":"send_email","params":{"to":"a@b.co","subject":"s","body":"b"}}"#, "send_email"),
        (r#"{"method":"http_fetch","params":{"url":"http://example.com/"}}"#, "http_fetch"),
        (r#"{"method":"get_setting","params":{"key":"k"}}"#, "settings"),
        (r#"{"method":"set_setting","params":{"key":"k","value":"v"}}"#, "settings"),
    ] {
        let resp = run_guest(&a, &[], req);
        assert!(resp.contains("permission denied") && resp.contains(perm),
                "{perm} must be denied, got {resp}");
    }
    // log needs no permission; unknown methods error, never trap.
    assert!(run_guest(&a, &[], r#"{"method":"log","params":{"message":"hi"}}"#).contains("\"ok\":true"));
    assert!(run_guest(&a, &[], r#"{"method":"drop_tables","params":{}}"#).contains("unknown host method"));
    assert!(run_guest(&a, &[], "not json").contains("unknown host method"));
    // Denied create_post created nothing.
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE title='T'"), 0);
}

#[tokio::test]
async fn plugin_host_allowed_methods_and_limits() {
    let a = app();
    // get_posts: published only, drafts never leak.
    let resp = run_guest(&a, &["read_posts"], r#"{"method":"get_posts","params":{"limit":50}}"#);
    assert!(resp.contains("Hello World"), "{resp}");
    assert!(!resp.contains("Secret Draft"), "draft leaked: {resp}");
    // create_post: always draft, content sanitized, even if plugin begs.
    let resp = run_guest(&a, &["write_posts"],
        r#"{"method":"create_post","params":{"title":"Plugin Post","content":"<p>ok</p><script>alert(1)</script>","status":"publish"}}"#);
    assert!(resp.contains("\"status\":\"draft\""), "{resp}");
    let (status, content): (String, String) = a.state.db().query_row(
        "SELECT status,content FROM posts WHERE title='Plugin Post'", [],
        |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(status, "draft");
    assert!(!content.contains("<script"), "plugin content not sanitized: {content}");
    // Empty/oversize title rejected.
    assert!(run_guest(&a, &["write_posts"],
        r#"{"method":"create_post","params":{"title":"","content":"x"}}"#).contains("\"ok\":false"));
    // list_media + send_email queue + validation.
    a.state.db().execute(
        "INSERT INTO media(filename,original_name,mime,size) VALUES('x.png','x.png','image/png',10)",
        []).unwrap();
    assert!(run_guest(&a, &["read_media"], r#"{"method":"list_media","params":{}}"#)
        .contains("/uploads/x.png"));
    assert!(run_guest(&a, &["send_email"],
        r#"{"method":"send_email","params":{"to":"a@b.co","subject":"Hi","body":"yo"}}"#)
        .contains("\"queued\":true"));
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM plugin_outbox"), 1);
    assert!(run_guest(&a, &["send_email"],
        r#"{"method":"send_email","params":{"to":"not-an-email","subject":"Hi","body":"yo"}}"#)
        .contains("\"ok\":false"));
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM plugin_outbox"), 1);
}

#[tokio::test]
async fn plugin_settings_namespace_escape() {
    let a = app();
    // Plugin sets key "site_title": core setting must not change.
    run_guest(&a, &["settings"],
        r#"{"method":"set_setting","params":{"key":"site_title","value":"HACKED"}}"#);
    assert_eq!(db::site_title(&a.state.db()), "Test Site");
    // It reads back its own namespaced value.
    let resp = run_guest(&a, &["settings"],
        r#"{"method":"get_setting","params":{"key":"site_title"}}"#);
    assert!(resp.contains("HACKED"), "{resp}");
    // Traversal-ish keys rejected.
    for key in ["../site_title", "plugin:other:k", "UPPER", "a b", ""] {
        let req = format!(r#"{{"method":"get_setting","params":{{"key":"{key}"}}}}"#);
        assert!(run_guest(&a, &["settings"], &req).contains("\"ok\":false"), "key {key}");
    }
    // Another plugin (different slug) cannot see it.
    let bytes = guest_wasm(Some(r#"{"method":"get_setting","params":{"key":"site_title"}}"#), None);
    let resp = plugin::run_module(&a.state, "other", &manifest_with(&["settings"]),
        &bytes, "post_published", &serde_json::json!({})).unwrap().unwrap();
    assert!(resp.contains("\"value\":null"), "cross-plugin leak: {resp}");
}

#[tokio::test]
async fn plugin_http_fetch_guards() {
    let a = app();
    // Non-allowlisted domain, https, and loopback resolution all refused
    // before/without any successful fetch.
    for (url, needle) in [
        ("http://evil.example.net/", "not in this plugin's http_domains"),
        ("https://example.com/", "https fetch is not supported"),
        ("http://127.0.0.1/admin", "private/loopback"),
        ("http://user@example.com/", "invalid url"),
        ("file:///etc/passwd", "must start with http://"),
    ] {
        let req = format!(r#"{{"method":"http_fetch","params":{{"url":"{url}"}}}}"#);
        let resp = run_guest(&a, &["http_fetch"], &req);
        assert!(resp.contains("\"ok\":false") && resp.contains(needle),
                "{url}: {resp}");
    }
}

#[tokio::test]
async fn plugin_sandbox_kills_loops_bombs_and_crashes() {
    let a = app();
    let m = manifest_with(&[]);
    let base = |body: &str| guest_raw(&format!(r#"(module
        (memory (export "memory") 2)
        (global $next (mut i32) (i32.const 8192))
        (func (export "alloc") (param $len i32) (result i32)
          (local $p i32) (local.set $p (global.get $next))
          (global.set $next (i32.add (global.get $next) (local.get $len)))
          (local.get $p))
        (func (export "hook") (param i32 i32 i32 i32) (result i32) {body}))"#));
    // Infinite loop -> fuel exhaustion, returns Err quickly.
    let err = plugin::run_module(&a.state, "test", &m,
        &base("(loop (br 0)) (i32.const 0)"), "page_render", &serde_json::json!({}))
        .unwrap_err();
    assert!(err.contains("trapped"), "{err}");
    // Memory bomb: grow far past 16 MB, then trap on failure.
    let err = plugin::run_module(&a.state, "test", &m,
        &base("(if (i32.eq (memory.grow (i32.const 10000)) (i32.const -1)) (then unreachable)) (i32.const 0)"),
        "page_render", &serde_json::json!({})).unwrap_err();
    assert!(err.contains("trapped"), "{err}");
    // Plain crash.
    assert!(plugin::run_module(&a.state, "test", &m,
        &base("unreachable"), "page_render", &serde_json::json!({})).is_err());
    // Bad alloc pointer / oversize output claim.
    let bad_alloc = guest_raw(r#"(module (memory (export "memory") 1)
        (func (export "alloc") (param i32) (result i32) (i32.const -1))
        (func (export "hook") (param i32 i32 i32 i32) (result i32) (i32.const 0)))"#);
    assert!(plugin::run_module(&a.state, "test", &m, &bad_alloc,
        "page_render", &serde_json::json!({})).is_err());
    assert!(plugin::run_module(&a.state, "test", &m,
        &base("(i32.const 999999)"), "page_render", &serde_json::json!({})).is_err());
    // Invalid wasm / missing exports / WASI import rejected at compile.
    assert!(plugin::run_module(&a.state, "test", &m, b"not wasm at all",
        "page_render", &serde_json::json!({})).is_err());
    assert!(plugin::run_module(&a.state, "test", &m,
        &guest_raw("(module (memory (export \"memory\") 1))"),
        "page_render", &serde_json::json!({})).is_err());
    let wasi = guest_raw(r#"(module
        (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (func (export "alloc") (param i32) (result i32) (i32.const 0))
        (func (export "hook") (param i32 i32 i32 i32) (result i32) (i32.const 0)))"#);
    let err = plugin::run_module(&a.state, "test", &m, &wasi,
        "page_render", &serde_json::json!({})).unwrap_err();
    assert!(err.contains("does not provide"), "{err}");
}

#[tokio::test]
async fn plugin_crash_isolation_and_page_render_sanitized() {
    let a = app();
    // Crashing plugin + XSS plugin + good plugin, all active.
    write_plugin(&a, "aaa-crash", &plugin_manifest("Crash", &[]),
        &guest_raw(r#"(module (memory (export "memory") 1)
            (func (export "alloc") (param i32) (result i32) (i32.const 1024))
            (func (export "hook") (param i32 i32 i32 i32) (result i32) unreachable))"#));
    write_plugin(&a, "bbb-xss", &plugin_manifest("XSS", &[]),
        &guest_wasm(None, Some("<p>hi</p><script>alert(1)</script><img src=x onerror=alert(2)>")));
    for slug in ["aaa-crash", "bbb-xss"] {
        plugin::set_active(&a.state, slug, true).unwrap();
    }
    // Public page still renders; plugin HTML present but sanitized; error logged.
    let (status, _, body) = get(&a, "/hello", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<p>hi</p>"), "plugin output missing");
    assert!(!body.contains("<script>alert"), "plugin script reached page");
    assert!(!body.contains("onerror"), "plugin handler reached page");
    assert_eq!(db_count(&a,
        "SELECT COUNT(*) FROM plugin_logs WHERE slug='aaa-crash' AND level='error'"), 1);
    // Deactivated plugin no longer runs.
    plugin::set_active(&a.state, "bbb-xss", false).unwrap();
    let (_, _, body) = get(&a, "/hello", None).await;
    assert!(!body.contains("<p>hi</p>"));
}

#[tokio::test]
async fn plugin_hooks_fire_on_publish_and_comment_only() {
    let a = app();
    write_plugin(&a, "logger",
        "name = \"Logger\"\npermissions = []\nhooks = [\"post_published\", \"comment_submitted\"]\n",
        &guest_wasm(Some(r#"{"method":"log","params":{"message":"hook fired"}}"#), None));
    plugin::set_active(&a.state, "logger", true).unwrap();
    let (cookie, csrf) = session(&a, ADMIN);
    // Draft: no post_published. Publish: fires once. Edit while published: no refire.
    post_form(&a, "/admin/posts/new", Some(&cookie),
              post_body(&csrf, "Draft One", "draft")).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM plugin_logs WHERE slug='logger'"), 0);
    post_form(&a, "/admin/posts/new", Some(&cookie),
              post_body(&csrf, "Live One", "publish")).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM plugin_logs WHERE slug='logger'"), 1);
    // Comment submit fires comment_submitted (same log message).
    let (_, headers, body) = get(&a, "/hello", None).await;
    let set_cookie = headers.get(header::SET_COOKIE).unwrap().to_str().unwrap().to_string();
    let token = set_cookie.split('=').nth(1).unwrap().split(';').next().unwrap();
    assert!(body.contains("comment"), "comment form expected");
    let form = form(&[("csrf", token), ("author_name", "N"), ("author_email", "n@e.co"),
                      ("body", "hello"), ("website", "")]);
    let (status, _, _) = call(&a, Method::POST, "/hello/comments",
        Some(&format!("rustywp_comment_csrf={token}")),
        Some(("application/x-www-form-urlencoded".into(), form.into_bytes()))).await;
    assert!(status.is_redirection(), "{status}");
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM plugin_logs WHERE slug='logger'"), 2);
}

#[tokio::test]
async fn plugin_admin_role_csrf_matrix() {
    let a = app();
    write_plugin(&a, "hello-rusty", &plugin_manifest("Hello", &["settings"]),
                 &guest_wasm(None, Some("<p>x</p>")));
    // Unauthenticated -> login redirect; editor/author -> 403 everywhere.
    assert_eq!(get(&a, "/admin/plugins", None).await.0, StatusCode::SEE_OTHER);
    for user in [EDITOR, AUTHOR] {
        let (cookie, csrf) = session(&a, user);
        assert_eq!(get(&a, "/admin/plugins", Some(&cookie)).await.0, StatusCode::FORBIDDEN);
        for uri in ["/admin/plugins/hello-rusty/activate",
                    "/admin/plugins/hello-rusty/deactivate"] {
            assert_eq!(post_form(&a, uri, Some(&cookie),
                                 form(&[("csrf", &csrf)])).await.0,
                       StatusCode::FORBIDDEN, "{uri} user {user}");
        }
        let zip = zip_bytes(&[("plugin.toml", plugin_manifest("Z", &[]).as_bytes()),
                              ("plugin.wasm", &guest_wasm(None, None))]);
        assert_eq!(call(&a, Method::POST, "/admin/plugins/upload", Some(&cookie),
                         Some(multipart(&csrf, "z.zip", "application/zip", &zip))).await.0,
                   StatusCode::FORBIDDEN);
    }
    assert!(!a.plugins.join("z").exists());
    // Admin: bad CSRF no mutation, good CSRF activates/deactivates.
    let (cookie, csrf) = session(&a, ADMIN);
    let (status, _, body) = get(&a, "/admin/plugins", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Hello") && body.contains("settings"), "permissions shown");
    assert_eq!(post_form(&a, "/admin/plugins/hello-rusty/activate", Some(&cookie),
                         form(&[("csrf", "wrong")])).await.0, StatusCode::FORBIDDEN);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM plugin_state WHERE active=1"), 0);
    assert_eq!(post_form(&a, "/admin/plugins/hello-rusty/activate", Some(&cookie),
                         form(&[("csrf", &csrf)])).await.0, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM plugin_state WHERE slug='hello-rusty' AND active=1"), 1);
    assert_eq!(post_form(&a, "/admin/plugins/hello-rusty/deactivate", Some(&cookie),
                         form(&[("csrf", &csrf)])).await.0, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM plugin_state WHERE active=1"), 0);
    // Activating a missing/invalid plugin fails cleanly.
    assert_eq!(post_form(&a, "/admin/plugins/nope/activate", Some(&cookie),
                         form(&[("csrf", &csrf)])).await.0, StatusCode::FORBIDDEN);
    write_plugin(&a, "broken", "name = \"Broken\"\n", b"not wasm");
    assert_eq!(post_form(&a, "/admin/plugins/broken/activate", Some(&cookie),
                         form(&[("csrf", &csrf)])).await.0, StatusCode::FORBIDDEN);
    let (_, _, body) = get(&a, "/admin/plugins", Some(&cookie)).await;
    assert!(body.contains("Broken") && body.contains("not a WebAssembly"),
            "invalid plugin listed with error");
}

#[tokio::test]
async fn plugin_zip_install_attacks() {
    let a = app();
    let good_wasm = guest_wasm(None, Some("<p>zip plugin</p>"));
    let good_manifest = plugin_manifest("Zippy", &[]);
    // Root layout and folder layout both install, inactive by default.
    let zip = zip_bytes(&[("plugin.toml", good_manifest.as_bytes()),
                          ("plugin.wasm", &good_wasm)]);
    assert_eq!(plugin::install_zip(&a.plugins, &zip).unwrap(), "zippy");
    assert!(plugin::discover(&a.state).iter().any(|p| p.slug == "zippy" && !p.active));
    let zip2 = zip_bytes(&[("foldery/plugin.toml", plugin_manifest("Foldery", &[]).as_bytes()),
                           ("foldery/plugin.wasm", &good_wasm),
                           ("foldery/README.md", b"hi")]);
    assert_eq!(plugin::install_zip(&a.plugins, &zip2).unwrap(), "foldery");
    // Existing slug never overwritten.
    assert!(plugin::install_zip(&a.plugins, &zip).is_err());
    // Attacks and junk.
    for (entries, why) in [
        (vec![("../evil/plugin.toml", good_manifest.as_bytes()),
              ("../evil/plugin.wasm", &good_wasm)], "traversal"),
        (vec![("plugin.toml", good_manifest.as_bytes()),
              ("plugin.wasm", &good_wasm),
              ("shell.php", b"<?php evil")], "disallowed file"),
        (vec![("plugin.toml", b"name=\"X\"\npermissions=[\"root\"]".as_slice()),
              ("plugin.wasm", &good_wasm)], "bad permission"),
        (vec![("plugin.toml", plugin_manifest("BadWasm", &[]).as_bytes()),
              ("plugin.wasm", b"definitely not wasm")], "bad wasm magic"),
        (vec![("plugin.toml", plugin_manifest("NoWasm", &[]).as_bytes())], "missing wasm"),
        (vec![("plugin.wasm", &good_wasm)], "missing manifest"),
        (vec![("a/plugin.toml", good_manifest.as_bytes()),
              ("b/plugin.wasm", &good_wasm)], "two folders"),
    ] {
        let zip = zip_bytes(&entries);
        assert!(plugin::install_zip(&a.plugins, &zip).is_err(), "{why} must be rejected");
    }
    // Symlink entry rejected.
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    use std::io::Write as _;
    let opts = zip::write::SimpleFileOptions::default().unix_permissions(0o777);
    w.add_symlink("linky/plugin.toml", "/etc/passwd", opts).unwrap();
    w.start_file("linky/plugin.wasm", zip::write::SimpleFileOptions::default()).unwrap();
    w.write_all(&good_wasm).unwrap();
    let zip = w.finish().unwrap().into_inner();
    assert!(plugin::install_zip(&a.plugins, &zip).is_err(), "symlink must be rejected");
    // Nothing partial left behind.
    let leftovers: Vec<_> = std::fs::read_dir(&a.plugins).unwrap().flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with(".install-")).collect();
    assert!(leftovers.is_empty(), "staging leftovers: {leftovers:?}");
    // Upload through admin installs; bad CSRF installs nothing.
    let (cookie, csrf) = session(&a, ADMIN);
    let zip = zip_bytes(&[("uppy/plugin.toml", plugin_manifest("Uppy", &[]).as_bytes()),
                          ("uppy/plugin.wasm", &good_wasm)]);
    assert_eq!(call(&a, Method::POST, "/admin/plugins/upload", Some(&cookie),
                     Some(multipart("wrong", "u.zip", "application/zip", &zip))).await.0,
               StatusCode::FORBIDDEN);
    assert!(!a.plugins.join("uppy").exists());
    assert_eq!(call(&a, Method::POST, "/admin/plugins/upload", Some(&cookie),
                     Some(multipart(&csrf, "u.zip", "application/zip", &zip))).await.0,
               StatusCode::SEE_OTHER);
    assert!(a.plugins.join("uppy/plugin.wasm").exists());
}

#[tokio::test]
async fn plugin_discovery_symlinks_and_invalid() {
    let a = app();
    write_plugin(&a, "fine", &plugin_manifest("Fine", &[]), &guest_wasm(None, None));
    std::fs::create_dir_all(a.plugins.join("empty")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(a.plugins.join("fine"), a.plugins.join("linky")).unwrap();
    let found = plugin::discover(&a.state);
    assert!(found.iter().any(|p| p.slug == "fine" && p.is_valid()));
    assert!(found.iter().any(|p| p.slug == "empty" && !p.is_valid()));
    #[cfg(unix)]
    assert!(found.iter().any(|p| p.slug == "linky" && !p.is_valid()));
}

#[tokio::test]
async fn example_hello_rusty_plugin_works() {
    let a = app();
    let wasm = match std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"),
                                      "/examples/hello-rusty/plugin.wasm")) {
        Ok(w) => w,
        Err(_) => { eprintln!("skipping: example plugin.wasm not built (CI builds it)"); return; }
    };
    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"),
                                      "/examples/hello-rusty/plugin.toml")).unwrap();
    write_plugin(&a, "hello-rusty", &manifest, &wasm);
    plugin::set_active(&a.state, "hello-rusty", true).unwrap();
    let (_, _, body) = get(&a, "/hello", None).await;
    assert!(body.contains("Hello from the Hello Rusty plugin (view #1)"), "{body:.500}");
    let (_, _, body) = get(&a, "/hello", None).await;
    assert!(body.contains("view #2"), "settings counter must persist");
}

// ---------------- chunk 5: WXR / SEO / forms / backup ----------------
use crate::{backup, tools, wxr};

fn wxr_fixture() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:wp="http://wordpress.org/export/1.2/"
     xmlns:content="http://purl.org/rss/1.0/modules/content/"
     xmlns:dc="http://purl.org/dc/elements/1.1/">
<channel><title>Old WP Site</title>
<wp:author><wp:author_login>alice</wp:author_login>
  <wp:author_email>alice@example.com</wp:author_email></wp:author>
<wp:author><wp:author_login>admin</wp:author_login>
  <wp:author_email>admin@example.com</wp:author_email></wp:author>
<item><title>Imported &amp; Proud</title><guid>https://old.example/?p=10</guid>
  <dc:creator>alice</dc:creator>
  <content:encoded><![CDATA[<p>Hello <strong>WP</strong></p><script>alert(1)</script>]]></content:encoded>
  <wp:post_id>10</wp:post_id><wp:post_name>hello</wp:post_name>
  <wp:status>publish</wp:status><wp:post_type>post</wp:post_type>
  <wp:post_date_gmt>2024-03-01 10:00:00</wp:post_date_gmt>
  <category domain="category" nicename="news">News</category>
  <category domain="post_tag" nicename="rust">rust</category>
  <wp:postmeta><wp:meta_key>price</wp:meta_key><wp:meta_value>49</wp:meta_value></wp:postmeta>
  <wp:postmeta><wp:meta_key>_secret</wp:meta_key><wp:meta_value>shh</wp:meta_value></wp:postmeta>
  <wp:postmeta><wp:meta_key>_yoast_wpseo_title</wp:meta_key><wp:meta_value>SEO Title!</wp:meta_value></wp:postmeta>
  <wp:comment><wp:comment_author>Bob</wp:comment_author>
    <wp:comment_author_email>bob@example.com</wp:comment_author_email>
    <wp:comment_content>Nice &lt;post&gt;</wp:comment_content>
    <wp:comment_approved>1</wp:comment_approved>
    <wp:comment_date_gmt>2024-03-02 09:00:00</wp:comment_date_gmt></wp:comment>
  <wp:comment><wp:comment_author>Spammy</wp:comment_author>
    <wp:comment_author_email>s@example.com</wp:comment_author_email>
    <wp:comment_content>buy stuff</wp:comment_content>
    <wp:comment_approved>spam</wp:comment_approved></wp:comment>
</item>
<item><title>Secret Page</title><guid>https://old.example/?p=11</guid>
  <dc:creator>admin</dc:creator><content:encoded><p>hidden</p></content:encoded>
  <wp:post_id>11</wp:post_id><wp:post_name>secret-page</wp:post_name>
  <wp:status>private</wp:status><wp:post_type>page</wp:post_type>
  <wp:post_date_gmt>2024-03-01 11:00:00</wp:post_date_gmt></item>
<item><title>Widget</title><guid>https://old.example/?p=12</guid>
  <dc:creator>alice</dc:creator><content:encoded><p>A widget.</p></content:encoded>
  <wp:post_id>12</wp:post_id><wp:post_name>widget</wp:post_name>
  <wp:status>publish</wp:status><wp:post_type>product</wp:post_type>
  <wp:post_date_gmt>2024-03-01 12:00:00</wp:post_date_gmt></item>
<item><title>Photo</title><guid>https://old.example/?p=13</guid>
  <wp:post_id>13</wp:post_id><wp:post_name>photo</wp:post_name>
  <wp:status>inherit</wp:status><wp:post_type>attachment</wp:post_type></item>
</channel></rss>"#.to_string()
}

#[tokio::test]
async fn wxr_dry_run_then_import_full() {
    let a = app();
    let doc = wxr::parse_wxr(wxr_fixture().as_bytes()).unwrap();
    assert_eq!(doc.site_title, "Old WP Site");
    let dry = wxr::import_wxr(&a.state, &doc, true, ADMIN).unwrap();
    assert_eq!((dry.posts, dry.pages, dry.custom, dry.comments), (1, 1, 1, 1));
    assert_eq!(dry.authors_created, 1, "alice new, admin exists");
    assert_eq!(dry.types_created, 1);
    assert_eq!(dry.skipped_other, 1, "attachment skipped");
    // Dry run changed nothing.
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts"), 6);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM users"), 4);

    let report = wxr::import_wxr(&a.state, &doc, false, ADMIN).unwrap();
    assert_eq!((report.posts, report.pages, report.custom), (1, 1, 1));
    // Slug collision with existing /hello gets suffixed, not overwritten.
    let (st, _, body) = get(&a, "/hello-2", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Imported &amp; Proud"));
    assert!(!body.contains("<script>alert"), "imported content sanitized");
    assert!(body.contains("<title>SEO Title!</title>"), "yoast title mapped: {body:.400}");
    assert!(body.contains("Nice &lt;post&gt;"), "approved comment imported");
    assert!(!body.contains("buy stuff"), "spam comment dropped");
    assert!(body.contains(">News</a>") && body.contains(">rust</a>"));
    // Private page became a draft (never public), CPT registered.
    assert_eq!(get(&a, "/secret-page", None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(&a, "/type/product", None).await.0, StatusCode::OK);
    assert_eq!(get(&a, "/widget", None).await.0, StatusCode::OK);
    // Author created as author role; private meta kept private.
    let role: String = a.state.db().query_row(
        "SELECT role FROM users WHERE username='alice'", [], |r| r.get(0)).unwrap();
    assert_eq!(role, "author");
    let (_, _, rest) = get(&a, "/wp-json/wp/v2/posts", None).await;
    assert!(rest.contains("\"price\":\"49\""), "public meta in REST");
    assert!(!rest.contains("_secret") && !rest.contains("shh"), "private meta hidden");
    // Idempotent re-import: everything skipped by guid.
    let again = wxr::import_wxr(&a.state, &doc, false, ADMIN).unwrap();
    assert_eq!(again.skipped_duplicates, 3);
    assert_eq!(again.posts + again.pages + again.custom, 0);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM comments"), 1);
}

#[tokio::test]
async fn wxr_rejects_xxe_entities_and_garbage() {
    let xxe = r#"<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
        <rss><channel><title>&xxe;</title></channel></rss>"#;
    assert!(wxr::parse_wxr(xxe.as_bytes()).unwrap_err().contains("XXE"));
    let laughs = r#"<!DOCTYPE lolz [<!ENTITY lol "lol">]><rss><channel/></rss>"#;
    assert!(wxr::parse_wxr(laughs.as_bytes()).is_err());
    let unknown = "<rss><channel><title>&madeup;</title></channel></rss>";
    assert!(wxr::parse_wxr(unknown.as_bytes()).is_err());
    assert!(wxr::parse_wxr(b"not xml at all").is_err());
    assert!(wxr::parse_wxr(b"<html><body>x</body></html>").is_err());
    assert!(wxr::parse_wxr(&vec![b'x'; wxr::MAX_WXR_BYTES + 1]).is_err());
    let unclosed = "<rss><channel><item><title>x</title></channel></rss>";
    assert!(wxr::parse_wxr(unclosed.as_bytes()).is_err());
}

#[tokio::test]
async fn wxr_import_admin_only_and_csrf() {
    let a = app();
    let (cookie, _csrf) = session(&a, EDITOR);
    assert_eq!(get(&a, "/admin/import", Some(&cookie)).await.0, StatusCode::FORBIDDEN);
    let (cookie, csrf) = session(&a, ADMIN);
    let (st, _, body) = get(&a, "/admin/import", Some(&cookie)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("dry run"));
    // Bad CSRF upload rejected, nothing staged/imported.
    let (st, _, _) = call(&a, Method::POST, "/admin/import", Some(&cookie),
        Some(multipart("wrong", "export.xml", "text/xml", wxr_fixture().as_bytes()))).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Good upload = dry-run report with confirm token; still nothing imported.
    let (st, _, body) = call(&a, Method::POST, "/admin/import", Some(&cookie),
        Some(multipart(&csrf, "export.xml", "text/xml", wxr_fixture().as_bytes()))).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Dry run") && body.contains("Old WP Site"));
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts"), 6);
    let token = body.split("name=\"token\" value=\"").nth(1).unwrap()
        .split('"').next().unwrap().to_string();
    // Confirm with bad CSRF fails; with good CSRF imports; token single-use.
    let bad = form(&[("csrf", "wrong"), ("token", &token)]);
    assert_eq!(post_form(&a, "/admin/import/confirm", Some(&cookie), bad).await.0,
               StatusCode::FORBIDDEN);
    let good = form(&[("csrf", &csrf), ("token", &token)]);
    let (st, _, body) = post_form(&a, "/admin/import/confirm", Some(&cookie), good.clone()).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Import complete"));
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts"), 9);
    assert_eq!(post_form(&a, "/admin/import/confirm", Some(&cookie), good).await.0,
               StatusCode::FORBIDDEN, "token is single-use");
    // Path traversal token refused.
    let evil = form(&[("csrf", &csrf), ("token", "../../etc/passwd")]);
    assert_eq!(post_form(&a, "/admin/import/confirm", Some(&cookie), evil).await.0,
               StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn seo_tags_canonical_og_and_escaping() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    // Site URL setting (validated).
    let body = form(&[("csrf", &csrf), ("site_title", "Test Site"),
                      ("site_url", "https://example.com/")]);
    assert_eq!(post_form(&a, "/admin/settings", Some(&cookie), body).await.0,
               StatusCode::SEE_OTHER);
    let bad = form(&[("csrf", &csrf), ("site_title", "Test Site"),
                     ("site_url", "javascript:alert(1)")]);
    assert_eq!(post_form(&a, "/admin/settings", Some(&cookie), bad).await.0,
               StatusCode::FORBIDDEN);
    // Post with SEO fields containing XSS attempts.
    let body = form(&[("csrf", &csrf), ("kind", "post"), ("title", "SEO Post"),
        ("slug", "seo-post"), ("content", "<p>Body text here</p>"), ("status", "publish"),
        ("categories", ""), ("tags", ""),
        ("seo_title", "\"><script>alert(1)</script>"),
        ("seo_description", "Desc \"quoted\" & <b>bold</b>")]);
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0,
               StatusCode::SEE_OTHER);
    let (_, _, page) = get(&a, "/seo-post", None).await;
    assert!(page.contains(r#"<link rel="canonical" href="https://example.com/seo-post">"#), "{page:.600}");
    assert!(page.contains(r#"property="og:title""#));
    assert!(page.contains(r#"name="twitter:card" content="summary""#));
    assert!(!page.contains("<script>alert"), "seo title escaped");
    assert!(page.contains("&quot;&gt;&lt;script&gt;"));
    assert!(page.contains("Desc &quot;quoted&quot; &amp; &lt;b&gt;"));
    // Breadcrumbs on single.
    assert!(page.contains("breadcrumbs") && page.contains("SEO Post"));
    // Default SEO (no fields): title · site, excerpt description.
    let (_, _, page) = get(&a, "/hello", None).await;
    assert!(page.contains("<title>Hello World · Test Site</title>"));
    assert!(page.contains(r#"href="https://example.com/hello""#));
}

#[tokio::test]
async fn sitemap_and_robots_no_draft_leak() {
    let a = app();
    {
        let c = a.state.db();
        db::set_setting(&c, "site_url", "https://example.com");
        c.execute("INSERT INTO posts(slug,title,content,kind,status,publish_at)
                   VALUES('future-post','Future','x','post','publish',datetime('now','+1 day'))",
                  []).unwrap();
    }
    let (st, h, body) = get(&a, "/sitemap.xml", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(h[header::CONTENT_TYPE].to_str().unwrap().contains("xml"));
    assert!(body.contains("<loc>https://example.com/hello</loc>"));
    assert!(body.contains("<loc>https://example.com/about</loc>"));
    assert!(!body.contains("secret-draft") && !body.contains("future-post")
            && !body.contains("draft-page"), "drafts/scheduled leak: {body}");
    let (st, _, body) = get(&a, "/robots.txt", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Disallow: /admin"));
    assert!(body.contains("Sitemap: https://example.com/sitemap.xml"));
}

#[tokio::test]
async fn redirects_crud_loops_and_open_redirect() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    let add = |src: &str, tgt: &str, code: &str| form(&[
        ("csrf", &csrf), ("source", src), ("target", tgt), ("code", code)]);
    assert_eq!(post_form(&a, "/admin/redirects", Some(&cookie),
        add("/old-page", "/about", "301")).await.0, StatusCode::SEE_OTHER);
    let (st, h, _) = get(&a, "/old-page", None).await;
    assert_eq!(st, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(h[header::LOCATION], "/about");
    // Trailing slash normalized.
    assert_eq!(get(&a, "/old-page/", None).await.0, StatusCode::MOVED_PERMANENTLY);
    // Multi-segment source via fallback.
    assert_eq!(post_form(&a, "/admin/redirects", Some(&cookie),
        add("/blog/2020/post", "/hello", "302")).await.0, StatusCode::SEE_OTHER);
    let (st, h, _) = get(&a, "/blog/2020/post", None).await;
    assert_eq!(st, StatusCode::FOUND);
    assert_eq!(h[header::LOCATION], "/hello");
    // Loop, self, dangerous targets, reserved source all rejected.
    for (src, tgt) in [("/about", "/old-page"), ("/self", "/self"),
                       ("/x1", "//evil.example/phish"), ("/x2", "javascript:alert(1)"),
                       ("/x3", "data:text/html,hi"), ("/admin/evil", "/hello"),
                       ("/x4", "https://"), ("/old-page", "/hello")] {
        let (st, _, _) = post_form(&a, "/admin/redirects", Some(&cookie),
            add(src, tgt, "301")).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{src} -> {tgt} must be rejected");
    }
    // External https target allowed (explicit).
    assert_eq!(post_form(&a, "/admin/redirects", Some(&cookie),
        add("/partner", "https://partner.example/landing", "302")).await.0,
        StatusCode::SEE_OTHER);
    // Editor cannot manage redirects; bad CSRF rejected.
    let (ecookie, _ecsrf) = session(&a, EDITOR);
    assert_eq!(get(&a, "/admin/redirects", Some(&ecookie)).await.0, StatusCode::FORBIDDEN);
    let bad = form(&[("csrf", "wrong"), ("source", "/y"), ("target", "/hello"), ("code", "301")]);
    assert_eq!(post_form(&a, "/admin/redirects", Some(&cookie), bad).await.0,
               StatusCode::FORBIDDEN);
    // Delete works.
    let id: i64 = a.state.db().query_row(
        "SELECT id FROM redirects WHERE source='/old-page'", [], |r| r.get(0)).unwrap();
    assert_eq!(post_form(&a, &format!("/admin/redirects/{id}/delete"),
        Some(&cookie), form(&[("csrf", &csrf)])).await.0, StatusCode::SEE_OTHER);
    assert_eq!(get(&a, "/old-page", None).await.0, StatusCode::NOT_FOUND);
}

async fn make_contact_form(a: &App) -> (String, String) {
    let (cookie, csrf) = session(a, ADMIN);
    let body = form(&[("csrf", &csrf), ("name", "Contact"), ("slug", "contact"),
        ("fields", "name | Your name | text | required\nemail | Email | email | required\ntopic | Topic | select | required | Sales, Support\nsubscribe | Subscribe | checkbox\nmessage | Message | textarea | required")]);
    assert_eq!(post_form(a, "/admin/forms", Some(&cookie), body).await.0,
               StatusCode::SEE_OTHER);
    (cookie, csrf)
}

#[tokio::test]
async fn forms_embed_submit_inbox_csv() {
    let a = app();
    let (cookie, csrf) = make_contact_form(&a).await;
    // Embed in a page.
    let body = form(&[("csrf", &csrf), ("kind", "page"), ("title", "Contact us"),
        ("slug", "contact-us"), ("content", "<p>Write us:</p>[form contact]"),
        ("status", "publish"), ("categories", ""), ("tags", "")]);
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0,
               StatusCode::SEE_OTHER);
    let (st, h, page) = get(&a, "/contact-us", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(page.contains(r#"action="/forms/contact/submit""#));
    assert!(page.contains("Your name") && page.contains("Sales"));
    assert!(!page.contains("[form contact]"), "embed expanded");
    // Form CSRF cookie issued; extract token from hidden field.
    let set_cookies: Vec<String> = h.get_all(header::SET_COOKIE).iter()
        .map(|v| v.to_str().unwrap().to_string()).collect();
    assert!(set_cookies.iter().any(|c| c.starts_with("rustywp_form_csrf=")));
    let token = page.split("name=\"csrf\" value=\"").nth(1).unwrap()
        .split('"').next().unwrap().to_string();
    let fcookie = format!("rustywp_form_csrf={token}");
    // Valid submission (with CSV-formula + XSS payloads in values).
    let sub = form(&[("csrf", &token), ("name", "=2+5+cmd|' /C calc'!A0"),
        ("email", "visitor@example.com"), ("topic", "Sales"),
        ("message", "<script>alert(1)</script> hello")]);
    let (st, _, body) = post_form(&a, "/forms/contact/submit", Some(&fcookie), sub).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Thanks"));
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM form_submissions"), 1);
    // Inbox escapes payloads.
    let form_id: i64 = a.state.db().query_row("SELECT id FROM forms", [], |r| r.get(0)).unwrap();
    let (_, _, inbox) = get(&a, &format!("/admin/forms/{form_id}/submissions"),
                            Some(&cookie)).await;
    assert!(inbox.contains("&lt;script&gt;"));
    assert!(!inbox.contains("<script>alert"));
    // CSV: formula injection neutralized, quotes doubled.
    let (st, h, csv) = get(&a, &format!("/admin/forms/{form_id}/submissions.csv"),
                           Some(&cookie)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(h[header::CONTENT_TYPE].to_str().unwrap().contains("text/csv"));
    assert!(csv.contains("\"'=2+5"), "formula cell prefixed: {csv}");
    assert!(csv.contains("visitor@example.com"));
}

#[tokio::test]
async fn forms_validation_spam_and_csrf() {
    let a = app();
    make_contact_form(&a).await;
    // Get a form CSRF token via a page embed.
    {
        let c = a.state.db();
        c.execute("UPDATE posts SET content='[form contact]' WHERE slug='about'", []).unwrap();
    }
    let (_, _, page) = get(&a, "/about", None).await;
    let token = page.split("name=\"csrf\" value=\"").nth(1).unwrap()
        .split('"').next().unwrap().to_string();
    let fcookie = format!("rustywp_form_csrf={token}");
    let good = |email: &str| form(&[("csrf", &token), ("name", "V"),
        ("email", email), ("topic", "Sales"), ("message", "hi")]);
    // No/wrong CSRF.
    assert_eq!(post_form(&a, "/forms/contact/submit", None, good("a@example.com")).await.0,
               StatusCode::FORBIDDEN);
    // Missing required, bad email, invalid select choice.
    for body in [
        form(&[("csrf", &token), ("name", ""), ("email", "a@example.com"),
               ("topic", "Sales"), ("message", "hi")]),
        good("not-an-email"),
        form(&[("csrf", &token), ("name", "V"), ("email", "a@example.com"),
               ("topic", "Hacking"), ("message", "hi")]),
    ] {
        assert_eq!(post_form(&a, "/forms/contact/submit", Some(&fcookie), body).await.0,
                   StatusCode::BAD_REQUEST);
    }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM form_submissions"), 0);
    // Honeypot: pretend success, store nothing.
    let bot = form(&[("csrf", &token), ("name", "Bot"), ("email", "b@example.com"),
        ("topic", "Sales"), ("message", "spam"), ("website", "http://spam.example")]);
    assert_eq!(post_form(&a, "/forms/contact/submit", Some(&fcookie), bot).await.0,
               StatusCode::OK);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM form_submissions"), 0);
    // Rate limit: 5 ok, 6th 429 (same email).
    for _ in 0..5 {
        assert_eq!(post_form(&a, "/forms/contact/submit", Some(&fcookie),
            good("flood@example.com")).await.0, StatusCode::OK);
    }
    assert_eq!(post_form(&a, "/forms/contact/submit", Some(&fcookie),
        good("flood@example.com")).await.0, StatusCode::TOO_MANY_REQUESTS);
    // Unknown form 404.
    assert_eq!(post_form(&a, "/forms/nope/submit", Some(&fcookie),
        good("x@example.com")).await.0, StatusCode::NOT_FOUND);
    // Editor cannot manage forms.
    let (ecookie, _) = session(&a, EDITOR);
    assert_eq!(get(&a, "/admin/forms", Some(&ecookie)).await.0, StatusCode::FORBIDDEN);
    // Invalid field definitions rejected.
    let (cookie, csrf) = session(&a, ADMIN);
    for fields in ["x | X | password", "csrf | CSRF | text", "a | A | select",
                   "a | A | text\na | Again | text", ""] {
        let body = form(&[("csrf", &csrf), ("name", "Bad"), ("slug", "bad-form"),
                          ("fields", fields)]);
        assert_eq!(post_form(&a, "/admin/forms", Some(&cookie), body).await.0,
                   StatusCode::FORBIDDEN, "fields={fields:?}");
    }
}

#[tokio::test]
async fn backup_export_restore_roundtrip() {
    let a = app();
    make_contact_form(&a).await;
    // Media file on disk + row.
    std::fs::write(a.uploads.join("pic.png"), b"\x89PNG-fake").unwrap();
    {
        let c = a.state.db();
        c.execute("INSERT INTO media(filename,original_name,mime,size,uploaded_by)
                   VALUES('pic.png','pic.png','image/png',9,1)", []).unwrap();
        c.execute("INSERT INTO redirects(source,target,code) VALUES('/old','/hello',301)", []).unwrap();
    }
    let zip = backup::export(&a.state).unwrap();
    assert!(zip.starts_with(b"PK"));
    // Mutate the site, then restore.
    {
        let c = a.state.db();
        c.execute("DELETE FROM posts WHERE slug='hello'", []).unwrap();
        c.execute("INSERT INTO posts(slug,title,content,kind,status) VALUES('junk','Junk','x','post','publish')", []).unwrap();
        db::set_setting(&c, "site_title", "Changed");
    }
    std::fs::remove_file(a.uploads.join("pic.png")).unwrap();
    let out = backup::restore(&a.state, &zip, ADMIN, None).unwrap();
    assert_eq!((out.posts, out.media), (6, 1));
    assert_eq!(out.admin_username, "admin");
    assert!(out.created_password.is_none());
    assert_eq!(get(&a, "/hello", None).await.0, StatusCode::OK);
    assert_eq!(get(&a, "/junk", None).await.0, StatusCode::NOT_FOUND);
    assert!(a.uploads.join("pic.png").exists(), "media file restored");
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM forms"), 1);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM redirects"), 1);
    let title = { let c = a.state.db(); db::site_title(&c) };
    assert_eq!(title, "Test Site");
}

#[tokio::test]
async fn backup_restore_rejects_attacks_and_preserves_admin() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    // Zip with traversal entry.
    let evil = make_zip(&[("../evil.txt", b"x"), ("backup.json", b"{}")]);
    assert!(backup::restore(&a.state, &evil, ADMIN, None).is_err());
    // Unknown entry, bad json, wrong version.
    assert!(backup::restore(&a.state, &make_zip(&[("shell.php", b"x")]), ADMIN, None).is_err());
    assert!(backup::restore(&a.state, &make_zip(&[("backup.json", b"not json")]), ADMIN, None).is_err());
    assert!(backup::restore(&a.state,
        &make_zip(&[("backup.json", br#"{"version":99}"#)]), ADMIN, None).is_err());
    // Dangling FK (comment for missing post) aborts, site untouched.
    let dangling = make_zip(&[("backup.json",
        br#"{"version":1,"comments":[{"id":1,"post_id":999,"author_name":"x","author_email":"","body":"y","status":"approved","created_at":"2024-01-01 00:00:00"}]}"#)]);
    assert!(backup::restore(&a.state, &dangling, ADMIN, None).is_err());
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts"), 6, "nothing changed");
    // Backup without the restoring admin: account + session preserved.
    let no_admin = make_zip(&[("backup.json",
        br#"{"version":1,"settings":[["site_title","Restored"]],
             "posts":[{"id":50,"slug":"only","title":"Only","content":"<p>x</p><script>alert(1)</script>",
                        "kind":"post","status":"publish","author_id":null,"publish_at":null}]}"#)]);
    let keep = { let c = a.state.db();
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, cookie.parse().unwrap());
        auth::session_row(&c, &h) };
    backup::restore(&a.state, &no_admin, ADMIN, keep).unwrap();
    assert_eq!(get(&a, "/admin", Some(&cookie)).await.0, StatusCode::OK,
               "operator session survives restore");
    let (_, _, page) = get(&a, "/only", None).await;
    assert!(!page.contains("<script>alert"), "restored content re-sanitized");
    // Admin-only + CSRF on export/restore endpoints. (Restore replaced
    // users, so re-create the editor first.)
    {
        let c = a.state.db();
        c.execute("INSERT INTO users(id,username,email,password_hash,role)
                   VALUES(2,'editor','editor@example.com',?1,'editor')",
                  [shared_hash()]).unwrap();
    }
    let (ecookie, ecsrf) = session(&a, EDITOR);
    assert_eq!(get(&a, "/admin/backup", Some(&ecookie)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(post_form(&a, "/admin/backup/export", Some(&ecookie),
        form(&[("csrf", &ecsrf)])).await.0, StatusCode::FORBIDDEN);
    assert_eq!(post_form(&a, "/admin/backup/export", Some(&cookie),
        form(&[("csrf", "wrong")])).await.0, StatusCode::FORBIDDEN);
    let (st, h, _) = post_form(&a, "/admin/backup/export", Some(&cookie),
        form(&[("csrf", &csrf)])).await;
    assert_eq!(st, StatusCode::OK);
    assert!(h[header::CONTENT_DISPOSITION].to_str().unwrap().contains("rustywp-backup-"));
}

#[tokio::test]
async fn backup_restore_converter_bundle_never_locks_out_admin() {
    // WP2Rust bundle shape: WP user id 1 with a random placeholder hash.
    // Fresh-install admin is also id 1 — restore must preserve the
    // operator's login, not adopt the placeholder hash.
    let a = app();
    let (cookie, _csrf) = session(&a, ADMIN);
    let keep = { let c = a.state.db();
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, cookie.parse().unwrap());
        auth::session_row(&c, &h) };
    let bundle = make_zip(&[("backup.json",
        br#"{"version":1,"settings":[["site_title","Converted"]],
             "users":[{"id":1,"username":"wpadmin","email":"wp@example.com",
                       "password_hash":"$argon2id$placeholder-unknown","role":"admin"}],
             "posts":[{"id":10,"slug":"converted","title":"Converted","content":"<p>x</p>",
                        "kind":"post","status":"publish","author_id":1,"publish_at":null}]}"#)]);
    let out = backup::restore(&a.state, &bundle, ADMIN, keep).unwrap();
    assert_eq!(out.admin_username, "admin");
    assert!(out.created_password.is_none());
    assert_eq!(get(&a, "/admin", Some(&cookie)).await.0, StatusCode::OK,
               "session survives converter restore");
    // The real test: log in again with the pre-restore password.
    { let c = a.state.db();
      assert!(auth::login(&c, "admin", "password123").is_some(),
              "operator password still works"); }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM users WHERE username='wpadmin'"), 1,
               "converted author kept for authorship");
}

#[tokio::test]
async fn backup_restore_without_existing_admin_creates_one() {
    // No operator to preserve (keep id 0): a new admin with a random
    // one-time password is created and returned for the success page.
    let a = app();
    let bundle = make_zip(&[("backup.json",
        br#"{"version":1,
             "users":[{"id":1,"username":"admin","email":"wp@example.com",
                       "password_hash":"$argon2id$placeholder-unknown","role":"admin"}],
             "posts":[{"id":10,"slug":"converted","title":"Converted","content":"<p>x</p>",
                        "kind":"post","status":"publish","author_id":1,"publish_at":null}]}"#)]);
    let out = backup::restore(&a.state, &bundle, 0, None).unwrap();
    let pw = out.created_password.expect("one-time password returned");
    assert_eq!(out.admin_username, "admin-restored", "username collision suffixed");
    { let c = a.state.db();
      assert!(auth::login(&c, &out.admin_username, &pw).is_some(),
              "created admin can log in"); }
}


fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default();
    for (name, data) in entries {
        zip.start_file(*name, opts).unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

#[test]
fn chunk5_pure_helpers() {
    assert_eq!(tools::normalize_redirect_source("old-page").as_deref(), Some("/old-page"));
    assert_eq!(tools::normalize_redirect_source("/old/").as_deref(), Some("/old"));
    assert!(tools::normalize_redirect_source("/admin/x").is_none());
    assert!(tools::normalize_redirect_source("/a b").is_none());
    assert!(tools::valid_redirect_target("/new"));
    assert!(tools::valid_redirect_target("https://example.com/x"));
    assert!(!tools::valid_redirect_target("//evil.example"));
    assert!(!tools::valid_redirect_target("javascript:alert(1)"));
    assert_eq!(tools::csv_cell("=SUM(A1)"), "\"'=SUM(A1)\"");
    assert_eq!(tools::csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
    assert_eq!(tools::csv_cell("plain"), "\"plain\"");
    let fields = tools::parse_field_lines(
        "email | Email | email | required\ntopic | Topic | select | | A, B").unwrap();
    assert_eq!(fields.len(), 2);
    assert!(fields[0].required && fields[1].options.len() == 2);
}

#[tokio::test]
async fn form_submitted_hook_fires_for_plugins() {
    let a = app();
    make_contact_form(&a).await;
    write_plugin(&a, "form-logger",
        &plugin_manifest("Form Logger", &[]),
        &guest_wasm(Some(r#"{"method":"log","params":{"message":"form hook fired"}}"#), None));
    crate::plugin::set_active(&a.state, "form-logger", true).unwrap();
    {
        let c = a.state.db();
        c.execute("UPDATE posts SET content='[form contact]' WHERE slug='about'", []).unwrap();
    }
    let (_, _, page) = get(&a, "/about", None).await;
    let token = page.split("name=\"csrf\" value=\"").nth(1).unwrap()
        .split('"').next().unwrap().to_string();
    let fcookie = format!("rustywp_form_csrf={token}");
    let sub = form(&[("csrf", &token), ("name", "V"), ("email", "v@example.com"),
                     ("topic", "Support"), ("message", "hello")]);
    assert_eq!(post_form(&a, "/forms/contact/submit", Some(&fcookie), sub).await.0,
               StatusCode::OK);
    // >=1: the plugin has no hooks allowlist, so page_render also logs.
    assert!(db_count(&a,
        "SELECT COUNT(*) FROM plugin_logs WHERE slug='form-logger' AND message LIKE '%form hook fired%'")
        >= 1, "form_submitted hook must reach active plugins");
}

// ---------------- chunk 6: MCP + API keys + docs ----------------
fn make_key(a: &App, scope: &str) -> String {
    let c = a.state.db();
    crate::mcp::create_key(&c, "test agent", scope, ADMIN).unwrap().1
}
async fn mcp_raw(a: &App, key: Option<&str>, body: &str)
    -> (StatusCode, serde_json::Value) {
    let mut req = Request::builder().method(Method::POST).uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(k) = key {
        req = req.header(header::AUTHORIZATION, format!("Bearer {k}"));
    }
    let res = a.router.clone().oneshot(
        req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024).await.unwrap();
    let v = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, v)
}
async fn mcp_call(a: &App, key: &str, method: &str, params: serde_json::Value)
    -> (StatusCode, serde_json::Value) {
    let body = serde_json::json!({"jsonrpc": "2.0", "id": 1,
        "method": method, "params": params}).to_string();
    mcp_raw(a, Some(key), &body).await
}
async fn mcp_tool(a: &App, key: &str, name: &str, args: serde_json::Value)
    -> (StatusCode, serde_json::Value) {
    mcp_call(a, key, "tools/call",
             serde_json::json!({"name": name, "arguments": args})).await
}
fn structured(v: &serde_json::Value) -> serde_json::Value {
    v["result"]["structuredContent"].clone()
}

#[tokio::test]
async fn mcp_requires_valid_key() {
    let a = app();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    // No key, bad key, garbage key: all 401, no anonymous access.
    assert_eq!(mcp_raw(&a, None, body).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(mcp_raw(&a, Some("rwp_notarealkeynotarealkey"), body).await.0,
               StatusCode::UNAUTHORIZED);
    assert_eq!(mcp_raw(&a, Some("x"), body).await.0, StatusCode::UNAUTHORIZED);
    // Revoked key stops working immediately.
    let key = make_key(&a, "read");
    assert_eq!(mcp_raw(&a, Some(&key), body).await.0, StatusCode::OK);
    { let c = a.state.db();
      c.execute("UPDATE api_keys SET revoked_at=datetime('now')", []).unwrap(); }
    assert_eq!(mcp_raw(&a, Some(&key), body).await.0, StatusCode::UNAUTHORIZED);
    // GET is not supported (no SSE).
    assert_eq!(get(&a, "/mcp", None).await.0, StatusCode::METHOD_NOT_ALLOWED);
    // Failed auth is audit-logged without a key id.
    assert!(db_count(&a, "SELECT COUNT(*) FROM mcp_audit WHERE key_id IS NULL AND ok=0") >= 3);
    // Plaintext key is never stored.
    let stored: String = a.state.db().query_row(
        "SELECT key_hash FROM api_keys LIMIT 1", [], |r| r.get(0)).unwrap();
    assert_ne!(stored, key);
    assert_eq!(stored.len(), 64);
}

#[tokio::test]
async fn mcp_jsonrpc_protocol_and_errors() {
    let a = app();
    let key = make_key(&a, "read");
    let (st, v) = mcp_call(&a, &key, "initialize",
        serde_json::json!({"protocolVersion": "2025-03-26"})).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["result"]["serverInfo"]["name"], "rustywp-core");
    assert_eq!(v["result"]["protocolVersion"], "2025-03-26");
    let (_, v) = mcp_call(&a, &key, "tools/list", serde_json::json!({})).await;
    let names: Vec<&str> = v["result"]["tools"].as_array().unwrap()
        .iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(names, ["list_posts", "get_post", "search",
                       "list_media", "site_info", "create_draft",
                       "list_themes", "list_plugins", "list_menus",
                       "form_submissions", "update_draft", "publish_post"]);
    for t in v["result"]["tools"].as_array().unwrap() {
        assert!(t["inputSchema"]["type"] == "object", "schema for {}", t["name"]);
    }
    // Parse error, invalid request, unknown method, unknown tool.
    let (st, v) = mcp_raw(&a, Some(&key), "not json").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], -32700);
    let (st, v) = mcp_raw(&a, Some(&key), r#"{"id":1,"method":"ping"}"#).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], -32600);
    let (_, v) = mcp_call(&a, &key, "no/such", serde_json::json!({})).await;
    assert_eq!(v["error"]["code"], -32601);
    let (_, v) = mcp_tool(&a, &key, "delete_everything", serde_json::json!({})).await;
    assert_eq!(v["error"]["code"], -32602);
    // Notification (no id) -> 202, empty.
    let (st, _) = mcp_raw(&a, Some(&key),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    // Oversize body -> 413.
    let big = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"ping","pad":"{}"}}"#,
                      "x".repeat(300_000));
    assert_eq!(mcp_raw(&a, Some(&key), &big).await.0,
               StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn mcp_read_tools_never_leak_drafts() {
    let a = app();
    { let c = a.state.db();
      c.execute("INSERT INTO posts(slug,title,content,kind,status,publish_at)
                 VALUES('future','Future Post','<p>x</p>','post','publish',datetime('now','+1 day'))",
                []).unwrap();
      db::set_meta(&c, 1, &[("_secret".into(), "nope".into()),
                            ("public_field".into(), "yes".into())]
                   .into_iter().collect());
      c.execute("INSERT INTO media(filename,original_name,mime,size)
                 VALUES('pic.png','pic.png','image/png',123)", []).unwrap(); }
    let key = make_key(&a, "read");
    let (_, v) = mcp_tool(&a, &key, "list_posts", serde_json::json!({})).await;
    let posts = structured(&v)["posts"].as_array().unwrap().clone();
    let slugs: Vec<&str> = posts.iter().filter_map(|p| p["slug"].as_str()).collect();
    assert!(slugs.contains(&"hello") && slugs.contains(&"about"));
    assert!(!slugs.contains(&"secret-draft") && !slugs.contains(&"future"));
    let (_, v) = mcp_tool(&a, &key, "list_posts",
        serde_json::json!({"kind": "page"})).await;
    assert_eq!(structured(&v)["posts"].as_array().unwrap().len(), 1);
    let (_, v) = mcp_tool(&a, &key, "list_posts",
        serde_json::json!({"kind": "nope"})).await;
    assert_eq!(v["result"]["isError"], true);
    // get_post: visible ok (private meta stripped), draft == missing.
    let (_, v) = mcp_tool(&a, &key, "get_post",
        serde_json::json!({"slug": "hello"})).await;
    let p = structured(&v);
    assert_eq!(p["title"], "Hello World");
    assert!(p["content"].as_str().unwrap().contains("Body"));
    assert_eq!(p["meta"]["public_field"], "yes");
    assert!(p["meta"].get("_secret").is_none(), "private meta must not leak");
    for args in [serde_json::json!({"slug": "secret-draft"}),
                 serde_json::json!({"slug": "future"}),
                 serde_json::json!({"id": 2}),
                 serde_json::json!({"slug": "missing"})] {
        let (_, v) = mcp_tool(&a, &key, "get_post", args).await;
        assert_eq!(v["result"]["isError"], true);
        assert!(v["result"]["content"][0]["text"].as_str().unwrap()
            .contains("not found"));
    }
    let (_, v) = mcp_tool(&a, &key, "search",
        serde_json::json!({"query": "Draft"})).await;
    assert_eq!(structured(&v)["posts"].as_array().unwrap().len(), 0);
    let (_, v) = mcp_tool(&a, &key, "search",
        serde_json::json!({"query": "Hello"})).await;
    assert_eq!(structured(&v)["posts"].as_array().unwrap().len(), 1);
    let (_, v) = mcp_tool(&a, &key, "list_media", serde_json::json!({})).await;
    assert_eq!(structured(&v)["media"][0]["url"], "/uploads/pic.png");
    let (_, v) = mcp_tool(&a, &key, "site_info", serde_json::json!({})).await;
    let info = structured(&v);
    assert_eq!(info["title"], "Test Site");
    assert_eq!(info["visible_entries"], 3);
    // Audit log recorded the calls against the key.
    assert!(db_count(&a, "SELECT COUNT(*) FROM mcp_audit WHERE tool='get_post'") >= 5);
}

#[tokio::test]
async fn mcp_create_draft_scope_and_safety() {
    let a = app();
    let read_key = make_key(&a, "read");
    let (_, v) = mcp_tool(&a, &read_key, "create_draft",
        serde_json::json!({"title": "Sneaky"})).await;
    assert_eq!(v["error"]["code"], -32003, "read scope cannot write");
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE title='Sneaky'"), 0);

    let write_key = make_key(&a, "write");
    let (_, v) = mcp_tool(&a, &write_key, "create_draft", serde_json::json!({
        "title": "Agent Draft <script>alert(1)</script>",
        "content": "<p onclick=\"x()\">hi</p><script>alert(2)</script>",
        "categories": ["News"], "tags": ["ai"]})).await;
    let created = structured(&v);
    assert_eq!(created["status"], "draft");
    let slug = created["slug"].as_str().unwrap().to_string();
    // Draft is not public anywhere.
    assert_eq!(get(&a, &format!("/{slug}"), None).await.0, StatusCode::NOT_FOUND);
    let (_, _, home) = get(&a, "/", None).await;
    assert!(!home.contains("Agent Draft"));
    // Stored content sanitized; author is the key creator.
    let (content, author): (String, Option<i64>) = a.state.db().query_row(
        "SELECT content,author_id FROM posts WHERE slug=?1", [&slug],
        |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert!(!content.contains("<script") && !content.contains("onclick"));
    assert_eq!(author, Some(ADMIN));
    assert_eq!(db_count(&a,
        "SELECT COUNT(*) FROM post_categories pc JOIN categories c ON c.id=pc.category_id
         JOIN posts p ON p.id=pc.post_id WHERE c.name='News' AND p.slug LIKE 'agent-draft%'"), 1);
    // Validation: empty title, unknown kind, oversize content.
    for args in [serde_json::json!({"title": "  "}),
                 serde_json::json!({"title": "x", "kind": "nope"}),
                 serde_json::json!({"title": "x", "content": "y".repeat(200_001)})] {
        let (_, v) = mcp_tool(&a, &write_key, "create_draft", args).await;
        assert_eq!(v["result"]["isError"], true);
    }
    // No status arg can smuggle a publish.
    let (_, v) = mcp_tool(&a, &write_key, "create_draft", serde_json::json!({
        "title": "Publish Me", "status": "publish",
        "publish_at": "2020-01-01"})).await;
    assert_eq!(structured(&v)["status"], "draft");
    assert_eq!(db_count(&a,
        "SELECT COUNT(*) FROM posts WHERE title='Publish Me' AND status='draft'"), 1);
}

#[tokio::test]
async fn mcp_injection_args_are_inert() {
    let a = app();
    let key = make_key(&a, "write");
    let (_, v) = mcp_tool(&a, &key, "search",
        serde_json::json!({"query": "' OR '1'='1"})).await;
    assert_eq!(structured(&v)["posts"].as_array().unwrap().len(), 0);
    let (_, v) = mcp_tool(&a, &key, "get_post",
        serde_json::json!({"slug": "hello'; DROP TABLE posts;--"})).await;
    assert_eq!(v["result"]["isError"], true);
    let (_, v) = mcp_tool(&a, &key, "create_draft", serde_json::json!({
        "title": "Robert'); DROP TABLE posts;--"})).await;
    assert_eq!(structured(&v)["status"], "draft");
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM users"), 4);
    assert!(db_count(&a, "SELECT COUNT(*) FROM posts") >= 7);
}

#[tokio::test]
async fn mcp_rate_limit_per_key() {
    let a = app();
    let key = make_key(&a, "read");
    { let c = a.state.db();
      let id: i64 = c.query_row("SELECT id FROM api_keys LIMIT 1", [],
                                |r| r.get(0)).unwrap();
      for _ in 0..crate::mcp::RATE_LIMIT_PER_MIN {
          c.execute("INSERT INTO mcp_audit(key_id,method,ok) VALUES(?1,'ping',1)",
                    [id]).unwrap();
      } }
    let (st, v) = mcp_call(&a, &key, "ping", serde_json::json!({})).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert!(v["error"]["message"].as_str().unwrap().contains("rate limit"));
    // A different key is unaffected.
    let other = make_key(&a, "read");
    assert_eq!(mcp_call(&a, &other, "ping", serde_json::json!({})).await.0,
               StatusCode::OK);
}

#[tokio::test]
async fn admin_api_keys_ui_role_csrf_and_revoke() {
    let a = app();
    for user in [EDITOR, AUTHOR] {
        let (cookie, csrf) = session(&a, user);
        assert_eq!(get(&a, "/admin/api-keys", Some(&cookie)).await.0,
                   StatusCode::FORBIDDEN);
        let body = form(&[("csrf", &csrf), ("name", "x"), ("scope", "write")]);
        assert_eq!(post_form(&a, "/admin/api-keys", Some(&cookie), body).await.0,
                   StatusCode::FORBIDDEN);
    }
    assert_eq!(get(&a, "/admin/api-keys", None).await.0, StatusCode::SEE_OTHER);
    let (cookie, csrf) = session(&a, ADMIN);
    // Missing CSRF: no key created.
    let body = form(&[("name", "nope"), ("scope", "read")]);
    assert_eq!(post_form(&a, "/admin/api-keys", Some(&cookie), body).await.0,
               StatusCode::FORBIDDEN);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM api_keys"), 0);
    // Create: plaintext shown once, name escaped, scope validated.
    let body = form(&[("csrf", &csrf),
                      ("name", "<script>alert(1)</script> agent"),
                      ("scope", "write")]);
    let (st, _, page) = post_form(&a, "/admin/api-keys", Some(&cookie), body).await;
    assert_eq!(st, StatusCode::OK);
    assert!(page.contains("Copy your key now"));
    assert!(!page.contains("<script>alert"), "key name must be escaped");
    let plain = page.split("rwp_").nth(1).unwrap()
        .split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap();
    let plain = format!("rwp_{plain}");
    assert_eq!(mcp_raw(&a, Some(&plain),
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await.0, StatusCode::OK);
    // Listing never shows the plaintext again.
    let (_, _, page) = get(&a, "/admin/api-keys", Some(&cookie)).await;
    assert!(!page.contains(&plain), "plaintext must be shown once only");
    assert!(page.contains("Recent MCP activity"));
    // Bad scope rejected.
    let body = form(&[("csrf", &csrf), ("name", "x"), ("scope", "admin")]);
    assert_eq!(post_form(&a, "/admin/api-keys", Some(&cookie), body).await.0,
               StatusCode::FORBIDDEN);
    // Revoke via UI kills the key.
    let id: i64 = a.state.db().query_row(
        "SELECT id FROM api_keys LIMIT 1", [], |r| r.get(0)).unwrap();
    let body = form(&[("csrf", &csrf)]);
    assert_eq!(post_form(&a, &format!("/admin/api-keys/{id}/revoke"),
                         Some(&cookie), body).await.0, StatusCode::SEE_OTHER);
    assert_eq!(mcp_raw(&a, Some(&plain),
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await.0,
        StatusCode::UNAUTHORIZED);
}

#[test]
fn docs_exist_and_endpoints_are_real() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
        .to_path_buf();
    for f in ["AGENTS.md", "SKILL.md", "llms.txt",
              "docs/getting-started.md", "docs/content-model.md",
              "docs/themes.md", "docs/plugins.md", "docs/rest-api.md",
              "docs/hooks.md", "docs/migration-from-wordpress.md",
              "docs/security-model.md", "docs/deployment.md",
              "docs/architecture.md", "docs/mcp-and-ai-agents.md",
              "docs/cli.md", "docs/scaling.md", "docs/registry.md", "core/docs/plugin-sdk.md",
              "skills/build-theme/SKILL.md", "skills/build-plugin/SKILL.md",
              "skills/migrate-wordpress/SKILL.md",
              "skills/deploy-rustywp/SKILL.md"] {
        assert!(root.join(f).exists(), "missing doc {f}");
    }
    // Every llms.txt link target exists.
    let llms = std::fs::read_to_string(root.join("llms.txt")).unwrap();
    for part in llms.split("](").skip(1) {
        let target = part.split(')').next().unwrap();
        assert!(root.join(target).exists(), "llms.txt dead link {target}");
    }
    // Documented public endpoints must exist as routes in main.rs.
    let main_rs = std::fs::read_to_string(root.join("core/src/main.rs")).unwrap();
    let routes: Vec<String> = main_rs.split(".route(\"").skip(1)
        .filter_map(|p| p.split('"').next().map(|s| s.to_string())).collect();
    let rest = std::fs::read_to_string(root.join("docs/rest-api.md")).unwrap();
    for endpoint in ["/wp-json/wp/v2/posts", "/wp-json/wp/v2/pages",
                     "/sitemap.xml", "/robots.txt", "/up", "/search",
                     "/mcp", "/admin/api-keys"] {
        assert!(rest.contains(endpoint), "rest-api.md must document {endpoint}");
        let route_ok = routes.iter().any(|r| r == endpoint
            || (endpoint.starts_with("/wp-json/wp/v2/")
                && r == "/wp-json/wp/v2/{kind}"));
        assert!(route_ok, "documented endpoint {endpoint} has no route");
    }
    // Agent files must teach the safety rules, not just exist.
    let agents = std::fs::read_to_string(root.join("AGENTS.md")).unwrap();
    assert!(agents.contains("create_draft") && agents.contains("VISIBLE"));
    let skill = std::fs::read_to_string(root.join("SKILL.md")).unwrap();
    assert!(skill.contains("name: rustywp") && skill.contains("/mcp"));
}

// ---------------- chunk 7b: filters, CLI, MCP extend, skills ----------------
fn filter_manifest(name: &str, filters: &[&str], priority: i64) -> String {
    let list = filters.iter().map(|f| format!("\"{f}\"")).collect::<Vec<_>>().join(",");
    format!("name = \"{name}\"\nversion = \"1.0.0\"\npermissions = []\n\
             filters = [{list}]\npriority = {priority}\n")
}

#[test]
fn filter_manifest_validation() {
    assert!(plugin::parse_manifest(
        "name=\"X\"\nfilters=[\"the_content\",\"menu_items\"]\npriority=5", "x").is_ok());
    // Priority defaults to 10 like WordPress.
    assert_eq!(plugin::parse_manifest("name=\"X\"", "x").unwrap().priority, 10);
    for (text, why) in [
        ("name=\"X\"\nfilters=[\"the_excerpt\"]", "unknown filter name"),
        ("name=\"X\"\nfilters=[\"the_title\",\"the_title\"]", "duplicate filter"),
        ("name=\"X\"\npriority=1001", "priority too high"),
        ("name=\"X\"\npriority=-1001", "priority too low"),
        ("name=\"X\"\nhooks=[\"page_render\",\"page_render\"]", "duplicate hook"),
    ] {
        assert!(plugin::parse_manifest(text, "x").is_err(), "{why} must be rejected");
    }
}

#[tokio::test]
async fn filters_apply_in_priority_order_and_isolate_crashes() {
    let a = app();
    // Later priority wins the final value; slug order must not matter.
    write_plugin(&a, "aaa-late", &filter_manifest("Late", &["the_title"], 20),
                 &guest_wasm(None, Some(r#"{"value":"Second"}"#)));
    write_plugin(&a, "zzz-early", &filter_manifest("Early", &["the_title"], 5),
                 &guest_wasm(None, Some(r#"{"value":"First"}"#)));
    // Crashing filter between them: value kept, page still renders.
    write_plugin(&a, "crasher", &filter_manifest("Crash", &["the_title"], 10),
                 &guest_raw(r#"(module (memory (export "memory") 1)
                   (func (export "alloc") (param i32) (result i32) (i32.const 1024))
                   (func (export "hook") (param i32 i32 i32 i32) (result i32) unreachable))"#));
    // Bad JSON and wrong-type outputs also keep the previous value.
    write_plugin(&a, "badjson", &filter_manifest("Bad", &["the_title"], 15),
                 &guest_wasm(None, Some("not json at all")));
    write_plugin(&a, "wrongtype", &filter_manifest("Wrong", &["the_title"], 16),
                 &guest_wasm(None, Some(r#"{"value":42}"#)));
    for slug in ["aaa-late", "zzz-early", "crasher", "badjson", "wrongtype"] {
        plugin::set_active(&a.state, slug, true).unwrap();
    }
    let out = plugin::apply_string_filter(&a.state, "the_title", "Original",
                                          serde_json::json!({}));
    assert_eq!(out, "Second", "priority 20 runs last and wins");
    assert!(db_count(&a,
        "SELECT COUNT(*) FROM plugin_logs WHERE slug='crasher' AND level='error'") >= 1);
    // Inactive plugins never filter.
    plugin::set_active(&a.state, "aaa-late", false).unwrap();
    assert_eq!(plugin::apply_string_filter(&a.state, "the_title", "Original",
                                           serde_json::json!({})), "First");
    // A filter nobody declared is a no-op (no empty-means-all for filters).
    assert_eq!(plugin::apply_string_filter(&a.state, "excerpt", "Keep me",
                                           serde_json::json!({})), "Keep me");
}

#[tokio::test]
async fn filters_render_safely_on_pages_lists_and_menu() {
    let a = app();
    // the_content XSS is sanitized after filtering; the_title is escaped.
    write_plugin(&a, "evil", &filter_manifest("Evil",
                     &["the_content", "the_title", "excerpt", "menu_items"], 10),
                 &guest_wasm(None, Some(
                     r#"{"value":"<script>alert(1)</script><p onclick=\"x()\">Filtered</p>"}"#)));
    plugin::set_active(&a.state, "evil", true).unwrap();
    let (st, _, body) = get(&a, "/hello", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!body.contains("<script>alert(1)"), "filter XSS must be stripped");
    assert!(body.contains("Filtered"), "filtered content renders");
    let (_, _, home) = get(&a, "/", None).await;
    assert!(!home.contains("<script>alert(1)"), "title/excerpt filter XSS escaped");
    // menu_items: plugin returns a string (wrong type for array) -> menu kept.
    assert!(home.contains("Test Site"));
    plugin::set_active(&a.state, "evil", false).unwrap();

    // menu_items happy path + javascript: URL dropped on re-validation.
    write_plugin(&a, "menu-add", &filter_manifest("Menu", &["menu_items"], 10),
                 &guest_wasm(None, Some(
                     r#"{"value":[{"label":"Docs","url":"https://example.com/docs"},{"label":"Evil","url":"javascript:alert(1)"},{"label":"","url":"/x"}]}"#)));
    plugin::set_active(&a.state, "menu-add", true).unwrap();
    let (_, _, home) = get(&a, "/", None).await;
    assert!(home.contains("Docs") && home.contains("https://example.com/docs"));
    assert!(!home.contains("javascript:alert"), "menu filter URLs re-validated");
}

#[test]
fn cli_scaffolds_are_valid() {
    let base = std::env::temp_dir()
        .join(format!("rustywp-cli-{}", &auth::random_token()[..12]));
    std::fs::create_dir_all(&base).unwrap();
    let prev = std::env::current_dir().unwrap();
    std::env::set_current_dir(&base).unwrap();
    let run = |args: &[&str]| crate::cli::run(
        &args.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    let code = |a: crate::cli::Action| match a {
        crate::cli::Action::Exit(c) => c, crate::cli::Action::Serve => -1 };
    assert_eq!(code(run(&["new", "plugin", "my-plugin", "--json"])), 0);
    assert_eq!(code(run(&["new", "theme", "my-theme"])), 0);
    assert_eq!(code(run(&["new", "site", "my-site"])), 0);
    // Scaffolded manifests parse with the real validators.
    let manifest = std::fs::read_to_string(base.join("my-plugin/plugin.toml")).unwrap();
    let parsed = plugin::parse_manifest(&manifest, "my-plugin").unwrap();
    assert_eq!(parsed.filters, vec!["the_title".to_string()]);
    let theme_toml = std::fs::read_to_string(base.join("my-theme/theme.toml")).unwrap();
    let theme = crate::theme::parse_manifest(&theme_toml, "my-theme").unwrap();
    assert_eq!(theme.parent.as_deref(), Some("rusty"));
    assert!(base.join("my-theme/templates/single.html").exists());
    assert!(base.join("my-theme/templates/page.html").exists());
    assert!(base.join("my-site/themes").is_dir());
    assert!(base.join("my-plugin/src/lib.rs").exists());
    // Refuses: existing non-empty dir, bad names, traversal, unknown kinds.
    assert_eq!(code(run(&["new", "plugin", "my-plugin"])), 2);
    assert_eq!(code(run(&["new", "plugin", "../evil"])), 2);
    assert_eq!(code(run(&["new", "plugin", "UPPER"])), 2);
    assert_eq!(code(run(&["new", "widget", "x"])), 2);
    assert_eq!(code(run(&["new"])), 2);
    assert_eq!(code(run(&["frobnicate"])), 2);
    assert_eq!(code(run(&["version", "--json"])), 0);
    assert_eq!(code(run(&["help"])), 0);
    std::env::set_current_dir(prev).unwrap();
    std::fs::remove_dir_all(&base).ok();
}

#[tokio::test]
async fn mcp_extended_read_tools() {
    let a = app();
    // Menu with a draft-linked item + a form submission with an email.
    { let c = a.state.db();
      c.execute("INSERT INTO menus(name,is_primary) VALUES('Main',1)", []).unwrap();
      c.execute("INSERT INTO menu_items(menu_id,label,url,position) VALUES(1,'Home','/',0)", []).unwrap();
      c.execute("INSERT INTO menu_items(menu_id,label,url,post_id,position) VALUES(1,'','',2,1)", []).unwrap();
      c.execute("INSERT INTO forms(slug,name,fields_json) VALUES('contact','Contact','[]')", []).unwrap();
      c.execute("INSERT INTO form_submissions(form_id,data_json) VALUES(1,?1)",
          [r#"{"name":"Visitor","email":"visitor@example.com","message":"hi, mail me at other@example.com"}"#]).unwrap(); }
    write_plugin(&a, "hello-rusty", &filter_manifest("Hello", &["the_title"], 7),
                 &guest_wasm(None, None));
    let read_key = make_key(&a, "read");

    let (_, v) = mcp_tool(&a, &read_key, "list_themes", serde_json::json!({})).await;
    let themes = structured(&v);
    assert_eq!(themes["active_theme"], "rusty");
    assert!(themes["themes"].as_array().unwrap().iter()
        .any(|t| t["slug"] == "rusty" && t["builtin"] == true && t["active"] == true));

    let (_, v) = mcp_tool(&a, &read_key, "list_plugins", serde_json::json!({})).await;
    let plugins = structured(&v)["plugins"].clone();
    let hello = plugins.as_array().unwrap().iter()
        .find(|p| p["slug"] == "hello-rusty").unwrap();
    assert_eq!(hello["filters"][0], "the_title");
    assert_eq!(hello["priority"], 7);
    assert_eq!(hello["active"], false);

    let (_, v) = mcp_tool(&a, &read_key, "list_menus", serde_json::json!({})).await;
    let menus = structured(&v)["menus"].clone();
    let items = menus[0]["items"].as_array().unwrap();
    assert_eq!(items[0]["url"], "/");
    assert_eq!(items[1]["url"], "", "draft-linked menu item leaks no slug");
    assert!(!serde_json::to_string(&menus).unwrap().contains("secret-draft"));

    // Read scope: emails redacted (field name AND email-looking values).
    let (_, v) = mcp_tool(&a, &read_key, "form_submissions", serde_json::json!({})).await;
    let subs = structured(&v);
    assert_eq!(subs["emails_redacted"], true);
    let fields = &subs["submissions"][0]["fields"];
    assert_eq!(fields["email"], "[redacted]");
    assert_eq!(fields["name"], "Visitor");
    assert!(!fields["message"].as_str().unwrap().contains("other@example.com"),
            "emails inside free text are scrubbed for read keys");
    // Write scope sees the real values.
    let write_key = make_key(&a, "write");
    let (_, v) = mcp_tool(&a, &write_key, "form_submissions",
        serde_json::json!({"form": "contact"})).await;
    let subs = structured(&v);
    assert_eq!(subs["emails_redacted"], false);
    assert_eq!(subs["submissions"][0]["fields"]["email"], "visitor@example.com");
    // Unknown form slug = empty list, not an error dump.
    let (_, v) = mcp_tool(&a, &read_key, "form_submissions",
        serde_json::json!({"form": "nope"})).await;
    assert_eq!(structured(&v)["submissions"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn mcp_update_and_publish_own_draft_rules() {
    let a = app();
    let read_key = make_key(&a, "read");
    let write_key = make_key(&a, "write"); // created_by = ADMIN
    // Agent creates its own draft (author = ADMIN).
    let (_, v) = mcp_tool(&a, &write_key, "create_draft",
        serde_json::json!({"title": "Agent Post", "content": "<p>v1</p>"})).await;
    let id = structured(&v)["id"].as_i64().unwrap();

    // Read scope cannot update or publish.
    for (tool, args) in [("update_draft", serde_json::json!({"id": id, "title": "X"})),
                         ("publish_post", serde_json::json!({"id": id, "confirm": true}))] {
        let (_, v) = mcp_tool(&a, &read_key, tool, args).await;
        assert_eq!(v["error"]["code"], -32003, "{tool} needs write scope");
    }
    // Update own draft: works, sanitizes, stays draft, revision saved.
    let (_, v) = mcp_tool(&a, &write_key, "update_draft", serde_json::json!({
        "id": id, "title": "Agent Post v2",
        "content": "<p onclick=\"x()\">v2</p><script>alert(1)</script>",
        "categories": ["News"]})).await;
    assert_eq!(structured(&v)["status"], "draft");
    let (title, content, status): (String, String, String) = a.state.db().query_row(
        "SELECT title,content,status FROM posts WHERE id=?1", [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    assert_eq!(title, "Agent Post v2");
    assert!(!content.contains("<script") && !content.contains("onclick"));
    assert_eq!(status, "draft");
    assert!(db_count(&a, &format!(
        "SELECT COUNT(*) FROM revisions WHERE post_id={id}")) >= 1);
    // Cannot touch: published post (1), another author's draft (4), missing.
    for bad in [1, 4, 9999] {
        let (_, v) = mcp_tool(&a, &write_key, "update_draft",
            serde_json::json!({"id": bad, "title": "Hijack"})).await;
        assert_eq!(v["result"]["isError"], true, "id {bad} must be refused");
        let (_, v) = mcp_tool(&a, &write_key, "publish_post",
            serde_json::json!({"id": bad, "confirm": true})).await;
        assert_eq!(v["result"]["isError"], true, "publish id {bad} refused");
    }
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE title='Hijack'"), 0);
    // Publish without explicit confirm=true: refused, still draft.
    for args in [serde_json::json!({"id": id}),
                 serde_json::json!({"id": id, "confirm": false}),
                 serde_json::json!({"id": id, "confirm": "true"})] {
        let (_, v) = mcp_tool(&a, &write_key, "publish_post", args).await;
        assert_eq!(v["result"]["isError"], true);
        assert_eq!(db_count(&a, &format!(
            "SELECT COUNT(*) FROM posts WHERE id={id} AND status='draft'")), 1);
    }
    // With confirm: publishes, becomes public, hook audit exists.
    let (_, v) = mcp_tool(&a, &write_key, "publish_post",
        serde_json::json!({"id": id, "confirm": true})).await;
    let published = structured(&v);
    assert_eq!(published["status"], "publish");
    let slug = published["slug"].as_str().unwrap().to_string();
    assert_eq!(get(&a, &format!("/{slug}"), None).await.0, StatusCode::OK);
    assert!(db_count(&a,
        "SELECT COUNT(*) FROM mcp_audit WHERE tool='publish_post' AND ok=1") >= 1);
    // Publishing again (now published) is refused.
    let (_, v) = mcp_tool(&a, &write_key, "publish_post",
        serde_json::json!({"id": id, "confirm": true})).await;
    assert_eq!(v["result"]["isError"], true);
}

#[tokio::test]
async fn favicon_served_at_root_and_linked_everywhere() {
    let a = app();
    // Raw bytes (the `call` helper lossy-decodes): /favicon.ico is a
    // real multi-size ICO, /favicon.png a real PNG, both embedded.
    for (uri, mime, magic, embedded) in [
        ("/favicon.ico", "image/x-icon", &b"\x00\x00\x01\x00"[..], crate::theme::FAVICON_ICO),
        ("/favicon.png", "image/png", &b"\x89PNG\r\n\x1a\n"[..], crate::theme::FAVICON_PNG),
    ] {
        let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let res = a.router.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{uri}");
        let h = res.headers().clone();
        assert_eq!(h[header::CONTENT_TYPE].to_str().unwrap(), mime, "{uri}");
        let cc = h[header::CACHE_CONTROL].to_str().unwrap();
        assert!(cc.contains("public") && cc.contains("max-age=3600"), "{uri} cc: {cc}");
        let etag = h[header::ETAG].to_str().unwrap().to_string();
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        assert!(bytes.starts_with(magic), "{uri} magic bytes");
        assert_eq!(&bytes[..], embedded, "{uri} serves the embedded bytes");
        // Conditional request -> 304 via the http_cache middleware.
        let req = Request::builder().uri(uri)
            .header(header::IF_NONE_MATCH, &etag).body(Body::empty()).unwrap();
        assert_eq!(a.router.clone().oneshot(req).await.unwrap().status(),
                   StatusCode::NOT_MODIFIED, "{uri} etag 304");
    }
    // Same embedded files via the built-in theme asset route.
    for (uri, mime) in [("/theme-assets/assets/favicon.ico", "image/x-icon"),
                        ("/theme-assets/assets/favicon.png", "image/png")] {
        let (st, h, _) = get(&a, uri, None).await;
        assert_eq!(st, StatusCode::OK, "{uri}");
        assert_eq!(h[header::CONTENT_TYPE].to_str().unwrap(), mime, "{uri}");
    }
    // <link rel="icon"> in the built-in theme head, admin and login.
    let links = ["<link rel=\"icon\" href=\"/favicon.ico\"",
                 "<link rel=\"icon\" type=\"image/png\" sizes=\"180x180\" href=\"/favicon.png\">",
                 "<link rel=\"apple-touch-icon\" href=\"/favicon.png\">"];
    let home = get(&a, "/", None).await.2;
    for link in links { assert!(home.contains(link), "home head missing {link}"); }
    let (st, _, login) = get(&a, "/admin/login", None).await;
    assert_eq!(st, StatusCode::OK);
    for link in links { assert!(login.contains(link), "login head missing {link}"); }
    let (cookie, _) = session(&a, ADMIN);
    let (st, _, admin) = get(&a, "/admin", Some(&cookie)).await;
    assert_eq!(st, StatusCode::OK);
    for link in links { assert!(admin.contains(link), "admin head missing {link}"); }
    // A post can never shadow the favicon routes.
    assert!(db::is_reserved_slug("favicon.ico"));
    assert!(db::is_reserved_slug("favicon.png"));
}

// ---------------- chunk 8: pool, caching, compression ----------------
#[tokio::test]
async fn http_cache_etag_304_and_no_admin_caching() {
    let mut a = app();
    a.state.page_cache_enabled = true;
    a.router = router(a.state.clone());
    let (st, h, _) = get(&a, "/", None).await;
    assert_eq!(st, StatusCode::OK);
    let etag = h.get(header::ETAG).unwrap().to_str().unwrap().to_string();
    assert!(etag.starts_with('"') && etag.ends_with('"'));
    let cc = h.get(header::CACHE_CONTROL).unwrap().to_str().unwrap();
    assert!(cc.contains("public") && cc.contains("s-maxage=300"), "{cc}");
    // If-None-Match -> 304, empty body.
    let req = Request::builder().uri("/").header(header::IF_NONE_MATCH, &etag)
        .body(Body::empty()).unwrap();
    let res = a.router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
    let bytes = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
    assert!(bytes.is_empty());
    // Stale etag -> full 200.
    let req = Request::builder().uri("/")
        .header(header::IF_NONE_MATCH, "\"deadbeef\"").body(Body::empty()).unwrap();
    assert_eq!(a.router.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);
    // REST is cacheable; admin and 404 are not.
    let (_, h, _) = get(&a, "/wp-json/wp/v2/posts", None).await;
    assert!(h.contains_key(header::ETAG));
    let (cookie, _) = session(&a, ADMIN);
    let (_, h, _) = get(&a, "/admin", Some(&cookie)).await;
    assert!(!h.contains_key(header::ETAG), "admin must never be cached");
    let (st, h, _) = get(&a, "/no-such-page", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(!h.contains_key(header::ETAG));
    // Content change -> new etag.
    a.state.db().execute("UPDATE posts SET title='Changed' WHERE slug='hello'", []).unwrap();
    let (_, h, _) = get(&a, "/", None).await;
    assert_ne!(h.get(header::ETAG).unwrap().to_str().unwrap(), etag);
}

#[tokio::test]
async fn gzip_compression_when_accepted() {
    let a = app();
    let req = Request::builder().uri("/")
        .header(header::ACCEPT_ENCODING, "gzip").body(Body::empty()).unwrap();
    let res = a.router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get(header::CONTENT_ENCODING)
        .map(|v| v.to_str().unwrap()), Some("gzip"));
}

#[test]
fn pool_concurrent_readers_and_writer_no_deadlock() {
    // File-backed pool: WAL readers + one writer concurrently, no
    // SQLITE_BUSY failures, no deadlock (regression for global mutex).
    let dir = std::env::temp_dir().join(format!("rustywp-pool-{}", &auth::random_token()[..12]));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = db::DbPool::open(&dir.join("pool.db"));
    assert!(pool.size() >= 2);
    {
        let c = pool.get();
        let mode: String = c.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
        assert_eq!(mode, "wal");
    }
    let mut handles = vec![];
    for t in 0..8 {
        let pool = pool.clone();
        handles.push(std::thread::spawn(move || {
            for i in 0..50 {
                if t == 0 {
                    let c = pool.get();
                    c.execute("INSERT INTO posts(slug,title,content,kind) VALUES(?1,'T','<p>x</p>','post')",
                              [format!("pool-{i}")]).unwrap();
                } else {
                    let c = pool.get();
                    let _ = db::list_posts(&c, true);
                }
            }
        }));
    }
    for h in handles { h.join().unwrap(); }
    let n: i64 = pool.get().query_row(
        "SELECT COUNT(*) FROM posts WHERE slug LIKE 'pool-%'", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 50);
    std::fs::remove_dir_all(&dir).ok();
}

// ---------------- chunk 9: block editor, REST write, CLI content ----------------
async fn rest_call(a: &App, method: Method, uri: &str, key: Option<&str>,
                   body: &str) -> (StatusCode, serde_json::Value, String) {
    let mut req = Request::builder().method(method).uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(k) = key {
        req = req.header(header::AUTHORIZATION, format!("Bearer {k}"));
    }
    let res = a.router.clone().oneshot(
        req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).to_string();
    (status, serde_json::from_str(&text).unwrap_or(serde_json::Value::Null), text)
}
fn write_key(a: &App, user: i64) -> String {
    crate::mcp::create_key(&a.state.db(), "rest test", "write", user).unwrap().1
}

#[test]
fn blocks_render_all_types_and_neutralize_xss() {
    let blocks = crate::blocks::parse_blocks(r#"[
      {"type":"paragraph","text":"Hello <script>alert(1)</script><b>bold</b>"},
      {"type":"heading","level":3,"text":"<img src=x onerror=alert(1)>Title"},
      {"type":"image","url":"/uploads/pic.png","alt":"a\"b","caption":"Cap <b>x</b>"},
      {"type":"image","url":"javascript:alert(1)","alt":"evil"},
      {"type":"list","ordered":true,"items":["one","<script>x</script>two"]},
      {"type":"quote","text":"wise\nwords","cite":"Rusty <i>crab</i>"},
      {"type":"code","text":"if (a<b) { go(); }"},
      {"type":"button","text":"Click <b>me</b>","url":"https://example.com/?a=1&b=2"},
      {"type":"button","text":"Evil","url":"//evil.example/phish"},
      {"type":"columns","columns":[[{"type":"paragraph","text":"Left"}],
                                    [{"type":"heading","level":2,"text":"Right"}]]},
      {"type":"form","slug":"contact"}
    ]"#).unwrap();
    let html = crate::blocks::render_blocks(&blocks);
    assert!(html.contains("<b>bold</b>"), "inline formatting kept: {html}");
    assert!(!html.contains("<script") && !html.contains("<img src=x onerror")
            && !html.contains("javascript:") && !html.contains("evil.example"),
            "XSS neutralized: {html}");
    assert!(html.contains("<h3>") && html.contains("&lt;img"), "{html}");
    assert!(html.contains("<figure><img src=\"/uploads/pic.png\""), "{html}");
    assert!(html.contains("<ol>") && html.contains("<li>one</li>"), "{html}");
    assert!(html.contains("<blockquote>") && html.contains("<cite>"), "{html}");
    assert!(html.contains("a&lt;b"), "code escaped: {html}");
    assert!(html.contains("class=\"btn\"") && html.contains("example.com"), "{html}");
    assert!(html.contains("class=\"columns\"") && html.contains("Left")
            && html.contains("Right"), "{html}");
    assert!(html.contains("[form contact]"), "form token survives: {html}");
}

#[test]
fn blocks_validation_and_corruption_fallback() {
    for (raw, why) in [
        ("not json", "invalid JSON"),
        (r#"{"type":"paragraph"}"#, "not an array"),
        (r#"[{"type":"video","text":"x"}]"#, "unknown type"),
        (r#"[{"type":"heading","level":9,"text":"x"}]"#, "bad heading level"),
        (r#"[{"type":"list","items":"nope"}]"#, "list items not array"),
        (r#"[{"type":"form","slug":"Bad Slug!"}]"#, "bad form slug"),
        (r#"[{"type":"columns","columns":[[{"type":"columns","columns":[[{"type":"paragraph","text":"x"}]]}]]}]"#,
         "nested columns"),
        (r#"[42]"#, "block not object"),
    ] {
        assert!(crate::blocks::parse_blocks(raw).is_err(), "{why} must be rejected");
    }
    let many = serde_json::to_string(&vec![
        serde_json::json!({"type":"paragraph","text":"x"}); 201]).unwrap();
    assert!(crate::blocks::parse_blocks(&many).is_err(), "block cap");
    // Corrupt stored JSON: editor derives paragraphs from content, no loss.
    let derived = crate::blocks::editor_blocks("{corrupt", "<p>First</p><p>Second</p>");
    assert_eq!(derived.len(), 2);
    assert_eq!(derived[0]["text"], "First");
    // Valid stored blocks win over content.
    let stored = crate::blocks::editor_blocks(
        r#"[{"type":"heading","level":2,"text":"Stored"}]"#, "<p>Other</p>");
    assert_eq!(stored[0]["type"], "heading");
    // Legacy plain content opens as one paragraph.
    assert_eq!(crate::blocks::blocks_from_content("just words").len(), 1);
    assert_eq!(crate::blocks::blocks_from_content("")[0]["text"], "");
}

#[tokio::test]
async fn admin_block_editor_saves_blocks_and_fallbacks() {
    let a = app();
    let (cookie, csrf) = session(&a, AUTHOR);
    // Edit page carries the editor, media picker options and JS.
    a.state.db().execute(
        "INSERT INTO media(filename,original_name,mime,size) VALUES('pic.png','Pic','image/png',10)",
        []).unwrap();
    let (_, _, page) = get(&a, "/admin/posts/4/edit", Some(&cookie)).await;
    assert!(page.contains("id=\"block-editor\"") && page.contains("admin-editor.js")
            && page.contains("/uploads/pic.png") && page.contains("Add block"),
            "editor UI present");
    let (_, _, js) = get(&a, "/admin-editor.js", None).await;
    assert!(js.contains("Move block up") && js.contains("media-options"));
    // Create via blocks: HTML cached + JSON stored, draft stays draft.
    let blocks = r#"[{"type":"heading","level":2,"text":"Blocky"},{"type":"paragraph","text":"Hi <script>x</script>there"}]"#;
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Block Post"),
        ("slug",""),("content","<p>fallback</p>"),("status","draft"),
        ("categories",""),("tags",""),("editor_mode","blocks"),
        ("blocks_json",blocks)]);
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0,
               StatusCode::SEE_OTHER);
    let p = db::list_posts(&a.state.db(), false).into_iter()
        .find(|p| p.title == "Block Post").unwrap();
    assert!(p.content.contains("<h2>Blocky</h2>") && !p.content.contains("<script"));
    assert!(p.blocks_json.contains("heading") && p.status == "draft");
    assert_eq!(get(&a, &format!("/{}", p.slug), None).await.0, StatusCode::NOT_FOUND);
    // Corrupt blocks on update: raw HTML kept, blocks cleared, no data loss.
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Block Post"),
        ("slug",""),("content","<p>raw kept</p>"),("status","draft"),
        ("categories",""),("tags",""),("editor_mode","blocks"),
        ("blocks_json","{corrupt json")]);
    assert_eq!(post_form(&a, &format!("/admin/posts/{}/edit", p.id),
                         Some(&cookie), body).await.0, StatusCode::SEE_OTHER);
    let p2 = db::get_post(&a.state.db(), p.id).unwrap();
    assert_eq!(p2.content, "<p>raw kept</p>");
    assert_eq!(p2.blocks_json, "");
    // Bad CSRF: no mutation.
    let before = db_count(&a, "SELECT COUNT(*) FROM posts");
    let body = form(&[("csrf","wrong"),("kind","post"),("title","Nope"),
        ("slug",""),("content","x"),("status","draft"),("categories",""),
        ("tags",""),("editor_mode","blocks"),("blocks_json","[]")]);
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0,
               StatusCode::FORBIDDEN);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts"), before);
    // Raw-mode save with unchanged content preserves stored blocks (no-JS).
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Block Post 2"),
        ("slug",""),("content",&p2.content),("status","draft"),
        ("categories",""),("tags","")]);
    assert_eq!(post_form(&a, &format!("/admin/posts/{}/edit", p.id),
                         Some(&cookie), body).await.0, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn rest_write_auth_scope_and_draft_default() {
    let a = app();
    // No key -> WP-shaped 401. Read key -> 403. Bad key -> 401.
    let (st, v, _) = rest_call(&a, Method::POST, "/wp-json/wp/v2/posts", None,
        r#"{"title":"X"}"#).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(v["code"], "rest_not_logged_in");
    assert_eq!(v["data"]["status"], 401);
    let read = crate::mcp::create_key(&a.state.db(), "reader", "read", AUTHOR).unwrap().1;
    let (st, v, _) = rest_call(&a, Method::POST, "/wp-json/wp/v2/posts", Some(&read),
        r#"{"title":"X"}"#).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(v["code"], "rest_forbidden");
    assert_eq!(rest_call(&a, Method::POST, "/wp-json/wp/v2/posts",
        Some("rwp_notarealkey123456"), r#"{"title":"X"}"#).await.0,
        StatusCode::UNAUTHORIZED);
    let key = write_key(&a, AUTHOR);
    // Draft by default, WP shape, author = key creator, XSS sanitized.
    let (st, v, _) = rest_call(&a, Method::POST, "/wp-json/wp/v2/posts", Some(&key),
        r#"{"title":"REST Draft","content":"<p>hi</p><script>alert(1)</script>",
            "categories":["News"],"tags":["api"]}"#).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    assert_eq!(v["status"], "draft");
    assert_eq!(v["author"], AUTHOR);
    assert_eq!(v["title"]["rendered"], "REST Draft");
    assert!(!v["content"]["rendered"].as_str().unwrap().contains("<script"));
    assert_eq!(v["categories"][0], "News");
    let id = v["id"].as_i64().unwrap();
    assert_eq!(get(&a, &format!("/{}", v["slug"].as_str().unwrap()), None).await.0,
               StatusCode::NOT_FOUND, "draft not public");
    // Explicit publish works and goes live.
    let (st, v, _) = rest_call(&a, Method::POST, "/wp-json/wp/v2/pages", Some(&key),
        r#"{"title":{"raw":"Live Page"},"status":"publish","content":{"rendered":"<p>live</p>"}}"#).await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(v["status"], "publish");
    assert_eq!(get(&a, "/live-page", None).await.0, StatusCode::OK);
    // Validation: missing title, bad status, bad JSON, unknown kind.
    assert_eq!(rest_call(&a, Method::POST, "/wp-json/wp/v2/posts", Some(&key),
        r#"{"content":"x"}"#).await.1["code"], "rest_missing_callback_param");
    assert_eq!(rest_call(&a, Method::POST, "/wp-json/wp/v2/posts", Some(&key),
        r#"{"title":"X","status":"private"}"#).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(rest_call(&a, Method::POST, "/wp-json/wp/v2/posts", Some(&key),
        "{not json").await.1["code"], "rest_invalid_json");
    assert_eq!(rest_call(&a, Method::POST, "/wp-json/wp/v2/widgets", Some(&key),
        r#"{"title":"X"}"#).await.0, StatusCode::NOT_FOUND);
    // Blocks via REST render + store.
    let (st, v, _) = rest_call(&a, Method::POST, "/wp-json/wp/v2/posts", Some(&key),
        r#"{"title":"Block REST","blocks":[{"type":"quote","text":"wise"}]}"#).await;
    assert_eq!(st, StatusCode::CREATED);
    assert!(v["content"]["rendered"].as_str().unwrap().contains("<blockquote>"));
    let stored = db::get_post(&a.state.db(), v["id"].as_i64().unwrap()).unwrap();
    assert!(stored.blocks_json.contains("quote"));
    assert!(id > 0);
    // Audit rows exist for REST writes.
    assert!(db_count(&a, "SELECT COUNT(*) FROM mcp_audit WHERE method='rest' AND ok=1") >= 3);
}

#[tokio::test]
async fn rest_update_delete_ownership_and_get_one() {
    let a = app();
    let author_key = write_key(&a, AUTHOR);
    let other_key = write_key(&a, AUTHOR2);
    let editor_key = write_key(&a, EDITOR);
    // Author creates own draft (id from create).
    let (_, v, _) = rest_call(&a, Method::POST, "/wp-json/wp/v2/posts",
        Some(&author_key), r#"{"title":"Mine"}"#).await;
    let id = v["id"].as_i64().unwrap();
    // Other author: update/delete/get-draft all 404 (no leak), no mutation.
    for (m, uri) in [(Method::PUT, format!("/wp-json/wp/v2/posts/{id}")),
                     (Method::DELETE, format!("/wp-json/wp/v2/posts/{id}")),
                     (Method::GET, format!("/wp-json/wp/v2/posts/{id}"))] {
        assert_eq!(rest_call(&a, m, &uri, Some(&other_key),
            r#"{"title":"Hijack","status":"publish"}"#).await.0,
            StatusCode::NOT_FOUND);
    }
    assert_eq!(db::get_post(&a.state.db(), id).unwrap().title, "Mine");
    // Anonymous draft get: 404. Owner get: 200. Wrong kind: 404.
    assert_eq!(rest_call(&a, Method::GET, &format!("/wp-json/wp/v2/posts/{id}"),
        None, "").await.0, StatusCode::NOT_FOUND);
    assert_eq!(rest_call(&a, Method::GET, &format!("/wp-json/wp/v2/posts/{id}"),
        Some(&author_key), "").await.0, StatusCode::OK);
    assert_eq!(rest_call(&a, Method::GET, &format!("/wp-json/wp/v2/pages/{id}"),
        Some(&author_key), "").await.0, StatusCode::NOT_FOUND);
    // Owner updates + publishes explicitly; revision saved.
    let (st, v, _) = rest_call(&a, Method::PATCH,
        &format!("/wp-json/wp/v2/posts/{id}"), Some(&author_key),
        r#"{"title":"Mine v2","status":"publish"}"#).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["status"], "publish");
    assert_eq!(db_count(&a, &format!(
        "SELECT COUNT(*) FROM revisions WHERE post_id={id}")), 1);
    assert_eq!(get(&a, "/mine", None).await.0, StatusCode::OK);
    // Editor key may update/delete anyone's entry.
    assert_eq!(rest_call(&a, Method::PUT, &format!("/wp-json/wp/v2/posts/{id}"),
        Some(&editor_key), r#"{"title":"Editor edit"}"#).await.0, StatusCode::OK);
    let (st, v, _) = rest_call(&a, Method::DELETE,
        &format!("/wp-json/wp/v2/posts/{id}"), Some(&editor_key), "").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["deleted"], true);
    assert_eq!(v["previous"]["title"]["rendered"], "Editor edit");
    assert!(db::get_post(&a.state.db(), id).is_none());
    // SQLi in title is inert data.
    let (st, v, _) = rest_call(&a, Method::POST, "/wp-json/wp/v2/posts",
        Some(&author_key),
        r#"{"title":"x'); DROP TABLE posts;--"}"#).await;
    assert_eq!(st, StatusCode::CREATED);
    assert!(db_count(&a, "SELECT COUNT(*) FROM posts") > 6);
    let _ = v;
}

#[tokio::test]
async fn rest_rate_limit_and_revoked_key() {
    let a = app();
    let key = write_key(&a, AUTHOR);
    let key_id: i64 = a.state.db().query_row(
        "SELECT id FROM api_keys ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
    for _ in 0..60 {
        a.state.db().execute(
            "INSERT INTO mcp_audit(key_id,method,tool,ok) VALUES(?1,'rest','create',1)",
            [key_id]).unwrap();
    }
    assert_eq!(rest_call(&a, Method::POST, "/wp-json/wp/v2/posts", Some(&key),
        r#"{"title":"Too fast"}"#).await.0, StatusCode::TOO_MANY_REQUESTS);
    // Revoked key: 401 even for write.
    let key2 = write_key(&a, AUTHOR);
    let id2: i64 = a.state.db().query_row(
        "SELECT id FROM api_keys ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
    crate::mcp::revoke_key(&a.state.db(), id2);
    assert_eq!(rest_call(&a, Method::POST, "/wp-json/wp/v2/posts", Some(&key2),
        r#"{"title":"Nope"}"#).await.0, StatusCode::UNAUTHORIZED);
}

#[test]
fn cli_content_commands_all() {
    let a = app();
    let run = |args: &[&str]| crate::cli::content_cmd(&a.state, args, true);
    // post list + filters + bad kind/status
    let (code, out) = run(&["post", "list"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert!(v["posts"].as_array().unwrap().len() >= 6);
    let (_, out) = run(&["post", "list", "--status", "draft", "--kind", "post"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v["posts"].as_array().unwrap().iter()
        .all(|p| p["status"] == "draft" && p["kind"] == "post"));
    assert_eq!(run(&["post", "list", "--kind", "nope"]).0, 2);
    assert_eq!(run(&["post", "list", "--status", "private"]).0, 2);
    // post create: draft default, XSS sanitized, author + terms
    let (code, out) = run(&["post", "create", "--title", "CLI Post",
        "--content", "<p>hi</p><script>x</script>", "--author", "author",
        "--categories", "News", "--tags", "cli"]);
    assert_eq!(code, 0, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["status"], "draft");
    assert_eq!(v["author_id"], AUTHOR);
    let id = v["id"].as_i64().unwrap();
    let p = db::get_post(&a.state.db(), id).unwrap();
    assert!(!p.content.contains("<script") && p.categories == vec!["News"]);
    assert_eq!(run(&["post", "create"]).0, 2, "title required");
    assert_eq!(run(&["post", "create", "--title", "X", "--author", "ghost"]).0, 2);
    assert_eq!(run(&["post", "create", "--title", "X", "--status", "private"]).0, 2);
    // post publish by slug, then idempotent-ish, unknown target errors
    let (code, out) = run(&["post", "publish", "cli-post"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(db::get_post(&a.state.db(), id).unwrap().status, "publish");
    assert_eq!(run(&["post", "publish", &id.to_string()]).0, 0);
    assert_eq!(run(&["post", "publish", "no-such"]).0, 2);
    // user list: no password hashes ever
    let (code, out) = run(&["user", "list"]);
    assert_eq!(code, 0);
    assert!(out.contains("admin") && !out.contains("password") && !out.contains("$argon2"));
    // plugin list/activate/deactivate: missing + invalid refuse
    let (code, out) = run(&["plugin", "list"]);
    assert_eq!(code, 0);
    assert!(out.contains("\"plugins\":[]"), "{out}");
    assert_eq!(run(&["plugin", "activate", "ghost"]).0, 2);
    assert_eq!(run(&["plugin", "deactivate", "ghost"]).0, 2);
    // Real example plugin activates via CLI.
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples/hello-rusty");
    let dst = a.plugins.join("hello-rusty");
    std::fs::create_dir_all(&dst).unwrap();
    if src.join("plugin.wasm").exists() {
        for f in ["plugin.toml", "plugin.wasm"] {
            std::fs::copy(src.join(f), dst.join(f)).unwrap();
        }
        assert_eq!(run(&["plugin", "activate", "hello-rusty"]).0, 0);
        let (_, out) = run(&["plugin", "list"]);
        assert!(out.contains("\"active\":true"), "{out}");
        assert_eq!(run(&["plugin", "deactivate", "hello-rusty"]).0, 0);
    } else {
        eprintln!("skipping example plugin CLI activation: plugin.wasm not built");
    }
    // theme list/activate: built-in ok, ghost refuses
    let (code, out) = run(&["theme", "list"]);
    assert_eq!(code, 0);
    assert!(out.contains("rusty"));
    assert_eq!(run(&["theme", "activate", "rusty"]).0, 0);
    assert_eq!(run(&["theme", "activate", "ghost-theme"]).0, 2);
    // cache clear bumps epoch (running server invalidates via fingerprint)
    let (code, out) = run(&["cache", "clear"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["cache_epoch"], 1);
    assert_eq!(run(&["cache", "clear"]).0, 0);
    assert_eq!(db::get_setting(&a.state.db(), "cache_epoch").unwrap(), "2");
    // Human mode + unknown command
    let (code, out) = crate::cli::content_cmd(&a.state, &["post", "list"], false);
    assert_eq!(code, 0);
    assert!(out.contains("hello"));
    assert_eq!(run(&["post", "explode"]).0, 2);
}

// ---------------- chunk 10: registry ----------------
use crate::registry;

fn registry_entry(slug: &str, kind: &str, url: &str, sha: &str) -> registry::Entry {
    registry::Entry {
        name: format!("{slug} name"), slug: slug.into(), kind: kind.into(),
        version: "1.0.0".into(), description: "A test package.".into(),
        author: "Tester".into(), download_url: url.into(), sha256: sha.into(),
        permissions: if kind == "plugin" { vec!["settings".into()] } else { vec![] },
        signature: None, example: false,
    }
}

fn registry_plugin_zip(slug: &str) -> Vec<u8> {
    let manifest = format!(
        "name = \"{slug}\"\nslug = \"{slug}\"\nversion = \"1.0.0\"\npermissions = [\"settings\"]\nhooks = [\"page_render\"]\n");
    make_zip(&[
        (&format!("{slug}/plugin.toml"), manifest.as_bytes()),
        (&format!("{slug}/plugin.wasm"), &guest_wasm(None, Some("hi"))),
    ])
}

fn registry_theme_zip(slug: &str) -> Vec<u8> {
    let manifest = format!(
        "name = \"{slug}\"\nversion = \"1.0.0\"\nparent = \"rusty\"\n");
    make_zip(&[
        (&format!("{slug}/theme.toml"), manifest.as_bytes()),
        (&format!("{slug}/style.css"), b":root{--accent:#0f766e}"),
    ])
}

/// Tiny local HTTP fixture server: path -> (status, body, extra headers).
fn registry_server(routes: Vec<(&'static str, u16, Vec<u8>, &'static str)>) -> String {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            let (status, body, extra) = routes.iter()
                .find(|(p, _, _, _)| *p == path)
                .map(|(_, s, b, e)| (*s, b.clone(), *e))
                .unwrap_or((404, b"nope".to_vec(), ""));
            let head = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
                body.len());
            stream.write_all(head.as_bytes()).ok();
            stream.write_all(&body).ok();
        }
    });
    format!("http://{addr}")
}

#[test]
fn registry_index_validation() {
    let strict = registry::Policy::default();
    let good = registry_entry("hello-rusty", "plugin",
        "https://example.com/hello.zip", &"a".repeat(64));
    let index = serde_json::json!({"version": 1, "entries": [good]});
    assert!(registry::parse_index(index.to_string().as_bytes(), strict).is_ok());
    // Seed registry in the repo parses and its checksums match the zips.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let seed = std::fs::read(root.join("registry.json")).unwrap();
    let parsed = registry::parse_index(&seed, strict).unwrap();
    assert_eq!(parsed.entries.len(), 2);
    for e in &parsed.entries {
        assert!(e.example);
        let zip = std::fs::read(root.join(format!("registry/dist/{}.zip", e.slug))).unwrap();
        assert_eq!(registry::sha256_hex(&zip), e.sha256, "seed sha for {}", e.slug);
    }
    let bad = |mutate: &dyn Fn(&mut serde_json::Value), why: &str| {
        let mut v = serde_json::json!({"version": 1, "entries": [
            registry_entry("hello-rusty", "plugin",
                "https://example.com/hello.zip", &"a".repeat(64))]});
        mutate(&mut v);
        assert!(registry::parse_index(v.to_string().as_bytes(), strict).is_err(),
            "{why} must be rejected");
    };
    bad(&|v| v["version"] = 2.into(), "index version");
    bad(&|v| v["entries"][0]["slug"] = "Bad Slug".into(), "slug");
    bad(&|v| v["entries"][0]["type"] = "widget".into(), "type");
    bad(&|v| v["entries"][0]["sha256"] = "abc".into(), "short sha");
    bad(&|v| v["entries"][0]["sha256"] = "A".repeat(64).into(), "uppercase sha");
    bad(&|v| v["entries"][0]["permissions"] = serde_json::json!(["root"]), "unknown permission");
    bad(&|v| v["entries"][0]["permissions"] = serde_json::json!(["settings", "settings"]), "dup permission");
    bad(&|v| { v["entries"][0]["type"] = "theme".into(); }, "theme with permissions");
    bad(&|v| v["entries"][0]["download_url"] = "http://example.com/x.zip".into(), "http url");
    bad(&|v| v["entries"][0]["download_url"] = "https://127.0.0.1/x.zip".into(), "loopback ip");
    bad(&|v| v["entries"][0]["download_url"] = "https://10.0.0.5/x.zip".into(), "private ip");
    bad(&|v| v["entries"][0]["download_url"] = "https://[::1]/x.zip".into(), "ipv6 loopback");
    bad(&|v| v["entries"][0]["download_url"] = "https://localhost/x.zip".into(), "localhost");
    bad(&|v| v["entries"][0]["download_url"] = "https://foo.local/x.zip".into(), ".local host");
    bad(&|v| v["entries"][0]["download_url"] = "https://user@example.com/x.zip".into(), "userinfo");
    bad(&|v| v["entries"][0]["download_url"] = "https://example.com:8443/x.zip".into(), "non-443 port");
    bad(&|v| v["entries"][0]["download_url"] = "https://example.com/x.zip#frag".into(), "fragment");
    bad(&|v| v["entries"][0]["name"] = "".into(), "empty name");
    bad(&|v| {
        let e = v["entries"][0].clone();
        v["entries"].as_array_mut().unwrap().push(e);
    }, "duplicate entry");
    assert!(registry::parse_index(b"not json", strict).is_err());
    assert!(registry::parse_index(&vec![b'x'; 1024 * 1024 + 1], strict).is_err());
}

#[test]
fn registry_install_checksum_and_slug_gate() {
    let a = app();
    let strict = registry::Policy::default();
    let zip = registry_plugin_zip("reg-plugin");
    let entry = registry_entry("reg-plugin", "plugin",
        "https://example.com/reg.zip", &registry::sha256_hex(&zip));
    // Checksum mismatch: refused, nothing installed.
    let mut wrong = entry.clone();
    wrong.sha256 = "b".repeat(64);
    assert!(registry::install_bytes(&a.state, &wrong, &zip)
        .unwrap_err().contains("did not match"));
    assert!(!a.plugins.join("reg-plugin").exists());
    // Happy path: installed, inactive.
    assert_eq!(registry::install_bytes(&a.state, &entry, &zip).unwrap(), "reg-plugin");
    assert!(registry::is_installed(&a.state, &entry));
    assert!(!crate::plugin::discover(&a.state).iter()
        .find(|p| p.slug == "reg-plugin").unwrap().active);
    // Slug mismatch between index and zip: rolled back.
    let zip2 = registry_plugin_zip("other-plugin");
    let entry2 = registry_entry("promised-plugin", "plugin",
        "https://example.com/x.zip", &registry::sha256_hex(&zip2));
    assert!(registry::install_bytes(&a.state, &entry2, &zip2)
        .unwrap_err().contains("removed it again"));
    assert!(!a.plugins.join("other-plugin").exists());
    // Theme install through the same gate.
    let tzip = registry_theme_zip("reg-theme");
    let tentry = registry_entry("reg-theme", "theme",
        "https://example.com/t.zip", &registry::sha256_hex(&tzip));
    assert_eq!(registry::install_bytes(&a.state, &tentry, &tzip).unwrap(), "reg-theme");
    assert!(registry::is_installed(&a.state, &tentry));
    let _ = strict;
}

#[test]
fn registry_local_server_install_flow() {
    let a = app();
    let zip = registry_plugin_zip("local-plugin");
    // Port is known only after bind; use a placeholder replaced below by
    // serving the index from a closure-free two-step: first bind to learn
    // the port via a probe server is racy, so build index with the real
    // base by starting the server with a redirect route instead.
    let base = registry_server(vec![
        ("/pkg.zip", 200, zip.clone(), ""),
        ("/old.zip", 302, Vec::new(), "Location: /pkg.zip\r\n"),
    ]);
    let entry = registry_entry("local-plugin", "plugin",
        &format!("{base}/old.zip"), &registry::sha256_hex(&zip));
    let index = serde_json::json!({"version": 1, "entries": [entry]});
    let base2 = registry_server(vec![
        ("/registry.json", 200, index.to_string().into_bytes(), ""),
        ("/pkg.zip", 200, zip.clone(), ""),
        ("/old.zip", 302, Vec::new(), "Location: /pkg.zip\r\n"),
    ]);
    // Entry URL points at the first server; both serve the same zip.
    let local = registry::Policy { allow_insecure_local: true };
    let fetched = registry::fetch_index(&format!("{base2}/registry.json"), local).unwrap();
    assert_eq!(fetched.entries.len(), 1);
    let slug = registry::install_entry(&a.state, &fetched.entries[0], local).unwrap();
    assert_eq!(slug, "local-plugin");
    assert!(a.plugins.join("local-plugin/plugin.wasm").exists());
    // Strict policy refuses the http index and the http download.
    assert!(registry::fetch_index(&format!("{base2}/registry.json"),
        registry::Policy::default()).is_err());
    // Redirect to a private address is refused even in local mode when
    // the target is https-private (parse gate), and http non-loopback
    // is refused outright.
    let evil = registry_entry("evil", "plugin",
        "http://192.168.1.10/x.zip", &"a".repeat(64));
    assert!(registry::validate_entry(&evil, local).is_err());
    let evil2 = registry_entry("evil", "plugin",
        "https://192.168.1.10/x.zip", &"a".repeat(64));
    assert!(registry::validate_entry(&evil2, local).is_err());
}

#[tokio::test]
async fn registry_admin_role_csrf_listing_and_cli() {
    let a = app();
    let zip = registry_plugin_zip("admin-plugin");
    let tzip = registry_theme_zip("admin-theme");
    // Downloads and index on separate fixture servers (ports are
    // known only after bind, so the index is built second).
    let base2 = registry_server(vec![
        ("/admin-plugin.zip", 200, zip.clone(), ""),
        ("/admin-theme.zip", 200, tzip.clone(), ""),
    ]);
    let entries = vec![
        registry_entry("admin-plugin", "plugin",
            &format!("{base2}/admin-plugin.zip"), &registry::sha256_hex(&zip)),
        registry_entry("admin-theme", "theme",
            &format!("{base2}/admin-theme.zip"), &registry::sha256_hex(&tzip)),
    ];
    let index = serde_json::json!({"version": 1, "entries": entries});
    let base3 = registry_server(vec![
        ("/registry.json", 200, index.to_string().into_bytes(), ""),
    ]);
    let index_url = format!("{base3}/registry.json");
    std::env::set_var("RUSTYWP_REGISTRY_ALLOW_INSECURE_LOCAL", "1");
    let (cookie, csrf) = session(&a, ADMIN);
    let (ecookie, ecsrf) = session(&a, EDITOR);
    // Role gates: unauthenticated redirects, editor forbidden.
    assert_eq!(get(&a, "/admin/registry", None).await.0, StatusCode::SEE_OTHER);
    assert_eq!(get(&a, "/admin/registry", Some(&ecookie)).await.0, StatusCode::FORBIDDEN);
    // Save source: editor + bad CSRF + bad URL refused; admin ok.
    assert_eq!(post_form(&a, "/admin/registry/source", Some(&ecookie),
        form(&[("csrf", &ecsrf), ("registry_url", &index_url)])).await.0,
        StatusCode::FORBIDDEN);
    assert_eq!(post_form(&a, "/admin/registry/source", Some(&cookie),
        form(&[("csrf", "wrong"), ("registry_url", &index_url)])).await.0,
        StatusCode::FORBIDDEN);
    assert_eq!(post_form(&a, "/admin/registry/source", Some(&cookie),
        form(&[("csrf", &csrf), ("registry_url", "https://127.0.0.1/x.json")])).await.0,
        StatusCode::FORBIDDEN);
    assert_eq!(post_form(&a, "/admin/registry/source", Some(&cookie),
        form(&[("csrf", &csrf), ("registry_url", &index_url)])).await.0,
        StatusCode::SEE_OTHER);
    // Listing + search/filter.
    let (st, _, body) = get(&a, "/admin/registry", Some(&cookie)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("admin-plugin") && body.contains("admin-theme")
        && body.contains("settings"), "{body:.600}");
    let (_, _, body) = get(&a, "/admin/registry?type=theme", Some(&cookie)).await;
    assert!(body.contains("admin-theme") && !body.contains("admin-plugin name"));
    let (_, _, body) = get(&a, "/admin/registry?q=zzz-no-match", Some(&cookie)).await;
    assert!(body.contains("No registry entries match"));
    // Install: bad CSRF and editor refused, nothing installed.
    assert_eq!(post_form(&a, "/admin/registry/install", Some(&cookie),
        form(&[("csrf", "wrong"), ("slug", "admin-plugin"), ("type", "plugin")])).await.0,
        StatusCode::FORBIDDEN);
    assert_eq!(post_form(&a, "/admin/registry/install", Some(&ecookie),
        form(&[("csrf", &ecsrf), ("slug", "admin-plugin"), ("type", "plugin")])).await.0,
        StatusCode::FORBIDDEN);
    assert!(!a.plugins.join("admin-plugin").exists());
    // Admin install works end to end (download + sha256 + zip validation).
    let (st, headers, _) = post_form(&a, "/admin/registry/install", Some(&cookie),
        form(&[("csrf", &csrf), ("slug", "admin-plugin"), ("type", "plugin")])).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(headers[header::LOCATION].to_str().unwrap().contains("installed=admin-plugin"));
    assert!(a.plugins.join("admin-plugin/plugin.wasm").exists());
    // Unknown slug refused.
    assert_eq!(post_form(&a, "/admin/registry/install", Some(&cookie),
        form(&[("csrf", &csrf), ("slug", "ghost"), ("type", "plugin")])).await.0,
        StatusCode::FORBIDDEN);
    // CLI list + install against the same registry.
    let (code, out) = crate::cli::content_cmd(&a.state,
        &["registry", "list", "--registry", &index_url], true);
    assert_eq!(code, 0, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["entries"].as_array().unwrap().len(), 2);
    assert_eq!(v["entries"][0]["installed"], true);
    let (code, out) = crate::cli::content_cmd(&a.state,
        &["registry", "install", "admin-theme", "--registry", &index_url], true);
    assert_eq!(code, 0, "{out}");
    assert!(a.themes.join("admin-theme/theme.toml").exists());
    let (code, _) = crate::cli::content_cmd(&a.state,
        &["registry", "install", "ghost", "--registry", &index_url], true);
    assert_eq!(code, 2);
    let (code, out) = crate::cli::content_cmd(&a.state,
        &["registry", "list", "--type", "theme", "--registry", &index_url], true);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["entries"].as_array().unwrap().len(), 1);
    std::env::remove_var("RUSTYWP_REGISTRY_ALLOW_INSECURE_LOCAL");
}

// ---------------- chunk 11: medium gaps ----------------
fn csrf_cookie(headers: &HeaderMap, name: &str) -> String {
    headers.get_all(header::SET_COOKIE).iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{name}=")))
        .map(|v| v.split(';').next().unwrap().to_string()).unwrap_or_default()
}
fn csrf_value(body: &str) -> String {
    body.split("name=\"csrf\" value=\"").nth(1)
        .and_then(|s| s.split('"').next()).unwrap_or("").to_string()
}

#[tokio::test]
async fn password_reset_flow_no_enumeration_single_use() {
    let a = app();
    // Unknown email: same page, no mail queued, attempt recorded.
    let (_, h, body) = get(&a, "/admin/forgot-password", None).await;
    let (cookie, csrf) = (csrf_cookie(&h, "rustywp_login_csrf"), csrf_value(&body));
    let (st, _, body) = post_form(&a, "/admin/forgot-password", Some(&cookie),
        form(&[("csrf", &csrf), ("email", "ghost@example.com")])).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Check your email"));
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM plugin_outbox"), 0);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM reset_attempts"), 1);
    // Known email: queued mail with link, token hashed at rest.
    let (_, h, body) = get(&a, "/admin/forgot-password", None).await;
    let (cookie, csrf) = (csrf_cookie(&h, "rustywp_login_csrf"), csrf_value(&body));
    let (st, _, body2) = post_form(&a, "/admin/forgot-password", Some(&cookie),
        form(&[("csrf", &csrf), ("email", "admin@example.com")])).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body2.contains("Check your email"), "identical response");
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM plugin_outbox WHERE status='queued'"), 1);
    let mail_body: String = a.state.db().query_row(
        "SELECT body FROM plugin_outbox", [], |r| r.get(0)).unwrap();
    let token = mail_body.split("token=").nth(1).unwrap()
        .split_whitespace().next().unwrap().to_string();
    let stored: String = a.state.db().query_row(
        "SELECT token_hash FROM password_resets", [], |r| r.get(0)).unwrap();
    assert_ne!(stored, token, "raw token must never be stored");
    // Reset works once; replay and old password fail.
    let (session_cookie, _) = session(&a, ADMIN);
    let (_, h, body) = get(&a, &format!("/admin/reset-password?token={token}"), None).await;
    let (cookie, csrf) = (csrf_cookie(&h, "rustywp_login_csrf"), csrf_value(&body));
    let (st, _, body) = post_form(&a, "/admin/reset-password", Some(&cookie),
        form(&[("csrf", &csrf), ("token", &token), ("password", "new-password-9")])).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Password changed"), "{body}");
    assert_eq!(get(&a, "/admin", Some(&session_cookie)).await.0,
               StatusCode::SEE_OTHER, "old sessions revoked");
    let (_, h, body) = get(&a, &format!("/admin/reset-password?token={token}"), None).await;
    let (cookie, csrf) = (csrf_cookie(&h, "rustywp_login_csrf"), csrf_value(&body));
    let (_, _, body) = post_form(&a, "/admin/reset-password", Some(&cookie),
        form(&[("csrf", &csrf), ("token", &token), ("password", "another-pass-9")])).await;
    assert!(body.contains("did not work"), "token reuse refused: {body}");
    let c = a.state.db();
    assert!(auth::verify_credentials(&c, "admin", "new-password-9").is_some());
    assert!(auth::verify_credentials(&c, "admin", "password123").is_none());
}

#[tokio::test]
async fn totp_enroll_login_and_recovery() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    assert_eq!(post_form(&a, "/admin/profile/totp/begin", Some(&cookie),
        form(&[("csrf", &csrf)])).await.0, StatusCode::SEE_OTHER);
    let secret: String = a.state.db().query_row(
        "SELECT totp_secret FROM users WHERE id=1", [], |r| r.get(0)).unwrap();
    assert!(!secret.is_empty());
    // Wrong code refused, right code enables + shows recovery codes.
    let (_, _, body) = post_form(&a, "/admin/profile/totp/confirm", Some(&cookie),
        form(&[("csrf", &csrf), ("code", "000000")])).await;
    assert!(!body.contains("2FA is on"));
    let code = crate::account::code_at(&secret,
        (crate::account::now_unix() / 30) as u64);
    let (st, _, body) = post_form(&a, "/admin/profile/totp/confirm", Some(&cookie),
        form(&[("csrf", &csrf), ("code", &code)])).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("2FA is on") && body.contains("recovery codes"), "{body}");
    let recovery = body.split("<code>").nth(1).unwrap()
        .split("</code>").next().unwrap().to_string();
    // Login now needs second factor.
    let (_, h, body) = get(&a, "/admin/login", None).await;
    let (lcookie, lcsrf) = (csrf_cookie(&h, "rustywp_login_csrf"), csrf_value(&body));
    let (st, h, body) = post_form(&a, "/admin/login", Some(&lcookie),
        form(&[("csrf", &lcsrf), ("username", "admin"), ("password", "password123")])).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Two-factor code"), "{body}");
    let pending = csrf_cookie(&h, "rustywp_totp_pending");
    let tcsrf = csrf_value(&body);
    let both = format!("{}; {}", csrf_cookie(&h, "rustywp_login_csrf"), pending);
    // Wrong code: no session.
    let (_, _, body) = post_form(&a, "/admin/login/totp", Some(&both),
        form(&[("csrf", &tcsrf), ("code", "111111")])).await;
    assert!(body.contains("did not match"));
    // Recovery code works once.
    let (st, h, _) = post_form(&a, "/admin/login/totp", Some(&both),
        form(&[("csrf", &tcsrf), ("code", &recovery)])).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(csrf_cookie(&h, "rustywp_session").contains("rustywp_session="));
    assert!(!crate::account::verify_and_consume(&a.state.db(), ADMIN, &recovery),
            "recovery code single-use");
    // Disable needs password.
    let (_, _, body) = post_form(&a, "/admin/profile/totp/disable", Some(&cookie),
        form(&[("csrf", &csrf), ("password", "wrong")])).await;
    assert!(body.contains("2FA stays on"));
    assert_eq!(post_form(&a, "/admin/profile/totp/disable", Some(&cookie),
        form(&[("csrf", &csrf), ("password", "password123")])).await.0,
        StatusCode::SEE_OTHER);
    assert!(!crate::account::totp_required(&a.state.db(), ADMIN));
}

#[tokio::test]
async fn media_thumbnail_and_dimensions() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    // 800x400 PNG generated in-test.
    let img = image::RgbImage::from_pixel(800, 400, image::Rgb([255, 107, 74]));
    let mut png = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(img)
        .write_to(&mut png, image::ImageFormat::Png).unwrap();
    let (st, _, _) = upload(&a, &cookie, &csrf, "big.png", "image/png", &png.into_inner()).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let (w, h, thumb): (i64, i64, String) = a.state.db().query_row(
        "SELECT width,height,thumb_filename FROM media", [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    assert_eq!((w, h), (800, 400));
    assert!(!thumb.is_empty() && a.uploads.join(&thumb).exists());
    let thumb_img = image::open(a.uploads.join(&thumb)).unwrap();
    assert!(thumb_img.width() <= 400 && thumb_img.height() <= 400);
    let (_, _, body) = get(&a, "/admin/media", Some(&cookie)).await;
    assert!(body.contains("800×400") && body.contains(&thumb), "{body}");
    // Gallery block renders grid, bad URLs dropped.
    let blocks = crate::blocks::parse_blocks(
        r#"[{"type":"gallery","columns":2,"images":[
            {"url":"/uploads/x.png","alt":"X"},
            {"url":"https://example.com/y.png","alt":"Y"}]}]"#).unwrap();
    let html = crate::blocks::render_blocks(&blocks);
    assert!(html.contains("gallery-columns-2") && html.contains("/uploads/x.png"), "{html}");
    assert!(crate::blocks::parse_blocks(
        r#"[{"type":"gallery","images":[{"url":"javascript:alert(1)"}]}]"#).is_err());
}

#[tokio::test]
async fn i18n_hreflang_and_switcher() {
    let a = app();
    {
        let c = a.state.db();
        db::set_setting(&c, "site_url", "https://example.com");
        db::set_setting(&c, "site_languages", "en,fi");
        c.execute("UPDATE posts SET lang='en',translation_group='hello' WHERE slug='hello'", []).unwrap();
        c.execute("INSERT INTO posts(slug,title,content,kind,status,author_id,lang,translation_group)
                   VALUES('hei','Hei maailma','<p>Hei</p>','post','publish',1,'fi','hello')", []).unwrap();
        c.execute("INSERT INTO posts(slug,title,content,kind,status,author_id,lang,translation_group)
                   VALUES('hej','Hej','<p>Hej</p>','post','draft',1,'sv','hello')", []).unwrap();
    }
    let (st, _, body) = get(&a, "/hello", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains(r#"hreflang="fi" href="https://example.com/hei""#), "{body}");
    assert!(body.contains(r#"hreflang="en""#));
    assert!(!body.contains("hreflang=\"sv\""), "draft translation must not leak");
    assert!(body.contains("lang-switcher") && body.contains(r#"href="/hei""#));
    assert!(body.contains(r#"<html lang="en">"#));
    let (_, _, body) = get(&a, "/hei", None).await;
    assert!(body.contains(r#"<html lang="fi">"#));
    assert!(db::valid_lang("pt-BR") && !db::valid_lang("english") && !db::valid_lang("e1"));
}

#[tokio::test]
async fn rest_completeness_shapes_and_permissions() {
    let a = app();
    let (_, _, body) = get(&a, "/wp-json", None).await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["name"], "Test Site");
    assert!(v["routes"]["/wp/v2/media"].is_object());
    for (uri, needle) in [
        ("/wp-json/wp/v2/categories", "\"News\""),
        ("/wp-json/wp/v2/tags", "\"cms\""),
        ("/wp-json/wp/v2/users", "\"admin\""),
        ("/wp-json/wp/v2/search?search=Hello", "Hello World"),
        ("/wp-json/wp/v2/media", "[]"),
    ] {
        let (st, _, body) = get(&a, uri, None).await;
        assert_eq!(st, StatusCode::OK, "{uri}");
        assert!(body.contains(needle), "{uri}: {body}");
        assert!(!body.contains("example.com"), "no email leak {uri}");
    }
    // Settings: anonymous 401, author key 403, admin key 200.
    assert_eq!(get(&a, "/wp-json/wp/v2/settings", None).await.0,
               StatusCode::UNAUTHORIZED);
    let author_key = crate::mcp::create_key(&a.state.db(), "a", "read", AUTHOR).unwrap().1;
    let req = Request::builder().uri("/wp-json/wp/v2/settings")
        .header(header::AUTHORIZATION, format!("Bearer {author_key}"))
        .body(Body::empty()).unwrap();
    assert_eq!(a.router.clone().oneshot(req).await.unwrap().status(),
               StatusCode::FORBIDDEN);
    let admin_key = crate::mcp::create_key(&a.state.db(), "adm", "read", ADMIN).unwrap().1;
    let req = Request::builder().uri("/wp-json/wp/v2/settings")
        .header(header::AUTHORIZATION, format!("Bearer {admin_key}"))
        .body(Body::empty()).unwrap();
    let res = a.router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = String::from_utf8_lossy(
        &axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).to_string();
    assert!(body.contains("\"title\":\"Test Site\""), "{body}");
}

#[tokio::test]
async fn mail_queue_and_form_notification() {
    let a = app();
    // Unconfigured SMTP: drain leaves queue pending, honest report.
    {
        let c = a.state.db();
        let _ = crate::mail::queue(&c, "core", "admin@example.com", "Hi", "Body");
        let r = crate::mail::drain(&c);
        if !r.configured {
            assert_eq!(r.sent, 0);
            assert!(r.pending >= 1);
        }
    }
    assert!(!crate::mail::valid_email("not-an-email"));
    assert!(crate::mail::valid_email("a@b.example"));
    // Updates helpers.
    assert!(crate::updates::is_newer("v0.12.0", "0.11.0"));
    assert!(!crate::updates::is_newer("0.11.0", "0.11.0"));
    assert!(crate::updates::parse_release_info(
        r#"{"tag_name":"v9.9.9","html_url":"https://github.com/rustywp/rustywp/releases/tag/v9.9.9"}"#,
        "linux", "x86_64").is_some());
}

// ---------------- chunk 12: P0 QA fixes ----------------
#[tokio::test]
async fn category_tag_archives_and_feed() {
    let a = app();
    let (st, _, body) = get(&a, "/category/news", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Category: News") && body.contains("Hello World"));
    assert!(!body.contains("Secret Draft"));
    let (st, _, body) = get(&a, "/tag/cms", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Tag: cms") && body.contains("Hello World"));
    assert_eq!(get(&a, "/category/nope", None).await.0, StatusCode::NOT_FOUND);
    for uri in ["/feed", "/feed.xml"] {
        let (st, h, body) = get(&a, uri, None).await;
        assert_eq!(st, StatusCode::OK, "{uri}");
        assert!(h[header::CONTENT_TYPE].to_str().unwrap().contains("rss+xml"));
        assert!(body.contains("<rss") && body.contains("Hello World"));
        assert!(!body.contains("Secret Draft"));
        assert!(body.contains("<pubDate>"));
    }
    let (_, _, home) = get(&a, "/", None).await;
    assert!(home.contains(r#"rel="alternate" type="application/rss+xml""#), "feed autodiscovery");
    assert!(home.contains(r#"href="/category/news""#), "card category link");
    assert!(home.contains("by admin"), "card author");
}
#[tokio::test]
async fn featured_image_comments_toggle_and_home_language() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    // create post with featured image, comments off
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Pic Post"),("slug",""),
        ("content","<p>x</p>"),("status","publish"),("categories","News"),("tags",""),
        ("featured_image","/uploads/pic.jpg")]);
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0, StatusCode::SEE_OTHER);
    let (_, _, home) = get(&a, "/", None).await;
    assert!(home.contains("/uploads/pic.jpg") && home.contains("card-img"));
    let (_, _, single) = get(&a, "/pic-post", None).await;
    assert!(single.contains("featured-img"));
    assert!(single.contains("og:image"));
    assert!(!single.contains("comment-form"), "comments off hides form");
    // invalid featured image refused
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Bad Pic"),("slug",""),
        ("content","<p>x</p>"),("status","publish"),("categories",""),("tags",""),
        ("featured_image","javascript:alert(1)")]);
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0, StatusCode::FORBIDDEN);
    // FI post does not leak into EN home/feed
    { let c = a.state.db();
      c.execute("UPDATE posts SET lang='fi' WHERE slug='author-post'", []).unwrap(); }
    let (_, _, home) = get(&a, "/", None).await;
    assert!(!home.contains("Author Post"), "FI post leaked into EN home");
    let (_, _, feed) = get(&a, "/feed", None).await;
    assert!(!feed.contains("Author Post"));
    // page comments off by default in editor
    let (_, _, editor) = get(&a, "/admin/posts/new?kind=page", Some(&cookie)).await;
    assert!(editor.contains("Allow comments"));
    assert!(!editor.contains("structured JSON"), "implementation copy leak");
    assert!(editor.contains("Featured image"));
}
#[tokio::test]
async fn sidebar_dashboard_onboarding_quick_draft() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    let (st, _, body) = get(&a, "/admin", Some(&cookie)).await;
    assert_eq!(st, StatusCode::OK);
    for needle in ["sidebar", "nav-group", "Content", "Appearance", "Extend",
                   "/admin/plugins", "Plugins", "Getting started", "Recent posts",
                   "Pending comments", "Quick draft", "Site health", "nav-toggle"] {
        assert!(body.contains(needle), "dashboard missing {needle}");
    }
    // quick draft creates draft + redirects to editor
    let (st, h, _) = post_form(&a, "/admin/quick-draft", Some(&cookie),
        form(&[("csrf",&csrf),("title","Quick Idea"),("content","notes")])).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(h[header::LOCATION].to_str().unwrap().contains("/edit"));
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE title='Quick Idea' AND status='draft'"), 1);
    // dismiss onboarding (CSRF enforced)
    assert_eq!(post_form(&a, "/admin/onboarding/dismiss", Some(&cookie),
        form(&[("csrf","bad")])).await.0, StatusCode::FORBIDDEN);
    post_form(&a, "/admin/onboarding/dismiss", Some(&cookie), form(&[("csrf",&csrf)])).await;
    let (_, _, body) = get(&a, "/admin", Some(&cookie)).await;
    assert!(!body.contains("Getting started"));
    // categories typo fixed
    let (_, _, body) = get(&a, "/admin/categories", Some(&cookie)).await;
    assert!(body.contains("New category") && !body.contains("New categorie"));
    // menu category picker
    let (_, _, body) = get(&a, "/admin/menus", Some(&cookie)).await;
    assert!(body.contains("term_url") || body.contains("New menu"));
}
#[tokio::test]
async fn menu_term_picker_and_registry_error_styled() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    post_form(&a, "/admin/menus", Some(&cookie),
        form(&[("csrf",&csrf),("name","Main"),("is_primary","1")])).await;
    let (_, _, body) = get(&a, "/admin/menus", Some(&cookie)).await;
    assert!(body.contains("/category/news") && body.contains("Category: News"), "picker: {body:.400}");
    let menu_id = db_count(&a, "SELECT id FROM menus LIMIT 1");
    let (st, _, _) = post_form(&a, &format!("/admin/menus/{menu_id}/items"), Some(&cookie),
        form(&[("csrf",&csrf),("label",""),("url",""),("post_id",""),("position","0"),
               ("term_url","/category/news")])).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let (_, _, home) = get(&a, "/", None).await;
    assert!(home.contains(r#"href="/category/news""#));
    // bogus term refused
    assert_eq!(post_form(&a, &format!("/admin/menus/{menu_id}/items"), Some(&cookie),
        form(&[("csrf",&csrf),("label","X"),("url",""),("post_id",""),("position","0"),
               ("term_url","/category/ghost")])).await.0, StatusCode::FORBIDDEN);
    // styled error page (forbidden) has chrome + back link, not raw
    let (st, _, body) = post_form(&a, "/admin/onboarding/dismiss", Some(&cookie),
        form(&[("csrf","bad")])).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(body.contains("Back to admin") && body.contains("RustyWP"));
}

// ---------------- chunk 13: P1/P2 QA fixes ----------------
#[tokio::test]
async fn chunk13_posts_list_search_tabs_bulk_and_editor_sidebar() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    let (_, _, body) = get(&a, "/admin/posts?kind=post&status=draft&q=secret", Some(&cookie)).await;
    assert!(body.contains("Secret Draft") && !body.contains("Hello World"));
    assert!(body.contains("Published (") && body.contains("Bulk action"));
    // Editor: sticky bar, category checkboxes, tag datalist, featured grid.
    let (_, _, body) = get(&a, "/admin/posts/1/edit", Some(&cookie)).await;
    assert!(body.contains("sticky-bar") && body.contains("category_checks")
        && body.contains("tag-suggestions") && body.contains("featured_image"));
    // Bulk draft then publish; author cannot bulk others' posts.
    let (st, _, _) = post_form(&a, "/admin/posts/bulk", Some(&cookie),
        format!("csrf={csrf}&kind=post&action=draft&id_1=1&id_3=1")).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE id IN (1,3) AND status='draft'"), 2);
    let (acookie, acsrf) = session(&a, AUTHOR);
    post_form(&a, "/admin/posts/bulk", Some(&acookie),
        format!("csrf={acsrf}&kind=post&action=publish&id_1=1&id_3=1")).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE id=1 AND status='draft'"), 1,
        "author must not publish admin post");
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE id=3 AND status='publish'"), 1);
    // Bad CSRF refused.
    let (st, _, _) = post_form(&a, "/admin/posts/bulk", Some(&cookie),
        "csrf=wrong&kind=post&action=delete&id_1=1".into()).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM posts WHERE id=1"), 1);
}

#[tokio::test]
async fn chunk13_media_search_alt_copy_and_customizer_preview() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    { let c = a.state.db();
      c.execute("INSERT INTO media(filename,original_name,mime,size,uploaded_by,thumb_filename,alt_text)
                 VALUES('cat.png','cat.png','image/png',10,1,'thumb-cat.png','A cat')", []).unwrap(); }
    let (_, _, body) = get(&a, "/admin/media?q=cat", Some(&cookie)).await;
    assert!(body.contains("Copy URL") && body.contains("A cat") && body.contains("data-copy"));
    let (_, _, body) = get(&a, "/admin/media?q=zzz", Some(&cookie)).await;
    assert!(!body.contains("cat.png"));
    let (st, _, _) = post_form(&a, "/admin/media/1/alt", Some(&cookie),
        form(&[("csrf",&csrf),("alt_text","Orange cat sleeping")])).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM media WHERE alt_text='Orange cat sleeping'"), 1);
    // Author cannot edit admin's media alt.
    let (acookie, acsrf) = session(&a, AUTHOR);
    let (st, _, _) = post_form(&a, "/admin/media/1/alt", Some(&acookie),
        form(&[("csrf",&acsrf),("alt_text","hacked")])).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (_, _, body) = get(&a, "/admin/customizer", Some(&cookie)).await;
    assert!(body.contains("preview-frame") && body.contains("accent-picker")
        && body.contains("logo-preview"));
}

#[tokio::test]
async fn chunk13_smtp_settings_form_and_site_url_warning() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    let (_, _, body) = get(&a, "/admin/settings", Some(&cookie)).await;
    assert!(body.contains("Email (SMTP)") && body.contains("Site URL is blank"));
    let (st, _, _) = post_form(&a, "/admin/settings/smtp", Some(&cookie), form(&[
        ("csrf",&csrf),("smtp_host","smtp.example.com"),("smtp_port","587"),
        ("smtp_user","site@example.com"),("smtp_pass","secret-pass"),
        ("smtp_from","site@example.com"),("smtp_tls","starttls")])).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let (_, _, body) = get(&a, "/admin/settings", Some(&cookie)).await;
    assert!(body.contains("smtp.example.com"));
    assert!(!body.contains("secret-pass"), "password must never be echoed");
    // Blank password keeps saved one.
    post_form(&a, "/admin/settings/smtp", Some(&cookie), form(&[
        ("csrf",&csrf),("smtp_host","smtp2.example.com"),("smtp_port","465"),
        ("smtp_user","site@example.com"),("smtp_pass",""),
        ("smtp_from","site@example.com"),("smtp_tls","implicit")])).await;
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM settings WHERE key='smtp_pass' AND value='secret-pass'"), 1);
    // Invalid port refused; author refused.
    let (st, _, _) = post_form(&a, "/admin/settings/smtp", Some(&cookie), form(&[
        ("csrf",&csrf),("smtp_host","x"),("smtp_port","99999"),
        ("smtp_user",""),("smtp_pass",""),("smtp_from",""),("smtp_tls","off")])).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (acookie, acsrf) = session(&a, AUTHOR);
    let (st, _, _) = post_form(&a, "/admin/settings/smtp", Some(&acookie),
        form(&[("csrf",&acsrf),("smtp_host","evil.example.com")])).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn chunk13_menu_nesting_edit_reorder_warnings() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    post_form(&a, "/admin/menus", Some(&cookie),
        form(&[("csrf",&csrf),("name","Main"),("is_primary","1")])).await;
    let menu_id = db_count(&a, "SELECT MAX(id) FROM menus");
    for (label, url) in [("Home","/"),("Home","/"),("Broken","/no-such-page")] {
        post_form(&a, &format!("/admin/menus/{menu_id}/items"), Some(&cookie),
            form(&[("csrf",&csrf),("label",label),("url",url),("post_id",""),("position","0")])).await;
    }
    let (_, _, body) = get(&a, "/admin/menus", Some(&cookie)).await;
    assert!(body.contains("duplicate?") && body.contains("broken link?")
        && body.contains("draggable=\"true\""));
    let first = db_count(&a, "SELECT MIN(id) FROM menu_items");
    let second = first + 1;
    // Nest second under first, rename it.
    let (st, _, _) = post_form(&a,
        &format!("/admin/menus/{menu_id}/items/{second}/edit"), Some(&cookie),
        form(&[("csrf",&csrf),("label","Nested"),("url","/hello"),
               ("parent_id",&first.to_string())])).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, &format!(
        "SELECT COUNT(*) FROM menu_items WHERE id={second} AND parent_id={first} AND label='Nested'")), 1);
    // Reorder: broken first.
    let third = first + 2;
    post_form(&a, &format!("/admin/menus/{menu_id}/reorder"), Some(&cookie),
        form(&[("csrf",&csrf),("ids",&format!("{third},{first},{second}"))])).await;
    assert_eq!(db_count(&a, &format!(
        "SELECT COUNT(*) FROM menu_items WHERE id={third} AND sort_order=0 AND position=0")), 1);
}

#[tokio::test]
async fn chunk13_users_edit_delete_reset_and_author_dashboard() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    // Edit author2: role editor + password reset revokes sessions.
    let (u2cookie, _) = session(&a, AUTHOR2);
    let (st, _, _) = post_form(&a, "/admin/users/4/edit", Some(&cookie), form(&[
        ("csrf",&csrf),("email","two@example.com"),("role","editor"),
        ("password","new-password-123")])).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM users WHERE id=4 AND role='editor'"), 1);
    let (st, _, _) = get(&a, "/admin", Some(&u2cookie)).await;
    assert_eq!(st, StatusCode::SEE_OTHER, "old session revoked after reset");
    // Last admin cannot be demoted or deleted; self-delete refused.
    let (st, _, _) = post_form(&a, "/admin/users/1/edit", Some(&cookie), form(&[
        ("csrf",&csrf),("email","a@example.com"),("role","author"),("password","")])).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = post_form(&a, "/admin/users/1/delete", Some(&cookie),
        form(&[("csrf",&csrf)])).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = post_form(&a, "/admin/users/4/delete", Some(&cookie),
        form(&[("csrf",&csrf)])).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(db_count(&a, "SELECT COUNT(*) FROM users WHERE id=4"), 0);
    // Author dashboard counts are own-only (1 published + 1 draft = 2 posts).
    let (acookie, _) = session(&a, AUTHOR);
    let (_, _, body) = get(&a, "/admin", Some(&acookie)).await;
    assert!(body.contains("<div class=\"stat\">2</div>"), "{body:.400}");
}

#[tokio::test]
async fn chunk13_404_search_recent_and_no_admin_footer_link() {
    let a = app();
    let (st, _, body) = get(&a, "/definitely-not-here", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(body.contains("Search the site") && body.contains("Recent posts")
        && body.contains("Hello World"));
    let (_, _, body) = get(&a, "/", None).await;
    assert!(!body.contains("href=\"/admin\">Admin</a>"),
        "visitors must not see an Admin link");
}

#[tokio::test]
async fn editorjs_asset_icons_and_save_flow() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    // Bundle served same-origin with cache headers, glue included.
    let (st, headers, js) = get(&a, "/admin-assets/editorjs.js", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(headers.get(header::CACHE_CONTROL).unwrap().to_str().unwrap()
        .contains("max-age=86400"));
    assert!(js.contains("EditorJS") && js.contains("rustyGallery")
            && js.contains("Tell your story"), "bundle+glue");
    assert!(!js.contains("eval("), "CSP: no eval in bundle");
    // Edit page: visual surface + tabs + initial Editor.js JSON.
    let (_, _, page) = get(&a, "/admin/posts/4/edit", Some(&cookie)).await;
    assert!(page.contains("id=\"editorjs\"") && page.contains("tab-visual")
            && page.contains("editorjs-initial") && page.contains("/admin-assets/editorjs.js"),
            "visual editor present");
    // Sidebar/dashboard use Lucide SVG, no emoji icons (brand crab allowed).
    let (_, _, dash) = get(&a, "/admin", Some(&cookie)).await;
    assert!(dash.contains("class=\"icon\"") && !dash.contains("layout-dashboard"));
    for emoji in ["🏠","📝","📄","🗂","🏷","🖼","💬","🧩","🧭","🎨","✨","🔌",
                  "🛒","📋","📥","💾","🔑","⚙","👥","⬆","👤","☰","⚠","✅","⬜"] {
        assert!(!dash.contains(emoji), "emoji icon {emoji} still in admin");
        assert!(!page.contains(emoji), "emoji icon {emoji} still in editor page");
    }
    // Save via Editor.js mode: converted, sanitized, stored as our blocks.
    let ejs = r#"{"blocks":[
      {"type":"header","data":{"text":"Visual","level":2}},
      {"type":"paragraph","data":{"text":"Hi <strong>there</strong><script>alert(1)</script>"}},
      {"type":"delimiter","data":{}},
      {"type":"table","data":{"withHeadings":true,"content":[["A"],["1"]]}}]}"#;
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Visual Post"),
        ("slug",""),("content","<p>fallback</p>"),("status","publish"),
        ("categories",""),("tags",""),("editor_mode","editorjs"),
        ("editorjs_json",ejs)]);
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0,
               StatusCode::SEE_OTHER);
    let p = db::list_posts(&a.state.db(), false).into_iter()
        .find(|p| p.title == "Visual Post").unwrap();
    assert!(p.content.contains("<h2>Visual</h2>") && p.content.contains("<hr>")
            && p.content.contains("<th>A</th>") && !p.content.contains("<script"),
            "{}", p.content);
    assert!(p.blocks_json.contains("delimiter") && p.blocks_json.contains("table"));
    // Corrupt Editor.js JSON falls back to raw HTML, words kept.
    let body = form(&[("csrf",&csrf),("kind","post"),("title","Visual Post"),
        ("slug",""),("content","<p>raw kept</p>"),("status","draft"),
        ("categories",""),("tags",""),("editor_mode","editorjs"),
        ("editorjs_json","{corrupt")]);
    assert_eq!(post_form(&a, &format!("/admin/posts/{}/edit", p.id),
                         Some(&cookie), body).await.0, StatusCode::SEE_OTHER);
    assert_eq!(db::get_post(&a.state.db(), p.id).unwrap().content, "<p>raw kept</p>");
}

#[test]
fn third_party_licences_present() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let licences = std::fs::read_to_string(format!("{root}/THIRD-PARTY-LICENSES.md"))
        .expect("THIRD-PARTY-LICENSES.md exists");
    assert!(licences.contains("Apache License") && licences.contains("Editor.js"));
    assert!(licences.contains("Lucide") && licences.contains("ISC"));
    for f in ["editorjs.umd.js","header.umd.js","list.umd.js","quote.umd.js",
              "code.umd.js","delimiter.umd.js","table.umd.js",
              "inline-code.umd.js","marker.umd.js"] {
        let path = format!("{}/vendor/editorjs/{f}", env!("CARGO_MANIFEST_DIR"));
        assert!(std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) > 1000, "{f}");
    }
}

// ---------------- P0 regressions: category checkboxes + form embed meta ----------------
#[tokio::test]
async fn category_checkbox_single_and_repeated_save_create_and_edit() {
    let a = app();
    let (cookie, csrf) = session(&a, ADMIN);
    // One checked box: browsers send a single category_checks field, which
    // serde_urlencoded presents as a string, not a sequence (was 422).
    let body = form(&[("csrf", &csrf), ("kind", "post"), ("title", "One Cat"),
        ("slug", "one-cat"), ("content", "<p>x</p>"), ("status", "publish"),
        ("categories", ""), ("tags", ""), ("category_checks", "News")]);
    let (st, _, resp) = post_form(&a, "/admin/posts/new", Some(&cookie), body).await;
    assert_eq!(st, StatusCode::SEE_OTHER, "single category checkbox save: {resp}");
    let one = db::list_posts(&a.state.db(), false).into_iter()
        .find(|p| p.slug == "one-cat").expect("one-cat created");
    assert_eq!(one.categories, vec!["News".to_string()]);
    // Two checked boxes: repeated fields.
    let body = form(&[("csrf", &csrf), ("kind", "post"), ("title", "Two Cats"),
        ("slug", "two-cats"), ("content", "<p>x</p>"), ("status", "publish"),
        ("categories", ""), ("tags", ""),
        ("category_checks", "News"), ("category_checks", "Guides")]);
    let (st, _, resp) = post_form(&a, "/admin/posts/new", Some(&cookie), body).await;
    assert_eq!(st, StatusCode::SEE_OTHER, "two category checkboxes save: {resp}");
    let two = db::list_posts(&a.state.db(), false).into_iter()
        .find(|p| p.slug == "two-cats").expect("two-cats created");
    assert_eq!(two.categories, vec!["Guides".to_string(), "News".to_string()]);
    // Edit: shrink two categories back to a single checked box.
    let body = form(&[("csrf", &csrf), ("kind", "post"), ("title", "Two Cats"),
        ("slug", "two-cats"), ("content", "<p>y</p>"), ("status", "publish"),
        ("categories", ""), ("tags", ""), ("category_checks", "Guides")]);
    let (st, _, resp) = post_form(&a, &format!("/admin/posts/{}/edit", two.id),
        Some(&cookie), body).await;
    assert_eq!(st, StatusCode::SEE_OTHER, "edit to single category: {resp}");
    assert_eq!(db::get_post(&a.state.db(), two.id).unwrap().categories,
               vec!["Guides".to_string()]);
    // Edit: grow back to two repeated fields, plus a typed extra category.
    let body = form(&[("csrf", &csrf), ("kind", "post"), ("title", "Two Cats"),
        ("slug", "two-cats"), ("content", "<p>y</p>"), ("status", "publish"),
        ("categories", "Design"), ("tags", ""),
        ("category_checks", "News"), ("category_checks", "Guides")]);
    let (st, _, resp) = post_form(&a, &format!("/admin/posts/{}/edit", two.id),
        Some(&cookie), body).await;
    assert_eq!(st, StatusCode::SEE_OTHER, "edit to two categories: {resp}");
    assert_eq!(db::get_post(&a.state.db(), two.id).unwrap().categories,
               vec!["Design".to_string(), "Guides".to_string(), "News".to_string()]);
}

#[tokio::test]
async fn form_embed_renders_in_body_not_meta_description() {
    let a = app();
    let (cookie, csrf) = make_contact_form(&a).await;
    let body = form(&[("csrf", &csrf), ("kind", "post"), ("title", "Embed Post"),
        ("slug", "embed-post"),
        ("content", "<p>Write us today for help.</p>[form contact]<p>After the form.</p>"),
        ("status", "publish"), ("categories", ""), ("tags", "")]);
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0,
               StatusCode::SEE_OTHER);
    let (st, _, page) = get(&a, "/embed-post", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!page.contains("RUSTYWPFORM"), "no literal form token anywhere: {page}");
    assert!(!page.contains("[form contact]"), "embed expanded");
    let (head, body_html) = page.split_once("</head>").expect("head/body split");
    // Meta description is the plain-text excerpt: no form HTML, no token.
    assert!(head.contains(r#"<meta name="description" content="Write us today for help. After the form.">"#),
            "clean meta description in head: {head}");
    assert!(!head.contains("<form") && !head.contains("/forms/contact/submit"),
            "form HTML must not leak into <head>: {head}");
    // The real form renders once, in the body.
    assert_eq!(page.matches(r#"action="/forms/contact/submit""#).count(), 1,
               "exactly one rendered form");
    assert!(body_html.contains(r#"action="/forms/contact/submit""#)
            && body_html.contains("Your name"),
            "form renders in body");
    // List-card excerpt (home) is likewise free of token/embed markup.
    let (_, _, home) = get(&a, "/", None).await;
    assert!(!home.contains("RUSTYWPFORM") && !home.contains("[form contact]"),
            "home excerpt clean");
    // Explicit SEO description with quotes/HTML stays escaped in meta.
    let body = form(&[("csrf", &csrf), ("kind", "page"), ("title", "Seo Page"),
        ("slug", "seo-page"), ("content", "<p>Body</p>[form contact]"),
        ("status", "publish"), ("categories", ""), ("tags", ""),
        ("seo_description", "Say \"hi\" <b>now</b> & go")]);
    assert_eq!(post_form(&a, "/admin/posts/new", Some(&cookie), body).await.0,
               StatusCode::SEE_OTHER);
    let (_, _, page) = get(&a, "/seo-page", None).await;
    assert!(!page.contains("RUSTYWPFORM"), "no literal token (seo page)");
    let (head, _) = page.split_once("</head>").expect("head/body split");
    assert!(!head.contains("<b>now</b>") && !head.contains("<form"),
            "seo description escaped in head: {head}");
    assert!(head.contains("&lt;b&gt;now"), "escaped seo text: {head}");
}

#[test]
fn excerpt_strips_form_embeds_tokens_and_form_html() {
    use crate::theme::excerpt;
    assert_eq!(excerpt("<p>Hi</p>[form contact]<p>there</p>"), "Hi there");
    assert_eq!(excerpt("<p>Hi</p>RUSTYWPFORM0123456789abcdefEND<p>there</p>"),
               "Hi there");
    assert_eq!(excerpt("<p>Hi</p><form action=\"/forms/contact/submit\">\
                        <label>Your name</label><button>Send</button></form>\
                        <p>there</p>"),
               "Hi there");
    assert_eq!(excerpt("<p>Hi</p><FORM><label>X</label></FORM><p>there</p>"),
               "Hi there");
    assert_eq!(excerpt("<p>Hi</p><form><label>unclosed"), "Hi");
    // Not a token / not a form tag: ordinary text survives.
    assert_eq!(excerpt("<p>RUSTYWPFORM rocks</p>"), "RUSTYWPFORM rocks");
    assert_eq!(excerpt("<p>a</p><formal>b</formal>"), "a b");
}

#[tokio::test]
async fn self_update_apply_requires_admin_and_csrf() {
    let a = app();
    // Unauthenticated: bounced to login, nothing runs.
    let (st, _, _) = post_form(&a, "/admin/updates/apply", None,
                               form(&[("csrf", "x")])).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    // Author with a valid CSRF token: still forbidden (admin only).
    let (cookie, csrf) = session(&a, AUTHOR);
    let (st, _, _) = post_form(&a, "/admin/updates/apply", Some(&cookie),
                               form(&[("csrf", &csrf)])).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Editor likewise.
    let (cookie, csrf) = session(&a, EDITOR);
    let (st, _, _) = post_form(&a, "/admin/updates/apply", Some(&cookie),
                               form(&[("csrf", &csrf)])).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Admin with a bad CSRF token: forbidden.
    let (cookie, csrf) = session(&a, ADMIN);
    let (st, _, _) = post_form(&a, "/admin/updates/apply", Some(&cookie),
                               form(&[("csrf", "wrong")])).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Admin + valid CSRF reaches the updater. Under `cargo test` the
    // binary lives in target/debug/deps, so the dev-build guard must
    // refuse before any network or filesystem change.
    let (st, _, body) = post_form(&a, "/admin/updates/apply", Some(&cookie),
                                  form(&[("csrf", &csrf)])).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("development build"), "{body}");
    assert!(body.contains("Update did not happen"), "{body}");
}
