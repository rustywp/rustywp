//! Comprehensive integration tests: in-process router (tower oneshot),
//! in-memory SQLite, temp uploads dir. Covers auth, CSRF, role matrix,
//! CRUD edges, terms, media, settings, REST, XSS and SQL-injection cases.
use crate::{auth, db, router};
use axum::{body::Body, http::{header, HeaderMap, Method, Request, StatusCode}, Router};
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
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
}

fn app() -> App {
    let uploads = std::env::temp_dir().join(format!("rustywp-test-{}", &auth::random_token()[..12]));
    std::fs::create_dir_all(&uploads).unwrap();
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
    let state = db::AppState { db: Arc::new(Mutex::new(c)), uploads: uploads.clone() };
    App { router: router(state.clone()), state, uploads }
}

impl Drop for App {
    fn drop(&mut self) { std::fs::remove_dir_all(&self.uploads).ok(); }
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
    assert!(body.contains("Test Site") && body.contains("in News") && body.contains("tagged cms"));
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
    assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
    assert!(h[header::CONTENT_SECURITY_POLICY].to_str().unwrap().contains("frame-ancestors 'none'"));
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
    db::seed(&c); db::seed(&c);
    assert_eq!(c.query_row::<i64,_,_>("SELECT COUNT(*) FROM users", [], |r| r.get(0)).unwrap(), 1);
    assert_eq!(c.query_row::<i64,_,_>("SELECT COUNT(*) FROM posts", [], |r| r.get(0)).unwrap(), 2);
    assert!(auth::login(&c, "admin", "rusty-admin").is_some());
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
