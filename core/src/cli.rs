//! CLI (chunk 7b): `rustywp new site|plugin|theme <name>`, `rustywp dev`,
//! `rustywp version|help`. WordPress developers know WP-CLI; this is the
//! small RustyWP equivalent — scaffolds that actually work, structured
//! `--json` output for AI agents, helpful errors, no heavy deps.
//! Serving stays the default: no subcommand = run the CMS.
use std::path::{Path, PathBuf};

pub const USAGE: &str = "\
RustyWP 🦀 — WordPress-familiar, Rust-native CMS

Usage:
  rustywp                      run the CMS (PORT, RUSTYWP_DB, … env vars)
  rustywp dev                  run with dev defaults (http://127.0.0.1:8080)
  rustywp new site <name>      scaffold a site folder (themes/plugins/uploads)
  rustywp new plugin <name>    scaffold a WASM plugin that builds + filters
  rustywp new theme <name>     scaffold a child theme of the built-in Rusty
  rustywp status               site status (counts, pool, theme) [--json]
  rustywp doctor               health checks: DB, dirs, themes, plugins [--json]
  rustywp backup export <file> export content+media zip (contains secrets!)
  rustywp backup restore <file> --force   restore a backup zip
  rustywp post list [--kind post] [--status draft|publish] [--limit 20]
  rustywp post create --title '…' [--content '<p>…</p>'] [--kind post]
                      [--status draft|publish] [--author user]
                      [--categories a,b] [--tags x,y]
  rustywp post publish <id|slug>
  rustywp user list
  rustywp plugin list|activate <slug>|deactivate <slug>
  rustywp theme list|activate <slug>
  rustywp cache clear          drop cached pages (running server too)
  rustywp registry list [--type plugin|theme] [--search q]
                      [--registry <https-url|file>]  list registry entries
  rustywp registry install <slug> [--type plugin|theme]
                      [--registry <https-url|file>]  sha256-verified install
  rustywp version              print version
  rustywp help                 this help

Add --json to any command for machine-readable output (AI agents).
Docs: https://docs.rustywp.com";

/// What main() should do after CLI parsing.
pub enum Action {
    Serve,
    Exit(i32),
}

fn fail(json: bool, message: &str) -> Action {
    if json {
        println!("{}", serde_json::json!({"ok": false, "error": message}));
    } else {
        eprintln!("rustywp: {message}\n\n{USAGE}");
    }
    Action::Exit(2)
}

/// Scaffold names become folder + slug: same rule as plugins/themes.
pub fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with(['-', '_']) && !name.ends_with(['-', '_'])
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()
                             || b == b'-' || b == b'_')
}

fn title_case(slug: &str) -> String {
    slug.split(['-', '_']).filter(|w| !w.is_empty())
        .map(|w| { let mut c = w.chars();
                   c.next().map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                    .unwrap_or_default() })
        .collect::<Vec<_>>().join(" ")
}

fn write_files(root: &Path, files: &[(&str, String)]) -> Result<Vec<String>, String> {
    if root.exists() {
        let non_empty = std::fs::read_dir(root).map(|mut d| d.next().is_some())
            .unwrap_or(true);
        if non_empty {
            return Err(format!("'{}' already exists and is not empty. \
                Pick another name or remove it first.", root.display()));
        }
    }
    let mut written = Vec::new();
    for (rel, content) in files {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        }
        std::fs::write(&path, content)
            .map_err(|e| format!("could not write {}: {e}", path.display()))?;
        written.push(rel.to_string());
    }
    Ok(written)
}

fn scaffold(kind: &str, name: &str, json: bool) -> Action {
    if !valid_name(name) {
        return fail(json, &format!(
            "'{name}' is not a valid name. Use lowercase letters, numbers, - and _ \
             (like my-plugin), max 64 characters."));
    }
    let title = title_case(name);
    let (files, next): (Vec<(&str, String)>, Vec<String>) = match kind {
        "site" => (vec![
            ("README.md", format!("# {title}\n\nA RustyWP site. Run it:\n\n```sh\ncd {name}\nRUSTYWP_ADMIN_USER=you RUSTYWP_ADMIN_PASS='a-long-password' rustywp dev\n# http://127.0.0.1:8080 · admin at /admin\n```\n\nThemes go in `themes/`, plugins in `plugins/`, media lands in `uploads/`.\nDocs: https://docs.rustywp.com\n")),
            (".env.example", "PORT=8080\nRUSTYWP_DB=rustywp.db\nRUSTYWP_UPLOADS=uploads\nRUSTYWP_THEMES=themes\nRUSTYWP_PLUGINS=plugins\nRUSTYWP_ADMIN_USER=you\nRUSTYWP_ADMIN_PASS=change-me\n".into()),
            (".gitignore", "rustywp.db\nuploads/*\n!uploads/.gitkeep\n.env\n".into()),
            ("themes/.gitkeep", String::new()),
            ("plugins/.gitkeep", String::new()),
            ("uploads/.gitkeep", String::new()),
        ], vec![format!("cd {name}"),
                "RUSTYWP_ADMIN_USER=you RUSTYWP_ADMIN_PASS='a-long-password' rustywp dev".into(),
                "open http://127.0.0.1:8080/admin".into()]),
        "plugin" => (vec![
            ("plugin.toml", format!("name = \"{title}\"\nslug = \"{name}\"\nversion = \"0.1.0\"\nauthor = \"You\"\ndescription = \"{title} — a RustyWP plugin.\"\npermissions = []\nhooks = [\"page_render\"]\nfilters = [\"the_title\"]\npriority = 10\n")),
            ("Cargo.toml", format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[profile.release]\nopt-level = \"s\"\nlto = true\n")),
            ("src/lib.rs", PLUGIN_LIB.into()),
            ("README.md", format!("# {title}\n\nA RustyWP WASM plugin: appends a greeting on single pages\n(`page_render` hook) and adds 🦀 to titles (`the_title` filter,\nWordPress-style).\n\n## Build\n\n```sh\nrustup target add wasm32-unknown-unknown\ncargo build --release --target wasm32-unknown-unknown\ncp target/wasm32-unknown-unknown/release/{}.wasm plugin.wasm\nzip -r {name}.zip plugin.toml plugin.wasm\n```\n\nUpload at **Admin → Plugins**, review permissions, Activate.\nDeclare the minimum permissions in `plugin.toml`; see\nhttps://docs.rustywp.com/plugins\n", name.replace('-', "_"))),
            (".gitignore", "target/\nplugin.wasm\n*.zip\n".into()),
        ], vec!["rustup target add wasm32-unknown-unknown".into(),
                format!("cd {name} && cargo build --release --target wasm32-unknown-unknown"),
                format!("cp target/wasm32-unknown-unknown/release/{}.wasm plugin.wasm",
                        name.replace('-', "_")),
                format!("zip -r {name}.zip plugin.toml plugin.wasm"),
                "upload at Admin → Plugins, then Activate".into()]),
        "theme" => (vec![
            ("theme.toml", format!("name = \"{title}\"\nversion = \"0.1.0\"\nauthor = \"You\"\ndescription = \"{title} — a RustyWP child theme.\"\nparent = \"rusty\"\n")),
            ("style.css", format!("/* {title}: child of Rusty. Only override what you change. */\n:root {{ --accent: #ff6b4a; }}\n")),
            ("templates/single.html", "{% include \"header.html\" %}\n<main class=\"wrap\">\n  <article>\n    <h1>{{ post.title }}</h1>\n    <div class=\"content\">{{ post.content }}</div>\n  </article>\n  {% include \"comments.html\" %}\n</main>\n{% include \"footer.html\" %}\n".into()),
            ("templates/page.html", "{% include \"header.html\" %}\n<main class=\"wrap\">\n  <article>\n    <h1>{{ post.title }}</h1>\n    <div class=\"content\">{{ post.content }}</div>\n  </article>\n</main>\n{% include \"footer.html\" %}\n".into()),
            ("README.md", format!("# {title}\n\nA RustyWP child theme (parent: built-in Rusty). Templates are\nminijinja with autoescaping on — never `|safe` user data.\n\n## Install\n\n```sh\nzip -r {name}.zip theme.toml style.css templates\n```\n\nUpload at **Admin → Themes**, then Activate. Or drop this folder\ninto your site's `themes/` directory.\nGuide: https://docs.rustywp.com/themes\n")),
        ], vec![format!("cd {name} && zip -r {name}.zip theme.toml style.css templates"),
                "upload at Admin → Themes, then Activate".into()]),
        _ => return fail(json, &format!(
            "unknown scaffold '{kind}'. Use: rustywp new site|plugin|theme <name>")),
    };
    let root = PathBuf::from(name);
    match write_files(&root, &files) {
        Ok(written) => {
            if json {
                println!("{}", serde_json::json!({
                    "ok": true, "kind": kind, "name": name,
                    "path": root.display().to_string(),
                    "files": written, "next_steps": next }));
            } else {
                println!("🦀 Created {kind} '{name}' in ./{name}/");
                for f in &written { println!("   {f}"); }
                println!("\nNext:");
                for step in &next { println!("   {step}"); }
            }
            Action::Exit(0)
        }
        Err(e) => fail(json, &e),
    }
}


/// Build AppState from the same env vars the server uses (CLI parity:
/// whatever admin/MCP can do, the CLI can inspect — agents need no browser).
fn state_from_env() -> crate::db::AppState {
    let db_path = std::env::var("RUSTYWP_DB").unwrap_or_else(|_| "rustywp.db".into());
    let uploads = PathBuf::from(std::env::var("RUSTYWP_UPLOADS").unwrap_or_else(|_| "uploads".into()));
    let themes = PathBuf::from(std::env::var("RUSTYWP_THEMES").unwrap_or_else(|_| "themes".into()));
    let plugins = crate::plugin::plugins_dir_from_env();
    for d in [&uploads, &themes, &plugins] { std::fs::create_dir_all(d).ok(); }
    crate::db::AppState::new(
        crate::db::DbPool::open(Path::new(&db_path)), uploads, themes, plugins)
}

fn count(c: &rusqlite::Connection, sql: &str) -> i64 {
    c.query_row(sql, [], |r| r.get(0)).unwrap_or(0)
}

fn status(json: bool) -> Action {
    let state = state_from_env();
    let (posts, pages, users, media, comments_pending, theme, title) = {
        let c = state.db();
        (count(&c, "SELECT COUNT(*) FROM posts WHERE kind='post'"),
         count(&c, "SELECT COUNT(*) FROM posts WHERE kind='page'"),
         count(&c, "SELECT COUNT(*) FROM users"),
         count(&c, "SELECT COUNT(*) FROM media"),
         count(&c, "SELECT COUNT(*) FROM comments WHERE status='pending'"),
         crate::db::get_setting(&c, "active_theme").unwrap_or_else(|| "rusty".into()),
         crate::db::site_title(&c))
    };
    let plugins_active = crate::plugin::discover(&state).iter().filter(|p| p.active).count();
    if json {
        println!("{}", serde_json::json!({"ok": true, "version": env!("CARGO_PKG_VERSION"),
            "site_title": title, "active_theme": theme, "db_pool": state.db.size(),
            "posts": posts, "pages": pages, "users": users, "media": media,
            "comments_pending": comments_pending, "plugins_active": plugins_active}));
    } else {
        println!("🦀 {title} — rustywp {}\n   theme {theme} · db pool {} · plugins active {plugins_active}\n   posts {posts} · pages {pages} · users {users} · media {media} · comments pending {comments_pending}",
            env!("CARGO_PKG_VERSION"), state.db.size());
    }
    Action::Exit(0)
}

fn doctor(json: bool) -> Action {
    let state = state_from_env();
    let mut checks: Vec<(String, bool, String)> = Vec::new();
    {
        let c = state.db();
        let integrity: String = c.query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap_or_else(|_| "error".into());
        checks.push(("database integrity".into(), integrity == "ok", integrity));
        let journal: String = c.query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap_or_default();
        checks.push(("WAL journal mode".into(), journal == "wal", journal));
        let admins = count(&c, "SELECT COUNT(*) FROM users WHERE role='admin'");
        checks.push(("admin user exists".into(), admins > 0, format!("{admins} admin(s)")));
        let fk = count(&c, "SELECT COUNT(*) FROM pragma_foreign_key_check");
        checks.push(("foreign keys clean".into(), fk == 0, format!("{fk} violation(s)")));
    }
    for (name, dir) in [("uploads", &state.uploads), ("themes", &state.themes),
                        ("plugins", &state.plugins)] {
        let probe = dir.join(".rustywp-doctor-probe");
        let writable = std::fs::write(&probe, b"ok").is_ok();
        std::fs::remove_file(&probe).ok();
        checks.push((format!("{name} dir writable"), writable, dir.display().to_string()));
    }
    let bad_themes = crate::theme::discover(&state.themes).iter()
        .filter(|t| t.error.is_some()).count();
    checks.push(("themes valid".into(), bad_themes == 0,
                 format!("{bad_themes} invalid theme(s)")));
    let bad_plugins = crate::plugin::discover(&state).iter()
        .filter(|p| p.error.is_some()).count();
    checks.push(("plugins valid".into(), bad_plugins == 0,
                 format!("{bad_plugins} invalid plugin(s)")));
    let secure = std::env::var("RUSTYWP_SECURE_COOKIE").is_ok();
    checks.push(("secure cookie (set behind HTTPS)".into(), secure,
                 if secure { "on".into() } else { "off — set RUSTYWP_SECURE_COOKIE=1 in production".into() }));
    let ok = checks.iter().all(|(_, passed, _)| *passed);
    if json {
        println!("{}", serde_json::json!({"ok": ok, "checks": checks.iter()
            .map(|(n, p, d)| serde_json::json!({"name": n, "ok": p, "detail": d}))
            .collect::<Vec<_>>() }));
    } else {
        for (name, passed, detail) in &checks {
            println!("{} {name} — {detail}", if *passed { "✅" } else { "⚠️" });
        }
        println!("{}", if ok { "🦀 All good." } else { "🦀 Some checks need attention." });
    }
    Action::Exit(if ok { 0 } else { 1 })
}

fn backup_cmd(args: &[&str], json: bool) -> Action {
    match args {
        ["export", file] => {
            let state = state_from_env();
            match crate::backup::export(&state) {
                Ok(bytes) => match std::fs::write(file, &bytes) {
                    Ok(()) => {
                        if json { println!("{}", serde_json::json!({"ok": true,
                            "file": file, "bytes": bytes.len(),
                            "warning": "contains password hashes — keep secret"})); }
                        else { println!("🦀 Backup written to {file} ({} bytes).                             It contains password hashes — keep it secret.", bytes.len()); }
                        Action::Exit(0)
                    }
                    Err(e) => fail(json, &format!("could not write {file}: {e}")),
                },
                Err(e) => fail(json, &e),
            }
        }
        ["restore", _file] => fail(json,
            "restore replaces all content. Re-run with --force if you are sure:              rustywp backup restore <file> --force"),
        ["restore", file, "--force"] => {
            let bytes = match std::fs::read(file) {
                Ok(b) => b,
                Err(e) => return fail(json, &format!("could not read {file}: {e}")),
            };
            let state = state_from_env();
            let admin_id = { let c = state.db();
                c.query_row("SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1",
                            [], |r| r.get::<_, i64>(0)).unwrap_or(0) };
            match crate::backup::restore(&state, &bytes, admin_id, None) {
                Ok(out) => {
                    if json { println!("{}", serde_json::json!({"ok": true,
                        "posts": out.posts, "media": out.media,
                        "admin_username": out.admin_username,
                        "created_password": out.created_password})); }
                    else {
                        println!("🦀 Restored {} posts, {} media files.", out.posts, out.media);
                        match &out.created_password {
                            Some(pw) => println!("   New admin '{}' created — one-time password: {pw} (change it after first login)", out.admin_username),
                            None => println!("   Admin login preserved: {}", out.admin_username),
                        }
                    }
                    Action::Exit(0)
                }
                Err(e) => fail(json, &e),
            }
        }
        _ => fail(json, "usage: rustywp backup export <file> | rustywp backup restore <file> --force"),
    }
}

/// Parse argv (without program name). Serve = run the CMS.
pub fn run(args: &[String]) -> Action {
    let json = args.iter().any(|a| a == "--json");
    let args: Vec<&str> = args.iter().map(|s| s.as_str())
        .filter(|a| *a != "--json").collect();
    match args.as_slice() {
        [] | ["serve"] => Action::Serve,
        ["dev"] => {
            // Dev defaults only where the user has not set their own.
            for (key, value) in [("PORT", "8080"), ("RUSTYWP_DB", "rustywp.db")] {
                if std::env::var_os(key).is_none() {
                    std::env::set_var(key, value);
                }
            }
            if json {
                println!("{}", serde_json::json!({"ok": true, "mode": "dev",
                    "url": "http://127.0.0.1:8080", "admin": "/admin"}));
            } else {
                println!("🦀 RustyWP dev mode — http://127.0.0.1:8080 (admin: /admin)");
            }
            Action::Serve
        }
        ["version"] | ["--version"] | ["-V"] => {
            if json {
                println!("{}", serde_json::json!({"ok": true,
                    "name": "rustywp", "version": env!("CARGO_PKG_VERSION")}));
            } else {
                println!("rustywp {}", env!("CARGO_PKG_VERSION"));
            }
            Action::Exit(0)
        }
        ["help"] | ["--help"] | ["-h"] => {
            if json {
                println!("{}", serde_json::json!({"ok": true, "usage": USAGE}));
            } else {
                println!("{USAGE}");
            }
            Action::Exit(0)
        }
        ["new", kind, name] => scaffold(kind, name, json),
        ["status"] => status(json),
        ["doctor"] => doctor(json),
        ["backup", rest @ ..] => backup_cmd(rest, json),
        ["post", ..] | ["user", ..] | ["plugin", ..] | ["theme", ..]
        | ["cache", ..] | ["registry", ..] => {
            let state = state_from_env();
            let (code, out) = content_cmd(&state, &args, json);
            if code == 0 || json { println!("{out}"); } else { eprintln!("{out}"); }
            Action::Exit(code)
        }
        ["new", ..] => fail(json,
            "usage: rustywp new site|plugin|theme <name> [--json]"),
        [other, ..] => fail(json, &format!(
            "unknown command '{other}'. Try: rustywp help")),
    }
}

/// Working starter plugin: page_render greeting + the_title filter.
/// No dependencies — tiny JSON string reader/writer included.
const PLUGIN_LIB: &str = r#"//! RustyWP plugin starter. Exports memory/alloc/hook; imports only
//! rustywp.host_call (unused here — add permissions in plugin.toml first).
//! Hooks receive {"hook":"...","payload":{...}}; filters receive
//! {"hook":"filter:the_title","payload":{"value":"...","context":{...}}}
//! and return {"value":"..."}.
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(8192);

#[no_mangle]
pub extern "C" fn alloc(len: i32) -> i32 {
    let len = (len.max(0) as usize + 7) & !7;
    NEXT.fetch_add(len, Ordering::SeqCst) as i32
}

fn write_out(out: i32, cap: i32, text: &str) -> i32 {
    let bytes = text.as_bytes();
    if bytes.len() > cap.max(0) as usize { return -1; }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out as *mut u8, bytes.len());
    }
    bytes.len() as i32
}

/// Extract a JSON string field's unescaped value (small, good enough for
/// the flat payloads core sends; use serde_json for anything bigger).
fn json_string(input: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = input.find(&needle)? + needle.len();
    let mut out = String::new();
    let mut chars = input[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'), 't' => out.push('\t'),
                'r' => out.push('\r'), '"' => out.push('"'),
                '\\' => out.push('\\'), '/' => out.push('/'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
    None
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[no_mangle]
pub extern "C" fn hook(ptr: i32, len: i32, out: i32, cap: i32) -> i32 {
    let input = unsafe {
        let slice = std::slice::from_raw_parts(ptr as *const u8, len.max(0) as usize);
        String::from_utf8_lossy(slice).to_string()
    };
    if input.contains("\"filter:the_title\"") {
        if let Some(title) = json_string(&input, "value") {
            return write_out(out, cap,
                &format!("{{\"value\":\"{} 🦀\"}}", json_escape(&title)));
        }
        return 0; // decline: core keeps the previous value
    }
    if input.contains("\"page_render\"") {
        return write_out(out, cap,
            "<p class=\"plugin-hello\">Hello from your plugin 🦀</p>");
    }
    0
}
"#;

/// CLI content commands (chunk 9): WP-CLI parity for the daily jobs —
/// post list/create/publish, user list, plugin/theme list+activate,
/// cache clear. Operates on the local DB/dirs (same env as the server);
/// --json everywhere for agents. Returns (exit code, output) so tests
/// can drive it without capturing stdout.
pub fn content_cmd(state: &crate::db::AppState, args: &[&str], json: bool)
    -> (i32, String) {
    let err = |msg: &str| (2, if json {
        serde_json::json!({"ok": false, "error": msg}).to_string()
    } else { format!("rustywp: {msg}\n\n{USAGE}") });
    let ok = |value: serde_json::Value, human: String| (0, if json {
        let mut v = value;
        v["ok"] = serde_json::json!(true);
        v.to_string()
    } else { human });
    // --flag value | --flag=value
    let flag = |name: &str| -> Option<String> {
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if *a == name { return it.next().map(|s| s.to_string()); }
            if let Some(v) = a.strip_prefix(&format!("{name}=")) {
                return Some(v.to_string());
            }
        }
        None
    };
    let positional: Vec<&str> = {
        let mut out = Vec::new();
        let mut skip = false;
        for a in args {
            if skip { skip = false; continue; }
            if a.starts_with("--") {
                if !a.contains('=') { skip = true; }
                continue;
            }
            out.push(*a);
        }
        out
    };
    match positional.as_slice() {
        ["post", "list"] => {
            let kind = flag("--kind");
            let status = flag("--status");
            let limit: usize = flag("--limit").and_then(|v| v.parse().ok())
                .unwrap_or(20).clamp(1, 200);
            let c = state.db();
            if let Some(k) = &kind {
                if !crate::db::kind_exists(&c, k) {
                    return err(&format!("unknown kind '{k}'"));
                }
            }
            if let Some(s) = &status {
                if s != "draft" && s != "publish" {
                    return err("status must be draft or publish");
                }
            }
            let now = crate::db::now_utc(&c);
            let posts: Vec<_> = crate::db::list_posts(&c, false).into_iter()
                .filter(|p| kind.as_deref().is_none_or(|k| p.kind == k))
                .filter(|p| status.as_deref().is_none_or(|s| p.status == s))
                .take(limit).collect();
            let human = posts.iter().map(|p| format!(
                "{}\t{}\t{}\t/{}", p.id, p.display_status(&now), p.kind, p.slug))
                .collect::<Vec<_>>().join("\n");
            ok(serde_json::json!({"posts": posts.iter().map(|p| serde_json::json!({
                    "id": p.id, "slug": p.slug, "title": p.title, "kind": p.kind,
                    "status": p.display_status(&now), "author_id": p.author_id,
                    "categories": p.categories, "tags": p.tags}))
                .collect::<Vec<_>>() }),
               if human.is_empty() { "No posts.".into() } else { human })
        }
        ["post", "create"] => {
            let Some(title) = flag("--title").filter(|t| !t.trim().is_empty()) else {
                return err("usage: rustywp post create --title \"…\" [--content \"<p>…</p>\"] [--kind post] [--status draft|publish] [--categories a,b] [--tags x,y]");
            };
            if title.chars().count() > 300 { return err("title is too long (max 300)"); }
            let kind = flag("--kind").unwrap_or_else(|| "post".into());
            // Draft by default, like REST/MCP — publish is explicit.
            let status = flag("--status").unwrap_or_else(|| "draft".into());
            if status != "draft" && status != "publish" {
                return err("status must be draft or publish");
            }
            let content = flag("--content").unwrap_or_default();
            if content.len() > 1_000_000 { return err("content is too large (max 1 MB)"); }
            let author_flag = flag("--author");
            let (id, slug, author_id) = {
                let c = state.db();
                if !crate::db::kind_exists(&c, &kind) {
                    return err(&format!("unknown kind '{kind}'"));
                }
                let author_id: Option<i64> = match &author_flag {
                    Some(name) => match c.query_row(
                        "SELECT id FROM users WHERE username=?1",
                        [name.trim().to_ascii_lowercase()], |r| r.get(0)) {
                        Ok(id) => Some(id),
                        Err(_) => return err(&format!("unknown author '{name}'")),
                    },
                    None => c.query_row(
                        "SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1",
                        [], |r| r.get(0)).ok(),
                };
                let slug = crate::db::unique_slug(&c, &crate::db::slugify(&title), 0);
                if c.execute(
                    "INSERT INTO posts(slug,title,content,kind,status,author_id)
                     VALUES(?1,?2,?3,?4,?5,?6)",
                    rusqlite::params![slug, title.trim(),
                        crate::db::sanitize_html(&content), kind, status, author_id])
                    .is_err() {
                    return err("could not create the post");
                }
                let id = c.last_insert_rowid();
                crate::db::assign_terms(&c, id,
                    flag("--categories").as_deref().unwrap_or(""),
                    flag("--tags").as_deref().unwrap_or(""));
                (id, slug, author_id)
            };
            if status == "publish" {
                crate::plugin::fire_hook(state, "post_published", serde_json::json!({
                    "post": {"id": id, "slug": slug, "title": title.trim(), "kind": kind}}));
            }
            ok(serde_json::json!({"id": id, "slug": slug, "kind": kind,
                                  "status": status, "author_id": author_id}),
               format!("🦀 Created {kind} #{id} /{slug} ({status})"))
        }
        ["post", "publish", target] => {
            let found = {
                let c = state.db();
                let post = target.parse::<i64>().ok()
                    .and_then(|id| crate::db::get_post(&c, id))
                    .or_else(|| crate::db::list_posts(&c, false).into_iter()
                        .find(|p| p.slug == *target));
                match post {
                    Some(p) => {
                        let was = p.status == "publish" && p.publish_at.is_none();
                        c.execute("UPDATE posts SET status='publish',publish_at=NULL,
                                   updated_at=datetime('now') WHERE id=?1", [p.id]).ok();
                        Some((p, was))
                    }
                    None => None,
                }
            };
            match found {
                Some((p, was_visible)) => {
                    if !was_visible {
                        crate::plugin::fire_hook(state, "post_published",
                            serde_json::json!({"post": {"id": p.id, "slug": p.slug,
                                "title": p.title, "kind": p.kind}}));
                    }
                    ok(serde_json::json!({"id": p.id, "slug": p.slug,
                                          "status": "publish", "url": format!("/{}", p.slug)}),
                       format!("🦀 Published /{}", p.slug))
                }
                None => err(&format!("no post with id or slug '{target}'")),
            }
        }
        ["user", "list"] => {
            let c = state.db();
            let mut st = match c.prepare(
                "SELECT id,username,email,role FROM users ORDER BY id") {
                Ok(s) => s, Err(_) => return err("users unavailable"),
            };
            let users: Vec<_> = st.query_map([], |r| Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?, "username": r.get::<_, String>(1)?,
                    "email": r.get::<_, String>(2)?, "role": r.get::<_, String>(3)?})))
                .map(|rows| rows.filter_map(|x| x.ok()).collect())
                .unwrap_or_default();
            let human = users.iter().map(|u| format!("{}\t{}\t{}",
                u["id"], u["username"].as_str().unwrap_or(""),
                u["role"].as_str().unwrap_or(""))).collect::<Vec<_>>().join("\n");
            ok(serde_json::json!({"users": users}), human)
        }
        ["plugin", "list"] => {
            let plugins = crate::plugin::discover(state);
            let human = plugins.iter().map(|p| format!("{}\t{}\t{}",
                p.slug, if p.active { "active" } else { "inactive" },
                p.error.as_deref().unwrap_or("ok"))).collect::<Vec<_>>().join("\n");
            ok(serde_json::json!({"plugins": plugins.iter().map(|p| serde_json::json!({
                    "slug": p.slug, "name": p.display_name(), "active": p.active,
                    "valid": p.is_valid(), "error": p.error,
                    "permissions": p.manifest.as_ref()
                        .map(|m| m.permissions.clone()).unwrap_or_default()}))
                .collect::<Vec<_>>() }),
               if human.is_empty() { "No plugins installed.".into() } else { human })
        }
        ["plugin", "activate", slug] => {
            match crate::plugin::set_active(state, slug, true) {
                Ok(()) => ok(serde_json::json!({"slug": slug, "active": true}),
                             format!("🦀 Plugin {slug} activated")),
                Err(e) => err(&e),
            }
        }
        ["plugin", "deactivate", slug] => {
            let exists = crate::plugin::discover(state).iter().any(|p| p.slug == *slug);
            if !exists { return err(&format!("plugin '{slug}' is not installed")); }
            match crate::plugin::set_active(state, slug, false) {
                Ok(()) => ok(serde_json::json!({"slug": slug, "active": false}),
                             format!("🦀 Plugin {slug} deactivated")),
                Err(e) => err(&e),
            }
        }
        ["theme", "list"] => {
            let active = crate::theme::active_slug(state);
            let themes = crate::theme::discover(&state.themes);
            let human = themes.iter().map(|t| format!("{}\t{}\t{}",
                t.slug, if t.slug == active { "active" } else { "" },
                t.error.as_deref().unwrap_or("ok"))).collect::<Vec<_>>().join("\n");
            ok(serde_json::json!({"active_theme": active,
                "themes": themes.iter().map(|t| serde_json::json!({
                    "slug": t.slug, "name": t.display_name(),
                    "active": t.slug == active && t.is_valid(),
                    "valid": t.is_valid(), "error": t.error, "builtin": t.builtin}))
                .collect::<Vec<_>>() }), human)
        }
        ["theme", "activate", slug] => {
            if crate::theme::find_valid(&state.themes, slug).is_none() {
                return err(&format!("theme '{slug}' is not installed or is invalid"));
            }
            { let c = state.db();
              crate::db::set_setting(&c, "active_theme", slug); }
            ok(serde_json::json!({"slug": slug, "active": true}),
               format!("🦀 Theme {slug} activated"))
        }
        ["registry", "list"] | ["registry", "install", ..] => {
            let policy = crate::registry::Policy::from_env();
            let source = flag("--registry")
                .unwrap_or_else(|| crate::registry::registry_source(state));
            let index = match crate::registry::fetch_index(&source, policy) {
                Ok(i) => i,
                Err(e) => return err(&e),
            };
            if positional[1] == "list" {
                let kind = flag("--type");
                if let Some(k) = &kind {
                    if k != "plugin" && k != "theme" {
                        return err("--type must be plugin or theme");
                    }
                }
                let q = flag("--search").unwrap_or_default().to_ascii_lowercase();
                let entries: Vec<_> = index.entries.iter()
                    .filter(|e| kind.as_deref().is_none_or(|k| e.kind == k))
                    .filter(|e| q.is_empty()
                        || e.name.to_ascii_lowercase().contains(&q)
                        || e.slug.contains(&q)
                        || e.description.to_ascii_lowercase().contains(&q))
                    .collect();
                let human = entries.iter().map(|e| format!(
                    "{}\t{}\tv{}\t{}\t{}", e.slug, e.kind, e.version,
                    if crate::registry::is_installed(state, e) { "installed" } else { "" },
                    e.name)).collect::<Vec<_>>().join("\n");
                ok(serde_json::json!({"source": source, "entries": entries.iter()
                    .map(|e| serde_json::json!({
                        "slug": e.slug, "name": e.name, "type": e.kind,
                        "version": e.version, "description": e.description,
                        "author": e.author, "permissions": e.permissions,
                        "example": e.example,
                        "installed": crate::registry::is_installed(state, e)}))
                    .collect::<Vec<_>>() }),
                   if human.is_empty() { "No registry entries match.".into() } else { human })
            } else {
                let slug = positional[2];
                let kind = flag("--type");
                let matches: Vec<_> = index.entries.iter()
                    .filter(|e| e.slug == slug
                        && kind.as_deref().is_none_or(|k| e.kind == k))
                    .collect();
                let entry = match matches.as_slice() {
                    [one] => *one,
                    [] => return err(&format!("no registry entry '{slug}'")),
                    _ => return err(&format!(
                        "'{slug}' exists as plugin and theme; pass --type")),
                };
                match crate::registry::install_entry(state, entry, policy) {
                    Ok(installed) => ok(serde_json::json!({
                            "slug": installed, "type": entry.kind,
                            "version": entry.version, "installed": true,
                            "active": false}),
                        format!("🦀 Installed {} {} v{} (not activated — review, then activate)",
                            entry.kind, installed, entry.version)),
                    Err(e) => err(&e),
                }
            }
        }
        ["cache", "clear"] => {
            // Page cache is in-process; bumping the epoch setting changes
            // the content fingerprint, so a running server drops cached
            // pages on its next request. Honest cross-process clear.
            let epoch = {
                let c = state.db();
                let next: i64 = crate::db::get_setting(&c, "cache_epoch")
                    .and_then(|v| v.parse().ok()).unwrap_or(0) + 1;
                crate::db::set_setting(&c, "cache_epoch", &next.to_string());
                next
            };
            if let Ok(mut map) = state.page_cache.lock() { map.clear(); }
            ok(serde_json::json!({"cache_epoch": epoch}),
               "🦀 Cache cleared (running server picks it up next request)".into())
        }
        _ => err("usage: rustywp post list|create|publish · user list · \
                  plugin list|activate|deactivate · theme list|activate · cache clear · registry list|install"),
    }
}
