//! WASM plugin system (chunk 4). Plugins are folders in RUSTYWP_PLUGINS:
//! `plugin.toml` manifest + `plugin.wasm` module. They run in wasmtime with
//! fuel + memory limits, no filesystem, no network, and exactly one host
//! import (`rustywp.host_call`, JSON in/out) whose methods are gated by the
//! permissions declared in the manifest. A crashing, looping or hostile
//! plugin can never break a request: errors are logged and isolated.
//!
//! Guest ABI (see docs/plugin-sdk.md):
//!   exports: memory, alloc(len)->ptr, hook(ptr,len,out_ptr,out_cap)->i32
//!   import:  rustywp.host_call(ptr,len,out_ptr,out_cap)->i32
//! JSON both ways; negative return = -(bytes needed) / error.
use crate::db::{self, AppState};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use wasmtime::{Caller, Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

pub const PERMISSIONS: &[&str] = &["read_posts", "write_posts", "read_media",
    "send_email", "http_fetch", "settings"];
pub const HOOKS: &[&str] = &["post_published", "comment_submitted",
    "page_render", "form_submitted"];
/// WP-style filters (chunk 7b): declared in the manifest, applied in
/// priority order, value in -> modified value out. Unlike hooks there is
/// no "empty = all": a plugin only filters what it explicitly declares.
pub const FILTERS: &[&str] = &["the_content", "the_title", "excerpt", "menu_items"];
const MAX_WASM_BYTES: u64 = 8 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_ZIP_BYTES: usize = 10 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 50;
const FUEL: u64 = 5_000_000;
const MEMORY_BYTES: usize = 16 * 1024 * 1024;
const IO_CAP: usize = 64 * 1024;

#[derive(Deserialize, Clone, Debug, Default)]
pub struct Manifest {
    pub name: String,
    #[serde(default)] pub slug: Option<String>,
    #[serde(default)] pub version: String,
    #[serde(default)] pub author: String,
    #[serde(default)] pub description: String,
    #[serde(default)] pub permissions: Vec<String>,
    /// Required (non-empty) iff `http_fetch` is requested. Exact hostnames.
    #[serde(default)] pub http_domains: Vec<String>,
    /// Optional allowlist of hooks the plugin handles (empty = all).
    #[serde(default)] pub hooks: Vec<String>,
    /// Filters this plugin applies (empty = none; must declare to filter).
    #[serde(default)] pub filters: Vec<String>,
    /// WP-style priority for filters: lower runs first, default 10.
    #[serde(default = "default_priority")] pub priority: i64,
}
fn default_priority() -> i64 { 10 }

#[derive(Clone, Debug)]
pub struct PluginInfo {
    pub slug: String,
    pub manifest: Option<Manifest>,
    pub error: Option<String>,
    pub active: bool,
}
impl PluginInfo {
    pub fn is_valid(&self) -> bool { self.error.is_none() && self.manifest.is_some() }
    pub fn display_name(&self) -> &str {
        self.manifest.as_ref().map(|m| m.name.as_str()).unwrap_or(&self.slug)
    }
}

pub fn valid_plugin_slug(slug: &str) -> bool {
    !slug.is_empty() && slug.len() <= 64 && !slug.starts_with('-')
        && slug.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn valid_domain(d: &str) -> bool {
    d.len() >= 3 && d.len() <= 253 && d.contains('.')
        && !d.starts_with(['.', '-']) && !d.ends_with(['.', '-'])
        && d.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
        && d.split('.').all(|label| !label.is_empty() && label.len() <= 63
            && !label.starts_with('-') && !label.ends_with('-'))
}

pub fn parse_manifest(text: &str, slug: &str) -> Result<Manifest, String> {
    let m: Manifest = toml::from_str(text)
        .map_err(|e| format!("plugin.toml is invalid: {}", e.message()))?;
    if m.name.trim().is_empty() || m.name.chars().count() > 100 {
        return Err("plugin.toml needs a name (max 100 characters).".into());
    }
    if let Some(s) = &m.slug {
        if s != slug {
            return Err(format!("plugin.toml slug '{s}' does not match folder '{slug}'."));
        }
    }
    if m.version.chars().count() > 32 || m.author.chars().count() > 100
        || m.description.chars().count() > 500 {
        return Err("plugin.toml version/author/description is too long.".into());
    }
    let mut seen = HashSet::new();
    for p in &m.permissions {
        if !PERMISSIONS.contains(&p.as_str()) {
            return Err(format!("Unknown permission '{p}'. Allowed: {}.", PERMISSIONS.join(", ")));
        }
        if !seen.insert(p.clone()) {
            return Err(format!("Duplicate permission '{p}'."));
        }
    }
    let mut seen_hooks = HashSet::new();
    for h in &m.hooks {
        if !HOOKS.contains(&h.as_str()) {
            return Err(format!("Unknown hook '{h}'. Allowed: {}.", HOOKS.join(", ")));
        }
        if !seen_hooks.insert(h.clone()) {
            return Err(format!("Duplicate hook '{h}'."));
        }
    }
    let mut seen_filters = HashSet::new();
    for f in &m.filters {
        if !FILTERS.contains(&f.as_str()) {
            return Err(format!("Unknown filter '{f}'. Allowed: {}.", FILTERS.join(", ")));
        }
        if !seen_filters.insert(f.clone()) {
            return Err(format!("Duplicate filter '{f}'."));
        }
    }
    if !(-1000..=1000).contains(&m.priority) {
        return Err("priority must be between -1000 and 1000 (default 10).".into());
    }
    let wants_http = m.permissions.iter().any(|p| p == "http_fetch");
    if wants_http && m.http_domains.is_empty() {
        return Err("http_fetch permission needs http_domains = [\"example.com\", ...].".into());
    }
    if m.http_domains.len() > 20 || m.http_domains.iter().any(|d| !valid_domain(d)) {
        return Err("http_domains must be up to 20 lowercase hostnames like \"api.example.com\".".into());
    }
    Ok(m)
}

/// Read a small regular file, refusing symlinks and oversize files.
fn read_small(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| format!("Missing {}.", path.file_name().unwrap_or_default().to_string_lossy()))?;
    if meta.file_type().is_symlink() {
        return Err("Symlinked files are not allowed in plugins.".into());
    }
    if !meta.is_file() || meta.len() > max {
        return Err(format!("{} is missing or over {} KB.",
            path.file_name().unwrap_or_default().to_string_lossy(), max / 1024));
    }
    std::fs::read(path).map_err(|_| "Could not read plugin file.".into())
}

fn check_wasm_magic(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < 8 || &bytes[0..4] != b"\0asm" {
        return Err("plugin.wasm is not a WebAssembly module (bad magic).".into());
    }
    Ok(())
}

/// (manifest if it parsed, error if anything is wrong) — a plugin with a
/// good manifest but broken wasm still shows its name/permissions in admin.
fn inspect(dir: &Path, slug: &str) -> (Option<Manifest>, Option<String>) {
    if !valid_plugin_slug(slug) {
        return (None, Some("Plugin folder name must be lowercase letters, numbers, - and _.".into()));
    }
    let text = match read_small(&dir.join("plugin.toml"), MAX_MANIFEST_BYTES)
        .and_then(|b| String::from_utf8(b)
            .map_err(|_| "plugin.toml is not valid UTF-8 text.".to_string())) {
        Ok(t) => t,
        Err(e) => return (None, Some(e)),
    };
    let manifest = match parse_manifest(&text, slug) {
        Ok(m) => m,
        Err(e) => return (None, Some(e)),
    };
    match read_small(&dir.join("plugin.wasm"), MAX_WASM_BYTES)
        .and_then(|wasm| check_wasm_magic(&wasm)) {
        Ok(()) => (Some(manifest), None),
        Err(e) => (Some(manifest), Some(e)),
    }
}

/// All installed plugins (valid or with their error), sorted by slug.
pub fn discover(state: &AppState) -> Vec<PluginInfo> {
    let active: HashSet<String> = {
        let c = state.db();
        let mut st = match c.prepare("SELECT slug FROM plugin_state WHERE active=1") {
            Ok(s) => s, Err(_) => return vec![],
        };
        st.query_map([], |r| r.get::<_, String>(0))
            .map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default()
    };
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(&state.plugins) else { return out };
    for entry in entries.flatten() {
        let slug = entry.file_name().to_string_lossy().to_string();
        if slug.starts_with('.') { continue; }
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            out.push(PluginInfo { slug, manifest: None, active: false,
                error: Some("Symlinked plugin folders are not allowed.".into()) });
            continue;
        }
        if !ft.is_dir() { continue; }
        let (manifest, error) = inspect(&entry.path(), &slug);
        out.push(PluginInfo {
            active: error.is_none() && active.contains(&slug), slug, manifest, error });
    }
    out.sort_by(|a, b| a.slug.cmp(&b.slug));
    out
}

pub fn set_active(state: &AppState, slug: &str, active: bool) -> Result<(), String> {
    if active {
        // Compile-check before activation so a broken module never goes live.
        let info = discover(state).into_iter().find(|p| p.slug == slug)
            .ok_or("That plugin is not installed.")?;
        if !info.is_valid() {
            return Err(info.error.unwrap_or_else(|| "Plugin is invalid.".into()));
        }
        let bytes = read_small(&state.plugins.join(slug).join("plugin.wasm"), MAX_WASM_BYTES)?;
        compile(&bytes)?;
    }
    let c = state.db();
    c.execute("INSERT INTO plugin_state(slug,active) VALUES(?1,?2)
               ON CONFLICT(slug) DO UPDATE SET active=excluded.active",
              rusqlite::params![slug, active as i64])
        .map_err(|_| "Could not update plugin state.".to_string())?;
    Ok(())
}

pub fn log(state: &AppState, slug: &str, level: &str, message: &str) {
    let msg: String = message.chars().take(1000).collect();
    eprintln!("[plugin:{slug}] {level}: {msg}");
    let c = state.db();
    c.execute("INSERT INTO plugin_logs(slug,level,message) VALUES(?1,?2,?3)",
              rusqlite::params![slug, level, msg]).ok();
    c.execute("DELETE FROM plugin_logs WHERE slug=?1 AND id NOT IN
               (SELECT id FROM plugin_logs WHERE slug=?1 ORDER BY id DESC LIMIT 200)",
              [slug]).ok();
}

pub fn recent_logs(state: &AppState, limit: i64) -> Vec<(String, String, String, String)> {
    let c = state.db();
    let mut st = match c.prepare(
        "SELECT slug,level,message,created_at FROM plugin_logs ORDER BY id DESC LIMIT ?1") {
        Ok(s) => s, Err(_) => return vec![],
    };
    st.query_map([limit], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default()
}

// ---------- runtime ----------
fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let mut cfg = Config::new();
        cfg.consume_fuel(true);
        cfg.wasm_multi_memory(false);
        Engine::new(&cfg).expect("wasmtime engine")
    })
}

fn compile(bytes: &[u8]) -> Result<Module, String> {
    check_wasm_magic(bytes)?;
    let module = Module::new(engine(), bytes)
        .map_err(|e| format!("plugin.wasm does not compile: {}", first_line(&e.to_string())))?;
    for export in ["memory", "alloc", "hook"] {
        if module.get_export(export).is_none() {
            return Err(format!("plugin.wasm must export '{export}' (see docs/plugin-sdk.md)."));
        }
    }
    // Only the one host import may be required — no WASI, no filesystem.
    for import in module.imports() {
        if !(import.module() == "rustywp" && import.name() == "host_call") {
            return Err(format!("plugin.wasm imports '{}.{}', which RustyWP does not provide. \
                Only rustywp.host_call is available (no WASI/filesystem/network).",
                import.module(), import.name()));
        }
    }
    Ok(module)
}

fn first_line(s: &str) -> String { s.lines().next().unwrap_or(s).chars().take(300).collect() }

struct HostState {
    state: AppState,
    slug: String,
    permissions: HashSet<String>,
    http_domains: Vec<String>,
    limits: StoreLimits,
}

impl HostState {
    fn require(&self, perm: &str) -> Result<(), String> {
        if self.permissions.contains(perm) { Ok(()) }
        else { Err(format!("permission denied: plugin did not declare '{perm}' in plugin.toml")) }
    }
}

/// One host_call request -> JSON response value. Never panics on bad input.
fn host_dispatch(host: &HostState, req: &Value) -> Value {
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
    let result: Result<Value, String> = (|| {
        match method {
            "log" => {
                let msg = params.get("message").and_then(|v| v.as_str()).unwrap_or("");
                log(&host.state, &host.slug, "info", msg);
                Ok(json!({"logged": true}))
            }
            "get_posts" => {
                host.require("read_posts")?;
                let limit = params.get("limit").and_then(|v| v.as_u64()).unwrap_or(10).clamp(1, 20);
                let c = host.state.db();
                let posts: Vec<Value> = db::list_posts(&c, true).into_iter()
                    .take(limit as usize)
                    .map(|p| json!({"id": p.id, "slug": p.slug, "title": p.title,
                                    "kind": p.kind, "url": format!("/{}", p.slug)}))
                    .collect();
                Ok(json!({"posts": posts}))
            }
            "create_post" => {
                host.require("write_posts")?;
                let title = params.get("title").and_then(|v| v.as_str()).unwrap_or("").trim();
                let content = params.get("content").and_then(|v| v.as_str()).unwrap_or("");
                if title.is_empty() || title.chars().count() > 300 {
                    return Err("title is required (max 300 characters)".into());
                }
                if content.len() > 200_000 {
                    return Err("content is too large (max 200 KB)".into());
                }
                let c = host.state.db();
                // Plugins can only ever create drafts — a human publishes.
                let slug = db::unique_slug(&c, &db::slugify(title), 0);
                c.execute("INSERT INTO posts(slug,title,content,kind,status,author_id)
                           VALUES(?1,?2,?3,'post','draft',NULL)",
                          rusqlite::params![slug, title, db::sanitize_html(content)])
                    .map_err(|_| "could not create draft".to_string())?;
                Ok(json!({"id": c.last_insert_rowid(), "slug": slug, "status": "draft"}))
            }
            "list_media" => {
                host.require("read_media")?;
                let c = host.state.db();
                let mut st = c.prepare(
                    "SELECT filename,original_name,mime,size FROM media ORDER BY id DESC LIMIT 50")
                    .map_err(|_| "media unavailable".to_string())?;
                let items: Vec<Value> = st.query_map([], |r| Ok(json!({
                    "url": format!("/uploads/{}", r.get::<_, String>(0)?),
                    "name": r.get::<_, String>(1)?,
                    "mime": r.get::<_, String>(2)?,
                    "size": r.get::<_, i64>(3)?,
                }))).map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default();
                Ok(json!({"media": items}))
            }
            "get_setting" | "set_setting" => {
                host.require("settings")?;
                let key = params.get("key").and_then(|v| v.as_str()).unwrap_or("");
                if key.is_empty() || key.len() > 64
                    || !key.chars().all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit()
                                        || ch == '_' || ch == '-') {
                    return Err("setting key must be [a-z0-9_-]{1,64}".into());
                }
                // Namespaced: a plugin can never read/write core or other
                // plugins' settings, whatever key it asks for.
                let full = format!("plugin:{}:{key}", host.slug);
                let c = host.state.db();
                if method == "get_setting" {
                    Ok(json!({"key": key, "value": db::get_setting(&c, &full)}))
                } else {
                    let value = params.get("value").and_then(|v| v.as_str()).unwrap_or("");
                    if value.len() > 4096 {
                        return Err("setting value is too large (max 4 KB)".into());
                    }
                    db::set_setting(&c, &full, value);
                    Ok(json!({"key": key, "saved": true}))
                }
            }
            "send_email" => {
                host.require("send_email")?;
                let to = params.get("to").and_then(|v| v.as_str()).unwrap_or("").trim();
                let subject = params.get("subject").and_then(|v| v.as_str()).unwrap_or("").trim();
                let body = params.get("body").and_then(|v| v.as_str()).unwrap_or("");
                let valid_to = to.len() <= 254 && !to.contains(char::is_whitespace)
                    && to.split_once('@').is_some_and(|(a, b)| !a.is_empty() && b.contains('.'));
                if !valid_to || subject.is_empty() || subject.chars().count() > 200
                    || body.len() > 50_000 {
                    return Err("send_email needs a valid to, subject (max 200) and body (max 50 KB)".into());
                }
                // Queued in the outbox; delivery transport is a later chunk.
                let c = host.state.db();
                c.execute("INSERT INTO plugin_outbox(plugin_slug,to_addr,subject,body)
                           VALUES(?1,?2,?3,?4)",
                          rusqlite::params![host.slug, to, subject, body])
                    .map_err(|_| "could not queue email".to_string())?;
                Ok(json!({"queued": true, "id": c.last_insert_rowid()}))
            }
            "http_fetch" => {
                host.require("http_fetch")?;
                let url = params.get("url").and_then(|v| v.as_str()).unwrap_or("");
                http_fetch(&host.http_domains, url)
            }
            _ => Err(format!("unknown host method '{method}'")),
        }
    })();
    match result {
        Ok(v) => json!({"ok": true, "result": v}),
        Err(e) => json!({"ok": false, "error": e}),
    }
}

/// GET-only fetch to an allowlisted hostname. SSRF-guarded: resolves first,
/// refuses private/loopback/link-local addresses, connects to the checked
/// IP (no DNS-rebinding gap), no redirects, capped size + timeout.
/// https is not supported yet (no TLS stack in core) and says so honestly.
fn http_fetch(allowlist: &[String], url: &str) -> Result<Value, String> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        if url.starts_with("https://") {
            "https fetch is not supported yet; use http:// to an allowlisted domain".to_string()
        } else { "url must start with http://".to_string() }
    })?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if authority.contains('@') || path.chars().any(|c| c.is_control() || c == ' ') {
        return Err("invalid url".into());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| "invalid port".to_string())?),
        None => (authority, 80),
    };
    let host = host.to_ascii_lowercase();
    if !allowlist.iter().any(|d| d == &host) {
        return Err(format!("domain '{host}' is not in this plugin's http_domains allowlist"));
    }
    use std::net::ToSocketAddrs;
    let addrs: Vec<std::net::SocketAddr> = (host.as_str(), port).to_socket_addrs()
        .map_err(|_| "dns lookup failed".to_string())?.collect();
    let addr = addrs.into_iter().find(|a| {
        let ip = a.ip();
        !(ip.is_loopback() || ip.is_unspecified()
          || matches!(ip, std::net::IpAddr::V4(v4) if v4.is_private() || v4.is_link_local())
          || matches!(ip, std::net::IpAddr::V6(v6) if v6.is_unique_local() || v6.is_unicast_link_local()))
    }).ok_or("domain resolves only to private/loopback addresses; refused")?;
    let mut stream = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(3))
        .map_err(|_| "connect failed".to_string())?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(3))).ok();
    let req = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: RustyWP-plugin\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).map_err(|_| "request failed".to_string())?;
    let mut raw = Vec::new();
    stream.take(256 * 1024).read_to_end(&mut raw)
        .map_err(|_| "read failed".to_string())?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u64 = head.split_whitespace().nth(1)
        .and_then(|s| s.parse().ok()).unwrap_or(0);
    Ok(json!({"status": status, "body": body.chars().take(100_000).collect::<String>()}))
}

/// Run one hook in one plugin. Returns its output string (if any).
/// Every failure mode (trap, fuel, memory, bad ABI) is an Err, never a panic.
pub fn run_hook(state: &AppState, info: &PluginInfo, hook: &str, payload: &Value)
    -> Result<Option<String>, String> {
    let manifest = info.manifest.as_ref().ok_or("plugin is invalid")?;
    if !manifest.hooks.is_empty() && !manifest.hooks.iter().any(|h| h == hook) {
        return Ok(None);
    }
    run_hook_unchecked(state, info, hook, payload)
}

/// Run without the hooks-allowlist check (filters have their own
/// declaration check in apply_filters).
fn run_hook_unchecked(state: &AppState, info: &PluginInfo, hook: &str, payload: &Value)
    -> Result<Option<String>, String> {
    let manifest = info.manifest.as_ref().ok_or("plugin is invalid")?;
    let path = state.plugins.join(&info.slug).join("plugin.wasm");
    let bytes = read_small(&path, MAX_WASM_BYTES)?;
    let module = compile_cached(&path, &bytes)?;
    run_compiled(state, &info.slug, manifest, &module, hook, payload)
}

/// Same, from raw module bytes (used by tests with hand-built modules).
#[cfg(test)]
pub fn run_module(state: &AppState, slug: &str, manifest: &Manifest, bytes: &[u8],
                  hook: &str, payload: &Value) -> Result<Option<String>, String> {
    let module = compile(bytes)?;
    run_compiled(state, slug, manifest, &module, hook, payload)
}

/// Compiled-module cache keyed by path + mtime + size, so page_render does
/// not recompile Wasm on every request. Replaced files recompile.
fn compile_cached(path: &Path, bytes: &[u8]) -> Result<Module, String> {
    use std::collections::HashMap;
    use std::sync::Mutex;
    type ModuleCache = Mutex<HashMap<(PathBuf, u64, u64), Module>>;
    static CACHE: OnceLock<ModuleCache> = OnceLock::new();
    let meta = std::fs::metadata(path).map_err(|_| "plugin.wasm missing".to_string())?;
    let mtime = meta.modified().ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64).unwrap_or(0);
    let key = (path.to_path_buf(), mtime, meta.len());
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(map) = cache.lock() {
        if let Some(m) = map.get(&key) { return Ok(m.clone()); }
    }
    let module = compile(bytes)?;
    if let Ok(mut map) = cache.lock() {
        if map.len() > 64 { map.clear(); }
        map.insert(key, module.clone());
    }
    Ok(module)
}

fn run_compiled(state: &AppState, slug: &str, manifest: &Manifest, module: &Module,
                hook: &str, payload: &Value) -> Result<Option<String>, String> {
    let host = HostState {
        state: state.clone(),
        slug: slug.to_string(),
        permissions: manifest.permissions.iter().cloned().collect(),
        http_domains: manifest.http_domains.clone(),
        limits: StoreLimitsBuilder::new()
            .memory_size(MEMORY_BYTES).instances(1).memories(1).tables(4).build(),
    };
    let mut store = Store::new(engine(), host);
    store.limiter(|h| &mut h.limits);
    store.set_fuel(FUEL).map_err(|e| e.to_string())?;
    let mut linker = Linker::new(engine());
    linker.func_wrap("rustywp", "host_call",
        |mut caller: Caller<'_, HostState>, ptr: i32, len: i32, out: i32, cap: i32| -> i32 {
            let Some(memory) = caller.get_export("memory").and_then(|e| e.into_memory())
            else { return -1 };
            let data = memory.data(&caller);
            let (Ok(ptr), Ok(len), Ok(out), Ok(cap)) = (
                usize::try_from(ptr), usize::try_from(len),
                usize::try_from(out), usize::try_from(cap)) else { return -1 };
            if len > IO_CAP || cap > IO_CAP
                || ptr.checked_add(len).is_none_or(|e| e > data.len())
                || out.checked_add(cap).is_none_or(|e| e > data.len()) {
                return -1;
            }
            let req_text = String::from_utf8_lossy(&data[ptr..ptr + len]).to_string();
            let req: Value = serde_json::from_str(&req_text).unwrap_or_else(|_| json!({}));
            let response = host_dispatch(caller.data(), &req).to_string();
            if response.len() > cap {
                return -(response.len() as i32);
            }
            let n = response.len();
            memory.data_mut(&mut caller)[out..out + n].copy_from_slice(response.as_bytes());
            n as i32
        }).map_err(|e| e.to_string())?;
    let instance = linker.instantiate(&mut store, module)
        .map_err(|e| format!("plugin failed to start: {}", first_line(&e.to_string())))?;
    let memory = instance.get_memory(&mut store, "memory").ok_or("plugin exports no memory")?;
    let alloc = instance.get_typed_func::<i32, i32>(&mut store, "alloc")
        .map_err(|_| "plugin alloc export has the wrong signature".to_string())?;
    let hook_fn = instance.get_typed_func::<(i32, i32, i32, i32), i32>(&mut store, "hook")
        .map_err(|_| "plugin hook export has the wrong signature".to_string())?;
    let input = json!({"hook": hook, "payload": payload}).to_string();
    if input.len() > IO_CAP { return Err("hook payload too large".into()); }
    let in_ptr = alloc.call(&mut store, input.len() as i32)
        .map_err(|e| format!("plugin alloc trapped: {}", first_line(&e.to_string())))?;
    let out_ptr = alloc.call(&mut store, IO_CAP as i32)
        .map_err(|e| format!("plugin alloc trapped: {}", first_line(&e.to_string())))?;
    let (Ok(in_ptr), Ok(out_ptr)) = (usize::try_from(in_ptr), usize::try_from(out_ptr))
        else { return Err("plugin alloc returned a bad pointer".into()) };
    {
        let data = memory.data_mut(&mut store);
        if in_ptr.checked_add(input.len()).is_none_or(|e| e > data.len())
            || out_ptr.checked_add(IO_CAP).is_none_or(|e| e > data.len()) {
            return Err("plugin alloc returned out-of-bounds memory".into());
        }
        data[in_ptr..in_ptr + input.len()].copy_from_slice(input.as_bytes());
    }
    let n = hook_fn.call(&mut store,
        (in_ptr as i32, input.len() as i32, out_ptr as i32, IO_CAP as i32))
        .map_err(|e| format!("plugin trapped: {}", first_line(&e.to_string())))?;
    if n == 0 { return Ok(None); }
    if n < 0 { return Err(format!("plugin reported an error ({n})")); }
    let n = n as usize;
    if n > IO_CAP { return Err("plugin output too large".into()); }
    let data = memory.data(&store);
    if out_ptr.checked_add(n).is_none_or(|e| e > data.len()) {
        return Err("plugin output out of bounds".into());
    }
    Ok(Some(String::from_utf8_lossy(&data[out_ptr..out_ptr + n]).to_string()))
}

/// Fire a hook on every active plugin. Errors are logged + isolated;
/// returns (slug, output) for plugins that produced output.
fn any_active(state: &AppState) -> bool {
    let c = state.db();
    c.query_row("SELECT EXISTS(SELECT 1 FROM plugin_state WHERE active=1)",
                [], |r| r.get::<_, bool>(0)).unwrap_or(false)
}

pub fn fire_hook(state: &AppState, hook: &str, payload: Value) -> Vec<(String, String)> {
    if !any_active(state) { return vec![]; }
    let mut outputs = Vec::new();
    for info in discover(state).into_iter().filter(|p| p.active && p.is_valid()) {
        match run_hook(state, &info, hook, &payload) {
            Ok(Some(out)) if !out.trim().is_empty() => outputs.push((info.slug.clone(), out)),
            Ok(_) => {}
            Err(e) => log(state, &info.slug, "error", &format!("hook {hook}: {e}")),
        }
    }
    outputs
}

/// Apply a WP-style filter through every active plugin that declared it,
/// in priority order (lower first, slug breaks ties — deterministic).
/// The guest receives {"hook":"filter:<name>","payload":{"value":…,
/// "context":…}} and returns JSON {"value":…} (a bare JSON value of the
/// same type is also accepted). Crash/timeout/bad JSON/wrong type keeps
/// the previous value and logs — a filter can never break the page.
/// Callers sanitize/escape the final value for their surface.
pub fn apply_filters(state: &AppState, filter: &str, value: Value, context: Value) -> Value {
    if !any_active(state) { return value; }
    let mut plugins: Vec<PluginInfo> = discover(state).into_iter()
        .filter(|p| p.active && p.is_valid()
            && p.manifest.as_ref().is_some_and(|m| m.filters.iter().any(|f| f == filter)))
        .collect();
    plugins.sort_by(|a, b| {
        let pa = a.manifest.as_ref().map(|m| m.priority).unwrap_or(10);
        let pb = b.manifest.as_ref().map(|m| m.priority).unwrap_or(10);
        pa.cmp(&pb).then_with(|| a.slug.cmp(&b.slug))
    });
    let mut current = value;
    for info in &plugins {
        let payload = json!({"value": current, "context": context});
        match run_hook_unchecked(state, info, &format!("filter:{filter}"), &payload) {
            Ok(Some(out)) => match parse_filter_output(&out, &current) {
                Some(next) => current = next,
                None => log(state, &info.slug, "error",
                    &format!("filter {filter}: output was not valid JSON of the same type; value kept")),
            },
            Ok(None) => {} // plugin declined to modify
            Err(e) => log(state, &info.slug, "error", &format!("filter {filter}: {e}")),
        }
    }
    current
}

fn parse_filter_output(out: &str, current: &Value) -> Option<Value> {
    let parsed: Value = serde_json::from_str(out.trim()).ok()?;
    let candidate = match &parsed {
        Value::Object(map) if map.contains_key("value") => map["value"].clone(),
        other => other.clone(),
    };
    // Type must match the incoming value (string stays string, array stays
    // array) so a buggy plugin cannot corrupt the render context.
    let same_type = matches!(
        (current, &candidate),
        (Value::String(_), Value::String(_))
            | (Value::Array(_), Value::Array(_))
            | (Value::Object(_), Value::Object(_))
            | (Value::Bool(_), Value::Bool(_))
            | (Value::Number(_), Value::Number(_)));
    if !same_type { return None; }
    if let Value::String(s) = &candidate {
        if s.len() > 200_000 { return None; }
    }
    Some(candidate)
}

/// String convenience wrapper for the_content / the_title / excerpt.
pub fn apply_string_filter(state: &AppState, filter: &str, value: &str, context: Value) -> String {
    match apply_filters(state, filter, Value::String(value.to_string()), context) {
        Value::String(s) => s,
        _ => value.to_string(),
    }
}

/// page_render filter: concatenated, ammonia-sanitized plugin HTML.
/// Plugin output is untrusted — scripts/handlers never reach the page.
pub fn page_render_extra(state: &AppState, payload: Value) -> String {
    fire_hook(state, "page_render", payload).into_iter()
        .map(|(_, out)| db::sanitize_html(&out)).collect()
}

// ---------- zip install ----------
const ZIP_ALLOWED: &[&str] = &["plugin.toml", "plugin.wasm", "README.md", "LICENSE", "LICENSE.md", "LICENSE.txt"];

/// Install from zip bytes: plugin.toml + plugin.wasm at root or in one top
/// folder. Traversal/symlink/oversize/bad-manifest/bad-wasm/existing slug
/// are all rejected; extraction is staged, then renamed into place.
pub fn install_zip(plugins_dir: &Path, bytes: &[u8]) -> Result<String, String> {
    if bytes.len() > MAX_ZIP_BYTES {
        return Err("Plugin zip is over 10 MB.".into());
    }
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|_| "That file is not a valid zip archive.".to_string())?;
    if archive.is_empty() || archive.len() > MAX_ZIP_ENTRIES {
        return Err(format!("Plugin zip must contain 1-{MAX_ZIP_ENTRIES} files."));
    }
    let mut raw: Vec<(String, usize)> = Vec::new();
    for i in 0..archive.len() {
        let entry = archive.by_index(i)
            .map_err(|_| "Plugin zip is corrupt or uses an unsupported compression.".to_string())?;
        let name = entry.name().to_string();
        if name.starts_with("__MACOSX/") || name == ".DS_Store" || name.ends_with("/.DS_Store") {
            continue;
        }
        if name.contains('\\') || name.starts_with('/') || name.contains(':')
            || name.chars().any(|c| c.is_control())
            || name.split('/').any(|seg| seg == ".." || (seg.is_empty() && !name.ends_with('/'))) {
            return Err(format!("Plugin zip contains an unsafe path: {name}"));
        }
        if entry.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000) {
            return Err("Plugin zip contains a symlink, which is not allowed.".into());
        }
        if entry.is_dir() { continue; }
        if entry.enclosed_name().is_none() {
            return Err(format!("Plugin zip contains an unsafe path: {name}"));
        }
        if entry.size() > MAX_WASM_BYTES {
            return Err(format!("{name} is over 8 MB."));
        }
        raw.push((name, i));
    }
    let prefix = if raw.iter().any(|(n, _)| n == "plugin.toml") {
        String::new()
    } else {
        let tops: HashSet<&str> = raw.iter()
            .map(|(n, _)| n.split('/').next().unwrap_or("")).collect();
        if tops.len() == 1 {
            let top = tops.into_iter().next().unwrap().to_string();
            if raw.iter().any(|(n, _)| *n == format!("{top}/plugin.toml")) {
                format!("{top}/")
            } else {
                return Err("Plugin zip has no plugin.toml manifest.".into());
            }
        } else {
            return Err("Plugin zip must contain plugin.toml (at the root or in one top folder).".into());
        }
    };
    let mut files: Vec<(String, usize)> = Vec::new();
    let mut seen = HashSet::new();
    for (name, index) in raw {
        let Some(rel) = name.strip_prefix(&prefix) else {
            return Err(format!("Plugin zip contains a file outside the plugin folder: {name}"));
        };
        if !ZIP_ALLOWED.contains(&rel) {
            return Err(format!("File not allowed in plugins: {rel} (allowed: {})", ZIP_ALLOWED.join(", ")));
        }
        if !seen.insert(rel.to_string()) {
            return Err(format!("Plugin zip contains a duplicate file: {rel}"));
        }
        files.push((rel.to_string(), index));
    }
    let read_entry = |archive: &mut zip::ZipArchive<std::io::Cursor<&[u8]>>,
                      rel: &str, max: u64| -> Result<Vec<u8>, String> {
        let index = files.iter().find(|(n, _)| n == rel).map(|(_, i)| *i)
            .ok_or_else(|| format!("Plugin zip has no {rel}."))?;
        let mut entry = archive.by_index(index).map_err(|_| "Plugin zip is corrupt.".to_string())?;
        let mut data = Vec::new();
        entry.by_ref().take(max + 1).read_to_end(&mut data)
            .map_err(|_| "Plugin zip is corrupt.".to_string())?;
        if data.len() as u64 > max {
            return Err(format!("{rel} is too large."));
        }
        Ok(data)
    };
    let manifest_text = String::from_utf8(read_entry(&mut archive, "plugin.toml", MAX_MANIFEST_BYTES)?)
        .map_err(|_| "plugin.toml is not valid UTF-8 text.".to_string())?;
    let slug = if prefix.is_empty() {
        let m = parse_manifest(&manifest_text, "pending").or_else(|e| {
            // Slug in manifest may be the real one; retry with it if present.
            let raw: Manifest = toml::from_str(&manifest_text)
                .map_err(|_| e.clone())?;
            match raw.slug { Some(s) => parse_manifest(&manifest_text, &s), None => Err(e) }
        })?;
        m.slug.clone().unwrap_or_else(|| db::slugify(&m.name))
    } else {
        prefix.trim_end_matches('/').to_string()
    };
    if !valid_plugin_slug(&slug) {
        return Err("Plugin slug (folder, manifest slug, or name) must be lowercase letters, numbers, - and _.".into());
    }
    parse_manifest(&manifest_text, &slug)?;
    let wasm = read_entry(&mut archive, "plugin.wasm", MAX_WASM_BYTES)?;
    compile(&wasm)?; // magic + compiles + ABI exports + no foreign imports
    let dest = plugins_dir.join(&slug);
    if dest.exists() {
        return Err(format!("A plugin folder '{slug}' already exists. Delete or rename it first."));
    }
    std::fs::create_dir_all(plugins_dir).map_err(|_| "Plugins directory is not writable.".to_string())?;
    let staging = plugins_dir.join(format!(".install-{}", &crate::auth::random_token()[..12]));
    let extract = |archive: &mut zip::ZipArchive<std::io::Cursor<&[u8]>>| -> Result<(), String> {
        std::fs::create_dir_all(&staging).map_err(|_| "Could not create staging folder.".to_string())?;
        for (rel, index) in &files {
            let mut entry = archive.by_index(*index)
                .map_err(|_| "Plugin zip is corrupt.".to_string())?;
            let mut data = Vec::new();
            entry.by_ref().take(MAX_WASM_BYTES + 1).read_to_end(&mut data)
                .map_err(|_| "Plugin zip is corrupt.".to_string())?;
            if data.len() as u64 > MAX_WASM_BYTES {
                return Err(format!("{rel} is over 8 MB."));
            }
            std::fs::write(staging.join(rel), &data)
                .map_err(|_| "Could not extract plugin files.".to_string())?;
        }
        Ok(())
    };
    if let Err(msg) = extract(&mut archive) {
        std::fs::remove_dir_all(&staging).ok();
        return Err(msg);
    }
    if dest.exists() || std::fs::rename(&staging, &dest).is_err() {
        std::fs::remove_dir_all(&staging).ok();
        return Err(format!("Could not install plugin '{slug}' (folder may already exist)."));
    }
    Ok(slug)
}

pub fn plugins_dir_from_env() -> PathBuf {
    PathBuf::from(std::env::var("RUSTYWP_PLUGINS").unwrap_or_else(|_| "plugins".into()))
}
