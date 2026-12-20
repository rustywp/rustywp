//! Theme system (chunk 3): discovery, manifest, template hierarchy,
//! child themes, customizer, zip install.
//!
//! A theme is a folder in the themes dir:
//!   my-theme/theme.toml          manifest (name/version/author/description/parent)
//!   my-theme/templates/*.html    minijinja templates (autoescaping ON)
//!   my-theme/style.css           served at /theme-assets/style.css
//!   my-theme/assets/*            served at /theme-assets/assets/*
//!   my-theme/screenshot.png|jpg  preview image, served at
//!                                /theme-assets/<slug>/screenshot.png|jpg
//!                                (any installed theme, for the admin
//!                                theme list) and, for the active theme,
//!                                /theme-assets/screenshot.png|jpg
//! The built-in "Rusty" theme is embedded in the binary (files in
//! core/themes/rusty/, including its assets/: theme.js motion and the
//! self-hosted Baloo 2 / Nunito woff2 subsets — no CDN) and is the
//! final fallback for every template and asset, so the site renders
//! even if the active theme is deleted or broken. Child themes that
//! ship no assets/ inherit the built-in JS and fonts through the chain.
//! Templates are logic-only: no code execution, no filesystem access
//! beyond the theme chain, every variable autoescaped unless core
//! explicitly marks sanitized HTML safe (post content, comment bodies).
use crate::db::{self, AppState, Comment, Post};
use minijinja::{context, AutoEscape, Environment, Value};
use serde::Deserialize;
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const BUILTIN_SLUG: &str = "rusty";
pub const DEFAULT_ACCENT: &str = "#FF6B4A";
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_TEMPLATE_BYTES: u64 = 512 * 1024;
const MAX_CHAIN_DEPTH: usize = 4;

const BUILTIN_MANIFEST: &str = include_str!("../themes/rusty/theme.toml");
const BUILTIN_CSS: &str = include_str!("../themes/rusty/style.css");
/// Rusty mascot favicon, embedded in the binary and served at the
/// site root (/favicon.ico + /favicon.png, see main.rs) so every
/// install has one out of the box — including admin/login pages and
/// custom themes whose header forgets the <link rel="icon"> (browsers
/// fetch /favicon.ico by default). Also in BUILTIN_ASSETS below, so a
/// disk theme can override the /theme-assets/assets/favicon.* copy.
pub const FAVICON_ICO: &[u8] = include_bytes!("../themes/rusty/assets/favicon.ico");
pub const FAVICON_PNG: &[u8] = include_bytes!("../themes/rusty/assets/favicon.png");

/// Built-in theme assets, served at /theme-assets/assets/<name> when no
/// theme in the chain ships its own file of that name. Fixed allowlist:
/// the motion script, the self-hosted font subsets (SIL OFL 1.1), the
/// favicon, and the geometric sample-post covers seeded on fresh installs.
const BUILTIN_ASSETS: &[(&str, &[u8])] = &[
    ("favicon.ico", FAVICON_ICO),
    ("favicon.png", FAVICON_PNG),
    ("theme.js", include_bytes!("../themes/rusty/assets/theme.js")),
    ("baloo2-latin.woff2", include_bytes!("../themes/rusty/assets/baloo2-latin.woff2")),
    ("baloo2-latin-ext.woff2", include_bytes!("../themes/rusty/assets/baloo2-latin-ext.woff2")),
    ("nunito-latin.woff2", include_bytes!("../themes/rusty/assets/nunito-latin.woff2")),
    ("nunito-latin-ext.woff2", include_bytes!("../themes/rusty/assets/nunito-latin-ext.woff2")),
    ("cover-agent.svg", include_bytes!("../themes/rusty/assets/cover-agent.svg")),
    ("cover-themes.svg", include_bytes!("../themes/rusty/assets/cover-themes.svg")),
    ("cover-white-screen.svg", include_bytes!("../themes/rusty/assets/cover-white-screen.svg")),
    ("cover-migration.svg", include_bytes!("../themes/rusty/assets/cover-migration.svg")),
    ("cover-designing.svg", include_bytes!("../themes/rusty/assets/cover-designing.svg")),
    ("cover-hello.svg", include_bytes!("../themes/rusty/assets/cover-hello.svg")),
];
const BUILTIN_TEMPLATES: &[(&str, &str)] = &[
    ("header.html", include_str!("../themes/rusty/templates/header.html")),
    ("footer.html", include_str!("../themes/rusty/templates/footer.html")),
    ("post-card.html", include_str!("../themes/rusty/templates/post-card.html")),
    ("comments.html", include_str!("../themes/rusty/templates/comments.html")),
    ("home.html", include_str!("../themes/rusty/templates/home.html")),
    ("index.html", include_str!("../themes/rusty/templates/index.html")),
    ("single.html", include_str!("../themes/rusty/templates/single.html")),
    ("page.html", include_str!("../themes/rusty/templates/page.html")),
    ("archive.html", include_str!("../themes/rusty/templates/archive.html")),
    ("search.html", include_str!("../themes/rusty/templates/search.html")),
    ("404.html", include_str!("../themes/rusty/templates/404.html")),
    ("breadcrumbs.html", include_str!("../themes/rusty/templates/breadcrumbs.html")),
];

// ---------- manifest ----------
#[derive(Deserialize, Clone, Debug)]
pub struct Manifest {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub description: String,
    /// Slug of the parent theme (child themes override its templates).
    #[serde(default)]
    pub parent: Option<String>,
}

pub fn valid_theme_slug(slug: &str) -> bool {
    (1..=64).contains(&slug.len())
        && slug.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && !slug.starts_with(['-', '_']) && !slug.ends_with(['-', '_'])
}

fn clean_text(s: &str, max: usize) -> bool {
    s.chars().count() <= max && !s.chars().any(|c| c.is_control())
}

/// Parse + validate theme.toml contents. `slug` is the folder name.
pub fn parse_manifest(toml_text: &str, slug: &str) -> Result<Manifest, String> {
    let m: Manifest = toml::from_str(toml_text)
        .map_err(|e| format!("theme.toml is not valid TOML: {}", e.message()))?;
    if m.name.trim().is_empty() || !clean_text(&m.name, 100) {
        return Err("theme.toml: name is required (max 100 characters).".into());
    }
    if !clean_text(&m.author, 100) || !clean_text(&m.description, 500) {
        return Err("theme.toml: author (max 100) or description (max 500) too long.".into());
    }
    if m.version.chars().count() > 32
        || !m.version.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+')) {
        return Err("theme.toml: version must look like 1.2.3.".into());
    }
    if let Some(parent) = &m.parent {
        if !valid_theme_slug(parent) {
            return Err("theme.toml: parent must be a theme slug.".into());
        }
        if parent == slug {
            return Err("theme.toml: a theme cannot be its own parent.".into());
        }
    }
    Ok(m)
}

// ---------- discovery ----------
#[derive(Clone, Debug)]
pub struct ThemeInfo {
    pub slug: String,
    pub manifest: Option<Manifest>,
    pub error: Option<String>,
    pub builtin: bool,
    pub dir: Option<PathBuf>,
    /// Preview image filename in the theme folder: exactly
    /// `screenshot.png` or `screenshot.jpg` (png wins if both exist),
    /// validated as a real, non-symlink image file within the size cap.
    /// `None` when the theme ships no usable screenshot. The built-in
    /// theme currently ships none (no file in core/themes/rusty/).
    pub screenshot: Option<String>,
}

impl ThemeInfo {
    pub fn display_name(&self) -> &str {
        self.manifest.as_ref().map(|m| m.name.as_str()).unwrap_or(&self.slug)
    }
    pub fn is_valid(&self) -> bool { self.error.is_none() && self.manifest.is_some() }
    /// Public URL of the preview image, for admin theme cards. Served
    /// by the existing `/theme-assets/{*rel}` route via [`theme_asset`]
    /// (valid themes only). Like WordPress theme screenshots, this is
    /// publicly fetchable if the slug is known — it is a preview image,
    /// never private data.
    pub fn screenshot_url(&self) -> Option<String> {
        self.screenshot.as_ref()
            .map(|file| format!("/theme-assets/{}/{file}", self.slug))
    }
}

fn builtin_info() -> ThemeInfo {
    ThemeInfo {
        slug: BUILTIN_SLUG.into(),
        manifest: parse_manifest(BUILTIN_MANIFEST, BUILTIN_SLUG).ok(),
        error: None,
        builtin: true,
        dir: None,
        // No screenshot.png/jpg exists in core/themes/rusty/ yet. When
        // one is added it must be embedded with include_bytes! here and
        // served from theme_asset's Builtin arm; until then: none.
        screenshot: None,
    }
}

/// The only screenshot filenames a theme may ship (WordPress-familiar).
pub const SCREENSHOT_FILES: [&str; 2] = ["screenshot.png", "screenshot.jpg"];
const MAX_SCREENSHOT_BYTES: u64 = 5 * 1024 * 1024;

/// Is `name` exactly an allowed screenshot filename? No paths, no other
/// extensions, no case variants — the name is later joined onto the
/// theme folder and echoed into a URL, so it stays a fixed allowlist.
pub fn valid_screenshot_name(name: &str) -> bool {
    SCREENSHOT_FILES.contains(&name)
}

/// Image magic bytes must match the extension, so a renamed text/script
/// file is never served as a preview image.
fn screenshot_bytes_ok(name: &str, bytes: &[u8]) -> bool {
    match name {
        "screenshot.png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "screenshot.jpg" => bytes.starts_with(&[0xFF, 0xD8, 0xFF]),
        _ => false,
    }
}

/// Read one regular, non-symlink file directly inside `dir` (canonical
/// parent must be `dir` itself), capped at `max` bytes.
fn read_theme_file(dir: &Path, file: &str, max: u64) -> Option<Vec<u8>> {
    let path = dir.join(file);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max {
        return None;
    }
    let real_dir = std::fs::canonicalize(dir).ok()?;
    let real = std::fs::canonicalize(&path).ok()?;
    if real.parent() != Some(real_dir.as_path()) { return None; }
    std::fs::read(&real).ok()
}

/// Detect a theme folder's screenshot: allowlisted filename, regular
/// non-symlink file, size-capped, magic bytes matching the extension.
/// Anything unusable is simply `None` (a missing preview is cosmetic,
/// never a reason to mark the theme invalid).
fn detect_screenshot(dir: &Path) -> Option<String> {
    SCREENSHOT_FILES.iter()
        .find(|name| read_theme_file(dir, name, MAX_SCREENSHOT_BYTES)
            .is_some_and(|bytes| screenshot_bytes_ok(name, &bytes)))
        .map(|name| name.to_string())
}

/// Read a small regular file, refusing symlinks and oversize files.
fn read_small_file(path: &Path, max: u64) -> Result<String, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| format!("{} is missing.", path.file_name().unwrap_or_default().to_string_lossy()))?;
    if meta.file_type().is_symlink() {
        return Err("symlinked files are not allowed in themes.".into());
    }
    if !meta.is_file() || meta.len() > max {
        return Err(format!("{} is not a regular file or is too large.",
                           path.file_name().unwrap_or_default().to_string_lossy()));
    }
    std::fs::read_to_string(path).map_err(|_| "file is not valid UTF-8 text.".into())
}

fn discover_one(dir: &Path, slug: &str) -> ThemeInfo {
    let err = |msg: String| ThemeInfo {
        slug: slug.into(), manifest: None, error: Some(msg),
        builtin: false, dir: Some(dir.to_path_buf()), screenshot: None,
    };
    if slug == BUILTIN_SLUG {
        return err("slug 'rusty' is reserved by the built-in theme; use a child theme instead.".into());
    }
    if !valid_theme_slug(slug) {
        return err("folder name must be a slug: lowercase letters, numbers, - and _.".into());
    }
    match read_small_file(&dir.join("theme.toml"), MAX_MANIFEST_BYTES)
        .and_then(|text| parse_manifest(&text, slug)) {
        Ok(manifest) => ThemeInfo {
            slug: slug.into(), manifest: Some(manifest), error: None,
            builtin: false, dir: Some(dir.to_path_buf()),
            screenshot: detect_screenshot(dir),
        },
        Err(msg) => err(msg),
    }
}

/// All themes: built-in first, then folder drop-ins (invalid ones included
/// with their error so admins can see and fix them, never silently used).
pub fn discover(themes_dir: &Path) -> Vec<ThemeInfo> {
    let mut themes = vec![builtin_info()];
    if let Ok(entries) = std::fs::read_dir(themes_dir) {
        let mut found: Vec<ThemeInfo> = entries.flatten().filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') { return None; } // staging/hidden dirs
            let ft = e.file_type().ok()?;
            if ft.is_symlink() {
                return Some(ThemeInfo {
                    slug: name, manifest: None,
                    error: Some("symlinked theme folders are not allowed.".into()),
                    builtin: false, dir: Some(e.path()), screenshot: None,
                });
            }
            if !ft.is_dir() { return None; }
            Some(discover_one(&e.path(), &name))
        }).collect();
        found.sort_by(|a, b| a.slug.cmp(&b.slug));
        themes.extend(found);
    }
    // A child theme whose parent is missing/invalid is itself invalid.
    let valid: HashSet<String> = themes.iter().filter(|t| t.is_valid())
        .map(|t| t.slug.clone()).collect();
    for t in themes.iter_mut() {
        if let Some(parent) = t.manifest.as_ref().and_then(|m| m.parent.clone()) {
            if !valid.contains(&parent) {
                t.error = Some(format!("parent theme '{parent}' is not installed."));
            }
        }
    }
    themes
}

pub fn find_valid(themes_dir: &Path, slug: &str) -> Option<ThemeInfo> {
    discover(themes_dir).into_iter().find(|t| t.slug == slug && t.is_valid())
}

pub fn active_slug(state: &AppState) -> String {
    let c = state.db();
    db::get_setting(&c, "active_theme").unwrap_or_else(|| BUILTIN_SLUG.into())
}

// ---------- template chain ----------
#[derive(Clone)]
enum Source {
    Disk(PathBuf),
    Builtin,
}

/// Active theme -> parent(s) -> built-in. Missing/broken active theme
/// falls back to the built-in so the public site never goes down.
fn chain(state: &AppState) -> Vec<Source> {
    let themes = discover(&state.themes);
    let mut sources = Vec::new();
    let mut seen = HashSet::new();
    let mut slug = active_slug(state);
    for _ in 0..MAX_CHAIN_DEPTH {
        if !seen.insert(slug.clone()) { break; } // parent cycle guard
        let Some(info) = themes.iter().find(|t| t.slug == slug && t.is_valid()) else { break };
        if info.builtin {
            sources.push(Source::Builtin);
            break;
        }
        if let Some(dir) = &info.dir { sources.push(Source::Disk(dir.clone())); }
        match info.manifest.as_ref().and_then(|m| m.parent.clone()) {
            Some(parent) => slug = parent,
            None => break,
        }
    }
    if !sources.iter().any(|s| matches!(s, Source::Builtin)) {
        sources.push(Source::Builtin);
    }
    sources
}

/// Template names are lowercase relative paths ending in .html.
/// Anything else (traversal, absolute, backslash, other extensions) is refused.
pub fn valid_template_name(name: &str) -> bool {
    name.ends_with(".html") && name.len() <= 128
        && !name.starts_with('/') && !name.contains('\\') && !name.contains("..")
        && name.split('/').all(|seg| !seg.is_empty() && !seg.starts_with('.')
            && seg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()
                                   || matches!(b, b'-' | b'_' | b'.')))
}

/// Load a template from one source. Disk templates must be regular,
/// non-symlink files canonically inside the theme's templates/ folder.
fn load_from(source: &Source, name: &str) -> Option<String> {
    if !valid_template_name(name) { return None; }
    match source {
        Source::Builtin => BUILTIN_TEMPLATES.iter()
            .find(|(n, _)| *n == name).map(|(_, src)| src.to_string()),
        Source::Disk(dir) => {
            let templates_dir = dir.join("templates");
            let path = templates_dir.join(name);
            let meta = std::fs::symlink_metadata(&path).ok()?;
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_TEMPLATE_BYTES {
                return None;
            }
            let base = std::fs::canonicalize(&templates_dir).ok()?;
            let real = std::fs::canonicalize(&path).ok()?;
            if !real.starts_with(&base) { return None; }
            std::fs::read_to_string(&real).ok()
        }
    }
}

fn load_template(sources: &[Source], name: &str) -> Option<String> {
    sources.iter().find_map(|s| load_from(s, name))
}

// ---------- customizer ----------
#[derive(Clone, Debug)]
pub struct Customizer {
    pub title: String,
    pub tagline: String,
    pub accent: String,
    pub logo: String,
    pub footer: String,
}

/// Accent color: #RGB or #RRGGBB hex only — it lands inside a <style>
/// block as a CSS variable, so nothing else may ever pass.
pub fn valid_accent(s: &str) -> bool {
    let hex = s.strip_prefix('#').unwrap_or("");
    (hex.len() == 3 || hex.len() == 6) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Logo: empty, an uploaded media path, or an https:// URL.
/// No javascript:/data:/protocol-relative/http (mixed content) tricks.
pub fn valid_logo_url(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() { return true; }
    if s.len() > 500 || s.chars().any(|c| c.is_whitespace() || c.is_control()
                                         || matches!(c, '"' | '\'' | '<' | '>' | '\\')) {
        return false;
    }
    if let Some(file) = s.strip_prefix("/uploads/") {
        return !file.is_empty() && !file.contains('/') && !file.contains("..");
    }
    match s.strip_prefix("https://") {
        Some(rest) => {
            let host = rest.split('/').next().unwrap_or("");
            host.contains('.') && !host.starts_with('.') && !host.ends_with('.')
        }
        None => false,
    }
}

pub fn load_customizer(c: &rusqlite::Connection) -> Customizer {
    let get = |k: &str| db::get_setting(c, k).unwrap_or_default();
    let accent = get("accent_color");
    let logo = get("logo_url");
    Customizer {
        title: db::site_title(c),
        tagline: get("tagline"),
        // Defence in depth: even a hand-edited DB value is re-validated.
        accent: if valid_accent(&accent) { accent } else { DEFAULT_ACCENT.into() },
        logo: if valid_logo_url(&logo) { logo.trim().to_string() } else { String::new() },
        footer: get("footer_text"),
    }
}

// ---------- template context values ----------
/// Remove form embeds from text destined for excerpts/meta descriptions:
/// `[form slug]` shortcodes, the inert `RUSTYWPFORM<hex>END` render tokens
/// (defence in depth — tokenized content must never reach an excerpt, or
/// the post-render token swap would inject form HTML into <head>), and
/// any literal `<form>…</form>` markup with its labels.
fn strip_form_embeds(content: &str) -> String {
    // [form slug] shortcodes.
    let mut out = String::with_capacity(content.len());
    let mut rest = content;
    loop {
        match rest.find("[form ") {
            Some(start) => {
                out.push_str(&rest[..start]);
                match rest[start..].find(']') {
                    Some(end) => rest = &rest[start + end + 1..],
                    None => { out.push_str(&rest[start..]); break; }
                }
            }
            None => { out.push_str(rest); break; }
        }
    }
    // RUSTYWPFORM<16 hex>END render tokens.
    let mut cleaned = String::with_capacity(out.len());
    let mut rest = out.as_str();
    loop {
        match rest.find("RUSTYWPFORM") {
            Some(start) => {
                let tail = &rest[start + "RUSTYWPFORM".len()..];
                let bytes = tail.as_bytes();
                let is_token = bytes.len() >= 19
                    && bytes[..16].iter().all(|b| b.is_ascii_hexdigit())
                    && &bytes[16..19] == b"END";
                cleaned.push_str(&rest[..start]);
                if is_token {
                    rest = &tail[19..];
                } else {
                    cleaned.push_str("RUSTYWPFORM");
                    rest = tail;
                }
            }
            None => { cleaned.push_str(rest); break; }
        }
    }
    // Literal <form>…</form> blocks (labels/buttons are not excerpt text).
    let lower = cleaned.to_ascii_lowercase();
    let mut out = String::with_capacity(cleaned.len());
    let mut rest = cleaned.as_str();
    let mut rest_lower = lower.as_str();
    loop {
        match rest_lower.find("<form") {
            Some(start)
                if rest_lower[start + 5..].chars().next()
                    .is_some_and(|c| matches!(c, '>' | '/' | ' ' | '\t' | '\n' | '\r')) =>
            {
                out.push_str(&rest[..start]);
                match rest_lower[start..].find("</form") {
                    Some(end) => {
                        let after = start + end;
                        let skip = rest_lower[after..].find('>')
                            .map(|g| after + g + 1).unwrap_or(rest.len());
                        rest = &rest[skip..];
                        rest_lower = &rest_lower[skip..];
                    }
                    None => break, // unclosed form: drop the rest
                }
            }
            _ => { out.push_str(rest); break; }
        }
    }
    out
}

/// Plain-text snippet of post HTML (tags stripped), escaped by autoescape.
/// Form embeds are interactive, not excerpt text, and are stripped first.
pub fn excerpt(content: &str) -> String {
    let cleaned = strip_form_embeds(content);
    let content = &cleaned;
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

/// Post as template data. Title/categories/tags/fields are plain strings
/// (autoescaped); content is ammonia-sanitized HTML, marked safe so
/// formatting renders. Private (_-prefixed) fields never reach templates.
pub fn post_value(p: &Post) -> Value { post_value_excerpt(p, None) }

/// post_value with a pre-filtered excerpt (the `excerpt` filter, chunk 7b).
pub fn post_value_excerpt(p: &Post, excerpt_override: Option<String>) -> Value {
    let fields: Vec<Value> = p.meta.iter()
        .filter(|(k, _)| !k.starts_with('_'))
        .map(|(k, v)| context! { key => k.replace('_', " "), value => v.clone() })
        .collect();
    let meta: std::collections::BTreeMap<String, String> = p.meta.iter()
        .filter(|(k, _)| !k.starts_with('_'))
        .map(|(k, v)| (k.clone(), v.clone())).collect();
    context! {
        id => p.id,
        slug => p.slug.clone(),
        title => p.title.clone(),
        url => Value::from_safe_string(format!("/{}", p.slug)),
        kind => p.kind.clone(),
        status => p.status.clone(),
        categories => p.categories.clone(),
        tags => p.tags.clone(),
        excerpt => excerpt_override.unwrap_or_else(|| excerpt(&p.content)),
        content => Value::from_safe_string(db::sanitize_html(&p.content)),
        fields => fields,
        meta => meta,
        featured_image => minijinja::Value::from_safe_string(p.featured_image.clone()),
        comments_open => p.comments_open,
        date => p.created_at.get(..10).unwrap_or("").to_string(),
        author => p.author_name.clone(),
        category_links => p.categories.iter().map(|n| context!{name=>n.clone(),url=>minijinja::Value::from_safe_string(format!("/category/{}",db::slugify(n)))}).collect::<Vec<_>>(),
        tag_links => p.tags.iter().map(|n| context!{name=>n.clone(),url=>minijinja::Value::from_safe_string(format!("/tag/{}",db::slugify(n)))}).collect::<Vec<_>>(),
        seo_title => p.seo_title.clone(),
        seo_description => p.seo_description.clone(),
    }
}

/// Comment as template data. Email is never exposed; body is escaped
/// here (with <br> for newlines) and marked safe.
pub fn comment_value(cm: &Comment) -> Value {
    context! {
        author_name => cm.author_name.clone(),
        created_at => cm.created_at.clone(),
        body => cm.body.clone(),
        body_html => Value::from_safe_string(db::esc(&cm.body).replace('\n', "<br>")),
    }
}

fn site_context(state: &AppState) -> Value {
    let (custom, menu, base_url) = {
        let c = state.db();
        (load_customizer(&c), db::public_menu_items(&c), db::site_url(&c))
    };
    // Menu URLs were scheme-validated on save; re-validate here so a
    // hand-edited DB row can never smuggle javascript: into the header.
    // Validated URLs are marked safe so autoescape does not mangle '/'.
    // menu_items filter (WP-style): plugins may add/remove/relabel items.
    // Output is re-validated item by item — bad URLs/labels are dropped,
    // never trusted. DB lock is already released here.
    let menu_json: Vec<serde_json::Value> = menu.iter()
        .map(|(label, url)| serde_json::json!({"label": label, "url": url})).collect();
    let filtered = crate::plugin::apply_filters(state, "menu_items",
        serde_json::Value::Array(menu_json), serde_json::json!({}));
    let menu: Vec<(String, String)> = match filtered {
        serde_json::Value::Array(items) => items.into_iter().take(50).filter_map(|item| {
            let label = item.get("label")?.as_str()?.trim().to_string();
            let url = item.get("url")?.as_str()?.trim().to_string();
            if label.is_empty() || label.chars().count() > 200 { return None; }
            Some((label, url))
        }).collect(),
        _ => menu,
    };
    let menu: Vec<Value> = menu.into_iter()
        .filter(|(_, url)| crate::admin::valid_menu_url(url))
        .map(|(label, url)| context! {
            label => label,
            url => Value::from_safe_string(url),
        }).collect();
    context! {
        seo => context! {
            title => custom.title.clone(),
            description => custom.tagline.clone(),
            canonical => Value::from_safe_string(
                if base_url.is_empty() { "/".to_string() } else { format!("{base_url}/") }),
            type => "website",
            image => Value::from_safe_string(custom.logo.clone()),
        },
        breadcrumbs => Vec::<Value>::new(),
        site => context! {
            title => custom.title,
            tagline => custom.tagline,
            accent => custom.accent,
            logo => Value::from_safe_string(custom.logo),
            footer => custom.footer,
        },
        menu => menu,
    }
}

// ---------- rendering ----------
fn try_render(sources: &[Source], name: &str, source: String, ctx: &Value)
    -> Result<String, minijinja::Error> {
    let mut env = Environment::new();
    // Autoescaping ON for every .html template (the only kind we load).
    // Bound template work: a hostile/broken theme cannot hang the server
    // with giant loops or recursive includes (falls through to fallback).
    env.set_fuel(Some(1_000_000));
    env.set_recursion_limit(100);
    env.set_auto_escape_callback(|name| {
        if name.ends_with(".html") { AutoEscape::Html } else { AutoEscape::None }
    });
    let loader_sources = sources.to_vec();
    env.set_loader(move |tpl_name| {
        Ok(load_template(&loader_sources, tpl_name))
    });
    env.add_template_owned(name.to_string(), source)?;
    env.get_template(name)?.render(ctx.clone())
}

/// Render the first candidate template that exists and renders, walking
/// candidate hierarchy × theme chain (child -> parent -> built-in).
/// A broken theme template falls through to the next source/candidate;
/// the built-in index is the last resort, then a minimal static page.
/// Callers must not hold the DB lock (site context locks it briefly).
pub fn render(state: &AppState, candidates: &[String], ctx: Value) -> String {
    let sources = chain(state);
    let full = context! { ..ctx, ..site_context(state) };
    for candidate in candidates {
        for source in &sources {
            let Some(src) = load_from(source, candidate) else { continue };
            match try_render(&sources, candidate, src, &full) {
                Ok(html) => return html,
                Err(e) => eprintln!("[rustywp] theme template {candidate} failed: {e}"),
            }
        }
    }
    // Built-in index with the same context, then a static last resort.
    if let Some(src) = load_from(&Source::Builtin, "index.html") {
        if let Ok(html) = try_render(&[Source::Builtin], "index.html", src, &full) {
            return html;
        }
    }
    let title = db::esc(&load_customizer(&state.db()).title);
    format!("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <title>{title}</title><link rel=\"icon\" href=\"/favicon.ico\">\
             </head><body><h1>{title}</h1>\
             <p>Rusty dropped a page. Please try again in a moment. 🦀</p></body></html>")
}

/// WP-familiar candidate lists per page kind.
pub fn candidates_home() -> Vec<String> { vec!["home.html".into(), "index.html".into()] }
pub fn candidates_single(kind: &str) -> Vec<String> {
    if kind == "page" {
        vec!["page.html".into(), "single.html".into(), "index.html".into()]
    } else if kind == "post" {
        vec!["single.html".into(), "index.html".into()]
    } else {
        vec![format!("single-{kind}.html"), "single.html".into(), "index.html".into()]
    }
}
pub fn candidates_archive(kind: &str) -> Vec<String> {
    vec![format!("archive-{kind}.html"), "archive.html".into(), "index.html".into()]
}
pub fn candidates_search() -> Vec<String> { vec!["search.html".into(), "index.html".into()] }
pub fn candidates_404() -> Vec<String> { vec!["404.html".into(), "index.html".into()] }

// ---------- theme assets ----------
fn asset_mime(name: &str) -> Option<&'static str> {
    match name.rsplit('.').next().unwrap_or("").to_ascii_lowercase().as_str() {
        "css" => Some("text/css; charset=utf-8"),
        // Theme JS: only the built-in allowlist above, or a file an
        // admin placed in a disk theme's assets/ (server access = trust,
        // like WordPress themes). Theme zips still reject .js entries.
        "js" => Some("text/javascript; charset=utf-8"),
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "svg" => Some("image/svg+xml"),
        "woff2" => Some("font/woff2"),
        "ico" => Some("image/x-icon"),
        _ => None,
    }
}

/// Serve one installed theme's screenshot by slug, for admin theme
/// cards (`/theme-assets/<slug>/screenshot.png|jpg`). Only valid
/// themes, only the allowlisted filenames, and the file is re-checked
/// (symlink/size/magic) at serve time, not just at discovery.
pub fn theme_screenshot(themes_dir: &Path, slug: &str, file: &str)
    -> Option<(&'static str, Vec<u8>)> {
    if !valid_theme_slug(slug) || !valid_screenshot_name(file) { return None; }
    let info = discover(themes_dir).into_iter()
        .find(|t| t.slug == slug && t.is_valid())?;
    // The requested file must be the detected screenshot (png preferred),
    // so a stray second image is not reachable by guessing.
    if info.screenshot.as_deref() != Some(file) { return None; }
    let dir = info.dir.as_ref()?;
    let bytes = read_theme_file(dir, file, MAX_SCREENSHOT_BYTES)?;
    if !screenshot_bytes_ok(file, &bytes) { return None; }
    Some((asset_mime(file)?, bytes))
}

/// Serve style.css, assets/{file} or screenshot.png|jpg from the active
/// chain (child wins), plus <slug>/screenshot.png|jpg for any installed
/// theme (admin previews). Single-segment names only; symlinks and
/// traversal refused. Note: a theme slugged `assets` keeps the
/// assets/{file} meaning, so its card preview falls back to the
/// active-chain URL only while it is active.
pub fn theme_asset(state: &AppState, rel: &str) -> Option<(&'static str, Vec<u8>)> {
    let mime = asset_mime(rel)?;
    let parts: Vec<&str> = rel.split('/').collect();
    let valid_segment = |s: &str| !s.is_empty() && s != "." && s != ".."
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    let (subdir, file) = match parts.as_slice() {
        ["style.css"] => ("", "style.css"),
        [shot] if valid_screenshot_name(shot) => ("", *shot),
        ["assets", file] if valid_segment(file) => ("assets", *file),
        [slug, shot] if valid_screenshot_name(shot) => {
            return theme_screenshot(&state.themes, slug, shot);
        }
        _ => return None,
    };
    for source in chain(state) {
        match source {
            Source::Builtin => {
                if rel == "style.css" { return Some((mime, BUILTIN_CSS.as_bytes().to_vec())); }
                if subdir == "assets" {
                    if let Some((_, bytes)) = BUILTIN_ASSETS.iter().find(|(n, _)| *n == file) {
                        return Some((mime, bytes.to_vec()));
                    }
                }
                // Built-in ships no screenshot yet (see builtin_info).
            }
            Source::Disk(dir) => {
                let base = if subdir.is_empty() { dir } else { dir.join(subdir) };
                let Some(bytes) = read_theme_file(&base, file, 5 * 1024 * 1024)
                    else { continue };
                // Screenshots must really be the image they claim to be.
                if valid_screenshot_name(file) && !screenshot_bytes_ok(file, &bytes) {
                    continue;
                }
                return Some((mime, bytes));
            }
        }
    }
    None
}

// ---------- zip install ----------
const MAX_ZIP_ENTRIES: usize = 500;
const MAX_ZIP_FILE_BYTES: u64 = 5 * 1024 * 1024;
const MAX_ZIP_TOTAL_BYTES: u64 = 25 * 1024 * 1024;
/// What may live inside a theme zip. No scripts/executables: templates
/// are logic-only, styling/assets are static files.
const ZIP_ALLOWED_EXT: &[&str] = &["html", "css", "toml", "png", "jpg", "jpeg",
    "gif", "webp", "svg", "woff2", "ico", "txt", "md"];

struct ZipEntry {
    rel: String,       // path inside the theme folder
    index: usize,      // index in the archive
    size: u64,
}

/// Install a theme from zip bytes. Layouts accepted:
///   theme.toml + templates/...          (slug derived from theme name)
///   my-theme/theme.toml + ...           (slug = folder name)
/// Zip-slip, absolute paths, backslashes, symlinks, oversize entries,
/// disallowed file types and existing slugs are all rejected; extraction
/// happens in a staging dir and only moves into place fully validated.
pub fn install_zip(themes_dir: &Path, bytes: &[u8]) -> Result<String, String> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|_| "That file is not a valid zip archive.".to_string())?;
    if archive.is_empty() || archive.len() > MAX_ZIP_ENTRIES {
        return Err(format!("Theme zip must contain 1-{MAX_ZIP_ENTRIES} files."));
    }
    // First pass: validate every entry name/type/size, find the prefix.
    let mut raw: Vec<(String, usize, u64)> = Vec::new();
    let mut total: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive.by_index(i)
            .map_err(|_| "Theme zip is corrupt or uses an unsupported compression.".to_string())?;
        let name = entry.name().to_string();
        if name.starts_with("__MACOSX/") || name.ends_with("/.DS_Store") || name == ".DS_Store" {
            continue; // harmless macOS junk
        }
        if name.contains('\\') || name.starts_with('/') || name.contains(':')
            || name.chars().any(|c| c.is_control())
            || name.split('/').any(|seg| seg == ".." || seg.is_empty() && !name.ends_with('/')) {
            return Err(format!("Theme zip contains an unsafe path: {name}"));
        }
        // Symlink entries (unix file type 0o120000) never extract.
        if entry.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000) {
            return Err("Theme zip contains a symlink, which is not allowed.".into());
        }
        if entry.is_dir() { continue; }
        if entry.enclosed_name().is_none() {
            return Err(format!("Theme zip contains an unsafe path: {name}"));
        }
        if entry.size() > MAX_ZIP_FILE_BYTES {
            return Err(format!("{name} is over 5 MB."));
        }
        total += entry.size();
        if total > MAX_ZIP_TOTAL_BYTES {
            return Err("Theme zip expands to over 25 MB.".into());
        }
        raw.push((name, i, entry.size()));
    }
    let prefix = if raw.iter().any(|(n, _, _)| n == "theme.toml") {
        String::new()
    } else {
        let tops: HashSet<&str> = raw.iter()
            .map(|(n, _, _)| n.split('/').next().unwrap_or("")).collect();
        if tops.len() == 1 {
            let top = tops.into_iter().next().unwrap().to_string();
            if raw.iter().any(|(n, _, _)| *n == format!("{top}/theme.toml")) {
                format!("{top}/")
            } else {
                return Err("Theme zip has no theme.toml manifest.".into());
            }
        } else {
            return Err("Theme zip must contain theme.toml (at the root or in one top folder).".into());
        }
    };
    let mut entries: Vec<ZipEntry> = Vec::new();
    let mut seen_rel: HashSet<String> = HashSet::new();
    for (name, index, size) in raw {
        let Some(rel) = name.strip_prefix(&prefix) else {
            return Err(format!("Theme zip contains a file outside the theme folder: {name}"));
        };
        let ext = rel.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        if !rel.contains('.') || !ZIP_ALLOWED_EXT.contains(&ext.as_str()) {
            return Err(format!("File type not allowed in themes: {rel}"));
        }
        // Duplicate paths: validation must see exactly what extraction writes.
        if !seen_rel.insert(rel.to_string()) {
            return Err(format!("Theme zip contains a duplicate file: {rel}"));
        }
        entries.push(ZipEntry { rel: rel.to_string(), index, size });
    }
    // Manifest decides the slug when the zip has no top folder.
    let manifest_entry = entries.iter().find(|e| e.rel == "theme.toml")
        .ok_or("Theme zip has no theme.toml manifest.")?;
    let manifest_text = {
        let mut entry = archive.by_index(manifest_entry.index)
            .map_err(|_| "Theme zip is corrupt.".to_string())?;
        let mut text = String::new();
        entry.by_ref().take(MAX_MANIFEST_BYTES + 1).read_to_string(&mut text)
            .map_err(|_| "theme.toml is not valid UTF-8 text.".to_string())?;
        text
    };
    let slug = if prefix.is_empty() {
        let m = parse_manifest(&manifest_text, "pending")?;
        db::slugify(&m.name)
    } else {
        prefix.trim_end_matches('/').to_string()
    };
    if !valid_theme_slug(&slug) {
        return Err("Theme slug (folder or theme name) must be lowercase letters, numbers, - and _.".into());
    }
    if slug == BUILTIN_SLUG {
        return Err("Slug 'rusty' is reserved by the built-in theme.".into());
    }
    let manifest = parse_manifest(&manifest_text, &slug)?;
    let dest = themes_dir.join(&slug);
    if dest.exists() {
        return Err(format!("A theme folder '{slug}' already exists. Delete or rename it first."));
    }
    let has_content = entries.iter().any(|e| e.rel == "style.css"
        || (e.rel.starts_with("templates/") && e.rel.ends_with(".html")));
    if !has_content {
        return Err("Theme zip needs at least templates/*.html or style.css.".into());
    }
    // Template syntax check before anything touches the themes dir.
    for e in entries.iter().filter(|e| e.rel.starts_with("templates/") && e.rel.ends_with(".html")) {
        let tpl_name = e.rel.strip_prefix("templates/").unwrap_or(&e.rel);
        if !valid_template_name(tpl_name) {
            return Err(format!("Template name must be lowercase .html: {}", e.rel));
        }
        let mut entry = archive.by_index(e.index)
            .map_err(|_| "Theme zip is corrupt.".to_string())?;
        let mut text = String::new();
        entry.by_ref().take(MAX_TEMPLATE_BYTES + 1).read_to_string(&mut text)
            .map_err(|_| format!("{} is not valid UTF-8 text.", e.rel))?;
        if text.len() as u64 > MAX_TEMPLATE_BYTES {
            return Err(format!("{} is over 512 KB.", e.rel));
        }
        let mut env = Environment::new();
        env.add_template_owned(tpl_name.to_string(), text)
            .map_err(|err| format!("Template {tpl_name} has a syntax error: {err}"))?;
    }
    // Extract into staging, then rename into place atomically-ish.
    std::fs::create_dir_all(themes_dir).map_err(|_| "Themes directory is not writable.".to_string())?;
    let staging = themes_dir.join(format!(".install-{}", &crate::auth::random_token()[..12]));
    let extract = |archive: &mut zip::ZipArchive<std::io::Cursor<&[u8]>>| -> Result<(), String> {
        std::fs::create_dir_all(&staging).map_err(|_| "Could not create staging folder.".to_string())?;
        let staging_real = std::fs::canonicalize(&staging)
            .map_err(|_| "Could not create staging folder.".to_string())?;
        let mut written_total: u64 = 0;
        for e in &entries {
            let mut entry = archive.by_index(e.index)
                .map_err(|_| "Theme zip is corrupt.".to_string())?;
            let out_path = staging.join(&e.rel);
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|_| "Could not extract theme files.".to_string())?;
                // Defence in depth: parent must stay inside staging.
                let parent_real = std::fs::canonicalize(parent)
                    .map_err(|_| "Could not extract theme files.".to_string())?;
                if !parent_real.starts_with(&staging_real) {
                    return Err("Theme zip contains an unsafe path.".into());
                }
            }
            // Stream with a hard cap: declared sizes can lie (zip bombs).
            let mut data = Vec::with_capacity(e.size.min(MAX_ZIP_FILE_BYTES) as usize);
            entry.by_ref().take(MAX_ZIP_FILE_BYTES + 1).read_to_end(&mut data)
                .map_err(|_| "Theme zip is corrupt.".to_string())?;
            if data.len() as u64 > MAX_ZIP_FILE_BYTES {
                return Err(format!("{} is over 5 MB.", e.rel));
            }
            written_total += data.len() as u64;
            if written_total > MAX_ZIP_TOTAL_BYTES {
                return Err("Theme zip expands to over 25 MB.".into());
            }
            std::fs::write(&out_path, &data)
                .map_err(|_| "Could not extract theme files.".to_string())?;
        }
        Ok(())
    };
    if let Err(msg) = extract(&mut archive) {
        std::fs::remove_dir_all(&staging).ok();
        return Err(msg);
    }
    if dest.exists() || std::fs::rename(&staging, &dest).is_err() {
        std::fs::remove_dir_all(&staging).ok();
        return Err(format!("Could not install theme '{slug}' (folder may already exist)."));
    }
    let _ = manifest; // validated above; discovery re-reads it from disk
    Ok(slug)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nrest-of-image";
    const JPG: &[u8] = &[0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3];

    fn temp_themes(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rustywp-theme-test-{tag}-{}", &crate::auth::random_token()[..12]));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_theme(themes: &Path, slug: &str, files: &[(&str, &[u8])]) -> PathBuf {
        let dir = themes.join(slug);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("theme.toml"),
            format!("name = \"{slug}\"\nversion = \"1.0.0\"\n")).unwrap();
        for (name, bytes) in files {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
        dir
    }

    #[test]
    fn screenshot_name_allowlist() {
        assert!(valid_screenshot_name("screenshot.png"));
        assert!(valid_screenshot_name("screenshot.jpg"));
        for bad in ["screenshot.jpeg", "screenshot.PNG", "Screenshot.png",
                    "../screenshot.png", "assets/screenshot.png",
                    "screenshot.png ", "screenshot.gif", "style.css", ""] {
            assert!(!valid_screenshot_name(bad), "rejected: {bad:?}");
        }
    }

    #[test]
    fn screenshot_detected_png_preferred_and_url() {
        let themes = temp_themes("detect");
        write_theme(&themes, "both", &[("screenshot.png", PNG), ("screenshot.jpg", JPG)]);
        write_theme(&themes, "jpg-only", &[("screenshot.jpg", JPG)]);
        write_theme(&themes, "none", &[]);
        let found = discover(&themes);
        let get = |slug: &str| found.iter().find(|t| t.slug == slug).unwrap();
        assert_eq!(get("both").screenshot.as_deref(), Some("screenshot.png"));
        assert_eq!(get("both").screenshot_url().as_deref(),
                   Some("/theme-assets/both/screenshot.png"));
        assert_eq!(get("jpg-only").screenshot.as_deref(), Some("screenshot.jpg"));
        assert_eq!(get("none").screenshot, None);
        assert_eq!(get("none").screenshot_url(), None);
        // Built-in rusty ships no screenshot file yet.
        assert_eq!(get(BUILTIN_SLUG).screenshot, None);
        assert_eq!(get(BUILTIN_SLUG).screenshot_url(), None);
        std::fs::remove_dir_all(&themes).ok();
    }

    #[test]
    fn screenshot_rejects_fake_symlink_and_oversize() {
        let themes = temp_themes("reject");
        // Text renamed to .png: magic bytes do not match.
        write_theme(&themes, "fake", &[("screenshot.png", b"not an image")]);
        // Real PNG bytes under the .jpg name: also a mismatch.
        write_theme(&themes, "swapped", &[("screenshot.jpg", PNG)]);
        // Oversize (over the 5 MB cap), even with correct magic.
        let mut big = PNG.to_vec();
        big.resize(MAX_SCREENSHOT_BYTES as usize + 1, 0);
        write_theme(&themes, "huge", &[("screenshot.png", &big)]);
        #[cfg(unix)]
        {
            let dir = write_theme(&themes, "linked", &[]);
            let outside = themes.join("outside.png");
            std::fs::write(&outside, PNG).unwrap();
            std::os::unix::fs::symlink(&outside, dir.join("screenshot.png")).unwrap();
        }
        let found = discover(&themes);
        for slug in ["fake", "swapped", "huge", "linked"] {
            if let Some(t) = found.iter().find(|t| t.slug == slug) {
                assert_eq!(t.screenshot, None, "{slug} screenshot must be refused");
                assert!(t.is_valid(), "{slug} theme itself stays valid");
            }
        }
        std::fs::remove_dir_all(&themes).ok();
    }

    #[test]
    fn theme_screenshot_serves_only_detected_file_of_valid_theme() {
        let themes = temp_themes("serve");
        write_theme(&themes, "ocean", &[("screenshot.png", PNG), ("screenshot.jpg", JPG)]);
        // Broken manifest: screenshot is not served.
        let broken = themes.join("broken");
        std::fs::create_dir_all(&broken).unwrap();
        std::fs::write(broken.join("theme.toml"), "not = [valid").unwrap();
        std::fs::write(broken.join("screenshot.png"), PNG).unwrap();

        let (mime, bytes) = theme_screenshot(&themes, "ocean", "screenshot.png").unwrap();
        assert_eq!(mime, "image/png");
        assert_eq!(bytes, PNG);
        // The non-preferred jpg exists on disk but is not the detected one.
        assert!(theme_screenshot(&themes, "ocean", "screenshot.jpg").is_none());
        assert!(theme_screenshot(&themes, "broken", "screenshot.png").is_none());
        assert!(theme_screenshot(&themes, "missing", "screenshot.png").is_none());
        assert!(theme_screenshot(&themes, BUILTIN_SLUG, "screenshot.png").is_none());
        // Traversal / odd names never reach the filesystem join.
        for (slug, file) in [("../ocean", "screenshot.png"), ("ocean", "../theme.toml"),
                             ("ocean", "style.css"), ("Ocean", "screenshot.png"),
                             ("ocean", "screenshot.PNG")] {
            assert!(theme_screenshot(&themes, slug, file).is_none(),
                    "refused: {slug}/{file}");
        }
        std::fs::remove_dir_all(&themes).ok();
    }
}
