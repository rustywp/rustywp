//! Chunk 5 admin + public tools: WXR import, redirects, forms, backups.
//! (SEO fields live on the post form; sitemap/robots/canonical in main.)
use crate::admin::{check_csrf, forbidden, layout, read_upload, redirect, require_admin, CsrfForm};
use crate::auth;
use crate::db::{self, esc, AppState};
use crate::{backup, mail, plugin, wxr};
use axum::{
    extract::{Form, Multipart, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ================= WXR import (admin only) =================
pub async fn import_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    layout("Import", Some(&s.user), &s.csrf, &format!(r#"<h1>Import from WordPress 🦀</h1>
        <div class="card"><p>Upload a WordPress export (<code>.xml</code> WXR file from
        Tools → Export). Rusty first does a <strong>dry run</strong> and shows exactly
        what would happen — nothing is imported until you confirm.</p>
        <p class="muted">Posts, pages, custom types, categories, tags, comments, custom
        fields and authors are imported. Attachments/media files are not (re-upload
        media, or use a backup). Imported authors get random passwords and cannot log
        in until an admin resets them. Re-importing the same file is safe: already
        imported items are skipped by guid.</p>
        <form method="post" action="/admin/import" enctype="multipart/form-data">
          <input type="hidden" name="csrf" value="{}">
          <label>WXR file <span class="muted">(max 10 MB)</span></label>
          <input type="file" name="file" accept=".xml" required>
          <button class="btn" type="submit">Dry run</button></form></div>"#, s.csrf)).into_response()
}

fn report_html(r: &wxr::ImportReport, token: Option<&str>, csrf: &str) -> String {
    report_html_titled(r, token, csrf, "")
}
fn report_html_titled(r: &wxr::ImportReport, token: Option<&str>, csrf: &str, from: &str) -> String {
    let warnings: String = r.warnings.iter()
        .map(|w| format!(r#"<p class="err">⚠ {}</p>"#, esc(w))).collect();
    let confirm = match token {
        Some(t) => format!(r#"<form method="post" action="/admin/import/confirm">
            <input type="hidden" name="csrf" value="{csrf}">
            <input type="hidden" name="token" value="{t}">
            <button class="btn" type="submit">Import now</button>
            <a class="btn ghost" href="/admin/import">Cancel</a></form>"#),
        None => r#"<p><a class="btn" href="/admin/posts">View posts</a>
                   <a class="btn ghost" href="/admin/import">Import another file</a></p>"#.to_string(),
    };
    let from_html = if from.is_empty() { String::new() }
        else { format!(r#"<p class="muted">From WordPress site: <strong>{}</strong></p>"#, esc(from)) };
    format!(r#"<h1>{}</h1><div class="card">{from_html}
        <table>
        <tr><td>Posts</td><td><strong>{}</strong></td></tr>
        <tr><td>Pages</td><td><strong>{}</strong></td></tr>
        <tr><td>Custom type entries</td><td><strong>{}</strong></td></tr>
        <tr><td>Comments</td><td><strong>{}</strong></td></tr>
        <tr><td>Authors to create</td><td><strong>{}</strong></td></tr>
        <tr><td>Custom types to register</td><td><strong>{}</strong></td></tr>
        <tr><td>Skipped (already imported)</td><td><strong>{}</strong></td></tr>
        <tr><td>Skipped (attachments/other)</td><td><strong>{}</strong></td></tr>
        </table>{warnings}{confirm}</div>"#,
        if r.dry_run { "Dry run — nothing imported yet" } else { "Import complete 🦀" },
        r.posts, r.pages, r.custom, r.comments, r.authors_created,
        r.types_created, r.skipped_duplicates, r.skipped_other)
}

fn staging_path(state: &AppState, token: &str) -> Option<std::path::PathBuf> {
    // Token is server-generated hex; anything else is refused outright.
    if token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
    Some(state.uploads.join(format!(".wxr-{token}.xml")))
}

pub async fn import_upload(State(state): State<AppState>, headers: HeaderMap,
                           mp: Multipart) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let data = match read_upload(&s, mp, wxr::MAX_WXR_BYTES, "WXR file").await {
        Ok(d) => d, Err(r) => return r,
    };
    let doc = match wxr::parse_wxr(&data) {
        Ok(d) => d, Err(msg) => return forbidden(&msg),
    };
    let report = match wxr::import_wxr(&state, &doc, true, s.user.id) {
        Ok(r) => r, Err(msg) => return forbidden(&msg),
    };
    // Stage the file for the confirm step (random token, 1h cleanup).
    if let Ok(entries) = std::fs::read_dir(&state.uploads) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let old = e.metadata().and_then(|m| m.modified()).ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|d| d.as_secs() > 3600);
            if name.starts_with(".wxr-") && old { std::fs::remove_file(e.path()).ok(); }
        }
    }
    let token = auth::random_token()[..32].to_string();
    let Some(path) = staging_path(&state, &token) else { return forbidden("Staging failed.") };
    std::fs::create_dir_all(&state.uploads).ok();
    if std::fs::write(&path, &data).is_err() {
        return forbidden("Could not stage the import file (uploads dir not writable).");
    }
    layout("Import dry run", Some(&s.user), &s.csrf,
           &report_html_titled(&report, Some(&token), &s.csrf, &doc.site_title)).into_response()
}

#[derive(Deserialize)]
pub struct ImportConfirmForm { #[serde(default)] csrf: String, token: String }

pub async fn import_confirm(State(state): State<AppState>, headers: HeaderMap,
                            Form(f): Form<ImportConfirmForm>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let Some(path) = staging_path(&state, &f.token) else {
        return forbidden("That import session is invalid. Upload the file again.");
    };
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(_) => return forbidden("That import session expired. Upload the file again."),
    };
    std::fs::remove_file(&path).ok(); // single-use
    let doc = match wxr::parse_wxr(&data) {
        Ok(d) => d, Err(msg) => return forbidden(&msg),
    };
    match wxr::import_wxr(&state, &doc, false, s.user.id) {
        Ok(report) => layout("Import complete", Some(&s.user), &s.csrf,
                             &report_html(&report, None, &s.csrf)).into_response(),
        Err(msg) => forbidden(&format!("Import failed and was rolled back: {msg}")),
    }
}

// ================= redirects (admin only) =================
/// Normalize a redirect source: leading slash, no query/fragment/trailing
/// slash (except root), no admin/reserved routes, no whitespace/control.
pub fn normalize_redirect_source(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 500
        || s.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        || s.contains('?') || s.contains('#') || s.contains("..") {
        return None;
    }
    let with_slash = if s.starts_with('/') { s.to_string() } else { format!("/{s}") };
    let trimmed = if with_slash.len() > 1 {
        with_slash.trim_end_matches('/').to_string()
    } else { with_slash };
    let first = trimmed.trim_start_matches('/').split('/').next().unwrap_or("");
    if matches!(first, "admin" | "wp-json" | "uploads" | "theme-assets" | "up"
                | "sitemap.xml" | "robots.txt" | "search" | "type" | "forms")
        || trimmed == "/" {
        return None;
    }
    Some(trimmed)
}

/// Redirect target: local path or http(s) URL. Protocol-relative,
/// javascript:/data: and control-char tricks are refused (open-redirect
/// and XSS defence; external targets must be explicit https/http).
pub fn valid_redirect_target(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.len() > 1000
        || s.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\\'
                             || matches!(c, '"' | '\'' | '<' | '>')) {
        return false;
    }
    if s.starts_with("//") { return false; }
    if s.starts_with('/') { return true; }
    match s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")) {
        Some(rest) => {
            let host = rest.split('/').next().unwrap_or("");
            host.contains('.') && !host.contains('@')
        }
        None => false,
    }
}

/// Would adding source->target create a loop through existing redirects?
fn redirect_loops(c: &rusqlite::Connection, source: &str, target: &str) -> bool {
    let mut current = target.to_string();
    for _ in 0..20 {
        if current == source { return true; }
        let path = current.split(['?', '#']).next().unwrap_or("").to_string();
        match db::redirect_for(c, &path) {
            Some((next, _)) => current = next,
            None => return false,
        }
    }
    true // chain too long counts as a loop
}

pub async fn redirects_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let rows: String = {
        let c = state.db();
        let mut st = c.prepare("SELECT id,source,target,code FROM redirects ORDER BY source").unwrap();
        let items: Vec<(i64, String, String, i64)> = st.query_map([],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap().filter_map(|x| x.ok()).collect();
        items.iter().map(|(id, src, tgt, code)| format!(
            r#"<tr><td><code>{}</code></td><td>→ <code>{}</code></td><td>{code}</td>
               <td><form method="post" action="/admin/redirects/{id}/delete" data-confirm="Are you sure?">
                 <input type="hidden" name="csrf" value="{}">
                 <button class="btn danger" type="submit">Delete</button></form></td></tr>"#,
            esc(src), esc(tgt), s.csrf)).collect()
    };
    layout("Redirects", Some(&s.user), &s.csrf, &format!(r#"<h1>Redirects</h1>
        <div class="card"><h2>New redirect</h2>
          <form method="post" action="/admin/redirects">
            <input type="hidden" name="csrf" value="{}">
            <label>From <span class="muted">(old path, e.g. /old-page)</span></label>
            <input name="source" required placeholder="/old-page">
            <label>To <span class="muted">(new path or https://…)</span></label>
            <input name="target" required placeholder="/new-page">
            <label>Type</label><select name="code">
              <option value="301">301 — permanent</option>
              <option value="302">302 — temporary</option></select>
            <button class="btn" type="submit">Add redirect</button></form></div>
        <div class="card"><table><tr><th>From</th><th>To</th><th>Type</th><th></th></tr>{rows}</table>
        {}</div>"#, s.csrf,
        if rows.is_empty() { "<p class=\"muted\">No redirects yet.</p>" } else { "" })).into_response()
}

#[derive(Deserialize)]
pub struct RedirectForm { #[serde(default)] csrf: String, source: String,
                          target: String, code: String }

pub async fn create_redirect(State(state): State<AppState>, headers: HeaderMap,
                             Form(f): Form<RedirectForm>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let Some(source) = normalize_redirect_source(&f.source) else {
        return forbidden("Source must be a local path like /old-page (not an admin/reserved route).");
    };
    let target = f.target.trim();
    if !valid_redirect_target(target) {
        return forbidden("Target must be a /path or an https:// URL.");
    }
    let target_norm = normalize_redirect_source(target).unwrap_or_else(|| target.to_string());
    if source == target_norm {
        return forbidden("A redirect cannot point to itself.");
    }
    let code: i64 = if f.code == "302" { 302 } else { 301 };
    let c = state.db();
    // A source that is a live post/page slug would never fire (the post
    // wins) — reject instead of silently storing a dead rule.
    let slug = source.trim_start_matches('/');
    if !slug.contains('/')
        && c.query_row("SELECT EXISTS(SELECT 1 FROM posts WHERE slug=?1)", [slug],
                       |r| r.get::<_, bool>(0)).unwrap_or(false) {
        return forbidden("That path is an existing post/page slug; rename it or pick another source.");
    }
    if redirect_loops(&c, &source, target) {
        return forbidden("That redirect would create a loop.");
    }
    match c.execute("INSERT INTO redirects(source,target,code) VALUES(?1,?2,?3)",
                    rusqlite::params![source, target, code]) {
        Ok(_) => redirect("/admin/redirects"),
        Err(_) => forbidden("A redirect for that source already exists."),
    }
}

pub async fn delete_redirect(State(state): State<AppState>, headers: HeaderMap,
                             Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    { let c = state.db();
      c.execute("DELETE FROM redirects WHERE id=?1", [id]).ok(); }
    redirect("/admin/redirects")
}

// ================= forms =================
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FormField {
    pub name: String,
    pub label: String,
    #[serde(rename = "type")]
    pub kind: String, // text | email | textarea | select | checkbox
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub options: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct FormDef { pub id: i64, pub slug: String, pub name: String, pub fields: Vec<FormField> }

pub fn parse_form_fields(json: &str) -> Result<Vec<FormField>, String> {
    let fields: Vec<FormField> = serde_json::from_str(json)
        .map_err(|_| "Stored form definition is invalid.".to_string())?;
    validate_fields(&fields)?;
    Ok(fields)
}

fn validate_fields(fields: &[FormField]) -> Result<(), String> {
    if fields.is_empty() || fields.len() > 30 {
        return Err("A form needs 1-30 fields.".into());
    }
    let mut seen = std::collections::HashSet::new();
    for f in fields {
        if f.name.is_empty() || f.name.len() > 64
            || !f.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || matches!(f.name.as_str(), "csrf" | "website")
            || !seen.insert(f.name.clone()) {
            return Err(format!("Field name '{}' is invalid or duplicated.", f.name));
        }
        if f.label.trim().is_empty() || f.label.chars().count() > 200 {
            return Err("Every field needs a label (max 200 characters).".into());
        }
        if !matches!(f.kind.as_str(), "text" | "email" | "textarea" | "select" | "checkbox") {
            return Err(format!("Field type '{}' is not supported.", f.kind));
        }
        if f.kind == "select" && (f.options.is_empty() || f.options.len() > 50
            || f.options.iter().any(|o| o.trim().is_empty() || o.chars().count() > 200)) {
            return Err("Select fields need 1-50 non-empty options.".into());
        }
    }
    Ok(())
}

/// Admin field-definition syntax, one field per line:
/// `name | Label | type | required | option1, option2`
pub fn parse_field_lines(raw: &str) -> Result<Vec<FormField>, String> {
    let mut fields = Vec::new();
    for line in raw.lines().map(|l| l.trim()).filter(|l| !l.is_empty()) {
        let parts: Vec<&str> = line.split('|').map(|p| p.trim()).collect();
        if parts.len() < 3 {
            return Err(format!("Field line needs name | label | type: {line}"));
        }
        fields.push(FormField {
            name: parts[0].to_ascii_lowercase(),
            label: parts[1].to_string(),
            kind: parts[2].to_ascii_lowercase(),
            required: parts.get(3).is_some_and(|p| matches!(*p, "required" | "yes" | "1")),
            options: parts.get(4).map(|p| p.split(',').map(|o| o.trim().to_string())
                .filter(|o| !o.is_empty()).collect()).unwrap_or_default(),
        });
    }
    validate_fields(&fields)?;
    Ok(fields)
}

fn fields_to_lines(fields: &[FormField]) -> String {
    fields.iter().map(|f| {
        let mut line = format!("{} | {} | {}", f.name, f.label, f.kind);
        if f.required { line += " | required"; }
        if !f.options.is_empty() {
            if !f.required { line += " |"; }
            line += &format!(" | {}", f.options.join(", "));
        }
        line
    }).collect::<Vec<_>>().join("\n")
}

// ----- form field builder (admin edit page) -----
// Rows submit as indexed inputs (fb_label_0, fb_name_0, fb_type_0,
// fb_required_0, fb_options_0, ... plus fb_count), so the builder
// works with no JavaScript at all: Add / Remove / Move buttons POST
// an `action` and the page re-renders with the rows rearranged,
// nothing saved until "Save form". FIELD_BUILDER_JS is the optional
// enhancement (admin CSP is script-src 'self', so it must be served
// from /admin.js, never inlined); without it every button still works
// via the server round-trip. Storage is unchanged: the same
// Vec<FormField> JSON in forms.fields_json.
pub const FIELD_TYPES: [&str; 5] = ["text", "email", "textarea", "select", "checkbox"];

fn blank_field() -> FormField {
    FormField { name: String::new(), label: String::new(), kind: "text".into(),
                required: false, options: Vec::new() }
}

fn is_blank_row(f: &FormField) -> bool {
    f.name.trim().is_empty() && f.label.trim().is_empty() && f.options.is_empty()
}

/// Field name from its label ("Your email!" -> "your_email"), used when
/// the admin leaves the name box empty.
fn derive_field_name(label: &str) -> String {
    if !label.chars().any(|c| c.is_ascii_alphanumeric()) {
        return "field".to_string(); // slugify would say "untitled"
    }
    let derived: String = db::slugify(label).replace('-', "_")
        .chars().take(64).collect();
    let derived = derived.trim_matches('_').to_string();
    if derived.is_empty() { "field".to_string() }
    else if matches!(derived.as_str(), "csrf" | "website") {
        format!("{derived}_field") // reserved names (CSRF + honeypot)
    } else { derived }
}

/// Parse the indexed builder rows out of a submitted form body.
/// Raw rows only (blank placeholder rows kept); `prepare_builder_fields`
/// is the save-time cleanup + validation.
fn parse_builder_rows(data: &BTreeMap<String, String>) -> Result<Vec<FormField>, String> {
    let count: usize = data.get("fb_count")
        .and_then(|v| v.trim().parse().ok())
        .ok_or("The field builder did not send its rows. Reload the page and try again.")?;
    if count > 60 {
        return Err("A form can have at most 30 fields.".into());
    }
    let get = |key: String| data.get(&key).cloned().unwrap_or_default();
    Ok((0..count).map(|i| {
        let kind = get(format!("fb_type_{i}")).trim().to_ascii_lowercase();
        let kind = if kind.is_empty() { "text".to_string() } else { kind };
        FormField {
            name: get(format!("fb_name_{i}")).trim().to_ascii_lowercase(),
            label: get(format!("fb_label_{i}")).trim().to_string(),
            options: if kind == "select" {
                get(format!("fb_options_{i}")).split(',')
                    .map(|o| o.trim().to_string())
                    .filter(|o| !o.is_empty()).collect()
            } else { Vec::new() },
            required: data.contains_key(&format!("fb_required_{i}")),
            kind,
        }
    }).collect())
}

/// Save-time cleanup: drop blank placeholder rows, derive missing field
/// names from labels, then the same validation as the text syntax.
fn prepare_builder_fields(rows: Vec<FormField>) -> Result<Vec<FormField>, String> {
    let mut fields: Vec<FormField> = rows.into_iter()
        .filter(|f| !is_blank_row(f)).collect();
    for f in &mut fields {
        if f.name.is_empty() { f.name = derive_field_name(&f.label); }
    }
    validate_fields(&fields)?;
    Ok(fields)
}

/// Add / remove / reorder, shared by the no-JS round-trip (and mirrored
/// by FIELD_BUILDER_JS in the browser). Never touches the database.
fn apply_builder_action(mut rows: Vec<FormField>, action: &str)
    -> Result<Vec<FormField>, String> {
    if action == "add" {
        if rows.len() >= 30 {
            return Err("A form can have at most 30 fields.".into());
        }
        rows.push(blank_field());
        return Ok(rows);
    }
    let (verb, index) = action.split_once(':')
        .and_then(|(v, i)| i.parse::<usize>().ok().map(|i| (v, i)))
        .ok_or("That field action was not recognised. Reload the page and try again.")?;
    if index >= rows.len() {
        return Err("That field is no longer there. Reload the page and try again.".into());
    }
    match verb {
        "remove" => {
            rows.remove(index);
            if rows.is_empty() { rows.push(blank_field()); }
        }
        "up" if index > 0 => rows.swap(index, index - 1),
        "down" if index + 1 < rows.len() => rows.swap(index, index + 1),
        "up" | "down" => {} // already at the edge: no-op
        _ => return Err("That field action was not recognised. \
                         Reload the page and try again.".into()),
    }
    Ok(rows)
}

fn field_row_html(index: &str, f: &FormField, is_first: bool, is_last: bool) -> String {
    let type_options: String = FIELD_TYPES.iter().map(|t| format!(
        r#"<option value="{t}"{}>{t}</option>"#,
        if f.kind == *t { " selected" } else { "" })).collect();
    format!(r#"<div class="fb-row" data-fb-row>
      <label>Label<br><input name="fb_label_{index}" value="{}" placeholder="Your name"></label>
      <label>Field name <span class="muted">(blank = from label)</span><br>
        <input name="fb_name_{index}" value="{}" placeholder="your_name"></label>
      <label>Type<br><select name="fb_type_{index}">{type_options}</select></label>
      <label><input type="checkbox" name="fb_required_{index}" value="1"{}> Required</label>
      <label>Options <span class="muted">(select only, comma-separated)</span><br>
        <input name="fb_options_{index}" value="{}" placeholder="Sales, Support"></label>
      <span>
        <button class="btn ghost" type="submit" name="action" value="up:{index}"
          data-fb-action="up" formnovalidate aria-label="Move field up"{}>↑</button>
        <button class="btn ghost" type="submit" name="action" value="down:{index}"
          data-fb-action="down" formnovalidate aria-label="Move field down"{}>↓</button>
        <button class="btn ghost" type="submit" name="action" value="remove:{index}"
          data-fb-action="remove" formnovalidate aria-label="Remove field">✕</button>
      </span></div>"#,
        esc(&f.label), esc(&f.name),
        if f.required { " checked" } else { "" },
        esc(&f.options.join(", ")),
        if is_first { " disabled" } else { "" },
        if is_last { " disabled" } else { "" })
}

/// The rows + Add button + a <template> row for the JS enhancement.
/// The template is outside #fb-rows and its inputs have placeholder
/// names, so it never submits.
fn field_builder_html(fields: &[FormField]) -> String {
    let rows: String = fields.iter().enumerate().map(|(i, f)| field_row_html(
        &i.to_string(), f, i == 0, i + 1 == fields.len())).collect();
    format!(r#"<div id="fb-rows">{rows}</div>
      <input type="hidden" name="fb_count" id="fb-count" value="{}">
      <p><button class="btn ghost" type="submit" name="action" value="add"
        data-fb-action="add" formnovalidate>+ Add field</button>
      <span class="muted">Blank rows are ignored when you save. Options
      only apply to select fields.</span></p>
      <template id="fb-template">{}</template>"#,
        fields.len(),
        field_row_html("__FB_INDEX__", &blank_field(), false, false))
}

/// Optional in-browser enhancement for the field builder: add/remove/
/// reorder without a round-trip, options box enabled only for select,
/// field name auto-filled from the label until edited by hand.
/// Serve from /admin.js (CSP script-src 'self' blocks inline script);
/// the builder is fully usable without it.
pub const FIELD_BUILDER_JS: &str = r#"
(function(){
  var box=document.getElementById('fb-rows');
  if(!box){return;}
  var form=box.closest('form');
  function rows(){return Array.prototype.slice.call(box.querySelectorAll('[data-fb-row]'));}
  function derive(label){
    return label.toLowerCase().replace(/[^a-z0-9]+/g,'_').replace(/^_+|_+$/g,'').slice(0,64);
  }
  function syncRow(row){
    var type=row.querySelector('select[name^="fb_type_"]');
    var opts=row.querySelector('input[name^="fb_options_"]');
    if(type&&opts){opts.disabled=(type.value!=='select');}
  }
  function renumber(){
    var list=rows();
    list.forEach(function(row,i){
      row.querySelectorAll('input,select').forEach(function(el){
        el.name=el.name.replace(/_\d+$/,'_'+i);
      });
      row.querySelectorAll('[data-fb-action]').forEach(function(btn){
        btn.value=btn.dataset.fbAction+':'+i;
        if(btn.dataset.fbAction==='up'){btn.disabled=(i===0);}
        if(btn.dataset.fbAction==='down'){btn.disabled=(i===list.length-1);}
      });
      syncRow(row);
    });
    var count=document.getElementById('fb-count');
    if(count){count.value=list.length;}
  }
  form.addEventListener('click',function(e){
    var btn=e.target.closest('[data-fb-action]');
    if(!btn){return;}
    e.preventDefault();
    var action=btn.dataset.fbAction;
    var row=btn.closest('[data-fb-row]');
    if(action==='add'){
      var tpl=document.getElementById('fb-template');
      if(!tpl||rows().length>=30){return;}
      box.appendChild(tpl.content.cloneNode(true));
      renumber();
      var label=rows()[rows().length-1].querySelector('input[name^="fb_label_"]');
      if(label){label.focus();}
    }else if(action==='remove'&&row){
      if(rows().length>1){row.remove();}
      else{row.querySelectorAll('input').forEach(function(el){
        if(el.type==='checkbox'){el.checked=false;}else{el.value='';}});}
      renumber();
    }else if(action==='up'&&row&&row.previousElementSibling){
      box.insertBefore(row,row.previousElementSibling);renumber();
    }else if(action==='down'&&row&&row.nextElementSibling){
      box.insertBefore(row.nextElementSibling,row);renumber();
    }
  });
  form.addEventListener('change',function(e){
    var row=e.target.closest('[data-fb-row]');
    if(row){syncRow(row);}
  });
  form.addEventListener('input',function(e){
    var row=e.target.closest('[data-fb-row]');
    if(!row){return;}
    var label=row.querySelector('input[name^="fb_label_"]');
    var name=row.querySelector('input[name^="fb_name_"]');
    if(!label||!name){return;}
    if(e.target===label&&(name.value===''||name.value===name.dataset.derived)){
      name.dataset.derived=derive(label.value);
      name.value=name.dataset.derived;
    }else if(e.target===name){
      name.dataset.derived='';
    }
  });
  renumber();
})();
"#;

pub fn get_form(c: &rusqlite::Connection, slug: &str) -> Option<FormDef> {
    let (id, name, json): (i64, String, String) = c.query_row(
        "SELECT id,name,fields_json FROM forms WHERE slug=?1", [slug],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok()?;
    Some(FormDef { id, slug: slug.to_string(), name,
                   fields: parse_form_fields(&json).ok()? })
}

/// Render a form as safe HTML (every label/option escaped).
pub fn render_form_html(form: &FormDef, csrf: &str) -> String {
    let mut html = format!(
        r#"<form class="rustywp-form" method="post" action="/forms/{}/submit">
           <input type="hidden" name="csrf" value="{}">
           <p style="display:none"><label>Website
             <input name="website" tabindex="-1" autocomplete="off"></label></p>"#,
        esc(&form.slug), esc(csrf));
    for f in &form.fields {
        let req = if f.required { " required" } else { "" };
        let star = if f.required { " *" } else { "" };
        html += &match f.kind.as_str() {
            "textarea" => format!(
                r#"<p><label>{}{star}<br><textarea name="{}" rows="5" maxlength="5000"{req}></textarea></label></p>"#,
                esc(&f.label), esc(&f.name)),
            "select" => {
                let opts: String = f.options.iter().map(|o| format!(
                    r#"<option value="{}">{}</option>"#, esc(o), esc(o))).collect();
                format!(r#"<p><label>{}{star}<br><select name="{}"{req}><option value="">— choose —</option>{opts}</select></label></p>"#,
                        esc(&f.label), esc(&f.name))
            }
            "checkbox" => format!(
                r#"<p><label><input type="checkbox" name="{}" value="yes"{req}> {}{star}</label></p>"#,
                esc(&f.name), esc(&f.label)),
            "email" => format!(
                r#"<p><label>{}{star}<br><input type="email" name="{}" maxlength="254"{req}></label></p>"#,
                esc(&f.label), esc(&f.name)),
            _ => format!(
                r#"<p><label>{}{star}<br><input type="text" name="{}" maxlength="1000"{req}></label></p>"#,
                esc(&f.label), esc(&f.name)),
        };
    }
    html += r#"<p><button type="submit">Send 🦀</button></p></form>"#;
    html
}

/// Replace `[form slug]` embeds with inert tokens, returning
/// (content, [(token, form_html)]). The caller swaps tokens for HTML
/// AFTER template rendering, so the content sanitizer (which rightly
/// strips <form>/<input>) never sees core-generated form markup, and
/// author content can never forge a token (random per request).
/// Unknown slugs are left as-is (visible to the author, harmless).
pub fn expand_form_embeds(state: &AppState, content: &str, csrf: &str)
    -> (String, Vec<(String, String)>) {
    let mut out = String::with_capacity(content.len());
    let mut swaps = Vec::new();
    let mut rest = content;
    loop {
        let Some(start) = rest.find("[form ") else { out.push_str(rest); break };
        let Some(end_rel) = rest[start..].find(']') else { out.push_str(rest); break };
        let slug = rest[start + 6..start + end_rel].trim();
        let form = { let c = state.db(); get_form(&c, slug) };
        match form {
            Some(form) => {
                out.push_str(&rest[..start]);
                let token = format!("RUSTYWPFORM{}END", &auth::random_token()[..16]);
                out.push_str(&token);
                swaps.push((token, render_form_html(&form, csrf)));
            }
            None => out.push_str(&rest[..start + end_rel + 1]),
        }
        rest = &rest[start + end_rel + 1..];
    }
    (out, swaps)
}

/// Parse an application/x-www-form-urlencoded body (dynamic field names).
pub fn parse_urlencoded(body: &[u8]) -> BTreeMap<String, String> {
    let text = String::from_utf8_lossy(body);
    let mut out = BTreeMap::new();
    for pair in text.split('&').filter(|p| !p.is_empty()).take(100) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(url_decode(k), url_decode(v));
    }
    out
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => { out.push(b' '); i += 1; }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => { out.push(b); i += 3; }
                    Err(_) => { out.push(bytes[i]); i += 1; }
                }
            }
            b => { out.push(b); i += 1; }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Public form submit: CSRF cookie + honeypot + rate limit, validation
/// against the stored definition, then store + fire form_submitted.
/// Hook payload: {form:{slug,name}, fields:{...submitted values...}} —
/// including an email field's value if the form asks for one (the user
/// submitted it to this site; plugins only see it if activated by admin).
pub async fn submit_form(State(state): State<AppState>, headers: HeaderMap,
                         Path(slug): Path<String>, body: axum::body::Bytes) -> Response {
    let form = { let c = state.db(); get_form(&c, &slug) };
    let Some(form) = form else {
        return (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response();
    };
    if body.len() > 64 * 1024 {
        return (StatusCode::PAYLOAD_TOO_LARGE, Html("<h1>413</h1>".to_string())).into_response();
    }
    let data = parse_urlencoded(&body);
    let cookie = auth::cookie(&headers, "rustywp_form_csrf").unwrap_or_default();
    let given = data.get("csrf").cloned().unwrap_or_default();
    if cookie.is_empty() || !auth::ct_eq(&cookie, &given) {
        return (StatusCode::FORBIDDEN,
                Html("<h1>403</h1><p>Bad CSRF token. Reload the page and try again.</p>".to_string()))
            .into_response();
    }
    let thanks = || Html(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>Thanks 🦀</title><link rel=\"icon\" href=\"/favicon.ico\">\
         </head><body><h1>Thanks! 🦀</h1>\
         <p>Your message was carried home.</p><p><a href=\"/\">← Back to the site</a></p>\
         </body></html>".to_string()).into_response();
    // Honeypot filled = bot. Pretend success, store nothing.
    if data.get("website").is_some_and(|v| !v.trim().is_empty()) {
        return thanks();
    }
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    for f in &form.fields {
        let value = data.get(&f.name).map(|v| v.trim().to_string()).unwrap_or_default();
        let max = match f.kind.as_str() { "textarea" => 5000, "email" => 254, _ => 1000 };
        if value.chars().count() > max {
            return (StatusCode::BAD_REQUEST,
                    Html(format!("<h1>400</h1><p>{} is too long.</p>", esc(&f.label)))).into_response();
        }
        if f.required && value.is_empty() {
            return (StatusCode::BAD_REQUEST,
                    Html(format!("<h1>400</h1><p>{} is required.</p>", esc(&f.label)))).into_response();
        }
        if !value.is_empty() {
            match f.kind.as_str() {
                "email" if !(value.contains('@') && !value.contains(char::is_whitespace)
                             && value.split_once('@').is_some_and(|(a, b)| !a.is_empty() && b.contains('.'))) => {
                    return (StatusCode::BAD_REQUEST,
                            Html(format!("<h1>400</h1><p>{} must be a valid email.</p>", esc(&f.label)))).into_response();
                }
                "select" if !f.options.contains(&value) => {
                    return (StatusCode::BAD_REQUEST,
                            Html(format!("<h1>400</h1><p>{} has an invalid choice.</p>", esc(&f.label)))).into_response();
                }
                "checkbox" if value != "yes" => {
                    return (StatusCode::BAD_REQUEST,
                            Html("<h1>400</h1><p>Invalid checkbox value.</p>".to_string())).into_response();
                }
                _ => {}
            }
        }
        values.insert(f.name.clone(), value);
    }
    // Rate limit: 5 per 10 min per submitter (email field if present,
    // else a shared anonymous bucket with a higher cap).
    let email_key = form.fields.iter()
        .find(|f| f.kind == "email")
        .and_then(|f| values.get(&f.name))
        .map(|v| v.to_ascii_lowercase()).unwrap_or_default();
    let (key, cap) = if email_key.is_empty() { ("anon".to_string(), 20) } else { (email_key, 5) };
    {
        let c = state.db();
        let recent: i64 = c.query_row(
            "SELECT COUNT(*) FROM form_submissions WHERE form_id=?1 AND submitter_key=?2
             AND created_at > datetime('now','-10 minutes')",
            rusqlite::params![form.id, key], |r| r.get(0)).unwrap_or(0);
        if recent >= cap {
            return (StatusCode::TOO_MANY_REQUESTS,
                    Html("<h1>429</h1><p>Slow down — Rusty can only carry so many messages at once.</p>".to_string()))
                .into_response();
        }
        let json = serde_json::to_string(&values).unwrap_or_default();
        if c.execute("INSERT INTO form_submissions(form_id,data_json,submitter_key) VALUES(?1,?2,?3)",
                     rusqlite::params![form.id, json, key]).is_err() {
            return (StatusCode::INTERNAL_SERVER_ERROR,
                    Html("<h1>500</h1><p>Could not save your message.</p>".to_string())).into_response();
        }
    }
    // Admin notification (chunk 11): queued mail, drained by SMTP loop.
    {
        let c = state.db();
        let admin_email = db::get_setting(&c, "admin_email").unwrap_or_default();
        if mail::valid_email(&admin_email) {
            let body: String = values.iter()
                .map(|(k, v)| format!("{k}: {v}\n")).collect();
            let _ = mail::queue(&c, "core", &admin_email,
                &format!("New {} submission", form.name),
                &format!("Form '{}' got a new submission:\n\n{body}", form.name));
        }
    }
    plugin::fire_hook(&state, "form_submitted", serde_json::json!({
        "form": {"slug": form.slug, "name": form.name},
        "fields": values,
    }));
    thanks()
}

// ----- forms admin (admin only) -----
pub async fn forms_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let rows: String = {
        let c = state.db();
        let mut st = c.prepare(
            "SELECT f.id,f.slug,f.name,(SELECT COUNT(*) FROM form_submissions s WHERE s.form_id=f.id)
             FROM forms f ORDER BY f.name").unwrap();
        let items: Vec<(i64, String, String, i64)> = st.query_map([],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap().filter_map(|x| x.ok()).collect();
        items.iter().map(|(id, slug, name, n)| format!(
            r#"<tr><td><strong>{}</strong><br><span class="muted">[form {slug}]</span></td>
               <td>{n}</td>
               <td><a href="/admin/forms/{id}/submissions">Inbox</a> ·
                   <a href="/admin/forms/{id}/edit">Edit</a></td>
               <td><form method="post" action="/admin/forms/{id}/delete" data-confirm="Delete form and its submissions?">
                 <input type="hidden" name="csrf" value="{}">
                 <button class="btn danger" type="submit">Delete</button></form></td></tr>"#,
            esc(name), s.csrf, slug = esc(slug))).collect()
    };
    layout("Forms", Some(&s.user), &s.csrf, &format!(r#"<h1>Forms</h1>
        <p class="muted">Embed a form in any post/page with <code>[form slug]</code>.
        Submissions land in the inbox; spam is filtered by honeypot + rate limit.</p>
        <div class="card"><h2>New form</h2>
          <form method="post" action="/admin/forms">
            <input type="hidden" name="csrf" value="{}">
            <label>Name</label><input name="name" required placeholder="Contact">
            <label>Slug</label><input name="slug" required placeholder="contact">
            <label>Fields <span class="muted">(one per line:
              name | Label | type | required | options — types: text, email, textarea, select, checkbox)</span></label>
            <textarea name="fields" rows="6" placeholder="name | Your name | text | required&#10;email | Email | email | required&#10;topic | Topic | select | required | Sales, Support&#10;message | Message | textarea | required"></textarea>
            <button class="btn" type="submit">Create form</button>
            <p class="muted">After creating, Edit opens a visual field
            builder (add / remove / reorder rows).</p></form></div>
        <div class="card"><table><tr><th>Form</th><th>Submissions</th><th></th><th></th></tr>{rows}</table>
        {}</div>"#, s.csrf,
        if rows.is_empty() { "<p class=\"muted\">No forms yet.</p>" } else { "" })).into_response()
}

#[derive(Deserialize)]
pub struct FormForm { #[serde(default)] csrf: String, name: String,
                      slug: String, fields: String }

fn validate_form_name_slug(name: &str, slug: &str) -> Result<(), String> {
    if name.is_empty() || name.chars().count() > 200 {
        return Err("Form name is required (max 200 characters).".into());
    }
    if slug.len() < 2 || slug.len() > 64
        || !slug.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || slug.starts_with('-') || slug.ends_with('-') {
        return Err("Slug must be 2-64 chars: lowercase letters, numbers, hyphens.".into());
    }
    Ok(())
}

fn save_form(state: &AppState, headers: &HeaderMap, f: &FormForm,
             edit_id: Option<i64>) -> Response {
    let s = match require_admin(state, headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let name = f.name.trim();
    let slug = f.slug.trim().to_ascii_lowercase();
    if let Err(msg) = validate_form_name_slug(name, &slug) {
        return forbidden(&msg);
    }
    let fields = match parse_field_lines(&f.fields) {
        Ok(v) => v, Err(msg) => return forbidden(&msg),
    };
    let json = serde_json::to_string(&fields).unwrap_or_default();
    let c = state.db();
    let result = match edit_id {
        Some(id) => c.execute("UPDATE forms SET slug=?1,name=?2,fields_json=?3 WHERE id=?4",
                              rusqlite::params![slug, name, json, id]),
        None => c.execute("INSERT INTO forms(slug,name,fields_json) VALUES(?1,?2,?3)",
                          rusqlite::params![slug, name, json]),
    };
    match result {
        Ok(0) => (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response(),
        Ok(_) => redirect("/admin/forms"),
        Err(_) => forbidden("A form with that slug already exists."),
    }
}

pub async fn create_form(State(st): State<AppState>, h: HeaderMap, Form(f): Form<FormForm>) -> Response {
    save_form(&st, &h, &f, None)
}

fn render_edit_form(s: &auth::Session, id: i64, name: &str, slug: &str,
                    fields: &[FormField], error: Option<&str>) -> Response {
    let banner = error.map(|e| format!(r#"<p class="err">⚠ {}</p>"#, esc(e)))
        .unwrap_or_default();
    layout("Edit form", Some(&s.user), &s.csrf, &format!(r#"<h1>Edit form</h1>
        <div class="card">{banner}<form method="post" action="/admin/forms/{id}/edit">
          <input type="hidden" name="csrf" value="{}">
          <label>Name</label><input name="name" required value="{}">
          <label>Slug</label><input name="slug" required value="{}">
          <h2>Fields</h2>
          {}
          <details><summary>Field definition as text</summary>
            <p class="muted">Read-only preview of the rows above, in the
            text syntax used when creating a form. Saving uses the rows.</p>
            <textarea rows="6" readonly>{}</textarea></details>
          <button class="btn" type="submit" name="action" value="save">Save form</button>
          <a class="btn ghost" href="/admin/forms">Cancel</a></form></div>"#,
        s.csrf, esc(name), esc(slug), field_builder_html(fields),
        esc(&fields_to_lines(fields)))).into_response()
}

pub async fn edit_form_page(State(state): State<AppState>, headers: HeaderMap,
                            Path(id): Path<i64>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let row: Option<(String, String, String)> = {
        let c = state.db();
        c.query_row("SELECT slug,name,fields_json FROM forms WHERE id=?1", [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok()
    };
    let Some((slug, name, json)) = row else {
        return (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response();
    };
    match parse_form_fields(&json) {
        Ok(fields) => render_edit_form(&s, id, &name, &slug, &fields, None),
        Err(_) => render_edit_form(&s, id, &name, &slug, &[blank_field()], Some(
            "The stored field definition could not be read, so the builder \
             starts empty. Saving will replace it.")),
    }
}

/// Builder submit. `action=add|remove:N|up:N|down:N` re-renders the
/// builder with rearranged rows and saves nothing (the no-JS path);
/// `action=save` (or a legacy text-syntax `fields` post) validates and
/// stores the same fields_json as before. CSRF is checked before any
/// action, including the re-render ones.
pub async fn update_form(State(state): State<AppState>, headers: HeaderMap,
                         Path(id): Path<i64>, body: axum::body::Bytes) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if body.len() > 128 * 1024 {
        return forbidden("That form definition is too large.");
    }
    let data = parse_urlencoded(&body);
    if let Err(r) = check_csrf(&s, data.get("csrf").map(|v| v.as_str()).unwrap_or("")) {
        return r;
    }
    let name = data.get("name").map(|v| v.trim().to_string()).unwrap_or_default();
    let slug = data.get("slug").map(|v| v.trim().to_ascii_lowercase()).unwrap_or_default();
    let action = data.get("action").map(|v| v.trim().to_string())
        .unwrap_or_else(|| "save".to_string());
    // Legacy clients (and the create-page syntax) post `fields` lines.
    if !data.contains_key("fb_count") {
        if let Some(lines) = data.get("fields") {
            let f = FormForm { csrf: data.get("csrf").cloned().unwrap_or_default(),
                               name, slug, fields: lines.clone() };
            return save_form(&state, &headers, &f, Some(id));
        }
        return forbidden("The field builder did not send its rows. \
                          Reload the page and try again.");
    }
    let rows = match parse_builder_rows(&data) {
        Ok(rows) => rows,
        Err(msg) => return render_edit_form(&s, id, &name, &slug,
                                            &[blank_field()], Some(&msg)),
    };
    if action != "save" {
        return match apply_builder_action(rows.clone(), &action) {
            Ok(rows) => render_edit_form(&s, id, &name, &slug, &rows, None),
            Err(msg) => render_edit_form(&s, id, &name, &slug, &rows, Some(&msg)),
        };
    }
    let fields = match validate_form_name_slug(&name, &slug)
        .and_then(|()| prepare_builder_fields(rows.clone())) {
        Ok(fields) => fields,
        Err(msg) => return render_edit_form(&s, id, &name, &slug, &rows, Some(&msg)),
    };
    let json = serde_json::to_string(&fields).unwrap_or_default();
    let result = { let c = state.db();
        c.execute("UPDATE forms SET slug=?1,name=?2,fields_json=?3 WHERE id=?4",
                  rusqlite::params![slug, name, json, id]) };
    match result {
        Ok(0) => (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response(),
        Ok(_) => redirect("/admin/forms"),
        Err(_) => render_edit_form(&s, id, &name, &slug, &fields,
            Some("A form with that slug already exists.")),
    }
}

pub async fn delete_form(State(state): State<AppState>, headers: HeaderMap,
                         Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    { let c = state.db();
      c.execute("DELETE FROM forms WHERE id=?1", [id]).ok(); }
    redirect("/admin/forms")
}

type SubmissionRows = Vec<(i64, BTreeMap<String, String>, String)>;

fn submissions(state: &AppState, form_id: i64) -> Option<(FormDef, SubmissionRows)> {
    let c = state.db();
    let slug: String = c.query_row("SELECT slug FROM forms WHERE id=?1", [form_id],
                                   |r| r.get(0)).ok()?;
    let form = get_form(&c, &slug)?;
    let mut st = c.prepare(
        "SELECT id,data_json,created_at FROM form_submissions
         WHERE form_id=?1 ORDER BY id DESC LIMIT 500").ok()?;
    let items = st.query_map([form_id], |r| {
        let json: String = r.get(1)?;
        Ok((r.get::<_, i64>(0)?,
            serde_json::from_str::<BTreeMap<String, String>>(&json).unwrap_or_default(),
            r.get::<_, String>(2)?))
    }).map(|x| x.filter_map(|y| y.ok()).collect()).unwrap_or_default();
    Some((form, items))
}

pub async fn submissions_page(State(state): State<AppState>, headers: HeaderMap,
                              Path(id): Path<i64>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let Some((form, items)) = submissions(&state, id) else {
        return (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response();
    };
    let head: String = form.fields.iter()
        .map(|f| format!("<th>{}</th>", esc(&f.label))).collect();
    let rows: String = items.iter().map(|(sid, data, at)| {
        let cells: String = form.fields.iter().map(|f| format!(
            "<td>{}</td>", esc(data.get(&f.name).map(|v| v.as_str()).unwrap_or(""))
                .replace('\n', "<br>"))).collect();
        format!(r#"<tr><td class="muted">{}</td>{cells}
            <td><form method="post" action="/admin/forms/{id}/submissions/{sid}/delete" data-confirm="Are you sure?">
              <input type="hidden" name="csrf" value="{}">
              <button class="btn danger" type="submit">Delete</button></form></td></tr>"#,
            esc(at), s.csrf)
    }).collect();
    layout("Form inbox", Some(&s.user), &s.csrf, &format!(
        r#"<h1>{} — inbox</h1>
           <p><a class="btn ghost" href="/admin/forms/{id}/submissions.csv">Download CSV</a>
              <a class="btn ghost" href="/admin/forms">← Forms</a></p>
           <div class="card"><table><tr><th>When (UTC)</th>{head}<th></th></tr>{rows}</table>
           {}</div>"#, esc(&form.name),
        if items.is_empty() { "<p class=\"muted\">No submissions yet.</p>" } else { "" })).into_response()
}

/// CSV cell: quote everything, double quotes, and neutralize spreadsheet
/// formula injection (=, +, -, @, tab, CR prefixes get a leading ').
pub fn csv_cell(v: &str) -> String {
    let v = if v.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{v}")
    } else { v.to_string() };
    format!("\"{}\"", v.replace('"', "\"\""))
}

pub async fn submissions_csv(State(state): State<AppState>, headers: HeaderMap,
                             Path(id): Path<i64>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let _ = &s;
    let Some((form, items)) = submissions(&state, id) else {
        return (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response();
    };
    let mut csv = String::from("submitted_at");
    for f in &form.fields { csv += &format!(",{}", csv_cell(&f.name)); }
    csv += "\r\n";
    for (_, data, at) in &items {
        csv += &csv_cell(at);
        for f in &form.fields {
            csv += &format!(",{}", csv_cell(data.get(&f.name).map(|v| v.as_str()).unwrap_or("")));
        }
        csv += "\r\n";
    }
    ([(header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
      (header::CONTENT_DISPOSITION,
       format!("attachment; filename=\"{}-submissions.csv\"", form.slug))],
     csv).into_response()
}

pub async fn delete_submission(State(state): State<AppState>, headers: HeaderMap,
                               Path((id, sid)): Path<(i64, i64)>,
                               Form(f): Form<CsrfForm>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    { let c = state.db();
      c.execute("DELETE FROM form_submissions WHERE id=?1 AND form_id=?2",
                rusqlite::params![sid, id]).ok(); }
    redirect(&format!("/admin/forms/{id}/submissions"))
}

// ================= backups (admin only) =================
pub async fn backup_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    layout("Backup", Some(&s.user), &s.csrf, &format!(r#"<h1>Backup &amp; restore 🦀</h1>
        <div class="card"><h2>Export full site</h2>
          <p>One zip with all content, users, settings, forms, redirects and media files.
          <strong>Treat it as a secret</strong> — it contains password hashes.</p>
          <form method="post" action="/admin/backup/export">
            <input type="hidden" name="csrf" value="{}">
            <button class="btn" type="submit">Download backup (.zip)</button></form>
          <p class="muted">Scheduling: RustyWP has no built-in cron yet — schedule the
          export from your host (e.g. a weekly reminder to download, or copy the
          SQLite DB + uploads folder with your server backup tool).</p></div>
        <div class="card"><h2>Restore</h2>
          <p class="err">Restore <strong>replaces</strong> all current content, users,
          settings and media. Your own admin account and login are preserved.
          Everything is validated before anything changes; a bad backup changes nothing.</p>
          <form method="post" action="/admin/backup/restore" enctype="multipart/form-data"
                data-confirm="Replace the whole site with this backup?">
            <input type="hidden" name="csrf" value="{}">
            <label>Backup zip <span class="muted">(max 50 MB)</span></label>
            <input type="file" name="file" accept=".zip" required>
            <button class="btn" type="submit">Restore backup</button></form></div>"#,
        s.csrf, s.csrf)).into_response()
}

pub async fn backup_export(State(state): State<AppState>, headers: HeaderMap,
                           Form(f): Form<CsrfForm>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    match backup::export(&state) {
        Ok(bytes) => {
            let stamp = { let c = state.db(); db::now_utc(&c) }
                .replace([' ', ':'], "-");
            ([(header::CONTENT_TYPE, "application/zip".to_string()),
              (header::CONTENT_DISPOSITION,
               format!("attachment; filename=\"rustywp-backup-{stamp}.zip\""))],
             bytes).into_response()
        }
        Err(msg) => forbidden(&format!("Export failed: {msg}")),
    }
}

pub async fn backup_restore(State(state): State<AppState>, headers: HeaderMap,
                            mp: Multipart) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let data = match read_upload(&s, mp, backup::MAX_BACKUP_BYTES, "Backup zip").await {
        Ok(d) => d, Err(r) => return r,
    };
    let keep_session = { let c = state.db(); auth::session_row(&c, &headers) };
    match backup::restore(&state, &data, s.user.id, keep_session) {
        Ok(out) => {
            let login_note = match &out.created_password {
                Some(pw) => format!(
                    "<p><strong>New admin created.</strong> Log in as <b>{}</b>                      with this one-time password, then change it — shown only once:</p>                     <p><code>{pw}</code></p>", out.admin_username),
                None => format!("<p>Your login was preserved — sign in as <b>{}</b>                                  with your existing password.</p>", out.admin_username),
            };
            layout("Restore complete", Some(&s.user), &s.csrf, &format!(
                r#"<h1>Restore complete 🦀</h1><div class="card">
                   <p>{} posts/pages/entries and {} media files restored.</p>
                   {login_note}
                   <p><a class="btn" href="/admin">Dashboard</a>
                      <a class="btn ghost" href="/" target="_blank">View site ↗</a></p></div>"#,
                out.posts, out.media)).into_response()
        }
        Err(msg) => forbidden(&format!("Restore rejected, nothing changed: {msg}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn builder_rows_parse_indexed_inputs() {
        let rows = parse_builder_rows(&data(&[
            ("fb_count", "3"),
            ("fb_label_0", "Your name"), ("fb_name_0", "Name"),
            ("fb_type_0", "text"), ("fb_required_0", "1"),
            ("fb_label_1", "Topic"), ("fb_name_1", "topic"),
            ("fb_type_1", "select"), ("fb_options_1", "Sales, Support ,"),
            // Row 2: options on a non-select are dropped; no required box.
            ("fb_label_2", "Message"), ("fb_name_2", "message"),
            ("fb_type_2", "textarea"), ("fb_options_2", "ignored"),
        ])).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].name, "name"); // lowercased like the text syntax
        assert!(rows[0].required);
        assert_eq!(rows[1].options, ["Sales", "Support"]);
        assert!(!rows[1].required);
        assert!(rows[2].options.is_empty());
        // Missing/oversized row counts are refused, not guessed.
        assert!(parse_builder_rows(&data(&[])).is_err());
        assert!(parse_builder_rows(&data(&[("fb_count", "61")])).is_err());
        assert!(parse_builder_rows(&data(&[("fb_count", "x")])).is_err());
    }

    #[test]
    fn builder_prepare_drops_blanks_derives_names_validates() {
        let rows = parse_builder_rows(&data(&[
            ("fb_count", "3"),
            ("fb_label_0", "Your Email!"), ("fb_type_0", "email"),
            ("fb_required_0", "1"),
            ("fb_label_1", ""), ("fb_type_1", "text"), // blank placeholder
            ("fb_label_2", "Topic"), ("fb_name_2", "topic"),
            ("fb_type_2", "select"), ("fb_options_2", "Sales"),
        ])).unwrap();
        let fields = prepare_builder_fields(rows).unwrap();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].name, "your_email");
        assert_eq!(fields[0].kind, "email");
        // Same storage shape as the text syntax: identical JSON fields.
        let via_lines = parse_field_lines(
            "your_email | Your Email! | email | required\n\
             topic | Topic | select |  | Sales").unwrap();
        assert_eq!(serde_json::to_string(&fields).unwrap(),
                   serde_json::to_string(&via_lines).unwrap());
        // All-blank and select-without-options fail validation.
        assert!(prepare_builder_fields(vec![blank_field()]).is_err());
        let mut no_opts = blank_field();
        no_opts.label = "Pick".into();
        no_opts.kind = "select".into();
        assert!(prepare_builder_fields(vec![no_opts]).is_err());
        assert_eq!(derive_field_name("!!!"), "field");
        assert_eq!(derive_field_name("  Phone (mobile) "), "phone_mobile");
    }

    #[test]
    fn builder_actions_add_remove_reorder() {
        let mk = |label: &str| FormField {
            name: label.to_lowercase(), label: label.into(), kind: "text".into(),
            required: false, options: Vec::new(),
        };
        let rows = vec![mk("A"), mk("B"), mk("C")];
        let labels = |rows: &[FormField]| rows.iter()
            .map(|f| f.label.clone()).collect::<Vec<_>>();
        assert_eq!(labels(&apply_builder_action(rows.clone(), "up:1").unwrap()),
                   ["B", "A", "C"]);
        assert_eq!(labels(&apply_builder_action(rows.clone(), "down:1").unwrap()),
                   ["A", "C", "B"]);
        // Edges are no-ops, not errors.
        assert_eq!(labels(&apply_builder_action(rows.clone(), "up:0").unwrap()),
                   ["A", "B", "C"]);
        assert_eq!(labels(&apply_builder_action(rows.clone(), "down:2").unwrap()),
                   ["A", "B", "C"]);
        assert_eq!(labels(&apply_builder_action(rows.clone(), "remove:1").unwrap()),
                   ["A", "C"]);
        let added = apply_builder_action(rows.clone(), "add").unwrap();
        assert_eq!(added.len(), 4);
        assert!(is_blank_row(&added[3]));
        // Removing the last row leaves one blank row to type into.
        let last = apply_builder_action(vec![mk("A")], "remove:0").unwrap();
        assert_eq!(last.len(), 1);
        assert!(is_blank_row(&last[0]));
        // Bad actions / indexes error instead of panicking.
        for action in ["remove:9", "up:x", "explode:1", "remove", ""] {
            assert!(apply_builder_action(rows.clone(), action).is_err(), "{action}");
        }
        let full: Vec<FormField> = (0..30).map(|i| mk(&format!("F{i}"))).collect();
        assert!(apply_builder_action(full, "add").is_err());
    }

    #[test]
    fn builder_html_escapes_and_marks_state() {
        let f = FormField {
            name: "topic".into(),
            label: "<script>alert(1)</script>".into(),
            kind: "select".into(), required: true,
            options: vec!["A \"quoted\"".into(), "<b>B</b>".into()],
        };
        let html = field_builder_html(&[f, blank_field()]);
        assert!(!html.contains("<script>alert"), "label escaped: {html}");
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("&quot;quoted&quot;"));
        assert!(html.contains(r#"<option value="select" selected>select</option>"#));
        assert!(html.contains(r#"name="fb_required_0" value="1" checked"#));
        assert!(html.contains(r#"name="fb_count" id="fb-count" value="2""#));
        assert!(html.contains(r#"data-fb-action="add""#));
        assert!(html.contains(r#"value="remove:1""#));
        assert!(html.contains("<template"));
        // First row cannot move up, last cannot move down (no-JS too).
        assert!(html.contains(r#"value="up:0""#) && html.contains("disabled"));
        // JS enhancement: hooks the same buttons, no inline-script tricks.
        assert!(FIELD_BUILDER_JS.contains("data-fb-action"));
        assert!(FIELD_BUILDER_JS.contains("fb-template"));
        assert!(!FIELD_BUILDER_JS.contains("</script"));
    }
}
