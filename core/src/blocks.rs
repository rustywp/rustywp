//! Block editor model (chunk 9): structured JSON blocks stored in
//! posts.blocks_json, rendered HTML cached in posts.content (sanitized).
//! WordPress-familiar block types, no external JS. Rendering is the
//! security boundary: every field is escaped or scheme-validated here,
//! then the whole output passes ammonia sanitize_html again.
use crate::db::{esc, sanitize_html};
use serde_json::{json, Value};

pub const MAX_BLOCKS: usize = 200;
pub const MAX_BLOCKS_JSON: usize = 512 * 1024;
const TYPES: &[&str] = &["paragraph", "heading", "image", "list", "quote",
                         "code", "button", "columns", "form", "gallery"];
pub const MAX_GALLERY_IMAGES: usize = 24;

fn text_of(b: &Value, key: &str) -> String {
    b.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string()
}

/// URLs a block may point at: site-relative, fragment, http(s), mailto, tel.
/// javascript:/data:/protocol-relative are refused (rendered as no link).
pub fn valid_block_url(url: &str) -> bool {
    let u = url.trim();
    if u.is_empty() || u.len() > 2000
        || u.chars().any(|c| c.is_whitespace() || c.is_control()
                           || matches!(c, '"' | '\'' | '<' | '>' | '\\')) {
        return false;
    }
    if u.starts_with("//") { return false; }
    u.starts_with('/') || u.starts_with('#')
        || u.starts_with("https://") || u.starts_with("http://")
        || u.starts_with("mailto:") || u.starts_with("tel:")
}

/// Gallery images are stricter than links: an <img> src must be
/// site-relative or http(s) — mailto:/tel:/#fragment are not images.
fn valid_gallery_image_url(url: &str) -> bool {
    let u = url.trim();
    valid_block_url(u)
        && (u.starts_with('/') || u.starts_with("https://") || u.starts_with("http://"))
}

fn validate_block(b: &Value, depth: usize) -> Result<(), String> {
    let obj = b.as_object().ok_or("each block must be an object")?;
    let ty = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
    if !TYPES.contains(&ty) {
        return Err(format!("unknown block type '{ty}'"));
    }
    for key in ["text", "alt", "caption", "cite", "url", "slug"] {
        if let Some(v) = obj.get(key) {
            let s = v.as_str().ok_or(format!("block field '{key}' must be text"))?;
            if s.chars().count() > 20_000 {
                return Err(format!("block field '{key}' is too long"));
            }
        }
    }
    match ty {
        "heading" => {
            let level = obj.get("level").and_then(|v| v.as_u64()).unwrap_or(2);
            if !(2..=4).contains(&level) { return Err("heading level must be 2-4".into()); }
        }
        "list" => {
            let items = obj.get("items").and_then(|v| v.as_array())
                .ok_or("list block needs an items array")?;
            if items.len() > 200 { return Err("list block: max 200 items".into()); }
            if items.iter().any(|i| i.as_str().is_none_or(|s| s.chars().count() > 2000)) {
                return Err("list items must be text (max 2000 chars)".into());
            }
        }
        "columns" => {
            if depth >= 1 { return Err("columns cannot nest inside columns".into()); }
            let cols = obj.get("columns").and_then(|v| v.as_array())
                .ok_or("columns block needs a columns array")?;
            if cols.is_empty() || cols.len() > 3 {
                return Err("columns block: 1-3 columns".into());
            }
            for col in cols {
                let inner = col.as_array().ok_or("each column must be a block array")?;
                if inner.len() > 50 { return Err("column: max 50 blocks".into()); }
                for b in inner { validate_block(b, depth + 1)?; }
            }
        }
        "gallery" => {
            // columns optional (render defaults to 3); when present, 2-4.
            if let Some(v) = obj.get("columns") {
                let columns = v.as_u64()
                    .ok_or("gallery columns must be a number (2-4)")?;
                if !(2..=4).contains(&columns) {
                    return Err("gallery columns must be 2-4".into());
                }
            }
            let images = obj.get("images").and_then(|v| v.as_array())
                .ok_or("gallery block needs an images array")?;
            if images.len() > MAX_GALLERY_IMAGES {
                return Err(format!("gallery block: max {MAX_GALLERY_IMAGES} images"));
            }
            for image in images {
                let image = image.as_object()
                    .ok_or("each gallery image must be an object")?;
                let url = image.get("url").and_then(|v| v.as_str()).unwrap_or("");
                if !valid_gallery_image_url(url) {
                    return Err("gallery image url must be site-relative or http(s)".into());
                }
                for key in ["alt", "caption"] {
                    if let Some(v) = image.get(key) {
                        let s = v.as_str()
                            .ok_or(format!("gallery image field '{key}' must be text"))?;
                        if s.chars().count() > 2000 {
                            return Err(format!("gallery image field '{key}' is too long"));
                        }
                    }
                }
            }
        }
        "form" => {
            let slug = text_of(b, "slug");
            if slug.is_empty() || slug.len() > 64
                || !slug.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()
                                        || c == b'-' || c == b'_') {
                return Err("form block needs a valid form slug".into());
            }
        }
        _ => {}
    }
    Ok(())
}

/// Parse + validate blocks JSON. Err is a human message for the editor.
pub fn parse_blocks(raw: &str) -> Result<Vec<Value>, String> {
    if raw.len() > MAX_BLOCKS_JSON { return Err("blocks are too large (max 512 KB)".into()); }
    let v: Value = serde_json::from_str(raw)
        .map_err(|_| "blocks JSON is not valid — your raw HTML was kept instead".to_string())?;
    let arr = v.as_array().ok_or("blocks must be a JSON array")?;
    if arr.len() > MAX_BLOCKS { return Err(format!("max {MAX_BLOCKS} blocks")); }
    for b in arr { validate_block(b, 0)?; }
    Ok(arr.clone())
}

/// Existing (pre-block) content opens as paragraph blocks: split on
/// top-level </p>, keep the HTML inside each paragraph (sanitized at
/// render). No markup at all = one paragraph per blank-line chunk.
pub fn blocks_from_content(content: &str) -> Vec<Value> {
    let content = content.trim();
    if content.is_empty() { return vec![json!({"type": "paragraph", "text": ""})]; }
    let mut parts: Vec<String> = Vec::new();
    let mut rest = content;
    while let Some(idx) = rest.find("</p>") {
        let (chunk, tail) = rest.split_at(idx + 4);
        let chunk = chunk.trim()
            .strip_prefix("<p>").unwrap_or(chunk.trim())
            .strip_suffix("</p>").unwrap_or(chunk.trim()).trim();
        if !chunk.is_empty() { parts.push(chunk.to_string()); }
        rest = tail;
    }
    let tail = rest.trim();
    if !tail.is_empty() { parts.push(tail.to_string()); }
    if parts.is_empty() { parts.push(content.to_string()); }
    parts.into_iter().take(MAX_BLOCKS)
        .map(|t| json!({"type": "paragraph", "text": t})).collect()
}

fn render_block(b: &Value, depth: usize) -> String {
    let ty = b.get("type").and_then(|v| v.as_str()).unwrap_or("");
    match ty {
        "paragraph" => {
            let text = text_of(b, "text");
            if text.trim().is_empty() { return String::new(); }
            // Inline HTML allowed (links/emphasis from imported content),
            // sanitized; plain text gets line breaks.
            if text.contains('<') {
                format!("<p>{}</p>", sanitize_html(text.trim()))
            } else {
                format!("<p>{}</p>", esc(text.trim()).replace('\n', "<br>"))
            }
        }
        "heading" => {
            let level = b.get("level").and_then(|v| v.as_u64()).unwrap_or(2).clamp(2, 4);
            format!("<h{level}>{}</h{level}>", esc(text_of(b, "text").trim()))
        }
        "image" => {
            let url = text_of(b, "url");
            if !valid_block_url(&url) { return String::new(); }
            let caption = text_of(b, "caption");
            let cap = if caption.trim().is_empty() { String::new() }
                      else { format!("<figcaption>{}</figcaption>", esc(caption.trim())) };
            format!("<figure><img src=\"{}\" alt=\"{}\" loading=\"lazy\">{cap}</figure>",
                    esc(url.trim()), esc(&text_of(b, "alt")))
        }
        "list" => {
            let tag = if b.get("ordered").and_then(|v| v.as_bool()).unwrap_or(false) {
                "ol" } else { "ul" };
            let items: String = b.get("items").and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|i| i.as_str())
                    .map(|i| format!("<li>{}</li>", esc(i.trim()))).collect())
                .unwrap_or_default();
            if items.is_empty() { String::new() } else { format!("<{tag}>{items}</{tag}>") }
        }
        "quote" => {
            let cite = text_of(b, "cite");
            let cite = if cite.trim().is_empty() { String::new() }
                       else { format!("<cite>{}</cite>", esc(cite.trim())) };
            format!("<blockquote><p>{}</p>{cite}</blockquote>",
                    esc(text_of(b, "text").trim()).replace('\n', "<br>"))
        }
        "code" => format!("<pre><code>{}</code></pre>", esc(&text_of(b, "text"))),
        "button" => {
            let url = text_of(b, "url");
            let label = text_of(b, "text");
            if !valid_block_url(&url) || label.trim().is_empty() { return String::new(); }
            format!("<p><a class=\"btn\" href=\"{}\">{}</a></p>",
                    esc(url.trim()), esc(label.trim()))
        }
        "columns" if depth < 1 => {
            let cols: String = b.get("columns").and_then(|v| v.as_array())
                .map(|a| a.iter().map(|col| {
                    let inner: String = col.as_array()
                        .map(|blocks| blocks.iter()
                            .map(|b| render_block(b, depth + 1)).collect())
                        .unwrap_or_default();
                    format!("<div class=\"col\">{inner}</div>")
                }).collect())
                .unwrap_or_default();
            format!("<div class=\"columns\">{cols}</div>")
        }
        "gallery" => {
            let columns = b.get("columns").and_then(|v| v.as_u64())
                .unwrap_or(3).clamp(2, 4);
            let figures: String = b.get("images").and_then(|v| v.as_array())
                .map(|a| a.iter().take(MAX_GALLERY_IMAGES).filter_map(|image| {
                    let url = text_of(image, "url");
                    if !valid_gallery_image_url(&url) { return None; }
                    let caption = text_of(image, "caption");
                    let cap = if caption.trim().is_empty() { String::new() }
                              else { format!("<figcaption>{}</figcaption>",
                                             esc(caption.trim())) };
                    Some(format!(
                        "<figure><img src=\"{}\" alt=\"{}\" loading=\"lazy\">{cap}</figure>",
                        esc(url.trim()), esc(&text_of(image, "alt"))))
                }).collect())
                .unwrap_or_default();
            if figures.is_empty() { String::new() }
            else { format!("<div class=\"gallery gallery-columns-{columns}\">{figures}</div>") }
        }
        // Form embed: emits the same [form slug] token the raw editor uses;
        // tools::expand_form_embeds swaps in the real form after render.
        "form" => {
            let slug = text_of(b, "slug");
            if slug.is_empty() { String::new() }
            else { format!("<p>[form {}]</p>", esc(&slug)) }
        }
        _ => String::new(),
    }
}

/// Render validated blocks to sanitized HTML (cached in posts.content).
pub fn render_blocks(blocks: &[Value]) -> String {
    let html: String = blocks.iter().map(|b| render_block(b, 0))
        .filter(|s| !s.is_empty()).collect::<Vec<_>>().join("\n");
    sanitize_html(&html)
}

/// Editor entry point: stored blocks if valid, else derive from content
/// (corrupt/legacy JSON must never lose the author's words).
pub fn editor_blocks(blocks_json: &str, content: &str) -> Vec<Value> {
    if !blocks_json.trim().is_empty() {
        if let Ok(blocks) = parse_blocks(blocks_json) {
            if !blocks.is_empty() { return blocks; }
        }
    }
    blocks_from_content(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gallery_validates_and_renders_grid() {
        let blocks = parse_blocks(r#"[{"type":"gallery","columns":2,"images":[
            {"url":"/uploads/a.jpg","alt":"A <cat>","caption":"First & best"},
            {"url":"https://example.com/b.jpg","alt":"B"}]}]"#).unwrap();
        let html = render_blocks(&blocks);
        assert!(html.contains(r#"class="gallery gallery-columns-2""#), "{html}");
        assert_eq!(html.matches("<figure>").count(), 2, "{html}");
        assert!(html.contains(r#"src="/uploads/a.jpg""#), "{html}");
        assert!(html.contains("A &lt;cat&gt;"), "{html}");
        assert!(html.contains("<figcaption>First &amp; best</figcaption>"), "{html}");
        // Default columns = 3; empty gallery renders nothing.
        let blocks = parse_blocks(r#"[{"type":"gallery","images":[
            {"url":"/uploads/a.jpg"}]}]"#).unwrap();
        assert!(render_blocks(&blocks).contains("gallery-columns-3"));
        let blocks = parse_blocks(r#"[{"type":"gallery","images":[]}]"#).unwrap();
        assert_eq!(render_blocks(&blocks), "");
    }

    #[test]
    fn gallery_validation_rejects_abuse() {
        for raw in [
            r#"[{"type":"gallery","columns":1,"images":[]}]"#,
            r#"[{"type":"gallery","columns":5,"images":[]}]"#,
            r#"[{"type":"gallery","columns":"3","images":[]}]"#,
            r#"[{"type":"gallery"}]"#,
            r#"[{"type":"gallery","images":[{"url":"javascript:alert(1)"}]}]"#,
            r#"[{"type":"gallery","images":[{"url":"data:image/png;base64,x"}]}]"#,
            r#"[{"type":"gallery","images":[{"url":"//evil.example/x.jpg"}]}]"#,
            r#"[{"type":"gallery","images":[{"url":"mailto:a@example.com"}]}]"#,
            r#"[{"type":"gallery","images":[{"alt":"no url"}]}]"#,
            r#"[{"type":"gallery","images":[{"url":"/a.jpg","alt":7}]}]"#,
        ] {
            assert!(parse_blocks(raw).is_err(), "rejected: {raw}");
        }
        let many = (0..=MAX_GALLERY_IMAGES)
            .map(|i| format!(r#"{{"url":"/uploads/{i}.jpg"}}"#))
            .collect::<Vec<_>>().join(",");
        assert!(parse_blocks(&format!(
            r#"[{{"type":"gallery","images":[{many}]}}]"#)).is_err());
    }

    #[test]
    fn gallery_render_drops_invalid_images_unvalidated() {
        // Render is the security boundary even if validation was skipped.
        let blocks = vec![json!({"type": "gallery", "columns": 99, "images": [
            {"url": "javascript:alert(1)", "alt": "x"},
            {"url": "/ok.jpg", "alt": "\"><script>alert(1)</script>",
             "caption": "<b>hi</b>"}]})];
        let html = render_blocks(&blocks);
        assert!(!html.contains("javascript:"), "{html}");
        assert!(!html.contains("<script>"), "{html}");
        assert!(html.contains("gallery-columns-4"), "{html}"); // clamped
        assert!(html.contains("&lt;b&gt;hi&lt;/b&gt;"), "{html}");
    }
}
