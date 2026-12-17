//! Block editor model (chunk 9): structured JSON blocks stored in
//! posts.blocks_json, rendered HTML cached in posts.content (sanitized).
//! WordPress-familiar block types, no external JS. Rendering is the
//! security boundary: every field is escaped or scheme-validated here,
//! then the whole output passes ammonia sanitize_html again.
//! Chunk 13: paragraph/heading/quote/list text is rich text —
//! sanitize_inline keeps strong/em/a[href safe]/br (plus legacy b/i
//! aliases from imported content) and escapes everything else.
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
/// Scheme matching is case-insensitive (HTTPS:// is fine, JaVaScRiPt: is not
/// a scheme we allow at all); http(s) needs a non-empty host.
pub fn valid_block_url(url: &str) -> bool {
    let u = url.trim();
    if u.is_empty() || u.len() > 2000
        || u.chars().any(|c| c.is_whitespace() || c.is_control()
                           || matches!(c, '"' | '\'' | '<' | '>' | '\\' | '`')) {
        return false;
    }
    if u.starts_with("//") { return false; }
    if u.starts_with('/') || u.starts_with('#') { return true; }
    let lower = u.to_ascii_lowercase();
    for scheme in ["https://", "http://"] {
        if lower.starts_with(scheme) {
            let host = u[scheme.len()..].split(['/', '?', '#']).next().unwrap_or("");
            return !host.is_empty();
        }
    }
    if lower.starts_with("mailto:") { return u.len() > "mailto:".len(); }
    if lower.starts_with("tel:") {
        let rest = &u["tel:".len()..];
        return !rest.is_empty()
            && rest.chars().all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '(' | ')' | '.'));
    }
    false
}

/// Decode the small entity set rich text actually carries, so stored
/// `&amp;` does not render as `&amp;amp;` and `&#106;avascript:` cannot
/// smuggle a scheme past valid_block_url. Unknown entities stay literal
/// (and are escaped by the caller). Numeric refs to controls are refused.
fn decode_entities(s: &str) -> String {
    if !s.contains('&') { return s.to_string(); }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(idx) = rest.find('&') {
        out.push_str(&rest[..idx]);
        let tail = &rest[idx..];
        let decoded = tail[1..].find(';').filter(|end| (1..=10).contains(end)).and_then(|end| {
            let body = &tail[1..=end]; // between & and ;
            let ch = match body {
                "amp" => Some('&'), "lt" => Some('<'), "gt" => Some('>'),
                "quot" => Some('"'), "apos" => Some('\''), "nbsp" => Some('\u{a0}'),
                "hellip" => Some('…'), "mdash" => Some('—'), "ndash" => Some('–'),
                "lsquo" => Some('‘'), "rsquo" => Some('’'),
                "ldquo" => Some('“'), "rdquo" => Some('”'),
                _ => {
                    let num = body.strip_prefix('#')?;
                    let n = match num.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => num.parse::<u32>().ok()?,
                    };
                    char::from_u32(n).filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
                }
            }?;
            Some((ch, end + 2)) // & + body + ;
        });
        match decoded {
            Some((ch, len)) => { out.push(ch); rest = &tail[len..]; }
            None => { out.push('&'); rest = &tail[1..]; }
        }
    }
    out.push_str(rest);
    out
}

/// First href attribute value in a tag's attribute text, entity-decoded.
/// Browsers honour the first duplicate attribute, so we do too — a safe
/// second href must not launder an unsafe first one.
fn href_of(attrs: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') { i += 1; }
        if i >= bytes.len() { break; }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'/' | b'>') { i += 1; }
        let name = &attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
        let mut value = "";
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
            if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
                let quote = bytes[i];
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != quote { i += 1; }
                value = &attrs[start..i];
                i = (i + 1).min(bytes.len());
            } else {
                let start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                value = &attrs[start..i];
            }
        }
        if name.eq_ignore_ascii_case("href") {
            return Some(decode_entities(value).trim().to_string());
        }
        if name.is_empty() { i += 1; } // stray '=' etc: never spin
    }
    None
}

/// Rich-text sanitizer for paragraph/heading/quote/list text (chunk 13).
///
/// Keeps only `<strong>`, `<em>`, `<a href="…">` (href must pass
/// valid_block_url: site-relative, fragment, http(s), mailto, tel) and
/// `<br>`, plus legacy `<b>`/`<i>` aliases already present in imported
/// content. All attributes are dropped except that validated href.
/// Everything else — script/img/svg/iframe/form, event handlers, unsafe
/// link schemes — is escaped as visible text rather than executed or
/// silently deleted, so the author's words survive (matching how heading
/// text was escaped before). Comments/declarations are dropped. Output is
/// always well-formed: mis-nested tags are repaired, unclosed tags are
/// closed, stray closers dropped, nested links unwrapped. Plain newlines
/// become `<br>`. render_blocks still runs ammonia over the whole result.
pub fn sanitize_inline(input: &str) -> String {
    // Open allowed tags; None = an <a> we unwrapped (unsafe/missing href or
    // nested link) whose </a> must be swallowed, not matched to an outer <a>.
    let mut stack: Vec<Option<&'static str>> = Vec::new();
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let push_text = |out: &mut String, text: &str| {
        let decoded = decode_entities(text);
        out.push_str(&esc(&decoded).replace("\r\n", "<br>")
            .replace(['\r', '\n'], "<br>"));
    };
    while let Some(idx) = rest.find('<') {
        push_text(&mut out, &rest[..idx]);
        let tail = &rest[idx..];
        // Comments and declarations carry no author words: drop them.
        if tail.starts_with("<!--") {
            match tail.find("-->") {
                Some(end) => { rest = &tail[end + 3..]; continue; }
                None => { push_text(&mut out, tail); rest = ""; break; }
            }
        }
        if tail.starts_with("<!") || tail.starts_with("<?") {
            match tail.find('>') {
                Some(end) => { rest = &tail[end + 1..]; continue; }
                None => { push_text(&mut out, tail); rest = ""; break; }
            }
        }
        // Tag name: optional '/', then an ASCII letter.
        let after_slash = tail[1..].strip_prefix('/').unwrap_or(&tail[1..]);
        let closing = after_slash.len() != tail.len() - 1;
        let name_len = after_slash.bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-').count();
        if name_len == 0 || !after_slash.as_bytes().first()
            .is_some_and(|b| b.is_ascii_alphabetic()) {
            push_text(&mut out, "<"); // "a < b", "<3": literal text
            rest = &tail[1..];
            continue;
        }
        let name = after_slash[..name_len].to_ascii_lowercase();
        let name_at = tail.len() - after_slash.len();
        // End of tag, respecting quoted attribute values containing '>'.
        let mut quote: Option<u8> = None;
        let mut tag_end = None;
        for (i, b) in tail.bytes().enumerate().skip(name_at + name_len) {
            match quote {
                Some(q) if b == q => quote = None,
                Some(_) => {}
                None if matches!(b, b'"' | b'\'') => quote = Some(b),
                None if b == b'>' => { tag_end = Some(i); break; }
                None => {}
            }
        }
        let Some(tag_end) = tag_end else {
            push_text(&mut out, tail); // unterminated tag: literal text
            rest = "";
            break;
        };
        let raw_tag = &tail[..=tag_end];
        let mut attrs = &tail[name_at + name_len..tag_end];
        // Self-closing only when '/' follows the name, whitespace or a quote
        // (<br/>, <a href="x"/>); href=/path/ keeps its trailing slash.
        let self_closing = !closing && attrs.ends_with('/')
            && (attrs.len() == 1
                || attrs[..attrs.len() - 1].ends_with([' ', '\t', '\n', '\r', '"', '\'']));
        if self_closing { attrs = &attrs[..attrs.len() - 1]; }
        rest = &tail[tag_end + 1..];
        let allowed: Option<&'static str> = match name.as_str() {
            "strong" => Some("strong"), "em" => Some("em"),
            "b" => Some("b"), "i" => Some("i"), "a" => Some("a"),
            _ => None,
        };
        if name == "br" {
            out.push_str("<br>"); // <br>, <br/> and stray </br> alike
            continue;
        }
        let Some(tag) = allowed else {
            push_text(&mut out, raw_tag); // disallowed markup stays visible, inert
            continue;
        };
        if closing {
            // Close through the matching open tag, repairing mis-nesting.
            if let Some(pos) = stack.iter().rposition(|open| match open {
                Some(open) => *open == tag,
                None => tag == "a",
            }) {
                for open in stack.drain(pos..).rev().flatten() {
                    out.push_str(&format!("</{open}>"));
                }
            } // else stray closer: drop
            continue;
        }
        if tag == "a" {
            let nested = stack.contains(&Some("a"));
            match href_of(attrs).filter(|href| valid_block_url(href)) {
                Some(href) if !nested => {
                    out.push_str(&format!("<a href=\"{}\">", esc(&href)));
                    if self_closing { out.push_str("</a>"); }
                    else { stack.push(Some("a")); }
                }
                _ => { if !self_closing { stack.push(None); } } // unwrap, keep text
            }
        } else {
            out.push_str(&format!("<{tag}>"));
            if self_closing { out.push_str(&format!("</{tag}>")); }
            else { stack.push(Some(tag)); }
        }
    }
    push_text(&mut out, rest);
    for open in stack.iter().rev().flatten() {
        out.push_str(&format!("</{open}>"));
    }
    out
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
            format!("<p>{}</p>", sanitize_inline(text.trim()))
        }
        "heading" => {
            let level = b.get("level").and_then(|v| v.as_u64()).unwrap_or(2).clamp(2, 4);
            format!("<h{level}>{}</h{level}>", sanitize_inline(text_of(b, "text").trim()))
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
                    .map(|i| format!("<li>{}</li>", sanitize_inline(i.trim()))).collect())
                .unwrap_or_default();
            if items.is_empty() { String::new() } else { format!("<{tag}>{items}</{tag}>") }
        }
        "quote" => {
            let cite = text_of(b, "cite");
            let cite = if cite.trim().is_empty() { String::new() }
                       else { format!("<cite>{}</cite>", esc(cite.trim())) };
            format!("<blockquote><p>{}</p>{cite}</blockquote>",
                    sanitize_inline(text_of(b, "text").trim()))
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
    fn sanitize_inline_keeps_rich_text() {
        assert_eq!(sanitize_inline("a <strong>bold</strong> <em>em</em> <b>b</b> <i>i</i>"),
                   "a <strong>bold</strong> <em>em</em> <b>b</b> <i>i</i>");
        assert_eq!(sanitize_inline("one<br>two<br/>three<BR />four"),
                   "one<br>two<br>three<br>four");
        assert_eq!(sanitize_inline("one\ntwo\r\nthree"), "one<br>two<br>three");
        assert_eq!(sanitize_inline("<STRONG CLASS=\"x\">up</STRONG>"), "<strong>up</strong>");
        for href in ["https://example.com/x", "http://example.com", "/about",
                     "#section", "mailto:hi@example.com", "tel:+358401234567",
                     "HTTPS://example.com"] {
            assert_eq!(sanitize_inline(&format!("<a href=\"{href}\">go</a>")),
                       format!("<a href=\"{href}\">go</a>"), "{href}");
        }
        // Query entities round-trip once, attributes other than href drop.
        assert_eq!(sanitize_inline(
            "<a target=\"_blank\" href='https://example.com/?a=1&amp;b=2' onclick=\"x()\">go</a>"),
            "<a href=\"https://example.com/?a=1&amp;b=2\">go</a>");
        assert_eq!(sanitize_inline("<a href=/about>go</a>"), "<a href=\"/about\">go</a>");
        // Entities in text are not double-escaped; bare < > & stay text.
        assert_eq!(sanitize_inline("fish &amp; chips &lt;3 a < b & c"),
                   "fish &amp; chips &lt;3 a &lt; b &amp; c");
        // Well-formed output: unclosed closed, mis-nesting repaired,
        // stray closers dropped, comments dropped.
        assert_eq!(sanitize_inline("<strong>bold"), "<strong>bold</strong>");
        assert_eq!(sanitize_inline("<strong><em>x</strong>y</em>"),
                   "<strong><em>x</em></strong>y");
        assert_eq!(sanitize_inline("x</strong>y<!-- note -->z"), "xyz");
        assert_eq!(sanitize_inline(""), "");
        assert_eq!(sanitize_inline("<"), "&lt;");
        assert_eq!(sanitize_inline("</"), "&lt;/");
        assert_eq!(sanitize_inline("a &; b"), "a &amp;; b");
    }

    #[test]
    fn sanitize_inline_neutralizes_xss() {
        for raw in [
            "<script>alert(1)</script>hi",
            "<img src=x onerror=alert(1)>hi",
            "<svg onload=alert(1)>hi</svg>",
            "<iframe src=\"https://evil.example\"></iframe>hi",
            "<math><mtext><script>alert(1)</script></mtext></math>",
            "<form action=\"https://evil.example\"><input type=submit></form>hi",
            "<strong onclick=\"alert(1)\">hi</strong>",
            "<em style=\"xss:expr/*XSS*/ession(alert(1))\">hi</em>",
        ] {
            let out = sanitize_inline(raw);
            // Disallowed markup is escaped, so handler names may remain as
            // inert visible text; what must never survive is a live tag.
            for bad in ["<script", "<img", "<svg", "<iframe", "<math", "<form", "<input"] {
                assert!(!out.contains(bad), "{bad} survived {raw:?} -> {out}");
            }
            assert!(out.contains("hi") || raw.contains("<math"), "words kept: {out}");
        }
        // Attributes on allowed tags are dropped outright.
        assert_eq!(sanitize_inline("<strong onclick=\"alert(1)\">hi</strong>"),
                   "<strong>hi</strong>");
        assert_eq!(sanitize_inline("<em style=\"color:red\">hi</em>"), "<em>hi</em>");
        // Unsafe schemes unwrap the link but keep its text.
        for href in ["javascript:alert(1)", "JaVaScRiPt:alert(1)",
                     "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
                     "vbscript:msgbox(1)", "//evil.example/phish",
                     "&#106;avascript:alert(1)", "&#x6a;avascript:alert(1)",
                     "java\tscript:alert(1)", " javascript:alert(1)",
                     "https://", "mailto:", "tel:alert(1)", "relative/path",
                     "https://example.com\\\" onclick=\\\"alert(1)"] {
            let out = sanitize_inline(&format!("<a href=\"{href}\">click</a>"));
            assert_eq!(out, "click", "href {href:?}");
        }
        // First href wins (browser rule); nested links unwrap the inner one.
        assert_eq!(sanitize_inline(
            "<a href=\"javascript:alert(1)\" href=\"https://example.com\">x</a>"), "x");
        assert_eq!(sanitize_inline(
            "<a href=\"https://example.com\">a <a href=\"https://evil.example\">b</a> c</a>"),
            "<a href=\"https://example.com\">a b c</a>");
        assert_eq!(sanitize_inline("<a>no href</a>"), "no href");
        assert_eq!(sanitize_inline("<a href=\"\">empty</a>"), "empty");
        // Unterminated / malformed markup is inert text.
        assert_eq!(sanitize_inline("<strong"), "&lt;strong");
        assert_eq!(sanitize_inline("<a href=\"https://example.com>x</a>"),
                   "&lt;a href=&quot;https://example.com&gt;x&lt;/a&gt;");
    }

    #[test]
    fn rich_text_renders_in_text_blocks() {
        let blocks = parse_blocks(r#"[
          {"type":"paragraph","text":"Hello <strong>bold</strong> and <a href=\"/about\">link</a><script>alert(1)</script>"},
          {"type":"heading","level":3,"text":"A <em>fine</em> <img src=x onerror=alert(1)>title"},
          {"type":"list","items":["<strong>one</strong>","<a href=\"javascript:alert(1)\">two</a>"]},
          {"type":"quote","text":"wise <em>words</em>\nnext","cite":"Rusty <i>crab</i>"},
          {"type":"code","text":"<strong>not bold</strong>"},
          {"type":"columns","columns":[[{"type":"paragraph","text":"<em>left</em>"}]]}
        ]"#).unwrap();
        let html = render_blocks(&blocks);
        // Ammonia's final pass adds rel="noopener noreferrer" to links.
        assert!(html.contains("<p>Hello <strong>bold</strong> and <a href=\"/about\""),
                "{html}");
        assert!(html.contains(">link</a>"), "{html}");
        assert!(html.contains("<h3>A <em>fine</em> &lt;img"), "{html}");
        assert!(html.contains("<li><strong>one</strong></li><li>two</li>"), "{html}");
        assert!(html.contains("<blockquote><p>wise <em>words</em><br>next</p>"), "{html}");
        // Cite and code stay fully escaped; no script/handler survives anywhere.
        assert!(html.contains("<cite>Rusty &lt;i&gt;crab&lt;/i&gt;</cite>"), "{html}");
        assert!(html.contains("&lt;strong&gt;not bold&lt;/strong&gt;"), "{html}");
        assert!(html.contains("<em>left</em>"), "{html}");
        assert!(!html.contains("<script") && !html.contains("<img")
                && !html.contains("javascript:"), "{html}");
    }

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
