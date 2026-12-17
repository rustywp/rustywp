//! Plugin/theme registry (chunk 10): a JSON index of installable zips.
//!
//! Trust model: the index is fetched over HTTPS from a configurable URL
//! (default https://rustywp.com/registry.json, env RUSTYWP_REGISTRY_URL,
//! or the `registry_url` setting; a local file path / file:// URL is also
//! accepted for self-hosted/air-gapped registries — only an admin or the
//! CLI operator can set the source). Every entry must carry a sha256 of
//! its zip; the download is verified against it before the existing
//! plugin/theme zip installers (traversal/symlink/manifest/wasm checks)
//! ever see the bytes. `signature` is reserved for a future signing
//! scheme and is NOT verified yet — sha256 + HTTPS is the current gate.
//!
//! SSRF guards: download/index URLs must be https (port 443), no
//! userinfo, no localhost/.local/.internal hosts, DNS is resolved first
//! and every answer must be a public IP; we connect to a checked IP
//! (TLS SNI + certificate still use the hostname), redirects are
//! re-validated hop by hop. The single exception is
//! RUSTYWP_REGISTRY_ALLOW_INSECURE_LOCAL=1 (dev/tests), which additionally
//! allows http:// to loopback only.
use crate::db::{self, AppState};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

pub const DEFAULT_REGISTRY_URL: &str = "https://rustywp.com/registry.json";
const MAX_INDEX_BYTES: usize = 1024 * 1024;
const MAX_ZIP_BYTES: usize = 10 * 1024 * 1024;
const MAX_ENTRIES: usize = 500;
const MAX_REDIRECTS: usize = 3;
type HttpResponse = (u16, Vec<(String, String)>, Vec<u8>);

#[derive(Clone, Copy, Debug, Default)]
pub struct Policy {
    /// Dev/test only: also allow http:// to loopback (local fixture server).
    pub allow_insecure_local: bool,
}

impl Policy {
    pub fn from_env() -> Policy {
        Policy {
            allow_insecure_local: std::env::var("RUSTYWP_REGISTRY_ALLOW_INSECURE_LOCAL")
                .is_ok_and(|v| v == "1"),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Entry {
    pub name: String,
    pub slug: String,
    #[serde(rename = "type")]
    pub kind: String, // "plugin" | "theme"
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub author: String,
    pub download_url: String,
    pub sha256: String,
    /// Plugins only: permissions the plugin will request (shown before
    /// install, enforced again by the sandbox manifest at runtime).
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Reserved for future package signing; not verified yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Honest marker for seed/example entries.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub example: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Index {
    pub version: u32,
    #[serde(default)]
    pub entries: Vec<Entry>,
}

fn valid_slug(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with(['-', '_']) && !s.ends_with(['-', '_'])
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()
                             || b == b'-' || b == b'_')
}

fn clean_text(s: &str, max: usize) -> bool {
    s.chars().count() <= max && !s.chars().any(|c| c.is_control())
}

pub fn validate_entry(e: &Entry, policy: Policy) -> Result<(), String> {
    if !valid_slug(&e.slug) {
        return Err(format!("registry entry '{}': invalid slug", e.slug));
    }
    if e.kind != "plugin" && e.kind != "theme" {
        return Err(format!("registry entry '{}': type must be plugin or theme", e.slug));
    }
    if e.name.trim().is_empty() || !clean_text(&e.name, 120)
        || !clean_text(&e.description, 500) || !clean_text(&e.author, 120) {
        return Err(format!("registry entry '{}': name/description/author invalid", e.slug));
    }
    if e.version.trim().is_empty() || !clean_text(&e.version, 32)
        || e.version.chars().any(char::is_whitespace) {
        return Err(format!("registry entry '{}': invalid version", e.slug));
    }
    if e.sha256.len() != 64
        || !e.sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(format!(
            "registry entry '{}': sha256 must be 64 lowercase hex characters", e.slug));
    }
    if let Some(sig) = &e.signature {
        if sig.len() > 4096 || sig.chars().any(char::is_control) {
            return Err(format!("registry entry '{}': invalid signature field", e.slug));
        }
    }
    if e.kind == "theme" && !e.permissions.is_empty() {
        return Err(format!("registry entry '{}': themes take no permissions", e.slug));
    }
    let mut seen = std::collections::HashSet::new();
    for p in &e.permissions {
        if !crate::plugin::PERMISSIONS.contains(&p.as_str()) {
            return Err(format!(
                "registry entry '{}': unknown permission '{p}'", e.slug));
        }
        if !seen.insert(p) {
            return Err(format!(
                "registry entry '{}': duplicate permission '{p}'", e.slug));
        }
    }
    parse_url(&e.download_url, policy)
        .map_err(|m| format!("registry entry '{}': download_url {m}", e.slug))?;
    Ok(())
}

pub fn parse_index(bytes: &[u8], policy: Policy) -> Result<Index, String> {
    if bytes.len() > MAX_INDEX_BYTES {
        return Err("registry index is over 1 MB".into());
    }
    let index: Index = serde_json::from_slice(bytes)
        .map_err(|e| format!("registry index is not valid JSON: {e}"))?;
    if index.version != 1 {
        return Err(format!("unsupported registry index version {}", index.version));
    }
    if index.entries.len() > MAX_ENTRIES {
        return Err(format!("registry index has over {MAX_ENTRIES} entries"));
    }
    let mut seen = std::collections::HashSet::new();
    for e in &index.entries {
        validate_entry(e, policy)?;
        if !seen.insert((e.kind.clone(), e.slug.clone())) {
            return Err(format!("duplicate registry entry {} '{}'", e.kind, e.slug));
        }
    }
    Ok(index)
}

/// Where the index comes from: env override, then the admin setting,
/// then the public default. A local path / file:// is allowed (the
/// operator choosing it is already trusted); anything else must pass
/// the same URL validation as downloads.
pub fn registry_source(state: &AppState) -> String {
    if let Ok(v) = std::env::var("RUSTYWP_REGISTRY_URL") {
        if !v.trim().is_empty() { return v.trim().to_string(); }
    }
    let c = state.db();
    db::get_setting(&c, "registry_url")
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_REGISTRY_URL.to_string())
}

pub fn valid_registry_source(source: &str, policy: Policy) -> Result<(), String> {
    let s = source.trim();
    if s.is_empty() { return Err("registry URL is empty".into()); }
    if let Some(path) = s.strip_prefix("file://") {
        if path.is_empty() || path.contains("..") && !path.starts_with('/') {
            return Err("file:// registry path looks wrong".into());
        }
        return Ok(());
    }
    if !s.contains("://") {
        return Ok(()); // local path, operator-supplied
    }
    parse_url(s, policy).map(|_| ())
}

pub fn fetch_index(source: &str, policy: Policy) -> Result<Index, String> {
    let bytes = if let Some(path) = source.strip_prefix("file://") {
        read_capped_file(path)?
    } else if !source.contains("://") {
        read_capped_file(source)?
    } else {
        fetch_bytes(source, MAX_INDEX_BYTES, policy)?
    };
    parse_index(&bytes, policy)
}

fn read_capped_file(path: &str) -> Result<Vec<u8>, String> {
    let mut f = std::fs::File::open(path)
        .map_err(|_| format!("could not open registry file '{path}'"))?;
    let mut data = Vec::new();
    Read::by_ref(&mut f).take(MAX_INDEX_BYTES as u64 + 1).read_to_end(&mut data)
        .map_err(|_| "could not read registry file".to_string())?;
    if data.len() > MAX_INDEX_BYTES {
        return Err("registry index is over 1 MB".into());
    }
    Ok(data)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Download + checksum + existing zip-install validation. Installed
/// plugins start inactive and themes are not auto-activated (same as
/// zip upload): review, then activate.
pub fn install_entry(state: &AppState, entry: &Entry, policy: Policy)
    -> Result<String, String> {
    validate_entry(entry, policy)?;
    let bytes = fetch_bytes(&entry.download_url, MAX_ZIP_BYTES, policy)?;
    install_bytes(state, entry, &bytes)
}

pub fn install_bytes(state: &AppState, entry: &Entry, bytes: &[u8])
    -> Result<String, String> {
    if bytes.len() > MAX_ZIP_BYTES {
        return Err(format!("{} zip is over 10 MB", entry.kind));
    }
    let actual = sha256_hex(bytes);
    if actual != entry.sha256 {
        return Err(format!(
            "checksum mismatch for '{}': registry says {}, download is {} — refusing to install",
            entry.slug, entry.sha256, actual));
    }
    let slug = match entry.kind.as_str() {
        "plugin" => crate::plugin::install_zip(&state.plugins, bytes)?,
        "theme" => crate::theme::install_zip(&state.themes, bytes)?,
        _ => return Err("unknown registry entry type".into()),
    };
    if slug != entry.slug {
        // The zip installed under a different slug than the index promised:
        // roll it back rather than leave a surprise package behind.
        let dir = if entry.kind == "plugin" { &state.plugins } else { &state.themes };
        std::fs::remove_dir_all(dir.join(&slug)).ok();
        return Err(format!(
            "zip installed as '{slug}' but registry entry is '{}' — rolled back",
            entry.slug));
    }
    Ok(slug)
}

pub fn is_installed(state: &AppState, entry: &Entry) -> bool {
    match entry.kind.as_str() {
        "plugin" => crate::plugin::discover(state).iter()
            .any(|p| p.slug == entry.slug),
        "theme" => crate::theme::discover(&state.themes).iter()
            .any(|t| t.slug == entry.slug),
        _ => false,
    }
}

// ---------- URL validation + fetch (SSRF-guarded) ----------

#[derive(Debug, Clone)]
struct ParsedUrl {
    https: bool,
    host: String, // lowercased, brackets stripped for IPv6
    port: u16,
    path: String, // path + optional query, always starts with /
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_private() || v4.is_loopback()
            || v4.is_link_local() || v4.is_unspecified() || v4.is_multicast()
            || v4.is_broadcast() || v4.is_documentation()
            || v4.octets()[0] == 0 || v4.octets()[0] >= 240
            || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
            || (v4.octets()[0] == 198 && (18..20).contains(&v4.octets()[1]))),
        IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified()
            || v6.is_multicast() || v6.is_unique_local()
            || v6.is_unicast_link_local()
            || v6.to_ipv4_mapped().is_some_and(|v4| !is_public_ip(IpAddr::V4(v4)))),
    }
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost"
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn parse_url(url: &str, policy: Policy) -> Result<ParsedUrl, String> {
    if url.len() > 2048 || url.chars().any(|c| c.is_control() || c == ' ' || c == '\\') {
        return Err("is not a valid URL".into());
    }
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        if !policy.allow_insecure_local {
            return Err("must be https://".into());
        }
        (false, r)
    } else {
        return Err("must be https://".into());
    };
    if rest.contains('#') {
        return Err("must not contain a fragment".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err("must not contain userinfo".into());
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, tail) = stripped.split_once(']')
            .ok_or("has an invalid IPv6 host")?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "has an invalid port")?,
            None if tail.is_empty() => if https { 443 } else { 80 },
            None => return Err("has an invalid authority".into()),
        };
        (h.to_ascii_lowercase(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_ascii_lowercase(),
                p.parse::<u16>().map_err(|_| "has an invalid port")?),
            None => (authority.to_ascii_lowercase(), if https { 443 } else { 80 }),
        }
    };
    if host.is_empty() {
        return Err("has no host".into());
    }
    if https && port != 443 {
        return Err("must use port 443".into());
    }
    if !https && !is_loopback_host(&host) {
        return Err("http is only allowed to loopback in insecure-local mode".into());
    }
    if https {
        if host == "localhost" || host.ends_with(".localhost")
            || host.ends_with(".local") || host.ends_with(".internal") {
            return Err("points at a local/internal host; refused".into());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !is_public_ip(ip) {
                return Err("points at a private/loopback address; refused".into());
            }
        } else if !host.contains('.')
            || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
            || host.starts_with(['-', '.']) || host.ends_with(['-', '.'])
            || host.contains("..") {
            return Err("has an invalid hostname".into());
        }
    }
    Ok(ParsedUrl { https, host, port, path: path.to_string() })
}

fn resolve_checked(u: &ParsedUrl, policy: Policy) -> Result<SocketAddr, String> {
    let addrs: Vec<SocketAddr> = (u.host.as_str(), u.port).to_socket_addrs()
        .map_err(|_| format!("DNS lookup failed for {}", u.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS lookup failed for {}", u.host));
    }
    if u.https || !policy.allow_insecure_local {
        // Every answer must be public: a mixed answer is a rebinding trick.
        if addrs.iter().any(|a| !is_public_ip(a.ip())) {
            return Err(format!(
                "{} resolves to a private/loopback address; refused", u.host));
        }
    }
    Ok(addrs[0])
}

fn fetch_bytes(url: &str, max: usize, policy: Policy) -> Result<Vec<u8>, String> {
    let mut current = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let u = parse_url(&current, policy)
            .map_err(|m| format!("registry URL {m}"))?;
        let (status, headers, body) = fetch_once(&u, max, policy)?;
        if [301, 302, 303, 307, 308].contains(&status) {
            let location = headers.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.trim().to_string())
                .ok_or("registry server sent a redirect without Location")?;
            current = resolve_redirect(&u, &location);
            continue;
        }
        if status != 200 {
            return Err(format!("registry server answered HTTP {status} for {current}"));
        }
        return Ok(body);
    }
    Err("registry server redirected too many times".into())
}

fn resolve_redirect(u: &ParsedUrl, location: &str) -> String {
    if location.contains("://") {
        return location.to_string();
    }
    let scheme = if u.https { "https" } else { "http" };
    let authority = if u.host.contains(':') {
        format!("[{}]:{}", u.host, u.port)
    } else if (u.https && u.port == 443) || (!u.https && u.port == 80) {
        u.host.clone()
    } else {
        format!("{}:{}", u.host, u.port)
    };
    if let Some(rest) = location.strip_prefix("//") {
        format!("{scheme}://{rest}")
    } else if location.starts_with('/') {
        format!("{scheme}://{authority}{location}")
    } else {
        let dir = u.path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        format!("{scheme}://{authority}{dir}/{location}")
    }
}

#[allow(deprecated)] // ring provider: no PQ algorithms, fine for registry GETs
fn fetch_once(u: &ParsedUrl, max: usize, policy: Policy)
    -> Result<HttpResponse, String> {
    let addr = resolve_checked(u, policy)?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(|_| format!("could not connect to {}", u.host))?;
    tcp.set_read_timeout(Some(Duration::from_secs(15))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let host_header = if u.host.contains(':') {
        format!("[{}]", u.host)
    } else if (u.https && u.port == 443) || (!u.https && u.port == 80) {
        u.host.clone()
    } else {
        format!("{}:{}", u.host, u.port)
    };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: RustyWP-registry\r\n\
         Accept: application/json, application/zip, */*\r\nConnection: close\r\n\r\n",
        u.path);
    let raw = if u.https {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder_with_provider(
                std::sync::Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| "TLS setup failed".to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from(u.host.clone())
            .map_err(|_| "invalid TLS server name".to_string())?;
        let conn = rustls::ClientConnection::new(
            std::sync::Arc::new(config), server_name)
            .map_err(|_| "TLS setup failed".to_string())?;
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        stream.write_all(request.as_bytes())
            .map_err(|e| format!("registry request failed: {e}"))?;
        read_capped(&mut stream, max)?
    } else {
        let mut stream = tcp;
        stream.write_all(request.as_bytes())
            .map_err(|e| format!("registry request failed: {e}"))?;
        read_capped(&mut stream, max)?
    };
    parse_response(&raw, max)
}

/// Read until EOF (Connection: close) but never buffer unboundedly:
/// headers + body cap with slack for chunked framing.
fn read_capped(stream: &mut impl Read, max: usize) -> Result<Vec<u8>, String> {
    let limit = max + 64 * 1024 + max / 8; // chunked overhead slack
    let mut raw = Vec::new();
    stream.by_ref().take(limit as u64 + 1).read_to_end(&mut raw)
        .map_err(|_| "registry download failed".to_string())?;
    if raw.len() > limit {
        return Err(format!("registry download is over {} MB",
            max / (1024 * 1024)));
    }
    Ok(raw)
}

fn parse_response(raw: &[u8], max: usize)
    -> Result<HttpResponse, String> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")
        .ok_or("registry server sent an invalid response")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.lines();
    let status: u16 = lines.next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("registry server sent an invalid response")?;
    let headers: Vec<(String, String)> = lines.filter_map(|l| {
        l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
    }).collect();
    let mut body = raw[split + 4..].to_vec();
    if headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding")
        && v.to_ascii_lowercase().contains("chunked")) {
        body = decode_chunked(&body)?;
    } else if let Some(len) = headers.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok()) {
        if len > max {
            return Err(format!("registry download is over {} MB",
                max / (1024 * 1024)));
        }
        body.truncate(len);
    }
    if body.len() > max {
        return Err(format!("registry download is over {} MB",
            max / (1024 * 1024)));
    }
    Ok((status, headers, body))
}

fn decode_chunked(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = data;
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")
            .ok_or("invalid chunked response")?;
        let size_text = String::from_utf8_lossy(&rest[..line_end]).to_string();
        let size = usize::from_str_radix(
            size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "invalid chunked response")?;
        rest = &rest[line_end + 2..];
        if size == 0 { break; }
        if rest.len() < size + 2 {
            return Err("truncated chunked response".into());
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..]; // chunk + CRLF
    }
    Ok(out)
}
