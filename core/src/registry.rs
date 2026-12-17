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
//! User-facing errors are plain language (no SSRF/private-IP/DNS/TLS
//! jargon in messages returned to admin/CLI); the technical detail is
//! written to the server log instead, via [`plain`].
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

/// Plain-language error for the admin/CLI, with the technical detail
/// kept in the server log where an operator can find it.
fn plain(detail: impl std::fmt::Display, user: impl Into<String>) -> String {
    eprintln!("[rustywp] registry: {detail}");
    user.into()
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
    // A listing the registry owner got wrong: say so in plain words and
    // point at the owner, since the admin here cannot fix the listing.
    let bad = |detail: String, what: &str| plain(detail, format!(
        "One registry listing ({}) {what}. Nothing was installed; \
         please tell the registry owner so they can fix the listing.",
        if e.name.trim().is_empty() { &e.slug } else { &e.name }));
    if !valid_slug(&e.slug) {
        return Err(bad(format!("entry '{}': invalid slug", e.slug),
                       "has an invalid package name"));
    }
    if e.kind != "plugin" && e.kind != "theme" {
        return Err(bad(format!("entry '{}': type '{}'", e.slug, e.kind),
                       "is neither a plugin nor a theme"));
    }
    if e.name.trim().is_empty() || !clean_text(&e.name, 120)
        || !clean_text(&e.description, 500) || !clean_text(&e.author, 120) {
        return Err(bad(format!("entry '{}': name/description/author invalid", e.slug),
                       "has a missing or over-long name, description or author"));
    }
    if e.version.trim().is_empty() || !clean_text(&e.version, 32)
        || e.version.chars().any(char::is_whitespace) {
        return Err(bad(format!("entry '{}': invalid version '{}'", e.slug, e.version),
                       "has an invalid version number"));
    }
    if e.sha256.len() != 64
        || !e.sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(bad(format!("entry '{}': sha256 must be 64 lowercase hex", e.slug),
                       "is missing its safety fingerprint, so its download cannot be checked"));
    }
    if let Some(sig) = &e.signature {
        if sig.len() > 4096 || sig.chars().any(char::is_control) {
            return Err(bad(format!("entry '{}': invalid signature field", e.slug),
                           "has an invalid signature"));
        }
    }
    if e.kind == "theme" && !e.permissions.is_empty() {
        return Err(bad(format!("entry '{}': theme with permissions", e.slug),
                       "is a theme but asks for plugin permissions"));
    }
    let mut seen = std::collections::HashSet::new();
    for p in &e.permissions {
        if !crate::plugin::PERMISSIONS.contains(&p.as_str()) {
            return Err(bad(format!("entry '{}': unknown permission '{p}'", e.slug),
                &format!("asks for a permission RustyWP does not recognise ('{p}')")));
        }
        if !seen.insert(p) {
            return Err(bad(format!("entry '{}': duplicate permission '{p}'", e.slug),
                &format!("asks for the '{p}' permission twice")));
        }
    }
    parse_url(&e.download_url, policy).map_err(|m| plain(
        format!("entry '{}': download_url rejected", e.slug),
        format!("The download address for '{}' cannot be used. {m}", e.name)))?;
    Ok(())
}

pub fn parse_index(bytes: &[u8], policy: Policy) -> Result<Index, String> {
    if bytes.len() > MAX_INDEX_BYTES {
        return Err(plain("registry index over 1 MB",
            "That registry list is too large for RustyWP to read, so nothing was loaded from it."));
    }
    let index: Index = serde_json::from_slice(bytes).map_err(|e| plain(
        format!("registry index is not valid JSON: {e}"),
        "That registry list could not be read. It may be damaged, or \
         the address may not point at a registry list at all."))?;
    if index.version != 1 {
        return Err(plain(
            format!("unsupported registry index version {}", index.version),
            "That registry uses a newer list format than this RustyWP \
         understands. Updating RustyWP may help."));
    }
    if index.entries.len() > MAX_ENTRIES {
        return Err(plain(
            format!("registry index has over {MAX_ENTRIES} entries"),
            "That registry lists more packages than RustyWP will load \
         at once, so nothing was loaded from it."));
    }
    let mut seen = std::collections::HashSet::new();
    for e in &index.entries {
        validate_entry(e, policy)?;
        if !seen.insert((e.kind.clone(), e.slug.clone())) {
            return Err(plain(
                format!("duplicate registry entry {} '{}'", e.kind, e.slug),
                format!("That registry lists the {} '{}' twice, so \
                         RustyWP will not use the list until the \
                         registry owner fixes it.", e.kind, e.name)));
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
    if s.is_empty() {
        return Err("Enter a registry address, or leave it blank to use the default registry.".into());
    }
    if let Some(path) = s.strip_prefix("file://") {
        if path.is_empty() || path.contains("..") && !path.starts_with('/') {
            return Err(plain(format!("file:// registry path looks wrong: {s}"),
                "That registry file path does not look right. Check it and try again."));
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
    let mut f = std::fs::File::open(path).map_err(|e| plain(
        format!("could not open registry file '{path}': {e}"),
        format!("RustyWP could not open the registry file '{path}'. \
                 Check that the file exists and can be read.")))?;
    let mut data = Vec::new();
    Read::by_ref(&mut f).take(MAX_INDEX_BYTES as u64 + 1).read_to_end(&mut data)
        .map_err(|e| plain(format!("could not read registry file '{path}': {e}"),
            "RustyWP could not read that registry file."))?;
    if data.len() > MAX_INDEX_BYTES {
        return Err(plain("registry index file over 1 MB",
            "That registry list is too large for RustyWP to read, so nothing was loaded from it."));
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

/// The download must match the registry's safety fingerprint exactly,
/// or nothing is installed. Hashes go to the log, not the admin.
fn verify_fingerprint(entry: &Entry, bytes: &[u8]) -> Result<(), String> {
    let actual = sha256_hex(bytes);
    if actual != entry.sha256 {
        return Err(plain(
            format!("checksum mismatch for '{}': registry says {}, download is {}",
                    entry.slug, entry.sha256, actual),
            format!("The downloaded {} did not match the registry's \
                     safety fingerprint, so nothing was installed. Try \
                     again; if it keeps happening, tell the registry \
                     owner.", entry.kind)));
    }
    Ok(())
}

pub fn install_bytes(state: &AppState, entry: &Entry, bytes: &[u8])
    -> Result<String, String> {
    if bytes.len() > MAX_ZIP_BYTES {
        return Err(plain(
            format!("{} zip is over 10 MB ({} bytes)", entry.kind, bytes.len()),
            format!("That {} file is larger than 10 MB, so it was not installed.", entry.kind)));
    }
    verify_fingerprint(entry, bytes)?;
    let slug = match entry.kind.as_str() {
        "plugin" => crate::plugin::install_zip(&state.plugins, bytes)?,
        "theme" => crate::theme::install_zip(&state.themes, bytes)?,
        _ => return Err(plain(
            format!("unknown registry entry type '{}'", entry.kind),
            "That registry listing is neither a plugin nor a theme, so nothing was installed.")),
    };
    if slug != entry.slug {
        // The zip installed under a different slug than the index promised:
        // roll it back rather than leave a surprise package behind.
        let dir = if entry.kind == "plugin" { &state.plugins } else { &state.themes };
        std::fs::remove_dir_all(dir.join(&slug)).ok();
        return Err(plain(
            format!("zip installed as '{slug}' but registry entry is '{}' — rolled back",
                    entry.slug),
            "The downloaded package was not the one the registry \
             promised, so RustyWP removed it again and installed \
             nothing."));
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

/// Rejected addresses explain themselves in plain words; the exact
/// reason (and the address) goes to the server log. Every message is a
/// complete sentence so callers can show it as-is.
fn parse_url(url: &str, policy: Policy) -> Result<ParsedUrl, String> {
    let reject = |detail: &str, user: &str| -> String {
        plain(format!("registry URL rejected ({detail}): {url}"), user.to_string())
    };
    const SECURE: &str = "Registry and download addresses must start \
        with https:// so the connection is secure.";
    const LOCAL: &str = "That address points at a network that is \
        not on the public internet, so RustyWP will not connect to \
        it. Use the public https address instead.";
    const INVALID: &str = "That does not look like a valid web address. \
        Check it for typos and try again.";
    if url.len() > 2048 || url.chars().any(|c| c.is_control() || c == ' ' || c == '\\') {
        return Err(reject("invalid characters or too long", INVALID));
    }
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        if !policy.allow_insecure_local {
            return Err(reject("not https", SECURE));
        }
        (false, r)
    } else {
        return Err(reject("not https", SECURE));
    };
    if rest.contains('#') {
        return Err(reject("contains a fragment",
            "That address contains a '#' part, which registry and \
             download addresses must not have. Remove it and try again."));
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err(reject("contains userinfo",
            "That address contains a username or password part, which \
             registry and download addresses must not have."));
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, tail) = stripped.split_once(']')
            .ok_or_else(|| reject("invalid IPv6 host", INVALID))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| reject("invalid port", INVALID))?,
            None if tail.is_empty() => if https { 443 } else { 80 },
            None => return Err(reject("invalid authority", INVALID)),
        };
        (h.to_ascii_lowercase(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_ascii_lowercase(),
                p.parse::<u16>().map_err(|_| reject("invalid port", INVALID))?),
            None => (authority.to_ascii_lowercase(), if https { 443 } else { 80 }),
        }
    };
    if host.is_empty() {
        return Err(reject("no host", INVALID));
    }
    if https && port != 443 {
        return Err(reject("non-443 port",
            "That address uses an unusual connection setting (a custom \
             port). Registry and download addresses must use the \
             standard secure setting, with no port number."));
    }
    if !https && !is_loopback_host(&host) {
        return Err(reject("http to non-loopback in insecure-local mode", SECURE));
    }
    if https {
        if host == "localhost" || host.ends_with(".localhost")
            || host.ends_with(".local") || host.ends_with(".internal") {
            return Err(reject("local/internal host", LOCAL));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !is_public_ip(ip) {
                return Err(reject("private/loopback IP", LOCAL));
            }
        } else if !host.contains('.')
            || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
            || host.starts_with(['-', '.']) || host.ends_with(['-', '.'])
            || host.contains("..") {
            return Err(reject("invalid hostname", INVALID));
        }
    }
    Ok(ParsedUrl { https, host, port, path: path.to_string() })
}

fn resolve_checked(u: &ParsedUrl, policy: Policy) -> Result<SocketAddr, String> {
    let not_found = |detail: String| plain(detail,
        "RustyWP could not find that server. Check the address and \
         this site's internet connection, then try again.");
    let addrs: Vec<SocketAddr> = (u.host.as_str(), u.port).to_socket_addrs()
        .map_err(|e| not_found(format!("DNS lookup failed for {}: {e}", u.host)))?
        .collect();
    if addrs.is_empty() {
        return Err(not_found(format!("DNS lookup returned nothing for {}", u.host)));
    }
    if u.https || !policy.allow_insecure_local {
        // Every answer must be public: a mixed answer is a rebinding trick.
        if addrs.iter().any(|a| !is_public_ip(a.ip())) {
            return Err(plain(
                format!("{} resolves to a private/loopback address; refused", u.host),
                "That address leads to a network that is not on the \
                 public internet, so RustyWP will not connect to it. \
                 Use the public https address instead."));
        }
    }
    Ok(addrs[0])
}

fn fetch_bytes(url: &str, max: usize, policy: Policy) -> Result<Vec<u8>, String> {
    let mut current = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let u = parse_url(&current, policy)?;
        let (status, headers, body) = fetch_once(&u, max, policy)?;
        if [301, 302, 303, 307, 308].contains(&status) {
            let location = headers.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.trim().to_string())
                .ok_or_else(|| plain(
                    format!("registry redirect without Location from {current}"),
                    "That server sent RustyWP somewhere it could not \
                     follow, so the download was stopped. Try again \
                     later."))?;
            current = resolve_redirect(&u, &location);
            continue;
        }
        if status != 200 {
            return Err(plain(
                format!("registry server answered HTTP {status} for {current}"),
                match status {
                    404 => "That server says the file is not there. The \
                            registry address may be wrong, or the \
                            package may have been removed.",
                    401 | 403 => "That server refused to hand over the \
                                  file. It may need a login RustyWP \
                                  does not have.",
                    429 => "That server is asking RustyWP to slow down. \
                            Wait a little and try again.",
                    500..=599 => "That server ran into a problem of its \
                                  own. Try again later.",
                    _ => "That server refused the request, so nothing \
                          was downloaded. Try again later.",
                }));
        }
        return Ok(body);
    }
    Err(plain(format!("registry redirected over {MAX_REDIRECTS} times from {url}"),
        "That server kept sending RustyWP to a new address, so the \
         download was stopped. Try again later."))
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

fn secure_failed(host: &str, detail: &str) -> String {
    plain(format!("TLS setup for {host} failed: {detail}"),
        "RustyWP could not make a secure connection to that server, \
         so nothing was downloaded. Try again later.")
}

#[allow(deprecated)] // ring provider: no PQ algorithms, fine for registry GETs
fn fetch_once(u: &ParsedUrl, max: usize, policy: Policy)
    -> Result<HttpResponse, String> {
    let addr = resolve_checked(u, policy)?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(|e| plain(format!("could not connect to {}: {e}", u.host),
            "RustyWP could not reach that server. Check this site's \
             internet connection, then try again."))?;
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
            .map_err(|e| secure_failed(&u.host, &e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from(u.host.clone())
            .map_err(|e| secure_failed(&u.host, &e.to_string()))?;
        let conn = rustls::ClientConnection::new(
            std::sync::Arc::new(config), server_name)
            .map_err(|e| secure_failed(&u.host, &e.to_string()))?;
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        stream.write_all(request.as_bytes())
            .map_err(|e| plain(format!("registry request to {} failed: {e}", u.host),
                "The connection to that server broke while RustyWP was \
                 asking for the file. Try again."))?;
        read_capped(&mut stream, max)?
    } else {
        let mut stream = tcp;
        stream.write_all(request.as_bytes())
            .map_err(|e| plain(format!("registry request to {} failed: {e}", u.host),
                "The connection to that server broke while RustyWP was \
                 asking for the file. Try again."))?;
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
        .map_err(|e| plain(format!("registry download failed: {e}"),
            "The download was interrupted before it finished. Try \
             again."))?;
    if raw.len() > limit {
        return Err(too_large(max));
    }
    Ok(raw)
}

fn too_large(max: usize) -> String {
    plain(format!("registry download over {} MB", max / (1024 * 1024)),
        format!("That download is larger than {} MB, so RustyWP \
                 stopped it and installed nothing.",
                max / (1024 * 1024)))
}

fn unreadable(detail: &str) -> String {
    plain(format!("registry response unreadable: {detail}"),
        "That server sent something RustyWP could not read, so the \
         download was stopped. Try again later.")
}

fn parse_response(raw: &[u8], max: usize)
    -> Result<HttpResponse, String> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| unreadable("malformed response"))?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.lines();
    let status: u16 = lines.next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| unreadable("malformed response"))?;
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
            return Err(too_large(max));
        }
        body.truncate(len);
    }
    if body.len() > max {
        return Err(too_large(max));
    }
    Ok((status, headers, body))
}

fn decode_chunked(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = data;
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")
            .ok_or_else(|| unreadable("invalid chunked response"))?;
        let size_text = String::from_utf8_lossy(&rest[..line_end]).to_string();
        let size = usize::from_str_radix(
            size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| unreadable("invalid chunk size"))?;
        rest = &rest[line_end + 2..];
        if size == 0 { break; }
        if rest.len() < size + 2 {
            return Err(unreadable("truncated chunked response"));
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..]; // chunk + CRLF
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Developer jargon that must never reach the admin/CLI. (It belongs
    /// in the server log, via `plain`.)
    const JARGON: &[&str] = &[
        "ssrf", "private", "loopback", "dns", "tls", "sha256", "checksum",
        "http ", "chunked", "userinfo", "fragment", "hostname", "json",
        "slug", "rolled back", "refused", "443",
    ];

    fn assert_plain(msg: &str) {
        let lower = msg.to_ascii_lowercase();
        for word in JARGON {
            assert!(!lower.contains(word), "jargon {word:?} in user message: {msg}");
        }
        // A sentence a person can act on, not a fragment.
        assert!(msg.ends_with('.'), "not a sentence: {msg}");
        assert!(msg.len() > 30, "too terse to be helpful: {msg}");
    }

    fn entry() -> Entry {
        Entry {
            name: "Hello Rusty".into(),
            slug: "hello-rusty".into(),
            kind: "plugin".into(),
            version: "1.0.0".into(),
            description: String::new(),
            author: String::new(),
            download_url: "https://example.com/hello.zip".into(),
            sha256: "a".repeat(64),
            permissions: Vec::new(),
            signature: None,
            example: false,
        }
    }

    #[test]
    fn address_rejections_are_plain() {
        let strict = Policy::default();
        for url in [
            "http://example.com/x.zip",            // not https
            "ftp://example.com/x.zip",
            "https://127.0.0.1/x.zip",             // loopback IP
            "https://10.0.0.5/x.zip",              // private IP
            "https://[::1]/x.zip",
            "https://localhost/x.zip",
            "https://foo.local/x.zip",
            "https://user@example.com/x.zip",      // userinfo
            "https://example.com:8443/x.zip",      // non-443 port
            "https://example.com/x.zip#frag",      // fragment
            "https://exa mple.com/x.zip",
            "https:///x.zip",
            "not a url",
        ] {
            let msg = parse_url(url, strict).unwrap_err();
            assert_plain(&msg);
            assert!(!msg.contains("127.0.0.1") && !msg.contains("10.0.0.5"),
                    "address leaked into user message: {msg}");
        }
        // The secure-address guidance names https, which users do know.
        assert!(parse_url("http://example.com/x.zip", strict)
            .unwrap_err().contains("https://"));
        assert!(parse_url("https://example.com/x.zip", strict).is_ok());
        // Source validation surfaces the same plain sentences.
        assert_plain(&valid_registry_source("http://example.com/r.json", strict)
            .unwrap_err());
        assert_plain(&valid_registry_source("", strict).unwrap_err());
        assert_plain(&valid_registry_source("file://", strict).unwrap_err());
    }

    #[test]
    fn listing_and_index_errors_are_plain() {
        let strict = Policy::default();
        let mut e = entry();
        e.slug = "Bad Slug".into();
        assert_plain(&validate_entry(&e, strict).unwrap_err());
        let mut e = entry();
        e.kind = "widget".into();
        assert_plain(&validate_entry(&e, strict).unwrap_err());
        let mut e = entry();
        e.sha256 = "abc".into();
        let msg = validate_entry(&e, strict).unwrap_err();
        assert_plain(&msg);
        assert!(msg.contains("safety fingerprint"), "{msg}");
        let mut e = entry();
        e.permissions = vec!["root".into()];
        assert_plain(&validate_entry(&e, strict).unwrap_err());
        let mut e = entry();
        e.download_url = "https://192.168.1.10/x.zip".into();
        let msg = validate_entry(&e, strict).unwrap_err();
        assert_plain(&msg);
        assert!(msg.contains("Hello Rusty"), "names the listing: {msg}");

        assert_plain(&parse_index(b"not json", strict).unwrap_err());
        assert_plain(&parse_index(br#"{"version":2,"entries":[]}"#, strict)
            .unwrap_err());
        assert_plain(&parse_index(&vec![b'x'; MAX_INDEX_BYTES + 1], strict)
            .unwrap_err());
        let dup = serde_json::json!({"version": 1, "entries": [entry(), entry()]});
        assert_plain(&parse_index(dup.to_string().as_bytes(), strict).unwrap_err());
    }

    #[test]
    fn fingerprint_and_download_errors_are_plain() {
        let e = entry();
        let msg = verify_fingerprint(&e, b"zip bytes").unwrap_err();
        assert_plain(&msg);
        assert!(msg.contains("nothing was installed"), "{msg}");
        assert!(!msg.contains(&e.sha256), "hash leaked: {msg}");
        let mut ok = entry();
        ok.sha256 = sha256_hex(b"zip bytes");
        assert!(verify_fingerprint(&ok, b"zip bytes").is_ok());

        assert_plain(&too_large(MAX_ZIP_BYTES));
        assert_plain(&unreadable("invalid chunked response"));
        assert_plain(&secure_failed("example.com", "tls detail"));
        assert_plain(&decode_chunked(b"zz\r\nabc").unwrap_err());
        assert_plain(&parse_response(b"garbage", 1024).unwrap_err());
        // Missing registry file: plain, and says which file.
        let msg = fetch_index("/nonexistent/registry-list",
                              Policy::default()).unwrap_err();
        assert_plain(&msg);
        assert!(msg.contains("/nonexistent/registry-list"), "{msg}");
    }
}
