//! Update checks: is a newer RustyWP core (GitHub releases) or a newer
//! registry plugin/theme available? Checking only — nothing here
//! downloads, installs or replaces anything (see
//! [`self_update_instructions`] for the honest manual path).
//!
//! The core check talks to one fixed host (`api.github.com`) and one
//! fixed path, with no caller-supplied URL at all, so there is no SSRF
//! surface to configure. It still applies the registry fetcher's
//! guards (HTTPS/443, DNS answers must all be public IPs, connect to a
//! checked IP with TLS SNI/certificates for the hostname, capped
//! response, no redirects followed) because `registry::fetch_bytes`
//! is private and registry URLs are operator-configurable while this
//! one must never be. Blocking I/O: call from the CLI or
//! `spawn_blocking`, never on an async worker.
use std::cmp::Ordering;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Plain-language error for the admin/CLI, with the technical detail
/// (status codes, DNS/TLS reasons) kept in the server log instead.
/// A failed check must read as "could not check", never "up to date".
fn plain(detail: impl std::fmt::Display, user: impl Into<String>) -> String {
    eprintln!("[rustywp] updates: {detail}");
    user.into()
}

const COULD_NOT_CHECK: &str = "RustyWP could not check for updates \
    just now. This does not mean your site is up to date; check your \
    internet connection and try again later.";

/// Version of this build, from Cargo.toml.
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// Human-facing releases page (notes + downloads), for admin/CLI links.
pub const RELEASES_URL: &str = "https://github.com/rustywp/rustywp/releases";

const GITHUB_HOST: &str = "api.github.com";
const GITHUB_PATH: &str = "/repos/rustywp/rustywp/releases/latest";
const MAX_RELEASE_BYTES: usize = 512 * 1024;

// ---------- version comparison ----------

fn strip_v(s: &str) -> &str {
    let s = s.trim();
    match s.strip_prefix(['v', 'V']) {
        Some(rest) if rest.starts_with(|c: char| c.is_ascii_digit()) => rest,
        _ => s,
    }
}

/// Split into (core dot parts, prerelease dot parts). Build metadata
/// (`+...`) is ignored, as in semver.
fn split_version(s: &str) -> (Vec<&str>, Option<Vec<&str>>) {
    let s = strip_v(s);
    let s = s.split('+').next().unwrap_or("");
    match s.split_once('-') {
        Some((core, pre)) => (core.split('.').collect(), Some(pre.split('.').collect())),
        None => (s.split('.').collect(), None),
    }
}

fn is_numeric(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Numeric compare without overflow: longer (sans leading zeros) wins.
fn cmp_numeric(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Semver-ish comparison: `v` prefix ignored, dot parts compared
/// numerically (`1.10` > `1.9`), missing parts count as 0
/// (`1.2` == `1.2.0`), and a prerelease sorts before its release
/// (`2.0.0-rc.1` < `2.0.0`, `1.0.0-alpha` < `1.0.0-alpha.1` <
/// `1.0.0-beta` < `1.0.0`). Non-numeric core parts fall back to
/// lexical order so odd registry versions still sort deterministically.
pub fn version_cmp(a: &str, b: &str) -> Ordering {
    let (core_a, pre_a) = split_version(a);
    let (core_b, pre_b) = split_version(b);
    for i in 0..core_a.len().max(core_b.len()) {
        let (pa, pb) = (
            core_a.get(i).copied().unwrap_or("0"),
            core_b.get(i).copied().unwrap_or("0"),
        );
        let ord = if (pa.is_empty() || is_numeric(pa)) && (pb.is_empty() || is_numeric(pb)) {
            cmp_numeric(pa, pb)
        } else {
            pa.cmp(pb)
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    match (pre_a, pre_b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater, // release > prerelease
        (Some(_), None) => Ordering::Less,
        (Some(pre_a), Some(pre_b)) => {
            for i in 0..pre_a.len().min(pre_b.len()) {
                let (pa, pb) = (pre_a[i], pre_b[i]);
                let ord = match (is_numeric(pa), is_numeric(pb)) {
                    (true, true) => cmp_numeric(pa, pb),
                    // Semver: numeric identifiers sort before alphanumeric.
                    (true, false) => Ordering::Less,
                    (false, true) => Ordering::Greater,
                    (false, false) => pa.cmp(pb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            // Equal so far: the shorter prerelease is the earlier one.
            pre_a.len().cmp(&pre_b.len())
        }
    }
}

/// Is `latest` strictly newer than `current`?
pub fn is_newer(latest: &str, current: &str) -> bool {
    version_cmp(latest, current) == Ordering::Greater
}

// ---------- core update check (GitHub releases) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreUpdate {
    /// Latest release version, `v` prefix stripped (e.g. `0.12.0`).
    pub latest: String,
    /// Release page to send the human to. This is the GitHub release
    /// page, not a direct binary download: no asset is promised here.
    pub url: String,
    /// Release-notes page (the same GitHub release page as `url`).
    pub notes_url: String,
}

fn valid_version_tag(v: &str) -> bool {
    let core = v.split(['-', '+']).next().unwrap_or("");
    !v.is_empty()
        && v.len() <= 64
        && v.starts_with(|c: char| c.is_ascii_digit())
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
        && !core.is_empty()
        && !core.starts_with('.')
        && !core.ends_with('.')
        && !core.contains("..")
        && core.split('.').all(is_numeric)
}

/// Parse a GitHub "latest release" API response (`tag_name` +
/// `html_url`). Drafts, missing/malformed tags and non-HTTPS URLs
/// return `None` rather than a half-trusted update prompt.
pub fn parse_github_release(json: &str) -> Option<CoreUpdate> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    if v.get("draft").and_then(|d| d.as_bool()) == Some(true) {
        return None;
    }
    let latest = strip_v(v.get("tag_name")?.as_str()?);
    if !valid_version_tag(latest) {
        return None;
    }
    let url = v.get("html_url")?.as_str()?.trim();
    if url.len() > 2000
        || !url.starts_with("https://")
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '<' | '>'))
    {
        return None;
    }
    Some(CoreUpdate {
        latest: latest.to_string(),
        url: url.to_string(),
        notes_url: url.to_string(),
    })
}

/// Ask GitHub for the latest RustyWP release. `Ok(Some(_))` only when
/// it is newer than [`CURRENT`]; `Ok(None)` when this build is current
/// (or ahead). Network/HTTP/parse failures are `Err` with a human
/// message — a failed check must never read as "up to date".
pub fn check_core() -> Result<Option<CoreUpdate>, String> {
    let (status, body) = fetch_latest_release()?;
    match status {
        200 => {
            let text = String::from_utf8(body).map_err(|e| plain(
                format!("GitHub release response was not valid UTF-8: {e}"),
                COULD_NOT_CHECK))?;
            let update = parse_github_release(&text).ok_or_else(|| plain(
                "GitHub release response was not recognised",
                COULD_NOT_CHECK))?;
            Ok(is_newer(&update.latest, CURRENT).then_some(update))
        }
        _ => Err(core_status_error(status)),
    }
}

/// What a non-200 answer from GitHub means, in plain words. The status
/// code itself goes to the log, not the admin.
fn core_status_error(status: u16) -> String {
    plain(format!("GitHub answered HTTP {status} for the update check"),
        match status {
            404 => "RustyWP could not find its release list on GitHub. \
                    There may be no release yet, or it may have moved; \
                    this does not mean your site is up to date.",
            403 | 429 => "GitHub is asking RustyWP to slow down its \
                          update checks. Wait a little and try again; \
                          this does not mean your site is up to date.",
            300..=399 => COULD_NOT_CHECK,
            500..=599 => "GitHub ran into a problem of its own, so \
                          RustyWP could not check for updates. Try \
                          again later; this does not mean your site \
                          is up to date.",
            _ => COULD_NOT_CHECK,
        })
}

/// Honest manual-update path. RustyWP has no in-place self-update:
/// checking never downloads or replaces the running binary.
pub fn self_update_instructions() -> String {
    format!(
        "RustyWP {CURRENT} does not update itself in place yet — there is no \
         one-click self-update, and checking for updates downloads and \
         replaces nothing.\n\n\
         To update manually:\n\
         1. Back up first: rustywp backup export <file> \
         (the zip contains secrets, so keep it private), and note your \
         current version ({CURRENT}) so you can roll back.\n\
         2. Read the release notes and get the new version from {RELEASES_URL}.\n\
         3. Stop the running RustyWP process, replace the old binary with \
         the new one (keep the old binary aside), and start it again with \
         the same database, files and settings.\n\
         4. Open the site and Admin and check everything works. If it does \
         not, stop it and put the old binary back; restore the backup only \
         if the data itself changed."
    )
}

// ---------- registry update comparison ----------

/// Which installed packages have a newer registry version?
/// `installed` is `(kind, slug, version)` — kind is `"plugin"` or
/// `"theme"`, matching [`crate::registry::Entry`] identity, since a
/// plugin and a theme may share a slug. Returns
/// `(slug, installed_version, latest_version)` rows in installed
/// order, duplicates removed.
pub fn registry_updates(
    entries: &[crate::registry::Entry],
    installed: &[(String, String, String)],
) -> Vec<(String, String, String)> {
    let mut out: Vec<(String, String, String)> = Vec::new();
    for (kind, slug, version) in installed {
        let Some(entry) = entries.iter().find(|e| &e.kind == kind && &e.slug == slug) else {
            continue;
        };
        if is_newer(&entry.version, version) {
            let row = (slug.clone(), version.clone(), entry.version.clone());
            if !out.contains(&row) {
                out.push(row);
            }
        }
    }
    out
}

// ---------- fixed-host HTTPS GET (api.github.com only) ----------

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.octets()[0] == 0
                || v4.octets()[0] >= 240
                || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
                || (v4.octets()[0] == 198 && (18..20).contains(&v4.octets()[1])))
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| !is_public_ip(IpAddr::V4(v4))))
        }
    }
}

fn resolve_checked() -> Result<SocketAddr, String> {
    let addrs: Vec<SocketAddr> = (GITHUB_HOST, 443)
        .to_socket_addrs()
        .map_err(|e| plain(format!("DNS lookup failed for {GITHUB_HOST}: {e}"),
                           COULD_NOT_CHECK))?
        .collect();
    if addrs.is_empty() {
        return Err(plain(
            format!("DNS lookup returned nothing for {GITHUB_HOST}"),
            COULD_NOT_CHECK));
    }
    // Every answer must be public: a mixed answer is a rebinding trick.
    if addrs.iter().any(|a| !is_public_ip(a.ip())) {
        return Err(plain(
            format!("{GITHUB_HOST} resolves to a private/loopback address; refused"),
            COULD_NOT_CHECK));
    }
    Ok(addrs[0])
}

#[allow(deprecated)] // ring provider, same as the registry fetcher
fn fetch_latest_release() -> Result<(u16, Vec<u8>), String> {
    let addr = resolve_checked()?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(|e| plain(format!("could not connect to {GITHUB_HOST}: {e}"),
                           COULD_NOT_CHECK))?;
    tcp.set_read_timeout(Some(Duration::from_secs(15))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(10))).ok();
    // GitHub's API requires a User-Agent; no token is sent (public data).
    let request = format!(
        "GET {GITHUB_PATH} HTTP/1.1\r\nHost: {GITHUB_HOST}\r\n\
         User-Agent: RustyWP/{CURRENT}\r\n\
         Accept: application/vnd.github+json\r\n\
         X-GitHub-Api-Version: 2022-11-28\r\nConnection: close\r\n\r\n"
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| plain(format!("TLS setup failed: {e}"), COULD_NOT_CHECK))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let server_name = rustls::pki_types::ServerName::try_from(GITHUB_HOST.to_string())
        .map_err(|e| plain(format!("invalid TLS server name: {e}"),
                           COULD_NOT_CHECK))?;
    let conn = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
        .map_err(|e| plain(format!("TLS setup failed: {e}"), COULD_NOT_CHECK))?;
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    stream
        .write_all(request.as_bytes())
        .map_err(|e| plain(format!("update check request failed: {e}"),
                           COULD_NOT_CHECK))?;
    let raw = read_capped(&mut stream)?;
    parse_response(&raw)
}

/// Read until EOF (Connection: close), never buffering unboundedly.
fn read_capped(stream: &mut impl Read) -> Result<Vec<u8>, String> {
    let limit = MAX_RELEASE_BYTES + 64 * 1024 + MAX_RELEASE_BYTES / 8;
    let mut raw = Vec::new();
    stream
        .by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| plain(format!("update check download failed: {e}"),
                           COULD_NOT_CHECK))?;
    if raw.len() > limit {
        return Err(plain("GitHub release response is unexpectedly large", COULD_NOT_CHECK));
    }
    Ok(raw)
}

fn parse_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| plain("GitHub sent an invalid response",
                                  COULD_NOT_CHECK))?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| plain("GitHub sent an invalid response",
                                  COULD_NOT_CHECK))?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    let mut body = raw[split + 4..].to_vec();
    if headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    }) {
        body = decode_chunked(&body)?;
    } else if let Some(len) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
    {
        if len > MAX_RELEASE_BYTES {
            return Err(plain("GitHub release response is unexpectedly large", COULD_NOT_CHECK));
        }
        body.truncate(len);
    }
    if body.len() > MAX_RELEASE_BYTES {
        return Err(plain("GitHub release response is unexpectedly large", COULD_NOT_CHECK));
    }
    Ok((status, body))
}

fn decode_chunked(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = data;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| plain("invalid chunked response",
                                  COULD_NOT_CHECK))?;
        let size_text = String::from_utf8_lossy(&rest[..line_end]).to_string();
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| plain("invalid chunk size", COULD_NOT_CHECK))?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            break;
        }
        if rest.len() < size + 2 {
            return Err(plain("truncated chunked response", COULD_NOT_CHECK));
        }
        out.extend_from_slice(&rest[..size]);
        if out.len() > MAX_RELEASE_BYTES {
            return Err(plain("GitHub release response is unexpectedly large", COULD_NOT_CHECK));
        }
        rest = &rest[size + 2..]; // chunk + CRLF
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare_numeric_and_v_prefix() {
        assert_eq!(version_cmp("1.2.3", "1.2.3"), Ordering::Equal);
        assert_eq!(version_cmp("v1.2.3", "1.2.3"), Ordering::Equal);
        assert_eq!(version_cmp("V2", "2.0.0"), Ordering::Equal);
        assert_eq!(version_cmp("1.2", "1.2.0"), Ordering::Equal);
        assert_eq!(version_cmp("1.10.0", "1.9.9"), Ordering::Greater);
        assert_eq!(version_cmp("1.9.9", "1.10.0"), Ordering::Less);
        assert_eq!(version_cmp("2.0", "1.999.999"), Ordering::Greater);
        assert_eq!(version_cmp("0.11.0", "0.11.1"), Ordering::Less);
        assert_eq!(version_cmp("1.0.0+build5", "1.0.0"), Ordering::Equal);
        assert_eq!(version_cmp(" 1.01 ", "1.1"), Ordering::Equal);
        // Huge numeric parts must not overflow.
        assert_eq!(
            version_cmp("1.99999999999999999999", "1.2"),
            Ordering::Greater
        );
    }

    #[test]
    fn version_compare_prerelease_before_release() {
        // Semver ordering chain.
        let chain = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ];
        for pair in chain.windows(2) {
            assert_eq!(
                version_cmp(pair[0], pair[1]),
                Ordering::Less,
                "{} < {}",
                pair[0],
                pair[1]
            );
            assert_eq!(version_cmp(pair[1], pair[0]), Ordering::Greater);
        }
        assert_eq!(version_cmp("2.0.0-rc.1", "2.0.0"), Ordering::Less);
        // A prerelease of a higher core still beats a lower release.
        assert_eq!(version_cmp("1.0.1-alpha", "1.0.0"), Ordering::Greater);
    }

    #[test]
    fn is_newer_only_strictly() {
        assert!(is_newer("v0.12.0", "0.11.0"));
        assert!(!is_newer("0.11.0", "0.11.0"));
        assert!(!is_newer("0.10.9", "0.11.0"));
        assert!(!is_newer("0.11.0-rc.1", "0.11.0"));
        assert!(is_newer("0.11.0", "0.11.0-rc.1"));
    }

    #[test]
    fn parse_release_ok() {
        let json = r#"{"tag_name":"v0.12.0","name":"RustyWP 0.12.0",
            "html_url":"https://github.com/rustywp/rustywp/releases/tag/v0.12.0",
            "draft":false,"prerelease":false,"body":"notes"}"#;
        let update = parse_github_release(json).unwrap();
        assert_eq!(update.latest, "0.12.0");
        assert_eq!(
            update.url,
            "https://github.com/rustywp/rustywp/releases/tag/v0.12.0"
        );
        assert_eq!(update.notes_url, update.url);
        // Bare version tags work too.
        let bare = r#"{"tag_name":"1.0.0-rc.1","html_url":"https://github.com/x/y"}"#;
        assert_eq!(parse_github_release(bare).unwrap().latest, "1.0.0-rc.1");
    }

    #[test]
    fn parse_release_rejects_junk() {
        for json in [
            "not json",
            "{}",
            r#"{"tag_name":"v1.0.0"}"#,                 // no url
            r#"{"html_url":"https://github.com/x/y"}"#, // no tag
            r#"{"tag_name":"","html_url":"https://github.com/x/y"}"#, // empty tag
            r#"{"tag_name":"nightly","html_url":"https://github.com/x/y"}"#,
            r#"{"tag_name":"v1..2","html_url":"https://github.com/x/y"}"#,
            r#"{"tag_name":"v1.0.0","html_url":"javascript:alert(1)"}"#,
            r#"{"tag_name":"v1.0.0","html_url":"http://github.com/x/y"}"#,
            r#"{"tag_name":"v1.0.0","html_url":"https://github.com/x y"}"#,
            r#"{"tag_name":"v1.0.0","html_url":"https://github.com/x/y","draft":true}"#,
            r#"{"tag_name":123,"html_url":"https://github.com/x/y"}"#,
        ] {
            assert!(parse_github_release(json).is_none(), "rejected: {json}");
        }
    }

    fn entry(kind: &str, slug: &str, version: &str) -> crate::registry::Entry {
        crate::registry::Entry {
            name: slug.to_string(),
            slug: slug.to_string(),
            kind: kind.to_string(),
            version: version.to_string(),
            description: String::new(),
            author: String::new(),
            download_url: "https://example.com/pkg.zip".to_string(),
            sha256: "0".repeat(64),
            permissions: Vec::new(),
            signature: None,
            example: false,
        }
    }

    #[test]
    fn registry_updates_matches_kind_and_slug() {
        let entries = vec![
            entry("plugin", "seo", "1.10.0"),
            entry("theme", "seo", "2.0.0"), // same slug, different kind
            entry("plugin", "forms", "1.0.0"),
        ];
        let installed = vec![
            ("plugin".into(), "seo".into(), "1.9.0".into()),
            ("theme".into(), "seo".into(), "2.0.0".into()), // current
            ("plugin".into(), "forms".into(), "1.1.0".into()), // ahead
            ("plugin".into(), "gone".into(), "0.1.0".into()), // not in registry
            ("plugin".into(), "seo".into(), "1.9.0".into()), // duplicate row
        ];
        assert_eq!(
            registry_updates(&entries, &installed),
            vec![("seo".to_string(), "1.9.0".to_string(), "1.10.0".to_string())]
        );
        assert!(registry_updates(&[], &installed).is_empty());
        assert!(registry_updates(&entries, &[]).is_empty());
    }

    #[test]
    fn self_update_instructions_are_honest() {
        let text = self_update_instructions();
        assert!(text.contains(CURRENT));
        assert!(text.contains("does not update itself"));
        assert!(text.contains("backup"));
        assert!(text.contains(RELEASES_URL));
    }
    #[test]
    fn update_errors_are_plain_and_never_read_as_up_to_date() {
        // Developer jargon / status codes belong in the log, not admin.
        const JARGON: &[&str] = &[
            "ssrf", "private", "loopback", "dns", "tls", "http", "chunked",
            "utf-8", "404", "403", "429", "500", "refused", "rate-limit",
        ];
        for status in [301, 400, 401, 403, 404, 429, 500, 503] {
            let msg = core_status_error(status);
            let lower = msg.to_ascii_lowercase();
            for word in JARGON {
                assert!(!lower.contains(word),
                        "jargon {word:?} for status {status}: {msg}");
            }
            // A failed check must never sound like "you are current".
            assert!(msg.contains("does not mean your site is up to date")
                    || msg.contains("could not check"),
                    "status {status} must not read as up to date: {msg}");
        }
        assert!(core_status_error(429).contains("slow down"));
        assert!(core_status_error(404).contains("release list"));
        // Malformed answers get the same plain treatment.
        for msg in [
            parse_response(b"garbage").unwrap_err(),
            decode_chunked(b"zz").unwrap_err(),
        ] {
            assert_eq!(msg, COULD_NOT_CHECK);
        }
    }

}
