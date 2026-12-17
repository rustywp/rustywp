//! SMTP mailer (plain-text, single recipient) + `plugin_outbox` drain.
//!
//! Hand-rolled SMTP client over `TcpStream` + rustls (already a core
//! dependency), so no new crate is needed. Supports STARTTLS and implicit
//! TLS with webpki-roots certificate verification, AUTH LOGIN (preferred)
//! and AUTH PLAIN, header-injection guards, RFC 2047 encoded-word subjects,
//! quoted-printable bodies and dot-stuffing.
//!
//! Configuration is layered (chunk 13): the `settings` table keys
//! `smtp_host` / `smtp_port` / `smtp_user` / `smtp_pass` / `smtp_from` /
//! `smtp_tls` (set from Admin → Settings) form the base, and each
//! `RUSTYWP_SMTP_*` environment variable overrides the matching setting
//! when set to a non-empty value (empty/whitespace env values are ignored
//! and fall through to the setting; the password is the exception — it is
//! taken verbatim, so only a fully empty env password falls through).
//! Resolve with [`smtp_config`]; [`smtp_source`] reports where the winning
//! values came from. The fields:
//! - host (required) — hostname or IP of the SMTP server.
//! - port — defaults: 587 (STARTTLS), 465 (implicit), 25 (off).
//! - user / pass — both or neither (after layering).
//! - from — bare address or `Name <addr>`; falls back to the user when
//!   that is itself an email address.
//! - tls — `off` | `starttls` | `implicit`. When unset: implicit on
//!   port 465, STARTTLS otherwise (including port 25 — set `off`
//!   explicitly for a plaintext local relay).
//!
//! `smtp_pass` is stored as-is (plaintext) in the settings table — there
//! is no encryption at rest for it, so protect the database file like a
//! credential, never render the stored value back into a page, and prefer
//! `RUSTYWP_SMTP_PASS` from the environment / a secrets manager where
//! available. `Debug` for [`SmtpConfig`] redacts it.
//!
//! Limits (deliberate, KISS): plain text only — no HTML, attachments, Cc/Bcc
//! or multiple recipients; ASCII email addresses only (no SMTPUTF8 / quoted
//! local parts / IP-literal domains); subject ≤ 500 chars, body ≤ 256 KiB;
//! self-signed server certificates are rejected; credentials are never sent
//! over a plaintext connection except to a loopback host; `drain` opens one
//! connection per message and marks failures terminally `failed` (no retry
//! queue — a human or a later chunk decides what happens to those rows).

use rusqlite::{params, Connection};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SUBJECT_CHARS: usize = 500;
const MAX_BODY_BYTES: usize = 256 * 1024;
const DRAIN_LIMIT: i64 = 50;

/// How the SMTP connection is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsMode {
    /// Plaintext. Credentials are refused unless the host is loopback.
    Off,
    /// Plaintext connect, then upgrade via the STARTTLS extension (required:
    /// if the server does not advertise it, sending fails rather than
    /// silently downgrading).
    StartTls,
    /// TLS from the first byte (usually port 465).
    Implicit,
}

/// SMTP server configuration. Build with [`smtp_config`] (settings +
/// env), [`SmtpConfig::from_env`] (env only), or by hand in tests.
/// `Debug` redacts the password.
#[derive(Clone, PartialEq, Eq)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub pass: Option<String>,
    /// Bare envelope/header From address (display name is stripped).
    pub from: String,
    pub tls: TlsMode,
}

impl std::fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("pass", &self.pass.as_ref().map(|_| "***"))
            .field("from", &self.from)
            .field("tls", &self.tls)
            .finish()
    }
}

/// Short alias for [`SmtpConfig`] (the resolved-config type).
pub type Config = SmtpConfig;

impl SmtpConfig {
    /// Read config from `RUSTYWP_SMTP_*` environment variables only,
    /// ignoring the settings table. Prefer [`smtp_config`] (layered);
    /// this remains for env-only checks and tests.
    /// `None` when unconfigured or misconfigured (missing host/From,
    /// user without password, unparseable port/TLS mode, …) — callers treat
    /// that as "mail not set up" and keep messages queued.
    pub fn from_env() -> Option<Self> {
        parse_config(|key| std::env::var(key).ok())
    }
}

/// The `RUSTYWP_SMTP_*` keys, in field order.
const SMTP_ENV_KEYS: [&str; 6] = [
    "RUSTYWP_SMTP_HOST",
    "RUSTYWP_SMTP_PORT",
    "RUSTYWP_SMTP_USER",
    "RUSTYWP_SMTP_PASS",
    "RUSTYWP_SMTP_FROM",
    "RUSTYWP_SMTP_TLS",
];

/// Settings-table key matching an env key (`RUSTYWP_SMTP_HOST` → `smtp_host`).
fn setting_key_for_env(env_key: &str) -> &'static str {
    match env_key {
        "RUSTYWP_SMTP_HOST" => "smtp_host",
        "RUSTYWP_SMTP_PORT" => "smtp_port",
        "RUSTYWP_SMTP_USER" => "smtp_user",
        "RUSTYWP_SMTP_PASS" => "smtp_pass",
        "RUSTYWP_SMTP_FROM" => "smtp_from",
        _ => "smtp_tls",
    }
}

/// An env value counts as set when non-empty; whitespace-only counts as
/// unset for every field except the password, where spaces may be
/// significant and only a fully empty value is unset.
fn env_value_counts(env_key: &str, value: &str) -> bool {
    if env_key == "RUSTYWP_SMTP_PASS" {
        !value.is_empty()
    } else {
        !value.trim().is_empty()
    }
}

/// Layered resolution, factored over two lookups so tests need no real
/// environment or database. Each env value that counts (see
/// [`env_value_counts`]) overrides the matching setting; the merged
/// values then go through the same validation as env-only config, so a
/// bad host/port/From/TLS value from either layer — or a user without a
/// password after layering — yields `None` rather than silently falling
/// back to the other layer.
fn resolve_config<E, S>(env: E, setting: S) -> (Option<SmtpConfig>, &'static str)
where
    E: Fn(&str) -> Option<String>,
    S: Fn(&str) -> Option<String>,
{
    let env_overrides = SMTP_ENV_KEYS
        .iter()
        .any(|key| env(key).is_some_and(|v| env_value_counts(key, &v)));
    let cfg = parse_config(|key| {
        env(key)
            .filter(|v| env_value_counts(key, v))
            .or_else(|| setting(setting_key_for_env(key)))
    });
    let source = match &cfg {
        None => "not configured",
        Some(_) if env_overrides => "environment",
        Some(_) => "settings",
    };
    (cfg, source)
}

/// Resolve the effective SMTP config: `smtp_*` rows from the settings
/// table, overridden per-field by any set `RUSTYWP_SMTP_*` env vars.
/// `None` when the merged result is missing/invalid (no host, bad
/// port/From/TLS, user without password, …) — mail stays queued.
/// `smtp_pass` is read as-is from the settings table (plaintext at rest;
/// see the module docs).
pub fn smtp_config(c: &Connection) -> Option<Config> {
    resolve_config(
        |key| std::env::var(key).ok(),
        |key| crate::db::get_setting(c, key),
    )
    .0
}

/// Where the effective SMTP config comes from, for the admin UI:
/// `"environment"` when a valid config has at least one field overridden
/// by a `RUSTYWP_SMTP_*` env var (remaining fields may still come from
/// settings — editing those in admin still works, editing an overridden
/// field does not take effect until the env var is removed),
/// `"settings"` when a valid config comes purely from the settings
/// table, and `"not configured"` when there is no valid config at all
/// (nothing set, or set-but-invalid in either layer).
pub fn smtp_source(c: &Connection) -> &'static str {
    resolve_config(
        |key| std::env::var(key).ok(),
        |key| crate::db::get_setting(c, key),
    )
    .1
}

/// True when a valid SMTP config resolves from settings and/or env.
pub fn smtp_configured(c: &Connection) -> bool {
    smtp_config(c).is_some()
}

/// True when SMTP is configured via the environment alone. Kept for
/// callers without a DB connection; prefer [`smtp_configured`] so
/// settings-table config counts too.
#[allow(dead_code)]
pub fn configured() -> bool {
    SmtpConfig::from_env().is_some()
}

/// Parse config from a key lookup (factored out so tests can pass a map).
fn parse_config<F: Fn(&str) -> Option<String>>(get: F) -> Option<SmtpConfig> {
    let trimmed = |key: &str| {
        get(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };

    let host = trimmed("RUSTYWP_SMTP_HOST")?;
    let host = validate_host(&host)?;

    let user = trimmed("RUSTYWP_SMTP_USER");
    // Password is taken verbatim (spaces may be significant); only a fully
    // empty value counts as unset.
    let pass = get("RUSTYWP_SMTP_PASS").filter(|v| !v.is_empty());
    if user.is_some() != pass.is_some() {
        return None; // half a credential is a misconfiguration
    }

    let from_raw = trimmed("RUSTYWP_SMTP_FROM").or_else(|| user.clone())?;
    let from = parse_mailbox(&from_raw)?;

    let port: Option<u16> = match trimmed("RUSTYWP_SMTP_PORT") {
        Some(p) => Some(p.parse::<u16>().ok().filter(|&n| n != 0)?),
        None => None,
    };

    let tls = match trimmed("RUSTYWP_SMTP_TLS")
        .map(|v| v.to_ascii_lowercase())
        .as_deref()
    {
        Some("off") | Some("none") => TlsMode::Off,
        Some("starttls") | Some("start-tls") => TlsMode::StartTls,
        Some("implicit") | Some("ssl") | Some("tls") => TlsMode::Implicit,
        Some(_) => return None,
        None => match port {
            Some(465) => TlsMode::Implicit,
            _ => TlsMode::StartTls,
        },
    };

    let port = port.unwrap_or(match tls {
        TlsMode::Implicit => 465,
        TlsMode::StartTls => 587,
        TlsMode::Off => 25,
    });

    Some(SmtpConfig {
        host,
        port,
        user,
        pass,
        from,
        tls,
    })
}

/// Validate an SMTP hostname/IP from config; strips `[...]` around IPv6.
/// Returns the bare host used for DNS, TLS SNI and certificate checks.
fn validate_host(host: &str) -> Option<String> {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if bare.is_empty()
        || bare.len() > 253
        || bare.starts_with(['.', '-'])
        || bare.ends_with(['.', '-'])
        || !bare
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return None;
    }
    Some(bare.to_string())
}

/// Extract the bare address from `addr` or `Display Name <addr>`.
fn parse_mailbox(raw: &str) -> Option<String> {
    if raw.chars().any(|c| c.is_control()) {
        return None;
    }
    let addr = match (raw.rfind('<'), raw.rfind('>')) {
        (Some(open), Some(close)) if close == raw.len() - 1 && open < close => {
            raw[open + 1..close].trim()
        }
        (None, None) => raw.trim(),
        _ => return None,
    };
    valid_email(addr).then(|| addr.to_string())
}

/// Conservative email validation: ASCII only, one `@`, dotted domain with an
/// alphabetic TLD of ≥2 chars, no quoted local parts or IP-literal domains.
/// Rejects whitespace and control characters, so a passing address is always
/// safe to place in a header or SMTP envelope.
pub fn valid_email(s: &str) -> bool {
    if s.len() < 6 || s.len() > 254 || s.trim() != s || !s.is_ascii() {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    if domain.contains('@') || local.is_empty() || local.len() > 64 {
        return false;
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    let local_ok = local.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '!' | '#'
                    | '$'
                    | '%'
                    | '&'
                    | '\''
                    | '*'
                    | '+'
                    | '-'
                    | '/'
                    | '='
                    | '?'
                    | '^'
                    | '_'
                    | '`'
                    | '{'
                    | '|'
                    | '}'
                    | '~'
                    | '.'
            )
    });
    if !local_ok {
        return false;
    }
    if domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    let mut labels = domain.split('.').peekable();
    while let Some(label) = labels.next() {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return false;
        }
        if labels.peek().is_none() {
            // TLD: alphabetic, at least 2 chars.
            if label.len() < 2 || !label.chars().all(|c| c.is_ascii_alphabetic()) {
                return false;
            }
        }
    }
    true
}

/// Shared input guards for `send` and `queue`. This is the header-injection
/// boundary: recipient must be a valid address, subject must contain no
/// control characters (CR/LF included), body must fit and contain no NUL.
fn validate_message(to: &str, subject: &str, body: &str) -> Result<(), String> {
    if !valid_email(to) {
        return Err("invalid recipient email address".to_string());
    }
    let subject = subject.trim();
    if subject.is_empty() {
        return Err("email subject must not be empty".to_string());
    }
    if subject.chars().count() > MAX_SUBJECT_CHARS {
        return Err(format!(
            "email subject is too long (max {MAX_SUBJECT_CHARS} characters)"
        ));
    }
    if subject.chars().any(|c| c.is_control()) {
        return Err("email subject contains control characters".to_string());
    }
    if body.len() > MAX_BODY_BYTES {
        return Err(format!(
            "email body is too large (max {} KB)",
            MAX_BODY_BYTES / 1024
        ));
    }
    if body.contains('\0') {
        return Err("email body contains NUL bytes".to_string());
    }
    Ok(())
}

/// Queue a message in `plugin_outbox` for a later [`drain`].
/// `source` is stored as `plugin_slug` (a plugin slug, or e.g. `"core"`).
/// Returns the outbox row id.
pub fn queue(
    c: &Connection,
    source: &str,
    to: &str,
    subject: &str,
    body: &str,
) -> Result<i64, String> {
    if source.is_empty()
        || source.len() > 64
        || !source
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
    {
        return Err("invalid mail source".to_string());
    }
    validate_message(to, subject, body)?;
    c.execute(
        "INSERT INTO plugin_outbox(plugin_slug,to_addr,subject,body)
         VALUES(?1,?2,?3,?4)",
        params![source, to, subject.trim(), body],
    )
    .map_err(|e| format!("could not queue email: {e}"))?;
    Ok(c.last_insert_rowid())
}

/// Outcome of one [`drain`] pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DrainReport {
    pub sent: usize,
    pub failed: usize,
    /// Rows still `queued` after the pass.
    pub pending: usize,
    /// False when SMTP is not configured — nothing was attempted and rows
    /// stay queued for whenever it is.
    pub configured: bool,
}

/// Send up to 50 queued `plugin_outbox` rows (oldest first), marking each
/// `sent` (+ `sent_at`, cleared `error`) or `failed` (+ `error`).
///
/// Does network I/O (5 s connect / 10 s read-write timeouts per message)
/// while borrowing `c` — call it on a pooled connection of its own, not
/// while holding a lock other request handlers need.
pub fn drain(c: &Connection) -> DrainReport {
    drain_with(c, smtp_config(c).as_ref())
}

fn drain_with(c: &Connection, cfg: Option<&SmtpConfig>) -> DrainReport {
    let pending = |c: &Connection| -> usize {
        c.query_row(
            "SELECT COUNT(*) FROM plugin_outbox WHERE status='queued'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n.max(0) as usize)
        .unwrap_or(0)
    };

    let Some(cfg) = cfg else {
        return DrainReport {
            sent: 0,
            failed: 0,
            pending: pending(c),
            configured: false,
        };
    };

    let rows: Vec<(i64, String, String, String)> = {
        let Ok(mut stmt) = c.prepare(
            "SELECT id,to_addr,subject,body FROM plugin_outbox
             WHERE status='queued' ORDER BY id LIMIT ?1",
        ) else {
            return DrainReport {
                configured: true,
                ..Default::default()
            };
        };
        let Ok(mapped) = stmt.query_map(params![DRAIN_LIMIT], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        }) else {
            return DrainReport {
                configured: true,
                ..Default::default()
            };
        };
        mapped.filter_map(|r| r.ok()).collect()
    };

    let mut report = DrainReport {
        configured: true,
        ..Default::default()
    };
    for (id, to, subject, body) in rows {
        match send(cfg, &to, &subject, &body) {
            Ok(()) => {
                // If this update fails the mail still went out; the row
                // stays queued and `pending` will show it (a re-send is
                // possible, which beats silently losing the message).
                let _ = c.execute(
                    "UPDATE plugin_outbox
                     SET status='sent', sent_at=datetime('now'), error=''
                     WHERE id=?1 AND status='queued'",
                    params![id],
                );
                report.sent += 1;
            }
            Err(e) => {
                let error: String = e.chars().take(500).collect();
                let _ = c.execute(
                    "UPDATE plugin_outbox SET status='failed', error=?2
                     WHERE id=?1 AND status='queued'",
                    params![id, error],
                );
                report.failed += 1;
            }
        }
    }
    report.pending = pending(c);
    report
}

/// Send one plain-text message now. Errors are human-readable and never
/// contain the password.
pub fn send(cfg: &SmtpConfig, to: &str, subject: &str, body: &str) -> Result<(), String> {
    if !valid_email(&cfg.from) {
        return Err("invalid From address in SMTP configuration".to_string());
    }
    if validate_host(&cfg.host).as_deref() != Some(cfg.host.as_str()) || cfg.port == 0 {
        return Err("invalid SMTP host or port in configuration".to_string());
    }
    if cfg.user.is_some() != cfg.pass.is_some() {
        return Err("SMTP user and password must be set together".to_string());
    }
    if cfg.tls == TlsMode::Off && cfg.user.is_some() && !is_loopback_host(&cfg.host) {
        return Err(
            "refusing to send SMTP credentials over an unencrypted connection \
             (set the smtp_tls setting / RUSTYWP_SMTP_TLS to starttls or implicit)"
                .to_string(),
        );
    }
    validate_message(to, subject, body)?;

    let payload = build_message(
        cfg,
        to,
        subject,
        body,
        &rfc5322_date_now(),
        &message_id(&cfg.from),
    )?;

    let (mut stream, extensions) = connect_session(cfg)?;
    let result = deliver(&mut *stream, cfg, &extensions, to, &payload);
    // Polite close: read the 221 so we don't RST the server mid-reply.
    if write_command(&mut *stream, "QUIT").is_ok() {
        let _ = read_response(&mut *stream);
    }
    result
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.to_ascii_lowercase().ends_with(".localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// Connect, handle TLS mode, read the greeting and EHLO.
/// Returns the ready stream plus the server's advertised extensions
/// (post-TLS extensions when STARTTLS was used, per RFC 3207).
fn connect_session(cfg: &SmtpConfig) -> Result<(Box<dyn ReadWrite>, Extensions), String> {
    let authority = if cfg.host.contains(':') {
        format!("[{}]:{}", cfg.host, cfg.port)
    } else {
        format!("{}:{}", cfg.host, cfg.port)
    };
    let addrs: Vec<_> = authority
        .to_socket_addrs()
        .map_err(|_| format!("could not resolve SMTP host {}", cfg.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("could not resolve SMTP host {}", cfg.host));
    }
    let mut last_err = String::new();
    let mut tcp = None;
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                tcp = Some(stream);
                break;
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        format!(
            "could not connect to SMTP server {}:{} ({last_err})",
            cfg.host, cfg.port
        )
    })?;
    tcp.set_read_timeout(Some(IO_TIMEOUT)).ok();
    tcp.set_write_timeout(Some(IO_TIMEOUT)).ok();
    tcp.set_nodelay(true).ok();

    let ehlo_name = cfg
        .from
        .rsplit('@')
        .next()
        .filter(|d| !d.is_empty())
        .unwrap_or("localhost");

    let (stream, extensions): (Box<dyn ReadWrite>, Extensions) = match cfg.tls {
        TlsMode::Implicit => {
            let mut stream = Box::new(tls_wrap(tcp, &cfg.host)?);
            expect(&mut *stream, &[220], "greeting", true)?;
            let extensions = ehlo(&mut *stream, ehlo_name)?;
            (stream, extensions)
        }
        TlsMode::StartTls => {
            let mut tcp = tcp;
            expect(&mut tcp, &[220], "greeting", true)?;
            let before = ehlo(&mut tcp, ehlo_name)?;
            if !before.starttls {
                return Err("SMTP server does not advertise STARTTLS; refusing to \
                     continue unencrypted (set the smtp_tls setting / \
                     RUSTYWP_SMTP_TLS to off only for a trusted plaintext relay)"
                    .to_string());
            }
            write_command(&mut tcp, "STARTTLS")?;
            expect(&mut tcp, &[220], "STARTTLS", true)?;
            let mut stream = Box::new(tls_wrap(tcp, &cfg.host)?);
            let extensions = ehlo(&mut *stream, ehlo_name)?;
            (stream, extensions)
        }
        TlsMode::Off => {
            let mut stream: Box<dyn ReadWrite> = Box::new(tcp);
            expect(&mut *stream, &[220], "greeting", true)?;
            let extensions = ehlo(&mut *stream, ehlo_name)?;
            (stream, extensions)
        }
    };
    Ok((stream, extensions))
}

#[allow(deprecated)] // ring provider, same as registry.rs
fn tls_wrap(
    tcp: TcpStream,
    host: &str,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| "SMTP TLS setup failed".to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| "invalid SMTP TLS server name".to_string())?;
    let conn = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
        .map_err(|_| "SMTP TLS setup failed".to_string())?;
    Ok(rustls::StreamOwned::new(conn, tcp))
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Extensions {
    starttls: bool,
    auth_login: bool,
    auth_plain: bool,
}

fn parse_extensions(lines: &[String]) -> Extensions {
    let mut ext = Extensions::default();
    for line in lines {
        // Lines look like "250-STARTTLS" / "250 AUTH LOGIN PLAIN".
        let Some(rest) = line.get(4..) else { continue };
        let mut tokens = rest.split_whitespace();
        match tokens.next().map(|t| t.to_ascii_uppercase()).as_deref() {
            Some("STARTTLS") => ext.starttls = true,
            Some("AUTH") => {
                for mechanism in tokens {
                    match mechanism.to_ascii_uppercase().as_str() {
                        "LOGIN" => ext.auth_login = true,
                        "PLAIN" => ext.auth_plain = true,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    ext
}

/// EHLO with HELO fallback for ancient servers (which then advertise no
/// extensions, so STARTTLS/AUTH requirements fail closed downstream).
fn ehlo<S: Read + Write + ?Sized>(stream: &mut S, name: &str) -> Result<Extensions, String> {
    write_command(stream, &format!("EHLO {name}"))?;
    let response = read_response(stream)?;
    if response.code == 250 {
        return Ok(parse_extensions(&response.lines));
    }
    if matches!(response.code, 500 | 502 | 504) {
        write_command(stream, &format!("HELO {name}"))?;
        expect(stream, &[250], "HELO", true)?;
        return Ok(Extensions::default());
    }
    Err(response_error("EHLO", &response, true))
}

/// AUTH (if configured) + MAIL FROM / RCPT TO / DATA for one message.
fn deliver<S: Read + Write + ?Sized>(
    stream: &mut S,
    cfg: &SmtpConfig,
    extensions: &Extensions,
    to: &str,
    payload: &str,
) -> Result<(), String> {
    if let (Some(user), Some(pass)) = (&cfg.user, &cfg.pass) {
        authenticate(stream, extensions, user, pass)?;
    }
    write_command(stream, &format!("MAIL FROM:<{}>", cfg.from))?;
    expect(stream, &[250], "MAIL FROM", true)?;
    write_command(stream, &format!("RCPT TO:<{to}>"))?;
    expect(stream, &[250, 251], "RCPT TO", true)?;
    write_command(stream, "DATA")?;
    expect(stream, &[354], "DATA", true)?;
    stream
        .write_all(payload.as_bytes())
        .and_then(|()| stream.write_all(b".\r\n"))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("SMTP message delivery failed: {e}"))?;
    expect(stream, &[250], "message delivery", true)?;
    Ok(())
}

fn authenticate<S: Read + Write + ?Sized>(
    stream: &mut S,
    extensions: &Extensions,
    user: &str,
    pass: &str,
) -> Result<(), String> {
    if extensions.auth_login {
        write_command(stream, "AUTH LOGIN")?;
        expect(stream, &[334], "authentication", false)?;
        write_command(stream, &base64_encode(user.as_bytes()))?;
        expect(stream, &[334], "authentication", false)?;
        write_command(stream, &base64_encode(pass.as_bytes()))?;
        expect(stream, &[235], "authentication", false)?;
        Ok(())
    } else if extensions.auth_plain {
        let mut token = Vec::with_capacity(user.len() + pass.len() + 2);
        token.push(0);
        token.extend_from_slice(user.as_bytes());
        token.push(0);
        token.extend_from_slice(pass.as_bytes());
        write_command(stream, &format!("AUTH PLAIN {}", base64_encode(&token)))?;
        let response = read_response(stream)?;
        if response.code == 334 {
            // Server wants the token as a separate line.
            write_command(stream, &base64_encode(&token))?;
            expect(stream, &[235], "authentication", false)?;
            Ok(())
        } else if response.code == 235 {
            Ok(())
        } else {
            Err(response_error("authentication", &response, false))
        }
    } else {
        Err(
            "SMTP server does not advertise AUTH LOGIN or PLAIN; refusing to \
             send credentials"
                .to_string(),
        )
    }
}

struct SmtpResponse {
    code: u16,
    lines: Vec<String>,
}

fn response_error(stage: &str, response: &SmtpResponse, include_text: bool) -> String {
    // Server text is untrusted: strip controls, cap length. Authentication
    // failures never echo it (it could reflect the username back).
    let detail: String = if include_text {
        response
            .lines
            .iter()
            .map(|l| l.get(4..).unwrap_or("").trim())
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .filter(|c| !c.is_control())
            .take(160)
            .collect()
    } else {
        String::new()
    };
    if detail.trim().is_empty() {
        format!("SMTP {stage} failed ({})", response.code)
    } else {
        format!("SMTP {stage} failed ({}): {}", response.code, detail.trim())
    }
}

fn expect<S: Read + ?Sized>(
    stream: &mut S,
    codes: &[u16],
    stage: &str,
    include_text: bool,
) -> Result<SmtpResponse, String> {
    let response = read_response(stream)?;
    if codes.contains(&response.code) {
        Ok(response)
    } else {
        Err(response_error(stage, &response, include_text))
    }
}

/// Read one (possibly multiline) SMTP reply. Reads byte-by-byte with no
/// buffering layer, so nothing plaintext is swallowed before a STARTTLS
/// upgrade takes over the socket.
fn read_response<S: Read + ?Sized>(stream: &mut S) -> Result<SmtpResponse, String> {
    let mut lines = Vec::new();
    loop {
        if lines.len() >= 100 {
            return Err("SMTP server sent an oversized response".to_string());
        }
        let line = read_line(stream)?;
        let code: u16 = line
            .get(..3)
            .and_then(|prefix| prefix.parse().ok())
            .filter(|_| {
                line.as_bytes()
                    .get(..3)
                    .is_some_and(|b| b.iter().all(u8::is_ascii_digit))
            })
            .ok_or_else(|| "SMTP server sent an invalid response".to_string())?;
        match line.as_bytes().get(3) {
            None | Some(b' ') => {
                lines.push(line);
                return Ok(SmtpResponse { code, lines });
            }
            Some(b'-') => lines.push(line),
            _ => return Err("SMTP server sent an invalid response".to_string()),
        }
    }
}

fn read_line<S: Read + ?Sized>(stream: &mut S) -> Result<String, String> {
    let mut buf = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => return Err("SMTP server closed the connection".to_string()),
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                buf.push(byte[0]);
                if buf.len() > 8192 {
                    return Err("SMTP server sent an oversized response".to_string());
                }
            }
            Err(e) => return Err(format!("SMTP connection failed: {e}")),
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn write_command<S: Write + ?Sized>(stream: &mut S, command: &str) -> Result<(), String> {
    stream
        .write_all(command.as_bytes())
        .and_then(|()| stream.write_all(b"\r\n"))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("SMTP connection failed: {e}"))
}

/// Build the full DATA payload (headers + blank line + dot-stuffed,
/// quoted-printable body, ending in CRLF). The terminating `.` line is added
/// by the transport, not here. `date`/`msg_id` are parameters so tests are
/// deterministic.
fn build_message(
    cfg: &SmtpConfig,
    to: &str,
    subject: &str,
    body: &str,
    date: &str,
    msg_id: &str,
) -> Result<String, String> {
    if !valid_email(&cfg.from) {
        return Err("invalid From address in SMTP configuration".to_string());
    }
    validate_message(to, subject, body)?;
    let mut message = format!(
        "From: <{}>\r\nTo: <{to}>\r\nSubject: {}\r\nDate: {date}\r\n\
         Message-ID: {msg_id}\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: quoted-printable\r\n\r\n",
        cfg.from,
        encode_subject(subject.trim()),
    );
    message.push_str(&dot_stuff(&quoted_printable(body)));
    if !message.ends_with("\r\n") {
        message.push_str("\r\n");
    }
    Ok(message)
}

/// RFC 2047 subject: plain ASCII when short, folded ASCII when possible,
/// otherwise UTF-8 encoded-words (never raw non-ASCII or controls in a
/// header — controls are rejected earlier by `validate_message`).
fn encode_subject(subject: &str) -> String {
    let ascii_printable = subject.bytes().all(|b| (0x20..=0x7e).contains(&b));
    if ascii_printable {
        if subject.len() <= 69 {
            return subject.to_string();
        }
        // Greedy fold at spaces: first line shares with "Subject: " (69
        // chars left), continuation lines start with one space (77 left).
        let mut lines: Vec<String> = Vec::new();
        let mut current = String::new();
        let mut budget = 69usize;
        let mut foldable = true;
        for word in subject.split(' ') {
            if word.len() > 77 {
                foldable = false;
                break;
            }
            if current.is_empty() {
                if word.len() > budget {
                    foldable = false;
                    break;
                }
                current = word.to_string();
            } else if current.len() + 1 + word.len() <= budget {
                current.push(' ');
                current.push_str(word);
            } else {
                lines.push(std::mem::take(&mut current));
                budget = 77;
                current = word.to_string();
            }
        }
        if foldable {
            lines.push(current);
            return lines.join("\r\n ");
        }
    }
    // Encoded-words of ≤39 UTF-8 bytes each (52 base64 chars + 12 framing
    // = 64, safely inside the 75-char encoded-word limit).
    let mut words = Vec::new();
    let mut chunk = String::new();
    for ch in subject.chars() {
        if chunk.len() + ch.len_utf8() > 39 {
            words.push(format!("=?UTF-8?B?{}?=", base64_encode(chunk.as_bytes())));
            chunk.clear();
        }
        chunk.push(ch);
    }
    if !chunk.is_empty() || words.is_empty() {
        words.push(format!("=?UTF-8?B?{}?=", base64_encode(chunk.as_bytes())));
    }
    words.join("\r\n ")
}

/// Quoted-printable encode a body (RFC 2045): CRLF line endings, soft
/// breaks keep physical lines ≤ 76 chars, trailing whitespace encoded.
fn quoted_printable(body: &str) -> String {
    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
    let mut physical: Vec<String> = Vec::new();
    for line in normalized.split('\n') {
        let bytes = line.as_bytes();
        let mut current = String::new();
        for (i, &b) in bytes.iter().enumerate() {
            let trailing_ws = (b == b' ' || b == b'\t') && i + 1 == bytes.len();
            let token = if b == b'=' || b > 126 || (b < 32 && b != b'\t') || trailing_ws {
                format!("={b:02X}")
            } else {
                (b as char).to_string()
            };
            if current.len() + token.len() > 75 {
                current.push('=');
                physical.push(std::mem::take(&mut current));
            }
            current.push_str(&token);
        }
        physical.push(current);
    }
    physical.join("\r\n")
}

/// SMTP transparency (RFC 5321 §4.5.2): any line starting with `.` gets an
/// extra leading `.` so it cannot be mistaken for the end-of-data marker.
fn dot_stuff(text: &str) -> String {
    text.split("\r\n")
        .map(|line| {
            if line.starts_with('.') {
                format!(".{line}")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn message_id(from: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let domain = from.rsplit('@').next().unwrap_or("localhost");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        "<{nanos:x}.{}.{counter}@{domain}>",
        std::process::id(),
        counter = COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

fn rfc5322_date_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_rfc5322_date(secs)
}

/// `Thu, 01 Jan 1970 00:00:00 +0000` for a Unix timestamp (UTC).
fn format_rfc5322_date(secs: i64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400);
    let weekday = WEEKDAYS[(days + 4).rem_euclid(7) as usize]; // epoch was Thursday
                                                               // Civil-from-days algorithm (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{weekday}, {day:02} {} {year:04} {:02}:{:02}:{:02} +0000",
        MONTHS[(month - 1) as usize],
        day_secs / 3600,
        (day_secs % 3600) / 60,
        day_secs % 60,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    fn cfg_from(pairs: &[(&str, &str)]) -> Option<SmtpConfig> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        parse_config(|key| map.get(key).cloned())
    }

    fn test_cfg() -> SmtpConfig {
        SmtpConfig {
            host: "smtp.example.com".to_string(),
            port: 587,
            user: None,
            pass: None,
            from: "site@example.com".to_string(),
            tls: TlsMode::StartTls,
        }
    }

    #[test]
    fn email_validation() {
        for good in [
            "a@example.com",
            "first.last+tag@sub.example.co.uk",
            "user_name@example-domain.org",
            "a@b.io",
        ] {
            assert!(valid_email(good), "should accept {good}");
        }
        for bad in [
            "",
            "plainaddress",
            "a@b",             // no dotted domain
            "a@b.c",           // TLD too short
            "a@b.123",         // numeric TLD
            "@example.com",    // empty local
            "a@@example.com",  // two @
            "a b@example.com", // space
            "a@example .com",
            ".a@example.com",   // leading dot
            "a.@example.com",   // trailing dot
            "a..b@example.com", // consecutive dots
            "a@-example.com",   // label starts with hyphen
            "a@example-.com",
            "a@example..com", // empty label
            "a@[127.0.0.1]",  // IP literal unsupported
            "\"quoted\"@example.com",
            "a@example.com\r\nBcc: evil@example.com", // header injection
            "a@example.com\n",
            "ü@example.com", // non-ASCII unsupported
            " a@example.com",
            "a@example.com ",
        ] {
            assert!(!valid_email(bad), "should reject {bad:?}");
        }
        let long_local = format!("{}@example.com", "a".repeat(65));
        assert!(!valid_email(&long_local));
    }

    #[test]
    fn config_defaults_and_tls_modes() {
        // Minimal: host + from → port 587, STARTTLS.
        let cfg = cfg_from(&[
            ("RUSTYWP_SMTP_HOST", "smtp.example.com"),
            ("RUSTYWP_SMTP_FROM", "site@example.com"),
        ])
        .unwrap();
        assert_eq!((cfg.port, cfg.tls), (587, TlsMode::StartTls));
        assert_eq!(cfg.user, None);

        // Port 465 implies implicit TLS; port 587 implies STARTTLS.
        let cfg = cfg_from(&[
            ("RUSTYWP_SMTP_HOST", "smtp.example.com"),
            ("RUSTYWP_SMTP_FROM", "site@example.com"),
            ("RUSTYWP_SMTP_PORT", "465"),
        ])
        .unwrap();
        assert_eq!(cfg.tls, TlsMode::Implicit);
        let cfg = cfg_from(&[
            ("RUSTYWP_SMTP_HOST", "smtp.example.com"),
            ("RUSTYWP_SMTP_FROM", "site@example.com"),
            ("RUSTYWP_SMTP_PORT", "587"),
        ])
        .unwrap();
        assert_eq!(cfg.tls, TlsMode::StartTls);

        // Explicit TLS mode picks its default port.
        for (mode, port, tls) in [
            ("implicit", 465, TlsMode::Implicit),
            ("starttls", 587, TlsMode::StartTls),
            ("off", 25, TlsMode::Off),
            ("OFF", 25, TlsMode::Off),
        ] {
            let cfg = cfg_from(&[
                ("RUSTYWP_SMTP_HOST", "smtp.example.com"),
                ("RUSTYWP_SMTP_FROM", "site@example.com"),
                ("RUSTYWP_SMTP_TLS", mode),
            ])
            .unwrap();
            assert_eq!((cfg.port, cfg.tls), (port, tls), "mode {mode}");
        }

        // Explicit port wins over the mode default.
        let cfg = cfg_from(&[
            ("RUSTYWP_SMTP_HOST", "localhost"),
            ("RUSTYWP_SMTP_FROM", "site@example.com"),
            ("RUSTYWP_SMTP_TLS", "off"),
            ("RUSTYWP_SMTP_PORT", "2525"),
        ])
        .unwrap();
        assert_eq!((cfg.port, cfg.tls), (2525, TlsMode::Off));
    }

    #[test]
    fn config_rejects_misconfiguration() {
        // Missing host / missing from+user.
        assert!(cfg_from(&[("RUSTYWP_SMTP_FROM", "site@example.com")]).is_none());
        assert!(cfg_from(&[("RUSTYWP_SMTP_HOST", "smtp.example.com")]).is_none());
        // Half a credential.
        assert!(cfg_from(&[
            ("RUSTYWP_SMTP_HOST", "smtp.example.com"),
            ("RUSTYWP_SMTP_FROM", "site@example.com"),
            ("RUSTYWP_SMTP_USER", "site@example.com"),
        ])
        .is_none());
        assert!(cfg_from(&[
            ("RUSTYWP_SMTP_HOST", "smtp.example.com"),
            ("RUSTYWP_SMTP_FROM", "site@example.com"),
            ("RUSTYWP_SMTP_PASS", "secret"),
        ])
        .is_none());
        // Bad port / bad TLS mode / bad host / bad from.
        for pairs in [
            vec![("RUSTYWP_SMTP_PORT", "notaport")],
            vec![("RUSTYWP_SMTP_PORT", "0")],
            vec![("RUSTYWP_SMTP_PORT", "99999")],
            vec![("RUSTYWP_SMTP_TLS", "sometimes")],
            vec![("RUSTYWP_SMTP_HOST", "bad host")],
            vec![("RUSTYWP_SMTP_FROM", "not-an-email")],
            vec![("RUSTYWP_SMTP_FROM", "x@y.z\r\nBcc: e@example.com")],
        ] {
            let mut all = vec![
                ("RUSTYWP_SMTP_HOST", "smtp.example.com"),
                ("RUSTYWP_SMTP_FROM", "site@example.com"),
            ];
            all.extend(pairs);
            assert!(cfg_from(&all).is_none(), "should reject {all:?}");
        }
    }

    #[test]
    fn config_from_fallback_and_display_name() {
        // FROM falls back to USER when USER is an address.
        let cfg = cfg_from(&[
            ("RUSTYWP_SMTP_HOST", "smtp.example.com"),
            ("RUSTYWP_SMTP_USER", "site@example.com"),
            ("RUSTYWP_SMTP_PASS", "secret"),
        ])
        .unwrap();
        assert_eq!(cfg.from, "site@example.com");
        // Display-name form is stripped to the bare address.
        let cfg = cfg_from(&[
            ("RUSTYWP_SMTP_HOST", "smtp.example.com"),
            ("RUSTYWP_SMTP_FROM", "My Site <site@example.com>"),
        ])
        .unwrap();
        assert_eq!(cfg.from, "site@example.com");
        // Password is not echoed by Debug.
        let cfg = cfg_from(&[
            ("RUSTYWP_SMTP_HOST", "smtp.example.com"),
            ("RUSTYWP_SMTP_USER", "site@example.com"),
            ("RUSTYWP_SMTP_PASS", "hunter2"),
        ])
        .unwrap();
        assert!(!format!("{cfg:?}").contains("hunter2"));
    }

    fn resolve_from(
        env_pairs: &[(&str, &str)],
        setting_pairs: &[(&str, &str)],
    ) -> (Option<SmtpConfig>, &'static str) {
        let env: HashMap<String, String> = env_pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let settings: HashMap<String, String> = setting_pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        resolve_config(
            |key| env.get(key).cloned(),
            |key| settings.get(key).cloned(),
        )
    }

    const DB_SMTP: &[(&str, &str)] = &[
        ("smtp_host", "mail.example.com"),
        ("smtp_port", "2525"),
        ("smtp_user", "site@example.com"),
        ("smtp_pass", " db secret "),
        ("smtp_from", "Site <site@example.com>"),
        ("smtp_tls", "starttls"),
    ];

    #[test]
    fn smtp_settings_only_and_source() {
        let (cfg, source) = resolve_from(&[], DB_SMTP);
        let cfg = cfg.unwrap();
        assert_eq!(source, "settings");
        assert_eq!(cfg.host, "mail.example.com");
        assert_eq!(cfg.port, 2525);
        assert_eq!(cfg.user.as_deref(), Some("site@example.com"));
        // Password stored/used as-is, spaces included; Debug redacts it.
        assert_eq!(cfg.pass.as_deref(), Some(" db secret "));
        assert!(!format!("{cfg:?}").contains("db secret"));
        assert_eq!(cfg.from, "site@example.com");
        assert_eq!(cfg.tls, TlsMode::StartTls);
        // Nothing anywhere → not configured.
        assert_eq!(resolve_from(&[], &[]), (None, "not configured"));
    }

    #[test]
    fn smtp_env_overrides_settings_per_field() {
        // Env wins for the fields it sets; the rest still come from settings.
        let (cfg, source) = resolve_from(
            &[
                ("RUSTYWP_SMTP_HOST", "env.example.com"),
                ("RUSTYWP_SMTP_PORT", "465"),
                ("RUSTYWP_SMTP_TLS", "implicit"),
            ],
            DB_SMTP,
        );
        let cfg = cfg.unwrap();
        assert_eq!(source, "environment");
        assert_eq!(
            (cfg.host.as_str(), cfg.port, cfg.tls),
            ("env.example.com", 465, TlsMode::Implicit)
        );
        assert_eq!(cfg.user.as_deref(), Some("site@example.com"));
        assert_eq!(cfg.from, "site@example.com");

        // Empty/whitespace env values fall through to settings…
        let (cfg, source) = resolve_from(
            &[
                ("RUSTYWP_SMTP_HOST", "  "),
                ("RUSTYWP_SMTP_PASS", ""),
                ("RUSTYWP_SMTP_TLS", ""),
            ],
            DB_SMTP,
        );
        assert_eq!(source, "settings");
        assert_eq!(cfg.unwrap().host, "mail.example.com");
        // …except a whitespace password, which is a real (verbatim) value.
        let (cfg, source) = resolve_from(&[("RUSTYWP_SMTP_PASS", " ")], DB_SMTP);
        assert_eq!(source, "environment");
        assert_eq!(cfg.unwrap().pass.as_deref(), Some(" "));
    }

    #[test]
    fn smtp_layered_validation_fails_closed() {
        // Invalid values in settings: no config, whatever the field.
        for bad in [
            ("smtp_host", "bad host"),
            ("smtp_port", "notaport"),
            ("smtp_port", "0"),
            ("smtp_port", "99999"),
            ("smtp_from", "not-an-email"),
            ("smtp_tls", "sometimes"),
        ] {
            let mut pairs: Vec<(&str, &str)> =
                DB_SMTP.iter().filter(|(k, _)| *k != bad.0).copied().collect();
            pairs.push(bad);
            assert_eq!(
                resolve_from(&[], &pairs),
                (None, "not configured"),
                "setting {bad:?} must be rejected"
            );
        }
        // Half a credential after layering (user in settings, no password).
        let pairs: Vec<(&str, &str)> =
            DB_SMTP.iter().filter(|(k, _)| *k != "smtp_pass").copied().collect();
        assert_eq!(resolve_from(&[], &pairs), (None, "not configured"));
        // …but an env password completes a settings user, and vice versa.
        let (cfg, source) =
            resolve_from(&[("RUSTYWP_SMTP_PASS", "env-secret")], &pairs);
        assert_eq!(source, "environment");
        assert_eq!(cfg.unwrap().pass.as_deref(), Some("env-secret"));

        // An invalid env override blocks a valid settings config instead
        // of silently falling back to it.
        assert_eq!(
            resolve_from(&[("RUSTYWP_SMTP_PORT", "bogus")], DB_SMTP),
            (None, "not configured")
        );
        assert_eq!(
            resolve_from(&[("RUSTYWP_SMTP_HOST", "bad host")], DB_SMTP),
            (None, "not configured")
        );
    }

    #[test]
    fn smtp_config_reads_settings_table() {
        // Ambient env would override; the pure-resolver tests above cover
        // that layer, so only assert the DB wiring in a clean env.
        if SMTP_ENV_KEYS.iter().any(|k| std::env::var_os(k).is_some()) {
            return;
        }
        let c = outbox_db();
        c.execute_batch("CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            .unwrap();
        assert_eq!(smtp_source(&c), "not configured");
        assert!(!smtp_configured(&c));
        for (k, v) in DB_SMTP {
            c.execute(
                "INSERT INTO settings(key,value) VALUES(?1,?2)",
                params![k, v],
            )
            .unwrap();
        }
        assert_eq!(smtp_source(&c), "settings");
        assert!(smtp_configured(&c));
        assert_eq!(smtp_config(&c).unwrap().host, "mail.example.com");
        // drain() resolves through settings too: an unreachable settings
        // server marks the row failed rather than leaving it queued.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        for (k, v) in [
            ("smtp_host", "127.0.0.1".to_string()),
            ("smtp_port", port.to_string()),
            ("smtp_user", String::new()),
            ("smtp_pass", String::new()),
            ("smtp_tls", "off".to_string()),
        ] {
            c.execute(
                "UPDATE settings SET value=?2 WHERE key=?1",
                params![k, v],
            )
            .unwrap();
        }
        queue(&c, "core", "reader@example.org", "Hi", "Body").unwrap();
        let report = drain(&c);
        assert_eq!((report.sent, report.failed, report.pending), (0, 1, 0));
        assert!(report.configured);
    }

    #[test]
    fn header_injection_is_rejected() {
        let cfg = test_cfg();
        for (to, subject) in [
            ("victim@example.com\r\nBcc: evil@example.com", "Hi"),
            ("victim@example.com", "Hi\r\nBcc: evil@example.com"),
            ("victim@example.com", "Hi\nX-Injected: 1"),
            ("victim@example.com", "Hi\0there"),
            ("victim@example.com", ""),
            ("victim@example.com", "   "),
        ] {
            assert!(
                build_message(&cfg, to, subject, "body", "date", "<id@example.com>").is_err(),
                "should reject to={to:?} subject={subject:?}"
            );
            assert!(validate_message(to, subject, "body").is_err());
        }
        assert!(validate_message("a@example.com", "ok", "bad\0body").is_err());
        assert!(
            validate_message("a@example.com", &"x".repeat(MAX_SUBJECT_CHARS + 1), "body").is_err()
        );
    }

    #[test]
    fn message_build_headers_and_dot_stuffing() {
        let cfg = test_cfg();
        let message = build_message(
            &cfg,
            "reader@example.org",
            "Hello there",
            "First line\n.hidden\n..two dots\n.\nLast",
            "Thu, 01 Jan 1970 00:00:00 +0000",
            "<abc@example.com>",
        )
        .unwrap();
        assert!(message.starts_with("From: <site@example.com>\r\n"));
        assert!(message.contains("To: <reader@example.org>\r\n"));
        assert!(message.contains("Subject: Hello there\r\n"));
        assert!(message.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        // Body lines starting with '.' gain an extra dot; a lone '.' line
        // can no longer terminate DATA early.
        assert!(message.contains("\r\n..hidden\r\n"));
        assert!(message.contains("\r\n...two dots\r\n"));
        assert!(message.contains("\r\n..\r\n"));
        assert!(message.ends_with("Last\r\n"));
        assert_eq!(dot_stuff("a\r\n.b\r\nc"), "a\r\n..b\r\nc");
        assert_eq!(dot_stuff(".first"), "..first");
    }

    #[test]
    fn subject_encoding() {
        // Short ASCII passes through.
        assert_eq!(encode_subject("Password reset"), "Password reset");
        // Long ASCII folds; every physical header line stays ≤ 78 chars.
        let long = "word ".repeat(40);
        let encoded = encode_subject(long.trim());
        for line in format!("Subject: {encoded}").split("\r\n") {
            assert!(line.len() <= 78, "line too long: {line:?}");
        }
        // Non-ASCII becomes encoded-words, no raw bytes in the header.
        let encoded = encode_subject("Tervetuloa! 🦀 Salasanasi on vaihdettu");
        assert!(encoded.starts_with("=?UTF-8?B?"));
        assert!(encoded.is_ascii());
        for line in format!("Subject: {encoded}").split("\r\n") {
            assert!(line.len() <= 78, "line too long: {line:?}");
        }
        // A single very long word cannot fold, so it is encoded instead.
        let encoded = encode_subject(&"x".repeat(200));
        assert!(encoded.starts_with("=?UTF-8?B?"));
    }

    #[test]
    fn quoted_printable_and_base64() {
        assert_eq!(quoted_printable("plain"), "plain");
        assert_eq!(quoted_printable("a=b"), "a=3Db");
        assert_eq!(quoted_printable("café"), "caf=C3=A9");
        assert_eq!(quoted_printable("trailing \nnext"), "trailing=20\r\nnext");
        assert_eq!(quoted_printable("crlf\r\nline"), "crlf\r\nline");
        let long = quoted_printable(&"x".repeat(200));
        for line in long.split("\r\n") {
            assert!(line.len() <= 76, "line too long: {line:?}");
        }
        assert!(long.contains("=\r\n"), "soft break expected");
        // RFC 4648 test vectors.
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn date_formatting() {
        assert_eq!(format_rfc5322_date(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(
            format_rfc5322_date(1_700_000_000),
            "Tue, 14 Nov 2023 22:13:20 +0000"
        );
        // Leap day.
        assert_eq!(
            format_rfc5322_date(951_782_400),
            "Tue, 29 Feb 2000 00:00:00 +0000"
        );
    }

    #[test]
    fn response_parsing_and_extensions() {
        let mut cursor = std::io::Cursor::new(
            b"250-smtp.example.com Hello\r\n250-STARTTLS\r\n250 AUTH LOGIN PLAIN\r\n".to_vec(),
        );
        let response = read_response(&mut cursor).unwrap();
        assert_eq!(response.code, 250);
        assert_eq!(response.lines.len(), 3);
        let ext = parse_extensions(&response.lines);
        assert!(ext.starttls && ext.auth_login && ext.auth_plain);

        let mut cursor = std::io::Cursor::new(b"220 ready\r\n".to_vec());
        assert_eq!(read_response(&mut cursor).unwrap().code, 220);
        let mut cursor = std::io::Cursor::new(b"250\r\n".to_vec());
        assert_eq!(read_response(&mut cursor).unwrap().code, 250);
        let mut cursor = std::io::Cursor::new(b"garbage\r\n".to_vec());
        assert!(read_response(&mut cursor).is_err());
        let mut cursor = std::io::Cursor::new(Vec::new());
        assert!(read_response(&mut cursor).is_err());
    }

    fn outbox_db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE plugin_outbox(
               id INTEGER PRIMARY KEY, plugin_slug TEXT NOT NULL,
               to_addr TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
               status TEXT NOT NULL DEFAULT 'queued',
               created_at TEXT NOT NULL DEFAULT (datetime('now')),
               sent_at TEXT, error TEXT NOT NULL DEFAULT '');",
        )
        .unwrap();
        c
    }

    #[test]
    fn queue_inserts_and_validates() {
        let c = outbox_db();
        let id = queue(&c, "core", "reader@example.org", "Hi", "Body").unwrap();
        assert!(id > 0);
        let (slug, status): (String, String) = c
            .query_row(
                "SELECT plugin_slug,status FROM plugin_outbox WHERE id=?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((slug.as_str(), status.as_str()), ("core", "queued"));
        assert!(queue(&c, "core", "not-an-email", "Hi", "Body").is_err());
        assert!(queue(&c, "bad source!", "a@example.com", "Hi", "Body").is_err());
        assert!(queue(&c, "core", "a@example.com", "Hi\r\nBcc: x@y.zz", "Body").is_err());
    }

    #[test]
    fn drain_without_config_keeps_rows_queued() {
        let c = outbox_db();
        queue(&c, "core", "reader@example.org", "Hi", "Body").unwrap();
        let report = drain_with(&c, None);
        assert_eq!(
            report,
            DrainReport {
                sent: 0,
                failed: 0,
                pending: 1,
                configured: false
            }
        );
        let status: String = c
            .query_row("SELECT status FROM plugin_outbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!(status, "queued");
    }

    #[test]
    fn drain_marks_unreachable_server_failed() {
        // Grab a port, then close it so connections are refused.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let c = outbox_db();
        queue(&c, "core", "reader@example.org", "Hi", "Body").unwrap();
        let cfg = SmtpConfig {
            host: "127.0.0.1".to_string(),
            port,
            user: None,
            pass: None,
            from: "site@example.com".to_string(),
            tls: TlsMode::Off,
        };
        let report = drain_with(&c, Some(&cfg));
        assert_eq!((report.sent, report.failed, report.pending), (0, 1, 0));
        assert!(report.configured);
        let (status, error): (String, String) = c
            .query_row("SELECT status,error FROM plugin_outbox", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(status, "failed");
        assert!(!error.is_empty());
    }

    /// End-to-end against a fake plaintext SMTP server on loopback,
    /// including AUTH LOGIN and dot-stuffing on the wire.
    #[test]
    fn send_against_fake_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel::<Vec<String>>();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut seen: Vec<String> = Vec::new();
            let send_line = |writer: &mut TcpStream, line: &str| {
                let _ = writer.write_all(line.as_bytes());
                let _ = writer.write_all(b"\r\n");
            };
            send_line(&mut writer, "220 fake.example.com ESMTP");
            let mut in_data = false;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                let line = line.trim_end_matches(['\r', '\n']).to_string();
                seen.push(line.clone());
                if in_data {
                    if line == "." {
                        in_data = false;
                        send_line(&mut writer, "250 2.0.0 queued");
                    }
                    continue;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") {
                    send_line(&mut writer, "250-fake.example.com Hello");
                    send_line(&mut writer, "250 AUTH LOGIN PLAIN");
                } else if upper == "AUTH LOGIN" {
                    send_line(&mut writer, "334 VXNlcm5hbWU6");
                } else if line == base64_encode(b"site@example.com") {
                    send_line(&mut writer, "334 UGFzc3dvcmQ6");
                } else if line == base64_encode(b"s3cret") {
                    send_line(&mut writer, "235 2.7.0 authenticated");
                } else if upper.starts_with("MAIL FROM:") || upper.starts_with("RCPT TO:") {
                    send_line(&mut writer, "250 2.1.0 ok");
                } else if upper == "DATA" {
                    in_data = true;
                    send_line(&mut writer, "354 end with .");
                } else if upper == "QUIT" {
                    send_line(&mut writer, "221 bye");
                    break;
                } else {
                    send_line(&mut writer, "502 not implemented");
                }
            }
            tx.send(seen).unwrap();
        });

        let cfg = SmtpConfig {
            host: "127.0.0.1".to_string(),
            port,
            user: Some("site@example.com".to_string()),
            pass: Some("s3cret".to_string()),
            from: "site@example.com".to_string(),
            tls: TlsMode::Off, // loopback: plaintext credentials allowed
        };
        send(&cfg, "reader@example.org", "Hello", "line\n.hidden").unwrap();
        server.join().unwrap();
        let seen = rx.recv().unwrap();
        assert!(seen.iter().any(|l| l == "MAIL FROM:<site@example.com>"));
        assert!(seen.iter().any(|l| l == "RCPT TO:<reader@example.org>"));
        assert!(seen.iter().any(|l| l == "Subject: Hello"));
        assert!(
            seen.iter().any(|l| l == "..hidden"),
            "dot-stuffed: {seen:?}"
        );
        assert_eq!(seen.last().map(String::as_str), Some("QUIT"));
    }

    #[test]
    fn plaintext_credentials_to_remote_host_refused() {
        let cfg = SmtpConfig {
            tls: TlsMode::Off,
            user: Some("site@example.com".to_string()),
            pass: Some("s3cret".to_string()),
            ..test_cfg()
        };
        let err = send(&cfg, "reader@example.org", "Hi", "Body").unwrap_err();
        assert!(err.contains("unencrypted"), "{err}");
    }
}
