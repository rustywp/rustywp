//! Core updates: check GitHub releases for a newer RustyWP, and — only
//! when an admin explicitly clicks "Update to latest" — download that
//! release's binary for this OS/arch, verify its published SHA-256
//! (mandatory; a missing or mismatching checksum aborts), and swap it
//! in atomically, keeping the old binary as `rustywp.bak-<version>`.
//! Checking alone still downloads and replaces nothing. The running
//! process is never restarted automatically (see
//! [`perform_self_update`]); the admin restarts it, which is also the
//! rollback point. [`self_update_instructions`] is the manual path.
//!
//! No caller-supplied URL exists anywhere here, so there is no SSRF
//! surface to configure: the release check talks to one fixed host
//! (`api.github.com`) and path; asset downloads must be exactly
//! `https://github.com/rustywp/rustywp/releases/download/<tag>/<asset>`
//! for this platform's asset name, and the only redirects followed are
//! GitHub's own to its release-asset CDN hosts. Every connection
//! applies the registry fetcher's guards (HTTPS/443, DNS answers must
//! all be public IPs, connect to a checked IP with TLS
//! SNI/certificates for the hostname, capped response) because
//! `registry::fetch_bytes` is private and registry URLs are
//! operator-configurable while these must never be. Blocking I/O:
//! call from the CLI or `spawn_blocking`, never on an async worker.
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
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
/// Release binaries are ~26 MB today; 192 MB leaves years of headroom
/// while still bounding memory on a small VPS.
const MAX_BINARY_BYTES: usize = 192 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: usize = 4 * 1024;
/// The only hosts a `github.com/.../releases/download/...` URL may
/// redirect to (GitHub's signed release-asset CDN). Anything else —
/// including other `*.githubusercontent.com` hosts — is refused.
const ASSET_CDN_HOSTS: [&str; 2] = [
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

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

/// The latest published release, with this platform's downloadable
/// assets when the release carries them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseInfo {
    /// Latest release version, `v` prefix stripped (e.g. `0.19.0`).
    pub latest: String,
    /// Exact git tag (e.g. `v0.19.0`); asset URLs must carry it.
    pub tag: String,
    /// Release-notes page on github.com.
    pub notes_url: String,
    /// This OS/arch binary + its `.sha256`, when both are published
    /// with exactly the expected names and official download URLs.
    /// `None` = one-click update is not offered (manual path only);
    /// a binary without a checksum is never treated as installable.
    pub asset: Option<AssetPair>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetPair {
    /// e.g. `rustywp-linux-x86_64`
    pub name: String,
    pub binary_url: String,
    pub checksum_url: String,
}

/// Release asset name for an OS/arch pair, matching `install.sh` and
/// `.github/workflows/release.yml`. `std::env::consts::{OS, ARCH}`
/// spellings plus the `uname` aliases are accepted; anything else
/// (32-bit, Windows ARM, …) has no prebuilt binary and returns
/// `None`. Windows ships x86_64 only, with the `.exe` suffix.
pub fn platform_asset_name(os: &str, arch: &str) -> Option<String> {
    let arch = match arch {
        "x86_64" | "amd64" => "x86_64",
        "aarch64" | "arm64" => "aarch64",
        _ => return None,
    };
    match os {
        "linux" => Some(format!("rustywp-linux-{arch}")),
        "macos" | "darwin" => Some(format!("rustywp-macos-{arch}")),
        "windows" if arch == "x86_64" => Some("rustywp-windows-x86_64.exe".to_string()),
        _ => None,
    }
}

/// Asset name for the platform this binary was built for.
pub fn current_asset_name() -> Option<String> {
    platform_asset_name(std::env::consts::OS, std::env::consts::ARCH)
}

/// Is `url` exactly the official download URL for `asset` in release
/// `tag`? Scheme, host, repo, path shape and asset name must all
/// match; no port, userinfo, query, fragment or percent-encoding.
/// This is the gate that keeps a tampered/odd API response from
/// pointing the updater at an arbitrary binary.
pub fn valid_download_url(url: &str, tag: &str, asset: &str) -> bool {
    // Tag/asset come from the release JSON too, so pin their shape:
    // no separators or traversal can hide inside a "matching" URL.
    let plain_segment = |v: &str| {
        !v.is_empty()
            && v.len() <= 128
            && !v.contains("..")
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    };
    plain_segment(tag)
        && plain_segment(asset)
        && url == format!("https://github.com/rustywp/rustywp/releases/download/{tag}/{asset}")
}

/// Parse a GitHub "latest release" response including assets, keeping
/// only this platform's binary + checksum pair and only when both
/// download URLs pass [`valid_download_url`]. Drafts and malformed
/// tags return `None`.
pub fn parse_release_info(json: &str, os: &str, arch: &str) -> Option<ReleaseInfo> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    if v.get("draft").and_then(|d| d.as_bool()) == Some(true) {
        return None;
    }
    let tag = v.get("tag_name")?.as_str()?.trim().to_string();
    let latest = strip_v(&tag);
    if !valid_version_tag(latest) {
        return None;
    }
    let notes_url = format!("https://github.com/rustywp/rustywp/releases/tag/{tag}");
    // The API's own html_url, when present, must agree with the tag;
    // a mismatch means the response is not what it claims to be.
    if let Some(html) = v.get("html_url").and_then(|u| u.as_str()) {
        if html.trim() != notes_url {
            return None;
        }
    }
    let asset = platform_asset_name(os, arch).and_then(|name| {
        let checksum_name = format!("{name}.sha256");
        let find = |want: &str| {
            v.get("assets")?.as_array()?.iter().find_map(|a| {
                let url = a.get("browser_download_url")?.as_str()?;
                (a.get("name")?.as_str()? == want && valid_download_url(url, &tag, want))
                    .then(|| url.to_string())
            })
        };
        Some(AssetPair {
            binary_url: find(&name)?,
            checksum_url: find(&checksum_name)?,
            name,
        })
    });
    Some(ReleaseInfo {
        latest: latest.to_string(),
        tag,
        notes_url,
        asset,
    })
}

/// Ask GitHub for the latest RustyWP release (version + assets),
/// whether or not it is newer than this build.
pub fn latest_release() -> Result<ReleaseInfo, String> {
    let (status, body) = fetch_latest_release()?;
    match status {
        200 => {
            let text = String::from_utf8(body).map_err(|e| {
                plain(
                    format!("GitHub release response was not valid UTF-8: {e}"),
                    COULD_NOT_CHECK,
                )
            })?;
            parse_release_info(&text, std::env::consts::OS, std::env::consts::ARCH).ok_or_else(
                || {
                    plain(
                        "GitHub release response was not recognised",
                        COULD_NOT_CHECK,
                    )
                },
            )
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

/// Honest manual-update path (fallback when one-click is unavailable:
/// unsupported platform, dev build, read-only install folder, or a
/// release without a checksum-verified binary for this platform).
pub fn self_update_instructions() -> String {
    format!(
        "One-click update lives on Admin → Updates when a newer release \
         publishes a checksum-verified binary for this platform. To update \
         manually instead:\n\n\
         1. Back up first: rustywp backup export <file> \
         (the zip contains secrets, so keep it private), and note your \
         current version ({CURRENT}) so you can roll back.\n\
         2. Read the release notes and get the new version from {RELEASES_URL}.\
         Verify its .sha256 file before running it.\n\
         3. Stop the running RustyWP process, replace the old binary with \
         the new one (keep the old binary aside, e.g. rustywp.bak-{CURRENT}), \
         and start it again with the same database, files and settings.\n\
         4. Open the site and Admin and check everything works. If it does \
         not, stop it and put the old binary back; restore the backup only \
         if the data itself changed."
    )
}


// ---------- one-click self-update ----------

/// SHA-256 of `bytes` as lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Expected hash from a published `.sha256` file
/// (`<64 hex>  <asset name>`, as `sha256sum`/`shasum` write it).
/// The filename, when present, must name exactly `asset` (a leading
/// `*` binary marker is allowed); anything else returns `None` so a
/// checksum for a different file can never bless this download.
pub fn parse_checksum_file(text: &str, asset: &str) -> Option<String> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let line = lines.next()?;
    if lines.next().is_some() {
        return None; // one asset, one line — no ambiguity
    }
    let mut parts = line.split_whitespace();
    let hash = parts.next()?;
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if let Some(name) = parts.next() {
        if name.strip_prefix('*').unwrap_or(name) != asset || parts.next().is_some() {
            return None;
        }
    }
    Some(hash.to_ascii_lowercase())
}

/// Does `bytes` match the expected SHA-256 hex (case-insensitive)?
pub fn verify_checksum(bytes: &[u8], expected_hex: &str) -> bool {
    expected_hex.len() == 64
        && expected_hex.bytes().all(|b| b.is_ascii_hexdigit())
        && sha256_hex(bytes) == expected_hex.to_ascii_lowercase()
}

/// Cheap sanity gate before swapping binaries: the download must at
/// least *look* like an executable for this OS (ELF on Linux, Mach-O
/// incl. fat binaries on macOS), never an HTML error page that
/// somehow carried a matching checksum.
pub fn looks_like_executable(bytes: &[u8], os: &str) -> bool {
    match os {
        "linux" => bytes.starts_with(b"\x7fELF"),
        "macos" | "darwin" => matches!(
            bytes.get(..4),
            Some(
                b"\xfe\xed\xfa\xce" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf"
                    | b"\xcf\xfa\xed\xfe" | b"\xca\xfe\xba\xbe" | b"\xbe\xba\xfe\xca"
            )
        ),
        "windows" => bytes.starts_with(b"MZ"),
        _ => false,
    }
}

/// Why one-click update must not touch the binary at `exe`, if so.
/// A `cargo run`/`cargo build` binary under `target/{debug,release}`
/// (or a test binary under `target/debug/deps`) is a dev build:
/// replacing it would be overwritten by the next build and proves
/// nothing about the installed copy, so it is refused with the
/// manual path instead.
pub fn exe_blocker(exe: &Path) -> Option<String> {
    let parts: Vec<String> = exe
        .components()
        .filter_map(|c| match c {
            Component::Normal(v) => Some(v.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    let dev = parts.windows(2).any(|w| {
        w[0] == "target" && matches!(w[1].as_str(), "debug" | "release")
    });
    dev.then(|| {
        "This RustyWP is running from a development build (a cargo \
         target folder), so one-click update is off: it would replace \
         the build output, not an installed copy. Build or install the \
         new version the way you built this one."
            .to_string()
    })
}

/// [`exe_blocker`] for the running binary (admin page display).
pub fn current_exe_blocker() -> Option<String> {
    std::env::current_exe().ok().and_then(|exe| exe_blocker(&exe))
}

/// Non-blocking heads-up for the Updates page (update still allowed).
pub fn environment_warning() -> Option<&'static str> {
    // Docker: swapping the binary inside a container works until the
    // container is recreated from the old image, silently reverting.
    Path::new("/.dockerenv").exists().then_some(
        "This looks like a Docker container: a one-click update swaps \
         the binary inside this container only and is lost when the \
         container is recreated. Updating the image is the durable path.",
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateOutcome {
    /// Already on (or ahead of) the latest release; nothing touched.
    AlreadyLatest { latest: String },
    /// New binary installed next to a kept backup. The running
    /// process still serves the old version until restarted.
    Updated {
        from: String,
        to: String,
        backup: PathBuf,
    },
}

/// Where the previous binary is kept: `rustywp.bak-<version>` beside
/// the executable, with `-1`, `-2`, … appended rather than ever
/// overwriting an earlier rollback copy.
fn backup_path(exe: &Path, version: &str) -> PathBuf {
    let base = format!(
        "{}.bak-{version}",
        exe.file_name().unwrap_or_default().to_string_lossy()
    );
    let dir = exe.parent().unwrap_or_else(|| Path::new("."));
    let first = dir.join(&base);
    if !first.exists() {
        return first;
    }
    (1..)
        .map(|n| dir.join(format!("{base}-{n}")))
        .find(|p| !p.exists())
        .unwrap_or(first)
}

fn install_failed(detail: impl std::fmt::Display, user: &str) -> String {
    plain(format!("self-update install failed: {detail}"), user.to_string())
}

const NOT_WRITABLE: &str = "RustyWP could not write next to its own \
    binary, so nothing was changed. The install folder may be \
    read-only or owned by another user; update manually instead, or \
    fix the folder permissions and try again.";

/// Atomically replace the executable at `exe` with `new_bytes`
/// (already checksum-verified by the caller; re-verified here against
/// `expected_sha256` before and after the swap).
///
/// Steps, all inside the executable's own folder so renames stay on
/// one filesystem: write the new binary to a fresh temp file, make it
/// executable, keep the current binary as `rustywp.bak-<version>`
/// (hard link when possible, copy otherwise), then rename the temp
/// file over `exe` — atomic on Unix, so a failure at any point leaves
/// either the whole old binary or the whole new one, never a partial
/// file. If the installed bytes somehow fail verification after the
/// rename, the backup is renamed back (rollback). A symlinked `exe`
/// is resolved first so the real target is replaced and the link
/// keeps pointing at it.
pub fn install_binary(
    exe: &Path,
    new_bytes: &[u8],
    expected_sha256: &str,
    current_version: &str,
) -> Result<PathBuf, String> {
    if !verify_checksum(new_bytes, expected_sha256) {
        return Err(install_failed(
            "checksum mismatch before install",
            "The downloaded update did not match its published \
             checksum, so RustyWP refused to install it. Nothing was \
             changed; try again later.",
        ));
    }
    let exe = if exe
        .symlink_metadata()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        exe.canonicalize()
            .map_err(|e| install_failed(e, NOT_WRITABLE))?
    } else {
        exe.to_path_buf()
    };
    let dir = exe
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    // Fresh temp file in the same folder (create_new: never clobber).
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut tmp = None;
    for n in 0..100 {
        let candidate = dir.join(format!(
            ".rustywp-update-{}-{stamp}-{n}",
            std::process::id()
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                tmp = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(install_failed(e, NOT_WRITABLE)),
        }
    }
    let (tmp_path, mut tmp_file) =
        tmp.ok_or_else(|| install_failed("no free temp name", NOT_WRITABLE))?;
    let cleanup = |p: &Path| {
        let _ = std::fs::remove_file(p);
    };
    if let Err(e) = tmp_file
        .write_all(new_bytes)
        .and_then(|()| tmp_file.sync_all())
    {
        cleanup(&tmp_path);
        return Err(install_failed(e, NOT_WRITABLE));
    }
    drop(tmp_file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Keep the old binary's mode when readable (else rwxr-xr-x),
        // always ensuring the owner can execute the replacement.
        let mode = std::fs::metadata(&exe)
            .map(|m| (m.permissions().mode() & 0o777) | 0o700)
            .unwrap_or(0o755);
        if let Err(e) = std::fs::set_permissions(
            &tmp_path,
            std::fs::Permissions::from_mode(mode),
        ) {
            cleanup(&tmp_path);
            return Err(install_failed(e, NOT_WRITABLE));
        }
    }
    // Keep the old binary for rollback before touching anything.
    let backup = backup_path(&exe, current_version);
    #[cfg(windows)]
    {
        // Windows locks a running .exe against overwrite, but allows
        // renaming it. Move the old binary to the backup path first,
        // then move the new one into place; roll back on failure.
        if let Err(e) = std::fs::rename(&exe, &backup) {
            cleanup(&tmp_path);
            return Err(install_failed(e, NOT_WRITABLE));
        }
        if let Err(e) = std::fs::rename(&tmp_path, &exe) {
            let _ = std::fs::rename(&backup, &exe);
            cleanup(&tmp_path);
            return Err(install_failed(e, NOT_WRITABLE));
        }
    }
    #[cfg(not(windows))]
    {
        if std::fs::hard_link(&exe, &backup).is_err() {
            if let Err(e) = std::fs::copy(&exe, &backup) {
                cleanup(&tmp_path);
                cleanup(&backup);
                return Err(install_failed(e, NOT_WRITABLE));
            }
        }
        // The atomic swap. On failure the old binary is still in place.
        if let Err(e) = std::fs::rename(&tmp_path, &exe) {
            cleanup(&tmp_path);
            cleanup(&backup);
            return Err(install_failed(e, NOT_WRITABLE));
        }
    }
    // Verify what actually landed; roll back from the backup if not.
    let landed_ok = std::fs::read(&exe)
        .map(|bytes| verify_checksum(&bytes, expected_sha256))
        .unwrap_or(false);
    if !landed_ok {
        #[cfg(windows)]
        let _ = std::fs::remove_file(&exe);
        let rolled_back = std::fs::rename(&backup, &exe).is_ok();
        return Err(install_failed(
            format!("installed binary failed verification; rollback ok={rolled_back}"),
            if rolled_back {
                "The update did not verify after installing, so RustyWP \
                 put the previous version back. Nothing changed; try \
                 again later."
            } else {
                "The update did not verify after installing and the \
                 automatic rollback also failed. Restore the kept \
                 backup binary (rustywp.bak-*) manually before \
                 restarting."
            },
        ));
    }
    #[cfg(unix)]
    if let Ok(dir_file) = std::fs::File::open(&dir) {
        let _ = dir_file.sync_all(); // durability of the rename, best effort
    }
    Ok(backup)
}

/// Validate a redirect target from github.com: HTTPS only, host must
/// be one of GitHub's release-asset CDN hosts, no userinfo/port/
/// fragment/control characters. Returns `(host, path?query)`.
pub fn valid_redirect_target(url: &str) -> Option<(String, String)> {
    if url.len() > 4096
        || url
            .chars()
            .any(|c| c.is_control() || c == ' ' || c == '\\' || c == '#')
    {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = rest.split_once('/')?;
    if authority.contains('@') || authority.contains(':') {
        return None;
    }
    let host = authority.to_ascii_lowercase();
    if !ASSET_CDN_HOSTS.contains(&host.as_str()) {
        return None;
    }
    Some((host, format!("/{path}")))
}

/// Download one release asset: `url` must already pass
/// [`valid_download_url`]; up to 3 redirects are followed, each only
/// to a validated GitHub CDN host. Body is capped at `max` bytes.
fn download_asset(url: &str, tag: &str, asset: &str, max: usize) -> Result<Vec<u8>, String> {
    if !valid_download_url(url, tag, asset) {
        return Err(plain(
            format!("refused non-official download URL: {url}"),
            "RustyWP refused that download address because it is not \
             the official RustyWP release location. Nothing was changed.",
        ));
    }
    let path = url
        .strip_prefix("https://github.com")
        .unwrap_or_default()
        .to_string();
    let (mut host, mut path) = ("github.com".to_string(), path);
    for _ in 0..=3 {
        let (status, headers, body) =
            https_get(&host, &path, "application/octet-stream", max, 30)?;
        if [301, 302, 303, 307, 308].contains(&status) {
            let location = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.trim().to_string());
            match location.as_deref().and_then(valid_redirect_target) {
                Some((h, p)) => {
                    host = h;
                    path = p;
                    continue;
                }
                None => {
                    return Err(plain(
                        format!("refused redirect from {host} to {location:?}"),
                        "GitHub sent the download somewhere RustyWP does \
                         not trust, so the update was stopped. Nothing \
                         was changed.",
                    ))
                }
            }
        }
        if status != 200 {
            return Err(plain(
                format!("asset download answered HTTP {status} from {host}"),
                "The update download did not finish, so nothing was \
                 changed. Check the internet connection and try again.",
            ));
        }
        return Ok(body);
    }
    Err(plain(
        "asset download redirected too many times",
        "The update download kept being sent to a new address, so it \
         was stopped. Nothing was changed; try again later.",
    ))
}

/// One-click self-update, end to end. Blocking; admin + CSRF are the
/// caller's job. Concurrent runs are refused. On success the new
/// binary is on disk and the old one kept as backup, but this process
/// keeps serving the old version: it deliberately does **not**
/// re-exec or spawn a replacement — under systemd/Docker/a supervisor
/// that fights the supervisor, risks a double-bind or a dead site if
/// the new binary fails to boot, and drops in-flight requests either
/// way. The admin restarts the process (the result page says so),
/// which is also the moment rollback stays one rename away.
pub fn perform_self_update() -> Result<UpdateOutcome, String> {
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
    static RUNNING: AtomicBool = AtomicBool::new(false);
    if RUNNING.swap(true, AtomicOrdering::SeqCst) {
        return Err("An update is already running. Wait for it to \
                    finish before trying again."
            .to_string());
    }
    let result = perform_self_update_inner();
    RUNNING.store(false, AtomicOrdering::SeqCst);
    result
}

fn perform_self_update_inner() -> Result<UpdateOutcome, String> {
    let exe = std::env::current_exe().map_err(|e| {
        plain(
            format!("could not locate own executable: {e}"),
            "RustyWP could not find its own binary file, so it cannot \
             update itself. Update manually instead.",
        )
    })?;
    if let Some(blocker) = exe_blocker(&exe) {
        return Err(blocker);
    }
    let Some(asset_name) = current_asset_name() else {
        return Err(format!(
            "There is no prebuilt RustyWP binary for this platform \
             ({} {}), so one-click update is not available. Update \
             manually instead.",
            std::env::consts::OS,
            std::env::consts::ARCH
        ));
    };
    let release = latest_release()?;
    if !is_newer(&release.latest, CURRENT) {
        return Ok(UpdateOutcome::AlreadyLatest {
            latest: release.latest,
        });
    }
    let Some(asset) = release.asset.filter(|a| a.name == asset_name) else {
        return Err(format!(
            "RustyWP {} is available, but that release has no \
             checksum-verified {asset_name} binary, so one-click \
             update will not install it. Update manually from the \
             release page instead.",
            release.latest
        ));
    };
    // Checksum first (tiny), then the binary; verify before any
    // filesystem change. A missing/unreadable checksum aborts.
    let checksum_name = format!("{}.sha256", asset.name);
    let checksum_bytes = download_asset(
        &asset.checksum_url,
        &release.tag,
        &checksum_name,
        MAX_CHECKSUM_BYTES,
    )?;
    let expected = std::str::from_utf8(&checksum_bytes)
        .ok()
        .and_then(|text| parse_checksum_file(text, &asset.name))
        .ok_or_else(|| {
            plain(
                "published checksum file was not recognised",
                "The release's checksum file could not be read, so \
                 RustyWP refused to install the update. Nothing was \
                 changed.",
            )
        })?;
    let binary = download_asset(
        &asset.binary_url,
        &release.tag,
        &asset.name,
        MAX_BINARY_BYTES,
    )?;
    if !verify_checksum(&binary, &expected) {
        return Err(plain(
            format!(
                "checksum mismatch for {} {}: expected {expected}, got {}",
                asset.name,
                release.latest,
                sha256_hex(&binary)
            ),
            "The downloaded update did not match its published \
             checksum, so RustyWP refused to install it. Nothing was \
             changed; try again later.",
        ));
    }
    if !looks_like_executable(&binary, std::env::consts::OS) {
        return Err(plain(
            "downloaded asset is not an executable for this OS",
            "The downloaded file does not look like a RustyWP program \
             for this system, so it was not installed. Nothing was \
             changed.",
        ));
    }
    let backup = install_binary(&exe, &binary, &expected, CURRENT)?;
    eprintln!(
        "[rustywp] updates: self-updated {CURRENT} -> {} (backup: {}); \
         restart required",
        release.latest,
        backup.display()
    );
    Ok(UpdateOutcome::Updated {
        from: CURRENT.to_string(),
        to: release.latest,
        backup,
    })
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

// ---------- validated-host HTTPS GET (GitHub only) ----------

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

fn resolve_checked(host: &str) -> Result<SocketAddr, String> {
    let addrs: Vec<SocketAddr> = (host, 443)
        .to_socket_addrs()
        .map_err(|e| {
            plain(
                format!("DNS lookup failed for {host}: {e}"),
                COULD_NOT_CHECK,
            )
        })?
        .collect();
    if addrs.is_empty() {
        return Err(plain(
            format!("DNS lookup returned nothing for {host}"),
            COULD_NOT_CHECK,
        ));
    }
    // Every answer must be public: a mixed answer is a rebinding trick.
    if addrs.iter().any(|a| !is_public_ip(a.ip())) {
        return Err(plain(
            format!("{host} resolves to a private/loopback address; refused"),
            COULD_NOT_CHECK,
        ));
    }
    Ok(addrs[0])
}

fn fetch_latest_release() -> Result<(u16, Vec<u8>), String> {
    let (status, _headers, body) = https_get(
        GITHUB_HOST,
        GITHUB_PATH,
        "application/vnd.github+json",
        MAX_RELEASE_BYTES,
        15,
    )?;
    Ok((status, body))
}

/// `(status, headers, body)` from [`https_get`].
type HttpResponse = (u16, Vec<(String, String)>, Vec<u8>);

/// One HTTPS GET to an already-validated host/path (fixed API host,
/// official github.com asset path, or validated CDN redirect target —
/// never caller input). Redirects are *returned*, not followed here,
/// so the caller can validate each hop. Body capped at `max`.
#[allow(deprecated)] // ring provider, same as the registry fetcher
fn https_get(
    host: &str,
    path: &str,
    accept: &str,
    max: usize,
    read_timeout_secs: u64,
) -> Result<HttpResponse, String> {
    let addr = resolve_checked(host)?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(|e| plain(format!("could not connect to {host}: {e}"), COULD_NOT_CHECK))?;
    tcp.set_read_timeout(Some(Duration::from_secs(read_timeout_secs)))
        .ok();
    tcp.set_write_timeout(Some(Duration::from_secs(10))).ok();
    // GitHub's API requires a User-Agent; no token is sent (public data).
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\n\
         User-Agent: RustyWP/{CURRENT}\r\n\
         Accept: {accept}\r\n\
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
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| plain(format!("invalid TLS server name: {e}"), COULD_NOT_CHECK))?;
    let conn = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
        .map_err(|e| plain(format!("TLS setup failed: {e}"), COULD_NOT_CHECK))?;
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    stream
        .write_all(request.as_bytes())
        .map_err(|e| plain(format!("update request failed: {e}"), COULD_NOT_CHECK))?;
    let raw = read_capped(&mut stream, max)?;
    parse_response_capped(&raw, max)
}

/// Read until EOF (Connection: close), never buffering unboundedly.
fn read_capped(stream: &mut impl Read, max: usize) -> Result<Vec<u8>, String> {
    let limit = max + 64 * 1024 + max / 8;
    let mut raw = Vec::new();
    stream
        .by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| plain(format!("update download failed: {e}"), COULD_NOT_CHECK))?;
    if raw.len() > limit {
        return Err(plain(
            "update response is unexpectedly large",
            COULD_NOT_CHECK,
        ));
    }
    Ok(raw)
}

#[cfg(test)]
fn parse_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let (status, _headers, body) = parse_response_capped(raw, MAX_RELEASE_BYTES)?;
    Ok((status, body))
}

fn parse_response_capped(
    raw: &[u8],
    max: usize,
) -> Result<HttpResponse, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| plain("GitHub sent an invalid response", COULD_NOT_CHECK))?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| plain("GitHub sent an invalid response", COULD_NOT_CHECK))?;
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
        body = decode_chunked_capped(&body, max)?;
    } else if let Some(len) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
    {
        if len > max {
            return Err(plain(
                "update response is unexpectedly large",
                COULD_NOT_CHECK,
            ));
        }
        body.truncate(len);
    }
    if body.len() > max {
        return Err(plain(
            "update response is unexpectedly large",
            COULD_NOT_CHECK,
        ));
    }
    Ok((status, headers, body))
}

#[cfg(test)]
fn decode_chunked(data: &[u8]) -> Result<Vec<u8>, String> {
    decode_chunked_capped(data, MAX_RELEASE_BYTES)
}

fn decode_chunked_capped(data: &[u8], max: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = data;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| plain("invalid chunked response", COULD_NOT_CHECK))?;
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
        if out.len() > max {
            return Err(plain(
                "update response is unexpectedly large",
                COULD_NOT_CHECK,
            ));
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

    fn release_json(tag: &str, assets: &[(&str, &str)]) -> String {
        let assets: Vec<String> = assets
            .iter()
            .map(|(name, url)| {
                format!(r#"{{"name":"{name}","browser_download_url":"{url}"}}"#)
            })
            .collect();
        format!(
            r#"{{"tag_name":"{tag}","html_url":"https://github.com/rustywp/rustywp/releases/tag/{tag}","draft":false,"assets":[{}]}}"#,
            assets.join(",")
        )
    }

    fn official(tag: &str, asset: &str) -> String {
        format!("https://github.com/rustywp/rustywp/releases/download/{tag}/{asset}")
    }

    #[test]
    fn parse_release_ok() {
        let json = release_json(
            "v0.19.0",
            &[
                ("rustywp-linux-x86_64", &official("v0.19.0", "rustywp-linux-x86_64")),
                (
                    "rustywp-linux-x86_64.sha256",
                    &official("v0.19.0", "rustywp-linux-x86_64.sha256"),
                ),
                ("rustywp-macos-aarch64", &official("v0.19.0", "rustywp-macos-aarch64")),
                (
                    "rustywp-macos-aarch64.sha256",
                    &official("v0.19.0", "rustywp-macos-aarch64.sha256"),
                ),
            ],
        );
        let rel = parse_release_info(&json, "linux", "x86_64").unwrap();
        assert_eq!(rel.latest, "0.19.0");
        assert_eq!(rel.tag, "v0.19.0");
        assert_eq!(
            rel.notes_url,
            "https://github.com/rustywp/rustywp/releases/tag/v0.19.0"
        );
        let asset = rel.asset.unwrap();
        assert_eq!(asset.name, "rustywp-linux-x86_64");
        assert_eq!(asset.binary_url, official("v0.19.0", "rustywp-linux-x86_64"));
        assert_eq!(
            asset.checksum_url,
            official("v0.19.0", "rustywp-linux-x86_64.sha256")
        );
        // Other platform picks its own asset; unknown platform: none.
        assert_eq!(
            parse_release_info(&json, "macos", "aarch64")
                .unwrap()
                .asset
                .unwrap()
                .name,
            "rustywp-macos-aarch64"
        );
        assert!(parse_release_info(&json, "windows", "x86_64")
            .unwrap()
            .asset
            .is_none());
        // Bare version tags work too (no assets = no one-click offer).
        let bare = r#"{"tag_name":"1.0.0-rc.1"}"#;
        let rel = parse_release_info(bare, "linux", "x86_64").unwrap();
        assert_eq!(rel.latest, "1.0.0-rc.1");
        assert!(rel.asset.is_none());
    }

    #[test]
    fn parse_release_asset_requires_checksum_and_official_urls() {
        // Binary without .sha256: never installable.
        let json = release_json(
            "v0.19.0",
            &[("rustywp-linux-x86_64", &official("v0.19.0", "rustywp-linux-x86_64"))],
        );
        assert!(parse_release_info(&json, "linux", "x86_64")
            .unwrap()
            .asset
            .is_none());
        // Checksum without binary: same.
        let json = release_json(
            "v0.19.0",
            &[(
                "rustywp-linux-x86_64.sha256",
                &official("v0.19.0", "rustywp-linux-x86_64.sha256"),
            )],
        );
        assert!(parse_release_info(&json, "linux", "x86_64")
            .unwrap()
            .asset
            .is_none());
        // Right names, wrong host/repo/tag: refused.
        for bad in [
            "https://evil.example/rustywp-linux-x86_64",
            "https://github.com/evil/rustywp/releases/download/v0.19.0/rustywp-linux-x86_64",
            "https://github.com/rustywp/rustywp/releases/download/v9.9.9/rustywp-linux-x86_64",
            "http://github.com/rustywp/rustywp/releases/download/v0.19.0/rustywp-linux-x86_64",
        ] {
            let json = release_json(
                "v0.19.0",
                &[
                    ("rustywp-linux-x86_64", bad),
                    (
                        "rustywp-linux-x86_64.sha256",
                        &official("v0.19.0", "rustywp-linux-x86_64.sha256"),
                    ),
                ],
            );
            assert!(
                parse_release_info(&json, "linux", "x86_64")
                    .unwrap()
                    .asset
                    .is_none(),
                "refused: {bad}"
            );
        }
    }

    #[test]
    fn parse_release_rejects_junk() {
        for json in [
            "not json",
            "{}",
            r#"{"html_url":"https://github.com/rustywp/rustywp/releases/tag/v1.0.0"}"#, // no tag
            r#"{"tag_name":""}"#,       // empty tag
            r#"{"tag_name":"nightly"}"#,
            r#"{"tag_name":"v1..2"}"#,
            // html_url must agree with the tag on the official repo.
            r#"{"tag_name":"v1.0.0","html_url":"javascript:alert(1)"}"#,
            r#"{"tag_name":"v1.0.0","html_url":"https://github.com/x/y"}"#,
            r#"{"tag_name":"v1.0.0","html_url":"https://github.com/rustywp/rustywp/releases/tag/v2.0.0"}"#,
            r#"{"tag_name":"v1.0.0","draft":true}"#,
            r#"{"tag_name":123}"#,
        ] {
            assert!(
                parse_release_info(json, "linux", "x86_64").is_none(),
                "rejected: {json}"
            );
        }
    }

    #[test]
    fn platform_asset_selection() {
        assert_eq!(platform_asset_name("linux", "x86_64").unwrap(), "rustywp-linux-x86_64");
        assert_eq!(platform_asset_name("linux", "aarch64").unwrap(), "rustywp-linux-aarch64");
        assert_eq!(platform_asset_name("macos", "x86_64").unwrap(), "rustywp-macos-x86_64");
        assert_eq!(platform_asset_name("macos", "aarch64").unwrap(), "rustywp-macos-aarch64");
        // uname aliases from install.sh.
        assert_eq!(platform_asset_name("darwin", "arm64").unwrap(), "rustywp-macos-aarch64");
        assert_eq!(platform_asset_name("linux", "amd64").unwrap(), "rustywp-linux-x86_64");
        assert_eq!(platform_asset_name("windows", "x86_64").unwrap(), "rustywp-windows-x86_64.exe");
        for (os, arch) in [
            ("windows", "aarch64"),
            ("linux", "arm"),
            ("linux", "x86"),
            ("freebsd", "x86_64"),
            ("", ""),
        ] {
            assert!(platform_asset_name(os, arch).is_none(), "{os}/{arch}");
        }
    }

    #[test]
    fn download_url_validation_is_exact() {
        let good = official("v0.19.0", "rustywp-linux-x86_64");
        assert!(valid_download_url(&good, "v0.19.0", "rustywp-linux-x86_64"));
        for bad in [
            "https://github.com/rustywp/rustywp/releases/download/v0.19.0/rustywp-linux-x86_64?x=1",
            "https://github.com/rustywp/rustywp/releases/download/v0.19.0/rustywp-linux-x86_64#frag",
            "https://github.com:443/rustywp/rustywp/releases/download/v0.19.0/rustywp-linux-x86_64",
            "https://user@github.com/rustywp/rustywp/releases/download/v0.19.0/rustywp-linux-x86_64",
            "https://github.com.evil.example/rustywp/rustywp/releases/download/v0.19.0/rustywp-linux-x86_64",
            "https://github.com/rustywp/rustywp/releases/download/v0.19.0/../rustywp-linux-x86_64",
            "https://github.com/rustywp/rustywp/releases/download/v0.19.0/rustywp-macos-aarch64",
            "https://github.com/rustywp/rustywp/releases/download/v0.19.0/rustywp-linux-x86_64.sha256",
            "https://github.com/rustywp/rustywp/releases/download/v0.19.0%2Frustywp-linux-x86_64",
            "https://GITHUB.COM/rustywp/rustywp/releases/download/v0.19.0/rustywp-linux-x86_64",
        ] {
            assert!(
                !valid_download_url(bad, "v0.19.0", "rustywp-linux-x86_64"),
                "refused: {bad}"
            );
        }
        // Traversal hiding in tag/asset segments.
        assert!(!valid_download_url(&good, "../v0.19.0", "rustywp-linux-x86_64"));
        assert!(!valid_download_url(&good, "v0.19.0", "../rustywp-linux-x86_64"));
    }

    #[test]
    fn redirect_targets_only_github_cdn() {
        for good in [
            "https://objects.githubusercontent.com/github-production-release-asset/1/abc?sig=x",
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/abc?sig=x",
        ] {
            let (host, path) = valid_redirect_target(good).unwrap();
            assert!(ASSET_CDN_HOSTS.contains(&host.as_str()));
            assert!(path.starts_with("/github-production-release-asset/"));
        }
        for bad in [
            "http://objects.githubusercontent.com/x",
            "https://evil.example/x",
            "https://objects.githubusercontent.com.evil.example/x",
            "https://raw.githubusercontent.com/x",
            "https://objects.githubusercontent.com:443/x",
            "https://user@objects.githubusercontent.com/x",
            "https://objects.githubusercontent.com/x#frag",
            "https://objects.githubusercontent.com/x y",
            "https://objects.githubusercontent.com",
            "//objects.githubusercontent.com/x",
        ] {
            assert!(valid_redirect_target(bad).is_none(), "refused: {bad}");
        }
    }

    #[test]
    fn checksum_parse_and_verify() {
        let bytes = b"new binary bytes";
        let hash = sha256_hex(bytes);
        assert!(verify_checksum(bytes, &hash));
        assert!(verify_checksum(bytes, &hash.to_ascii_uppercase()));
        assert!(!verify_checksum(b"tampered", &hash));
        assert!(!verify_checksum(bytes, "abc"));
        assert!(!verify_checksum(bytes, &"z".repeat(64)));
        // sha256sum / shasum formats.
        assert_eq!(
            parse_checksum_file(&format!("{hash}  rustywp-linux-x86_64\n"), "rustywp-linux-x86_64"),
            Some(hash.clone())
        );
        assert_eq!(
            parse_checksum_file(&format!("{hash} *rustywp-linux-x86_64"), "rustywp-linux-x86_64"),
            Some(hash.clone())
        );
        assert_eq!(parse_checksum_file(&hash, "rustywp-linux-x86_64"), Some(hash.clone()));
        // Wrong filename, extra lines, junk: refused.
        assert!(parse_checksum_file(
            &format!("{hash}  rustywp-macos-aarch64"), "rustywp-linux-x86_64").is_none());
        assert!(parse_checksum_file(
            &format!("{hash}  rustywp-linux-x86_64\n{hash}  other"), "rustywp-linux-x86_64").is_none());
        assert!(parse_checksum_file("not a checksum", "rustywp-linux-x86_64").is_none());
        assert!(parse_checksum_file("", "rustywp-linux-x86_64").is_none());
    }

    #[test]
    fn executable_magic_gate() {
        assert!(looks_like_executable(b"\x7fELF....", "linux"));
        assert!(!looks_like_executable(b"<html>404</html>", "linux"));
        assert!(looks_like_executable(b"\xcf\xfa\xed\xfe....", "macos"));
        assert!(looks_like_executable(b"\xca\xfe\xba\xbe....", "macos"));
        assert!(!looks_like_executable(b"\x7fELF....", "macos"));
        assert!(!looks_like_executable(b"", "linux"));
        assert!(!looks_like_executable(b"\x7fELF....", "windows"));
    }

    #[test]
    fn dev_build_paths_are_blocked() {
        for dev in [
            "/home/u/rustywp/core/target/debug/rustywp",
            "/home/u/rustywp/core/target/release/rustywp",
            "/home/u/rustywp/core/target/debug/deps/rustywp-abc123",
        ] {
            assert!(exe_blocker(Path::new(dev)).is_some(), "{dev}");
        }
        for installed in [
            "/home/u/.local/bin/rustywp",
            "/usr/local/bin/rustywp",
            "/opt/rustywp/rustywp",
            "/home/u/targets/rustywp",
        ] {
            assert!(exe_blocker(Path::new(installed)).is_none(), "{installed}");
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rustywp-update-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn install_binary_swaps_and_keeps_backup() {
        let dir = temp_dir("swap");
        let exe = dir.join("rustywp");
        std::fs::write(&exe, b"old binary").unwrap();
        let new = b"\x7fELF new binary";
        let backup = install_binary(&exe, new, &sha256_hex(new), "0.18.1").unwrap();
        assert_eq!(backup, dir.join("rustywp.bak-0.18.1"));
        assert_eq!(std::fs::read(&exe).unwrap(), new);
        assert_eq!(std::fs::read(&backup).unwrap(), b"old binary");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_ne!(
                std::fs::metadata(&exe).unwrap().permissions().mode() & 0o111,
                0,
                "installed binary must be executable"
            );
        }
        // Second update never overwrites the first rollback copy.
        let newer = b"\x7fELF newer binary";
        let backup2 = install_binary(&exe, newer, &sha256_hex(newer), "0.18.1").unwrap();
        assert_eq!(backup2, dir.join("rustywp.bak-0.18.1-1"));
        assert_eq!(std::fs::read(&backup).unwrap(), b"old binary");
        assert_eq!(std::fs::read(&backup2).unwrap(), new);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn install_binary_checksum_mismatch_changes_nothing() {
        let dir = temp_dir("mismatch");
        let exe = dir.join("rustywp");
        std::fs::write(&exe, b"old binary").unwrap();
        let err = install_binary(&exe, b"evil bytes", &sha256_hex(b"other"), "0.18.1")
            .unwrap_err();
        assert!(err.contains("checksum"), "{err}");
        assert_eq!(std::fs::read(&exe).unwrap(), b"old binary");
        assert!(!dir.join("rustywp.bak-0.18.1").exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn install_binary_unwritable_location_changes_nothing() {
        // Parent path is a file: temp creation must fail cleanly and
        // the "binary" stays untouched (same error path as a
        // read-only install folder).
        let dir = temp_dir("unwritable");
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let exe = blocker.join("rustywp");
        let new = b"\x7fELF new";
        let err = install_binary(&exe, new, &sha256_hex(new), "0.18.1").unwrap_err();
        assert!(err.contains("read-only"), "{err}");
        assert_eq!(std::fs::read(&blocker).unwrap(), b"not a directory");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn install_binary_follows_symlink_to_real_target() {
        let dir = temp_dir("symlink");
        let real = dir.join("rustywp-real");
        std::fs::write(&real, b"old binary").unwrap();
        let link = dir.join("rustywp");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let new = b"\x7fELF new binary";
        let backup = install_binary(&link, new, &sha256_hex(new), "0.18.1").unwrap();
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(&real).unwrap(), new);
        assert_eq!(std::fs::read(&backup).unwrap(), b"old binary");
        std::fs::remove_dir_all(&dir).ok();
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
        assert!(text.contains("One-click update"));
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
