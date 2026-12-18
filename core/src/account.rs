//! Account security: TOTP two-factor (RFC 4226/6238), recovery codes,
//! and email password reset.
//!
//! Storage honesty: reset tokens and recovery codes are stored only as
//! SHA-256 hashes (`auth::token_hash`), so a DB leak yields nothing
//! directly usable for those. The TOTP secret is different — verifying
//! a code requires the raw secret, and the schema stores it as plain
//! base32 in `users.totp_secret`. Anyone who reads the DB (or a backup
//! of it) can generate valid codes for that user until they re-enroll.
//! Encrypting it would need a key held outside the DB (env/KMS), which
//! this schema does not have; treat DB/backup access as 2FA-equivalent.
//!
//! Attempt throttling is the caller's job: a 6-digit code with a ±1
//! step window has 3 valid values in 1,000,000, so the login and
//! enrollment-confirm routes must rate-limit code attempts (the
//! password stage already does via `login_attempts`). A correct code
//! also stays valid for its whole ~90s window; there is no used-code
//! tracking, so an intercepted code can be replayed inside that window.

use crate::auth::{hash_password, random_token, token_hash, verify_password};
use rusqlite::Connection;

// ---------- SHA-1 (FIPS 180-1), from scratch: no new dependency ----------

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..20].copy_from_slice(&sha1(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(data);
    let inner_hash = sha1(&inner);
    let mut outer: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&inner_hash);
    sha1(&outer)
}

// ---------- base32 (RFC 4648, uppercase, no padding) ----------

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let n = u64::from_be_bytes([0, 0, 0, buf[0], buf[1], buf[2], buf[3], buf[4]]);
        // 5 bytes = 8 symbols; a short final chunk yields ceil(bits/5).
        let symbols = (chunk.len() * 8).div_ceil(5);
        for i in 0..symbols {
            out.push(B32[((n >> (35 - 5 * i)) & 31) as usize] as char);
        }
    }
    out
}

/// Lenient decode: lowercase, spaces, hyphens and `=` padding accepted
/// (authenticator apps and users produce all of these). `None` on any
/// other character or an impossible unpadded length.
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'-' | b'=' | b'\t' | b'\n' | b'\r'))
        .map(|b| b.to_ascii_uppercase())
        .collect();
    if matches!(clean.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in clean {
        let v = B32.iter().position(|&c| c == b)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

// ---------- randomness via auth::random_token (32 bytes, hex) ----------

fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let hex = random_token();
        for pair in hex.as_bytes().as_chunks::<2>().0 {
            let hi = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
            out.push((hi << 4) | lo);
        }
    }
    out.truncate(n);
    out
}

fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------- TOTP ----------

/// New 160-bit secret as 32 base32 chars (RFC 4226 recommended length).
pub fn generate_secret() -> String {
    base32_encode(&random_bytes(20))
}

fn hotp(key: &[u8], counter: u64, digits: u32) -> String {
    let mac = hmac_sha1(key, &counter.to_be_bytes());
    let offset = (mac[19] & 0x0f) as usize;
    let value = (u32::from_be_bytes([
        mac[offset],
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]) & 0x7fff_ffff)
        % 10u32.pow(digits);
    format!("{value:0width$}", width = digits as usize)
}

/// 6-digit code for one counter value. `secret` is base32 (as stored /
/// as returned by `generate_secret`); empty string if it does not decode.
#[allow(dead_code)] // used by tests + authenticator debugging
pub fn code_at(secret: &str, counter: u64) -> String {
    match base32_decode(secret) {
        Some(key) if !key.is_empty() => hotp(&key, counter, 6),
        _ => String::new(),
    }
}

/// Verify a 6-digit code at `unix_now` (seconds), accepting the previous
/// and next 30s step for clock skew. All three candidates are always
/// computed and compared, so timing does not reveal which step matched.
pub fn verify_totp(secret: &str, code: &str, unix_now: i64) -> bool {
    let code: String = code.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
    if unix_now < 0 || code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some(key) = base32_decode(secret).filter(|k| !k.is_empty()) else {
        return false;
    };
    let counter = (unix_now / 30) as u64;
    let mut ok = false;
    for candidate in [counter.wrapping_sub(1), counter, counter.wrapping_add(1)] {
        // wrapping_sub at counter 0 yields a far-future counter whose
        // code is simply never the user's; no special case needed.
        ok |= ct_eq(&hotp(&key, candidate, 6), &code);
    }
    ok
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `otpauth://` URL for QR/manual entry in an authenticator app.
pub fn otpauth_url(username: &str, secret: &str, issuer: &str) -> String {
    let secret: String = secret
        .chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .collect::<String>()
        .to_ascii_uppercase();
    let (issuer, username) = (issuer.trim(), username.trim());
    let label = if issuer.is_empty() {
        percent_encode(username)
    } else {
        format!("{}:{}", percent_encode(issuer), percent_encode(username))
    };
    let issuer_param = if issuer.is_empty() {
        String::new()
    } else {
        format!("&issuer={}", percent_encode(issuer))
    };
    format!(
        "otpauth://totp/{label}?secret={secret}{issuer_param}&algorithm=SHA1&digits=6&period=30"
    )
}

// ---------- recovery codes ----------

// 32 symbols (no 0/O/1/I) so byte % 32 is uniform; 8 symbols = 40 bits.
const RECOVERY_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// 8 fresh `XXXX-XXXX` codes. Plaintext is shown to the user once;
/// only `token_hash` of the compact form (no hyphen, uppercase) is stored,
/// so entry with/without the hyphen and in any case works.
pub fn generate_recovery_codes() -> Vec<String> {
    let mut codes: Vec<String> = Vec::with_capacity(8);
    while codes.len() < 8 {
        let compact: String = random_bytes(8)
            .iter()
            .map(|b| RECOVERY_ALPHABET[(b % 32) as usize] as char)
            .collect();
        let code = format!("{}-{}", &compact[..4], &compact[4..]);
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    codes
}

fn normalize_recovery(code: &str) -> Option<String> {
    let compact: String = code
        .chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .collect::<String>()
        .to_ascii_uppercase();
    (compact.len() == 8 && compact.bytes().all(|b| RECOVERY_ALPHABET.contains(&b)))
        .then_some(compact)
}

/// Replace all of a user's recovery codes; returns the new plaintext set.
fn replace_recovery_codes(c: &Connection, user_id: i64) -> Result<Vec<String>, String> {
    let codes = generate_recovery_codes();
    c.execute(
        "DELETE FROM totp_recovery_codes WHERE user_id=?1",
        [user_id],
    )
    .map_err(|e| e.to_string())?;
    for code in &codes {
        let compact = normalize_recovery(code).expect("generated code normalizes");
        c.execute(
            "INSERT INTO totp_recovery_codes(user_id,code_hash) VALUES(?1,?2)",
            rusqlite::params![user_id, token_hash(&compact)],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(codes)
}

/// Check a recovery code and burn it. Single statement, so two
/// concurrent uses of the same code cannot both succeed.
pub fn verify_and_consume(c: &Connection, user_id: i64, code: &str) -> bool {
    let Some(compact) = normalize_recovery(code) else {
        return false;
    };
    c.execute(
        "UPDATE totp_recovery_codes SET used_at=datetime('now')
         WHERE id=(SELECT id FROM totp_recovery_codes
                   WHERE user_id=?1 AND code_hash=?2 AND used_at IS NULL LIMIT 1)",
        rusqlite::params![user_id, token_hash(&compact)],
    )
    .map(|n| n == 1)
    .unwrap_or(false)
}

// ---------- password reset ----------

/// Start a reset. Returns `(user_id, stored_email, raw_token)` for the
/// caller to email; `None` for unknown email AND for rate limiting, so
/// the route can answer identically either way (no account enumeration).
/// Every accepted attempt is recorded under the lowercased email —
/// including unknown ones — capped at 3 per hour per email. Attempts
/// past the cap are not recorded, so the window clears an hour after
/// the third attempt instead of being extended by continued spam.
/// A new token invalidates all earlier ones for that user.
pub fn request_reset(c: &Connection, email: &str) -> Option<(i64, String, String)> {
    let email_key = email.trim().to_ascii_lowercase();
    if email_key.is_empty() || email_key.len() > 254 {
        return None;
    }
    let raw_token = random_token(); // always generated: known/unknown cost alike
    c.execute(
        "DELETE FROM reset_attempts WHERE email_key=?1
         AND attempted_at <= datetime('now','-1 hour')",
        [&email_key],
    )
    .ok();
    let recent: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM reset_attempts WHERE email_key=?1
             AND attempted_at > datetime('now','-1 hour')",
            [&email_key],
            |r| r.get(0),
        )
        .unwrap_or(i64::MAX); // fail closed on DB error
    if recent >= 3 {
        return None;
    }
    c.execute(
        "INSERT INTO reset_attempts(email_key,attempted_at) VALUES(?1,datetime('now'))",
        [&email_key],
    )
    .ok()?;
    // Emails are not unique in the schema; oldest account wins.
    let (user_id, stored_email): (i64, String) = c
        .query_row(
            "SELECT id,email FROM users WHERE lower(email)=?1 AND email<>''
             ORDER BY id LIMIT 1",
            [&email_key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok()?;
    c.execute("DELETE FROM password_resets WHERE user_id=?1", [user_id])
        .ok()?;
    c.execute(
        "INSERT INTO password_resets(token_hash,user_id,expires_at,used_at)
         VALUES(?1,?2,datetime('now','+1 hour'),NULL)",
        rusqlite::params![token_hash(&raw_token), user_id],
    )
    .ok()?;
    Some((user_id, stored_email, raw_token))
}

/// Finish a reset: single-use, 1-hour expiry (checked at claim time).
/// On success the password is updated and every session and remaining
/// reset token for the user is deleted. A too-short password is
/// rejected before the token is touched, so the link stays usable.
pub fn consume_reset(c: &Connection, raw_token: &str, new_password: &str) -> Result<i64, String> {
    if new_password.chars().count() < 8 {
        return Err("Password must be at least 8 characters.".into());
    }
    if new_password.len() > 1024 {
        return Err("Password is too long.".into());
    }
    let raw_token = raw_token.trim();
    if raw_token.is_empty() || raw_token.len() > 128 {
        return Err("This reset link is invalid or has expired.".into());
    }
    let hash = token_hash(raw_token);
    let user_id: i64 = c
        .query_row(
            "SELECT user_id FROM password_resets WHERE token_hash=?1
             AND used_at IS NULL AND expires_at > datetime('now')",
            [&hash],
            |r| r.get(0),
        )
        .map_err(|_| "This reset link is invalid or has expired.".to_string())?;
    // Argon2 before opening the transaction: don't hold the writer lock.
    let password_hash = hash_password(new_password)?;
    let tx = c.unchecked_transaction().map_err(|e| e.to_string())?;
    // Atomic claim: a concurrent consume of the same link loses here.
    let claimed = tx
        .execute(
            "UPDATE password_resets SET used_at=datetime('now') WHERE token_hash=?1
             AND used_at IS NULL AND expires_at > datetime('now')",
            [&hash],
        )
        .map_err(|e| e.to_string())?;
    if claimed != 1 {
        return Err("This reset link is invalid or has expired.".into());
    }
    let updated = tx
        .execute(
            "UPDATE users SET password_hash=?1 WHERE id=?2",
            rusqlite::params![password_hash, user_id],
        )
        .map_err(|e| e.to_string())?;
    if updated != 1 {
        return Err("This reset link is invalid or has expired.".into());
    }
    tx.execute("DELETE FROM sessions WHERE user_id=?1", [user_id])
        .map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM password_resets WHERE user_id=?1", [user_id])
        .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(user_id)
}

// ---------- enrollment / login helpers ----------

/// Start (or restart) enrollment: stores a fresh pending secret with
/// 2FA still off, returns it for the QR code. Refuses (`None`) when 2FA
/// is already enabled — re-enrolling must go through `disable` with the
/// password first, so a hijacked session cannot silently swap the
/// secret or switch 2FA off. Also `None` for an unknown user.
pub fn begin_enroll(c: &Connection, user_id: i64) -> Option<String> {
    let secret = generate_secret();
    let n = c
        .execute(
            "UPDATE users SET totp_secret=?1, totp_enabled=0
             WHERE id=?2 AND totp_enabled=0",
            rusqlite::params![secret, user_id],
        )
        .ok()?;
    if n != 1 {
        return None;
    }
    c.execute(
        "DELETE FROM totp_recovery_codes WHERE user_id=?1",
        [user_id],
    )
    .ok();
    Some(secret)
}

/// Confirm enrollment with a code from the app. On success 2FA turns on
/// and the 8 recovery codes are returned — the only time their
/// plaintext exists. A wrong code leaves the pending secret in place
/// for retry; the route must throttle attempts.
pub fn confirm_enroll(c: &Connection, user_id: i64, code: &str) -> Result<Vec<String>, String> {
    let (secret, enabled): (String, i64) = c
        .query_row(
            "SELECT totp_secret,totp_enabled FROM users WHERE id=?1",
            [user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| "No pending two-factor setup.".to_string())?;
    if enabled != 0 {
        return Err("Two-factor authentication is already on.".into());
    }
    if secret.is_empty() {
        return Err("No pending two-factor setup.".into());
    }
    if !verify_totp(&secret, code, now_unix()) {
        return Err("That code did not match. Check the app and try again.".into());
    }
    let tx = c.unchecked_transaction().map_err(|e| e.to_string())?;
    // Guard on the exact secret verified, in case enrollment restarted
    // concurrently between the check and here.
    let n = tx
        .execute(
            "UPDATE users SET totp_enabled=1
             WHERE id=?1 AND totp_secret=?2 AND totp_enabled=0",
            rusqlite::params![user_id, secret],
        )
        .map_err(|e| e.to_string())?;
    if n != 1 {
        return Err("No pending two-factor setup.".into());
    }
    let codes = replace_recovery_codes(&tx, user_id)?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(codes)
}

/// Turn 2FA off (password required): clears the secret and burns all
/// recovery codes. Idempotent for an existing user with the right
/// password. Existing sessions are left alone; revoke them at the
/// route if that is the policy wanted.
pub fn disable(c: &Connection, user_id: i64, password: &str) -> bool {
    if password.len() > 1024 {
        return false;
    }
    let stored: Option<String> = c
        .query_row(
            "SELECT password_hash FROM users WHERE id=?1",
            [user_id],
            |r| r.get(0),
        )
        .ok();
    match stored {
        Some(hash) if verify_password(password, &hash) => {}
        _ => return false,
    }
    let n = c
        .execute(
            "UPDATE users SET totp_secret='', totp_enabled=0 WHERE id=?1",
            [user_id],
        )
        .unwrap_or(0);
    if n != 1 {
        return false;
    }
    c.execute(
        "DELETE FROM totp_recovery_codes WHERE user_id=?1",
        [user_id],
    )
    .ok();
    true
}

/// Must this user pass a second factor at login?
pub fn totp_required(c: &Connection, user_id: i64) -> bool {
    c.query_row(
        "SELECT totp_enabled FROM users WHERE id=?1",
        [user_id],
        |r| r.get::<_, i64>(0),
    )
    .map(|enabled| enabled != 0)
    .unwrap_or(false)
}

/// Failed second-factor attempts allowed per user per window before
/// lockout. Persisted in `totp_attempts`, so minting a fresh pending
/// token (by re-entering the password) does not reset the cap.
pub const TOTP_MAX_FAILURES: i64 = 5;
pub const TOTP_LOCKOUT_MINUTES: i64 = 15;

pub fn totp_locked(c: &Connection, user_id: i64) -> bool {
    c.query_row(
        "SELECT COUNT(*) FROM totp_attempts
         WHERE user_id=?1 AND attempted_at > datetime('now', ?2)",
        rusqlite::params![user_id, format!("-{TOTP_LOCKOUT_MINUTES} minutes")],
        |r| r.get::<_, i64>(0)).unwrap_or(0) >= TOTP_MAX_FAILURES
}

/// Second-factor check at login: a 6-digit TOTP code, or a recovery
/// code (consumed on use). False whenever 2FA is not enabled, so stale
/// recovery codes can never authenticate a non-2FA account. Throttled
/// here (not just at the route): `TOTP_MAX_FAILURES` failures inside
/// `TOTP_LOCKOUT_MINUTES` locks the second factor — even the correct
/// code is refused until the window passes. Success clears failures.
pub fn verify_login_code(c: &Connection, user_id: i64, code: &str) -> bool {
    if totp_locked(c, user_id) { return false; }
    let row: Option<(String, i64)> = c
        .query_row(
            "SELECT totp_secret,totp_enabled FROM users WHERE id=?1",
            [user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    let Some((secret, enabled)) = row else {
        return false;
    };
    if enabled == 0 {
        return false;
    }
    let digits: String = code.chars().filter(|ch| !matches!(ch, ' ' | '-')).collect();
    let ok = if digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_digit()) {
        // A corrupt/empty secret fails here but recovery codes below
        // remain the way back in for a non-6-digit entry.
        verify_totp(&secret, code, now_unix())
    } else {
        verify_and_consume(c, user_id, code)
    };
    if ok {
        c.execute("DELETE FROM totp_attempts WHERE user_id=?1", [user_id]).ok();
    } else {
        c.execute("INSERT INTO totp_attempts(user_id) VALUES(?1)", [user_id]).ok();
        c.execute("DELETE FROM totp_attempts WHERE attempted_at <= datetime('now','-1 day')", []).ok();
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// In-memory DB with the account schema. Adds the columns/tables
    /// only if missing, so this passes both before and after the
    /// migration that introduces them lands in `db::migrate`.
    fn setup() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        crate::db::migrate(&c);
        let _ = crate::db::seed(&c);
        // Known password for disable() tests (seed generates a random one).
        c.execute("UPDATE users SET password_hash=?1 WHERE username='admin'",
                  [crate::auth::hash_password("test-admin-pass").unwrap()]).unwrap();
        for (name, ddl) in [
            (
                "totp_secret",
                "ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT ''",
            ),
            (
                "totp_enabled",
                "ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0",
            ),
        ] {
            let exists: bool = c
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('users') WHERE name=?1)",
                    [name],
                    |r| r.get(0),
                )
                .unwrap();
            if !exists {
                c.execute(ddl, []).unwrap();
            }
        }
        c.execute_batch(
            "CREATE TABLE IF NOT EXISTS password_resets(
               token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
               expires_at TEXT NOT NULL, used_at TEXT);
             CREATE TABLE IF NOT EXISTS totp_recovery_codes(
               id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL,
               code_hash TEXT NOT NULL, used_at TEXT);
             CREATE TABLE IF NOT EXISTS reset_attempts(
               email_key TEXT NOT NULL, attempted_at TEXT NOT NULL DEFAULT (datetime('now')));",
        )
        .unwrap();
        c.execute(
            "UPDATE users SET email='Admin@Example.com' WHERE username='admin'",
            [],
        )
        .unwrap();
        c
    }

    fn admin_id(c: &Connection) -> i64 {
        c.query_row("SELECT id FROM users WHERE username='admin'", [], |r| {
            r.get(0)
        })
        .unwrap()
    }

    #[test]
    fn sha1_and_hmac_vectors() {
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        // RFC 2202 HMAC-SHA1 cases 1 and 2.
        assert_eq!(
            hex(&hmac_sha1(&[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    #[test]
    fn base32_rfc4648_vectors() {
        for (raw, encoded) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32_encode(raw.as_bytes()), encoded);
            assert_eq!(base32_decode(encoded).unwrap(), raw.as_bytes());
        }
        // Lenient input: lowercase, padding, grouping spaces/hyphens.
        assert_eq!(base32_decode("mzxw6ytb-oi======").unwrap(), b"foobar");
        assert_eq!(base32_decode("MZ XW6 YTB OI").unwrap(), b"foobar");
        assert!(base32_decode("MZXW6YT!").is_none());
        assert!(base32_decode("M").is_none()); // impossible length
        assert!(base32_decode("MZX").is_none());
    }

    // RFC 4226/6238 shared secret: ASCII "12345678901234567890".
    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn hotp_rfc4226_vectors() {
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, code) in expected.iter().enumerate() {
            assert_eq!(
                &code_at(RFC_SECRET, counter as u64),
                code,
                "counter {counter}"
            );
        }
        assert_eq!(code_at("not!base32", 0), "");
        assert_eq!(code_at("", 0), "");
    }

    #[test]
    fn totp_rfc6238_vectors_and_window() {
        // RFC 6238 Appendix B, SHA-1, 8 digits; code_at gives the last 6.
        let key = base32_decode(RFC_SECRET).unwrap();
        for (time, eight) in [
            (59u64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ] {
            assert_eq!(hotp(&key, time / 30, 8), eight, "time {time}");
            assert_eq!(code_at(RFC_SECRET, time / 30), &eight[2..]);
        }
        // Window: code for counter 100 verifies at steps 99..=101 only.
        let code = code_at(RFC_SECRET, 100);
        assert!(verify_totp(RFC_SECRET, &code, 99 * 30));
        assert!(verify_totp(RFC_SECRET, &code, 100 * 30 + 29));
        assert!(verify_totp(RFC_SECRET, &code, 101 * 30));
        assert!(!verify_totp(RFC_SECRET, &code, 98 * 30));
        assert!(!verify_totp(RFC_SECRET, &code, 102 * 30));
        // Grouped entry works; malformed codes never do.
        let grouped = format!("{} {}", &code[..3], &code[3..]);
        assert!(verify_totp(RFC_SECRET, &grouped, 100 * 30));
        assert!(!verify_totp(RFC_SECRET, "12345", 100 * 30));
        assert!(!verify_totp(RFC_SECRET, "1234567", 100 * 30));
        assert!(!verify_totp(RFC_SECRET, "abcdef", 100 * 30));
        assert!(!verify_totp(RFC_SECRET, &code, -1));
        assert!(!verify_totp("", &code, 100 * 30));
    }

    #[test]
    fn secret_and_otpauth_url() {
        let secret = generate_secret();
        assert_eq!(secret.len(), 32);
        assert_eq!(base32_decode(&secret).unwrap().len(), 20);
        assert_ne!(secret, generate_secret());
        assert_eq!(
            otpauth_url("admin", RFC_SECRET, "RustyWP"),
            format!(
                "otpauth://totp/RustyWP:admin?secret={RFC_SECRET}\
                 &issuer=RustyWP&algorithm=SHA1&digits=6&period=30"
            )
        );
        // Label/query parts are percent-encoded; empty issuer omits both.
        let url = otpauth_url("a b@c", "gezd gnbv", "My Site: EU");
        assert!(url.starts_with("otpauth://totp/My%20Site%3A%20EU:a%20b%40c?secret=GEZDGNBV"));
        assert!(url.contains("&issuer=My%20Site%3A%20EU&"));
        assert!(otpauth_url("admin", RFC_SECRET, "").starts_with("otpauth://totp/admin?secret="));
    }

    #[test]
    fn recovery_codes_format_and_single_use() {
        let c = setup();
        let id = admin_id(&c);
        let codes = replace_recovery_codes(&c, id).unwrap();
        assert_eq!(codes.len(), 8);
        let mut unique = codes.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), 8);
        for code in &codes {
            assert_eq!(code.len(), 9);
            assert_eq!(&code[4..5], "-");
            assert!(normalize_recovery(code).is_some());
        }
        // Stored hashed, never plaintext.
        let stored: String = c
            .query_row(
                "SELECT code_hash FROM totp_recovery_codes LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!codes
            .iter()
            .any(|code| code.contains(&stored) || stored.contains(code)));
        // Lowercase, hyphen-less entry works exactly once.
        let entry = codes[0].replace('-', "").to_ascii_lowercase();
        assert!(verify_and_consume(&c, id, &entry));
        assert!(!verify_and_consume(&c, id, &codes[0]));
        // Wrong user and garbage do not consume.
        assert!(!verify_and_consume(&c, id + 99, &codes[1]));
        assert!(!verify_and_consume(&c, id, "!!!!-!!!!"));
        assert!(!verify_and_consume(&c, id, "ABC"));
        assert!(verify_and_consume(&c, id, &codes[1]));
    }

    #[test]
    fn reset_flow_end_to_end() {
        let c = setup();
        let id = admin_id(&c);
        c.execute(
            "INSERT INTO sessions(token,user_id,csrf,expires_at)
             VALUES('hashed',?1,'csrf',datetime('now','+7 days'))",
            [id],
        )
        .unwrap();
        // Unknown email: None, but the attempt is recorded.
        assert!(request_reset(&c, "nobody@example.com").is_none());
        let attempts: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM reset_attempts WHERE email_key='nobody@example.com'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(attempts, 1);
        // Known email, any case: stored email + raw token returned.
        let (uid, email, token1) = request_reset(&c, " admin@example.COM ").unwrap();
        assert_eq!((uid, email.as_str()), (id, "Admin@Example.com"));
        // Only the hash is in the DB.
        let stored: String = c
            .query_row("SELECT token_hash FROM password_resets", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, token_hash(&token1));
        assert_ne!(stored, token1);
        // A second request invalidates the first token.
        let (_, _, token2) = request_reset(&c, "admin@example.com").unwrap();
        assert!(consume_reset(&c, &token1, "new-password-1").is_err());
        // Short password rejected without burning the link.
        assert!(consume_reset(&c, &token2, "short").is_err());
        assert_eq!(consume_reset(&c, &token2, "new-password-1").unwrap(), id);
        // Password actually changed; sessions and resets are gone.
        let hash: String = c
            .query_row("SELECT password_hash FROM users WHERE id=?1", [id], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(verify_password("new-password-1", &hash));
        assert!(!verify_password("rusty-admin", &hash));
        for table in ["sessions", "password_resets"] {
            let n: i64 = c
                .query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE user_id=?1"),
                    [id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 0, "{table} cleared");
        }
        // Single use: replaying the consumed token fails.
        assert!(consume_reset(&c, &token2, "another-password").is_err());
    }

    #[test]
    fn reset_rate_limit_and_expiry() {
        let c = setup();
        // 3 per hour per email, known or not; the 4th gets nothing.
        for _ in 0..3 {
            assert!(request_reset(&c, "admin@example.com").is_some());
        }
        assert!(request_reset(&c, "ADMIN@example.com").is_none());
        for _ in 0..3 {
            assert!(request_reset(&c, "ghost@example.com").is_none());
        }
        let ghost: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM reset_attempts WHERE email_key='ghost@example.com'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ghost, 3, "unknown-email attempts recorded, capped the same");
        // Expired token cannot be consumed.
        let c2 = setup();
        let (_, _, token) = request_reset(&c2, "admin@example.com").unwrap();
        c2.execute(
            "UPDATE password_resets SET expires_at=datetime('now','-1 minute')",
            [],
        )
        .unwrap();
        assert!(consume_reset(&c2, &token, "new-password-1").is_err());
        assert!(consume_reset(&c2, "deadbeef", "new-password-1").is_err());
        assert!(consume_reset(&c2, "", "new-password-1").is_err());
    }

    #[test]
    fn enroll_confirm_login_disable_flow() {
        let c = setup();
        let id = admin_id(&c);
        assert!(!totp_required(&c, id));
        assert!(!verify_login_code(&c, id, "123456"));
        assert!(begin_enroll(&c, id + 99).is_none());
        let secret = begin_enroll(&c, id).unwrap();
        assert_eq!(secret.len(), 32);
        assert!(!totp_required(&c, id), "pending is not enabled");
        // Wrong code: error, still pending, retry with the right one.
        let good = code_at(&secret, (now_unix() / 30) as u64);
        let wrong = if good == "000000" { "111111" } else { "000000" };
        assert!(confirm_enroll(&c, id, wrong).is_err());
        assert!(!totp_required(&c, id));
        let codes = confirm_enroll(&c, id, &good).unwrap();
        assert_eq!(codes.len(), 8);
        assert!(totp_required(&c, id));
        // Confirming again / re-enrolling while enabled is refused.
        assert!(confirm_enroll(&c, id, &good).is_err());
        assert!(begin_enroll(&c, id).is_none());
        // Login: TOTP code works, recovery code works once.
        let login_code = code_at(&secret, (now_unix() / 30) as u64);
        assert!(verify_login_code(&c, id, &login_code));
        assert!(verify_login_code(&c, id, &codes[0]));
        assert!(!verify_login_code(&c, id, &codes[0]));
        assert!(!verify_login_code(&c, id, "ZZZZ-ZZZZ"));
        // Disable needs the password; then nothing verifies any more.
        assert!(!disable(&c, id, "wrong-password"));
        assert!(totp_required(&c, id));
        assert!(disable(&c, id, "test-admin-pass"));
        assert!(!totp_required(&c, id));
        assert!(!verify_login_code(&c, id, &login_code));
        assert!(!verify_login_code(&c, id, &codes[1]));
        let (stored_secret, enabled): (String, i64) = c
            .query_row(
                "SELECT totp_secret,totp_enabled FROM users WHERE id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((stored_secret.as_str(), enabled), ("", 0));
        // After disabling, enrollment can start again with a new secret.
        let secret2 = begin_enroll(&c, id).unwrap();
        assert_ne!(secret2, secret);
    }

    #[test]
    fn totp_login_lockout_after_max_failures() {
        let c = setup();
        let id = admin_id(&c);
        let secret = begin_enroll(&c, id).unwrap();
        let good = code_at(&secret, (now_unix() / 30) as u64);
        let codes = confirm_enroll(&c, id, &good).unwrap();
        let wrong = if good == "000000" { "111111" } else { "000000" };
        // One below the cap: correct code still works and clears failures.
        for _ in 0..TOTP_MAX_FAILURES - 1 {
            assert!(!verify_login_code(&c, id, wrong));
        }
        assert!(!totp_locked(&c, id));
        assert!(verify_login_code(&c, id, &good), "under cap, correct code works");
        // Hit the cap: even correct TOTP and recovery codes are refused.
        for _ in 0..TOTP_MAX_FAILURES {
            assert!(!verify_login_code(&c, id, wrong));
        }
        assert!(totp_locked(&c, id));
        assert!(!verify_login_code(&c, id, &good), "locked: correct code refused");
        assert!(!verify_login_code(&c, id, &codes[0]), "locked: recovery refused, not consumed");
        // Window passes: login works again, recovery code still usable.
        c.execute("UPDATE totp_attempts SET attempted_at=datetime('now','-16 minutes')", []).unwrap();
        assert!(!totp_locked(&c, id));
        assert!(verify_login_code(&c, id, &codes[0]));
    }
}
