//! Password hashing (argon2id) + DB-backed session cookies with CSRF tokens.
use crate::db::User;
use argon2::{password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
             Argon2};
use axum::http::HeaderMap;
use rand::RngCore;
use rusqlite::Connection;

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string()).map_err(|e| e.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
        .unwrap_or(false)
}

/// Random one-time password for the first admin: 20 chars from an
/// unambiguous alphabet (~116 bits), grouped for reading off a console.
pub fn generate_password() -> String {
    const CHARS: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let mut buf = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut buf);
    let raw: String = buf.iter().map(|b| CHARS[(*b as usize) % CHARS.len()] as char).collect();
    raw.as_bytes().chunks(5).map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>().join("-")
}

pub fn random_token() -> String {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Constant-time string equality for token comparison.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() { return false; }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Session tokens are stored hashed, so a DB leak yields no usable sessions.
pub(crate) fn token_hash(token: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(token.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

// Precomputed argon2 hash verified for unknown users, so login timing does
// not reveal whether a username exists.
const DUMMY_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$LYstLpQTdnvhx23eMelKzQ$Z6JTx5oS6Wd052Nq4uCD9iCG5LxPxBGkc6iM793H/ns";

pub struct Session {
    pub user: User,
    pub csrf: String,
}

/// Verify credentials; on success create a 7-day session. Returns (token, csrf).
/// Throttled: 10 failures per username in 15 minutes locks further attempts.
#[allow(dead_code)] // convenience for tests/embedders; admin uses verify+2FA step
pub fn login(c: &Connection, username: &str, password: &str) -> Option<(String, String)> {
    create_session(c, verify_credentials(c, username, password)?)
}

pub(crate) fn create_session(c: &Connection, user_id: i64) -> Option<(String, String)> {
    let (token, csrf) = (random_token(), random_token());
    c.execute("INSERT INTO sessions(token,user_id,csrf,expires_at) VALUES(?1,?2,?3,datetime('now','+7 days'))",
              rusqlite::params![token_hash(&token), user_id, csrf]).ok()?;
    Some((token, csrf))
}

pub fn logout(c: &Connection, headers: &HeaderMap) {
    if let Some(t) = cookie(headers, "rustywp_session") {
        c.execute("DELETE FROM sessions WHERE token=?1", [token_hash(&t)]).ok();
    }
}

pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get("cookie")?.to_str().ok()?;
    raw.split(';').filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
}

/// Resolve the session cookie to a user (expired sessions are rejected + cleaned).
pub fn current_session(c: &Connection, headers: &HeaderMap) -> Option<Session> {
    let token = cookie(headers, "rustywp_session")?;
    // Expired sessions simply don't match; cleanup happens opportunistically
    // at login, not with a write on every request.
    c.query_row(
        "SELECT u.id,u.username,u.email,u.role,s.csrf FROM sessions s
         JOIN users u ON u.id=s.user_id WHERE s.token=?1 AND s.expires_at > datetime('now')",
        [token_hash(&token)],
        |r| Ok(Session {
            user: User { id: r.get(0)?, username: r.get(1)?, email: r.get(2)?, role: r.get(3)? },
            csrf: r.get(4)?,
        })).ok()
}

pub fn session_cookie_header(token: &str) -> String {
    // Set RUSTYWP_SECURE_COOKIE=1 behind HTTPS so the cookie never travels plain.
    let secure = if std::env::var("RUSTYWP_SECURE_COOKIE").is_ok_and(|v| v == "1") { "; Secure" } else { "" };
    format!("rustywp_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800{secure}")
}
pub const CLEAR_COOKIE: &str = "rustywp_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0";

/// Current session row (hashed token, csrf, expiry) — used to preserve
/// the operator's login across a backup restore.
pub fn session_row(c: &Connection, headers: &HeaderMap) -> Option<(String, String, String)> {
    let token = cookie(headers, "rustywp_session")?;
    c.query_row(
        "SELECT token,csrf,expires_at FROM sessions WHERE token=?1 AND expires_at > datetime('now')",
        [token_hash(&token)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok()
}


/// Verify username+password (same throttling/timing as login) WITHOUT
/// creating a session — for the TOTP second step. Returns user id.
pub fn verify_credentials(c: &Connection, username: &str, password: &str) -> Option<i64> {
    let username = username.trim().to_ascii_lowercase();
    if username.len() > 64 || password.len() > 1024 {
        verify_password(password, DUMMY_HASH);
        return None;
    }
    let failures: i64 = c.query_row(
        "SELECT COUNT(*) FROM login_attempts WHERE username=?1 AND attempted_at > datetime('now','-15 minutes')",
        [&username], |r| r.get(0)).unwrap_or(0);
    if failures >= 10 { return None; }
    let found: Option<(i64, String)> = c.query_row(
        "SELECT id,password_hash FROM users WHERE username=?1", [&username],
        |r| Ok((r.get(0)?, r.get(1)?))).ok();
    let ok = match &found {
        Some((_, hash)) => verify_password(password, hash),
        None => { verify_password(password, DUMMY_HASH); false }
    };
    if !ok {
        c.execute("INSERT INTO login_attempts(username) VALUES(?1)", [&username]).ok();
        return None;
    }
    c.execute("DELETE FROM login_attempts WHERE username=?1", [&username]).ok();
    found.map(|(id, _)| id)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hash_roundtrip() {
        let h = hash_password("correct horse").unwrap();
        assert!(h.starts_with("$argon2"));
        assert!(verify_password("correct horse", &h));
        assert!(!verify_password("wrong", &h));
    }
    #[test]
    fn login_session_flow() {
        let c = Connection::open_in_memory().unwrap();
        crate::db::migrate(&c);
        let seeded = crate::db::seed(&c).expect("seeded admin");
        let pass = seeded.generated_password.expect("generated password");
        assert_ne!(pass, "rusty-admin");
        assert!(login(&c, "admin", "rusty-admin").is_none(), "no known default");
        assert!(login(&c, "admin", "nope").is_none());
        let (token, csrf) = login(&c, "admin", &pass).expect("login");
        let mut headers = HeaderMap::new();
        headers.insert("cookie", format!("rustywp_session={token}").parse().unwrap());
        let s = current_session(&c, &headers).expect("session");
        assert_eq!(s.user.role, "admin");
        assert_eq!(s.csrf, csrf);
        logout(&c, &headers);
        assert!(current_session(&c, &headers).is_none());
    }
}


