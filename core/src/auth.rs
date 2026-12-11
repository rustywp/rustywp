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

fn random_token() -> String {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct Session {
    pub user: User,
    pub csrf: String,
}

/// Verify credentials; on success create a 7-day session. Returns (token, csrf).
pub fn login(c: &Connection, username: &str, password: &str) -> Option<(String, String)> {
    let (id, hash): (i64, String) = c.query_row(
        "SELECT id,password_hash FROM users WHERE username=?1", [username],
        |r| Ok((r.get(0)?, r.get(1)?))).ok()?;
    if !verify_password(password, &hash) { return None; }
    let (token, csrf) = (random_token(), random_token());
    c.execute("INSERT INTO sessions(token,user_id,csrf,expires_at) VALUES(?1,?2,?3,datetime('now','+7 days'))",
              rusqlite::params![token, id, csrf]).ok()?;
    Some((token, csrf))
}

pub fn logout(c: &Connection, headers: &HeaderMap) {
    if let Some(t) = cookie(headers, "rustywp_session") {
        c.execute("DELETE FROM sessions WHERE token=?1", [t]).ok();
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
    c.execute("DELETE FROM sessions WHERE expires_at <= datetime('now')", []).ok();
    c.query_row(
        "SELECT u.id,u.username,u.email,u.role,s.csrf FROM sessions s
         JOIN users u ON u.id=s.user_id WHERE s.token=?1", [&token],
        |r| Ok(Session {
            user: User { id: r.get(0)?, username: r.get(1)?, email: r.get(2)?, role: r.get(3)? },
            csrf: r.get(4)?,
        })).ok()
}

pub fn session_cookie_header(token: &str) -> String {
    format!("rustywp_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800")
}
pub const CLEAR_COOKIE: &str = "rustywp_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0";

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
        crate::db::seed(&c); // admin / rusty-admin (dev default)
        assert!(login(&c, "admin", "nope").is_none());
        let (token, csrf) = login(&c, "admin", "rusty-admin").expect("login");
        let mut headers = HeaderMap::new();
        headers.insert("cookie", format!("rustywp_session={token}").parse().unwrap());
        let s = current_session(&c, &headers).expect("session");
        assert_eq!(s.user.role, "admin");
        assert_eq!(s.csrf, csrf);
        logout(&c, &headers);
        assert!(current_session(&c, &headers).is_none());
    }
}
