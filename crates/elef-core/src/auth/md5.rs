//! Postgres `md5` password authentication:
//! `"md5" ++ hex(md5(hex(md5(password ++ username)) ++ salt))`.
//!
//! [`hash_password`] computes the inner hash — the form stored in
//! [`crate::config::StoredSecret::Md5`] (and in postgres's own
//! `pg_authid`, there prefixed with `md5`). [`challenge_response`] computes
//! the outer, salted hash actually sent on the wire in response to
//! `AuthenticationMD5Password`.

use md5::{Digest, Md5};

use super::constant_time_eq;

/// Computes `hex(md5(password ++ username))` — the "stored secret" form of
/// an md5 password (without the `md5` prefix
/// [`crate::config::StoredSecret::Md5`] already strips).
#[must_use]
pub fn hash_password(username: &str, password: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(password.as_bytes());
    hasher.update(username.as_bytes());
    hex_lower(&hasher.finalize())
}

/// Computes the wire response to `AuthenticationMD5Password`.
///
/// The response is `"md5" ++ hex(md5(stored_hex ++ salt))`, where
/// `stored_hex` is the 32-hex-digit value produced by [`hash_password`] (or
/// carried directly in a [`crate::config::StoredSecret::Md5`]).
#[must_use]
pub fn challenge_response(stored_hex: &str, salt: [u8; 4]) -> String {
    let mut hasher = Md5::new();
    hasher.update(stored_hex.as_bytes());
    hasher.update(salt);
    format!("md5{}", hex_lower(&hasher.finalize()))
}

/// Constant-time check that `response` (the raw bytes of a client's
/// `PasswordMessage`, with any trailing NUL already stripped) is the
/// correct md5 response to `salt` for the secret hashed as `stored_hex`.
#[must_use]
pub fn verify_response(stored_hex: &str, salt: [u8; 4], response: &[u8]) -> bool {
    let expected = challenge_response(stored_hex, salt);
    constant_time_eq(expected.as_bytes(), response)
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ignored = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_password_is_32_lowercase_hex_chars() {
        let stored = hash_password("user", "pencil");
        assert_eq!(stored.len(), 32);
        assert!(
            stored
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
    }

    #[test]
    fn hash_password_is_deterministic_and_username_sensitive() {
        assert_eq!(
            hash_password("user", "pencil"),
            hash_password("user", "pencil")
        );
        assert_ne!(
            hash_password("user", "pencil"),
            hash_password("other", "pencil")
        );
        assert_ne!(
            hash_password("user", "pencil"),
            hash_password("user", "not-pencil")
        );
    }

    #[test]
    fn challenge_response_roundtrips_and_verifies() {
        let stored = hash_password("user", "pencil");
        let salt = [1, 2, 3, 4];
        let response = challenge_response(&stored, salt);
        assert!(response.starts_with("md5"));
        assert_eq!(response.len(), 35);
        assert!(verify_response(&stored, salt, response.as_bytes()));
    }

    #[test]
    fn wrong_password_fails_verification() {
        let stored = hash_password("user", "pencil");
        let salt = [1, 2, 3, 4];
        let wrong_stored = hash_password("user", "not-pencil");
        let wrong_response = challenge_response(&wrong_stored, salt);
        assert!(!verify_response(&stored, salt, wrong_response.as_bytes()));
    }

    #[test]
    fn different_salt_changes_response() {
        let stored = hash_password("user", "pencil");
        let a = challenge_response(&stored, [1, 2, 3, 4]);
        let b = challenge_response(&stored, [5, 6, 7, 8]);
        assert_ne!(a, b);
        assert!(!verify_response(&stored, [5, 6, 7, 8], a.as_bytes()));
    }
}
