//! Secret-holding newtypes with hand-rolled `Debug` impls so credential
//! material never leaks into logs, panics, or `{:?}` output.

use std::fmt;

/// A plain string that must never be printed. Used for e.g.
/// `ELEF_SERVER_PASSWORD`, which elef sends to postgres and therefore holds
/// as plaintext (unlike [`StoredSecret`], which supports pre-hashed forms).
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedString(String);

impl RedactedString {
    /// Wrap a secret string.
    #[must_use]
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// Borrow the underlying secret.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl From<String> for RedactedString {
    fn from(s: String) -> Self {
        Self(s)
    }
}

/// The client-edge authentication secret configured via `ELEF_AUTH_PASSWORD`.
///
/// Format is auto-detected by prefix, following pgbouncer's userlist secret
/// conventions:
///
/// - `SCRAM-SHA-256$<iterations>:<salt>$<storedkey>:<serverkey>` — a stored
///   SCRAM verifier, used as-is (the plaintext password was never known).
/// - `md5` followed by exactly 32 hex digits — an MD5 password hash.
/// - anything else — a plaintext password.
#[derive(Clone, PartialEq, Eq)]
pub enum StoredSecret {
    /// A pre-computed SCRAM-SHA-256 verifier (everything after the
    /// `SCRAM-SHA-256$` prefix).
    ScramSha256(String),
    /// An MD5 password hash (the 32 hex digits, without the `md5` prefix).
    Md5(String),
    /// A plaintext password.
    Plain(String),
}

impl StoredSecret {
    const SCRAM_PREFIX: &'static str = "SCRAM-SHA-256$";

    /// Auto-detect the format of a raw `ELEF_AUTH_PASSWORD` value.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        if let Some(rest) = raw.strip_prefix(Self::SCRAM_PREFIX) {
            return StoredSecret::ScramSha256(rest.to_string());
        }
        if let Some(rest) = raw.strip_prefix("md5")
            && rest.len() == 32
            && rest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return StoredSecret::Md5(rest.to_string());
        }
        StoredSecret::Plain(raw.to_string())
    }
}

impl fmt::Debug for StoredSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            StoredSecret::ScramSha256(_) => "ScramSha256",
            StoredSecret::Md5(_) => "Md5",
            StoredSecret::Plain(_) => "Plain",
        };
        write!(f, "StoredSecret::{kind}(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_scram() {
        let s = StoredSecret::parse("SCRAM-SHA-256$4096:salt$storedkey:serverkey");
        assert!(
            matches!(s, StoredSecret::ScramSha256(ref v) if v == "4096:salt$storedkey:serverkey")
        );
    }

    #[test]
    fn detects_md5() {
        let hash = "d".repeat(32);
        let s = StoredSecret::parse(&format!("md5{hash}"));
        assert!(matches!(s, StoredSecret::Md5(ref v) if *v == hash));
    }

    #[test]
    fn falls_back_to_plain() {
        let s = StoredSecret::parse("hunter2");
        assert!(matches!(s, StoredSecret::Plain(ref v) if v == "hunter2"));
    }

    #[test]
    fn md5_wrong_length_falls_back_to_plain() {
        let s = StoredSecret::parse("md5tooshort");
        assert!(matches!(s, StoredSecret::Plain(_)));
    }

    #[test]
    fn debug_never_contains_secret() {
        let hash = "d".repeat(32);
        for s in [
            StoredSecret::parse("SCRAM-SHA-256$4096:salt$storedkey:serverkey"),
            StoredSecret::parse(&format!("md5{hash}")),
            StoredSecret::parse("hunter2"),
        ] {
            let dbg = format!("{s:?}");
            assert!(!dbg.contains("salt"));
            assert!(!dbg.contains("storedkey"));
            assert!(!dbg.contains(&hash));
            assert!(!dbg.contains("hunter2"));
        }
    }

    #[test]
    fn redacted_string_debug() {
        let r = RedactedString::new("s3cr3t");
        assert_eq!(format!("{r:?}"), "<redacted>");
        assert_eq!(r.expose(), "s3cr3t");
    }
}
