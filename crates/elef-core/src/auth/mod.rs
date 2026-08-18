//! Client-edge and server-edge authentication.
//!
//! See `docs/DESIGN.md` § Auth: the client edge verifies who connects to
//! elef; the server edge answers postgres's own challenges when elef dials
//! the backend.

pub mod md5;
pub mod scram;

/// Constant-time byte comparison for secret material (proofs, signatures,
/// password hashes).
///
/// `subtle` is not a workspace dependency, so this is a small hand-rolled
/// equivalent: every byte pair is compared and the differences are
/// OR-accumulated into a single byte, so the number of iterations (and thus
/// the timing) depends only on `a`'s length, never on *where* a mismatch
/// occurs or whether one occurs at all.
#[must_use]
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::constant_time_eq;

    #[test]
    fn constant_time_eq_matches_normal_eq_semantics() {
        assert!(constant_time_eq(b"hello", b"hello"));
        assert!(!constant_time_eq(b"hello", b"hellp"));
        assert!(!constant_time_eq(b"hello", b"hell"));
        assert!(constant_time_eq(b"", b""));
    }
}
