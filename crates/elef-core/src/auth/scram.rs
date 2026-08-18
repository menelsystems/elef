//! SCRAM-SHA-256 (RFC 5802 / RFC 7677): message construction, parsing, and
//! the key-derivation math shared by both edges.
//!
//! Elef is the verifier on the client edge (`docs/DESIGN.md` § Auth's
//! `AuthVerifier`) and the client on the server edge (`CredentialProvider`,
//! dialing postgres).
//!
//! **Channel binding:** elef advertises and accepts only the plain
//! `SCRAM-SHA-256` mechanism, never `-PLUS`. There is no TLS on either edge
//! yet (`docs/DESIGN.md` § TLS is design-only so far), so the gs2 header is
//! always the fixed `n,,` ("client does not support channel binding, and
//! sends no authzid").
//!
//! This module only builds/parses SASL payload *strings* — it has no
//! knowledge of the postgres wire framing those strings travel inside
//! (`AuthenticationSASL*`/`SASLInitialResponse`/`SASLResponse` in
//! `elef-proto`); callers in `session.rs`/`server.rs` own that plumbing.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, Mac};
use rand::Rng;
use rand::rngs::StdRng;
use sha2::{Digest, Sha256};

use super::constant_time_eq;

type HmacSha256 = Hmac<Sha256>;

/// The SCRAM mechanism name elef advertises and accepts. No `-PLUS`
/// variant — see the module docs on channel binding.
pub const MECHANISM: &str = "SCRAM-SHA-256";

/// Iteration count elef uses when deriving a verifier on the fly from a
/// plaintext secret (matches postgres's own default for freshly minted
/// SCRAM secrets).
pub const DEFAULT_ITERATIONS: u32 = 4096;

/// The fixed gs2 header elef always sends/expects: no channel binding, no
/// authzid.
const GS2_HEADER: &str = "n,,";

/// Errors parsing a SCRAM protocol message or a stored verifier string.
#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
pub enum ScramError {
    /// A SASL message (client-first/server-first/client-final/server-final)
    /// didn't match the expected grammar.
    #[error("malformed SCRAM message: {0}")]
    Malformed(&'static str),
    /// A stored `SCRAM-SHA-256$...` verifier string didn't match the
    /// expected `<iter>:<salt>$<storedkey>:<serverkey>` grammar.
    #[error("malformed SCRAM verifier: {0}")]
    MalformedVerifier(&'static str),
    /// The client asked for channel binding (or an authzid) elef, with no
    /// TLS on this edge, cannot provide.
    #[error("client requested channel binding, which elef does not support (no TLS on this edge)")]
    UnsupportedChannelBinding,
}

/// A stored SCRAM-SHA-256 verifier.
///
/// The wire format is pgbouncer/postgres's
/// `SCRAM-SHA-256$<iterations>:<b64 salt>$<b64 storedkey>:<b64 serverkey>`,
/// minus the `SCRAM-SHA-256$` prefix
/// ([`crate::config::StoredSecret::ScramSha256`] already strips it).
#[derive(Clone, PartialEq, Eq)]
pub struct Verifier {
    /// PBKDF2 iteration count used to derive this verifier.
    pub iterations: u32,
    /// The salt PBKDF2 was run with.
    pub salt: Vec<u8>,
    /// `SHA-256(ClientKey)` — used to verify a client's proof.
    pub stored_key: [u8; 32],
    /// `HMAC(SaltedPassword, "Server Key")` — used to prove elef's own
    /// identity back to the client via `server_signature_for`.
    pub server_key: [u8; 32],
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verifier")
            .field("iterations", &self.iterations)
            .field("salt", &"<redacted>")
            .field("stored_key", &"<redacted>")
            .field("server_key", &"<redacted>")
            .finish()
    }
}

impl Verifier {
    /// Parses the `<iter>:<b64 salt>$<b64 storedkey>:<b64 serverkey>` form.
    ///
    /// # Errors
    ///
    /// Returns [`ScramError::MalformedVerifier`] if the string doesn't
    /// match that grammar, or a component isn't valid base64/a 32-byte key.
    pub fn parse(s: &str) -> Result<Self, ScramError> {
        let (params, keys) = s
            .split_once('$')
            .ok_or(ScramError::MalformedVerifier("missing '$' separator"))?;
        let (iter_str, salt_str) = params.split_once(':').ok_or(ScramError::MalformedVerifier(
            "missing iteration:salt separator",
        ))?;
        let (stored_str, server_str) = keys.split_once(':').ok_or(
            ScramError::MalformedVerifier("missing storedkey:serverkey separator"),
        )?;

        let iterations: u32 = iter_str
            .parse()
            .map_err(|_e| ScramError::MalformedVerifier("iteration count is not a number"))?;
        let salt = B64
            .decode(salt_str)
            .map_err(|_e| ScramError::MalformedVerifier("salt is not valid base64"))?;
        let stored_key = decode_32(stored_str).ok_or(ScramError::MalformedVerifier(
            "storedkey is not a 32-byte base64 value",
        ))?;
        let server_key = decode_32(server_str).ok_or(ScramError::MalformedVerifier(
            "serverkey is not a 32-byte base64 value",
        ))?;

        Ok(Self {
            iterations,
            salt,
            stored_key,
            server_key,
        })
    }

    /// Derives a verifier from a plaintext password, salt, and iteration
    /// count — used both to turn a `StoredSecret::Plain` into a verifier on
    /// the fly (client edge) and by tests to build a `StoredSecret::ScramSha256`
    /// fixture.
    #[must_use]
    pub fn derive(password: &str, salt: &[u8], iterations: u32) -> Self {
        let salted = salted_password(password, salt, iterations);
        let ck = client_key(&salted);
        Self {
            iterations,
            salt: salt.to_vec(),
            stored_key: stored_key(&ck),
            server_key: server_key(&salted),
        }
    }

    /// Renders this verifier back to the `<iter>:<salt>$<storedkey>:<serverkey>`
    /// form [`Verifier::parse`] accepts (i.e. a `StoredSecret::ScramSha256`
    /// value once prefixed with `SCRAM-SHA-256$`).
    #[must_use]
    pub fn to_stored_string(&self) -> String {
        format!(
            "{}:{}${}:{}",
            self.iterations,
            B64.encode(&self.salt),
            B64.encode(self.stored_key),
            B64.encode(self.server_key)
        )
    }
}

fn decode_32(s: &str) -> Option<[u8; 32]> {
    let bytes = B64.decode(s).ok()?;
    bytes.try_into().ok()
}

/// SASLprep-normalizes a password per RFC 4013. RFC 5802 §5.1 directs
/// implementations to use the original string when `SASLprep` rejects the
/// input (prohibited characters, e.g. unassigned codepoints) rather than
/// failing the whole exchange.
fn saslprep_bytes(password: &str) -> Vec<u8> {
    stringprep::saslprep(password)
        .map_or_else(|_e| password.to_string(), std::borrow::Cow::into_owned)
        .into_bytes()
}

/// `SaltedPassword := PBKDF2(HMAC-SHA-256, SASLprep(password), salt, iterations, 32)`.
#[must_use]
fn salted_password(password: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let pw = saslprep_bytes(password);
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(&pw, salt, iterations, &mut out);
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(key).expect("HMAC-SHA-256 accepts a key of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// `ClientKey := HMAC(SaltedPassword, "Client Key")`.
#[must_use]
fn client_key(salted_password: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(salted_password, b"Client Key")
}

/// `StoredKey := H(ClientKey)`.
#[must_use]
fn stored_key(client_key: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(client_key).into()
}

/// `ServerKey := HMAC(SaltedPassword, "Server Key")`.
#[must_use]
fn server_key(salted_password: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(salted_password, b"Server Key")
}

fn xor32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// Generates a fresh nonce: 24 random bytes, base64-encoded (the same
/// shape libpq and postgres itself use).
#[must_use]
pub fn generate_nonce(rng: &mut StdRng) -> String {
    let mut raw = [0u8; 24];
    rng.fill(&mut raw);
    B64.encode(raw)
}

/// The client's first message: gs2 header + `n=,r=<nonce>`.
///
/// Elef always sends an empty SCRAM username (`n=`) — the real username was
/// already given in the startup packet's `user` parameter, matching libpq's
/// own behavior of leaving SCRAM identity to the outer protocol.
#[must_use]
pub fn client_first_bare(nonce: &str) -> String {
    format!("n=,r={nonce}")
}

/// The full client-first-message: the fixed `n,,` gs2 header + [`client_first_bare`].
#[must_use]
pub fn client_first_message(nonce: &str) -> String {
    format!("{GS2_HEADER}{}", client_first_bare(nonce))
}

/// A parsed client-first-message.
#[derive(Debug, Clone)]
pub struct ClientFirst {
    /// The message with the gs2 header stripped — the `client-first-message-bare`
    /// piece the auth message is built from.
    pub bare: String,
    /// The client's nonce (`r=`).
    pub nonce: String,
}

/// Parses a client-first-message (the data half of a `SASLInitialResponse`).
///
/// # Errors
///
/// Returns [`ScramError::UnsupportedChannelBinding`] if the gs2 header asks
/// for channel binding (`p=...`), or [`ScramError::Malformed`] if the
/// message doesn't otherwise parse.
pub fn parse_client_first(message: &str) -> Result<ClientFirst, ScramError> {
    // gs2-header is "n,," (no channel binding) or "y,," (client supports
    // binding but believes the server doesn't) — elef accepts both since it
    // never binds either way. "p=<cb-name>," demands binding elef can't do.
    let bare = if let Some(rest) = message.strip_prefix("n,,") {
        rest
    } else if let Some(rest) = message.strip_prefix("y,,") {
        rest
    } else if message.starts_with("p=") {
        return Err(ScramError::UnsupportedChannelBinding);
    } else {
        return Err(ScramError::Malformed("unrecognized gs2 header"));
    };

    let mut nonce = None;
    for field in bare.split(',') {
        if let Some(n) = field.strip_prefix("r=") {
            nonce = Some(n.to_string());
        }
        // "n=<username>" is intentionally ignored — see the module docs.
    }
    let nonce = nonce.ok_or(ScramError::Malformed("client-first-message missing nonce"))?;

    Ok(ClientFirst {
        bare: bare.to_string(),
        nonce,
    })
}

/// A server-first-message: the combined nonce, salt, and iteration count.
#[derive(Debug, Clone)]
pub struct ServerFirst {
    /// The exact wire text of this message, needed verbatim to build the
    /// auth message later.
    pub raw: String,
    /// `r=`: the client's nonce with the server's own suffix appended.
    pub combined_nonce: String,
    /// `s=`: the (decoded) salt.
    pub salt: Vec<u8>,
    /// `i=`: the PBKDF2 iteration count.
    pub iterations: u32,
}

/// Builds a server-first-message: `client_nonce` extended with a freshly
/// generated server nonce suffix, plus `salt`/`iterations` from the
/// [`Verifier`] being authenticated against.
#[must_use]
pub fn build_server_first(
    client_nonce: &str,
    rng: &mut StdRng,
    salt: &[u8],
    iterations: u32,
) -> ServerFirst {
    let combined_nonce = format!("{client_nonce}{}", generate_nonce(rng));
    let raw = format!("r={combined_nonce},s={},i={iterations}", B64.encode(salt));
    ServerFirst {
        raw,
        combined_nonce,
        salt: salt.to_vec(),
        iterations,
    }
}

/// Parses a server-first-message (the data half of `AuthenticationSASLContinue`).
///
/// # Errors
///
/// Returns [`ScramError::Malformed`] if any of the nonce/salt/iteration
/// fields are missing or malformed.
pub fn parse_server_first(raw: &str) -> Result<ServerFirst, ScramError> {
    let mut nonce = None;
    let mut salt = None;
    let mut iterations = None;
    for field in raw.split(',') {
        if let Some(v) = field.strip_prefix("r=") {
            nonce = Some(v.to_string());
        } else if let Some(v) = field.strip_prefix("s=") {
            salt =
                Some(B64.decode(v).map_err(|_e| {
                    ScramError::Malformed("server-first salt is not valid base64")
                })?);
        } else if let Some(v) = field.strip_prefix("i=") {
            iterations = Some(v.parse::<u32>().map_err(|_e| {
                ScramError::Malformed("server-first iteration count is not a number")
            })?);
        }
    }
    let combined_nonce =
        nonce.ok_or(ScramError::Malformed("server-first-message missing nonce"))?;
    let salt = salt.ok_or(ScramError::Malformed("server-first-message missing salt"))?;
    let iterations = iterations.ok_or(ScramError::Malformed(
        "server-first-message missing iteration count",
    ))?;
    Ok(ServerFirst {
        raw: raw.to_string(),
        combined_nonce,
        salt,
        iterations,
    })
}

/// RFC 5802 §5: the client MUST verify that a server-first-message's
/// combined nonce starts with the nonce it sent, and abort the exchange
/// otherwise.
///
/// Used on the server edge (elef as the SCRAM client) right after parsing
/// the server's response — pulled out as a pure predicate so it's testable
/// without standing up a fake postgres connection.
#[must_use]
pub fn nonce_extends_client(combined_nonce: &str, client_nonce: &str) -> bool {
    combined_nonce.starts_with(client_nonce)
}

fn channel_binding_b64() -> String {
    B64.encode(GS2_HEADER.as_bytes())
}

/// The client-final-message with the proof field omitted (`c=biws,r=<nonce>`)
/// — the piece needed both to build the auth message and, once `p=` is
/// appended, as the actual wire message.
#[must_use]
pub fn client_final_without_proof(combined_nonce: &str) -> String {
    format!("c={},r={combined_nonce}", channel_binding_b64())
}

/// Appends the client's proof to complete the client-final-message.
#[must_use]
pub fn client_final_message(without_proof: &str, proof: &[u8; 32]) -> String {
    format!("{without_proof},p={}", B64.encode(proof))
}

/// A parsed client-final-message.
#[derive(Debug, Clone)]
pub struct ClientFinal {
    /// Everything before `,p=...` — reused to reconstruct the auth message
    /// on the verifying side.
    pub without_proof: String,
    /// `r=`: must equal the server's combined nonce.
    pub nonce: String,
    /// `p=`: the client's proof.
    pub proof: [u8; 32],
}

/// Parses a client-final-message (the data half of a `SASLResponse`).
///
/// # Errors
///
/// Returns [`ScramError::UnsupportedChannelBinding`] if the echoed channel
/// binding doesn't match what elef sent in the server-first step, or
/// [`ScramError::Malformed`] if the message doesn't otherwise parse.
pub fn parse_client_final(message: &str) -> Result<ClientFinal, ScramError> {
    let (without_proof, proof_field) = message.rsplit_once(',').ok_or(ScramError::Malformed(
        "client-final-message missing proof field",
    ))?;
    let proof_b64 = proof_field.strip_prefix("p=").ok_or(ScramError::Malformed(
        "client-final-message missing proof field",
    ))?;
    let proof_bytes = B64
        .decode(proof_b64)
        .map_err(|_e| ScramError::Malformed("client-final proof is not valid base64"))?;
    let proof: [u8; 32] = proof_bytes
        .try_into()
        .map_err(|_v| ScramError::Malformed("client-final proof is not 32 bytes"))?;

    let mut nonce = None;
    let mut cb = None;
    for field in without_proof.split(',') {
        if let Some(v) = field.strip_prefix("r=") {
            nonce = Some(v.to_string());
        } else if let Some(v) = field.strip_prefix("c=") {
            cb = Some(v.to_string());
        }
    }
    let nonce = nonce.ok_or(ScramError::Malformed("client-final-message missing nonce"))?;
    let cb = cb.ok_or(ScramError::Malformed(
        "client-final-message missing channel binding",
    ))?;
    if cb != channel_binding_b64() {
        return Err(ScramError::UnsupportedChannelBinding);
    }

    Ok(ClientFinal {
        without_proof: without_proof.to_string(),
        nonce,
        proof,
    })
}

/// Builds `AuthMessage := client-first-bare + "," + server-first + "," + client-final-without-proof`
/// — the data both `ClientSignature` and `ServerSignature` are computed over.
#[must_use]
pub fn auth_message(
    client_first_bare: &str,
    server_first_raw: &str,
    client_final_without_proof: &str,
) -> String {
    format!("{client_first_bare},{server_first_raw},{client_final_without_proof}")
}

/// The result of computing a client's response to a SCRAM challenge.
///
/// Holds the proof to send, and the server signature elef should expect
/// back so it can confirm the server (postgres) really knows the password
/// too.
#[derive(Debug, Clone)]
pub struct ClientProof {
    /// `p=`: sent in the client-final-message.
    pub proof: [u8; 32],
    /// The signature elef expects in the server's `v=` — computed here
    /// rather than trusted from the wire.
    pub server_signature: [u8; 32],
}

/// Computes a client's proof and expected server signature from a
/// plaintext `password`, the server-first `salt`/`iterations`, and the
/// full `auth_message`.
///
/// Used on the server edge, where elef is the SCRAM client authenticating
/// to postgres.
#[must_use]
pub fn compute_client_proof(
    password: &str,
    salt: &[u8],
    iterations: u32,
    auth_message: &str,
) -> ClientProof {
    let salted = salted_password(password, salt, iterations);
    let ck = client_key(&salted);
    let sk = stored_key(&ck);
    let signature = hmac_sha256(&sk, auth_message.as_bytes());
    let proof = xor32(&ck, &signature);
    let server_sig = hmac_sha256(&server_key(&salted), auth_message.as_bytes());
    ClientProof {
        proof,
        server_signature: server_sig,
    }
}

/// Verifies a client's proof against a stored [`Verifier`] and the
/// `auth_message` it was computed over. Used on the client edge, where
/// elef is the SCRAM server authenticating an incoming client.
///
/// Recovers `ClientKey' := proof XOR HMAC(verifier.stored_key, auth_message)`,
/// then checks `H(ClientKey') == verifier.stored_key` in constant time —
/// the standard SCRAM server-side verification (RFC 5802 §3), which never
/// needs the plaintext password.
#[must_use]
pub fn verify_client_proof(verifier: &Verifier, auth_message: &str, proof: &[u8; 32]) -> bool {
    let signature = hmac_sha256(&verifier.stored_key, auth_message.as_bytes());
    let recovered_key = xor32(proof, &signature);
    let recovered_stored = stored_key(&recovered_key);
    constant_time_eq(&recovered_stored, &verifier.stored_key)
}

/// Computes the `ServerSignature` elef (as verifier) sends back in
/// `AuthenticationSASLFinal`'s `v=` field.
#[must_use]
pub fn server_signature_for(verifier: &Verifier, auth_message: &str) -> [u8; 32] {
    hmac_sha256(&verifier.server_key, auth_message.as_bytes())
}

/// The server-final-message (`v=<base64 signature>`), sent as
/// `AuthenticationSASLFinal`'s data.
#[must_use]
pub fn server_final_message(signature: &[u8; 32]) -> String {
    format!("v={}", B64.encode(signature))
}

/// Parses a server-final-message and returns the signature it carries.
///
/// # Errors
///
/// Returns [`ScramError::Malformed`] if the message isn't `v=<base64>` of
/// the right length. (A server-final-message can also legally be
/// `e=<error>` on failure; callers that might see that should check for
/// the `e=` prefix themselves before calling this.)
pub fn parse_server_final(message: &str) -> Result<[u8; 32], ScramError> {
    let b64 = message.strip_prefix("v=").ok_or(ScramError::Malformed(
        "server-final-message missing signature",
    ))?;
    let bytes = B64
        .decode(b64)
        .map_err(|_e| ScramError::Malformed("server-final signature is not valid base64"))?;
    bytes
        .try_into()
        .map_err(|_v| ScramError::Malformed("server-final signature is not 32 bytes"))
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;

    use super::*;

    #[test]
    fn verifier_stored_string_roundtrips_through_parse() {
        let v = Verifier::derive("pencil", b"somesalt12345678", DEFAULT_ITERATIONS);
        let rendered = v.to_stored_string();
        let reparsed = Verifier::parse(&rendered).expect("roundtrip parse");
        assert_eq!(reparsed, v);
    }

    #[test]
    fn verifier_debug_never_contains_secret_material() {
        let v = Verifier::derive("pencil", b"somesalt12345678", DEFAULT_ITERATIONS);
        let dbg = format!("{v:?}");
        assert!(!dbg.contains("pencil"));
        assert!(!dbg.to_lowercase().contains("somesalt"));
    }

    #[test]
    fn client_first_message_roundtrips() {
        let mut rng = StdRng::from_os_rng();
        let nonce = generate_nonce(&mut rng);
        let msg = client_first_message(&nonce);
        let parsed = parse_client_first(&msg).expect("parse");
        assert_eq!(parsed.nonce, nonce);
        assert_eq!(parsed.bare, client_first_bare(&nonce));
    }

    #[test]
    fn client_first_rejects_channel_binding_request() {
        let err = parse_client_first("p=tls-server-end-point,,n=,r=abc").unwrap_err();
        assert_eq!(err, ScramError::UnsupportedChannelBinding);
    }

    #[test]
    fn client_first_rejects_garbage() {
        assert!(parse_client_first("garbage").is_err());
        assert!(parse_client_first("n,,n=").is_err()); // missing nonce
    }

    #[test]
    fn server_first_roundtrips() {
        let mut rng = StdRng::from_os_rng();
        let first = build_server_first("clientnonce", &mut rng, b"salt1234", 4096);
        let parsed = parse_server_first(&first.raw).expect("parse");
        assert_eq!(parsed.combined_nonce, first.combined_nonce);
        assert_eq!(parsed.salt, first.salt);
        assert_eq!(parsed.iterations, first.iterations);
        assert!(parsed.combined_nonce.starts_with("clientnonce"));
    }

    #[test]
    fn nonce_extends_client_accepts_honest_server_first_rejects_spliced_one() {
        let mut rng = StdRng::from_os_rng();
        let honest = build_server_first("clientnonce", &mut rng, b"salt1234", 4096);
        assert!(nonce_extends_client(&honest.combined_nonce, "clientnonce"));

        // A server-first-message whose nonce doesn't extend the client's
        // own nonce — e.g. spliced from a different exchange, or a server
        // that ignored the client nonce entirely — must be rejected per
        // RFC 5802 §5.
        let spliced = parse_server_first("r=someone-elses-nonce,s=c2FsdA==,i=4096").expect("parse");
        assert!(!nonce_extends_client(
            &spliced.combined_nonce,
            "clientnonce"
        ));
    }

    #[test]
    fn client_final_roundtrips() {
        let without_proof = client_final_without_proof("combinednonce");
        let proof = [7u8; 32];
        let msg = client_final_message(&without_proof, &proof);
        let parsed = parse_client_final(&msg).expect("parse");
        assert_eq!(parsed.nonce, "combinednonce");
        assert_eq!(parsed.proof, proof);
        assert_eq!(parsed.without_proof, without_proof);
    }

    #[test]
    fn client_final_rejects_wrong_channel_binding() {
        // "biws" is base64("n,,"); corrupt it.
        let msg = "c=eSws,r=combinednonce,p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let err = parse_client_final(msg).unwrap_err();
        assert_eq!(err, ScramError::UnsupportedChannelBinding);
    }

    #[test]
    fn server_final_roundtrips() {
        let sig = [9u8; 32];
        let msg = server_final_message(&sig);
        assert_eq!(parse_server_final(&msg).expect("parse"), sig);
    }

    /// Full four-message exchange between our own client-side and
    /// server-side primitives: a derived verifier authenticates the right
    /// password and both sides land on the same server signature, while a
    /// wrong password is rejected. This stands in for literal RFC 7677
    /// test vectors (not reproduced verbatim here to avoid baking in a
    /// transcription error); correctness against a *real* SCRAM
    /// implementation is additionally exercised by the e2e tests in
    /// `crates/elef/tests/e2e_auth.rs`, which drive both edges against
    /// real postgres containers.
    #[test]
    fn full_exchange_roundtrip_accepts_right_password_rejects_wrong_one() {
        let password = "pencil";
        let mut rng = StdRng::from_os_rng();
        let mut salt = [0u8; 16];
        rng.fill(&mut salt);
        let iterations = DEFAULT_ITERATIONS;
        let verifier = Verifier::derive(password, &salt, iterations);

        // --- client side ---
        let client_nonce = generate_nonce(&mut rng);
        let client_first = client_first_message(&client_nonce);

        // --- server side ---
        let parsed_first = parse_client_first(&client_first).expect("client-first parses");
        assert_eq!(parsed_first.nonce, client_nonce);
        let server_first =
            build_server_first(&client_nonce, &mut rng, &verifier.salt, verifier.iterations);

        // --- client side ---
        let parsed_server_first =
            parse_server_first(&server_first.raw).expect("server-first parses");
        let cfwp = client_final_without_proof(&parsed_server_first.combined_nonce);
        let auth_msg = auth_message(&client_first_bare(&client_nonce), &server_first.raw, &cfwp);
        let cp = compute_client_proof(
            password,
            &parsed_server_first.salt,
            parsed_server_first.iterations,
            &auth_msg,
        );
        let client_final = client_final_message(&cfwp, &cp.proof);

        // --- server side ---
        let parsed_final = parse_client_final(&client_final).expect("client-final parses");
        assert_eq!(parsed_final.nonce, server_first.combined_nonce);
        let server_auth_msg = auth_message(
            &parsed_first.bare,
            &server_first.raw,
            &parsed_final.without_proof,
        );
        assert!(verify_client_proof(
            &verifier,
            &server_auth_msg,
            &parsed_final.proof
        ));
        let server_sig = server_signature_for(&verifier, &server_auth_msg);

        // --- client side: confirms the server (postgres) knew the password too ---
        assert_eq!(server_sig, cp.server_signature);

        // A wrong password produces a proof the verifier rejects.
        let bad_cp = compute_client_proof(
            "not-pencil",
            &parsed_server_first.salt,
            parsed_server_first.iterations,
            &auth_msg,
        );
        assert!(!verify_client_proof(
            &verifier,
            &server_auth_msg,
            &bad_cp.proof
        ));
    }

    #[test]
    fn saslprep_falls_back_to_raw_bytes_on_prohibited_input() {
        // A lone unpaired surrogate-ish/prohibited codepoint would make
        // stringprep::saslprep return Err; salted_password must still
        // produce *some* deterministic output rather than panicking.
        let a = salted_password("pass\u{0}word", b"salt", 100);
        let b = salted_password("pass\u{0}word", b"salt", 100);
        assert_eq!(a, b);
    }
}
