//! Per-client session: the state machine driving one accepted connection
//! from sniff through auth to (session-mode) relay and pool checkin.
//!
//! See `docs/DESIGN.md` § Architecture ("Per-client task") and § Pool modes
//! ("session").

use std::collections::HashMap;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use elef_proto::backend::{
    Authentication, BackendKeyData, ParameterStatus, ReadyForQuery, TxnStatus,
    encode_error_response,
};
use elef_proto::error::ProtoError;
use elef_proto::frame::{Decoder, Frame};
use elef_proto::frontend::{
    FrontendMessage, parse_frontend, parse_sasl_initial_response, parse_sasl_response,
};
use elef_proto::startup::{Sniff, StartupPacket, sniff};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, info, instrument, warn};

use crate::auth::{md5, scram};
use crate::config::{AuthType, Config, StoredSecret};
use crate::pool::PoolHandle;

/// Errors that can end a client session before it reaches the relay phase.
#[derive(Debug, Error)]
enum SessionError {
    /// A transport-level failure talking to the client.
    #[error("io error talking to client: {0}")]
    Io(#[from] std::io::Error),
    /// A malformed message from the client.
    #[error("protocol error from client: {0}")]
    Proto(#[from] ProtoError),
    /// `ELEF_CLIENT_LOGIN_TIMEOUT` elapsed before startup+auth completed.
    #[error("client login timed out")]
    LoginTimeout,
    /// Not a failure: the connection ended (or was deliberately dropped —
    /// TLS/GSSENC direct handshake, or a bare `CancelRequest`) before or
    /// during startup, with nothing more to say to the client.
    #[error("connection closed before completing startup")]
    Closed,
    /// A failure dialing or writing to the checked-out server connection.
    #[error("server connection error: {0}")]
    Server(#[from] crate::server::ServerError),
}

/// Runs one accepted client connection end-to-end. Never panics; every
/// failure is logged and simply ends the task.
#[instrument(skip_all, fields(peer = %stream.peer_addr().map(|a| a.to_string()).unwrap_or_default()))]
#[allow(
    clippy::large_futures,
    reason = "this is the top-level per-connection task future (spawned once per client, already heap-boxed by the executor); boxing it again here would just move the same allocation around"
)]
pub async fn run(stream: TcpStream, config: Arc<Config>, pool: PoolHandle) {
    match run_inner(stream, &config, &pool).await {
        Ok(()) => debug!("client session ended"),
        Err(SessionError::Closed) => debug!("client disconnected before completing startup"),
        Err(SessionError::LoginTimeout) => warn!("client login timed out"),
        Err(err) => warn!(error = %err, "client session ended with error"),
    }
}

#[allow(
    clippy::large_futures,
    reason = "state held live across the relay select loop (frame buffers/decoders on both sides) makes this future large regardless of how the surrounding code is split up; it's awaited exactly once per connection from run(), which is already the top-level spawned task"
)]
async fn run_inner(
    stream: TcpStream,
    config: &Config,
    pool: &PoolHandle,
) -> Result<(), SessionError> {
    // ELEF_CLIENT_LOGIN_TIMEOUT bounds sniff+startup AND the auth exchange that
    // follows (waiting on a client's PasswordMessage is part of "logging in", not
    // just parsing the startup packet) — one deadline computed up front and reused
    // across both `timeout_at` calls below, rather than restarting the clock for
    // the second phase.
    let deadline = tokio::time::Instant::now() + config.timeouts.client_login_timeout;

    let login_fut = login(stream, config);
    let (mut stream, mut buf, decoder, params) =
        match tokio::time::timeout_at(deadline, login_fut).await {
            Ok(result) => result?,
            Err(_elapsed) => return Err(SessionError::LoginTimeout),
        };

    let auth_fut = validate_and_authenticate(&mut stream, &mut buf, &decoder, config, &params);
    let auth_result = match tokio::time::timeout_at(deadline, auth_fut).await {
        Ok(result) => result?,
        Err(_elapsed) => return Err(SessionError::LoginTimeout),
    };
    if let Some(failure) = auth_result {
        write_error(&mut stream, "FATAL", &failure.code, &failure.message).await?;
        return Ok(());
    }

    let mut conn = match pool.checkout().await {
        Ok(conn) => conn,
        Err(err) => {
            let message = format!("could not obtain a server connection: {err}");
            write_error(&mut stream, "FATAL", "53300", &message).await?;
            return Ok(());
        }
    };

    link_client(&mut stream, &conn).await?;

    if !buf.is_empty() {
        conn.write_bytes(&buf).await?;
        buf.clear();
    }

    match conn.relay(&mut stream).await {
        crate::server::RelayOutcome::ClientDisconnected => {
            pool.checkin(conn, true).await;
        }
        crate::server::RelayOutcome::ServerGone => {
            debug!("server ended the connection; not returning it to the pool");
            pool.conn_lost().await;
        }
        crate::server::RelayOutcome::Io(err) => {
            warn!(error = %err, "relay io error; not returning the connection to the pool");
            pool.conn_lost().await;
        }
    }
    Ok(())
}

/// Validates the requested `database`/`user`/startup parameters against
/// `config`, then runs the client-edge auth exchange. Returns `Ok(None)` on
/// success, `Ok(Some(failure))` for a clean rejection the caller should
/// report via `ErrorResponse`.
async fn validate_and_authenticate(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    decoder: &Decoder,
    config: &Config,
    params: &[(String, String)],
) -> Result<Option<AuthFailure>, SessionError> {
    let params_map: HashMap<&str, &str> = params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let requested_db = params_map.get("database").copied().unwrap_or_default();
    if requested_db != config.server.dbname {
        return Ok(Some(AuthFailure::owned(
            "3D000",
            format!("database {requested_db:?} does not exist"),
        )));
    }

    let expected_user = config
        .client_auth
        .auth_user
        .as_deref()
        .unwrap_or(config.server.user.as_str());
    let requested_user = params_map.get("user").copied().unwrap_or_default();
    if requested_user != expected_user {
        return Ok(Some(AuthFailure::owned(
            "28000",
            format!("role {requested_user:?} does not exist"),
        )));
    }

    for (name, _value) in params {
        if name == "user" || name == "database" {
            continue;
        }
        let known = crate::config::ALWAYS_TRACKED_PARAMETERS.contains(&name.as_str())
            || config
                .pool
                .track_extra_parameters
                .iter()
                .any(|p| p.eq_ignore_ascii_case(name))
            || config
                .pool
                .ignore_startup_parameters
                .iter()
                .any(|p| p.eq_ignore_ascii_case(name));
        if !known {
            return Ok(Some(AuthFailure::owned(
                "08P01",
                format!("unsupported startup parameter: {name}"),
            )));
        }
    }

    authenticate_client(stream, buf, decoder, config).await
}

/// Sends `AuthenticationOk`, replays the checked-out server's recorded
/// `ParameterStatus` set, fabricates `BackendKeyData`, and sends
/// `ReadyForQuery(Idle)` — the startup response a client expects, built from
/// the real server connection now backing this session.
async fn link_client(
    stream: &mut TcpStream,
    conn: &crate::server::ServerConn,
) -> Result<(), SessionError> {
    stream.write_all(&Authentication::Ok.encode()).await?;
    for (name, value) in &conn.params {
        let ps = ParameterStatus {
            name: name.clone(),
            value: value.clone(),
        };
        stream.write_all(&ps.encode()).await?;
    }
    let mut rng = StdRng::from_os_rng();
    let fabricated = BackendKeyData {
        pid: rng.random(),
        // TODO(cancels): store the (fabricated key -> conn.backend_key) mapping once
        // cancel broadcast support lands; for now the key is generated but unused.
        key: rng.random(),
    };
    stream.write_all(&fabricated.encode()).await?;
    stream
        .write_all(
            &ReadyForQuery {
                status: TxnStatus::Idle,
            }
            .encode(),
        )
        .await?;
    info!(
        fabricated_pid = fabricated.pid,
        "client linked to server connection"
    );
    Ok(())
}

struct AuthFailure {
    code: String,
    message: String,
}

impl AuthFailure {
    fn owned(code: &str, message: String) -> Self {
        Self {
            code: code.to_string(),
            message,
        }
    }

    fn static_str(code: &str, message: &str) -> Self {
        Self::owned(code, message.to_string())
    }
}

/// Runs the client-edge auth exchange for `config.client_auth.auth_type`.
/// Returns `Ok(None)` on success, `Ok(Some(failure))` for a clean rejection
/// the caller should report via `ErrorResponse`, or `Err` on a transport
/// failure.
async fn authenticate_client(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    decoder: &Decoder,
    config: &Config,
) -> Result<Option<AuthFailure>, SessionError> {
    match config.client_auth.auth_type {
        AuthType::Trust => Ok(None),
        AuthType::Plain => {
            let Some(StoredSecret::Plain(expected)) = &config.client_auth.auth_password else {
                return Ok(Some(AuthFailure::static_str(
                    "0A000",
                    "auth method not yet supported for the configured secret format",
                )));
            };
            stream
                .write_all(&Authentication::CleartextPassword.encode())
                .await?;
            let frame = read_frame(stream, buf, decoder).await?;
            let FrontendMessage::PasswordMessage(pw) = parse_frontend(frame)? else {
                return Ok(Some(AuthFailure::static_str(
                    "08P01",
                    "expected PasswordMessage",
                )));
            };
            let supplied = pw.data.strip_suffix(&[0]).unwrap_or(&pw.data);
            if supplied == expected.as_bytes() {
                Ok(None)
            } else {
                Ok(Some(AuthFailure::static_str(
                    "28P01",
                    "password authentication failed",
                )))
            }
        }
        AuthType::Md5 => authenticate_md5(stream, buf, decoder, config).await,
        AuthType::ScramSha256 => authenticate_scram(stream, buf, decoder, config).await,
    }
}

/// Runs the `md5` client-edge exchange: sends `AuthenticationMD5Password`
/// with a fresh random salt, reads the client's `PasswordMessage`, and
/// verifies it against the configured secret.
///
/// A `StoredSecret::ScramSha256` cannot answer an md5 challenge (SCRAM's
/// stored/server keys don't reduce back to `md5(password ++ username)`),
/// so that combination is a clean config-mismatch error rather than a
/// silent failure — see `docs/DESIGN.md` § Auth.
async fn authenticate_md5(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    decoder: &Decoder,
    config: &Config,
) -> Result<Option<AuthFailure>, SessionError> {
    let stored_hex = match &config.client_auth.auth_password {
        Some(StoredSecret::Md5(hash)) => hash.clone(),
        Some(StoredSecret::Plain(password)) => {
            let user = config
                .client_auth
                .auth_user
                .as_deref()
                .unwrap_or(config.server.user.as_str());
            md5::hash_password(user, password)
        }
        Some(StoredSecret::ScramSha256(_)) => {
            return Ok(Some(AuthFailure::static_str(
                "28000",
                "server is configured for md5 auth but ELEF_AUTH_PASSWORD is a SCRAM verifier, \
                 which cannot answer an md5 challenge",
            )));
        }
        None => {
            return Ok(Some(AuthFailure::static_str(
                "0A000",
                "auth method not yet supported for the configured secret format",
            )));
        }
    };

    let mut rng = StdRng::from_os_rng();
    let salt: [u8; 4] = rng.random();
    stream
        .write_all(&Authentication::Md5Password { salt }.encode())
        .await?;

    let frame = read_frame(stream, buf, decoder).await?;
    let FrontendMessage::PasswordMessage(pw) = parse_frontend(frame)? else {
        return Ok(Some(AuthFailure::static_str(
            "08P01",
            "expected PasswordMessage",
        )));
    };
    let supplied = pw.data.strip_suffix(&[0]).unwrap_or(&pw.data);
    if md5::verify_response(&stored_hex, salt, supplied) {
        Ok(None)
    } else {
        Ok(Some(AuthFailure::static_str(
            "28P01",
            "password authentication failed",
        )))
    }
}

/// Runs the `scram-sha-256` client-edge exchange: elef is the SCRAM
/// server/verifier. Resolves a [`scram::Verifier`] from the configured
/// secret (a stored verifier used as-is, or a plaintext secret hashed on
/// the fly with a fresh salt), then drives the four-message SASL exchange.
///
/// A `StoredSecret::Md5` cannot produce SCRAM keys (they aren't derivable
/// from an md5 hash), so that combination is a clean config-mismatch error.
async fn authenticate_scram(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    decoder: &Decoder,
    config: &Config,
) -> Result<Option<AuthFailure>, SessionError> {
    let verifier = match &config.client_auth.auth_password {
        Some(StoredSecret::ScramSha256(raw)) => match scram::Verifier::parse(raw) {
            Ok(v) => v,
            Err(_err) => {
                return Ok(Some(AuthFailure::static_str(
                    "XX000",
                    "configured SCRAM verifier (ELEF_AUTH_PASSWORD) is malformed",
                )));
            }
        },
        Some(StoredSecret::Plain(password)) => {
            let mut rng = StdRng::from_os_rng();
            let mut salt = [0u8; 16];
            rng.fill(&mut salt);
            scram::Verifier::derive(password, &salt, scram::DEFAULT_ITERATIONS)
        }
        Some(StoredSecret::Md5(_)) => {
            return Ok(Some(AuthFailure::static_str(
                "28000",
                "server is configured for scram-sha-256 auth but ELEF_AUTH_PASSWORD is an md5 \
                 hash, which cannot produce SCRAM keys",
            )));
        }
        None => {
            return Ok(Some(AuthFailure::static_str(
                "0A000",
                "auth method not yet supported for the configured secret format",
            )));
        }
    };

    run_scram_exchange(stream, buf, decoder, &verifier).await
}

/// Drives the SCRAM-SHA-256 SASL exchange with elef as the verifier:
/// offers the mechanism, reads `SASLInitialResponse`, replies with a
/// challenge (`AuthenticationSASLContinue`), reads `SASLResponse`, verifies
/// the client's proof, and — only on success — sends
/// `AuthenticationSASLFinal` carrying elef's own server signature.
async fn run_scram_exchange(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    decoder: &Decoder,
    verifier: &scram::Verifier,
) -> Result<Option<AuthFailure>, SessionError> {
    stream
        .write_all(
            &Authentication::Sasl {
                mechanisms: vec![scram::MECHANISM.to_string()],
            }
            .encode(),
        )
        .await?;

    let parsed_first = match receive_client_first(stream, buf, decoder).await? {
        Ok(v) => v,
        Err(failure) => return Ok(Some(failure)),
    };

    let mut rng = StdRng::from_os_rng();
    let server_first = scram::build_server_first(
        &parsed_first.nonce,
        &mut rng,
        &verifier.salt,
        verifier.iterations,
    );
    stream
        .write_all(
            &Authentication::SaslContinue {
                data: Bytes::copy_from_slice(server_first.raw.as_bytes()),
            }
            .encode(),
        )
        .await?;

    let parsed_final = match receive_client_final(stream, buf, decoder, &server_first).await? {
        Ok(v) => v,
        Err(failure) => return Ok(Some(failure)),
    };

    let auth_msg = scram::auth_message(
        &parsed_first.bare,
        &server_first.raw,
        &parsed_final.without_proof,
    );
    if !scram::verify_client_proof(verifier, &auth_msg, &parsed_final.proof) {
        return Ok(Some(AuthFailure::static_str(
            "28P01",
            "password authentication failed",
        )));
    }

    let server_sig = scram::server_signature_for(verifier, &auth_msg);
    stream
        .write_all(
            &Authentication::SaslFinal {
                data: Bytes::copy_from_slice(scram::server_final_message(&server_sig).as_bytes()),
            }
            .encode(),
        )
        .await?;

    Ok(None)
}

/// Reads and parses the client's `SASLInitialResponse`, up through a valid
/// `client-first-message`. Split out of [`run_scram_exchange`] to stay
/// under clippy's function-length lint; the two share `AuthFailure`
/// construction rather than each inlining its own error handling.
async fn receive_client_first(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    decoder: &Decoder,
) -> Result<Result<scram::ClientFirst, AuthFailure>, SessionError> {
    let frame = read_frame(stream, buf, decoder).await?;
    let FrontendMessage::PasswordMessage(msg) = parse_frontend(frame)? else {
        return Ok(Err(AuthFailure::static_str(
            "08P01",
            "expected SASLInitialResponse",
        )));
    };
    let Ok(initial) = parse_sasl_initial_response(msg.data) else {
        return Ok(Err(AuthFailure::static_str(
            "08P01",
            "malformed SASLInitialResponse",
        )));
    };
    if initial.mechanism != scram::MECHANISM {
        return Ok(Err(AuthFailure::static_str(
            "0A000",
            "unsupported SASL mechanism",
        )));
    }
    let Some(data) = initial.data else {
        return Ok(Err(AuthFailure::static_str(
            "08P01",
            "SASLInitialResponse had no initial response data",
        )));
    };
    let Ok(client_first) = std::str::from_utf8(&data) else {
        return Ok(Err(AuthFailure::static_str(
            "08P01",
            "client-first-message is not valid UTF-8",
        )));
    };
    match scram::parse_client_first(client_first) {
        Ok(v) => Ok(Ok(v)),
        Err(scram::ScramError::UnsupportedChannelBinding) => Ok(Err(AuthFailure::static_str(
            "0A000",
            "client requested channel binding, which elef does not support (no TLS on this edge)",
        ))),
        Err(_err) => Ok(Err(AuthFailure::static_str(
            "08P01",
            "malformed client-first-message",
        ))),
    }
}

/// Reads and parses the client's `SASLResponse`, up through a valid
/// `client-final-message` whose nonce matches `server_first`'s. Split out
/// of [`run_scram_exchange`] to stay under clippy's function-length lint.
async fn receive_client_final(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    decoder: &Decoder,
    server_first: &scram::ServerFirst,
) -> Result<Result<scram::ClientFinal, AuthFailure>, SessionError> {
    let frame = read_frame(stream, buf, decoder).await?;
    let FrontendMessage::PasswordMessage(msg) = parse_frontend(frame)? else {
        return Ok(Err(AuthFailure::static_str(
            "08P01",
            "expected SASLResponse",
        )));
    };
    // parse_sasl_response never fails (it's the whole payload, verbatim).
    let response = parse_sasl_response(msg.data).expect("parse_sasl_response is infallible");
    let Ok(client_final_str) = std::str::from_utf8(&response.data) else {
        return Ok(Err(AuthFailure::static_str(
            "08P01",
            "client-final-message is not valid UTF-8",
        )));
    };
    let parsed_final = match scram::parse_client_final(client_final_str) {
        Ok(v) => v,
        Err(_err) => {
            return Ok(Err(AuthFailure::static_str(
                "08P01",
                "malformed client-final-message",
            )));
        }
    };
    if parsed_final.nonce != server_first.combined_nonce {
        return Ok(Err(AuthFailure::static_str(
            "28P01",
            "password authentication failed",
        )));
    }
    Ok(Ok(parsed_final))
}

/// Sniffs and parses the client's startup phase: `SSLRequest`/`GSSENCRequest`
/// rejection, `CancelRequest` drop, and finally the real `StartupMessage`.
/// Returns the stream, any bytes already buffered past the startup packet,
/// a decoder to keep using, and the parsed startup parameters.
async fn login(
    mut stream: TcpStream,
    _config: &Config,
) -> Result<(TcpStream, BytesMut, Decoder, Vec<(String, String)>), SessionError> {
    let mut buf = BytesMut::new();
    let decoder = Decoder::default();

    loop {
        while sniff(&buf) == Sniff::NeedMoreData {
            read_more(&mut stream, &mut buf).await?;
        }
        match sniff(&buf) {
            Sniff::TlsClientHello => return Err(SessionError::Closed),
            Sniff::SslRequest | Sniff::GssEncRequest => {
                let _consumed = decoder.decode_untagged(&mut buf)?;
                stream.write_all(b"N").await?;
            }
            Sniff::CancelRequest => {
                // TODO(cancels): parse pid/key and act on it once cancel broadcast
                // support lands (docs/DESIGN.md § Cancels); for now, just drop.
                let payload = decoder.decode_untagged(&mut buf)?;
                if let Some(payload) = payload {
                    let _parsed = StartupPacket::parse(payload);
                }
                return Err(SessionError::Closed);
            }
            Sniff::Startup => {
                let payload = read_untagged(&mut stream, &mut buf, &decoder).await?;
                let packet = StartupPacket::parse(payload)?;
                let StartupPacket::Startup { params, .. } = packet else {
                    return Err(SessionError::Closed);
                };
                return Ok((stream, buf, decoder, params));
            }
            Sniff::NeedMoreData => unreachable!("the loop above only exits once sniffable"),
        }
    }
}

async fn read_more(stream: &mut TcpStream, buf: &mut BytesMut) -> Result<(), SessionError> {
    let mut chunk = [0u8; 4096];
    let n = stream.read(&mut chunk).await?;
    if n == 0 {
        return Err(SessionError::Closed);
    }
    buf.extend_from_slice(&chunk[..n]);
    Ok(())
}

async fn read_untagged(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    decoder: &Decoder,
) -> Result<Bytes, SessionError> {
    loop {
        if let Some(payload) = decoder.decode_untagged(buf)? {
            return Ok(payload);
        }
        read_more(stream, buf).await?;
    }
}

async fn read_frame(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    decoder: &Decoder,
) -> Result<Frame, SessionError> {
    loop {
        if let Some(frame) = decoder.decode(buf)? {
            return Ok(frame);
        }
        read_more(stream, buf).await?;
    }
}

async fn write_error(
    stream: &mut TcpStream,
    severity: &str,
    code: &str,
    message: &str,
) -> Result<(), SessionError> {
    let fields = elef_proto::backend::ErrorFields::minimal(severity, code, message);
    stream.write_all(&encode_error_response(&fields)).await?;
    Ok(())
}
