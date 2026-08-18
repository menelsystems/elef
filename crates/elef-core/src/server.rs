//! The backend postgres connection: TCP + codec, server-edge startup and
//! auth, and the `server_reset_query` used before a session-mode connection
//! re-enters the pool.
//!
//! Server-edge auth speaks `trust` (`AuthenticationOk` immediately),
//! cleartext-password, `md5`, and `scram-sha-256` — see `docs/DESIGN.md`
//! § Auth's `CredentialProvider`. All four answer challenges from a single
//! plaintext `ELEF_SERVER_PASSWORD`; there is no stored-secret concept on
//! this edge (elef must always be able to compute a fresh response).

use std::collections::HashMap;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use elef_proto::backend::{
    Authentication, BackendKeyData, BackendMessage, TxnStatus, parse_backend, parse_error_response,
};
use elef_proto::frame::{Decoder, Frame};
use elef_proto::frontend::{PasswordMessage, Query, SaslInitialResponse, SaslResponse};
use elef_proto::startup::StartupPacket;
use rand::SeedableRng;
use rand::rngs::StdRng;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, instrument, warn};

use crate::auth::{md5, scram};
use crate::config::ServerConfig;

/// Errors dialing or driving a backend postgres connection.
#[derive(Debug, Error)]
pub enum ServerError {
    /// The TCP connect (or the startup exchange, once connected) did not
    /// finish within `ELEF_SERVER_CONNECT_TIMEOUT`.
    #[error("connecting to postgres server timed out")]
    ConnectTimeout,
    /// A transport-level failure talking to the server.
    #[error("io error talking to postgres server: {0}")]
    Io(#[from] std::io::Error),
    /// A malformed message from the server.
    #[error("protocol error from postgres server: {0}")]
    Proto(#[from] elef_proto::ProtoError),
    /// The server closed the connection before startup finished.
    #[error("postgres server closed the connection during startup")]
    UnexpectedEof,
    /// The server sent `ErrorResponse` during startup or reset.
    #[error("postgres server rejected the connection: {message}")]
    Rejected {
        /// The server's error message.
        message: String,
    },
    /// The server demanded an auth method elef does not speak on the
    /// server edge (or a SASL mechanism list that doesn't include
    /// `SCRAM-SHA-256`).
    #[error("server demanded {method}, which elef does not support on the server edge")]
    UnsupportedAuth {
        /// The auth method name, for logging.
        method: &'static str,
    },
    /// The server asked for a password but `ELEF_SERVER_PASSWORD` is unset.
    #[error("postgres server requested a password but none is configured (ELEF_SERVER_PASSWORD)")]
    NoPassword,
    /// A message arrived out of order, or with unparseable contents, during
    /// the md5 or SCRAM exchange.
    #[error("malformed authentication exchange with postgres server: {reason}")]
    MalformedAuth {
        /// What was expected instead, for logging.
        reason: &'static str,
    },
    /// The server's SCRAM `AuthenticationSASLFinal` signature didn't match
    /// what elef computed from `ELEF_SERVER_PASSWORD` — i.e. the *server*
    /// side of the mutual exchange failed to prove itself. Rejected rather
    /// than ignored: skipping this check would silently downgrade SCRAM's
    /// mutual authentication to one-directional.
    #[error("postgres server's SCRAM server-signature did not verify")]
    ServerSignatureMismatch,
}

/// A live connection to the backend postgres server: the transport plus
/// codec state and everything recorded during server-edge startup.
///
/// Generic over the transport (`S`) so the session-mode relay loop can
/// operate on it without `elef-core` depending on TLS types; every real
/// caller uses the [`TcpStream`] default.
pub struct ServerConn<S = TcpStream> {
    stream: S,
    read_buf: BytesMut,
    decoder: Decoder,
    /// GUCs the server reported via `ParameterStatus` during startup.
    /// Not refreshed while a client is linked in session mode: elef relays
    /// mid-session traffic opaquely, so a client's own `SET` commands are
    /// not observed here. Full tracking lands with transaction-mode GUC
    /// replay (`docs/DESIGN.md` § Pool modes, milestone 4).
    pub params: HashMap<String, String>,
    /// The server's own cancel identity (kept for cancel support, not yet
    /// wired up).
    pub backend_key: Option<BackendKeyData>,
}

impl ServerConn<TcpStream> {
    /// Dials `cfg`'s backend, performs the server-edge startup and auth
    /// exchange, and returns a connection parked at `ReadyForQuery`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::ConnectTimeout`] if the TCP connect exceeds
    /// `connect_timeout`, or any other variant if the startup/auth exchange
    /// fails.
    #[instrument(skip(cfg), fields(host = %cfg.host, port = cfg.port, dbname = %cfg.dbname))]
    pub async fn connect(
        cfg: &ServerConfig,
        connect_timeout: Duration,
    ) -> Result<Self, ServerError> {
        let stream = tokio::time::timeout(
            connect_timeout,
            TcpStream::connect((cfg.host.as_str(), cfg.port)),
        )
        .await
        .map_err(|_elapsed| ServerError::ConnectTimeout)??;
        stream.set_nodelay(true)?;
        let mut conn = ServerConn {
            stream,
            read_buf: BytesMut::new(),
            decoder: Decoder::default(),
            params: HashMap::new(),
            backend_key: None,
        };
        conn.startup(cfg).await?;
        debug!(pid = ?conn.backend_key.map(|k| k.pid), "server connection established");
        Ok(conn)
    }

    /// Runs the session-mode relay: forwards any bytes already buffered on
    /// this connection to `client` (there normally are none — server-edge
    /// startup reads exactly through its own `ReadyForQuery`), then relays
    /// frames bidirectionally between `client` and this server connection.
    ///
    /// Unlike a raw byte copy, this decodes just enough framing to watch
    /// for two things that must NOT be treated as ordinary opaque traffic
    /// (`docs/DESIGN.md` § Architecture, per-client task step (e)):
    ///
    /// - a client `Terminate` (tag `X`) is swallowed rather than forwarded —
    ///   forwarding it would make postgres close the (still perfectly
    ///   reusable) backend connection out from under the pool.
    /// - a `FATAL`/`PANIC` server `ErrorResponse` is forwarded (the client
    ///   needs to see it) but ends the relay: that connection is not safe
    ///   to reuse.
    ///
    /// Every other frame is forwarded byte-for-byte, unparsed beyond its
    /// tag.
    pub async fn relay(&mut self, client: &mut TcpStream) -> RelayOutcome {
        if !self.read_buf.is_empty() {
            if let Err(err) = client.write_all(&self.read_buf).await {
                return RelayOutcome::Io(err);
            }
            self.read_buf.clear();
        }

        let (mut client_r, mut client_w) = client.split();
        let (mut server_r, mut server_w) = self.stream.split();
        let mut client_buf = BytesMut::new();
        let client_decoder = Decoder::default();
        let mut server_buf = BytesMut::new();
        let server_decoder = Decoder::default();

        loop {
            tokio::select! {
                result = read_next_frame(&mut client_r, &mut client_buf, &client_decoder) => {
                    match result {
                        Ok(Some(frame)) if frame.tag == b'X' => return RelayOutcome::ClientDisconnected,
                        Ok(Some(frame)) => {
                            if let Err(err) = write_frame(&mut server_w, &frame).await {
                                return RelayOutcome::Io(err);
                            }
                        }
                        Ok(None) => return RelayOutcome::ClientDisconnected,
                        Err(err) => return RelayOutcome::Io(err),
                    }
                }
                result = read_next_frame(&mut server_r, &mut server_buf, &server_decoder) => {
                    match result {
                        Ok(Some(frame)) => {
                            let fatal = frame.tag == b'E' && is_fatal(&frame);
                            if let Err(err) = write_frame(&mut client_w, &frame).await {
                                return RelayOutcome::Io(err);
                            }
                            if fatal {
                                return RelayOutcome::ServerGone;
                            }
                        }
                        Ok(None) => return RelayOutcome::ServerGone,
                        Err(err) => return RelayOutcome::Io(err),
                    }
                }
            }
        }
    }
}

/// How a session-mode relay ended.
#[derive(Debug)]
pub enum RelayOutcome {
    /// The client sent `Terminate` (or closed the socket) — a normal
    /// disconnect. The server connection is still healthy and should be
    /// checked back into the pool (with `dirty: true`, to run the reset
    /// query).
    ClientDisconnected,
    /// The server ended the connection (EOF or a `FATAL`/`PANIC`
    /// `ErrorResponse`) — the connection is not safe to reuse and should
    /// not be checked back in.
    ServerGone,
    /// An I/O error on either side. Treated the same as [`Self::ServerGone`]
    /// by callers: the connection's state is unknown, so it isn't reused.
    Io(std::io::Error),
}

fn is_fatal(frame: &Frame) -> bool {
    match parse_error_response(frame.payload.clone()) {
        Ok(fields) => matches!(fields.severity(), Some("FATAL" | "PANIC")),
        Err(_parse_err) => false,
    }
}

async fn read_next_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    decoder: &Decoder,
) -> std::io::Result<Option<Frame>> {
    loop {
        match decoder.decode(buf) {
            Ok(Some(frame)) => return Ok(Some(frame)),
            Ok(None) => {}
            Err(err) => return Err(std::io::Error::other(err)),
        }
        let mut chunk = [0u8; 8192];
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &Frame) -> std::io::Result<()> {
    let mut out = BytesMut::new();
    frame.encode_to(&mut out);
    writer.write_all(&out).await
}

impl<S: AsyncRead + AsyncWrite + Unpin> ServerConn<S> {
    async fn startup(&mut self, cfg: &ServerConfig) -> Result<(), ServerError> {
        let params = vec![
            ("user".to_string(), cfg.user.clone()),
            ("database".to_string(), cfg.dbname.clone()),
        ];
        let packet = StartupPacket::Startup {
            protocol: (3, 0),
            params,
        };
        self.write_bytes(&packet.encode()).await?;

        loop {
            let frame = self.read_frame().await?;
            match parse_backend(frame)? {
                BackendMessage::Authentication(Authentication::Ok)
                | BackendMessage::NegotiateProtocolVersion(_)
                | BackendMessage::NoticeResponse(_) => {}
                BackendMessage::Authentication(Authentication::CleartextPassword) => {
                    let password = cfg.password.as_ref().ok_or(ServerError::NoPassword)?;
                    let mut data = BytesMut::from(password.expose().as_bytes());
                    data.extend_from_slice(&[0]);
                    let msg = PasswordMessage {
                        data: data.freeze(),
                    };
                    self.write_bytes(&msg.encode()).await?;
                }
                BackendMessage::Authentication(Authentication::Md5Password { salt }) => {
                    let password = cfg.password.as_ref().ok_or(ServerError::NoPassword)?;
                    let stored = md5::hash_password(&cfg.user, password.expose());
                    let response = md5::challenge_response(&stored, salt);
                    let mut data = BytesMut::from(response.as_bytes());
                    data.extend_from_slice(&[0]);
                    let msg = PasswordMessage {
                        data: data.freeze(),
                    };
                    self.write_bytes(&msg.encode()).await?;
                }
                BackendMessage::Authentication(Authentication::Sasl { mechanisms }) => {
                    if !mechanisms.iter().any(|m| m == scram::MECHANISM) {
                        return Err(ServerError::UnsupportedAuth {
                            method: "sasl (server did not offer SCRAM-SHA-256)",
                        });
                    }
                    let password = cfg.password.as_ref().ok_or(ServerError::NoPassword)?;
                    self.run_scram_client(password.expose()).await?;
                }
                BackendMessage::Authentication(_) => {
                    return Err(ServerError::UnsupportedAuth {
                        method: "unrecognized",
                    });
                }
                BackendMessage::ParameterStatus(ps) => {
                    self.params.insert(ps.name, ps.value);
                }
                BackendMessage::BackendKeyData(key) => {
                    self.backend_key = Some(key);
                }
                BackendMessage::ReadyForQuery(_) => break,
                BackendMessage::ErrorResponse(fields) => {
                    return Err(ServerError::Rejected {
                        message: fields.message().unwrap_or("unknown error").to_string(),
                    });
                }
                other => {
                    warn!(?other, "unexpected message during server startup");
                }
            }
        }
        Ok(())
    }

    /// Runs the SCRAM-SHA-256 exchange with elef as the SASL *client*:
    /// sends `SASLInitialResponse`, reads `AuthenticationSASLContinue`,
    /// computes and sends the client proof via `SASLResponse`, then reads
    /// `AuthenticationSASLFinal` and verifies the server's signature
    /// (`docs/DESIGN.md` § Auth — mutual authentication is not optional).
    ///
    /// Returns with the connection parked right after
    /// `AuthenticationSASLFinal`; the caller's `startup()` loop reads the
    /// `AuthenticationOk` that follows in the normal course of its loop.
    async fn run_scram_client(&mut self, password: &str) -> Result<(), ServerError> {
        let mut rng = StdRng::from_os_rng();
        let client_nonce = scram::generate_nonce(&mut rng);
        let client_first = scram::client_first_message(&client_nonce);
        let init = SaslInitialResponse {
            mechanism: scram::MECHANISM.to_string(),
            data: Some(Bytes::from(client_first)),
        };
        self.write_bytes(&init.encode()).await?;

        let frame = self.read_frame().await?;
        let BackendMessage::Authentication(Authentication::SaslContinue { data }) =
            parse_backend(frame)?
        else {
            return Err(ServerError::MalformedAuth {
                reason: "expected AuthenticationSASLContinue",
            });
        };
        let server_first_str =
            std::str::from_utf8(&data).map_err(|_e| ServerError::MalformedAuth {
                reason: "server-first-message is not valid UTF-8",
            })?;
        let server_first = scram::parse_server_first(server_first_str).map_err(|_e| {
            ServerError::MalformedAuth {
                reason: "malformed server-first-message",
            }
        })?;
        // RFC 5802 §5: the client MUST verify that the combined nonce
        // returned by the server starts with the nonce it sent, and abort
        // otherwise — a server (or an attacker splicing messages between
        // exchanges) that doesn't extend our nonce cannot be trusted.
        if !scram::nonce_extends_client(&server_first.combined_nonce, &client_nonce) {
            return Err(ServerError::MalformedAuth {
                reason: "server-first-message nonce does not extend the client nonce",
            });
        }

        let bare = scram::client_first_bare(&client_nonce);
        let cfwp = scram::client_final_without_proof(&server_first.combined_nonce);
        let auth_msg = scram::auth_message(&bare, server_first_str, &cfwp);
        let cp = scram::compute_client_proof(
            password,
            &server_first.salt,
            server_first.iterations,
            &auth_msg,
        );
        let client_final = scram::client_final_message(&cfwp, &cp.proof);
        let resp = SaslResponse {
            data: Bytes::from(client_final),
        };
        self.write_bytes(&resp.encode()).await?;

        let frame = self.read_frame().await?;
        match parse_backend(frame)? {
            BackendMessage::Authentication(Authentication::SaslFinal { data }) => {
                let server_final_str =
                    std::str::from_utf8(&data).map_err(|_e| ServerError::MalformedAuth {
                        reason: "server-final-message is not valid UTF-8",
                    })?;
                let server_sig = scram::parse_server_final(server_final_str).map_err(|_e| {
                    ServerError::MalformedAuth {
                        reason: "malformed server-final-message",
                    }
                })?;
                if !crate::auth::constant_time_eq(&server_sig, &cp.server_signature) {
                    return Err(ServerError::ServerSignatureMismatch);
                }
                Ok(())
            }
            BackendMessage::ErrorResponse(fields) => Err(ServerError::Rejected {
                message: fields
                    .message()
                    .unwrap_or("scram authentication failed")
                    .to_string(),
            }),
            _other => Err(ServerError::MalformedAuth {
                reason: "expected AuthenticationSASLFinal",
            }),
        }
    }

    /// Runs `reset_query` via the simple query protocol and drains to
    /// `ReadyForQuery`. A no-op if `reset_query` is empty.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Rejected`] if the server reports an error or
    /// leaves the connection mid-transaction — the caller should close the
    /// connection rather than return it to the pool.
    pub async fn reset(&mut self, reset_query: &str) -> Result<(), ServerError> {
        if reset_query.trim().is_empty() {
            return Ok(());
        }
        let query = Query {
            sql: reset_query.to_string(),
        };
        self.write_bytes(&query.encode()).await?;
        loop {
            let frame = self.read_frame().await?;
            match parse_backend(frame)? {
                BackendMessage::ReadyForQuery(rfq) => {
                    if rfq.status != TxnStatus::Idle {
                        return Err(ServerError::Rejected {
                            message: "reset query left the connection mid-transaction".to_string(),
                        });
                    }
                    return Ok(());
                }
                BackendMessage::ErrorResponse(fields) => {
                    return Err(ServerError::Rejected {
                        message: fields.message().unwrap_or("reset query failed").to_string(),
                    });
                }
                _ => {}
            }
        }
    }

    /// Reads one frame from the server.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::UnexpectedEof`] on a clean close, or an I/O /
    /// protocol error otherwise.
    pub async fn read_frame(&mut self) -> Result<Frame, ServerError> {
        loop {
            if let Some(frame) = self.decoder.decode(&mut self.read_buf)? {
                return Ok(frame);
            }
            let mut chunk = [0u8; 8192];
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(ServerError::UnexpectedEof);
            }
            self.read_buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// Writes an already-encoded frame (or startup packet) to the server.
    pub async fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), ServerError> {
        self.stream.write_all(bytes).await?;
        Ok(())
    }
}
