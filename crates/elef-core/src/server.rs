//! The backend postgres connection: TCP + codec, server-edge startup and
//! auth, and the `server_reset_query` used before a session-mode connection
//! re-enters the pool.
//!
//! Server-edge auth in this milestone supports only `trust`
//! (`AuthenticationOk` immediately) and cleartext-password; a server
//! demanding md5 or SCRAM is a clean, typed error rather than a later
//! panic — full server-edge scram/md5 is a later milestone (see
//! `docs/DESIGN.md` § Auth).

use std::collections::HashMap;
use std::time::Duration;

use bytes::BytesMut;
use elef_proto::backend::{
    Authentication, BackendKeyData, BackendMessage, TxnStatus, parse_backend, parse_error_response,
};
use elef_proto::frame::{Decoder, Frame};
use elef_proto::frontend::{PasswordMessage, Query};
use elef_proto::startup::StartupPacket;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, instrument, warn};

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
    /// The server demanded an auth method elef does not yet speak on the
    /// server edge.
    #[error("server demanded {method}, which elef does not yet support on the server edge")]
    UnsupportedAuth {
        /// The auth method name, for logging.
        method: &'static str,
    },
    /// The server asked for a password but `ELEF_SERVER_PASSWORD` is unset.
    #[error("postgres server requested a password but none is configured (ELEF_SERVER_PASSWORD)")]
    NoPassword,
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
                BackendMessage::Authentication(Authentication::Md5Password { .. }) => {
                    return Err(ServerError::UnsupportedAuth { method: "md5" });
                }
                BackendMessage::Authentication(Authentication::Sasl { .. }) => {
                    return Err(ServerError::UnsupportedAuth {
                        method: "scram-sha-256",
                    });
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
