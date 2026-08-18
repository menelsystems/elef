//! The backend postgres connection: TCP + codec, server-edge startup and
//! auth, and the `server_reset_query` used before a session-mode connection
//! re-enters the pool.
//!
//! Server-edge auth speaks `trust` (`AuthenticationOk` immediately),
//! cleartext-password, `md5`, and `scram-sha-256` — see `docs/DESIGN.md`
//! § Auth's `CredentialProvider`. All four answer challenges from a single
//! plaintext `ELEF_SERVER_PASSWORD`; there is no stored-secret concept on
//! this edge (elef must always be able to compute a fresh response).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use elef_proto::backend::{
    Authentication, BackendKeyData, BackendMessage, ErrorFields, ParameterStatus, ReadyForQuery,
    TxnStatus, encode_error_response, parse_backend, parse_error_response,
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
use crate::config::{PoolMode, ServerConfig, TimeoutConfig};
use crate::metrics::Metrics;
use crate::tls::{ClientStream, ServerStream, ServerTlsContext};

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
    /// TLS negotiation with the backend failed: an unexpected byte in reply
    /// to `SSLRequest`, a handshake error, or the backend answered `'N'`
    /// while `ELEF_SERVER_TLS_SSLMODE` requires TLS to succeed.
    #[error("TLS negotiation with postgres server failed: {reason}")]
    TlsFailed {
        /// What went wrong, for logging.
        reason: String,
    },
}

/// A live connection to the backend postgres server: the transport plus
/// codec state and everything recorded during server-edge startup.
///
/// Generic over the transport (`S`), defaulted to [`ServerStream`] (plain
/// TCP or TLS, decided once per connection at dial time — see
/// `docs/DESIGN.md` § TLS, server-side) so every existing caller that
/// spells this type as bare `ServerConn` (the pool actor included) gets TLS
/// support for free without itself depending on TLS types.
pub struct ServerConn<S = ServerStream> {
    stream: S,
    read_buf: BytesMut,
    decoder: Decoder,
    /// GUCs the server reported via `ParameterStatus` during startup, kept
    /// current afterward.
    ///
    /// Session mode never refreshes this past startup — it relays
    /// mid-session traffic opaquely, so a client's own `SET` commands are
    /// not observed here. [`Self::link`] (transaction/statement mode) does
    /// keep it live: every `ParameterStatus` frame observed while linked
    /// updates this map, which is what [`Self::replay_guc`] diffs against
    /// at the next link (`docs/DESIGN.md` § Pool modes).
    pub params: HashMap<String, String>,
    /// A snapshot of `params` taken right after server-edge startup
    /// finished — the server's own default GUC values, before any client
    /// ever customized them. [`Self::replay_guc`] falls back to this for
    /// any tracked GUC a client hasn't expressed an opinion on, so a value
    /// a *previous* client set (and is still sitting in `params`) doesn't
    /// leak into a client that never touched that GUC
    /// (`docs/DESIGN.md` § Pool modes — GUC tracking).
    pristine_params: HashMap<String, String>,
    /// The server's own cancel identity — the real `(pid, key)` a
    /// `CancelRequest` must carry to cancel whatever this connection is
    /// currently running. `session.rs` records this as the target behind
    /// a client's fabricated key whenever the client is linked to this
    /// connection (`docs/DESIGN.md` § Cancels; see `crate::cancel`).
    pub backend_key: Option<BackendKeyData>,
    /// When this connection was dialed — what `server_lifetime` measures
    /// against. Deliberately never reset by anything (not by
    /// `server_reset_query`, not by a `server_check_delay` liveness probe):
    /// `server_lifetime` bounds the physical connection's age, not how
    /// recently it was useful.
    pub created_at: Instant,
}

impl ServerConn<ServerStream> {
    /// Dials `cfg`'s backend, negotiates TLS per `tls` (`docs/DESIGN.md` §
    /// TLS, server-side), performs the server-edge startup and auth
    /// exchange, and returns a connection parked at `ReadyForQuery`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::ConnectTimeout`] if the TCP connect exceeds
    /// `connect_timeout`, [`ServerError::TlsFailed`] if TLS negotiation
    /// fails or the backend can't/won't speak TLS while `tls.sslmode`
    /// requires it, or any other variant if the startup/auth exchange
    /// fails.
    #[instrument(skip(cfg, tls), fields(host = %cfg.host, port = cfg.port, dbname = %cfg.dbname))]
    pub async fn connect(
        cfg: &ServerConfig,
        connect_timeout: Duration,
        tls: &ServerTlsContext,
    ) -> Result<Self, ServerError> {
        let stream = dial(cfg, connect_timeout, tls).await?;

        let mut conn = ServerConn {
            stream,
            read_buf: BytesMut::new(),
            decoder: Decoder::default(),
            params: HashMap::new(),
            pristine_params: HashMap::new(),
            backend_key: None,
            created_at: Instant::now(),
        };
        conn.startup(cfg).await?;
        conn.pristine_params.clone_from(&conn.params);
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
    pub async fn relay(&mut self, client: &mut ClientStream) -> RelayOutcome {
        if !self.read_buf.is_empty() {
            if let Err(err) = client.write_all(&self.read_buf).await {
                return RelayOutcome::Io(err);
            }
            self.read_buf.clear();
        }

        // `tokio::io::split` (rather than `TcpStream::split`, which is an inherent
        // method only `TcpStream` has) is what makes this work for either transport
        // variant of `ClientStream`/`ServerStream` — the blanket `AsyncRead`/
        // `AsyncWrite` impls on `&mut T` let it split a borrow rather than needing
        // to consume `client`/`self.stream` for the life of the relay.
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let (mut server_r, mut server_w) = tokio::io::split(&mut self.stream);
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

    /// Runs the transaction/statement-mode relay: the client stays linked
    /// to this server connection only for the current transaction cycle,
    /// not for the life of the client connection (`docs/DESIGN.md` § Pool
    /// modes).
    ///
    /// `initial_client_bytes` are raw bytes already read from the client
    /// before this connection was checked out (the frame that triggered the
    /// checkout, plus anything pipelined right behind it — possibly more
    /// than one frame's worth, e.g. `Parse`+`Describe`+`Sync` arriving in
    /// one TCP segment). These seed `client_buf` *unparsed*: the select
    /// loop's own `read_next_frame` decodes frames out of it exactly like
    /// frames read live off the socket, before ever touching the socket
    /// itself. This matters beyond tidiness — the internal
    /// `reject_named_parse` helper skims forward to the next `Sync` by
    /// reading from this same buffer-then-
    /// socket path, so a `Sync` that arrived pre-checkout (already sitting
    /// in the seed) is found there instead of the caller blocking on a
    /// socket read that will never come. An earlier version decoded the
    /// seed into a `Vec<Frame>` up front and fed it through a separate
    /// pre-loop, which broke exactly that invariant and deadlocked on a
    /// pipelined named `Parse`.
    ///
    /// `tracked` is the full set of GUC names elef tracks (lowercased) —
    /// used to decide which server `ParameterStatus` frames update
    /// `client_desired` (see below).
    ///
    /// The relay watches every server `ReadyForQuery`:
    /// - `Idle` is always a release point: forwarded to the client, then
    ///   [`LinkOutcome::Released`] is returned.
    /// - `InTransaction`/`Failed` in transaction mode is forwarded and the
    ///   link stays open (the client's transaction is still in progress).
    /// - `InTransaction`/`Failed` in statement mode is a violation (more
    ///   than one statement inside a transaction block); see the internal
    ///   `reject_multi_statement_txn` helper.
    ///
    /// It also watches server `ParameterStatus` frames: every *tracked* GUC
    /// change while linked unconditionally updates both `self.params` and
    /// `client_desired` (see `docs/DESIGN.md` § Pool modes — GUC tracking)
    /// — unconditional, not "only if the client already had an opinion",
    /// because while linked every byte the server sends is this client's
    /// own traffic, so the attribution is never ambiguous. This is what
    /// [`Self::replay_guc`] diffs against at the next link.
    ///
    /// Terminate-swallowing and fatal-`ErrorResponse` handling mirror
    /// [`Self::relay`]; the difference is the mid-transaction distinction
    /// the internal `client_gone_outcome` helper makes for the
    /// poisoned-connection path the caller must run before reuse.
    ///
    /// `timeouts` arms and [`LinkTimeouts::metrics`] accounts for the four
    /// client-facing deadlines this method enforces — see `DeadlineSet`
    /// for how they're tracked and the struct-level docs on
    /// `ELEF_TRANSACTION_TIMEOUT`/`ELEF_IDLE_TRANSACTION_TIMEOUT`/
    /// `ELEF_QUERY_TIMEOUT` in `docs/DESIGN.md`'s config reference for what
    /// each bounds. Any of the three firing ends the link the same way: an
    /// `ErrorResponse` is sent to the client (this is the one case where
    /// `link()` itself writes an error rather than just relaying), and
    /// [`LinkOutcome::TimedOut`] tells the caller to treat the connection
    /// as unsafe to reuse — a mid-something connection could in principle
    /// be cancelled and rolled back instead of discarded outright, but that
    /// refinement is left for later (see `fire_timeout`'s `TODO`).
    pub async fn link(
        &mut self,
        client: &mut ClientStream,
        mode: PoolMode,
        client_desired: &mut HashMap<String, String>,
        tracked: &HashSet<String>,
        initial_client_bytes: BytesMut,
        timeouts: LinkTimeouts<'_>,
    ) -> LinkOutcome {
        if !self.read_buf.is_empty() {
            if let Err(err) = client.write_all(&self.read_buf).await {
                return LinkOutcome::Io(err);
            }
            self.read_buf.clear();
        }

        let (mut client_r, mut client_w) = tokio::io::split(client);
        let (mut server_r, mut server_w) = tokio::io::split(&mut self.stream);
        let mut client_buf = initial_client_bytes;
        let client_decoder = Decoder::default();
        let mut server_buf = BytesMut::new();
        let server_decoder = Decoder::default();
        let mut last_status = TxnStatus::Idle;
        let mut deadlines = DeadlineSet::start(timeouts.timeouts);

        loop {
            tokio::select! {
                result = read_next_frame(&mut client_r, &mut client_buf, &client_decoder) => {
                    match result {
                        Ok(Some(frame)) => {
                            deadlines.on_client_frame(frame.tag, timeouts.timeouts);
                            match handle_client_frame(
                                frame,
                                &mut client_r,
                                &mut client_buf,
                                &client_decoder,
                                &mut client_w,
                                &mut server_w,
                                last_status,
                            )
                            .await
                            {
                                Ok(ClientFrameOutcome::Continue) => {}
                                Ok(ClientFrameOutcome::RejectedLocally) => deadlines.query = None,
                                Ok(ClientFrameOutcome::Terminate) => return client_gone_outcome(last_status),
                                Err(err) => return LinkOutcome::Io(err),
                            }
                        }
                        Ok(None) => return client_gone_outcome(last_status),
                        Err(err) => return LinkOutcome::Io(err),
                    }
                }
                result = read_next_frame(&mut server_r, &mut server_buf, &server_decoder) => {
                    match result {
                        Ok(Some(frame)) => {
                            match handle_server_frame(
                                frame,
                                mode,
                                &mut self.params,
                                client_desired,
                                tracked,
                                &mut client_w,
                                &mut server_r,
                                &mut server_w,
                                &mut server_buf,
                                &server_decoder,
                                &mut last_status,
                            )
                            .await
                            {
                                Ok(ServerFrameOutcome::Continue) => {}
                                Ok(ServerFrameOutcome::Released) => return LinkOutcome::Released,
                                Ok(ServerFrameOutcome::ServerGone) => return LinkOutcome::ServerGone,
                                Err(err) => return LinkOutcome::Io(err),
                            }
                            deadlines.on_server_frame(last_status, timeouts.timeouts);
                        }
                        Ok(None) => return LinkOutcome::ServerGone,
                        Err(err) => return LinkOutcome::Io(err),
                    }
                }
                () = wait_for(deadlines.transaction) => {
                    return fire_timeout(
                        &mut client_w,
                        &timeouts.metrics.transaction_timeouts_total,
                        "57014",
                        "transaction timeout",
                    ).await;
                }
                () = wait_for(deadlines.idle_transaction) => {
                    return fire_timeout(
                        &mut client_w,
                        &timeouts.metrics.idle_transaction_timeouts_total,
                        "25P03",
                        "terminating connection due to idle-in-transaction timeout",
                    ).await;
                }
                () = wait_for(deadlines.query) => {
                    return fire_timeout(
                        &mut client_w,
                        &timeouts.metrics.query_timeouts_total,
                        "57014",
                        "canceling statement due to statement timeout",
                    ).await;
                }
            }
        }
    }
}

/// Bundles the two pieces [`ServerConn::link`] needs purely to enforce its
/// client-facing timeouts — the configured durations and where to count a
/// firing — into one argument instead of two, keeping `link()` under
/// clippy's argument-count lint without inventing a name for what would
/// otherwise be an unrelated-looking pair of references.
#[derive(Clone, Copy)]
pub struct LinkTimeouts<'a> {
    /// Source of `ELEF_TRANSACTION_TIMEOUT`/`ELEF_IDLE_TRANSACTION_TIMEOUT`/
    /// `ELEF_QUERY_TIMEOUT`.
    pub timeouts: &'a TimeoutConfig,
    /// Where `*_timeouts_total` counters are recorded.
    pub metrics: &'a Metrics,
}

/// Records `counter`, sends the client a `FATAL` `ErrorResponse`
/// (best-effort — the client is being disconnected either way), and
/// returns [`LinkOutcome::TimedOut`] for the caller.
///
/// TODO(cancels): once cancel support lands, this should cancel the
/// in-flight statement (or roll back an open transaction) instead of
/// unconditionally discarding the connection — see [`LinkOutcome::TimedOut`].
async fn fire_timeout<CW: AsyncWrite + Unpin>(
    client_w: &mut CW,
    counter: &AtomicU64,
    code: &str,
    message: &str,
) -> LinkOutcome {
    counter.fetch_add(1, Ordering::Relaxed);
    write_timeout_error(client_w, code, message).await;
    LinkOutcome::TimedOut
}

/// The set of client-facing per-link deadlines [`ServerConn::link`] arms
/// and disarms as it observes client/server frames. Each field is `None`
/// when that timeout is disabled (`ELEF_*_TIMEOUT` unset) or not currently
/// armed; [`wait_for`] turns a field into a future that resolves at the
/// deadline it holds, or never resolves at all for `None` — the standard
/// "optional deadline" pattern (`tokio::time::sleep_until` behind an
/// `Option`), so `link()`'s `select!` loop can await all three uniformly
/// alongside the client/server read futures without special-casing whichever
/// ones happen to be disabled.
///
/// Deliberately three independent fields rather than one "next deadline"
/// value: each is armed/disarmed by different events (see the doc on
/// [`ServerConn::link`]) and firing one must report the right
/// `*_timeouts_total` counter and error message, so collapsing them would
/// just push the "which one was it" question somewhere else.
#[derive(Debug, Clone, Copy, Default)]
struct DeadlineSet {
    /// `ELEF_TRANSACTION_TIMEOUT`: armed once when the link starts, never
    /// reset for the life of this transaction cycle.
    transaction: Option<tokio::time::Instant>,
    /// `ELEF_IDLE_TRANSACTION_TIMEOUT`: re-armed on every server frame while
    /// `last_status != Idle`, disarmed on `Idle` or on the client's next
    /// frame.
    idle_transaction: Option<tokio::time::Instant>,
    /// `ELEF_QUERY_TIMEOUT`: armed when a client frame is forwarded to the
    /// server, disarmed at the next `ReadyForQuery`.
    query: Option<tokio::time::Instant>,
}

impl DeadlineSet {
    /// Arms `transaction` for the whole link (`ELEF_TRANSACTION_TIMEOUT`
    /// bounds this transaction cycle's total duration from the moment the
    /// client got linked to a server, not any particular wait within it);
    /// the other two start disarmed.
    fn start(timeouts: &TimeoutConfig) -> Self {
        Self {
            transaction: timeouts
                .transaction_timeout
                .map(|d| tokio::time::Instant::now() + d),
            idle_transaction: None,
            query: None,
        }
    }

    /// Called after a client frame is read: the client is acting, not
    /// thinking, so `idle_transaction` is disarmed until the next time the
    /// server reports back mid-transaction; `query` is (re)armed unless the
    /// frame is `Terminate` (nothing is forwarded for one of those).
    fn on_client_frame(&mut self, tag: u8, timeouts: &TimeoutConfig) {
        self.idle_transaction = None;
        if tag != b'X' {
            self.query = timeouts
                .query_timeout
                .map(|d| tokio::time::Instant::now() + d);
        }
    }

    /// Called after a server frame is handled and `last_status` updated:
    /// `query` bounds one query/`Sync` cycle, not the whole transaction, so
    /// it's cleared at every server frame here regardless of status (the
    /// caller only reaches this after a *complete* frame, and any complete
    /// server frame means progress happened). `idle_transaction` is the
    /// mirror image — "resets on every server frame" (re-armed here
    /// unconditionally) but "only applies while `last_status != Idle`"
    /// (armed to `None` otherwise) — bounding how long the client sits on a
    /// server that has finished responding and is waiting on the client's
    /// next statement.
    fn on_server_frame(&mut self, last_status: TxnStatus, timeouts: &TimeoutConfig) {
        self.query = None;
        self.idle_transaction = if matches!(last_status, TxnStatus::Idle) {
            None
        } else {
            timeouts
                .idle_transaction_timeout
                .map(|d| tokio::time::Instant::now() + d)
        };
    }
}

/// Resolves at `deadline`, or never resolves at all if `deadline` is
/// `None`. See [`DeadlineSet`].
async fn wait_for(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(instant) => tokio::time::sleep_until(instant).await,
        None => std::future::pending().await,
    }
}

/// Sends a `FATAL` `ErrorResponse` for one of [`ServerConn::link`]'s
/// timeout arms. Best-effort: the client is about to be disconnected
/// either way (see [`LinkOutcome::TimedOut`]), so a write failure here
/// changes nothing about the outcome.
async fn write_timeout_error<CW: AsyncWrite + Unpin>(client_w: &mut CW, code: &str, message: &str) {
    let fields = ErrorFields::minimal("FATAL", code, message);
    let _ignored = client_w.write_all(&encode_error_response(&fields)).await;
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

/// How a transaction/statement-mode [`ServerConn::link`] ended.
#[derive(Debug)]
pub enum LinkOutcome {
    /// The server reported `ReadyForQuery(Idle)` — the client's transaction
    /// cycle (whether a single autocommit statement or an explicit
    /// `BEGIN`..`COMMIT`/`ROLLBACK`) is over. The connection is clean and
    /// should be checked back into the pool (`dirty` only if
    /// `server_reset_query_always` is set).
    Released,
    /// The client sent `Terminate` (or closed the socket) while the server
    /// was last known `Idle` — nothing was left open. Safe to check back in
    /// exactly like [`Self::Released`].
    ClientGoneIdle,
    /// The client vanished (`Terminate` or closed socket) while the server
    /// was last known `InTransaction`/`Failed` — the connection is
    /// poisoned by a half-finished transaction and must be rolled back
    /// (see [`ServerConn::rollback`]) before reuse, or closed if the
    /// rollback itself fails.
    ClientGoneMidTxn,
    /// The server ended the connection (EOF or a `FATAL`/`PANIC`
    /// `ErrorResponse`) — not safe to reuse.
    ServerGone,
    /// One of `ELEF_TRANSACTION_TIMEOUT`/`ELEF_IDLE_TRANSACTION_TIMEOUT`/
    /// `ELEF_QUERY_TIMEOUT` fired. `link()` has already sent the client a
    /// `FATAL` `ErrorResponse` and the connection's state mid-something is
    /// unknown, so — like [`Self::ServerGone`] — it must not be reused.
    TimedOut,
    /// An I/O error on either side. Treated the same as [`Self::ServerGone`].
    Io(std::io::Error),
}

/// Whether a client `Terminate` (or socket close) ended a
/// [`ServerConn::link`] cleanly or mid-transaction, based on the last
/// `ReadyForQuery` status observed on this link.
fn client_gone_outcome(last_status: TxnStatus) -> LinkOutcome {
    if matches!(last_status, TxnStatus::Idle) {
        LinkOutcome::ClientGoneIdle
    } else {
        LinkOutcome::ClientGoneMidTxn
    }
}

/// Whether a `Parse` frame names a real (non-empty) prepared statement.
/// Transaction/statement mode rejects these (`docs/DESIGN.md` §
/// Prepared statements — milestone 7 lands real support); the unnamed
/// statement (empty name) is self-contained within one sync cycle and
/// flows through untouched. Checked with a cheap byte peek — a `Parse`
/// payload always starts with the name's C-string, so a non-empty name
/// means the very first byte isn't the NUL terminator — rather than a full
/// [`elef_proto::frontend::Parse::parse`], since that's all this decision
/// needs.
pub(crate) fn is_named_parse(frame: &Frame) -> bool {
    frame.tag == b'P' && frame.payload.first().is_some_and(|&b| b != 0)
}

/// How [`handle_client_frame`] disposed of one client frame.
enum ClientFrameOutcome {
    /// Forwarded to the server; the link stays open.
    Continue,
    /// A rejected named `Parse` was fully handled in place — the client
    /// already got its `ErrorResponse` and `ReadyForQuery` without anything
    /// reaching the server. The link stays open, but distinct from
    /// [`Self::Continue`] so the caller can disarm `ELEF_QUERY_TIMEOUT`:
    /// nothing was actually sent to the server for that deadline to bound.
    RejectedLocally,
    /// The client sent `Terminate` — the caller should end the link.
    Terminate,
}

/// Applies one client-sent frame during a [`ServerConn::link`]: swallows
/// `Terminate` (reported back to the caller instead), intercepts a named
/// `Parse` via [`reject_named_parse`], and forwards everything else to the
/// server as-is.
async fn handle_client_frame<CR, CW, SW>(
    frame: Frame,
    client_r: &mut CR,
    client_buf: &mut BytesMut,
    client_decoder: &Decoder,
    client_w: &mut CW,
    server_w: &mut SW,
    current_status: TxnStatus,
) -> std::io::Result<ClientFrameOutcome>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    SW: AsyncWrite + Unpin,
{
    if frame.tag == b'X' {
        return Ok(ClientFrameOutcome::Terminate);
    }
    if is_named_parse(&frame) {
        reject_named_parse(
            client_r,
            client_buf,
            client_decoder,
            client_w,
            current_status,
        )
        .await?;
        return Ok(ClientFrameOutcome::RejectedLocally);
    }
    write_frame(server_w, &frame).await?;
    Ok(ClientFrameOutcome::Continue)
}

/// How [`handle_server_frame`] disposed of one server frame.
enum ServerFrameOutcome {
    /// Forwarded to the client; the link stays open.
    Continue,
    /// A `ReadyForQuery(Idle)` release point (forwarded), or a
    /// statement-mode rejection that already sent its own `ErrorResponse` +
    /// `ReadyForQuery(Idle)` in place of forwarding the offending frame —
    /// either way the transaction cycle is over.
    Released,
    /// A `FATAL`/`PANIC` `ErrorResponse` (forwarded) or clean EOF — the
    /// connection is not safe to reuse.
    ServerGone,
}

/// Applies one server-sent frame during a [`ServerConn::link`]: tracks
/// `ParameterStatus` into `params`/`client_desired`, applies the
/// `ReadyForQuery` release rule (forwarding `Idle`, forwarding
/// `InTransaction`/`Failed` in transaction mode, or rejecting it in
/// statement mode via [`reject_multi_statement_txn`]), and forwards
/// everything else — watching for a fatal `ErrorResponse` exactly like
/// [`ServerConn::relay`].
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is a distinct piece of link() state (client/server halves, buffers, GUC maps, status) that a struct would only rename, not reduce — see the call site in ServerConn::link"
)]
async fn handle_server_frame<CW, SR, SW>(
    frame: Frame,
    mode: PoolMode,
    params: &mut HashMap<String, String>,
    client_desired: &mut HashMap<String, String>,
    tracked: &HashSet<String>,
    client_w: &mut CW,
    server_r: &mut SR,
    server_w: &mut SW,
    server_buf: &mut BytesMut,
    server_decoder: &Decoder,
    last_status: &mut TxnStatus,
) -> std::io::Result<ServerFrameOutcome>
where
    CW: AsyncWrite + Unpin,
    SR: AsyncRead + Unpin,
    SW: AsyncWrite + Unpin,
{
    match frame.tag {
        b'S' => {
            if let Ok(ps) = ParameterStatus::parse(frame.payload.clone()) {
                let key = ps.name.to_ascii_lowercase();
                // Unconditional, not "only if the client already had an opinion": while
                // linked, every byte the server sends is this client's own traffic, so
                // a tracked GUC change is always attributable to it — see the doc on
                // ServerConn::link for the leak this fixes.
                if tracked.contains(&key) {
                    client_desired.insert(key, ps.value.clone());
                }
                params.insert(ps.name.clone(), ps.value.clone());
            }
            write_frame(client_w, &frame).await?;
            Ok(ServerFrameOutcome::Continue)
        }
        b'Z' => {
            let status = ReadyForQuery::parse(frame.payload.clone())
                .map_or(TxnStatus::Idle, |rfq| rfq.status);
            *last_status = status;
            match status {
                TxnStatus::Idle => {
                    write_frame(client_w, &frame).await?;
                    Ok(ServerFrameOutcome::Released)
                }
                TxnStatus::InTransaction | TxnStatus::Failed if mode == PoolMode::Statement => {
                    reject_multi_statement_txn(
                        client_w,
                        server_r,
                        server_w,
                        server_buf,
                        server_decoder,
                    )
                    .await?;
                    Ok(ServerFrameOutcome::Released)
                }
                TxnStatus::InTransaction | TxnStatus::Failed => {
                    write_frame(client_w, &frame).await?;
                    Ok(ServerFrameOutcome::Continue)
                }
            }
        }
        _ => {
            let fatal = frame.tag == b'E' && is_fatal(&frame);
            write_frame(client_w, &frame).await?;
            Ok(if fatal {
                ServerFrameOutcome::ServerGone
            } else {
                ServerFrameOutcome::Continue
            })
        }
    }
}

/// Handles a protocol-level named `Parse` in transaction/statement mode:
/// swallows client frames (without forwarding them to the server — no
/// server-side state exists for the rejected statement) up through the
/// `Sync` that ends this extended-protocol cycle, then reports a clean
/// `ErrorResponse` (`0A000`) followed by the `ReadyForQuery` the client is
/// owed to resume sending commands, using `current_status` since nothing
/// was sent to the server and its transaction state is therefore
/// unchanged.
async fn reject_named_parse<CR, CW>(
    client_r: &mut CR,
    client_buf: &mut BytesMut,
    client_decoder: &Decoder,
    client_w: &mut CW,
    current_status: TxnStatus,
) -> std::io::Result<()>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
{
    loop {
        match read_next_frame(client_r, client_buf, client_decoder).await? {
            Some(frame) if frame.tag == b'S' => break,
            Some(_frame) => {}
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "client closed the connection while elef was rejecting a named Parse",
                ));
            }
        }
    }
    let fields = ErrorFields::minimal(
        "ERROR",
        "0A000",
        "prepared statements are not yet supported in transaction pooling mode",
    );
    client_w.write_all(&encode_error_response(&fields)).await?;
    client_w
        .write_all(
            &ReadyForQuery {
                status: current_status,
            }
            .encode(),
        )
        .await
}

/// Handles a statement-mode release point where the server reports
/// `InTransaction`/`Failed` instead of `Idle` (i.e. the client tried to
/// keep a transaction open across more than one statement — detected
/// lazily via the resulting status rather than by parsing `BEGIN` out of
/// `Query` text, which matches the release-rule framing `docs/DESIGN.md` §
/// Pool modes already uses for the `Idle` case): the offending
/// `ReadyForQuery` is swallowed rather than forwarded, the server is rolled
/// back to a clean `Idle` state, and the client gets a clean `ErrorResponse`
/// followed by the `ReadyForQuery` it's owed.
async fn reject_multi_statement_txn<CW, SR, SW>(
    client_w: &mut CW,
    server_r: &mut SR,
    server_w: &mut SW,
    server_buf: &mut BytesMut,
    server_decoder: &Decoder,
) -> std::io::Result<()>
where
    CW: AsyncWrite + Unpin,
    SR: AsyncRead + Unpin,
    SW: AsyncWrite + Unpin,
{
    let fields = ErrorFields::minimal(
        "ERROR",
        "0A000",
        "transaction blocks are not allowed in statement pooling mode",
    );
    client_w.write_all(&encode_error_response(&fields)).await?;

    let rollback = Query {
        sql: "ROLLBACK".to_string(),
    };
    server_w.write_all(&rollback.encode()).await?;
    loop {
        match read_next_frame(server_r, server_buf, server_decoder).await? {
            Some(frame) if frame.tag == b'Z' => break,
            Some(_frame) => {}
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "postgres server closed the connection during a forced statement-mode rollback",
                ));
            }
        }
    }

    client_w
        .write_all(
            &ReadyForQuery {
                status: TxnStatus::Idle,
            }
            .encode(),
        )
        .await
}

fn is_fatal(frame: &Frame) -> bool {
    match parse_error_response(frame.payload.clone()) {
        Ok(fields) => matches!(fields.severity(), Some("FATAL" | "PANIC")),
        Err(_parse_err) => false,
    }
}

/// Dials `cfg`'s backend (bounded by `connect_timeout`) and negotiates TLS
/// per `tls.sslmode` — the shared "connect + optional TLS upgrade" step used
/// both by [`ServerConn::connect`] (full server-edge startup+auth, see
/// [`ServerConn::startup`]) and by `crate::cancel`'s local cancel execution
/// (a bare `CancelRequest` speaks no auth at all, but a backend requiring
/// TLS still expects the same pre-startup `SSLRequest` dance before it, so
/// duplicating that dance per call site would just be two ways to get it
/// out of sync).
///
/// # Errors
///
/// Returns [`ServerError::ConnectTimeout`] if the TCP connect exceeds
/// `connect_timeout`, or [`ServerError::TlsFailed`] if TLS negotiation
/// fails or the backend can't/won't speak TLS while `tls.sslmode` requires
/// it.
pub(crate) async fn dial(
    cfg: &ServerConfig,
    connect_timeout: Duration,
    tls: &ServerTlsContext,
) -> Result<ServerStream, ServerError> {
    let tcp = tokio::time::timeout(
        connect_timeout,
        TcpStream::connect((cfg.host.as_str(), cfg.port)),
    )
    .await
    .map_err(|_elapsed| ServerError::ConnectTimeout)??;
    tcp.set_nodelay(true)?;
    negotiate_tls(tcp, tls, &cfg.host).await
}

/// Negotiates TLS with the backend per `tls.sslmode` (`docs/DESIGN.md` §
/// TLS, server-side): sends `SSLRequest`, reads the backend's one-byte
/// reply, and on `'S'` performs the `rustls` client handshake. On `'N'`,
/// falls back to plaintext unless `tls.is_required()` — matching real
/// postgres `sslmode` semantics, where `allow`/`prefer` both tolerate a
/// backend that doesn't speak TLS at all (`docs/DESIGN.md`'s build brief:
/// "on 'N': disable/allow→continue plaintext, prefer→continue plaintext").
/// A no-op (plain TCP, no `SSLRequest` sent) when `tls.sslmode` is
/// `disable`.
async fn negotiate_tls(
    tcp: TcpStream,
    tls: &ServerTlsContext,
    host: &str,
) -> Result<ServerStream, ServerError> {
    let Some(connector) = tls.connector() else {
        return Ok(ServerStream::Plain(tcp));
    };

    let mut tcp = tcp;
    let request = StartupPacket::SslRequest.encode();
    tcp.write_all(&request).await?;
    let mut reply = [0u8; 1];
    tcp.read_exact(&mut reply).await?;

    match reply[0] {
        b'S' => {
            let server_name =
                rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|err| {
                    ServerError::TlsFailed {
                        reason: format!("{host:?} is not a valid TLS server name: {err}"),
                    }
                })?;
            let tls_stream = connector.connect(server_name, tcp).await.map_err(|err| {
                ServerError::TlsFailed {
                    reason: format!("handshake with postgres server failed: {err}"),
                }
            })?;
            Ok(ServerStream::Tls(Box::new(tls_stream)))
        }
        b'N' if tls.is_required() => Err(ServerError::TlsFailed {
            reason: format!(
                "postgres server does not support TLS, but ELEF_SERVER_TLS_SSLMODE={:?} requires it",
                tls.sslmode
            ),
        }),
        b'N' => Ok(ServerStream::Plain(tcp)),
        other => Err(ServerError::TlsFailed {
            reason: format!("unexpected byte {other:#04x} in reply to SSLRequest"),
        }),
    }
}

/// Case-insensitive lookup into a GUC map keyed by whatever casing postgres
/// (or a client startup parameter) happened to use — see [`ServerConn::replay_guc`].
fn lookup_ci<'a>(map: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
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

    /// Runs `server_check_delay`'s liveness probe: a simple-protocol
    /// `SELECT 1`, drained to `ReadyForQuery`. This is pgbouncer's default
    /// `server_check_query` — unlike pgbouncer, elef does not make the query
    /// itself configurable (deviation from pgbouncer noted in
    /// `docs/DESIGN.md`'s config reference gap): a fixed, minimal probe is
    /// enough to detect a dead connection, and a configurable query would
    /// just be one more thing that could be malformed.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Rejected`] if the server reports an error or
    /// leaves the connection mid-transaction (shouldn't happen for a bare
    /// `SELECT 1`, but treated the same as a dead connection either way) —
    /// the caller should discard the connection rather than hand it out.
    pub async fn check_alive(&mut self) -> Result<(), ServerError> {
        let query = Query {
            sql: "SELECT 1".to_string(),
        };
        self.write_bytes(&query.encode()).await?;
        loop {
            let frame = self.read_frame().await?;
            match parse_backend(frame)? {
                BackendMessage::ReadyForQuery(rfq) => {
                    if rfq.status != TxnStatus::Idle {
                        return Err(ServerError::Rejected {
                            message: "server_check_delay probe left the connection mid-transaction"
                                .to_string(),
                        });
                    }
                    return Ok(());
                }
                BackendMessage::ErrorResponse(fields) => {
                    return Err(ServerError::Rejected {
                        message: fields
                            .message()
                            .unwrap_or("server_check_delay probe failed")
                            .to_string(),
                    });
                }
                _ => {}
            }
        }
    }

    /// Diffs every *tracked* GUC (`tracked`, lowercased names) against this
    /// connection's currently known value and, if anything differs, issues
    /// a single simple-protocol batch of `SET name = 'value';` statements
    /// and drains to `ReadyForQuery`. A no-op if nothing differs.
    ///
    /// Each tracked GUC's target value is `desired`'s entry for it if the
    /// linking client has ever expressed one (via a startup parameter or a
    /// `SET` observed while previously linked — see [`Self::link`]), or
    /// this connection's `pristine_params` snapshot otherwise. That
    /// fallback is what makes this safe to call for a client that never
    /// touched a given GUC at all: without it, a *previous* client's `SET`
    /// would still be sitting in `self.params` and would look
    /// indistinguishable from "the server's own value" to a diff that only
    /// checked `desired`'s sparse keys (`docs/DESIGN.md` § Pool modes — GUC
    /// tracking).
    ///
    /// Comparison is case-insensitive — postgres itself reports some
    /// tracked GUCs with non-lowercase names in `ParameterStatus` (e.g.
    /// `DateStyle`, `TimeZone`), while `tracked`/`desired`'s keys are always
    /// lowercased by the caller. `name`s only ever come from the tracked
    /// GUC set (accepted startup parameters or real server
    /// `ParameterStatus` names), so interpolating them directly into the
    /// `SET` text carries no injection risk; `value`s are escaped by
    /// doubling embedded single quotes.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Rejected`] if the server reports an error or
    /// the replay leaves the connection mid-transaction — the caller should
    /// treat this the same as a lost connection rather than link the
    /// client to it.
    pub async fn replay_guc(
        &mut self,
        desired: &HashMap<String, String>,
        tracked: &HashSet<String>,
    ) -> Result<(), ServerError> {
        use std::fmt::Write as _;

        let mut sql = String::new();
        for name in tracked {
            let Some(target) = desired
                .get(name)
                .map(String::as_str)
                .or_else(|| lookup_ci(&self.pristine_params, name))
            else {
                // No opinion from the client, and no pristine baseline either (the
                // server never reported this GUC at all, e.g. it isn't one postgres
                // sends ParameterStatus for) — nothing to reset it to, skip.
                continue;
            };
            if lookup_ci(&self.params, name) != Some(target) {
                let escaped = target.replace('\'', "''");
                let _ignored = write!(sql, "SET {name} = '{escaped}';");
            }
        }
        if sql.is_empty() {
            return Ok(());
        }

        let query = Query { sql };
        self.write_bytes(&query.encode()).await?;
        loop {
            let frame = self.read_frame().await?;
            match parse_backend(frame)? {
                BackendMessage::ReadyForQuery(rfq) => {
                    if rfq.status != TxnStatus::Idle {
                        return Err(ServerError::Rejected {
                            message: "GUC replay left the connection mid-transaction".to_string(),
                        });
                    }
                    return Ok(());
                }
                BackendMessage::ErrorResponse(fields) => {
                    return Err(ServerError::Rejected {
                        message: fields.message().unwrap_or("GUC replay failed").to_string(),
                    });
                }
                BackendMessage::ParameterStatus(ps) => {
                    self.params.insert(ps.name, ps.value);
                }
                _ => {}
            }
        }
    }

    /// Rolls a connection back via a plain `ROLLBACK`, draining to
    /// `ReadyForQuery`. Used to clean up a connection abandoned
    /// mid-transaction (`docs/DESIGN.md` § Pool modes: a client that
    /// vanishes with the server `InTransaction`/`Failed` poisons the
    /// connection — it must be rolled back, or closed if the rollback
    /// itself fails, never reused as-is). `ROLLBACK` is safe to send even
    /// if the server turns out not to be mid-transaction (postgres just
    /// reports a notice and stays idle).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Rejected`] if the server reports an error or
    /// still isn't `Idle` afterward — the caller should close the
    /// connection rather than return it to the pool.
    pub async fn rollback(&mut self) -> Result<(), ServerError> {
        let query = Query {
            sql: "ROLLBACK".to_string(),
        };
        self.write_bytes(&query.encode()).await?;
        loop {
            let frame = self.read_frame().await?;
            match parse_backend(frame)? {
                BackendMessage::ReadyForQuery(rfq) => {
                    if rfq.status != TxnStatus::Idle {
                        return Err(ServerError::Rejected {
                            message: "ROLLBACK left the connection mid-transaction".to_string(),
                        });
                    }
                    return Ok(());
                }
                BackendMessage::ErrorResponse(fields) => {
                    return Err(ServerError::Rejected {
                        message: fields.message().unwrap_or("rollback failed").to_string(),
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
