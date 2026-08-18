//! The backend postgres connection: TCP + codec, server-edge startup and
//! auth, and the `server_reset_query` used before a session-mode connection
//! re-enters the pool.
//!
//! Server-edge auth speaks `trust` (`AuthenticationOk` immediately),
//! cleartext-password, `md5`, and `scram-sha-256` — see `docs/DESIGN.md`
//! § Auth's `CredentialProvider`. All four answer challenges from a single
//! plaintext `ELEF_SERVER_PASSWORD`; there is no stored-secret concept on
//! this edge (elef must always be able to compute a fresh response).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use elef_proto::backend::{
    Authentication, BackendKeyData, BackendMessage, ErrorFields, ParameterStatus, ReadyForQuery,
    TxnStatus, encode_error_response, parse_backend, parse_error_response,
};
use elef_proto::frame::{Decoder, Frame};
use elef_proto::frontend::{
    Bind, Close, Describe, ObjectKind, Parse, PasswordMessage, Query, SaslInitialResponse,
    SaslResponse,
};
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
use crate::prepared::{
    ClientPreparedStatements, CloseMarker, InsertOutcome, PreparedStatement, ServerPreparedSet,
    StatementCache,
};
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
    /// Which global prepared-statement ids this physical connection has
    /// actually been sent a `Parse` for — see `docs/DESIGN.md` § Prepared
    /// statements and [`crate::prepared::ServerPreparedSet`]'s doc for why
    /// this lives here rather than on the session: it must travel through
    /// the pool with the connection, not reset per client.
    pub prepared: ServerPreparedSet,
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
            prepared: ServerPreparedSet::default(),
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
    #[allow(
        clippy::too_many_arguments,
        reason = "each parameter is genuinely independent link() state (client, mode, GUC maps, \
                  the seed buffer, timeouts, prepared-statement config); a struct would only \
                  rename these, not reduce them — see PreparedLinkConfig/LinkTimeouts for the \
                  two that already got pulled out as their own bundles"
    )]
    #[allow(
        clippy::too_many_lines,
        reason = "the select! loop's three branches (client frame, server frame, three timeout \
                  arms) are the whole point of this function; splitting it further would just \
                  scatter the state machine across more functions without shrinking it"
    )]
    pub async fn link(
        &mut self,
        client: &mut ClientStream,
        mode: PoolMode,
        client_desired: &mut HashMap<String, String>,
        tracked: &HashSet<String>,
        initial_client_bytes: BytesMut,
        timeouts: LinkTimeouts<'_>,
        prepared_cfg: PreparedLinkConfig<'_>,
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

        let PreparedLinkConfig {
            cache: prepared_cache,
            client_statements,
        } = prepared_cfg;
        if let Some(cache) = prepared_cache {
            self.prepared.set_capacity(cache.capacity());
        }
        let mut pstate = prepared_cache.map(|cache| PreparedLinkState {
            cache,
            client: client_statements,
            server: &mut self.prepared,
            pending_parse: VecDeque::new(),
            pending_close: VecDeque::new(),
            pending_deallocate_all: false,
            cycle_aborted: false,
        });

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
                                pstate.as_mut(),
                            )
                            .await
                            {
                                Ok(ClientFrameOutcome::Continue) => {}
                                Ok(ClientFrameOutcome::HandledLocally) => deadlines.query = None,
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
                                pstate.as_mut(),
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

/// What [`ServerConn::link`] needs to run the real prepared-statement
/// protocol (`docs/DESIGN.md` § Prepared statements) rather than the
/// `ELEF_MAX_PREPARED_STATEMENTS=0` reject path: the shared global cache and
/// this client's own name→statement map (owned by the session across every
/// `link()` call for this client's lifetime — see
/// `crate::session::run_linked_per_transaction`).
///
/// `cache` is `None` exactly when `ELEF_MAX_PREPARED_STATEMENTS=0` — the
/// single switch `link()` uses to pick between the two behaviors.
pub struct PreparedLinkConfig<'a> {
    /// The pool-wide statement cache, or `None` to disable prepared
    /// statements entirely (`ELEF_MAX_PREPARED_STATEMENTS=0`).
    pub cache: Option<&'a StatementCache>,
    /// This client's own prepared-statement namespace.
    pub client_statements: &'a mut ClientPreparedStatements,
}

/// Mutable per-link state for prepared-statement handling, live only while
/// `PreparedLinkConfig::cache` is `Some` (`docs/DESIGN.md` § Prepared
/// statements). Bundled into one struct so [`handle_client_frame`] and
/// [`handle_server_frame`] each take one optional parameter instead of four.
struct PreparedLinkState<'a> {
    cache: &'a StatementCache,
    /// This client's namespace (see [`PreparedLinkConfig::client_statements`]).
    client: &'a mut ClientPreparedStatements,
    /// This physical server connection's Parsed-id set (`self.prepared` on
    /// [`ServerConn`], borrowed for the duration of one `link()` call).
    server: &'a mut ServerPreparedSet,
    /// Global ids of `Parse`s elef has sent to the server but whose
    /// `ParseComplete`/`ErrorResponse` hasn't arrived yet, in send order
    /// (server responses are strictly FIFO per connection, so send order is
    /// enough to route each response correctly without matching by id):
    /// `Some(id)` for an elef-injected ensure-parsed `Parse` (its
    /// `ParseComplete` must be swallowed — the client already got its own
    /// `ParseComplete` locally at `Parse` time), `None` for a real client
    /// unnamed `Parse` forwarded as-is (its `ParseComplete` must reach the
    /// client, exactly like before prepared-statement support existed).
    pending_parse: VecDeque<Option<u64>>,
    /// Mirrors `pending_parse` for `Close`/`CloseComplete`: [`CloseMarker`]
    /// records whether each in-flight `Close` was a real client
    /// `Close(Portal)` passthrough or an elef-injected eviction
    /// `Close(Statement)`.
    pending_close: VecDeque<CloseMarker>,
    /// Set while a client `DEALLOCATE ALL`/`DISCARD ALL` simple `Query` is
    /// in flight to the server; consulted (and cleared) at the next
    /// `ReadyForQuery` to decide whether to also clear the client/server
    /// prepared-statement bookkeeping — but only if no `ErrorResponse`
    /// arrived first, which clears this flag without acting on it
    /// (`docs/DESIGN.md`: "on success clear...").
    pending_deallocate_all: bool,
    /// Set by the `ErrorResponse` arm of [`handle_server_frame`] (alongside
    /// draining `pending_parse`/`pending_close`), cleared at the next
    /// `ReadyForQuery`. Once an error lands mid-cycle, postgres silently
    /// discards every further message up to the client's `Sync` — but
    /// nothing stops the *client* from having already pipelined more
    /// extended-protocol traffic for that same cycle before it even sees
    /// the error (e.g. `Bind S1` then, without waiting, `Bind S1` again +
    /// `Sync`). Without this flag elef would keep treating those as normal:
    /// injecting a `Parse`/marking `ServerPreparedSet` for a statement the
    /// server will never actually process (it's discarding everything until
    /// `Sync`), which both leaves a `pending_parse` entry that will never be
    /// confirmed (tripping the empty-queue `debug_assert` at the next
    /// `ReadyForQuery`) and poisons the server's set into believing it has a
    /// statement it doesn't — a later `Bind` on this connection would then
    /// skip injection and get a spurious `26000` from the *real* postgres.
    /// While `true`, [`handle_client_frame`] routes to
    /// `handle_aborted_cycle_frame` instead of the normal per-tag handlers:
    /// every frame that names a statement (a non-empty `Parse`/`Bind`/
    /// `Describe(Statement)`/`Close(Statement)`) is dropped silently (no
    /// forward, no local reply — mirroring postgres's own skip-until-`Sync`
    /// semantics, which the client is already expecting since real postgres
    /// wouldn't reply to these either), and everything else (unnamed
    /// `Parse`/`Bind`, `Describe`/`Close(Portal)`, `Execute`, `Sync`, ...) is
    /// forwarded raw with zero prepared-statement bookkeeping — no queue
    /// pushes, since the server won't respond to any of it before `Sync`
    /// either.
    cycle_aborted: bool,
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
    /// The frame was fully handled locally — a rejected/duplicate/unknown
    /// named `Parse`/`Bind`/`Describe` got its `ErrorResponse` +
    /// `ReadyForQuery` without anything reaching the server, or a `Parse`/
    /// `Close(Statement)` was answered with a local `ParseComplete`/
    /// `CloseComplete`. Distinct from [`Self::Continue`] so the caller can
    /// disarm `ELEF_QUERY_TIMEOUT`: nothing was actually sent to the server
    /// for that deadline to bound.
    HandledLocally,
    /// The client sent `Terminate` — the caller should end the link.
    Terminate,
}

/// Applies one client-sent frame during a [`ServerConn::link`]: swallows
/// `Terminate` (reported back to the caller instead) and dispatches to
/// either the prepared-statement-aware handlers (`prepared` is `Some` —
/// `docs/DESIGN.md` § Prepared statements) or the plain
/// `ELEF_MAX_PREPARED_STATEMENTS=0` behavior ([`reject_named_parse`] for a
/// named `Parse`, forward everything else as-is).
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is a distinct piece of link() state (client/server halves, buffers, \
              status, prepared-statement bookkeeping) that a struct would only rename, not reduce \
              — see the call site in ServerConn::link"
)]
async fn handle_client_frame<CR, CW, SW>(
    frame: Frame,
    client_r: &mut CR,
    client_buf: &mut BytesMut,
    client_decoder: &Decoder,
    client_w: &mut CW,
    server_w: &mut SW,
    current_status: TxnStatus,
    prepared: Option<&mut PreparedLinkState<'_>>,
) -> std::io::Result<ClientFrameOutcome>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    SW: AsyncWrite + Unpin,
{
    if frame.tag == b'X' {
        return Ok(ClientFrameOutcome::Terminate);
    }

    let Some(state) = prepared else {
        if is_named_parse(&frame) {
            reject_named_parse(
                client_r,
                client_buf,
                client_decoder,
                client_w,
                current_status,
            )
            .await?;
            return Ok(ClientFrameOutcome::HandledLocally);
        }
        write_frame(server_w, &frame).await?;
        return Ok(ClientFrameOutcome::Continue);
    };

    if state.cycle_aborted {
        return handle_aborted_cycle_frame(frame, server_w).await;
    }

    match frame.tag {
        b'P' => {
            handle_prepared_parse(
                frame,
                state,
                client_r,
                client_buf,
                client_decoder,
                client_w,
                server_w,
                current_status,
            )
            .await
        }
        b'B' => {
            handle_prepared_bind(
                frame,
                state,
                client_r,
                client_buf,
                client_decoder,
                client_w,
                server_w,
                current_status,
            )
            .await
        }
        b'D' => {
            handle_prepared_describe(
                frame,
                state,
                client_r,
                client_buf,
                client_decoder,
                client_w,
                server_w,
                current_status,
            )
            .await
        }
        b'C' => handle_prepared_close(frame, state, client_w, server_w).await,
        b'Q' => handle_prepared_query(frame, state, server_w).await,
        _ => {
            write_frame(server_w, &frame).await?;
            Ok(ClientFrameOutcome::Continue)
        }
    }
}

/// Handles one client frame while [`PreparedLinkState::cycle_aborted`] is
/// set: the server already errored and is silently discarding everything up
/// to the client's `Sync`, so elef mirrors that rather than doing any
/// prepared-statement bookkeeping for traffic the server will never
/// respond to (see the field's doc for the bug this closes — a client
/// pipelining more work into an already-failed cycle before it sees the
/// error). A frame that names a statement (`Parse` with a non-empty name,
/// `Bind`/`Describe`/`Close` targeting one) is dropped outright — silently,
/// like postgres's own skip-until-`Sync` behavior, since the client isn't
/// expecting a reply to it either. Everything else (unnamed `Parse`/`Bind`,
/// `Describe`/`Close(Portal)`, `Execute`, `Sync`, `Flush`, `Query`, copy
/// messages, ...) is forwarded raw with no queue interaction.
async fn handle_aborted_cycle_frame<SW>(
    frame: Frame,
    server_w: &mut SW,
) -> std::io::Result<ClientFrameOutcome>
where
    SW: AsyncWrite + Unpin,
{
    let names_a_statement = match frame.tag {
        b'P' => is_named_parse(&frame),
        b'B' => Bind::parse(frame.payload.clone()).map_or(true, |bind| !bind.statement.is_empty()),
        b'D' => Describe::parse(frame.payload.clone()).map_or(true, |d| {
            d.kind == ObjectKind::Statement && !d.name.is_empty()
        }),
        b'C' => Close::parse(frame.payload.clone()).map_or(true, |c| {
            c.kind == ObjectKind::Statement && !c.name.is_empty()
        }),
        _ => false,
    };
    if names_a_statement {
        return Ok(ClientFrameOutcome::HandledLocally);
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
/// statement mode via [`reject_multi_statement_txn`]) — also clearing the
/// prepared-statement maps there if a `DEALLOCATE ALL`/`DISCARD ALL` just
/// succeeded — and forwards everything else, watching for a fatal
/// `ErrorResponse` exactly like [`ServerConn::relay`].
///
/// When `prepared` is `Some`, `ParseComplete`/`CloseComplete` are routed
/// through [`PreparedLinkState::pending_parse`]/`pending_close` instead of
/// falling into the generic passthrough arm, and an `ErrorResponse` also
/// un-marks any still-pending injected `Parse`s (see the rustdoc on
/// [`PreparedLinkState`]).
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is a distinct piece of link() state (client/server halves, buffers, GUC maps, status, prepared-statement bookkeeping) that a struct would only rename, not reduce — see the call site in ServerConn::link"
)]
#[allow(
    clippy::too_many_lines,
    reason = "the per-tag match (ParameterStatus/ParseComplete/CloseComplete/ErrorResponse/ReadyForQuery/passthrough) is the whole point of this function; each arm is already as small as its protocol responsibility allows"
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
    prepared: Option<&mut PreparedLinkState<'_>>,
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
        b'1' if prepared.is_some() => {
            // ParseComplete: route via the pending-parse queue rather than the
            // generic passthrough arm — see PreparedLinkState's doc.
            let state = prepared.expect("checked is_some above");
            if let Some(Some(_id)) = state.pending_parse.pop_front() {
                // swallowed: elef's own ensure-parsed injection, already answered
                // locally at Parse time.
                Ok(ServerFrameOutcome::Continue)
            } else {
                write_frame(client_w, &frame).await?;
                Ok(ServerFrameOutcome::Continue)
            }
        }
        b'3' if prepared.is_some() => {
            // CloseComplete: same routing as ParseComplete above, via pending_close.
            let state = prepared.expect("checked is_some above");
            if let Some(CloseMarker::Swallow) = state.pending_close.pop_front() {
                Ok(ServerFrameOutcome::Continue)
            } else {
                write_frame(client_w, &frame).await?;
                Ok(ServerFrameOutcome::Continue)
            }
        }
        b'E' if prepared.is_some() => {
            // Any still-pending injected Parse could not have completed — postgres
            // aborts the rest of this extended-protocol cycle up to the client's next
            // Sync, so nothing more will confirm them; un-mark them on this server
            // rather than leaving it believing it has a statement it doesn't
            // (docs/DESIGN.md's error-path note). Pending Closes never fail in
            // practice (closing a statement that doesn't exist is a no-op success in
            // the protocol), but are drained too for the same "nothing more is
            // coming" reason. A pending DEALLOCATE ALL/DISCARD ALL is aborted, not
            // acted on — see PreparedLinkState::pending_deallocate_all's doc. Also
            // marks the rest of this cycle aborted (see
            // PreparedLinkState::cycle_aborted's doc): the server is about to
            // silently discard everything else the client sends up to its next
            // Sync, so elef must stop doing prepared-statement bookkeeping for it
            // too, or it'll inject Parses the server will never actually process.
            let state = prepared.expect("checked is_some above");
            while let Some(pending) = state.pending_parse.pop_front() {
                if let Some(id) = pending {
                    state.server.forget(id);
                }
            }
            state.pending_close.clear();
            state.pending_deallocate_all = false;
            state.cycle_aborted = true;
            let fatal = is_fatal(&frame);
            write_frame(client_w, &frame).await?;
            Ok(if fatal {
                ServerFrameOutcome::ServerGone
            } else {
                ServerFrameOutcome::Continue
            })
        }
        b'Z' => {
            let status = ReadyForQuery::parse(frame.payload.clone())
                .map_or(TxnStatus::Idle, |rfq| rfq.status);
            *last_status = status;
            if let Some(state) = prepared {
                // By any ReadyForQuery, the extended-protocol cycle that could have
                // produced pending Parse/Close responses is over (a Sync — real or the
                // implicit one behind a simple Query — always fully drains it first).
                debug_assert!(
                    state.pending_parse.is_empty(),
                    "pending_parse should be fully drained by every ReadyForQuery"
                );
                debug_assert!(
                    state.pending_close.is_empty(),
                    "pending_close should be fully drained by every ReadyForQuery"
                );
                if state.pending_deallocate_all {
                    state.client.clear();
                    state.server.clear();
                }
                state.pending_deallocate_all = false;
                // Whatever cycle just ended (cleanly or via the ErrorResponse arm
                // above), the *next* one — whether that's a later Sync within the
                // same still-open transaction, or a fresh link() call entirely —
                // starts un-aborted.
                state.cycle_aborted = false;
            }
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
/// unchanged. Only used when `ELEF_MAX_PREPARED_STATEMENTS=0`; see
/// [`handle_prepared_parse`] for the real thing.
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
    error_and_skim_to_sync(
        client_r,
        client_buf,
        client_decoder,
        client_w,
        current_status,
        "0A000",
        "prepared statements are not yet supported in transaction pooling mode",
    )
    .await
}

/// Reads (and discards) client frames up through the next `Sync` — the
/// extended-protocol cycle elef is aborting locally has nowhere to go — then
/// reports `code`/`message` as an `ErrorResponse` followed by the
/// `ReadyForQuery` the client is owed. Shared by every local-rejection path
/// in prepared-statement handling ([`reject_named_parse`] and the
/// duplicate-name/unknown-statement cases in [`handle_prepared_parse`]/
/// [`handle_prepared_bind`]/[`handle_prepared_describe`]).
async fn error_and_skim_to_sync<CR, CW>(
    client_r: &mut CR,
    client_buf: &mut BytesMut,
    client_decoder: &Decoder,
    client_w: &mut CW,
    current_status: TxnStatus,
    code: &str,
    message: &str,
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
                    "client closed the connection while elef was reporting a protocol error",
                ));
            }
        }
    }
    let fields = ErrorFields::minimal("ERROR", code, message);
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

/// A zero-payload backend message: `Byte1(tag)` + `Int32(4)` length (which
/// includes only itself, no payload) — the wire form of `ParseComplete`
/// (`1`), `BindComplete` (`2`), and `CloseComplete` (`3`) alike. elef only
/// ever needs to *emit* these (as opposed to parse them, which
/// `elef-proto::backend` already covers) when answering a client-`Parse`/
/// `Close(Statement)` locally, so a tiny local helper is simpler than a new
/// `elef-proto` type for a message with no fields.
fn empty_message(tag: u8) -> [u8; 5] {
    let mut buf = [0u8; 5];
    buf[0] = tag;
    buf[1..].copy_from_slice(&4i32.to_be_bytes());
    buf
}

/// Handles a client `Parse` when prepared statements are enabled
/// (`docs/DESIGN.md` § Prepared statements). An unnamed `Parse` is
/// unaffected by the naming system — forwarded as-is, with its
/// `ParseComplete` expected to flow straight back to the client (tracked via
/// a `None` entry in `pending_parse` so [`handle_server_frame`] knows not to
/// swallow it). A named `Parse` is resolved to (or creates) a global cache
/// entry, bound in the client's namespace, and answered with a local
/// `ParseComplete` — nothing is sent to the server; the server learns about
/// it lazily, the first time some `Bind`/`Describe` actually needs it (see
/// [`ensure_parsed`]). Re-`Parse`ing an existing name with the exact same
/// query/param types is a harmless no-op; a genuine name collision gets
/// postgres's own `42P05` `duplicate_prepared_statement`.
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is a distinct piece of link() state threaded through from \
              handle_client_frame — see the identical reasoning there"
)]
async fn handle_prepared_parse<CR, CW, SW>(
    frame: Frame,
    state: &mut PreparedLinkState<'_>,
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
    let Ok(parse) = Parse::parse(frame.payload.clone()) else {
        error_and_skim_to_sync::<CR, CW>(
            client_r,
            client_buf,
            client_decoder,
            client_w,
            current_status,
            "08P01",
            "malformed Parse message",
        )
        .await?;
        return Ok(ClientFrameOutcome::HandledLocally);
    };

    if parse.name.is_empty() {
        // Unaffected by the naming system: forward as-is, and expect its own
        // ParseComplete to flow straight back to the client (None marker).
        write_frame(server_w, &frame).await?;
        state.pending_parse.push_back(None);
        return Ok(ClientFrameOutcome::Continue);
    }

    let stmt = state.cache.get_or_create(&parse);
    let name = parse.name.clone();
    match state.client.insert(name.clone(), stmt) {
        InsertOutcome::Ok => {
            client_w.write_all(&empty_message(b'1')).await?;
            Ok(ClientFrameOutcome::HandledLocally)
        }
        InsertOutcome::Conflict => {
            error_and_skim_to_sync(
                client_r,
                client_buf,
                client_decoder,
                client_w,
                current_status,
                "42P05",
                &format!("prepared statement \"{name}\" already exists"),
            )
            .await?;
            Ok(ClientFrameOutcome::HandledLocally)
        }
    }
}

/// Handles a client `Bind` when prepared statements are enabled: an unnamed
/// source statement passes through untouched (it's answered by whatever
/// unnamed `Parse` immediately preceded it in the same pipeline). A named
/// source is resolved via the client's namespace (unknown name → `26000`
/// `invalid_sql_statement_name`, postgres's own "prepared statement does not
/// exist"), the server is ensured to actually have it
/// ([`ensure_parsed`]), and the `Bind` is forwarded renamed to the
/// statement's server-side alias.
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is a distinct piece of link() state threaded through from \
              handle_client_frame — see the identical reasoning there"
)]
async fn handle_prepared_bind<CR, CW, SW>(
    frame: Frame,
    state: &mut PreparedLinkState<'_>,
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
    let Ok(bind) = Bind::parse(frame.payload.clone()) else {
        error_and_skim_to_sync(
            client_r,
            client_buf,
            client_decoder,
            client_w,
            current_status,
            "08P01",
            "malformed Bind message",
        )
        .await?;
        return Ok(ClientFrameOutcome::HandledLocally);
    };

    if bind.statement.is_empty() {
        write_frame(server_w, &frame).await?;
        return Ok(ClientFrameOutcome::Continue);
    }

    let Some(stmt) = state.client.get(&bind.statement) else {
        error_and_skim_to_sync(
            client_r,
            client_buf,
            client_decoder,
            client_w,
            current_status,
            "26000",
            &format!("prepared statement \"{}\" does not exist", bind.statement),
        )
        .await?;
        return Ok(ClientFrameOutcome::HandledLocally);
    };

    ensure_parsed(state, &stmt, server_w).await?;
    server_w.write_all(&bind.renamed(&stmt.name)).await?;
    Ok(ClientFrameOutcome::Continue)
}

/// Handles a client `Describe` when prepared statements are enabled.
/// Mirrors [`handle_prepared_bind`]'s resolve/ensure-parsed/rename shape for
/// a non-empty `kind == Statement` name. `kind == Portal` passes through
/// untouched (portal names are never renamed), and so does
/// `Describe(Statement, "")` — the unnamed statement, like an unnamed
/// `Parse`/`Bind`, is unaffected by the naming system entirely (it was never
/// entered into the client's namespace, so looking it up there would always
/// wrongly report `does not exist`; some drivers, including
/// `tokio-postgres`'s unnamed/typed query path, `Describe` the *statement*
/// rather than the portal to learn parameter types).
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is a distinct piece of link() state threaded through from \
              handle_client_frame — see the identical reasoning there"
)]
async fn handle_prepared_describe<CR, CW, SW>(
    frame: Frame,
    state: &mut PreparedLinkState<'_>,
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
    let Ok(describe) = Describe::parse(frame.payload.clone()) else {
        error_and_skim_to_sync(
            client_r,
            client_buf,
            client_decoder,
            client_w,
            current_status,
            "08P01",
            "malformed Describe message",
        )
        .await?;
        return Ok(ClientFrameOutcome::HandledLocally);
    };

    if describe.kind == ObjectKind::Portal || describe.name.is_empty() {
        write_frame(server_w, &frame).await?;
        return Ok(ClientFrameOutcome::Continue);
    }

    let Some(stmt) = state.client.get(&describe.name) else {
        error_and_skim_to_sync(
            client_r,
            client_buf,
            client_decoder,
            client_w,
            current_status,
            "26000",
            &format!("prepared statement \"{}\" does not exist", describe.name),
        )
        .await?;
        return Ok(ClientFrameOutcome::HandledLocally);
    };

    ensure_parsed(state, &stmt, server_w).await?;
    let renamed = Describe {
        kind: ObjectKind::Statement,
        name: stmt.name.clone(),
    };
    server_w.write_all(&renamed.encode()).await?;
    Ok(ClientFrameOutcome::Continue)
}

/// Handles a client `Close` when prepared statements are enabled: a
/// non-empty `Close(Statement, name)` is fully intercepted (the server keeps
/// the statement cached for other clients — `docs/DESIGN.md`), answered with
/// a local `CloseComplete`. `Close(Portal)` and `Close(Statement, "")` (the
/// unnamed statement — never entered into the client's namespace, so it's
/// unaffected by the naming system the same way an unnamed `Parse`/`Bind`
/// is) pass through untouched, tracked via `pending_close` so
/// [`handle_server_frame`] forwards their real `CloseComplete` rather than
/// mistaking it for an injected eviction close.
async fn handle_prepared_close<CW, SW>(
    frame: Frame,
    state: &mut PreparedLinkState<'_>,
    client_w: &mut CW,
    server_w: &mut SW,
) -> std::io::Result<ClientFrameOutcome>
where
    CW: AsyncWrite + Unpin,
    SW: AsyncWrite + Unpin,
{
    let Ok(close) = Close::parse(frame.payload.clone()) else {
        // Malformed: nothing sensible to intercept, forward as-is like any other
        // frame elef doesn't deeply understand.
        write_frame(server_w, &frame).await?;
        return Ok(ClientFrameOutcome::Continue);
    };

    if close.kind == ObjectKind::Portal || close.name.is_empty() {
        write_frame(server_w, &frame).await?;
        state.pending_close.push_back(CloseMarker::Forward);
        return Ok(ClientFrameOutcome::Continue);
    }

    state.client.remove(&close.name);
    client_w.write_all(&empty_message(b'3')).await?;
    Ok(ClientFrameOutcome::HandledLocally)
}

/// Handles a client simple-query `Query` when prepared statements are
/// enabled: forwards it untouched (elef never intercepts simple-query SQL),
/// but if its trimmed, case-insensitive text is exactly `DEALLOCATE ALL` or
/// `DISCARD ALL`, arms [`PreparedLinkState::pending_deallocate_all`] so
/// [`handle_server_frame`]'s `ReadyForQuery` handling clears the
/// client/server prepared-statement maps once the server confirms it
/// actually ran (`docs/DESIGN.md`: other `DEALLOCATE <name>` forms are
/// forwarded untouched with no special handling — pgbouncer parity).
async fn handle_prepared_query<SW>(
    frame: Frame,
    state: &mut PreparedLinkState<'_>,
    server_w: &mut SW,
) -> std::io::Result<ClientFrameOutcome>
where
    SW: AsyncWrite + Unpin,
{
    if let Ok(query) = Query::parse(frame.payload.clone()) {
        let trimmed = query
            .sql
            .trim()
            .trim_end_matches(';')
            .trim()
            .to_ascii_uppercase();
        if trimmed == "DEALLOCATE ALL" || trimmed == "DISCARD ALL" {
            state.pending_deallocate_all = true;
        }
    }
    write_frame(server_w, &frame).await?;
    Ok(ClientFrameOutcome::Continue)
}

/// Ensures the server behind this link has actually been sent a `Parse` for
/// `stmt` (`docs/DESIGN.md`'s "inject a `Parse` first, swallow the extra
/// `ParseComplete`" step): a no-op (beyond bumping LRU recency) if
/// [`ServerPreparedSet::contains`] already says yes; otherwise sends
/// `stmt`'s stored `Parse` frame and records the pending swallow. If that
/// pushes the server's set over `ELEF_MAX_PREPARED_STATEMENTS`, the
/// resulting eviction is handled here too: a `Close` is injected for the
/// evicted statement's server-side alias and its `CloseComplete` is queued
/// to be swallowed the same way.
async fn ensure_parsed<SW: AsyncWrite + Unpin>(
    state: &mut PreparedLinkState<'_>,
    stmt: &Arc<PreparedStatement>,
    server_w: &mut SW,
) -> std::io::Result<()> {
    if state.server.contains(stmt.id) {
        state.server.touch(stmt.id);
        return Ok(());
    }
    server_w.write_all(&stmt.parse_frame).await?;
    state.pending_parse.push_back(Some(stmt.id));
    if let Some(evicted) = state.server.mark_parsed(stmt.id) {
        let close = Close {
            kind: ObjectKind::Statement,
            name: format!("ELEF_{evicted}"),
        };
        server_w.write_all(&close.encode()).await?;
        state.pending_close.push_back(CloseMarker::Swallow);
    }
    Ok(())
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
