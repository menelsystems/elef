//! Per-client session: the state machine driving one accepted connection
//! from sniff through auth to (session-mode) relay and pool checkin.
//!
//! See `docs/DESIGN.md` § Architecture ("Per-client task") and § Pool modes
//! ("session").

use std::collections::{HashMap, HashSet};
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
use tokio::sync::watch;
use tracing::{debug, info, instrument, warn};

use crate::admin::{self, AdminContext};
use crate::auth::{md5, scram};
use crate::cancel::{CancelRuntime, CancelSession};
use crate::config::{AuthType, ClientSslMode, Config, PoolMode, StoredSecret};
use crate::directory::{DirectoryEntry, SessionDirectory};
use crate::pool::PoolHandle;
use crate::server::{LinkOutcome, ServerConn};
use crate::tls::ClientStream;
use tokio_rustls::TlsAcceptor;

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
    /// A failure inside an admin console session (`docs/DESIGN.md` § Admin
    /// console) — routed here before normal `database` validation whenever
    /// the requested database is the virtual `pgbouncer`/`elef` name.
    #[error("admin console session error: {0}")]
    Admin(#[from] crate::admin::AdminError),
}

/// Runs one accepted client connection end-to-end. Never panics; every
/// failure is logged and simply ends the task.
///
/// `stream` arrives already wrapped in [`ClientStream`] — [`ClientStream::Plain`]
/// for a TCP accept, [`ClientStream::UnixPlain`] for a unix-domain socket
/// accept (`ELEF_UNIX_SOCKET_DIR`) — and `peer_desc` is the caller's
/// (`crates/elef/src/lib.rs`'s accept loop) description of the peer: a
/// `SocketAddr` rendered as text for TCP, or the literal `"unix"` for a
/// unix-domain socket, which has no `SocketAddr` to report. Taking both
/// already resolved, rather than a bare `TcpStream` plus deriving the
/// description from it, is what lets this one function serve both listeners
/// without becoming generic over the transport.
#[instrument(skip_all, fields(peer = %peer_desc))]
#[allow(
    clippy::large_futures,
    reason = "this is the top-level per-connection task future (spawned once per client, already heap-boxed by the executor); boxing it again here would just move the same allocation around"
)]
#[allow(
    clippy::too_many_arguments,
    reason = "one bundle-of-context parameter would just move these same independent pieces \
              one level down for no clarity gain; every caller (crates/elef/src/lib.rs's \
              spawn_session) already spells them out individually — see the identical \
              reasoning on run_inner just below"
)]
pub async fn run(
    stream: ClientStream,
    peer_desc: String,
    config: Arc<Config>,
    pool: PoolHandle,
    tls_acceptor: Option<Arc<TlsAcceptor>>,
    cancel: Arc<CancelRuntime>,
    directory: Arc<SessionDirectory>,
    admin_shutdown: watch::Sender<bool>,
) {
    match run_inner(
        stream,
        &peer_desc,
        &config,
        &pool,
        tls_acceptor.as_deref(),
        &cancel,
        &directory,
        &admin_shutdown,
    )
    .await
    {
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
#[allow(
    clippy::too_many_arguments,
    reason = "one bundle-of-context parameter would just move these same independent pieces \
              (config/pool/cancel/directory/admin_shutdown) one level down for no clarity gain; \
              every existing caller already spells them out individually (see `run`)"
)]
async fn run_inner(
    stream: ClientStream,
    peer_desc: &str,
    config: &Arc<Config>,
    pool: &PoolHandle,
    tls_acceptor: Option<&TlsAcceptor>,
    cancel: &Arc<CancelRuntime>,
    directory: &Arc<SessionDirectory>,
    admin_shutdown: &watch::Sender<bool>,
) -> Result<(), SessionError> {
    // ELEF_CLIENT_LOGIN_TIMEOUT bounds sniff+startup AND the auth exchange that
    // follows (waiting on a client's PasswordMessage is part of "logging in", not
    // just parsing the startup packet) — one deadline computed up front and reused
    // across both `timeout_at` calls below, rather than restarting the clock for
    // the second phase.
    let deadline = tokio::time::Instant::now() + config.timeouts.client_login_timeout;

    let login_fut = login(stream, config, tls_acceptor, cancel);
    let (mut stream, mut buf, decoder, params) =
        match tokio::time::timeout_at(deadline, login_fut).await {
            Ok(result) => result?,
            Err(_elapsed) => return Err(SessionError::LoginTimeout),
        };

    // Admin console routing (docs/DESIGN.md § Admin console): the virtual
    // `pgbouncer`/`elef` database is intercepted *before* the normal
    // database-name validation below, which would otherwise reject it as
    // "database does not exist".
    let requested_db = params
        .iter()
        .find(|(k, _)| k == "database")
        .map_or("", |(_, v)| v.as_str());
    if admin::is_admin_database(requested_db) {
        return run_admin(
            stream,
            buf,
            decoder,
            &params,
            config,
            pool,
            directory,
            admin_shutdown,
        )
        .await;
    }

    let auth_fut = validate_and_authenticate(&mut stream, &mut buf, &decoder, config, &params);
    let auth_result = match tokio::time::timeout_at(deadline, auth_fut).await {
        Ok(result) => result?,
        Err(_elapsed) => return Err(SessionError::LoginTimeout),
    };
    if let Some(failure) = auth_result {
        write_error(&mut stream, "FATAL", &failure.code, &failure.message).await?;
        return Ok(());
    }

    let requested_user = params
        .iter()
        .find(|(k, _)| k == "user")
        .map_or_else(String::new, |(_, v)| v.clone());
    let entry = SessionDirectory::register(
        directory,
        requested_user,
        requested_db.to_string(),
        peer_desc.to_string(),
    );

    match config.pool.mode {
        PoolMode::Session => run_session_mode(stream, pool, buf, cancel, &entry).await,
        PoolMode::Transaction | PoolMode::Statement => {
            run_linked_per_transaction(&mut stream, config, pool, buf, &params, cancel, &entry)
                .await
        }
    }
}

/// Routes to the admin console (`docs/DESIGN.md` § Admin console): checks
/// the `ELEF_ADMIN_USER`/`ELEF_ADMIN_PASSWORD` enabled-gate (a disabled
/// admin console is a clean `28000` rejection, never a silent fallthrough
/// to normal database validation), builds the [`AdminContext`], and hands
/// off to [`admin::run`]. Split out of [`run_inner`] to stay under clippy's
/// function-length lint.
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is independent per-session context passed straight through from \
              run_inner (see the identical reasoning there); bundling would just relocate them"
)]
async fn run_admin(
    mut stream: ClientStream,
    buf: BytesMut,
    decoder: Decoder,
    params: &[(String, String)],
    config: &Arc<Config>,
    pool: &PoolHandle,
    directory: &Arc<SessionDirectory>,
    admin_shutdown: &watch::Sender<bool>,
) -> Result<(), SessionError> {
    if !config.admin.enabled() {
        write_error(
            &mut stream,
            "FATAL",
            "28000",
            "admin console is disabled; set ELEF_ADMIN_USER and ELEF_ADMIN_PASSWORD",
        )
        .await?;
        return Ok(());
    }
    let ctx = AdminContext {
        config: Arc::clone(config),
        pool: pool.clone(),
        directory: Arc::clone(directory),
        shutdown: admin_shutdown.clone(),
    };
    admin::run(stream, buf, decoder, params, &ctx)
        .await
        .map_err(SessionError::from)
}

/// Session mode: one server connection checked out for the client
/// connection's entire lifetime, released only on disconnect
/// (`docs/DESIGN.md` § Pool modes — "session"). The degenerate case of
/// [`run_linked_per_transaction`]'s release rule (release on client
/// disconnect rather than on `ReadyForQuery(Idle)`), kept as its own
/// simpler path rather than folded in: session mode never needs GUC replay,
/// the idle-between-transactions wait, or any of the release-point
/// bookkeeping the transaction/statement path carries.
///
/// **Known limitation:** `ELEF_CLIENT_IDLE_TIMEOUT` is not enforced here.
/// pgbouncer applies it to any idle client, session mode included, but
/// doing that here would mean reaching into [`ServerConn::relay`]'s own
/// select loop (the client half of a session-mode relay is a raw byte
/// forward, not a decoded-frame wait like
/// [`wait_for_client_frame`]) just to bound a knob whose main use case —
/// reclaiming a pooled backend from a client that stopped sending
/// anything — barely applies in session mode anyway, since the backend is
/// pinned to this client regardless of how idle it is. Left as a gap
/// rather than taking on that invasiveness for this milestone.
#[allow(
    clippy::large_futures,
    reason = "awaited exactly once per connection from run_inner(), already the top-level spawned task future — see the identical reasoning on run_inner"
)]
async fn run_session_mode(
    mut stream: ClientStream,
    pool: &PoolHandle,
    mut buf: BytesMut,
    cancel: &Arc<CancelRuntime>,
    entry: &DirectoryEntry,
) -> Result<(), SessionError> {
    // KILL_CLIENT granularity (docs/DESIGN.md § Admin console; see the
    // rustdoc on `crate::directory` for the full honesty note): while
    // waiting on this checkout the client isn't linked to anything yet, so
    // a kill fired now can take effect immediately rather than waiting for
    // whatever the checkout eventually resolves to.
    let mut conn = tokio::select! {
        result = pool.checkout() => match result {
            Ok(conn) => conn,
            Err(err) => {
                let message = format!("could not obtain a server connection: {err}");
                write_error(&mut stream, "FATAL", "53300", &message).await?;
                return Ok(());
            }
        },
        () = entry.killed() => return Ok(()),
    };
    entry.mark_linked();

    // Session mode links this one server connection for the client's entire
    // lifetime (docs/DESIGN.md § Pool modes — "session"), so the cancel target
    // is set once here and never cleared until the guard drops at session end.
    let (cancel_session, fabricated) = CancelSession::register(Arc::clone(&cancel.registry));
    if let Some(target) = conn.backend_key {
        cancel_session.link(target);
    } else {
        warn!(
            "server connection reported no BackendKeyData; cancel support unavailable for this session"
        );
    }
    link_client(&mut stream, &conn, fabricated).await?;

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

/// The full set of GUC names elef tracks per client and replays at link
/// time (`ALWAYS_TRACKED_PARAMETERS` plus `ELEF_TRACK_EXTRA_PARAMETERS` —
/// see `docs/DESIGN.md` § Pool modes), lowercased so it can be compared
/// case-insensitively against whatever casing postgres or a client startup
/// parameter happened to use. `ELEF_IGNORE_STARTUP_PARAMETERS` deliberately
/// isn't included: those are accepted at startup but never tracked or
/// replayed.
fn tracked_param_names(config: &Config) -> HashSet<String> {
    crate::config::ALWAYS_TRACKED_PARAMETERS
        .iter()
        .map(|p| p.to_ascii_lowercase())
        .chain(
            config
                .pool
                .track_extra_parameters
                .iter()
                .map(|p| p.to_ascii_lowercase()),
        )
        .collect()
}

/// Seeds a client's desired-GUC map from its accepted startup parameters,
/// keeping only the tracked ones and lowercasing their names so lookups
/// stay consistent with the casing [`crate::server::ServerConn::replay_guc`]
/// and the link loop use. Deliberately sparse — a GUC the client never
/// mentioned simply has no entry here; [`crate::server::ServerConn::replay_guc`]
/// falls back to the server's pristine value for those, rather than this
/// function needing to know every tracked GUC's default up front.
fn seed_desired_guc(
    tracked: &HashSet<String>,
    params: &[(String, String)],
) -> HashMap<String, String> {
    params
        .iter()
        .filter_map(|(name, value)| {
            let key = name.to_ascii_lowercase();
            tracked.contains(&key).then(|| (key, value.clone()))
        })
        .collect()
}

/// Transaction/statement mode: the client is checked out a server
/// connection only for the current transaction cycle, not for the life of
/// the client connection (`docs/DESIGN.md` § Pool modes). Between cycles
/// the client is unlinked — elef waits on the client socket alone — and the
/// first complete frame of the next cycle triggers a fresh checkout, a GUC
/// replay (see [`crate::server::ServerConn::replay_guc`]), and a
/// [`crate::server::ServerConn::link`] that runs until the next release
/// point.
#[allow(
    clippy::large_futures,
    reason = "awaited exactly once per connection from run_inner(), already the top-level spawned task future — see the identical reasoning on run_inner"
)]
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is genuinely independent per-session context (see the identical \
              reasoning on run_inner); bundling would just relocate them"
)]
#[allow(
    clippy::too_many_lines,
    reason = "the per-cycle checkout/link/checkin loop plus its prepared-statement setup is one \
              coherent state machine; the LinkOutcome match already delegates each arm's real work \
              to conn.rollback()/pool.checkin()/pool.conn_lost(), so splitting further would just \
              scatter the loop across more functions without shrinking it"
)]
async fn run_linked_per_transaction(
    stream: &mut ClientStream,
    config: &Arc<Config>,
    pool: &PoolHandle,
    mut buf: BytesMut,
    params: &[(String, String)],
    cancel: &Arc<CancelRuntime>,
    entry: &DirectoryEntry,
) -> Result<(), SessionError> {
    let mode = config.pool.mode;
    let decoder = Decoder::default();
    let tracked = tracked_param_names(config);
    let mut desired_guc = seed_desired_guc(&tracked, params);
    // `ELEF_MAX_PREPARED_STATEMENTS=0` disables prepared-statement support
    // entirely (`ServerConn::link`'s old clean-rejection path); otherwise this
    // client's own namespace lives here, across every link() call for its
    // whole lifetime, and the pool-wide cache is shared with every other
    // client session against this same `Arc<Config>` (`docs/DESIGN.md` §
    // Prepared statements; see `crate::prepared::cache_for`).
    let prepared_cache =
        (config.pool.max_prepared_statements > 0).then(|| crate::prepared::cache_for(config));
    let mut client_statements = crate::prepared::ClientPreparedStatements::default();

    // Session mode's checkout stays linked for the whole connection, so sending the
    // client its startup-completion response (AuthenticationOk/ParameterStatus dump/
    // BackendKeyData/ReadyForQuery) via link_client() falls out of that one checkout.
    // Transaction/statement mode has no server linked yet at this point — the client
    // is still waiting on *some* response to finish its own connect() — so a real
    // (if brief) checkout is needed just to answer that, immediately released since
    // nothing was sent to it. Without this the client's connect() blocks forever.
    // Buffer into `buf`, not a throwaway: a client is allowed to pipeline its first
    // commands without waiting for ReadyForQuery, and those bytes must survive into
    // the idle-wait loop below.
    let Some(conn) = checkout_with_buffering(stream, &mut buf, pool).await? else {
        return Ok(());
    };
    // This session's cancel identity: the fabricated key never changes for
    // the client's whole life, but the loop below re-targets it every cycle.
    let (cancel_session, fabricated) = CancelSession::register(Arc::clone(&cancel.registry));
    link_client(stream, &conn, fabricated).await?;
    pool.checkin(conn, false).await;

    loop {
        // Unlinked between transaction cycles: the natural point where a
        // KILL_CLIENT fired at this session takes effect immediately (see
        // the honesty note on `crate::directory`).
        entry.mark_idle();
        let first = match wait_for_client_frame(
            stream,
            &mut buf,
            &decoder,
            config.timeouts.client_idle_timeout,
            entry,
        )
        .await?
        {
            IdleWait::Closed | IdleWait::Terminate | IdleWait::Killed => return Ok(()),
            IdleWait::IdleTimeout => {
                report_client_idle_timeout(stream, pool).await?;
                return Ok(());
            }
            IdleWait::Frame(frame) => frame,
        };
        // Seed the link's client buffer with raw bytes, not decoded frames: `first`
        // re-encoded back to its exact wire form, followed by whatever else already
        // sits in `buf` still undecoded (more than one frame can arrive pipelined in
        // the same TCP segment — e.g. tokio-postgres's `.prepare()` sends
        // Parse+Describe+Sync together). `link()` decodes this seed through the exact
        // same buffer-then-socket path used for frames read live, so a `Sync` that
        // arrived pre-checkout is found there instead of the caller blocking on a
        // socket read that will never come; see the doc on `ServerConn::link` for the
        // deadlock this replaced.
        let mut seed = BytesMut::new();
        first.encode_to(&mut seed);
        seed.unsplit(buf.split());

        let Some(mut conn) =
            checkout_and_prepare(stream, &mut seed, pool, &desired_guc, &tracked).await?
        else {
            // Either the pool/GUC-replay reported an error (already written to the
            // client) or the client vanished while we were waiting on the checkout
            // (nothing left to report); either way there's no transaction cycle to run.
            return Ok(());
        };

        info!("client linked to server connection");
        entry.mark_linked();
        arm_cancel_target(&cancel_session, &conn);
        let link_timeouts = crate::server::LinkTimeouts {
            timeouts: &config.timeouts,
            metrics: pool.metrics(),
        };
        let prepared_link_cfg = crate::server::PreparedLinkConfig {
            cache: prepared_cache.as_deref(),
            client_statements: &mut client_statements,
        };
        let outcome = conn
            .link(
                stream,
                mode,
                &mut desired_guc,
                &tracked,
                seed,
                link_timeouts,
                prepared_link_cfg,
            )
            .await;
        // Unlink unconditionally rather than duplicating this into every arm below.
        cancel_session.unlink();
        match outcome {
            LinkOutcome::Released => {
                debug!("transaction cycle ended; releasing server connection back to the pool");
                pool.checkin(conn, config.pool.server_reset_query_always)
                    .await;
            }
            LinkOutcome::ClientGoneIdle => {
                pool.checkin(conn, config.pool.server_reset_query_always)
                    .await;
                return Ok(());
            }
            LinkOutcome::ClientGoneMidTxn => {
                match conn.rollback().await {
                    Ok(()) => {
                        pool.checkin(conn, config.pool.server_reset_query_always)
                            .await;
                    }
                    Err(err) => {
                        warn!(
                            error = %err,
                            "failed to roll back a connection abandoned mid-transaction; discarding it"
                        );
                        pool.conn_lost().await;
                    }
                }
                return Ok(());
            }
            LinkOutcome::ServerGone => {
                debug!("server ended the connection; not returning it to the pool");
                pool.conn_lost().await;
                return Ok(());
            }
            LinkOutcome::TimedOut => {
                debug!("link torn down by a client-facing timeout; not returning it to the pool");
                pool.conn_lost().await;
                return Ok(());
            }
            LinkOutcome::Io(err) => {
                warn!(error = %err, "link io error; not returning the connection to the pool");
                pool.conn_lost().await;
                return Ok(());
            }
        }
    }
}

/// Points `session`'s cancel target at `conn`'s real `BackendKeyData` for
/// the transaction cycle about to run, or logs a warning if the server
/// never reported one (cancel support is simply unavailable for that one
/// cycle — everything else about the link proceeds normally). Split out of
/// [`run_linked_per_transaction`] to stay under clippy's function-length
/// lint.
fn arm_cancel_target(session: &CancelSession, conn: &crate::server::ServerConn) {
    if let Some(target) = conn.backend_key {
        session.link(target);
    } else {
        warn!(
            "server connection reported no BackendKeyData; cancel support unavailable for \
             this transaction cycle"
        );
    }
}

/// Records `client_idle_timeouts_total` and reports `ELEF_CLIENT_IDLE_TIMEOUT`
/// to the client via `ErrorResponse` before the caller disconnects it.
/// Split out of [`run_linked_per_transaction`] to stay under clippy's
/// function-length lint.
async fn report_client_idle_timeout(
    stream: &mut ClientStream,
    pool: &PoolHandle,
) -> Result<(), SessionError> {
    pool.metrics()
        .client_idle_timeouts_total
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    write_error(
        stream,
        "FATAL",
        "57014",
        "terminating connection due to client idle timeout",
    )
    .await
}

/// The result of waiting for the next client frame while unlinked
/// (transaction/statement mode, between transaction cycles).
enum IdleWait {
    /// A complete frame arrived.
    Frame(Frame),
    /// The client sent `Terminate` while unlinked — nothing to check in.
    Terminate,
    /// The client closed the socket while unlinked.
    Closed,
    /// `ELEF_CLIENT_IDLE_TIMEOUT` elapsed before a complete frame arrived.
    IdleTimeout,
    /// The admin console fired `KILL`/`KILL_CLIENT <id>` for this session
    /// while it was unlinked (`docs/DESIGN.md` § Admin console) — the case
    /// where a kill takes effect immediately (see `crate::directory`'s
    /// honesty note).
    Killed,
}

/// Reads (draining `buf` first, then the socket) until one complete frame
/// is available, or the client sends `Terminate`, or the connection closes,
/// or `idle_timeout` elapses (`ELEF_CLIENT_IDLE_TIMEOUT`, `None` = disabled)
/// — bounding how long a client may sit unlinked between transaction
/// cycles without sending anything (`docs/DESIGN.md`'s config reference).
/// The timeout wraps the whole wait rather than resetting per byte: a
/// client trickling partial frames in slowly enough to always beat a
/// per-byte reset would defeat the point of the knob.
async fn wait_for_client_frame(
    stream: &mut ClientStream,
    buf: &mut BytesMut,
    decoder: &Decoder,
    idle_timeout: Option<std::time::Duration>,
    entry: &DirectoryEntry,
) -> Result<IdleWait, SessionError> {
    let wait = wait_for_client_frame_inner(stream, buf, decoder, entry);
    match idle_timeout {
        None => wait.await,
        Some(duration) => match tokio::time::timeout(duration, wait).await {
            Ok(result) => result,
            Err(_elapsed) => Ok(IdleWait::IdleTimeout),
        },
    }
}

async fn wait_for_client_frame_inner(
    stream: &mut ClientStream,
    buf: &mut BytesMut,
    decoder: &Decoder,
    entry: &DirectoryEntry,
) -> Result<IdleWait, SessionError> {
    loop {
        if let Some(frame) = decoder.decode(buf)? {
            return Ok(if frame.tag == b'X' {
                IdleWait::Terminate
            } else {
                IdleWait::Frame(frame)
            });
        }
        let mut chunk = [0u8; 4096];
        let n = tokio::select! {
            result = stream.read(&mut chunk) => result?,
            () = entry.killed() => return Ok(IdleWait::Killed),
        };
        if n == 0 {
            return Ok(IdleWait::Closed);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Waits for `pool.checkout()` to resolve, meanwhile opportunistically
/// reading whatever further bytes the client sends into `seed` (bounded by
/// the decoder's own max-message-length checks once `link()` parses it —
/// see `docs/DESIGN.md` § Pool modes point on buffering frames that outrun
/// the checkout) so they can be forwarded in one batch once linked.
/// Deliberately raw bytes rather than decoded frames — see the doc on
/// `ServerConn::link`.
///
/// Returns `Ok(Some(conn))` on a normal checkout. Returns `Ok(None)` after
/// already handling the two ways this can end without a client to hand a
/// connection to: a [`crate::pool::PoolError`] (reported to the client via
/// `ErrorResponse`), or the client disconnecting mid-wait (the eventual
/// connection, if any, is checked straight back in unused rather than
/// leaking the pool slot).
async fn checkout_with_buffering(
    stream: &mut ClientStream,
    seed: &mut BytesMut,
    pool: &PoolHandle,
) -> Result<Option<ServerConn>, SessionError> {
    #[allow(
        clippy::large_enum_variant,
        reason = "ServerConn (grown by the prepared-statement bookkeeping added in milestone 7) \
                  vastly outweighing the unit ClientGone variant is expected here — this enum is a \
                  short-lived local returned once from a loop, not stored or collected, so boxing \
                  it would only add an allocation for no benefit"
    )]
    enum Progress {
        Checkout(Result<ServerConn, crate::pool::PoolError>),
        ClientGone,
    }

    let checkout_fut = pool.checkout();
    tokio::pin!(checkout_fut);
    let progress = loop {
        tokio::select! {
            result = &mut checkout_fut => break Progress::Checkout(result),
            read_result = read_more(stream, seed) => {
                match read_result {
                    Ok(()) => {}
                    Err(_closed) => break Progress::ClientGone,
                }
            }
        }
    };

    match progress {
        Progress::Checkout(Ok(conn)) => Ok(Some(conn)),
        Progress::Checkout(Err(err)) => {
            let message = format!("could not obtain a server connection: {err}");
            write_error(stream, "FATAL", "53300", &message).await?;
            Ok(None)
        }
        Progress::ClientGone => {
            // The connection this checkout was queued for might still land after the
            // client is already gone; wait for it so the pool slot isn't leaked, and
            // just hand it straight back unused (nothing was ever sent to it).
            if let Ok(conn) = checkout_fut.await {
                pool.checkin(conn, false).await;
            }
            Ok(None)
        }
    }
}

/// Checks out a connection for the next transaction cycle (buffering
/// further client bytes into `seed` while waiting — see
/// [`checkout_with_buffering`]) and replays this client's GUCs onto it.
/// Split out of [`run_linked_per_transaction`] to stay under clippy's
/// function-length lint.
///
/// Returns `Ok(None)` after already handling every way this can end
/// without a connection to link: a [`crate::pool::PoolError`] or a GUC-replay
/// failure (both reported to the client via `ErrorResponse`), or the client
/// vanishing mid-wait.
async fn checkout_and_prepare(
    stream: &mut ClientStream,
    seed: &mut BytesMut,
    pool: &PoolHandle,
    desired_guc: &HashMap<String, String>,
    tracked: &HashSet<String>,
) -> Result<Option<ServerConn>, SessionError> {
    let Some(mut conn) = checkout_with_buffering(stream, seed, pool).await? else {
        return Ok(None);
    };
    if let Err(err) = conn.replay_guc(desired_guc, tracked).await {
        warn!(error = %err, "GUC replay failed; discarding pooled connection");
        pool.conn_lost().await;
        write_error(
            stream,
            "FATAL",
            "08006",
            "failed to prepare the pooled connection for this client",
        )
        .await?;
        return Ok(None);
    }
    Ok(Some(conn))
}

/// Validates the requested `database`/`user`/startup parameters against
/// `config`, then runs the client-edge auth exchange. Returns `Ok(None)` on
/// success, `Ok(Some(failure))` for a clean rejection the caller should
/// report via `ErrorResponse`.
async fn validate_and_authenticate(
    stream: &mut ClientStream,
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
/// `ParameterStatus` set, sends `fabricated` as this client's
/// `BackendKeyData` (registered with the cancel registry by the caller —
/// see [`crate::cancel::CancelSession`]), and sends `ReadyForQuery(Idle)` —
/// the startup response a client expects, built from the real server
/// connection now backing this session.
async fn link_client(
    stream: &mut ClientStream,
    conn: &crate::server::ServerConn,
    fabricated: BackendKeyData,
) -> Result<(), SessionError> {
    stream.write_all(&Authentication::Ok.encode()).await?;
    for (name, value) in &conn.params {
        let ps = ParameterStatus {
            name: name.clone(),
            value: value.clone(),
        };
        stream.write_all(&ps.encode()).await?;
    }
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
    stream: &mut ClientStream,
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
    stream: &mut ClientStream,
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
    stream: &mut ClientStream,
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
    stream: &mut ClientStream,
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
    stream: &mut ClientStream,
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
    stream: &mut ClientStream,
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
/// rejection or TLS upgrade, `CancelRequest` drop, and finally the real
/// `StartupMessage` — see `docs/DESIGN.md` § TLS (client-side) and §
/// Protocol ("Direct-TLS accept").
///
/// `tls_acceptor` is `None` iff `ELEF_CLIENT_TLS_SSLMODE=disable`; every
/// other sslmode has one built at startup (`crates/elef/src/lib.rs` fails
/// fast otherwise, before any connection is ever accepted).
///
/// Returns the (possibly now TLS) stream, any bytes already buffered past
/// the startup packet, a decoder to keep using, and the parsed startup
/// parameters.
async fn login(
    stream: ClientStream,
    config: &Config,
    tls_acceptor: Option<&TlsAcceptor>,
    cancel: &Arc<CancelRuntime>,
) -> Result<(ClientStream, BytesMut, Decoder, Vec<(String, String)>), SessionError> {
    let mut stream = stream;
    // TLS is not a thing over a unix-domain socket (`docs/DESIGN.md` §
    // Lifecycle/Config — `ELEF_UNIX_SOCKET_DIR`): no network path to
    // protect, and no postgres client ever offers `SSLRequest`/direct-TLS on
    // one. `is_unix` short-circuits both sniff arms below to their
    // `sslmode=disable`-equivalent behavior regardless of
    // `ELEF_CLIENT_TLS_SSLMODE`, and the `require`-mode check further down.
    let is_unix = stream.is_unix();
    let mut buf = BytesMut::new();
    let decoder = Decoder::default();
    let sslmode = config.tls_client.sslmode;

    loop {
        while sniff(&buf) == Sniff::NeedMoreData {
            read_more(&mut stream, &mut buf).await?;
        }
        match sniff(&buf) {
            Sniff::TlsClientHello => {
                if is_unix {
                    return Err(SessionError::Closed);
                }
                match (sslmode, tls_acceptor) {
                    (ClientSslMode::Disable, _) | (_, None) => return Err(SessionError::Closed),
                    (_, Some(acceptor)) => {
                        let prefix = buf.split();
                        stream = stream.upgrade(acceptor, prefix).await?;
                    }
                }
            }
            Sniff::SslRequest => {
                let _consumed = decoder.decode_untagged(&mut buf)?;
                if is_unix {
                    stream.write_all(b"N").await?;
                } else {
                    match (sslmode, tls_acceptor) {
                        (ClientSslMode::Disable, _) | (_, None) => {
                            stream.write_all(b"N").await?;
                        }
                        (_, Some(acceptor)) => {
                            stream.write_all(b"S").await?;
                            let prefix = buf.split();
                            stream = stream.upgrade(acceptor, prefix).await?;
                        }
                    }
                }
            }
            Sniff::GssEncRequest => {
                let _consumed = decoder.decode_untagged(&mut buf)?;
                stream.write_all(b"N").await?;
            }
            Sniff::CancelRequest => {
                // A CancelRequest is answered by closing this connection immediately —
                // per protocol, elef never replies on it — while the actual cancel work
                // (docs/DESIGN.md § Cancels: local execution, or broadcast forwarding via
                // ELEF_PEER_DNS) runs detached on a spawned task so it isn't cut short by
                // that close.
                if let Some(payload) = decoder.decode_untagged(&mut buf)?
                    && let Ok(StartupPacket::CancelRequest { pid, key }) =
                        StartupPacket::parse(payload)
                {
                    let runtime = Arc::clone(cancel);
                    tokio::spawn(async move {
                        crate::cancel::handle_cancel_request(pid, key, &runtime).await;
                    });
                }
                return Err(SessionError::Closed);
            }
            Sniff::ForwardedCancelRequest => {
                // Elef-internal (docs/DESIGN.md § Cancels): a peer replica broadcasting a
                // cancel it couldn't satisfy locally. Same fire-and-forget shape as
                // CancelRequest above, but resolved via handle_forwarded_cancel_request,
                // which never forwards again.
                if let Some(payload) = decoder.decode_untagged(&mut buf)?
                    && let Ok(StartupPacket::ForwardedCancelRequest { pid, key }) =
                        StartupPacket::parse(payload)
                {
                    let runtime = Arc::clone(cancel);
                    tokio::spawn(async move {
                        crate::cancel::handle_forwarded_cancel_request(pid, key, &runtime).await;
                    });
                }
                return Err(SessionError::Closed);
            }
            Sniff::Startup => {
                // `require` demands TLS actually happened before Startup — a client
                // that skipped straight to a plaintext StartupMessage (never sent
                // SSLRequest/a direct ClientHello) gets a clean rejection instead of
                // being served in the clear (docs/DESIGN.md § TLS). Never applies to a
                // unix-domain socket connection: TLS is never available there (see the
                // `is_unix` note above `login`'s sniff loop), so `require` can't mean
                // "reject" for a transport it was never able to protect in the first
                // place.
                if !is_unix
                    && sslmode == ClientSslMode::Require
                    && matches!(stream, ClientStream::Plain(_))
                {
                    write_error(&mut stream, "FATAL", "28000", "TLS required").await?;
                    return Err(SessionError::Closed);
                }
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

async fn read_more(stream: &mut ClientStream, buf: &mut BytesMut) -> Result<(), SessionError> {
    let mut chunk = [0u8; 4096];
    let n = stream.read(&mut chunk).await?;
    if n == 0 {
        return Err(SessionError::Closed);
    }
    buf.extend_from_slice(&chunk[..n]);
    Ok(())
}

async fn read_untagged(
    stream: &mut ClientStream,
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
    stream: &mut ClientStream,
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
    stream: &mut ClientStream,
    severity: &str,
    code: &str,
    message: &str,
) -> Result<(), SessionError> {
    let fields = elef_proto::backend::ErrorFields::minimal(severity, code, message);
    stream.write_all(&encode_error_response(&fields)).await?;
    Ok(())
}
