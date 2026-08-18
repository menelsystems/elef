//! Elef: kube-native `PostgreSQL` connection pooler.
//!
//! `main.rs` is a thin wrapper around [`run`]; integration tests drive
//! [`serve`] directly against an already-bound listener so they can learn
//! the ephemeral port elef picked.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use elef_core::cancel::{CancelRegistry, CancelRuntime};
use elef_core::config::Config;
use elef_core::directory::SessionDirectory;
use elef_core::metrics::Metrics;
use elef_core::tls::{ClientStream, ServerTlsContext};
use elef_core::{pool, session, tls};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

mod http;

use http::Readiness;

/// Binds `config.listen_addr` and runs elef until `shutdown` sends `true`,
/// then drains active client sessions before returning.
///
/// # Errors
///
/// Returns an error if the listener fails to bind.
pub async fn run(config: Config, shutdown: watch::Receiver<bool>) -> std::io::Result<()> {
    let listener = TcpListener::bind(config.listen_addr).await?;
    serve(listener, config, shutdown).await
}

/// Runs elef's accept loop on an already-bound `listener` until `shutdown`
/// sends `true`, then drains active client sessions before returning.
///
/// Split out from [`run`] so integration tests can bind an ephemeral port
/// (`127.0.0.1:0`) themselves and learn the real port via
/// `TcpListener::local_addr` before elef takes ownership of the socket.
pub async fn serve(
    listener: TcpListener,
    config: Config,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    // Built once, at startup, and failed fast (never per-connection / per-dial) —
    // docs/DESIGN.md § TLS: a bad ELEF_CLIENT_TLS_*/ELEF_SERVER_TLS_* setting is a
    // config error, not something that should surface as a mysterious connection
    // failure once elef is already listening.
    let client_tls_acceptor = tls::build_client_acceptor(&config.tls_client)
        .map_err(|err| std::io::Error::other(format!("client-edge TLS setup failed: {err}")))?;
    let server_tls = Arc::new(
        ServerTlsContext::build(
            config.tls_server.sslmode,
            &config.tls_server.ca,
            config.tls_server.min_protocol,
        )
        .map_err(|err| std::io::Error::other(format!("server-edge TLS setup failed: {err}")))?,
    );

    let config = Arc::new(config);
    let metrics = Metrics::new();
    let readiness = Readiness::new();
    let pool = pool::spawn(&config, Arc::clone(&metrics), Arc::clone(&server_tls));
    let local_addr = listener.local_addr()?;
    info!(addr = %local_addr, "elef listening");

    // ELEF_UNIX_SOCKET_DIR (docs/DESIGN.md § Lifecycle/Config): an additional
    // listener alongside TCP. Bind failure is startup-fatal, same as the TLS
    // setup above — see setup_unix_listener's doc comment.
    let (unix_listener, unix_socket_path) = setup_unix_listener(&config, local_addr.port())?;

    let cancel_runtime = build_cancel_runtime(&config, server_tls, local_addr);
    let directory = SessionDirectory::new();

    // A second, process-internal shutdown trigger the admin console's
    // `SHUTDOWN`/`SHUTDOWN WAIT_FOR_CLIENTS`/`SHUTDOWN IMMEDIATE` can fire,
    // merged into the same drain path as the external `shutdown` watch
    // (signal handling, in `main.rs`) via the `select!` below — see
    // `docs/DESIGN.md` § Admin console / § Lifecycle. Kept as its own local
    // channel rather than threading a clone of the *external* `shutdown`
    // sender in here: `serve()` is only ever handed the receiver half of
    // that one (see the test-harness callers of `serve` that keep the
    // sender to themselves), and `watch::Receiver` can't be turned back
    // into a `Sender` for the same channel — this is the "smallest honest
    // change" the milestone brief asked for.
    let (admin_shutdown_tx, mut admin_shutdown_rx) = watch::channel(false);

    let http_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), config.http.port);
    let http_task = tokio::spawn(http::serve_http(
        http_addr,
        Arc::clone(&metrics),
        Arc::clone(&readiness),
    ));
    let probe_task = tokio::spawn(http::run_backend_probe(
        config.server.clone(),
        Arc::clone(&readiness),
    ));
    info!(addr = %http_addr, "elef observability http listening");

    let active = Arc::new(AtomicU32::new(0));
    let mut sessions = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                match changed {
                    Ok(()) if *shutdown.borrow() => {
                        // Flip unready *before* the drain wait below, per
                        // docs/DESIGN.md § Lifecycle, so the Service stops
                        // routing new traffic here while sessions finish.
                        readiness.set_draining();
                        break;
                    }
                    Ok(()) => {}
                    Err(_closed) => {
                        readiness.set_draining();
                        break;
                    }
                }
            }
            changed = admin_shutdown_rx.changed() => {
                // Admin console SHUTDOWN (docs/DESIGN.md § Admin console): same
                // drain sequence as an external SIGTERM (see the arm above), just
                // triggered from inside the process instead of by a signal.
                if changed.is_ok() && *admin_shutdown_rx.borrow() {
                    readiness.set_draining();
                    break;
                }
            }
            accepted = listener.accept() => {
                accept_one(
                    accepted.map(|(stream, addr)| (ClientStream::Plain(stream), addr.to_string())),
                    &mut sessions,
                    &active,
                    &metrics,
                    &config,
                    &pool,
                    client_tls_acceptor.as_ref(),
                    &cancel_runtime,
                    &directory,
                    &admin_shutdown_tx,
                );
            }
            // Second accept loop branch for ELEF_UNIX_SOCKET_DIR (docs/DESIGN.md §
            // Lifecycle/Config): same max_client_conn accounting, same drain semantics,
            // via the same accept_one/spawn_session path as the TCP branch above —
            // accept_unix_conn just pends forever when unix_listener is None so this
            // arm never fires without ever needing a second copy of the loop.
            accepted = accept_unix_conn(unix_listener.as_ref()), if unix_listener.is_some() => {
                accept_one(
                    accepted.map(|(stream, ())| (ClientStream::UnixPlain(stream), "unix".to_string())),
                    &mut sessions,
                    &active,
                    &metrics,
                    &config,
                    &pool,
                    client_tls_acceptor.as_ref(),
                    &cancel_runtime,
                    &directory,
                    &admin_shutdown_tx,
                );
            }
            // Reap finished sessions continuously (not just after shutdown) so the
            // JoinSet doesn't accumulate every completed session's handle for the
            // life of a long-running proxy. `active` is decremented here rather than
            // inside the spawned task itself, so a panicking session still releases
            // its slot (`join_next` yields `Some(Err(JoinError))` on panic, still
            // counted). The `if !sessions.is_empty()` guard keeps this branch
            // disabled instead of pending-forever-on-nothing when there's nothing to
            // reap, so it doesn't starve the other two branches in `select!`.
            Some(_result) = sessions.join_next(), if !sessions.is_empty() => {
                let now_active = active.fetch_sub(1, Ordering::Relaxed) - 1;
                metrics.clients_active.store(u64::from(now_active), Ordering::Relaxed);
            }
        }
    }

    info!(
        active = active.load(Ordering::Relaxed),
        "draining active client sessions"
    );
    while sessions.join_next().await.is_some() {
        let now_active = active.fetch_sub(1, Ordering::Relaxed) - 1;
        metrics
            .clients_active
            .store(u64::from(now_active), Ordering::Relaxed);
    }
    info!("drained; exiting");

    // Best-effort cleanup of the socket file on a clean shutdown, mirroring the
    // stale-file removal `bind_unix_listener` does at startup — leaving it behind
    // is harmless (the next startup unlinks it too), but removing it now avoids a
    // window where the path exists but nothing is listening on it.
    if let Some(path) = &unix_socket_path
        && let Err(err) = std::fs::remove_file(path)
    {
        warn!(path = %path.display(), error = %err, "failed to remove unix socket file on shutdown");
    }

    http_task.abort();
    probe_task.abort();
    Ok(())
}

/// Binds the `ELEF_UNIX_SOCKET_DIR` listener, if configured, at the
/// postgres-convention path `<dir>/.s.PGSQL.<port>` — `port` being the TCP
/// listener's real bound port (`local_addr`'s, not whatever
/// `ELEF_LISTEN_ADDR` requested — the two differ for an ephemeral `:0`
/// bind, which is how the integration test harness runs elef). Bind failure
/// is startup-fatal, same as the TLS setup in [`serve`]: a bad
/// `ELEF_UNIX_SOCKET_DIR` is a config error to catch before ever accepting a
/// connection, not a mysterious per-connection failure later. Split out of
/// [`serve`] to stay under clippy's function-length lint.
///
/// Returns the listener (`None` iff `ELEF_UNIX_SOCKET_DIR` is unset) paired
/// with the socket path it bound, which the caller needs again at shutdown
/// to unlink it.
fn setup_unix_listener(
    config: &Config,
    port: u16,
) -> std::io::Result<(Option<UnixListener>, Option<PathBuf>)> {
    let Some(dir) = config.unix_socket_dir.as_deref() else {
        return Ok((None, None));
    };
    let path = unix_socket_path(dir, port);
    let listener = bind_unix_listener(&path)?;
    info!(path = %path.display(), "elef listening (unix socket)");
    Ok((Some(listener), Some(path)))
}

/// The postgres-convention unix socket path for a given listen port:
/// `<dir>/.s.PGSQL.<port>` (`docs/DESIGN.md` § Lifecycle/Config —
/// `ELEF_UNIX_SOCKET_DIR`). `port` is always the *real* bound TCP port
/// (`listener.local_addr()`'s), not whatever `ELEF_LISTEN_ADDR` requested —
/// the two differ for an ephemeral `:0` bind, which is how the integration
/// test harness runs elef.
fn unix_socket_path(dir: &Path, port: u16) -> PathBuf {
    dir.join(format!(".s.PGSQL.{port}"))
}

/// Binds the unix-domain socket listener at `path`.
///
/// Removes a stale socket file left at `path` first — standard postgres/
/// pgbouncer practice: a previous process that didn't exit cleanly leaves
/// its socket file behind, and `bind` would otherwise fail with
/// `AddrInUse` on every restart. Sets pgbouncer's default permissions
/// (`0777`) on the freshly bound socket; a mode knob (pgbouncer's
/// `unix_socket_mode`) is out of scope for this milestone.
fn bind_unix_listener(path: &Path) -> std::io::Result<UnixListener> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o777))?;
    Ok(listener)
}

/// Accepts one connection off `listener`, or pends forever if `listener` is
/// `None` — lets the unix-socket accept arm sit in `serve()`'s `select!`
/// unconditionally (guarded by `, if unix_listener.is_some()`) without a
/// second, near-duplicate accept loop for the `ELEF_UNIX_SOCKET_DIR`-unset
/// case.
async fn accept_unix_conn(
    listener: Option<&UnixListener>,
) -> std::io::Result<(tokio::net::UnixStream, ())> {
    match listener {
        Some(listener) => listener.accept().await.map(|(stream, _addr)| (stream, ())),
        None => std::future::pending().await,
    }
}

/// Builds the cancel runtime shared by every client session
/// (`docs/DESIGN.md` § Cancels): the fabricated-key registry, plus
/// everything a cancel handler needs to dial the backend or forward to a
/// peer, bundled so a handler spawned detached from the connection that
/// triggered it can hold this with no lifetime tied to that connection.
/// Split out of [`serve`] to stay under clippy's function-length lint.
fn build_cancel_runtime(
    config: &Config,
    server_tls: Arc<ServerTlsContext>,
    local_addr: SocketAddr,
) -> Arc<CancelRuntime> {
    Arc::new(CancelRuntime {
        registry: Arc::new(CancelRegistry::new()),
        server_cfg: config.server.clone(),
        server_tls,
        connect_timeout: config.timeouts.server_connect_timeout,
        wait_timeout: config.cancel.wait_timeout,
        peer_dns: config.cancel.peer_dns.clone(),
        local_addr,
    })
}

/// Handles one accept result — from either listener, `stream`/`peer_desc`
/// already resolved into [`ClientStream`]'s TCP or unix-domain variant by
/// the caller (see the two `serve()` `select!` arms): rejects a failed
/// accept or an over-`ELEF_MAX_CLIENT_CONN` connection, otherwise bumps the
/// active-client accounting and spawns the session task. Split out of
/// [`serve`]'s `select!` loop to stay under clippy's function-length lint.
#[allow(
    clippy::too_many_arguments,
    reason = "a thin pass-through of serve()'s own loop-local state to accept one connection; \
              every argument is genuinely independent and already exists as a local in serve()"
)]
fn accept_one(
    accepted: std::io::Result<(ClientStream, String)>,
    sessions: &mut JoinSet<()>,
    active: &Arc<AtomicU32>,
    metrics: &Arc<Metrics>,
    config: &Arc<Config>,
    pool: &pool::PoolHandle,
    client_tls_acceptor: Option<&Arc<TlsAcceptor>>,
    cancel_runtime: &Arc<CancelRuntime>,
    directory: &Arc<SessionDirectory>,
    admin_shutdown_tx: &watch::Sender<bool>,
) {
    let (stream, peer_desc) = match accepted {
        Ok(pair) => pair,
        Err(err) => {
            warn!(error = %err, "accept failed");
            return;
        }
    };
    if active.load(Ordering::Relaxed) >= config.pool.max_client_conn {
        // Over ELEF_MAX_CLIENT_CONN: reject by closing immediately, no
        // ErrorResponse — the client never got far enough to expect one.
        metrics
            .clients_rejected_maxconn_total
            .fetch_add(1, Ordering::Relaxed);
        drop(stream);
        return;
    }
    let now_active = active.fetch_add(1, Ordering::Relaxed) + 1;
    metrics
        .clients_active
        .store(u64::from(now_active), Ordering::Relaxed);
    metrics.clients_total.fetch_add(1, Ordering::Relaxed);
    spawn_session(
        sessions,
        stream,
        peer_desc,
        Arc::clone(config),
        pool.clone(),
        client_tls_acceptor.cloned(),
        Arc::clone(cancel_runtime),
        Arc::clone(directory),
        admin_shutdown_tx.clone(),
    );
}

#[allow(
    clippy::large_futures,
    reason = "session::run's future is large (it holds the relay loop's frame buffers/decoders live); it's the top-level per-connection task future and gets heap-boxed by JoinSet::spawn regardless"
)]
#[allow(
    clippy::too_many_arguments,
    reason = "a thin pass-through to session::run's own parameter list (see the identical \
              reasoning there); bundling here would just relocate the count, not reduce it"
)]
fn spawn_session(
    sessions: &mut JoinSet<()>,
    stream: ClientStream,
    peer_desc: String,
    config: Arc<Config>,
    pool: pool::PoolHandle,
    tls_acceptor: Option<Arc<TlsAcceptor>>,
    cancel: Arc<CancelRuntime>,
    directory: Arc<SessionDirectory>,
    admin_shutdown: watch::Sender<bool>,
) {
    sessions.spawn(async move {
        session::run(
            stream,
            peer_desc,
            config,
            pool,
            tls_acceptor,
            cancel,
            directory,
            admin_shutdown,
        )
        .await;
    });
}
