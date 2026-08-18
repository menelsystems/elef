//! Elef: kube-native `PostgreSQL` connection pooler.
//!
//! `main.rs` is a thin wrapper around [`run`]; integration tests drive
//! [`serve`] directly against an already-bound listener so they can learn
//! the ephemeral port elef picked.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use elef_core::cancel::{CancelRegistry, CancelRuntime};
use elef_core::config::Config;
use elef_core::directory::SessionDirectory;
use elef_core::metrics::Metrics;
use elef_core::tls::ServerTlsContext;
use elef_core::{pool, session, tls};
use tokio::net::TcpListener;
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
                    accepted,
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

    http_task.abort();
    probe_task.abort();
    Ok(())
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

/// Handles one `listener.accept()` result: rejects a failed accept or an
/// over-`ELEF_MAX_CLIENT_CONN` connection, otherwise bumps the active-client
/// accounting and spawns the session task. Split out of [`serve`]'s
/// `select!` loop to stay under clippy's function-length lint.
#[allow(
    clippy::too_many_arguments,
    reason = "a thin pass-through of serve()'s own loop-local state to accept one connection; \
              every argument is genuinely independent and already exists as a local in serve()"
)]
fn accept_one(
    accepted: std::io::Result<(tokio::net::TcpStream, SocketAddr)>,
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
    let (stream, _peer) = match accepted {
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
    stream: tokio::net::TcpStream,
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
