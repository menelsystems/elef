//! The observability HTTP listener: `/metrics`, `/livez`, `/readyz` (see
//! `docs/DESIGN.md` § Observability). A separate, minimal hyper 1.x server
//! rather than the postgres-protocol listener — no axum, no middleware
//! stack, just three routes.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use elef_core::config::ServerConfig;
use elef_core::metrics::Metrics;
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, warn};

/// How often [`run_backend_probe`] re-checks backend reachability.
const PROBE_INTERVAL: Duration = Duration::from_secs(15);
/// Bound on each individual probe connect attempt.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Readiness state backing `/readyz`: ready iff the backend was last seen
/// reachable and elef is not draining.
///
/// `draining` and `backend_ok` are independent flags (not folded into one
/// enum) because they're set by two different tasks on two different
/// triggers — the drain flag flips once, synchronously, from `serve()`'s
/// shutdown handling; `backend_ok` is refreshed on a timer by
/// [`run_backend_probe`]. Combining them into a single state machine would
/// just mean reconstructing that independence with extra match arms.
#[derive(Debug, Default)]
pub(crate) struct Readiness {
    draining: AtomicBool,
    backend_ok: AtomicBool,
}

impl Readiness {
    /// Allocates a fresh, not-ready, not-draining state behind an `Arc`.
    #[must_use]
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Flips unready immediately. Callers must invoke this the moment
    /// shutdown is signaled, *before* waiting for sessions to drain
    /// (`docs/DESIGN.md` § Lifecycle: "flips unready immediately on
    /// SIGTERM so the Service stops routing while draining").
    pub(crate) fn set_draining(&self) {
        self.draining.store(true, Ordering::Relaxed);
    }

    fn set_backend_ok(&self, ok: bool) {
        self.backend_ok.store(ok, Ordering::Relaxed);
    }

    /// `readyz` = backend reachable and not draining.
    #[must_use]
    pub(crate) fn is_ready(&self) -> bool {
        self.backend_ok.load(Ordering::Relaxed) && !self.draining.load(Ordering::Relaxed)
    }
}

/// Runs forever, refreshing [`Readiness::backend_ok`] once immediately and
/// then every [`PROBE_INTERVAL`].
///
/// The probe is connection-level reachability only (a bare TCP connect to
/// `server_cfg.host:port`) — it does not attempt a postgres startup/auth
/// handshake, so a backend that accepts TCP but rejects every login would
/// still read as ready. A full auth probe is a later milestone; spending a
/// real pool connection slot (or a whole separate credential exchange) just
/// to answer a health check isn't worth it yet.
pub(crate) async fn run_backend_probe(server_cfg: ServerConfig, readiness: Arc<Readiness>) {
    loop {
        let ok = probe_once(&server_cfg).await;
        readiness.set_backend_ok(ok);
        tokio::time::sleep(PROBE_INTERVAL).await;
    }
}

async fn probe_once(server_cfg: &ServerConfig) -> bool {
    let addr = (server_cfg.host.as_str(), server_cfg.port);
    match tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => true,
        Ok(Err(err)) => {
            debug!(error = %err, "backend probe: connect failed");
            false
        }
        Err(_elapsed) => {
            debug!(timeout = ?PROBE_TIMEOUT, "backend probe: connect timed out");
            false
        }
    }
}

/// Binds `addr` and serves `/metrics`, `/livez`, `/readyz` until the caller
/// aborts the task driving this future (there is no graceful-shutdown path
/// here — the listener is dropped and in-flight scrapes are cut short,
/// which is fine for a health/metrics endpoint under a few KB per response).
///
/// # Errors
///
/// Returns an error if the listener fails to bind.
pub(crate) async fn serve_http(
    addr: SocketAddr,
    metrics: Arc<Metrics>,
    readiness: Arc<Readiness>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                warn!(error = %err, "http accept failed");
                continue;
            }
        };
        let metrics = Arc::clone(&metrics);
        let readiness = Arc::clone(&readiness);
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let service = service_fn(move |req| {
                let metrics = Arc::clone(&metrics);
                let readiness = Arc::clone(&readiness);
                async move { handle(&req, &metrics, &readiness) }
            });
            if let Err(err) = http1::Builder::new().serve_connection(io, service).await {
                debug!(error = %err, "http connection error");
            }
        });
    }
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "hyper's Service trait requires the handler future to yield a Result; this handler just never produces the Err side"
)]
fn handle(
    req: &Request<Incoming>,
    metrics: &Metrics,
    readiness: &Readiness,
) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(match (req.method(), req.uri().path()) {
        (&Method::GET, "/metrics") => text_response(
            StatusCode::OK,
            "text/plain; version=0.0.4",
            metrics.render_prometheus(),
        ),
        (&Method::GET, "/livez") => text_response(StatusCode::OK, "text/plain", "ok".to_string()),
        (&Method::GET, "/readyz") if readiness.is_ready() => {
            text_response(StatusCode::OK, "text/plain", "ok".to_string())
        }
        (&Method::GET, "/readyz") => text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain",
            "not ready".to_string(),
        ),
        _ => text_response(StatusCode::NOT_FOUND, "text/plain", "not found".to_string()),
    })
}

fn text_response(status: StatusCode, content_type: &str, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", content_type)
        .body(Full::new(Bytes::from(body)))
        .expect("status/header/body are all statically well-formed")
}
