//! End-to-end tests for the observability HTTP listener: `/metrics`,
//! `/livez`, `/readyz` (see `docs/DESIGN.md` § Observability). Same harness
//! pattern as `e2e_session.rs`: a real testcontainers postgres, elef's
//! `serve()` run in-process against an ephemeral port, driven with real
//! clients (`tokio-postgres` for the postgres-protocol side, a bare
//! `TcpStream` for the HTTP side — no need for a full HTTP client crate
//! just to send `GET /path HTTP/1.1`).

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use common::{PG_DB, PG_USER, PgContainer, RawConn, init_tracing};
use elef_core::config::Config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::sleep;

fn base_config_map(pg: &PgContainer, http_port: u16) -> HashMap<String, String> {
    HashMap::from([
        ("ELEF_SERVER_HOST".to_string(), pg.host().to_string()),
        ("ELEF_SERVER_PORT".to_string(), pg.port().to_string()),
        ("ELEF_SERVER_DBNAME".to_string(), PG_DB.to_string()),
        ("ELEF_SERVER_USER".to_string(), PG_USER.to_string()),
        ("ELEF_POOL_MODE".to_string(), "session".to_string()),
        ("ELEF_HTTP_PORT".to_string(), http_port.to_string()),
    ])
}

/// Grabs a currently-free port by binding an ephemeral listener and
/// immediately releasing it. `serve()` binds the http listener internally
/// from `config.http.port` rather than accepting a pre-bound listener (the
/// way the postgres-protocol listener does), so there's no race-free way
/// to learn the port after the fact — this is the standard
/// bind-then-release trick, good enough for a single-process test run.
async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind ephemeral port scout");
    listener
        .local_addr()
        .expect("failed to read local_addr")
        .port()
}

/// Binds an ephemeral port for the postgres-protocol listener, picks a free
/// port for the http listener, and runs `elef::serve` on both in the
/// background.
async fn spawn_elef(
    pg: &PgContainer,
) -> (
    SocketAddr,
    SocketAddr,
    watch::Sender<bool>,
    JoinHandle<std::io::Result<()>>,
) {
    let http_port = free_port().await;
    let config = Config::from_env_map(&base_config_map(pg, http_port)).expect("valid config");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind ephemeral pg listener");
    let pg_addr = listener.local_addr().expect("failed to read local_addr");
    let http_addr = SocketAddr::new(pg_addr.ip(), http_port);
    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(elef::serve(listener, config, rx));
    (pg_addr, http_addr, tx, handle)
}

/// Sends `GET {path} HTTP/1.1` over a plain `TcpStream` and returns the
/// numeric status code plus the full response text. `Connection: close`
/// makes hyper close the socket once the response is written, so reading
/// to EOF is sufficient regardless of chunked vs. content-length framing.
///
/// Retries the connect for a couple hundred ms: `spawn_elef` returns as
/// soon as `tokio::spawn` hands back a `JoinHandle`, which races the
/// spawned `serve()` task actually reaching its `TcpListener::bind` call —
/// there's no other signal a caller can wait on for "the http listener is
/// up" short of this.
async fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = None;
    for _attempt in 0..50 {
        match TcpStream::connect(addr).await {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(_refused) => sleep(Duration::from_millis(10)).await,
        }
    }
    let mut stream =
        stream.unwrap_or_else(|| panic!("failed to connect to http listener at {addr}"));
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("failed to write http request");
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .await
        .expect("failed to read http response");
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("malformed http status line in response: {text:?}"));
    (status, text)
}

/// Polls `/readyz` until it returns `200` or `deadline` elapses (the
/// backend probe's first check runs as soon as the probe task starts, but
/// that's still an async hop away from `spawn_elef` returning).
async fn wait_until_ready(addr: SocketAddr, deadline: Duration) {
    let start = tokio::time::Instant::now();
    loop {
        let (status, _body) = http_get(addr, "/readyz").await;
        if status == 200 {
            return;
        }
        assert!(
            start.elapsed() < deadline,
            "/readyz did not become ready within {deadline:?}"
        );
        sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn livez_is_always_200() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let (_pg_addr, http_addr, _shutdown_tx, _handle) = spawn_elef(&pg).await;

    let (status, body) = http_get(http_addr, "/livez").await;
    assert_eq!(status, 200, "unexpected /livez response: {body}");
}

#[tokio::test]
async fn unknown_path_is_404() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let (_pg_addr, http_addr, _shutdown_tx, _handle) = spawn_elef(&pg).await;

    let (status, body) = http_get(http_addr, "/nope").await;
    assert_eq!(status, 404, "unexpected response for unknown path: {body}");
}

#[tokio::test]
async fn readyz_and_metrics_reflect_client_activity() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let (pg_addr, http_addr, _shutdown_tx, _handle) = spawn_elef(&pg).await;

    wait_until_ready(http_addr, Duration::from_secs(10)).await;

    // Drive a real client through elef so the pool actually dials a backend
    // and the accept loop counts a client.
    let conn_str = format!(
        "host={} port={} user={PG_USER} dbname={PG_DB}",
        pg_addr.ip(),
        pg_addr.port()
    );
    let (client, connection) = tokio_postgres::connect(&conn_str, tokio_postgres::NoTls)
        .await
        .expect("tokio-postgres connect through elef failed");
    tokio::spawn(async move {
        let _ignored = connection.await;
    });
    client
        .simple_query("SELECT 1")
        .await
        .expect("SELECT 1 through elef failed");
    drop(client);
    // Let the disconnect propagate through the accept loop's reap branch and
    // the pool's checkin/reset before scraping.
    sleep(Duration::from_millis(200)).await;

    let (status, body) = http_get(http_addr, "/metrics").await;
    assert_eq!(status, 200, "unexpected /metrics response: {body}");
    assert!(
        body.contains("elef_servers_idle"),
        "metrics body missing elef_servers_idle:\n{body}"
    );
    assert!(
        body.contains("elef_clients_total"),
        "metrics body missing elef_clients_total:\n{body}"
    );

    let clients_total = metric_value(&body, "elef_clients_total");
    let server_dials_total = metric_value(&body, "elef_server_dials_total");
    assert!(
        clients_total >= 1.0,
        "expected elef_clients_total >= 1, got {clients_total}\n{body}"
    );
    assert!(
        server_dials_total >= 1.0,
        "expected elef_server_dials_total >= 1, got {server_dials_total}\n{body}"
    );
}

/// Pulls a single metric's value out of rendered Prometheus text (the
/// non-`#`-prefixed line starting with `{name} `).
fn metric_value(body: &str, name: &str) -> f64 {
    body.lines()
        .find_map(|line| line.strip_prefix(&format!("{name} ")))
        .unwrap_or_else(|| panic!("metric {name} not found in body:\n{body}"))
        .trim()
        .parse()
        .unwrap_or_else(|err| panic!("metric {name} value not parseable: {err}"))
}

#[tokio::test]
async fn readyz_flips_503_while_draining() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let (pg_addr, http_addr, shutdown_tx, handle) = spawn_elef(&pg).await;

    wait_until_ready(http_addr, Duration::from_secs(10)).await;

    // Open a raw client and complete startup so a session is genuinely
    // linked (not just TCP-connected) when shutdown fires, so there is
    // something for the drain wait to actually wait on.
    let mut raw = RawConn::connect(&pg_addr.to_string())
        .await
        .expect("failed to connect raw client");
    raw.send_bytes(&RawConn::startup_message(&[
        ("user", PG_USER),
        ("database", PG_DB),
    ]))
    .await
    .expect("failed to send startup message");
    loop {
        let msg = raw
            .read_message()
            .await
            .expect("failed to read startup response");
        if msg.tag == common::tag::READY_FOR_QUERY {
            break;
        }
    }

    // Fire shutdown while the raw session is still open. serve() must flip
    // /readyz unready immediately, before the drain wait completes.
    shutdown_tx.send(true).expect("failed to signal shutdown");
    sleep(Duration::from_millis(100)).await;

    let (status, body) = http_get(http_addr, "/readyz").await;
    assert_eq!(
        status, 503,
        "expected /readyz 503 while draining, got: {body}"
    );

    // Let the session finish so serve() can drain and exit cleanly.
    drop(raw);
    handle
        .await
        .expect("elef::serve task panicked")
        .expect("elef::serve returned an error");
}
