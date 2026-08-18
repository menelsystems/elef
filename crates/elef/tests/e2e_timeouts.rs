//! End-to-end tests for the timeout/sizing knobs and pool maintenance
//! implemented in milestone 5b: `ELEF_QUERY_TIMEOUT`,
//! `ELEF_TRANSACTION_TIMEOUT`, `ELEF_IDLE_TRANSACTION_TIMEOUT`,
//! `ELEF_CLIENT_IDLE_TIMEOUT`, `ELEF_SERVER_LIFETIME`, `ELEF_MIN_POOL_SIZE`,
//! and `ELEF_RESERVE_POOL_SIZE`/`ELEF_RESERVE_POOL_TIMEOUT` (see
//! `docs/DESIGN.md` § Config reference and `elef_core::pool`).
//!
//! Every test here uses short (hundreds-of-ms) configured timeouts and a
//! generous *outer* bound (`tokio::time::timeout`) around anything that
//! could otherwise hang — a hang is a failure in this file, not a slow
//! pass, so nothing here is allowed to block forever on a broken
//! assumption.

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use common::{PG_DB, PG_USER, PgContainer, init_tracing};
use elef_core::config::Config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::sleep;

/// Outer bound for anything that should complete quickly if elef is
/// behaving; a test hitting this is a bug (a hang), not a slow pass.
const OUTER_BOUND: Duration = Duration::from_secs(10);

/// Builds the base `ELEF_*` env map every test in this file starts from
/// (trust auth, transaction mode, a fresh http port), then layers `extra`
/// on top — the per-test timeout/sizing knobs under test.
fn config_map(pg: &PgContainer, http_port: u16, extra: &[(&str, &str)]) -> HashMap<String, String> {
    let mut map = HashMap::from([
        ("ELEF_SERVER_HOST".to_string(), pg.host().to_string()),
        ("ELEF_SERVER_PORT".to_string(), pg.port().to_string()),
        ("ELEF_SERVER_DBNAME".to_string(), PG_DB.to_string()),
        ("ELEF_SERVER_USER".to_string(), PG_USER.to_string()),
        ("ELEF_POOL_MODE".to_string(), "transaction".to_string()),
        ("ELEF_HTTP_PORT".to_string(), http_port.to_string()),
    ]);
    for (k, v) in extra {
        map.insert((*k).to_string(), (*v).to_string());
    }
    map
}

/// Grabs a currently-free port by binding an ephemeral listener and
/// immediately releasing it — `serve()` binds its own http listener
/// internally from `config.http.port` rather than accepting a pre-bound
/// one, so there's no race-free way to learn the port after the fact.
async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind ephemeral port scout");
    listener
        .local_addr()
        .expect("failed to read local_addr")
        .port()
}

/// Binds an ephemeral postgres-protocol listener, picks a free http port,
/// and runs `elef::serve` on both in the background.
async fn spawn_elef(
    config: Config,
) -> (
    SocketAddr,
    SocketAddr,
    watch::Sender<bool>,
    JoinHandle<std::io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind ephemeral test listener");
    let pg_addr = listener.local_addr().expect("failed to read local_addr");
    let http_addr = SocketAddr::new(pg_addr.ip(), config.http.port);
    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(elef::serve(listener, config, rx));
    (pg_addr, http_addr, tx, handle)
}

fn conn_string(addr: SocketAddr, extra: &[(&str, &str)]) -> String {
    use std::fmt::Write as _;

    let mut s = format!(
        "host={} port={} user={PG_USER} dbname={PG_DB}",
        addr.ip(),
        addr.port(),
    );
    for (k, v) in extra {
        let _ignored = write!(s, " {k}={v}");
    }
    s
}

/// Connects a `tokio-postgres` client through elef at `addr` and spawns its
/// connection-driver task, returning just the client.
async fn connect_through_elef(addr: SocketAddr, extra: &[(&str, &str)]) -> tokio_postgres::Client {
    let (client, connection) =
        tokio_postgres::connect(&conn_string(addr, extra), tokio_postgres::NoTls)
            .await
            .expect("connect through elef failed");
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::warn!(error = %e, "connection task error");
        }
    });
    client
}

/// `pg_backend_pid()` for `client` — used throughout to prove (or disprove)
/// that two clients ended up sharing/not-sharing the same physical backend.
async fn backend_pid(client: &tokio_postgres::Client) -> i32 {
    let row = client
        .query_typed_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("pg_backend_pid() query failed");
    row.get(0)
}

/// Creates a plain table directly against the container, bypassing elef.
async fn create_test_table(pg: &PgContainer, name: &str) {
    let (setup_client, setup_conn) =
        tokio_postgres::connect(&pg.connection_string(), tokio_postgres::NoTls)
            .await
            .expect("direct setup connection failed");
    tokio::spawn(async move {
        let _ignored = setup_conn.await;
    });
    setup_client
        .simple_query(&format!(
            "CREATE TABLE {name} (id serial primary key, who text not null)"
        ))
        .await
        .expect("failed to create test table");
}

/// Sends `GET {path} HTTP/1.1` over a plain `TcpStream` and returns the
/// response body as text (`Connection: close` makes the response readable
/// to EOF regardless of chunked/content-length framing). Retries the
/// connect briefly since `spawn_elef` returns as soon as `tokio::spawn`
/// hands back a `JoinHandle`, racing the http listener's own bind.
async fn http_get(addr: SocketAddr, path: &str) -> String {
    let mut stream = None;
    for _attempt in 0..200 {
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
    String::from_utf8_lossy(&buf).into_owned()
}

/// `query_timeout`: a `pg_sleep(5)` under a 500ms `ELEF_QUERY_TIMEOUT`
/// errors out client-side well within the outer bound, and the pool
/// recovers (a fresh client afterward isn't stuck behind it).
#[tokio::test]
async fn query_timeout_tears_down_slow_query_and_pool_recovers() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let http_port = free_port().await;
    let config = Config::from_env_map(&config_map(
        &pg,
        http_port,
        &[("ELEF_QUERY_TIMEOUT", "500ms"), ("ELEF_POOL_SIZE", "1")],
    ))
    .expect("valid config");
    let (addr, _http_addr, shutdown_tx, _handle) = spawn_elef(config).await;

    tokio::time::timeout(OUTER_BOUND, async {
        let client = connect_through_elef(addr, &[]).await;
        let err = client
            .simple_query("SELECT pg_sleep(5)")
            .await
            .expect_err("query_timeout should have torn down the slow query");
        assert!(
            err.as_db_error().is_some() || err.is_closed(),
            "expected either a DB error or a closed connection, got: {err}"
        );

        let recovered = connect_through_elef(addr, &[]).await;
        let row = recovered
            .query_typed_one("SELECT 1::int4", &[])
            .await
            .unwrap();
        let value: i32 = row.get(0);
        assert_eq!(value, 1, "the pool should have recovered a working backend");
    })
    .await
    .expect("query_timeout test hung past the outer bound");

    let _ignored = shutdown_tx.send(true);
}

/// `transaction_timeout`: a client that opens `BEGIN` and then sits idle
/// past the configured timeout gets its link torn down; the pool recovers
/// afterward.
#[tokio::test]
async fn transaction_timeout_tears_down_idle_open_transaction() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let http_port = free_port().await;
    let config = Config::from_env_map(&config_map(
        &pg,
        http_port,
        &[
            ("ELEF_TRANSACTION_TIMEOUT", "500ms"),
            ("ELEF_POOL_SIZE", "1"),
        ],
    ))
    .expect("valid config");
    let (addr, _http_addr, shutdown_tx, _handle) = spawn_elef(config).await;

    tokio::time::timeout(OUTER_BOUND, async {
        let client = connect_through_elef(addr, &[]).await;
        client.simple_query("BEGIN").await.expect("BEGIN failed");

        sleep(Duration::from_millis(900)).await;

        let err = client
            .simple_query("SELECT 1")
            .await
            .expect_err("transaction_timeout should have terminated the session");
        assert!(
            err.as_db_error().is_some() || err.is_closed(),
            "expected either a DB error or a closed connection, got: {err}"
        );

        let recovered = connect_through_elef(addr, &[]).await;
        let row = recovered
            .query_typed_one("SELECT 1::int4", &[])
            .await
            .unwrap();
        let value: i32 = row.get(0);
        assert_eq!(value, 1, "the pool should have recovered a working backend");
    })
    .await
    .expect("transaction_timeout test hung past the outer bound");

    let _ignored = shutdown_tx.send(true);
}

/// `idle_transaction_timeout`: `BEGIN` + one `INSERT`, then idle past the
/// configured timeout, terminates the session; a fresh client afterward
/// sees no phantom row (the abandoned insert was never committed and the
/// backend is gone, not reused with an open transaction).
#[tokio::test]
async fn idle_transaction_timeout_tears_down_and_leaves_no_phantom_row() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    create_test_table(&pg, "idle_txn_phantom").await;
    let http_port = free_port().await;
    let config = Config::from_env_map(&config_map(
        &pg,
        http_port,
        &[
            ("ELEF_IDLE_TRANSACTION_TIMEOUT", "500ms"),
            ("ELEF_POOL_SIZE", "1"),
        ],
    ))
    .expect("valid config");
    let (addr, _http_addr, shutdown_tx, _handle) = spawn_elef(config).await;

    tokio::time::timeout(OUTER_BOUND, async {
        let client = connect_through_elef(addr, &[]).await;
        client.simple_query("BEGIN").await.expect("BEGIN failed");
        client
            .simple_query("INSERT INTO idle_txn_phantom(who) VALUES ('phantom')")
            .await
            .expect("INSERT failed");

        sleep(Duration::from_millis(900)).await;

        let err = client
            .simple_query("SELECT 1")
            .await
            .expect_err("idle_transaction_timeout should have terminated the session");
        assert!(
            err.as_db_error().is_some() || err.is_closed(),
            "expected either a DB error or a closed connection, got: {err}"
        );

        let recovered = connect_through_elef(addr, &[]).await;
        let row = recovered
            .query_typed_one(
                "SELECT count(*) FROM idle_txn_phantom WHERE who = 'phantom'",
                &[],
            )
            .await
            .unwrap();
        let count: i64 = row.get(0);
        assert_eq!(count, 0, "the abandoned insert must not be visible");
    })
    .await
    .expect("idle_transaction_timeout test hung past the outer bound");

    let _ignored = shutdown_tx.send(true);
}

/// `client_idle_timeout` (transaction mode): a client that runs one query
/// and then idles unlinked past the configured timeout gets disconnected by
/// elef; the server slot is not leaked — a fresh client afterward completes
/// promptly (bounded by the outer timeout) and, since `pool_size=1`, lands
/// on the same backend pid.
#[tokio::test]
async fn client_idle_timeout_disconnects_without_leaking_the_pool_slot() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let http_port = free_port().await;
    let config = Config::from_env_map(&config_map(
        &pg,
        http_port,
        &[
            ("ELEF_CLIENT_IDLE_TIMEOUT", "500ms"),
            ("ELEF_POOL_SIZE", "1"),
        ],
    ))
    .expect("valid config");
    let (addr, _http_addr, shutdown_tx, _handle) = spawn_elef(config).await;

    tokio::time::timeout(OUTER_BOUND, async {
        let client_a = connect_through_elef(addr, &[]).await;
        let pid_a = backend_pid(&client_a).await;

        sleep(Duration::from_millis(900)).await;

        let err = client_a
            .simple_query("SELECT 1")
            .await
            .expect_err("client_idle_timeout should have disconnected the idle client");
        assert!(
            err.as_db_error().is_some() || err.is_closed(),
            "expected either a DB error or a closed connection, got: {err}"
        );

        let client_b = connect_through_elef(addr, &[]).await;
        let pid_b = backend_pid(&client_b).await;
        assert_eq!(
            pid_a, pid_b,
            "pool_size=1 means client B must reuse the same physical backend — if the slot \
             had been leaked this checkout would never have completed inside the outer bound"
        );
    })
    .await
    .expect("client_idle_timeout test hung past the outer bound");

    let _ignored = shutdown_tx.send(true);
}

/// `server_lifetime`: a connection dialed for one short-lived client ages
/// out (closed by the maintenance tick) once past its configured lifetime;
/// a client connecting afterward gets a different, freshly-dialed backend.
#[tokio::test]
async fn server_lifetime_ages_out_idle_connections() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let http_port = free_port().await;
    let config = Config::from_env_map(&config_map(
        &pg,
        http_port,
        &[("ELEF_SERVER_LIFETIME", "1s"), ("ELEF_POOL_SIZE", "1")],
    ))
    .expect("valid config");
    let (addr, _http_addr, shutdown_tx, _handle) = spawn_elef(config).await;

    tokio::time::timeout(OUTER_BOUND, async {
        let client_a = connect_through_elef(addr, &[]).await;
        let pid_a = backend_pid(&client_a).await;
        drop(client_a);

        // server_lifetime=1s plus up to one ~1s maintenance tick to notice the idle
        // connection is over-lifetime and reap it.
        sleep(Duration::from_millis(2500)).await;

        let client_b = connect_through_elef(addr, &[]).await;
        let pid_b = backend_pid(&client_b).await;
        assert_ne!(
            pid_a, pid_b,
            "the original backend should have aged out; client B should have gotten a fresh dial"
        );
    })
    .await
    .expect("server_lifetime test hung past the outer bound");

    let _ignored = shutdown_tx.send(true);
}

/// `min_pool_size`: with `pool_size=3`, `min_pool_size=2`, the pool tops
/// itself up to 2 idle connections in the background (no client ever
/// connects) — observed through `/metrics` (`elef_servers_idle`) rather
/// than backend pids, since pid-watching a background pre-warm that no
/// client ever touches has nothing to observe through the postgres
/// protocol itself. This is the most robust option available without
/// touching `elef/src` (off limits for this milestone) or the shared
/// `tests/common` harness (owned by other files).
#[tokio::test]
async fn min_pool_size_tops_up_idle_connections_in_the_background() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let http_port = free_port().await;
    let config = Config::from_env_map(&config_map(
        &pg,
        http_port,
        &[("ELEF_MIN_POOL_SIZE", "2"), ("ELEF_POOL_SIZE", "3")],
    ))
    .expect("valid config");
    let (_addr, http_addr, shutdown_tx, _handle) = spawn_elef(config).await;

    tokio::time::timeout(OUTER_BOUND, async {
        // Give the pre-warm dials (started at actor startup) and at least one
        // maintenance tick time to settle, then scrape /metrics.
        sleep(Duration::from_millis(1500)).await;
        let body = http_get(http_addr, "/metrics").await;
        let idle_line = body
            .lines()
            .find(|l| l.starts_with("elef_servers_idle "))
            .unwrap_or_else(|| panic!("elef_servers_idle missing from /metrics:\n{body}"));
        let idle: u64 = idle_line
            .rsplit(' ')
            .next()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("malformed elef_servers_idle line: {idle_line:?}"));
        assert!(
            idle >= 2,
            "expected min_pool_size=2 to have pre-warmed at least 2 idle connections, got {idle}"
        );
    })
    .await
    .expect("min_pool_size test hung past the outer bound");

    let _ignored = shutdown_tx.send(true);
}

/// `reserve_pool_size`/`reserve_pool_timeout`: with `pool_size=1`,
/// `reserve_pool_size=1`, `reserve_pool_timeout=300ms`, two concurrent
/// session-mode clients — the second would wait forever pre-reserve-pool
/// (session mode pins the one backend to client A for its entire
/// lifetime) — now gets a connection promptly after being promoted past
/// `reserve_pool_timeout`, and lands on a distinct backend pid from
/// client A.
#[tokio::test]
async fn reserve_pool_serves_a_second_session_mode_client() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let http_port = free_port().await;
    let config = Config::from_env_map(&config_map(
        &pg,
        http_port,
        &[
            ("ELEF_POOL_MODE", "session"),
            ("ELEF_POOL_SIZE", "1"),
            ("ELEF_RESERVE_POOL_SIZE", "1"),
            ("ELEF_RESERVE_POOL_TIMEOUT", "300ms"),
        ],
    ))
    .expect("valid config");
    let (addr, _http_addr, shutdown_tx, _handle) = spawn_elef(config).await;

    tokio::time::timeout(OUTER_BOUND, async {
        // Session mode checks a server connection out for the client's entire
        // lifetime, so holding client_a open (never dropped until the end of this
        // block) is what pins the one pool_size=1 backend and forces client B onto
        // the reserve pool.
        let client_a = connect_through_elef(addr, &[]).await;
        let pid_a = backend_pid(&client_a).await;

        let client_b = connect_through_elef(addr, &[]).await;
        let pid_b = backend_pid(&client_b).await;

        assert_ne!(
            pid_a, pid_b,
            "client B should have been promoted onto a reserve-pool dial, distinct from \
             client A's pinned backend"
        );
    })
    .await
    .expect("reserve_pool test hung past the outer bound (client B never got served)");

    let _ignored = shutdown_tx.send(true);
}
