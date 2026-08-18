//! End-to-end unix-domain-socket tests: `ELEF_UNIX_SOCKET_DIR` alongside the
//! usual TCP listener. See `docs/DESIGN.md` § Lifecycle/Config.
//!
//! Covers: (a) a `tokio-postgres` client connecting purely over the unix
//! socket in transaction mode, (b) a stale socket file left behind by a
//! previous run being replaced at startup rather than causing a bind
//! failure, (c) `CancelRequest` arriving over the same unix socket the
//! client is linked through (`docs/DESIGN.md` § Cancels — a cancel client
//! reuses whatever transport it originally connected on), and (d) the TCP
//! listener staying fully functional at the same time, on the same
//! instance.

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{PgContainer, init_tracing};
use elef_core::config::Config;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Builds the base `ELEF_*` env map every test in this file starts from:
/// trust auth against a real postgres container, `ELEF_UNIX_SOCKET_DIR`
/// pointed at `dir`.
fn base_config_map(pg: &PgContainer, mode: &str, dir: &Path) -> HashMap<String, String> {
    HashMap::from([
        ("ELEF_SERVER_HOST".to_string(), pg.host().to_string()),
        ("ELEF_SERVER_PORT".to_string(), pg.port().to_string()),
        ("ELEF_SERVER_DBNAME".to_string(), common::PG_DB.to_string()),
        ("ELEF_SERVER_USER".to_string(), common::PG_USER.to_string()),
        ("ELEF_POOL_MODE".to_string(), mode.to_string()),
        (
            "ELEF_UNIX_SOCKET_DIR".to_string(),
            dir.to_string_lossy().to_string(),
        ),
    ])
}

/// A fresh, empty directory under the OS temp dir, unique to this test
/// process/call — stands in for `/var/run/postgresql` in a real deployment.
/// Cleaned up on drop so a run's leftover socket file/directory never
/// confuses a later test.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = format!(
            "elef-e2e-unix-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time before epoch")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).expect("failed to create temp unix socket dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_dir_all(&self.0);
    }
}

/// Binds an ephemeral TCP port for the test harness to hand `elef::serve`,
/// without starting `serve` yet — split out of `spawn_elef` so tests that
/// need to know the port before elef binds its unix socket (the stale-file
/// test) can do so.
async fn bind_ephemeral_tcp() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind ephemeral test listener");
    let addr = listener.local_addr().expect("failed to read local_addr");
    (listener, addr)
}

/// Runs `elef::serve` on an already-bound TCP `listener` in the background.
fn spawn_serve(
    listener: TcpListener,
    config: Config,
) -> (watch::Sender<bool>, JoinHandle<std::io::Result<()>>) {
    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(elef::serve(listener, config, rx));
    (tx, handle)
}

/// Binds an ephemeral TCP port and runs `elef::serve` on it in the
/// background, same shape as every other e2e test file's `spawn_elef`.
async fn spawn_elef(
    config: Config,
) -> (
    SocketAddr,
    watch::Sender<bool>,
    JoinHandle<std::io::Result<()>>,
) {
    let (listener, addr) = bind_ephemeral_tcp().await;
    let (tx, handle) = spawn_serve(listener, config);
    (addr, tx, handle)
}

/// `postgres`'s unix socket naming convention, matching what
/// `crates/elef/src/lib.rs`'s `unix_socket_path` produces.
fn unix_socket_path(dir: &Path, port: u16) -> PathBuf {
    dir.join(format!(".s.PGSQL.{port}"))
}

/// `tokio-postgres` connects over a unix socket when `host` is a directory
/// path rather than a hostname (it appends `.s.PGSQL.<port>` itself, same
/// convention elef binds to).
fn unix_conn_string(dir: &Path, port: u16, user: &str, dbname: &str) -> String {
    format!(
        "host={} port={port} user={user} dbname={dbname}",
        dir.display()
    )
}

/// Connects over the unix socket at `conn_str`, retrying briefly. Plain
/// `path.exists()` isn't a fit readiness check here — the stale-socket test
/// pre-creates a file at that exact path *before* elef starts, so it's
/// already there the instant `elef::serve` is spawned; only a real connect
/// attempt actually proves elef's own listener is live (and, for the stale
/// case, that it bound over the pre-existing file rather than reusing it).
async fn connect_with_retry(conn_str: &str) -> tokio_postgres::Client {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match tokio_postgres::connect(conn_str, tokio_postgres::NoTls).await {
            Ok((client, connection)) => {
                tokio::spawn(async move {
                    if let Err(e) = connection.await {
                        tracing::warn!(error = %e, "connection task error");
                    }
                });
                return client;
            }
            Err(err) if tokio::time::Instant::now() < deadline => {
                tracing::debug!(error = %err, "unix-socket connect not ready yet, retrying");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(err) => panic!("unix-socket connect never succeeded: {err}"),
        }
    }
}

/// (a) A `tokio-postgres` client connects purely over the unix socket (no
/// TCP involved at all) in transaction mode and runs `SELECT 1`.
#[tokio::test]
async fn tokio_postgres_through_unix_socket_select_1() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let dir = TempDir::new("select1");
    let config = Config::from_env_map(&base_config_map(&pg, "transaction", dir.path()))
        .expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let conn_str = unix_conn_string(dir.path(), addr.port(), common::PG_USER, common::PG_DB);
    let client = connect_with_retry(&conn_str).await;

    let row = client
        .query_one("SELECT 1::int4", &[])
        .await
        .expect("SELECT 1 over unix socket failed");
    let value: i32 = row.get(0);
    assert_eq!(value, 1);

    let _ignored = shutdown_tx.send(true);
}

/// (b) A stale socket file left behind at the expected path (as if a
/// previous, uncleanly-terminated elef process left it there) is unlinked
/// and replaced at startup rather than causing the bind to fail.
#[tokio::test]
async fn stale_socket_file_is_replaced_on_startup() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let dir = TempDir::new("stale");

    let (listener, addr) = bind_ephemeral_tcp().await;
    let socket_path = unix_socket_path(dir.path(), addr.port());

    // Pre-create a dead socket file at exactly the path elef will try to bind —
    // std::os::unix::net::UnixListener::bind, immediately dropped, leaves a real
    // (but now-unconnectable) socket file on disk, same as an unclean process exit
    // would.
    {
        let dead = StdUnixListener::bind(&socket_path).expect("failed to pre-create stale socket");
        drop(dead);
    }
    assert!(socket_path.exists(), "precondition: stale file must exist");

    let config = Config::from_env_map(&base_config_map(&pg, "transaction", dir.path()))
        .expect("valid config");
    let (shutdown_tx, _handle) = spawn_serve(listener, config);

    let conn_str = unix_conn_string(dir.path(), addr.port(), common::PG_USER, common::PG_DB);
    let client = connect_with_retry(&conn_str).await;
    let row = client.query_one("SELECT 1::int4", &[]).await.unwrap();
    let value: i32 = row.get(0);
    assert_eq!(value, 1);

    let _ignored = shutdown_tx.send(true);
}

/// (c) A `CancelRequest` sent over the same unix socket the client is
/// linked through cancels the in-flight query with `57014`
/// (`query_canceled`) — `tokio-postgres`'s `cancel_token()` reconnects using
/// the same connection parameters it was built from, so this exercises the
/// unix-socket path end to end (`docs/DESIGN.md` § Cancels).
#[tokio::test]
async fn cancel_over_unix_socket_query_canceled() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let dir = TempDir::new("cancel");
    let mut map = base_config_map(&pg, "transaction", dir.path());
    map.insert("ELEF_CANCEL_WAIT_TIMEOUT".to_string(), "5".to_string());
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let conn_str = unix_conn_string(dir.path(), addr.port(), common::PG_USER, common::PG_DB);
    let client = connect_with_retry(&conn_str).await;
    let cancel_token = client.cancel_token();

    let query = tokio::spawn(async move { client.simple_query("SELECT pg_sleep(30)").await });
    tokio::time::sleep(Duration::from_millis(300)).await;

    cancel_token
        .cancel_query(tokio_postgres::NoTls)
        .await
        .expect("cancel_query over unix socket failed to send");

    let result = tokio::time::timeout(Duration::from_secs(10), query)
        .await
        .expect("query did not return promptly after cancel")
        .expect("query task panicked");
    let err = result.expect_err("cancelled pg_sleep should return an error");
    let db_err = err
        .as_db_error()
        .expect("expected a database error (query_canceled), not a connection failure");
    assert_eq!(db_err.code().code(), "57014");

    let _ignored = shutdown_tx.send(true);
}

/// (d) Regression: with `ELEF_UNIX_SOCKET_DIR` set, the TCP listener on the
/// same instance still works exactly as it does without it — both
/// transports are live simultaneously, not either/or.
#[tokio::test]
async fn tcp_listener_still_works_alongside_unix_socket() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let dir = TempDir::new("regression");
    let config = Config::from_env_map(&base_config_map(&pg, "transaction", dir.path()))
        .expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let tcp_conn_str = format!(
        "host={} port={} user={} dbname={}",
        addr.ip(),
        addr.port(),
        common::PG_USER,
        common::PG_DB,
    );
    let tcp_client = connect_with_retry(&tcp_conn_str).await;

    let unix_conn_str = unix_conn_string(dir.path(), addr.port(), common::PG_USER, common::PG_DB);
    let unix_client = connect_with_retry(&unix_conn_str).await;

    let tcp_row = tcp_client.query_one("SELECT 1::int4", &[]).await.unwrap();
    let unix_row = unix_client.query_one("SELECT 2::int4", &[]).await.unwrap();
    let tcp_value: i32 = tcp_row.get(0);
    let unix_value: i32 = unix_row.get(0);
    assert_eq!(tcp_value, 1);
    assert_eq!(unix_value, 2);

    let _ignored = shutdown_tx.send(true);
}
