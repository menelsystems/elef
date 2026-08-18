//! End-to-end auth tests: SCRAM-SHA-256 and md5 on both edges, against real
//! testcontainers postgres. See `docs/DESIGN.md` § Auth and § Testing, and
//! the milestone-3a exit criterion.
//!
//! Naming convention: "server edge" is elef dialing postgres (elef as the
//! SCRAM/md5 *client*); "client edge" is a real client (tokio-postgres)
//! authenticating to elef (elef as the verifier).

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use common::{PgContainer, init_tracing};
use elef_core::auth::scram;
use elef_core::config::Config;
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, ImageExt};
use testcontainers_modules::postgres::Postgres;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Starts a `postgres:17-alpine` container with `POSTGRES_HOST_AUTH_METHOD=md5`
/// (postgres 17 defaults new roles to scram-sha-256 otherwise, so md5 must
/// be forced for the server-edge-md5 test).
async fn start_md5_container() -> ContainerAsync<Postgres> {
    Postgres::default()
        .with_tag("17-alpine")
        .with_env_var("POSTGRES_HOST_AUTH_METHOD", "md5")
        .with_env_var("POSTGRES_INITDB_ARGS", "--auth-host=md5")
        .start()
        .await
        .expect("failed to start postgres container (is docker running?)")
}

/// Builds the base `ELEF_*` env map: session mode, pointed at `pg`.
fn base_config_map(host: &str, port: u16) -> HashMap<String, String> {
    HashMap::from([
        ("ELEF_SERVER_HOST".to_string(), host.to_string()),
        ("ELEF_SERVER_PORT".to_string(), port.to_string()),
        ("ELEF_SERVER_DBNAME".to_string(), common::PG_DB.to_string()),
        ("ELEF_SERVER_USER".to_string(), common::PG_USER.to_string()),
        (
            "ELEF_SERVER_PASSWORD".to_string(),
            common::PG_PASSWORD.to_string(),
        ),
        ("ELEF_POOL_MODE".to_string(), "session".to_string()),
    ])
}

async fn spawn_elef(
    config: Config,
) -> (
    SocketAddr,
    watch::Sender<bool>,
    JoinHandle<std::io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind ephemeral test listener");
    let addr = listener.local_addr().expect("failed to read local_addr");
    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(elef::serve(listener, config, rx));
    (addr, tx, handle)
}

fn conn_string(addr: SocketAddr, user: &str, dbname: &str, password: Option<&str>) -> String {
    let mut s = format!(
        "host={} port={} user={user} dbname={dbname}",
        addr.ip(),
        addr.port()
    );
    if let Some(password) = password {
        use std::fmt::Write as _;
        let _ignored = write!(s, " password={password}");
    }
    s
}

async fn select_1_through(conn_str: &str) {
    let (client, connection) = tokio_postgres::connect(conn_str, tokio_postgres::NoTls)
        .await
        .expect("tokio-postgres connect through elef failed");
    tokio::spawn(async move {
        let _ignored = connection.await;
    });
    let row = client
        .query_one("SELECT 1::int4", &[])
        .await
        .expect("SELECT 1 failed");
    let value: i32 = row.get(0);
    assert_eq!(value, 1);
}

/// Default `postgres:17-alpine` (initdb default `scram-sha-256`, real
/// `POSTGRES_PASSWORD`): elef's server edge speaks SCRAM-SHA-256 to dial it,
/// end-to-end through a trust-auth client edge.
#[tokio::test]
async fn server_edge_scram_dials_default_postgres17() {
    init_tracing();
    let pg = PgContainer::start().await;
    let config =
        Config::from_env_map(&base_config_map(pg.host(), pg.port())).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let conn_str = conn_string(addr, common::PG_USER, common::PG_DB, None);
    select_1_through(&conn_str).await;

    let _ignored = shutdown_tx.send(true);
}

/// Client edge `scram-sha-256` with a `StoredSecret::Plain` secret (derived
/// into a verifier on the fly): the right password succeeds, the wrong one
/// fails cleanly rather than hanging.
#[tokio::test]
async fn client_edge_scram_plain_secret_accepts_right_password_rejects_wrong_one() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let mut map = base_config_map(pg.host(), pg.port());
    map.insert("ELEF_AUTH_TYPE".to_string(), "scram-sha-256".to_string());
    map.insert("ELEF_AUTH_USER".to_string(), common::PG_USER.to_string());
    map.insert(
        "ELEF_AUTH_PASSWORD".to_string(),
        "elef_scram_password".to_string(),
    );
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let good = conn_string(
        addr,
        common::PG_USER,
        common::PG_DB,
        Some("elef_scram_password"),
    );
    select_1_through(&good).await;

    let bad = conn_string(addr, common::PG_USER, common::PG_DB, Some("wrong_password"));
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        tokio_postgres::connect(&bad, tokio_postgres::NoTls),
    )
    .await
    .expect("connect with the wrong password should fail quickly, not hang");
    assert!(
        result.is_err(),
        "connect with the wrong password should fail cleanly"
    );

    let _ignored = shutdown_tx.send(true);
}

/// Client edge `scram-sha-256` with a *stored verifier* (`StoredSecret::ScramSha256`),
/// generated from elef's own `scram::Verifier` primitives rather than left
/// to the server to derive — proves the verifier format elef writes is one
/// it (and a real client) can also authenticate against.
#[tokio::test]
async fn client_edge_scram_stored_verifier_accepts_matching_password() {
    init_tracing();
    let pg = PgContainer::start_trust().await;

    let password = "verifier_backed_password";
    let salt = b"e2e-test-salt-16";
    let verifier = scram::Verifier::derive(password, salt, scram::DEFAULT_ITERATIONS);
    let stored = format!("SCRAM-SHA-256${}", verifier.to_stored_string());

    let mut map = base_config_map(pg.host(), pg.port());
    map.insert("ELEF_AUTH_TYPE".to_string(), "scram-sha-256".to_string());
    map.insert("ELEF_AUTH_USER".to_string(), common::PG_USER.to_string());
    map.insert("ELEF_AUTH_PASSWORD".to_string(), stored);
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let good = conn_string(addr, common::PG_USER, common::PG_DB, Some(password));
    select_1_through(&good).await;

    let bad = conn_string(addr, common::PG_USER, common::PG_DB, Some("wrong"));
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        tokio_postgres::connect(&bad, tokio_postgres::NoTls),
    )
    .await
    .expect("connect with the wrong password should fail quickly, not hang");
    assert!(result.is_err());

    let _ignored = shutdown_tx.send(true);
}

/// Client edge `md5` with a `StoredSecret::Plain` secret (hashed on the fly).
#[tokio::test]
async fn client_edge_md5_plain_secret_accepts_right_password_rejects_wrong_one() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let mut map = base_config_map(pg.host(), pg.port());
    map.insert("ELEF_AUTH_TYPE".to_string(), "md5".to_string());
    map.insert("ELEF_AUTH_USER".to_string(), common::PG_USER.to_string());
    map.insert(
        "ELEF_AUTH_PASSWORD".to_string(),
        "elef_md5_password".to_string(),
    );
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let good = conn_string(
        addr,
        common::PG_USER,
        common::PG_DB,
        Some("elef_md5_password"),
    );
    select_1_through(&good).await;

    let bad = conn_string(addr, common::PG_USER, common::PG_DB, Some("wrong_password"));
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        tokio_postgres::connect(&bad, tokio_postgres::NoTls),
    )
    .await
    .expect("connect with the wrong password should fail quickly, not hang");
    assert!(result.is_err());

    let _ignored = shutdown_tx.send(true);
}

/// Client edge `md5` with a pre-hashed `StoredSecret::Md5` secret (the
/// `md5<32 hex>` form, as pgbouncer's userlist / postgres's `pg_authid`
/// would carry it) rather than a plaintext one.
#[tokio::test]
async fn client_edge_md5_prehashed_secret_accepts_matching_password() {
    init_tracing();
    let pg = PgContainer::start_trust().await;

    let user = common::PG_USER;
    let password = "prehashed_password";
    let stored_hex = elef_core::auth::md5::hash_password(user, password);

    let mut map = base_config_map(pg.host(), pg.port());
    map.insert("ELEF_AUTH_TYPE".to_string(), "md5".to_string());
    map.insert("ELEF_AUTH_USER".to_string(), user.to_string());
    map.insert("ELEF_AUTH_PASSWORD".to_string(), format!("md5{stored_hex}"));
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let good = conn_string(addr, user, common::PG_DB, Some(password));
    select_1_through(&good).await;

    let _ignored = shutdown_tx.send(true);
}

/// Server edge `md5`: a postgres container forced into md5 auth
/// (`POSTGRES_HOST_AUTH_METHOD=md5`) is dialed successfully by elef.
#[tokio::test]
async fn server_edge_md5_dials_md5_only_postgres() {
    init_tracing();
    let container = start_md5_container().await;
    let host = container
        .get_host()
        .await
        .expect("failed to resolve container host")
        .to_string();
    let port = container
        .get_host_port_ipv4(5432)
        .await
        .expect("failed to resolve mapped postgres port");

    let config = Config::from_env_map(&base_config_map(&host, port)).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let conn_str = conn_string(addr, common::PG_USER, common::PG_DB, None);
    select_1_through(&conn_str).await;

    let _ignored = shutdown_tx.send(true);
}

/// A wrong `ELEF_SERVER_PASSWORD` against a scram-auth backend fails the
/// pool's dial cleanly — the client gets a prompt error (the 53300
/// "could not obtain a server connection" path in `session.rs`) rather than
/// a hang.
#[tokio::test]
async fn wrong_server_password_fails_dial_cleanly_not_hang() {
    init_tracing();
    let pg = PgContainer::start().await; // real POSTGRES_PASSWORD, scram-sha-256
    let mut map = base_config_map(pg.host(), pg.port());
    map.insert(
        "ELEF_SERVER_PASSWORD".to_string(),
        "definitely_wrong".to_string(),
    );
    // The default ELEF_QUERY_WAIT_TIMEOUT (120s) would leave a checkout
    // blocked far longer than this test should wait; a failed dial should
    // be reported quickly regardless, so pin it short here.
    map.insert("ELEF_QUERY_WAIT_TIMEOUT".to_string(), "3s".to_string());
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let conn_str = conn_string(addr, common::PG_USER, common::PG_DB, None);
    let result = tokio::time::timeout(
        Duration::from_secs(15),
        tokio_postgres::connect(&conn_str, tokio_postgres::NoTls),
    )
    .await
    .expect("client should be rejected promptly rather than hang when the server dial fails");
    assert!(
        result.is_err(),
        "connect should fail when elef cannot authenticate to postgres"
    );

    let _ignored = shutdown_tx.send(true);
}
