//! End-to-end session-mode tests: `psql`/`tokio-postgres` through elef
//! against a real testcontainers postgres. See `docs/DESIGN.md` § Testing
//! and the milestone-2 exit criterion.

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use common::{PgContainer, RawConn, init_tracing};
use elef_core::config::Config;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Builds the base `ELEF_*` env map every test starts from: session mode,
/// pointed at `pg` (always a trust-auth container — server-edge auth in
/// this milestone only speaks trust/cleartext, so every test dials a
/// trust-auth backend and varies *client*-edge auth instead).
fn base_config_map(pg: &PgContainer) -> HashMap<String, String> {
    HashMap::from([
        ("ELEF_SERVER_HOST".to_string(), pg.host().to_string()),
        ("ELEF_SERVER_PORT".to_string(), pg.port().to_string()),
        ("ELEF_SERVER_DBNAME".to_string(), common::PG_DB.to_string()),
        ("ELEF_SERVER_USER".to_string(), common::PG_USER.to_string()),
        ("ELEF_POOL_MODE".to_string(), "session".to_string()),
    ])
}

/// Binds an ephemeral port and runs `elef::serve` on it in the background.
/// Returns the address to connect to, the shutdown sender, and a join
/// handle for the server task.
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

fn tokio_postgres_conn_string(
    addr: SocketAddr,
    user: &str,
    dbname: &str,
    password: Option<&str>,
) -> String {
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

/// tokio-postgres through elef: connect, `SELECT 1`, typed roundtrip.
#[tokio::test]
async fn tokio_postgres_through_elef_select_1() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg)).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let conn_str = tokio_postgres_conn_string(addr, common::PG_USER, common::PG_DB, None);
    let (client, connection) = tokio_postgres::connect(&conn_str, tokio_postgres::NoTls)
        .await
        .expect("tokio-postgres connect through elef failed");
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            eprintln!("connection task error: {e}");
        }
    });

    let row = client
        .query_one("SELECT 1::int4", &[])
        .await
        .expect("SELECT 1 failed");
    let value: i32 = row.get(0);
    assert_eq!(value, 1);

    let _ignored = shutdown_tx.send(true);
}

/// Two sequential clients (connect, query, fully disconnect, connect again) land on
/// the same backend `pg_backend_pid()` — proof the pool actually pools rather than
/// dialing a fresh server connection every time.
#[tokio::test]
async fn sequential_clients_reuse_same_backend_connection() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg)).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let conn_str = tokio_postgres_conn_string(addr, common::PG_USER, common::PG_DB, None);

    let pid_a = {
        let (client, connection) = tokio_postgres::connect(&conn_str, tokio_postgres::NoTls)
            .await
            .expect("client A connect failed");
        let conn_task = tokio::spawn(async move {
            let _ignored = connection.await;
        });
        let row = client
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap();
        let pid: i32 = row.get(0);
        drop(client);
        conn_task.await.expect("client A connection task panicked");
        pid
    };

    // Give elef's session task a moment to notice the client socket closed and check
    // the connection back in.
    tokio::time::sleep(Duration::from_millis(150)).await;

    let pid_b = {
        let (client, connection) = tokio_postgres::connect(&conn_str, tokio_postgres::NoTls)
            .await
            .expect("client B connect failed");
        let conn_task = tokio::spawn(async move {
            let _ignored = connection.await;
        });
        let row = client
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap();
        let pid: i32 = row.get(0);
        drop(client);
        conn_task.await.expect("client B connection task panicked");
        pid
    };

    assert_eq!(
        pid_a, pid_b,
        "sequential clients should reuse the same pooled backend"
    );
    let _ignored = shutdown_tx.send(true);
}

/// `pool_size=1`: a second concurrent client blocks in checkout until the first
/// disconnects, then reuses the freed backend connection — and `server_reset_query`
/// (`DISCARD ALL`) actually ran, so client A's `SET` doesn't leak into client B.
#[tokio::test]
async fn concurrent_second_client_waits_then_reuses_after_reset() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let mut map = base_config_map(&pg);
    map.insert("ELEF_POOL_SIZE".to_string(), "1".to_string());
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let conn_str = tokio_postgres_conn_string(addr, common::PG_USER, common::PG_DB, None);

    let (client_a, connection_a) = tokio_postgres::connect(&conn_str, tokio_postgres::NoTls)
        .await
        .expect("client A connect failed");
    let conn_task_a = tokio::spawn(async move {
        let _ignored = connection_a.await;
    });

    let pid_a: i32 = client_a
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    client_a
        .execute("SET application_name = 'elef_leak_probe'", &[])
        .await
        .expect("SET application_name failed");

    // Client B's connect() won't resolve until elef finishes checking it out a
    // server (pool_size=1, all in use by A) — spawn it and prove it's still
    // pending before A disconnects.
    let conn_str_b = conn_str.clone();
    let client_b_task: JoinHandle<(i32, String)> = tokio::spawn(async move {
        let (client_b, connection_b) = tokio_postgres::connect(&conn_str_b, tokio_postgres::NoTls)
            .await
            .expect("client B connect failed");
        tokio::spawn(async move {
            let _ignored = connection_b.await;
        });
        let pid_row = client_b
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap();
        let pid: i32 = pid_row.get(0);
        let app_row = client_b
            .query_one("SHOW application_name", &[])
            .await
            .unwrap();
        let app_name: String = app_row.get(0);
        (pid, app_name)
    });

    // B should still be blocked waiting for a server connection.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !client_b_task.is_finished(),
        "client B should still be waiting on checkout"
    );

    // Free the only slot.
    drop(client_a);
    conn_task_a
        .await
        .expect("client A connection task panicked");

    let (pid_b, app_name_b) = tokio::time::timeout(Duration::from_secs(10), client_b_task)
        .await
        .expect("client B did not proceed after A disconnected")
        .expect("client B task panicked");

    assert_eq!(
        pid_b, pid_a,
        "client B should reuse the same freed backend connection"
    );
    assert_ne!(
        app_name_b, "elef_leak_probe",
        "server_reset_query (DISCARD ALL) should have cleared client A's SET before reuse"
    );

    let _ignored = shutdown_tx.send(true);
}

/// A `StartupMessage` naming the wrong `database` gets a clean `ErrorResponse`
/// (SQLSTATE `3D000`) rather than a hang or a raw close.
#[tokio::test]
async fn wrong_database_gets_error_response() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg)).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let mut conn = RawConn::connect(&addr.to_string())
        .await
        .expect("raw connect failed");
    let startup =
        RawConn::startup_message(&[("user", common::PG_USER), ("database", "no_such_db")]);
    conn.send_bytes(&startup)
        .await
        .expect("send startup failed");

    let msg = conn
        .read_message_timeout(Duration::from_secs(5))
        .await
        .expect("expected an ErrorResponse");
    assert_eq!(msg.tag, common::tag::ERROR_RESPONSE);
    assert!(
        contains_sqlstate(&msg.payload, "3D000"),
        "expected SQLSTATE 3D000 in error fields, got {:?}",
        String::from_utf8_lossy(&msg.payload)
    );

    let _ignored = shutdown_tx.send(true);
}

/// A `StartupMessage` naming the wrong `user` gets a clean `ErrorResponse`
/// (SQLSTATE `28000`).
#[tokio::test]
async fn wrong_user_gets_error_response() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg)).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let mut conn = RawConn::connect(&addr.to_string())
        .await
        .expect("raw connect failed");
    let startup =
        RawConn::startup_message(&[("user", "no_such_user"), ("database", common::PG_DB)]);
    conn.send_bytes(&startup)
        .await
        .expect("send startup failed");

    let msg = conn
        .read_message_timeout(Duration::from_secs(5))
        .await
        .expect("expected an ErrorResponse");
    assert_eq!(msg.tag, common::tag::ERROR_RESPONSE);
    assert!(
        contains_sqlstate(&msg.payload, "28000"),
        "expected SQLSTATE 28000 in error fields, got {:?}",
        String::from_utf8_lossy(&msg.payload)
    );

    let _ignored = shutdown_tx.send(true);
}

/// `ELEF_AUTH_TYPE=plain`: the right password succeeds, the wrong password fails
/// cleanly (tokio-postgres reports an auth error rather than hanging).
#[tokio::test]
async fn plain_auth_accepts_right_password_rejects_wrong_one() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let mut map = base_config_map(&pg);
    map.insert("ELEF_AUTH_TYPE".to_string(), "plain".to_string());
    map.insert("ELEF_AUTH_USER".to_string(), common::PG_USER.to_string());
    map.insert(
        "ELEF_AUTH_PASSWORD".to_string(),
        "elef_test_password".to_string(),
    );
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let good_conn_str = tokio_postgres_conn_string(
        addr,
        common::PG_USER,
        common::PG_DB,
        Some("elef_test_password"),
    );
    let (client, connection) = tokio_postgres::connect(&good_conn_str, tokio_postgres::NoTls)
        .await
        .expect("connect with correct password should succeed");
    tokio::spawn(async move {
        let _ignored = connection.await;
    });
    let row = client
        .query_one("SELECT 1::int4", &[])
        .await
        .expect("SELECT 1 failed");
    let value: i32 = row.get(0);
    assert_eq!(value, 1);
    drop(client);

    let bad_conn_str =
        tokio_postgres_conn_string(addr, common::PG_USER, common::PG_DB, Some("wrong_password"));
    let result = tokio_postgres::connect(&bad_conn_str, tokio_postgres::NoTls).await;
    assert!(
        result.is_err(),
        "connect with the wrong password should fail cleanly"
    );

    let _ignored = shutdown_tx.send(true);
}

fn contains_sqlstate(payload: &[u8], code: &str) -> bool {
    payload
        .windows(code.len())
        .any(|window| window == code.as_bytes())
}

/// Regression for the pool-actor slot leak: a checkout that abandons ship
/// (client-side `query_wait_timeout` fires) must not permanently pin
/// `in_use` on a connection nobody can ever receive. `pool_size=1` + a tiny
/// `query_wait_timeout`: client A holds the only slot, client B's checkout
/// times out and gets a clean error, then A disconnects. A third client must
/// still be able to check out — with the leak, B's abandoned waiter would
/// have silently swallowed the freed connection and `in_use` would stay
/// wedged at `pool_size` forever.
#[tokio::test]
async fn abandoned_checkout_does_not_leak_the_slot() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let mut map = base_config_map(&pg);
    map.insert("ELEF_POOL_SIZE".to_string(), "1".to_string());
    map.insert("ELEF_QUERY_WAIT_TIMEOUT".to_string(), "300ms".to_string());
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let conn_str = tokio_postgres_conn_string(addr, common::PG_USER, common::PG_DB, None);

    // Client A takes the only slot and holds it.
    let (client_a, connection_a) = tokio_postgres::connect(&conn_str, tokio_postgres::NoTls)
        .await
        .expect("client A connect failed");
    let conn_task_a = tokio::spawn(async move {
        let _ignored = connection_a.await;
    });
    client_a
        .simple_query("SELECT 1")
        .await
        .expect("client A warmup query failed");

    // Client B's checkout should time out (query_wait_timeout=300ms) and get a
    // clean rejection well before it would otherwise hang.
    let conn_str_b = conn_str.clone();
    let b_result = tokio::time::timeout(Duration::from_secs(3), async move {
        tokio_postgres::connect(&conn_str_b, tokio_postgres::NoTls).await
    })
    .await
    .expect("client B should fail quickly rather than hang until our own test timeout");
    assert!(
        b_result.is_err(),
        "client B should be rejected once the pool's query_wait_timeout elapses"
    );

    // Free the only slot.
    drop(client_a);
    conn_task_a
        .await
        .expect("client A connection task panicked");
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Without the fix, B's abandoned waiter silently absorbs this connection and
    // `in_use` stays pinned at pool_size=1 forever — C would then hang until ITS
    // own query_wait_timeout (also 300ms) and fail. With the fix, C succeeds.
    let conn_str_c = conn_str.clone();
    let c_result = tokio::time::timeout(Duration::from_secs(5), async move {
        let (client_c, connection_c) = tokio_postgres::connect(&conn_str_c, tokio_postgres::NoTls)
            .await
            .expect("client C connect failed — the freed slot leaked");
        tokio::spawn(async move {
            let _ignored = connection_c.await;
        });
        let row = client_c
            .query_one("SELECT 1::int4", &[])
            .await
            .expect("client C SELECT 1 failed");
        let value: i32 = row.get(0);
        value
    })
    .await
    .expect("client C timed out — the freed slot leaked");
    assert_eq!(c_result, 1);

    let _ignored = shutdown_tx.send(true);
}

/// Regression for the actor-blocking reset bug: `server_reset_query` now runs
/// off the actor task with a bounded timeout, reporting back via
/// `PoolMsg::ResetDone`. This test forces the reset to actually FAIL
/// (`ELEF_SERVER_RESET_QUERY` set to a query that errors) and checks the
/// pool recovers cleanly: the failed connection is discarded rather than
/// reused, and the next client gets a freshly dialed connection (different
/// backend pid) instead of hanging.
#[tokio::test]
async fn reset_failure_discards_connection_and_frees_slot_for_fresh_dial() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let mut map = base_config_map(&pg);
    map.insert("ELEF_POOL_SIZE".to_string(), "1".to_string());
    map.insert(
        "ELEF_SERVER_RESET_QUERY".to_string(),
        "SELECT 1/0".to_string(),
    );
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let conn_str = tokio_postgres_conn_string(addr, common::PG_USER, common::PG_DB, None);

    let pid_a = {
        let (client, connection) = tokio_postgres::connect(&conn_str, tokio_postgres::NoTls)
            .await
            .expect("client A connect failed");
        let conn_task = tokio::spawn(async move {
            let _ignored = connection.await;
        });
        let row = client
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap();
        let pid: i32 = row.get(0);
        drop(client);
        conn_task.await.expect("client A connection task panicked");
        pid
    };

    // Client B must still be able to check out — pool_size=1, and A's connection
    // was discarded (reset failed), so this can only succeed via a fresh dial.
    let pid_b = tokio::time::timeout(Duration::from_secs(10), async {
        let (client, connection) = tokio_postgres::connect(&conn_str, tokio_postgres::NoTls)
            .await
            .expect("client B connect failed — slot never freed after reset failure");
        tokio::spawn(async move {
            let _ignored = connection.await;
        });
        let row = client
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap();
        let pid: i32 = row.get(0);
        pid
    })
    .await
    .expect("client B timed out waiting for a fresh dial");

    assert_ne!(
        pid_a, pid_b,
        "client B should get a freshly dialed connection, not the one whose reset failed"
    );

    let _ignored = shutdown_tx.send(true);
}

/// Regression: `ELEF_CLIENT_LOGIN_TIMEOUT` must bound the auth exchange, not just
/// sniff+startup parsing. A client using `AuthType::Plain` that completes startup,
/// receives `AuthenticationCleartextPassword`, and then never sends a
/// `PasswordMessage` must still get disconnected once the login timeout elapses —
/// not hang forever.
#[tokio::test]
async fn client_login_timeout_bounds_the_auth_exchange_not_just_startup() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let mut map = base_config_map(&pg);
    map.insert("ELEF_AUTH_TYPE".to_string(), "plain".to_string());
    map.insert("ELEF_AUTH_USER".to_string(), common::PG_USER.to_string());
    map.insert(
        "ELEF_AUTH_PASSWORD".to_string(),
        "elef_test_password".to_string(),
    );
    map.insert("ELEF_CLIENT_LOGIN_TIMEOUT".to_string(), "500ms".to_string());
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let mut conn = RawConn::connect(&addr.to_string())
        .await
        .expect("raw connect failed");
    let startup =
        RawConn::startup_message(&[("user", common::PG_USER), ("database", common::PG_DB)]);
    conn.send_bytes(&startup)
        .await
        .expect("send startup failed");

    let msg = conn
        .read_message_timeout(Duration::from_secs(5))
        .await
        .expect("expected AuthenticationCleartextPassword");
    assert_eq!(msg.tag, common::tag::AUTHENTICATION);
    assert_eq!(
        i32::from_be_bytes(msg.payload[0..4].try_into().unwrap()),
        common::auth_code::CLEARTEXT_PASSWORD,
    );

    // Deliberately never send a PasswordMessage. Without the fix, the session task
    // waits on `read_frame` forever (client_login_timeout only covered login(), not
    // this auth phase) and this call hangs until the outer timeout below fires,
    // failing the test.
    // Either a clean EOF or an io error while draining to EOF both count as "closed
    // rather than hung"; only the outer 5s timeout expiring would be a failure, so
    // the actual `Vec<u8>`/`io::Error` payload isn't interesting here.
    let _ignored: Result<Vec<u8>, std::io::Error> = tokio::time::timeout(
        Duration::from_secs(5),
        conn.read_until_closed(Duration::from_secs(4)),
    )
    .await
    .expect("elef never closed the connection after the login timeout elapsed — auth phase is unbounded");

    let _ignored = shutdown_tx.send(true);
}
