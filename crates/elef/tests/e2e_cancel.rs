//! End-to-end cancel tests: local cancel execution (session and transaction
//! mode), a no-op cancel against an unlinked client, and multi-replica
//! broadcast forwarding. See `docs/DESIGN.md` § Cancels.

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use common::{PgContainer, RawConn, init_tracing};
use elef_core::config::Config;
use elef_proto::startup::StartupPacket;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Base `ELEF_*` env map shared by every test in this file: trust auth
/// against a real postgres container, a short `ELEF_CANCEL_WAIT_TIMEOUT` so
/// a hung dial fails the test quickly rather than eating the whole suite's
/// time budget.
fn base_config_map(pg: &PgContainer, mode: &str) -> HashMap<String, String> {
    HashMap::from([
        ("ELEF_SERVER_HOST".to_string(), pg.host().to_string()),
        ("ELEF_SERVER_PORT".to_string(), pg.port().to_string()),
        ("ELEF_SERVER_DBNAME".to_string(), common::PG_DB.to_string()),
        ("ELEF_SERVER_USER".to_string(), common::PG_USER.to_string()),
        ("ELEF_POOL_MODE".to_string(), mode.to_string()),
        ("ELEF_CANCEL_WAIT_TIMEOUT".to_string(), "5".to_string()),
    ])
}

/// Binds an ephemeral port and runs `elef::serve` on it in the background.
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

fn conn_string(addr: SocketAddr, extra: &[(&str, &str)]) -> String {
    use std::fmt::Write as _;

    let mut s = format!(
        "host={} port={} user={} dbname={}",
        addr.ip(),
        addr.port(),
        common::PG_USER,
        common::PG_DB,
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

/// Asserts `err` is a database error carrying SQLSTATE `57014`
/// (`query_canceled`) — what postgres reports for a successfully cancelled
/// in-flight statement.
fn assert_query_canceled(err: &tokio_postgres::Error) {
    let db_err = err
        .as_db_error()
        .expect("expected a database error (query_canceled), not a connection failure");
    assert_eq!(db_err.code().code(), "57014");
}

/// (a) Single-instance cancel in transaction mode: a long-running query is
/// cancelled via `tokio-postgres`'s own `cancel_token()` — which captures
/// exactly the fabricated `BackendKeyData` elef handed the client at
/// startup — and the pool recovers to serve further queries afterward.
#[tokio::test]
async fn cancel_running_query_transaction_mode() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let client = connect_through_elef(addr, &[]).await;
    let cancel_token = client.cancel_token();

    let query = tokio::spawn(async move { client.simple_query("SELECT pg_sleep(30)").await });
    // Give the query a moment to actually reach postgres and start sleeping
    // before firing the cancel.
    tokio::time::sleep(Duration::from_millis(300)).await;

    cancel_token
        .cancel_query(tokio_postgres::NoTls)
        .await
        .expect("cancel_query failed to send");

    let result = tokio::time::timeout(Duration::from_secs(10), query)
        .await
        .expect("query did not return promptly after cancel (well under the 30s pg_sleep)")
        .expect("query task panicked");
    let err = result.expect_err("cancelled pg_sleep should return an error");
    assert_query_canceled(&err);

    // The pool recovers: a fresh client can still get work done.
    let verify = connect_through_elef(addr, &[]).await;
    let row = verify.query_typed_one("SELECT 1::int4", &[]).await.unwrap();
    let value: i32 = row.get(0);
    assert_eq!(value, 1, "pool should still be usable after the cancel");

    let _ignored = shutdown_tx.send(true);
}

/// (b) Same as (a), but in session mode: the client's one server connection
/// is linked for its whole life, so the cancel target is armed once (not
/// per transaction cycle) — this proves that path too.
#[tokio::test]
async fn cancel_running_query_session_mode() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "session")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let client = connect_through_elef(addr, &[]).await;
    let cancel_token = client.cancel_token();

    let query = tokio::spawn(async move { client.simple_query("SELECT pg_sleep(30)").await });
    tokio::time::sleep(Duration::from_millis(300)).await;

    cancel_token
        .cancel_query(tokio_postgres::NoTls)
        .await
        .expect("cancel_query failed to send");

    let result = tokio::time::timeout(Duration::from_secs(10), query)
        .await
        .expect("query did not return promptly after cancel")
        .expect("query task panicked");
    let err = result.expect_err("cancelled pg_sleep should return an error");
    assert_query_canceled(&err);

    // The pool recovers: a fresh client can still get work done.
    let verify = connect_through_elef(addr, &[]).await;
    let row = verify.query_typed_one("SELECT 1::int4", &[]).await.unwrap();
    let value: i32 = row.get(0);
    assert_eq!(value, 1, "pool should still be usable after the cancel");

    let _ignored = shutdown_tx.send(true);
}

/// (c) A cancel arriving for a client that is currently unlinked (idle
/// between transaction cycles) is a no-op: the client's fabricated key is
/// known to the registry but has no target, so nothing happens, and the
/// client's next query still works normally.
#[tokio::test]
async fn cancel_for_unlinked_client_is_a_noop() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let client = connect_through_elef(addr, &[]).await;
    // Run one throwaway query cycle so the client is fully established, then
    // let the release point pass — the client is now idle/unlinked between
    // transaction cycles.
    client
        .query_typed_one("SELECT 1::int4", &[])
        .await
        .expect("first query failed");

    let cancel_token = client.cancel_token();
    cancel_token
        .cancel_query(tokio_postgres::NoTls)
        .await
        .expect("cancel_query failed to send");

    // Give elef a moment to receive and resolve the (no-op) cancel before
    // proving the client still works.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let row = client
        .query_typed_one("SELECT 2::int4", &[])
        .await
        .expect("client should still work normally after a no-op cancel");
    let value: i32 = row.get(0);
    assert_eq!(value, 2);

    let _ignored = shutdown_tx.send(true);
}

/// (d) Two elef instances sharing one backend: a client connects through
/// instance A and starts a slow query; the `CancelRequest` is sent directly
/// to instance B (`ELEF_PEER_DNS` pointed at A), which doesn't recognize the
/// fabricated key and broadcasts a `ForwardedCancelRequest` back to A, which
/// executes it. Driven over a raw socket (rather than `cancel_token()`,
/// which always dials back whichever host it originally connected to) so
/// the test controls exactly which instance receives the `CancelRequest`.
#[tokio::test]
async fn cancel_forwarded_from_peer_reaches_the_right_instance() {
    init_tracing();
    let pg = PgContainer::start_trust().await;

    let config_a =
        Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr_a, shutdown_a, _handle_a) = spawn_elef(config_a).await;

    let mut map_b = base_config_map(&pg, "transaction");
    map_b.insert(
        "ELEF_PEER_DNS".to_string(),
        format!("127.0.0.1:{}", addr_a.port()),
    );
    let config_b = Config::from_env_map(&map_b).expect("valid config");
    let (addr_b, shutdown_b, _handle_b) = spawn_elef(config_b).await;

    // Raw startup through A (trust auth) so the test holds the exact
    // fabricated BackendKeyData bytes elef sent this connection.
    let mut raw = RawConn::connect(&addr_a.to_string())
        .await
        .expect("connect to instance A failed");
    raw.send_bytes(&RawConn::startup_message(&[
        ("user", common::PG_USER),
        ("database", common::PG_DB),
    ]))
    .await
    .expect("failed to send startup message");

    let (fabricated_pid, fabricated_key) = read_backend_key_data(&mut raw).await;

    // Issue SELECT pg_sleep(30) via the simple query protocol.
    raw.send_bytes(&encode_simple_query("SELECT pg_sleep(30)"))
        .await
        .expect("failed to send query");
    // Give it a moment to actually reach postgres and start sleeping.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Send the CancelRequest directly at instance B, not A — B doesn't know
    // this fabricated key and must broadcast-forward it to A via ELEF_PEER_DNS.
    let mut cancel_stream = TcpStream::connect(("127.0.0.1", addr_b.port()))
        .await
        .expect("connect to instance B failed");
    let packet = StartupPacket::CancelRequest {
        pid: fabricated_pid,
        key: fabricated_key,
    }
    .encode();
    cancel_stream
        .write_all(&packet)
        .await
        .expect("failed to send CancelRequest to instance B");
    drop(cancel_stream);

    assert_query_canceled_on_raw_conn(&mut raw).await;

    let _ignored = shutdown_a.send(true);
    let _ignored = shutdown_b.send(true);
}

/// (e) A `ForwardedCancelRequest` carrying a key unknown to this instance
/// must be dropped, not re-forwarded — even though `ELEF_PEER_DNS` is set to
/// an address that would refuse the connection if elef *did* try to forward
/// again. Observable indirectly: the instance stays healthy (no crash, no
/// hang) and keeps serving ordinary queries afterward.
#[tokio::test]
async fn forwarded_cancel_with_unknown_key_is_dropped() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let mut map = base_config_map(&pg, "transaction");
    // A peer_dns that resolves but refuses connections — if the forwarded
    // handler ever tried to re-forward, this would surface as a connect
    // error in the logs rather than a hang, but the real point of this test
    // is that handle_forwarded_cancel_request() has no forwarding branch at
    // all, so this address is never even dialed.
    map.insert("ELEF_PEER_DNS".to_string(), "127.0.0.1:1".to_string());
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let packet = StartupPacket::ForwardedCancelRequest {
        pid: 123_456,
        key: 654_321,
    }
    .encode();
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to elef failed");
    stream
        .write_all(&packet)
        .await
        .expect("failed to send ForwardedCancelRequest");
    drop(stream);

    // The instance must still be healthy: bounded by the outer #[tokio::test]
    // runtime, so a hang here would fail the test rather than wedge the suite.
    let client = connect_through_elef(addr, &[]).await;
    let row = client
        .query_typed_one("SELECT 1::int4", &[])
        .await
        .expect("instance should still be healthy after an unresolvable forwarded cancel");
    let value: i32 = row.get(0);
    assert_eq!(value, 1);

    let _ignored = shutdown_tx.send(true);
}

/// Drains a raw connection's startup response, returning the fabricated
/// `(pid, key)` carried in its `BackendKeyData`. Stops at `ReadyForQuery`.
async fn read_backend_key_data(raw: &mut RawConn) -> (i32, i32) {
    let mut fabricated = None;
    loop {
        let msg = raw
            .read_message_timeout(Duration::from_secs(10))
            .await
            .expect("no response during startup");
        if msg.tag == common::tag::BACKEND_KEY_DATA {
            let pid = i32::from_be_bytes(
                msg.payload[0..4]
                    .try_into()
                    .expect("BackendKeyData pid field should be exactly 4 bytes"),
            );
            let key = i32::from_be_bytes(
                msg.payload[4..8]
                    .try_into()
                    .expect("BackendKeyData key field should be exactly 4 bytes"),
            );
            fabricated = Some((pid, key));
        }
        if msg.tag == common::tag::READY_FOR_QUERY {
            break;
        }
    }
    fabricated.expect("elef never sent BackendKeyData during startup")
}

/// Encodes a simple-query-protocol `Query` message (tag `Q`).
fn encode_simple_query(sql: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(sql.as_bytes());
    body.push(0);
    let len = i32::try_from(body.len() + 4).expect("query text too large");

    let mut msg = Vec::with_capacity(body.len() + 5);
    msg.push(b'Q');
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(&body);
    msg
}

/// Reads messages off `raw` until an `ErrorResponse` carrying SQLSTATE
/// `57014` (`query_canceled`) is observed, bounded by a generous per-read
/// timeout so a cancel that never arrives fails the test instead of hanging
/// the suite.
async fn assert_query_canceled_on_raw_conn(raw: &mut RawConn) {
    for _ in 0..20 {
        let msg = raw
            .read_message_timeout(Duration::from_secs(10))
            .await
            .expect("no response on A's connection after the cancel was forwarded");
        if msg.tag == common::tag::ERROR_RESPONSE {
            let text = String::from_utf8_lossy(&msg.payload);
            if text.contains("57014") {
                return;
            }
        }
    }
    panic!("never observed a 57014 (query_canceled) ErrorResponse after forwarding the cancel");
}
