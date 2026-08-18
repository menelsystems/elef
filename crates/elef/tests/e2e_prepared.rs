//! End-to-end tests for protocol-level prepared statements in
//! transaction/statement pool modes (pgbouncer 1.21+ semantics). See
//! `docs/DESIGN.md` § Prepared statements and `crates/elef-core/src/prepared.rs`
//! for the design this exercises: a global content-keyed statement cache, a
//! per-client name→statement namespace, and a per-server-connection set of
//! which statements that particular backend has actually been `Parse`d for.
//!
//! `pool_size=1` throughout (like `e2e_txn.rs`) so that every test proves
//! real connection *sharing*, not just pooling — a statement prepared on one
//! transaction cycle must transparently work again on a *different* cycle
//! against the same (only) backend, and (for the concurrency tests) two
//! clients genuinely interleave on it.

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;

use common::{Message, PgContainer, RawConn, init_tracing};
use elef_core::config::Config;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Same shape as `e2e_txn.rs`'s helper of the same name (each `tests/*.rs`
/// file is its own compiled test binary, so this can't just be imported):
/// `pool_size=1`, trust auth, transaction mode by default.
fn base_config_map(pg: &PgContainer, mode: &str) -> HashMap<String, String> {
    HashMap::from([
        ("ELEF_SERVER_HOST".to_string(), pg.host().to_string()),
        ("ELEF_SERVER_PORT".to_string(), pg.port().to_string()),
        ("ELEF_SERVER_DBNAME".to_string(), common::PG_DB.to_string()),
        ("ELEF_SERVER_USER".to_string(), common::PG_USER.to_string()),
        ("ELEF_POOL_MODE".to_string(), mode.to_string()),
        ("ELEF_POOL_SIZE".to_string(), "1".to_string()),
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

fn conn_string(addr: SocketAddr) -> String {
    format!(
        "host={} port={} user={} dbname={}",
        addr.ip(),
        addr.port(),
        common::PG_USER,
        common::PG_DB,
    )
}

async fn connect_through_elef(addr: SocketAddr) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(&conn_string(addr), tokio_postgres::NoTls)
        .await
        .expect("connect through elef failed");
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::warn!(error = %e, "connection task error");
        }
    });
    client
}

// ---------------------------------------------------------------------------
// (a) prepare once, reuse across many transaction cycles, one backend
// throughout (pool_size=1 already guarantees the "one backend" part; this
// proves the statement itself survives being unlinked and re-linked).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prepared_statement_reused_across_many_transaction_cycles() {
    const ROUNDS: u32 = 6;

    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let client = connect_through_elef(addr).await;

    let stmt = client
        .prepare("SELECT pg_backend_pid()")
        .await
        .expect("prepare should succeed");

    let mut pids = Vec::new();
    for i in 0..ROUNDS {
        let row = client.query_one(&stmt, &[]).await.unwrap_or_else(|e| {
            panic!("query via prepared statement should succeed on cycle {i}: {e}")
        });
        pids.push(row.get::<_, i32>(0));
    }
    assert!(
        pids.iter().all(|&pid| pid == pids[0]),
        "pool_size=1 means every cycle should hit the same backend: {pids:?}"
    );

    let _ignored = shutdown_tx.send(true);
}

// ---------------------------------------------------------------------------
// (b) two concurrent clients preparing the SAME query text both work,
// interleaved — proving the shared global cache entry doesn't confuse two
// independent per-client namings of it.
// ---------------------------------------------------------------------------

async fn prepare_and_query_rounds(addr: SocketAddr, rounds: u32) {
    let client = connect_through_elef(addr).await;
    let stmt = client
        .prepare("SELECT 1::int4")
        .await
        .expect("prepare should succeed");
    for i in 0..rounds {
        let row = client
            .query_one(&stmt, &[])
            .await
            .unwrap_or_else(|e| panic!("query should succeed on round {i}: {e}"));
        assert_eq!(row.get::<_, i32>(0), 1);
    }
}

#[tokio::test]
async fn concurrent_clients_share_global_entry_for_identical_query() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let (a, b) = tokio::join!(
        prepare_and_query_rounds(addr, 6),
        prepare_and_query_rounds(addr, 6),
    );
    let ((), ()) = (a, b);

    let _ignored = shutdown_tx.send(true);
}

// ---------------------------------------------------------------------------
// (c) two clients preparing DIFFERENT queries, interleaved — each must only
// ever see its own statement's results, never the other client's.
// ---------------------------------------------------------------------------

async fn prepare_and_expect(addr: SocketAddr, query: &'static str, expected: i32, rounds: u32) {
    let client = connect_through_elef(addr).await;
    let stmt = client.prepare(query).await.expect("prepare should succeed");
    for i in 0..rounds {
        let row = client
            .query_one(&stmt, &[])
            .await
            .unwrap_or_else(|e| panic!("query should succeed on round {i}: {e}"));
        assert_eq!(
            row.get::<_, i32>(0),
            expected,
            "a client should only ever see its own prepared statement's results"
        );
    }
}

#[tokio::test]
async fn concurrent_clients_with_different_prepared_queries_dont_cross_wire() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let (a, b) = tokio::join!(
        prepare_and_expect(addr, "SELECT 11::int4", 11, 8),
        prepare_and_expect(addr, "SELECT 22::int4", 22, 8),
    );
    let ((), ()) = (a, b);

    let _ignored = shutdown_tx.send(true);
}

// ---------------------------------------------------------------------------
// (d) protocol-level Close(statement) then re-Parse under the same name with
// a different query works; using the old name without re-Parsing after Close
// fails with 26000. Driven at the raw protocol level (rather than through
// tokio-postgres, which manages Close itself asynchronously on Drop and
// wouldn't give deterministic control over this sequence).
// ---------------------------------------------------------------------------

async fn raw_login(addr: SocketAddr) -> RawConn {
    let mut conn = RawConn::connect(&addr.to_string())
        .await
        .expect("raw connect failed");
    let startup =
        RawConn::startup_message(&[("user", common::PG_USER), ("database", common::PG_DB)]);
    conn.send_bytes(&startup)
        .await
        .expect("send startup message failed");
    loop {
        let msg = conn
            .read_message()
            .await
            .expect("read startup response failed");
        if msg.tag == b'Z' {
            break;
        }
    }
    conn
}

/// Reads messages until (and including) the next `ReadyForQuery`.
async fn read_until_ready(conn: &mut RawConn) -> Vec<Message> {
    let mut msgs = Vec::new();
    loop {
        let msg = conn
            .read_message()
            .await
            .expect("read failed while draining to ReadyForQuery");
        let is_ready = msg.tag == b'Z';
        msgs.push(msg);
        if is_ready {
            break;
        }
    }
    msgs
}

/// The SQLSTATE code (field `C`) of the first `ErrorResponse` in `msgs`, if
/// any. Parsed by hand rather than via `elef-proto` (not a dependency of
/// this test binary): the field format is `(u8 code, cstring value)*`
/// terminated by a single `0x00` byte.
fn error_code(msgs: &[Message]) -> Option<String> {
    msgs.iter().find(|m| m.tag == b'E').map(|m| {
        let payload = &m.payload;
        let mut i = 0;
        while i < payload.len() && payload[i] != 0 {
            let field_code = payload[i];
            i += 1;
            let start = i;
            while i < payload.len() && payload[i] != 0 {
                i += 1;
            }
            let value = String::from_utf8_lossy(&payload[start..i]).into_owned();
            i += 1; // skip the value's NUL terminator
            if field_code == b'C' {
                return value;
            }
        }
        panic!("ErrorResponse had no SQLSTATE (C) field: {m:?}");
    })
}

/// Builds one tagged, length-prefixed message: `Byte1(tag)` +
/// `Int32(length)` (including itself) + `payload`.
fn message(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(payload.len() + 5);
    msg.push(tag);
    let len = i32::try_from(payload.len() + 4).expect("message too large for this test");
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(payload);
    msg
}

fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

fn sync_message() -> Vec<u8> {
    message(b'S', &[])
}

/// `Parse` (tag `P`) with zero parameter types — every query in this file
/// is parameterless.
fn parse_message(name: &str, query: &str) -> Vec<u8> {
    let mut payload = cstr(name);
    payload.extend_from_slice(&cstr(query));
    payload.extend_from_slice(&0i16.to_be_bytes()); // 0 parameter type OIDs
    message(b'P', &payload)
}

/// `Parse` (tag `P`) declaring one parameter type OID — used to construct a
/// statement where an under-supplied `Bind` (see [`bind_message`], which
/// always sends zero parameters) deterministically errors server-side.
fn parse_message_with_one_param(name: &str, query: &str, param_oid: i32) -> Vec<u8> {
    let mut payload = cstr(name);
    payload.extend_from_slice(&cstr(query));
    payload.extend_from_slice(&1i16.to_be_bytes()); // 1 parameter type OID
    payload.extend_from_slice(&param_oid.to_be_bytes());
    message(b'P', &payload)
}

/// `Bind` (tag `B`) targeting the unnamed portal, zero parameters, default
/// (text) format codes throughout — enough for the parameterless `SELECT`s
/// these tests use.
fn bind_message(statement: &str) -> Vec<u8> {
    let mut payload = cstr(""); // unnamed portal
    payload.extend_from_slice(&cstr(statement));
    payload.extend_from_slice(&0i16.to_be_bytes()); // 0 parameter format codes
    payload.extend_from_slice(&0i16.to_be_bytes()); // 0 parameters
    payload.extend_from_slice(&0i16.to_be_bytes()); // 0 result format codes
    message(b'B', &payload)
}

fn execute_message() -> Vec<u8> {
    let mut payload = cstr(""); // unnamed portal
    payload.extend_from_slice(&0i32.to_be_bytes()); // no row limit
    message(b'E', &payload)
}

fn close_statement_message(name: &str) -> Vec<u8> {
    let mut payload = vec![b'S']; // ObjectKind::Statement
    payload.extend_from_slice(&cstr(name));
    message(b'C', &payload)
}

fn describe_statement_message(name: &str) -> Vec<u8> {
    let mut payload = vec![b'S']; // ObjectKind::Statement
    payload.extend_from_slice(&cstr(name));
    message(b'D', &payload)
}

#[tokio::test]
async fn close_statement_then_reprepare_same_name() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let mut conn = raw_login(addr).await;

    // Parse "s1" -> SELECT 1, use it once.
    conn.send_bytes(&parse_message("s1", "SELECT 1::int4"))
        .await
        .unwrap();
    conn.send_bytes(&sync_message()).await.unwrap();
    let msgs = read_until_ready(&mut conn).await;
    assert!(
        error_code(&msgs).is_none(),
        "Parse should succeed: {msgs:?}"
    );

    conn.send_bytes(&bind_message("s1")).await.unwrap();
    conn.send_bytes(&execute_message()).await.unwrap();
    conn.send_bytes(&sync_message()).await.unwrap();
    let msgs = read_until_ready(&mut conn).await;
    assert!(
        error_code(&msgs).is_none(),
        "Bind+Execute should succeed: {msgs:?}"
    );

    // Close "s1".
    conn.send_bytes(&close_statement_message("s1"))
        .await
        .unwrap();
    conn.send_bytes(&sync_message()).await.unwrap();
    let msgs = read_until_ready(&mut conn).await;
    assert!(
        msgs.iter().any(|m| m.tag == b'3'),
        "Close should get a CloseComplete: {msgs:?}"
    );

    // Using "s1" after Close, without re-Parsing, should fail 26000.
    conn.send_bytes(&bind_message("s1")).await.unwrap();
    conn.send_bytes(&sync_message()).await.unwrap();
    let msgs = read_until_ready(&mut conn).await;
    assert_eq!(
        error_code(&msgs).as_deref(),
        Some("26000"),
        "Bind against a closed statement should fail with invalid_sql_statement_name: {msgs:?}"
    );

    // Re-Parse "s1" under a NEW query -- should work as a fresh statement.
    conn.send_bytes(&parse_message("s1", "SELECT 2::int4"))
        .await
        .unwrap();
    conn.send_bytes(&sync_message()).await.unwrap();
    let msgs = read_until_ready(&mut conn).await;
    assert!(
        error_code(&msgs).is_none(),
        "re-Parse under the same name with a new query should succeed: {msgs:?}"
    );

    conn.send_bytes(&bind_message("s1")).await.unwrap();
    conn.send_bytes(&execute_message()).await.unwrap();
    conn.send_bytes(&sync_message()).await.unwrap();
    let msgs = read_until_ready(&mut conn).await;
    assert!(
        error_code(&msgs).is_none(),
        "using the re-prepared statement should succeed: {msgs:?}"
    );

    let _ignored = shutdown_tx.send(true);
}

/// Regression test for the "post-error injection in an aborted cycle" bug:
/// once the server has sent an `ErrorResponse`, it silently discards every
/// subsequent extended-protocol message up to the client's `Sync`. elef's
/// client-read and server-read loops are independent, so a client that
/// pipelines MORE work into the same (already-failing) cycle before it has
/// seen the error must not cause elef to do prepared-statement bookkeeping
/// for traffic the server will never acknowledge.
///
/// Sequence: `Parse s1` (needs 1 param) and `Parse s2` (needs none) are
/// both prepared client-side but neither has touched the server yet. A
/// `Bind s1` supplying zero parameters is sent — this is forwarded, and
/// because `s1` isn't yet known to the server, elef injects a real `Parse`
/// for it first. That injected `Parse` succeeds, but the `Bind` itself
/// fails server-side (wrong parameter count), producing exactly one
/// `ErrorResponse`. We give elef time to observe and process that
/// `ErrorResponse` (setting `cycle_aborted`) before sending a second batch:
/// `Bind s2` + `Sync`. `s2` has never touched the server either, so if elef
/// wrongly ran normal bookkeeping here it would inject a `Parse` for `s2`
/// and mark it as parsed locally -- even though the server is going to
/// silently discard that injected `Parse` along with everything else until
/// `Sync`. With the fix, elef drops the aborted-cycle `Bind s2` outright:
/// no injection, no local mark, no reply. We then assert the whole
/// exchange produced exactly one `ErrorResponse` and a clean final
/// `ReadyForQuery` (proving no `debug_assert` tripped), and finally run a
/// FRESH cycle that binds and executes `s2` for real -- if the buggy
/// pre-fix behavior had wrongly marked `s2` as already parsed on the
/// server, this would fail with a spurious `26000`/`34000`-style server
/// error instead of succeeding.
#[tokio::test]
async fn bind_pipelined_after_server_error_does_not_poison_server_state() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let mut conn = raw_login(addr).await;

    // Prepare both statements client-side; neither has been Bound yet, so
    // neither has touched the server's prepared-statement set.
    conn.send_bytes(&parse_message_with_one_param(
        "s1",
        "SELECT $1::int4",
        23, // OID of int4
    ))
    .await
    .unwrap();
    conn.send_bytes(&sync_message()).await.unwrap();
    let msgs = read_until_ready(&mut conn).await;
    assert!(
        error_code(&msgs).is_none(),
        "Parse s1 should succeed: {msgs:?}"
    );

    conn.send_bytes(&parse_message("s2", "SELECT 2::int4"))
        .await
        .unwrap();
    conn.send_bytes(&sync_message()).await.unwrap();
    let msgs = read_until_ready(&mut conn).await;
    assert!(
        error_code(&msgs).is_none(),
        "Parse s2 should succeed: {msgs:?}"
    );

    // Bind s1 with zero parameters (it needs one) -- forces elef to inject
    // a real Parse for s1 on the server, then forwards a Bind that the
    // server will reject. No Sync yet.
    conn.send_bytes(&bind_message("s1")).await.unwrap();

    // Give elef's server-read loop time to receive and process the
    // server's ErrorResponse (setting `cycle_aborted`) before we send the
    // next batch -- this is what makes the race deterministic instead of
    // flaky.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    // Pipeline more work into the same, now-aborted cycle: a Bind against
    // s2 (never touched the server) followed by the Sync that ends the
    // cycle.
    conn.send_bytes(&bind_message("s2")).await.unwrap();
    conn.send_bytes(&sync_message()).await.unwrap();

    let msgs = read_until_ready(&mut conn).await;
    let error_count = msgs.iter().filter(|m| m.tag == b'E').count();
    assert_eq!(
        error_count, 1,
        "exactly one ErrorResponse for the whole aborted cycle: {msgs:?}"
    );
    assert!(
        msgs.last().is_some_and(|m| m.tag == b'Z'),
        "cycle must end with a clean ReadyForQuery, no hang/crash: {msgs:?}"
    );

    // A fresh cycle using s2 for real must still work -- proving elef never
    // wrongly marked s2 as parsed on the server during the aborted cycle.
    conn.send_bytes(&bind_message("s2")).await.unwrap();
    conn.send_bytes(&execute_message()).await.unwrap();
    conn.send_bytes(&sync_message()).await.unwrap();
    let msgs = read_until_ready(&mut conn).await;
    assert!(
        error_code(&msgs).is_none(),
        "s2 must still work correctly in a later cycle: {msgs:?}"
    );

    let _ignored = shutdown_tx.send(true);
}

/// `Describe(Statement)` against an unknown name also gets `26000`, exactly
/// like `Bind` — both are resolved through the same client namespace lookup
/// (`docs/DESIGN.md` § Prepared statements).
#[tokio::test]
async fn describe_unknown_statement_fails_cleanly() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let mut conn = raw_login(addr).await;

    conn.send_bytes(&describe_statement_message("never_prepared"))
        .await
        .unwrap();
    conn.send_bytes(&sync_message()).await.unwrap();
    let msgs = read_until_ready(&mut conn).await;
    assert_eq!(
        error_code(&msgs).as_deref(),
        Some("26000"),
        "Describe against an unknown statement should fail: {msgs:?}"
    );

    let _ignored = shutdown_tx.send(true);
}

// ---------------------------------------------------------------------------
// (e) eviction: capacity 2, three prepared statements, all three remain
// usable one after another -- proving the server-side LRU transparently
// re-Parses on next use rather than breaking.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn eviction_transparently_reparses_on_reuse() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let mut map = base_config_map(&pg, "transaction");
    map.insert("ELEF_MAX_PREPARED_STATEMENTS".to_string(), "2".to_string());
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let client = connect_through_elef(addr).await;

    let s1 = client.prepare("SELECT 1::int4").await.expect("prepare s1");
    let s2 = client.prepare("SELECT 2::int4").await.expect("prepare s2");
    let s3 = client.prepare("SELECT 3::int4").await.expect("prepare s3");

    // Server-side capacity 2: preparing s3 evicts s1 from the *server's* set
    // (not from the client's own namespace). Using each in turn -- including
    // s1 again after it was evicted -- must still work every time.
    for (name, stmt, expected) in [
        ("s1", &s1, 1),
        ("s2", &s2, 2),
        ("s3", &s3, 3),
        ("s1", &s1, 1),
        ("s3", &s3, 3),
        ("s2", &s2, 2),
    ] {
        let row = client.query_one(stmt, &[]).await.unwrap_or_else(|e| {
            panic!("query via {name} should succeed even after server-side eviction: {e}")
        });
        assert_eq!(row.get::<_, i32>(0), expected);
    }

    let _ignored = shutdown_tx.send(true);
}

// ---------------------------------------------------------------------------
// (f) DISCARD ALL clears both the client's and the server's bookkeeping: a
// statement prepared before it fails cleanly afterward, and a fresh prepare
// works right away.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn discard_all_clears_prepared_statements() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let client = connect_through_elef(addr).await;

    let stmt = client
        .prepare("SELECT 1::int4")
        .await
        .expect("prepare should succeed");
    let row = client
        .query_one(&stmt, &[])
        .await
        .expect("initial query should succeed");
    assert_eq!(row.get::<_, i32>(0), 1);

    client
        .simple_query("DISCARD ALL")
        .await
        .expect("DISCARD ALL should succeed");

    let err = client
        .query_one(&stmt, &[])
        .await
        .expect_err("using a statement after DISCARD ALL should fail cleanly");
    let db_err = err
        .as_db_error()
        .expect("expected a database error, not a connection failure");
    assert_eq!(db_err.code().code(), "26000");

    let stmt2 = client
        .prepare("SELECT 2::int4")
        .await
        .expect("a fresh prepare after DISCARD ALL should work");
    let row2 = client
        .query_one(&stmt2, &[])
        .await
        .expect("query via the fresh prepared statement should succeed");
    assert_eq!(row2.get::<_, i32>(0), 2);

    let _ignored = shutdown_tx.send(true);
}

/// `DEALLOCATE ALL` (simple query protocol) is the other spelling of the
/// same reset — same clearing behavior as `DISCARD ALL`.
#[tokio::test]
async fn deallocate_all_clears_prepared_statements() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let client = connect_through_elef(addr).await;

    let stmt = client
        .prepare("SELECT 1::int4")
        .await
        .expect("prepare should succeed");
    client
        .query_one(&stmt, &[])
        .await
        .expect("initial query should succeed");

    client
        .simple_query("DEALLOCATE ALL")
        .await
        .expect("DEALLOCATE ALL should succeed");

    let err = client
        .query_one(&stmt, &[])
        .await
        .expect_err("using a statement after DEALLOCATE ALL should fail cleanly");
    let db_err = err
        .as_db_error()
        .expect("expected a database error, not a connection failure");
    assert_eq!(db_err.code().code(), "26000");

    let _ignored = shutdown_tx.send(true);
}

// ---------------------------------------------------------------------------
// (g) ELEF_MAX_PREPARED_STATEMENTS=0 keeps the old clean 0A000 rejection —
// see also e2e_txn.rs's named_prepare_rejected_when_disabled; kept here too
// since it's part of this file's own test matrix per the design doc.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn max_prepared_statements_zero_disables_support() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let mut map = base_config_map(&pg, "transaction");
    map.insert("ELEF_MAX_PREPARED_STATEMENTS".to_string(), "0".to_string());
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let client = connect_through_elef(addr).await;

    let err = client
        .prepare("SELECT 1")
        .await
        .expect_err("a named Parse should be rejected when prepared statements are disabled");
    let db_err = err
        .as_db_error()
        .expect("expected a database error, not a connection failure");
    assert_eq!(db_err.code().code(), "0A000");

    let _ignored = shutdown_tx.send(true);
}

// ---------------------------------------------------------------------------
// (h) a statement prepared inside an explicit BEGIN..COMMIT keeps working
// after COMMIT, in a fresh transaction cycle.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prepared_inside_explicit_transaction_survives_commit() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let client = connect_through_elef(addr).await;

    client.simple_query("BEGIN").await.expect("BEGIN failed");
    let stmt = client
        .prepare("SELECT 1::int4")
        .await
        .expect("prepare inside a transaction should succeed");
    let row = client
        .query_one(&stmt, &[])
        .await
        .expect("query inside the transaction should succeed");
    assert_eq!(row.get::<_, i32>(0), 1);
    client.simple_query("COMMIT").await.expect("COMMIT failed");

    // New transaction cycle: the client-side namespace persists across the
    // COMMIT release point, so the statement must still work here even
    // though the server connection was released back to the pool in between.
    let row2 = client
        .query_one(&stmt, &[])
        .await
        .expect("query after COMMIT (a new transaction cycle) should succeed");
    assert_eq!(row2.get::<_, i32>(0), 1);

    let _ignored = shutdown_tx.send(true);
}
