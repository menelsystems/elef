//! End-to-end transaction/statement-mode tests: `tokio-postgres` through
//! elef against a real testcontainers postgres. See `docs/DESIGN.md` §
//! Pool modes and the milestone-4 exit criterion.

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use common::{PgContainer, init_tracing};
use elef_core::config::Config;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_postgres::types::Type;

/// Builds the base `ELEF_*` env map every test starts from: `pool_size=1`
/// so every test in this file proves connection *sharing* (not just
/// pooling), pointed at a trust-auth `pg` container.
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

/// Creates a plain (non-temp — it must survive across pooled backend
/// hand-offs the same way any real application table would) table directly
/// against the container, bypassing elef, for tests that need one.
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

/// Runs `rounds` transaction cycles as `who` against `addr`, alternating an
/// explicit `BEGIN`/`INSERT`/`COMMIT` (simple query protocol) with a plain
/// autocommit `INSERT` (extended protocol, unnamed statement). Shared by
/// [`concurrent_clients_share_one_backend_across_transactions`].
async fn insert_rounds(addr: SocketAddr, who: &'static str, rounds: u32) {
    let client = connect_through_elef(addr, &[]).await;
    for i in 0..rounds {
        if i % 2 == 0 {
            client.simple_query("BEGIN").await.expect("BEGIN failed");
            client
                .simple_query(&format!("INSERT INTO txn_progress(who) VALUES ('{who}')"))
                .await
                .expect("INSERT failed");
            client.simple_query("COMMIT").await.expect("COMMIT failed");
        } else {
            client
                .execute_typed(
                    "INSERT INTO txn_progress(who) VALUES ($1)",
                    &[(&who, Type::TEXT)],
                )
                .await
                .expect("autocommit INSERT failed");
        }
    }
}

/// The headline transaction-mode feature: with `pool_size=1`, two clients
/// connected *concurrently* still both make progress — each transaction
/// cycle checks the one backend out, runs, and releases it back to the
/// pool, rather than one client monopolizing the backend until it
/// disconnects (which is what session mode would do, and which would
/// deadlock two concurrent clients against `pool_size=1`).
#[tokio::test]
async fn concurrent_clients_share_one_backend_across_transactions() {
    const ROUNDS: u32 = 5;

    init_tracing();
    let pg = PgContainer::start_trust().await;
    create_test_table(&pg, "txn_progress").await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let (a, b) = tokio::join!(
        insert_rounds(addr, "client_a", ROUNDS),
        insert_rounds(addr, "client_b", ROUNDS),
    );
    let ((), ()) = (a, b);

    let verify_client = connect_through_elef(addr, &[]).await;
    for who in ["client_a", "client_b"] {
        let row = verify_client
            .query_typed_one(
                "SELECT count(*) FROM txn_progress WHERE who = $1",
                &[(&who, Type::TEXT)],
            )
            .await
            .unwrap();
        let count: i64 = row.get(0);
        assert_eq!(
            count,
            i64::from(ROUNDS),
            "{who} should have completed all {ROUNDS} transaction cycles"
        );
    }

    let _ignored = shutdown_tx.send(true);
}

/// Runs a transaction, reads `pg_backend_pid()` inside it, and commits.
/// Shared by [`transactions_from_both_clients_share_the_same_backend_pid`].
async fn backend_pid_in_txn(addr: SocketAddr) -> i32 {
    let client = connect_through_elef(addr, &[]).await;
    client.simple_query("BEGIN").await.expect("BEGIN failed");
    let row = client
        .query_typed_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("SELECT pg_backend_pid() failed");
    let pid: i32 = row.get(0);
    client.simple_query("COMMIT").await.expect("COMMIT failed");
    pid
}

/// Both clients' transactions land on the same backend `pg_backend_pid()` —
/// `pool_size=1` means there is only ever one physical server connection to
/// hand out.
#[tokio::test]
async fn transactions_from_both_clients_share_the_same_backend_pid() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let pid_a = backend_pid_in_txn(addr).await;
    let pid_b = backend_pid_in_txn(addr).await;
    assert_eq!(
        pid_a, pid_b,
        "both clients' transactions should have run against the same pooled backend"
    );

    let _ignored = shutdown_tx.send(true);
}

/// Repeatedly checks that `SHOW application_name` reflects `name` — the
/// value this client set via its own startup parameter — despite the
/// backend being shared with another client setting a different value.
/// Shared by [`guc_replay_keeps_each_clients_application_name_isolated`].
async fn assert_own_application_name(addr: SocketAddr, name: &'static str, rounds: u32) {
    let client = connect_through_elef(addr, &[("application_name", name)]).await;
    for _ in 0..rounds {
        let row = client
            .query_typed_one("SHOW application_name", &[])
            .await
            .expect("SHOW application_name failed");
        let observed: String = row.get(0);
        assert_eq!(
            observed, name,
            "client should see its own application_name despite sharing the backend"
        );
    }
}

/// GUC replay: two clients each set a different `application_name` via
/// their startup parameters. Interleaved queries against the shared backend
/// each see their *own* value, proving elef replays the right GUC diff at
/// every checkout rather than leaking whichever client set it last.
#[tokio::test]
async fn guc_replay_keeps_each_clients_application_name_isolated() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    let (a, b) = tokio::join!(
        assert_own_application_name(addr, "client_a", 10),
        assert_own_application_name(addr, "client_b", 10),
    );
    let ((), ()) = (a, b);

    let _ignored = shutdown_tx.send(true);
}

/// Regression: a GUC one client `SET` mid-link must not leak into a
/// *different* client that never expressed an opinion on it. Client A sets
/// `datestyle` to a non-default value via a plain autocommit `SET`; client B
/// (whose desired-GUC map has no `datestyle` entry at all) must see the
/// server's own pristine default, not client A's leftover value —
/// `pool_size=1` means B necessarily reuses the exact backend A polluted.
#[tokio::test]
async fn guc_replay_resets_untouched_gucs_between_clients() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    // Establishes the one physical backend and captures its pristine default.
    let baseline_client = connect_through_elef(addr, &[]).await;
    let baseline_row = baseline_client
        .query_typed_one("SHOW datestyle", &[])
        .await
        .unwrap();
    let baseline: String = baseline_row.get(0);

    let client_a = connect_through_elef(addr, &[]).await;
    client_a
        .simple_query("SET datestyle = 'German, DMY'")
        .await
        .expect("SET datestyle failed");
    let polluted_row = client_a
        .query_typed_one("SHOW datestyle", &[])
        .await
        .unwrap();
    let polluted: String = polluted_row.get(0);
    assert_ne!(
        polluted, baseline,
        "test setup: SET should have actually changed datestyle on the shared backend"
    );
    drop(client_a);

    let client_b = connect_through_elef(addr, &[]).await;
    let observed_row = client_b
        .query_typed_one("SHOW datestyle", &[])
        .await
        .unwrap();
    let observed: String = observed_row.get(0);
    assert_eq!(
        observed, baseline,
        "client B never touched datestyle and should see the server's pristine default, \
         not client A's leftover SET"
    );

    let _ignored = shutdown_tx.send(true);
}

/// A client that vanishes mid-transaction (BEGIN + INSERT, then the socket
/// drops without COMMIT) poisons the backend connection with an open
/// transaction; elef must roll it back before handing it to the next
/// client, or the abandoned INSERT would leak into client B's view.
#[tokio::test]
async fn mid_transaction_client_disconnect_is_rolled_back() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    create_test_table(&pg, "txn_abandon").await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;

    {
        let (client_a, connection_a) =
            tokio_postgres::connect(&conn_string(addr, &[]), tokio_postgres::NoTls)
                .await
                .expect("client A connect failed");
        let conn_task_a = tokio::spawn(async move {
            let _ignored = connection_a.await;
        });
        client_a.simple_query("BEGIN").await.expect("BEGIN failed");
        client_a
            .simple_query("INSERT INTO txn_abandon(who) VALUES ('phantom')")
            .await
            .expect("INSERT failed");
        // Vanish without COMMIT: drop the client and its connection-driver task.
        drop(client_a);
        conn_task_a.abort();
    }

    // Give elef's session task a moment to notice the client socket closed and roll
    // the abandoned transaction back.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let client_b = connect_through_elef(addr, &[]).await;
    let row = client_b
        .query_typed_one(
            "SELECT count(*) FROM txn_abandon WHERE who = 'phantom'",
            &[],
        )
        .await
        .unwrap();
    let count: i64 = row.get(0);
    assert_eq!(
        count, 0,
        "the abandoned mid-transaction INSERT should have been rolled back, not left visible"
    );

    let _ignored = shutdown_tx.send(true);
}

/// Statement mode: a single autocommit statement works normally, but an
/// explicit `BEGIN` (an attempt to hold a transaction open across more than
/// one statement) gets a clean `0A000` error — and the connection recovers
/// cleanly afterward rather than getting stuck.
#[tokio::test]
async fn statement_mode_rejects_explicit_transactions() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "statement")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let client = connect_through_elef(addr, &[]).await;

    let row = client.query_typed_one("SELECT 1::int4", &[]).await.unwrap();
    let value: i32 = row.get(0);
    assert_eq!(value, 1, "a plain autocommit statement should work");

    let err = client
        .simple_query("BEGIN")
        .await
        .expect_err("explicit BEGIN should be rejected in statement pooling mode");
    let db_err = err
        .as_db_error()
        .expect("expected a database error, not a connection failure");
    assert_eq!(db_err.code().code(), "0A000");

    // The connection must still be usable afterward — elef rolled the server back to
    // Idle rather than leaving it (or the client link) wedged.
    let row = client.query_typed_one("SELECT 2::int4", &[]).await.unwrap();
    let value: i32 = row.get(0);
    assert_eq!(
        value, 2,
        "the connection should recover after the rejection"
    );

    let _ignored = shutdown_tx.send(true);
}

/// A named `Parse` (what `Client::prepare` sends) is fully supported in
/// transaction pooling mode once `ELEF_MAX_PREPARED_STATEMENTS > 0` (the
/// default `200`) — the real protocol-level implementation lands in
/// milestone 7, see `docs/DESIGN.md` § Prepared statements and
/// `crates/elef/tests/e2e_prepared.rs` for the fuller test matrix (reuse
/// across cycles, sharing, eviction, `DISCARD ALL`, ...). This test just
/// checks the basic happy path both here (alongside the rest of
/// transaction-mode's e2e coverage) and via [`named_prepare_rejected_when_disabled`]
/// for the `max=0` escape hatch. Note `Client::query` itself is *not* a
/// counterexample to "named `Parse`" here: `tokio-postgres` 0.7's `&str`
/// `ToStatement` impl always routes through `prepare()`, i.e. a named
/// `Parse`, exactly like `.prepare()` itself — the unnamed path is only
/// reachable via the `*_typed` methods or the simple query protocol.
#[tokio::test]
async fn named_prepare_succeeds_when_enabled() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&base_config_map(&pg, "transaction")).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let client = connect_through_elef(addr, &[]).await;

    let stmt = client
        .prepare("SELECT 1::int4")
        .await
        .expect("a named Parse should succeed with prepared statements enabled");
    let row = client
        .query_one(&stmt, &[])
        .await
        .expect("querying via the prepared statement should succeed");
    let value: i32 = row.get(0);
    assert_eq!(value, 1);

    let rows = client
        .query_typed("SELECT 1::int4", &[])
        .await
        .expect("query_typed() (unnamed statement) should still work");
    let value: i32 = rows[0].get(0);
    assert_eq!(value, 1);

    let _ignored = shutdown_tx.send(true);
}

/// `ELEF_MAX_PREPARED_STATEMENTS=0` disables prepared-statement support
/// entirely: a named `Parse` gets a clean `0A000` rejection (elef's old,
/// pre-milestone-7 behavior), while an unnamed `Parse` (what
/// `Client::query_typed` sends, per its own doc comment: "suitable in
/// environments where prepared statements aren't supported") keeps working
/// normally.
#[tokio::test]
async fn named_prepare_rejected_when_disabled() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let mut map = base_config_map(&pg, "transaction");
    map.insert("ELEF_MAX_PREPARED_STATEMENTS".to_string(), "0".to_string());
    let config = Config::from_env_map(&map).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let client = connect_through_elef(addr, &[]).await;

    let err = client
        .prepare("SELECT 1")
        .await
        .expect_err("a named Parse should be rejected when prepared statements are disabled");
    let db_err = err
        .as_db_error()
        .expect("expected a database error, not a connection failure");
    assert_eq!(db_err.code().code(), "0A000");

    let rows = client
        .query_typed("SELECT 1::int4", &[])
        .await
        .expect("query_typed() (unnamed statement) should still work");
    let value: i32 = rows[0].get(0);
    assert_eq!(value, 1);

    let _ignored = shutdown_tx.send(true);
}
