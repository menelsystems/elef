//! End-to-end tests for the admin console (milestone 6b): `docs/DESIGN.md`
//! § Admin console. Driven with `tokio_postgres`'s `simple_query` (the
//! admin console speaks simple query protocol only, same as `tokio_postgres`
//! uses for `simple_query`) against the virtual `pgbouncer` database.
//!
//! Every test uses a generous outer bound around anything that could
//! otherwise hang — a hang here is a bug, not a slow pass.

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use common::{PG_DB, PG_USER, PgContainer, init_tracing};
use elef_core::config::Config;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_postgres::SimpleQueryMessage;

/// Outer bound for anything that should complete quickly if elef is
/// behaving; hitting this in a test is a bug (a hang), not a slow pass.
const OUTER_BOUND: Duration = Duration::from_secs(10);

const ADMIN_USER: &str = "elefadmin";
const ADMIN_PASSWORD: &str = "s3cr3t-admin-pw";

/// Base `ELEF_*` env map: trust client auth, transaction mode, admin
/// console enabled with [`ADMIN_USER`]/[`ADMIN_PASSWORD`], then `extra`
/// layered on top.
fn config_map(pg: &PgContainer, extra: &[(&str, &str)]) -> HashMap<String, String> {
    let mut map = HashMap::from([
        ("ELEF_SERVER_HOST".to_string(), pg.host().to_string()),
        ("ELEF_SERVER_PORT".to_string(), pg.port().to_string()),
        ("ELEF_SERVER_DBNAME".to_string(), PG_DB.to_string()),
        ("ELEF_SERVER_USER".to_string(), PG_USER.to_string()),
        ("ELEF_POOL_MODE".to_string(), "transaction".to_string()),
        ("ELEF_ADMIN_USER".to_string(), ADMIN_USER.to_string()),
        (
            "ELEF_ADMIN_PASSWORD".to_string(),
            ADMIN_PASSWORD.to_string(),
        ),
    ]);
    for (k, v) in extra {
        map.insert((*k).to_string(), (*v).to_string());
    }
    map
}

/// Base config map with the admin console left disabled (no
/// `ELEF_ADMIN_USER`/`ELEF_ADMIN_PASSWORD`).
fn config_map_no_admin(pg: &PgContainer) -> HashMap<String, String> {
    HashMap::from([
        ("ELEF_SERVER_HOST".to_string(), pg.host().to_string()),
        ("ELEF_SERVER_PORT".to_string(), pg.port().to_string()),
        ("ELEF_SERVER_DBNAME".to_string(), PG_DB.to_string()),
        ("ELEF_SERVER_USER".to_string(), PG_USER.to_string()),
        ("ELEF_POOL_MODE".to_string(), "transaction".to_string()),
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

/// Connects to the admin console (database `pgbouncer`) with the test's
/// admin credentials, driving the connection task in the background.
async fn connect_admin(addr: SocketAddr) -> tokio_postgres::Client {
    let conn_str = conn_string(addr, ADMIN_USER, "pgbouncer", Some(ADMIN_PASSWORD));
    let (client, connection) = timeout(
        OUTER_BOUND,
        tokio_postgres::connect(&conn_str, tokio_postgres::NoTls),
    )
    .await
    .expect("admin connect timed out")
    .expect("admin connect failed");
    tokio::spawn(async move {
        let _ignored = connection.await;
    });
    client
}

/// Runs `SHOW ...`/a command via `simple_query`, bounded by
/// [`OUTER_BOUND`], and returns just the `Row` messages (dropping the
/// trailing `CommandComplete`).
async fn simple_rows(client: &tokio_postgres::Client, sql: &str) -> Vec<SimpleQueryMessage> {
    timeout(OUTER_BOUND, client.simple_query(sql))
        .await
        .expect("simple_query timed out")
        .expect("simple_query failed")
}

/// Extracts just the `Row` messages as owned `(Option<String>)` cells —
/// owned rather than borrowed so callers can drop the source
/// `Vec<SimpleQueryMessage>` (usually a temporary from [`simple_rows`])
/// without fighting the borrow checker over it.
fn row_values(messages: &[SimpleQueryMessage]) -> Vec<Vec<Option<String>>> {
    messages
        .iter()
        .filter_map(|m| match m {
            SimpleQueryMessage::Row(row) => Some(
                (0..row.len())
                    .map(|i| row.get(i).map(str::to_string))
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        })
        .collect()
}

/// `SHOW VERSION`/`SHOW POOLS`/`SHOW CLIENTS`/`SHOW CONFIG` all return
/// sane, well-shaped result sets; `SHOW CONFIG` redacts secrets and
/// reports the configured `pool_size`.
#[tokio::test]
async fn show_commands_return_sane_shapes() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config =
        Config::from_env_map(&config_map(&pg, &[("ELEF_POOL_SIZE", "7")])).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let admin = connect_admin(addr).await;

    let version_rows = row_values(&simple_rows(&admin, "SHOW VERSION").await);
    assert_eq!(version_rows.len(), 1);
    assert!(version_rows[0][0].as_deref().unwrap().starts_with("elef "));

    let pools_rows = row_values(&simple_rows(&admin, "SHOW POOLS").await);
    assert_eq!(pools_rows.len(), 1);
    assert_eq!(pools_rows[0][0].as_deref(), Some(PG_DB));

    // The admin session itself is never registered in the client directory
    // (docs/DESIGN.md § Admin console — SHOW CLIENTS lists ordinary
    // clients, not admin operators), so with no other client connected this
    // returns zero rows.
    let clients_rows = row_values(&simple_rows(&admin, "SHOW CLIENTS").await);
    assert_eq!(clients_rows.len(), 0);

    let config_rows = row_values(&simple_rows(&admin, "SHOW CONFIG").await);
    let pool_size_row = config_rows
        .iter()
        .find(|r| r[0].as_deref() == Some("pool_size"))
        .expect("pool_size row missing from SHOW CONFIG");
    assert_eq!(pool_size_row[1].as_deref(), Some("7"));
    let admin_password_row = config_rows
        .iter()
        .find(|r| r[0].as_deref() == Some("admin_password"))
        .expect("admin_password row missing from SHOW CONFIG");
    assert_eq!(admin_password_row[1].as_deref(), Some("<redacted>"));
    for row in &config_rows {
        if let Some(value) = row[1].as_deref() {
            assert!(
                !value.contains(ADMIN_PASSWORD),
                "SHOW CONFIG leaked the admin password in row {row:?}"
            );
        }
    }

    let _ignored = shutdown_tx.send(true);
}

/// A wrong admin password is a clean auth failure; a connection to the
/// virtual admin database is rejected with `28000` when the admin console
/// is left disabled (`ELEF_ADMIN_USER`/`ELEF_ADMIN_PASSWORD` both unset).
#[tokio::test]
async fn admin_auth_failure_and_disabled_gate() {
    init_tracing();
    let pg = PgContainer::start_trust().await;

    let config = Config::from_env_map(&config_map(&pg, &[])).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let bad_conn_str = conn_string(addr, ADMIN_USER, "pgbouncer", Some("wrong password"));
    let result = timeout(
        OUTER_BOUND,
        tokio_postgres::connect(&bad_conn_str, tokio_postgres::NoTls),
    )
    .await
    .expect("connect attempt timed out");
    assert!(result.is_err(), "wrong admin password should be rejected");
    let _ignored = shutdown_tx.send(true);

    let pg2 = PgContainer::start_trust().await;
    let config2 = Config::from_env_map(&config_map_no_admin(&pg2)).expect("valid config");
    let (addr2, shutdown_tx2, _handle2) = spawn_elef(config2).await;
    let disabled_conn_str = conn_string(addr2, ADMIN_USER, "pgbouncer", Some(ADMIN_PASSWORD));
    let result2 = timeout(
        OUTER_BOUND,
        tokio_postgres::connect(&disabled_conn_str, tokio_postgres::NoTls),
    )
    .await
    .expect("connect attempt timed out");
    let Err(err) = result2 else {
        panic!("admin console should be disabled when unset");
    };
    let db_err = err
        .as_db_error()
        .expect("expected a database-level ErrorResponse");
    assert_eq!(db_err.code().code(), "28000");
    let _ignored = shutdown_tx2.send(true);
}

/// `PAUSE` blocks a new client's first checkout/query; `RESUME` releases
/// it promptly.
#[tokio::test]
async fn pause_blocks_new_client_resume_releases_it() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&config_map(&pg, &[])).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let admin = connect_admin(addr).await;

    let pause_result = simple_rows(&admin, "PAUSE").await;
    assert!(!pause_result.is_empty(), "PAUSE should reply");

    // Transaction mode doesn't support prepared statements yet (milestone
    // 7, not built), so this — like every other plain client query in this
    // file — goes through `simple_query` rather than `query_one` (which
    // would send a named `Parse` and get `0A000`d).
    let client_conn_str = conn_string(addr, PG_USER, PG_DB, None);
    let query_task: JoinHandle<()> = tokio::spawn(async move {
        let (client, connection) = tokio_postgres::connect(&client_conn_str, tokio_postgres::NoTls)
            .await
            .expect("client connect failed");
        tokio::spawn(async move {
            let _ignored = connection.await;
        });
        let rows = row_values(&client.simple_query("SELECT 1").await.expect("query failed"));
        assert_eq!(rows[0][0].as_deref(), Some("1"));
    });

    // Give the paused query every chance to finish if PAUSE isn't actually
    // blocking it — this is a "did NOT complete yet" assertion, not a hang
    // check, so a short bounded wait is the right shape here.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !query_task.is_finished(),
        "PAUSEd pool should not have served the new client's query yet"
    );

    let resume_result = simple_rows(&admin, "RESUME").await;
    assert!(!resume_result.is_empty(), "RESUME should reply");

    timeout(OUTER_BOUND, query_task)
        .await
        .expect("query should complete promptly after RESUME")
        .expect("query task panicked");

    let _ignored = shutdown_tx.send(true);
}

/// `KILL_CLIENT <id>` disconnects the targeted idle transaction-mode
/// client while leaving another client unaffected.
#[tokio::test]
async fn kill_client_terminates_targeted_idle_client_only() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&config_map(&pg, &[])).expect("valid config");
    let (addr, shutdown_tx, _handle) = spawn_elef(config).await;
    let admin = connect_admin(addr).await;

    let conn_str = conn_string(addr, PG_USER, PG_DB, None);
    let (victim, victim_conn) = timeout(
        OUTER_BOUND,
        tokio_postgres::connect(&conn_str, tokio_postgres::NoTls),
    )
    .await
    .expect("victim connect timed out")
    .expect("victim connect failed");
    tokio::spawn(async move {
        let _ignored = victim_conn.await;
    });
    // Idle it once so it's a registered, unlinked session (transaction mode
    // releases the server connection at ReadyForQuery(Idle)). Simple query
    // protocol, not `query_one` — see the note in
    // `pause_blocks_new_client_resume_releases_it`.
    victim
        .simple_query("SELECT 1")
        .await
        .expect("victim's first query failed");

    // Exactly one client is registered at this point — identify the victim
    // by that, rather than trying to correlate `inet_client_port()` (which
    // would report elef's *own* outbound port to postgres, not the
    // original client's port into elef) against `SHOW CLIENTS`' `addr`
    // column.
    let solo = row_values(&simple_rows(&admin, "SHOW CLIENTS").await);
    assert_eq!(
        solo.len(),
        1,
        "expected exactly the victim registered so far"
    );
    let victim_id = solo[0][0].clone().expect("client row missing id");

    let (survivor, survivor_conn) = timeout(
        OUTER_BOUND,
        tokio_postgres::connect(&conn_str, tokio_postgres::NoTls),
    )
    .await
    .expect("survivor connect timed out")
    .expect("survivor connect failed");
    tokio::spawn(async move {
        let _ignored = survivor_conn.await;
    });
    survivor
        .simple_query("SELECT 1")
        .await
        .expect("survivor's first query failed");

    let clients = row_values(&simple_rows(&admin, "SHOW CLIENTS").await);
    assert_eq!(clients.len(), 2, "both clients should be registered");

    let kill_result = simple_rows(&admin, &format!("KILL_CLIENT {victim_id}")).await;
    assert!(!kill_result.is_empty(), "KILL_CLIENT should reply");

    // The victim's connection should be interrupted (either the next query
    // errors, or the connection is simply gone); either way this must not
    // hang.
    let victim_outcome = timeout(OUTER_BOUND, victim.simple_query("SELECT 1")).await;
    if let Ok(Ok(_)) = victim_outcome {
        panic!("killed client's query should not have succeeded");
    }

    // The survivor is unaffected.
    let survivor_rows = timeout(OUTER_BOUND, survivor.simple_query("SELECT 1"))
        .await
        .expect("survivor query timed out")
        .expect("survivor query should still succeed");
    assert_eq!(row_values(&survivor_rows)[0][0].as_deref(), Some("1"));

    let _ignored = shutdown_tx.send(true);
}

/// `SHUTDOWN` issued through the admin console triggers the same drain
/// sequence as an external signal: `serve()` returns.
#[tokio::test]
async fn shutdown_via_admin_console_drains_and_returns() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let config = Config::from_env_map(&config_map(&pg, &[])).expect("valid config");
    let (addr, _shutdown_tx, handle) = spawn_elef(config).await;
    let admin = connect_admin(addr).await;

    let shutdown_result = simple_rows(&admin, "SHUTDOWN").await;
    assert!(!shutdown_result.is_empty(), "SHUTDOWN should reply");

    timeout(OUTER_BOUND, handle)
        .await
        .expect("serve() did not return after admin SHUTDOWN")
        .expect("serve() task panicked")
        .expect("serve() returned an error");
}
