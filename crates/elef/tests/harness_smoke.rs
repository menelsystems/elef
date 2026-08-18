//! Proves the test harness (`tests/common`) actually works against a real postgres,
//! before anything in `elef` itself is runnable. See `docs/DESIGN.md` § Testing.

mod common;

use std::time::Duration;

use common::{Message, PgContainer, RawConn, auth_code, init_tracing, tag};

/// tokio-postgres round trip through the harness container: connect, `SELECT 1`.
#[tokio::test]
async fn tokio_postgres_select_1_round_trip() {
    init_tracing();
    let pg = PgContainer::start().await;

    let (client, connection) =
        tokio_postgres::connect(&pg.connection_string(), tokio_postgres::NoTls)
            .await
            .expect("tokio-postgres connect failed");

    tokio::spawn(async move {
        if let Err(e) = connection.await {
            eprintln!("connection task error: {e}");
        }
    });

    let row = client
        .query_one("SELECT 1", &[])
        .await
        .expect("SELECT 1 failed");
    let value: i32 = row.get(0);
    assert_eq!(value, 1);
}

/// Manual startup handshake over a raw TCP socket against a trust-auth container:
/// `StartupMessage` -> `AuthenticationOk` -> `ParameterStatus`* -> `BackendKeyData` ->
/// `ReadyForQuery`, exactly, with no password exchange.
#[tokio::test]
async fn raw_conn_manual_startup_handshake_trust() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let mut conn = RawConn::connect(&pg.addr())
        .await
        .expect("raw connect failed");

    let startup = RawConn::startup_message(&[
        ("user", common::PG_USER),
        ("database", common::PG_DB),
        ("client_encoding", "UTF8"),
    ]);
    conn.send_bytes(&startup)
        .await
        .expect("send startup failed");

    // AuthenticationOk
    let msg = read_msg(&mut conn).await;
    assert_eq!(
        msg.tag,
        tag::AUTHENTICATION,
        "expected Authentication message"
    );
    assert_eq!(
        i32::from_be_bytes(msg.payload[0..4].try_into().unwrap()),
        auth_code::OK,
        "expected AuthenticationOk under trust auth"
    );

    // Zero or more ParameterStatus messages.
    let mut msg = read_msg(&mut conn).await;
    let mut saw_parameter_status = false;
    while msg.tag == tag::PARAMETER_STATUS {
        saw_parameter_status = true;
        msg = read_msg(&mut conn).await;
    }
    assert!(
        saw_parameter_status,
        "expected at least one ParameterStatus"
    );

    // BackendKeyData
    assert_eq!(msg.tag, tag::BACKEND_KEY_DATA, "expected BackendKeyData");
    assert_eq!(
        msg.payload.len(),
        8,
        "BackendKeyData should carry pid+key (2 i32s)"
    );

    // ReadyForQuery
    let msg = read_msg(&mut conn).await;
    assert_eq!(msg.tag, tag::READY_FOR_QUERY, "expected ReadyForQuery");
    assert_eq!(msg.payload, vec![b'I'], "expected idle txn status");
}

/// A startup packet whose declared length doesn't match reality should not hang the
/// server: postgres either closes the connection or sends an `ErrorResponse`, bounded
/// by a timeout either way.
#[tokio::test]
async fn raw_conn_malformed_startup_length_does_not_hang() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let mut conn = RawConn::connect(&pg.addr())
        .await
        .expect("raw connect failed");

    // Claim a huge body (1 GiB) but send almost nothing after the header — a
    // startup packet with a length that wildly overstates the bytes actually sent.
    let mut malformed = Vec::new();
    malformed.extend_from_slice(&(1_i32 << 30).to_be_bytes());
    malformed.extend_from_slice(&0x0003_0000i32.to_be_bytes());
    malformed.extend_from_slice(b"user\0postgres\0");
    conn.send_bytes(&malformed)
        .await
        .expect("send malformed startup failed");

    // The server must not silently swallow this without ever responding or closing;
    // give it a generous but bounded window either way.
    let outcome = tokio::time::timeout(Duration::from_secs(10), async {
        // Either the socket closes (read returns Ok with 0 bytes / Err), or we get
        // bytes back (e.g. an ErrorResponse) before it closes.
        conn.read_until_closed(Duration::from_secs(9)).await
    })
    .await;

    match outcome {
        Ok(Ok(bytes)) => {
            // Connection closed (possibly after emitting bytes first, e.g. an
            // ErrorResponse) — this is the expected "did not hang" outcome.
            if !bytes.is_empty() && bytes[0] == tag::ERROR_RESPONSE {
                // Bonus: server told us why before closing.
            }
        }
        Ok(Err(e)) => {
            // A reset/broken-pipe style error while draining to EOF also counts as
            // "closed, did not hang".
            eprintln!("connection closed with io error (acceptable): {e}");
        }
        // The timeout variant is deliberately the panicking arm: elapsing means the
        // server hung, which is exactly what this test exists to rule out.
        Err(elapsed) => {
            panic!("server neither closed the connection nor responded within 10s: {elapsed}")
        }
    }
}

async fn read_msg(conn: &mut RawConn) -> Message {
    conn.read_message_timeout(Duration::from_secs(10))
        .await
        .expect("read_message timed out or failed")
}
