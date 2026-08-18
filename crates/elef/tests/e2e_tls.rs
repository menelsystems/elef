//! End-to-end TLS tests: both edges, against real testcontainers postgres.
//! See `docs/DESIGN.md` § TLS and § Protocol ("Direct-TLS accept"), and the
//! milestone-5a exit criterion.
//!
//! Test certs/CAs are generated in-process with `rcgen` (see [`TestPki`]) —
//! nothing here depends on any file checked into the repo.

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::{PgContainer, RawConn, init_tracing};
use elef_core::config::Config;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use tempfile_shim::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_postgres_rustls::MakeRustlsConnect;

/// A tiny stand-in for the `tempfile` crate (not a workspace dependency):
/// writes bytes to a file under the process's temp dir and removes it on
/// drop. Good enough for handing `rustls`/elef a real path to read PEM
/// material from during a test.
mod tempfile_shim {
    use std::path::{Path, PathBuf};

    pub struct NamedTempFile {
        path: PathBuf,
    }

    impl NamedTempFile {
        pub fn write(name: &str, contents: &[u8]) -> Self {
            let mut path = std::env::temp_dir();
            path.push(format!(
                "elef-e2e-tls-{}-{}-{name}",
                std::process::id(),
                uniq()
            ));
            std::fs::write(&path, contents).expect("failed to write test PEM file");
            Self { path }
        }

        pub fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for NamedTempFile {
        fn drop(&mut self) {
            let _ignored = std::fs::remove_file(&self.path);
        }
    }

    fn uniq() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }
}

/// A CA plus one leaf certificate it issued, all in-memory PEM. `sans` are
/// the leaf's subject alternative names (hostnames/IPs it's valid for).
struct TestPki {
    ca_cert: String,
    leaf_cert: String,
    leaf_key: String,
}

impl TestPki {
    fn generate(sans: &[&str]) -> Self {
        let ca_key = KeyPair::generate().expect("generate CA key");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("build CA params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign test CA");

        let leaf_key = KeyPair::generate().expect("generate leaf key");
        let leaf_params =
            CertificateParams::new(sans.iter().map(ToString::to_string).collect::<Vec<_>>())
                .expect("build leaf params");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .expect("sign leaf cert with test CA");

        TestPki {
            ca_cert: ca_cert.pem(),
            leaf_cert: leaf_cert.pem(),
            leaf_key: leaf_key.serialize_pem(),
        }
    }

    /// A `rustls::ClientConfig` trusting only this CA — what a real client
    /// (`tokio-postgres` via `tokio-postgres-rustls`, or a raw
    /// `tokio_rustls::TlsConnector` in the direct-TLS test) verifies elef's
    /// presented certificate against.
    fn trusting_client_config(&self) -> rustls::ClientConfig {
        elef_core::tls::ensure_crypto_provider();
        let mut roots = RootCertStore::empty();
        let der: CertificateDer<'static> = rustls_pemfile::certs(&mut self.ca_cert.as_bytes())
            .next()
            .expect("no certs in test CA PEM")
            .expect("malformed test CA PEM");
        roots.add(der).expect("failed to add test CA to root store");
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    }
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

/// Signals shutdown without waiting for the drain to finish — several of
/// these tests deliberately leave a session-mode client connected past the
/// point they've asserted what they need to (that client is only closed
/// when the test function's local variables drop, at the very end), and
/// session mode's drain is `SHUTDOWN WAIT_FOR_CLIENTS`: it waits for linked
/// clients to *disconnect*, which won't happen until then
/// (`docs/DESIGN.md` § Lifecycle — this is correct elef behavior, not a
/// hang, so this helper doesn't wait on it; same convention `e2e_session.rs`
/// and friends use for tests that aren't specifically about shutdown).
fn shut_down(tx: &watch::Sender<bool>, _handle: &JoinHandle<std::io::Result<()>>) {
    let _ignored = tx.send(true);
}

/// Base `ELEF_*` env map: session mode, pointed at `pg` (a trust-auth
/// backend — these tests are about TLS, not server-edge auth).
fn base_config_map(pg: &PgContainer) -> HashMap<String, String> {
    HashMap::from([
        ("ELEF_SERVER_HOST".to_string(), pg.host().to_string()),
        ("ELEF_SERVER_PORT".to_string(), pg.port().to_string()),
        ("ELEF_SERVER_DBNAME".to_string(), common::PG_DB.to_string()),
        ("ELEF_SERVER_USER".to_string(), common::PG_USER.to_string()),
        ("ELEF_POOL_MODE".to_string(), "session".to_string()),
    ])
}

async fn select_1_through_tls(addr: SocketAddr, tls: MakeRustlsConnect) -> i32 {
    let mut pg_config = tokio_postgres::Config::new();
    pg_config
        .host(addr.ip().to_string())
        .port(addr.port())
        .user(common::PG_USER)
        .dbname(common::PG_DB)
        .ssl_mode(tokio_postgres::config::SslMode::Require);
    let (client, connection) =
        tokio::time::timeout(Duration::from_secs(10), pg_config.connect(tls))
            .await
            .expect("connect through elef timed out")
            .expect("tokio-postgres TLS connect through elef failed");
    tokio::spawn(async move {
        let _ignored = connection.await;
    });
    let row = client
        .query_one("SELECT 1::int4", &[])
        .await
        .expect("SELECT 1 through elef (TLS) failed");
    row.get(0)
}

// ---------------------------------------------------------------------
// (a) Client edge: sslmode=prefer, real TLS handshake, SELECT 1 through it.
// ---------------------------------------------------------------------

#[tokio::test]
async fn client_edge_prefer_tls_select_1() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let pki = TestPki::generate(&["localhost", "127.0.0.1"]);
    let cert_file = tempfile_shim::NamedTempFile::write("cert.pem", pki.leaf_cert.as_bytes());
    let key_file = tempfile_shim::NamedTempFile::write("key.pem", pki.leaf_key.as_bytes());

    let mut map = base_config_map(&pg);
    map.insert("ELEF_CLIENT_TLS_SSLMODE".to_string(), "prefer".to_string());
    map.insert(
        "ELEF_CLIENT_TLS_CERT_FILE".to_string(),
        cert_file.path().display().to_string(),
    );
    map.insert(
        "ELEF_CLIENT_TLS_KEY_FILE".to_string(),
        key_file.path().display().to_string(),
    );
    let config = Config::from_env_map(&map).expect("config should be valid");
    let (addr, shutdown_tx, handle) = spawn_elef(config).await;

    let tls = MakeRustlsConnect::new(pki.trusting_client_config());
    let value = select_1_through_tls(addr, tls).await;
    assert_eq!(value, 1);

    shut_down(&shutdown_tx, &handle);
}

// ---------------------------------------------------------------------
// (b) sslmode=require rejects a plaintext client cleanly.
// ---------------------------------------------------------------------

#[tokio::test]
async fn client_edge_require_rejects_plaintext_startup() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let pki = TestPki::generate(&["localhost"]);
    let cert_file = tempfile_shim::NamedTempFile::write("cert.pem", pki.leaf_cert.as_bytes());
    let key_file = tempfile_shim::NamedTempFile::write("key.pem", pki.leaf_key.as_bytes());

    let mut map = base_config_map(&pg);
    map.insert("ELEF_CLIENT_TLS_SSLMODE".to_string(), "require".to_string());
    map.insert(
        "ELEF_CLIENT_TLS_CERT_FILE".to_string(),
        cert_file.path().display().to_string(),
    );
    map.insert(
        "ELEF_CLIENT_TLS_KEY_FILE".to_string(),
        key_file.path().display().to_string(),
    );
    let config = Config::from_env_map(&map).expect("config should be valid");
    let (addr, shutdown_tx, handle) = spawn_elef(config).await;

    let mut conn = RawConn::connect(&addr.to_string())
        .await
        .expect("failed to connect");
    conn.send_bytes(&RawConn::startup_message(&[
        ("user", common::PG_USER),
        ("database", common::PG_DB),
    ]))
    .await
    .expect("failed to send plaintext startup");

    let msg = conn
        .read_message_timeout(Duration::from_secs(5))
        .await
        .expect("expected an ErrorResponse before elef closed the connection");
    assert_eq!(msg.tag, common::tag::ERROR_RESPONSE);
    let payload = String::from_utf8_lossy(&msg.payload);
    assert!(
        payload.contains("28000"),
        "expected SQLSTATE 28000 (TLS required), got: {payload:?}"
    );

    // And the connection is then closed, not left open for a retry attempt.
    let _ignored = conn.read_until_closed(Duration::from_secs(5)).await;

    shut_down(&shutdown_tx, &handle);
}

// ---------------------------------------------------------------------
// (c) sslmode=disable regression: still answers 'N', plaintext still works.
// ---------------------------------------------------------------------

#[tokio::test]
async fn client_edge_disable_still_answers_n_and_works_plaintext() {
    init_tracing();
    let pg = PgContainer::start_trust().await;

    let mut map = base_config_map(&pg);
    map.insert("ELEF_CLIENT_TLS_SSLMODE".to_string(), "disable".to_string());
    let config = Config::from_env_map(&map).expect("config should be valid");
    let (addr, shutdown_tx, handle) = spawn_elef(config).await;

    let mut conn = RawConn::connect(&addr.to_string())
        .await
        .expect("failed to connect");
    conn.send_bytes(&elef_proto::startup::StartupPacket::SslRequest.encode())
        .await
        .expect("failed to send SSLRequest");
    let reply = conn
        .read_exact_timeout(1, Duration::from_secs(5))
        .await
        .expect("expected a 1-byte reply to SSLRequest");
    assert_eq!(reply, b"N", "sslmode=disable must still answer 'N'");
    drop(conn);

    // The regression half: a normal plaintext round trip still works.
    let conn_str = format!(
        "host={} port={} user={} dbname={}",
        addr.ip(),
        addr.port(),
        common::PG_USER,
        common::PG_DB
    );
    let (client, connection) = tokio_postgres::connect(&conn_str, tokio_postgres::NoTls)
        .await
        .expect("plaintext tokio-postgres connect through elef failed");
    tokio::spawn(async move {
        let _ignored = connection.await;
    });
    let row = client
        .query_one("SELECT 1::int4", &[])
        .await
        .expect("SELECT 1 through elef (plaintext) failed");
    assert_eq!(row.get::<_, i32>(0), 1);

    shut_down(&shutdown_tx, &handle);
}

// ---------------------------------------------------------------------
// (f) Direct-TLS accept (pg17-style ClientHello sniff), driven by a raw
// `tokio_rustls::TlsConnector` handshake rather than through
// `tokio-postgres` (which never sends a bare `ClientHello` — it only ever
// negotiates TLS via `SSLRequest`).
// ---------------------------------------------------------------------

#[tokio::test]
async fn client_edge_direct_tls_clienthello_is_accepted() {
    init_tracing();
    let pg = PgContainer::start_trust().await;
    let pki = TestPki::generate(&["localhost"]);
    let cert_file = tempfile_shim::NamedTempFile::write("cert.pem", pki.leaf_cert.as_bytes());
    let key_file = tempfile_shim::NamedTempFile::write("key.pem", pki.leaf_key.as_bytes());

    let mut map = base_config_map(&pg);
    map.insert("ELEF_CLIENT_TLS_SSLMODE".to_string(), "prefer".to_string());
    map.insert(
        "ELEF_CLIENT_TLS_CERT_FILE".to_string(),
        cert_file.path().display().to_string(),
    );
    map.insert(
        "ELEF_CLIENT_TLS_KEY_FILE".to_string(),
        key_file.path().display().to_string(),
    );
    let config = Config::from_env_map(&map).expect("config should be valid");
    let (addr, shutdown_tx, handle) = spawn_elef(config).await;

    let connector = tokio_rustls::TlsConnector::from(Arc::new(pki.trusting_client_config()));
    let tcp = TcpStream::connect(addr)
        .await
        .expect("failed to connect raw TCP");
    let server_name =
        rustls::pki_types::ServerName::try_from("localhost").expect("valid server name");
    // No `SSLRequest` is ever sent — `TlsConnector::connect` writes a raw
    // `ClientHello` as the very first bytes on the wire, which is exactly
    // what elef's startup-phase `sniff()` must recognize as `TlsClientHello`
    // and upgrade directly (docs/DESIGN.md § Protocol).
    let mut tls =
        tokio::time::timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
            .await
            .expect("direct-TLS handshake timed out")
            .expect("direct-TLS handshake with elef failed");

    let startup =
        RawConn::startup_message(&[("user", common::PG_USER), ("database", common::PG_DB)]);
    tls.write_all(&startup)
        .await
        .expect("failed to send StartupMessage over the direct-TLS channel");

    // AuthenticationOk: tag 'R', length 8, code 0 (i32).
    let mut header = [0u8; 5];
    tls.read_exact(&mut header)
        .await
        .expect("failed to read AuthenticationOk header over TLS");
    assert_eq!(header[0], common::tag::AUTHENTICATION);
    let mut code = [0u8; 4];
    tls.read_exact(&mut code)
        .await
        .expect("failed to read AuthenticationOk code over TLS");
    assert_eq!(
        i32::from_be_bytes(code),
        common::auth_code::OK,
        "expected AuthenticationOk right after a direct-TLS StartupMessage"
    );

    shut_down(&shutdown_tx, &handle);
}

// ---------------------------------------------------------------------
// (d)/(e) Server edge: elef dialing a real, TLS-enabled postgres.
// ---------------------------------------------------------------------

/// Starts a `postgres:17-alpine` container with TLS enabled, using a
/// certificate this test generates via [`TestPki`].
///
/// The postgres image's own entrypoint won't start with a world-readable
/// private key (`ssl_key_file` permissions must be `u=rw` or less), and
/// `testcontainers`'s `with_copy_to` always lands files as `0644` owned by
/// root (see `testcontainers::core::copy` — there is no way to set the mode
/// or owner of a copied-in file through this testcontainers version). The
/// standard workaround, used here: copy the cert/key in under `/tmp` (mode
/// doesn't matter there), then let a `docker-entrypoint-initdb.d/*.sh`
/// script — which the postgres entrypoint *sources* (not executes) as the
/// `postgres` user, after `initdb` but before the final `postgres` process
/// starts — `cp` them into `$PGDATA` (making `postgres` the new owner, so
/// it *can* `chmod 600` them) and append the `ssl = on` settings to
/// `postgresql.conf`.
async fn start_tls_container(pki: &TestPki) -> testcontainers::ContainerAsync<PgTlsImage> {
    use testcontainers::runners::AsyncRunner;

    let setup_script =
        "#!/bin/sh\nset -e\ncp /tmp/server.crt \"$PGDATA/server.crt\"\ncp /tmp/server.key \"$PGDATA/server.key\"\nchmod 600 \"$PGDATA/server.key\"\nchmod 644 \"$PGDATA/server.crt\"\ncat >> \"$PGDATA/postgresql.conf\" <<'EOF'\nssl = on\nssl_cert_file = 'server.crt'\nssl_key_file = 'server.key'\nEOF\n"
            .to_string();

    PgTlsImage::new(
        pki.leaf_cert.clone(),
        pki.leaf_key.clone(),
        setup_script,
    )
    .start()
    .await
    .expect("failed to start TLS-enabled postgres container (is docker running?)")
}

/// A thin `testcontainers::Image` wrapping the stock `postgres:17-alpine`
/// image plus the cert/key/init-script `with_copy_to` payload
/// [`start_tls_container`] needs — see its doc comment for why a plain
/// `Postgres::default().with_copy_to(...)` chain isn't quite enough (that
/// helper's `with_init_sql` only ever names its files `*.sql`, and this
/// needs a `.sh`).
#[derive(Debug, Clone)]
struct PgTlsImage {
    cert_pem: String,
    key_pem: String,
    setup_script: String,
}

impl PgTlsImage {
    fn new(cert_pem: String, key_pem: String, setup_script: String) -> Self {
        Self {
            cert_pem,
            key_pem,
            setup_script,
        }
    }
}

impl testcontainers::Image for PgTlsImage {
    fn name(&self) -> &'static str {
        "postgres"
    }

    fn tag(&self) -> &'static str {
        "17-alpine"
    }

    fn ready_conditions(&self) -> Vec<testcontainers::core::WaitFor> {
        vec![testcontainers::core::WaitFor::message_on_stderr(
            "database system is ready to accept connections",
        )]
    }

    fn env_vars(
        &self,
    ) -> impl IntoIterator<
        Item = (
            impl Into<std::borrow::Cow<'_, str>>,
            impl Into<std::borrow::Cow<'_, str>>,
        ),
    > {
        [
            ("POSTGRES_HOST_AUTH_METHOD", "trust"),
            ("POSTGRES_USER", common::PG_USER),
            ("POSTGRES_DB", common::PG_DB),
        ]
    }

    fn copy_to_sources(&self) -> impl IntoIterator<Item = &testcontainers::CopyToContainer> {
        // Leaked once per test container (a handful per test run) so the returned
        // iterator can borrow `'static` `CopyToContainer`s without fighting this
        // trait's `&self` lifetime — a test-only tradeoff, never done in
        // production code.
        let sources: &'static Vec<testcontainers::CopyToContainer> = Box::leak(Box::new(vec![
            testcontainers::CopyToContainer::new(
                testcontainers::CopyDataSource::Data(self.cert_pem.clone().into_bytes()),
                "/tmp/server.crt".to_string(),
            ),
            testcontainers::CopyToContainer::new(
                testcontainers::CopyDataSource::Data(self.key_pem.clone().into_bytes()),
                "/tmp/server.key".to_string(),
            ),
            testcontainers::CopyToContainer::new(
                testcontainers::CopyDataSource::Data(self.setup_script.clone().into_bytes()),
                "/docker-entrypoint-initdb.d/00-enable-ssl.sh".to_string(),
            ),
        ]));
        sources
    }
}

fn ca_file(pki: &TestPki) -> NamedTempFile {
    NamedTempFile::write("ca.pem", pki.ca_cert.as_bytes())
}

#[tokio::test]
async fn server_edge_require_no_verify_select_1() {
    init_tracing();
    let pki = TestPki::generate(&["localhost"]);
    let container = start_tls_container(&pki).await;
    let host = container
        .get_host()
        .await
        .expect("failed to resolve container host")
        .to_string();
    let port = container
        .get_host_port_ipv4(5432)
        .await
        .expect("failed to resolve mapped postgres port");

    let map = HashMap::from([
        ("ELEF_SERVER_HOST".to_string(), host),
        ("ELEF_SERVER_PORT".to_string(), port.to_string()),
        ("ELEF_SERVER_DBNAME".to_string(), common::PG_DB.to_string()),
        ("ELEF_SERVER_USER".to_string(), common::PG_USER.to_string()),
        ("ELEF_POOL_MODE".to_string(), "session".to_string()),
        ("ELEF_SERVER_TLS_SSLMODE".to_string(), "require".to_string()),
    ]);
    let config = Config::from_env_map(&map).expect("config should be valid");
    let (addr, shutdown_tx, handle) = spawn_elef(config).await;

    let conn_str = format!(
        "host={} port={} user={} dbname={}",
        addr.ip(),
        addr.port(),
        common::PG_USER,
        common::PG_DB
    );
    let (client, connection) = tokio_postgres::connect(&conn_str, tokio_postgres::NoTls)
        .await
        .expect("tokio-postgres connect through elef failed");
    tokio::spawn(async move {
        let _ignored = connection.await;
    });
    let row = client
        .query_one("SELECT 1::int4", &[])
        .await
        .expect("SELECT 1 through elef->TLS->postgres (require) failed");
    assert_eq!(row.get::<_, i32>(0), 1);

    shut_down(&shutdown_tx, &handle);
}

#[tokio::test]
async fn server_edge_verify_ca_select_1() {
    init_tracing();
    let pki = TestPki::generate(&["localhost"]);
    let container = start_tls_container(&pki).await;
    let host = container
        .get_host()
        .await
        .expect("failed to resolve container host")
        .to_string();
    let port = container
        .get_host_port_ipv4(5432)
        .await
        .expect("failed to resolve mapped postgres port");
    let ca = ca_file(&pki);

    let map = HashMap::from([
        // Deliberately *not* "localhost" — verify-ca must accept this (it only
        // checks the chain, never the hostname); a mismatch here that still
        // passes is the whole point of this test versus verify-full's below.
        ("ELEF_SERVER_HOST".to_string(), host),
        ("ELEF_SERVER_PORT".to_string(), port.to_string()),
        ("ELEF_SERVER_DBNAME".to_string(), common::PG_DB.to_string()),
        ("ELEF_SERVER_USER".to_string(), common::PG_USER.to_string()),
        ("ELEF_POOL_MODE".to_string(), "session".to_string()),
        (
            "ELEF_SERVER_TLS_SSLMODE".to_string(),
            "verify-ca".to_string(),
        ),
        (
            "ELEF_SERVER_TLS_CA".to_string(),
            ca.path().display().to_string(),
        ),
    ]);
    let config = Config::from_env_map(&map).expect("config should be valid");
    let (addr, shutdown_tx, handle) = spawn_elef(config).await;

    let conn_str = format!(
        "host={} port={} user={} dbname={}",
        addr.ip(),
        addr.port(),
        common::PG_USER,
        common::PG_DB
    );
    let (client, connection) = tokio_postgres::connect(&conn_str, tokio_postgres::NoTls)
        .await
        .expect("tokio-postgres connect through elef failed");
    tokio::spawn(async move {
        let _ignored = connection.await;
    });
    let row = client
        .query_one("SELECT 1::int4", &[])
        .await
        .expect("SELECT 1 through elef->TLS->postgres (verify-ca) failed");
    assert_eq!(row.get::<_, i32>(0), 1);

    shut_down(&shutdown_tx, &handle);
}

/// (e): `verify-full` against a cert whose SAN doesn't match the address
/// elef dials must fail with a clear error, rather than silently accepting
/// the connection the way `verify-ca` (correctly) does above.
#[tokio::test]
async fn server_edge_verify_full_wrong_hostname_fails_cleanly() {
    init_tracing();
    // The cert is valid for "postgres.invalid.example" only — never for
    // whatever address the container actually gets dialed at.
    let pki = TestPki::generate(&["postgres.invalid.example"]);
    let container = start_tls_container(&pki).await;
    let host = container
        .get_host()
        .await
        .expect("failed to resolve container host")
        .to_string();
    let port = container
        .get_host_port_ipv4(5432)
        .await
        .expect("failed to resolve mapped postgres port");
    let ca = ca_file(&pki);

    let map = HashMap::from([
        ("ELEF_SERVER_HOST".to_string(), host),
        ("ELEF_SERVER_PORT".to_string(), port.to_string()),
        ("ELEF_SERVER_DBNAME".to_string(), common::PG_DB.to_string()),
        ("ELEF_SERVER_USER".to_string(), common::PG_USER.to_string()),
        ("ELEF_POOL_MODE".to_string(), "session".to_string()),
        (
            "ELEF_SERVER_TLS_SSLMODE".to_string(),
            "verify-full".to_string(),
        ),
        (
            "ELEF_SERVER_TLS_CA".to_string(),
            ca.path().display().to_string(),
        ),
        // Every dial attempt fails identically (the cert is simply wrong for the
        // host, no amount of retrying fixes that) — cut the pool's default 15s
        // inter-attempt delay way down so this test doesn't spend most of its
        // 3-attempt retry budget just waiting between attempts that can't help.
        ("ELEF_SERVER_LOGIN_RETRY".to_string(), "1s".to_string()),
    ]);
    let config = Config::from_env_map(&map).expect("config should be valid");
    let (addr, shutdown_tx, handle) = spawn_elef(config).await;

    let conn_str = format!(
        "host={} port={} user={} dbname={}",
        addr.ip(),
        addr.port(),
        common::PG_USER,
        common::PG_DB
    );
    let result = tokio::time::timeout(
        Duration::from_secs(20),
        tokio_postgres::connect(&conn_str, tokio_postgres::NoTls),
    )
    .await
    .expect("connect attempt through elef timed out (should have failed promptly instead)");
    // elef itself connects fine at the TCP/client-edge level; the failure surfaces
    // once it tries to run a query and discovers there's no usable server
    // connection behind it (dial-time verify-full failures surface as a pool
    // dial error, reported to the client as an ErrorResponse on first use).
    match result {
        Ok((client, connection)) => {
            tokio::spawn(async move {
                let _ignored = connection.await;
            });
            let err = client
                .query_one("SELECT 1::int4", &[])
                .await
                .expect_err("verify-full with a wrong-hostname cert must not succeed");
            let msg = err.to_string();
            assert!(
                !msg.is_empty(),
                "expected a non-empty error message reporting the verify-full failure"
            );
        }
        Err(err) => {
            // Also acceptable: elef refused the client connection outright.
            let msg = err.to_string();
            assert!(!msg.is_empty());
        }
    }

    shut_down(&shutdown_tx, &handle);
}
