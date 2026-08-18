//! Shared integration-test harness for `elef`.
//!
//! Two pieces:
//! - [`PgContainer`]: spins up a real postgres in docker via `testcontainers`, for tests
//!   that need a genuine backend (either driven through `tokio-postgres`, or hit directly
//!   with raw bytes while `elef` itself doesn't exist yet to sit in front of it).
//! - [`RawConn`]: a minimal raw-TCP client speaking postgres wire protocol v3 framing by
//!   hand, for protocol-abuse and handshake tests. Deliberately independent of
//!   `elef-proto` (which is developed concurrently) so a bug in the codec under test can't
//!   also be baked into the test helper that exercises it.
//!
//! This module is compiled fresh into every test binary under `tests/`; not every
//! binary uses every item, so unused-item warnings here are expected noise.
#![allow(dead_code)]

use std::time::Duration;

use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, ContainerRequest, ImageExt};
use testcontainers_modules::postgres::Postgres;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Postgres superuser password used by every container this harness starts.
pub(crate) const PG_PASSWORD: &str = "postgres";
/// Postgres superuser/db name used by every container this harness starts
/// (`testcontainers_modules::postgres::Postgres` defaults both to `postgres`).
pub(crate) const PG_USER: &str = "postgres";
pub(crate) const PG_DB: &str = "postgres";

/// Enables test-scoped `tracing` output (`RUST_LOG` controls verbosity, defaults to
/// `info`). Safe to call from every test; subsequent calls are no-ops.
pub(crate) fn init_tracing() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
    });
}

/// A running `postgres:17-alpine` container plus everything needed to reach it.
pub(crate) struct PgContainer {
    // Held only to keep the container alive for the lifetime of this value; never read.
    _container: ContainerAsync<Postgres>,
    host: String,
    port: u16,
}

impl PgContainer {
    /// Starts a `postgres:17-alpine` container with password auth (`POSTGRES_PASSWORD`
    /// set to [`PG_PASSWORD`]).
    ///
    /// # Panics
    /// Panics if docker is unreachable or the container fails to become ready — tests
    /// using this are expected to run with docker present.
    pub(crate) async fn start() -> Self {
        Self::start_image(Postgres::default().with_tag("17-alpine")).await
    }

    /// Starts a `postgres:17-alpine` container with `POSTGRES_HOST_AUTH_METHOD=trust`,
    /// i.e. no password required — used by raw-handshake tests where exercising the
    /// scram/md5 dance isn't the point.
    ///
    /// # Panics
    /// Panics if docker is unreachable or the container fails to become ready.
    pub(crate) async fn start_trust() -> Self {
        Self::start_image(Postgres::default().with_host_auth().with_tag("17-alpine")).await
    }

    async fn start_image(image: impl Into<ContainerRequest<Postgres>>) -> Self {
        let container = image
            .into()
            .start()
            .await
            .expect("failed to start postgres container (is docker running?)");
        let host = container
            .get_host()
            .await
            .expect("failed to resolve container host")
            .to_string();
        let port = container
            .get_host_port_ipv4(5432)
            .await
            .expect("failed to resolve mapped postgres port");
        Self {
            _container: container,
            host,
            port,
        }
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) const fn port(&self) -> u16 {
        self.port
    }

    /// `host:port` pair suitable for [`RawConn::connect`].
    pub(crate) fn addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// `tokio_postgres`-flavored connection string, password auth.
    pub(crate) fn connection_string(&self) -> String {
        format!(
            "host={} port={} user={PG_USER} password={PG_PASSWORD} dbname={PG_DB}",
            self.host, self.port
        )
    }
}

/// Postgres wire protocol v3 message tags this harness cares about (backend → frontend).
pub(crate) mod tag {
    pub(crate) const AUTHENTICATION: u8 = b'R';
    pub(crate) const PARAMETER_STATUS: u8 = b'S';
    pub(crate) const BACKEND_KEY_DATA: u8 = b'K';
    pub(crate) const READY_FOR_QUERY: u8 = b'Z';
    pub(crate) const ERROR_RESPONSE: u8 = b'E';
    pub(crate) const NOTICE_RESPONSE: u8 = b'N';
}

/// Authentication request sub-codes carried in the first 4 bytes of an
/// `AuthenticationXxx` message payload.
pub(crate) mod auth_code {
    pub(crate) const OK: i32 = 0;
    pub(crate) const CLEARTEXT_PASSWORD: i32 = 3;
    pub(crate) const MD5_PASSWORD: i32 = 5;
    pub(crate) const SASL: i32 = 10;
}

/// A decoded backend message: its tag byte plus the payload that followed the length
/// field (i.e. not including the tag or the length itself).
#[derive(Debug, Clone)]
pub(crate) struct Message {
    pub(crate) tag: u8,
    pub(crate) payload: Vec<u8>,
}

/// Bare-metal TCP client for driving the postgres wire protocol by hand.
///
/// Only frontend startup framing (no tag byte) and generic tagged-message framing
/// (tag + i32 big-endian length-including-itself + payload) are implemented — that
/// covers every message in both directions once the startup exchange is past, since
/// the wire protocol has no untagged frames beyond the very first one.
pub(crate) struct RawConn {
    stream: TcpStream,
}

impl RawConn {
    pub(crate) async fn connect(addr: &str) -> std::io::Result<Self> {
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        Ok(Self { stream })
    }

    pub(crate) async fn send_bytes(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.stream.write_all(bytes).await
    }

    /// Reads exactly `n` bytes, failing if `dur` elapses first.
    pub(crate) async fn read_exact_timeout(
        &mut self,
        n: usize,
        dur: Duration,
    ) -> std::io::Result<Vec<u8>> {
        let mut buf = vec![0u8; n];
        timeout(dur, self.stream.read_exact(&mut buf))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "read_exact timed out")
            })??;
        Ok(buf)
    }

    /// Reads until the peer closes the connection (or `dur` elapses), returning
    /// whatever bytes arrived first. Used to assert a connection was dropped rather
    /// than left hanging.
    pub(crate) async fn read_until_closed(&mut self, dur: Duration) -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        match timeout(dur, self.stream.read_to_end(&mut buf)).await {
            Ok(res) => {
                res?;
                Ok(buf)
            }
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "read_until_closed timed out waiting for EOF",
            )),
        }
    }

    /// Reads one tagged backend message: 1-byte tag, i32 big-endian length (including
    /// the 4 length bytes but not the tag), then `length - 4` bytes of payload.
    pub(crate) async fn read_message(&mut self) -> std::io::Result<Message> {
        self.read_message_timeout(Duration::from_secs(5)).await
    }

    pub(crate) async fn read_message_timeout(&mut self, dur: Duration) -> std::io::Result<Message> {
        let header = self.read_exact_timeout(5, dur).await?;
        let tag = header[0];
        let len = i32::from_be_bytes([header[1], header[2], header[3], header[4]]);
        let payload_len = usize::try_from(len)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "negative length"))?
            .checked_sub(4)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "length shorter than itself",
                )
            })?;
        let payload = self.read_exact_timeout(payload_len, dur).await?;
        Ok(Message { tag, payload })
    }

    /// Builds a well-formed `StartupMessage`: i32 length, i32 protocol version
    /// (3.0 = `0x0003_0000`), then `key\0value\0` pairs, terminated by a lone `\0`.
    pub(crate) fn startup_message(params: &[(&str, &str)]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x0003_0000i32.to_be_bytes());
        for (k, v) in params {
            body.extend_from_slice(k.as_bytes());
            body.push(0);
            body.extend_from_slice(v.as_bytes());
            body.push(0);
        }
        body.push(0);

        let mut msg = Vec::with_capacity(body.len() + 4);
        let len = i32::try_from(body.len() + 4).expect("startup message too large");
        msg.extend_from_slice(&len.to_be_bytes());
        msg.extend_from_slice(&body);
        msg
    }
}
