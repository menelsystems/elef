//! `rustls` glue for both TLS edges (`docs/DESIGN.md` § TLS).
//!
//! - The client-accepting edge builds a [`tokio_rustls::TlsAcceptor`] once at
//!   startup (see [`build_client_acceptor`]) from `ELEF_CLIENT_TLS_KEY_FILE`/
//!   `ELEF_CLIENT_TLS_CERT_FILE`; [`ClientStream`] is the enum session.rs
//!   holds instead of a bare `TcpStream` once a connection may or may not
//!   have upgraded to TLS, and [`Prefixed`] lets a handshake resume reading
//!   exactly where the startup-phase sniff left off, without losing any
//!   bytes that were already read off the socket into a buffer.
//! - The postgres-dialing edge builds a [`ServerTlsContext`] once at startup
//!   (see [`ServerTlsContext::build`]) from `ELEF_SERVER_TLS_SSLMODE`/
//!   `ELEF_SERVER_TLS_CA`; [`ServerStream`] is `elef-core`'s
//!   [`crate::server::ServerConn`]'s default transport, so the rest of that
//!   module — and every caller going through the default `ServerConn` type
//!   parameter — stays oblivious to whether a given backend connection is
//!   plaintext or TLS.

use std::fmt;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::BytesMut;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::verify_server_cert_signed_by_trust_anchor;
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::net::UnixStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::config::{ClientSslMode, ServerSslMode, ServerTlsCa, TlsClientConfig, TlsMinProtocol};

/// The embedded AWS RDS global certificate bundle
/// (`ELEF_SERVER_TLS_CA=aws-rds`), fetched from
/// <https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem>.
///
/// See `crates/elef-core/assets/aws-rds-global-bundle.pem` for the exact
/// bytes embedded; refreshing it is a matter of re-downloading that file —
/// nothing here needs to change.
const AWS_RDS_BUNDLE: &[u8] = include_bytes!("../assets/aws-rds-global-bundle.pem");

/// Errors building TLS material at startup. Every variant is meant to be
/// fatal at process start (`docs/DESIGN.md` § TLS: config change = pod
/// restart) — see the callers in `crates/elef/src/lib.rs`.
#[derive(Debug, Error)]
pub enum TlsSetupError {
    /// `ELEF_CLIENT_TLS_SSLMODE` isn't `disable` but `ELEF_CLIENT_TLS_KEY_FILE`
    /// and/or `ELEF_CLIENT_TLS_CERT_FILE` are unset.
    #[error(
        "ELEF_CLIENT_TLS_SSLMODE={sslmode:?} requires both ELEF_CLIENT_TLS_KEY_FILE and \
         ELEF_CLIENT_TLS_CERT_FILE to be set"
    )]
    MissingKeyOrCert {
        /// The configured sslmode, for the error message.
        sslmode: ClientSslMode,
    },
    /// A configured PEM file (client cert/key, or a `ELEF_SERVER_TLS_CA` file
    /// path) could not be read.
    #[error("failed to read {path}: {source}")]
    ReadFile {
        /// The path that failed to read.
        path: String,
        /// The underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// A configured PEM file parsed to zero certificates, or a private key
    /// PEM file contained no recognizable private key.
    #[error("{path} contains no {what}")]
    EmptyPem {
        /// The path that was empty.
        path: String,
        /// What was expected (`"certificates"` or `"a private key"`).
        what: &'static str,
    },
    /// `rustls` itself rejected the configuration (mismatched key/cert,
    /// malformed root, etc).
    #[error("rustls configuration error: {0}")]
    Rustls(#[from] rustls::Error),
}

fn read_pem_file(path: &Path) -> Result<Vec<u8>, TlsSetupError> {
    std::fs::read(path).map_err(|source| TlsSetupError::ReadFile {
        path: path.display().to_string(),
        source,
    })
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsSetupError> {
    let bytes = read_pem_file(path)?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut bytes.as_slice())
        .collect::<Result<_, _>>()
        .map_err(|source| TlsSetupError::ReadFile {
            path: path.display().to_string(),
            source,
        })?;
    if certs.is_empty() {
        return Err(TlsSetupError::EmptyPem {
            path: path.display().to_string(),
            what: "certificates",
        });
    }
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsSetupError> {
    let bytes = read_pem_file(path)?;
    rustls_pemfile::private_key(&mut bytes.as_slice())
        .map_err(|source| TlsSetupError::ReadFile {
            path: path.display().to_string(),
            source,
        })?
        .ok_or_else(|| TlsSetupError::EmptyPem {
            path: path.display().to_string(),
            what: "a private key",
        })
}

static TLS12_AND_13: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS12, &rustls::version::TLS13];
static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

fn protocol_versions(min: TlsMinProtocol) -> &'static [&'static rustls::SupportedProtocolVersion] {
    match min {
        TlsMinProtocol::V1_2 => TLS12_AND_13,
        TlsMinProtocol::V1_3 => TLS13_ONLY,
    }
}

/// The crypto provider elef installs process-wide (`aws-lc-rs`, `rustls`'s
/// own default) and reuses to build every `rustls` config from here on —
/// see [`ensure_crypto_provider`].
fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Installs `rustls`'s process-wide default [`CryptoProvider`] if one isn't
/// already installed. Safe to call more than once (from tests spinning up
/// multiple elef instances in one process, for instance) — a second install
/// attempt is simply ignored rather than treated as an error.
pub fn ensure_crypto_provider() {
    let _ignored = rustls::crypto::CryptoProvider::install_default(
        rustls::crypto::aws_lc_rs::default_provider(),
    );
}

// ---------------------------------------------------------------------
// Client edge (accepting): ELEF_CLIENT_TLS_*
// ---------------------------------------------------------------------

/// Builds the `rustls` server acceptor for the client-accepting edge from
/// `cfg`, once at startup.
///
/// Returns `Ok(None)` when TLS is disabled (`ELEF_CLIENT_TLS_SSLMODE=disable`).
/// `require` *demands* a key/cert pair and returns a startup-fatal
/// [`TlsSetupError`] if either is missing or unreadable — an explicit
/// `require` with no way to ever satisfy it is a configuration mistake, not
/// something to discover per-connection. `allow`/`prefer` (which includes
/// the default — `ELEF_CLIENT_TLS_SSLMODE` is unset far more often than it's
/// set) degrade gracefully to `Ok(None)` when no key/cert is configured:
/// both already mean "TLS if the client asks *and* elef can offer it,
/// plaintext otherwise", so an unconfigured cert is just the "otherwise"
/// case reached a step earlier, not a fatal misconfiguration.
pub fn build_client_acceptor(
    cfg: &TlsClientConfig,
) -> Result<Option<Arc<TlsAcceptor>>, TlsSetupError> {
    if cfg.sslmode == ClientSslMode::Disable {
        return Ok(None);
    }
    let (Some(key_path), Some(cert_path)) = (&cfg.key_file, &cfg.cert_file) else {
        if cfg.sslmode == ClientSslMode::Require {
            return Err(TlsSetupError::MissingKeyOrCert {
                sslmode: cfg.sslmode,
            });
        }
        tracing::warn!(
            sslmode = ?cfg.sslmode,
            "ELEF_CLIENT_TLS_KEY_FILE/ELEF_CLIENT_TLS_CERT_FILE not set; \
             the client-accepting edge will never offer TLS"
        );
        return Ok(None);
    };
    ensure_crypto_provider();
    let certs = load_certs(cert_path)?;
    let key = load_key(key_path)?;

    let server_config =
        rustls::ServerConfig::builder_with_protocol_versions(protocol_versions(cfg.min_protocol))
            .with_no_client_auth()
            .with_single_cert(certs, key)?;

    Ok(Some(Arc::new(TlsAcceptor::from(Arc::new(server_config)))))
}

/// A byte-buffer prefix spliced in front of an inner transport: reads drain
/// `prefix` first, then fall through to `inner`; writes always go straight
/// to `inner`.
///
/// Used to hand a TLS handshake (`tokio_rustls::TlsAcceptor::accept`) bytes
/// that were already read off the socket during startup-phase sniffing
/// (`docs/DESIGN.md` § Protocol — direct-TLS sniffing can, in principle,
/// read past the `ClientHello`'s first byte in one `read()` call; an
/// `SSLRequest` can likewise be followed immediately by `ClientHello` bytes
/// from a client that doesn't wait for elef's `'S'` before sending them)
/// without a second read from the real socket ever losing them.
pub struct Prefixed<S> {
    prefix: BytesMut,
    inner: S,
}

impl<S> Prefixed<S> {
    fn new(prefix: BytesMut, inner: S) -> Self {
        Self { prefix, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let n = std::cmp::min(this.prefix.len(), buf.remaining());
            buf.put_slice(&this.prefix[..n]);
            let _ = this.prefix.split_to(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The concrete transport type inside a `TlsStream` accepted on the
/// client-accepting edge: the raw `TcpStream`, prefixed with whatever
/// startup-phase-sniffed bytes belonged to the handshake rather than the
/// plaintext path. See [`Prefixed`].
pub type ServerTlsStream = tokio_rustls::server::TlsStream<Prefixed<TcpStream>>;

/// The client-accepting edge's transport: either still plaintext, or
/// upgraded to TLS via `SSLRequest` or a direct-TLS `ClientHello`
/// (`docs/DESIGN.md` § Protocol — direct-TLS sniffing), or a unix-domain
/// socket connection (`ELEF_UNIX_SOCKET_DIR`).
///
/// An enum rather than full genericity over `session.rs`/`server.rs`'s
/// relay code — the alternative would infect every function signature
/// between the listener and the relay loop with a transport type
/// parameter for a distinction that's resolved once, at login time, and
/// never changes again for the life of the connection.
///
/// TLS over a unix-domain socket is not a thing in the postgres world (no
/// client ever asks for it, and there's no network path to protect) —
/// [`Self::UnixPlain`] never upgrades to [`Self::Tls`]. `session.rs`'s
/// `login()` answers `SSLRequest` with `'N'` unconditionally on this variant
/// (regardless of `ELEF_CLIENT_TLS_SSLMODE`) and closes the connection on a
/// direct-TLS `ClientHello` sniff, exactly like `sslmode=disable` on TCP —
/// see [`Self::is_unix`].
pub enum ClientStream {
    /// No TLS: the raw accepted TCP socket.
    Plain(TcpStream),
    /// Upgraded to TLS, either by `SSLRequest` or direct-TLS negotiation.
    Tls(Box<ServerTlsStream>),
    /// A unix-domain socket connection (`ELEF_UNIX_SOCKET_DIR`). Always
    /// plaintext — see the type's doc comment.
    UnixPlain(UnixStream),
}

impl ClientStream {
    /// Whether this connection came in over a unix-domain socket rather
    /// than TCP — `session.rs`'s `login()` uses this to skip TLS handling
    /// entirely (see the type doc comment) and callers building a peer
    /// description for tracing/`SHOW CLIENTS` use it the same way, since a
    /// unix socket has no `SocketAddr` to report.
    #[must_use]
    pub fn is_unix(&self) -> bool {
        matches!(self, Self::UnixPlain(_))
    }

    /// Upgrades a not-yet-TLS stream to TLS via `acceptor`, splicing
    /// `prefix` (any bytes already read off the socket that belong to the
    /// handshake, not the plaintext path — see [`Prefixed`]) in front of the
    /// reads the handshake performs.
    ///
    /// # Panics
    ///
    /// Panics if `self` is not [`Self::Plain`] — every call site upgrades
    /// exactly once, right after `sniff()` decides TLS is in play and before
    /// any other read/write happens on the connection, and only ever on a
    /// TCP connection (see [`Self::is_unix`] — `login()` never calls this on
    /// a [`Self::UnixPlain`] stream).
    ///
    /// # Errors
    ///
    /// Returns whatever I/O or handshake error `tokio_rustls` reports.
    pub async fn upgrade(
        self,
        acceptor: &TlsAcceptor,
        prefix: BytesMut,
    ) -> io::Result<ClientStream> {
        let Self::Plain(tcp) = self else {
            panic!("ClientStream::upgrade called on a non-TCP or already-upgraded stream");
        };
        let prefixed = Prefixed::new(prefix, tcp);
        let tls = acceptor.accept(prefixed).await?;
        Ok(Self::Tls(Box::new(tls)))
    }
}

impl AsyncRead for ClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::UnixPlain(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::UnixPlain(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::UnixPlain(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::UnixPlain(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

// ---------------------------------------------------------------------
// Server edge (dialing): ELEF_SERVER_TLS_*
// ---------------------------------------------------------------------

/// The postgres-dialing edge's transport: either plaintext, or upgraded to
/// TLS after an `SSLRequest`/`'S'` exchange with the backend
/// (`docs/DESIGN.md` § TLS — server-side).
///
/// This is [`crate::server::ServerConn`]'s default stream type parameter —
/// every existing caller (the pool actor included) spells the type as bare
/// `ServerConn`, so switching the default here is what threads TLS through
/// without touching any of those call sites.
pub enum ServerStream {
    /// No TLS.
    Plain(TcpStream),
    /// Upgraded to TLS after the backend answered `SSLRequest` with `'S'`.
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for ServerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// `require` mode: the connection is encrypted, but the backend's
/// certificate is never checked (not against any CA, not by hostname) —
/// this is `sslmode=require`'s well-known libpq semantics (encrypt against
/// passive eavesdropping, no protection against an active MITM holding *any*
/// certificate). Signature verification (proving the peer really holds the
/// private key for whatever certificate it presented) still runs — skipping
/// that would make the "encrypted" half of `require` a lie too, not just the
/// "no verification" half.
#[derive(Debug)]
struct NoVerification {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for NoVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// `verify-ca` mode: the backend's certificate must chain to a trust anchor
/// in `roots`, but its hostname/SAN is never checked against the address
/// elef dialed. Splitting chain validation from name validation is exactly
/// what `rustls::client::verify_server_cert_signed_by_trust_anchor` is
/// documented for — see its doc comment.
#[derive(Debug)]
struct ChainOnlyVerification {
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for ChainOnlyVerification {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let cert = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor(
            &cert,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn load_roots(ca: &ServerTlsCa) -> Result<RootCertStore, TlsSetupError> {
    let mut roots = RootCertStore::empty();
    match ca {
        ServerTlsCa::Webpki => {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        ServerTlsCa::AwsRds => {
            let certs: Vec<CertificateDer<'static>> =
                rustls_pemfile::certs(&mut AWS_RDS_BUNDLE.to_vec().as_slice())
                    .collect::<Result<_, _>>()
                    .map_err(|source| TlsSetupError::ReadFile {
                        path: "<embedded aws-rds-global-bundle.pem>".to_string(),
                        source,
                    })?;
            let (added, _ignored) = roots.add_parsable_certificates(certs);
            if added == 0 {
                return Err(TlsSetupError::EmptyPem {
                    path: "<embedded aws-rds-global-bundle.pem>".to_string(),
                    what: "certificates",
                });
            }
        }
        ServerTlsCa::File(path) => {
            let certs = load_certs(path)?;
            let (added, _ignored) = roots.add_parsable_certificates(certs);
            if added == 0 {
                return Err(TlsSetupError::EmptyPem {
                    path: path.display().to_string(),
                    what: "certificates",
                });
            }
        }
    }
    Ok(roots)
}

/// Everything the postgres-dialing edge needs to negotiate TLS, built once
/// at startup from `ELEF_SERVER_TLS_*` (`docs/DESIGN.md` § TLS —
/// server-side) and handed to every [`crate::server::ServerConn::connect`]
/// call. `pool.rs`'s `Actor` holds one `Arc<ServerTlsContext>` for the life
/// of the process, same as it holds `server_cfg`/`pool_cfg`/`timeouts`.
pub struct ServerTlsContext {
    /// The configured sslmode — kept alongside `connector` so
    /// `ServerConn::connect` can decide the fallback-on-`'N'` and
    /// fail-if-required behavior without re-deriving it from `connector`'s
    /// mere presence (`disable` and a hypothetical future "TLS configured
    /// but connector build was deferred" case would otherwise be
    /// indistinguishable).
    pub sslmode: ServerSslMode,
    /// `None` iff `sslmode == Disable`.
    connector: Option<Arc<TlsConnector>>,
}

impl fmt::Debug for ServerTlsContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerTlsContext")
            .field("sslmode", &self.sslmode)
            .field("tls_enabled", &self.connector.is_some())
            .finish()
    }
}

impl ServerTlsContext {
    /// Builds the postgres-dialing edge's TLS material from `sslmode`/`ca`/
    /// `min_protocol` (`ELEF_SERVER_TLS_SSLMODE`/`ELEF_SERVER_TLS_CA`/
    /// `ELEF_SERVER_TLS_MIN_PROTOCOL`), once at startup.
    ///
    /// # Errors
    ///
    /// Returns [`TlsSetupError`] if `ca` names a file that can't be read or
    /// parses to zero certificates.
    pub fn build(
        sslmode: ServerSslMode,
        ca: &ServerTlsCa,
        min_protocol: TlsMinProtocol,
    ) -> Result<Self, TlsSetupError> {
        if sslmode == ServerSslMode::Disable {
            return Ok(ServerTlsContext {
                sslmode,
                connector: None,
            });
        }
        ensure_crypto_provider();
        let provider = crypto_provider();

        let verifier: Arc<dyn ServerCertVerifier> = match sslmode {
            ServerSslMode::Disable => unreachable!("handled above"),
            ServerSslMode::Allow | ServerSslMode::Prefer | ServerSslMode::Require => {
                Arc::new(NoVerification { provider })
            }
            ServerSslMode::VerifyCa => {
                let roots = Arc::new(load_roots(ca)?);
                Arc::new(ChainOnlyVerification { roots, provider })
            }
            ServerSslMode::VerifyFull => {
                let roots = Arc::new(load_roots(ca)?);
                rustls::client::WebPkiServerVerifier::builder_with_provider(
                    roots,
                    Arc::clone(&provider),
                )
                .build()
                .map_err(|err| TlsSetupError::Rustls(rustls::Error::General(err.to_string())))?
            }
        };

        let client_config =
            rustls::ClientConfig::builder_with_protocol_versions(protocol_versions(min_protocol))
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth();

        Ok(ServerTlsContext {
            sslmode,
            connector: Some(Arc::new(TlsConnector::from(Arc::new(client_config)))),
        })
    }

    /// A context with TLS disabled — used by tests that don't care about
    /// the server edge.
    #[must_use]
    pub fn disabled() -> Self {
        ServerTlsContext {
            sslmode: ServerSslMode::Disable,
            connector: None,
        }
    }

    /// Whether `sslmode` demands TLS succeed (a plaintext `'N'` response, or
    /// a failed handshake, is a hard error rather than a fallback).
    #[must_use]
    pub fn is_required(&self) -> bool {
        matches!(
            self.sslmode,
            ServerSslMode::Require | ServerSslMode::VerifyCa | ServerSslMode::VerifyFull
        )
    }

    /// The connector to hand a TCP stream to once the backend has answered
    /// `SSLRequest` with `'S'`. `None` iff `sslmode == Disable`.
    #[must_use]
    pub fn connector(&self) -> Option<&Arc<TlsConnector>> {
        self.connector.as_ref()
    }
}
