//! `FromStr` enums for the various `ELEF_*` mode/format settings.

use std::path::PathBuf;
use std::str::FromStr;

/// `ELEF_POOL_MODE` — pgbouncer's three pooling modes, in build order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PoolMode {
    /// Server released when the client disconnects.
    Session,
    /// Server released at `ReadyForQuery(idle)` (transaction end). Default.
    #[default]
    Transaction,
    /// Transaction mode plus multi-statement transactions rejected.
    Statement,
}

impl FromStr for PoolMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "session" => Ok(PoolMode::Session),
            "transaction" => Ok(PoolMode::Transaction),
            "statement" => Ok(PoolMode::Statement),
            other => Err(format!(
                "unknown pool mode {other:?} (expected one of: session, transaction, statement)"
            )),
        }
    }
}

/// `ELEF_CLIENT_TLS_SSLMODE` — TLS policy on the client-accepting edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientSslMode {
    /// Never negotiate TLS with clients.
    Disable,
    /// Accept TLS if the client asks, otherwise plaintext. Default.
    #[default]
    Allow,
    /// Prefer TLS but fall back to plaintext if the client doesn't offer it.
    Prefer,
    /// Require TLS; reject plaintext connections.
    Require,
}

impl FromStr for ClientSslMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "disable" => Ok(ClientSslMode::Disable),
            "allow" => Ok(ClientSslMode::Allow),
            "prefer" => Ok(ClientSslMode::Prefer),
            "require" => Ok(ClientSslMode::Require),
            other => Err(format!(
                "unknown client TLS sslmode {other:?} (expected one of: disable, allow, prefer, require)"
            )),
        }
    }
}

/// `ELEF_SERVER_TLS_SSLMODE` — TLS policy when elef dials postgres.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServerSslMode {
    /// Never use TLS to the backend.
    Disable,
    /// Try TLS, fall back to plaintext on failure.
    Allow,
    /// Prefer TLS but fall back to plaintext if the server doesn't support
    /// it. Default.
    #[default]
    Prefer,
    /// Require TLS; do not verify the certificate.
    Require,
    /// Require TLS and verify the certificate chain against the configured
    /// CA.
    VerifyCa,
    /// Require TLS, verify the certificate chain, and verify the hostname.
    VerifyFull,
}

impl FromStr for ServerSslMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "disable" => Ok(ServerSslMode::Disable),
            "allow" => Ok(ServerSslMode::Allow),
            "prefer" => Ok(ServerSslMode::Prefer),
            "require" => Ok(ServerSslMode::Require),
            "verify-ca" => Ok(ServerSslMode::VerifyCa),
            "verify-full" => Ok(ServerSslMode::VerifyFull),
            other => Err(format!(
                "unknown server TLS sslmode {other:?} (expected one of: disable, allow, prefer, require, verify-ca, verify-full)"
            )),
        }
    }
}

/// `ELEF_SERVER_TLS_CA` — where to source the CA bundle used to verify the
/// backend's certificate.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ServerTlsCa {
    /// The embedded AWS RDS `global-bundle.pem`.
    AwsRds,
    /// Mozilla's root set via `webpki-roots`. Default.
    #[default]
    Webpki,
    /// A PEM file on disk.
    File(PathBuf),
}

impl FromStr for ServerTlsCa {
    // Always succeeds: anything that isn't a recognized keyword is treated
    // as a file path.
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "aws-rds" => ServerTlsCa::AwsRds,
            "webpki" => ServerTlsCa::Webpki,
            other => ServerTlsCa::File(PathBuf::from(other)),
        })
    }
}

/// `ELEF_AUTH_TYPE` — the client-edge auth method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthType {
    /// No authentication; any client is accepted. Default.
    #[default]
    Trust,
    /// Cleartext password.
    Plain,
    /// MD5-challenge password.
    Md5,
    /// SCRAM-SHA-256.
    ScramSha256,
}

impl FromStr for AuthType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "trust" => Ok(AuthType::Trust),
            "plain" => Ok(AuthType::Plain),
            "md5" => Ok(AuthType::Md5),
            "scram-sha-256" => Ok(AuthType::ScramSha256),
            other => Err(format!(
                "unknown auth type {other:?} (expected one of: trust, plain, md5, scram-sha-256)"
            )),
        }
    }
}

/// `ELEF_LOG_FORMAT` — structured log encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    /// Human-readable text. Default.
    #[default]
    Text,
    /// Newline-delimited JSON.
    Json,
}

impl FromStr for LogFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "text" => Ok(LogFormat::Text),
            "json" => Ok(LogFormat::Json),
            other => Err(format!(
                "unknown log format {other:?} (expected one of: text, json)"
            )),
        }
    }
}

/// `ELEF_CLIENT_TLS_MIN_PROTOCOL` / `ELEF_SERVER_TLS_MIN_PROTOCOL` — minimum
/// negotiated TLS version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsMinProtocol {
    /// TLS 1.2. Default.
    #[default]
    V1_2,
    /// TLS 1.3.
    V1_3,
}

impl FromStr for TlsMinProtocol {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "1.2" => Ok(TlsMinProtocol::V1_2),
            "1.3" => Ok(TlsMinProtocol::V1_3),
            other => Err(format!(
                "unknown TLS min protocol {other:?} (expected one of: 1.2, 1.3)"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_mode_variants() {
        assert_eq!("session".parse(), Ok(PoolMode::Session));
        assert_eq!("transaction".parse(), Ok(PoolMode::Transaction));
        assert_eq!("statement".parse(), Ok(PoolMode::Statement));
        assert!("bogus".parse::<PoolMode>().is_err());
        assert_eq!(PoolMode::default(), PoolMode::Transaction);
    }

    #[test]
    fn client_ssl_mode_variants() {
        assert_eq!("disable".parse(), Ok(ClientSslMode::Disable));
        assert_eq!("allow".parse(), Ok(ClientSslMode::Allow));
        assert_eq!("prefer".parse(), Ok(ClientSslMode::Prefer));
        assert_eq!("require".parse(), Ok(ClientSslMode::Require));
        assert!("bogus".parse::<ClientSslMode>().is_err());
        assert_eq!(ClientSslMode::default(), ClientSslMode::Allow);
    }

    #[test]
    fn server_ssl_mode_variants() {
        assert_eq!("disable".parse(), Ok(ServerSslMode::Disable));
        assert_eq!("allow".parse(), Ok(ServerSslMode::Allow));
        assert_eq!("prefer".parse(), Ok(ServerSslMode::Prefer));
        assert_eq!("require".parse(), Ok(ServerSslMode::Require));
        assert_eq!("verify-ca".parse(), Ok(ServerSslMode::VerifyCa));
        assert_eq!("verify-full".parse(), Ok(ServerSslMode::VerifyFull));
        assert!("bogus".parse::<ServerSslMode>().is_err());
        assert_eq!(ServerSslMode::default(), ServerSslMode::Prefer);
    }

    #[test]
    fn server_tls_ca_variants() {
        assert_eq!("aws-rds".parse(), Ok(ServerTlsCa::AwsRds));
        assert_eq!("webpki".parse(), Ok(ServerTlsCa::Webpki));
        assert_eq!(
            "/etc/elef/ca.pem".parse(),
            Ok(ServerTlsCa::File(PathBuf::from("/etc/elef/ca.pem")))
        );
    }

    #[test]
    fn auth_type_variants() {
        assert_eq!("trust".parse(), Ok(AuthType::Trust));
        assert_eq!("plain".parse(), Ok(AuthType::Plain));
        assert_eq!("md5".parse(), Ok(AuthType::Md5));
        assert_eq!("scram-sha-256".parse(), Ok(AuthType::ScramSha256));
        assert!("bogus".parse::<AuthType>().is_err());
        assert_eq!(AuthType::default(), AuthType::Trust);
    }

    #[test]
    fn log_format_variants() {
        assert_eq!("text".parse(), Ok(LogFormat::Text));
        assert_eq!("json".parse(), Ok(LogFormat::Json));
        assert!("bogus".parse::<LogFormat>().is_err());
        assert_eq!(LogFormat::default(), LogFormat::Text);
    }

    #[test]
    fn tls_min_protocol_variants() {
        assert_eq!("1.2".parse(), Ok(TlsMinProtocol::V1_2));
        assert_eq!("1.3".parse(), Ok(TlsMinProtocol::V1_3));
        assert!("bogus".parse::<TlsMinProtocol>().is_err());
        assert_eq!(TlsMinProtocol::default(), TlsMinProtocol::V1_2);
    }
}
