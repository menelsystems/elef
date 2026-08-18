//! Env-var configuration for elef.
//!
//! Elef is configured entirely from `ELEF_*` environment variables — see
//! `docs/DESIGN.md`'s "Config reference" section for the authoritative list.
//! There is no config file and no reload; a config change is a pod restart.
//!
//! Parsing goes through an injected map ([`Config::from_env_map`]) rather
//! than reading `std::env` directly, so tests stay hermetic. The thin
//! [`Config::from_env`] wrapper reads the real process environment.

mod error;
mod parse;
mod secret;
mod types;
mod url;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

pub use error::ConfigError;
pub use secret::{RedactedString, StoredSecret};
pub use types::{
    AuthType, ClientSslMode, LogFormat, PoolMode, ServerSslMode, ServerTlsCa, TlsMinProtocol,
};

use parse::{
    parse_bool, parse_comma_list, parse_duration, parse_duration_opt, parse_enum,
    parse_socket_addr, parse_uint,
};
use url::parse_database_url;

/// GUCs elef always tracks per client and replays onto a server connection
/// at link time when they differ, regardless of `ELEF_TRACK_EXTRA_PARAMETERS`.
pub const ALWAYS_TRACKED_PARAMETERS: &[&str] = &[
    "client_encoding",
    "datestyle",
    "timezone",
    "standard_conforming_strings",
    "application_name",
];

/// Escape-hatch prefix: any `ELEF_X_*` var is ignored by the unknown-var
/// check, for values consumed by an external wrapper rather than elef
/// itself.
const ESCAPE_PREFIX: &str = "ELEF_X_";

/// Every `ELEF_*` var this build understands. Anything else present in the
/// source map (and not under [`ESCAPE_PREFIX`]) is a hard error, to catch
/// typos early.
const KNOWN_VARS: &[&str] = &[
    "ELEF_DATABASE_URL",
    "ELEF_SERVER_HOST",
    "ELEF_SERVER_PORT",
    "ELEF_SERVER_DBNAME",
    "ELEF_SERVER_USER",
    "ELEF_SERVER_PASSWORD",
    "ELEF_LISTEN_ADDR",
    "ELEF_UNIX_SOCKET_DIR",
    "ELEF_POOL_MODE",
    "ELEF_POOL_SIZE",
    "ELEF_MIN_POOL_SIZE",
    "ELEF_RESERVE_POOL_SIZE",
    "ELEF_RESERVE_POOL_TIMEOUT",
    "ELEF_MAX_CLIENT_CONN",
    "ELEF_QUERY_TIMEOUT",
    "ELEF_QUERY_WAIT_TIMEOUT",
    "ELEF_CLIENT_IDLE_TIMEOUT",
    "ELEF_IDLE_TRANSACTION_TIMEOUT",
    "ELEF_TRANSACTION_TIMEOUT",
    "ELEF_CLIENT_LOGIN_TIMEOUT",
    "ELEF_SERVER_CONNECT_TIMEOUT",
    "ELEF_SERVER_LOGIN_RETRY",
    "ELEF_SERVER_IDLE_TIMEOUT",
    "ELEF_SERVER_LIFETIME",
    "ELEF_SERVER_CHECK_DELAY",
    "ELEF_CANCEL_WAIT_TIMEOUT",
    "ELEF_SERVER_RESET_QUERY",
    "ELEF_SERVER_RESET_QUERY_ALWAYS",
    "ELEF_IGNORE_STARTUP_PARAMETERS",
    "ELEF_TRACK_EXTRA_PARAMETERS",
    "ELEF_MAX_PREPARED_STATEMENTS",
    "ELEF_SERVER_ROUND_ROBIN",
    "ELEF_TCP_KEEPALIVE",
    "ELEF_TCP_KEEPCNT",
    "ELEF_TCP_KEEPIDLE",
    "ELEF_TCP_KEEPINTVL",
    "ELEF_SO_REUSEPORT",
    "ELEF_AUTH_TYPE",
    "ELEF_AUTH_USER",
    "ELEF_AUTH_PASSWORD",
    "ELEF_CLIENT_TLS_SSLMODE",
    "ELEF_CLIENT_TLS_KEY_FILE",
    "ELEF_CLIENT_TLS_CERT_FILE",
    "ELEF_CLIENT_TLS_MIN_PROTOCOL",
    "ELEF_SERVER_TLS_SSLMODE",
    "ELEF_SERVER_TLS_CA",
    "ELEF_SERVER_TLS_MIN_PROTOCOL",
    "ELEF_PEER_DNS",
    "ELEF_ADMIN_USER",
    "ELEF_ADMIN_PASSWORD",
    "ELEF_HTTP_PORT",
    "ELEF_LOG_FORMAT",
];

fn get<'a>(map: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    map.get(key).map(String::as_str)
}

/// The fully parsed, validated elef configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Address elef's postgres-protocol listener binds to.
    pub listen_addr: SocketAddr,
    /// Optional unix socket directory to also listen on
    /// (`ELEF_UNIX_SOCKET_DIR`).
    pub unix_socket_dir: Option<PathBuf>,
    /// Enable `SO_REUSEPORT` on the listen socket (`ELEF_SO_REUSEPORT`).
    pub so_reuseport: bool,

    /// Backend postgres connection info and credentials.
    pub server: ServerConfig,
    /// Pool sizing and pooling-mode behavior.
    pub pool: PoolConfig,
    /// Timeouts governing client/server lifecycle.
    pub timeouts: TimeoutConfig,
    /// Client-edge authentication.
    pub client_auth: ClientAuthConfig,
    /// TLS on the client-accepting edge.
    pub tls_client: TlsClientConfig,
    /// TLS on the postgres-dialing edge.
    pub tls_server: TlsServerConfig,
    /// Admin console (virtual `pgbouncer`/`elef` database) credentials.
    pub admin: AdminConfig,
    /// Observability HTTP listener (`/metrics`, `/livez`, `/readyz`).
    pub http: HttpConfig,
    /// Multi-replica cancel broadcast settings.
    pub cancel: CancelConfig,
    /// Logging output format.
    pub log: LogConfig,
}

/// Backend postgres connection: host/port/dbname/user/password, plus the
/// TCP keepalive knobs applied to server connections.
#[derive(Clone)]
pub struct ServerConfig {
    /// `ELEF_SERVER_HOST` (or the host component of `ELEF_DATABASE_URL`).
    pub host: String,
    /// `ELEF_SERVER_PORT`, default `5432`.
    pub port: u16,
    /// `ELEF_SERVER_DBNAME`.
    pub dbname: String,
    /// `ELEF_SERVER_USER`.
    pub user: String,
    /// `ELEF_SERVER_PASSWORD`. Plaintext (elef must compute md5/SCRAM
    /// responses to authenticate *to* postgres), but redacted in `Debug`.
    pub password: Option<RedactedString>,
    /// Round-robin across resolved addresses for `host` instead of always
    /// using the first (`ELEF_SERVER_ROUND_ROBIN`, default off).
    pub round_robin: bool,
    /// TCP keepalive settings for server connections.
    pub keepalive: TcpKeepaliveConfig,
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("dbname", &self.dbname)
            .field("user", &self.user)
            .field("password", &self.password)
            .field("round_robin", &self.round_robin)
            .field("keepalive", &self.keepalive)
            .finish()
    }
}

/// TCP keepalive knobs (`ELEF_TCP_KEEPALIVE` + `ELEF_TCP_KEEPCNT` /
/// `ELEF_TCP_KEEPIDLE` / `ELEF_TCP_KEEPINTVL`).
#[derive(Debug, Clone)]
pub struct TcpKeepaliveConfig {
    /// `ELEF_TCP_KEEPALIVE`, default enabled.
    pub enabled: bool,
    /// `ELEF_TCP_KEEPCNT`, OS default when unset.
    pub keepcnt: Option<u32>,
    /// `ELEF_TCP_KEEPIDLE`, OS default when unset.
    pub keepidle: Option<Duration>,
    /// `ELEF_TCP_KEEPINTVL`, OS default when unset.
    pub keepintvl: Option<Duration>,
}

/// Pool sizing and pooling-mode behavior.
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// `ELEF_POOL_MODE`, default `transaction`.
    pub mode: PoolMode,
    /// `ELEF_POOL_SIZE`, default `20`.
    pub pool_size: u32,
    /// `ELEF_MIN_POOL_SIZE`, default `0`.
    pub min_pool_size: u32,
    /// `ELEF_RESERVE_POOL_SIZE`, default `0`.
    pub reserve_pool_size: u32,
    /// `ELEF_MAX_CLIENT_CONN`, default `100`.
    pub max_client_conn: u32,
    /// `ELEF_SERVER_RESET_QUERY`, default `DISCARD ALL`.
    pub server_reset_query: String,
    /// `ELEF_SERVER_RESET_QUERY_ALWAYS`, default `false`. When set, the
    /// reset query runs even in transaction/statement mode.
    pub server_reset_query_always: bool,
    /// `ELEF_MAX_PREPARED_STATEMENTS`, default `200`. `0` disables the
    /// prepared-statement cache.
    pub max_prepared_statements: u32,
    /// `ELEF_IGNORE_STARTUP_PARAMETERS` — startup params accepted without
    /// being tracked/replayed.
    pub ignore_startup_parameters: Vec<String>,
    /// `ELEF_TRACK_EXTRA_PARAMETERS` — GUCs tracked in addition to
    /// [`ALWAYS_TRACKED_PARAMETERS`]. Default `["IntervalStyle"]`.
    pub track_extra_parameters: Vec<String>,
}

/// Timeouts governing client and server connection lifecycle.
///
/// Fields whose DESIGN.md default is `0` are modeled as `Option<Duration>`
/// (`None` = disabled); all other timeouts have a non-zero default and are
/// plain `Duration`.
#[derive(Debug, Clone)]
pub struct TimeoutConfig {
    /// `ELEF_QUERY_TIMEOUT`, default disabled.
    pub query_timeout: Option<Duration>,
    /// `ELEF_QUERY_WAIT_TIMEOUT`, default `120s`.
    pub query_wait_timeout: Duration,
    /// `ELEF_CLIENT_IDLE_TIMEOUT`, default disabled.
    pub client_idle_timeout: Option<Duration>,
    /// `ELEF_IDLE_TRANSACTION_TIMEOUT`, default disabled.
    pub idle_transaction_timeout: Option<Duration>,
    /// `ELEF_TRANSACTION_TIMEOUT`, default disabled.
    pub transaction_timeout: Option<Duration>,
    /// `ELEF_CLIENT_LOGIN_TIMEOUT`, default `60s`.
    pub client_login_timeout: Duration,
    /// `ELEF_SERVER_CONNECT_TIMEOUT`, default `15s`.
    pub server_connect_timeout: Duration,
    /// `ELEF_SERVER_LOGIN_RETRY`, default `15s`.
    pub server_login_retry: Duration,
    /// `ELEF_SERVER_IDLE_TIMEOUT`, default `600s`.
    pub server_idle_timeout: Duration,
    /// `ELEF_SERVER_LIFETIME`, default `3600s`.
    pub server_lifetime: Duration,
    /// `ELEF_SERVER_CHECK_DELAY`, default `30s`.
    pub server_check_delay: Duration,
    /// `ELEF_RESERVE_POOL_TIMEOUT`, default `5s`.
    pub reserve_pool_timeout: Duration,
}

/// Client-edge authentication (`AuthVerifier` in DESIGN.md terms).
#[derive(Clone)]
pub struct ClientAuthConfig {
    /// `ELEF_AUTH_TYPE`, default `trust`.
    pub auth_type: AuthType,
    /// `ELEF_AUTH_USER`. Required unless `auth_type` is `trust`.
    pub auth_user: Option<String>,
    /// `ELEF_AUTH_PASSWORD`, format auto-detected. Required unless
    /// `auth_type` is `trust`.
    pub auth_password: Option<StoredSecret>,
}

impl std::fmt::Debug for ClientAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientAuthConfig")
            .field("auth_type", &self.auth_type)
            .field("auth_user", &self.auth_user)
            .field("auth_password", &self.auth_password)
            .finish()
    }
}

/// TLS on the client-accepting edge (`ELEF_CLIENT_TLS_*`).
#[derive(Debug, Clone)]
pub struct TlsClientConfig {
    /// `ELEF_CLIENT_TLS_SSLMODE`, default `allow`.
    pub sslmode: ClientSslMode,
    /// `ELEF_CLIENT_TLS_KEY_FILE`.
    pub key_file: Option<PathBuf>,
    /// `ELEF_CLIENT_TLS_CERT_FILE`.
    pub cert_file: Option<PathBuf>,
    /// `ELEF_CLIENT_TLS_MIN_PROTOCOL`, default `1.2`.
    pub min_protocol: TlsMinProtocol,
}

/// TLS on the postgres-dialing edge (`ELEF_SERVER_TLS_*`).
#[derive(Debug, Clone)]
pub struct TlsServerConfig {
    /// `ELEF_SERVER_TLS_SSLMODE`, default `prefer`.
    pub sslmode: ServerSslMode,
    /// `ELEF_SERVER_TLS_CA`, default `webpki`.
    pub ca: ServerTlsCa,
    /// `ELEF_SERVER_TLS_MIN_PROTOCOL`, default `1.2`.
    pub min_protocol: TlsMinProtocol,
}

/// Admin console credentials (`ELEF_ADMIN_USER` / `ELEF_ADMIN_PASSWORD`).
/// Admin is disabled unless both are set.
#[derive(Clone)]
pub struct AdminConfig {
    /// `ELEF_ADMIN_USER`.
    pub user: Option<String>,
    /// `ELEF_ADMIN_PASSWORD`.
    pub password: Option<RedactedString>,
}

impl AdminConfig {
    /// Whether the admin console is enabled (both user and password set).
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.user.is_some() && self.password.is_some()
    }
}

impl std::fmt::Debug for AdminConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminConfig")
            .field("user", &self.user)
            .field("password", &self.password)
            .field("enabled", &self.enabled())
            .finish()
    }
}

/// Observability HTTP listener (`ELEF_HTTP_PORT`, default `9127`).
#[derive(Debug, Clone)]
pub struct HttpConfig {
    /// Port for `/metrics`, `/livez`, `/readyz`.
    pub port: u16,
}

/// Multi-replica cancel broadcast (`ELEF_PEER_DNS`, `ELEF_CANCEL_WAIT_TIMEOUT`).
#[derive(Debug, Clone)]
pub struct CancelConfig {
    /// `ELEF_PEER_DNS` — headless service name to resolve peer replicas
    /// through. Unset means single-replica mode (unknown cancel keys are
    /// dropped rather than broadcast).
    pub peer_dns: Option<String>,
    /// `ELEF_CANCEL_WAIT_TIMEOUT`, default `10s`.
    pub wait_timeout: Duration,
}

/// Logging output format (`ELEF_LOG_FORMAT`).
#[derive(Debug, Clone)]
pub struct LogConfig {
    /// `ELEF_LOG_FORMAT`, default `text`.
    pub format: LogFormat,
}

impl Config {
    /// Parse and validate configuration from the real process environment.
    ///
    /// Thin wrapper around [`Config::from_env_map`]; prefer the map form in
    /// tests so parsing stays hermetic.
    pub fn from_env() -> Result<Self, ConfigError> {
        let map: HashMap<String, String> = std::env::vars().collect();
        Self::from_env_map(&map)
    }

    /// Parse and validate configuration from an injected `ELEF_*` env map.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on any malformed value, missing required
    /// setting, failed cross-field validation, or unrecognized `ELEF_*` var
    /// (an `ELEF_X_` prefix opts a var out of that last check).
    pub fn from_env_map(map: &HashMap<String, String>) -> Result<Self, ConfigError> {
        reject_unknown_vars(map)?;

        let server = ServerConfig::parse(map)?;
        let pool = PoolConfig::parse(map)?;
        let timeouts = TimeoutConfig::parse(map)?;
        let client_auth = ClientAuthConfig::parse(map)?;
        let tls_client = TlsClientConfig::parse(map)?;
        let tls_server = TlsServerConfig::parse(map)?;
        let admin = AdminConfig::parse(map);
        let http = HttpConfig::parse(map)?;
        let cancel = CancelConfig::parse(map)?;
        let log = LogConfig::parse(map)?;

        let listen_addr = match get(map, "ELEF_LISTEN_ADDR") {
            Some(v) => parse_socket_addr("ELEF_LISTEN_ADDR", v)?,
            None => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 6432),
        };
        let unix_socket_dir = get(map, "ELEF_UNIX_SOCKET_DIR").map(PathBuf::from);
        let so_reuseport = match get(map, "ELEF_SO_REUSEPORT") {
            Some(v) => parse_bool("ELEF_SO_REUSEPORT", v)?,
            None => false,
        };

        let config = Config {
            listen_addr,
            unix_socket_dir,
            so_reuseport,
            server,
            pool,
            timeouts,
            client_auth,
            tls_client,
            tls_server,
            admin,
            http,
            cancel,
            log,
        };

        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.pool.min_pool_size > self.pool.pool_size {
            return Err(ConfigError::validation(format!(
                "ELEF_MIN_POOL_SIZE ({}) must be <= ELEF_POOL_SIZE ({})",
                self.pool.min_pool_size, self.pool.pool_size
            )));
        }

        let admin_user_set = self.admin.user.is_some();
        let admin_pass_set = self.admin.password.is_some();
        if admin_user_set != admin_pass_set {
            return Err(ConfigError::validation(
                "ELEF_ADMIN_USER and ELEF_ADMIN_PASSWORD must both be set to enable the admin console (or both left unset to disable it)",
            ));
        }

        if self.client_auth.auth_type != AuthType::Trust {
            if self.client_auth.auth_user.is_none() {
                return Err(ConfigError::missing(format!(
                    "ELEF_AUTH_USER is required when ELEF_AUTH_TYPE={:?} (not trust)",
                    self.client_auth.auth_type
                )));
            }
            if self.client_auth.auth_password.is_none() {
                return Err(ConfigError::missing(format!(
                    "ELEF_AUTH_PASSWORD is required when ELEF_AUTH_TYPE={:?} (not trust)",
                    self.client_auth.auth_type
                )));
            }
        }

        Ok(())
    }
}

fn reject_unknown_vars(map: &HashMap<String, String>) -> Result<(), ConfigError> {
    let mut unknown: Vec<String> = map
        .keys()
        .filter(|k| k.starts_with("ELEF_"))
        .filter(|k| !k.starts_with(ESCAPE_PREFIX))
        .filter(|k| !KNOWN_VARS.contains(&k.as_str()))
        .cloned()
        .collect();
    if unknown.is_empty() {
        return Ok(());
    }
    unknown.sort();
    Err(ConfigError::UnknownVars(unknown))
}

impl ServerConfig {
    fn parse(map: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let url_parts = match get(map, "ELEF_DATABASE_URL") {
            Some(raw) => Some(parse_database_url(raw)?),
            None => None,
        };

        let host = get(map, "ELEF_SERVER_HOST")
            .map(str::to_string)
            .or_else(|| url_parts.as_ref().and_then(|p| p.host.clone()));
        let dbname = get(map, "ELEF_SERVER_DBNAME")
            .map(str::to_string)
            .or_else(|| url_parts.as_ref().and_then(|p| p.dbname.clone()));
        let user = get(map, "ELEF_SERVER_USER")
            .map(str::to_string)
            .or_else(|| url_parts.as_ref().and_then(|p| p.user.clone()));
        let password = get(map, "ELEF_SERVER_PASSWORD")
            .map(str::to_string)
            .or_else(|| url_parts.as_ref().and_then(|p| p.password.clone()));
        let port = match get(map, "ELEF_SERVER_PORT") {
            Some(v) => Some(parse_uint::<u16>("ELEF_SERVER_PORT", v)?),
            None => url_parts.as_ref().and_then(|p| p.port),
        };

        let (Some(host), Some(dbname), Some(user)) = (host, dbname, user) else {
            return Err(ConfigError::missing(
                "must set ELEF_DATABASE_URL, or all of ELEF_SERVER_HOST, ELEF_SERVER_DBNAME, ELEF_SERVER_USER",
            ));
        };

        let round_robin = match get(map, "ELEF_SERVER_ROUND_ROBIN") {
            Some(v) => parse_bool("ELEF_SERVER_ROUND_ROBIN", v)?,
            None => false,
        };

        let keepalive = TcpKeepaliveConfig::parse(map)?;

        Ok(ServerConfig {
            host,
            port: port.unwrap_or(5432),
            dbname,
            user,
            password: password.map(RedactedString::from),
            round_robin,
            keepalive,
        })
    }
}

impl TcpKeepaliveConfig {
    fn parse(map: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let enabled = match get(map, "ELEF_TCP_KEEPALIVE") {
            Some(v) => parse_bool("ELEF_TCP_KEEPALIVE", v)?,
            None => true,
        };
        let keepcnt = get(map, "ELEF_TCP_KEEPCNT")
            .map(|v| parse_uint::<u32>("ELEF_TCP_KEEPCNT", v))
            .transpose()?;
        let keepidle = get(map, "ELEF_TCP_KEEPIDLE")
            .map(|v| parse_duration("ELEF_TCP_KEEPIDLE", v))
            .transpose()?;
        let keepintvl = get(map, "ELEF_TCP_KEEPINTVL")
            .map(|v| parse_duration("ELEF_TCP_KEEPINTVL", v))
            .transpose()?;
        Ok(TcpKeepaliveConfig {
            enabled,
            keepcnt,
            keepidle,
            keepintvl,
        })
    }
}

impl PoolConfig {
    fn parse(map: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let mode = match get(map, "ELEF_POOL_MODE") {
            Some(v) => parse_enum("ELEF_POOL_MODE", v)?,
            None => PoolMode::default(),
        };
        let pool_size = match get(map, "ELEF_POOL_SIZE") {
            Some(v) => parse_uint::<u32>("ELEF_POOL_SIZE", v)?,
            None => 20,
        };
        let min_pool_size = match get(map, "ELEF_MIN_POOL_SIZE") {
            Some(v) => parse_uint::<u32>("ELEF_MIN_POOL_SIZE", v)?,
            None => 0,
        };
        let reserve_pool_size = match get(map, "ELEF_RESERVE_POOL_SIZE") {
            Some(v) => parse_uint::<u32>("ELEF_RESERVE_POOL_SIZE", v)?,
            None => 0,
        };
        let max_client_conn = match get(map, "ELEF_MAX_CLIENT_CONN") {
            Some(v) => parse_uint::<u32>("ELEF_MAX_CLIENT_CONN", v)?,
            None => 100,
        };
        let server_reset_query = get(map, "ELEF_SERVER_RESET_QUERY")
            .map_or_else(|| "DISCARD ALL".to_string(), str::to_string);
        let server_reset_query_always = match get(map, "ELEF_SERVER_RESET_QUERY_ALWAYS") {
            Some(v) => parse_bool("ELEF_SERVER_RESET_QUERY_ALWAYS", v)?,
            None => false,
        };
        let max_prepared_statements = match get(map, "ELEF_MAX_PREPARED_STATEMENTS") {
            Some(v) => parse_uint::<u32>("ELEF_MAX_PREPARED_STATEMENTS", v)?,
            None => 200,
        };
        let ignore_startup_parameters = get(map, "ELEF_IGNORE_STARTUP_PARAMETERS")
            .map(parse_comma_list)
            .unwrap_or_default();
        let track_extra_parameters = get(map, "ELEF_TRACK_EXTRA_PARAMETERS")
            .map_or_else(|| vec!["IntervalStyle".to_string()], parse_comma_list);

        Ok(PoolConfig {
            mode,
            pool_size,
            min_pool_size,
            reserve_pool_size,
            max_client_conn,
            server_reset_query,
            server_reset_query_always,
            max_prepared_statements,
            ignore_startup_parameters,
            track_extra_parameters,
        })
    }
}

impl TimeoutConfig {
    // These default durations are the exact per-second values documented in
    // DESIGN.md's config reference; writing them as e.g. `2 * 60` instead of
    // `120` would obscure the doc/code correspondence.
    #[allow(clippy::duration_suboptimal_units)]
    fn parse(map: &HashMap<String, String>) -> Result<Self, ConfigError> {
        fn opt_or(
            map: &HashMap<String, String>,
            var: &str,
            default: Duration,
        ) -> Result<Duration, ConfigError> {
            match get(map, var) {
                Some(v) => parse_duration(var, v),
                None => Ok(default),
            }
        }
        fn disabled_or_none(
            map: &HashMap<String, String>,
            var: &str,
        ) -> Result<Option<Duration>, ConfigError> {
            match get(map, var) {
                Some(v) => parse_duration_opt(var, v),
                None => Ok(None),
            }
        }

        Ok(TimeoutConfig {
            query_timeout: disabled_or_none(map, "ELEF_QUERY_TIMEOUT")?,
            query_wait_timeout: opt_or(map, "ELEF_QUERY_WAIT_TIMEOUT", Duration::from_secs(120))?,
            client_idle_timeout: disabled_or_none(map, "ELEF_CLIENT_IDLE_TIMEOUT")?,
            idle_transaction_timeout: disabled_or_none(map, "ELEF_IDLE_TRANSACTION_TIMEOUT")?,
            transaction_timeout: disabled_or_none(map, "ELEF_TRANSACTION_TIMEOUT")?,
            client_login_timeout: opt_or(
                map,
                "ELEF_CLIENT_LOGIN_TIMEOUT",
                Duration::from_secs(60),
            )?,
            server_connect_timeout: opt_or(
                map,
                "ELEF_SERVER_CONNECT_TIMEOUT",
                Duration::from_secs(15),
            )?,
            server_login_retry: opt_or(map, "ELEF_SERVER_LOGIN_RETRY", Duration::from_secs(15))?,
            server_idle_timeout: opt_or(map, "ELEF_SERVER_IDLE_TIMEOUT", Duration::from_secs(600))?,
            server_lifetime: opt_or(map, "ELEF_SERVER_LIFETIME", Duration::from_secs(3600))?,
            server_check_delay: opt_or(map, "ELEF_SERVER_CHECK_DELAY", Duration::from_secs(30))?,
            reserve_pool_timeout: opt_or(map, "ELEF_RESERVE_POOL_TIMEOUT", Duration::from_secs(5))?,
        })
    }
}

impl ClientAuthConfig {
    fn parse(map: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let auth_type = match get(map, "ELEF_AUTH_TYPE") {
            Some(v) => parse_enum("ELEF_AUTH_TYPE", v)?,
            None => AuthType::default(),
        };
        let auth_user = get(map, "ELEF_AUTH_USER").map(str::to_string);
        let auth_password = get(map, "ELEF_AUTH_PASSWORD").map(StoredSecret::parse);

        Ok(ClientAuthConfig {
            auth_type,
            auth_user,
            auth_password,
        })
    }
}

impl TlsClientConfig {
    fn parse(map: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let sslmode = match get(map, "ELEF_CLIENT_TLS_SSLMODE") {
            Some(v) => parse_enum("ELEF_CLIENT_TLS_SSLMODE", v)?,
            None => ClientSslMode::default(),
        };
        let key_file = get(map, "ELEF_CLIENT_TLS_KEY_FILE").map(PathBuf::from);
        let cert_file = get(map, "ELEF_CLIENT_TLS_CERT_FILE").map(PathBuf::from);
        let min_protocol = match get(map, "ELEF_CLIENT_TLS_MIN_PROTOCOL") {
            Some(v) => parse_enum("ELEF_CLIENT_TLS_MIN_PROTOCOL", v)?,
            None => TlsMinProtocol::default(),
        };

        Ok(TlsClientConfig {
            sslmode,
            key_file,
            cert_file,
            min_protocol,
        })
    }
}

impl TlsServerConfig {
    fn parse(map: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let sslmode = match get(map, "ELEF_SERVER_TLS_SSLMODE") {
            Some(v) => parse_enum("ELEF_SERVER_TLS_SSLMODE", v)?,
            None => ServerSslMode::default(),
        };
        let ca = match get(map, "ELEF_SERVER_TLS_CA") {
            Some(v) => parse_enum("ELEF_SERVER_TLS_CA", v)?,
            None => ServerTlsCa::default(),
        };
        let min_protocol = match get(map, "ELEF_SERVER_TLS_MIN_PROTOCOL") {
            Some(v) => parse_enum("ELEF_SERVER_TLS_MIN_PROTOCOL", v)?,
            None => TlsMinProtocol::default(),
        };

        Ok(TlsServerConfig {
            sslmode,
            ca,
            min_protocol,
        })
    }
}

impl AdminConfig {
    fn parse(map: &HashMap<String, String>) -> Self {
        AdminConfig {
            user: get(map, "ELEF_ADMIN_USER").map(str::to_string),
            password: get(map, "ELEF_ADMIN_PASSWORD").map(|v| RedactedString::from(v.to_string())),
        }
    }
}

impl HttpConfig {
    fn parse(map: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let port = match get(map, "ELEF_HTTP_PORT") {
            Some(v) => parse_uint::<u16>("ELEF_HTTP_PORT", v)?,
            None => 9127,
        };
        Ok(HttpConfig { port })
    }
}

impl CancelConfig {
    fn parse(map: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let peer_dns = get(map, "ELEF_PEER_DNS").map(str::to_string);
        let wait_timeout = match get(map, "ELEF_CANCEL_WAIT_TIMEOUT") {
            Some(v) => parse_duration("ELEF_CANCEL_WAIT_TIMEOUT", v)?,
            None => Duration::from_secs(10),
        };
        Ok(CancelConfig {
            peer_dns,
            wait_timeout,
        })
    }
}

impl LogConfig {
    fn parse(map: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let format = match get(map, "ELEF_LOG_FORMAT") {
            Some(v) => parse_enum("ELEF_LOG_FORMAT", v)?,
            None => LogFormat::default(),
        };
        Ok(LogConfig { format })
    }
}

#[cfg(test)]
mod tests;
