//! Whole-`Config::from_env_map` integration tests. Per-parser edge cases
//! (enum variants, URL sugar internals, duration/bool forms) live as unit
//! tests alongside their implementations in `types.rs`, `url.rs`,
//! `parse.rs`, and `secret.rs`.

// Test durations mirror the plain-seconds defaults documented in
// DESIGN.md; not worth expressing as multiplication just to satisfy this
// pedantic lint.
#![allow(clippy::duration_suboptimal_units)]

use super::*;

fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn minimal() -> HashMap<String, String> {
    map(&[
        ("ELEF_SERVER_HOST", "db.internal"),
        ("ELEF_SERVER_DBNAME", "appdb"),
        ("ELEF_SERVER_USER", "appuser"),
    ])
}

#[test]
fn defaults_only_happy_path() {
    let cfg = Config::from_env_map(&minimal()).expect("minimal config should parse");

    assert_eq!(cfg.listen_addr, "0.0.0.0:6432".parse().unwrap());
    assert_eq!(cfg.unix_socket_dir, None);
    assert!(!cfg.so_reuseport);

    assert_eq!(cfg.server.host, "db.internal");
    assert_eq!(cfg.server.port, 5432);
    assert_eq!(cfg.server.dbname, "appdb");
    assert_eq!(cfg.server.user, "appuser");
    assert!(cfg.server.password.is_none());
    assert!(!cfg.server.round_robin);
    assert!(cfg.server.keepalive.enabled);

    assert_eq!(cfg.pool.mode, PoolMode::Transaction);
    assert_eq!(cfg.pool.pool_size, 20);
    assert_eq!(cfg.pool.min_pool_size, 0);
    assert_eq!(cfg.pool.reserve_pool_size, 0);
    assert_eq!(cfg.pool.max_client_conn, 100);
    assert_eq!(cfg.pool.server_reset_query, "DISCARD ALL");
    assert!(!cfg.pool.server_reset_query_always);
    assert_eq!(cfg.pool.max_prepared_statements, 200);
    assert!(cfg.pool.ignore_startup_parameters.is_empty());
    assert_eq!(
        cfg.pool.track_extra_parameters,
        vec!["IntervalStyle".to_string()]
    );

    assert_eq!(cfg.timeouts.query_timeout, None);
    assert_eq!(cfg.timeouts.query_wait_timeout, Duration::from_secs(120));
    assert_eq!(cfg.timeouts.client_idle_timeout, None);
    assert_eq!(cfg.timeouts.idle_transaction_timeout, None);
    assert_eq!(cfg.timeouts.transaction_timeout, None);
    assert_eq!(cfg.timeouts.client_login_timeout, Duration::from_secs(60));
    assert_eq!(cfg.timeouts.server_connect_timeout, Duration::from_secs(15));
    assert_eq!(cfg.timeouts.server_login_retry, Duration::from_secs(15));
    assert_eq!(cfg.timeouts.server_idle_timeout, Duration::from_secs(600));
    assert_eq!(cfg.timeouts.server_lifetime, Duration::from_secs(3600));
    assert_eq!(cfg.timeouts.server_check_delay, Duration::from_secs(30));
    assert_eq!(cfg.timeouts.reserve_pool_timeout, Duration::from_secs(5));

    assert_eq!(cfg.client_auth.auth_type, AuthType::Trust);
    assert_eq!(cfg.client_auth.auth_user, None);
    assert!(cfg.client_auth.auth_password.is_none());

    assert_eq!(cfg.tls_client.sslmode, ClientSslMode::Allow);
    assert_eq!(cfg.tls_client.min_protocol, TlsMinProtocol::V1_2);
    assert_eq!(cfg.tls_server.sslmode, ServerSslMode::Prefer);
    assert_eq!(cfg.tls_server.ca, ServerTlsCa::Webpki);
    assert_eq!(cfg.tls_server.min_protocol, TlsMinProtocol::V1_2);

    assert!(!cfg.admin.enabled());
    assert_eq!(cfg.http.port, 9127);
    assert_eq!(cfg.cancel.peer_dns, None);
    assert_eq!(cfg.cancel.wait_timeout, Duration::from_secs(10));
    assert_eq!(cfg.log.format, LogFormat::Text);
}

#[test]
fn missing_server_identity_is_an_error() {
    let err = Config::from_env_map(&HashMap::new()).unwrap_err();
    assert!(matches!(err, ConfigError::MissingRequired(_)));
}

// --- ELEF_DATABASE_URL sugar, end to end ---------------------------------

#[test]
fn database_url_populates_server_config() {
    let m = map(&[(
        "ELEF_DATABASE_URL",
        "postgres://alice:s3cr3t@db.internal:5433/appdb?sslmode=require",
    )]);
    let cfg = Config::from_env_map(&m).unwrap();
    assert_eq!(cfg.server.host, "db.internal");
    assert_eq!(cfg.server.port, 5433);
    assert_eq!(cfg.server.dbname, "appdb");
    assert_eq!(cfg.server.user, "alice");
    assert_eq!(cfg.server.password.unwrap().expose(), "s3cr3t");
}

#[test]
fn database_url_without_port_defaults_to_5432() {
    let m = map(&[("ELEF_DATABASE_URL", "postgres://alice:pw@db.internal/appdb")]);
    let cfg = Config::from_env_map(&m).unwrap();
    assert_eq!(cfg.server.port, 5432);
}

#[test]
fn explicit_server_vars_override_url_components() {
    let m = map(&[
        (
            "ELEF_DATABASE_URL",
            "postgres://alice:s3cr3t@db.internal:5433/appdb",
        ),
        ("ELEF_SERVER_HOST", "override-host"),
        ("ELEF_SERVER_PORT", "6543"),
        ("ELEF_SERVER_DBNAME", "override-db"),
        ("ELEF_SERVER_USER", "override-user"),
        ("ELEF_SERVER_PASSWORD", "override-pass"),
    ]);
    let cfg = Config::from_env_map(&m).unwrap();
    assert_eq!(cfg.server.host, "override-host");
    assert_eq!(cfg.server.port, 6543);
    assert_eq!(cfg.server.dbname, "override-db");
    assert_eq!(cfg.server.user, "override-user");
    assert_eq!(cfg.server.password.unwrap().expose(), "override-pass");
}

#[test]
fn database_url_password_is_percent_decoded() {
    let m = map(&[(
        "ELEF_DATABASE_URL",
        "postgres://alice:p%40ss@db.internal/appdb",
    )]);
    let cfg = Config::from_env_map(&m).unwrap();
    assert_eq!(cfg.server.password.unwrap().expose(), "p@ss");
}

#[test]
fn database_url_malformed_is_reported() {
    let m = map(&[("ELEF_DATABASE_URL", "not-a-url")]);
    let err = Config::from_env_map(&m).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDatabaseUrl { .. }));
}

// --- durations -------------------------------------------------------------

#[test]
fn duration_bare_int_form() {
    let mut m = minimal();
    m.insert("ELEF_SERVER_IDLE_TIMEOUT".to_string(), "45".to_string());
    let cfg = Config::from_env_map(&m).unwrap();
    assert_eq!(cfg.timeouts.server_idle_timeout, Duration::from_secs(45));
}

#[test]
fn duration_humantime_form() {
    let mut m = minimal();
    m.insert("ELEF_SERVER_IDLE_TIMEOUT".to_string(), "5m".to_string());
    let cfg = Config::from_env_map(&m).unwrap();
    assert_eq!(cfg.timeouts.server_idle_timeout, Duration::from_secs(300));
}

#[test]
fn duration_zero_means_disabled_for_option_fields() {
    let mut m = minimal();
    m.insert("ELEF_QUERY_TIMEOUT".to_string(), "0".to_string());
    m.insert("ELEF_CLIENT_IDLE_TIMEOUT".to_string(), "0".to_string());
    let cfg = Config::from_env_map(&m).unwrap();
    assert_eq!(cfg.timeouts.query_timeout, None);
    assert_eq!(cfg.timeouts.client_idle_timeout, None);

    m.insert("ELEF_QUERY_TIMEOUT".to_string(), "30".to_string());
    let cfg = Config::from_env_map(&m).unwrap();
    assert_eq!(cfg.timeouts.query_timeout, Some(Duration::from_secs(30)));
}

#[test]
fn duration_garbage_is_reported() {
    let mut m = minimal();
    m.insert("ELEF_SERVER_IDLE_TIMEOUT".to_string(), "banana".to_string());
    let err = Config::from_env_map(&m).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("ELEF_SERVER_IDLE_TIMEOUT"));
    assert!(msg.contains("banana"));
}

// --- secret format detection + Debug redaction -----------------------------

#[test]
fn auth_password_scram_detected_and_redacted() {
    let mut m = minimal();
    m.insert("ELEF_AUTH_TYPE".to_string(), "scram-sha-256".to_string());
    m.insert("ELEF_AUTH_USER".to_string(), "appuser".to_string());
    m.insert(
        "ELEF_AUTH_PASSWORD".to_string(),
        "SCRAM-SHA-256$4096:c2FsdA==$storedkey:serverkey".to_string(),
    );
    let cfg = Config::from_env_map(&m).unwrap();
    assert!(matches!(
        cfg.client_auth.auth_password,
        Some(StoredSecret::ScramSha256(_))
    ));
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("storedkey"));
    assert!(!dbg.contains("serverkey"));
    assert!(!dbg.contains("c2FsdA"));
}

#[test]
fn auth_password_md5_detected_and_redacted() {
    let hash = "a".repeat(32);
    let mut m = minimal();
    m.insert("ELEF_AUTH_TYPE".to_string(), "md5".to_string());
    m.insert("ELEF_AUTH_USER".to_string(), "appuser".to_string());
    m.insert("ELEF_AUTH_PASSWORD".to_string(), format!("md5{hash}"));
    let cfg = Config::from_env_map(&m).unwrap();
    assert!(matches!(
        cfg.client_auth.auth_password,
        Some(StoredSecret::Md5(_))
    ));
    assert!(!format!("{cfg:?}").contains(&hash));
}

#[test]
fn auth_password_plain_detected_and_redacted() {
    let mut m = minimal();
    m.insert("ELEF_AUTH_TYPE".to_string(), "plain".to_string());
    m.insert("ELEF_AUTH_USER".to_string(), "appuser".to_string());
    m.insert("ELEF_AUTH_PASSWORD".to_string(), "hunter2".to_string());
    let cfg = Config::from_env_map(&m).unwrap();
    assert!(matches!(
        cfg.client_auth.auth_password,
        Some(StoredSecret::Plain(_))
    ));
    assert!(!format!("{cfg:?}").contains("hunter2"));
}

#[test]
fn server_and_admin_passwords_redacted_in_debug() {
    let mut m = minimal();
    m.insert(
        "ELEF_SERVER_PASSWORD".to_string(),
        "backend-secret".to_string(),
    );
    m.insert("ELEF_ADMIN_USER".to_string(), "admin".to_string());
    m.insert(
        "ELEF_ADMIN_PASSWORD".to_string(),
        "admin-secret".to_string(),
    );
    let cfg = Config::from_env_map(&m).unwrap();
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("backend-secret"));
    assert!(!dbg.contains("admin-secret"));
    assert!(dbg.contains("<redacted>"));
}

// --- unknown vars + escape hatch --------------------------------------------

#[test]
fn unknown_elef_var_is_rejected() {
    let mut m = minimal();
    m.insert("ELEF_TOTALLY_MADE_UP".to_string(), "1".to_string());
    let err = Config::from_env_map(&m).unwrap_err();
    match err {
        ConfigError::UnknownVars(vars) => {
            assert_eq!(vars, vec!["ELEF_TOTALLY_MADE_UP".to_string()]);
        }
        other => panic!("expected UnknownVars, got {other:?}"),
    }
}

#[test]
fn escape_prefix_is_ignored() {
    let mut m = minimal();
    m.insert(
        "ELEF_X_SOME_WRAPPER_VAR".to_string(),
        "whatever".to_string(),
    );
    Config::from_env_map(&m).expect("ELEF_X_ prefixed vars must never be flagged as unknown");
}

#[test]
fn non_elef_vars_are_never_flagged() {
    let mut m = minimal();
    m.insert("PATH".to_string(), "/usr/bin".to_string());
    m.insert("HOME".to_string(), "/home/x".to_string());
    Config::from_env_map(&m).expect("non-ELEF_ vars must be ignored entirely");
}

// --- booleans ---------------------------------------------------------------

#[test]
fn boolean_forms_all_accepted() {
    for (val, expected) in [
        ("1", true),
        ("true", true),
        ("TRUE", true),
        ("on", true),
        ("ON", true),
        ("0", false),
        ("false", false),
        ("FALSE", false),
        ("off", false),
        ("OFF", false),
    ] {
        let mut m = minimal();
        m.insert("ELEF_SO_REUSEPORT".to_string(), val.to_string());
        let cfg =
            Config::from_env_map(&m).unwrap_or_else(|e| panic!("value {val:?} should parse: {e}"));
        assert_eq!(cfg.so_reuseport, expected, "value {val:?}");
    }
}

#[test]
fn boolean_rejects_unrecognized_form() {
    let mut m = minimal();
    m.insert("ELEF_SO_REUSEPORT".to_string(), "yes".to_string());
    let err = Config::from_env_map(&m).unwrap_err();
    assert!(err.to_string().contains("ELEF_SO_REUSEPORT"));
}

// --- validation failures -----------------------------------------------------

#[test]
fn min_pool_size_exceeding_pool_size_is_rejected() {
    let mut m = minimal();
    m.insert("ELEF_POOL_SIZE".to_string(), "5".to_string());
    m.insert("ELEF_MIN_POOL_SIZE".to_string(), "10".to_string());
    let err = Config::from_env_map(&m).unwrap_err();
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn min_pool_size_equal_to_pool_size_is_allowed() {
    let mut m = minimal();
    m.insert("ELEF_POOL_SIZE".to_string(), "5".to_string());
    m.insert("ELEF_MIN_POOL_SIZE".to_string(), "5".to_string());
    Config::from_env_map(&m).expect("min == pool size should be valid");
}

#[test]
fn admin_requires_both_user_and_password() {
    let mut m = minimal();
    m.insert("ELEF_ADMIN_USER".to_string(), "admin".to_string());
    let err = Config::from_env_map(&m).unwrap_err();
    assert!(matches!(err, ConfigError::Validation(_)));

    let mut m = minimal();
    m.insert("ELEF_ADMIN_PASSWORD".to_string(), "secret".to_string());
    let err = Config::from_env_map(&m).unwrap_err();
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn admin_enabled_when_both_set() {
    let mut m = minimal();
    m.insert("ELEF_ADMIN_USER".to_string(), "admin".to_string());
    m.insert("ELEF_ADMIN_PASSWORD".to_string(), "secret".to_string());
    let cfg = Config::from_env_map(&m).unwrap();
    assert!(cfg.admin.enabled());
}

#[test]
fn non_trust_auth_requires_user_and_password() {
    let mut m = minimal();
    m.insert("ELEF_AUTH_TYPE".to_string(), "md5".to_string());
    let err = Config::from_env_map(&m).unwrap_err();
    assert!(matches!(err, ConfigError::MissingRequired(_)));

    let mut m = minimal();
    m.insert("ELEF_AUTH_TYPE".to_string(), "md5".to_string());
    m.insert("ELEF_AUTH_USER".to_string(), "appuser".to_string());
    let err = Config::from_env_map(&m).unwrap_err();
    assert!(matches!(err, ConfigError::MissingRequired(_)));
}

#[test]
fn negative_pool_size_is_rejected() {
    let mut m = minimal();
    m.insert("ELEF_POOL_SIZE".to_string(), "-5".to_string());
    let err = Config::from_env_map(&m).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("ELEF_POOL_SIZE"));
    assert!(msg.contains("-5"));
}

#[test]
fn bad_enum_values_are_reported_with_var_and_value() {
    let cases: &[(&str, &str)] = &[
        ("ELEF_POOL_MODE", "bogus"),
        ("ELEF_CLIENT_TLS_SSLMODE", "bogus"),
        ("ELEF_SERVER_TLS_SSLMODE", "bogus"),
        ("ELEF_AUTH_TYPE", "bogus"),
        ("ELEF_LOG_FORMAT", "bogus"),
    ];
    for (var, val) in cases {
        let mut m = minimal();
        m.insert((*var).to_string(), (*val).to_string());
        let err = Config::from_env_map(&m).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains(var), "expected {var} in {msg:?}");
        assert!(msg.contains(val), "expected {val} in {msg:?}");
    }
}

#[test]
fn malformed_listen_addr_is_reported() {
    let mut m = minimal();
    m.insert("ELEF_LISTEN_ADDR".to_string(), "not-an-addr".to_string());
    let err = Config::from_env_map(&m).unwrap_err();
    assert!(err.to_string().contains("ELEF_LISTEN_ADDR"));
}

// --- comma lists -------------------------------------------------------------

#[test]
fn comma_list_envs_parsed() {
    let mut m = minimal();
    m.insert(
        "ELEF_IGNORE_STARTUP_PARAMETERS".to_string(),
        "extra_float_digits, foo".to_string(),
    );
    m.insert(
        "ELEF_TRACK_EXTRA_PARAMETERS".to_string(),
        "search_path".to_string(),
    );
    let cfg = Config::from_env_map(&m).unwrap();
    assert_eq!(
        cfg.pool.ignore_startup_parameters,
        vec!["extra_float_digits".to_string(), "foo".to_string()]
    );
    assert_eq!(
        cfg.pool.track_extra_parameters,
        vec!["search_path".to_string()]
    );
}

#[test]
fn always_tracked_parameters_constant() {
    assert_eq!(
        ALWAYS_TRACKED_PARAMETERS,
        &[
            "client_encoding",
            "datestyle",
            "timezone",
            "standard_conforming_strings",
            "application_name"
        ]
    );
}
