//! The admin console: a virtual `pgbouncer`/`elef` "database" that speaks
//! simple query protocol only, authenticated separately from the real
//! backend (`docs/DESIGN.md` § Admin console).
//!
//! `session.rs` routes here *before* its normal `database` validation, as
//! soon as the requested `database` startup parameter is `pgbouncer` or
//! `elef` — see [`is_admin_database`]. The `ELEF_ADMIN_USER`/
//! `ELEF_ADMIN_PASSWORD` enabled-gate is the caller's responsibility
//! ([`run`] assumes it's already been checked); everything from the
//! cleartext password exchange onward lives here.
//!
//! ## Dispatch design
//!
//! One dispatch function (`dispatch`) matches the whitespace-split,
//! uppercased, semicolon-trimmed query text against a fixed set of known
//! commands and returns whether the session should close after replying
//! (`true` for every `SHUTDOWN` variant — see the note on that below).
//! Every branch writes its own result (a `RowDescription`/`DataRow`s/
//! `CommandComplete` for `SHOW ...`, a bare `CommandComplete` for an action
//! command, or an `ErrorResponse`) and the caller uniformly appends
//! `ReadyForQuery(Idle)` afterward — see [`run`]'s main loop. This keeps
//! every command's happy path *and* error path converging on the same
//! "never wedge the connection" guarantee without each arm having to
//! remember to send `ReadyForQuery` itself.
//!
//! `SHUTDOWN` (any variant) ends the *admin session's own task* right after
//! replying, rather than looping back to wait for another query. This
//! matters for the drain path (`docs/DESIGN.md` § Lifecycle): the admin
//! session is just another entry in `elef`'s session `JoinSet`, and the
//! drain loop in `crates/elef/src/lib.rs` waits for every session to finish
//! naturally. An admin session that replied to `SHUTDOWN` and then sat
//! waiting for its next query would block that drain forever.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use elef_proto::backend::{
    Authentication, BackendKeyData, ErrorFields, ParameterStatus, ReadyForQuery, TxnStatus,
    encode_error_response, encode_notice_response,
};
use elef_proto::encode::{encode_command_complete, encode_data_row, encode_row_description};
use elef_proto::error::ProtoError;
use elef_proto::frame::{Decoder, Frame};
use elef_proto::frontend::{FrontendMessage, parse_frontend};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tracing::info;

use crate::config::Config;
use crate::directory::SessionDirectory;
use crate::pool::PoolHandle;
use crate::tls::ClientStream;

/// The two virtual "database" names that route a connection to the admin
/// console instead of the real backend (`docs/DESIGN.md` § Admin console).
const ADMIN_DATABASE_NAMES: [&str; 2] = ["pgbouncer", "elef"];

/// Whether `database` (the client's requested startup `database` parameter)
/// should be routed to the admin console rather than the real backend.
///
/// Called by `session.rs` before its normal database-name validation.
#[must_use]
pub fn is_admin_database(database: &str) -> bool {
    ADMIN_DATABASE_NAMES.contains(&database)
}

/// Bounds how long `WAIT_CLOSE` polls the pool before giving up and
/// reporting a timeout — not a `docs/DESIGN.md`-documented knob, just a
/// sanity bound so a stuck pool can't wedge the admin session forever.
const WAIT_CLOSE_TIMEOUT: Duration = Duration::from_secs(30);
/// Poll interval for `WAIT_CLOSE`.
const WAIT_CLOSE_POLL: Duration = Duration::from_millis(50);

/// Everything an admin console session needs beyond the connection itself,
/// bundled so [`run`] and `dispatch` don't have to carry five-plus loose
/// parameters each.
///
/// Built once per admin session by `session.rs` (which already owns every
/// field via its own parameters).
pub struct AdminContext {
    /// The full configuration, rendered (with secrets redacted) by `SHOW
    /// CONFIG` and consulted by `SHOW DATABASES`.
    pub config: Arc<Config>,
    /// Handle to the pool actor — `SHOW POOLS`/`SHOW SERVERS`/`SHOW LISTS`,
    /// `PAUSE`/`RESUME`, and `KILL`'s idle-connection close all go through
    /// this.
    pub pool: PoolHandle,
    /// The live client-session registry — `SHOW CLIENTS`, `KILL`,
    /// `KILL_CLIENT <id>`.
    pub directory: Arc<SessionDirectory>,
    /// Triggers elef's shutdown/drain sequence (`docs/DESIGN.md` §
    /// Lifecycle) — `SHUTDOWN`/`SHUTDOWN WAIT_FOR_CLIENTS`/`SHUTDOWN
    /// IMMEDIATE`. See `crates/elef/src/lib.rs`'s `serve()` for how this
    /// sender's receiver is merged into the main accept-loop `select!`.
    pub shutdown: watch::Sender<bool>,
}

/// Errors that can end an admin console session before a clean
/// `ErrorResponse`/`ReadyForQuery` could be sent — transport failures only.
///
/// Every protocol-level rejection (bad command, wrong password, extended
/// query protocol) is reported to the client and the loop continues.
#[derive(Debug, Error)]
pub enum AdminError {
    /// A transport-level failure talking to the admin client.
    #[error("io error talking to admin client: {0}")]
    Io(#[from] std::io::Error),
    /// A malformed message from the admin client.
    #[error("protocol error from admin client: {0}")]
    Proto(#[from] ProtoError),
}

/// A clean, reportable admin-auth rejection (mirrors `session.rs`'s
/// `AuthFailure` — kept as its own small type here rather than shared,
/// since sharing it would mean making it `pub` across a module boundary for
/// a two-field struct with no other behavior).
struct AuthFailure {
    code: &'static str,
    message: String,
}

/// Runs one admin console session end-to-end: cleartext-password auth
/// against `ELEF_ADMIN_USER`/`ELEF_ADMIN_PASSWORD`, then a
/// simple-query-only command loop (`docs/DESIGN.md` § Admin console).
///
/// Assumes the caller has already checked `ctx.config.admin.enabled()` —
/// this function does not re-check it, and will panic-via-`expect` if
/// `ctx.config.admin.user`/`password` are `None`.
///
/// Never registers this session in `ctx.directory`: `SHOW CLIENTS` lists
/// ordinary client sessions, not admin operators.
pub async fn run(
    mut stream: ClientStream,
    mut buf: BytesMut,
    decoder: Decoder,
    params: &[(String, String)],
    ctx: &AdminContext,
) -> Result<(), AdminError> {
    if let Some(failure) =
        authenticate(&mut stream, &mut buf, &decoder, &ctx.config, params).await?
    {
        write_error(&mut stream, "FATAL", failure.code, &failure.message).await?;
        return Ok(());
    }

    send_startup_completion(&mut stream).await?;
    info!("admin console session authenticated");

    loop {
        let frame = read_frame(&mut stream, &mut buf, &decoder).await?;
        let mut close = false;
        match parse_frontend(frame) {
            Ok(FrontendMessage::Terminate) => return Ok(()),
            Ok(FrontendMessage::Query(query)) => {
                close = dispatch(&mut stream, &query.sql, ctx).await?;
            }
            Ok(FrontendMessage::Sync) => {
                // Already at a Sync boundary; nothing to drain.
                write_error(
                    &mut stream,
                    "ERROR",
                    "0A000",
                    "admin console supports simple query protocol only",
                )
                .await?;
            }
            Ok(_extended) => {
                drain_to_sync(&mut stream, &mut buf, &decoder).await?;
                write_error(
                    &mut stream,
                    "ERROR",
                    "0A000",
                    "admin console supports simple query protocol only",
                )
                .await?;
            }
            Err(_malformed) => {
                write_error(&mut stream, "ERROR", "08P01", "malformed message").await?;
            }
        }
        write_ready(&mut stream).await?;
        if close {
            return Ok(());
        }
    }
}

/// Runs the admin console's cleartext-password auth exchange. Returns
/// `Ok(None)` on success, `Ok(Some(failure))` for a clean rejection the
/// caller should report via `ErrorResponse`.
async fn authenticate(
    stream: &mut ClientStream,
    buf: &mut BytesMut,
    decoder: &Decoder,
    config: &Config,
    params: &[(String, String)],
) -> Result<Option<AuthFailure>, AdminError> {
    let expected_user = config
        .admin
        .user
        .as_deref()
        .expect("caller guarantees admin.enabled()");
    let expected_password = config
        .admin
        .password
        .as_ref()
        .expect("caller guarantees admin.enabled()");

    let requested_user = params
        .iter()
        .find(|(k, _)| k == "user")
        .map_or("", |(_, v)| v.as_str());
    if requested_user != expected_user {
        return Ok(Some(AuthFailure {
            code: "28000",
            message: format!("role {requested_user:?} does not exist"),
        }));
    }

    stream
        .write_all(&Authentication::CleartextPassword.encode())
        .await?;
    let frame = read_frame(stream, buf, decoder).await?;
    let FrontendMessage::PasswordMessage(pw) = parse_frontend(frame)? else {
        return Ok(Some(AuthFailure {
            code: "08P01",
            message: "expected PasswordMessage".to_string(),
        }));
    };
    let supplied = pw.data.strip_suffix(&[0]).unwrap_or(&pw.data);

    // Plain, non-constant-time comparison: there is no constant-time
    // compare helper elsewhere in this codebase (checked `crate::auth` —
    // `md5`/`scram` there verify challenge-response proofs, not raw
    // passwords) to reuse, and admin credentials are an operator secret
    // compared over a connection an operator already had to reach, not a
    // scram/md5 proof verified against a stored hash on every client
    // connection. Worth revisiting if the admin console is ever exposed
    // somewhere timing side-channels are a realistic threat.
    if supplied == expected_password.expose().as_bytes() {
        Ok(None)
    } else {
        Ok(Some(AuthFailure {
            code: "28P01",
            message: "password authentication failed".to_string(),
        }))
    }
}

/// Sends the minimal startup-completion sequence a client expects after
/// successful auth: `AuthenticationOk`, a couple of `ParameterStatus`
/// fields, a fabricated `BackendKeyData` (deliberately not registered with
/// [`crate::cancel::CancelRegistry`] — cancelling an admin console session
/// is not a supported operation), and `ReadyForQuery(Idle)`.
async fn send_startup_completion(stream: &mut ClientStream) -> Result<(), AdminError> {
    stream.write_all(&Authentication::Ok.encode()).await?;
    for (name, value) in [
        (
            "server_version",
            concat!("elef ", env!("CARGO_PKG_VERSION")),
        ),
        ("client_encoding", "UTF8"),
    ] {
        let ps = ParameterStatus {
            name: name.to_string(),
            value: value.to_string(),
        };
        stream.write_all(&ps.encode()).await?;
    }
    let mut rng = StdRng::from_os_rng();
    let backend_key = BackendKeyData {
        pid: rng.random(),
        key: rng.random(),
    };
    stream.write_all(&backend_key.encode()).await?;
    write_ready(stream).await
}

/// Dispatches one `Query` frame's SQL text. Returns whether the session
/// should close after this reply (see the module doc's note on
/// `SHUTDOWN`).
async fn dispatch(
    stream: &mut ClientStream,
    sql: &str,
    ctx: &AdminContext,
) -> Result<bool, AdminError> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let upper = trimmed.to_ascii_uppercase();
    let mut words = upper.split_whitespace();
    let close = match (words.next(), words.next(), words.next(), words.next()) {
        (Some("SHOW"), Some("VERSION"), None, _) => {
            show_version(stream).await?;
            false
        }
        (Some("SHOW"), Some("CONFIG"), None, _) => {
            show_config(stream, &ctx.config).await?;
            false
        }
        (Some("SHOW"), Some("STATS" | "STATS_TOTALS" | "STATS_AVERAGES"), None, _) => {
            show_stats(stream, ctx).await?;
            false
        }
        (Some("SHOW"), Some("POOLS"), None, _) => {
            show_pools(stream, ctx).await?;
            false
        }
        (Some("SHOW"), Some("SERVERS"), None, _) => {
            show_servers(stream, ctx).await?;
            false
        }
        (Some("SHOW"), Some("CLIENTS"), None, _) => {
            show_clients(stream, ctx).await?;
            false
        }
        (Some("SHOW"), Some("DATABASES"), None, _) => {
            show_databases(stream, &ctx.config).await?;
            false
        }
        (Some("SHOW"), Some("LISTS"), None, _) => {
            show_lists(stream, ctx).await?;
            false
        }
        (Some("PAUSE"), None, None, _) => {
            ctx.pool.pause().await;
            finish_command(stream, "PAUSE").await?;
            false
        }
        (Some("RESUME"), None, None, _) => {
            ctx.pool.resume().await;
            finish_command(stream, "RESUME").await?;
            false
        }
        (Some("KILL"), None, None, _) => {
            kill_all(stream, ctx).await?;
            false
        }
        (Some("KILL_CLIENT"), Some(id), None, _) => {
            kill_client(stream, ctx, id).await?;
            false
        }
        (Some("WAIT_CLOSE"), None, None, _) => {
            wait_close(stream, ctx).await?;
            false
        }
        (Some("SHUTDOWN"), None | Some("WAIT_FOR_CLIENTS" | "WAIT_FOR_SERVERS"), None, _) => {
            let _ignored = ctx.shutdown.send(true);
            finish_command(stream, "SHUTDOWN").await?;
            true
        }
        (Some("SHUTDOWN"), Some("IMMEDIATE"), None, _) => {
            let _ignored = ctx.shutdown.send(true);
            let _killed = ctx.directory.kill_all();
            finish_command(stream, "SHUTDOWN").await?;
            true
        }
        (Some("RELOAD"), None, None, _) => {
            write_error(
                stream,
                "ERROR",
                "0A000",
                "elef has no config file to reload; config is env-var only, set once at process \
                 start (docs/DESIGN.md § Non-negotiable scope decisions) — change ELEF_* and \
                 restart the pod instead",
            )
            .await?;
            false
        }
        _ => {
            write_error(stream, "ERROR", "42601", "unknown admin command").await?;
            false
        }
    };
    Ok(close)
}

async fn show_version(stream: &mut ClientStream) -> Result<(), AdminError> {
    let version = concat!("elef ", env!("CARGO_PKG_VERSION"));
    write_rows(stream, &["version"], &[[Some(version)]]).await
}

async fn show_config(stream: &mut ClientStream, config: &Config) -> Result<(), AdminError> {
    let rows = render_config_rows(config);
    let rendered: Vec<[Option<&str>; 2]> = rows
        .iter()
        .map(|(key, value)| [Some(key.as_str()), Some(value.as_str())])
        .collect();
    write_rows(stream, &["key", "value"], &rendered).await
}

async fn show_stats(stream: &mut ClientStream, ctx: &AdminContext) -> Result<(), AdminError> {
    use std::sync::atomic::Ordering;
    let metrics = ctx.pool.metrics();
    let columns = [
        "database",
        "total_query_count",
        "total_server_dials",
        "total_server_dial_failures",
        "total_resets",
        "total_wait_timeouts",
        "total_wait_time_us",
    ];
    let dbname = ctx.config.server.dbname.clone();
    let checkouts = metrics.checkouts_total.load(Ordering::Relaxed).to_string();
    let dials = metrics
        .server_dials_total
        .load(Ordering::Relaxed)
        .to_string();
    let dial_failures = metrics
        .server_dial_failures_total
        .load(Ordering::Relaxed)
        .to_string();
    let resets = metrics.resets_total.load(Ordering::Relaxed).to_string();
    let wait_timeouts = metrics
        .checkout_wait_timeouts_total
        .load(Ordering::Relaxed)
        .to_string();
    let wait_micros = metrics
        .checkout_wait_micros_total
        .load(Ordering::Relaxed)
        .to_string();
    let row = [
        Some(dbname.as_str()),
        Some(checkouts.as_str()),
        Some(dials.as_str()),
        Some(dial_failures.as_str()),
        Some(resets.as_str()),
        Some(wait_timeouts.as_str()),
        Some(wait_micros.as_str()),
    ];
    write_rows(stream, &columns, std::slice::from_ref(&row)).await
}

async fn show_pools(stream: &mut ClientStream, ctx: &AdminContext) -> Result<(), AdminError> {
    let snap = ctx.pool.snapshot().await;
    let active_clients = ctx
        .directory
        .snapshot()
        .iter()
        .filter(|c| c.state == crate::directory::ClientState::Linked)
        .count();
    let columns = [
        "database",
        "user",
        "cl_active",
        "cl_waiting",
        "sv_active",
        "sv_idle",
        "sv_login",
        "pool_mode",
        "paused",
    ];
    let user = ctx
        .config
        .client_auth
        .auth_user
        .clone()
        .unwrap_or_else(|| ctx.config.server.user.clone());
    let dbname = ctx.config.server.dbname.clone();
    let active_clients_s = active_clients.to_string();
    let waiting_s = snap.waiting.to_string();
    let in_use_s = snap.in_use.to_string();
    let idle_s = snap.idle.to_string();
    let dials_s = snap.inflight_dials.to_string();
    let mode_s = format!("{:?}", ctx.config.pool.mode).to_ascii_lowercase();
    let paused_s = u8::from(snap.paused).to_string();
    let row = [
        Some(dbname.as_str()),
        Some(user.as_str()),
        Some(active_clients_s.as_str()),
        Some(waiting_s.as_str()),
        Some(in_use_s.as_str()),
        Some(idle_s.as_str()),
        Some(dials_s.as_str()),
        Some(mode_s.as_str()),
        Some(paused_s.as_str()),
    ];
    write_rows(stream, &columns, std::slice::from_ref(&row)).await
}

/// Synthesizes one row per connection-state category from
/// [`crate::pool::PoolSnapshot`] rather than one row per real connection —
/// per-connection detail (backend pid, local/remote address, last activity)
/// isn't plumbed out of the pool actor, and `docs/DESIGN.md` doesn't demand
/// it for this milestone.
async fn show_servers(stream: &mut ClientStream, ctx: &AdminContext) -> Result<(), AdminError> {
    let snap = ctx.pool.snapshot().await;
    let counts = [
        ("idle", snap.idle),
        ("active", snap.in_use),
        ("dialing", snap.inflight_dials),
        ("resetting", snap.inflight_resets),
        ("checking", snap.inflight_checks),
    ];
    let rendered: Vec<String> = counts.iter().map(|(_, n)| n.to_string()).collect();
    let rows: Vec<[Option<&str>; 2]> = counts
        .iter()
        .zip(rendered.iter())
        .map(|((state, _), n)| [Some(*state), Some(n.as_str())])
        .collect();
    write_rows(stream, &["state", "count"], &rows).await
}

async fn show_clients(stream: &mut ClientStream, ctx: &AdminContext) -> Result<(), AdminError> {
    let snap = ctx.directory.snapshot();
    let ids: Vec<String> = snap.iter().map(|c| c.id.to_string()).collect();
    let ages: Vec<String> = snap
        .iter()
        .map(|c| c.connect_age_seconds.to_string())
        .collect();
    let rows: Vec<[Option<&str>; 6]> = snap
        .iter()
        .zip(ids.iter())
        .zip(ages.iter())
        .map(|((c, id), age)| {
            [
                Some(id.as_str()),
                Some(c.user.as_str()),
                Some(c.database.as_str()),
                Some(c.addr.as_str()),
                Some(c.state.as_str()),
                Some(age.as_str()),
            ]
        })
        .collect();
    write_rows(
        stream,
        &[
            "id",
            "user",
            "database",
            "addr",
            "state",
            "connect_age_seconds",
        ],
        &rows,
    )
    .await
}

async fn show_databases(stream: &mut ClientStream, config: &Config) -> Result<(), AdminError> {
    let port = config.server.port.to_string();
    let pool_size = config.pool.pool_size.to_string();
    let pool_mode = format!("{:?}", config.pool.mode).to_ascii_lowercase();
    let row = [
        Some(config.server.dbname.as_str()),
        Some(config.server.host.as_str()),
        Some(port.as_str()),
        Some(config.server.dbname.as_str()),
        Some(pool_size.as_str()),
        Some(pool_mode.as_str()),
    ];
    write_rows(
        stream,
        &["name", "host", "port", "dbname", "pool_size", "pool_mode"],
        std::slice::from_ref(&row),
    )
    .await
}

async fn show_lists(stream: &mut ClientStream, ctx: &AdminContext) -> Result<(), AdminError> {
    let snap = ctx.pool.snapshot().await;
    let clients_s = ctx.directory.len().to_string();
    let free_s = snap.idle.to_string();
    let used_s = snap.in_use.to_string();
    let rows: [[Option<&str>; 2]; 6] = [
        [Some("databases"), Some("1")],
        [Some("users"), Some("1")],
        [Some("pools"), Some("1")],
        [Some("clients"), Some(clients_s.as_str())],
        [Some("free_servers"), Some(free_s.as_str())],
        [Some("used_servers"), Some(used_s.as_str())],
    ];
    write_rows(stream, &["list", "items"], &rows).await
}

async fn kill_all(stream: &mut ClientStream, ctx: &AdminContext) -> Result<(), AdminError> {
    let idle_closed = ctx.pool.close_idle().await;
    let killed = ctx.directory.kill_all();
    let fields = ErrorFields::minimal(
        "NOTICE",
        "00000",
        &format!(
            "closed {idle_closed} idle server connection(s); signalled {killed} client session(s)"
        ),
    );
    stream.write_all(&encode_notice_response(&fields)).await?;
    finish_command(stream, "KILL").await
}

async fn kill_client(
    stream: &mut ClientStream,
    ctx: &AdminContext,
    id_str: &str,
) -> Result<(), AdminError> {
    let Ok(id) = id_str.parse::<u64>() else {
        return write_error(
            stream,
            "ERROR",
            "22023",
            "KILL_CLIENT requires a numeric client id",
        )
        .await;
    };
    if ctx.directory.kill(id) {
        finish_command(stream, "KILL_CLIENT").await
    } else {
        write_error(
            stream,
            "ERROR",
            "42704",
            &format!("no such client session: {id}"),
        )
        .await
    }
}

/// `WAIT_CLOSE`: polls [`crate::pool::PoolSnapshot::in_use`] down to zero,
/// bounded by [`WAIT_CLOSE_TIMEOUT`]. Deliberately runs as a plain poll loop
/// on this admin session's own task rather than a pool-actor message — the
/// pool actor itself must never block waiting on its own state
/// (`docs/DESIGN.md` § Architecture's actor-discipline note), so "wait
/// until quiescent" has to live on the caller's side.
async fn wait_close(stream: &mut ClientStream, ctx: &AdminContext) -> Result<(), AdminError> {
    let deadline = Instant::now() + WAIT_CLOSE_TIMEOUT;
    loop {
        let snap = ctx.pool.snapshot().await;
        if snap.in_use == 0 {
            return finish_command(stream, "WAIT_CLOSE").await;
        }
        if Instant::now() >= deadline {
            return write_error(
                stream,
                "ERROR",
                "57014",
                "WAIT_CLOSE timed out waiting for in-use connections to drain",
            )
            .await;
        }
        tokio::time::sleep(WAIT_CLOSE_POLL).await;
    }
}

/// Hand-maintained `(key, value)` rendering of every config knob for `SHOW
/// CONFIG`, secrets redacted. Completeness over cleverness, per the
/// milestone brief — this is not derived reflectively from [`Config`], so a
/// newly added setting needs a line added here too.
#[allow(
    clippy::too_many_lines,
    reason = "a flat list of (key, value) pushes mirroring every Config field 1:1; splitting it \
              up would scatter the one thing a reader needs — the complete list — across \
              several functions for no comprehension benefit"
)]
fn render_config_rows(config: &Config) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    let mut push = |key: &str, value: String| rows.push((key.to_string(), value));

    push("listen_addr", config.listen_addr.to_string());
    push(
        "unix_socket_dir",
        config
            .unix_socket_dir
            .as_ref()
            .map_or_else(String::new, |p| p.display().to_string()),
    );
    push("so_reuseport", bool_str(config.so_reuseport));

    push("server_host", config.server.host.clone());
    push("server_port", config.server.port.to_string());
    push("server_dbname", config.server.dbname.clone());
    push("server_user", config.server.user.clone());
    push(
        "server_password",
        redacted(config.server.password.is_some()),
    );
    push("server_round_robin", bool_str(config.server.round_robin));
    push("tcp_keepalive", bool_str(config.server.keepalive.enabled));

    push(
        "pool_mode",
        format!("{:?}", config.pool.mode).to_ascii_lowercase(),
    );
    push("pool_size", config.pool.pool_size.to_string());
    push("min_pool_size", config.pool.min_pool_size.to_string());
    push(
        "reserve_pool_size",
        config.pool.reserve_pool_size.to_string(),
    );
    push("max_client_conn", config.pool.max_client_conn.to_string());
    push("server_reset_query", config.pool.server_reset_query.clone());
    push(
        "server_reset_query_always",
        bool_str(config.pool.server_reset_query_always),
    );
    push(
        "max_prepared_statements",
        config.pool.max_prepared_statements.to_string(),
    );
    push(
        "ignore_startup_parameters",
        config.pool.ignore_startup_parameters.join(","),
    );
    push(
        "track_extra_parameters",
        config.pool.track_extra_parameters.join(","),
    );

    push("query_timeout", opt_secs(config.timeouts.query_timeout));
    push(
        "query_wait_timeout",
        secs(config.timeouts.query_wait_timeout),
    );
    push(
        "client_idle_timeout",
        opt_secs(config.timeouts.client_idle_timeout),
    );
    push(
        "idle_transaction_timeout",
        opt_secs(config.timeouts.idle_transaction_timeout),
    );
    push(
        "transaction_timeout",
        opt_secs(config.timeouts.transaction_timeout),
    );
    push(
        "client_login_timeout",
        secs(config.timeouts.client_login_timeout),
    );
    push(
        "server_connect_timeout",
        secs(config.timeouts.server_connect_timeout),
    );
    push(
        "server_login_retry",
        secs(config.timeouts.server_login_retry),
    );
    push(
        "server_idle_timeout",
        secs(config.timeouts.server_idle_timeout),
    );
    push("server_lifetime", secs(config.timeouts.server_lifetime));
    push(
        "server_check_delay",
        secs(config.timeouts.server_check_delay),
    );
    push(
        "reserve_pool_timeout",
        secs(config.timeouts.reserve_pool_timeout),
    );

    push(
        "auth_type",
        format!("{:?}", config.client_auth.auth_type).to_ascii_lowercase(),
    );
    push(
        "auth_user",
        config.client_auth.auth_user.clone().unwrap_or_default(),
    );
    push(
        "auth_password",
        redacted(config.client_auth.auth_password.is_some()),
    );

    push(
        "client_tls_sslmode",
        format!("{:?}", config.tls_client.sslmode).to_ascii_lowercase(),
    );
    push(
        "client_tls_key_file",
        config
            .tls_client
            .key_file
            .as_ref()
            .map_or_else(String::new, |p| p.display().to_string()),
    );
    push(
        "client_tls_cert_file",
        config
            .tls_client
            .cert_file
            .as_ref()
            .map_or_else(String::new, |p| p.display().to_string()),
    );
    push(
        "client_tls_min_protocol",
        format!("{:?}", config.tls_client.min_protocol),
    );

    push(
        "server_tls_sslmode",
        format!("{:?}", config.tls_server.sslmode).to_ascii_lowercase(),
    );
    push("server_tls_ca", format!("{:?}", config.tls_server.ca));
    push(
        "server_tls_min_protocol",
        format!("{:?}", config.tls_server.min_protocol),
    );

    push("admin_user", config.admin.user.clone().unwrap_or_default());
    push("admin_password", redacted(config.admin.password.is_some()));
    push("admin_enabled", bool_str(config.admin.enabled()));

    push("http_port", config.http.port.to_string());

    push(
        "peer_dns",
        config.cancel.peer_dns.clone().unwrap_or_default(),
    );
    push("cancel_wait_timeout", secs(config.cancel.wait_timeout));

    push(
        "log_format",
        format!("{:?}", config.log.format).to_ascii_lowercase(),
    );

    rows
}

fn bool_str(b: bool) -> String {
    u8::from(b).to_string()
}

fn redacted(present: bool) -> String {
    if present {
        "<redacted>".to_string()
    } else {
        String::new()
    }
}

fn secs(d: Duration) -> String {
    d.as_secs().to_string()
}

fn opt_secs(d: Option<Duration>) -> String {
    d.map_or_else(|| "0".to_string(), |d| d.as_secs().to_string())
}

/// Writes a full `RowDescription`/`DataRow*`/`CommandComplete("SHOW")` result
/// set. `rows` is an array-of-fixed-width-rows so every call site's column
/// count is checked against `columns` at compile time.
async fn write_rows<const N: usize>(
    stream: &mut ClientStream,
    columns: &[&str; N],
    rows: &[[Option<&str>; N]],
) -> Result<(), AdminError> {
    stream.write_all(&encode_row_description(columns)).await?;
    for row in rows {
        stream.write_all(&encode_data_row(row)).await?;
    }
    finish_command(stream, "SHOW").await
}

async fn finish_command(stream: &mut ClientStream, tag: &str) -> Result<(), AdminError> {
    stream.write_all(&encode_command_complete(tag)).await?;
    Ok(())
}

async fn write_ready(stream: &mut ClientStream) -> Result<(), AdminError> {
    stream
        .write_all(
            &ReadyForQuery {
                status: TxnStatus::Idle,
            }
            .encode(),
        )
        .await?;
    Ok(())
}

async fn write_error(
    stream: &mut ClientStream,
    severity: &str,
    code: &str,
    message: &str,
) -> Result<(), AdminError> {
    let fields = ErrorFields::minimal(severity, code, message);
    stream.write_all(&encode_error_response(&fields)).await?;
    Ok(())
}

/// Reads forward (draining `buf` first, then the socket, via `decoder`)
/// until a `Sync` frame (tag `S`) is seen, discarding everything else —
/// mirrors `crate::server`'s local `reject_named_parse` skim pattern,
/// reimplemented here since `server.rs` is out of this module's reach and
/// the helper isn't `pub`.
async fn drain_to_sync(
    stream: &mut ClientStream,
    buf: &mut BytesMut,
    decoder: &Decoder,
) -> Result<(), AdminError> {
    loop {
        let frame = read_frame(stream, buf, decoder).await?;
        if frame.tag == b'S' {
            return Ok(());
        }
    }
}

async fn read_more(stream: &mut ClientStream, buf: &mut BytesMut) -> Result<(), AdminError> {
    let mut chunk = [0u8; 4096];
    let n = stream.read(&mut chunk).await?;
    if n == 0 {
        return Err(AdminError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "admin console client closed the connection",
        )));
    }
    buf.extend_from_slice(&chunk[..n]);
    Ok(())
}

async fn read_frame(
    stream: &mut ClientStream,
    buf: &mut BytesMut,
    decoder: &Decoder,
) -> Result<Frame, AdminError> {
    loop {
        if let Some(frame) = decoder.decode(buf)? {
            return Ok(frame);
        }
        read_more(stream, buf).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_database_names() {
        assert!(is_admin_database("pgbouncer"));
        assert!(is_admin_database("elef"));
        assert!(!is_admin_database("postgres"));
        assert!(!is_admin_database(""));
    }

    #[test]
    fn opt_secs_renders_disabled_as_zero() {
        assert_eq!(opt_secs(None), "0");
        assert_eq!(opt_secs(Some(Duration::from_secs(5))), "5");
    }

    #[test]
    fn redacted_never_reveals_absence_vs_presence_as_the_secret() {
        assert_eq!(redacted(true), "<redacted>");
        assert_eq!(redacted(false), "");
    }
}
