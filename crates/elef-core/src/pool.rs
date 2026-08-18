//! The pool actor: a task that *owns* backend server connections.
//!
//! Clients never touch a [`ServerConn`] directly outside a checkout — every
//! mutation of idle/in-use accounting happens on the actor's single task,
//! so the counts are exact by construction (see `docs/DESIGN.md` §
//! Architecture).

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio::time::sleep;
use tracing::{debug, error, instrument, warn};

use crate::config::{Config, PoolConfig, ServerConfig, TimeoutConfig};
use crate::metrics::Metrics;
use crate::server::{ServerConn, ServerError};
use crate::tls::ServerTlsContext;

/// How many times [`Actor::spawn_dial`] retries a failed dial (connect or
/// server-edge startup/auth) before giving up and reporting the error.
/// Retries are spaced by `ELEF_SERVER_LOGIN_RETRY`.
const MAX_DIAL_ATTEMPTS: u32 = 3;

/// Bound on how long a checkin's `server_reset_query` (e.g. `DISCARD ALL`)
/// may run before the connection is treated as wedged and closed rather
/// than reused. Not user-configurable — a stuck reset is always a bug or a
/// network fault, not a tuning knob, and letting it run unbounded on the
/// actor's own task would stall the whole pool (see the actor-discipline
/// note on [`Actor::run`]).
const RESET_TIMEOUT: Duration = Duration::from_secs(15);

/// Bound on how long the `server_check_delay` liveness probe (`SELECT 1`,
/// see [`Actor::spawn_check`]) may run before the connection is treated as
/// dead. Not user-configurable, same reasoning as [`RESET_TIMEOUT`].
const CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// Bound on how long the best-effort graceful `Terminate` write (see
/// [`spawn_close_gracefully`]) may take before the connection is dropped
/// anyway. A connection being closed for aging out is, by definition, not
/// on anyone's latency-sensitive path, but a wedged socket must not tie up
/// a task forever.
const GRACEFUL_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);

/// How often the pool actor's maintenance tick runs (`server_lifetime`/
/// `server_idle_timeout` reaping, `min_pool_size` top-up, `reserve_pool_size`
/// promotion — see [`Actor::on_tick`]). Not user-configurable: it's an
/// implementation cadence, not a pgbouncer-documented knob, and pgbouncer
/// itself doesn't expose a tick interval either.
const TICK_INTERVAL: Duration = Duration::from_secs(1);

/// The wire bytes of a bare `Terminate` message (tag `X`, then the i32
/// length field covering itself, no payload) — postgres's frontend
/// `Terminate` has no fields, so this is always exactly these 5 bytes.
/// Encoded by hand rather than via `elef_proto` because the frontend codec
/// only ever *decodes* a client's `Terminate`; elef is never the one
/// sending it except here, when gracefully closing a backend connection
/// the actor itself decided to retire.
const TERMINATE_BYTES: [u8; 5] = [b'X', 0, 0, 0, 4];

/// Errors returned to a client task attempting a checkout.
#[derive(Debug, Error)]
pub enum PoolError {
    /// No server connection became available within `ELEF_QUERY_WAIT_TIMEOUT`.
    #[error("timed out waiting for a free server connection")]
    WaitTimeout,
    /// Every dial attempt failed.
    #[error("failed to establish a server connection: {0}")]
    Dial(#[from] ServerError),
    /// The pool actor task is gone (should only happen during shutdown).
    #[error("pool actor is shutting down")]
    ShuttingDown,
}

type CheckoutReply = oneshot::Sender<Result<ServerConn, PoolError>>;

enum PoolMsg {
    Checkout {
        reply: CheckoutReply,
    },
    CheckIn {
        conn: ServerConn,
        dirty: bool,
    },
    /// The session lost its server connection to an I/O error mid-use; there
    /// is nothing to reset or reuse, just release the slot it occupied.
    ConnLost,
    /// A background dial finished (`waiter` is `Some` when the dial was
    /// started to satisfy a specific [`PoolMsg::Checkout`]; `None` for
    /// `min_pool_size` pre-warming).
    Dialed {
        result: Result<ServerConn, ServerError>,
        waiter: Option<CheckoutReply>,
    },
    /// A background reset (spawned by a dirty checkin, see
    /// [`Actor::spawn_reset`]) finished. `Some` is a clean connection ready
    /// to hand out or park idle; `None` means the reset failed or timed out
    /// and the connection was closed.
    ResetDone {
        result: Option<ServerConn>,
    },
    /// A background `server_check_delay` liveness probe (see
    /// [`Actor::spawn_check`]) finished for a specific waiter's checkout.
    /// `Some` is a live connection ready to hand to `waiter`; `None` means
    /// the probe failed or timed out and the connection was discarded, in
    /// which case `waiter` still needs a fresh connection.
    CheckDone {
        result: Option<ServerConn>,
        waiter: CheckoutReply,
    },
    /// Admin console `PAUSE`: stop delivering checkouts (they queue
    /// instead), and resolve `done` once every in-flight use of a
    /// connection has settled (`in_use == 0` and no reset/check in
    /// flight — see [`Actor::check_pause_done`]).
    Pause {
        done: oneshot::Sender<()>,
    },
    /// Admin console `RESUME`: stop queuing, and retry every queued
    /// checkout against the now-unpaused pool.
    Resume,
    /// Admin console `SHOW POOLS`/`SHOW STATS`-adjacent snapshot of the
    /// actor's own accounting, taken synchronously on the actor's task so
    /// it's exact (no gauge-staleness window).
    SnapshotStats {
        reply: oneshot::Sender<PoolSnapshot>,
    },
    /// Admin console `KILL`: gracefully close every idle connection.
    /// Replies with how many were closed.
    CloseIdle {
        reply: oneshot::Sender<usize>,
    },
}

/// A point-in-time snapshot of the pool actor's accounting, for the admin
/// console's `SHOW POOLS`/`SHOW SERVERS`/`SHOW LISTS`.
///
/// Taken synchronously on the actor's own task (via
/// `PoolMsg::SnapshotStats`) rather than read from the gauges in
/// [`crate::metrics::Metrics`], so it can never be momentarily stale
/// between an accounting change and the next `Actor::sync_gauges` call.
#[derive(Debug, Clone, Copy, Default)]
pub struct PoolSnapshot {
    /// Idle connections parked in the pool.
    pub idle: u32,
    /// Connections currently checked out.
    pub in_use: u32,
    /// Checkouts currently queued (includes checkouts queued because the
    /// pool is paused).
    pub waiting: u32,
    /// Dials currently in flight.
    pub inflight_dials: u32,
    /// `server_reset_query` runs currently in flight.
    pub inflight_resets: u32,
    /// `server_check_delay` liveness probes currently in flight.
    pub inflight_checks: u32,
    /// Whether the pool is currently paused (`PAUSE` issued, no `RESUME` yet).
    pub paused: bool,
}

/// Handle to a running pool actor. Cheaply [`Clone`], one per client
/// session task.
#[derive(Clone)]
pub struct PoolHandle {
    tx: mpsc::Sender<PoolMsg>,
    query_wait_timeout: Duration,
    metrics: Arc<Metrics>,
}

impl PoolHandle {
    /// Checks out a server connection, waiting up to `ELEF_QUERY_WAIT_TIMEOUT`
    /// for one to become free or be dialed.
    ///
    /// # Errors
    ///
    /// Returns [`PoolError::WaitTimeout`] if none became available in time,
    /// or [`PoolError::Dial`] if a fresh dial was attempted and failed.
    pub async fn checkout(&self) -> Result<ServerConn, PoolError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(PoolMsg::Checkout { reply: reply_tx })
            .await
            .map_err(|_send_err| PoolError::ShuttingDown)?;
        match tokio::time::timeout(self.query_wait_timeout, reply_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_recv_err)) => Err(PoolError::ShuttingDown),
            Err(_elapsed) => {
                self.metrics
                    .checkout_wait_timeouts_total
                    .fetch_add(1, Ordering::Relaxed);
                Err(PoolError::WaitTimeout)
            }
        }
    }

    /// Returns a connection to the pool. When `dirty` is set,
    /// `ELEF_SERVER_RESET_QUERY` runs before the connection re-enters idle
    /// (session mode always sets this on client disconnect).
    pub async fn checkin(&self, conn: ServerConn, dirty: bool) {
        let _ignored = self.tx.send(PoolMsg::CheckIn { conn, dirty }).await;
    }

    /// Reports that a checked-out connection was lost to an I/O error and
    /// cannot be reset or reused; just releases the slot it occupied.
    pub async fn conn_lost(&self) {
        let _ignored = self.tx.send(PoolMsg::ConnLost).await;
    }

    /// The shared metrics registry, for callers outside the pool actor
    /// (the session/link code) that need to record their own counters —
    /// e.g. `client_idle_timeouts_total`, `query_timeouts_total`.
    #[must_use]
    pub fn metrics(&self) -> &Metrics {
        self.metrics.as_ref()
    }

    /// Admin console `PAUSE`: stops the pool from delivering checkouts
    /// (they queue instead of being handed a connection or triggering a
    /// dial) and waits until every in-flight use of a connection has
    /// settled (`docs/DESIGN.md` § Admin console). Returns once that's
    /// true, or immediately if the actor is already gone.
    pub async fn pause(&self) {
        let (done_tx, done_rx) = oneshot::channel();
        if self.tx.send(PoolMsg::Pause { done: done_tx }).await.is_ok() {
            let _ignored = done_rx.await;
        }
    }

    /// Admin console `RESUME`: stops queuing and retries every queued
    /// checkout.
    pub async fn resume(&self) {
        let _ignored = self.tx.send(PoolMsg::Resume).await;
    }

    /// Admin console `SHOW POOLS`/`SHOW SERVERS`/`SHOW LISTS`: an exact,
    /// synchronously-taken snapshot of the actor's accounting. Returns a
    /// zeroed, unpaused snapshot if the actor is already gone.
    pub async fn snapshot(&self) -> PoolSnapshot {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(PoolMsg::SnapshotStats { reply: reply_tx })
            .await
            .is_err()
        {
            return PoolSnapshot::default();
        }
        reply_rx.await.unwrap_or_default()
    }

    /// Admin console `KILL`: gracefully closes every idle connection.
    /// Returns how many were closed (`0` if the actor is already gone).
    pub async fn close_idle(&self) -> usize {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(PoolMsg::CloseIdle { reply: reply_tx })
            .await
            .is_err()
        {
            return 0;
        }
        reply_rx.await.unwrap_or(0)
    }
}

/// Spawns the pool actor task and returns a handle to it.
///
/// `min_pool_size` connections are dialed immediately in the background.
/// `metrics` is updated at every accounting transition the actor makes (see
/// `docs/DESIGN.md` § Observability).
///
/// `tls` is the server-edge TLS material (`ELEF_SERVER_TLS_*`), built once
/// at startup by the caller (`crates/elef/src/lib.rs`) so a bad
/// `ELEF_SERVER_TLS_CA` file fails the process before it ever binds a
/// listener, rather than surfacing as a per-dial error later.
#[must_use]
pub fn spawn(config: &Config, metrics: Arc<Metrics>, tls: Arc<ServerTlsContext>) -> PoolHandle {
    let (tx, rx) = mpsc::channel(1024);
    let handle = PoolHandle {
        tx: tx.clone(),
        query_wait_timeout: config.timeouts.query_wait_timeout,
        metrics: Arc::clone(&metrics),
    };
    let actor = Actor {
        server_cfg: config.server.clone(),
        pool_cfg: config.pool.clone(),
        timeouts: config.timeouts.clone(),
        tls,
        idle: VecDeque::new(),
        in_use: 0,
        inflight_dials: 0,
        inflight_resets: 0,
        inflight_checks: 0,
        waiting: VecDeque::new(),
        paused: false,
        pause_waiters: Vec::new(),
        self_tx: tx,
        metrics,
    };
    tokio::spawn(actor.run(rx));
    handle
}

/// A waiter queued for a checkout, paired with the [`Instant`] it was
/// enqueued at so [`Metrics::record_checkout_wait`] can be called on
/// dequeue, and so the maintenance tick can tell whether it has waited
/// past `reserve_pool_timeout` (see [`Actor::tick_reserve_pool`]).
type Waiter = (Instant, CheckoutReply);

/// An idle connection, paired with the [`Instant`] it was last handed back
/// to the pool. Used for `server_idle_timeout` (an idle connection unused
/// for longer than this is closed) and `server_check_delay` (an idle
/// connection not used recently gets a liveness probe before being handed
/// out again). [`ServerConn::created_at`] is what `server_lifetime`
/// compares against instead — that clock runs from dial time regardless of
/// idle/in-use state, so it lives on the connection itself rather than
/// here.
struct IdleConn {
    conn: ServerConn,
    idle_since: Instant,
}

impl IdleConn {
    fn fresh(conn: ServerConn) -> Self {
        Self {
            conn,
            idle_since: Instant::now(),
        }
    }
}

struct Actor {
    server_cfg: ServerConfig,
    pool_cfg: PoolConfig,
    timeouts: TimeoutConfig,
    tls: Arc<ServerTlsContext>,
    idle: VecDeque<IdleConn>,
    in_use: u32,
    inflight_dials: u32,
    inflight_resets: u32,
    inflight_checks: u32,
    waiting: VecDeque<Waiter>,
    /// `PAUSE`d: checkouts queue instead of being delivered/dialed. See
    /// [`Self::handle_checkout`]/[`Self::handle_resume`].
    paused: bool,
    /// `PAUSE` callers currently waiting on the drain condition (see
    /// [`Self::check_pause_done`]). Resolved either once that condition is
    /// met, or immediately by [`Self::handle_resume`] if `RESUME` arrives
    /// first.
    pause_waiters: Vec<oneshot::Sender<()>>,
    self_tx: mpsc::Sender<PoolMsg>,
    metrics: Arc<Metrics>,
}

impl Actor {
    /// The actor loop itself must never `.await` on connection I/O
    /// (`ServerConn::connect`/`reset`/etc) — every one of those runs on a
    /// spawned task that reports back over `self_tx` instead
    /// (`spawn_dial`/`spawn_reset`). A stuck dial or a wedged reset must
    /// stall only the connection it belongs to, never every other client's
    /// checkout/checkin in the meantime (`docs/DESIGN.md` § Architecture:
    /// "the pool is a task that *owns* its server connections" — owning
    /// state is not the same as doing the state's I/O inline).
    #[instrument(name = "pool", skip_all, fields(dbname = %self.server_cfg.dbname))]
    async fn run(mut self, mut rx: mpsc::Receiver<PoolMsg>) {
        for _ in 0..self.pool_cfg.min_pool_size {
            self.spawn_dial(None);
        }
        let mut tick = tokio::time::interval(TICK_INTERVAL);
        // The first tick fires immediately; nothing above needs re-checking a
        // moment after startup, so burn that first one rather than double-dialing
        // min_pool_size.
        tick.tick().await;
        loop {
            tokio::select! {
                msg = rx.recv() => {
                    match msg {
                        Some(PoolMsg::Checkout { reply }) => self.handle_checkout(reply),
                        Some(PoolMsg::CheckIn { conn, dirty }) => self.handle_checkin(conn, dirty),
                        Some(PoolMsg::ConnLost) => {
                            self.in_use = self.in_use.saturating_sub(1);
                            self.metrics
                                .servers_lost_total
                                .fetch_add(1, Ordering::Relaxed);
                            self.dispatch_waiting_or_dial();
                        }
                        Some(PoolMsg::Dialed { result, waiter }) => self.handle_dialed(result, waiter),
                        Some(PoolMsg::ResetDone { result }) => self.handle_reset_done(result),
                        Some(PoolMsg::CheckDone { result, waiter }) => self.handle_check_done(result, waiter),
                        Some(PoolMsg::Pause { done }) => self.handle_pause(done),
                        Some(PoolMsg::Resume) => self.handle_resume(),
                        Some(PoolMsg::SnapshotStats { reply }) => {
                            let _ignored = reply.send(self.snapshot());
                        }
                        Some(PoolMsg::CloseIdle { reply }) => self.handle_close_idle(reply),
                        None => break,
                    }
                }
                _ = tick.tick() => self.on_tick(),
            }
            // The actor is the single owner of idle/in_use/inflight_*/waiting, so
            // re-deriving every gauge from that authoritative state after each
            // message is handled is simpler and safer than threading paired
            // increments/decrements through every call site above — see the
            // struct-level doc on `Metrics` for why gauges are modeled this way.
            self.sync_gauges();
            // Same reasoning as sync_gauges: cheaper and safer to just re-check the
            // drain condition after every message than to thread a
            // "did in_use/inflight_resets/inflight_checks just decrease?" signal
            // through every call site that might decrease one of them.
            self.check_pause_done();
        }
        debug!("pool actor shutting down: handle channel closed");
    }

    fn total(&self) -> u32 {
        let idle_len = u32::try_from(self.idle.len()).unwrap_or(u32::MAX);
        idle_len
            .saturating_add(self.in_use)
            .saturating_add(self.inflight_dials)
            .saturating_add(self.inflight_resets)
            .saturating_add(self.inflight_checks)
    }

    /// Runs the periodic pool-maintenance sweep (see [`TICK_INTERVAL`]):
    /// reaps idle connections past `server_lifetime`/`server_idle_timeout`,
    /// tops the pool back up to `min_pool_size`, and promotes long-waiting
    /// checkouts into `reserve_pool_size` dials.
    fn on_tick(&mut self) {
        self.reap_idle_connections();
        self.top_up_min_pool_size();
        self.tick_reserve_pool();
    }

    /// Closes (gracefully, see [`spawn_close_gracefully`]) any idle
    /// connection older than `server_lifetime` (counting from dial time,
    /// not from when it went idle) or unused for longer than
    /// `server_idle_timeout`. A connection hitting both counts once, against
    /// `server_lifetime_closes_total` — it's already gone by the time the
    /// idle check would run.
    fn reap_idle_connections(&mut self) {
        let now = Instant::now();
        let mut keep = VecDeque::with_capacity(self.idle.len());
        while let Some(idle) = self.idle.pop_front() {
            if now.duration_since(idle.conn.created_at) > self.timeouts.server_lifetime {
                self.metrics
                    .server_lifetime_closes_total
                    .fetch_add(1, Ordering::Relaxed);
                spawn_close_gracefully(idle.conn);
            } else if now.duration_since(idle.idle_since) > self.timeouts.server_idle_timeout {
                self.metrics
                    .server_idle_closes_total
                    .fetch_add(1, Ordering::Relaxed);
                spawn_close_gracefully(idle.conn);
            } else {
                keep.push_back(idle);
            }
        }
        self.idle = keep;
    }

    /// Dials fresh connections in the background until `total()` reaches
    /// `min_pool_size` — the steady-state counterpart to [`Self::run`]'s
    /// startup pre-warm, needed because connections that age out
    /// ([`Self::reap_idle_connections`]) or are lost mid-use otherwise leave
    /// the floor unreplenished until the next checkout happens to need one.
    fn top_up_min_pool_size(&mut self) {
        let deficit = self.pool_cfg.min_pool_size.saturating_sub(self.total());
        for _ in 0..deficit {
            self.spawn_dial(None);
        }
    }

    /// Promotes waiters queued longer than `reserve_pool_timeout` into a
    /// dial beyond the ordinary `pool_size` ceiling, up to
    /// `pool_size + reserve_pool_size` connections total
    /// (`docs/DESIGN.md`'s `ELEF_RESERVE_POOL_SIZE`/`ELEF_RESERVE_POOL_TIMEOUT`).
    /// Only the front of the queue is inspected each tick — waiters are
    /// FIFO, so if the oldest hasn't waited long enough yet, none have.
    fn tick_reserve_pool(&mut self) {
        let max_total = self
            .pool_cfg
            .pool_size
            .saturating_add(self.pool_cfg.reserve_pool_size);
        loop {
            let Some((enqueued_at, _)) = self.waiting.front() else {
                return;
            };
            if enqueued_at.elapsed() < self.timeouts.reserve_pool_timeout {
                return;
            }
            if self.total() >= max_total {
                return;
            }
            let (enqueued_at, reply) = self
                .waiting
                .pop_front()
                .expect("front() just returned Some");
            if reply.is_closed() {
                // Gave up already; don't spend a reserve dial on nobody.
                continue;
            }
            self.metrics.record_checkout_wait(enqueued_at.elapsed());
            self.metrics
                .reserve_pool_dials_total
                .fetch_add(1, Ordering::Relaxed);
            self.spawn_dial(Some(reply));
        }
    }

    fn sync_gauges(&self) {
        let idle_len = u64::try_from(self.idle.len()).unwrap_or(u64::MAX);
        let waiting_len = u64::try_from(self.waiting.len()).unwrap_or(u64::MAX);
        self.metrics.servers_idle.store(idle_len, Ordering::Relaxed);
        self.metrics
            .servers_active
            .store(u64::from(self.in_use), Ordering::Relaxed);
        self.metrics
            .servers_dialing
            .store(u64::from(self.inflight_dials), Ordering::Relaxed);
        self.metrics
            .servers_resetting
            .store(u64::from(self.inflight_resets), Ordering::Relaxed);
        self.metrics
            .checkouts_waiting
            .store(waiting_len, Ordering::Relaxed);
    }

    fn handle_checkout(&mut self, reply: CheckoutReply) {
        if reply.is_closed() {
            // The caller's own query_wait_timeout already fired before we even got
            // to this message (it raced the send). Don't pop an idle connection or
            // spawn a dial for someone who isn't listening anymore.
            return;
        }
        if self.paused {
            // Admin console PAUSE (docs/DESIGN.md § Admin console): queue rather
            // than deliver/dial. RESUME (see `handle_resume`) retries every queued
            // checkout against the unpaused pool.
            self.waiting.push_back((Instant::now(), reply));
            return;
        }
        self.retry_checkout(Instant::now(), reply);
    }

    /// The actual "try to satisfy this checkout right now" logic, shared by
    /// [`Self::handle_checkout`] (a brand new request, not yet paused) and
    /// [`Self::handle_resume`] (replaying every checkout that queued up
    /// while paused, preserving each one's original `enqueued_at` so
    /// [`Metrics::record_checkout_wait`] still reflects the *whole* wait,
    /// pause included).
    fn retry_checkout(&mut self, enqueued_at: Instant, reply: CheckoutReply) {
        if let Some(idle) = self.idle.pop_front() {
            if idle.idle_since.elapsed() > self.timeouts.server_check_delay {
                // Not used recently enough to trust without asking — probe it off
                // the actor task (see the discipline note on `run`) rather than
                // handing out a possibly-dead connection.
                self.spawn_check(reply, idle.conn);
                return;
            }
            if let Some(conn) = self.offer(reply, idle.conn) {
                // `reply` closed in the tiny window between the caller's own
                // `is_closed()` check and `send()` inside `offer` — fall back to
                // the general waiter-skipping path instead of leaking the slot
                // `in_use` was about to count.
                self.deliver(conn);
            }
            return;
        }
        if self.total() < self.pool_cfg.pool_size {
            self.spawn_dial(Some(reply));
        } else {
            self.waiting.push_back((enqueued_at, reply));
        }
    }

    /// Admin console `PAUSE`. A second `PAUSE` while already paused resolves
    /// `done` immediately rather than re-waiting on the drain condition —
    /// pausing is idempotent, and the caller shouldn't have to guess whether
    /// its `PAUSE` was the first one to matter.
    fn handle_pause(&mut self, done: oneshot::Sender<()>) {
        if self.paused {
            let _ignored = done.send(());
            return;
        }
        self.paused = true;
        self.pause_waiters.push(done);
        self.check_pause_done();
    }

    /// Resolves every queued [`PoolMsg::Pause`] reply once the drain
    /// condition it's waiting on is met: no connection currently checked
    /// out, and no reset/liveness-check in flight (`docs/DESIGN.md` § Admin
    /// console — `PAUSE` waits for `in_use == 0`). Deliberately excludes
    /// `inflight_dials`: a dial in progress is for a connection nobody has
    /// been handed yet, so it isn't part of what `PAUSE` needs quiesced.
    /// Called unconditionally after every actor message (see the call site
    /// in [`Self::run`]) rather than threaded through every place `in_use`/
    /// `inflight_resets`/`inflight_checks` can decrease — same reasoning as
    /// [`Self::sync_gauges`].
    fn check_pause_done(&mut self) {
        if self.paused && self.in_use == 0 && self.inflight_resets == 0 && self.inflight_checks == 0
        {
            for waiter in self.pause_waiters.drain(..) {
                let _ignored = waiter.send(());
            }
        }
    }

    /// Admin console `RESUME`: stops queuing, resolves any still-pending
    /// `PAUSE` callers (the drain they were waiting on no longer applies —
    /// resuming cancels it), and retries every checkout that queued up
    /// while paused against the now-unpaused pool.
    fn handle_resume(&mut self) {
        self.paused = false;
        for waiter in self.pause_waiters.drain(..) {
            let _ignored = waiter.send(());
        }
        let queued = std::mem::take(&mut self.waiting);
        for (enqueued_at, reply) in queued {
            if reply.is_closed() {
                continue;
            }
            self.retry_checkout(enqueued_at, reply);
        }
    }

    /// Admin console `KILL`: gracefully closes (see [`spawn_close_gracefully`])
    /// every idle connection and reports how many.
    fn handle_close_idle(&mut self, reply: oneshot::Sender<usize>) {
        let count = self.idle.len();
        while let Some(idle) = self.idle.pop_front() {
            spawn_close_gracefully(idle.conn);
        }
        let _ignored = reply.send(count);
    }

    /// An exact, synchronously-taken snapshot of this actor's own
    /// accounting — see [`PoolSnapshot`].
    fn snapshot(&self) -> PoolSnapshot {
        PoolSnapshot {
            idle: u32::try_from(self.idle.len()).unwrap_or(u32::MAX),
            in_use: self.in_use,
            waiting: u32::try_from(self.waiting.len()).unwrap_or(u32::MAX),
            inflight_dials: self.inflight_dials,
            inflight_resets: self.inflight_resets,
            inflight_checks: self.inflight_checks,
            paused: self.paused,
        }
    }

    fn handle_checkin(&mut self, conn: ServerConn, dirty: bool) {
        self.in_use = self.in_use.saturating_sub(1);
        if conn.created_at.elapsed() > self.timeouts.server_lifetime {
            // Over-lifetime at checkin: closed rather than pooled, regardless of
            // dirty/clean — running the reset query on a connection about to be
            // thrown away would just waste the round trip.
            self.metrics
                .server_lifetime_closes_total
                .fetch_add(1, Ordering::Relaxed);
            spawn_close_gracefully(conn);
            self.dispatch_waiting_or_dial();
            return;
        }
        if dirty {
            self.spawn_reset(conn);
        } else {
            self.deliver(conn);
        }
    }

    fn handle_dialed(
        &mut self,
        result: Result<ServerConn, ServerError>,
        waiter: Option<CheckoutReply>,
    ) {
        self.inflight_dials = self.inflight_dials.saturating_sub(1);
        match (result, waiter) {
            (Ok(conn), Some(waiter)) => {
                if let Some(conn) = self.offer(waiter, conn) {
                    self.deliver(conn);
                }
            }
            (Ok(conn), None) => self.idle.push_back(IdleConn::fresh(conn)),
            (Err(err), Some(waiter)) => {
                self.metrics
                    .server_dial_failures_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ignored = waiter.send(Err(PoolError::Dial(err)));
            }
            (Err(err), None) => {
                self.metrics
                    .server_dial_failures_total
                    .fetch_add(1, Ordering::Relaxed);
                error!(error = %err, "min_pool_size pre-warm dial failed");
            }
        }
    }

    fn handle_reset_done(&mut self, result: Option<ServerConn>) {
        self.inflight_resets = self.inflight_resets.saturating_sub(1);
        if let Some(conn) = result {
            self.deliver(conn);
        } else {
            self.metrics
                .reset_failures_total
                .fetch_add(1, Ordering::Relaxed);
            self.dispatch_waiting_or_dial();
        }
    }

    /// A [`PoolMsg::CheckDone`] liveness-probe result for a specific
    /// `waiter`'s checkout (see [`Self::spawn_check`]). On success, offers
    /// the now-proven-live connection to `waiter` exactly like any other
    /// freshly-available connection. On failure, the connection is already
    /// gone (dropped by the probe task); `waiter` still needs a connection,
    /// so it's requeued as a fresh dial rather than losing its place —
    /// [`Self::dispatch_waiting_or_dial`] doesn't fit here since it serves
    /// whichever waiter is at the *front* of the queue, not necessarily
    /// this one.
    fn handle_check_done(&mut self, result: Option<ServerConn>, waiter: CheckoutReply) {
        self.inflight_checks = self.inflight_checks.saturating_sub(1);
        if let Some(conn) = result {
            if let Some(conn) = self.offer(waiter, conn) {
                self.deliver(conn);
            }
            return;
        }
        self.metrics
            .server_check_failures_total
            .fetch_add(1, Ordering::Relaxed);
        if !waiter.is_closed() {
            self.spawn_dial(Some(waiter));
        }
    }

    /// Tries to hand `conn` to this specific `waiter`. On success, bumps
    /// `in_use` and returns `None`. If `waiter` has already given up
    /// (`query_wait_timeout` raced us — its receiver is dropped), `in_use` is
    /// left untouched and `conn` is handed back so the caller can fall back
    /// to [`Self::deliver`] instead of leaking the slot.
    fn offer(&mut self, waiter: CheckoutReply, conn: ServerConn) -> Option<ServerConn> {
        if waiter.is_closed() {
            return Some(conn);
        }
        self.in_use += 1;
        match waiter.send(Ok(conn)) {
            Ok(()) => {
                self.metrics.checkouts_total.fetch_add(1, Ordering::Relaxed);
                None
            }
            Err(returned) => {
                self.in_use -= 1;
                Some(returned.expect("offer() only ever sends Ok(conn)"))
            }
        }
    }

    /// Hands a freshly-available connection (from a checkin, a completed
    /// dial, or a completed reset) to the next *live* waiter, skipping any
    /// that already gave up, or parks it idle if there are none. This is
    /// the single path anything with a `ServerConn` in hand should use to
    /// give it away — see [`Self::offer`] for why a naive
    /// pop-and-send-and-forget leaks the slot forever whenever a waiter's
    /// `query_wait_timeout` has already fired.
    fn deliver(&mut self, mut conn: ServerConn) {
        while let Some((enqueued_at, waiter)) = self.waiting.pop_front() {
            if waiter.is_closed() {
                // Gave up before we got here; don't count wait time for a checkout
                // nobody is receiving.
                continue;
            }
            self.metrics.record_checkout_wait(enqueued_at.elapsed());
            match self.offer(waiter, conn) {
                None => return,
                Some(returned) => conn = returned,
            }
        }
        self.idle.push_back(IdleConn::fresh(conn));
    }

    /// After a connection is discarded (reset failure/timeout) or lost
    /// mid-use, a waiter that was counting on that slot needs a fresh dial
    /// to replace it.
    fn dispatch_waiting_or_dial(&mut self) {
        while let Some((enqueued_at, waiter)) = self.waiting.pop_front() {
            if waiter.is_closed() {
                continue;
            }
            self.metrics.record_checkout_wait(enqueued_at.elapsed());
            self.spawn_dial(Some(waiter));
            return;
        }
    }

    fn spawn_dial(&mut self, waiter: Option<CheckoutReply>) {
        self.inflight_dials += 1;
        self.metrics
            .server_dials_total
            .fetch_add(1, Ordering::Relaxed);
        let server_cfg = self.server_cfg.clone();
        let connect_timeout = self.timeouts.server_connect_timeout;
        let retry_delay = self.timeouts.server_login_retry;
        let tls = Arc::clone(&self.tls);
        let self_tx = self.self_tx.clone();
        tokio::spawn(async move {
            let result = dial_with_retry(&server_cfg, connect_timeout, retry_delay, &tls).await;
            let _ignored = self_tx.send(PoolMsg::Dialed { result, waiter }).await;
        });
    }

    /// Runs `server_reset_query` (bounded by [`RESET_TIMEOUT`]) on a spawned
    /// task rather than inline on the actor — see the discipline note on
    /// [`Self::run`]. Reports back via [`PoolMsg::ResetDone`].
    fn spawn_reset(&mut self, mut conn: ServerConn) {
        self.inflight_resets += 1;
        self.metrics.resets_total.fetch_add(1, Ordering::Relaxed);
        let reset_query = self.pool_cfg.server_reset_query.clone();
        let self_tx = self.self_tx.clone();
        tokio::spawn(async move {
            let result = match tokio::time::timeout(RESET_TIMEOUT, conn.reset(&reset_query)).await {
                Ok(Ok(())) => Some(conn),
                Ok(Err(err)) => {
                    warn!(error = %err, "server_reset_query failed, closing connection");
                    None
                }
                Err(_elapsed) => {
                    warn!(timeout = ?RESET_TIMEOUT, "server_reset_query timed out, closing connection");
                    None
                }
            };
            let _ignored = self_tx.send(PoolMsg::ResetDone { result }).await;
        });
    }

    /// Runs the `server_check_delay` liveness probe (bounded by
    /// [`CHECK_TIMEOUT`]) on a spawned task rather than inline on the actor —
    /// see the discipline note on [`Self::run`]. Reports back via
    /// [`PoolMsg::CheckDone`], tagged with the specific `waiter` this
    /// checkout was for.
    fn spawn_check(&mut self, waiter: CheckoutReply, mut conn: ServerConn) {
        self.inflight_checks += 1;
        let self_tx = self.self_tx.clone();
        tokio::spawn(async move {
            let result = match tokio::time::timeout(CHECK_TIMEOUT, conn.check_alive()).await {
                Ok(Ok(())) => Some(conn),
                Ok(Err(err)) => {
                    warn!(error = %err, "server_check_delay liveness probe failed, closing connection");
                    None
                }
                Err(_elapsed) => {
                    warn!(timeout = ?CHECK_TIMEOUT, "server_check_delay liveness probe timed out, closing connection");
                    None
                }
            };
            let _ignored = self_tx.send(PoolMsg::CheckDone { result, waiter }).await;
        });
    }
}

/// Best-effort graceful close: encodes and writes a bare `Terminate`
/// message (giving postgres a chance to tear the backend down cleanly
/// instead of just seeing a reset TCP connection), bounded by
/// [`GRACEFUL_CLOSE_TIMEOUT`], then drops `conn` regardless of whether the
/// write finished — the actual close is just the drop; the write is pure
/// courtesy. Spawned rather than run inline so a slow/wedged socket doesn't
/// hold up the actor (see the discipline note on [`Actor::run`]).
fn spawn_close_gracefully(mut conn: ServerConn) {
    tokio::spawn(async move {
        let _ignored =
            tokio::time::timeout(GRACEFUL_CLOSE_TIMEOUT, conn.write_bytes(&TERMINATE_BYTES)).await;
    });
}

async fn dial_with_retry(
    server_cfg: &ServerConfig,
    connect_timeout: Duration,
    retry_delay: Duration,
    tls: &ServerTlsContext,
) -> Result<ServerConn, ServerError> {
    let mut last_err = None;
    for attempt in 0..MAX_DIAL_ATTEMPTS {
        match ServerConn::connect(server_cfg, connect_timeout, tls).await {
            Ok(conn) => return Ok(conn),
            Err(err) => {
                warn!(attempt, error = %err, "server dial failed");
                last_err = Some(err);
                if attempt + 1 < MAX_DIAL_ATTEMPTS {
                    sleep(retry_delay).await;
                }
            }
        }
    }
    // MAX_DIAL_ATTEMPTS >= 1, so the loop above always ran at least once and set this.
    Err(last_err.expect("dial_with_retry attempted at least once"))
}
