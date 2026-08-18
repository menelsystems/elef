//! Shared metrics registry: atomics updated on the hot path, scraped by the
//! HTTP `/metrics` endpoint (see `docs/DESIGN.md` § Observability).
//!
//! Every field is a lock-free [`AtomicU64`] so the pool actor and the
//! accept loop can update it inline without contending with the scrape
//! path. Gauges are *derived* values (idle/in-use/dialing/... counts) that
//! their single authoritative owner re-[`store`](AtomicU64::store)s
//! whenever the underlying state changes, so they can never drift or go
//! negative; counters are monotonic and only ever
//! [`fetch_add`](AtomicU64::fetch_add)ed.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Lock-free metrics registry shared between the pool actor, the accept
/// loop, and the `/metrics` HTTP handler.
///
/// Cheap to clone (wrap in `Arc`) and cheap to update: every field is a
/// bare [`AtomicU64`] updated with [`Ordering::Relaxed`] — metrics are
/// observational, not synchronization points, so relaxed ordering across
/// threads is sufficient (each field's writer is single-threaded: the pool
/// actor owns the pool gauges, the accept loop owns the client counters).
#[derive(Debug, Default)]
pub struct Metrics {
    // --- gauges: re-derived by their owner on every state transition ---
    /// Client connections currently accepted (owned by the accept loop).
    pub clients_active: AtomicU64,
    /// Backend server connections idle in the pool (owned by the pool actor).
    pub servers_idle: AtomicU64,
    /// Backend server connections currently checked out (owned by the pool actor).
    pub servers_active: AtomicU64,
    /// Backend server connections currently being dialed (owned by the pool actor).
    pub servers_dialing: AtomicU64,
    /// Backend server connections currently running `server_reset_query`
    /// (owned by the pool actor).
    pub servers_resetting: AtomicU64,
    /// Checkout requests currently queued waiting for a server connection
    /// (owned by the pool actor).
    pub checkouts_waiting: AtomicU64,

    // --- counters: monotonic ---
    /// Client connections accepted since start.
    pub clients_total: AtomicU64,
    /// Client connections rejected for exceeding `ELEF_MAX_CLIENT_CONN`.
    pub clients_rejected_maxconn_total: AtomicU64,
    /// Pool checkouts served since start.
    pub checkouts_total: AtomicU64,
    /// Checkouts that exceeded `ELEF_QUERY_WAIT_TIMEOUT`.
    pub checkout_wait_timeouts_total: AtomicU64,
    /// Backend dial attempts started.
    pub server_dials_total: AtomicU64,
    /// Backend dial attempts that failed after all retries.
    pub server_dial_failures_total: AtomicU64,
    /// `server_reset_query` runs started.
    pub resets_total: AtomicU64,
    /// `server_reset_query` runs that failed or timed out.
    pub reset_failures_total: AtomicU64,
    /// Backend connections lost to an I/O error mid-use (no reset possible).
    pub servers_lost_total: AtomicU64,
    /// Running sum of time spent by checkouts waiting in the pool's queue,
    /// in microseconds. Exposed in seconds as
    /// `elef_checkout_wait_seconds_total`. See [`Self::render_prometheus`]
    /// for why this is a sum rather than a histogram.
    pub checkout_wait_micros_total: AtomicU64,
    /// Idle connections closed for exceeding `ELEF_SERVER_LIFETIME`
    /// (whether caught idle by the pool's maintenance tick or found
    /// over-lifetime at checkin).
    pub server_lifetime_closes_total: AtomicU64,
    /// Idle connections closed for exceeding `ELEF_SERVER_IDLE_TIMEOUT`.
    pub server_idle_closes_total: AtomicU64,
    /// `ELEF_SERVER_CHECK_DELAY` liveness probes (`SELECT 1`) that failed or
    /// timed out, discarding the connection.
    pub server_check_failures_total: AtomicU64,
    /// Checkouts torn down by `ELEF_QUERY_TIMEOUT`.
    pub query_timeouts_total: AtomicU64,
    /// Links torn down by `ELEF_TRANSACTION_TIMEOUT`.
    pub transaction_timeouts_total: AtomicU64,
    /// Links torn down by `ELEF_IDLE_TRANSACTION_TIMEOUT`.
    pub idle_transaction_timeouts_total: AtomicU64,
    /// Clients disconnected by `ELEF_CLIENT_IDLE_TIMEOUT` while unlinked.
    pub client_idle_timeouts_total: AtomicU64,
    /// Dials started beyond `ELEF_POOL_SIZE` to serve a waiter queued
    /// longer than `ELEF_RESERVE_POOL_TIMEOUT` (`ELEF_RESERVE_POOL_SIZE`).
    pub reserve_pool_dials_total: AtomicU64,
}

impl Metrics {
    /// Allocates a fresh, zeroed registry behind an `Arc`.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Adds `elapsed` to the running checkout-wait sum. Called once per
    /// dequeue from the pool's waiter queue (see `elef-core/src/pool.rs`),
    /// regardless of whether the checkout ultimately succeeded.
    pub fn record_checkout_wait(&self, elapsed: Duration) {
        // Saturates rather than wraps on an absurdly long wait (would need
        // ~584,000 years of cumulative wait time to matter); wrapping would
        // be the actually-wrong behavior for a monotonic sum.
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.checkout_wait_micros_total
            .fetch_add(micros, Ordering::Relaxed);
    }

    /// Renders the registry as Prometheus text exposition format 0.0.4.
    ///
    /// Every metric carries the `elef_` prefix and a `# HELP`/`# TYPE`
    /// pair; counters are named with a `_total` suffix per convention.
    ///
    /// There is no histogram or summary type for checkout wait time yet —
    /// only `elef_checkout_wait_seconds_total` (a running sum) alongside
    /// `elef_checkouts_total` (the count of checkouts it was accumulated
    /// over). Dividing the two gives the average wait; bucket boundaries
    /// for a real histogram aren't worth committing to before there's
    /// production data to pick them from.
    #[must_use]
    #[allow(
        clippy::cast_precision_loss,
        reason = "microseconds -> seconds for display only; losing precision past 2^53us (~285 years of cumulative wait) is not a real concern"
    )]
    pub fn render_prometheus(&self) -> String {
        use std::fmt::Write as _;

        let mut out = String::new();
        for (name, help, value) in self.gauge_table() {
            let _ignored = writeln!(
                out,
                "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {value}"
            );
        }
        for (name, help, value) in self.counter_table() {
            let _ignored = writeln!(
                out,
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}"
            );
        }

        let wait_seconds =
            self.checkout_wait_micros_total.load(Ordering::Relaxed) as f64 / 1_000_000.0;
        let _ignored = writeln!(
            out,
            "# HELP elef_checkout_wait_seconds_total Sum of time spent waiting for a checkout; \
             divide by elef_checkouts_total for the average (no histogram yet).\n\
             # TYPE elef_checkout_wait_seconds_total counter\n\
             elef_checkout_wait_seconds_total {wait_seconds}"
        );

        out
    }

    /// `(name, help, value)` for every gauge, in the order they render.
    fn gauge_table(&self) -> [(&'static str, &'static str, u64); 6] {
        [
            (
                "elef_clients_active",
                "Client connections currently accepted.",
                self.clients_active.load(Ordering::Relaxed),
            ),
            (
                "elef_servers_idle",
                "Backend server connections idle in the pool.",
                self.servers_idle.load(Ordering::Relaxed),
            ),
            (
                "elef_servers_active",
                "Backend server connections currently checked out.",
                self.servers_active.load(Ordering::Relaxed),
            ),
            (
                "elef_servers_dialing",
                "Backend server connections currently being dialed.",
                self.servers_dialing.load(Ordering::Relaxed),
            ),
            (
                "elef_servers_resetting",
                "Backend server connections currently running server_reset_query.",
                self.servers_resetting.load(Ordering::Relaxed),
            ),
            (
                "elef_checkouts_waiting",
                "Checkout requests currently queued waiting for a server connection.",
                self.checkouts_waiting.load(Ordering::Relaxed),
            ),
        ]
    }

    /// `(name, help, value)` for every plain counter (i.e. excluding
    /// `elef_checkout_wait_seconds_total`, which [`Self::render_prometheus`]
    /// renders separately since its value is a derived `f64`, not a raw
    /// `u64` load), in the order they render.
    fn counter_table(&self) -> [(&'static str, &'static str, u64); 17] {
        [
            (
                "elef_clients_total",
                "Client connections accepted since start.",
                self.clients_total.load(Ordering::Relaxed),
            ),
            (
                "elef_clients_rejected_maxconn_total",
                "Client connections rejected for exceeding ELEF_MAX_CLIENT_CONN.",
                self.clients_rejected_maxconn_total.load(Ordering::Relaxed),
            ),
            (
                "elef_checkouts_total",
                "Pool checkouts served since start.",
                self.checkouts_total.load(Ordering::Relaxed),
            ),
            (
                "elef_checkout_wait_timeouts_total",
                "Checkouts that exceeded ELEF_QUERY_WAIT_TIMEOUT.",
                self.checkout_wait_timeouts_total.load(Ordering::Relaxed),
            ),
            (
                "elef_server_dials_total",
                "Backend dial attempts started.",
                self.server_dials_total.load(Ordering::Relaxed),
            ),
            (
                "elef_server_dial_failures_total",
                "Backend dial attempts that failed after all retries.",
                self.server_dial_failures_total.load(Ordering::Relaxed),
            ),
            (
                "elef_resets_total",
                "server_reset_query runs started.",
                self.resets_total.load(Ordering::Relaxed),
            ),
            (
                "elef_reset_failures_total",
                "server_reset_query runs that failed or timed out.",
                self.reset_failures_total.load(Ordering::Relaxed),
            ),
            (
                "elef_servers_lost_total",
                "Backend connections lost to an I/O error mid-use.",
                self.servers_lost_total.load(Ordering::Relaxed),
            ),
            (
                "elef_server_lifetime_closes_total",
                "Connections closed for exceeding ELEF_SERVER_LIFETIME.",
                self.server_lifetime_closes_total.load(Ordering::Relaxed),
            ),
            (
                "elef_server_idle_closes_total",
                "Idle connections closed for exceeding ELEF_SERVER_IDLE_TIMEOUT.",
                self.server_idle_closes_total.load(Ordering::Relaxed),
            ),
            (
                "elef_server_check_failures_total",
                "ELEF_SERVER_CHECK_DELAY liveness probes that failed or timed out.",
                self.server_check_failures_total.load(Ordering::Relaxed),
            ),
            (
                "elef_query_timeouts_total",
                "Checkouts torn down by ELEF_QUERY_TIMEOUT.",
                self.query_timeouts_total.load(Ordering::Relaxed),
            ),
            (
                "elef_transaction_timeouts_total",
                "Links torn down by ELEF_TRANSACTION_TIMEOUT.",
                self.transaction_timeouts_total.load(Ordering::Relaxed),
            ),
            (
                "elef_idle_transaction_timeouts_total",
                "Links torn down by ELEF_IDLE_TRANSACTION_TIMEOUT.",
                self.idle_transaction_timeouts_total.load(Ordering::Relaxed),
            ),
            (
                "elef_client_idle_timeouts_total",
                "Clients disconnected by ELEF_CLIENT_IDLE_TIMEOUT while unlinked.",
                self.client_idle_timeouts_total.load(Ordering::Relaxed),
            ),
            (
                "elef_reserve_pool_dials_total",
                "Dials started beyond ELEF_POOL_SIZE via ELEF_RESERVE_POOL_SIZE.",
                self.reserve_pool_dials_total.load(Ordering::Relaxed),
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::{Metrics, Ordering};
    use std::sync::Arc;

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "a flat list of stores plus one big literal string assertion; splitting it up \
                  would just scatter the one thing this test needs to be legible — the full \
                  exact rendered output — across multiple functions"
    )]
    fn renders_known_state_exactly() {
        let m = Metrics::default();
        m.clients_active.store(3, Ordering::Relaxed);
        m.servers_idle.store(2, Ordering::Relaxed);
        m.servers_active.store(1, Ordering::Relaxed);
        m.servers_dialing.store(0, Ordering::Relaxed);
        m.servers_resetting.store(0, Ordering::Relaxed);
        m.checkouts_waiting.store(0, Ordering::Relaxed);
        m.clients_total.store(10, Ordering::Relaxed);
        m.clients_rejected_maxconn_total.store(0, Ordering::Relaxed);
        m.checkouts_total.store(7, Ordering::Relaxed);
        m.checkout_wait_timeouts_total.store(0, Ordering::Relaxed);
        m.server_dials_total.store(4, Ordering::Relaxed);
        m.server_dial_failures_total.store(1, Ordering::Relaxed);
        m.resets_total.store(5, Ordering::Relaxed);
        m.reset_failures_total.store(0, Ordering::Relaxed);
        m.servers_lost_total.store(0, Ordering::Relaxed);
        m.checkout_wait_micros_total
            .store(2_500_000, Ordering::Relaxed);
        m.server_lifetime_closes_total.store(0, Ordering::Relaxed);
        m.server_idle_closes_total.store(0, Ordering::Relaxed);
        m.server_check_failures_total.store(0, Ordering::Relaxed);
        m.query_timeouts_total.store(0, Ordering::Relaxed);
        m.transaction_timeouts_total.store(0, Ordering::Relaxed);
        m.idle_transaction_timeouts_total
            .store(0, Ordering::Relaxed);
        m.client_idle_timeouts_total.store(0, Ordering::Relaxed);
        m.reserve_pool_dials_total.store(0, Ordering::Relaxed);

        let expected = "\
# HELP elef_clients_active Client connections currently accepted.
# TYPE elef_clients_active gauge
elef_clients_active 3
# HELP elef_servers_idle Backend server connections idle in the pool.
# TYPE elef_servers_idle gauge
elef_servers_idle 2
# HELP elef_servers_active Backend server connections currently checked out.
# TYPE elef_servers_active gauge
elef_servers_active 1
# HELP elef_servers_dialing Backend server connections currently being dialed.
# TYPE elef_servers_dialing gauge
elef_servers_dialing 0
# HELP elef_servers_resetting Backend server connections currently running server_reset_query.
# TYPE elef_servers_resetting gauge
elef_servers_resetting 0
# HELP elef_checkouts_waiting Checkout requests currently queued waiting for a server connection.
# TYPE elef_checkouts_waiting gauge
elef_checkouts_waiting 0
# HELP elef_clients_total Client connections accepted since start.
# TYPE elef_clients_total counter
elef_clients_total 10
# HELP elef_clients_rejected_maxconn_total Client connections rejected for exceeding ELEF_MAX_CLIENT_CONN.
# TYPE elef_clients_rejected_maxconn_total counter
elef_clients_rejected_maxconn_total 0
# HELP elef_checkouts_total Pool checkouts served since start.
# TYPE elef_checkouts_total counter
elef_checkouts_total 7
# HELP elef_checkout_wait_timeouts_total Checkouts that exceeded ELEF_QUERY_WAIT_TIMEOUT.
# TYPE elef_checkout_wait_timeouts_total counter
elef_checkout_wait_timeouts_total 0
# HELP elef_server_dials_total Backend dial attempts started.
# TYPE elef_server_dials_total counter
elef_server_dials_total 4
# HELP elef_server_dial_failures_total Backend dial attempts that failed after all retries.
# TYPE elef_server_dial_failures_total counter
elef_server_dial_failures_total 1
# HELP elef_resets_total server_reset_query runs started.
# TYPE elef_resets_total counter
elef_resets_total 5
# HELP elef_reset_failures_total server_reset_query runs that failed or timed out.
# TYPE elef_reset_failures_total counter
elef_reset_failures_total 0
# HELP elef_servers_lost_total Backend connections lost to an I/O error mid-use.
# TYPE elef_servers_lost_total counter
elef_servers_lost_total 0
# HELP elef_server_lifetime_closes_total Connections closed for exceeding ELEF_SERVER_LIFETIME.
# TYPE elef_server_lifetime_closes_total counter
elef_server_lifetime_closes_total 0
# HELP elef_server_idle_closes_total Idle connections closed for exceeding ELEF_SERVER_IDLE_TIMEOUT.
# TYPE elef_server_idle_closes_total counter
elef_server_idle_closes_total 0
# HELP elef_server_check_failures_total ELEF_SERVER_CHECK_DELAY liveness probes that failed or timed out.
# TYPE elef_server_check_failures_total counter
elef_server_check_failures_total 0
# HELP elef_query_timeouts_total Checkouts torn down by ELEF_QUERY_TIMEOUT.
# TYPE elef_query_timeouts_total counter
elef_query_timeouts_total 0
# HELP elef_transaction_timeouts_total Links torn down by ELEF_TRANSACTION_TIMEOUT.
# TYPE elef_transaction_timeouts_total counter
elef_transaction_timeouts_total 0
# HELP elef_idle_transaction_timeouts_total Links torn down by ELEF_IDLE_TRANSACTION_TIMEOUT.
# TYPE elef_idle_transaction_timeouts_total counter
elef_idle_transaction_timeouts_total 0
# HELP elef_client_idle_timeouts_total Clients disconnected by ELEF_CLIENT_IDLE_TIMEOUT while unlinked.
# TYPE elef_client_idle_timeouts_total counter
elef_client_idle_timeouts_total 0
# HELP elef_reserve_pool_dials_total Dials started beyond ELEF_POOL_SIZE via ELEF_RESERVE_POOL_SIZE.
# TYPE elef_reserve_pool_dials_total counter
elef_reserve_pool_dials_total 0
# HELP elef_checkout_wait_seconds_total Sum of time spent waiting for a checkout; divide by elef_checkouts_total for the average (no histogram yet).
# TYPE elef_checkout_wait_seconds_total counter
elef_checkout_wait_seconds_total 2.5
";
        assert_eq!(m.render_prometheus(), expected);
    }

    #[test]
    fn every_metric_line_has_the_elef_prefix() {
        let m = Metrics::default();
        let rendered = m.render_prometheus();
        for line in rendered.lines().filter(|l| !l.starts_with('#')) {
            assert!(
                line.starts_with("elef_"),
                "metric line missing elef_ prefix: {line}"
            );
        }
    }

    #[test]
    fn concurrent_updates_land_exactly() {
        let m = Metrics::new();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let m = Arc::clone(&m);
            handles.push(std::thread::spawn(move || {
                for _ in 0..1000 {
                    m.checkouts_total.fetch_add(1, Ordering::Relaxed);
                    m.record_checkout_wait(std::time::Duration::from_micros(10));
                }
            }));
        }
        for h in handles {
            h.join().expect("worker thread panicked");
        }
        assert_eq!(m.checkouts_total.load(Ordering::Relaxed), 8000);
        assert_eq!(m.checkout_wait_micros_total.load(Ordering::Relaxed), 80_000);
    }
}
