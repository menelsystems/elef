//! Cancel handling: elef's fabricated `(pid, key)` registry, local
//! execution against the real backend, and multi-replica broadcast
//! forwarding.
//!
//! See `docs/DESIGN.md` § Cancels for the contract this module implements.
//!
//! - [`CancelRegistry`] maps a client's fabricated `BackendKeyData` to
//!   whatever real server `BackendKeyData` it's currently linked to (or
//!   `None` while unlinked — a cancel for an unlinked client is a no-op,
//!   matching real postgres semantics where there's nothing to cancel).
//!   [`CancelSession`] is the RAII handle a client session task holds for
//!   the life of the connection: it registers a fresh fabricated key on
//!   construction and removes the entry on drop, so the entry's lifetime
//!   always matches the session's regardless of which of the many ways a
//!   session can end.
//! - [`handle_cancel_request`] is what a real `CancelRequest` from a client
//!   (or a raw cancel client) resolves to: execute locally if the
//!   fabricated key is known here, otherwise broadcast-forward it to every
//!   peer in `ELEF_PEER_DNS` (single-replica mode — `peer_dns` unset — just
//!   drops an unknown key).
//! - [`handle_forwarded_cancel_request`] is what a `ForwardedCancelRequest`
//!   from a peer resolves to: execute locally if known, otherwise drop.
//!   Never forwards again — that termination rule is what keeps the
//!   broadcast loop-free (`docs/DESIGN.md` § Cancels).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use elef_proto::backend::BackendKeyData;
use elef_proto::startup::StartupPacket;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::config::ServerConfig;
use crate::server::ServerError;
use crate::tls::ServerTlsContext;

/// Maps a client's fabricated `(pid, key)` to the real server
/// `BackendKeyData` it should currently forward a cancel to, if any.
///
/// Entry lifecycle (`docs/DESIGN.md` § Cancels), all driven by
/// [`CancelSession`]:
/// - **registered** at startup-completion, target `None` — nothing to
///   cancel yet.
/// - **linked**: target set to the server connection's real key whenever a
///   client is checked out a server (session mode's whole-life link, and
///   every transaction-mode `link()`).
/// - **unlinked**: target cleared back to `None` at release/unlink — a
///   cancel arriving for an unlinked client is a no-op.
/// - **removed** entirely at session end.
///
/// A plain `std::sync::Mutex` (not an async lock) guards the map: every
/// hold is a handful of `HashMap` operations, never anything that awaits.
pub struct CancelRegistry {
    targets: Mutex<HashMap<(i32, i32), Option<BackendKeyData>>>,
}

impl CancelRegistry {
    /// A fresh, empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            targets: Mutex::new(HashMap::new()),
        }
    }

    /// Hands out a fresh fabricated key, unique among currently-registered
    /// keys in this process, with no target yet. Collisions (astronomically
    /// unlikely for two random `i32`s, but checked rather than assumed) are
    /// retried with a fresh draw.
    fn register(&self) -> BackendKeyData {
        let mut rng = StdRng::from_os_rng();
        let mut targets = self.targets.lock().expect("cancel registry mutex poisoned");
        loop {
            let candidate = BackendKeyData {
                pid: rng.random(),
                key: rng.random(),
            };
            if let std::collections::hash_map::Entry::Vacant(entry) =
                targets.entry((candidate.pid, candidate.key))
            {
                entry.insert(None);
                return candidate;
            }
        }
    }

    fn set_target(&self, fabricated: BackendKeyData, target: BackendKeyData) {
        let mut targets = self.targets.lock().expect("cancel registry mutex poisoned");
        targets.insert((fabricated.pid, fabricated.key), Some(target));
    }

    fn clear_target(&self, fabricated: BackendKeyData) {
        let mut targets = self.targets.lock().expect("cancel registry mutex poisoned");
        if let Some(slot) = targets.get_mut(&(fabricated.pid, fabricated.key)) {
            *slot = None;
        }
    }

    fn remove(&self, fabricated: BackendKeyData) {
        let mut targets = self.targets.lock().expect("cancel registry mutex poisoned");
        targets.remove(&(fabricated.pid, fabricated.key));
    }

    /// Looks up `(pid, key)`.
    fn lookup(&self, pid: i32, key: i32) -> Lookup {
        let targets = self.targets.lock().expect("cancel registry mutex poisoned");
        match targets.get(&(pid, key)) {
            None => Lookup::Unknown,
            Some(None) => Lookup::Unlinked,
            Some(Some(target)) => Lookup::Linked(*target),
        }
    }
}

/// The outcome of [`CancelRegistry::lookup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lookup {
    /// The key was never registered here, or has already been removed
    /// (session ended).
    Unknown,
    /// Registered, but not currently linked to any server connection — a
    /// cancel for it is a no-op.
    Unlinked,
    /// Registered and linked: the real server `BackendKeyData` a cancel
    /// should be forwarded to.
    Linked(BackendKeyData),
}

impl Default for CancelRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// RAII handle a client session task holds for the life of its connection.
///
/// Registers a fresh fabricated key on construction, and unconditionally
/// removes that entry from the registry on drop — so the entry never
/// outlives the session, regardless of which of `session.rs`'s many exit
/// paths ends it (clean disconnect, timeout, I/O error, panic).
pub struct CancelSession {
    registry: Arc<CancelRegistry>,
    fabricated: BackendKeyData,
}

impl CancelSession {
    /// Registers a fresh fabricated key in `registry` and returns the guard
    /// alongside the key (which the caller sends to the client as
    /// `BackendKeyData`).
    #[must_use]
    pub fn register(registry: Arc<CancelRegistry>) -> (Self, BackendKeyData) {
        let fabricated = registry.register();
        (
            Self {
                registry,
                fabricated,
            },
            fabricated,
        )
    }

    /// Records that this client is now linked to `target` — a cancel for
    /// this session's fabricated key should be forwarded there.
    pub fn link(&self, target: BackendKeyData) {
        self.registry.set_target(self.fabricated, target);
    }

    /// Records that this client is no longer linked to any server
    /// connection — a cancel arriving now is a no-op.
    pub fn unlink(&self) {
        self.registry.clear_target(self.fabricated);
    }
}

impl Drop for CancelSession {
    fn drop(&mut self) {
        self.registry.remove(self.fabricated);
    }
}

/// Everything [`handle_cancel_request`]/[`handle_forwarded_cancel_request`]
/// need, built once at startup (`crates/elef/src/lib.rs`) and threaded
/// through every client session.
///
/// Deliberately its own owned bundle (rather than borrowing `Config`/the
/// pool's `ServerTlsContext` by reference) so a cancel handler — spawned via
/// `tokio::spawn` from `session.rs`'s `login()` and outliving the client
/// connection that triggered it — can hold an `Arc<CancelRuntime>` with no
/// lifetime tied to the connection at all.
pub struct CancelRuntime {
    /// The fabricated-key → target map shared with every client session.
    pub registry: Arc<CancelRegistry>,
    /// Backend connection info for dialing a fresh cancel connection —
    /// cloned from `ELEF_SERVER_*` at startup.
    pub server_cfg: ServerConfig,
    /// Server-edge TLS material, shared with the pool actor.
    pub server_tls: Arc<ServerTlsContext>,
    /// `ELEF_SERVER_CONNECT_TIMEOUT`, reused to bound the TCP connect half
    /// of a cancel dial the same way an ordinary pool dial is bounded.
    pub connect_timeout: Duration,
    /// `ELEF_CANCEL_WAIT_TIMEOUT` — bounds the entire cancel operation
    /// (dial + send for local execution; connect + send per peer for
    /// forwarding).
    pub wait_timeout: Duration,
    /// `ELEF_PEER_DNS`. `None` is single-replica mode: an unknown cancel key
    /// is dropped rather than broadcast.
    pub peer_dns: Option<String>,
    /// This process's own listen address — the default port for a bare
    /// `ELEF_PEER_DNS` hostname (`host:port` is used as given), and a
    /// best-effort way to skip forwarding to itself when a resolved peer
    /// address happens to match exactly. Not load-bearing for correctness:
    /// a forwarded request that loops back is simply looked up locally and
    /// dropped (never re-forwarded), so a missed self-skip is harmless.
    pub local_addr: SocketAddr,
}

/// Handles a real `CancelRequest` from a client.
///
/// Executes it locally if `registry` knows the fabricated `(pid, key)`,
/// otherwise broadcasts it to every peer named by `ELEF_PEER_DNS` (dropping
/// it in single-replica mode). Meant to be `tokio::spawn`ed from
/// `session.rs`'s `login()` — the connection that carried the
/// `CancelRequest` is closed immediately either way, per protocol, so this
/// runs detached from it.
pub async fn handle_cancel_request(pid: i32, key: i32, runtime: &CancelRuntime) {
    match runtime.registry.lookup(pid, key) {
        Lookup::Linked(target) => {
            info!(fabricated_pid = pid, "cancel received: executing locally");
            execute_local_cancel(runtime, target, pid).await;
        }
        Lookup::Unlinked => {
            info!(
                fabricated_pid = pid,
                "cancel received: target not linked, no-op"
            );
        }
        Lookup::Unknown => {
            if let Some(peer_dns) = runtime.peer_dns.clone() {
                info!(fabricated_pid = pid, "cancel received: forwarding to peers");
                forward_to_peers(runtime, &peer_dns, pid, key).await;
            } else {
                info!(
                    fabricated_pid = pid,
                    "cancel received: unknown key and no ELEF_PEER_DNS configured, dropping"
                );
            }
        }
    }
}

/// Handles a `ForwardedCancelRequest` from a peer: executes it locally if
/// `registry` knows the fabricated `(pid, key)`, otherwise drops it.
///
/// Deliberately never forwards again — that's what keeps the broadcast
/// loop-free (`docs/DESIGN.md` § Cancels). Meant to be `tokio::spawn`ed from
/// `login()` exactly like [`handle_cancel_request`].
pub async fn handle_forwarded_cancel_request(pid: i32, key: i32, runtime: &CancelRuntime) {
    match runtime.registry.lookup(pid, key) {
        Lookup::Linked(target) => {
            info!(
                fabricated_pid = pid,
                "forwarded cancel received: executing locally"
            );
            execute_local_cancel(runtime, target, pid).await;
        }
        Lookup::Unlinked => {
            info!(
                fabricated_pid = pid,
                "forwarded cancel received: target not linked, no-op"
            );
        }
        Lookup::Unknown => {
            info!(
                fabricated_pid = pid,
                "forwarded cancel received: key unknown locally, dropping (never re-forwarded)"
            );
        }
    }
}

/// Opens a fresh connection to the backend (same dial + TLS-negotiation
/// path `ServerConn::connect` uses pre-startup, via `crate::server::dial`),
/// sends a wire `CancelRequest` carrying `target`'s real `(pid, key)`, and
/// closes it — the entire operation bounded by `runtime.wait_timeout`.
/// `fabricated_pid` is only for logging (elef's own key for this client,
/// not what's sent over the wire).
async fn execute_local_cancel(
    runtime: &CancelRuntime,
    target: BackendKeyData,
    fabricated_pid: i32,
) {
    let attempt = async {
        let mut stream = crate::server::dial(
            &runtime.server_cfg,
            runtime.connect_timeout,
            &runtime.server_tls,
        )
        .await?;
        let packet = StartupPacket::CancelRequest {
            pid: target.pid,
            key: target.key,
        }
        .encode();
        stream.write_all(&packet).await.map_err(ServerError::Io)?;
        Ok::<(), ServerError>(())
    };
    match tokio::time::timeout(runtime.wait_timeout, attempt).await {
        Ok(Ok(())) => {
            info!(
                fabricated_pid,
                target_pid = target.pid,
                "cancel executed against backend"
            );
        }
        Ok(Err(err)) => {
            warn!(fabricated_pid, error = %err, "cancel execution failed");
        }
        Err(_elapsed) => {
            warn!(
                fabricated_pid,
                "cancel execution timed out (ELEF_CANCEL_WAIT_TIMEOUT)"
            );
        }
    }
}

/// Resolves `peer_dns` (accepting either an explicit `host:port` or a bare
/// hostname, defaulting to `runtime.local_addr`'s port for the latter — a
/// headless-service DNS name resolving to multiple A records is exactly the
/// multi-replica case this exists for) and forwards a
/// `ForwardedCancelRequest` carrying `(pid, key)` to every resolved address
/// except one that happens to match `runtime.local_addr` exactly. Every
/// forward runs concurrently, each independently bounded by
/// `runtime.wait_timeout`; errors are logged, never propagated (cancel is
/// fire-and-forget end to end, per `docs/DESIGN.md` § Cancels).
async fn forward_to_peers(runtime: &CancelRuntime, peer_dns: &str, pid: i32, key: i32) {
    let lookup_target = if peer_dns.contains(':') {
        peer_dns.to_string()
    } else {
        format!("{peer_dns}:{}", runtime.local_addr.port())
    };
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host(&lookup_target).await {
        Ok(resolved) => resolved.collect(),
        Err(err) => {
            warn!(
                peer_dns = %lookup_target,
                error = %err,
                "failed to resolve ELEF_PEER_DNS; dropping cancel forward"
            );
            return;
        }
    };
    if addrs.is_empty() {
        warn!(
            peer_dns = %lookup_target,
            "ELEF_PEER_DNS resolved to no addresses; dropping cancel forward"
        );
        return;
    }

    let packet = StartupPacket::ForwardedCancelRequest { pid, key }
        .encode()
        .freeze();
    let wait_timeout = runtime.wait_timeout;
    let mut forwards = JoinSet::new();
    for addr in addrs {
        if addr == runtime.local_addr {
            continue;
        }
        let packet = packet.clone();
        forwards.spawn(async move {
            let attempt = async {
                let mut stream = TcpStream::connect(addr).await?;
                stream.write_all(&packet).await?;
                Ok::<(), std::io::Error>(())
            };
            (addr, tokio::time::timeout(wait_timeout, attempt).await)
        });
    }

    while let Some(joined) = forwards.join_next().await {
        match joined {
            Ok((addr, Ok(Ok(())))) => debug!(peer = %addr, "forwarded cancel to peer"),
            Ok((addr, Ok(Err(err)))) => {
                warn!(peer = %addr, error = %err, "failed to forward cancel to peer");
            }
            Ok((addr, Err(_elapsed))) => {
                warn!(peer = %addr, "forwarding cancel to peer timed out (ELEF_CANCEL_WAIT_TIMEOUT)");
            }
            Err(join_err) => warn!(error = %join_err, "cancel-forward task panicked"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_starts_with_no_target() {
        let registry = Arc::new(CancelRegistry::new());
        let (_session, fabricated) = CancelSession::register(Arc::clone(&registry));
        assert_eq!(
            registry.lookup(fabricated.pid, fabricated.key),
            Lookup::Unlinked
        );
    }

    #[test]
    fn link_and_unlink_set_and_clear_the_target() {
        let registry = Arc::new(CancelRegistry::new());
        let (session, fabricated) = CancelSession::register(Arc::clone(&registry));
        let target = BackendKeyData { pid: 1, key: 2 };

        session.link(target);
        assert_eq!(
            registry.lookup(fabricated.pid, fabricated.key),
            Lookup::Linked(target)
        );

        session.unlink();
        assert_eq!(
            registry.lookup(fabricated.pid, fabricated.key),
            Lookup::Unlinked
        );
    }

    #[test]
    fn drop_removes_the_entry() {
        let registry = Arc::new(CancelRegistry::new());
        let (session, fabricated) = CancelSession::register(Arc::clone(&registry));
        drop(session);
        assert_eq!(
            registry.lookup(fabricated.pid, fabricated.key),
            Lookup::Unknown
        );
    }

    #[test]
    fn unknown_key_looks_up_to_none() {
        let registry = CancelRegistry::new();
        assert_eq!(registry.lookup(999, 999), Lookup::Unknown);
    }
}
