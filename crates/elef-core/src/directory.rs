//! Session directory: a live registry of every non-admin client session,
//! backing the admin console's `SHOW CLIENTS` and `KILL`/`KILL_CLIENT`
//! commands (`docs/DESIGN.md` § Admin console).
//!
//! Mirrors [`crate::cancel::CancelRegistry`]/[`crate::cancel::CancelSession`]'s
//! shape: a shared [`SessionDirectory`] behind an `Arc`, and an RAII
//! [`DirectoryEntry`] a client session task holds for the life of its
//! connection — registered once startup has parsed far enough to know the
//! requested user/database, deregistered unconditionally on drop regardless
//! of which of `session.rs`'s many exit paths ends the session.
//!
//! ## KILL granularity, honestly
//!
//! Every `ClientInfo` carries a `kill: Arc<Notify>` a session task can
//! `select!` on to learn it's been asked to go away. How quickly that
//! actually happens depends on where in its lifecycle the session is when
//! the notify fires:
//!
//! - **Unlinked / idle** (waiting on the client socket between transaction
//!   cycles, or session mode's fresh-connection wait): `session.rs` selects
//!   on the kill notify right alongside the socket read, so the kill takes
//!   effect immediately — the client is disconnected with no wait.
//! - **Linked** (mid-relay, mid-transaction-cycle): the relay/link loop
//!   itself lives in `server.rs` (out of this milestone's file ownership),
//!   which does not select on the kill notify. A kill fired at a linked
//!   client is only observed at its next natural release point — the
//!   transaction cycle ending, or the client disconnecting — same as it
//!   would happen anyway. This is a real limitation, not a rounding error:
//!   a client stuck in a long-running query is genuinely not
//!   interruptible via `KILL_CLIENT` in this milestone. `PAUSE`/`KILL`'s
//!   pool-side effects ([`crate::pool`]) still apply independent of this.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::Notify;

/// A client session's coarse lifecycle state, updated by `session.rs` at
/// its natural transitions. Mirrors pgbouncer's `SHOW CLIENTS` `state`
/// column loosely — see [`ClientState::as_str`] for the exact strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    /// Startup/auth still in progress. Never actually observed in the
    /// directory today (registration happens after auth completes), but
    /// kept as a state for forward compatibility and to document the
    /// lifecycle explicitly.
    Login,
    /// Unlinked: waiting on the client socket for the next transaction
    /// cycle (transaction/statement mode), or a session-mode client's
    /// checkout not yet completed.
    Idle,
    /// Checked out a server connection and actively linked/relaying.
    Linked,
    /// Session is winding down (kill fired, or the connection is in its
    /// final teardown) — a transient state; entries are removed from the
    /// directory immediately after, via [`DirectoryEntry::drop`].
    Draining,
}

impl ClientState {
    /// The string rendered in the admin console's `SHOW CLIENTS` `state`
    /// column.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ClientState::Login => "login",
            ClientState::Idle => "idle",
            ClientState::Linked => "active",
            ClientState::Draining => "draining",
        }
    }
}

/// A registered client session's directory entry.
struct ClientInfo {
    user: String,
    database: String,
    addr: String,
    connected_at: Instant,
    state: ClientState,
    kill: Arc<Notify>,
}

/// A point-in-time copy of one directory entry, for rendering `SHOW
/// CLIENTS` without holding the directory's lock while formatting.
#[derive(Debug, Clone)]
pub struct ClientSnapshot {
    /// The session directory id (also what `KILL_CLIENT <id>` takes).
    pub id: u64,
    /// The client's requested startup `user`.
    pub user: String,
    /// The client's requested startup `database`.
    pub database: String,
    /// The peer socket address, as text.
    pub addr: String,
    /// Current lifecycle state.
    pub state: ClientState,
    /// Seconds since this session was registered.
    pub connect_age_seconds: u64,
}

/// Shared registry of every currently-connected non-admin client session.
/// Admin console sessions are deliberately never registered here — `SHOW
/// CLIENTS` lists ordinary clients, and an admin session killing itself via
/// `KILL` would be a strange (and pgbouncer-inauthentic) thing to support.
///
/// A plain `std::sync::Mutex` guards the map, same reasoning as
/// [`crate::cancel::CancelRegistry`]: every hold is a handful of `HashMap`
/// operations, never anything that awaits.
pub struct SessionDirectory {
    next_id: AtomicU64,
    sessions: Mutex<HashMap<u64, ClientInfo>>,
}

impl SessionDirectory {
    /// A fresh, empty directory.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            sessions: Mutex::new(HashMap::new()),
        })
    }

    /// Registers a new client session and returns the RAII guard the
    /// caller (`session.rs`) should hold for the life of the connection.
    /// `state` starts at [`ClientState::Idle`] — by the time `session.rs`
    /// knows enough to register (startup parsed, auth complete), the
    /// session either goes straight into a link or waits idle for one.
    #[must_use]
    pub fn register(
        self_: &Arc<Self>,
        user: String,
        database: String,
        addr: String,
    ) -> DirectoryEntry {
        let id = self_.next_id.fetch_add(1, Ordering::Relaxed);
        let kill = Arc::new(Notify::new());
        let info = ClientInfo {
            user,
            database,
            addr,
            connected_at: Instant::now(),
            state: ClientState::Idle,
            kill: Arc::clone(&kill),
        };
        self_
            .sessions
            .lock()
            .expect("session directory mutex poisoned")
            .insert(id, info);
        DirectoryEntry {
            directory: Arc::clone(self_),
            id,
            kill,
        }
    }

    /// A point-in-time snapshot of every registered session, for `SHOW
    /// CLIENTS`. Ordered by ascending id (insertion order) so output is
    /// stable across calls in a quiescent system.
    #[must_use]
    pub fn snapshot(&self) -> Vec<ClientSnapshot> {
        let sessions = self
            .sessions
            .lock()
            .expect("session directory mutex poisoned");
        let mut out: Vec<ClientSnapshot> = sessions
            .iter()
            .map(|(&id, info)| ClientSnapshot {
                id,
                user: info.user.clone(),
                database: info.database.clone(),
                addr: info.addr.clone(),
                state: info.state,
                connect_age_seconds: info.connected_at.elapsed().as_secs(),
            })
            .collect();
        out.sort_by_key(|c| c.id);
        out
    }

    /// The number of currently-registered sessions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions
            .lock()
            .expect("session directory mutex poisoned")
            .len()
    }

    /// Whether no sessions are currently registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Fires the kill notify for a single session by id. Returns `false` if
    /// no session with that id is registered (`KILL_CLIENT <id>` reports
    /// this as an error to the admin console operator).
    ///
    /// Uses [`Notify::notify_one`] rather than `notify_waiters` on purpose:
    /// each session's `kill` `Notify` only ever has one logical waiter (its
    /// own session task, selecting on [`DirectoryEntry::killed`]), and
    /// `notify_one` — unlike `notify_waiters` — leaves a permit behind when
    /// nothing is waiting yet, so a kill fired at a session that hasn't
    /// reached its next select point is not lost.
    pub fn kill(&self, id: u64) -> bool {
        let sessions = self
            .sessions
            .lock()
            .expect("session directory mutex poisoned");
        match sessions.get(&id) {
            Some(info) => {
                info.kill.notify_one();
                true
            }
            None => false,
        }
    }

    /// Fires the kill notify for every currently-registered session (`KILL`
    /// with no id — see `docs/DESIGN.md` § Admin console). Returns how many
    /// sessions were signalled. See [`Self::kill`] for why `notify_one`.
    pub fn kill_all(&self) -> usize {
        let sessions = self
            .sessions
            .lock()
            .expect("session directory mutex poisoned");
        for info in sessions.values() {
            info.kill.notify_one();
        }
        sessions.len()
    }

    fn deregister(&self, id: u64) {
        self.sessions
            .lock()
            .expect("session directory mutex poisoned")
            .remove(&id);
    }

    fn set_state(&self, id: u64, state: ClientState) {
        if let Some(info) = self
            .sessions
            .lock()
            .expect("session directory mutex poisoned")
            .get_mut(&id)
        {
            info.state = state;
        }
    }
}

impl Default for SessionDirectory {
    fn default() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            sessions: Mutex::new(HashMap::new()),
        }
    }
}

/// RAII handle a client session task holds for the life of its connection
/// (see the module doc's KILL-granularity note for what selecting on
/// [`Self::killed`] actually buys you at each point in the session
/// lifecycle). Unconditionally deregisters the entry on drop.
pub struct DirectoryEntry {
    directory: Arc<SessionDirectory>,
    id: u64,
    kill: Arc<Notify>,
}

impl DirectoryEntry {
    /// This session's directory id.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Records that this session is now checked out a server connection
    /// and actively linked/relaying.
    pub fn mark_linked(&self) {
        self.directory.set_state(self.id, ClientState::Linked);
    }

    /// Records that this session is unlinked, waiting on the client socket
    /// for its next transaction cycle (or a session-mode client's checkout
    /// still pending).
    pub fn mark_idle(&self) {
        self.directory.set_state(self.id, ClientState::Idle);
    }

    /// A future that resolves once this session's kill notify fires
    /// (`KILL` or `KILL_CLIENT <id>` from the admin console). Meant to be
    /// selected on alongside the client socket read at every point
    /// `session.rs` can cheaply do so — see the module doc for exactly
    /// where that is and isn't.
    pub async fn killed(&self) {
        self.kill.notified().await;
    }
}

impl Drop for DirectoryEntry {
    fn drop(&mut self) {
        self.directory.deregister(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_appears_in_snapshot() {
        let dir = SessionDirectory::new();
        let entry = SessionDirectory::register(
            &dir,
            "alice".to_string(),
            "app".to_string(),
            "127.0.0.1:1234".to_string(),
        );
        let snap = dir.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].id, entry.id());
        assert_eq!(snap[0].user, "alice");
        assert_eq!(snap[0].database, "app");
        assert_eq!(snap[0].state, ClientState::Idle);
    }

    #[test]
    fn mark_linked_updates_state() {
        let dir = SessionDirectory::new();
        let entry = SessionDirectory::register(
            &dir,
            "alice".to_string(),
            "app".to_string(),
            "127.0.0.1:1234".to_string(),
        );
        entry.mark_linked();
        let snap = dir.snapshot();
        assert_eq!(snap[0].state, ClientState::Linked);
        entry.mark_idle();
        let snap = dir.snapshot();
        assert_eq!(snap[0].state, ClientState::Idle);
    }

    #[test]
    fn drop_removes_the_entry() {
        let dir = SessionDirectory::new();
        let entry = SessionDirectory::register(
            &dir,
            "alice".to_string(),
            "app".to_string(),
            "127.0.0.1:1234".to_string(),
        );
        drop(entry);
        assert_eq!(dir.snapshot().len(), 0);
        assert_eq!(dir.len(), 0);
    }

    #[test]
    fn kill_unknown_id_returns_false() {
        let dir = SessionDirectory::new();
        assert!(!dir.kill(999));
    }

    #[tokio::test]
    async fn kill_wakes_killed_future() {
        let dir = SessionDirectory::new();
        let entry = SessionDirectory::register(
            &dir,
            "alice".to_string(),
            "app".to_string(),
            "127.0.0.1:1234".to_string(),
        );
        assert!(dir.kill(entry.id()));
        // Already-notified Notify::notified() resolves immediately.
        tokio::time::timeout(std::time::Duration::from_secs(1), entry.killed())
            .await
            .expect("killed() should resolve promptly after kill()");
    }

    #[tokio::test]
    async fn kill_all_wakes_every_session() {
        let dir = SessionDirectory::new();
        let a = SessionDirectory::register(
            &dir,
            "a".to_string(),
            "app".to_string(),
            "127.0.0.1:1".to_string(),
        );
        let b = SessionDirectory::register(
            &dir,
            "b".to_string(),
            "app".to_string(),
            "127.0.0.1:2".to_string(),
        );
        assert_eq!(dir.kill_all(), 2);
        tokio::time::timeout(std::time::Duration::from_secs(1), a.killed())
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), b.killed())
            .await
            .unwrap();
    }
}
