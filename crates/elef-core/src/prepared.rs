//! Prepared-statement bookkeeping for transaction/statement pool modes
//! (pgbouncer 1.21+ semantics — see `docs/DESIGN.md` § Prepared statements).
//!
//! Three pieces of state, each with a different lifetime, together make a
//! client-chosen statement name transparently survive being re-linked to a
//! (possibly different) pooled server connection on every transaction cycle:
//!
//! - [`StatementCache`]: process-wide (one per pool, shared by every client
//!   session against it — see [`cache_for`]), keyed by the statement's
//!   *content* (query text + parameter type OIDs, i.e. a `Parse` payload
//!   minus its name). Deduplicates identical `Parse`s from different clients
//!   into one global id `ELEF_{n}` and holds the ready-to-replay `Parse`
//!   frame for it. LRU-bounded by `ELEF_MAX_PREPARED_STATEMENTS`.
//! - [`ClientPreparedStatements`]: per client session, owned across every
//!   [`crate::server::ServerConn::link`] call for that client's lifetime —
//!   maps the client's own statement names to the global entries they
//!   resolve to right now.
//! - [`ServerPreparedSet`]: per physical server connection (a field on
//!   [`crate::server::ServerConn`], so it travels through the pool with the
//!   connection) — which global ids this *particular* backend has actually
//!   been sent a `Parse` for, LRU-bounded the same way but independently per
//!   server.
//!
//! A statement's lifetime is therefore decoupled from any one link: a client
//! can prepare a statement, disconnect from the server at the end of that
//! transaction cycle, and re-`Bind` the same client-side name on a later
//! cycle against a different pooled backend — [`crate::server::ServerConn`]
//! transparently re-`Parse`s it there first.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use bytes::Bytes;
use elef_proto::frontend::Parse;

use crate::config::Config;

/// Builds the server-side alias for global statement id `id` —
/// `docs/DESIGN.md`'s `ELEF_{n}` naming.
fn elef_stmt_name(id: u64) -> String {
    format!("ELEF_{id}")
}

/// The identity of a prepared statement's *content*: everything in a
/// `Parse` payload except the client-chosen name. Two `Parse`s with the same
/// key are the same statement as far as the server is concerned, so they
/// share one global cache entry regardless of which client (or which local
/// name) prepared them.
///
/// `tail` (the raw parameter-type-OID array) is compared byte-for-byte
/// rather than decoded — cheap (`Bytes` equality is a slice compare) and
/// exactly as precise as decoding element-by-element would be, since the
/// tail's only content *is* that array.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct StatementKey {
    query: String,
    param_type_count: i16,
    tail: Bytes,
}

impl StatementKey {
    fn from_parse(parse: &Parse) -> Self {
        Self {
            query: parse.query.clone(),
            param_type_count: parse.param_type_count,
            tail: parse.tail.clone(),
        }
    }
}

/// One entry in the global [`StatementCache`]: a content-deduplicated
/// prepared statement, identified by `id` and reachable server-side as
/// `name` (`ELEF_{id}`).
///
/// `parse_frame` is the fully encoded, renamed `Parse` message ready to
/// write to any server connection that doesn't have it yet (see
/// [`crate::server::ServerConn::link`]'s ensure-parsed step).
#[derive(Debug)]
pub struct PreparedStatement {
    /// The global, monotonically assigned id.
    pub id: u64,
    /// The server-side alias, `ELEF_{id}`.
    pub name: String,
    /// The wire-ready, renamed `Parse` frame (tag `P`) — `Parse::renamed`
    /// applied once at creation, cached rather than rebuilt on every
    /// ensure-parsed injection.
    pub parse_frame: Bytes,
    key: StatementKey,
}

struct StatementCacheInner {
    by_key: HashMap<StatementKey, Arc<PreparedStatement>>,
    /// Recency order, front = least recently used, back = most recently
    /// used. Kept as a separate `VecDeque` rather than e.g. a `LinkedHashMap`
    /// to avoid pulling in another dependency for what capacities in the
    /// hundreds make a non-issue as a linear scan.
    lru: VecDeque<StatementKey>,
    next_id: u64,
    capacity: usize,
}

/// The process-wide (really: per-pool — see [`cache_for`]) cache of
/// prepared statements, deduplicated by content and LRU-bounded at
/// `ELEF_MAX_PREPARED_STATEMENTS`.
///
/// Eviction here only ever removes the *cache's* dedup entry for a query —
/// it never invalidates a statement a client has already prepared. Every
/// [`ClientPreparedStatements`] entry holds its own `Arc<PreparedStatement>`
/// clone, so a statement evicted from this cache (because some *other*,
/// newer query pushed it out) simply stops being available for future
/// dedup; it keeps working perfectly well for every client that already has
/// it, including transparent re-`Parse` on a fresh server connection (see
/// `docs/DESIGN.md`'s eviction note — server-side cleanup is a wholly
/// separate mechanism, [`ServerPreparedSet`]).
pub struct StatementCache {
    inner: Mutex<StatementCacheInner>,
}

impl StatementCache {
    /// Builds an empty cache bounded at `capacity` distinct statements.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(StatementCacheInner {
                by_key: HashMap::new(),
                lru: VecDeque::new(),
                next_id: 0,
                capacity,
            }),
        }
    }

    /// This cache's configured capacity.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.lock().capacity
    }

    /// Resolves `parse`'s content to its global [`PreparedStatement`],
    /// creating one (and evicting the least-recently-used entry if this
    /// cache is at capacity) if no statement with this exact query text and
    /// parameter types has been seen before.
    #[must_use]
    pub fn get_or_create(&self, parse: &Parse) -> Arc<PreparedStatement> {
        let key = StatementKey::from_parse(parse);
        let mut inner = self.lock();

        if let Some(existing) = inner.by_key.get(&key) {
            let stmt = Arc::clone(existing);
            touch(&mut inner.lru, &key);
            return stmt;
        }

        let id = inner.next_id;
        inner.next_id += 1;
        let name = elef_stmt_name(id);
        let parse_frame = parse.renamed(&name).freeze();
        let stmt = Arc::new(PreparedStatement {
            id,
            name,
            parse_frame,
            key: key.clone(),
        });
        inner.by_key.insert(key.clone(), Arc::clone(&stmt));
        inner.lru.push_back(key);
        if inner.lru.len() > inner.capacity
            && let Some(evicted) = inner.lru.pop_front()
        {
            inner.by_key.remove(&evicted);
        }
        stmt
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StatementCacheInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn touch(lru: &mut VecDeque<StatementKey>, key: &StatementKey) {
    if let Some(pos) = lru.iter().position(|k| k == key) {
        let key = lru.remove(pos).expect("position just found");
        lru.push_back(key);
    }
}

/// A pool's [`StatementCache`] keyed by the identity of the [`Arc<Config>`]
/// it belongs to, so that every client session sharing one `elef::serve()`
/// invocation (one `Arc<Config>`) shares exactly one cache, while a
/// *different* invocation — e.g. a separate test in the same process
/// spinning up its own `elef::serve()` with a different
/// `ELEF_MAX_PREPARED_STATEMENTS` — gets its own.
///
/// There's no natural single place elsewhere in this crate to construct a
/// truly-per-pool singleton and thread it through every client task (that
/// wiring lives one crate up, in the `elef` binary's listener loop, which
/// this milestone's file ownership doesn't extend to) — so instead of
/// inventing a new required parameter that would ripple through every
/// caller of `session::run`, the cache attaches itself lazily to whichever
/// `Arc<Config>` a client's `run_inner` already carries.
///
/// Keyed by [`Weak`] rather than a raw pointer specifically to avoid an ABA
/// hazard: once a `Config` is dropped, a later, unrelated `Config` could in
/// principle be allocated at the same address, and a raw-pointer key would
/// then wrongly hand the new pool a cache sized (and populated) for the old
/// one. A `Weak` only ever upgrades to the exact allocation it was
/// downgraded from, so a dead entry is unambiguous and gets pruned and
/// replaced rather than silently reused.
static CACHE_REGISTRY: Mutex<Vec<(Weak<Config>, Arc<StatementCache>)>> = Mutex::new(Vec::new());

/// Returns the [`StatementCache`] shared by every client session against
/// `config`'s pool, creating one (capacity
/// `config.pool.max_prepared_statements`) the first time this exact
/// `Arc<Config>` is seen.
///
/// See the private `CACHE_REGISTRY` static's doc (just above [`cache_for`]
/// in this module's source) for why this is keyed the way it is rather than
/// being a plain `OnceLock`.
#[must_use]
pub fn cache_for(config: &Arc<Config>) -> Arc<StatementCache> {
    let mut registry = CACHE_REGISTRY
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    registry.retain(|(weak, _)| weak.strong_count() > 0);
    if let Some((_, cache)) = registry
        .iter()
        .find(|(weak, _)| weak.upgrade().is_some_and(|c| Arc::ptr_eq(&c, config)))
    {
        return Arc::clone(cache);
    }
    let cache = Arc::new(StatementCache::new(
        config.pool.max_prepared_statements as usize,
    ));
    registry.push((Arc::downgrade(config), Arc::clone(&cache)));
    cache
}

/// Why [`ClientPreparedStatements::insert`] disposed of a client `Parse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOutcome {
    /// A fresh name, or a re-`Parse` of an existing name with byte-for-byte
    /// identical content — postgres treats re-preparing the exact same
    /// statement under its own name as a harmless no-op, not an error.
    /// Either way the caller should answer with a local `ParseComplete`.
    Ok,
    /// `name` already names a *different* statement — postgres rejects this
    /// with `duplicate_prepared_statement` (`42P05`); the caller should do
    /// the same rather than silently overwriting the old binding.
    Conflict,
}

/// One client session's view of its own prepared statements: the names
/// *this* client has chosen, each resolved to the global entry it currently
/// means.
///
/// Owned by the session across every `link()` call for that client's
/// lifetime (`docs/DESIGN.md` § Prepared statements — statements outlive
/// any one transaction cycle).
#[derive(Debug, Default)]
pub struct ClientPreparedStatements {
    by_name: HashMap<String, Arc<PreparedStatement>>,
}

impl ClientPreparedStatements {
    /// Looks up `name`, cloning the `Arc` on a hit (cheap — one refcount
    /// bump) so callers can drop the borrow on `self` before doing
    /// further I/O with it.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<PreparedStatement>> {
        self.by_name.get(name).cloned()
    }

    /// Binds `name` to `stmt` in this client's namespace. See
    /// [`InsertOutcome`] for how a name collision is resolved.
    pub fn insert(&mut self, name: String, stmt: Arc<PreparedStatement>) -> InsertOutcome {
        if let Some(existing) = self.by_name.get(&name)
            && existing.key != stmt.key
        {
            return InsertOutcome::Conflict;
        }
        self.by_name.insert(name, stmt);
        InsertOutcome::Ok
    }

    /// Removes `name` from this client's namespace (client `Close` on a
    /// statement — the server-side statement is left cached for other
    /// clients, see `docs/DESIGN.md`).
    pub fn remove(&mut self, name: &str) {
        self.by_name.remove(name);
    }

    /// Drops every statement this client has prepared (`DEALLOCATE ALL` /
    /// `DISCARD ALL`).
    pub fn clear(&mut self) {
        self.by_name.clear();
    }
}

/// Which global-id-consuming `Parse`/`Close` a server response corresponds
/// to, in the exact order elef sent the requests that produced them — see
/// the rustdoc on `crate::server`'s pending-swallow queues for why order
/// alone (rather than matching by id) is enough to route each response
/// correctly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseMarker {
    /// A real client `Close(Portal)` passed through untouched — its
    /// `CloseComplete` belongs to the client.
    Forward,
    /// An elef-injected eviction `Close(Statement)` — its `CloseComplete`
    /// must be swallowed.
    Swallow,
}

/// One physical server connection's record of which global statement ids it
/// has actually been sent a `Parse` for.
///
/// LRU-bounded at `ELEF_MAX_PREPARED_STATEMENTS` independently of the
/// (content-keyed) global [`StatementCache`]. A field on
/// [`crate::server::ServerConn`], so it survives exactly as long as the
/// physical connection does — checked back into the pool, checked out by a
/// different client, all the way through — which is what makes "this
/// server already has `ELEF_7`, no need to re-`Parse` it" a meaningful
/// question to ask across transaction cycles.
#[derive(Debug, Default)]
pub struct ServerPreparedSet {
    ids: HashSet<u64>,
    /// Recency order, front = least recently used.
    lru: VecDeque<u64>,
    /// `usize::MAX` (effectively unbounded) until the first
    /// [`Self::set_capacity`] call, which every `link()` invocation makes
    /// up front from `ELEF_MAX_PREPARED_STATEMENTS` before this set is used
    /// for anything.
    capacity: usize,
}

impl ServerPreparedSet {
    /// (Re)configures the eviction bound. Idempotent — safe to call at the
    /// top of every `link()`, since the configured capacity never actually
    /// changes for the life of a process (env-var config, no reload).
    pub const fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
    }

    /// Whether this server has already been `Parse`d for global id `id`.
    #[must_use]
    pub fn contains(&self, id: u64) -> bool {
        self.ids.contains(&id)
    }

    /// Marks `id` as the most recently used entry — call after
    /// [`Self::contains`] returns `true` and the statement is about to be
    /// used again, so it isn't the next eviction candidate.
    pub fn touch(&mut self, id: u64) {
        if let Some(pos) = self.lru.iter().position(|&x| x == id) {
            self.lru.remove(pos);
            self.lru.push_back(id);
        }
    }

    /// Records that this server has just been sent a `Parse` for `id`
    /// (which must not already be tracked — callers check [`Self::contains`]
    /// first). Returns the evicted id, if adding this one pushed the set
    /// over capacity — the caller must inject a `Close` for it and swallow
    /// the resulting `CloseComplete` (`docs/DESIGN.md` § Prepared
    /// statements).
    pub fn mark_parsed(&mut self, id: u64) -> Option<u64> {
        debug_assert!(
            !self.ids.contains(&id),
            "mark_parsed called for an id already tracked; caller should have used contains()+touch() instead"
        );
        self.ids.insert(id);
        self.lru.push_back(id);
        if self.lru.len() > self.capacity {
            let evicted = self
                .lru
                .pop_front()
                .expect("len > capacity implies non-empty");
            self.ids.remove(&evicted);
            Some(evicted)
        } else {
            None
        }
    }

    /// Un-marks `id` without going through the normal eviction path — used
    /// when an injected `Parse` itself failed (the server never actually
    /// finished preparing it, so it must not be considered cached; see the
    /// error-path handling in `crate::server::ServerConn::link`).
    pub fn forget(&mut self, id: u64) {
        self.ids.remove(&id);
        if let Some(pos) = self.lru.iter().position(|&x| x == id) {
            self.lru.remove(pos);
        }
    }

    /// Drops every id this server is tracking, without injecting any
    /// `Close` — used after a real `DEALLOCATE ALL`/`DISCARD ALL` actually
    /// ran on the server, which already dropped every statement itself.
    pub fn clear(&mut self) {
        self.ids.clear();
        self.lru.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(name: &str, query: &str) -> Parse {
        Parse {
            name: name.to_string(),
            query: query.to_string(),
            param_type_count: 0,
            tail: Bytes::new(),
        }
    }

    #[test]
    fn get_or_create_dedupes_identical_content_regardless_of_client_name() {
        let cache = StatementCache::new(10);
        let a = cache.get_or_create(&parse("s1", "SELECT 1"));
        let b = cache.get_or_create(&parse("other_name", "SELECT 1"));
        assert!(
            Arc::ptr_eq(&a, &b),
            "identical query+params should share one global entry"
        );
        assert_eq!(a.name, "ELEF_0");
    }

    #[test]
    fn get_or_create_distinguishes_different_content() {
        let cache = StatementCache::new(10);
        let a = cache.get_or_create(&parse("s1", "SELECT 1"));
        let b = cache.get_or_create(&parse("s2", "SELECT 2"));
        assert_ne!(a.id, b.id);
    }

    #[test]
    fn get_or_create_evicts_lru_entry_at_capacity() {
        let cache = StatementCache::new(2);
        let a = cache.get_or_create(&parse("s", "SELECT 1"));
        let _b = cache.get_or_create(&parse("s", "SELECT 2"));
        let _c = cache.get_or_create(&parse("s", "SELECT 3"));
        // `a` was evicted from the cache's dedup map, but re-preparing the same
        // query now allocates a *new* global id rather than reusing `a`'s.
        let a_again = cache.get_or_create(&parse("s", "SELECT 1"));
        assert_ne!(
            a.id, a_again.id,
            "evicted entries are not reused by the cache"
        );
    }

    #[test]
    fn get_or_create_touches_on_hit_so_frequently_used_entries_survive() {
        let cache = StatementCache::new(2);
        let a = cache.get_or_create(&parse("s", "SELECT 1"));
        let _b = cache.get_or_create(&parse("s", "SELECT 2"));
        // touch `a` so it becomes MRU instead of `b`.
        let a_again = cache.get_or_create(&parse("s", "SELECT 1"));
        assert_eq!(a.id, a_again.id);
        let _c = cache.get_or_create(&parse("s", "SELECT 3"));
        // `b` (never touched) should have been evicted, not `a`.
        let b_again = cache.get_or_create(&parse("s", "SELECT 2"));
        assert_ne!(
            b_again.name, a_again.name,
            "b was re-created under a fresh id after eviction, distinct from a"
        );
    }

    #[test]
    fn client_prepared_statements_conflict_on_name_reuse_with_different_query() {
        let mut client = ClientPreparedStatements::default();
        let cache = StatementCache::new(10);
        let a = cache.get_or_create(&parse("s1", "SELECT 1"));
        let b = cache.get_or_create(&parse("s1", "SELECT 2"));
        assert_eq!(client.insert("s1".to_string(), a), InsertOutcome::Ok);
        assert_eq!(client.insert("s1".to_string(), b), InsertOutcome::Conflict);
    }

    #[test]
    fn client_prepared_statements_ok_on_reprepare_same_content() {
        let mut client = ClientPreparedStatements::default();
        let cache = StatementCache::new(10);
        let a = cache.get_or_create(&parse("s1", "SELECT 1"));
        let a2 = cache.get_or_create(&parse("s1", "SELECT 1"));
        assert_eq!(client.insert("s1".to_string(), a), InsertOutcome::Ok);
        assert_eq!(client.insert("s1".to_string(), a2), InsertOutcome::Ok);
    }

    #[test]
    fn client_prepared_statements_get_and_remove() {
        let mut client = ClientPreparedStatements::default();
        let cache = StatementCache::new(10);
        let a = cache.get_or_create(&parse("s1", "SELECT 1"));
        client.insert("s1".to_string(), a);
        assert!(client.get("s1").is_some());
        assert!(client.get("unknown").is_none());
        client.remove("s1");
        assert!(client.get("s1").is_none());
    }

    #[test]
    fn client_prepared_statements_clear() {
        let mut client = ClientPreparedStatements::default();
        let cache = StatementCache::new(10);
        client.insert(
            "s1".to_string(),
            cache.get_or_create(&parse("s1", "SELECT 1")),
        );
        client.insert(
            "s2".to_string(),
            cache.get_or_create(&parse("s2", "SELECT 2")),
        );
        client.clear();
        assert!(client.get("s1").is_none());
        assert!(client.get("s2").is_none());
    }

    #[test]
    fn server_prepared_set_no_eviction_under_capacity() {
        let mut set = ServerPreparedSet::default();
        set.set_capacity(10);
        assert_eq!(set.mark_parsed(1), None);
        assert_eq!(set.mark_parsed(2), None);
        assert!(set.contains(1));
        assert!(set.contains(2));
    }

    #[test]
    fn server_prepared_set_evicts_lru_at_capacity() {
        let mut set = ServerPreparedSet::default();
        set.set_capacity(2);
        assert_eq!(set.mark_parsed(1), None);
        assert_eq!(set.mark_parsed(2), None);
        // 1 is LRU; adding a third evicts it.
        assert_eq!(set.mark_parsed(3), Some(1));
        assert!(!set.contains(1));
        assert!(set.contains(2));
        assert!(set.contains(3));
    }

    #[test]
    fn server_prepared_set_touch_protects_from_eviction() {
        let mut set = ServerPreparedSet::default();
        set.set_capacity(2);
        set.mark_parsed(1);
        set.mark_parsed(2);
        set.touch(1); // 1 is now MRU, 2 is LRU
        assert_eq!(set.mark_parsed(3), Some(2));
        assert!(set.contains(1));
        assert!(set.contains(3));
    }

    #[test]
    fn server_prepared_set_forget_and_clear() {
        let mut set = ServerPreparedSet::default();
        set.set_capacity(10);
        set.mark_parsed(1);
        set.mark_parsed(2);
        set.forget(1);
        assert!(!set.contains(1));
        assert!(set.contains(2));
        set.clear();
        assert!(!set.contains(2));
    }

    #[test]
    fn cache_for_shares_one_cache_per_config_and_isolates_across_configs() {
        // Build two minimal configs via the same map shape used elsewhere; we only
        // care about identity here, so field values are irrelevant beyond what
        // Config::from_env_map requires.
        let map = HashMap::from([
            ("ELEF_SERVER_HOST".to_string(), "localhost".to_string()),
            ("ELEF_SERVER_PORT".to_string(), "5432".to_string()),
            ("ELEF_SERVER_DBNAME".to_string(), "postgres".to_string()),
            ("ELEF_SERVER_USER".to_string(), "postgres".to_string()),
            ("ELEF_MAX_PREPARED_STATEMENTS".to_string(), "5".to_string()),
        ]);
        let config_a = Arc::new(Config::from_env_map(&map).unwrap());
        let config_b = Arc::new(Config::from_env_map(&map).unwrap());

        let cache_a1 = cache_for(&config_a);
        let cache_a2 = cache_for(&config_a);
        let cache_b = cache_for(&config_b);

        assert!(
            Arc::ptr_eq(&cache_a1, &cache_a2),
            "same Arc<Config> should share one cache"
        );
        assert!(
            !Arc::ptr_eq(&cache_a1, &cache_b),
            "distinct Arc<Config>s should get distinct caches even with identical settings"
        );
        assert_eq!(cache_a1.capacity(), 5);
    }
}
