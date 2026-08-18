# Elef design contract

Elef is a kube-native PostgreSQL connection pooler in Rust — a multicore successor to
pgbouncer for two topologies: (1) sidecar next to an API pod, (2) always-on front proxy
in a SaaS where clients never hit postgres directly. This document is the contract every
implementation task must follow. Deviations require an explicit decision, not drift.

## Non-negotiable scope decisions

- **One database, one backend user per deployment.** There is no `[databases]` or
  `[users]` map and never will be. Scale-out = more replicas or more deployments.
- **Env-var config only.** No config file, no RELOAD. Config change = pod restart.
- **Multicore single process.** No so_reuseport multi-instance dance, no `-R` fd handover.
- **Out of scope (documented limitations):** replication connections through the pooler,
  pam/ldap/hba/cert client auth, syslog, dns ttl knobs, autodb, `disable_pqexec`.

## Architecture

- **Runtime:** tokio, multi-threaded scheduler.
- **Pool = actor.** The pool is a task that *owns* its server connections. Clients
  check out/in via mpsc channels + oneshot replies. No shared mutable hot state, no
  locks around connections. Accounting (active/idle/waiting counts) lives in the actor,
  exact by construction; metrics exported via atomic gauges the actor updates.
- **Per-client task:** each accepted client connection runs one task driving a state
  machine: startup → auth → linked/relaying ⇄ idle-in-pool (mode-dependent).
- **Workspace crates:**
  - `elef-proto` — protocol v3 codec. **Zero I/O, zero tokio deps** (bytes only).
    Fuzzable, unit-tested against golden byte captures.
  - `elef-core` — config-from-env, pool actor, session state machines, auth, relay
    logic (generic over `AsyncRead/AsyncWrite`).
  - `elef` — the binary: main, listeners, TLS acceptor, admin console wiring,
    metrics/health HTTP server, signal handling.
- **Code standards:** edition 2024, `clippy::pedantic` at workspace level (allow-list
  specific lints with a comment when genuinely wrong), `-D warnings`, no `unsafe`
  without a `// SAFETY:` justification, `tracing` for all logging (structured, stdout;
  json format behind `ELEF_LOG_FORMAT=json`).

## Protocol (elef-proto)

Hand-rolled postgres protocol v3. The pooler deeply parses only a subset; everything
else is framed and relayed.

- Framing: 1-byte tag + i32 length (startup packet: no tag). Incremental decoder over
  `bytes::BytesMut`, no copies for relay-through messages.
- Payload parsing uses **nom** (user decision, 2026-08-17): the framing layer stays
  hand-rolled on `bytes` (zero-copy relay), but message-payload grammars are nom
  combinators over `&[u8]` (complete input — the frame length is always known).
  Encoders remain hand-rolled on `BufMut`.
- Fully parsed: StartupMessage (incl. protocol negotiation, `SSLRequest`,
  `GSSENCRequest` → reject politely, `CancelRequest`), auth family
  (AuthenticationOk/MD5Password/SASL/SASLContinue/SASLFinal, SASLInitialResponse…),
  PasswordMessage, ErrorResponse/NoticeResponse, ParameterStatus, BackendKeyData,
  ReadyForQuery (with txn status byte I/T/E), Query, Parse/Bind/Describe/Execute/
  Close/Sync/Flush (headers + names; param payloads relayed opaquely where possible),
  ParseComplete/BindComplete/CloseComplete, CommandComplete, EmptyQueryResponse,
  CopyInResponse/CopyOutResponse/CopyBothResponse/CopyData/CopyDone/CopyFail,
  Terminate, NegotiateProtocolVersion.
- Direct-TLS accept (pg17 style): sniff first bytes for a TLS ClientHello vs
  SSLRequest vs plain startup.
- Cancel keys: elef fabricates its own BackendKeyData per client; the key encodes a
  16-bit forwarded-marker-safe layout (see cancels below).

## Pool modes

Build order: session → transaction → statement.

- **session:** server released when client disconnects. `server_reset_query`
  (default `DISCARD ALL`) runs before the server returns to the pool.
- **transaction:** server released at ReadyForQuery(idle) — i.e. transaction end.
  `server_reset_query` is NOT run (pgbouncer semantics) unless
  `server_reset_query_always=1`. Session state (SET/RESET, LISTEN, advisory locks,
  WITH HOLD cursors, temp tables) is documented-broken, same as pgbouncer.
- **statement:** transaction mode + multi-statement transactions rejected (client
  attempting to stay in a transaction across a Sync gets an error).
- Startup parameter handling: unknown params rejected unless in
  `ELEF_IGNORE_STARTUP_PARAMETERS`; tracked GUCs (client_encoding, datestyle,
  timezone, standard_conforming_strings, application_name + `ELEF_TRACK_EXTRA_PARAMETERS`,
  default IntervalStyle) are recorded per client from ParameterStatus and replayed
  onto a server connection at link time when they differ.

## Prepared statements (transaction/statement mode)

pgbouncer 1.21+ semantics, sequenced LAST among protocol features:

- Track client `Parse` (name, query, param types) in a per-client map; rename to
  `ELEF_{n}` (global counter) server-side; global LRU cache keyed by
  (query, param types), capacity `ELEF_MAX_PREPARED_STATEMENTS` (default 200, 0=off).
- Per-server-connection set of statements it has actually Parsed. On Bind against a
  server that lacks the statement: inject a Parse first, swallow the extra
  ParseComplete.
- Intercept client Close(statement): reply CloseComplete locally, keep server stmt
  cached. SQL-level PREPARE/DEALLOCATE unsupported in txn mode except
  `DEALLOCATE ALL` / `DISCARD ALL` (translate: drop server-side knowledge).

## Auth

- **Client edge** (`AuthVerifier` trait): `scram-sha-256` (verifier stored or derived),
  `md5`, `plain`, `trust`. Configured via `ELEF_AUTH_TYPE`, `ELEF_AUTH_USER`,
  `ELEF_AUTH_PASSWORD` (plaintext or SCRAM verifier or md5 hash — auto-detected by
  format, pgbouncer userlist secret formats).
- **Server edge** (`CredentialProvider` trait): static `ELEF_SERVER_USER` /
  `ELEF_SERVER_PASSWORD`; speaks scram-sha-256 and md5 to the server.
- Split credentials are the model; sharing the same values is the degenerate case.
- **Phase-2 (design for, don't build):** client IAM auth via presigned
  sts:GetCallerIdentity verification + ARN allowlist; server IAM auth via RDS
  auth tokens minted from IRSA. Both slot into the two traits above.

## TLS (rustls only)

- **Client-side (accepting):** `ELEF_CLIENT_TLS_SSLMODE` disable|allow|prefer|require
  (+ verify-ca/verify-full out of scope v1 since cert auth is out), key/cert via
  `ELEF_CLIENT_TLS_KEY_FILE`/`ELEF_CLIENT_TLS_CERT_FILE`. Supports both SSLRequest
  and direct-TLS.
- **Server-side (dialing):** `ELEF_SERVER_TLS_SSLMODE`
  disable|allow|prefer|require|verify-ca|verify-full (default `prefer`).
  `ELEF_SERVER_TLS_CA` = `aws-rds` (embedded global-bundle.pem) | `webpki` (mozilla
  roots via webpki-roots) | a file path.
- No cipher/dhparam/ecdh knobs. `ELEF_*_TLS_MIN_PROTOCOL` optional (1.2 default).

## Cancels (multi-replica broadcast)

- Elef issues fabricated cancel keys; maps key → currently-linked server connection's
  real (pid, key).
- On CancelRequest with unknown key: resolve `ELEF_PEER_DNS` (headless service name;
  unset = single-replica mode, drop unknowns), forward the CancelRequest to every
  other pod **with a forwarded marker** so it is never re-forwarded (marker: reserved
  bit pattern in the request — forwarded requests that still miss are dropped).
- `ELEF_CANCEL_WAIT_TIMEOUT` bounds the wait for an in-flight query to become
  cancelable.

## Lifecycle

- SIGTERM: stop accepting, close listeners, let linked clients finish
  (`SHUTDOWN WAIT_FOR_CLIENTS` semantics), exit when drained. Second SIGTERM /
  SIGINT: immediate. SIGQUIT: immediate.
- Readiness (`/readyz`) flips unready immediately on SIGTERM so the Service stops
  routing while draining.

## Admin console

Virtual database `pgbouncer` (also accept `elef`), **simple query protocol only**,
authenticated via `ELEF_ADMIN_USER`/`ELEF_ADMIN_PASSWORD` (default: admin disabled
when unset).

- SHOW: `STATS`, `STATS_TOTALS`, `STATS_AVERAGES`, `POOLS`, `CLIENTS`, `SERVERS`,
  `DATABASES`, `CONFIG`, `VERSION`, `LISTS` — column layouts follow pgbouncer 1.25
  where the column is meaningful, omitted otherwise.
- Commands: `PAUSE`, `RESUME`, `SHUTDOWN`, `SHUTDOWN WAIT_FOR_SERVERS`,
  `SHUTDOWN WAIT_FOR_CLIENTS`, `KILL`, `KILL_CLIENT <id>`, `WAIT_CLOSE`.
- `RELOAD` returns an error explaining the env-var model.

## Observability

Separate HTTP listener (`ELEF_HTTP_PORT`, default 9127):

- `/metrics` — prometheus. Counters/gauges mirroring SHOW STATS/POOLS: xact/query
  counts+durations, bytes in/out, client/server connection gauges by state, pool
  wait time, prepared-stmt cache hits/misses, errors by kind.
- `/livez` — process alive. `/readyz` — backend reachable+authable AND not draining.

## Config reference (env vars)

All settings `ELEF_<UPPER_SNAKE>`; names track pgbouncer where semantics match.
Durations accept seconds (bare int) or humantime strings.

Core: `ELEF_DATABASE_URL` (sugar) or `ELEF_SERVER_HOST`/`ELEF_SERVER_PORT`/
`ELEF_SERVER_DBNAME`/`ELEF_SERVER_USER`/`ELEF_SERVER_PASSWORD`;
`ELEF_LISTEN_ADDR` (default 0.0.0.0:6432), `ELEF_UNIX_SOCKET_DIR` (optional),
`ELEF_POOL_MODE` (session|transaction|statement, default transaction).

Sizing: `ELEF_POOL_SIZE` (20), `ELEF_MIN_POOL_SIZE` (0), `ELEF_RESERVE_POOL_SIZE` (0),
`ELEF_RESERVE_POOL_TIMEOUT` (5s), `ELEF_MAX_CLIENT_CONN` (100).

Timeouts: `ELEF_QUERY_TIMEOUT` (0), `ELEF_QUERY_WAIT_TIMEOUT` (120s),
`ELEF_CLIENT_IDLE_TIMEOUT` (0), `ELEF_IDLE_TRANSACTION_TIMEOUT` (0),
`ELEF_TRANSACTION_TIMEOUT` (0), `ELEF_CLIENT_LOGIN_TIMEOUT` (60s),
`ELEF_SERVER_CONNECT_TIMEOUT` (15s), `ELEF_SERVER_LOGIN_RETRY` (15s),
`ELEF_SERVER_IDLE_TIMEOUT` (600s), `ELEF_SERVER_LIFETIME` (3600s),
`ELEF_SERVER_CHECK_DELAY` (30s), `ELEF_CANCEL_WAIT_TIMEOUT` (10s).

Behavior: `ELEF_SERVER_RESET_QUERY` (`DISCARD ALL`), `ELEF_SERVER_RESET_QUERY_ALWAYS`
(0), `ELEF_IGNORE_STARTUP_PARAMETERS`, `ELEF_TRACK_EXTRA_PARAMETERS` (IntervalStyle),
`ELEF_MAX_PREPARED_STATEMENTS` (200), `ELEF_SERVER_ROUND_ROBIN` (0),
`ELEF_TCP_KEEPALIVE` (1) + keepcnt/keepidle/keepintvl, `ELEF_SO_REUSEPORT` (0).

## Testing

- `elef-proto`: cargo-fuzz targets (decoder), unit tests with golden byte captures.
- Integration: testcontainers postgres; happy paths driven by `tokio-postgres`;
  ugly paths (mid-query cancel, TLS sniffing, drain-during-transaction, protocol
  abuse) driven by raw-socket scripts in `elef/tests/`.
- CI gates: fmt, pedantic clippy `-D warnings`, unit + integration suites.

## Build order (milestones)

1. ✅ Workspace scaffold + `elef-proto` framing/startup/auth codec.
2. ✅ Session-mode end-to-end: accept → auth (trust/plain) → pool actor → relay;
   `psql` works through elef against testcontainers.
3. ✅ Auth completion (scram/md5 both edges), TLS both edges.
4. ✅ Transaction + statement modes, reset-query semantics, GUC tracking/replay.
5. ✅ Timeouts, sizing knobs, drain, cancels (local, then broadcast).
6. ✅ Admin console + prometheus/health.
7. ✅ Prepared statements in transaction mode.
8. ✅ Hardening: fuzzing, protocol-abuse tests, docs.

v0.1 is feature-complete against this contract. See the "As-built deviations"
appendix below for every point where the implementation departed from the text
above (all found in-code, documented at the point of deviation).

## As-built deviations

Deviations from this contract, as actually implemented. This section is additive —
the contract text above stays intact as the reference; where the two disagree, the
implementation (and the tests under `crates/elef/tests/`) is ground truth, and this
list is the record of *why*.

- **Session-mode `ELEF_CLIENT_IDLE_TIMEOUT` gap.** The timeout is enforced for a
  client waiting between transaction cycles in transaction/statement mode, but not
  at all in session mode: enforcing it there would mean reaching into the
  session-mode relay's raw-byte-forward select loop (not a decoded-frame wait like
  the transaction/statement path), and the knob's main use case — reclaiming a
  pooled backend from an inactive client — barely applies in session mode anyway,
  since the backend is pinned to that client regardless of idleness. Left as a
  documented gap rather than taking on that invasiveness for this milestone. See
  `crates/elef-core/src/session.rs`'s doc comment on `run_session_mode`.

- **`KILL_CLIENT` granularity.** An idle client (unlinked, waiting on its next
  frame) is killed immediately — `session.rs` selects on the kill notification
  alongside the socket read. A linked client (mid-relay, mid-transaction-cycle) is
  only actually interrupted at its next natural release point, because the
  relay/link loop in `server.rs` does not select on the kill notification. A client
  stuck in a long-running query is genuinely not interruptible via `KILL_CLIENT` in
  this milestone — use a real `CancelRequest` instead. See
  `crates/elef-core/src/directory.rs`'s "KILL granularity, honestly" module doc.

- **`server_check_query` is hardcoded, not configurable.** Unlike pgbouncer, elef's
  `ELEF_SERVER_CHECK_DELAY` liveness probe always runs a fixed `SELECT 1` — there is
  no `ELEF_SERVER_CHECK_QUERY` knob. A bare `SELECT 1` is enough to detect a dead
  connection, and a configurable query would just be one more thing that could be
  malformed. See `ServerConn::check_alive` in `crates/elef-core/src/server.rs`.

- **Statement-mode multi-statement-transaction detection is lazy, not
  query-parsed.** elef never parses `BEGIN` out of `Query` text. Instead it detects
  a client trying to keep a transaction open across a statement boundary by the
  server's `ReadyForQuery` status after that statement (`InTransaction`/`Failed`
  instead of `Idle`) — the same release-rule framing this document already uses for
  the ordinary transaction-mode release point. See `reject_multi_statement_txn` in
  `crates/elef-core/src/server.rs`.

- **Prepared-statement cache is keyed per `Arc<Config>`, not a true process-wide
  singleton.** `crate::prepared::cache_for` maintains a small weak-referenced
  registry keyed by `Config` identity rather than a single `OnceLock`, so that
  multiple `elef::serve()` invocations sharing one process (as in the integration
  test suite, each with its own `ELEF_MAX_PREPARED_STATEMENTS`) get independent
  caches. In production, one process runs one `elef::serve()` with one `Config`, so
  this is indistinguishable from a true singleton — the distinction only matters for
  tests. See the `CACHE_REGISTRY` doc comment in `crates/elef-core/src/prepared.rs`.

- **Client-edge TLS `allow`/`prefer` degrade silently to plaintext-only when no
  key/cert is configured**, rather than treating a missing cert as a startup error.
  Both modes already mean "TLS if the client asks *and* elef can offer it,
  plaintext otherwise" — an unconfigured cert is just that "otherwise" case reached
  a step earlier. Only `ELEF_CLIENT_TLS_SSLMODE=require` with no key/cert is a
  startup-fatal error. See `build_client_acceptor` in `crates/elef-core/src/tls.rs`.

- **Reserve-pool promotion and idle/lifetime reaping run on a fixed ~1 second
  maintenance tick**, not exactly at each connection's precise timeout instant.
  `TICK_INTERVAL` in `crates/elef-core/src/pool.rs` is not itself
  user-configurable — it's an implementation cadence, not a pgbouncer-documented
  knob (pgbouncer doesn't expose one either) — so every duration-based knob in the
  config reference (`ELEF_RESERVE_POOL_TIMEOUT`, `ELEF_SERVER_IDLE_TIMEOUT`,
  `ELEF_SERVER_LIFETIME`, etc.) is accurate to within about a second, not exact to
  the millisecond.

- **Admin console `SHOW SERVERS` reports aggregate counts by state**
  (idle/active/dialing/resetting/checking), not one row per real backend
  connection with pid/address/last-activity detail — that per-connection detail
  isn't plumbed out of the pool actor and wasn't required by this milestone's
  brief. See `show_servers` in `crates/elef-core/src/admin.rs`.

- **`RELOAD` is present as a command but always errors**, explaining the env-var
  config model, rather than being entirely absent from the dispatch table — this is
  intentional (a clear rejection is friendlier than "unknown admin command" for an
  operator with pgbouncer muscle memory), not a deviation from intent so much as a
  clarification of how "RELOAD absent by design" (per the non-negotiable scope
  decisions above) actually surfaces.

- **Client IAM auth and server IAM auth are unimplemented.** The "Phase-2 (design
  for, don't build)" auth section above was followed literally: both `AuthVerifier`
  and `CredentialProvider` have exactly the trust/plain/md5/scram implementations
  this document specifies for v1, and no IAM code paths exist yet.
