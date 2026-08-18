# elef

A kube-native PostgreSQL connection pooler — a multicore successor to pgbouncer,
written in Rust.

Elef fronts exactly **one database with one backend user** per deployment and is
configured **entirely through environment variables**: no config files to mount, no
`RELOAD` choreography, no `[databases]` map to babysit. Scale out with replicas;
scale up with cores (one multithreaded process, not N single-threaded instances).

**Status: feature-complete v0.1.** Session, transaction, and statement pool modes;
scram-sha-256/md5/plain/trust auth both edges; TLS both edges; multi-replica cancel
broadcast; the admin console; prepared statements in transaction/statement mode;
prometheus metrics + health checks; graceful drain. See
[`docs/DESIGN.md`](docs/DESIGN.md) for the full contract and its "as-built
deviations" appendix for where the implementation departed from it.

## Design in one breath

- **Pool modes:** session, transaction, statement — pgbouncer semantics, including
  transaction-mode protocol-level prepared statements.
- **Auth:** scram-sha-256 / md5 / plain / trust on the client edge; scram / md5 to
  the server; split credentials (clients never need the real database password).
  Client IAM auth (presigned `sts:GetCallerIdentity`) is designed for but **not
  implemented** in this release — see DESIGN.md's phase-2 note.
- **TLS:** rustls both directions; `ELEF_SERVER_TLS_CA=aws-rds` embeds the AWS RDS
  CA bundle for zero-mount RDS `verify-full`.
- **Cancels across replicas:** unknown cancel keys are broadcast to peers via a
  headless service (`ELEF_PEER_DNS`) — no peer ids, works as a plain Deployment.
- **Lifecycle:** SIGTERM drains (stop accepting, finish clients, exit);
  `/readyz` flips immediately so the Service stops routing.
- **Observability:** native Prometheus `/metrics` + `/livez` + `/readyz`, plus the
  familiar pgbouncer-style admin console (`SHOW POOLS`, `PAUSE`, …).

The full contract lives in [`docs/DESIGN.md`](docs/DESIGN.md).

## Workspace

| crate        | what it is                                                        |
| ------------ | ----------------------------------------------------------------- |
| `elef-proto` | PostgreSQL wire protocol v3 codec — zero I/O, fuzzable            |
| `elef-core`  | config-from-env, pool actor, session state machines, auth, relay  |
| `elef`       | the binary: listeners, TLS, admin console, metrics, signals       |

## Quickstart

### Against any Postgres, no Docker

Point elef at any reachable postgres (local, RDS, whatever) and run it with `cargo`:

```sh
export ELEF_DATABASE_URL="postgres://myuser:mypass@localhost:5432/mydb"
export ELEF_AUTH_TYPE=trust      # clients aren't challenged; fine for local dev
cargo run -p elef
```

elef listens on `0.0.0.0:6432` by default. Point `psql` at it:

```sh
psql "host=localhost port=6432 dbname=mydb user=myuser"
```

The observability listener comes up on `:9127` alongside it:

```sh
curl localhost:9127/livez     # process alive
curl localhost:9127/readyz    # backend reachable, not draining
curl localhost:9127/metrics   # prometheus exposition
```

To require real client authentication instead of `trust`, set `ELEF_AUTH_TYPE` to
`scram-sha-256`, `md5`, or `plain` plus `ELEF_AUTH_USER`/`ELEF_AUTH_PASSWORD` — see
the [env var reference](#configuration-reference) below.

### In kube

See [`deploy/`](deploy/) for ready-to-adapt manifests: a single-replica Deployment
fronting an external (e.g. RDS) database, the client-facing and peer-discovery
Services, a multi-replica variant with cancel broadcast wired up, and a walkthrough
covering the sidecar topology and rolling-restart/drain behavior.

## Pool modes

Build order and semantics: session → transaction → statement, set via
`ELEF_POOL_MODE` (default `transaction`).

- **session:** one server connection per client for the connection's whole life,
  released only on client disconnect. `ELEF_SERVER_RESET_QUERY` (default
  `DISCARD ALL`) runs before the connection returns to the pool.
- **transaction:** server released at `ReadyForQuery(idle)` — i.e. transaction end.
  `ELEF_SERVER_RESET_QUERY` is **not** run by default (matches pgbouncer, not
  postgres-default-safe) unless `ELEF_SERVER_RESET_QUERY_ALWAYS=1`. Session state —
  `SET`/`RESET`, `LISTEN`, advisory locks, `WITH HOLD` cursors, temp tables — does
  not survive a checkin/checkout cycle, same documented limitation as pgbouncer.
  Tracked GUCs (`client_encoding`, `datestyle`, `timezone`,
  `standard_conforming_strings`, `application_name`, plus
  `ELEF_TRACK_EXTRA_PARAMETERS`, default `IntervalStyle`) are replayed onto
  whichever server connection a client links to next, so at least those survive.
- **statement:** transaction mode plus multi-statement client transactions are
  rejected. elef detects this the same way it detects a transaction-mode release
  point — by the server's `ReadyForQuery` status after a statement, not by parsing
  `BEGIN` out of query text — so the offending statement's `ReadyForQuery` is
  swallowed, the server is rolled back to clean `Idle`, and the client gets a
  `ErrorResponse` instead.

**Known gap:** `ELEF_CLIENT_IDLE_TIMEOUT` is enforced between transaction cycles in
transaction/statement mode, but **not enforced in session mode** — a session-mode
client's backend is pinned to it regardless of how idle the client goes. See
`docs/DESIGN.md`'s as-built deviations for why.

Unknown startup parameters are rejected unless listed in
`ELEF_IGNORE_STARTUP_PARAMETERS`.

## Auth

- **Client edge:** `ELEF_AUTH_TYPE` — `trust` (default, no challenge), `plain`
  (cleartext), `md5`, or `scram-sha-256`. Non-`trust` modes require
  `ELEF_AUTH_USER`/`ELEF_AUTH_PASSWORD`. `ELEF_AUTH_PASSWORD`'s format is
  auto-detected (pgbouncer userlist conventions): a `SCRAM-SHA-256$...` verifier, an
  `md5`-prefixed 32-hex-digit hash, or a plaintext password.
- **Server edge:** `ELEF_SERVER_USER`/`ELEF_SERVER_PASSWORD` (plaintext — elef must
  compute the md5/SCRAM response to authenticate *to* postgres), speaking
  scram-sha-256 or md5 to the backend as the backend demands.
- Client and server credentials are independent by design: clients never learn the
  real database password.
- **Not implemented in this release:** IAM auth on either edge (client-side
  presigned `sts:GetCallerIdentity` + ARN allowlist, server-side RDS auth tokens
  minted from IRSA). Designed for in `docs/DESIGN.md`, slotted into the same two
  auth traits, but absent from the code — phase 2.

## TLS

rustls only, no OpenSSL, no cipher/dhparam/ecdh knobs.

- **Client-accepting edge:** `ELEF_CLIENT_TLS_SSLMODE` — `disable` | `allow`
  (default) | `prefer` | `require`. Key/cert via `ELEF_CLIENT_TLS_KEY_FILE` /
  `ELEF_CLIENT_TLS_CERT_FILE`. Supports both SSL negotiation (`SSLRequest`) and
  direct TLS (pg17-style ClientHello sniffing). `allow`/`prefer` degrade gracefully
  to plaintext if no key/cert is configured; `require` with no key/cert is a
  startup-fatal config error. Client cert auth (`verify-ca`/`verify-full` on this
  edge) is out of scope for v1.
- **Server-dialing edge:** `ELEF_SERVER_TLS_SSLMODE` — `disable` | `allow` |
  `prefer` (default) | `require` | `verify-ca` | `verify-full`.
  `ELEF_SERVER_TLS_CA` selects the CA bundle: `aws-rds` (the AWS RDS
  `global-bundle.pem`, embedded in the binary — no mount needed for RDS
  `verify-full`), `webpki` (Mozilla's root set via `webpki-roots`, default), or a
  filesystem path to a PEM file.
- `ELEF_CLIENT_TLS_MIN_PROTOCOL` / `ELEF_SERVER_TLS_MIN_PROTOCOL` — `1.2` (default)
  or `1.3`.

## Admin console

A virtual `pgbouncer` (also accepted: `elef`) database, simple-query-protocol only,
gated by `ELEF_ADMIN_USER`/`ELEF_ADMIN_PASSWORD` (disabled unless both are set —
setting only one is a startup config error):

```sh
psql "host=<elef> port=6432 dbname=pgbouncer user=<ELEF_ADMIN_USER>"
```

Implemented:

| command | notes |
| --- | --- |
| `SHOW VERSION` | |
| `SHOW CONFIG` | every config knob, secrets redacted |
| `SHOW STATS` / `STATS_TOTALS` / `STATS_AVERAGES` | one row (single database) |
| `SHOW POOLS` | `cl_active`, `cl_waiting`, `sv_active`, `sv_idle`, `sv_login`, `pool_mode`, `paused` |
| `SHOW SERVERS` | connection counts by state (idle/active/dialing/resetting/checking) — no per-connection pid/address detail |
| `SHOW CLIENTS` | id, user, database, addr, state, connect age |
| `SHOW DATABASES` | the one configured database |
| `SHOW LISTS` | databases/users/pools/clients/free_servers/used_servers |
| `PAUSE` / `RESUME` | pool-level |
| `KILL` | closes idle server connections, signals every client session |
| `KILL_CLIENT <id>` | signals one client session — see the granularity note below |
| `WAIT_CLOSE` | polls until no server connections are checked out, or times out |
| `SHUTDOWN` / `SHUTDOWN WAIT_FOR_CLIENTS` / `SHUTDOWN WAIT_FOR_SERVERS` | triggers elef's normal drain sequence |
| `SHUTDOWN IMMEDIATE` | drain + kill every client session immediately |

Deliberately missing, vs pgbouncer:

- `RELOAD` — returns an explanatory error. Config is env-var-only and set once at
  process start; there is nothing to reload.
- Per-connection `SHOW SERVERS` detail (backend pid, local/remote address, last
  activity) — only aggregate counts by state.
- `SET`, `SHOW <config-key>` shorthand forms.
- `PAM`/`HBA`/user-list management commands (`[users]` doesn't exist).

**`KILL_CLIENT` granularity:** an idle client (waiting between transaction cycles,
or session mode's connection wait) is disconnected immediately. A client mid-relay
— actively linked to a server, in the middle of a query or transaction — is only
actually interrupted at its next natural release point (transaction end or
disconnect), not instantly. This is a real limitation: a long-running query cannot
be interrupted via `KILL_CLIENT`. Use `CancelRequest` (a real `psql` `Ctrl-C`, or
the admin console's cancel-forwarding) to interrupt a running query instead.

## Metrics

Prometheus text exposition format 0.0.4 at `/metrics` on `ELEF_HTTP_PORT` (default
`9127`), every metric prefixed `elef_`.

Gauges:

| metric | meaning |
| --- | --- |
| `elef_clients_active` | client connections currently accepted |
| `elef_servers_idle` | backend connections idle in the pool |
| `elef_servers_active` | backend connections currently checked out |
| `elef_servers_dialing` | backend connections currently being dialed |
| `elef_servers_resetting` | backend connections currently running `server_reset_query` |
| `elef_checkouts_waiting` | checkout requests currently queued |

Counters:

| metric | meaning |
| --- | --- |
| `elef_clients_total` | client connections accepted since start |
| `elef_clients_rejected_maxconn_total` | rejected for exceeding `ELEF_MAX_CLIENT_CONN` |
| `elef_checkouts_total` | pool checkouts served since start |
| `elef_checkout_wait_timeouts_total` | checkouts that exceeded `ELEF_QUERY_WAIT_TIMEOUT` |
| `elef_server_dials_total` | backend dial attempts started |
| `elef_server_dial_failures_total` | backend dial attempts that failed after all retries |
| `elef_resets_total` | `server_reset_query` runs started |
| `elef_reset_failures_total` | `server_reset_query` runs that failed or timed out |
| `elef_servers_lost_total` | backend connections lost to an I/O error mid-use |
| `elef_server_lifetime_closes_total` | connections closed for exceeding `ELEF_SERVER_LIFETIME` |
| `elef_server_idle_closes_total` | idle connections closed for exceeding `ELEF_SERVER_IDLE_TIMEOUT` |
| `elef_server_check_failures_total` | `server_check_delay` liveness probes (`SELECT 1`) that failed or timed out |
| `elef_query_timeouts_total` | checkouts torn down by `ELEF_QUERY_TIMEOUT` |
| `elef_transaction_timeouts_total` | links torn down by `ELEF_TRANSACTION_TIMEOUT` |
| `elef_idle_transaction_timeouts_total` | links torn down by `ELEF_IDLE_TRANSACTION_TIMEOUT` |
| `elef_client_idle_timeouts_total` | clients disconnected by `ELEF_CLIENT_IDLE_TIMEOUT` while unlinked |
| `elef_reserve_pool_dials_total` | dials started beyond `ELEF_POOL_SIZE` via `ELEF_RESERVE_POOL_SIZE` |
| `elef_checkout_wait_seconds_total` | running sum of checkout wait time; divide by `elef_checkouts_total` for the average — no histogram yet |

`/livez` reports process liveness only. `/readyz` reports `200` iff a background
probe last found the backend TCP-reachable *and* elef is not draining (flips
unready the instant SIGTERM/admin `SHUTDOWN` starts the drain, before waiting for
sessions to finish, so a Service stops routing new traffic immediately). The probe
is a bare TCP connect, not a full postgres login — a backend that accepts TCP but
rejects every login still reads as ready.

## Cancels and multi-replica peering

elef fabricates its own `BackendKeyData` per client (never the real backend's) and
maps it internally to whichever real server connection that client is currently
linked to.

- **Single replica** (`ELEF_PEER_DNS` unset, the default): a `CancelRequest` for a
  key elef doesn't recognize is simply dropped.
- **Multi-replica**: set `ELEF_PEER_DNS` to a headless Service name. An unrecognized
  cancel key is broadcast as a `ForwardedCancelRequest` (protocol code
  `80877114`) to every address that name resolves to, concurrently, each bounded by
  `ELEF_CANCEL_WAIT_TIMEOUT` (default `10s`). A forwarded request is executed
  locally if recognized there, otherwise dropped — it is **never** re-forwarded, so
  the broadcast can't loop. No peer-id scheme is needed; this works against a plain
  Deployment + headless Service, no StatefulSet required.

## Prepared statements

Transaction/statement mode only (session mode needs no special handling — the
server connection is pinned to one client for its whole life). pgbouncer 1.21+
semantics:

- A client's `Parse` is tracked by content (query text + parameter types) in a
  process-wide, LRU-bounded cache (`ELEF_MAX_PREPARED_STATEMENTS`, default `200`;
  `0` disables the cache — every *named* `Parse` is then rejected with an error;
  unnamed statements, which don't need caching to survive a relink, pass through
  untouched). Identical statements from different clients dedupe to one server-side name,
  `ELEF_{n}`.
  Each pooled server connection independently tracks which of those it has actually
  been sent a `Parse` for; binding against a server that lacks it transparently
  injects a `Parse` first (swallowing the extra `ParseComplete`), so a client's
  prepared statement survives being relinked to a different backend on every
  transaction cycle.
- Client `Close(Statement)` is answered locally with `CloseComplete` — the
  server-side statement stays cached for reuse by other clients or later cycles.
- SQL-level `PREPARE`/`DEALLOCATE` aren't specially supported in txn/statement mode
  (same as pgbouncer), except `DEALLOCATE ALL` and `DISCARD ALL`, which drop the
  client's own prepared-statement bindings.

## Lifecycle

- **SIGTERM** (or SIGINT): stop accepting new connections, let linked clients
  finish their current transaction cycle and disconnect naturally, exit once
  drained (`SHUTDOWN WAIT_FOR_CLIENTS` semantics). A second SIGTERM/SIGINT forces
  immediate exit.
- **SIGQUIT**: immediate exit, no drain.
- Set `terminationGracePeriodSeconds` generously in kube — it bounds how long the
  drain has to finish before kube sends SIGKILL. See [`deploy/README.md`](deploy/README.md).
- `/readyz` flips unready the instant a drain starts, before waiting on any
  session, so the Service stops routing to a draining pod immediately.

## Differences from pgbouncer

| | pgbouncer | elef |
| --- | --- | --- |
| databases/users | `[databases]`/`[users]` map, many per process | exactly one database, one backend user per process — scale out with replicas |
| config | `pgbouncer.ini` file, `RELOAD` to apply changes | env vars only, no reload — config change = pod restart |
| auth methods (client) | trust/plain/md5/scram/cert/pam/ldap | trust/plain/md5/scram — no cert/pam/ldap/hba |
| concurrency | one process per core, `so_reuseport`/`-R` fd handover for multicore | one multithreaded process (tokio), no reuseport dance |
| observability | `SHOW` commands only (or a separate exporter) | native `/metrics` (prometheus) + `/livez` + `/readyz`, in addition to `SHOW` |
| multi-instance cancels | peer id scheme, explicit peer list | broadcast to `ELEF_PEER_DNS` (a headless Service), no peer ids |
| replication connections | supported | out of scope |
| syslog / autodb / `disable_pqexec` | supported | out of scope |

## Configuration reference

Every setting is `ELEF_<UPPER_SNAKE>`. Setting anything under `ELEF_` that elef
doesn't recognize is a startup error (typo protection); prefix a var `ELEF_X_` to
opt it out of that check if some wrapper script needs to stash its own value there.
Durations accept a bare integer (seconds) or a [humantime](https://docs.rs/humantime)
string (`30s`, `5m`, …).

### Core

| var | default | meaning |
| --- | --- | --- |
| `ELEF_DATABASE_URL` | — | `postgres://user:pass@host:port/dbname?sslmode=...` sugar for the five vars below; explicit `ELEF_SERVER_*` vars win if both are set |
| `ELEF_SERVER_HOST` | — | backend host (required, directly or via the URL) |
| `ELEF_SERVER_PORT` | `5432` | backend port |
| `ELEF_SERVER_DBNAME` | — | backend database name (required) |
| `ELEF_SERVER_USER` | — | backend user (required) |
| `ELEF_SERVER_PASSWORD` | — | backend password (plaintext; elef computes the md5/SCRAM response itself) |
| `ELEF_LISTEN_ADDR` | `0.0.0.0:6432` | postgres-protocol listen address |
| `ELEF_UNIX_SOCKET_DIR` | — | also listen on a unix socket in this directory |
| `ELEF_POOL_MODE` | `transaction` | `session` \| `transaction` \| `statement` |
| `ELEF_SO_REUSEPORT` | `0` | enable `SO_REUSEPORT` on the listen socket |

### Sizing

| var | default | meaning |
| --- | --- | --- |
| `ELEF_POOL_SIZE` | `20` | max backend connections |
| `ELEF_MIN_POOL_SIZE` | `0` | floor kept warm in the background |
| `ELEF_RESERVE_POOL_SIZE` | `0` | extra connections dialed once a waiter has queued past `ELEF_RESERVE_POOL_TIMEOUT` |
| `ELEF_RESERVE_POOL_TIMEOUT` | `5s` | how long a checkout waits before it's eligible for a reserve dial |
| `ELEF_MAX_CLIENT_CONN` | `100` | max accepted client connections; excess are dropped at accept, no `ErrorResponse` |

### Timeouts

| var | default | meaning |
| --- | --- | --- |
| `ELEF_QUERY_TIMEOUT` | disabled | max time a checked-out server connection may run one query cycle |
| `ELEF_QUERY_WAIT_TIMEOUT` | `120s` | max time a client waits for a checkout |
| `ELEF_CLIENT_IDLE_TIMEOUT` | disabled | disconnect a client idle between transaction cycles this long — **not enforced in session mode**, see [Pool modes](#pool-modes) |
| `ELEF_IDLE_TRANSACTION_TIMEOUT` | disabled | tear down a link idle *inside* an open transaction this long |
| `ELEF_TRANSACTION_TIMEOUT` | disabled | max wall-clock time for one transaction |
| `ELEF_CLIENT_LOGIN_TIMEOUT` | `60s` | max time a client may spend in startup/auth |
| `ELEF_SERVER_CONNECT_TIMEOUT` | `15s` | max time to dial+TLS-negotiate a backend connection |
| `ELEF_SERVER_LOGIN_RETRY` | `15s` | delay before retrying a failed backend dial |
| `ELEF_SERVER_IDLE_TIMEOUT` | `600s` | close an idle pooled connection older than this |
| `ELEF_SERVER_LIFETIME` | `3600s` | recycle a connection once it's this old, regardless of activity |
| `ELEF_SERVER_CHECK_DELAY` | `30s` | how long a connection may sit idle before the next checkout gets a liveness probe first |
| `ELEF_CANCEL_WAIT_TIMEOUT` | `10s` | bounds each cancel dial/forward |

### Behavior

| var | default | meaning |
| --- | --- | --- |
| `ELEF_SERVER_RESET_QUERY` | `DISCARD ALL` | run before a connection returns to the pool (session mode always; transaction/statement mode only if `ELEF_SERVER_RESET_QUERY_ALWAYS=1`) |
| `ELEF_SERVER_RESET_QUERY_ALWAYS` | `0` | run `ELEF_SERVER_RESET_QUERY` in transaction/statement mode too |
| `ELEF_IGNORE_STARTUP_PARAMETERS` | — | comma-separated startup params accepted without tracking/replay (otherwise unknown params are rejected) |
| `ELEF_TRACK_EXTRA_PARAMETERS` | `IntervalStyle` | comma-separated GUCs tracked/replayed in addition to the always-tracked set (`client_encoding`, `datestyle`, `timezone`, `standard_conforming_strings`, `application_name`) |
| `ELEF_MAX_PREPARED_STATEMENTS` | `200` | prepared-statement cache capacity; `0` disables the cache and rejects named `Parse` |
| `ELEF_SERVER_ROUND_ROBIN` | `0` | round-robin across resolved backend addresses instead of always dialing the first |
| `ELEF_TCP_KEEPALIVE` | `1` | enable TCP keepalive on backend connections |
| `ELEF_TCP_KEEPCNT` | OS default | keepalive probe count |
| `ELEF_TCP_KEEPIDLE` | OS default | keepalive idle time before probing |
| `ELEF_TCP_KEEPINTVL` | OS default | keepalive probe interval |

### Auth

| var | default | meaning |
| --- | --- | --- |
| `ELEF_AUTH_TYPE` | `trust` | `trust` \| `plain` \| `md5` \| `scram-sha-256` |
| `ELEF_AUTH_USER` | — | required unless `trust` |
| `ELEF_AUTH_PASSWORD` | — | required unless `trust`; format auto-detected (SCRAM verifier / md5 hash / plaintext) |

### TLS

| var | default | meaning |
| --- | --- | --- |
| `ELEF_CLIENT_TLS_SSLMODE` | `allow` | `disable` \| `allow` \| `prefer` \| `require` |
| `ELEF_CLIENT_TLS_KEY_FILE` | — | PEM private key for the client-accepting edge |
| `ELEF_CLIENT_TLS_CERT_FILE` | — | PEM certificate for the client-accepting edge |
| `ELEF_CLIENT_TLS_MIN_PROTOCOL` | `1.2` | `1.2` \| `1.3` |
| `ELEF_SERVER_TLS_SSLMODE` | `prefer` | `disable` \| `allow` \| `prefer` \| `require` \| `verify-ca` \| `verify-full` |
| `ELEF_SERVER_TLS_CA` | `webpki` | `aws-rds` (embedded RDS bundle) \| `webpki` (Mozilla roots) \| a file path |
| `ELEF_SERVER_TLS_MIN_PROTOCOL` | `1.2` | `1.2` \| `1.3` |

### Admin, observability, peering, logging

| var | default | meaning |
| --- | --- | --- |
| `ELEF_ADMIN_USER` | — | admin console user; admin is disabled unless this and `ELEF_ADMIN_PASSWORD` are both set |
| `ELEF_ADMIN_PASSWORD` | — | admin console password |
| `ELEF_HTTP_PORT` | `9127` | `/metrics`, `/livez`, `/readyz` listener port |
| `ELEF_PEER_DNS` | — | headless Service name for cancel broadcast; unset = single-replica mode |
| `ELEF_LOG_FORMAT` | `text` | `text` \| `json` |

## Development

```sh
cargo test --workspace        # integration tests need docker (testcontainers)
cargo clippy --workspace --all-targets   # pedantic, warnings are errors in CI
cargo fmt --all
```

Protocol-decoder fuzz targets live under `crates/elef-proto/fuzz/` (cargo-fuzz,
`decode_incremental`/`startup`/`frontend`/`backend`/`rename_roundtrip`) — not
wired into CI, run manually with `cargo fuzz run <target>`.
