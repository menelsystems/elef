# elef

A kube-native PostgreSQL connection pooler — a multicore successor to pgbouncer,
written in Rust.

Elef fronts exactly **one database with one backend user** per deployment and is
configured **entirely through environment variables**: no config files to mount, no
`RELOAD` choreography, no `[databases]` map to babysit. Scale out with replicas;
scale up with cores (one multithreaded process, not N single-threaded instances).

## Design in one breath

- **Pool modes:** session, transaction, statement — pgbouncer semantics, including
  transaction-mode protocol-level prepared statements.
- **Auth:** scram-sha-256 / md5 / plain / trust on the client edge; scram / md5 to
  the server; split credentials (clients never need the real database password).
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

## Status

Early construction. Milestones and build order: see
[`docs/DESIGN.md`](docs/DESIGN.md#build-order-milestones).

## Development

```sh
cargo test --workspace        # integration tests need docker (testcontainers)
cargo clippy --workspace --all-targets   # pedantic, warnings are errors in CI
cargo fmt --all
```
