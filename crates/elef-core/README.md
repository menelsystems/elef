# elef-core

Runtime internals for [elef](../../README.md), the kube-native PostgreSQL
connection pooler: pool actor, session/server relay, auth (SCRAM/md5), TLS,
cancel forwarding, prepared-statement caching, admin console, and metrics.

Not intended for standalone use — the public entrypoint is the `elef` crate.
