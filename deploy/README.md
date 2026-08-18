# Deploying elef in kube

Two ready-to-adapt topologies, plus the two Services both of them share.

| file | what it is |
| --- | --- |
| `deployment.yaml` | single-replica elef, fronting an external (e.g. RDS) database |
| `multi-replica.yaml` | the same, `replicas: 3` + `ELEF_PEER_DNS` wired to the headless peer Service |
| `service.yaml` | the client-facing Service (`elef`, port `6432`) and the headless peer-discovery Service (`elef-peers`) — used by both topologies |

All three assume the container image is built from this repository (`elef:0.1.0`
in the manifests — replace with your registry path) and that the backend is
reachable from inside the cluster; nothing here stands up postgres itself.

```sh
kubectl apply -f deploy/service.yaml
kubectl apply -f deploy/deployment.yaml        # or multi-replica.yaml
```

Fill in the two `Secret`s (`elef-db-credentials`, `elef-admin-credentials`) with
real values before applying — the manifests ship with `CHANGE_ME` placeholders
deliberately, so an accidental `kubectl apply` doesn't connect to anything real.

## Choosing a topology

**Single replica** (`deployment.yaml`) is the right default. elef is one
multithreaded process, not one-process-per-core like pgbouncer — a single pod
already uses every core you give it via `resources.limits.cpu`. Scale `cpu`/
`memory` before you reach for more replicas. `ELEF_PEER_DNS` is intentionally
unset here: with only one pod, there's no peer a cancel could need forwarding to,
so an unrecognized cancel key is just dropped.

**Multi-replica** (`multi-replica.yaml`) buys you redundancy across pod
restarts/node loss and higher aggregate `ELEF_MAX_CLIENT_CONN` headroom, at the
cost of each replica holding its own independent `ELEF_POOL_SIZE` against the
backend (3 replicas × `pool_size: 20` = up to 60 backend connections, not 20 —
size `ELEF_POOL_SIZE` accordingly, and check your backend's own `max_connections`).
It requires `ELEF_PEER_DNS` pointed at a headless Service (see below) for cancels
to work correctly; `multi-replica.yaml` already has this wired up.

## Why cancels need a headless Service

A client's `Ctrl-C` arrives as a **new** TCP connection carrying a
`CancelRequest`, load-balanced by the client-facing `elef` Service to whichever
pod happens to be picked — not necessarily the pod running the query being
cancelled. elef fabricates its own `BackendKeyData` per client rather than
forwarding postgres's real key, so the pod that receives the cancel has to ask
every other pod "do you recognize this key?" That's what `elef-peers` (headless,
`clusterIP: None`) is for: resolving its DNS name returns one address per pod
(including pods that are draining — `publishNotReadyAddresses: true` — a cancel
still needs to reach a pod mid-drain), and elef's cancel-broadcast forwards a
`ForwardedCancelRequest` to every address it gets back, concurrently, each
bounded by `ELEF_CANCEL_WAIT_TIMEOUT`. A forwarded request that still doesn't
match anything is dropped, never re-forwarded — so the broadcast is guaranteed
to terminate. No peer-id scheme, no `StatefulSet` ordinal addressing required.
See the top-of-file comment in `multi-replica.yaml` and `docs/DESIGN.md`'s
Cancels section for the wire-level detail.

## Sidecar topology

The other topology this pooler is designed for (`docs/DESIGN.md`'s "sidecar next
to an API pod") skips both `Service`s above entirely — the app talks to elef over
`localhost`, never through cluster networking. Add elef as a second container in
the *app's own* pod spec:

```yaml
spec:
  containers:
    - name: my-api
      image: my-api:latest
      env:
        - name: DATABASE_URL
          value: "postgres://appuser@localhost:6432/mydb"   # -> the elef sidecar
    - name: elef
      image: elef:0.1.0
      ports:
        - name: postgres
          containerPort: 6432
        - name: http
          containerPort: 9127
      env:
        - name: ELEF_DATABASE_URL
          valueFrom:
            secretKeyRef:
              name: elef-db-credentials
              key: database-url
        - name: ELEF_AUTH_TYPE
          value: trust   # localhost-only traffic; the app pod's network is the boundary
      livenessProbe:
        httpGet: { path: /livez, port: http }
      readinessProbe:
        httpGet: { path: /readyz, port: http }
```

`ELEF_PEER_DNS` is never set in the sidecar topology — cancel broadcast is a
multi-replica-of-elef concept, and a sidecar's "replica count" is however many
copies of the app pod you run, each with its own independent elef.
`terminationGracePeriodSeconds` on the shared pod spec should account for elef's
drain the same way it does in the standalone Deployment.

## Rollouts and draining

elef has no config file and no `RELOAD`: every config change is a new image or a
new env var, which means a pod restart, which means every rollout is a drain
cycle whether you intended it as one or not. What actually happens on
`kubectl rollout restart` (or any pod replacement):

1. kube marks the pod for termination and sends `SIGTERM`.
2. elef flips `/readyz` to `503` **immediately**, before doing anything else — the
   readinessProbe in `deployment.yaml`/`multi-replica.yaml` picks this up within
   `periodSeconds` and the Service stops routing new connections to this pod.
3. elef stops accepting new client connections, but every already-linked client
   keeps running: transaction-mode/statement-mode connections finish their current
   transaction cycle and get a clean release; session-mode connections stay pinned
   until that client disconnects on its own.
4. Once every session has finished, elef exits `0` and the pod terminates cleanly
   — no explicit `PreStop` hook needed, since step 2 already does what a
   `PreStop: sleep` is normally standing in for.
5. If any session is still running when `terminationGracePeriodSeconds` elapses,
   kube sends `SIGKILL` — which is also what a **second** `SIGTERM`/`SIGINT` (or a
   `SIGQUIT`) triggers manually: an immediate, non-graceful exit with no drain.

Sizing `terminationGracePeriodSeconds`: the default in both manifests (30s) is a
reasonable floor for a lightly loaded transaction-mode pool. Raise it if you run
session mode (a session can be pinned to one client for as long as that client
stays connected — there is no time-bound release the pooler can force), long
transactions, or a `pool_size` large enough that draining out that many
in-flight transactions at once realistically takes longer than 30 seconds.
