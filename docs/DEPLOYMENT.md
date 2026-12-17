# Deploying a registry

A registry is one process, one directory and one port. This is what to do with them, what to back
up, and what has been proved and what has not.

**What is proved, and what is not.** `Dockerfile` is built and run by the `image` job in
`.github/workflows/ci.yml` on every push: the job builds the image, starts it behind a certificate
from a private CA with `NODE_EXTRA_CA_CERTS` pointing at it, waits for the image's own
`HEALTHCHECK` to report healthy, and fetches `/health` through that CA. The first real build failed
on a `COPY test ./test` that `.dockerignore` excluded, which is why `test/deployment-files.test.ts` now
holds the Dockerfile's `COPY` sources, `.dockerignore` and the build's tsconfig in agreement.
`docker-compose.yml` is run too: the `compose` job in the same workflow generates the certificate the
file mounts, brings the service up with `docker compose up -d --build`, waits for the service's own
healthcheck, reads `/health` through the mounted CA, and tears it down. So both container files are
executed on every push, not just written.

**The container reads its own TLS files, as its own user.** The image runs as `seshat`, not as root, so
a private key that only the operator can read is a key the registry cannot open: the first CI run
that got this far failed with `EACCES: permission denied, open '/tls/privkey.pem'`. Give the mounted
key to that user, or make it readable by it (`chown` it to the container's uid, or `chmod 0640` with
a matching group). The CI job uses a throwaway certificate and `chmod 0444` for one run. What *is* proved
without a container is the deployment they describe: `scripts/prove-deployment.sh` starts a registry from a clean directory with TLS from
files on disk, over a persistent directory, and checks that it serves, that it refuses plain HTTP,
that a request id comes back and appears in the log, that it drains cleanly on SIGTERM, that it
comes back with the same DID and the same data after a restart, and that a backup restored into an
empty directory is the same registry. Run it yourself; it needs `openssl` and `curl`.

## The directory

Everything the registry is, is in one directory:

| File | What it is |
| --- | --- |
| `registry.json` or `registry.sqlite` | the records, the log, the counters, the reservations |
| `registry.keys.json` | the registry's own keys. **Losing this loses the DID** |
| `admin.token` | the bearer token for `/revoke`, `/deactivate`, `/status/release`, `/vouch/anchor` |

Back it up with `seshat registry backup --dir /data --out backup.json`, which writes one JSON file with
a SHA3-256 digest per file, and restore it with `seshat registry restore --from backup.json --dir /data`.
Restore refuses a directory that already holds a store unless you pass `--force`, and it writes
nothing at all if a digest does not match.

## Two ways to run it

**Directly, which is the proved path.**

```bash
node dist/src/cli.js registry serve \
  --dir /data --port 8443 --host 0.0.0.0 \
  --tls-cert /tls/fullchain.pem --tls-key /tls/privkey.pem \
  --public-url https://registry.example.org \
  --log-json
```

**In a container, which is the unproved path.** `docker compose up --build` uses the same flags and
mounts the same two things: a named volume at `/data` and `./deploy/tls` read-only at `/tls`. See
`docker-compose.yml`. If you run it, you are the first person to have done so; treat the first run
as a test, not a deployment.

## The flags that matter

| Flag | Why |
| --- | --- |
| `--public-url` | the base URL the registry puts in its own identifiers. Wrong here means a status list every verifier fetches from the wrong place |
| `--tls-cert`, `--tls-key` | HTTPS. Both halves or neither; the CLI refuses one alone |
| `--require-https` | refuse plain HTTP for anything but the probe paths |
| `--log-json` | one JSON object per request, with a request id |
| `--db sqlite` | the SQLite store instead of the JSON file. Needs Node 22.5 or later, and it is the one to use above a few thousand records: the JSON store rewrites the whole file on every write |
| `--drain-delay`, `--drain-timeout` | how long a drain holds the port open after SIGTERM, and how long it waits for in-flight work |
| `--rate-limit` | requests per minute per client, default 120. A guard against a runaway script, not a capacity control |

## Behind a proxy

Terminate TLS at the proxy and run the registry on a loopback port with `--require-https`, or run
it with its own certificate and let the proxy pass through. Either way, name the proxies that may
set `X-Forwarded-For` with `--trusted-proxy`; a rate limiter that reads that header from anyone is
a rate limiter anyone can bypass.

Credentialed requests must reach the registry over TLS or over a connection whose local and remote
addresses are both loopback. Never forward public plaintext requests with credentials through a local
proxy. A reverse proxy on another host must use HTTPS to the registry; `X-Forwarded-Proto` does not
make its internal socket secure.

## A replica

One primary writes; any number of replicas serve reads for the same DID. Configure TLS and give
each replica the primary's dedicated replication token. The HTTP client refuses credentialed requests
without HTTPS except to literal loopback addresses such as `127.0.0.1` and `[::1]`. It also refuses
credentialed redirects that change origin (scheme, host or port). For a private CA, pass its
certificate to the replica with `--replica-ca`.

```bash
node dist/src/cli.js registry serve --dir /data --port 8443 --host 0.0.0.0 \
  --tls-cert /tls/fullchain.pem --tls-key /tls/privkey.pem \
  --public-url https://registry.example.org:8443 \
  --replication-token "$REPLICATION_TOKEN"

node dist/src/cli.js registry serve --dir /replica --port 8444 \
  --replica-of https://registry.example.org:8443 \
  --replica-did "$REGISTRY_DID" --replica-key "$REGISTRY_VERIFICATION_KEY" \
  --replica-token "$REPLICATION_TOKEN"
```

The key comes from the primary's `/card`, and pinning it is not optional: a checkpoint carries the
registry's own self-signed card, so without a pin the replica would trust whatever key the checkpoint
it just fetched named. `--replica-max-stale` (default 60s) and `--replica-max-lag` (default 120s) are
the bounds `/ready` enforces.

The replica re-verifies `checkpoint.jwt` using the configured DID and pinned key on every start.
An absent file means a fresh replica; a present file that fails verification prevents startup rather
than being overwritten by the next poll. When started from a valid saved checkpoint, the replica can
serve that state while disconnected, but `/ready` does not count the disk read as verified contact.

A detected fork writes `replication-fork.json` and stops checkpoint installation and promotion.
The replica still serves its last verified checkpoint with its existing labels. After inspecting the
conflict and deciding which primary to use, stop the replica, preserve the diagnostic file, remove the
latch file, and restart. A routine restart or later successful contact does not clear the latch.

The replica's captured state is stored in `checkpoint.jwt`. It has no admin token
and no signing key, so it cannot revoke, deactivate or publish a trust list, and every write answers
`403 readOnly`. Answers carry `x-registry-epoch`, `x-registry-revision`, `x-log-tree-size`,
`x-log-root` and `x-checkpoint-iat`.

To promote a replica after the old primary is gone:

```bash
# 1. fence or shut down the old primary first: an epoch cannot reach a node that cannot be reached
cp /data/registry.keys.json /replica/registry.keys.json
node dist/src/cli.js registry promote --dir /replica
node dist/src/cli.js registry serve --dir /replica --port 8443 --host 0.0.0.0 \
  --tls-cert /tls/fullchain.pem --tls-key /tls/privkey.pem \
  --public-url https://registry.example.org:8443 --replication-token "$REPLICATION_TOKEN"
```

`promote` verifies the saved checkpoint against the DID and verification key from the separately
supplied registry key file before writing primary state. It refuses a directory without that key
file, which is deliberately not replicated:
every replica holding the registry's private key is every replica that can be turned into a second
writer.

## Health and readiness

- `GET /health` says the process is alive and reports what the store holds.
- `GET /ready` says it can take work: `503` while draining, `503` when the store cannot be read.
  Point the load balancer at `/ready`, not `/health`.
- `GET /metrics` answers counters as JSON, or as Prometheus text when the request accepts
  `text/plain`. Per process, and they reset on restart.

## Upgrading

The store is read by the build that opens it, and fields added since are written on the next save;
the SQLite store migrates its own columns on open. A backup taken by an older build restores into a
newer one. That is proved by `test/ops.test.ts`, which opens a store shaped the way an older build
wrote it and asserts it serves, writes, and keeps its DID.

The upgrade itself:

```bash
seshat registry backup --dir /data --out pre-upgrade.json
# stop the old process (SIGTERM, wait for "closed")
# start the new one on the same directory
curl --cacert tls/fullchain.pem https://127.0.0.1:8443/ready
```

If the new process refuses to start, the backup is the way back: `seshat registry restore --from
pre-upgrade.json --dir /data --force`.

## What this deployment does not give

- **No replication.** One process, one directory, one list. Two processes on one directory are
  serialised by a lock file, not by a protocol.
- **No horizontal scaling of writes.** The JSON store rewrites the whole file; the SQLite store is
  one writer in one process.
- **No automatic certificate renewal.** The certificate is a file you mount.
- **No log shipping.** `--log-json` writes to stdout; whatever collects stdout is your choice.
- **No metrics history.** `/metrics` is a snapshot of counters since this process started.
