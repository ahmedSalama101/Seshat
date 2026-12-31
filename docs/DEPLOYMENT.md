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

**In a container, which is proved end to end.** `docker compose up --build` uses the same flags and
mounts the same two things: a named volume at `/data` and `./deploy/tls` read-only at `/tls`. See
`docker-compose.yml`, and "Verified on a real machine" below for the run that proves it.

## The proving system, which a registry now needs

A registry verifies a proof of unique possession on every first registration (R-063, SPEC §12.60), and verifying one
needs the proving system. Two things follow, and both are deliberate.

**The process refuses to start without it.** `registry serve` loads the `zk` package's verifier before it opens a
port, checks the circuit artifact and every point of the reference string against their pins, and exits with a message
naming what is missing or what did not match. The points are pinned in `zk/crs/SHA256SUMS`; the artifact is pinned as
`PUP_ARTIFACT_SHA256` in `src/zk-loader.ts`, a constant in the code rather than a file beside the artifact, because a
file in that directory would be replaced along with the artifact by whoever could write there. `node
zk/scripts/build-artifacts.mjs` prints the digest of what it wrote, so a rebuilt circuit comes with the number to put
there. Neither mismatch is a slower verification: a reference string that does not match its pin is a different curve,
and an artifact whose bytes moved is a different statement, so a proof verified against either proves nothing.

**A registration waits longer than every other call.** The registry verifies the proof, so `RegistryClient.register`
and `admitMigration` use `REGISTRATION_TIMEOUT_MS` (60 s) rather than the five-second deadline the other calls use: the
verification is 0.92-0.94 s here and seconds longer inside a container on a loaded machine, and a client that gave up
after five seconds would report a healthy registry as unreachable. This deployment's own proof failed exactly that way
on a busy CI runner before the deadline was split out.

**The numbers, measured on this repository's box.** Proving a registration takes about 4.7 s in Node with one thread
(witness 0.77 s, proving 4.7 s, verification 0.94 s); it happens once per identity, at the moment one is created, and
a verifier afterwards reads the registry's record rather than the proof. The reference string is 8.1 MB of pinned
BN254 points and 452 KB of circuit artifacts. The image carries the `zk` package's runtime dependencies, which is
about 160 MB of payload: `@aztec/bb.js` is 152 MB installed, most of it its wasm builds.

The paths are configurable for a deployment that lays them out differently:

| Variable | What it names |
| --- | --- |
| `SESHAT_ZK_ROOT` | the `zk` package's directory: `artifacts/` and `crs/` are read from it |
| `SESHAT_CRS_DIR` | the reference string's directory, when it is not `$SESHAT_ZK_ROOT/crs` |
| `SESHAT_ZK_ENTRY` | the compiled module exporting the verifier and the prover, when it is not `zk/dist/src/registry-proof.js` |

The client needs the same proving system to register: `seshat registry register` loads the prover and checks the same
pins, and refuses with a named error rather than sending a registration a registry must refuse.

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

## Verified on a real machine

`scripts/prove-compose-deployment.sh` takes `docker-compose.yml` at its word on a machine that has
docker, and prints every command before it runs it. It is the `compose` job in
`.github/workflows/ci.yml`, so it runs on every push; it can also be run by hand from a clone:

```bash
scripts/prove-compose-deployment.sh
```

It proves, in order: a certificate for the name the deployment publishes; `docker compose up`; the
container's own healthcheck, then `/health`, `/ready` and `/card` through the CA; keygen, a status
bit and a passport against the container; verification against the list the container publishes;
registration and online verification; revocation with the admin token and a verification that must
now be refused; a backup taken while it runs and copied out; the volume emptied (the registry comes
up with a *new* DID, which is how "empty" is shown rather than asserted); a restore into the empty
volume with the same DID back and the revocation still in force; and a replica pinned to the
primary's DID and key that serves the primary's card, its records and its status list.

The transcript below is that job's output on `ubuntu-26.04`, docker from the runner's own
installation, Node 22, for the commit that added this section. Paths under `/tmp` are shortened to
`<work>` and the runner's checkout to `<repo>`; nothing else is edited.

```
== 0. what is on this machine
$ docker --version
$ docker compose version
$ node --version
$ openssl version
== 1. a certificate for the name the deployment publishes
$ mkdir -p deploy/tls
$ openssl req -x509 ... -subj /CN=registry.example.org -addext subjectAltName=DNS:registry.example.org,DNS:seshat-primary,DNS:localhost,IP:127.0.0.1
$ openssl x509 -in deploy/tls/fullchain.pem -noout -subject -ext subjectAltName
subject=CN=registry.example.org
== 2. the published name resolves to this machine
$ sudo sh -c 'echo 127.0.0.1 registry.example.org >> /etc/hosts'
$ getent hosts registry.example.org
== 3. docker compose up, from a clean clone
$ docker compose up -d --build
$ curl -fsS --cacert deploy/tls/fullchain.pem https://registry.example.org:8443/health
  "registry_did": "did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25",
  "ready": true,
  "registry_did": "did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25"
registry did: did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25
== 4. the operator's CLI, built from the same tree
$ npm ci --silent
$ npm run build
== 5. an agent, its status bit, and its passport, against the container
$ node dist/src/cli.js keygen --out <work>/agent
wrote <work>/agent/agent.keys.json (mode 0600, keep it private)
did            did:seshat:9c231f224ebab3c00bbb69d38367f8ffc22307f2e9210eb693736dd56554bf09
$ node dist/src/cli.js registry status-entry --url https://registry.example.org:8443 --ca deploy/tls/fullchain.pem --keys <work>/agent/agent.keys.json --out <work>/status.json
did      did:seshat:9c231f224ebab3c00bbb69d38367f8ffc22307f2e9210eb693736dd56554bf09
index    0
list     https://registry.example.org:8443/statuslist
home     did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25 (the registry that speaks for this DID)
wrote <work>/status.json
$ node dist/src/cli.js issue --keys <work>/agent/agent.keys.json --draft quickstart/passport.draft.json --status <work>/status.json --out <work>/passport.json
wrote <work>/passport.json
subject  did:seshat:9c231f224ebab3c00bbb69d38367f8ffc22307f2e9210eb693736dd56554bf09
status   https://registry.example.org:8443/statuslist#0
home     did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25 (the registry that speaks for this DID)
subject: did:seshat:9c231f224ebab3c00bbb69d38367f8ffc22307f2e9210eb693736dd56554bf09
== 6. verify it against the list the container publishes
$ node dist/src/cli.js verify <work>/passport.json --status-list-url https://registry.example.org:8443 --ca deploy/tls/fullchain.pem
VERDICT  VALID — weak identity: nothing outside the agent vouches for it
PASS  passport-meta      passport_meta is structurally valid
PASS  envelope-format    Seshat 1.0 passport file
PASS  layer-credentials  1 layer credential(s) verified
PASS  passport-hash      passport_hash e69f2dfdfb4ea7f9… matches the layer credentials
PASS  meta-consistency   valid until 2027-03-18T10:39:38.000Z
PASS  cross-layer        1 layer(s) agree with C1 on when this identity existed, and name each other by DID
SKIP  threshold-quorum   no quorum signature: this passport is attested per layer only
PASS  registry-binding   home registry did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25, as C1 signs it
PASS  passport-expiry    passport valid until 2027-03-18T10:39:38.000Z
PASS  creator-binding    creator DID did:seshat:0000000000000000000000000000000000000000000000000000000000000000 recorded, no attestation supplied
SKIP  update-proof       first issue: nothing to chain from
SKIP  revocation         no revocation list supplied; revocation was not checked
PASS  status-lists       1 credential(s) checked against 1 status list(s)
SKIP  live-freshness     C7 freshness not required by this verifier
SKIP  work-record        no completion attestations on record
== 7. register it, and ask the container what it knows
$ node dist/src/cli.js registry register --url https://registry.example.org:8443 --ca deploy/tls/fullchain.pem --passport <work>/passport.json --keys <work>/agent/agent.keys.json
$ node dist/src/cli.js registry verify --url https://registry.example.org:8443 --ca deploy/tls/fullchain.pem --passport <work>/passport.json
VERDICT   VALID online
offline   VALID — weak identity: nothing outside the agent vouches for it (valid)
subject   registered=true revoked=false deactivated=false
binding   the passport presented is the one registered
issuer    did:seshat:9c231f224ebab3c00bbb69d38367f8ffc22307f2e9210eb693736dd56554bf09 registered=true revoked=false role=-
home      did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25
== 8. revoke it, and verify again
$ docker compose exec -T registry cat /data/admin.token > <work>/admin.token
$ node dist/src/cli.js registry revoke --url https://registry.example.org:8443 --ca deploy/tls/fullchain.pem --dir <work> --did did:seshat:9c231f224ebab3c00bbb69d38367f8ffc22307f2e9210eb693736dd56554bf09 --reason prove-compose-deployment
$ node dist/src/cli.js registry verify ... (expect a refusal: revoked)
VERDICT   NOT VALID online
offline   INVALID (invalid)
subject   registered=true revoked=true deactivated=false
binding   the passport presented is the one registered
issuer    did:seshat:9c231f224ebab3c00bbb69d38367f8ffc22307f2e9210eb693736dd56554bf09 registered=true revoked=true role=-
home      did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25
offline   layer-credentials: 1 layer credential(s) failed: C1_core_identity
offline   status-lists: 1 credential(s) are revoked or could not be checked: C1_core_identity
exit 1 (1 is the refusal this step is looking for)
== 9. a backup, taken while the registry is running
$ docker compose exec -T registry node dist/src/cli.js registry backup --dir /data --out /tmp/backup.json
wrote /tmp/backup.json
registry did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25
$ docker compose cp registry:/tmp/backup.json <work>/backup.json
$ ls -l <work>/backup.json
== 10. empty the volume, then restore into it
$ docker compose down -v
$ docker compose up -d
the emptied volume came up as did:seshat:fe7c51194efdc39d871668d0310cc5d742199fd8e4a4a1cf906e2fce37ac857d (a new identity, which is what an empty volume means)
$ docker compose down -v
$ docker compose run --rm -T -v <work>:/in:ro registry registry restore --from /in/backup.json --dir /data
registry did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25
$ docker compose up -d
restored identity: did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25
$ node dist/src/cli.js registry verify ... (expect the same refusal: the revocation came back too)
VERDICT   NOT VALID online
offline   INVALID (invalid)
subject   registered=true revoked=true deactivated=false
binding   the passport presented is the one registered
issuer    did:seshat:9c231f224ebab3c00bbb69d38367f8ffc22307f2e9210eb693736dd56554bf09 registered=true revoked=true role=-
home      did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25
offline   layer-credentials: 1 layer credential(s) failed: C1_core_identity
offline   status-lists: 1 credential(s) are revoked or could not be checked: C1_core_identity
exit 1
== 11. a replica following the primary
pinned key: z6MkgHE9NgbqYh8jPA73reYt7AH5YHXnzG7LPQACXBbASBhB
$ docker compose stop registry
$ docker compose run -d --name seshat-primary --service-ports registry registry serve --dir /data --port 8443 --host 0.0.0.0 --tls-cert /tls/fullchain.pem --tls-key /tls/privkey.pem --public-url https://registry.example.org:8443 --replication-token <token> --log-json
$ curl -fsS --cacert deploy/tls/fullchain.pem https://registry.example.org:8443/replication/checkpoint -H 'Authorization: ***' -o <work>/checkpoint.jwt
$ ls -l <work>/checkpoint.jwt
$ docker run -d --name seshat-replica --network seshat_default -p 8444:8444 -v seshat-prove-replica:/data -v <repo>/deploy/tls:/tls:ro seshat-registry:0.4.0 registry serve --dir /data --port 8444 --host 0.0.0.0 --replica-of https://seshat-primary:8443 --replica-did did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25 --replica-key <key> --replica-token <token> --replica-ca /tls/fullchain.pem
$ curl -fsS http://127.0.0.1:8444/ready
  "ready": true,
  "registry_did": "did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25",
  "replica_of": "https://seshat-primary:8443",
    "epoch": 0,
    "revision": 2,
    "tree_size": 2,
    "checkpoint_age_seconds": 2
  "last_contact_seconds_ago": 2,
  "last_refusal": null
$ curl -fsS http://127.0.0.1:8444/card
the replica publishes the card of did:seshat:89390509dc996be2463cdd61ecba27a11055892b208e4597b8a17cfcf9d87e25
$ curl -fsS -D - http://127.0.0.1:8444/did/seshat/<the subject the primary registered>
x-registry-epoch: 0
x-registry-revision: 2
the replica serves did:seshat:9c231f224ebab3c00bbb69d38367f8ffc22307f2e9210eb693736dd56554bf09
$ curl -fsS http://127.0.0.1:8444/statuslist -o /dev/null
$ ls -l <work>/replica.statuslist
$ docker logs seshat-replica | tail -5
== 12. done
```

The transcript shows the image as `seshat-registry:0.4.0`. The tag in `docker-compose.yml` was
moved to `1.0.0` after that run, and the proof builds the image from this tree, so the tag it prints
follows the file rather than being pinned in the script.

Two things in it are worth reading twice. The restore step empties the volume *after* showing that
it was empty, because the run that shows it writes a new registry's keys there and a restore
refuses to overwrite another registry's identity. And the replica is started with
`docker compose run ... --replication-token`, not from the compose file: the file ships checkpoints
off, which is the right default, and that flag is the documented way to turn them on.

## What this deployment does not give

- **No multi-writer replication.** A replica serves reads from a signed checkpoint and refuses
  writes; there is one writer per DID. Two processes on one directory are serialised by a lock
  file, not by a protocol.
- **No horizontal scaling of writes.** The JSON store rewrites the whole file; the SQLite store is
  one writer in one process.
- **No automatic certificate renewal.** The certificate is a file you mount.
- **No log shipping.** `--log-json` writes to stdout; whatever collects stdout is your choice.
- **No metrics history.** `/metrics` is a snapshot of counters since this process started.

## On Fly.io

`fly.toml` and `deploy/fly-start.mjs` are the whole of it: one app in `fra`, the repository's own `Dockerfile`,
a volume at `/data`, and one machine that runs the registry and the five-minute C7 refresh together.

```bash
fly apps create <app>
fly volumes create seshat_data --region fra --size 1
fly deploy --app <app>
```

One machine and not two, because the refresh writes the C7 layer files that live in the registry's own
directory and a Fly volume is attached to exactly one machine. `deploy/fly-start.mjs` is the supervisor that
makes that one machine run both: it starts `registry serve` exactly as the image's `CMD` does and
`scripts/c7-refresh.mjs` against `$SESHAT_C7_DIR` (default `/data/c7`), restarts the refresh if it exits, and
stops both on `SIGTERM`. `auto_stop_machines = false` and `min_machines_running = 1` keep the machine up,
because a sleeping machine runs no refresh and answers no registry.

Fly terminates TLS at its proxy and forwards to port 8080, so the container serves plain HTTP behind
`force_https = true` and the health check reads `/ready` on that port. The registry's own TLS flags are for a
deployment that terminates TLS itself; this one does not.

**The refresh refreshes what is in its directory and invents none.** That is the right shape for a monitor - it is
not the party that decides a subject exists - and it has a consequence on a fresh volume: `/data/c7` is empty, the
loop starts, and it has nothing to keep fresh. The machine is healthy and does no work, which looks exactly like a
monitor with nothing to report. The supervisor says which of the two it is at boot, and a deployment that names a
subject seeds one layer:

```bash
# in the machine, or from an image that has the script
node scripts/c7-seed.mjs --dir /data/c7 --did did:seshat:<64 hex>

# or at boot: seed only when the directory is empty, and never over a layer that is there
fly secrets set SESHAT_C7_SEED_DID=did:seshat:<64 hex> --app <app>
```

The layer a seed writes comes from the package's sample builder, so its values are the sample's: it is a starting
point for the refresh loop, not a measurement of the subject. A deployment that means its C7 to say something about
a real subject replaces it with the layer its monitor issues. `scripts/c7-seed.mjs` refuses to overwrite a layer
that is already there unless `--force` is given, because the file in that directory may be the only record of a
subject's liveness.

`test/fly-deploy.test.ts` holds the config to the image: the command Fly runs is a file the image copies, the
published port is the port the supervisor listens on, the volume is the directory the registry keeps, and the
machine is told to stay up.
