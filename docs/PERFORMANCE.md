# What one registry process does

Measured, not estimated. The numbers below come from `scripts/loadtest.mjs` on one pinned core of a
shared cloud machine, at commit `d7db22d` (the code that carries the replica and the restore fix),
with the registry in the same process as the load generator, rate limiting off, and no TLS. They
bound what one process does on one core; they are not a capacity plan and they are not a promise
about your hardware.

## How it was measured

```bash
npm run build
taskset -c 0 node scripts/loadtest.mjs --seconds 15 --concurrency 32 --agents 100
taskset -c 0 node scripts/loadtest.mjs --seconds 8  --concurrency 16 --agents 20
```

The machine, read from `/proc/cpuinfo` rather than assumed:

```
model name : Intel(R) Xeon(R) 6975P-C
nproc      : 1          (one vCPU exposed; a shared cloud instance, so the neighbours are unknown)
node       : v22.24.0
```

`taskset -c 0` pins the whole run — server and generator — to that one core, so the two compete for
it exactly as they would on a single-core box. The script registers `--agents` passports against a
fresh registry, then runs a closed loop for `--seconds` per route at `--concurrency` workers. Each
leg is measured on its own, so a slow route does not flatter a fast one. Latency is wall-clock
around the HTTP round trip including reading the body.

Two changes were needed before it would run at the current code, and they are in this commit: it
reserved a status index without the signed identity the registry now requires, and it pinned the
registry's clock to a fixed date while the client signs at the real one, so the registry refused
every reservation as dated in the future. The numbers below are from the fixed script; the older
ones in this file came from a version that could still run it.

## The numbers

Concurrency 32, 100 registered passports, 15 seconds per route, two runs:

| Route | req/s (run 1) | req/s (run 2) | p50 | p95 | p99 | errors |
| --- | --- | --- | --- | --- | --- | --- |
| `GET /health` | 6 522 | 6 749 | 2.8 ms | 13.5 ms | 21.2 ms | 0 |
| `GET /statuslist` | 7 457 | 7 554 | 2.5 ms | 11.3 ms | 20.0 ms | 0 |
| `GET /did/seshat/<id>` | 6 629 | 6 784 | 2.8 ms | 12.4 ms | 20.3 ms | 0 |
| `POST /verify` | 751 | 779 | 34.9 ms | 69.1 ms | 86.3 ms | 0 |

328 185 requests in run 2, 0 errors, 0 non-2xx. The spread between the two runs is under 4%, which
is what a shared vCPU looks like.

Concurrency 16, 20 passports, 8 seconds per route:

| Route | req/s | p50 | p95 | p99 | errors |
| --- | --- | --- | --- | --- | --- |
| `GET /health` | 6 071 | 1.3 ms | 8.6 ms | 14.6 ms | 0 |
| `GET /statuslist` | 7 179 | 1.2 ms | 6.5 ms | 13.6 ms | 0 |
| `GET /did/seshat/<id>` | 6 467 | 1.4 ms | 7.4 ms | 14.1 ms | 0 |
| `POST /verify` | 651 | 21.3 ms | 43.3 ms | 52.9 ms | 0 |

162 964 requests, 0 errors.

An earlier run of the same script on a different machine reported 7 919 on `/health` and 1 066 on
`POST /verify`. The shape is the same and the absolute numbers are not: this box is a shared vCPU
with an unknown neighbour, and a busier host gives lower numbers for identical code. Compare rates
between routes and between commits measured on one machine; do not carry these across machines.

## What the numbers mean

- **Verification is the expensive route by an order of magnitude**, and that is the honest shape of
  this design: `/verify` checks signatures, resolves the status list, reads the log and computes a
  tree head. Between 650 and 800 per second per core is what a passport check costs on this box.
- **The cheap routes are dominated by the HTTP layer**, not by the registry: `/health`,
  `/statuslist` and DID resolution all sit between 6 000 and 7 600 per second on one core, and the
  store is not what limits them.
- **The store is the thing that will break first at scale.** The JSON store rewrites the whole file
  on every write (SPEC §14.4 says so), so writes are fine at 100 records and are not fine at
  100 000. The SQLite store does not have that problem; it needs Node 22.5 or later.
- **Rate limiting is off in these runs.** The default is 120 requests/minute per client, which is
  two orders of magnitude below what the process can do: the limiter is a guard against a runaway
  script, not a capacity control, and a deployment that needs throughput raises it.

## What was not measured

- TLS. Every run here is plain HTTP; TLS adds a handshake per connection and encryption per byte,
  and it is what a deployment will actually serve.
- More than one process, and more than one core.
- The SQLite store under load.
- Memory. Not sampled; the JSON store holds every record and the whole log in memory, which is the
  number that would decide how large a registry can be.
- Behaviour under a write-heavy load. These runs are read-heavy by design: registration is a
  one-off per DID, and verification is the thing that happens constantly.

## Proving and verifying under load: a data point, not a pass

R-047 is a bound over the device a claim is meant to be proved on. The numbers below are from a
server-class box under concurrency, which is a different question, so they are recorded here as a
data point and the row stays partial.

Measured at commit `c49509a`, on the same machine as the registry numbers above, one run per
concurrency, pinned to the single core:

```bash
cd zk && npm run build
cd zk && taskset -c 0 node scripts/measure-load.mjs --seconds 12 --concurrency 1
cd zk && taskset -c 0 node scripts/measure-load.mjs --seconds 12 --concurrency 4
```

The machine, read from `/proc/cpuinfo` rather than assumed:

```
model name : Intel(R) Xeon(R) 6975P-C
nproc      : 1          (one vCPU exposed; a shared cloud instance, so the neighbours are unknown)
node       : v22.24.0
```

Each run proves and then verifies `claim:no-P0-incident` in a closed loop, after one warm-up proof so the
reference string and the wasm are not charged to the loop. The reference string is 4,194,432 bytes on disk.
Each row is one run of about thirty samples, so the 99th percentile is one observation and the maximum is
the same number.

| concurrency | proofs in 12 s | prove p50 | prove p95 | verify p50 | verify p95 | verify max | proofs/s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 29 | 377 ms | 403 ms | 35 ms | 48 ms | 50 ms | 2.42 |
| 4 | 33 | 1,365 ms | 1,511 ms | 110 ms | 186 ms | 187 ms | 2.75 |

**What these say, and one of them is a miss.** One at a time, on this box, proving is 377 ms and
verification 35 ms, inside the paper's 800 ms and 100 ms. Four in flight on one core misses both: proving
is 1,365 ms at the median and 1,511 ms at the 95th, past the 800 ms bound, and verification is 110 ms at the
median and 186 ms at the 95th, past the 100 ms bound. Throughput barely moves - 2.42 proofs a second at
concurrency 1, 2.75 at concurrency 4 - because there is one core and the work is CPU bound, so the four
workers share it rather than overlapping. A deployment that verifies claims needs cores per concurrent
verifier, not a queue, and this measurement is what says so.

**What caching the prover's backend changed, and what it did not.** `proveClaim` used to open a backend on
every call and destroy it afterwards, so every proof paid the reference string's init again - the cost the
verifier's own cache documents as 78-89 ms against 6 ms with a key already in hand. It now takes a backend
from a pool, one per core by default and sized by `SESHAT_ZK_BACKENDS`. Measured the same way, same box, at
commit `a362773` before and on the branch after:

| concurrency | backends | prove p50 | prove p95 | verify p50 | verify p95 | verify max | proofs/s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1, before | one per call | 518 ms | 548 ms | 35 ms | 43 ms | 46 ms | 1.83 |
| 1, after | 1 | 462 ms | 496 ms | 26 ms | 43 ms | 51 ms | 2.08 |
| 4, before | one per call | 1,943 ms | 2,078 ms | 105 ms | 169 ms | 171 ms | 2.00 |
| 4, after | 1 | 1,883 ms | 3,247 ms | 47 ms | 307 ms | 1,380 ms | 2.08 |
| 4, after | 4 | 1,892 ms | 2,157 ms | 139 ms | 196 ms | 268 ms | 2.08 |

One at a time the pool is a straight win: proving 11% faster, verification 26% faster, throughput 14% higher,
because the init is paid once instead of per proof. Under four at once on one core it is a trade, and the
trade is worth stating rather than averaging away. With one backend the verification median returns inside
the 100 ms bound (47 ms) and the tail does not (p95 307 ms, max 1,380 ms), because a verification issued
while a proof is in the wasm call waits behind it on the same thread. With four backends the tail improves
(268 ms) and the median worsens (139 ms), because four reference strings compete for one core. Neither
configuration holds 100 ms at the 95th on one core, and proving at concurrency 4 stays outside 800 ms in
both - which is the earlier paragraph's conclusion, now with the pool's numbers under it: the bound at four
in flight needs cores, and the pool is what makes a machine with cores use them.

**What they do not say.** Nothing about the device the requirement is about. The Chrome measurement in
SPEC §12.52 already shows the generation bound missed where a claim would actually be proved - 1,041 ms of
proof inside 4,481 ms from page load to a verified proof - and no measurement here changes that. R-047 stays
partial until a proof is timed on phone-class hardware; what these numbers add is the load answer on a box
this project can actually measure, and it is that the bound holds at rest and fails under contention.
