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
