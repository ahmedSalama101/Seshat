# What one registry process does

Measured, not estimated. The numbers below come from `scripts/loadtest.mjs` on the machine this
work ran on: **one CPU**, Node 22.24.0, the registry in the same process as the load generator, no
TLS, rate limiting off. They bound what one process does on one core; they are not a capacity plan
and they are not a promise about your hardware.

## How it was measured

```bash
npm run build
node scripts/loadtest.mjs --seconds 15 --concurrency 32 --agents 100
```

The script registers `--agents` passports against a fresh registry, then runs a closed loop for
`--seconds` per route at `--concurrency` workers. Each leg is measured on its own, so a slow route
does not flatter a fast one. Latency is wall-clock around the HTTP round trip including reading the
body.

## The numbers

Concurrency 32, 100 registered passports, 15 seconds per route:

| Route | Requests | req/s | p50 | p95 | p99 | max | Errors |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `GET /health` | 118 743 | 7 919 | 2.3 ms | 12.4 ms | 20.5 ms | 145.9 ms | 0 |
| `GET /statuslist` | 131 264 | 8 749 | 2.0 ms | 11.0 ms | 19.8 ms | 29.8 ms | 0 |
| `GET /did/seshat/<id>` | 124 016 | 8 267 | 2.2 ms | 12.1 ms | 18.9 ms | 30.5 ms | 0 |
| `POST /verify` | 15 992 | 1 066 | 25.3 ms | 52.9 ms | 68.8 ms | 103.9 ms | 0 |

Concurrency 16, 20 passports, 8 seconds per route, for the shape of the same work with less
contention:

| Route | req/s | p50 | p95 | p99 |
| --- | --- | --- | --- | --- |
| `GET /health` | 8 576 | 0.8 ms | 6.6 ms | 11.6 ms |
| `GET /statuslist` | 9 532 | 0.8 ms | 5.8 ms | 11.1 ms |
| `GET /did/seshat/<id>` | 8 522 | 0.9 ms | 6.2 ms | 11.9 ms |
| `POST /verify` | 976 | 13.5 ms | 32.4 ms | 42.0 ms |

390 216 requests in the first run, 0 errors, 0 non-2xx.

## What the numbers mean

- **Verification is the expensive route by an order of magnitude**, and that is the honest shape of
  this design: `/verify` checks signatures, resolves the status list, reads the log and computes a
  tree head. ~1 000 per second per core is what a passport check costs here.
- **The cheap routes are dominated by the HTTP layer**, not by the registry: `/health`,
  `/statuslist` and DID resolution all sit around 8 000 per second on one core, and the store is
  not what limits them.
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
