# Runbook

What to do when a registry is doing something you did not plan. Each entry says how to tell what is
happening, what to do, and what it costs.

## It will not start

The CLI validates its configuration before it listens and names the flag it did not like. Read the
message; it is written to be the whole answer.

| Message says | Do |
| --- | --- |
| `--dir ... is not writable` | the directory exists but the process cannot write to it: check ownership and the volume mount |
| `--tls-cert and --tls-key go together` | pass both or neither |
| `--port must be an integer from 0 to 65535` | fix the port |
| `the certificate ... could not be read` | the file is missing, empty, or not a PEM |
| `the sqlite backend needs node:sqlite` | you are on Node 20; use the JSON store or upgrade to Node 22.5+ |

## It is up but `/ready` answers 503

Two reasons, and the body says which.

- `draining`: the process got SIGTERM and is finishing in-flight work. Nothing to do; it will exit.
- `the store cannot be read`: the file is gone, corrupt, or the disk is full. Check the disk first.
  If the store is damaged, restore the last backup: `seshat registry restore --from backup.json --dir
  /data --force`. You lose everything written since that backup, which is why the backup cadence is
  the thing that decides how much.

## Every write fails with `has been held for 5s`

A lock file is present and fresh, so another process is writing, or a process died holding it. A
lock older than 30 seconds is treated as abandoned and removed automatically. If the message keeps
appearing, find the other process: `lsof /data/registry.lock`. Two registries on one directory is
not a supported deployment; they will not corrupt each other, but they will serialise.

## Verification is slow, or p99 is climbing

`GET /metrics` first: `by_route` tells you which route, and `seshat_requests_in_flight` tells you
whether requests are piling up. `/verify` is an order of magnitude more expensive than the cheap
routes (see `docs/PERFORMANCE.md`), so a traffic mix that shifts towards it will show up here first.

Then the store. The JSON store rewrites the whole file on every write, so a large log makes every
registration slow and every request that touches the log slower. The log is paged, so `/log` is not
the problem; a huge log with many *writes* is. Move to the SQLite store before this becomes urgent.

## Someone is filling the status list

`GET /health` reports how many records the registry holds, and `GET /metrics` reports the counters.
Reservations that never become records expire after 15 minutes by default and are released when the
list is full; you can also release one by hand:

```bash
curl -X POST https://127.0.0.1:8443/status/release \
  -H "authorization: Bearer $(cat /data/admin.token)" \
  -H 'content-type: application/json' \
  -d '{"did":"did:seshat:..."}'
```

If it keeps happening, the answer is a rate limit and a smaller `--max-registrations`, not a
policy.

## A DID needs to be revoked

```bash
curl -X POST https://127.0.0.1:8443/revoke \
  -H "authorization: Bearer $(cat /data/admin.token)" \
  -H 'content-type: application/json' \
  -d '{"did":"did:seshat:...","reason":"key compromise"}'
```

The status list is republished on the next request for it. Verifiers that hold a cached copy learn
on their next fetch; a verifier that never fetches again does not learn at all, which is the
honest limit of a status list.

## The admin token leaked

There is one token and it is a bearer token in a file. Replace it:

```bash
# stop the registry, then:
node -e "process.stdout.write(require('node:crypto').randomBytes(24).toString('base64url')+'\n')" > /data/admin.token
chmod 600 /data/admin.token
# start it again
```

Every holder of the old token loses access when the process restarts.

## A vouch was a mistake

A vouch cannot be withdrawn, and a vouch for an issuer that is later revoked is a permanent strike
against the voucher. If the issuer was wrong but is not revoked, revoke it: that is what makes the
strike real and stops the voucher attesting anyone else. `GET /vouches/<did>` shows the record and
each voucher's strike count, so you can see the effect.

## A monitor is serving equivocation proofs, and you are not sure you want that

By default a monitor serves the equivocation proofs it has verified to its configured peers, and
verifies and holds the ones they send it. That is the point of a proof: it travels without anyone
asking, and every receiver re-checks it against its own anchors, so your monitor is asking to be
heard rather than trusted. What it means in plain words: your monitor will tell the peers you
configured that a DID has two homes, when it has checked that the DID's own key authorised both
registrations. It will not tell anyone you did not configure, and it cannot make an honest passport
fail, because the receiver verifies the proof itself.

To stop serving them, add `"shareProofs": false` to the gossip config and restart the monitor. It
still verifies and holds what peers send, so `seshat gossip status` shows what it knows and
`seshat gossip publish --publish-proof --proof <file> --peer <did>` hands one on deliberately.
Serving them again is the same edit, reversed.

## Taking a backup

`seshat registry backup --dir /data --out backup.json` does not need the registry stopped: it takes the
directory's write lock for the length of the copy, so the backup is a snapshot of a quiescent
directory. If a writer holds the lock for five seconds the backup refuses and names
`registry.lock`; run it again rather than stopping the registry.

## Restoring after a loss

```bash
seshat registry restore --from backup.json --dir /data --force
```

A restore refuses a directory that a **live** registry is serving, and takes over the
`registry.serve.lock` left behind by one that crashed - the same liveness test a registry start
makes. So the way back from a crash is: make sure no registry process is running on that directory
(`ps -o pid= -p "$(cut -d: -f1 /data/registry.serve.lock)"` answers nothing), then restore. If the
lock names a live process the restore says so and quotes the pid; stop that process first.

Then check three things, in this order: the DID in the startup banner is the one you expect, `/ready`
answers 200, and `GET /statuslist` has a serial at least as high as the last one you published. If
the serial went backwards, verifiers that remember serials will refuse the list, and the fix is to
restore a newer backup rather than to hand-edit anything.
