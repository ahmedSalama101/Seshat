# Monitor gossip: two views of one log

Status: design, no code. This document is what a monitor-to-monitor gossip protocol would be, what
it would establish, and what it would not. Nothing here is implemented, and SPEC §18.5 still says
gossip between monitors is not implemented.

## The gap it fills

A registry's signed log makes what it said checkable and when. It does not make the registry say the
same thing to everyone. A registry can run two logs and show one to each visitor, and a head over a
log that omits an entry is a perfectly valid head. SPEC §18.5 states the consequence plainly:
detection requires a monitor, and a monitor sees only what it is shown.

Today detection is manual and single-viewed. `oap monitor` fetches each registry's log, compares leaf
hashes with the ones it saw last time, and writes an `OAPEquivocationProof` when two registries both
claim one DID. Every one of those checks is one monitor looking at one registry, or at a list of
registries one operator chose. If a registry shows monitor A one log and monitor B another, neither
of them finds out, because neither can see the other's view.

Gossip is the smallest thing that closes that gap: monitors tell each other which signed heads they
have seen.

## What a gossip message is

One **head report**, about one registry:

| Field | Why |
| --- | --- |
| `registry` | the registry DID the head is about |
| `tree_size`, `root` | what the head claims |
| `head` | the registry's signed tree head, the JWS itself, unmodified |
| `observed_at` | when this monitor fetched it, in its own words |
| `observer` | the monitor's DID |
| `signature` | the monitor's signature over the fields above |

The report is self-authenticating in the part that matters. The evidence of equivocation is the
registry's own signature over two incompatible heads, so a relay can withhold a report but cannot
forge one: a forged head fails `verifyTreeHead` against the registry's card, and a report whose
observer signature fails is discarded rather than trusted less. That is the property the whole design
rests on, and it is why gossip needs no trusted relay.

`observed_at` is a claim by the observer, not a fact: clocks differ and a monitor can lie about when
it looked. It is carried because a human reading evidence wants a sequence, and it is never used to
decide which head is newer.

## What it establishes

Two verified reports for the same registry that cannot both be true are **proof**, not suspicion:

- the same `tree_size` with different roots, or
- two different roots at the same position in a log that is append-only.

Both carry the registry's signature, so the registry signed both. That is the same evidence class as
the equivocation proof `oap monitor` already writes, and it needs no trust in either monitor.

Gossip does **not** establish:

- that a registry is honest. A registry that shows everyone the same log is not thereby proved to
  have logged everything. Omission stays invisible: a head over a log with an entry left out is valid,
  and nothing in this design says what should have been in it.
- that a registry never forked. A registry that forks and shows each monitor a consistent,
  self-extending history to that monitor alone is caught only when two monitors compare. Gossip makes
  that comparison possible; it does not force it to happen, and it cannot catch a fork the registry
  never signs.
- freshness. A report says what one monitor saw at one time. A monitor that has been offline since
  then is still carrying valid evidence, and an old report is not a claim about now.

## Shape of the protocol

**Pull, not flood.** Each monitor has a configured list of peers, each with a DID and a URL. It pushes
what it has when its view changes and pulls from each peer on a cadence. There is no peer discovery
and no relaying: a monitor does not forward a third party's reports, so the set of parties who learn
what an operator monitors is the set of peers that operator configured.

**Two routes**, on the monitor, not on the registry:

- `POST /gossip/heads` — a batch of reports, bounded in count and size, refused when any report is
  malformed or about a registry this monitor does not watch.
- `GET /gossip/heads?since=<cursor>` — what this monitor has seen since a cursor, so a peer that was
  offline catches up without asking for everything.

**Authentication** is the same two options the registry already has for peer calls: mutual TLS with a
configured CA, or a signed request from the peer's DID (`docs/REGISTRY-CLIENT-AUTH-DESIGN.md`). A peer
that authenticates as a DID whose reports it signs is the whole identity model; there is no separate
account.

**Storage** is one bounded store of reports per registry DID, deduplicated by
`(registry, tree_size, root)` and keyed by first-seen. A conflicting report is never merged or
replaced: it is kept beside the one it contradicts, because deleting either half deletes the evidence.
The store is bounded by report count per registry, oldest-observed dropped first, and a dropped report
is recorded as dropped rather than silently forgotten.

## What a conflict does

On a verified contradiction, a monitor:

1. keeps both signed heads and writes an `OAPEquivocationProof` naming both, the registry and the DID
   the entries are about;
2. stops reporting that registry as consistent, in the same way a failed prefix check already does,
   and says why in its own output;
3. reports it to its operator, and to peers only if the operator has said that a conflict may be
   published (see the open questions).

It does not: revoke anything, refuse every passport from that registry, delete the registry's records,
or replace one branch with the other. Those are policy decisions by a relying party, and an automatic
one would turn a monitor into an authority nobody appointed. The proof is evidence; what to do about it
belongs to `AcceptancePolicy` and to the operator.

## Failure modes, named

- **A peer that withholds.** It cannot make a conflict disappear from the peers that do report, and it
  cannot forge one. A monitor that never hears anything from a configured peer should say so: silence
  from a peer is a fact about the peer, not about the registries.
- **A peer that lies about what it saw.** Its reports are signed, so the lie is attributable and
  permanent: a false report is evidence that the peer is false. The registry's signature is what
  settles a conflict, not the peer's word.
- **A registry that forks per peer.** This is exactly the case gossip exists for, and it is caught only
  when two of its monitors are peers of each other. A registry that shows a fork to one isolated
  operator is not caught by any protocol that operator runs alone.
- **A registry that forks and signs only one branch.** Nothing here detects it. The absence of a second
  signed head is not evidence of anything.
- **Amplification.** Every message is bounded in count and size, a peer is refused reports about
  registries it does not watch, and nothing is relayed. The cost of gossip is proportional to the
  number of peers an operator configures, and an operator who configures none pays nothing.
- **What a report reveals.** A head report tells a peer which registry this monitor watches and roughly
  when. That is a real disclosure about the operator's interests, and it is why peers are configured
  rather than discovered and why reports are not relayed. Reports carry no passports, no records, no
  status lists and no queries: a head is a public statement by the registry that the monitor merely
  repeats.

## Open questions for the operator, not for this document

These are decisions about what an operator is willing to disclose and what a monitor is allowed to
assert. This design does not make them.

1. **May a conflict be published to peers automatically?** Publishing says "I watch this registry and I
   caught it". The alternative is publishing on request, where the operator decides per case.
2. **May a monitor report on a registry it does not itself trust?** Watching is cheap and disclosing is
   not, and a monitor that relays a peer's report about an unfamiliar registry is vouching for nothing
   while appearing to vouch for something.
3. **Whether a trust-listed registry may produce an equivocation proof about a DID homed elsewhere** is
   already open, and gossip does not settle it: a report names a registry DID, and the question of
   which operator may speak about which DID's home is the same question here.

## The first implementation, if this is approved

One process, one configured peer list, one bounded store, the two routes, signed reports, and the
conflict path ending in an `OAPEquivocationProof` written to disk and a changed status line. Push on
change, pull every few minutes, deduplicate by content, refuse everything it was not configured to
hear. No discovery, no relaying, no consensus, and no automatic consequence for the registry that
equivocated.

A test of whether it works is not "did the monitors agree" but "given a registry that signs two heads
at one position, does a monitor holding one of them end up with both, a proof, and a status that says
the registry equivocated". That test is writable without a network of more than two peers.
