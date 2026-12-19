# Monitor gossip: two views of one log

Status: implemented. The running monitor pulls observations from configured peers and stores
verified conflicts locally. It does not publish conflicts automatically. Equivocation proofs are
exchanged and served by default; see "Carrying a proof, not only a head" below for what that means
and how an operator turns it off.

## The gap it fills

A registry's signed log makes what it said checkable and when. It does not make the registry say the
same thing to everyone. A registry can run two logs and show one to each visitor, and a head over a
log that omits an entry is a perfectly valid head. SPEC §16.4 states the consequence plainly:
detection requires a monitor, and a monitor sees only what it is shown.

Today detection is manual and single-viewed. `seshat monitor` fetches each registry's log, compares leaf
hashes with the ones it saw last time, and records a plain observation when two registries claim one
DID. It emits an `SeshatEquivocationProof` only if both registrations verify against an independently
supplied subject card (§16.4). Every one of those checks is one monitor looking at one registry, or at a list of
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
| `anchored` | boolean: whether this observer used its own configured anchor to verify the registry key |
| `signature` | the monitor's signature over all the fields above, including `anchored` |

The signature is a compact JWS with `typ: seshat-gossip-head+jws`, `alg: EdDSA`, and the observer's
verification key ID in `kid`. The payload is RFC 8785 canonical JSON of the other seven fields.
The receiver pins the peer DID, exact key ID and public key; it never fetches a peer key based on a
report. The carried head must match the outer registry, tree size and root, and only a registry on
the receiver's watch list can be reported.

A monitor may report observations about a registry it has not anchored. It sets `anchored: false`
when it did not verify the registry key against its own configured anchor. An unanchored report still
carries the original head and is signed by the observer; neither the observer signature nor the
sender's `anchored: true` claim establishes which key belongs to the registry for the receiver.
The receiver applies its own anchor before treating a head as evidence attributable to a registry.
An unanchored observation can be retained as a lead, without upgrading it to a finding.

`observed_at` is a claim by the observer, not a fact: clocks differ and a monitor can lie about when
it looked. It is carried because a human reading evidence wants a sequence, and it is never used to
decide which head is newer.

## What it establishes

Two heads for the same registry and tree size, with different roots and signatures verified under
the receiver's registry anchor, prove that the registry signed conflicting views. Two heads of
different sizes do not prove a fork on their own. A later design may add authenticated prefix
evidence to compare different sizes; a missing proof is not itself a cryptographic contradiction.

A same-registry split view has no necessary connection to an individual DID or registration. Keep
both signed heads as a separate evidence type; do not emit an `SeshatEquivocationProof`, which describes
a DID claimed by more than one registry.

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

**Pull, not flood.** Each monitor has a configured list of peers, each with a DID and a URL. It fetches shareable observations from each peer on a cadence. It does not push on conflict. There is no peer discovery
and no relaying: a monitor does not forward a third party's reports, so the set of parties who learn
what an operator monitors is the set of peers that operator configured.

**Two routes**, on the monitor, not on the registry:

- `POST /gossip/heads` — explicit operator publication to configured peers, behind a flag. Batches are
  bounded; malformed reports and reports outside the receiver's configured watch list are refused.
- `GET /gossip/heads?since=<cursor>` — shareable observations since a receiver-local cursor, so an
  offline peer can catch up. Conflict evidence and held reports cannot enter this feed automatically.

**Authentication** uses signed requests checked against configured peer keys. The signature covers
the destination DID, path and query. Peer connections require HTTPS except on literal loopback.
Request credentials authorize the exchange; they do not verify the registry's head for the receiver.

Run `seshat gossip serve --dir <monitor-dir> --keys <observer-key-file> --gossip-config <file>`. The JSON
config has `peers` (`did`, `url`, `keyId`, `publicKeyMultibase`) and `watch` (`did`, `url`, optional
`registryCard`, which must come from an independent source). `pollSeconds` defaults to 30. Use a
separate state directory for each monitor identity. Peer cursors persist across ordinary restarts.
An offline peer can only catch up while the ordinary observations it missed are still retained.
Use `--tls-cert` and `--tls-key` for a non-loopback listener and `--ca` where peers need a private CA.

**Storage** is one bounded store of reports per registry DID, deduplicated by
`(registry, tree_size, root)` and keyed by first-seen. A conflicting report is never merged or
replaced: it is kept beside the one it contradicts, because deleting either half deletes the evidence.
Ordinary observations use per-registry retention based on local receipt time. Conflict evidence is
stored separately from the ordinary feed and is not silently evicted. Set a separate evidence quota;
when it fills, stop accepting further evidence and notify the operator without deleting existing evidence.

The local store keeps both signed reports under the same independently checked registry anchor.
Only local, non-conflicting observations enter its paged feed. Peer reports are not relayed, and
neither side of a known conflict enters the feed. If a verified contradiction cannot fit the
separate evidence quota the store retains existing evidence and holds the feed.

## What a conflict does

On a verified contradiction, a monitor:

1. keeps both signed heads in a local same-registry split-view record;
2. stops reporting that registry as consistent, in the same way a failed prefix check already does,
   and says why in its own output;
3. reports it to its operator. Publishing the evidence to peers requires an explicit operator action
   with a flag for that specific conflict. There is no automatic publication, including in the pull feed.

It does not: revoke anything, refuse every passport from that registry, delete the registry's records,
or replace one branch with the other. Those are policy decisions by a relying party, and an automatic
one would turn a monitor into an authority nobody appointed. The proof is evidence; what to do about it
belongs to `AcceptancePolicy` and to the operator.

## Failure modes, named

- **A peer that withholds.** It cannot make a conflict disappear from the peers that do report, and it
  cannot forge one. A monitor that never hears anything from a configured peer should say so: silence
  from a peer is a fact about the peer, not about the registries.
- **A peer that lies about what it saw.** Its signature attributes the statement to the peer without
  proving the observation time or how the peer obtained the head. The registry's signatures, verified
  against the receiver's configured anchor, establish a conflict.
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

## Cross-registry claims remain separate

A trust-listed registry may contribute an equivocation claim about a DID homed elsewhere only if
that registration was authorized by a key the DID itself holds. Trust in the registry's signing
key authenticates its log, not the DID's consent to register there. The claim still needs the
separate `SeshatEquivocationProof` checks in SPEC §16.4, including the registration authorization.
Being observed through gossip or being on a trust list does not supply that authorization.

Same-registry split-view evidence has no subject DID and cannot stand in for cross-registry evidence.

## Inspect or publish a conflict

Use `seshat gossip status` with the same `--dir`, `--keys` and `--gossip-config` as the running monitor.
It lists each held conflict by registry DID and tree size. Add `--json` to inspect the signed heads.
To send a specific conflict to one explicitly selected configured peer, run:

```sh
seshat gossip publish --dir "$MONITOR_DIR" --keys "$OBSERVER_KEYS" --gossip-config "$GOSSIP_CONFIG" \
  --publish-conflict --peer "$PEER_DID" --registry "$REGISTRY_DID" --tree-size "$TREE_SIZE"
```

This sends two signed tree heads, observed by the publishing monitor, without forwarding the original
observing peers' identities or reports. The receiving monitor requires its own registry anchor and
checks both heads before it writes either. Receipt never causes a further send. This does not revoke
anything, replace a log, or produce cross-registry registration proof.

## Carrying a proof, not only a head

The head reports above let two monitors notice a split view of one registry. They do not carry the
other kind of evidence: a `SeshatEquivocationProof`, which is about two registrations of one DID at
two homes (SPEC §16.4). Today a monitor can produce one (`seshat monitor --out`), a verifier can be
handed one (`--equivocation-proof`), and nothing moves a proof from the monitor that produced it to
the verifiers that need it. That is the gap this section closes.

### What an equivocation report is

A second gossip message, authenticated exactly like a head report: the receiver pins the peer's DID,
key ID and public key, and never fetches a key based on what a message says.

| Field | Why |
| --- | --- |
| `proof` | the `SeshatEquivocationProof` itself, unmodified |
| `subject` | the DID the proof is about, repeated outside the proof so a receiver can filter without parsing it |
| `observed_at` | when this monitor verified the proof, in its own words |
| `observer` | the monitor's DID |
| `signature` | the observer's signature over the RFC 8785 canonical JSON of the other fields, `typ: seshat-gossip-equivocation+jws` |

### What a receiver does with one

1. Authenticates the peer, as for a head report.
2. Re-verifies the proof against its **own** anchors and its **own** cards for the two registries and
   the subject. A proof that verifies for the sender and not for the receiver is not evidence for the
   receiver, and no receiver adopts the sender's trust by receiving it.
3. Stores it keyed by the subject and the two `(registry, tree_size)` pairs, so a duplicate arrives
   once and a second proof about the same pair does not overwrite the first.
4. Serves it to its own peers, by default. This is the one place a monitor relays, and the reason is
   in the next section. Serving is on because the value of a proof is that it travels without anyone
   asking, and because every receiver re-verifies it: the distributor is asking to be heard, not
   trusted. An operator who does not want their monitor distributing accusations about registries it
   does not run sets `"shareProofs": false` in the gossip config. The monitor still verifies and
   holds what it receives, so the operator can hand a proof on deliberately with
   `seshat gossip publish --publish-proof`; it simply does not offer them to peers on its own.
   `seshat gossip status` prints, for every held proof, whether it is being served.

### Why a proof may be relayed and a head report may not

A head report is an observation: "I saw this head". Relayed, it becomes "somebody says somebody saw a
head", and what a verifier would have to trust is the chain of custody. A proof is a statement with
its evidence attached: two signed heads, two log entries with audit paths, and two registrations with
their possession statements. Anyone can check it without trusting who carried it. So relaying a proof
cannot launder trust, and relaying a head report can.

### What it still cannot catch

* **A monitor hears only from the peers it is configured with.** A DID whose two homes are each
  watched by a different monitor is caught only if those two monitors talk, and nothing makes them.
* **Nothing is pushed to verifiers.** A verifier still has to be handed a proof or fetch one from a
  monitor it chose. Gossip shortens the path from "somebody noticed" to "somebody can act"; it does
  not close it.
* **A registry can equivocate without showing both views to anyone.** Gossip turns "nobody can find
  out" into "any two configured peers can"; it does not make a single-view equivocation visible.
* **A proof needs both registrations to carry a possession statement** (SPEC §16.4). Records written
  before that rule stay unprovable, whatever is gossiped about them.
* **A malicious peer can send a proof that does not verify.** It is discarded and counted, never
  stored as a finding, and it cannot make an honest passport refuse.
* **A proof is about what two registries logged at two moments.** Later good behaviour does not clear
  it, and it does not say which of the two registries is honest.
