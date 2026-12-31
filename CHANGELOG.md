# Changelog

The release version is not the wire version. `1.0.0` here is the package version; the passport
schema it writes is `urn:seshat:schema:passport:v1.0`, and a passport with a selective layer says
wire `1.1`. `VERSIONING.md` says which version means what.

Releases before 0.4.0 were not tagged. Their record is the repository history and the reviews in
`docs/`.

## Unreleased

### Breaking: a passport that carries a registry binding is wire version 1.2

`did:seshat` commits to entropy, not to a key, so "the key in this passport signed this passport" was the passport's
own claim: anyone could mint a DID and sign a C1 for it, and a revoked DID could sign a fresh C1 pointing at an index
nobody revoked. What ties a key and a status index to an identifier is now the home registry's signed binding, and a
passport that carries one is written as **1.2**.

The version exists so an older verifier refuses it by name instead of ignoring a member it does not implement and
reading the passport as checked. This build accepts 1.0, 1.1 and 1.2; a 1.0 passport with no binding still verifies,
as `valid-unchecked` rather than `valid`, because nothing tied its key to its identifier. `VERSIONING.md` carries the
compatibility rule, `docs/DID-METHOD-SESHAT.md` §2.2 the shape of the binding, and `--registry-key` is how a verifier
pins the key it checks one against.

### Breaking: entropy is exactly 32 bytes, in both implementations

`didFromEntropy` accepted 32 bytes or more and the Python implementation (`implementations/python/seshat/did.py`)
refused anything but 32. A 33-byte value therefore produced a DID one implementation could derive and the other could
not, which is a divergence about which identifiers exist rather than a difference in style. TypeScript now requires
exactly 32 bytes and says so. Nothing in this repository generated anything else, so no stored identifier changes; a
caller that passed more was writing an identifier the other implementation would not recognise.

### Breaking: a registration carries a zero-knowledge proof of unique possession, and a registry verifies it

R-063 makes a PUP a condition of creating a passport. The gate that landed first checked a textual absence proof and
a device binding, and both are the caller's to write: the aggressive review of that commit showed that nothing bound
the DID to the entropy, so a squatter could prove that its own source was absent and register someone else's DID.
The gate is a ZK proof now.

`POST /register` takes `pup: { proof, commitment, nullifier }`. The registry builds the statement itself - its own
register's root and size, the DID the passport claims, the hash of the device key in the C1 - and verifies the proof
against exactly those public inputs. The DID is one of them: the circuit recomputes sha3-256 of the private entropy
and asserts both halves, so a proof for a source that does not hash to the claimed DID cannot be made. The commitment
is public too, so what the registry records is what the proof showed absent.

`POST /migrate/admit` takes the same `pup` and, in addition, `approval`: a JWS by the agent's own key over the
destination network, the export and the intent. An admission is the destination's act and the agent's agreement, and
the intent alone is only the agent's statement that it means to leave.

**Migration line.** This is a breaking wire change on two routes: a client that sends a registration or an admission
in the previous shape is refused with 422 and an error naming what to send. `RegistryClient.register` and
`RegistryClient.admitMigration` build both from the identity they are given; any other client needs the zk package's
`provePupAbsence` (through `setPupProver`) and the registry needs its `registryPupVerifier`. A registry started
without a verifier refuses every registration with 503 rather than taking a proof on trust, a store written before
the register existed answers 409 rather than publishing an empty register, a full register refuses with 507, and the
route is bounded: four verifications at a time and ten registrations a minute per DID, with 503 and 429 naming the
reason. The registration schema gains `pup`. SPEC §12.60, R-063.

### Added: a creator on record cannot be dropped at renewal

KRS-000 FR-009.4 asks for the creating professional's signature at every 90-day renewal; the paper also calls the
agent self-sovereign, and the build reads that second sentence as the one that decides what an agent can do alone.
So the rule enforced is narrower than the paper's sentence and stronger than ignoring it: a passport that carries
a `creator_attestation` cannot be renewed without a fresh one from the same creator, and `renewPassport` refuses a
renewal with none, one from a different creator, and one whose `iat` is not later than the attestation it
replaces. A self-created agent renews on its own signature and the row says so. SPEC §12.67, R-094.

### Added: the update root the paper writes, beside the Merkle root

KRS-006 §8.2 writes `NewRoot = H(OldRoot ‖ H(I_new) ‖ t_update ‖ Nonce)`. The build had the previous-version hash
chain and a Merkle root over the ordered hashes, and not that formula. `versionRoot` computes it under the domain
tag `seshat:version-root:v1`, `buildVersionRoots` produces the running root and its steps, and
`verifyVersionRoots` recomputes each step from the one before it from the genesis the verifier names - a rewritten
version changes its own root and every root after it, and the verdict names the index. The Merkle root and
`chainAuditPath` remain the inclusion half. SPEC §18.1, R-035.

### Changed: the passport's threshold is the paper's 3-of-5, enforced rather than configured

KRS-006 §4.1 writes `passport_signature: "{threshold-sig-3-of-5}"`, and the build took `k` and `n` from
configuration, which let a passport signed by two parties call itself a threshold. `PAPER_THRESHOLD` now fixes
3-of-5 in the code: a declared counted quorum weaker than three signers is refused with the paper's sentence in
the verdict, a group of more than five shares is refused as a different body, and configuration may only narrow
it - four or five of the five. The enforcement sits where the scheme is known, in the verifier's counted path, because a `--quorum-group` names a
FROST group as readily as a counted one. The FROST scheme keeps the relying party's configured group, because its threshold is a property of the
dealt key and the scheme is this build's addition rather than the paper's. SPEC §20.1, R-010.

### Added: a commitment to the action log's head, so a rewritten log is detectable

R-088 asks that delegated actions be logged on chain. The whole log cannot go on one - a chain charges for every
byte forever and an action log grows with every action - so what is published is a commitment: `issueActionLogAnchor`
signs the log's head, length, DID and ledger, `anchorCommitment` is the 32-byte value a transaction would carry,
and `verifyActionLogAnchor` checks the signature, the head and length against the anchor, and the log's own chain
entry by entry, catching a rewritten entry, a shortened log and an extended log separately. The row stays PARTIAL
on the literal reading, because there is no ledger here that the operator does not run. SPEC §12.66.

### Added: a schema change carries its approvals, and the count is checkable

R-073 asks for a 75% supermajority for changes to the schema and the API. This build cannot decide who the DAO
is, so it makes the count a fact instead: `SchemaChange` carries the attestations that approved it,
`schemaChangeHash` binds each approval to the change's claims and not to the approvals list, `attestSchemaChange`
signs the change hash with the population's DID and size, and `countAttestations` counts them against a
population the verifier names - refusing an attestation that does not verify, is for another change, names
another population, or was signed for another population size, and counting one member once.
`verifySchemaChange` reports the proposer's signature and the share separately. Who the population is, and who
enforces the rule when a schema is published, stay the project's. SPEC §12.65.

### Added: two registries on the wire, and what the federation actually proves

R-059's four phases had only been exercised against two in-process objects, which proves the sequence and not the
federation. `test/federation-transfer.test.ts` boots two registries on their own directories and ports with no
shared store, registers the agent at the source, shows the destination answering 404 before the transfer, and has
the destination verify the source's export against the source's card fetched from the source's own `/card` route -
refusing a card that is not the source's. A replica started against a primary publishes the primary's card byte
for byte and holds no registry key file, so it cannot sign as the primary. Phases two to four remain an
in-process operation, and the row says so. SPEC §12.64.

### Added: the conformance suite a DID method has to pass

R-067's remaining half is registration, which belongs to a standards body. `runDidMethodConformance` is the half
that does not: ten checks a generic resolver can hold a method to, each naming the requirement it comes from, and
this build's `did:seshat` passes nine with deactivation skipped because the method has no deactivation. Three
adapters that get something wrong are run as failures, so the suite is shown refusing as well as passing. SPEC
§12.63.

### Added: what the possession proof actually catches, measured

`p1 = 0.95` in the paper's combination belonged to proof of unique possession, and the mechanism did not exist
here, so the figure was carried. It exists now, and `runPupAdversary` measures it: over 20,000 attempts at seed
7, a reused entropy source is refused every time, a reused device key every time, a fresh source with a fresh
device never, and a half-and-half mix gives 0.75265. The catch rate is a property of what the adversary reuses,
not of the mechanism: at that mix the combination's `epsilon` is 4.9e-4 rather than 1e-6, so the row carries the
measured number and stays partial. SPEC §12.62.

### Changed: the PUP register commits with Poseidon2, because the proof has to recompute it

R-063's register committed each entropy source with `sha3-256`. The circuit that proves a commitment absent has
to recompute the commitment and every node above it, and nargo 1.1.0's standard library exposes
`poseidon2_permutation` and no sha3, no sha256 and no keccak: a commitment no proof can recompute is a
commitment that cannot be proved absent, which left the register a record with no proof attached to it.

The leaf is now `poseidon2(tag, entropy, salt, device_key_hash)`, the node is `poseidon2(left, right, 0, 0)`, and
the tree is over `2^8` slots. `PUP_LEAF_VERSION` is 3. A register written under an earlier leaf is refused when
it is opened, not read as if its leaves were these: the conversion would need the entropy and the device key,
which the register never held, so an old register is rebuilt from the issuers' own records. Both earlier vectors
stay in `test/pup.test.ts` as rejected fixtures.

The fourth lane is the join that R-063 was missing. The device-binding credential now states
`device_key_hash` - `poseidon2("seshat/pup/device-key/v1", canonical JWK, 0, 0)` - and a verifier recomputes it
from the key the credential carries, so a credential that states another hash is refused. The leaf commits to
the same value, and it is a public input of the circuit: a proof about one pair and a credential about another
are refused (`verifyPupStatement`). The registry also records a device-key nullifier, so one device key
registers one DID, exactly as one entropy source does.

### Added: the circuit that proves a leaf absent from that register

`zk/circuits/pup_absence` takes the register's root, size, nullifier and device key hash as public inputs and the
entropy, the salt and both bracketing neighbours with their paths as private ones. It rebuilds the commitment
from the entropy and the device key inside the circuit, binds the public nullifier to the same entropy, checks
both inclusions against the public root, and checks the commitment sorts strictly between its neighbours on the
big-endian bytes. 3257 ACIR opcodes; a proof is 14656 bytes, 0.53-0.58 s to generate warm, 0.11-0.13 s to
verify, and a witness with the root moved, the nullifier replaced or the device key hash moved does not solve. The committed
`Prover.toml` is written from a register the protocol package built, and the root suite rebuilds that register
and compares every field, so the two halves cannot drift apart silently.

### Added: the Sybil adversary, run rather than argued about

R-066 asks the three mechanisms together to give detection at `1 - 10^-6`. The repository computed the paper's
formula and named which mechanism each `p` belongs to; it had never run an adversary against them, so the
independence assumption the theorem rests on was untested.

`runAdversary` simulates attempts with a stated common-cause model: each attempt draws a common cause with
probability `correlation`, and when it decides the attempt all three detectors fire on one draw - the
adversary's duplicate looks the same to each - so only the strictest mechanism can catch it.

What it measured. Independent at `p = 0.5` the simulation reproduces the formula, 0.1266 against 0.125. At the
paper's `0.95 / 0.99 / 0.998`, two million attempts produced no escape, which is consistent with one in a
million and does not measure it. With a common cause deciding half the attempts, 1.08e-3 - a thousand times the
theorem's figure. With the common cause deciding all of them, 1.98e-3, which is `1 - p3`: only the strictest
mechanism left doing any work.

So the target holds in the world the theorem assumes and does not survive a shared cause. The row carries the
measured number rather than the promised one, and R-066 stays partial: the simulation measures no `p`, and the
third mechanism is the PUP circuit.


### Added: the register a unique-possession claim is checked against

KRS-006 §5.3 asks for a proof that a new DID's entropy was never used for a registered one. A proof about
history needs a record to be about, and this repository had none: "never used before" against the prover's own
word is not a claim.

`src/pup.ts` is the registrar's half. A commitment is `sha3-256` of the entropy under a pinned tag, so the
registry never sees the source; the nullifier is a second hash of the same entropy under its own tag, and it is
what the registry records, so it can refuse a duplicate while the public set says nothing about which DIDs share
a source; the register refuses one it already holds, records when each nullifier was added, and and the set is sorted and Merkle-rooted, so absence is shown by the two adjacent leaves that bracket the
position, each with an RFC 9162 inclusion proof against the root the verifier names. `verifyAbsence` checks the
root, the size, both inclusions and the adjacency, and refuses a pair that is not adjacent because a gap is
where a matching commitment could hide.

The statement is "not in this register", never "never used anywhere": an agent registered elsewhere, or before
this register existed, is absent from this root and the proof is true about a set that does not contain it.
§12.60 says so. The ZK half - proving that without revealing which commitment it is - is the circuit, and it
proves this statement against this root. R-063 stays partial until it exists.


### Added: a signed suspension register, and a verifier that can say "suspended"

A status list carries one bit per DID, and this registry sets it for a revocation, a deactivation and a
sanction alike. A verifier holding only the bit learned that the passport was not valid and nothing about why,
which is the worst of both: the agent could not explain what happened to it, and the verifier could not tell a
permanent revocation from a suspension that will be lifted.

`GET /suspensions` now serves `seshat-suspension-register+jws` - the DIDs under a sanction with the reason,
the authority and the instant, signed by the registry that holds the records - and `verifySuspensionRegister`
checks the signature and requires the registry to be one the verifier names. A replica serves the register out
of its checkpoint rather than re-signing it.

A verifier given the register names the suspension and what it rests on, and the status-lists check that
refuses the passport says the same thing. A verifier holding only the bit refuses and says it cannot tell
whether that was a revocation, a deactivation or a suspension. Neither invents a meaning for the bit.


### Added: a suspension the registry imposes, with the lift it records

R-099 asks a passport's transparency surface to suspend an agent that stops disclosing. The registry had two
states, revoked and deactivated, and both were one-way: the only way to express a suspension was to set the
revoked bit, which would have punished an agent permanently for being late with a form.

Records now carry a third state, `sanction`, which is not the state R-032 added - a passport declaring itself
suspended on its way out is the agent's own choice, and a sanction is imposed on an agent that did not choose
it. The status list bit is set while the sanction holds, so the agent stops acting; nothing touches its
layers, its history or its identifier. `POST /suspend` imposes one, `POST /suspend/lift` records who lifted it,
when and on what basis, `GET /suspensions` is the register, and the log carries `sanction-suspension` and
`sanction-lift` as their own entry types.

`POST /mtp` records a filed quarter and validates an attached report against the paper's nine blocks;
`POST /mtp/sweep` suspends the DIDs whose obligation says a suspension is required and lifts only the sanction
it imposed itself.

**Migrating.** A record written before the field existed has no `sanction` and is read as never sanctioned;
the columns are added by the same `ALTER TABLE` migration the other added fields use.


### Added: the monitor as a process, so C7 is refreshed by something that runs

R-093 asks C7 to refresh automatically every five minutes. The rule, the clock and the loop were built and
tested - `isRefreshDue`, `LiveRefreshScheduler`, a refusal when the clock steps backwards - and nothing ran
them. A loop nobody starts is a promise that the layer is fresh.

`src/monitor.ts` is the process, in the shape of the reference oracle's server. It holds the monitor's key,
issues a new C7 credential on each refresh, hands it to a `publish` callback, and answers `GET /health`,
`GET /status` and `POST /tick`. It signs and does not re-issue: the other layers belong to their own issuers
and the update proof belongs to the subject's assertion key, so a monitor that re-signed them would be
forging them. A publish that throws is reported in the tick and the loop carries on.

What remains is the deployment - who runs a monitor, on what host, under what alerting - and R-093 moves to
met on the requirement's own words.


### Added: proving and verification measured under load, and what that number is not

R-047 is a timing bound over the device a claim is meant to be proved on. The repository had one proof at a
time and a Chrome measurement, and no number for what happens when claims overlap. `zk/scripts/measure-load.mjs`
runs a closed loop at a stated concurrency and reports the distribution, the same way `scripts/loadtest.mjs`
does for the registry's routes.

On this box one at a time, proving is 459 ms and verification 42 ms, inside the paper's 800 ms and 100 ms.
Four in flight on one core make them 1,697 ms and 125 ms at the median, 222 ms at the 95th, past the
verification bound, and throughput does not improve because there is one core and the work is CPU bound. The
numbers are in docs/PERFORMANCE.md under a heading that says what they are: a data point, not a pass. R-047
stays partial, because the bound is about phone-class hardware and the Chrome measurement already shows the
generation bound missed there.


### Changed: C2 discloses its base model, or records a justified refusal the verifier can read

KRS-006 §4.1 gives C2 two answers, `disclosed` or `confidential-justified`, and this build had one field:
`base_model: string`. A string can say anything, so `"confidential-justified"` passed as a model name and a
refusal with no reason behind it read exactly like a disclosure of a model nobody had heard of. A MUST that a
verifier cannot tell from a silence is not enforced.

`base_model_disclosure.disclosure` is now either `{ kind: "disclosed", model }` or
`{ kind: "confidential-justified", justification }`, and a justification names a basis from a closed set -
trade secret, safety, contract, law - gives the reason in at least 40 characters, names the party standing
behind it, points at evidence by hash and sets the review date. The verifier reads all six. The reason has to
be the credential's own issuer's: a reason attributed to a party that did not sign it is not that party's
reason. A refusal past its review date still verifies and the check says it is overdue, because the paper
gives no consequence for a review that did not happen.

**Migrating.** The old field is read strictly. A `base_model` holding a refusal word - `confidential`,
`confidential-justified`, `undisclosed`, `withheld`, `disclosed` - now fails, and any other string is read as
a disclosed model, so every passport written before this rule still verifies and still means what it meant. An
issuer that meant to refuse now records the justification instead. A presentation may keep the claim back,
and the verifier reports the `base-model` check `skipped` rather than treating a hidden claim as a refusal.


### Added: MIZAN's belief store, so a migration converts beliefs instead of skipping them

R-062 asks a migration to preserve three things. Two were built - the historical record imported only after its
chain verifies, the score calibrated to the destination's distribution - and the third was reported `skipped`
with the reason that there was no belief store in this repository to convert from. A field filled with a
plausible empty value would have read as "converted, and there was nothing to convert".

`src/beliefs.ts` is that store. A belief is the Gaussian over KRS-002's seven-dimensional type space, seeded
from what is public about an agent and updated by the paper's Kalman step from a likelihood the observer
supplies. The store never manufactures an observation: an update with no likelihood is refused, and a belief
that says it rests on observations while carrying none is refused as a prior wearing an update's clothes.

A contradiction is kept rather than resolved - an observation past three standard deviations of what the
standing belief predicted is stored beside it, and a lookup answers with the conflict named - because KRS-002
has no contradiction rule for beliefs and a store that silently chose the newer one would hide the
disagreement its holder most needs to see. §4.4's decay exponential is applied to the covariance, so an
unrefreshed belief widens back toward its prior.

`convertBeliefs` counts what it placed, names the subjects, and lists every belief it dropped with its reason.
The migration's admission record now carries that count instead of a fixed `converted: false`, and refuses a
bundle whose beliefs do not hash to its digest. R-062 moves to met.


### Added: the Institutional Alignment Layer, which emits an exclusion and stops

KRS-037 describes a layer that watches agents drift, classifies what it sees against a sanction ladder, and
on exclusion tells the network, finalises contracts, distributes the balance, invalidates a MIZAN
certificate and revokes the passport. This repository had the intake of that event and the terminal state it
puts a passport in, and nothing that produced one, so the ladder existed only in the paper.

`src/ial.ts` is the reference layer. It classifies a drift reading against §5.1's boundaries - below 0.3 a
warning, 0.3 to 0.6 a resource restriction, 0.6 to 0.85 a suspension, 0.85 or Type III an exclusion - applies
the ladder's repetition edges and §5.4's circuit breaker, and signs an exclusion event through the same code
path §12.43 verifies, so the emitter and the intake cannot disagree about the line. It emits and does not
act: the four steps §3.4 takes after the decision come back as named obligations with the paper's own call
for each, and nothing here performs them.

The ladder reaches exclusion two ways, and the event now says which one it is on. A violation past the
boundary needs nothing else. Repetition - a suspension repeated, or one the agent did not comply with - names
the prior suspensions it rests on, each by the hash of its own signed record, and the verifier resolves them
rather than believing a count: a record it cannot find, one that is not a suspension, one that suspends
another agent, a record that does not hash to the name given, and a rule the named records do not support are
each a refusal. The two routes are exclusive in one event.

One limit is in the spec rather than in a comment: §2.2's behavioural distance is never defined, so the layer
takes drift readings and computes the network index with the paper's own mean instead of inventing a metric.
R-089 moves to met on the requirement's own words - the passport is revoked on an Exclusion Event from the
layer - and the spec says what each route rests on.


### Changed: a credential the agent signed for a guild's, a guard's or a registry's layer is refused

The papers assign each layer to a party: C2 to a guild or a platform, C3 to a guard, C4 to a registry,
C5 to an authorised entity, C6 to a science guild, C7 to a network monitor. The verifier accepted a
credential the agent signed for any of them, labelled the layer `self-asserted` and reported the
passport valid - which meant an agent could hold the guild's role, the guard's and the registry's at
once by signing all three itself, and the only thing standing in the way was a policy the relying party
had to think to write.

`verifyPassport` now refuses such a layer and names it: the `issuer-role` check fails with the layer,
the role the papers give it and the rule (R-034). C1 is the agent's own layer and is untouched, and a
layer's trust label is still `self-asserted`, because the refusal is about validity, not about what the
claim is.

**Migrating.** A verifier that means to accept a self-issued layer names it:
`allowSelfIssuedLayers: ["C4_economic_reputation"]` in the options, or `--allow-self-issued
C4_economic_reputation` on `seshat verify` and on `seshat present --presentation`. Naming one layer
opens that layer and no other, and the check records that the verifier accepted it. A deployment with
no registry yet - the work record path, where a verified client attestation is what lifts C4 - names
C4 and keeps working; that is the intended shape, and it puts the absence of a registry in the verdict
where a reader can see it. An unreadable layer name in the flag is refused rather than ignored, so a
typo cannot read as an escape that was granted.

### Added: the reference reputation oracle, and a migration that runs in four signed phases

R-053 asks for an oracle that recomputes the platform distribution every 24 hours, R-050 has L3 hold
quarterly snapshots signed by it, and R-058 has calibration consume it. §12.18 built the reader of
those parameters and nothing published them, so the porting path could only be run against numbers
somebody typed. `src/oracle.ts` and `src/oracle-store.ts` are the writer: a service that verifies the
signed records it is given, computes Θ_P from them by a stated rule, signs one snapshot per boundary,
and has the network publish the parameters object a porter reads at each quarter.

The snapshot is checkable by a stranger, which is the point: it carries the population, each subject's
score and the ids of the records behind it, and a digest over the record set. A reader holding the
snapshot, the oracle's card and the records recomputes every score and the distribution and gets the
same digits, or the snapshot fails - the same rule §12.9 applies to every number a verifier cannot
recompute. An oracle with no records, or records that count for nothing, publishes nothing and says
why, because a distribution of zeros is a statement about the platform it cannot make.

`src/migration.ts` builds R-059's four phases as four signed objects - a registry-signed export, an
agent's intent with its L3 receipt, an oracle-signed calibration, and the destination's admission -
and a gate that runs them in order. R-061 is enforced there rather than stated: the destination
verifies the passport with its own cards before it admits anything. R-062's history is imported only
after its chain verifies, the score is calibrated, and MIZAN's beliefs are reported `skipped` because
there is no store in this repository to convert from.

Nothing here invents data or claims a market. The seeded demo takes the same code path a live feed
would - every object is verified on the way in - and the spec records that a distribution over a
seeded population proves the mechanism, not that two platforms exist. `npm run demo:oracle`
runs it end to end.

### Changed: a stale live layer fails by default, because it is not live

The five-minute C7 rule was opt-in, so a passport carrying a day-old "live" layer verified as valid
because nothing looked. The check is a timestamp comparison with no network call, so it now runs by
default and the offline path is untouched by it. A verifier that deliberately reads an archived
passport switches it off (`requireFreshLive: false`, or `--allow-stale-live` on the command line) and
the verdict reports `live-freshness` as `skipped` with the reason, so the absence of the check is
visible rather than implied.

Two expectations moved with the rule, both stated in the diff: the freshness test now asserts the
default refusal and the opt-out, and the key-rotation test reads its renewed passport a day later with
freshness switched off deliberately, because it is about the rotation and not about the live layer.
The Python implementation gained the same default, and now skips the check when a passport carries no
C7 instead of failing it - which the TypeScript side already did, and which the FROST vectors exposed
the moment the default changed.

### Fixed: the documents stopped describing a protocol this one is not

A review of the papers against the build found the written word stale in four places, each of which
told a reader something the code contradicts:

- **SPEC §1** listed payment and field-level selective disclosure as out of scope, while §12.6-§12.8
  and §19 define them. The list now says what is in scope and what still is not: selective disclosure
  is per layer, not per field; payment is a record a verifier can check, never a mechanism; reputation
  is recomputable, never calibrated across networks.
- **SPEC §10's table** said a threshold signature needs a FROST library this implementation does not
  carry, while §20.5 and `src/frost.ts` implement FROST over `@noble/curves`. The row now describes
  both schemes and what each one proves.
- **The SPEC header** said version 0.4 in a v1.0 document, and described the wire versions as 0.3 and
  0.4. It now states the release version, the two wire versions (`1.0` and `1.1`) and the schema
  namespace, and says why they are three different things.
- **README** said 686 tests, 31 vector files and two FROST skips, and printed a runner summary from
  before the vectors changed. It now says 768 tests, 34 vector files, and one signer-side skip with
  the reason and the test that proves the property instead.
- The `--accept-voucher` flag was still listed as work to add; it shipped in #262.

### Fixed: a passport that declares itself revoked or suspended was verifying like an active one

`passport_meta.revocation_status` is written as `active` by every issuer and validated as one of three
values, and nothing read it. A passport that declared itself `revoked` or `suspended` verified exactly
like an active one, which is a wrong answer rather than a missing feature: the file said it was out of
service and the verifier agreed with everything else.

It is now read, in one direction only. A passport that declares itself `revoked` or `suspended` is
**refused** with the new check `passport-status` - an agent that says it is out of service is taken at
its word, and refusing costs no network call, so the offline path is untouched. A passport that
declares itself `active` gains nothing from saying so: that is its own claim, the status lists are what
decide revocation, and the check says so in its detail rather than implying otherwise. Reading it the
other way would be trusting the subject about its own standing.

`conformance/vectors/passport-status-revoked.json` and `passport-status-suspended.json` pin both
refusals in both implementations, and `passport-v1.0.json` now lists `passport-status` among the checks
a complete passport produces, so a verifier that stops reading the field fails the vector.

### Added: a reputation score a verifier can recompute, and refuse when it cannot

C4 carries what parties said about an agent, and a single number is easier to read than a record. The
papers' number is a MIZAN score an oracle recomputes against a distribution only it holds, so a
verifier can read it and cannot check it. `reputationScore` computes the other kind, from signed objects
a passport already carries: client-attested completions, verifier verdicts and vouches, weighted by the
trust this verifier assigns each issuer, decayed by age, with the formula published as
`seshat-reputation-v1` (SPEC §12.9).

The rules that make it un-buyable are enforced rather than documented: a subject's own word counts
zero, a circular pair counts zero on both sides (the same rule the work record applies), the same
object counts once, a self-asserted issuer is worth nothing, and a fact dated after the moment the
score is read is refused. Every input that counts for nothing is reported with its reason, so a reader
can check the number line by line instead of trusting it.

All of it is exact integer arithmetic on decimal strings: no float touches the score, so two verifiers
on two machines get the same digits. A MIZAN or oracle score, when presented, is one signed attestation
among the inputs and never the number itself.

### Added: `seshat verify --accept-voucher`, so an operator can use the voucher rule from the command line

`acceptedVoucherSources` was a library option, which meant the operator who needed it had to write
code. `--accept-voucher <voucherDid>=<registryDid>@<url>`, repeatable as a comma-separated list, names
a voucher's own registry: the verifier reads the card there, verifies it, and counts the vouch. A
source that cannot be read fails the passport closed with the voucher, the registry and the URL named.

A malformed entry is refused before anything is read, on the offline path too, so an operator who
mistyped a source is told about the typo rather than told the vouch was simply not counted.

### Added: an operator can name a voucher's own registry, and a vouch from outside the federation counts

A guild's or a client's vouch was signed and checkable in principle and never counted, because the only
card available for it came from whichever registry served the vouch, and a verifier that trusted that
card would be trusting the registry that served the vouch (SECURITY-REVIEW-2 N1). So an issuer's
standing rested entirely on its home registry.

`acceptedVoucherSources` lets the operator name where a voucher's card may be read: the voucher DID to
its registry's DID and URL. The verifier fetches the card there and verifies it like every other card,
and a source that cannot be reached **fails closed** with the voucher, the registry and the URL named,
so "not counted" and "could not check" are different answers. With nothing configured the code path
does not run at all: no request, no state, and the answer is the one it was before, which a test proves
by comparing the two answers whole rather than by a comment.

### Changed: no silent skips in the conformance suite, and the studio's documentation stops calling its rail simulated

`quorum-frost-shortfall` is a verification vector now, checked from the bytes: a signature aggregated
from two shares verifies under the group key of a group dealt 3-of-3, so a verifier cannot see a
shortfall and a FROST verdict names its scheme without claiming a count. Both implementations verify it
with plain Ed25519 against the key in the vector, with no signing session re-run and no FROST library
added, so the Python skip is gone.

`quorum-frost-duplicate-share` is marked `signerOnly` in its own file, with the name of the test that
proves it. It cannot be a verification vector: reusing a nonce pair produces a valid signature that
leaks the signing share, so a verifier sees a good signature and has nothing to refuse. Both runners
skip it by that marker and print the reason, and the map of "kinds this implementation lacks" is gone
from the Python runner.

`docs/STUDIO.md` said the studio's payment rail was simulated, which stopped being true when the studio
started paying on a real one. It now says the step holds no key, reads the chain before it records a
payment, and refuses with what to set when no wallet is configured; the two-owners demo is the page
whose rail is illustrative, and its page says so in one sentence.

### Added: a DID publishes its payment address, and an account's wallet that no agent can spend from

A DID document may now carry a service entry of type `SeshatPaymentAddress` naming a rail and an
address, covered by the document proof like every other member. The rail check reads it for one
purpose: to report it. `rail-binding` says what each party's document publishes and fails when that
disagrees with the verifier's configuration, naming both addresses and saying which one counted. It
never satisfies `rail-settlement`: a published address is the DID's claim about itself, and a passport
vouching for itself is the hole this protocol exists to close. One test is built to catch exactly that
- a document claims the address the transfer went to, the configuration holds another, and the
settlement fails.

`AccountRecord` (platform state, SPEC §12.8) holds one wallet per account: the address every agent
under it is paid at, the rail, the unit, the agents, and the funded sub-wallets an agent may spend
from with their own caps. Two rules are enforced rather than documented: an account without an address
is refused, and an agent never spends from the account wallet - a sub-wallet whose address is the
account address is refused when the record is read, and the function that answers "where may this
agent spend from" never returns the account address. The platform stores the address, never the key,
because whoever holds the key is the spender.

### Changed: the studio's payment step pays on a real rail, from the person's own wallet

The studio paid on a rail called `simulated`: a label on a signed statement, with the page saying no
money moved. It now takes a real payment, and the page never holds a key. The step says what to pay
(amount, the worker's address, the rail token), the person pays from their own wallet, and the page
takes the transaction hash back and reads the chain itself with `verifyPaymentReceiptWithRail`.

With no wallet configured the step refuses and says what to set: an address and a per-payment cap are
both required before anything moves, and a job above the cap is refused with the cap named. A hash
that is not a transaction is refused with what one looks like. A transfer to anybody else records
nothing, and the refusal carries the check that failed.

A USDC price carries no tax line, because a tax in USDC invites the reader to think something here
converted a fiat amount into a token amount; the page says that in one sentence and points at the
two-owners demo for the VAT mechanics. A fiat price still carries VAT 14%.

The page shows the rail checks the verdict came from, so a reader sees what was compared rather than
a summary of it. A payment the rail settled reads "settled by the rail" on one signature, and the
payee's co-signature is described as agreement rather than as the fact of the payment.

### Added: `seshat work payment --rails`, so the command line can read the chain

The rail check was in the library and unreachable from the command line, which meant the only way to
verify a settlement against a chain was to write code. `seshat work payment --rails <config.json>`
takes a rail configuration - keyed by rail token, with `rpc`, `asset`, `currency`, `decimals`,
`addresses` and `minFinality` - reads the transfer, and prints what it compared: the transaction, the
amount in base units, the two addresses, and the depth against the configured bar.

A malformed configuration is an error with the offending member named, never a silent skip: a verifier
that misspelled `addresses` would otherwise be told "not checked" about a rail it meant to check. The
reference line now says which of the three happened - read from the chain, no rail configured, or no
transfer matched - instead of always saying the protocol cannot look it up.

### Added: a verifier can read an x402 transfer from the chain, and says what it compared

`external_ref` was a handle a reader took to the rail out of band. A verifier configured with the rail
can now read it: `verifyRailTransfer` fetches the transaction the receipt names, finds the configured
token's `Transfer` event, and compares sender, recipient and amount against the receipt and against
the addresses the verifier's own configuration binds to the payer and payee DIDs. Two checks,
`rail-settlement` and `rail-finality`, the second reporting the depth and failing below the
configured `minFinality`.

The amount is compared in integer base units, exactly, on both sides: a decimal amount becomes base
units by exact scaling and one with more decimal places than the token can move is refused rather
than rounded. A mismatch names both addresses and says which one came from configuration, because
nothing on chain names a DID: the binding is the verifier's own claim, the same shape as the card
rule and no stronger, so a chain read does not raise trust above `role-attested`.

A matching transfer settles the record. The payment rule already says a payment's state is a shared
fact when both parties signed or when a rail this verifier was configured with spoke, and a chain
read is that rail speaking: the verifier asked it and got an answer it could check. So a receipt one
party signed reads `settledBy: "rail"` once this verifier's own chain read passes, with the check
beside it, and trust capped at `role-attested`. A configured rail whose check failed, was skipped, or
was never run settles nothing and leaves the record `claimed`. No new `settledBy` value: the existing
one already covers this case, and a second name for one fact is wire surface bought for nothing.

A rail the verifier was not configured for is skipped, not failed. A rail it configured and could not
match - wrong recipient, wrong amount, wrong sender, a failed transaction, a depth below the bar, an
endpoint on another chain - makes the verdict invalid. `verifyPaymentReceipt` stays offline and pure;
`verifyPaymentReceiptWithRail` runs both and folds the checks into one verdict. No wire field changed:
the rail token names the rail and `external_ref` is the settlement transaction. SPEC §12.7.

### Added: a currency is a unit name, not only a fiat code

Money here is a decimal amount and a name, and the name was a three-letter fiat code and nothing
else - which said every amount is a national currency. A rail that settles a token does not price in
one, so an agreement can be priced in `USDC` and `USDC` is the unit both sides write. The name is now
a unit name: three to twelve characters, upper case, starting with a letter, so `EUR` and `USDC` are
both names and `usdc` is refused rather than folded, because a fold would make two different strings
the same money in some places and not others. One rule, in one place, used by the work agreement's
`price.currency`, the payment statement's `currency`, a capability's amount limit and a policy's
capability requirement - the four places that had their own copy of the regex.

Nothing converts between names. A USDC amount and a fiat amount are not convertible by anything in
this protocol, so a receipt in one unit against an agreement priced in the other fails `currency`
and is not counted; the check names both units rather than reporting a mismatch. `conformance/
vectors/currency-name.json` pins the accepted and refused names for both implementations, and the
Python one gained the same rule rather than staying a three-letter check of its own.

### Fixed: the Python verifier answers a FROST envelope through its own verifier

The Python implementation had no quorum groups and sent every threshold envelope down the counted
path, so a FROST passport came back `skipped` there while the TypeScript verifier reported `frost`.
Its green conformance job therefore said nothing about agreement on a threshold envelope. It now
takes `quorum_groups`, verifies the FROST scheme through the same `verify_passport` a relying party
calls, and refuses a threshold signature under a scheme it does not know. The FROST vectors are
checked through `verify_passport` in both implementations and against the same expected verdict, not
through the threshold helper alone.

### Fixed: the scheme member cannot downgrade a threshold signature, and the CLI can name a group key

`scheme` sits in the envelope outside anything signed, so flipping it turned a FROST signature into
"no shares, quorum not met" instead of a threshold signature nobody verified. An envelope shaped like
a threshold signature under a scheme this build does not know is now a failure.

And the CLI could not accept a FROST envelope at all: the group key is configuration and `seshat
verify` had no way to state one, so the command line reported "0 of 2 required signature(s)" about a
signature it had never checked. `--quorum-group <key>=<k>-of-<n>[@<retired-at>]` states it,
repeatable or comma-separated, and a malformed value is refused by name.

### Fixed: a FROST nonce pair signs once, and a second signature from it is refused

Reusing a nonce pair across two statements leaks the signing share - the arithmetic is elementary,
the attacker needs only the two signatures, and both verify on their own, so nothing a reader checks
can see it. `signQuorumShare` now refuses a second signature from a pair it has already used, keyed
by the nonce object itself, and SPEC 20.5 says plainly that a signer keeping nonces across restarts
has to keep its own record: the protocol cannot enforce this from outside the signer.

### Fixed: waiting for the registry write lock sleeps instead of spinning

`withRegistryDirectoryLock` retried `openSync` with nothing between attempts, so a writer waiting on
a busy directory burned a whole core for up to five seconds - measured at 4 992 ms of CPU in one
five-second wait. Under the suite's file-level parallelism that is CPU taken from every other file,
and it is the shape of the two 120 s file timeouts seen in one session in unrelated files. The wait
now sleeps between attempts, with backoff, and the same wait costs 38 ms of CPU. The five-second
deadline, the stale-lock takeover and the refusal are unchanged.

### Fixed: on the threshold scheme, the declared signer list is informational and says so

`passport_meta.threshold.signers` is the counted path's list. On the FROST path a signature names
nobody, so the participants are the group whose key verified and nothing else - and validating that
list there would make a field that decides nothing look like evidence. It is now stated as
informational in SPEC 20.2 and 20.5, the FROST path does not validate it, and a test pins the
consequence: a FROST envelope declaring names that are not DIDs, one of them twice, and the subject
among them verifies to exactly the same verdict as the valid one, with no signers counted. `k` and `n`
in the same member are still compared with the configured group key, which is where a FROST threshold
is decided.

This corrects part of the previous change: that PR held the FROST path to the counted path's
signer-list rules, which went further than the finding justified.

### Fixed: a FROST envelope is held to the same structural checks as a counted one

The threshold's structural checks - `k` at least 1, `n` at least `k`, a signer list as long as `n`
with no repeats, and the subject never a signer - sat after the point where the FROST path returned,
so a FROST envelope skipped all of them. They now run before the scheme is chosen, and both paths are
held to the same shape. A FROST envelope names nobody, so an empty signer list is not a disagreement
there: the group's size is configuration, and a declared threshold that disagrees with the configured
group key is still a failure.

### Fixed: the payment trust line names who signed, and signatures have a total order

The trust line said "the other party has not confirmed it" even when both parties had signed - wrong
in the one place a reader is deciding whether to trust a file. It now takes the signers: one party
gives the old line, both give "both parties to the agreement say so; two parties agreeing is not
evidence that the transfer happened, and no rail has spoken".

The signature order was a comparator that named the client and returned 0 for everything else, so
the worker and any rail stayed in whatever order they arrived in and two receipts with the same
signers were not the same bytes. `orderPaymentSignatures` orders client, then worker, then rails by
DID, and the signing path uses it.

### Fixed: a reversal is bounded by the payment it reverses, and the record states only what is shared

Two faults in one shape. A reversal's amount was unbounded, so a 9999 reversal against a 1368
payment read `reversed`, and the same payment presented as its reversal alone read `unpaid` with a
negative net. And the payment record asserted `paid` or `reversed` on one signature, which a
signature cannot honestly carry.

A reversal larger than the payment it names now fails the check `reversal-amount` at any signature
count and is not counted by the record. A record handed only a reversal counts the payment the
reversal carries, so it reads `reversed` with a net of zero rather than `unpaid`. And the record's
state is asserted only when the state is a shared fact - both parties signed, or a rail the verifier
was configured with - reported as `settledBy`. Where only one side has signed the record says
`claimed` and puts the arithmetic under `claim`, naming who made it; `state` never says paid or
reversed on one signature. A receipt's own state is still its signer's claim.

### Fixed: a gossip sweep has an outbound fetch budget

Checking a proof costs up to four requests, and a peer may send a page of proofs, so one peer's page
could spend a whole sweep and leave every peer after it unread. One budget is created per sweep and
spent by everything that reaches out in it - registry head reads, peer page pulls, card reads and
claim checks - defaulting to 128 fetches, configurable with `maxFetchesPerSweep`. A peer that runs
into an exhausted budget is told so in a notice and waits for the next sweep; the sweep finishes
rather than failing, and the peers after it are still read.

### Fixed: a proof's claim URL is fetched only from a configured origin

A proof names the URL its claims live at, and verification fetched it, requiring only that it be
http(s). A peer's proof could therefore make a verifier request any address on any network, and
redirects were followed on top of that. A claim is now fetched only when its origin is the one the
verifier holds for that registry DID - the endpoints a monitor watches, the anchors and walked chain
of a federated verifier - and never for a registry it knows by DID alone. Redirects are off. A
verifier that lists a registry as trusted without naming its URL now reports the proof as unchecked
rather than fetching it.

### Fixed: a gossip feed page has a byte budget

A count limit is not a size limit. Fifty heads can exceed a megabyte, and proofs were served on top
of that with no budget, so a peer could hand out a page larger than any puller accepts: the pull
failed, the failure surfaced as an "error" notice, and that peer's feed stopped for every sweep
afterwards while looking idle from both ends.

A page now serialises to at most `MAX_FEED_BYTES` (512 KiB), proofs take at most
`MAX_FEED_PROOF_BYTES` (a quarter of it, served first so a report burst cannot crowd them out), and
the puller reads `PULLER_PAGE_MAX_BYTES` - the page maximum plus envelope slack - from the same
constant, so the two cannot drift apart. A store holds no more proof bytes than that share and
refuses a proof past it with the existing quota notice, so everything it holds is served in one page
and proofs still need no cursor. A report that does not fit moves to the next page with the cursor;
`MIN_FEED_BYTES` keeps a page large enough that one report always fits.

### Fixed: the verdict window is bounded on both sides

A window with only an upper bound is a one-way door: a clock that steps backwards puts the reader's
`now` before `checked_at`, `valid_until` is still satisfied, and a verdict reached last week answers
the question again. `verdict_window` now carries `clock_skew_seconds` (30 by default) and
`not_before`, and a verdict is usable only between them. A verdict that states no `not_before` still
gets the lower bound, computed from its own `checked_at`, so an artifact written before the field
existed is not exempt. The refusal names which bound failed: a reader whose clock trails the verdict
hears that, not that the verdict expired.

### Decided: BBS+ is not adopted yet, and the boundary is written down

Selective disclosure stays SD-JWT, with the issuer visible. No implementation available here is both
current with the CFRG BBS draft and vetted: the maintained JavaScript library implements draft-06
(eight revisions behind) with an unaudited protocol layer, and the one that tracks the current draft
calls itself a non-production reference with minimal testing. A credential format version is a
permanent wire commitment, so pinning one to a superseded draft is worse than not having it.

`docs/adr/0008-bbs-not-adopted-yet.md` records the survey, the three things that would change the
decision, and a table of what unlinkability would and would not cover - including that it hides the
issuer from the verifier but not the holder from the issuer, and that a reused presentation header or
a disclosed DID makes two proofs linkable however good the scheme is. SPEC §13.2 says the same in one
paragraph.

### Added: a threshold quorum, FROST over Ed25519, beside the counted one

`passport_signature` now has two schemes, and the envelope says which. The counted path is unchanged
in shape and in meaning: k named signers, k verifications, and a verdict that lists them. The new
one is RFC 9591 FROST with the Ed25519 ciphersuite, from `@noble/curves` (audited at 2.3.0 by Trail
of Bits with FROST in scope): one 64-byte signature that any RFC 8032 verifier already accepts, and
no shares on the wire.

It does not replace the counted path. Attribution is load-bearing here, so anything that needs names
stays counted; the threshold exists for a group that speaks as one. A FROST envelope proves that the
group key signed and nothing about how many shares stood behind it, which is why the verdict carries
`quorum_scheme: counted | frost` and the report prints the same word. That limitation is pinned by a
test rather than only written down.

The group key is verifier configuration, never the passport: a passport that declared its own group
key would attest only itself. `docs/adr/0007-frost-threshold-quorum.md` has the library, its audits,
the assumptions and the honest-claims table; SPEC §20.5 has the wire.

Five vectors pin it: a valid envelope, one under a retired group key, one over another passport's
statement (all wire-level), plus a duplicate participant refused at assembly and a two-share
signature verifying under a 3-of-3 group key (protocol-level). Vectors now carry a `level` field so a
reader knows whether a failure means their verifier disagrees or their signing session does. The
Python implementation names the five in a self-retiring `NOT_IMPLEMENTED` map and prints them as
`SKIP`, so its CI stays green while saying out loud what it does not cover.

### Added: a second implementation, in Python, that CI checks against the vectors

`implementations/python/` implements the wire from the specification and the conformance vectors
alone, written by an author who did not read `src/`. It covers the profiles the vectors exercise:
canonical JSON and the hashes, layer and card signatures, complete and selective passports, card
provenance, the counted quorum envelope, SD-JWT issuance and presentation, status lists, the trust
list, registration possession, both tier commitments, DID documents (the post-rotation document and
the optional `service` entries), the work 0.2 price tax, the C2 capability limits and the payment
receipt id. Every vector in the tree passes in strict mode, 26 of 26.

`python-reference` in CI installs it and runs it against `conformance/vectors` on every push, on
Python 3.10 and 3.12. A vector its runner does not recognise is an error rather than a skip, so
adding a vector without teaching the implementation what it asserts turns the build red. The same
job diffs the schemas the package ships against `docs/schemas`, so the two implementations cannot
end up validating against different documents.

The four checks written after the implementation's first run (price tax, capability limits, receipt
id, service entries) were written from SPEC §5.1, §6, §12.6 and `DID-METHOD-SESHAT.md` §3
requirement 8, not from the TypeScript.

### Fixed: a stray fragment at the end of the CI file

The compose job's `run:` line carried four orphaned shell lines from #208 as extra arguments to a
script that takes none. The job still proved what it claimed, because the script ignores its
arguments, but the lines said nothing and misread as a second, broken command.

### Changed: the four frozen decisions, written where a reader looks

- **Strong is role-attested only** (SPEC §7.1): peer-attested and self-asserted never read `strong`
  anywhere, and a passport whose strong layers are peer-attested stays `weak` even when their issuers
  are on the accepted list.
- **Federated vouchers default to deny** (SPEC §14.5): nothing is attested without a list the
  verifier supplied, and the set of registries reached while walking a chain is never the judge of
  itself. Reaching a registry is a fact about routing, not a grant of authority.
- **No recovery for a lost key, except the one declared at issuance** (SPEC §3.2): the recovery key
  added in this release is the only route back, and nothing hands a DID to someone who holds none of
  its keys.
- **The home registry wins a conflicting statement** (SPEC §16.1): the non-home registry refuses the
  registration at the door, a record that exists anyway is marked `contested` with the log entry as
  the evidence, and an online verdict reports `subject_contested`. What it does not do is say which
  registry is honest.

`test/four-decisions.test.ts` pins the first two, which are the ones a later change could quietly
loosen.

### Added: an optional recovery key, and it can only do one thing

An agent whose assertion key was lost could rotate nothing, and there was no route back. A DID may now
declare a **recovery key** at issuance: Ed25519, in `cryptographic_keys.recovery_key` and in
`key_archive`, signed into C1 like every other key, and unable to be added later by anyone else.

It signs one thing, a rotation of the assertion key, recorded with `signed_by` naming the recovery
key and `reason: "recovery"`. It signs no passport update, layer credential, agreement, completion
attestation, payment receipt or DID document, and the tests prove each refusal. It can be revoked on
its own by a C1 renewal that sets `revoked_at`, and a revoked key authorises nothing.

Every use is recorded: a registry that registers a passport whose latest rotation was authorised by a
recovery key writes the key id and rotation time into that registration's log entry, so a recovery is
never silent. `seshat keygen --recovery` declares one. Agents that declare none are unchanged, and
their key files and passports are byte-for-byte what they were.

### Added: optional service entries in the DID document, checked

A `did:seshat` document could already be built with `service` entries and no verifier looked at
them. They are now validated: each `id` must be a fragment of this DID, unique in the document and
not colliding with a key id; `type` a non-empty string or list; `serviceEndpoint` a non-empty
string, an object or a list of strings. The builder refuses a malformed entry instead of signing it,
and the verifier reports a `service` check row when the member is present. The entries stay covered
by the document proof, so an endpoint cannot be changed after the subject signed, and a document
without them is complete: nothing in the method depends on a consumer reading them.

`conformance/vectors/did-document-service.json` is a signed document with two entries, a tampered
copy and one that reuses a fragment, and the runner checks all three.

### Added: monitors exchange equivocation proofs, not only head reports

A monitor could prove that a DID had two homes and had no way to move that proof to the verifiers
that needed it. A gossip message now carries a `SeshatEquivocationProof` with its subject, observer,
observation time and the observer's signature. A receiver authenticates the peer, then re-verifies
the proof against its **own** anchors and its **own** registry cards: a proof that verifies for the
sender and not for the receiver is not evidence for the receiver, and no receiver adopts the
sender's trust.

A proof may be relayed where a head report may not, and the asymmetry is the design: a proof carries
its evidence, so every receiver re-checks it and the carrier is never part of what a verifier trusts,
while a relayed observation would make the carrier part of it. Monitors serve verified proofs to
configured peers by default, and `"shareProofs": false` in the gossip config turns that off while
still verifying and holding what arrives. `seshat gossip status` lists held proofs and whether they
are being served; `seshat gossip publish --publish-proof` sends one deliberately.

What it still cannot catch is written down in `docs/MONITOR-GOSSIP-DESIGN.md` and SPEC §16.6: a
monitor hears only from its configured peers, nothing is pushed to verifiers, a single-view
equivocation stays invisible, and a record written before possession statements were kept stays
unprovable.

### Added: every verdict states how long it may be used

A verdict answered what a passport was at one moment and said nothing about how long that answer
stayed true, so a verdict stored today read exactly like one reached a minute ago. Every verdict now
carries `verdict_window {checked_at, max_age_seconds, valid_until, basis}`. The default window is 60
seconds, the registry's own status-list refresh default; a caller can state its own with
`maxVerdictAgeSeconds` and the verdict records which of the two it got.

An expired verdict is unusable rather than merely stale: `assertVerdictUsable` throws past
`valid_until`, and the policy evaluator rejects such a verdict under the rule `verdict_window` before
it reads any other rule. A verdict that states no window is rejected the same way, because an answer
of unknown age is not an answer. `seshat verify` prints the instant it may be used until.

### Added: capabilities with limits the passport states

A qualification says an agent passed an assessment; it does not answer "may this agent refund 5000",
which is what a relying party asks before it lets an agent near money. C2 now carries an optional
`capabilities` list: named actions in this protocol's own vocabulary (`payments.refund`), each with
the limits its issuer attached (an amount in one currency, or a count). The answer is read from the
passport, and a request carries only what it wants to do, so no caller can raise a limit by asking.

No stated limit is a refusal, not permission: a capability with no amount limit cannot answer an
amount question, and the refusal says which limit was missing. A limit in one currency says nothing
about another. The trust of the list is the trust of the C2 layer that stated it, so a capability in
a self-issued C2 is the agent's own declaration. `seshat capability --passport <p> --capability
payments.refund --amount 5000 --currency EUR` answers it on the command line, and a policy can require
one with `requireCapability`. The answer only counts when the passport verified: a capability list
inside a passport that did not verify is a claim by nobody, so the command says so and exits non-zero
rather than reporting "allowed" to a script reading its exit code.

### Added: a payment receipt, and a price that says what it includes (work 0.2)

The work loop recorded a price and nothing recorded that money moved, so a completion attestation
about a paid job and one about an unpaid job read the same. `SeshatPaymentReceipt` is a signed
statement about a transfer that happened on somebody else's rail: `agreement_id`, `amount`,
`currency`, `rail`, `external_ref`, `paid_at`, and a `state` that a reversal turns to `reversed`.
The receipt carries the agreement, so one file verifies offline, and its id derives from the
statement, so two parties co-signing a payment arrive at one id (`conformance/vectors/payment-receipt.json`).

What a verifier can say is stated rather than implied: one party's signature is `peer-attested`
and is that party's word; a rail whose card the verifier holds from its own configuration is
`role-attested`, and even that proves only that the rail says a transfer exists. `external_ref` is
never checked, and a payment nobody reversed on paper is not a payment that was not reversed.

`price.tax` adds `inclusive`, `exclusive` or `none` with a rate, because an amount and a currency
never said whether the number was gross or net. The arithmetic is exact on the decimal strings and
rounds once, half-up (`conformance/vectors/work-price-tax.json`). Work objects are now version
`0.2`; a 0.1 agreement still verifies unchanged, and a 0.1 agreement carrying the 0.2 tax member
is refused instead of guessed at.

## 1.0.0

### Added: a complete quorum envelope vector

SPEC §20 defined the statement every share signs and what the verifier counts, and left the envelope
itself to be inferred. `conformance/vectors/quorum-envelope.json` is a complete passport with a
3-of-3 quorum, the three signer cards beside it, the statement bytes and the counted set, and the
runner checks the statement, every share's payload and the counted set against it. §20.1 now states
the member names, the base64url form and that `valid_until` is signed as written.

### Added: the chain reports a revision instead of collapsing it

`passport_hash` covers the layer payloads, so a renewal that reissues the same claims under new
credential bytes hashes the same as the version before it. The chain collapsed the two and said
"counted once", which hid the only event that happened. It now reports the hash under `revisions` as
well, `seshat chain verify` prints a `REVISED` line, and SPEC §18.1 says what a payload version and a
credential-envelope revision are and why an update proof with `prev == next` authorises the second.

### Fixed: a status list's serial memory kept the number and forgot the list

A verifier remembered the highest serial it had read from an issuer and nothing else, so a different
list carrying a serial it had already seen was accepted: an edited or forked list wearing the serial
of the one it replaced. The digest of the signed payload is now kept beside the serial, per issuer, in
the same shape the trust list's memory already used, and a list at a known serial with different
content is refused. Reading the same list twice is still not a conflict.

### Fixed: the status list verifier was looser than the schema it publishes

The published schema requires a non-empty `jti`, integer `iat` and `nbf`, a positive `serial`, a
`credentialSubject.type` of `BitstringStatusList`, and a verification-key signature. The verifier
treated several of those as optional: it accepted a list with no `jti`, an `iat` that was not whole
seconds, `serial: 0`, any subject type, and a signature from an assertion key. It also read an entry
whose `id` named a different index, and an index written with a leading zero. Each is now refused.
`issueStatusListCredential` no longer omits the serial when the caller names none: it carries 1, so a
first list is one its own verifier accepts.

### Fixed: a presenter-supplied card could decide whether a credential was revoked

When a layer's status entry named a list published by a party other than the credential's issuer,
the verifier authenticated that list with whichever card it had for the publisher — including the
one the passport shipped. `did:seshat` is not a key commitment, so a presenter could ship a
publisher card it controlled and clear its own credential's bit. The publisher's card must now come
from a source the verifier chose. The issuer's own binding is unchanged: when the publisher is the
issuer, the layer signature's rules apply as before.

### Fixed: an update proof's window was unbounded at both ends

A proof was judged at its `iat` and refused once `exp` had passed, and nothing else: `exp` could be
any distance from `iat`, `iat` could be in the future, the `kid`'s DID was dropped so only its
fragment was used, and the key archive enforced retirement but not activation, so a key could vouch
for an instant before it existed. A verifier now bounds the window (366 days), refuses a future
`iat`, refuses an `exp` that is not after it, requires the key id's DID to be the passport subject,
and requires the signing key to have been active at `iat`. This does not rule out a proof backdated
to an instant the key was legitimately active; SPEC §8 says so plainly, and §18.1 is what orders
versions.

### Fixed: a third-party layer accepted a status list from a stranger

A layer signed by one party could declare a status entry naming a list that another, unrelated
party served, and the verifier read that list's bit: whoever controlled the URL could revoke, or
un-revoke, a credential they had never issued. A third-party layer's list must now be signed by that
layer's issuer, or by the party the credential's own status entry names in `statusListCredential`.
Any other signer is refused rather than reported unchecked. The subject-credential rules are
unchanged.

### Fixed: the passport's two version members disagreed on a selective passport

`seshat_passport_version` was always `1.0`, while `passport_meta.seshat_version` became `1.1` as
soon as a layer was selective. A reader that stopped at the outer member and one that parsed the
metadata were reading two different files. Both members now carry the same value, and a passport
where they disagree is refused with `envelope-format` rather than resolved in favour of one of them.

### Fixed: a revoked credential was recorded at the wrong bit

`setBit` and `bitAt` counted bit `i` from the least significant bit of byte `i/8`, while SPEC §9.1
and `conformance/vectors/status-list-encoding.json` count from the most significant bit
(`0x80 >> (i % 8)`). A credential revoked at index 17 therefore had its bit set at 22 by the
specification's arithmetic, so any verifier following the specification read it as **clear**. That
is a revocation bypass against every conforming verifier, and it existed in every 1.0.0 build
before this entry. The code now follows the specification. Lists issued by an affected build have
their bits in the old positions and should be reissued with a higher `serial`; a verifier cannot
tell the two orders apart from the bytes alone.

### Migration: the protocol is named Seshat everywhere, including the wire

Releases before 1.0.0 called the protocol `oap`: the schema namespace `urn:oap:...`, an `oap`
member inside every layer credential and DID document, the `oap_*` passport members, `oap-*`
signature types, the `oap` command, and the `did:pangea` method. 1.0.0 renames all of it to
`seshat`, `urn:seshat:...` and `did:seshat`. Nothing outside this repository used the old names, so
no third party is left holding an artifact that cannot be read; the break is deliberate, and it is
the reason the major version moved.

What a caller has to change:

| Before 1.0.0 | From 1.0.0 |
| --- | --- |
| `urn:oap:schema:passport:v0.3` | `urn:seshat:schema:passport:v1.0` |
| `oap_passport_version` `"0.3"` / `"0.4"` | `seshat_passport_version` `"1.0"` / `"1.1"` |
| `passport_meta.oap_version` | `passport_meta.seshat_version` |
| the `oap` member of a credential or DID document | the `seshat` member |
| `oap-update-proof`, `oap-creator-attestation`, `oap-registration-possession`, `oap-issuer-vouch`, `oap-tier-v1`, `oap-tier-v2`, `oap-tiers-v1`, `oap-threshold+jws`, and the other `oap-*` type strings | the same strings with `seshat-` |
| `urn:oap:agreement:`, `urn:oap:revocation:list`, `oap:version-chain:v1`, `oap:tier:v2:` | `urn:seshat:...` and `seshat:...` |
| `oap` command | `seshat` command, with no alias |
| `did:pangea:<hex>` | `did:seshat:<hex>` |
| `docs/DID-METHOD-PANGEA.md` | `docs/DID-METHOD-SESHAT.md` |
| `OAP_HEALTHCHECK_URL` | `SESHAT_HEALTHCHECK_URL` |

Every conformance vector was regenerated from the renamed code, with the same coverage: the
canonicalisation, hash, signature, passport-hash, credentials-hash, DID-document,
registration-possession, disclosure, status-list-encoding, tier-commitment and trust-list vectors,
and the four negative vectors. The signatures and keys differ from the 0.x vectors because the
signed bytes differ; that is the point of regenerating rather than editing them.

## Unreleased

The written protocol did not carry enough to build from. An independent implementation was built
from `docs/SPEC.md`, `docs/DID-METHOD-SESHAT.md` and the vectors alone (`src/` and `test/`
forbidden); it passed all twelve vectors and still could not be completed without guessing, because
the document disagreed with itself and with its own vectors. This entry is the repair, in the order
that report ranked it.

### Fixed: verify the replicated status list and refuse serial rollback

Replicas verify the nested credential against the pinned registry key at checkpoint time. A lower
serial cannot replace the installed list, even after an epoch change, and an equal serial must carry
identical signed bytes. Relying parties still check expiry and freshness at read time.

### Fixed: sign consistent registry checkpoints

The primary captures one detached snapshot under the JSON store lock or a SQLite transaction.
Asynchronous signing uses that snapshot for the log and status list, even if a write lands in the
meantime. Checkpoint issuance fails if the store cannot capture a consistent view.

### Fixed: keep HTTP credentials on their intended origin

The shared client refuses credentialed requests on cleartext HTTP except to literal loopback, and
stops before following credentialed redirects to a different origin. The registry also rejects
credential-bearing requests on cleartext connections that are not local loopback.

### Fixed: verify saved checkpoints on replica startup and promotion

Replica startup verifies the saved checkpoint against its configured DID and key before it fetches
or serves anything. A verified saved checkpoint can serve stale reads during an outage without making
the replica ready. Promotion verifies the saved checkpoint against the separately supplied registry
key before writing any primary state.

### Added — read-only replicas, from signed complete checkpoints

One operator can now run a primary and any number of read-only replicas for one registry DID
(docs/SPEC.md §21, docs/REGISTRY-REPLICATION-DESIGN.md).

The public log is evidence, not a write-ahead log: it carries no C1 cards, DID documents, possession
proofs or reservation mutations, and status-list publication moves the serial without adding an entry.
A replica therefore cannot rebuild this state from `/log`, and tree size is not a status-list serial.
What replicates is a complete signed checkpoint - records, reservations and their times, the allocation
high-water mark, the exact signed status-list bytes and serial, the log, and a signed tree head over
it - under the registry's own verification key, with a fencing epoch and a revision that only moves
forward.

A replica verifies before it installs anything: the card, the pin the operator supplied, the
signature, the root recomputed from the entries it carries, the signed head over the same tree, and
agreement between the status list's bits and the records. A checkpoint that does not extend the
installed one is a fork, kept as evidence and not installed. Installation is a rename, so no request
sees one checkpoint's records beside another's status list. Reads are served from the installed
checkpoint and labelled with `x-registry-epoch`, `x-registry-revision`, `x-log-tree-size`,
`x-log-root` and `x-checkpoint-iat`; `/ready` fails before the first checkpoint, on a stale contact,
on a checkpoint older than the lag bound, and on a detected fork.

`seshat registry promote --dir <dir>` writes the replicated state into a store and advances the epoch. It
needs the registry's signing key, which is deliberately not replicated, and it does not fence anything:
a disconnected old primary must be fenced or shut down before promotion, in those words, because an
epoch cannot reach a node that cannot be reached. Forks are detectable, not prevented.

### Changed — signed reservations are the default

`requireSignedReservations` now defaults to **on**: `POST /status/reserve` must carry a self-signed
C1 and a signed request from the key it names. This proves possession of that key, not ownership of
an unregistered DID. The CLI's `registry reserve` requires `--keys` for
that reason, the library client signs when given `{ identity, now }`, and a registry that must accept
bare reservations turns the requirement off explicitly with `requireSignedReservations: false` or
`--allow-unsigned-reservations`.

The fixtures that reserve with a bare DID - backup and restore, the capacity and squatting tests, the
production smoke test - opt out in the code that made them, with the reason next to it. The unsigned path remains an explicit opt-out.

### Added: an opt-in loopback listener for registry administration

`registry serve --admin-port <port>` binds admin routes to `127.0.0.1` and removes them from the
public listener. It does not remove authorization checks. Without the flag, the existing shared
listener still exposes admin routes to anyone who can reach it, subject to those checks. Subjects
can revoke themselves through `POST /revoke/self` on the public listener using a signed request.

### Changed — a reservation can be signed, and the bound on an open one is proved

`requireSignedReservations` makes `POST /status/reserve` carry a self-signed C1 and a signed
request from the key that C1 names (`src/registry.ts`, `test/registry-reserve-bound.test.ts`). This was initially opt-in because a reservation happens before a passport exists. The default now
requires signing, as described above.

While it is off, what bounds a reservation is the reservation cap and the per-client rate limit, and
both are now tested rather than asserted: a burst past the cap gets 507 and only the cap is handed out,
and a burst inside the cap gets 429 once the window is spent. The reasoning, including what an open
reservation still allows - occupying bits until the TTL, a denial of service against other registrants
rather than against the list's integrity - is in `docs/REGISTRY-CLIENT-AUTH-DESIGN.md` §7.

### Added — the registry can say who is calling

State-changing registry routes now accept a **signed request**: a detached JWS over the method, path,
query, SHA3-256 of the body's canonical form, the registry's own DID, an instant and a nonce, sent as
`Authorization: Seshat-Sig` and signed by the caller's verification key (`src/registry-auth.ts`,
`test/registry-auth.test.ts`, SPEC pending, `docs/REGISTRY-CLIENT-AUTH-DESIGN.md`).

Authority becomes a table rather than a path check: the subject may revoke itself and never another,
the operator and its guards may revoke anyone, deactivation is the operator's alone, a vouch must be
signed by the voucher, and a registration needs the subject's own possession proof. `/revoke`,
`/deactivate` and `/status/release` use it.

The shared admin token is still accepted while `allowAdminToken` is on - the default for one migration
window - with a warning on first use, because it says someone holds a string rather than which DID
acted. `POST /status/reserve` stays open for now: a passport must declare its status entry before it
can be registered, so a client reserves before it has anything to prove itself with, and tightening
that needs the client to sign the reservation.

### Added — a quorum of signatures over the passport

`passport_meta.threshold` declares `{ k, n, signers }` and `passport_signature` carries one Ed25519
share per signer over a single statement - the passport's hash, version and validity
(`src/threshold.ts`, `test/threshold.test.ts`, 7 tests, SPEC §20). A verifier counts distinct declared
signers; a second share from one signer, a share from an undeclared DID and a share that does not
verify under its card's key are rejected and named.

**It is a quorum of signatures, not a threshold signature.** KRS-006 asks for a 3-of-5 threshold
signature; that needs group arithmetic (FROST over Ed25519) and a cryptography library this
implementation does not carry, and the argument §13.2 makes against BBS+ applies to itself. A quorum
gives the property the paper is after - no single party vouches, any three of five can - at the cost of
three signatures instead of one.

A passport without a quorum, or with fewer than k shares, is not invalid: `threshold-quorum` is
recorded as `skipped` with the count, the strength is never lifted by a partial quorum, and a relying
party asks for more with `requireThresholdQuorum`.

The README's limitations list and SPEC §13.2 were also corrected: they still said there was no SD-JWT,
no cross-layer check and no version chain.
### Fixed — the cross-layer check now reads a selective layer

`crossLayerProblems` decoded each credential with `decodeLayerCredential`, which cannot read an
SD-JWT compact string, so every selective layer was skipped in silence and R-023's checks never ran on
it. It reads through `materializeSdLayer` now, the same path the verifier uses, so a pre-dating field
that arrived in a disclosure is found and named by path (`test/crosslayer.test.ts`).

### Fixed — a test file that could hang instead of failing

`test/security-review-ops-1.test.ts` made seven bare `fetch` calls. `fetch` has no timeout, so on a
loaded runner a request to a server that is listening but not answering waits, and the file waits with
it: the node 20 job once ran test 1 in 6ms and was then killed at the 120s file timeout with the rest
of the file unrun. Every request now goes through `request()`, which carries `AbortSignal.timeout`, and
the spawned registry gets five seconds to answer SIGTERM before SIGKILL, with the test asserting it
exited. A wedged server now fails one test in seconds and says so.
### Added — SPEC 19, the departures row, and a conformance vector for selective disclosure

SPEC §19 documents the whole mechanism: issuance, the version rule and why it moves, what is always
visible and why `credentialStatus` may never be hidden, presentations and key binding, the verifier's
checks, and what selective disclosure does not hide. The departures-table row for field-level
selective disclosure now says what is implemented and where it stops - the issuer and subject stay
visible, it is not zero knowledge, and two presentations of one credential are linkable.

`conformance/vectors/sd-disclosure.json` adds the encoding and its digest as a vector, recomputed in
the runner from Node's own crypto rather than through the library; 15 of 15 vectors match.

### Added — presentations: showing some of a passport, and checking what was shown

`presentPassport` makes one SD-JWT+KB per layer the holder chooses, with the claims it chooses opened;
`verifyPresentation` checks it (`src/presentation.ts`, `test/presentation.test.ts`, 6 tests). `seshat
present --keys <identity> --passport <p> --aud <did> --disclose C2:claim,claim` makes one and `seshat
present --presentation <file> --aud <did>` checks one (`test/presentation-cli.test.ts`, 2 tests).

The verifier checks what only a presentation has, on top of the layer checks it already ran: a key
binding per layer signed by the key C1 names, naming this verifier, over exactly the disclosures that
arrived; and the required claims - the issuer's `seshat.required` and the verifier's own per-layer
minimum - actually visible. A layer that keeps back a claim the verifier needs fails by name.

Two checks become `skipped` rather than passing or failing, with the reason recorded: `passport-hash`,
because a subset of layers cannot reproduce it, and the layer `schema` check for a layer with claims
kept back, because the missing members are missing by construction.

### Added — selective layers at issuance, and the passport version that carries them

A layer can now be issued with claims made selectively disclosable: `selective: [...]` on the layer
input, `required: [...]` for the claims a verifier must be shown. The claims move out of `layer` into
RFC 9901 disclosures, `_sd` and `_sd_alg` go into the signed payload, and the credential travels as
`<issuer-jwt>~<disclosure>~…~` (`src/issue.ts`, `src/sdjwt-layer.ts`, `test/sdjwt-issue.test.ts`).

A passport carrying one is written as `0.4`, and `verifyPassport` refuses a version that disagrees
with what the file carries: a v0.3 passport holding a selective layer, or a v0.4 passport holding
none. That is the fail-closed rule - a v0.3 reader refuses the version by name rather than reading the
layer with its disclosable claims silently missing.

Verification puts the disclosures back before any check runs (`materializeSdLayer`), so `layer-hash`
and `passport-hash` are computed over the layer the issuer signed. A passport must carry every
disclosure of a layer it presents; a claim kept back fails `sd-digests` rather than verifying as an
absent claim.

### Added — SD-JWT primitives, the first stage of selective disclosure

`src/sdjwt.ts` implements the RFC 9901 pieces the rest of selective disclosure is built from:
disclosures and their SHA-256 digests, the compact `issuer-jwt~disclosure~…~` form with its required
trailing tilde, `sd_hash`, and the key binding JWT (`typ: kb+jwt`, `aud`, `iat`, `sd_hash`) with its
verification (`test/sdjwt.test.ts`, 16 tests). Nothing issues or verifies a credential yet, and no
existing path changed.

Disclosure digests use SHA-256, RFC 9901's default, while layer and passport hashes stay SHA3-256: a
presentation has to be readable by an off-the-shelf SD-JWT verifier, and a non-default `_sd_alg` is
what makes it unreadable. `docs/SD-JWT-DESIGN.md` is the design this follows.

### Added — a history for a passport, and a check that its layers agree with each other

`seshat chain verify <file|dir>...` orders a set of passport versions into one DID's history, refuses a
gap or a second start instead of sorting the set into a plausible order, and roots the ordered
`passport_hash` values in a Merkle tree so one version can later be proved into the root from an
audit path (`src/chain.ts`, `test/chain.test.ts`, SPEC §18.1). The leaf is `passport_hash`, so a
renewal that changes no layer payload is indistinguishable from the version before it; the command
says so rather than guessing.

`verifyPassport` now records a `cross-layer` check (`src/crosslayer.ts`, `test/crosslayer.test.ts`,
SPEC §18.2), with two rules: nothing a layer records as having happened to the agent may predate the
identity's creation (C2's assessment date, C3's last assessment, C5's four dated fields), and a field
a layer uses to name another party by DID must carry a DID (C2 and C5). Both fail by path.

Writing the first rule found the samples breaking it - C2's assessment was dated January and C3's
certification February while C1 put the identity's creation in March - so the sample dates now count
back from `now` instead of naming fixed month indices, which also removes a year-boundary bug where
the identity could be created after its own credentials.

Two files with the same `passport_hash` are the same version, and `seshat chain verify` collapses them
and says how many it collapsed instead of refusing the chain. The leaf stays `passport_hash`: a
timestamp or counter in the leaf would commit the root to something the passport does not say.

### Added — independence as a field, and a way to examine it from the command line

The work record now carries `independence: { checked, loops, reason }` beside `circular`, and the
`independence` check row reports the same fact in the same words, so a person reading the checks and
a policy reading the verdict cannot disagree. `seshat verify --counterparty-attestations <file|dir>`
supplies the other side's attestations (a raw JWS, a JSON string, an array of them, or their own
passport, which carries the card that makes their signatures checkable), which is the only way a
loop can be seen from one passport. The wording says what was examined and what would examine it
instead of a flat "independence not checked".

A loop is still a discount and not a failure: the attestations verify and do not count, and the
passport stays valid. A relying party that will not accept an unexamined record asks for
`requireIndependence` in its policy, which refuses it with the reason named.

### Added — revocation that arrives, and a caller's minimum policy for it

`GET /statuslist?since=<serial>&wait=<seconds>` holds a request until the registry has a list newer
than the one the caller holds, and answers `304` when the wait runs out with nothing to say. A
revocation wakes those waiters as soon as it is recorded, so a verifier learns about it at the
registry's own latency instead of at whatever interval it happened to poll on. The wait is bounded
at 30 seconds and a longer one is refused rather than shortened. The library side is
`HttpStatusListFetcher.fetchSince`, and the command line is
`seshat statuslist watch --url <registry> [--once]`.

`requireRevocationChecked` (`--require-revocation-checked`) is the other half: a relying party that
will not accept `valid-unchecked` can now refuse it at verification time, with a named
`revocation-required` check, instead of reading the word and rejecting it afterwards.

### Added — trusted issuer cards offline

`seshat verify --trusted-cards <file|dir>` supplies the issuer cards a verifier holds itself, which is
what lets an offline run reach `role-attested` (SPEC §7.1). It reads a card file
(`{ "did": ..., "c1_credential": ... }`) and a passport, from which only the subject's own C1 is
taken: a passport's `issuers` map holds the presenter's copies of other parties' cards, and reading
those would launder exactly the cards the flag exists to replace. It is refused with `--registry`,
where the registries are the source.

### Added — a policy layer

Verification answers what a passport is; it does not answer whether that is enough, and that is the
relying party's judgement. `src/policy.ts` turns that judgement into data: required layers, allowed
issuers and roles, a minimum trust level per layer, maximum ages for a credential, a passport and a
status list, a required strength, and a requirement that revocation was actually checked. The
decision says which rule failed and with what value, and carries how many rules the policy stated,
so "accepted" and "nothing was asked" are different answers.

A policy can only narrow: it is evaluated against a verdict that was already reached, so an invalid
passport is refused before any rule is read. `seshat verify --policy <file>` prints the decision under
the report and exits `3` when the policy refuses a passport that verified, which is neither `1`
(invalid) nor `0` (accepted). A policy's freshness requirement is also handed to the verifier, so a
stale list fails the check that reads it. `docs/SPEC.md` §17 is the specification.

### Changed — the project is called Seshat

Seshat, after the Egyptian goddess of writing and records. The package name, the README, the
specification's title and every document that names the project say Seshat now.

What did not change is what sits on the wire rather than on the cover: the schema namespace
`urn:seshat:schema:passport:v0.3`, the `seshat` members inside a credential, the `seshat` command and
`did:seshat`. A passport signed before the rename keeps verifying, and the twelve conformance
vectors are untouched. Nothing behaves differently; the one output that differs is the `--help`
banner, which now reads `seshat — Seshat 0.4.0`.

### Fixed — the specification

* **The seven credential keys are written down** (§4). Only `C1_core_identity` and
  `C2_technical_qualifications` appeared anywhere, so an implementer could not name
  `C3_security_record`, `C4_economic_reputation`, `C5_affiliations`, `C6_scientific_record` or
  `C7_live_operational`, and therefore could not build the seven-layer passport the document
  describes. The table now carries each key with the role KRS-006 mandates for its signer.
* **`credentials_hash` has specified bytes** (§14.3). It was "a hash over the credential JWTs",
  which four defensible readings turn into four values for one passport, and a registration is
  bound to it. The five members, the constant `binding`, the canonical form and the digest are now
  stated, with a vector.
* **The possession statement is one statement** (§11). The document said the statement names the
  document hash, the kind and the role; the vector carried none of the three, and the two were
  different protocols under one `typ` string. The member table is now exact and the vector carries
  all nine members.
* **The status-list bit order is stated once, correctly** (§9.1). "Counted from the least
  significant bit" contradicted the mask `0x80 >> (n % 8)` in the vector and the README: an
  implementer following the sentence reads revoked credentials as clear.
* **Canonicalisation is pinned where languages differ** (§4.1). Numbers take the ECMAScript form,
  strings are UTF-8 with the five short escapes, keys sort by UTF-16 code units, and a value that
  cannot be canonicalised is refused at `schema`. A vector carries `1.0`, `-0.0`, `1e-7`, `1e-6`,
  `1e+21`, a non-ASCII string and an astral key.
* **Absent is not null** (§4.1), and an issuer omits a member it has no value for. The vectors
  disagreed with each other on the shape of `seshat.derived_from`, which meant the same claims could
  hash two ways.
* **A layer credential must carry `nbf`, `iat` and `exp`** (§4.1), so `valid_until` is a minimum
  over a finite set and never `null`.

### Fixed — vouches

* **A vouch now commits to the card the voucher holds** (`card_hash`, SHA3-256 of the voucher's own
  C1). Before it, the federated verifier checked a vouch against a card fetched from the registry
  that served it, so a registry the anchor listed could mint a card for an anchor's DID and a vouch
  claiming to be that anchor and be believed. The verifier now checks the vouch against the card its
  own walk fetched and verified, refuses one that names another card, and ignores a vouch from a
  struck voucher. A voucher must be a party whose card the verifier holds from its own walk, so on
  the federated path only a registry the walk reached can vouch; a guild's vouch cannot be checked
  against anything but the serving registry's word. **A vouch issued before this does not verify.** Nothing was deployed, so this is a
  format change, not a migration.

### Fixed — revocation

* **A tier credential can be revoked, and a verifier that cannot check it refuses**
  (`SECURITY-REVIEW-DOCS` 7, the last finding from the three reviews). `verifyTierCredential` had
  no `credentialStatus` handling and no fetcher, so a tier an authority later withdrew stayed good
  until it expired, which is the opposite of what §13.3 promised. The authority now writes a status
  entry into the credential at issuance, the verifier reads that entry's own index and checks it
  with `checkStatusEntry` the way a layer does, and a credential that declares a list the verifier
  cannot reach fails rather than passing. **This refuses tier credentials that carry a status entry
  and are verified without a status source**; `allowUncheckedRevocation` is the explicit way to
  accept one unchecked, and the verdict then records the check as skipped. Closed by `05e9c54`.

### Fixed — the vectors

* **Every C1 payload now carries the nine members §6 requires**, including `key_archive` entries
  with `active_until`, which the retired-key rule depends on. A verifier that implemented §6 failed
  every vector at `schema` before this.
* **The possession vector carries the full statement** (document hash, kind, role).
* **The trust-list note no longer contradicts §16.3**: a lower serial is a rollback, an equal serial
  is the same policy served twice.
* **Two new vectors**: `credentials-hash.json` and `canonicalisation.json`. Fourteen in total.
* **`negative-tampered-layer.json` describes the attack that reaches `layer-hash`**, rather than one
  that fails at `signature` first.

## 0.4.0 — 2026-12-15

The release that closes what the three reviews found, adds the operations a deployment needs, and
makes the registry measurable. Nothing in the passport document changed shape.

### Security — closed

Every item below is a defect a reviewer demonstrated, closed with a test that fails without the
fix, and named in the review document that found it.

* **A subject chose who could revoke it** (`SECURITY-REVIEW-CRYPTO-STATE` 6). Revocation authority
  now comes from the verifier, not from the credential. A verifier that was told no authority
  refuses rather than accepting a claim nobody can check, and the verdict records the refusal as
  skipped. **This refuses tier credentials that verified before.** That is the intended outcome: a
  tier that named its own authority was passing on an unchecked claim.
* **A retired key could be put back** (crypto 1, route 3): a DID document that re-lists a retired
  key is refused.
* **Writes were not serialised** (crypto 5): every mutation takes the lock, a stale lock is
  recovered after 30 seconds, and a DID is counted once.
* **Nonce reuse was not bounded** (crypto 7): a nonce floor per issuer, and one transaction per
  mutation.
* **A resolver accepted an older DID document** (crypto 9): a document whose serial is lower than
  the one already seen is refused.
* **A tier rested on nothing** (economic 5/6): a tier must point at a completion attestation, and
  the authority of that tier is named by the verifier (economic 3).
* **The status list fetched whatever a credential named** (privacy 2): an origin allow-list is
  enforced before a fetch.
* **Work and the log were unbounded** (privacy 3): the work loop is bounded and the log is paged.
* **Reservations were a way to fill the list** (privacy 4): a reservation expires, and an operator
  can release one.
* **A tier named its completion in the clear** (privacy 5): a tier points at its completion by a
  salted commitment.
* **A malformed credential threw instead of refusing** (fuzz 7): plain-text names are refused, and
  the four verifiers are total — every input produces a verdict.

### Changed — what an upgraded registry refuses, and what it stops refusing

Both directions matter to an operator upgrading a live registry, and neither is visible until a DID
breaks or a monitor goes quiet.

* **A card whose archive names one `key_id` twice, or two current keys for one role, is refused**
  (tenth and eleventh passes). `findKey` and `currentKey` answer the same question differently on
  such a card, and `didDocumentFromC1` cannot build a document from it. **A DID holding one stops
  verifying at an upgraded registry until it registers a card with a clean archive** — one key per
  id, and one current key per role. Registration is the way to replace it, which needs a key the
  record already holds.
* **A record written before the possession proof was kept authorises nothing for equivocation**
  (§16.4). A monitor still reports two registries holding one DID, and the evidence refuses
  nothing, because the verifier cannot tell the DID's own second registration from a registry's
  fabrication. The direction is right - a missing proof caps a claim rather than convicting a DID -
  but it is silent: **existing records stay un-equivocatable until the DID re-registers.**

### Changed — contract

* **The tier commitment is `seshat-tier-v2`** (from `seshat-tier-v1`). v2 binds the authority and the
  tier as well as the client, the worker and the nonce, so two authorities can no longer join the
  same client and worker. Credentials without `seshat.commitment_version` are still read as v1, still
  verified, and reported as v1 in the verdict; v1 is deprecated and its derivation stays documented
  in `docs/SPEC.md` §13. What is lost: the same client and worker are no longer recognisable across
  two authorities, so cross-authority repeat counting is gone. The conformance suite carries a
  vector for each version.
* **Trust levels come from the signer** (issuer levels: known, attested, accepted), derived by the
  verifier from who signed, never from what the credential says about itself.

### Added

* **Structured logging**: one JSON object per request with a request id, echoed as
  `x-request-id`, and a record for every request even when it fails.
* **Counters** as JSON at `GET /metrics`, and as Prometheus text when the request asks for it.
* **Backup and restore** for both stores: one file, a SHA3-256 digest per member, a restore that
  writes nothing if a digest does not match, and a refusal to overwrite a store without `--force`.
  A store written by an older build is upgraded rather than refused.
* **A deployment**: `Dockerfile`, `docker-compose.yml`, `deploy/tls/`, `docs/DEPLOYMENT.md`,
  `docs/RUNBOOK.md`, and `scripts/prove-deployment.sh`, which proves the deployment without a
  container. The container files have never been built or run; there is no docker in the
  environment they were written in, and they say so.
* **Measured performance** (`docs/PERFORMANCE.md`): one CPU, Node 22.24.0, in-process, no TLS,
  rate limit off, 32 concurrent clients. `/health` 7 919 req/s, `/statuslist` 8 749 req/s,
  `/did/seshat/<id>` 8 267 req/s, `/verify` 1 066 req/s (p50 25.3 ms, p99 68.8 ms), 390 216
  requests with no errors.
* **Six architecture decision records** in `docs/adr/`, and `docs/ARCHITECTURE-RECONCILIATION.md`,
  which records where the implementation sits against the platform map and which parts of that map
  came only from a brief rather than from a source in this repository.

### Not in this release

Everything in the README's "What this version does not do yet" and in `docs/SPEC.md` §10 still
applies. The short list: no threshold signature, no zero-knowledge proofs, no money in the work
loop, no push revocation, no replication, no policy layer, and `did:seshat` is still not
resolvable from the identifier alone.

## 0.3.0 — untagged

The implementation as it stood before the third review: two independent adversarial reviews, nine
breaks found and closed in the first, six in the second, each re-run as an attack that must fail in
`test/security-fixes.test.ts` and `test/security-review-2-fixes.test.ts`. Federation with provable
equivocation, status-list revocation checked at verification time, a conformance suite that calls
the implementation for every primitive, a SQLite store, and a browser surface.
