# Seshat

A portable identity credential for autonomous agents, and a verifier that grades it without a
network call.

Seshat is a reference implementation of KRS-006 (Kemet Research Series, March 2026). It is
software to read, run and test against, not a service: one runtime dependency, no accounts, no
database to install, and a verifier that answers offline from the bytes in front of it.

## The problem

An agent that acts for someone has to be able to say who it is, what it can do, and who has
confirmed it, to a party that has never met it and has no way to call home. Today it says so in
prose, in a vendor's dashboard, or in a document that anyone can write and nobody can check.

Three things make that hard to fix. A self-description is worthless, because the party making the
claim is the party being judged. A claim is only as good as the key behind it, and a DID is a
string until something binds it to a key. And a verifier has to decide alone, from evidence it can
check, without asking a central authority whether a party is acceptable.

## What Seshat is

* A **passport**: a JSON file of up to seven credentials, one per claim layer, each signed by the
  party the paper assigns to that layer. The agent's own identity layer is required; the rest are
  optional, and their absence is visible.
* A **verifier**: `seshat verify` checks every credential, every signature, the passport's derived
  metadata, the revocation status of each credential, and reports a trust level per layer and a
  strength for the passport. It needs no network unless it is asked to reach a registry.
* A **registry**: an HTTP service that records DIDs, publishes their cards and a signed status
  list, and answers online verification. It is the thing that makes an issuer's card, and a
  revocation, reachable by a verifier that does not already hold them.
* A **federation**: one home per DID, a signed trust list per registry, and a verifier that walks
  from its own anchors. Two registries that have never met can be checked by a verifier that
  trusts one of them.

What it is not: a certificate authority, a reputation score, a payment rail, or a guarantee that
the party behind a key is who it says. `docs/SPEC.md` §11 states the trust model, including where
it rests on trust rather than cryptography.

## The name

Seshat, after the Egyptian goddess of writing and records. The project was published as Open Agent
Passport, and two things keep that name because they sit on the wire rather than on the cover: the
schema namespace `urn:seshat:schema:passport:v1.0` and the `seshat` command. A passport signed before the
rename has to keep verifying, so the format did not change its name with the project. In this
repository `Seshat` means the wire format; `Seshat` means the implementation.

The repository is [`ahmedSalama101/Seshat`](https://github.com/ahmedSalama101/Seshat). GitHub
redirects the previous URL to it, so an older clone URL still resolves.

## How it works

### Identity: `did:seshat`

An identifier is 32 bytes of entropy written as `did:seshat:<hex>`. It is derived from entropy, not
from a key, so it stays fixed for the life of the agent while its keys rotate. Each agent holds
three Ed25519 keys with separate jobs: `verification` signs credentials about the agent,
`assertion` signs statements the agent makes, `agreement` signs work agreements. Their key ids are
`<did>#verification-1`, `<did>#assertion-1` and `<did>#agreement-1`; a rotation adds `-2`, and the
C1 credential carries the archive and the rotation history, so a signature can be checked against
the key that was current when it was made.

The identifier committing to entropy rather than to a key is deliberate: it means a compromised key
does not change the identity, and it means nothing in the identifier says which key belongs to it.
The binding between a DID and a key is a C1 credential the DID signed about itself, which is why
where a verifier got that card matters as much as whether its signature checks out (below).

### The passport: seven layers, seven signers

Every layer is its own compact JWS, and the key it is stored under names the role its signer must
hold. A credential whose `seshat.issuer_role` is not the mandated role for its layer is still valid
cryptographically, but it cannot reach the `role-attested` level.

| Key | Claim layer | Role the signer must hold |
| --- | --- | --- |
| `C1_core_identity` | identity, keys, key archive | `agent` (required) |
| `C2_technical_qualifications` | credentials, capabilities, declared limits, base model | `guild` or `platform` |
| `C3_security_record` | security scores, incident counts, rollback rates | `guard` |
| `C4_economic_reputation` | economic score, lifetime statistics, compliance | `registry` |
| `C5_affiliations` | memberships, certifications, partnerships | `authorised-entity` |
| `C6_scientific_record` | contributions, publications, hypotheses | `science-guild` |
| `C7_live_operational` | availability, load, SLA, routing | `network-monitor` |

`passport_meta` is derived, never signed: the verifier recomputes `passport_hash`, `issued_at`,
`last_updated` and `valid_until` from the credentials and compares. A passport that carries a
`passport_hash` which does not match its own bytes is refused before any trust question is asked.

### What a layer's trust level means

The level comes from the cryptographic relationship between issuer and subject, never from a role
string alone:

| Level | Rule |
| --- | --- |
| `self-asserted` | issuer is the subject: the agent's own account of itself, whatever role it names |
| `peer-attested` | a different party signed it, but not in the role the layer mandates |
| `role-attested` | a different party signed it in the mandated role |

A level is only as good as the binding between that party's DID and the key that signed. A card
that travelled inside the passport proves nothing about the DID it names, because anyone can mint a
self-consistent card. So the verifier also records where each card came from:

| Where the verifier got the issuer's card | Highest level the layer can reach |
| --- | --- |
| the passport's own `issuers` map | `peer-attested` |
| a source the verifier trusts: a registry record, a configured list, the caller's trusted cards | `role-attested` |

The consequence is worth stating plainly, because it changes what a headline means: offline, with
only the passport in hand, no third-party layer is `role-attested`. A verifier that wants more
holds the card itself, which online means asking a registry that knows the issuer, and offline means
being given the card out of band.

### Strength

Per layer is a level; for the passport as a whole the verifier reports one of three words, and each
says exactly one thing:

* `weak`: at least one of C2, C3 and C4 is missing, self-asserted, unverifiable, or attested by a
  party the verifier cannot identify. The verdict lists the reason per layer.
* `role-attested`: all three are present and role-attested, and the verifier was given no list of
  attesting parties to check.
* `strong`: the same, and every attesting party is on the verifier's own list of accepted
  attesters. For a verifier that takes that list from a registry, it means a registered party has
  vouched for the issuer; being registered is not enough on its own. `strong` describes the identity
  layers, not total trust in the agent.

One DID may not hold two of those three roles for the same passport, so one throwaway identity
cannot be guild, guard and registry at once. A verified completion attestation can lift C4 to
`peer-attested`, never higher, and never lifts the passport's strength, which is a statement about
identity layers only.

### Verification

`seshat verify` runs passport-level and per-layer checks. The per-layer checks cover format, layer
match, issuer, role, key resolution, signature, subject binding, layer hash, derived-from, schema,
validity window, credential type, status list and card provenance. Every check is reported `pass`,
`fail` or `skipped`, and a check that cannot run is `skipped`, never `pass`. A layer fails closed
when its issuer's key cannot be resolved.

The verdict is one of three, and the exit code matches it: `valid` (`0`), `valid-unchecked` (`2`,
everything passed but revocation was not checked), `invalid` (`1`). `docs/SPEC.md` §8 lists every
check and the rule behind it.

### Revocation

A layer credential may declare a `BitstringStatusListEntry`: a list identifier, an index, and the
URL the signed list is served at. The verifier fetches the list, checks its signature against the
issuer's card, reads the bit at the index the credential names (never one it infers), and refuses a
credential whose bit is set. A declared list the verifier cannot reach is a failure, not a skip:
`--allow-unchecked-revocation` is the explicit way to accept a credential whose revocation was not
checked, and the verdict then says `valid-unchecked`.

Freshness is the verifier's policy. `--max-status-list-age 1h` refuses a list older than an hour,
and the verdict reports both the policy it applied and the age of the oldest list it read. Nothing
pushes a new list: an issuer that revokes must serve the updated list at the same identifier, and a
verifier that cached the old one keeps the old answer until its own policy or the list's expiry
catches up.

Revocation is opt-in at issuance. A credential that declares no status entry cannot be revoked by
anyone, because no verifier has a reason to look, and the verdict says so rather than staying quiet.
The old static, unsigned revocation list remains as an offline fallback and is deprecated.

### Selective disclosure

One mechanism, scoped to one question: *was this worker vouched for by a client of at least this
tier?* A tier authority issues a credential naming the worker, the tier (`bronze`, `silver`, `gold`,
`platinum`) and a commitment to the client, computed as
`sha3-256("seshat:tier:v2:" + authority + ":" + tier + ":" + client + ":" + worker + ":" + nonce)`.

The client's DID is an input to the commitment and never appears in the credential. A verifier sees
the tier, the worker, the authority and the commitment, and learns nothing about which client. The
commitment also covers the completion the tier rests on, salted with the same nonce, so a verifier
without the nonce cannot tell which job it was.

What it does not hide, and this is the honest part: the authority is trusted absolutely, and can lie
about the tier. Who the authority is comes from where the verifier got its card, so a card that
travelled with the credential gives `peer-attested` and satisfies no tier requirement. The worker,
the authority, the issue time and the number of credentials are all visible. There are no
zero-knowledge proofs and no BBS+. This tier credential hides one field; separate SD-JWT
presentations disclose selected layer claims and keep the subject and issuer visible (SPEC §19).

### Federation

Three rules, and the first is what makes the other two safe.

**One home per DID.** A passport names the registry that speaks for its DID in the `seshat.home_registry`
claim of its own C1, signed by the subject, because where an identity lives is a claim about the
identity. A registry refuses a passport that names another registry as home. Verification refuses a
DID document, served at the home, that names a different one.

**A signed trust list per registry.** Each registry publishes a credential at `GET /trustlist`,
signed with the key its own card publishes, naming the registries whose registrations it accepts,
with a monotonic serial so a rolled-back list is caught. A verifier holds anchors (registries it
trusts directly, with their URLs) and walks the lists from them, breadth first, to a bounded depth.
A registry no list on the chain names is refused, and the refusal names it.

**The walk goes down, not up.** The mechanics are OpenID Federation 1.0, with one deliberate
departure: resolving from the leaf upward means fetching URLs an untrusted passport named, so a
hostile passport would choose who the verifier contacts. Walking down, the only registries contacted
are the ones a trusted registry named.

Disagreement is provable rather than prevented. Each registry keeps an append-only log of its
registrations with signed tree heads, and `seshat monitor` compares two registries' logs; if both claim
one DID, it writes a proof, and a verifier given that proof refuses the passport. A claim counts as
evidence only when the registration was authorised by a key the DID holds, so a registry cannot
refuse an honest DID by registering it once. `docs/SPEC.md` §16.4 is the mechanism and §16.5 is what
it does not buy.

### The work loop

An agreement is signed by both parties. A completion attestation is signed by the client, carried
byte for byte in the worker's passport, and deliberately not part of `passport_hash`, so the worker
cannot re-sign it. A verifier checks each attestation against the client's own key; one that fails
makes the passport invalid, because carrying bad evidence is worse than carrying none.

An attestation from a party other than the subject is `peer-attested`: it proves the client's key
signed a statement that the work was done. It does not prove the client is a company, that the work
happened, or that it was done well, and two DIDs can attest each other in a circle. The verifier
discounts a loop when it holds both sides of it, and says "independence not checked" when it does
not.

Money moves on somebody else's rail. Work 0.2 adds a payment receipt: the payer, the payee or the
rail signs a statement about a transfer that already happened, and the verifier reports what that
signature is worth. One party's signature is that party's word. A rail whose card the verifier
holds from its own configuration is `role-attested`, which still does not prove funds settled. A
price can also say whether it carries tax, so "1200 EUR" stops being ambiguous. No money is held,
moved or settled here (SPEC §12.6).

### The registry

The registry records DIDs, serves the card and the status list a verifier needs, verifies passports
online, and publishes its trust list and its log. Registration is open by design: "registered" means
"known here", not "vetted". Registration requires a passport that declares a status entry naming
this registry's list at the bit the registry reserved, which is what makes the entry mean something.

Reservations require a signed request and a self-signed C1 by default. That proves possession of the
key in the card, not ownership of an unregistered DID. `/revoke/self` accepts only a signed request
from the subject for its own DID. `/revoke`, `/deactivate` and `/status/release` support signed
requests from authorized DIDs and accept the shared admin token by default; `/vouch/anchor` still
uses the admin token. Set `--admin-port` to put those four administrative routes on a separate
loopback listener. Without it they remain on the same listener as the public routes.

Deactivation is permanent: the record, the status bit,
the online verdict and the resolution metadata move together, and a deactivated DID cannot register
again. `docs/SPEC.md` §14 lists every route and what it answers.

## Quick start

Node 20 or newer, and npm. One runtime dependency (`jose`), no services, no accounts.

```bash
git clone https://github.com/ahmedSalama101/Seshat.git
cd Seshat
npm ci
npm run build
```

Every command below is `node dist/src/cli.js`, which is what the `seshat` command runs.

The quick start serves on port 8080 and names it in six commands. If something else on your
machine holds 8080, the registry exits with `EADDRINUSE`; pick another port and change it in
all six.

**1. A registry, in its own terminal.** It is first because a passport has to say where its status
lives, and only a registry can hand out that bit.

```bash
node dist/src/cli.js registry serve --dir registry-data --port 8080
```

```
registry listening on http://127.0.0.1:8080
registry did     did:seshat:cdc6031263e4…
status list      http://127.0.0.1:8080/statuslist
store            registry-data (json file)
rate limit       120 requests/minute per client, sliding window
trust list       http://127.0.0.1:8080/trustlist (0 registries accepted)
routes: GET /health /ready /metrics /did/seshat/<id> /statuslist /trustlist /card /card/<did>
             /registry /registry/<did> /log /log/head /log/entry/<i> /vouches/<did> /ui /ui/agent/<did>
             /replication/checkpoint (off: set --replication-token to serve checkpoints)
        POST /register /verify /status/reserve /vouch /revoke/self
        POST /revoke /deactivate /status/release /vouch/anchor (admin token)
```

**2. An agent, its bit, and its passport.**

```bash
node dist/src/cli.js keygen --out agents/quickstart
node dist/src/cli.js registry status-entry --url http://127.0.0.1:8080 \
     --keys agents/quickstart/agent.keys.json \
     --out agents/quickstart/status.json
node dist/src/cli.js issue --keys agents/quickstart/agent.keys.json \
     --draft quickstart/passport.draft.json \
     --status agents/quickstart/status.json \
     --out agents/quickstart/passport.json
```

```
did      did:seshat:5216ba5e52e0…
index    0
list     http://127.0.0.1:8080/statuslist
home     did:seshat:cdc6031263e4… (the registry that speaks for this DID)
wrote agents/quickstart/status.json

wrote agents/quickstart/passport.json
subject  did:seshat:5216ba5e52e0…
layers   1 credential(s)
hash     e53151b1007d9461…
status   http://127.0.0.1:8080/statuslist#0
home     did:seshat:cdc6031263e4… (the registry that speaks for this DID)
```

**3. Verify it, against the list it points at.**

```bash
node dist/src/cli.js verify agents/quickstart/passport.json \
     --status-list-url http://127.0.0.1:8080
```

```
VERDICT  VALID — weak identity: nothing outside the agent vouches for it
SUBJECT  did:seshat:e572248e9…252b4e
AGENT    Quickstart Agent 1.0.0
CREATOR  did:seshat:000000000…000000
ISSUED   2026-12-17T23:43:36.000Z
VALID    2027-03-17T23:43:36.000Z
HASH     7411a3948c074f6a98da5554ce9b4b36ed46318056bae558d41a2a5a5af3aecd

LAYER             ISSUER                      TRUST
C1_core_identity  did:seshat:e572248e9…252b4e  self-asserted (agent)
ABSENT   C2_technical_qualifications, C3_security_record, C4_economic_reputation, C5_affiliations, C6_scientific_record, C7_live_operational

ANCHOR      none
ATTESTERS   none (source none)
POLICY      chain depth none, freshness none, oldest list 0 s, rollback memory none
STATUS      local revocation list no, status lists checked, lists skipped no
CARDS       caller-asserted: none

WHY WEAK
  · C2_technical_qualifications is not present
  · C3_security_record is not present
  · C4_economic_reputation is not present
  · Treat every self-asserted claim as the agent's own account of itself.

PASS  passport-meta      passport_meta is structurally valid
PASS  envelope-format    Seshat 1.0 passport file
PASS  layer-credentials  1 layer credential(s) verified
PASS  passport-hash      passport_hash 7411a3948c074f6a… matches the layer credentials
PASS  meta-consistency   valid until 2027-03-17T23:43:36.000Z
PASS  cross-layer        1 layer(s) agree with C1 on when this identity existed, and name each other by DID
SKIP  threshold-quorum   no quorum signature: this passport is attested per layer only
PASS  registry-binding   home registry did:seshat:bf32596a0e92e7f1dc91f6858440a1b2679ef676dcb26e920eeba2ee44cd26a4, as C1 signs it
PASS  passport-expiry    passport valid until 2027-03-17T23:43:36.000Z
PASS  creator-binding    creator DID did:seshat:0000000000000000000000000000000000000000000000000000000000000000 recorded, no attestation supplied
SKIP  update-proof       first issue: nothing to chain from
SKIP  revocation         no revocation list supplied; revocation was not checked
PASS  status-lists       1 credential(s) checked against 1 status list(s)
SKIP  live-freshness     C7 freshness not required by this verifier
SKIP  work-record        no completion attestations on record
```

Exit `0` is valid with revocation checked, `1` invalid, `2` valid but revocation was not checked.
Drop `--status-list-url` and the same passport exits `1`: a declared list a verifier cannot reach
is not a clean passport.

**4. Register it, then ask the registry.**

```bash
node dist/src/cli.js registry register --url http://127.0.0.1:8080 \
     --passport agents/quickstart/passport.json \
     --keys agents/quickstart/agent.keys.json
node dist/src/cli.js registry verify --url http://127.0.0.1:8080 \
     --passport agents/quickstart/passport.json
```

```
VERDICT   VALID online
offline   VALID — weak identity: nothing outside the agent vouches for it (valid)
subject   registered=true revoked=false deactivated=false
binding   the passport presented is the one registered
issuer    did:seshat:5216ba5e5…d908e0 registered=true revoked=false role=-
home      did:seshat:cdc6031263e4…
```

**5. The two-party work loop, offline, no registry.**

```bash
node dist/src/cli.js work demo
```

Two identities sign an agreement, the client attests completion, the attestation goes into the
worker's passport, and the worker's C4 is read as `peer-attested`. `node dist/src/cli.js demo` runs
the same idea across the whole passport.

`examples/` is created by the demos and is gitignored: it holds throwaway keys and passports, and
nothing in it should be reused.

## Where things live

```
src/            the implementation; src/index.ts is the library surface
  types.ts         the seven-layer data model, field names as in KRS-006 §4.1
  didseshat.ts     did:seshat, key ids, base58btc multibase
  keys.ts          three keypairs per agent, key files
  identity.ts      key rotation, archive lookup, revocation of keys
  layers.ts        mandated issuer roles, trust levels
  canonical.ts     RFC 8785 canonical JSON, SHA3-256
  schema.ts        structural validation with field paths
  issue.ts         layer credentials, passport assembly, renewal, update proofs
  verify.ts        per-layer checks, passport checks, strength, the policy object
  statuslist.ts    revocation status lists, fail-closed checks, file and HTTPS fetchers
  revocation.ts    static revocation lists (offline fallback, deprecated)
  disclosure.ts    tier credentials: a client commitment an authority signs
  work.ts          work agreements, completion attestations, the work record
  didresolver.ts   DID documents, proofs, file and HTTPS sources
  federation.ts    one home per DID, trust lists, the walk, federated verification
  registry.ts      the registry service: store, routes, online verification, client
  registry-db.ts   the same registry on SQLite (node:sqlite), behind one interface
  registry-card.ts a registry's own C1 credential, and the check on it
  registration.ts  proofs of possession, and what a re-registration may change
  vouch.ts         issuer vouches, strikes, and what a vouch is worth
  log.ts           the registration log: Merkle tree, signed tree heads, monitors, proofs
  http.ts          one HTTP client for every fetch: CA, timeout, bounded redirects
  backup.ts        backup and restore for both stores, under the serve lock
  cli.ts           the command line
src/fuzz/       the stateful fuzzer: operations, invariants, seeds
conformance/    vectors/ (fifteen files) and the runner that checks them
docs/           SPEC.md, DID-METHOD-SESHAT.md, DEPLOYMENT.md, RUNBOOK.md, PERFORMANCE.md,
                the security reviews, adr/ (six decisions and why), POC-INDEX.md, REMAINING.md
test/           38 files, 368 tests, including the review's attacks re-run as attacks
demo/           two agents, and the work loop, end to end
scripts/        loadtest.mjs, prove-deployment.sh
deploy/         a place for the TLS material the compose file mounts
quickstart/     the draft passport the quick start uses
```

`docs/SPEC.md` is the specification: identity substrate, credential model, trust levels and the
verification rules, precise enough to reimplement from. `conformance/vectors` holds fifteen small
files that state exactly what the protocol computes (hashes, a signature, the DID document signing
input, the status-list bit encoding, the tier commitment under both versions, a trust list and its
serial, a registration possession proof) with inputs and expected outputs side by side; three are
negative. `npm run conformance` checks every one and calls the implementation for each primitive, so
a change in behaviour shows up as a failed vector rather than a passing test.

`docs/adr` records the decisions that were not obvious: one home per DID, card provenance, three
levels, what "strong" means, the downward walk, and conformance as a contract.

## Security status

Twelve adversarial review passes have been run against this code, and every finding they raised is
closed with a test that fails without the fix. The documents are in `docs/`: the first two as
`SECURITY-REVIEW.md` and `SECURITY-REVIEW-2.md`, the third pass split by subject (`-CRYPTO-STATE`,
`-ECONOMIC`, `-PRIVACY-DOS`, `-FUZZ`) with a separate review of the documents against the code
(`-DOCS`), the ninth and tenth as their own pages, and the eleventh and twelfth recorded in
`docs/REMAINING.md` with the file and the test for each item.

What the passes found, in the order it mattered:

* **Any registered DID could be taken over with one `POST /register`**, because the proof of
  succession was read from a card the caller shipped and anyone can mint one. A re-registration is
  now authorised by a key the record already holds.
* **A forged issuer card reached "strong identity"**, because a card that travelled inside a
  passport was accepted as evidence of who issued a layer. Card provenance now caps the level.
* **A subject could choose its own revocation authority**, so a credential could be made
  unrevocable by the party meant to revoke it.
* **A hostile registry could refuse any DID in the ecosystem** by registering it once and serving a
  disagreeing log entry. An equivocation claim now counts only when the registration behind it was
  authorised by a key the DID holds.
* **A caller could widen the verifier's own policy** through `POST /verify`, so the party being
  verified could name its own attester.
* Plus: malformed requests answering 500, a status list that expanded to 268 MB before its signature
  was checked, unbounded reservations, a registration that could move a record's card backwards, a
  concurrent status-list re-sign serving a lower serial, and a verdict that did not say when a
  revocation path had been skipped.

How that is held:

* `test/` is 368 tests across 38 files, and the reviews' attacks are re-run as attacks that must
  fail, not as prose. `docs/POC-INDEX.md` maps each of the 68 proofs of concept the review documents
  quote to the test that holds it on `main`.
* A stateful fuzzer (`npm run fuzz`) drives the registry through mixed operations and checks seven
  invariants after every step, on fixed seeds in CI and longer random runs nightly.
* Generated input is thrown at every verifier and every route, with the properties they must hold
  (`test/security-review-fuzz*.test.ts`).
* The conformance vectors are a contract: `npm run conformance` verifies only, and calls the
  implementation for each primitive, so drift is a failure rather than a passing test.

What is not covered, stated plainly:

* **No timing analysis, and no second independent implementation to check this one against.** One
  implementation agreeing with its own vectors proves consistency, not correctness.
* **No external audit and no formal proof.** Twelve review passes are evidence, not a proof.
* **Equivocation is provable and not prevented.** A DID holder can still register two passports at
  two homes, and a registry can still run two logs. A monitor can produce proof of a DID claimed by
  two registries when it sees both claims. A replica can detect a conflicting log prefix in a
  checkpoint it receives. Configured peer monitors can compare signed heads, but neither sees a view
  it was never shown, and a verified conflict is shared only by explicit operator action.
* **A malicious home registry can lie about its own registrations.** The chain says who vouches for
  a registry; it does not make the registry honest. It can only lie about DIDs homed there, only to
  verifiers whose anchors name it, and only until it is removed from one trust list.
* **A registry's identity rests on its own card.** There is no root above the anchors, because a
  root is the central authority this design exists to avoid.
* **A vouch counts only when the verifier holds the voucher's card from its own walk.** On the
  federated path that means a registry the walk reached. A guild's vouch is signed and checkable in
  principle, and is not counted, because the only card available for it would come from whichever
  registry served the vouch.
* **There is no recovery route for a lost key.** Rotation moves a key before it is lost; after, the
  identity is gone. `docs/SPEC.md` §11 says why the honest response to a suspected compromise is
  deactivate and re-register under a new DID.

## What this does not do yet

Every item below is a deliberate omission, not an oversight. `docs/SPEC.md` §10 lists each with what
it would take.

* **The registry has one writer and optional read-only replicas.** Replicas serve signed checkpoints;
  there is no consensus or automatic failover. A disconnected old primary must be fenced or shut
  down before promotion. Registration is open: "registered" means "known here", not "vetted". There
  are no client certificates; the registry authenticates signed requests at the application layer.
* **Federation is a chain of signed statements and nothing more.** One home per DID, a signed trust
  list per registry, and a verifier that walks from its own anchors. Nothing makes two operators
  agree, and only the registries on the walk are consulted.
* **Revocation has no push or default maximum list age.** A verifier that sets no maximum age
  accepts a list until it expires. A credential with no status entry cannot be revoked through a
  status list.
* **No zero-knowledge proofs, and no BBS+.** Disclosure is SD-JWT (RFC 9901) at claim level within a
  layer (SPEC §19), plus the tier credential, which hides one field: which client. SD-JWT hides claims
  from the verifier, not the issuer or the subject, and it is not zero knowledge.
* **No threshold signature.** KRS-006 asks for a 3-of-5 signature over the passport. What is here is a
  quorum of ordinary Ed25519 signatures: three of five declared signers sign the same statement, and a
  verifier counts distinct signers (SPEC §20). It is not one artifact any three of five can produce
  together, which is what a threshold signature means, and it is not described as one.
* **No money in the work loop.** The agreement records a price, and a receipt records what a party
  or a rail says moved (§12.6); nothing pays, holds, settles or looks anything up. There is no
  escrow and no payment rail.
* **A completion attestation is one party's word**, and an unattested worker is not marked down:
  nothing distinguishes a worker nobody hired from one whose client withheld the attestation.
* **No global resolvability.** A `did:seshat` identifier cannot be resolved from the identifier
  alone; a resolver needs a document source, and the only source that exists is the registry you
  run. There is no version chain, so a replayed older document looks current.
* **`ported_reputation` is carried as data**, with no calibration or transfer.
* **No policy layer.** Verification returns facts, not a decision: there is no "require C3 from
  these issuers, reject older than X" API, which is what a relying party actually needs.
* **No live monitoring feed.** C7 is a credential like any other, normally self-issued.
* **The CLI has no flag for supplying trusted cards offline**, so an offline verifier cannot reach
  `role-attested` from the command line without going through the library.

## Operations

`docs/DEPLOYMENT.md` is the deployment guide and `docs/RUNBOOK.md` is the day-two guide.

* **Serving.** `seshat registry serve` with `--tls-cert`/`--tls-key` serves HTTPS; `--require-https`
  refuses plain-HTTP registry endpoints; `--trusted-proxy` is the only way `X-Forwarded-For` is
  believed; `--rate-limit` sets a sliding-window budget per client.
* **Store.** A JSON file by default, or SQLite with `--db sqlite`, behind one interface. Backup and
  restore run under the serve lock, so a backup is a moment that existed and a restore refuses while
  a registry is live.
* **Health.** `/health` says the process is up and what it holds; `/ready` says it will take work and
  answers 503 during a drain. `/metrics` publishes counters as JSON, and as Prometheus text when
  asked: requests by route and by status, in flight, rate limited, store records, revoked, log
  entries, and contests recorded, deduped and suppressed. `--log-json` writes one structured record
  per request with a request id.
* **Shutdown.** `SIGTERM` stops accepting, drains in-flight requests up to `--drain-timeout`, and
  the store survives; a second signal does not wait.
* **Containers.** `Dockerfile` and `docker-compose.yml` run the registry with TLS, a persistent
  volume and a healthcheck over HTTPS. The compose file is executed by CI, not just written.
* **Measured.** `docs/PERFORMANCE.md` records what one process does on one core, measured with
  `scripts/loadtest.mjs`: about 7,900 requests per second on `/health`, 8,700 on `/statuslist`, 8,300
  on DID resolution, and 1,066 online verifications per second, with no errors at concurrency 32.
  Those bound one process on one core; they are not a capacity plan.

`npm test`, `npm run typecheck`, `npm run conformance` and `npm run fuzz` are what CI runs, on Node
20, 22 and 24, alongside the image build and the compose run. `npm run demo` and `npm run demo:work`
are for a person.

## Licence

* **Code**: Apache License 2.0. The full text is in [`LICENSE`](LICENSE), and every source file
  carries an `SPDX-License-Identifier: Apache-2.0` header.
* **Specification**: [`docs/SPEC.md`](docs/SPEC.md) is licensed
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Quote it, implement from it and build
  on it, including commercially, with attribution. A standard is only useful if people can
  implement it without asking.

## Provenance

Derived from **KRS-006 — Seshat** (Kemet Research Series, v1.0, March 2026), sections 3,
4.1, 8.2 and 8.3. The paper predates the rename and keeps its own title. Where this implementation
departs from it, `docs/SPEC.md` §10 says how and why.

The work loop is not in KRS-006: the paper records completed work in C4 and names the registry as its
issuer, and nothing here issues C4. The registry records DIDs, not completed work, and having one
operator decide what work happened is the central authority the rest of the design avoids. The
agreement and the completion attestation are the smallest thing that works without one.
