<div align="center">

# Seshat

**Verifiable identity for autonomous agents.**

[![CI](https://github.com/ahmedSalama101/Seshat/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ahmedSalama101/Seshat/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%E2%89%A520-3c873a.svg)](#install)
[![Spec](https://img.shields.io/badge/spec-CC--BY--4.0-lightgrey.svg)](docs/SPEC.md)

[Install](#install) · [Quick start](#quick-start) · [Concepts](#concepts) · [CLI](#command-line) · [Library](#library) · [Registry API](#registry-api) · [Conformance](#verification-and-conformance) · [Operations](#deployment-and-operations) · [Versioning](#versioning) · [Licence](#licence)

</div>

An agent that acts for someone has to answer three questions from a party that has never met it and cannot call home: **who are you, what may you do, and who vouches for that?** Today it answers in prose, in a vendor's dashboard, or in a document anyone can write and nobody can check.

Seshat makes the answer a file. A **passport** is a small JSON document of up to seven signed credentials, one per claim layer, that an agent carries and hands over. A **verifier** checks every signature, every key binding and every revocation bit, then says what the evidence is worth, per layer and for the passport as a whole. It needs no network unless it is asked to reach a registry, and no account at any point.

| What it is | What it is not |
| --- | --- |
| A wire format, a CLI, a library, a registry and conformance vectors to implement against | A certificate authority, a reputation score, a payment rail, or proof that the party behind a key is who it claims |

## The shape of it

```mermaid
%%{init: {"flowchart": {"curve": "basis", "nodeSpacing": 40, "rankSpacing": 55, "htmlLabels": true}}}%%
flowchart TD
  agent["Agent<br/>did:seshat, three keys"] --> passport
  issuers["Issuers<br/>guild · guard · registry"] --> passport["Passport<br/>up to seven signed layers"]
  passport --> verifier{"Verifier"}
  registry["Home registry<br/>cards · status list"] --> verifier
  verifier --> verdict["Verdict<br/>per layer, and a strength"]

  classDef plain fill:#f6f8fa,stroke:#d0d7de,color:#1f2328
  classDef accent fill:#f0f6ff,stroke:#1f6feb,stroke-width:1.5px,color:#0b3d91
  class agent,issuers,passport,registry plain
  class verifier,verdict accent
```

## Install

Node 20 or newer, and npm. One runtime dependency (`jose`), no services, no accounts, no database to install.

```bash
git clone https://github.com/ahmedSalama101/Seshat.git
cd Seshat
npm ci
npm run build
```

Every command below is `node dist/src/cli.js`, the same file the package's `seshat` bin entry points at.

## Quick start

Two terminals: one serves a registry, the other drives an agent through it. This is a real run, and the outputs are what the commands printed. DIDs and hashes are shortened in them; the commands print them in full.

### 1. Start a registry

It comes first because a passport has to say where its revocation bit lives, and only a registry can hand one out.

```bash
node dist/src/cli.js registry serve --dir registry-data --port 8080
```

```
registry listening on http://127.0.0.1:8080
registry did     did:seshat:f14ef21f…9038d8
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

### 2. Create an agent, reserve its bit, issue its passport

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
wrote agents/quickstart/agent.keys.json (mode 0600, keep it private)
did            did:seshat:923b9599…56574a
key verification did:seshat:923b9599…56574a#verification-1
key assertion    did:seshat:923b9599…56574a#assertion-1
key agreement    did:seshat:923b9599…56574a#agreement-1

did      did:seshat:923b9599…56574a
index    0
list     http://127.0.0.1:8080/statuslist
home     did:seshat:f14ef21f…9038d8 (the registry that speaks for this DID)
wrote agents/quickstart/status.json

wrote agents/quickstart/passport.json
subject  did:seshat:923b9599…56574a
layers   1 credential(s)
hash     f64ee3980296b7410f5f4b48d32d5c94f596f1fa811eda06d6e720a31bf39a14
status   http://127.0.0.1:8080/statuslist#0
home     did:seshat:f14ef21f…9038d8 (the registry that speaks for this DID)
```

The draft is [`quickstart/passport.draft.json`](quickstart/passport.draft.json): an agent name, a creator DID, and a `layers` map. An empty map means the passport carries only C1, the identity layer the agent signs about itself.

### 3. Verify it against the list it points at

```bash
node dist/src/cli.js verify agents/quickstart/passport.json \
     --status-list-url http://127.0.0.1:8080
```

```
VERDICT  VALID — weak identity: nothing outside the agent vouches for it
SUBJECT  did:seshat:923b9599…56574a
AGENT    Quickstart Agent 1.0.0
CREATOR  did:seshat:000000000…000000
ISSUED   2026-12-19T22:30:06.000Z
VALID    2027-03-19T22:30:06.000Z
USABLE   until 2026-12-19T22:31:07.000Z (60 s, default)
HASH     f64ee3980296b7410f5f4b48d32d5c94f596f1fa811eda06d6e720a31bf39a14

LAYER             ISSUER                      TRUST
C1_core_identity  did:seshat:923b9599b…56574a  self-asserted (agent)
```

`USABLE until` is part of the verdict, not a note: an answer about a passport is true for a stated window, and a consumer that keeps it past that instant has an answer of unknown age. Below the table the report names every absent layer, the revocation policy it applied, and the reason for the verdict. The full output:

<details>
<summary>Every check it ran</summary>

```
VERDICT  VALID — weak identity: nothing outside the agent vouches for it
SUBJECT  did:seshat:923b9599…56574a
AGENT    Quickstart Agent 1.0.0
CREATOR  did:seshat:000000000…000000
ISSUED   2026-12-19T22:30:06.000Z
VALID    2027-03-19T22:30:06.000Z
USABLE   until 2026-12-19T22:31:07.000Z (60 s, default)
HASH     f64ee3980296b7410f5f4b48d32d5c94f596f1fa811eda06d6e720a31bf39a14

LAYER             ISSUER                      TRUST
C1_core_identity  did:seshat:923b9599b…56574a  self-asserted (agent)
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
PASS  passport-hash      passport_hash f64ee3980296b741… matches the layer credentials
PASS  meta-consistency   valid until 2027-03-19T22:30:06.000Z
PASS  cross-layer        1 layer(s) agree with C1 on when this identity existed, and name each other by DID
SKIP  threshold-quorum   no quorum signature: this passport is attested per layer only
PASS  registry-binding   home registry did:seshat:f14ef21f…9038d8, as C1 signs it
PASS  passport-expiry    passport valid until 2027-03-19T22:30:06.000Z
PASS  creator-binding    creator DID did:seshat:0000…0000 recorded, no attestation supplied
SKIP  update-proof       first issue: nothing to chain from
SKIP  revocation         no revocation list supplied; revocation was not checked
PASS  status-lists       1 credential(s) checked against 1 status list(s)
SKIP  live-freshness     C7 freshness not required by this verifier
SKIP  work-record        no completion attestations on record
```

</details>

A check that cannot run is `skipped`, never `pass`. The exit code carries the verdict: `0` valid with revocation checked, `1` invalid, `2` valid but revocation not checked. Drop `--status-list-url` and the same passport exits `1`, because a declared list a verifier cannot reach is not a clean passport.

### 4. Register it, then let the registry answer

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
issuer    did:seshat:923b9599…56574a registered=true revoked=false role=-
home      did:seshat:f14ef21f…9038d8
```

`registry register` prints the record it stored: the DID, the kind, the status bit it holds, the hash over the exact credential bytes it received, and the URL its DID document is served at.

### 5. The two-party work loop, with no registry involved

```bash
node dist/src/cli.js work demo
```

```
1. Two identities, no network
client                    did:seshat:3f7b1426…8d7025
worker                    did:seshat:db0a0473…6755cd
identity strength         weak: layers are self-issued

3. Both parties sign the same bytes
after the worker signs    not valid yet
after both sign           valid, both signatures check out

5. The client attests completion
attestation               valid
```

Two identities sign one agreement. The demo also shows an agreement refused while only one side has signed, and the worker refused when it tries to attest its own work. The attestation lands in the worker's passport as `peer-attested`: the client's key signed a statement that the work was done, which is not the same as a third party confirming it.

`seshat demo` runs the same idea across a full seven-layer passport. Both write throwaway keys and passports into `examples/`, which is gitignored; nothing in it should be reused.

## Concepts

### Identity: `did:seshat`

An identifier is 32 bytes of entropy written as `did:seshat:<hex>`. It is derived from entropy rather than from a key, so it stays fixed for the life of the agent while its keys rotate.

Each agent holds three Ed25519 keys with separate jobs: `verification` signs credentials about the agent, `assertion` signs statements the agent makes, and `agreement` signs work agreements. Their key ids are `<did>#verification-1`, `<did>#assertion-1` and `<did>#agreement-1`. A rotation adds `-2`, and C1 carries the key archive and the rotation history, so a signature can be checked against the key that was current when it was made.

The identifier committing to entropy rather than to a key is deliberate: a compromised key does not change the identity, and nothing in the identifier says which key belongs to it. The binding between a DID and a key is a C1 credential the DID signed about itself, which is why where a verifier got that card matters as much as whether its signature checks out.

An agent can declare a **recovery key** at issuance with `seshat keygen --recovery`. It is signed into C1 like every other key, it cannot be added afterwards by anyone, and it signs exactly one thing: a rotation of the assertion key, recorded with `reason: recovery`. It signs no layer credential, agreement, attestation, receipt or DID document, and a registry that registers a passport whose last rotation came from a recovery key writes that key id and the rotation time into its log entry, so a recovery is never silent. An agent that declares none is unchanged, and a key that is lost without one has no route back.

### The passport: seven layers, seven signers

Every layer is its own compact JWS, and the key it is stored under names the role its signer must hold. A credential whose `seshat.issuer_role` is not the mandated role for its layer is still valid cryptographically, but it cannot reach `role-attested`.

| Key | Claim layer | Role the signer must hold |
| --- | --- | --- |
| `C1_core_identity` | identity, keys, key archive | `agent` (required) |
| `C2_technical_qualifications` | credentials, capabilities, declared limits, base model | `guild` or `platform` |
| `C3_security_record` | security scores, incident counts, rollback rates | `guard` |
| `C4_economic_reputation` | economic score, lifetime statistics, compliance | `registry` |
| `C5_affiliations` | memberships, certifications, partnerships | `authorised-entity` |
| `C6_scientific_record` | contributions, publications, hypotheses | `science-guild` |
| `C7_live_operational` | availability, load, SLA, routing | `network-monitor` |

Only C1 is required. An absent layer is visible as absent, and the verdict names it.

`passport_meta` is derived, never signed: the verifier recomputes `passport_hash`, `issued_at`, `last_updated` and `valid_until` from the credentials and compares. A passport whose `passport_hash` does not match its own bytes is refused before any trust question is asked.

### What a layer's trust level means

The level comes from the cryptographic relationship between issuer and subject, never from a role string alone.

| Level | Rule |
| --- | --- |
| `self-asserted` | issuer is the subject: the agent's own account of itself, whatever role it names |
| `peer-attested` | a different party signed it, but not in the role the layer mandates |
| `role-attested` | a different party signed it in the mandated role |

A level is only as good as the binding between that party's DID and the key that signed. A card that travelled inside the passport proves nothing about the DID it names, because anyone can mint a self-consistent card. So the verifier also records where each card came from.

| Where the verifier got the issuer's card | Highest level the layer can reach |
| --- | --- |
| the passport's own `issuers` map | `peer-attested` |
| a source the verifier trusts: a registry record, a configured list, the caller's trusted cards | `role-attested` |

Offline, holding only the passport, no third-party layer is `role-attested`. A verifier that wants more holds the card itself: online by asking a registry that knows the issuer, offline by being given the card out of band (`--trusted-cards`).

### Strength

Per layer is a level. For the passport as a whole the verifier reports one of three words, and each says exactly one thing.

| Word | What it means |
| --- | --- |
| `weak` | at least one of C2, C3 and C4 is missing, self-asserted, unverifiable, or attested by a party the verifier cannot identify. The verdict lists the reason per layer. |
| `role-attested` | all three are present and role-attested, and the verifier was given no list of attesting parties to check. |
| `strong` | the same, and every attesting party is on the verifier's own list of accepted attesters. |

One DID may not hold two of those three roles for the same passport, so one throwaway identity cannot be guild, guard and registry at once. `strong` describes the identity layers, not total trust in the agent. A verified completion attestation can lift C4 to `peer-attested`, never higher, and never lifts the passport's strength.

### One passport, several signers

A group that speaks as one can sign the same passport two ways, and the envelope says which.

**Counted.** `passport_meta.threshold` declares `{ k, n, signers }` and `passport_signature` carries one Ed25519 share per signer over one statement: the passport's hash, version and validity. The verifier counts distinct declared signers, and refuses a second share from one signer, a share from an undeclared DID, or a share that does not verify. This is the path that keeps names.

**FROST.** RFC 9591 with the Ed25519 ciphersuite produces one 64-byte signature that any RFC 8032 verifier already accepts, with no shares on the wire. The verdict says `quorum_scheme: frost`, and what it proves is that the group key signed this statement. It cannot prove how many shares stood behind the signature or which participants signed, because that is a property of the key material and the ceremony rather than of the bytes. A verifier that needs a shortfall or a name uses the counted path.

The group key is the relying party's own configuration, never the passport: a passport that named its own group key would attest only itself. A verifier that accepts no group keys skips every FROST envelope, which is the right default for one that has never been told which groups it trusts.

### Verification

`seshat verify` runs passport-level and per-layer checks: format, layer match, issuer, role, key resolution, signature, subject binding, layer hash, derived-from, schema, validity window, credential type, status list, card provenance, the quorum scheme, the DID document's service entries and the work record. A layer fails closed when its issuer's key cannot be resolved. Every check is reported `pass`, `fail` or `skipped`, and the check ids are a stable contract: match on the id and the status, not on the wording.

Every verdict carries `verdict_window {checked_at, max_age_seconds, valid_until, basis}`. The default window is 60 seconds, the registry's own status-list refresh interval; a caller states its own with `maxVerdictAgeSeconds`, and the verdict records which of the two it got. An expired verdict is refused rather than read as stale: the policy evaluator rejects it under the `verdict_window` rule before it reads any other rule, and a verdict that states no window is rejected the same way, because an answer of unknown age is not an answer.

| Verdict | Exit | Meaning |
| --- | --- | --- |
| `valid` | `0` | every check passed, revocation included |
| `valid-unchecked` | `2` | everything passed, revocation was not checked |
| `invalid` | `1` | something failed |

A relying party's own requirements can be supplied with `--policy <file>`; a policy that refuses a passport the verifier accepted exits `3`, so "the cryptography is fine and I still do not accept this" is its own outcome rather than a lie about the signature.

### Revocation

A layer credential may declare a `BitstringStatusListEntry`: a list identifier, an index, and the URL the signed list is served at. The verifier fetches the list, checks its signature against the issuer's card, reads the bit at the index the credential names (never one it infers), and refuses a credential whose bit is set.

A declared list the verifier cannot reach is a failure, not a skip. `--allow-unchecked-revocation` is the explicit way to accept a credential whose revocation was not checked, and the verdict then says `valid-unchecked`. Freshness is the verifier's policy: `--max-status-list-age 1h` refuses a list older than an hour, and the verdict reports both the policy applied and the age of the oldest list it read.

Revocation is opt-in at issuance. A credential that declares no status entry cannot be revoked by anyone, because no verifier has a reason to look, and the verdict says so rather than staying quiet.

### Capabilities and limits

A qualification says an agent passed an assessment. It does not answer "may this agent refund 5000", which is what a relying party asks before it lets an agent near money. C2 carries an optional `capabilities` list: named actions in this protocol's own vocabulary (`payments.refund`), each with the limits its issuer attached.

The limit lives on the passport and a request carries only what it wants to do, so no caller can raise a limit by asking. No stated limit is a refusal, not permission: a capability with no amount limit cannot answer an amount question, and the refusal names the missing limit. A limit in one currency says nothing about another.

```bash
node dist/src/cli.js capability --passport <passport.json> \
     --capability payments.refund --amount 5000 --currency EUR
```

The trust of the list is the trust of the C2 layer that stated it, so a capability in a self-issued C2 is the agent's own declaration.

### The work loop

An agreement is signed by both parties. A completion attestation is signed by the client, carried byte for byte in the worker's passport, and deliberately left out of `passport_hash`, so the worker cannot re-sign it. A verifier checks each attestation against the client's own key; one that fails makes the passport invalid, because carrying bad evidence is worse than carrying none.

Work objects are at wire version `0.2`, which adds two things:

- **A payment receipt.** `SeshatPaymentReceipt` is a signed statement about a transfer that already happened on someone else's rail: agreement, amount, currency, rail, external reference, time, and a state a reversal can turn to `reversed`. One party's signature is that party's word; a rail whose card the verifier holds from its own configuration is `role-attested`, and even that proves only that the rail says a transfer exists. `external_ref` is never checked, and a payment nobody reversed on record is not a payment that was not reversed.
- **A price that says what it includes.** `price.tax` is `inclusive`, `exclusive` or `none`, with a rate. The arithmetic is exact on the decimal strings and rounds once, half-up, so "1200 EUR" stops being ambiguous.

```bash
node dist/src/cli.js work pay --agreement <agreement.json> --keys <party.keys.json> \
     --rail card --external-ref <tx-or-payment-id> --out receipt.json
node dist/src/cli.js work payment --receipt receipt.json
```

No money is held, moved or settled here, and there is no escrow in the loop.

### Selective disclosure

Two mechanisms, both narrow.

A **tier credential** answers one question: was this worker vouched for by a client of at least this tier? A tier authority signs the worker, the tier and a commitment to the client, computed as `sha3-256("seshat:tier:v2:" + authority + ":" + tier + ":" + client + ":" + worker + ":" + nonce)`. The client's DID is an input to the commitment and never appears in the credential. The authority is trusted absolutely and can lie about the tier; the worker, the authority, the issue time and the number of credentials stay visible.

An **SD-JWT presentation** shows part of a passport: the layers you choose, with the claims you choose opened, and a key-binding proof for the audience and nonce.

```bash
node dist/src/cli.js present --keys <identity> --passport <passport.json> \
     --aud <verifier-did> --nonce <nonce> --disclose C2:claims,certifications
```

SD-JWT keeps the issuer and the subject visible, and two presentations of one credential are linkable. BBS+ is what would make them unlinkable, and it is not adopted: the maintained JavaScript library implements draft-06 of the CFRG draft, eight revisions behind, and the one that tracks the current draft calls itself a non-production reference with minimal testing. A credential format is a permanent wire commitment, so pinning one to a superseded draft is worse than not having it. [`docs/adr/0008-bbs-not-adopted-yet.md`](docs/adr/0008-bbs-not-adopted-yet.md) records the survey and what would change the decision.

### Federation

Three rules, and the first is what makes the other two safe.

1. **One home per DID.** A passport names the registry that speaks for its DID in the `seshat.home_registry` claim of its own C1, signed by the subject, because where an identity lives is a claim about the identity. A registry refuses a passport that names another registry as home, and verification refuses a DID document, served at the home, that names a different one. Resolution follows the same rule: a `did:seshat` does not resolve from the identifier alone, so `seshat did resolve` is given a document source, and the home registry is the one that serves it.
2. **A signed trust list per registry.** Each registry publishes a credential at `GET /trustlist`, signed with the key its own card publishes, naming the registries whose registrations it accepts, with a monotonic serial so a rolled-back list is caught. A verifier holds anchors and walks the lists from them, breadth first, to a bounded depth. There is no root above the anchors, because a root is the central authority this design exists to avoid.
3. **The walk goes down, not up.** Resolving from the leaf upward means fetching URLs an untrusted passport named, so a hostile passport would choose who the verifier contacts. Walking down, the only registries contacted are the ones a trusted registry named.

Disagreement is provable rather than prevented. Each registry keeps an append-only log of its registrations with signed tree heads, and `seshat monitor` compares two registries' logs; if both claim one DID, it writes a proof, and a verifier given that proof refuses the passport. A claim counts as evidence only when the registration was authorised by a key the DID holds, so a registry cannot refuse an honest DID by registering it once. A monitor serves verified proofs to its configured peers, and every receiver re-checks a proof against its own anchors and its own cards, so the carrier is never part of what a verifier trusts. What a monitor can prove is bounded by what it was shown: it hears from its configured peers, nothing is pushed to verifiers, and a single-view equivocation stays invisible.

A trust list says who vouches for a registry; it does not make the registry honest. A registry can lie about its own registrations, but only about DIDs homed with it and only to verifiers whose anchors name it, and removing it from one trust list ends that.

## Command line

`node dist/src/cli.js --help` prints every command and flag. The groups:

| Command | What it does |
| --- | --- |
| `keygen`, `issue`, `renew` | create an identity (`--recovery` declares a recovery key), issue a passport from a draft, re-issue C1 and optionally rotate a key |
| `verify`, `inspect` | verify a passport with a policy of your own, or print its claims without trusting them |
| `capability` | may this passport do this, within the limits it states |
| `present` | make or verify a presentation: chosen layers, chosen claims, bound to an audience |
| `chain verify` | check a history of passport versions: ordered, gap-free, one DID, with its Merkle root |
| `did document`, `did resolve`, `did discover` | build and sign a DID document, resolve one, or look for a home within a configured trust scope |
| `statuslist create`, `revoke`, `show`, `watch` | publish and read revocation status lists, and wait for a newer one |
| `tier issue`, `tier verify` | vouch for a client's tier without naming it |
| `work agree`, `attest`, `attach`, `verify` | the two-party work loop |
| `work pay`, `reverse`, `payment` | payment receipts and their reversals |
| `registry serve`, `register`, `verify`, `revoke`, `deactivate`, `status-entry`, `trustlist`, `backup`, `restore`, `promote` | run a registry, drive one, and promote a replica to primary |
| `monitor`, `gossip serve`, `gossip status`, `gossip publish` | compare registries' logs, and carry a proven conflict or an equivocation proof to a peer |
| `demo`, `work demo` | two agents, end to end, in one process |

## Library

The package exports the verifier and the rest of the primitives from `src/index.ts`. `verifyPassport` takes the envelope as a string or an object and returns a result with the status, the strength, a headline a person can read, the usable-until instant, the per-layer verdicts and every check.

```js
import { readFile } from "node:fs/promises";
import { verifyPassport } from "./dist/src/index.js"; // the package's entry point

const passport = await readFile("agents/quickstart/passport.json", "utf8");
const verdict = await verifyPassport(passport, { allowUncheckedRevocation: true });

console.log(verdict.status, "·", verdict.strength);
console.log(verdict.headline);
console.log("usable until", verdict.verdict_window.valid_until);
```

```
valid-unchecked · weak
VALID — weak identity: nothing outside the agent vouches for it
usable until 2026-12-19T22:31:18.000Z
```

The same surface also exports `verifyDidDocument`, `verifyTierCredential`, `verifyStatusList` and `verifyVouch`, the registry as a library, and the types each returns. A verdict may gain fields in a minor release; it does not lose them, and a check id does not change meaning.

## Registry API

The registry records DIDs, serves the cards and the status list a verifier needs, verifies passports online, and publishes its trust list and its registration log. Registration is open by design: "registered" means "known here", not "vetted".

| Route | Purpose |
| --- | --- |
| `GET /health`, `/ready`, `/metrics` | liveness, readiness (503 while draining), and counters as JSON or Prometheus text |
| `GET /did/seshat/<id>` | the registered DID document |
| `GET /statuslist`, `/trustlist`, `/card`, `/card/<did>` | the registry's status list, trust list, its own card, and the card it holds for a registered DID |
| `GET /log`, `/log/head`, `/log/entry/<i>` | the registration log with signed tree heads and audit paths |
| `GET /registry`, `/registry/<did>`, `/vouches/<did>` | records and vouches, without credential material |
| `POST /register`, `/verify` | register a passport, or verify one online with the registry's own knowledge |
| `POST /revoke`, `/revoke/self`, `/deactivate` | take a DID out of circulation |
| `POST /status/reserve`, `/status/release` | reserve or release a status bit before registration |
| `POST /vouch`, `/vouch/anchor` | record an issuer vouch |
| `GET /replication/checkpoint` | a signed snapshot for replicas; off unless a replication token is configured |

```bash
curl -s -X POST http://127.0.0.1:8080/verify \
  -H 'content-type: application/json' \
  -d "{\"passport\": $(cat agents/quickstart/passport.json)}" > verdict.json

jq '{valid, status: .offline.status, strength: .offline.strength}' verdict.json
```

```json
{
  "valid": true,
  "status": "valid",
  "strength": "weak"
}
```

Online verification adds the two things only a registry has: issuer cards the presenter did not ship, and whether the parties are known there. It also checks that the passport presented is the one registered, by hashing the credential bytes themselves, so a passport that differs only in its status entry does not pass as the registered one.

The registry authenticates signed requests at the application layer. Reservations require a signed request and a self-signed C1; `/revoke`, `/deactivate` and `/status/release` accept signed requests from authorized DIDs and the shared admin token by default, and `--admin-port` moves those four administrative routes to a separate loopback listener.

## Verification and conformance

Three things keep the wire honest.

**The conformance vectors** are 31 small files in [`conformance/vectors`](conformance/vectors) that state exactly what the protocol computes, with inputs and expected outputs side by side: hashes, a signature, the DID document signing input, the status list bit encoding, the tier commitment under both versions, a trust list and its serial, a registration possession proof, a payment receipt, a price with tax, the capability decision table, and five for the FROST threshold quorum. Some are negative cases. The runner uses nothing but Node's own `crypto` and `zlib`, so it checks the vectors rather than restating the library.

```bash
npm run conformance
```

```
31/31 vectors match
```

**A second implementation** in [`implementations/python`](implementations/python) implements the wire from the specification and the vectors alone, written by an author who did not read `src/`. CI installs it and runs it against the same vectors on Python 3.10 and 3.12, and diffs the schemas it ships against `docs/schemas`, so the two implementations cannot end up validating against different documents. A vector its runner does not know is an error there, not a skip.

```bash
python -m pip install ./implementations/python
python -m seshat.conformance conformance/vectors
```

```
29/31 PASS, 0 FAIL, 2 SKIP (strict)
not implemented here: quorum-frost-duplicate-share, quorum-frost-shortfall (see NOT_IMPLEMENTED)
```

The two it skips are the protocol-level FROST vectors: a FROST signing session produces shares only the library that ran the ceremony can consume, so an implementation that did not perform it cannot re-run it. It prints them as `SKIP` with that reason on every run, so a green build never reads as "checked twice".

**The test suite** is 686 tests. The adversarial reviews' attacks are re-run as attacks that must fail, not as prose, and a stateful fuzzer drives the registry through mixed operations while checking its invariants after every step.

```bash
npm test              # build, then the whole suite
npm run typecheck
npm run fuzz
```

CI runs the typecheck, the tests and the conformance vectors on Node 20, 22 and 24, the Python implementation on 3.10 and 3.12, the fuzzer on fixed seeds, an image build, and a `docker compose` run; a nightly job fuzzes with a wider set of seeds.

## Deployment and operations

`docker-compose.yml` runs the registry with TLS, a persistent volume and a healthcheck over HTTPS, and CI executes it rather than only reading it. [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) is the guide, with a transcript of the whole thing running on a real machine.

```bash
docker compose up -d --build
curl -fsS --cacert deploy/tls/fullchain.pem https://registry.example.org:8443/health
```

What an operator holds:

| Concern | How it works |
| --- | --- |
| Transport | `--tls-cert` and `--tls-key` serve HTTPS; `--require-https` refuses plain-HTTP registry endpoints; `--trusted-proxy` is the only way `X-Forwarded-For` is believed |
| Store | a JSON file by default, or SQLite with `--db sqlite`, behind one interface |
| Backup | `seshat registry backup --dir <dir> --out <file>` runs under the serve lock, so it copies a moment that existed; `restore` refuses while a registry is live and verifies every digest before writing |
| Health | `/health` says the process is up and what it holds; `/ready` answers 503 during a drain; `/metrics` publishes counters |
| Shutdown | `SIGTERM` stops accepting, drains in flight up to `--drain-timeout`, and the store survives |
| Replication | one writer and any number of read-only replicas pinned to the primary's DID and key, serving signed checkpoints; `seshat registry promote` needs the registry's signing key, and a disconnected old primary must be fenced or shut down before promotion |

Measured on one pinned core at concurrency 32: about 6,500 requests per second on `/health`, 7,500 on `/statuslist`, and about 750 online verifications per second, with no errors ([`docs/PERFORMANCE.md`](docs/PERFORMANCE.md)). Those bound one process on one core; they are not a capacity plan.

[`docs/RUNBOOK.md`](docs/RUNBOOK.md) is the day-two guide: it will not start, `/ready` answers 503, the lock is held, verification is slow, the status list is filling, a DID needs revoking, the admin token leaked.

## Versioning

Two things carry a version, and they move separately.

| Version | Where it lives | Changes when |
| --- | --- | --- |
| release | `package.json`, git tags | the software changes |
| wire | `seshat_version`, `seshat_work_version`, `seshat.commitment_version`, vector ids | the artifact's shape or a computation changes |

A verifier should trust the wire version in the artifact and fall back to the package version only for "which build produced this". A wire change is a contract change: a new version tag in the artifact, the old derivation kept and documented as deprecated, the old vector kept in `conformance/`, and a CHANGELOG entry naming the release that removes it. [`VERSIONING.md`](VERSIONING.md) names what is covered: the CLI, the exported verifier API, the registry's HTTP routes, the store, and the backup format.

## Licence

- **Code**: Apache License 2.0, in [`LICENSE`](LICENSE). Every source file carries an `SPDX-License-Identifier: Apache-2.0` header.
- **Specification**: [`docs/SPEC.md`](docs/SPEC.md) is CC BY 4.0. Quote it, implement from it, build on it, including commercially, with attribution.

Issues and pull requests are welcome. One logical change per pull request, tests with the code, and the conformance vectors updated whenever a computation moves.
