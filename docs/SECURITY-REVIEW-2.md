# Security review 2 of Seshat v0.4

Reviewed commit: `b8160bf` (main, after the first review's fixes, the conformance suite, and the two CI commits).
Reviewed by: an independent agent whose only job was to break the protocol, not to improve it.
Date: 2026-12-14.

**Scope.** All of `src/`, all of `test/`, `conformance/`, `docs/SPEC.md`, `docs/DID-METHOD-SESHAT.md`
and the README, at the commit above. The first review (`docs/SECURITY-REVIEW.md`, on the
`security-review` branch) is read as prior art: its nine findings are re-tested, and the effort goes
into the surface that did not exist when it ran.

**Method.** Read the code, then attack it. Every finding below has a proof of concept in
`test/security-review-2.test.ts`, written the way the first review wrote its own: each test **makes
the attack succeed**, so the suite stays green and every claim can be replayed with `npm test`. The
doc comment above each test states what the correct behaviour would be, i.e. what the assertion
becomes after a fix. Nothing in this review changes `src/`.

`npm test` on this branch: 175 tests, 175 pass (169 existing + 6 proofs of concept).

**The one sentence that explains most of what follows.** The new surfaces are each checked for
internal consistency and never for standing: a log entry is checked against the log that contains it,
a possession proof against the card it names, a layer credential against the card the presenter
shipped. Each check is sound on its own terms. What is missing, in three separate places, is the
question "and why should I believe the party who is telling me this".

---

## Summary

| # | Severity | Finding | PoC |
|---|---|---|---|
| 1 | **High** | Any stranger can make any verifier refuse any passport. A throwaway registry's own log entry, combined with the victim's honest one, is accepted as proof that the DID has two homes, so `POST /verify` answers `valid: false` for a passport that is entirely valid. SPEC §16.4 says a forged proof cannot do this. | 1 |
| 2 | **High** | A captured registration possession proof can be replayed for five minutes with a different DID document, `kind` and `issuer_role`. Resolution at the DID's own home then serves the attacker's keys, and the victim cannot correct it. | 2 |
| 3 | Medium | Federated verification drops the "every issuer is registered here" check, so a passport that its own home registry refuses is accepted by a verifier that reaches that registry through a trust list. | 3 |
| 4 | Medium | The conformance suite cannot catch a change in this implementation: `npm run conformance` regenerates the vectors from the implementation before checking them, and 10 of the 11 vectors never touch `src` at all. A broken `hashOf` leaves it at 11/11. The `trust-list` vector also describes a trust list this implementation refuses. | 4 |
| 5 | Medium | First registration wins for ever. A DID is public, so anybody can register somebody else's DID at any registry with their own keys, and the possession fix then makes the holder's own registration impossible. | 6 |
| 6 | Low | Malformed requests answer `500`, not `4xx`: a malformed percent-escape in `/ui/agent/…`, a JSON body that does not parse, and a body over the 2 MB limit (which also drops the connection). A JSON body is accepted whatever its `content-type` says. | 5 |
| 7 | Low | `httpRequest` has no limit on the size of a response, and `seshat monitor` fetches whole logs: a hostile registry can make a verifier or a monitor buffer an arbitrary body. | — |
| 8 | Low | `src/http.ts` says a supplied CA is trusted "in addition to the system store". In Node, `ca` replaces the default store for that request, so a registry started with `--ca` stops trusting public certificates. Fail-closed, so this is a wrong sentence rather than a hole. | — |
| 9 | Low | `npm run conformance` rewrites the tracked files in `conformance/vectors`, so the working tree is dirty after any run and CI cannot tell a committed vector from a regenerated one. | — |

---

## 1. High — any stranger can manufacture an equivocation proof against any DID

**What I did.** I generated one throwaway `did:seshat` identity, issued a C1 card for it (self-signed,
which is all a card ever is), wrote a single log entry saying that identity had registered the
victim's DID as homed at itself, hashed it as a leaf, signed a tree head over a one-leaf tree, and
served the card at `/card` on a loopback listener. I then fetched the victim's own registration entry
from the victim's home registry, which is public at `GET /log/entry/<i>`, and put the two together as
an `SeshatEquivocationProof`.

**What happened.** `verifyEquivocationProof` returned `valid: true`. `POST /verify` on the victim's
own home registry, given that proof in `equivocation_proofs`, answered `valid: false` with
`evidence.refused: true`, while `credentials_match`, `offline.valid` and every other answer about the
passport stayed `true`. `verifyFederatedPassport` reported `equivocation: fail`. Test:
`poc: a throwaway registry's own log entry manufactures an equivocation proof for any DID`.

**Why it works.** `verifyEquivocationProof` (src/log.ts) checks, for each claim, that the registry DID
is a `did:seshat` identifier, that `claim.url` serves a card which verifies against its own signature,
that the head is signed by that key, that the entry is in the tree with its audit path, that
`entry.registry === claim.registry`, and that the two entries name different homes. Every one of those
is satisfied by material the attacker generated, because:

* a card is self-signed, so anybody can make a card for any DID (`did:seshat` commits to entropy,
  which is the premise of the whole design);
* a registry's log is its own word: nothing ties an entry to a registration record, a passport, or a
  key the DID ever had;
* nothing requires either registry to be one the verifier trusts, or to be on the chain to the DID's
  home, or to be reachable at all beyond serving `/card`.

So the proof is "two signed statements that cannot both be true" only if both registries are honest
about what they logged. One of them does not have to be.

**What it lets an attacker do.** Refuse any passport at any verifier that accepts evidence: a
registry's own `POST /verify` (which checks the evidence on both the local and the federated path), a
CLI run with `--equivocation-proof`, or a service built on `verifyFederatedPassport`. The refusal is
indistinguishable from a real one: the message names both registries and both tree sizes, and the
DID's holder has no way to show that one of the two logs was written by a party with no connection to
them. This is a denial of service on the act of presenting an identity, and it turns the one piece of
evidence in the system that is supposed to be checkable into something anyone can mint.

**Where to fix it.** A claim counts only if its registry is one the verifier already accepts: an
anchor, or a registry on the chain it walked to the DID's home. Better, corroborate the entry against
the registry that wrote it: fetch `/registry/<did>` from `claim.url` and require a record whose
`credentials_hash` matches the entry's, which is what makes the log entry a statement about a
registration rather than a statement about itself. Either rule alone kills this attack; the second
also makes a log entry mean something on its own.

---

## 2. High — a captured possession proof re-registers the DID with the attacker's document

**What I did.** Registered a DID at a registry the ordinary way, keeping the possession JWS the
client sends (`possession` in the `POST /register` body, or carried inside the DID document as
`seshat_possession` by `didDocumentForRegistration`). Then, with none of the victim's keys, replayed that
exact JWS in a second registration: same passport, a DID document of my own making (the victim's DID,
my assertion key, signed by me), `kind: "issuer"` and `issuer_role: "guild"`.

**What happened.** `201`. `GET /did/seshat/<victim>` then served my document: the victim's key was gone
from `verificationMethod` and `assertionMethod` named my key. `GET /registry/<victim>` said the DID was
an issuer with role `guild`. The victim's own registration, with its own keys and its own document, is
now a re-registration and is refused with `409`. Test:
`poc: a captured possession proof re-registers a DID with the attacker's DID document`.

**Why it works.** `PossessionStatement` is
`{typ, did, passport_hash, credentials_hash, home_registry, iat}` and nothing else. It is verified
against the card the existing record holds, which is exactly right for authorising *who* may change
the record, and it says nothing about *what* the record becomes:

* `did_document` is not covered, so the document can be swapped. `verifyDidDocument` requires only
  that the document verifies against a key it names itself, so a document with the attacker's key and
  the victim's DID passes;
* `kind` and `issuer_role` are not covered, so an agent becomes an issuer with any role;
* `iat` is compared with `Math.abs`, so a future-dated proof is accepted too, and there is no nonce,
  counter or record version, so a replay is byte-identical to the original.

The registry is plain HTTP unless `--tls-cert` is passed, and the proof travels in the request body,
so "captured" means "seen by anything on the path": a proxy, a load balancer that logs bodies, a
shared CI runner, or a client that retries through an interceptor.

**What it lets an attacker do.** Take over resolution of a DID at its home for as long as the record
stands, within five minutes of seeing one registration, without any key of the victim's. Every
verifier that resolves the DID at that registry gets the attacker's keys. Because the victim's own
re-registration is refused, the only way back is an operator editing the store by hand. The role
change is a second, quieter effect: an issuer record is what other passports are verified against.

**Where to fix it.** Put the whole registration in the statement: the hash of the canonical DID
document, the `kind` and the `issuer_role`. Compare `iat` in one direction only (a proof from the
future is not a proof), and add a nonce or a per-record version that the store bumps, so a replayed
statement no longer matches the record it is presented against.

---

## 3. Medium — federated verification forgets that issuers have to be known

**What I did.** Built a passport with a C2 credential issued by a guild DID that is registered
nowhere, shipping that guild's self-made card in `issuers`, registered it at its home registry, then
verified it twice: once at the home (`POST /verify`) and once through a second registry whose trust
list names the home.

**What happened.** At home: `valid: false`, `unknown_issuers: ["did:seshat:<guild>"]`. Through the
federation: `valid: true`, with the C2 layer worth `peer-attested`. Same passport, same registry, two
answers. Test: `poc: a passport refused at its home for an unknown issuer is accepted through
federation`.

**Why it works.** `verifyOnline` (src/registry.ts) has two paths. The local one ends with
`unknown.length === 0 && !issuers.some(...)` over the issuer records it looked up. The federated one
returns `issuers: []` and `unknown_issuers: []` unconditionally, and `verifyFederatedPassport`
(src/federation.ts) has no issuer check at all: its seven checks are about the home registry, the
chain, the binding and the status list. So the "whether the parties are known here" half of online
verification (§14.3) exists only when the passport is homed locally.

The cap on presenter-supplied cards (the fix for review 1, §1) is what keeps this from being a
"strong identity" claim: the layer is `peer-attested`, not `role-attested`. The passport is still
`valid`, which is the verdict a caller acts on.

**What it lets an attacker do.** Present, at any verifier that federates, a passport whose "attested"
layers are signed by DIDs that exist only inside the passport. The verifier that asks the home
registry directly refuses it; the verifier that walks a trust list accepts it. That inverts the
intended relationship between the two paths: federation is supposed to be the stronger answer, because
it reaches the registry that holds the record.

**Where to fix it.** In the federated path, look up each layer's issuer in the home registry's records
(or in the records of any registry on the chain) and fail the way the local path fails. If that is
deliberately not done, SPEC §16.3's table should say so next to `home-binding`, because §14.3 promises
it.

---

## 4. Medium — the conformance suite cannot see a change in this implementation

Two separate defects, both in the artifact another implementation is supposed to be built against.

**(a) `npm run conformance` regenerates what it checks.** The script is
`node conformance/generate.mjs && node conformance/run.mjs`. `generate.mjs` overwrites
`conformance/vectors/*.json` in place, and `run.mjs` then verifies those files with nothing but
`node:crypto` and `node:zlib`. Of the 11 vectors, exactly one is derived from `src`
(`did-document.json`, through `didDocumentSigningInput` imported from `dist/`); the other ten are
computed by the generator's own private copy of canonicalisation, SHA3, bit packing and JWS signing,
and checked by the runner's own private copy. Nothing in the run calls the implementation.

I measured it. Changing `hashOf` to hash a string with one trailing space, which changes every layer
hash, every `passport_hash` and every `credentials_hash` in the system, leaves `npm run conformance`
at **11/11 vectors match**. So does a change to the status list bit encoding, the tier commitment, or
the trust list shape: the vectors are recomputed by code that does not include the change. The only
thing the CI step added today proves is that `generate.mjs` and `run.mjs` still agree with each other.

The same experiment on `canonicalize` (removing the key sort) did fail one vector, `did-document`,
because the generator wrote unsorted bytes and the runner sorted them. That is the generator
disagreeing with the runner, not the suite checking the implementation.

**(b) The `trust-list` vector is not the trust list this implementation issues or accepts.**
`conformance/vectors/trust-list.json` carries `{iss, sub, iat, exp, seshat: {type, serial}, entries}`
with the type `"SeshatTrustList"`. `issueTrustListCredential` (src/federation.ts) produces
`{iss, jti, nbf, iat, exp, seshat: {type, context}, credentialSubject: {id, type, serial, registries}}`
with the type `"SeshatRegistryTrustListCredential"` and the subject type `"SeshatRegistryTrustList"`.
`verifyTrustListCredential` refuses the vector: no serial where it looks, no `registries` array, the
wrong `seshat.type`. Test:
`poc: the conformance trust-list vector is not a trust list this implementation accepts`.

A second implementer who builds to that vector will produce lists this implementation rejects, and
will reject lists this implementation produces. Since the point of the suite is that two
implementations agree, that vector is worse than no vector.

**Where to fix it.** Treat `conformance/vectors` as fixed inputs: `npm run conformance` should run
`run.mjs` only, and CI should regenerate in a separate step and fail on `git diff --exit-code`, so a
vector can only change when somebody commits the change on purpose. Make at least one vector per
primitive go through `src` (a layer hash, a passport hash, a status list byte string, a signed
credential) so that a change in the implementation fails the suite. And rewrite the trust list vector
from a credential the implementation actually issued.

---

## 5. Medium — the first registration wins for ever, and a DID is public

**What I did.** Took a DID that had never been registered anywhere, registered it at a fresh registry
with my own keys: my C1 claiming that DID, my DID document, my possession proof. Then I registered the
same DID with the real holder's keys, its own passport and its own document.

**What happened.** My registration: `201`. Resolution served my assertion key. The holder's
registration: `409`, with the reason "only a key in the card it is registered under can replace that
record". Test:
`poc: whoever registers a DID first at a registry keeps it, and the holder can never replace it`.

**Why it works.** Two deliberate decisions compose badly. Registration is open and unauthenticated
apart from self-consistency (§14.2), so the first party to present a self-consistent passport for a
DID owns the record. The fix for review 1, §2 then requires a re-registration to be signed by a key in
the card *the existing record holds*, which is the squatter's key. There is no route for the holder to
prove ownership of a DID it did not register first: `POST /register` refuses, `POST /revoke` and
`POST /deactivate` need the operator's token, and nothing in the protocol ties a DID to a key except
the card that the squatter just wrote.

A `did:seshat` identifier is a hash of entropy and it is public: it appears in every passport that DID
signed, in every log entry, and in every verifier's output. So the attacker does not have to guess
anything, and the cost is one passport and one reservation per DID.

**What it lets an attacker do.** Pre-empt a DID at a registry the victim intends to use, and make that
registry permanently unusable for that DID: the victim's passport stops verifying there
(`credentials_match: false`), resolution there serves the attacker's keys, and the only remedy is an
operator editing the store. Squatting is cheap and can be done to every DID in a directory.

**Where to fix it.** This is the honest cost of an open registry, and it may be the right trade. What
is not acceptable is that it is undocumented and unrecoverable. Either add an operator route that
clears a record (with a reason, logged), or state in §14.2 that a registry's record for a DID can be
taken permanently by whoever arrives first, and that a verifier must therefore treat a DID's home as a
choice it is trusting rather than a fact about the DID.

---

## 6. Low — malformed requests reach a `500`

Measured on a registry started in-process (test:
`poc: malformed requests reach a 500 rather than a 4xx`):

| Request | Answer | Should be |
|---|---|---|
| `GET /ui/agent/%E0%A4%A` | `500 {"error":"URI malformed"}` | 400. `decodeURIComponent` is called outside a `try` in the `/ui/agent/` route; `/registry/` was fixed for exactly this (review 1, §8.7) and the fix was not carried across |
| `POST /verify` with body `{` | `500 {"error":"request body is not valid JSON"}` | 400 |
| `POST /register` with a 3 MB body | `500 {"error":"request body is too large"}`, and the client's connection is dropped mid-write, so a keep-alive client's next request to that registry fails | 413 |
| `POST /status/reserve` with `content-type: text/plain` | `200` | the content type is never read, which is harmless but means the `content-type` is not a check anybody can rely on |
| `HEAD /health` | `404` | 200 with no body, per HTTP |
| `GET /log/entry/1e0` | served as index 1 | a path segment that is not a decimal integer should be 400 |

None of these is a break on its own. They matter because the SPEC's contract is that any input
produces a verdict, and because a `500` is the one answer a caller is entitled to treat as a transport
failure and retry, which turns a malformed request into a retry loop.

---

## 7. Low — no limit on the size of a response

`httpRequest` (src/http.ts) accumulates `chunks` until the socket ends, with no cap. Every caller is
exposed: `HttpStatusListFetcher`, `HttpDidSource`, `/health`, `/card`, `/registry/<did>`, and above all
`fetchLog`, which reads a registry's whole log into memory and JSON-parses it. A hostile registry on a
chain, or one named in a trust list, can answer with a body of any size and a verifier or a monitor
will buffer it. `seshat monitor` makes this worse by design: it fetches every log in full, because there
is no compact consistency proof (§16.4).

Fix: a byte cap per response (a few megabytes is generous for every route here) that fails the fetch
closed, and a cap on the number of entries a monitor will read.

## 8. Low — the `ca` comment is wrong

`src/http.ts` says a supplied CA is trusted "in addition to the system store", and `test/tls.test.ts`
relies on that reading. In Node, `ca` **replaces** the default trust store for the request; the
default store is used only when `ca` is not given. So a registry started with `--ca` to reach a
private-CA peer stops trusting public certificates, and a federation that mixes the two fails closed
on the public half. Fail-closed, so this is a wrong sentence in a file other people will read, not a
hole. Fix the comment or concatenate with `tls.rootCertificates`.

## 9. Low — `npm run conformance` dirties the tree

Because `generate.mjs` writes into `conformance/vectors`, every run leaves modified tracked files
behind (`conformance/vectors/did-document.json` after the canonicalisation experiment). CI cannot tell
a vector that was committed on purpose from one that was rewritten by the run it just performed. A
`git diff --exit-code` after the run would catch drift today; making `run` read-only is the real fix
(§4).

---

## What I attacked and could not break

A clean area is a result only with the attacks that were tried.

* **Replacing an existing registration (review 1, §2).** Registering a DID that is already registered,
  with a self-consistent passport of my own and a possession proof signed by my own key: `409`, and
  the existing document and card are untouched. The fix holds. (The squatting variant, §5, is a
  different attack: it needs the record not to exist yet.)
* **A forged issuer card lifting a layer to `role-attested` (review 1, §1).** A passport carrying a
  forged card for a DID the registry has a record for is refused: `enrichWithKnownCards` overwrites
  the presented card with the registry's own, and the layer signature then fails. A passport carrying
  a card for a DID nobody knows verifies only at `peer-attested`, and the passport is not `strong`.
  The `trustedCards` path does not reopen it: the set is built from cards the registry *added*, so a
  presenter-supplied card never removes the cap for the DID it forged.
* **The subject choosing its own status list (review 1, §3).** A C1 whose status entry names a list
  the subject signed is refused by `checkStatusEntry`, and one that names a list signed by a third
  party is refused when the passport declares a home registry. `statusPurpose`, a non-decimal
  `statusListIndex` and an index outside the list all fail closed.
* **Augmenting a registered passport (review 1, §4).** `credentialsHash` now covers `attestations`,
  `creator_attestation` and `update_proof`, so a work record added after registration changes the
  binding and `home-binding` fails.
* **A malformed passport making `verifyPassport` throw (review 1, §5).** A credential with no `iat`
  returns a verdict with `meta-consistency: fail`. I could not find another input that throws: the
  envelope is schema-checked before anything else, and every layer failure is a check, not an
  exception.
* **Trust list tampering, rollback and expiry.** A tampered list fails its signature; a list with a
  lower serial than one this process has seen is refused; an expired one is refused; a registry whose
  list is missing or unreachable is a chain failure, not an empty trust list. The registry's own
  `/verify` now shares the process-wide serial memory, so it notices a rollback too.
* **`max_path_length`.** A chain through a registry whose entry allows no path length stops there, and
  an entry with no `max_path_length` is treated as 0. A direct listing of the home is still reachable
  at any path length, which is correct (the constraint bounds what is *below* the listed registry).
* **Single home.** A passport naming another registry as its home is refused at registration (409),
  metadata that disagrees with C1 is refused (422), a document whose home differs is refused (422),
  and a document served at the home that names another home fails `home-resolution`.
* **TLS between registries.** A self-signed certificate verifies only when it is passed as `--ca`; a
  certificate that does not match the host is refused; `--require-https` refuses a plain-http entry
  with the URL in the message; a redirect that changes scheme is refused rather than followed.
* **The rate limiter.** The window is genuinely sliding, `X-Forwarded-For` is ignored unless a trusted
  proxy is configured, the client key is the rightmost hop that is not a trusted proxy, and a bad
  entry in `--trusted-proxy` stops start-up. I could not get a request counted against a key I chose
  without already being behind a trusted proxy that passes the header through.
* **The monitor.** A log that does not hash to its own head is an error, not a finding; an entry
  rewritten since the previous run is reported; a proof built from a forged log is caught by the
  inclusion path. The attack in §1 is not a break of the monitor: the monitor is right that two logs
  disagree. It is a break of what a verifier does with a proof it did not watch being made.
* **Escaping in the browser surface.** A DID and an agent name containing HTML are escaped in `/ui`
  and `/ui/agent/`, and the existing test for `<script>` passes. I did not find a second injection
  point, including through the reason strings on a revocation.

## What I did not attempt

* No timing or side-channel analysis, no fuzzing, and no review of `jose` itself.
* No attempt to break Ed25519/X25519 or the base58btc/multicodec encoding beyond round-tripping.
* Nothing against a deployed host: every registry here was started in-process on loopback.
* The CLI was exercised through the library and through the commands the tests use, not by hand with
  hostile arguments (a passport that is a directory, a 100 MB file, a `--status` file that is a
  symlink). That is a gap in this review, not a clean result.
* The prose audit below covers the claims I could check against code in the time available. I did not
  go through all 995 lines of SPEC.md sentence by sentence; §11 (security considerations), §13
  (selective disclosure) and §12 (the work loop) were read but not attacked beyond the tests that
  already exist.

## Prose claims, checked one at a time

| Claim | Where | Verdict |
|---|---|---|
| "a forged proof cannot make a verifier refuse an honest passport" | SPEC §16.4 | **False.** §1 of this review |
| Online verification adds "whether the parties are known here" | SPEC §14.3 | **True locally, false federated.** §3 |
| A registry MUST refuse a passport that names another home (409) | SPEC §16.1 | True (code and tests) |
| `max_path_length` defaults to 0 and is spent per hop | SPEC §16.3 | True |
| A verifier that remembers a serial refuses a lower one | SPEC §16.3 | True, and the registry's own `/verify` now remembers too |
| "A registry can leave an entry out of its log… a monitor sees only what it is shown" | SPEC §16.4 | True, and it is the honest limit |
| Deactivation is terminal and cannot be undone by re-registering | SPEC §14.5 | True (`409`, and the store throws) |
| Rate limiting is a sliding window and `X-Forwarded-For` is ignored by default | SPEC §14.7 | True |
| A redirect that changes scheme is refused | SPEC §14.6 | True |
| A card the presenter ships is the presenter's word, capped at `peer-attested` | SPEC §7.1, §11 | True, and it is what makes §3 a Medium rather than a High |
| A registration is authorised by a key, and a re-registration by the previous record's key | `src/registration.ts` header | True for *who*, false for *what*: §2 |
| "A status list a subject signed is refused" | SPEC §9.1 | True |
| "Any input produces a verdict" (`verifyPassport`) | README, SPEC §14.3 | True for `verifyPassport`; **false for the service**, which answers 500 to three classes of malformed request (§6) |
| The conformance vectors are what a second implementation is checked against | `conformance/README.md` | **Half true.** They are, for the ten that do not depend on `src`; the trust list vector describes a different format (§4b) |
| "`npm run conformance` in CI fails a PR that breaks the vectors" | CI commit `2fa6759` | **False.** The step regenerates the vectors first (§4a) |

---

## Reproduction

```
git checkout security-review-2
npm install
npm test                       # 175 tests, 175 pass, including the six PoCs
SESHAT_TEST_PUP=1 SESHAT_TEST_PUP_ACKNOWLEDGED=yes node --test dist/test/security-review-2.test.js
```

To see §4a for yourself:

```
# break the hash every credential depends on
sed -i 's|return sha3_256Hex(canonicalize(value));|return sha3_256Hex(`${canonicalize(value)} `);|' src/canonical.ts
npx tsc -p tsconfig.json && npm run conformance    # 11/11 vectors match
git checkout src/canonical.ts
```
