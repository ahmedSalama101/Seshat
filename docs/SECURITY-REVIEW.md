# Security review of Open Agent Passport v0.3 (branch `feat/federation`)

Reviewed commit: `7d9bbe3` (head of `feat/federation`, on top of PR #1's `feat/deactivation-and-freshness`).
Reviewed by: an independent agent whose only job was to break the protocol, not to improve it.
Date: 2026-12-14.

**Scope.** The README, `docs/SPEC.md`, `docs/DID-METHOD-PANGEA.md`, all of `src/`, all of `test/`,
and PR #1 / PR #2 as they change the registry, revocation, the passport binding and federation.

**Method.** Read the code first, then attack it. Every finding below has a proof-of-concept test in
`test/security-review.test.ts`. Those tests **make the attack succeed**, so the suite stays green and
each claim can be re-run with `npm test`; the doc comment above each test states what the correct
behaviour would be, i.e. what the test would assert after a fix. Nothing in this review changes
`src/`. `npm test` on this branch: 153 tests, 153 pass (144 existing + 9 proofs of concept).

**The one sentence that explains most of what follows.** A `did:pangea` identifier is a hash of
entropy, so it commits to nothing: nothing in this system can prove that a key belongs to a DID
except a C1 credential that DID signed about itself. Every trust decision therefore reduces to
"which C1 card did I choose to believe". Two of the findings below are that choice being made for
the attacker.

---

## Summary

| # | Severity | Finding | PoC |
|---|---|---|---|
| 1 | **Critical** | Issuer cards are never signature-checked, and a card the presenter ships beats the registry's own record. A self-made passport reaches "VALID — strong identity" offline and "VALID online" at a registry, with layers attributed to a real registered guild/guard/registry DID. The same hole forges a `platinum` tier credential. | 1, 2, 8 |
| 2 | **Critical** | `POST /register` is unauthenticated and replaces an existing record. Any party can re-register any DID with its own keys: resolution then serves the attacker's DID document, the real holder's passport stops verifying, and the registry speaks for a DID it does not host. | 3 |
| 3 | **High** | The subject picks its own revocation authority. A DID deactivated at its registry reissues C1 against a status list it signed itself, and offline verification reports `VALID`, with `status-lists: pass` — not even `valid-unchecked`. | 4 |
| 4 | **High** | The registry's passport binding (`credentials_hash`) covers only the seven layer credentials. Attestations, issuer cards, `creator_attestation` and `update_proof` can be changed after registration, and the registry still reports "the passport presented is the one registered". A forged work record rides along. | 5 |
| 5 | Medium | `verifyPassport` throws `RangeError` on a passport whose credentials carry no numeric `iat`, instead of returning `INVALID`. The registry answers 500; a library caller gets an exception where it expects a verdict. | 6 |
| 6 | Medium | `/status/reserve` is unauthenticated and unbounded, and the status list is fixed at 131072 bits. Reservations also grow the JSON store without limit, and every write rewrites the whole file. | 7 |
| 7 | Medium | Request forgery: `POST /verify` makes the registry fetch any URL a submitted credential names as its status list. | 9 |
| 8 | Low | A list of smaller issues (fixed-window limiter, no cross-process store lock, no expiry on the update proof, key-id checks, loose index parsing). | — |

---

## 1. Critical — the issuer card is never verified, and the presenter's card wins

**What I did.** I took a DID that exists nowhere (`generateAgentIdentity().did`), never generated
keys for it, and built a C1 credential for that DID whose key archive holds *my* verification key.
That is the "issuer card". Then I signed C2, C3 and C4 with my own key, claiming
`iss = <that DID>` and `issuer_role = guild / guard / registry`, and put the card in
`passport.issuers`.

**What happened.** `verifyPassport` returned `valid: true`, `strength: "strong"`,
`headline: "VALID — strong identity"`, and `C2` reported `role-attested` by a DID I invented. Test:
`poc: a forged issuer card makes a self-made passport 'strong identity'`.

**Why it works.** `src/verify.ts` `resolveSignerKey()` decodes the card and checks only that
`oap.layer === "C1_core_identity"` and `iss === sub === <the DID the layer names>`. It never calls
`compactVerify` on the card. So the card's contents are attacker-chosen: the DID in it, the key
archive in it, and therefore the key the layer signature is checked against. Every layer credential
signed by "another party" is verified against a key the presenter supplied for that party.

**Online it is worse, not better.** At a registry, `enrichWithKnownCards()` adds the registry's own
copy of an issuer's C1 *only when the passport does not already carry one*:

```ts
if (enriched.issuers[issuer] !== undefined) continue;
```

So the presenter's forged card survives, the layer verifies against it, and the "are the parties
known here" check still reports that issuer as `registered: true` because it is looked up in the
store by DID, not by key. I registered a real guild DID with its real keys at a registry, then
presented a passport whose C2/C3/C4 were signed by my key and attributed to that guild: the registry
answered `valid: true`, `strength: "strong"`, `issuers: [{did: <guild>, registered: true}]`,
`cards_added: []`. Test: `poc: a registry verifies a forged layer against the presenter's card and
still reports the issuer registered`.

**The same hole in selective disclosure.** `verifyTierCredential` reads the authority's card from
`ctx.cards` and checks the same three fields, not the signature. A forged card for an authority DID
buys a `platinum` tier credential that verifies with `requiredTier: "gold"`. Test:
`poc: a forged authority card buys a 'platinum' tier credential`.

**What it lets an attacker do.** Claim any role, from any DID, to any offline verifier, and to a
registry that has that DID registered. The README's headline property — "the verifier derives a trust
level from who signed, so a claim an agent makes about itself can never be read as one somebody else
confirmed" — is false: an agent can produce a passport in which every layer is signed by itself and
every layer reads `role-attested`. `docs/SPEC.md` §11 already says a card is only self-signed and
`role-attested` means "someone else signed this"; that is one step short of the truth, because the
card is not even required to be self-signed. Anyone's card for anyone's DID is accepted.

**Where to fix it.** Verify the card as a credential (signature against its own archive, as
`verifyRegistryCard` and `verifyStatusListCredential` already do), and when a verifier holds its own
binding for a DID — a registry record — that card must win and the presented one must be refused if
it differs. Note that this closes the impersonation of a *specific known* DID only. The general case
needs a binding between DID and key that the verifier did not receive from the presenter, which §11
already says does not exist yet.

---

## 2. Critical — anyone can replace anyone's registration

**What I did.** Registered a victim DID with the victim's own keys and DID document. Then, holding
none of the victim's keys, registered the *same* DID again with a C1 signed by my key and a DID
document I signed with my own assertion key. `POST /register` answered `201`.

**What happened.**

* `GET /did/pangea/<victim>` now serves *my* document: the `verificationMethod` list is my key and
  the victim's key is gone.
* `POST /verify` with the victim's own registered passport now answers `valid: false`,
  `credentials_match: false`. The legitimate holder has been locked out of its own identity at its
  own home.

Test: `poc: anyone can replace another DID's registration, and resolution follows`.

**Why it works.** `RegistryStore.register()` (and the SQLite equivalent, `ON CONFLICT(did) DO UPDATE
SET c1_credential = excluded.c1_credential, did_document = excluded.did_document, ...`) overwrites
the record for an existing DID. The route's only guards are: the passport verifies (which it does,
being self-consistent), the DID document verifies (signed by the key inside the forged C1), the home
registry agrees, and the status bit matches — and every one of those is satisfied by material the
attacker generated. There is no check that the caller holds the key the *previous* record named.
Nothing authenticates the registration at all beyond self-consistency, which is the same property a
forgery has.

**What it lets an attacker do.** Take over the identity of any registered agent or issuer at any
registry: serve its own keys as the DID's document, make the real holder's passport fail, and — if
the target was an issuer — break every passport that issuer ever signed (a denial of service on
everyone who relied on it). Combined with finding 1 it is not even necessary: the attacker can forge
the layers without touching the record. But this one also destroys the legitimate record.

**Where to fix it.** A re-registration must be authorised by the key the existing record names (a
signature over the new passport's hash by the previous C1's verification or assertion key), or
registration must be a one-time act with an explicit rotation path. "The passport verifies" is not
an authorisation.

**Closed, reopened, and closed again.** The first closure required the proof of possession to be
signed by a key in the record's card. A later pass then made rotation registrable by the *new* key,
on the strength of a card the caller shipped, and that reopened this finding in full: the card only
has to be a self-issued C1 for the same DID string, which anyone can mint, so a stranger could
retire the record's key in a card of its own and replace the record. Reproduced in the ninth pass
with nothing but the public DID, the public status index and the registry's DID - no victim key at
any step. The successor path is gone: a rotation is reported by the key being replaced, which signs
a statement that commits to the new card by hash, so the record is what says the new key follows the
old one. Tests: "a self-issued card cannot hand a DID's key to a successor the record never named",
and "poc: after a rotation the rotated key cannot re-register the DID, and the retired key can".

---

## 3. High — the subject chooses its own revocation authority

**What I did.** Registered an agent, had the registry deactivate it, confirmed the passport is
refused against the registry's own list (`valid: false`). Then the agent signed a status list of its
own, issued by itself, with its own bit clear, and reissued C1 with `credentialStatus` pointing at
that list instead of the registry's.

**What happened.** `verifyPassport(renewed, { statusLists })` returned `valid: true`,
`status: "valid"` and `status-lists: pass`. Not `valid-unchecked`: a full `VALID` with revocation
"checked". Test: `poc: a deactivated agent reissues C1 against its own status list and verifies
offline`.

**Why it works.** `checkStatusEntry` fetches whatever `credentialStatus.statusListCredential` names
and verifies the list's signature against `ctx.cards[list.iss]`. The subject's own C1 is always in
`ctx.cards`, so a list the subject signed verifies perfectly. Nothing requires the list's issuer to
be the credential's issuer, the home registry, or any party the verifier trusts. `renewPassport` will
happily write any `credentialStatus` the subject asks for, and the README documents that path
(`renew --status <entry>`) as the normal way to declare one.

**What it lets an attacker do.** Any agent under a verifier's nose keeps verifying after revocation
or deactivation, offline, with a clean status check, by pointing at a list it controls. The README's
"deactivation is enforced where it can be seen" is therefore true only for verifiers that check the
home registry's own list (the federated path's `status-home` check is correct and does refuse this).

**Where to fix it.** Bind the list to the home registry: a status entry must name the list its home
registry publishes (the federated check already knows how), or the list's issuer must be the
credential's issuer and the verifier must have that binding from somewhere other than the passport.
At minimum, an offline verdict whose status list was signed by the subject should not read
`status-lists: pass`.

---

## 4. High — the registry's binding does not cover the attestations

**What I did.** Registered a passport. Then forged a work record on it: a second identity I control
as the "client", an agreement both parties signed, a completion attestation, and the client's card —
and attached the attestation to the *registered* passport.

**What happened.** `credentialsHash()` was unchanged, `POST /verify` answered
`credentials_match: true` ("the passport presented is the one registered"), and the offline verdict
counted `1` completion attestation at `peer-attested`. Test:
`poc: a registered passport can be augmented with a forged work record and still match the
registry's binding`.

**Why it works.** `credentialsHash()` hashes only `passport.credentials`. `attestations`,
`issuers`, `creator_attestation` and `update_proof` are outside it. The federated `home-binding`
check and the registry's `credentials_match` both use that hash and both describe the result as "this
exact passport". The work record is the one part of a passport whose trust level can be lifted by a
third party's signature, and it is exactly the part the binding does not cover. (It also means a
registered passport can gain *issuer cards* after registration — harmless only because of finding 1,
which makes cards worthless anyway.)

**What it lets an attacker do.** Add work history to an already-registered passport without
re-registering, and have both the registry and the federated verifier call it the registered
passport. Combined with finding 1, the "client" need not exist.

**Where to fix it.** Hash the whole envelope that matters (credentials + attestations +
creator_attestation + update_proof, canonically), or state plainly that the binding is over the layer
credentials only. The current wording in `verifyFederatedPassport` ("holds this exact passport") is
stronger than what is checked.

---

## 5. Medium — a malformed passport makes verification throw

**What I did.** Signed a C1 credential with no `iat` claim (and no other layers), with a
`passport_meta` that is otherwise well formed.

**What happened.** `verifyPassport` rejected with `RangeError: Invalid time value` instead of
returning a verdict. Test: `poc: a credential with no iat makes verifyPassport throw a RangeError`.

**Why it works.** `verify.ts` computes

```ts
const issued = result.layers.filter((l) => l.present && l.issuedAt).map(...);
const expectedIssued = new Date(Math.min(...issued)).toISOString();
```

`Math.min()` of an empty list is `Infinity`, and `new Date(Infinity).toISOString()` throws. `iat` is
not required by `validity-window` (which requires `exp` and `nbf`), so a credential without it gets
that far. The registry's request handler catches the throw and answers `500`; the `/ui/verify` form
shows "That is not a passport".

**What it lets an attacker do.** Turn every `POST /verify` (and every library call) on a crafted
input into a 500. On its own that is a robustness bug; it matters because the documented contract is
"any input produces a verdict" and because a 500 is the kind of answer a caller may treat as a
transport failure and retry or skip.

**Where to fix it.** Treat missing/absent layer timestamps as a failed check and guard the empty
case. `verifyPassport` should be total: it is the one function a stranger calls with attacker bytes.

---

## 6. Medium — unbounded reservations, fixed-size list

**What I did.** Read `reserve()` and `issueStatusListCredential()` against each other.

**What happens.** `POST /status/reserve` is unauthenticated, assigns the next integer forever, and
persists a reservation per DID in `registry.json` (rewriting the whole file each time). The status
list, however, is fixed at `DEFAULT_STATUS_LIST_SIZE = 131072` bits, and `setBit` throws for any
index at or past that. So the 131073rd reservation makes `GET /statuslist` throw, and every
verifier that fetches the list then fails closed: the whole registry's registrations become
unverifiable at once. Test: `poc: a bit past the list's capacity cannot be published, and nothing
bounds reservations` (demonstrates the throw; the request cost is 131072 calls at 120/min ≈ 18 hours,
or far less if the operator raised the limit).

Before that point, the JSON store grows by one record per reservation and is fully rewritten on every
write, so the same endpoint degrades the service well before it breaks it.

**Where to fix it.** Bound `reserve` to the list's capacity (and grow the list with it), authenticate
it, or expire reservations. The list size and the index counter must be one decision.

---

## 7. Medium — the registry fetches a URL the passport chooses

**What I did.** Submitted a passport homed at a DID that is not this registry, whose C1 declares a
status entry pointing at `http://127.0.0.1:<port>/latest/meta-data/iam/security-credentials/`, and
ran a listener on that port.

**What happened.** The registry made the request. Test: `poc: POST /verify makes the registry fetch a
URL named in the passport`.

**Why it works.** In the federated branch, `verifyOnline` builds
`new ChainStatusListFetcher([fetcher, new HttpStatusListFetcher()])`, and the HTTP fetcher dereferences
whatever `statusListCredential` says. The comment in `federation.ts` says a verifier "never asks a
passport where to look" — true for registries, not for status lists.

**What it lets an attacker do.** Use any registry as a request-forgery primitive against its own
network: cloud metadata endpoints, internal admin panels, other services on localhost. The response
body is not returned, but the error text is (`could not fetch ... returned 500`), and timing is
observable, so it is a usable internal port/endpoint scanner. `HttpStatusListFetcher` also accepts
`http://` and does not restrict hosts.

**Where to fix it.** Fetch a status list only from an origin the verifier already trusts (the
credential's issuer's home registry, or the registry that issued the credential), refuse loopback and
link-local targets, and cap redirects.

---

## 8. Low — smaller things, in the order I would fix them

1. **The rate limiter is a fixed window** (`RateLimiter.check`), so a client can spend the full
   budget twice across a window boundary: ~2× the intended rate. `X-Forwarded-For` is not honoured at
   all, which is the safe direction — there is no spoof bypass, only the boundary. (PR #2's own notes
   say this is the next fix; recording it because I confirmed it, not because it is news.)
2. **The registry's own `/verify` never remembers trust-list serials.** `seenSerials` is only passed
   when a caller supplies it; the route passes `anchors` alone. So the rollback check works for the
   CLI (`--seen-serials`) and for a library caller who opts in, and does nothing for the service's own
   answers.
3. **The JSON store has no cross-process lock.** `persist()` is an atomic rename, which is correct
   within one process, but two registry processes sharing a directory (a restart overlapping a
   rolling deploy, two `registry serve` on one dir) silently lose each other's records. The SQLite
   store's `reserve()` is also read-modify-write across three statements without a transaction, so two
   processes can be handed the same index and the `UNIQUE` constraint turns into a 500.
4. **The update proof has no validity window.** `signUpdateProof` writes `iat`/`exp`; `verifyPassport`
   checks `typ`, `iss`, `prev`, `next` and the signature, and never `exp`. A proof from any time in
   the past authenticates any update whose hashes match.
5. **`verifyDidDocument` does not require the proof key's id to be under the document's DID.** It
   checks `controller === document.id` and that the id is in `assertionMethod`, so a document can name
   `did:example:anything#assertion-1` as its assertion key. Harmless today because nothing else reads
   those ids, but it is a DID-document shape a consumer will believe.
6. **`statusListIndex` is parsed with `Number(...)`.** `"0x10"`, `" 5 "` and `"1e3"` are all accepted
   as integers; a status entry should be a decimal string of digits.
7. **`/did/pangea/<anything>` returns 404 with the echoed identifier**, and `/registry/<did>` uses
   `decodeURIComponent` outside a try (a malformed `%` sequence becomes a 500 rather than a 400).

---

## What I attacked and could not break

A clean area is a result only with the attacks that were tried, so these are the ones that failed,
and why:

* **Forging or editing a layer credential.** Changed a payload after signing → `layer-hash` fails.
  Moved a credential to another layer → `layer-match` fails. Re-signed without the key → `signature`
  fails. Replaced the `kid` with another key id in the same archive → resolves to a different key and
  the signature fails. Signature verification uses the bytes of the compact JWS itself, and
  `layer_hash` is recomputed from the payload, so the classic "sign a hash of something else" bug is
  not here.
* **Re-signing somebody else's attestation** (`oap.derived_from`). Refused unless the re-signer is the
  original issuer, and then the layer hash must still match. Correct.
* **Self-attestation.** `iss === sub` is refused for completion attestations, and `signWorkAgreement`
  refuses a party that is not in the terms, so a worker cannot be its own client.
* **Circular attestations.** Two DIDs vouching for each other are discounted when the verifier is
  handed the counterparty attestations; with none, the report says "independence not checked" rather
  than pretending. As documented. (Finding 1 makes the *cards* forgeable, but the loop itself is
  handled.)
* **Getting a revoked or deactivated passport accepted against the registry's own list.** Refused, and
  it is the baseline my finding 3 breaks.
* **Trust-list tampering and rollback.** A tampered list fails its signature; a list with a lower
  serial than one already seen is refused. Both are covered by `test/federation.test.ts` and I
  re-ran them.
* **A registry speaking for a DID homed elsewhere.** `POST /register` refuses a foreign home, and
  `verifyFederatedPassport` refuses a document whose home differs. (Finding 2 defeats it differently:
  it makes the attacker the DID.)
* **Using a listed registry as a bridge it did not agree to.** `max_path_length` and
  `--max-chain-depth` are applied per hop; an entry with no `max_path_length` stops the walk.
* **Status list tampering, expiry, and outage.** A bad signature, a stale list under
  `--max-status-list-age`, an index outside the list, and a 404 all fail closed.
* **`passport_meta` tampering.** Moving `issuing_registry` without touching C1 fails
  `registry-binding`; editing the dates fails `meta-consistency`; editing `passport_hash` fails the
  recomputation.
* **Rotating keys to escape a revocation.** Rotation rewrites C1 only, and C1's status entry is
  re-declared by the agent — which is finding 3, not a separate break.

## What I did not attempt

* No timing or side-channel analysis, no fuzzing, and no review of `jose` itself.
* No attempt to break the Ed25519/X25519 primitives or the base58btc/multicodec encoding beyond
  round-tripping.
* No cross-implementation conformance work (that is the other half of what the user asked for), and no
  attempt to attack the W3C submission material.
* Nothing against a deployed host: everything here ran against registries started in-process on
  loopback, with the code at the commit above.
