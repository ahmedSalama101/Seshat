# Security review 3 of Seshat: key lifecycle, signatures, and state

Reviewed commit: `b8160bf` (main: `86143e69a4bd` plus the two CI commits), on branch
`security-review-crypto-state`.
Reviewed by: an independent agent whose only job was to break the protocol, not to improve it.
Date: 2026-12-14.

**Lens.** Cryptographic and stateful. The attacker is assumed to have **captured keys** or to
**control timing and ordering**; the primitives themselves (Ed25519, X25519, SHA3-256, base58btc,
GZIP) are assumed sound and were not attacked.

**Scope.** All of `src/`, all of `test/`, `conformance/`, `docs/SPEC.md`,
`docs/DID-METHOD-SESHAT.md` and the README, at the commit above.

**Prior art.** `docs/SECURITY-REVIEW.md` (branch `security-review`) and
`docs/SECURITY-REVIEW-2.md` (branch `security-review-2`) were read first, and every finding
below was checked against them. One of the eleven findings here is a residual of an earlier finding reached through a door the
earlier review did not try (finding 8, from review 1 §3); it is labelled as such. The rest are
new. `fix/security-review-2` (`6108489`, not merged into main) was read as
well, and none of the fixes on it touch anything below.

**Method.** Read the code, then attack it. Every finding with a PoC has a test in
`test/security-review-crypto-state.test.ts`, written the way both earlier reviews wrote theirs:
each test **makes the attack succeed**, so the suite stays green and every claim can be
replayed with `npm test`. The comment above each test states what the correct behaviour is,
i.e. what the assertion becomes after a fix. Nothing in this review changes `src/`.

`npm test` on this branch: **183 tests, 183 pass** (169 existing + 14 proofs of concept). "PoC"
numbers below are the order of the tests in `test/security-review-crypto-state.test.ts`.

Every PoC generates its own throwaway keys and starts its own registry on loopback in a
`mkdtemp` directory. Nothing outside this repository was contacted, and no service was touched.

**The one sentence that explains most of what follows.** The system has one timestamp it never
reads and one document it never remembers: `key_archive[].active_until` is written by every
rotation and consulted by nothing, and a status list carries no serial, so "what a key may sign
now" and "which copy of a list is current" are both questions the verifier cannot answer even
though the answer is sitting in the object it is holding.

---

## Summary

| # | Severity | Finding | PoC |
|---|---|---|---|
| 1 | **Critical** | A retired key keeps every authority it ever had. A credential issued *after* a rotation, signed by the retired verification key, verifies; a retired assertion key authorises new updates; a DID document that promotes a retired key back to current verifies. `active_until` is written by `rotateKey` and read by no verifier, so rotation — the only remedy the protocol offers for a compromised key — retires nothing. | 1, 2, 3 |
| 2 | **High** | The home registry can never be told about a rotation: the re-registration must be signed by a key in the *existing* record's card, and the rotated key is by definition not in it (`409`). Only the retired key can complete the rotation — and that same path lets anybody holding a retired key re-register the DID with keys of their own, after which the holder cannot take it back. | 4, 5 |
| 3 | **High** | A status list has no serial and no memory. An older list the registry really signed, replayed to a verifier, makes a revoked passport `VALID` with `status-lists: pass`. The trust list already solves exactly this with a monotonic serial; the list that carries revocation does not. | 6 |
| 4 | **High** | Two registrations racing for one DID both answer `201`, and only one of them is the record. The existing record is read once, several `await`s before the write, and the write is unconditional, so the possession check is made against state the write no longer lands on. | 7 |
| 5 | **Medium** | The JSON store's lock covers `reserve()` only. `register`, `revoke` and `deactivate` rewrite the whole file from the snapshot the process loaded, so a second process on the same directory deletes records, un-revokes revoked DIDs, and rolls the trust list's serial backwards. | 8, 14 |
| 6 | **Medium** | A lock file left behind by a process killed inside a reservation stops every future registration for ever: five seconds of spinning, then `500`, with no owner, no expiry and no cleanup. | 10 |
| 7 | **Medium** | `reservedCount()` counts every registered DID twice (record plus the reservation it made first), so a registry refuses new DIDs at half its configured capacity and says the status list is full when half of it is free. | 9 |
| 8 | **Medium** | A passport that declares no home registry picks its own revocation authority: any status list, signed by any DID whose card it ships, verifies, and the card itself is never checked. A DID a registry has revoked verifies offline as `VALID`. (Residual of review 1 §3, through the door review 2 noticed but did not test.) | 11 |
| 9 | Low | A DID document carries no expiry, version or serial, and a resolver keeps no memory, so an older document replays a deactivation away and keeps retired keys in `authentication`/`assertionMethod`. | 12 |
| 10 | Low | The commitment nonce is caller-supplied with a 16-character floor and no entropy check, so an authority (or a client told to bring its own salt) can turn the one privacy property of a tier credential into a lookup table. | 13 |
| 11 | Low | The SQLite backend writes the record and the log entry in two separate transactions, and `reserve()`'s `BEGIN IMMEDIATE` has no busy timeout. No PoC: both need a crash or a second process, which a unit test cannot arrange without changing `src/`. | — |

---

## 1. Critical — a retired key keeps every authority it ever had

**What I did.** Three separate attacks, one root cause.

*(a) A C1 issued after the rotation, signed by the retired verification key.* Generated an
agent, issued its C1 (`verification-1` current), verified it. Rotated the verification key
(`verification-1` now `active_until: 2026-12-14T11:00Z`, `verification-2` current). Then, holding
nothing but `verification-1`, issued a **new** C1 dated `2026-12-14T13:00Z` — two hours after the
retirement — with that key. Test: `poc: a C1 issued after the rotation, signed by the retired
verification key, verifies`.

*(b) A retired assertion key authorises a new update.* Rotated the assertion key, renewed the
passport honestly with `assertion-2`, then chained a third version off it with an update proof
signed by `assertion-1`. Test: `poc: a retired assertion key authorises a new passport version`.

*(c) A DID document that promotes a retired key back to current.* After rotating the assertion
key, hand-built a document whose `assertionMethod` is `[#assertion-1]` and whose proof is signed
by `assertion-1`. Test: `poc: a DID document that promotes a retired assertion key back to
current verifies`.

**What happened.** All three succeed.

* (a) `verifyPassport` returns `valid: true`, and the layer's `signature` check reports
  `pass — signature verifies against the archived key`. The passport's own C1 says, in the same
  object, that the signing key was retired two hours before the credential's `iat`.
* (b) `verifyPassport` returns `valid: true` and the `update-proof` check reads
  `authenticated with assertion key assertion-1` — the retired key, named in the pass message.
* (c) `verifyDidDocument` returns `valid: true`. `POST /register` calls exactly this function, so
  a registry accepts such a document.

**Why it works.** `rotateKey` (`src/identity.ts`) closes the old key with `active_until` and
records the rotation in `key_rotation_history`. Every place that resolves a signing key uses
`findKey`, which returns **any** entry whose `key_id` matches, retired or not:

| Resolver | File | What it accepts |
|---|---|---|
| `resolveSignerKey` (layer credentials) | `src/verify.ts` | `findKey(card, fragment)` |
| update proof | `src/verify.ts` | `findKey(subjectC1, fragment)`, role checked, status not |
| creator attestation | `src/verify.ts` | `findKey(card, fragment)` |
| work agreement signature | `src/work.ts` | `findKey(card, fragment)`, role checked |
| completion attestation | `src/work.ts` | `findKey` via `resolveAttestationKey` |
| registration possession | `src/registration.ts` | `findKey(card, fragment)` |
| status list signature | `src/statuslist.ts` | `findKey(cardPayload.layer, fragment)` |
| registry card signature | `src/registry-card.ts` | `findKey(c1, fragment)` |
| tree head | `src/log.ts` | `findKey` |
| tier credential | `src/disclosure.ts` | `findKey(cardPayload.payload, fragment)` |

Nothing compares `active_until` with the credential's `iat`, with "now", or with anything else.
The only code that reads `active_until` at all is `currentKey`/`didDocumentFromC1`, and it uses
it to *choose* a key, never to *refuse* one.

The specification says the opposite, twice, in the strongest terms it has:

* `docs/DID-METHOD-SESHAT.md` §3, requirement 3: "`authentication`, `assertionMethod` and
  `keyAgreement` MUST reference only the **current** key of each role — the key record with no
  `active_until`. **A retired key verifies what it signed and authorises nothing new.**"
* `docs/SPEC.md` §3: "A verifier resolves a signing key from this archive, so a credential signed
  **before** a rotation still verifies after it" — before, not after.

So this is not a design choice being questioned: it is the stated rule, unimplemented. The
archive carries everything a verifier needs (the retirement timestamp and the credential's own
`iat`), in the object being verified, and no check uses it.

**What it lets an attacker do.** Defeat the recovery story the docs tell. `docs/SPEC.md` §11
says "a stolen verification key forges layers **until the passport is renewed with a rotated
key**; a stolen assertion key forges updates. Recovery works because the DID does not move." It
does not work: after the renewal, the stolen key still forges layers, still forges updates that
chain from the real passport, and still signs the DID documents a registry will accept. The
victim's rotation is visible in the archive and changes nothing about what the attacker can do.
A verifier has no way to prefer the new key over the old one, because both are "in the archive"
and the archive does not say which may still sign.

**Where to fix it.** Make `active_until` load-bearing, in one place, for every caller of
`findKey`: a key may sign only if `active_until === null` or `active_until >= iat` (with a
skew allowance), and a credential with no `iat` may not be signed by a retired key. Then
`verifyDidDocument` must refuse a document that names a retired key in `assertionMethod` — which
needs the document to carry the archive it claims to be current against (`seshat.key_archive` is
already there, as ids only; the ids and `verificationMethod` should be cross-checked against the
C1 the verifier holds, or against nothing and the rule dropped from the method).

A second, deeper caveat worth stating in the spec: because C1 is self-signed and its archive is
inside it, a holder of a retired key can present an archive in which the key was **never**
retired, and no offline verifier can tell. Time-bounding `active_until` therefore only protects
verifiers that already hold a newer view of the archive — a registry with a record, or a
verifier that saw the previous passport. Offline verification of a single passport cannot
enforce it at all, and the docs should say so instead of promising rotation.

---

## 2. High — the home registry cannot be told about a rotation, and the retired key keeps the record

**What I did.** (a) Registered a DID at a registry, rotated its verification key, renewed the
passport, and tried to register the renewal the documented way (`seshat renew --rotate
verification`, then `seshat registry register`, which signs the possession with the identity's
*current* verification key). Then tried again with a possession signed by the **retired** key.
Test: `poc: after a rotation the rotated key cannot re-register the DID, and the retired key can`.

(b) Then the attack that follows: completed the holder's rotation with the retired key, and
afterwards, holding **only** `verification-1`, re-registered the same DID with a C1, keys and
document of my own. Test: `poc: a captured retired verification key re-registers the DID and
locks the holder out`.

**What happened.**

* (a) The rotated key is refused: `409`, "only a key in the card it is registered under can
  replace that record: key verification-2 is not in the archive of the card this DID is
  registered under". The retired key is accepted: `201`. The documented rotation flow cannot
  update the registry; the undocumented one can, and it is the one that uses the key the holder
  was trying to stop using.
* (b) `201`. `GET /did/seshat/<id>` then serves my document: `verification-1` maps to *my*
  public key and `assertionMethod` names my assertion key. The holder's own passport answers
  `valid: false`, `credentials_match: false` at its own home registry, and its attempt to
  re-register is refused with `409` — `verification-2` is not in the card I registered. There is
  no operator route to clear a record (SECURITY-REVIEW-2 §5), so the DID is gone.

**Why it works.** `verifyRegistrationPossession` resolves the possession's key with
`findKey(authorizingCard, fragment)`, where `authorizingCard` is `previous.c1_credential` — the
card the existing record holds. Two consequences, both of them the same line of code:

1. A **rotated** key is never in the previous card, so a rotation cannot be registered. The
   comment in `src/registration.ts` says "a key rotation is the normal case"; it is the one case
   the rule cannot express, because the card that has to authorise the change is the card from
   before it.
2. A **retired** key is always in the previous card, so the key that the rotation just closed
   keeps full authority to replace the record — including with a card that drops every other key
   the DID has.

Finding 1 makes the second half unanswerable: even if the registry wanted to check that the new
C1 extends the old archive, `verifyPassport` accepts any self-consistent card, and the archive
inside it is whatever the signer wrote.

`docs/SPEC.md` §11 states the property this breaks: "replacing a record needs a key in the
card that record already holds, **so only the holder can rotate its own registration**". A key in
the card includes every retired key, and "the holder" is whoever has ever held any of them.

**What it lets an attacker do.** Take a DID over from anyone who has ever held one of its keys —
which is the definition of the threat model rotation exists for. The attack is quiet: the
attacker needs one captured key, one `POST /register`, and no interaction with the victim. It is
also final: the victim's keys are no longer in the card, so the victim cannot re-register, and
the only remedy is an operator editing the store by hand. Combined with finding 1, a stolen key
never stops working, so the window is not "until rotation" but "for ever".

**Where to fix it.** A re-registration should be authorised by the **current** key of the
previous card (or by a key that the new card proves is its successor, via a rotation entry the
verifier checks), and the new C1 must be an extension of the old archive: same DID, every old key
present with its old `active_until`, the new key added, the rotation recorded. That makes
rotation registrable by the new key and unregistrable by the old one, which is what both halves
of this finding need. Until `active_until` means something (finding 1), no check here can be
made to hold.

**The bracketed half was implemented and was wrong.** "By a key that the new card proves is its
successor" cannot work: the new card is supplied by the caller and a self-issued C1 for any DID
string is mintable by anyone, so the succession was proved by the attacker's own material and
reopened the takeover in `SECURITY-REVIEW.md` finding 2 (ninth pass, reproduced end to end). What
holds is the first half alone: a re-registration is authorised by a key the record holds, and a
rotation is reported by the key being replaced, which signs a statement committing to the new card
by hash.

---

## 3. High — a status list has no serial, so an older list replays a revocation away

**What I did.** Registered a DID at a registry, fetched `GET /statuslist` (nothing revoked),
advanced the clock, had the registry revoke the DID, and fetched the list again (bit set). Then
verified the **same passport** twice at the same instant with the same keys, handing the verifier
the earlier list once and the current list once. Test: `poc: an older signed status list replays
a revocation away`.

**What happened.**

| List handed to the verifier | Verdict | Status check |
|---|---|---|
| the current one (bit set) | `valid: false`, `invalid` | `revoked: bit 0 … is set` |
| the one from before the revocation | **`valid: true`, `status: "valid"`** | `not revoked: bit 0 … is clear` |

Both lists are genuine: signed by the registry's own verification key, inside their `exp`
window, with a `jti` that matches the identifier the passport names. Nothing is forged, no key is
needed, and no clock is moved.

**Why it works.** `verifyStatusListCredential` checks the signature, `nbf`, `exp`, and an
optional `maxAgeSeconds`. It does not check a serial, because a status list has none:
`issueStatusListCredential` writes `{iss, jti, nbf, iat, exp, seshat, credentialSubject}` and no
monotonic counter. Nothing in `checkStatusEntry`, `verifyPassport` or the CLI remembers the last
list it saw, so "older than what I already have" is not a question any of them can ask.

The codebase already knows how to solve this, and says why, for the *trust* list
(`docs/SPEC.md` §16.3): "The `serial` is Certificate Transparency's lesson in the cheap form: it
is monotonic per registry, signed inside the list, and a verifier that remembers the last serial
it saw refuses a lower one." `RegistryDirectory` keeps `seenSerials` across verifications; the
registry's own `/verify` shares a process-wide map; the CLI keeps one in a file. None of that is
applied to the list that carries the revocation bit, which is the one whose freshness decides
whether a credential is live.

The default validity window is 24 hours (`DEFAULT_STATUS_LIST_VALIDITY_SECONDS`), so the replay
window is up to a day. The mitigations that exist are opt-in and off by default: `--max-status-
list-age` (unset means "trust `exp`"), and TLS (`--tls-cert`; a registry is plain HTTP
otherwise). The library also ships `FileStatusListFetcher` and `MemoryStatusListFetcher`, and
`seshat verify --status-lists <dir>` reads whatever file is in that directory, so a verifier can
arrive with an old list without any attacker at all.

**What it lets an attacker do.** Keep a revoked or deactivated credential verifiable. The
channels that matter: an on-path attacker on the default plain-HTTP transport; any cache or
mirror in front of a registry; and any verifier that persists lists to disk between runs. The
SPEC's "nothing is cached" (§16.5) is true of the design and not of the deployment: the transport
is unauthenticated by default and the file-backed fetcher is a documented option.

**Where to fix it.** Put a monotonic `serial` inside the status list, exactly as the trust list
has one, and have `verifyStatusListCredential` take and return it so a caller can remember the
highest it has seen (a `seenSerials` map for lists, reused by `verifyPassport`, `verifyOnline`
and the CLI's `--seen-serials` file). A list with a lower serial is a rollback, not an answer.
Cheap and sufficient on its own for the replay; a default freshness policy would narrow the
window further but is a policy question, not a correctness one.

---

## 4. High — two registrations racing for one DID both answer `201`

**What I did.** Reserved a bit for a DID that was registered nowhere. Built two passports for
that DID: the holder's, and one of my own (my keys, my C1, my document, the same reserved index).
Sent both `POST /register` requests at the same time with `Promise.all`. Test: `poc: two
registrations racing for one DID both answer 201, and the attacker's record wins`.

**What happened.** **Both** requests answered `201`. One record exists afterwards; the other
caller's `201` was a statement about state that was never written. Measured separately: 30 of 30
isolated rounds answered `201` twice, and the request issued second held the record in all 30.
Under the full suite's load, 7 of 8 rounds did (the eighth lost the race for other reasons) —
which is the point: whoever writes last wins, and both were told they had won.

**Why it works.** `POST /register` reads `const previous = store.get(subject)` once, then
`await`s the possession check and `await`s the passport verification (which fetches and verifies
a status list), and only then calls `store.register(...)`, which writes unconditionally. Every
`await` is a point where the other request runs. Two requests therefore both see "no record",
both check their possession against **their own** C1 (the first-registration path), both verify,
and both write. The rule "a first registration is authorised by the key in the C1 it presents"
is sound; the assumption that "no record" is still true at write time is not.

The store cannot save the caller here, because `register()` takes no "expected previous state"
and does not re-check it: `RegistryStore.register` reads `existing` at its own start and
`SqliteRegistryStore.register` does the same, then does `INSERT … ON CONFLICT(did) DO UPDATE`
regardless of what `existing` was when the possession was checked.

**What it lets an attacker do.** Take a DID at the moment its holder registers it, and have the
holder be told it worked. The DID is public (it appears in every passport the agent signs and in
`GET /registry`), the reserved index is public (`GET /registry`), and the attacker only has to be
in flight at the same time. Against a DID that is *already* registered the rule holds (the
possession has to be signed by a key in the existing card, which the attacker does not have
unless finding 2 applies). This is the first-registration case only, and it is exactly the case
where the holder has no fallback.

**Where to fix it.** Make the write conditional on the state the check was made against:
`register({ …, expectedPrevious: null | credentialsHash })` and a store that refuses (or retries)
when the record changed in between — a compare-and-set, in both backends. The JSON store can do
it under the lock it already has; SQLite can do it with `INSERT … WHERE NOT EXISTS` or a
version column. Alternatively, do the whole check-and-write inside one lock, which the route
cannot do today because the checks are `await`ed.

---

## 5. Medium — the JSON store's lock covers reservations only, so a stale writer deletes records and un-revokes DIDs

**What I did.** Two `RegistryStore` instances on one directory — the state two registry
processes sharing a directory have — and interleaved their writes. Test: `poc: a second store
writing from a stale snapshot deletes another's revocation`, and
`poc: a stale write un-revokes a DID, and the registry then verifies it`.

**What happened.**

* A registers DID X; B registers DID Y and revokes it; A (whose snapshot predates Y) revokes X.
  After A's write, **Y's record and its revocation are gone** from the file.
* The quieter and worse variant: A reloads (via its own `register`, which takes the lock) so it
  holds Y as active; B revokes Y; A then revokes X. After A's write, Y's record **survives and
  is no longer revoked**. The status list is derived from these records, so Y's bit goes clear
  and every verifier is told Y is live. `POST /verify` for Y's passport answers `valid: true`.
* The trust list's serial rolls back the same way: B publishes serials 1 and 2, A (stale)
  publishes serial 1, and the file now says 1 — which a verifier that remembers serials reads as
  a registry rolling its trust list back (§16.3), and refuses.

**Why it works.** `RegistryStore.withLock` was added for exactly this ("so two registry processes
sharing a directory cannot lose each other's records"), and it is called from exactly one place:
`reserve()`. `register`, `revoke`, `deactivate` and `bumpTrustListSerial` mutate
`this.state` — the snapshot loaded at construction, or at the last `reload()` inside the lock —
and `touch()` writes the **whole** file from it. So any write from a process whose snapshot is
older than another process's write silently reverts that write.

`SqliteRegistryStore` does not have this particular problem (each write is a statement against
the database), which is why the JSON store is the default and the SQLite store is the optional
one — the wrong way round for a deployment with more than one process.

**What it lets an attacker do.** Nothing directly, and that is why it is a Medium and not a High:
it needs two writers, not an attacker. But its effect is a revocation rollback (a revoked DID
becomes live, at the registry and in its published list), a silent loss of registrations, and a
trust-list rollback — all of them indistinguishable, afterwards, from a registry lying. The
deployments that produce it are ordinary: a rolling restart that overlaps two processes, two
`registry serve` on one directory, a supervisor that starts a second instance before the first
has exited.

**Where to fix it.** Either take the lock in every mutating method (and re-read inside it, as
`reserve` does), or stop writing the whole file: an append-only record per DID with a
`read-modify-write` under the lock, or just make the SQLite backend the default and delete the
JSON one's claim to be safe across processes. Whichever, the comment on `withLock` should stop
promising what one method does for all of them.

---

## 6. Medium — a lock file from a crashed process stops registration for ever

**What I did.** Created `registry.lock` in a registry directory — what a process killed between
`openSync(lock, "wx")` and the `finally` leaves behind — and called `reserve()`. Test:
`poc: a lock file left by a crashed process stops every reservation for ever`.

**What happened.** `reserve()` blocks for five seconds and then throws
`PassportError: …/registry.lock has been held for 5s: another process is writing to this
registry directory`. Every later `POST /status/reserve` and `POST /register` answers `500`. The
file is never removed, so this is permanent until an operator deletes it by hand.

**Why it works.** `withLock` creates the file with `wx`, retries `openSync` in a **synchronous
busy loop** until a five-second deadline, and removes the file in a `finally`. A `SIGKILL`, an
OOM kill or a power loss inside the critical section skips the `finally`. Nothing records the
owner (no pid, no host, no timestamp), so a later process cannot tell a live lock from a dead
one, and nothing expires it. The busy loop is a second defect on its own: those five seconds are
five seconds in which the Node process serves no other request at all.

**What it lets an attacker do.** Nothing active. What it does is turn a single unlucky crash into
a registry that can no longer register anyone, with a `500` that a client will read as a
transport failure and retry — which is precisely the failure mode review 2 §6 objected to.

**Where to fix it.** Write the owner and the time into the lock file, treat a lock older than
the deadline as stale and take it over (with the rename dance that makes taking over safe), and
replace the busy loop with a real wait. Or use `flock`/`O_EXCL` plus a heartbeat.

---

## 7. Medium — every registered DID is counted twice, so a registry fills up at half capacity

**What I did.** Registered three DIDs in a fresh store and read `reservedCount()`. Then started a
registry with `maxRegistrations: 4`, registered two DIDs, and tried to reserve a third. Test:
`poc: a registry counts every registered DID twice and refuses new ones at half its capacity`.

**What happened.** Three records, `reservedCount() === 6`. Through the service: two registered
DIDs, and the third reservation answers `507`, "this registry has no free status bits left: its
list holds 131072, and 4 are reserved".

**Why it works.** `reserve()` writes a reservation for a DID that has none, `register()` then
writes the record, and **neither removes the reservation**. `reservedCount()` is
`Object.keys(records).length + Object.keys(reservations).length`, so every registered DID is
counted twice. The `507` check added for review 1 §6 uses that number, so the bound is half of
what the operator asked for, and the error message reports a number that is not the number of
DIDs.

A second, smaller mismatch in the same decision: `capacity` is
`options.maxRegistrations ?? statusListCapacity`, but `statusListCredential()` always publishes
`DEFAULT_STATUS_LIST_SIZE` bits. With `maxRegistrations` above 131072 the registry will assign an
index the list cannot hold, and `setBit` throws — `GET /statuslist` answers `500` for every
verifier at once, which is the exact failure review 1 §6 set out to prevent. No PoC: reaching it
needs 131073 reservations, and I would not add a test that writes that many. It is a
code-reading finding, stated as such.

**What it lets an attacker do.** Halve a registry's capacity, and make the operator's configured
limit mean nothing. With `maxRegistrations` set high, break the status list for everybody.

**Where to fix it.** One counter: the record **is** the reservation once it exists (drop the
reservation row on registration, or count `records ∪ reservations` as a set of DIDs), and publish
the list at `capacity` bits, or refuse a `capacity` above the list size at start-up.

---

## 8. Medium — a passport with no home registry still chooses its own revocation authority

**What I did.** Built a passport that declares **no** home registry, whose C1's status entry
names a list on `https://status.example.invalid/list` signed by a DID of mine, and shipped that
DID's card in `issuers`. Test: `poc: a passport with no home registry picks a status list and
verifies after revocation`.

**What happened.** `verifyPassport` returns `valid: true`, `status: "valid"`, and
`status-lists: pass — 1 credential(s) checked against 1 status list(s)`.

**Why it works.** `checkStatusEntry` refuses a list signed by the **subject** (review 1 §3's
fix) and refuses a list whose issuer is not the home registry **only when the passport declares
a home**. A passport with no home is accepted at registration (`POST /register` refuses a
*different* home, not the absence of one), and offline there is nothing else to compare against.
`verifyStatusListCredential` then verifies the list against a key taken from
`ctx.cards[payload.iss]` — the card the presenter shipped — and **never verifies that card
itself**, so the card need not be signed by anybody in particular; it is the presenter's word
either way. The list says what its issuer wants it to say, and the issuer is the presenter.

There is a second inconsistency on the same path: `RegistryStore.register` writes
`home_registry: this.state.registry_did` into the record unconditionally, so a passport whose C1
says it is homed nowhere is stored as a record that says it is homed here. Nothing reads the two
against each other.

This is review 1 §3 again through a different door, and review 2's "what I could not break" list
noticed the shape in passing ("refused when the passport declares a home registry") without
testing it. The new part is that the authority's card is not checked at all, so "a third party"
can be a DID that exists only inside the passport.

**What it lets an attacker do.** Keep a revoked or deactivated credential verifying offline:
register with no home, get revoked by the registry's operator, and keep presenting a passport
whose status entry points at a list the presenter signed. The verifier reports a full `VALID`
with a clean status check. A verifier that reaches the home registry is unaffected (federation
requires a declared home and `status-home` compares the list id), so this lands on offline
verification and on any registry that accepts a home-less passport.

**Where to fix it.** A credential's status must be checkable at a place the verifier chose, not a
place the presenter named. Concretely: refuse a status list whose issuer is not the credential's
issuer or the subject's declared home (and if there is no declared home, say the status is
unchecked rather than pass); and verify the card itself before using it to resolve the list's
key, so the check is at least "somebody signed this card", not "the presenter says so".

---

## 9. Low — an old DID document replays a deactivation away

**What I did.** Built a document for a DID, then a later one with `seshat.deactivated: true`, and
resolved the DID from a source serving the older copy. Test: `poc: an old DID document replays a
deactivation away`.

**What happened.** The current document resolves with `didDocumentMetadata.deactivated: true`.
The older document resolves with no error and **no** `deactivated` member at all, and
`verifyDidDocument` accepts it.

**Why it works.** A DID document carries `proof.created` and nothing else that could date it: no
`exp`, no version, no serial. `verifyDidDocument` checks internal consistency (the proof covers
the document in front of it, the proof key is the document's own current assertion key), which an
old document satisfies for ever. `SeshatResolver` keeps no memory of what it resolved before —
unlike `RegistryDirectory`'s `seenSerials` for trust lists, or the process-wide map the registry
uses for the same purpose. So a source that serves a stale copy (a file source, a mirror, a cache
in front of the registry, or an attacker in profile A/B) makes a deactivated DID resolve as live.
The same replay keeps retired keys in `authentication`/`assertionMethod`, which DID-METHOD §3
requirement 3 forbids for a current document.

The registry's own answer sets `cache-control: no-store`, which stops a compliant cache — that is
a real mitigation and worth keeping. It does nothing about a file source, a mirror, or a copy
taken yesterday.

**What it lets an attacker do.** Show a deactivated identity as active, and keep a retired key
listed as current, to any verifier that resolves over a source it did not just fetch live. In
this implementation the resolved document's keys are not used to check anything (nothing calls
`findVerificationMethod`), so the impact today is the deactivation report and the shape a
consumer will believe — which is why it is a Low and not higher.

**Where to fix it.** Give the document (or the resolution result) something monotonic: a
`serial`/`version` in `seshat`, signed, that a resolver refuses to go backwards on, the same rule
as the trust list. At minimum, state in §5 that a document has no freshness of its own and that a
resolver must fetch it live.

---

## 10. Low — the commitment nonce is caller-supplied, so the client can be recovered from the credential

**What I did.** Issued a tier credential for a client with a fixed 16-character nonce, then, as a
verifier holding the credential and a short list of candidate client DIDs, tested each candidate
against the commitment. Test: `poc: a caller-chosen commitment nonce makes the client recoverable
by brute force`.

**What happened.** The client is recovered from the credential. `verifyCommitment` returns true
for the right candidate and false for the others.

**Why it works.** `clientCommitment` is `sha3-256("seshat:tier:" || client || ":" || worker || ":" ||
nonce)` — a plain hash over two public DIDs and the nonce. Its comment says what the nonce is for:
"The nonce keeps the commitment from being a lookup table over a small set of known client DIDs,
which is what an unsalted hash would be." `newCommitmentNonce()` is 32 random bytes and is right.
But `issueTierCredential` accepts any caller-supplied `nonce` whose length is at least 16
characters, so an authority that wants a linkable commitment (or generates nonces from a counter,
a timestamp, or "bring your own salt" instructions to the client) gets one, and the credential
looks identical to one issued with a random nonce.

**What it lets an attacker do.** Break the one privacy property selective disclosure claims:
recover which client a tier credential is about, from a dictionary of DIDs. The authority is
already trusted in this design, so the realistic case is not a hostile authority but a caller
that supplies a weak nonce believing it is a salt.

**Where to fix it.** Either refuse a caller-supplied nonce unless it is 32 bytes of base64url, or
generate it always and return it (the function already returns it), or derive it from
`randomBytes` plus the caller's value so a weak input cannot weaken the output.

---

## 11. Low — the SQLite backend's record and log entry are separate transactions

Read, not tested. `SqliteRegistryStore.register` calls `reserve()` (its own `BEGIN IMMEDIATE`
transaction), then an `INSERT … ON CONFLICT DO UPDATE` (its own implicit transaction), then
`appendLog` (another). `revoke` and `deactivate` are the same shape: an `UPDATE`, then a log
insert. A crash between them leaves a record the signed log does not attest — a registration or a
revocation that the registry holds and its tree head never covers — which is the one thing the
log exists to make checkable. The JSON store does not have this problem: it writes the record and
the log entry in one object, renamed atomically. The comment on `RegistryStore.appendLog` says
"Written with the record change, so a crash cannot register without logging" — true of that
store, and the SQLite store is the one that is meant to survive crashes.

The same file's `reserve()` uses `BEGIN IMMEDIATE` with no busy timeout, so two processes
contending for the write lock get `SQLITE_BUSY` and the route answers `500`, rather than queueing
as the comment ("turns that into a 500 instead of a queue" — the fix removed the `UNIQUE`
violation and left the busy error).

**Fix.** Wrap each mutation in one `BEGIN IMMEDIATE … COMMIT` covering the record, the log entry
and the reservation, and set a busy timeout at construction.

---

## What I attacked and could not break

A clean area is a result only with the attacks that were tried.

* **A signature over bytes that are not the object.** This is the classic bug and it is not here.
  Every place a signature is checked either verifies the compact JWS and then compares the
  signed payload to a value recomputed from the parsed object (the DID document: `signed !==
  didDocumentSigningInput(document)`; work agreements: `signedTerms !== canonicalTerms`; layer
  credentials: `layer_hash === hashOf(payload.layer)`), or verifies the JWS and reads claims out
  of the same bytes. I tried to swap a payload while keeping a signature (fails the signature),
  to move a credential to another layer (fails `layer-match`), and to re-sign somebody else's
  attested content (fails `derived-from`) — all refused.
* **Canonicalisation ambiguity.** I looked for two different documents that canonicalise to the
  same bytes, which is what would let one signature cover two objects. `canonicalize` sorts keys
  with `Array.prototype.sort` (UTF-16 code-unit order, which is RFC 8785 §3.2.3), serialises
  numbers with `JSON.stringify` (ECMAScript `Number::toString`, which RFC 8785 mandates), and
  rejects `undefined`, `NaN`, `Infinity`, non-plain objects and non-finite numbers. Probes I ran
  and their results: `-0` and `0` both canonicalise to `0` (the one genuine collision, and
  unreachable — no document field is a negative zero and nothing uses `Object.is`); a JSON text
  with duplicate keys parses to the last one, so `{"a":1,"a":2}` and `{"a":2}` share canonical
  bytes (unreachable in the DID document, because the signed payload must already *be* the
  canonical form, so a raw payload containing duplicates is refused); `"\u0041"` and `"A"`
  canonicalise identically (same reason — the signed payload must equal the canonical form);
  `{a:1, b:undefined}` and `{a:1}` canonicalise identically (unreachable from `JSON.parse`). I
  found no ambiguity an attacker can reach through a JSON document.
* **Nonce reuse or prediction.** `jti` on layer credentials, status lists and tier credentials is
  `crypto.randomUUID()`; the trust list's serial is monotonic and persisted so a restart cannot
  reset it; the commitment nonce defaults to 32 random bytes (finding 10 is the caller-supplied
  path, not the default). The possession proof has no nonce at all — a replay within its window
  is possible, but that is review 2 §2, and `fix/security-review-2` already closes it by signing
  the document and the kind into the statement.
* **The Merkle log.** RFC 9162 domain separation (`0x00` leaf, `0x01` node) with the split-point
  recursion, so there is no odd-node promotion and no leaf/node confusion; `verifyInclusion` is
  the RFC algorithm and refuses `index >= size` and a path that does not consume the size. I
  could not build a second preimage or a truncated-tree proof that verifies. (Log *content* is
  still anybody's word — review 2 §1, not this.)
* **Status list bit packing.** Bit `i` is byte `floor(i/8)`, bit `i%8`, LSB first, in both
  `setBit` and `bitAt`; GZIP round-trips; an index outside the list throws and is mapped to a
  failed check, not a pass; a non-decimal index, a wrong `statusPurpose`, a mismatched `jti` and
  a list the subject signed are all refused. The rollback (finding 3) is about *which* list, not
  about what is in it.
* **Base58btc / multicodec round-trip.** A multibase string with extra leading `1`s decodes to
  the wrong length and is refused; a key of the wrong role resolves to a JWK of the wrong curve
  and `compactVerify` fails. I could not produce a string that decodes to a key of one role and
  is accepted as another.
* **A verification reading a half-written record.** The JSON store writes to
  `${file}.<random>.tmp` and renames in the same directory, so a reader sees the old file or the
  new one and never a mixture; SQLite's single-statement reads are atomic. I could not produce a
  torn read. (A *stale* read is finding 4; a *lost* write is finding 5.)
* **A crash between the store write and the status list.** There is no separate status-list
  state to fall out of step: the list is derived from `store.all()` on every publication and
  re-signed when the fingerprint of revoked/deactivated indexes changes. So this specific
  desynchronisation is not possible in the JSON store. In SQLite the desynchronisation is
  between the record and the *log*, which is finding 11.
* **Restart in the middle of a reservation.** Both backends commit the reservation atomically
  (`rename`, or one transaction), so a crash either assigns the bit or does not; the index is not
  reused for a different DID. The failure is the lock file (finding 6), not the reservation.
* **Rotating keys to escape a revocation.** Rotation rewrites C1 only; C1's status entry is
  re-declared by the agent, which is review 1 §3, and the fix holds (a list the subject signed is
  refused). Finding 8 is the home-less variant of the same question.
* **The layer-hash / passport-hash / credentials-hash chain.** Recomputing each from the parsed
  payloads and comparing is what all three do, and `credentialsHash` covers `attestations`,
  `creator_attestation` and `update_proof` (review 1 §4's fix holds). I could not add anything to
  a registered passport without changing the hash.

## What I did not attempt

* No fuzzing, no timing or side-channel analysis, and no review of `jose` itself.
* No attempt to break Ed25519, X25519, SHA3-256 or GZIP beyond round-tripping.
* No concurrency PoC across two real OS processes: finding 5 is demonstrated with two `RegistryStore`
  instances on one directory, which is the state two processes have, but I did not spawn two
  `registry serve` processes and race them. Finding 4 is demonstrated in one process, which is
  where it is reachable with no second process at all.
* No crash-injection PoC (finding 11), and no test that writes 131073 reservations (finding 7's
  second half).
* Nothing against a deployed host: every registry here was started in-process on loopback, with
  keys generated by the test.

## Prose claims, checked one at a time

| Claim | Where | Verdict |
|---|---|---|
| "A retired key verifies what it signed and authorises nothing new" | DID-METHOD §3 req. 3 | **False.** §1 of this review: it authorises everything it ever did, for ever |
| "a stolen verification key forges layers until the passport is renewed with a rotated key … Recovery works because the DID does not move" | SPEC §11 | **False.** §1: the stolen key keeps forging after the renewal |
| "a credential signed *before* a rotation still verifies after it" | SPEC §3 | True, and it is the only case the code distinguishes — by not distinguishing any |
| "replacing a record needs a key in the card that record already holds, so only the holder can rotate its own registration" | SPEC §11 | Half true: the check exists, but "a key in the card" includes every retired key (§2) and a rotation cannot be registered at all (§2) |
| "A status entry must name a list its issuer or its home registry publishes" | SPEC §11 | **False** when the passport declares no home: any issuer, any list (§8) |
| "The `serial` … a verifier that remembers the last serial it saw refuses a lower one" | SPEC §16.3 | True for the trust list; the status list has no serial, so the same attack works on it (§3) |
| "a stale list is a stale answer" | SPEC §9 | True only as far as `exp` (24 h) and an opt-in `--max-status-list-age`; an older valid list is accepted (§3) |
| "Written with the record change, so a crash cannot register without logging" | `RegistryStore.appendLog` | True for the JSON store, **false** for the SQLite store (§11) |
| "so two registry processes sharing a directory cannot lose each other's records" | `RegistryStore.withLock` | **False.** The lock covers `reserve()` only (§5) |
| "Nothing is cached, gossiped or aggregated … a verifier reads the home registry live, every time" | SPEC §16.5 | True of the design; the library ships file- and memory-backed list fetchers and the transport is plain HTTP by default (§3) |
| "The nonce keeps the commitment from being a lookup table" | `src/disclosure.ts` | True of `newCommitmentNonce()`, false of the API, which takes any 16-character nonce (§10) |
| "A verifier resolves a signing key from this archive" | SPEC §3 | True, and that is the problem: it resolves any key, in any state (§1) |

## Reproduction

```
git checkout security-review-crypto-state
npm install
npm test                       # 183 tests, 183 pass, including the fourteen PoCs
SESHAT_TEST_PUP=1 SESHAT_TEST_PUP_ACKNOWLEDGED=yes node --test dist/test/security-review-crypto-state.test.js
```

The PoCs are independent; each starts its own registry in a temporary directory and generates
its own keys. The one slow test is finding 6, which waits the five seconds the lock makes it
wait.
