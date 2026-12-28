# Security review 3 of Seshat v0.4 — privacy and resource exhaustion

Reviewed commit: `b8160bf` (main, after reviews 1 and 2 and the conformance suite), on branch
`security-review-privacy-dos`.
Reviewed by: an independent agent whose only job was to break the protocol, not to improve it.
Date: 2026-12-14.

**Scope.** All of `src/`, `test/`, `conformance/`, `docs/SPEC.md`, `docs/DID-METHOD-SESHAT.md` and
the README. `docs/SECURITY-REVIEW.md` (branch `security-review`) and `docs/SECURITY-REVIEW-2.md`
(branch `security-review-2`) are read as prior art: their findings are not repeated, and where an
earlier fix turns out to be inert or incomplete that is stated as a new finding.

**Lens.** Two areas nobody had looked at: **privacy** — what the tier credential, the status list
and the registry's own records reveal — and **resource exhaustion** — what one unauthenticated
request can make a verifier, a registry or a monitor do.

**Method.** Read the code, then attack it. Every finding below has a proof of concept in
`test/security-review-privacy-dos.test.ts`, written the way both earlier reviews wrote theirs: each
test **makes the attack succeed**, so the suite stays green and every claim can be replayed with
`npm test`. The comment above each test states the correct behaviour, i.e. the assertion it becomes
after a fix, so the file doubles as the regression suite for the fixes. Nothing in this review
changes `src/`. Every key is a throwaway generated in-process, every server is started on loopback
by the test, and nothing outside the repository is contacted.

`npm test` on this branch: **192 tests, 192 pass** (175 existing + 17 proofs of concept).

**The one sentence that explains most of what follows.** Every input this system accepts from a
stranger is checked for *what it claims* and never for *how much work it is asking for*: a
compressed status list, a log, a reservation and a commitment are each unbounded in size, count or
duration, and the tier credential's one privacy mechanism is built out of a pointer to the thing it
is hiding.

---

## Summary

| # | Severity | Finding | PoC |
|---|---|---|---|
| 1 | **High** | A passport makes a verifier decompress an arbitrary GZIP buffer. A 1.77 MiB credential expands to 1 GiB and the process is `SIGKILL`ed in 2.1 s with no verdict: `gunzipSync` is called without `maxOutputLength` and the decoded bitstring has no ceiling. | 1, 2, 3 |
| 2 | **High** | The status-list origin allow-list that review 1 §7 added is inert on the federated path. `statusListOrigins` is filled in by the chain walk and never handed to `HttpStatusListFetcher` as `allowOrigins`, and `seshat verify --registry` passes neither, so the passport chooses the URL the verifier fetches. | 4, 5, 6 |
| 3 | **Medium** | Every `/log`, `/log/head` and `/log/entry/<i>` request rehashes the entire log: ~11 µs per entry, synchronously, per request, unauthenticated (1.1 s at 100 000 entries). `/log` returns the whole log in one body (60 MiB at 100 000 entries) and the monitor buffers it, because nothing caps a response. | 7, 10 |
| 4 | **Medium** | Reserving a status bit is unauthenticated, permanent, and shares one counter with registration: a stranger fills the list and the registry can never register a DID again, while `/health` keeps saying `ok`. Each reservation also rewrites the whole state file, so filling the list is ~700 GiB of writes. | 8, 9 |
| 5 | **Medium** | The tier credential's `seshat.attestation_id` re-identifies the client the credential exists to hide: it names a public attestation whose `iss` is the client's DID, and `verifyPassport` reports that DID as `work.attestations[].issuer`. | 16 |
| 6 | **Medium** | The commitment's stated properties are false in both directions. Two credentials for the same (client, worker) never share a commitment (so repeat clients cannot be counted, as SPEC §13.3 says they are), and the commitment does not bind the authority or the tier, so the same nonce under two independent authorities yields the same identifier. | 12, 13 |
| 7 | **Medium** | The commitment's hiding rests entirely on nonce entropy that the protocol does not require, the code does not check beyond `length >= 16`, and the credential does not attest. With a plausible nonce the commitment is a dictionary over the DIDs `GET /registry` publishes. | 14 |
| 8 | **Medium** | Any DID can be a tier authority and the verifier has no way to say which authorities it accepts: `VerifyTierCredentialOptions` has no trusted-authority set, and the CLI reads the authority's card from a passport the presenter supplies. A worker self-issues `platinum` and every check passes. | 15 |
| 9 | Low | `expectedSubject` is optional, so a tier credential about a different worker verifies as valid unless the caller remembers to bind it. | 17 |
| 10 | Low | Malformed input still reaches a `500`, now with an internal exception's text: a deeply nested JSON body on `/verify` answers `500 {"error":"Cannot convert undefined or null to object"}`. (Same class as review 2 §6, new input.) | 11 |

---

## 1. High — one passport makes a verifier decompress an arbitrary buffer, and the kernel kills it

**What I did.** I built a status list credential whose `encodedList` is GZIP of 1 GiB of zeros
(1 391 542 bytes, base64url), served it from a loopback server, wrote a passport that is entirely my
own (my identity, my self-signed C1, my key) whose only interesting field is
`credentialStatus.statusListCredential` pointing at my server, and ran the CLI the way a person
checks a passport somebody emailed them:

```
seshat verify passport.json --registry did:seshat:<anchor>@http://127.0.0.1:<port>
```

**What happened.** `{"code":null,"signal":"SIGKILL"}` after 2 148 ms. No verdict, no error message,
no output at all: the process was killed by the kernel for memory. The same passport with a 256 MiB
bomb instead of 1 GiB produces a valid verdict in which the "status list" is 2^31 bits
(`verdict.list.size === 256 MiB * 8`), so the expansion is not a side effect of a failure — it is
the list the verifier accepted. Tests: `poc: a correctly signed 464 KiB status list decodes to
256 MiB, and the verdict says so`, `poc: the bitstring decoder has no output limit at all`.

**Why it works.** `decodeBitstring` (src/statuslist.ts) is

```ts
raw = gunzipSync(Buffer.from(encoded, "base64url"));
```

with no `maxOutputLength`, and `verifyStatusListCredential` accepts whatever comes back as long as
its length is a positive multiple of 8 bytes. The published list is 16 KiB; nothing anywhere states
a ceiling. GZIP's best ratio is ~1032:1, so the input size is not a limit: a 2 MB credential is
about 1.5 GB of memory, and the credential can be fetched over HTTP where there is no body limit at
all (review 2 §7: `httpRequest` has no response cap).

The order is wrong as well. `decodeBitstring` runs *after* the signature check in the source but
unconditionally: the block that verifies the issuer's key pushes errors into an array and the
inflate runs regardless, so an unsigned status list with a four-byte "signature" is inflated before
anyone asks who wrote it. Test: `poc: an unsigned status list is inflated before its signature is
looked at` — it asserts on the error only a decoded 3-byte bitstring can produce.

**What it lets an attacker do.** Kill any verifier process that will look at a passport: `seshat verify
--registry`, any service built on `verifyFederatedPassport`, and any registry that federates to a
registry which serves such a list at its own origin (a registry on the trust chain, or a compromised
one). One request, one credential, no keys of anybody's. On a long-running service this is a remote
process kill; on a laptop it is a lost session and possibly a swap storm.

**Where to fix it.** `gunzipSync(buffer, { maxOutputLength: N })` with `N` a documented ceiling (a
few megabytes is generous for a 16 KiB list), a matching check on `bits.length` in
`verifyStatusListCredential`, and a `maxAgeSeconds`-style option so the ceiling is the verifier's
choice rather than the issuer's. Move the inflate behind the signature check while you are there.

---

## 2. High — the origin allow-list is inert, so the passport still chooses what the verifier fetches

**What I did.** Gave `verifyFederatedPassport` a passport whose status entry names my server, once
with no options, once with `statusListOrigins` set to an origin that is *not* mine.

**What happened.** Both times my server was asked for the list. Test:
`poc: a passport makes a federated verifier fetch a status list from an origin it never named`
(asserts `hits === 1` then `hits === 2`). The CLI behaves the same way, measured end to end in
`poc: seshat verify --registry fetches the passport's status list from an origin it was not told to
trust`.

**Why it works.** Review 1 §7 added `allowOrigins` to `HttpStatusListFetcher` so that "a verifier
that was handed a passport must set this: otherwise the passport chooses what the verifier fetches".
The registry does set it (`verifyOnline` builds its own `ChainStatusListFetcher` over a fetcher with
`allowOrigins: statusListOrigins`). But `verifyFederatedPassport` itself builds

```ts
new HttpStatusListFetcher({ timeoutMs, ca })
```

and never passes `allowOrigins`. The `statusListOrigins` option is a `Set` the chain walk *fills in*
(line 858) and which nothing ever reads for a decision. `seshat verify --registry` passes neither the
option nor a fetcher. So the mitigation exists, is documented in the code comment above it, and is
dead on both the library and the CLI path.

**What it lets an attacker do.** A passport becomes a request-forgery primitive aimed at whatever
the verifier can reach — the classic use is a link-local or cloud metadata address, plus the
decompression bomb in §1, plus using the verifier as an anonymous proxy with a signed request
attribution ("the registry verified this passport" while the request went wherever the passport
said). Test: `poc: the origin set the registry fills in bounds where a list comes from, not how big
it may be` shows the set *is* honoured when it is wired up, and only bounds the origin, never the
size.

**Where to fix it.** Pass `allowOrigins: options.statusListOrigins` in `verifyFederatedPassport`,
make the option required when the caller has not supplied its own `statusLists`, and pass the chain
origins from the CLI.

---

## 3. Medium — every log request rehashes the whole log, and one small request buys a large answer

**What I did.** Registered one DID at a registry, re-registered it 1000 times (one possession proof
each; the same DID can append as many entries as it likes), then timed `/log/head`, `/log` and
`/log/entry/0`.

**What happened.** ~11 µs of synchronous CPU per entry per request: 1 000 entries cost ~12 ms,
10 000 cost 184 ms, 100 000 cost 1 126 ms (measured outside the suite with the same functions).
`/log` at 100 000 entries is a 60 MiB body. Test:
`poc: every /log, /log/head and /log/entry request rehashes the whole log, so cost grows with log
size` asserts the per-entry cost on all three routes.

**Why it works.** `treeHead()` (src/registry.ts) does

```ts
const entries = store.logEntries();
const leafHashes = entries.map(leafHash);   // canonicalize + SHA-256, every entry
const root = merkleRoot(leafHashes);
```

on **every** request to `/log`, `/log/head` and `/log/entry/<i>`. The signed head is cached; the leaf
hashes are not, even when the answer is identical to the last one. `leafHash` canonicalizes the
entry first, so it is the expensive part.

**What it lets an attacker do.** Grow the log with one DID (each re-registration is one signature)
and then ask for a head. One 20-byte request occupies the event loop for a second at 100 000
entries, so a client inside the 120/minute rate limit can keep a registry permanently saturated, and
`/log` hands out 60 MiB per request — a bandwidth amplifier of about 3 000 000:1 against a 20-byte
request. The monitor is the natural victim: `fetchLog` reads the whole log into memory and
`JSON.parse`s it (test: `poc: the monitor buffers a log of any size, because nothing caps a
response`, 40 000 entries, ~9 MiB body, no complaint), and `merkleRoot` then rebuilds the tree.

**Where to fix it.** Cache `leafHashes` keyed on `treeSize` alongside `cachedHead`, page `/log`
(entries are append-only, so a `?from=<i>&count=<n>` is trivial), and cap both the response size in
`httpRequest` and the number of entries a monitor will read.

---

## 4. Medium — a stranger fills the status list, and the registry can never register a DID again

**What I did.** `POST /status/reserve` with 32 throwaway DIDs at a registry started with
`maxRegistrations: 32`, then tried to register a real DID with a real passport and a real proof of
possession. Then I measured what each reservation costs the store.

**What happened.** The 33rd reservation answered `507`. The real DID could not reserve
(`507`) and could not register (`422`, "no reserved status entry"). `/health` still answered
`ok: true`. On the JSON store, 800 reservations wrote 27 MiB — 34.5 KiB per ~20-byte request, which
rewrites the whole state file (the file grows linearly with reservations, so the total is quadratic —
at the published capacity of 131 072 bits it is ~700 GiB of writes, and the last reservation parses
and rewrites an ~11 MiB file synchronously). Tests: `poc: a stranger reserves every status bit and the
registry can never register anyone again`,
`poc: every reservation rewrites the whole registry file, so filling the list is quadratic work`.

**Why it works.** Three deliberate decisions compose badly. `POST /status/reserve` is open and
unauthenticated (it has to be: the bit must exist before the passport that names it). The capacity
is shared between reservations and registrations (`capacity = maxRegistrations ?? statusListCapacity`,
and `reservedCount()` counts both), which is what makes a full list mean "no new DIDs" rather than
"no new bits". And a reservation is never released: there is no route, no expiry, and no
`release()` on either store. `RegistryStore.reserve` ends in `touch()` → `persist()`, which rewrites
every record and the whole log.

Verification is unaffected — the published list still holds all 131 072 bits and every existing DID
still verifies — so this is a denial of *registration* rather than of verification. That is the
answer to "can anyone else still verify": yes, and that is what makes the attack quiet.

**What it lets an attacker do.** Close a registry to new DIDs for ever, for the price of 131 072
requests (about 18 hours from one address at the default 120/minute, minutes from a handful). No
record is created, nothing is logged, and an operator looking at `/health` sees a healthy registry.
Because a registry is where a DID's home is, this also decides which registries are usable at all.

**Where to fix it.** Require a proof of possession to reserve (it is one signature, and the client
already has the key), release a reservation that never becomes a record after a stated period, add
an operator route to clear one, and make the store append rather than rewrite.

---

## 5. Medium — the tier credential's `attestation_id` names the client it hides

**What I did.** Ran the ordinary work loop: a client and a worker sign an agreement, the client
attests completion, the attestation lands in the worker's passport, and a tier authority issues a
gold tier credential for that pair with `attestationId` set to the attestation's `jti` (which is what
the field is for, and what `seshat tier issue --attestation` does). Then I looked at the worker's public
passport and the credential, with no keys and no access to either party.

**What happened.** `verifyPassport(workerPassport).work.attestations[0].issuer` is the client's DID,
and it is the attestation whose `credentialId` equals the tier credential's `seshat.attestation_id`.
The credential alone does not contain the client DID (`tierCredentialLeaksClient` holds); the pair of
public objects does. `formatVerifyReport` prints it as `client did:seshat:…` for every attestation.
Test: `poc: the tier credential's attestation_id names a public attestation that names the client`.

**Why it works.** `CompletionAttestationPayload.iss` *is* the client's DID — that is the whole point
of an attestation — and the agreement it carries repeats it as `terms.client_did`. The tier
credential is the one object in the system that is not supposed to name the client, and it carries
the id of an object that does. SPEC §13.3 lists five things the mechanism does not protect; this is
not one of them, and §13.1 presents `attestation_id` as an ordinary field.

**What it lets an attacker do.** Anyone who holds a tier credential and the worker's passport —
which is the normal way a worker presents "a gold client vouched for me" — reads the client's DID
off the attestation the credential points at. The privacy mechanism is defeated by its own binding,
and a verifier that trusted the commitment to keep the client anonymous has been misled about what
it is holding.

**Where to fix it.** Bind the credential to the attestation by a hash that is salted with the same
nonce as the commitment (so the pointer is as opaque as the client), or drop `attestation_id` from
the credential and let the authority keep the mapping. If it stays, §13.3 has to say that a tier
credential published next to the passport it belongs to names the client.

---

## 6. Medium — the commitment's stated properties are false in both directions

**What I did.** Issued two tier credentials for the same client and the same worker through the
library and through `seshat tier issue`, then issued one credential from a second, independent authority
with the same nonce.

**What happened.** Two credentials for the same pair carry **different** commitments (fresh 32-byte
nonce per call, `options.nonce ?? newCommitmentNonce()`), so nothing can count repeat clients and a
verifier that treats distinct commitments as distinct clients over-counts. And the same nonce under
two different authorities yields the **same** commitment, because the hash input is
`"seshat:tier:" + client + ":" + worker + ":" + nonce` and contains neither `iss` nor `tier` nor
anything else about the credential. Tests: `poc: two tier credentials for the same client and worker
never share a commitment, so repeat clients cannot be counted`, `poc: the same nonce under two
different authorities yields the same commitment, so two authorities can be joined`.

**Why it matters.** SPEC §13.1 says "the nonce is generated per (client, worker) pair", and §13.3
says "two attestations from the same client to the same worker share a commitment, deliberately:
that is how repeat clients are counted. The same client across different workers is not linkable."
Neither sentence describes this code: there is no per-pair nonce store anywhere in `src`, so the
first property cannot happen, and because the commitment is not bound to the authority, the
guarantee it does give ("this commitment is the same client-worker pair") holds *across authorities
that were supposed to be independent*. A client that keeps its nonce (it is told to; the CLI writes
it to `<credential>.nonce` for the authority to hand over) gets one identifier that two unrelated
authorities will both compute, so a verifier holding a credential from each can join them and
conclude the same client vouched for the same worker twice — which is exactly the cross-party
correlation §13.3 says the design does not do.

**Where to fix it.** Decide which property is wanted and state it. If repeat clients are to be
counted, the nonce has to live in a per-pair store the authority keeps (and §13.3 should say the
authority must keep it and what a leak of it costs). If they are not, §13.3 should say that every
credential is an unlinkable pseudonym and that no counting is possible. Either way, bind `iss` (and
`tier`, and the attestation) into the commitment so two authorities cannot compute the same value.

---

## 7. Medium — the hiding rests on nonce entropy nothing requires or checks

**What I did.** Issued a tier credential with a nonce an authority could plausibly choose by mistake
(`"2026-12-14T10:00Z"`, 16 characters, which is exactly the documented minimum), then attacked it as
a stranger with only public data: `GET /registry` from the client's registry, plus 20 random DIDs as
noise.

**What happened.** One SHA3 per candidate recovered the client exactly:
`clientCommitment(did, worker, nonce) === commitment` for the client and for nothing else. Test:
`poc: a 16-character nonce turns the commitment into a dictionary over the registry's public DID
list`.

**Why it works.** `clientCommitment` checks `nonce.length >= 16` and nothing else. Entropy is not
required, is not attested, and cannot be seen by a verifier: a 32-byte random nonce and a padded
counter produce commitments of the same shape. The candidate set is free — `GET /registry` lists
every DID a registry holds, and a passport names its registry — so the cost of opening a commitment
is one hash per registered DID.

**What it lets an attacker do.** Recover the client behind a tier credential whenever the authority
reuses, derives or pads a nonce. That is a realistic mistake (the natural implementations are a
counter, a date, or `sha3(client_did)`), and the failure is silent: the credential verifies, the
summary still says "the client is not named", and nothing in the protocol gives the verifier a way to
notice.

**Where to fix it.** Require at least 32 bytes of entropy in the nonce and say so in the protocol, or
have the authority sign a commitment to a fresh nonce so a reused one is detectable. A
`verifyCommitment` that could tell a strong nonce from a weak one is not possible; a documented
minimum and a `newCommitmentNonce()`-only issuance path is.

---

## 8. Medium — the worker can be its own tier authority, and the verifier cannot say otherwise

**What I did.** Issued a `platinum` tier credential with `authorityDid = worker.did` and the
worker's own verification key, then verified it with the worker's own card, which is what the CLI
does (`seshat tier verify --authority <passport>`, where the passport is whatever the caller was
handed).

**What happened.** `valid: true`, `tier: platinum`, `authority === subject`, every check `pass`. The
summary reads `platinum client (unnamed, commitment …), vouched by <the worker>`. Test:
`poc: the worker is its own tier authority and the credential verifies as platinum`.

**Why it works.** `VerifyTierCredentialOptions` is `{ credential, ctx: { cards }, expectedSubject?,
requiredTier?, expectedAttestationId?, now?, clockSkewSeconds? }`. There is no set of authorities the
verifier accepts, and `ctx.cards` is whatever the caller happens to hold — in the CLI, that is the
passport whose path was typed on the command line. So the only question asked is "did this DID sign
this credential", and the answer is always yes when the presenter made both.

This is the same shape as two findings the earlier reviews already fixed for layer credentials:
review 1 §1 ("a card the presenter shipped proves nothing about the DID it names", fixed with
`trustedCards` and the `peer-attested` cap) and review 2 §3 (the federated path forgetting that
issuers have to be known). The newest feature, whose entire value is "a party the verifier already
trusts said so", has neither defence.

**What it lets an attacker do.** Claim any tier to any verifier that does not independently know
which authorities matter. Since §13.3 already concedes "the authority is trusted absolutely", the
missing half is not trust in the authority — it is the verifier's ability to *name* it.

**Where to fix it.** Add `trustedAuthorities: string[]` (or a predicate) to
`VerifyTierCredentialOptions`, refuse a credential whose `iss` is not in it, refuse
`iss === sub`, and make the CLI take the authority's card from a source the caller named rather than
from a passport path. Then §13.1's "a party the verifier already trusts" is something the code can
express.

---

## 9. Low — a tier credential about a different worker verifies as valid

**What I did.** Issued a gold credential about worker B and verified it with no `expectedSubject`,
the way `seshat tier verify --credential <f> --authority <passport>` does when `--worker` is omitted.

**What happened.** `valid: true`, `subject` is B. Test: `poc: a tier credential about one worker
verifies with no complaint when the caller forgets to bind the subject`.

`expectedSubject` is optional and the CLI only sets it when `--worker` is given. A verifier that
holds a credential and a passport for the worker it cares about can be shown a valid credential about
somebody else and read the tier as the worker's. Fix: make the subject binding required, and make
`--worker` required when verifying a credential that is meant to be about a worker.

---

## 10. Low — a malformed body still reaches a 500, now with an internal exception's text

**What I did.** Posted a 700 KB deeply nested JSON body (`{"passport":{"a":{"a":…}}}`) to `/verify`
on a loopback registry.

**What happened.** `500 {"error":"Cannot convert undefined or null to object"}`. Test:
`poc: malformed input still reaches a 500, and a deeply nested body reports an internal TypeError`.
Same class as review 2 §6 (malformed requests answer 500 rather than 4xx), new input, and it leaks
the shape of an internal failure. Fix: the shell check should answer 400 with a sentence about the
input, and the catch-all should not echo `error.message`.

---

## What I attacked and could not break

A clean area is a result only with the attacks that were tried.

* **Deep JSON nesting as a stack or memory bomb.** `canonicalize` is recursive and throws
  `RangeError: Maximum call stack size exceeded` above ~5 000 levels, and its `path` strings are
  built by concatenation, so a nested value is O(depth²) in transient string bytes. I could not
  reach it from outside: every path that canonicalizes attacker JSON (a credential payload, a log
  entry in an equivocation proof) first needs a signature or a verifying tree head, and the 2 MB body
  limit caps the depth at something `JSON.parse` handles. Measured: a 300 000-deep object body on
  `/verify` answered `500` in 129 ms and `/health` answered `200` in 2 ms immediately afterwards; an
  800 000-deep array body on `/status/reserve` answered `400` in 273 ms. The event loop was never
  held, so the recursion is a latent hazard rather than a live one.
* **A very long header.** 20 KiB and 100 KiB headers are refused with `431` by Node before any
  handler runs. Nothing to fix.
* **An oversized body.** The 2 MB limit holds (`500`, review 2 §6). The consequence I did find is
  client-side: the handler answers without draining the request, so the unread remainder of the body
  is parsed as the start of the next request on the same keep-alive connection, and that request
  hangs until the client times out. I hit it accidentally and reproduced it; it makes an oversized
  body a way to wedge a shared connection pool, and it is worth a `request.destroy()` after the
  refusal.
* **ReDoS.** Every regular expression in `src` is anchored, uses bounded quantifiers and has no
  nested repetition (`DID_PATTERN`, `KEY_ID_PATTERN`, `ISO_DATETIME`, `DECIMAL`, `CURRENCY`,
  `SHA3_HEX`, the URL prefixes, the status index `/^[0-9]+$/`). I ran each against five
  megabyte-scale adversarial inputs (one repeated character, a megabyte-long DID, a repeated
  timestamp, a repeated `1.`): every pattern finished in under 3 ms. `statusListFileName`'s
  `[^A-Za-z0-9._-]+` is linear too.
* **Verification after the list is full.** The fill attack in §4 does not stop verification: the list
  is still published at full size and every existing DID still verifies. I checked both the offline
  path and the registry's own `/verify`.
* **Reserving a bit for somebody else's DID.** Harmless in itself — the DID gets the same bit when it
  registers, and the bit is not a secret. The harm is only the shared capacity, which is §4.
* **The client DID leaking into a tier credential.** `tierCredentialLeaksClient` returns `false` for
  every issuance path I could reach (library, CLI, with and without an attestation). The leak in §5
  is not in the credential; it is the pointer the credential carries.
* **Two passports from the same agent.** They are linked by `did`, by the C1 key archive (including
  `active_from`/`active_until`, so rotation times are public) and by `creator_did`. That is by
  design — a DID *is* the link — and I found no second, unintended one. What a verifier learns that
  the holder did not intend is in the work section: every completion attestation names its client,
  which is what §5 turns into a leak when a tier credential points at one.
* **The rate limiter, TLS, trust-list rollback, deactivation, the equivocation path.** Not re-tested
  here; review 2 covers them and nothing in this review's findings depends on them, except that the
  120/minute limit slows §4's fill attack to ~18 hours from a single address without preventing it
  from several.

## What I did not attempt

* No timing or side-channel analysis beyond the cost measurements in §3 and §4.
* No fuzzing; the parser probes were hand-written.
* No review of `jose` itself.
* Nothing against a deployed host: every registry and every hostile server here was started
  in-process or as a child process on loopback, inside the test suite.
* The registry-as-victim variant of §1 (a registry that federates to a registry serving a bomb at its
  own origin) was reasoned from the code rather than measured end to end: the registry builds its own
  fetcher with `allowOrigins`, so it is exposed to a registry on its trust chain rather than to any
  URL a passport names. The measured kill is the CLI's, which shares the rest of the path.

## Reproduction

```
git checkout security-review-privacy-dos
npm install
npm test                        # 192 tests, 192 pass, including the 17 proofs of concept
SESHAT_TEST_PUP=1 SESHAT_TEST_PUP_ACKNOWLEDGED=yes node --test dist/test/security-review-privacy-dos.test.js
```

To see §1 for yourself, outside the suite (it takes ~2 s and about 1 GiB of memory):

```
node /tmp/probe/crash2.mjs      # prints {"code":null,"signal":"SIGKILL"}
```

which is `seshat verify passport.json --registry <anchor>` against a passport whose status list is a
1.77 MiB GZIP of 1 GiB of zeros.

## Prose claims, checked one at a time

| Claim | Where | Verdict |
|---|---|---|
| "The nonce is generated per (client, worker) pair and given to the client" | SPEC §13.1 | **False.** Per *call*; there is no per-pair store. §6 |
| "Two attestations from the same client to the same worker share a commitment, deliberately: that is how repeat clients are counted" | SPEC §13.3 | **False.** They never share one. §6 |
| "The same client across different workers is not linkable" | SPEC §13.3 | True, and it is the only linkability property the design actually has — it says nothing about the same client across *authorities*, where the commitment is identical. §6 |
| "A verifier sees the tier, the worker, the authority and the commitment; it learns nothing about which client" | SPEC §13.1 | True of the credential; **false** of the credential plus the passport it is published beside. §5 |
| "The authority is trusted absolutely" | SPEC §13.3 | True, and the verifier has no way to choose which authority it trusts. §8 |
| "Metadata is not hidden. The worker's identity, the authority, the issuance time and the number of credentials are all visible" | SPEC §13.3 | True. |
| A status list is a fixed 131 072 bits, and a full registry says so cleanly | SPEC §14, `src/registry.ts` | True, and the clean `507` is what makes §4 quiet. |
| "A status list a verifier fetches from a URL the passport chose" is prevented | review 1 §7 fix, `HttpStatusListFetcher` comment | **False** on the federated and CLI paths: the allow-list is never wired up. §2 |
| "A verifier that was handed a passport must set this" (the origin allow-list) | `src/statuslist.ts` | It cannot: the federated path builds the fetcher itself and ignores the option. §2 |
| "Any input produces a verdict" | README, SPEC §14.3 | True for `verifyPassport` on a bounded input; **false** for a status list, where the input decides how much memory the verdict costs. §1 |
| The monitor "reads the logs of several registries, check each one against its own signed head" | `src/log.ts` | True, and it will read any amount of them. §3 |
