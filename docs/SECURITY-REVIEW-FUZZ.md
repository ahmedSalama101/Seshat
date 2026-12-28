# Security review 3: machine-generated input, and the invariants that must hold

Reviewed commit: `1e6ddd1` (branch `security-review-2`, on top of `main` at `b8160bf`).
Reviewed by: an independent agent whose job was to break the protocol with generated input, not to improve it.
Date: 2026-12-14.

**Scope.** The four verifiers a stranger's bytes reach (`verifyPassport`, `verifyDidDocument`,
`verifyStatusListCredential`, `verifyTrustListCredential`), the tier credential verifier, the
registration route, the two unauthenticated routes that take a passport, and every CLI command
that reads a file or a URL. `docs/SECURITY-REVIEW.md` and `docs/SECURITY-REVIEW-2.md` were read
first; nothing either of them reports is re-reported here.

**Method.** Mutate valid artefacts, then feed the mutants to each entry point. A fuzzer that
generates noise from nothing mostly tests `JSON.parse`, so every input here is one or two edits
away from something that verifies: flip bytes, truncate, duplicate a member, swap a type, nest
deeply, put unicode where a name goes, and put numbers at the edges of the safe integer range and
of `Date`'s range. Any input that produces a crash, a hang, an unhandled rejection, or a verdict
other than a clean valid or a clean invalid with a stated reason is a finding.

Then the invariants, stated as properties over the same corpus and asserted in
`test/security-review-fuzz-invariants.test.ts`: verification is total, deterministic, does not
mutate its input, does not change its verdict when the file is re-serialised, refuses an
ambiguous payload, does bounded work, and a registry never contradicts the offline verifier
without saying why.

Two files, and they are meant to be read together:

* `test/security-review-fuzz.test.ts` makes each failure happen and asserts it, the way the two
  earlier reviews wrote theirs: 13 tests, all green, so every claim below can be replayed.
* `test/security-review-fuzz-invariants.test.ts` asserts what must hold. **It fails on this
  commit, on purpose**: four of its eight properties do not hold. That file is the red test
  suite for the findings here.

`npm test` on this branch: 196 tests, 192 pass, 4 fail. The four failures are the four invariant
tests marked **fails** in the table below them, and they are the findings. Nothing in this review
changes `src/`.

**The one sentence that explains most of what follows.** Every verifier in this repository is
written as if the numbers and structures inside a signed credential were well formed, because
until now they always were: a credential that carries a claim the verifier cannot represent is
not a verdict, it is an exception, and an exception is the one answer the documentation says
never happens.

---

## Summary

| # | Severity | Finding | PoC |
|---|---|---|---|
| 1 | **High** | `verifyPassport` throws instead of returning a verdict on four classes of input, one of them before the signature is checked: a numeric claim outside `Date`'s range, a `layer` that is not an object, a `key_archive` that is not an array, and a payload nested 5000 deep. Unauthenticated `500` at `POST /verify`, a false "That is not a passport" at `/ui/verify`, an exception for library callers, and exit 1 at the CLI, which is the code for "invalid". | 1, 2, 3, 4, 11 |
| 2 | Medium | `verifyDidDocument` throws on a `verificationMethod` entry that is not an object, on an `assertionMethod` that is not an array, and on a deeply nested document. `POST /register` answers `500`. | 5, 6 |
| 3 | Medium | The same unbounded date conversion crashes the status list verifier, the trust list verifier, the tier credential verifier, the tree head check and `seshat statuslist show`, and for the two list verifiers it needs no valid signature at all. Reachable from a hostile registry's `/statuslist` or `/trustlist`. | 7 |
| 4 | Medium | `decodeBitstring` decompresses without a size limit, and it runs before the list is known to be valid: 348 KB of `encodedList` becomes 268 MB of bitstring, +805 MB of RSS, and the list verifies. | 8 |
| 5 | Low | A signed payload that names `layer` twice is accepted, and the layer hash is computed over the last one. The same signed bytes are a different passport to a parser that keeps the first, and RFC 8785 (the canonicalisation this protocol mandates) forbids the payload outright. | 9 |
| 6 | Low | `POST /register` and `POST /verify` answer `500` to a body that is only *missing* fields, because both index into the passport before any shape check. | 10 |
| 7 | Low | `agent_name` is any non-empty string: two spellings of the same name (NFC and NFD) are different credentials, and a RIGHT-TO-LEFT OVERRIDE passes validation and is served raw by the browser surface. | 12 |

---

## 1. High: `verifyPassport` throws instead of returning a verdict

**What I did.** Took a passport that verifies, and made one edit at a time inside the C1
credential's payload, re-signing each time with the subject's own key so the signature is valid
and cannot be the reason for a refusal.

**What happened.** Four edits replace the verdict with an exception. The verifier is not
returning `invalid`; it is throwing, and the caller gets no report at all.

| Edit | Result |
| --- | --- |
| `"iat":1e400` (also `1e21`, `9007199254740993`, `8.64e15`, `-1e400`) | `RangeError: Invalid time value` |
| `"exp"` with the same values, `"nbf"` with the positive ones | `RangeError: Invalid time value` |
| `"layer":null` | `TypeError: Cannot read properties of null (reading 'did')` |
| `"key_archive":null` (or `{}`, or a string) | `TypeError: Cannot read properties of null (reading 'find')` |
| `"layer":{"nested":[[[…5000 deep…]]]}` | `RangeError: Maximum call stack size exceeded` |

**Why it works.** Four separate sites, one per shape of input:

1. **Dates.** `src/verify.ts:249-250` assigns `verdict.issuedAt` and `verdict.expiresAt` with
   `new Date(payload.iat * 1000).toISOString()`, guarded only by `typeof === "number"`. A `Date`
   holds instants between ±8.64e15 ms, so any claim above 8.64e12 seconds (year 275760) or below
   -8.64e12 makes `toISOString()` throw `RangeError`. `src/verify.ts:340` does the same to `nbf`
   while building the `validity-window` message. JSON has no integer bound: `1e400` parses to
   `Infinity`, and `9007199254740993` parses to the double `9007199254740992`.
2. **`layer`.** `src/verify.ts:495` reads `subjectC1.did` where `subjectC1` is
   `payload.layer as C1CoreIdentity`. `decodeLayerCredential` only checks that the payload is an
   object, not that `layer` is.
3. **`key_archive`.** `src/identity.ts:11` is `c1.key_archive.find(...)`. `resolveSignerKey`
   (`src/verify.ts`) calls it on the subject's own C1 with no guard, and `validateEnvelopeShell`
   never looks inside a credential, so a payload without `key_archive` reaches it.
4. **Recursion.** `hashOf(payload.layer)` canonicalises the payload with `canonicalPart`
   (`src/canonical.ts:45,55`), which recurses once per level of nesting with no depth bound.

**The worst part is the ordering.** `issuedAt` and `expiresAt` are assigned before a single
check runs: the `signature` check is five checks further down, and these two assignments come
before `format`. So a credential whose signature is nonsense reaches the same throw. The PoC
asserts this: a JWS with a `1e400` `iat` and 86 bytes of `A` as its signature still crashes the
verifier. No key, no valid passport, one unauthenticated request.

**What it lets an attacker do.**

* `POST /verify` answers `500 {"error":"Invalid time value"}` for a request anyone can send, and
  the `/ui/verify` form answers `200` with "That is not a passport", which is false: the passport
  is well formed and signed, and the verifier simply cannot represent its `iat`. A 500 is the one
  answer a caller may read as a transport failure and retry, so a monitoring client turns one
  crafted body into a retry loop.
* A library caller that was promised a verdict gets a rejected promise. `docs/SPEC.md` §8 says a
  check that cannot run is `skipped`, never an exception; the README says "any input produces a
  verdict".
* `seshat verify <file>` prints `error: Invalid time value` and exits **1**, which `docs/SPEC.md` §8
  defines as "invalid". A script cannot tell a crash from a verdict, and the same is true of the
  deeply nested payload, which exits 1 with `error: Maximum call stack size exceeded`.

**Where to fix it.** Make `verifyPassport` total at its boundary, the way SECURITY-REVIEW §5
asked for the missing-`iat` case and did not finish:

* one helper that turns a numeric claim into an ISO string or `null`, refusing anything outside
  `Date`'s range, used at every site (see finding 3 for the full list);
* treat a non-object `layer` and a non-array `key_archive` as failed checks, the same way
  `validateLayerPayload` already does when it gets that far;
* bound `canonicalize`'s recursion depth and refuse a payload past it, because the hash of a
  payload the verifier cannot canonicalise is a failed check and not a crash. A depth limit of a
  few hundred is far past anything this schema contains.

## 2. Medium: `verifyDidDocument` throws instead of returning a verdict

**What I did.** Mutated a signed DID document: replaced `verificationMethod` entries, replaced
`assertionMethod` with an object, added a 5000-deep member.

**What happened.** `RangeError`/`TypeError` out of `verifyDidDocument`, which is `async` and does
not catch them, so the caller gets a rejected promise:

| Document | Result |
| --- | --- |
| `verificationMethod: [null]` | `TypeError: Cannot read properties of null (reading 'id')` |
| `assertionMethod: {"0": "…#assertion-1"}` | `TypeError: (document.assertionMethod ?? []).includes is not a function` |
| any member nested 5000 deep | `RangeError: Maximum call stack size exceeded` |

**Why it works.** `src/didresolver.ts:240` calls `.find((method) => method.id === …)` on an array
whose elements are never checked, `:245` calls `.includes` on a value that is only checked to be
non-undefined, and `:261` canonicalises the whole document with the same unbounded recursion as
finding 1.

**What it lets an attacker do.** `POST /register` calls `verifyDidDocument(body.did_document)`
before anything else, so one unauthenticated request with `verificationMethod: [null]` and a
`passport` that decodes answers `500`. The resolver path (`SeshatResolver.resolve`) is the same
function: a document from an HTTPS source that a hostile registry serves turns "invalid document"
into an exception, and the resolver's own contract is that an unverifiable document is
`invalidDocument` with a reason.

**Where to fix it.** Shape-check `verificationMethod` and `assertionMethod` element by element
before using them, and bound the canonicalisation depth. `DidDocument` is an interface, not a
validator, and this is the function that stands between a stranger's JSON and the rest of the
program.

## 3. Medium: the same date defect in the other verifiers

**What I did.** Put `1e400`, `9007199254740992` and `1e21` in `iat`, `exp` and `nbf` of a status
list, a trust list, a tier credential and a signed tree head, re-signing each with its own
issuer's key, and then repeated the status list and trust list cases with a signature of 86 `A`s.

**What happened.** All three throw `RangeError: Invalid time value`.

| Module | Line | Site |
| --- | --- | --- |
| `src/statuslist.ts` | 288, 291 | expired / not-yet-valid messages |
| `src/statuslist.ts` | 309 | stale-list message under a freshness policy |
| `src/statuslist.ts` | 333, 334 | `issuedAt` / `expiresAt` on the returned list |
| `src/federation.ts` | 369, 372 | expired / not-yet-valid messages |
| `src/federation.ts` | 395, 396 | `issuedAt` / `expiresAt` on the verdict |
| `src/disclosure.ts` | 269, 270, 359 | tier credential dates |
| `src/log.ts` | 282, 310 | tree head `iat`, exercised through `verifyTreeHead` |
| `src/work.ts` | 747, 749, 751 | completion attestation window (read, not exercised) |
| `src/cli.ts` | 1337, 1368, 1379, 1380 | `seshat statuslist show` |

**Why it is its own finding rather than a repeat of finding 1.** The reachability is different,
and in two of these it is worse, because **the bytes do not have to be signed by anyone**. The
conversion happens while the refusal is being written, before the errors are returned:

* in `verifyTrustListCredential`, `issuedAt` and `expiresAt` (`:395-396`) are computed before the
  `if (errors.length > 0) return` that drops the entries, and the expired/not-yet-valid messages
  (`:369`, `:372`) are built first. An unsigned trust list with `iat`, `exp` or `nbf` set to
  `1e400` throws all three ways. The PoC asserts the unsigned `iat` case;
* in `verifyStatusListCredential`, the not-yet-valid message at `:291` throws for an unsigned
  list with `nbf: 1e400`. The PoC asserts that too.

So a hostile registry's `/trustlist` or `/statuslist` response is enough, with no key and no
credential of its own.

**What it lets an attacker do.** `seshat registry trustlist --url <hostile>` exits 1 with
`error: Invalid time value` instead of reporting a bad list, `seshat verify --status-list-url` and
`seshat statuslist show --list <file>` do the same, and a registry that walks a federation chain to
a hostile trust list answers 500 rather than "that registry's list is not acceptable".

**Where to fix it.** One exported helper, `isoFromSeconds(claim, label)` returning a string or
`null`, used at every site in the table. A claim outside the range is a failed check with the
claim in the message.

## 4. Medium: a status list expands without bound

**What I did.** Built a status list credential the ordinary way, then replaced its `encodedList`
with the GZIP of 256 MB of zeros, re-signed it with the list issuer's key, and verified it.

**What happened.** `verifyStatusListCredential` returned `valid: true`, with `list.size` =
2 147 483 648 bits, from 347 912 bytes of input. Measured: 618 ms, and **RSS +805 MB** for the
transient (base64 decode, `Buffer`, `Uint8Array` copy). The PoC test uses 32 MB to keep the suite
fast; the ratio is ~700:1 and flat, so a 1 MB `encodedList` (well inside the registry's 2 MB
request-body limit) expands to roughly 700 MB, and a 3 MB one takes the process out.

**Why it works.** `src/statuslist.ts:94` is `gunzipSync(Buffer.from(encoded, "base64url"))` with
no `maxOutputLength`. Node's `zlib` accepts that option precisely for this. Two things make it
worse than a curiosity:

* the decode is not gated on the list having verified. `verifyStatusListCredential` builds its
  `errors` array, then decodes the bitstring unconditionally, so an unsigned list is enough to
  reach the allocation. The only check afterwards is `bits.length % 8 === 0`;
* `revokedIndexes` (`src/statuslist.ts:650`) loops over `list.size` one `bitAt` at a time: 187 ms
  per 4 MB of bitset, so `seshat statuslist show` on a 268 MB list spends about twelve seconds of CPU
  walking it before printing anything.

**What it lets an attacker do.** A verifier that reads a status list from a hostile registry, or
an operator who drops a list that arrived beside a passport into the directory
`FileStatusListFetcher` reads, hands the process a memory-exhaustion primitive that costs the
attacker a few hundred kilobytes. The documented offline flow (`seshat verify --status-lists <dir>`)
is exactly a directory of files somebody else produced.

**Where to fix it.** `gunzipSync(input, { maxOutputLength })` with the same bound the specification
already implies (a list SHOULD hold at least 131072 bits, and nothing legitimate is 268 MB), a
`bits.length` sanity check against that bound before the bitstring is used, and refusing the list
before decoding when it has already failed another check. The `revokedIndexes` loop should read
bytes, not bits.

## 5. Low: a payload that names the same member twice is accepted

**What I did.** Took a valid C1 payload and duplicated the `layer` member: a decoy first
(`agent_name: "Decoy"`), the real one second, so `seshat.layer_hash` matches the second. Re-signed.

**What happened.** `verifyPassport` returned `valid-unchecked`, and `result.subject.agent_name`
was `"Scribe"`. The credential verified, and the layer it reports is the one the *last* member
names.

**Why it works.** `decodeLayerCredential` is `JSON.parse` over the payload bytes, and `JSON.parse`
keeps the last duplicate. Everything downstream (the layer hash, the schema check, the subject
block in the verdict) reads that one. The signature covers the raw bytes, which contain both.

**What it lets an attacker do.** Two implementations that both follow the specification disagree
about the same signed bytes: a first-wins parser reads `"Decoy"`, computes a different
`layer_hash`, and refuses. That is the classic signature-confusion primitive: one credential, two
passports, both accepted by a conforming verifier. It also contradicts the canonicalisation the
protocol names: RFC 8785 §3.1 requires member names in an object to be unique, and every
`signing_input` in `conformance/` is RFC 8785.

**Where to fix it.** Refuse a payload whose text contains a repeated member name at any level
before it is hashed, or hash the payload bytes as received instead of re-canonicalising them. The
conformance vectors are the place to pin the refusal down, since this is exactly the class of
disagreement a second implementation gets wrong.

## 6. Low: two unauthenticated routes answer 500 to a body that is only missing fields

**What I did.** `POST /register {"passport":{},"did_document":{}}` and `POST /verify
{"passport":{}}` against a registry started in-process by the repository's own
`startRegistryServer`.

**What happened.** `500`, with the internal message in the body:

* `/register` → `{"error":"Cannot read properties of undefined (reading 'C1_core_identity')"}`
  (`src/registry.ts:1222` reads `body.passport.credentials.C1_core_identity` after checking only
  that `passport` is truthy);
* `/verify` → `{"error":"Cannot convert undefined or null to object"}` (`src/registry.ts:822`,
  `Object.values(passport.credentials)` in `enrichWithKnownCards`, which runs before
  `verifyPassport` gets the chance to say "malformed").

**Why it is a finding and not a repeat.** SECURITY-REVIEW-2 §6 reported malformed *JSON*, an
oversize body and a bad percent-escape. Those were fixed. These are bodies that parse, are small,
and are simply missing a member, which is the most likely thing a hand-written client sends.

**What it lets an attacker do.** Nothing beyond the 500 itself: it is a reliability defect and an
information leak of an internal exception string, and it makes "500 means the registry is broken"
untrue, which is what a monitoring system reads it as.

**Where to fix it.** A shape check at the top of each route: `passport.credentials` must be an
object with a string `C1_core_identity` (400/422 with a reason), and `enrichWithKnownCards` should
tolerate a passport with no `credentials` at all, because it is called before the verifier.

## 7. Low: a name is bytes, and the reader is a person

**What I did.** Issued two passports whose `agent_name` is the same word written two ways:
`Scrib\u00e9` (five characters, NFC) and `Scrib\u0065\u0301` (six, NFD). Then registered an
agent whose name carries a RIGHT-TO-LEFT OVERRIDE (U+202E) and fetched its page from the browser
surface.

**What happened.** Both passports verify as `valid-unchecked`, with different `passport_hash`
values, and `nfc.normalize("NFC") === nfd.normalize("NFC")`. So two credentials that a person
cannot tell apart name two different agents, and nothing in the report says the names are
equivalent. The registry accepted the name with the bidi override (`201`) and served it unchanged
at `/ui/agent/<did>`, where the browser renders the tail of the name reversed. The same bytes go
to a terminal through `seshat verify` and `seshat inspect`.

**Why it works.** `checkC1` (`src/schema.ts`) validates `agent_name` with `c.str(...)`: a
non-empty string and nothing more. No normalisation, no control-character check, no
`isWellFormed` check for lone surrogates (which also pass), and the UI's `escapeHtml` is an HTML
escaper, so it does not touch U+202E.

**What it lets an attacker do.** Make an agent that displays as an existing agent's name, or as a
different name, in the surfaces a person reads: the registry's page for the DID, a terminal, a
log. The DID stays authoritative and unambiguous, so this is a confusion attack on the reader and
not on the verifier, which is why it is Low. It is worth fixing because the registry page is the
one surface the project offers to a person who is not going to compare 64 hex characters.

**Where to fix it.** Refuse C0/C1 control characters, bidi overrides and lone surrogates in the
free-text fields of C1 (`agent_name`, `agent_version`) and in the strings the UI prints, and say
in `docs/SPEC.md` §6 whether a verifier compares names by bytes or by NFC. Bytes is the right
answer for a hash; the reader needs the other one.

---

## What I attacked and could not break

A clean area is a result only with the attacks that were tried, so these are the ones that
failed, and why.

**Byte-level mutation of the credential itself.** Truncating a compact JWS anywhere (1 to 59 bytes
off the end), replacing any single character with `""`, `A`, `.`, `=`, `\u0000` or `é`, and
splicing garbage into the signature segment: every one returns `invalid` with `format`,
`signature` or `layer-hash` named. `decodeLayerCredential` and `decodeCredentialHeader` check the
three-part shape and wrap `JSON.parse` in a `try`, and `compactVerify` is only reached after the
key resolves. No crash, no wrong verdict.

**Type swaps in the envelope.** Every member of the passport (`credentials`, `issuers`,
`attestations`, `passport_meta`, `update_proof`, `creator_attestation`) replaced by `null`, `[]`,
`{}`, a string and a number: `validateEnvelopeShell` and `validatePassportMeta` refuse each one
with a named field. The only exception is `credentials` being absent, which is finding 6's
`/verify` 500 rather than a verifier defect.

**Type swaps inside a signed payload, outside the ones reported.** `seshat` as an array, `layer` as a
string, `credentialStatus` as a string, `attestations` entries as non-strings: all produce a
verdict. The schema validators are hand-written but thorough, and they run before the fields they
describe are used, except for the four sites in finding 1.

**Unicode.** A NUL, a lone surrogate (`\ud800`), a RIGHT-TO-LEFT OVERRIDE, a 5000-character name
and a `did` with a fullwidth colon: no crash. The DID pattern is ASCII-hex strict, so the
fullwidth colon is refused at `assemblePassport`, which is the right answer. The names all verify,
which is finding 7: the hash is over the bytes that were signed, and a person reading the name is
not.

**Numeric edges elsewhere.** `-1`, `0`, `1.5`, `2^31`, `2^32` in `iat`/`exp`/`nbf`: verdicts, not
crashes. `statusListIndex` as `"0x10"`, `" 5 "`, `"1e3"`, `"-1"` and `"1.5"`: refused with a reason,
which is the SECURITY-REVIEW §8.6 fix holding. An index past the end of the bitset is refused by
`bitAt`. `max_path_length` as a float, a negative and a string: refused by `registryEndpoint`.

**Deep nesting below the boundary.** 200 and 1000 levels produce `invalid`, with the per-layer
`layer-hash` check failing, so the recursion limit is a cliff at a few thousand frames and not a
low ceiling that would reject legitimate input.

**Status list structure.** `encodedList` that is not GZIP, that decodes to zero bytes, to a length
that is not a multiple of 8, to `null`, to a number, and an index past the end of the bitset: each
is a refusal with the reason. A list signed by the subject is still refused (SECURITY-REVIEW §3
holding), and so is one whose `jti` disagrees with the entry that names it.

**Trust list structure.** Entries that are `null`, numbers, objects without `url`, DIDs that are
not `did:seshat`, URLs that are not HTTP(S), a `max_path_length` that is a float or a string, a
`serial` of `0`, `-1`, `1.5`, `1e400` and a string, a `lastSeenSerial` above the list's: every one
is a refusal with a reason, and the rollback check is unaffected by any of them. The one thing
that is accepted and should not matter is the same registry listed twice: both entries survive,
and a walk that visits it twice reaches the same answer.

**The invariants that do hold** (the table under "The invariants, one at a time"): determinism, no mutation of the input, and stability
under re-serialisation all held over the whole corpus, including the inputs that crash. That is
worth stating because it means the findings above are not a symptom of a verifier that keeps
state: each one is a single bad conversion, not a race.

## The invariants, one at a time

| Property | Verdict | Evidence |
| --- | --- | --- |
| `verifyPassport` returns a verdict for every input | **fails** | 18 of 54 corpus passports throw: finding 1 |
| `verifyDidDocument` returns a verdict for every input | **fails** | 3 of 5 documents throw: finding 2 |
| The same bytes give the same verdict on a second call | holds | 54 passports, checks compared one by one |
| Verification does not mutate its input | holds | JSON snapshot before and after, 54 passports |
| Re-serialising a passport does not change its verdict | holds | 54 passports, `JSON.stringify` round trip |
| A payload that repeats a member name is refused | **fails** | finding 5 |
| A status list cannot expand beyond a bound | **fails** | finding 4, 64 MB from 90 KB accepted |
| An online refusal of an offline-valid passport names its reason | holds | 5 passports, every refusal carried a reason (`credentials_match`, `unknown_issuers`, `subject not registered`) |

## Prose claims, checked one at a time

| Claim | Where | Verdict |
| --- | --- | --- |
| "Any input produces a verdict" | README, SPEC §14.3 | **False** at the library, the CLI and the service: findings 1, 2, 6 |
| A check that cannot run is `skipped`, never `pass` | SPEC §8 | True of every check that runs; the ones in findings 1 to 3 do not get that far |
| A verifier does not fetch what a passport tells it to | SPEC §11 | True for the registry's federated path (SECURITY-REVIEW §7 holding); the bytes of a list it *does* read are unbounded (finding 4) |
| A list SHOULD hold at least 131072 bits and SHOULD expire within a day | SPEC §9.1 | True, and the "at least" is the whole problem: nothing says how much more |
| Every `signing_input` and `canonical` is RFC 8785 | `conformance/README.md` | True of the vectors; the verifier accepts payloads RFC 8785 forbids (finding 5) |
| The CLI maps valid / valid-unchecked / invalid to 0 / 2 / 1 | SPEC §8 | True, and it maps a crash to 1 as well (finding 1) |
| A malformed request is a 4xx | SECURITY-REVIEW-2 §6, fixed there | True for the cases fixed there; false for a body that only omits a member (finding 6) |

## Reproduction

```
git checkout security-review-fuzz
npm install
npm test                                  # 196 tests, 192 pass, 4 fail (the invariant file)
SESHAT_TEST_PUP=1 SESHAT_TEST_PUP_ACKNOWLEDGED=yes node --test dist/test/security-review-fuzz.test.js            # 13 proofs of concept, all pass
SESHAT_TEST_PUP=1 SESHAT_TEST_PUP_ACKNOWLEDGED=yes node --test dist/test/security-review-fuzz-invariants.test.js # 8 properties, 4 fail
```

To see the date defect on its own, without the library:

```
node -e 'for (const s of [8.64e12, 8.64e12+1]) { try { console.log(s, new Date(s*1000).toISOString()); } catch (e) { console.log(s, e.name); } }'
8640000000000 -> +275760-09-13T00:00:00.000Z
8640000000001 -> RangeError
```

To see the service answer 500 with no keys at all:

```
node dist/src/cli.js registry serve --dir /tmp/reg --port 8080 &
curl -sS -X POST localhost:8080/verify -H 'content-type: application/json' -d '{"passport":{}}'
curl -sS -X POST localhost:8080/register -H 'content-type: application/json' -d '{"passport":{},"did_document":{}}'
```

## What I did not attempt

* No timing or side-channel analysis, and no review of `jose`, `node:crypto` or `node:zlib`
  themselves beyond the `maxOutputLength` gap in finding 4.
* No coverage-guided fuzzing. The corpus is deterministic and hand-directed, which is the right
  trade for a report somebody has to read, but a coverage-guided run over the same entry points
  would find more of finding 1's shape.
* No attempt to break Ed25519/X25519 or the base58btc/multicodec encoding beyond round-tripping.
* No conformance work against a second implementation: the duplicate-member question in finding 5
  is where that would start.
* Nothing against a deployed host. Every registry was started in-process on loopback by the
  repository's own `startRegistryServer`, and no request left the machine.
* The SQLite backend (`--db sqlite`) was not fuzzed; it is behind the same route handlers, so
  finding 6 reaches it, but its own statement handling was not attacked.
* No attempt to make a *valid* passport verify as valid when it should not, beyond the corpus
  above. The corpus is built by mutating valid artefacts, so a mutant that verifies is either a
  deliberate negative vector or a finding, and none of the latter appeared.
