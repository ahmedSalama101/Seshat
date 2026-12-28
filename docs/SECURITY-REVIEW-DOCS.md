# Security review: the written word against the running code

Reviewed commit: `a4b2a4d` (main, tagged `v0.4.0`).
Branch: `docs/spec-sentence-audit`.
Date: 2026-12-15.
Reviewed by: an independent agent whose only job was to read the specification as a contract and
check it against the code, not to improve either.

**Scope.** `docs/SPEC.md` (1252 lines), `docs/DID-METHOD-SESHAT.md` (370) and `README.md` (748):
every normative or claim-bearing sentence in them, checked against `src/`. The six earlier reviews
(`docs/SECURITY-REVIEW-FUZZ.md`, `-ECONOMIC`, `-PRIVACY-DOS`, `-CRYPTO-STATE`, and the two that
live on the `security-review` and `security-review-2` branches) were read first, and every claim
they already checked is marked as such in the table rather than counted again.

**Method.** Read the three documents as a specification: a sentence is a claim about what the code
does, and a sentence vague enough that two reasonable readers would disagree is a defect in its own
right, because a specification exists to remove that disagreement. Then read `src/` and test each
claim. Where a claim failed, a proof of concept was written in `test/security-review-docs.test.ts`,
written the way the four earlier reviews wrote theirs: each test **makes the defect observable**, so
`npm test` stays green and every claim in this review can be replayed.

**Nothing in `src/` is changed.** Every key is generated in-process, every passport, status list,
DID document and tier credential is built in-process, and no service outside this repository is
contacted. The registry the README's quickstart describes was started on loopback out of a throwaway
directory and the quickstart's commands were run against it from the CLI in `dist/`; the two-registry
federation section was checked by reading `src/federation.ts` and `src/registry.ts` and by running
the federation tests, not by standing two registries up by hand.

**Reproduction.**

```
git checkout docs/spec-sentence-audit
npm install
npm run build
SESHAT_TEST_PUP=1 SESHAT_TEST_PUP_ACKNOWLEDGED=yes node --test dist/test/security-review-docs.test.js     # 9 tests, 9 pass
npm test                                               # 277 tests, 277 pass
```

**Counts.** 418 sentences and table rows were checked across the three documents: **354 true**,
**29 false**, **28 imprecise** (the code does something narrower, broader or different from what the
sentence says, and the difference matters), **4 stale** (true when written, false at this commit),
and **3 previously reported** by an earlier review and not counted as new. By document: SPEC 249 /
15 / 16 / 1 / 3, DID-METHOD 36 / 5 / 6 / 2 / 0, README 69 / 9 / 6 / 1 / 0 (true / false /
imprecise / stale / previously reported). The per-sentence table is below, with the verdict and the
reason for each.

---

## Summary

| # | Severity | Claim | Verdict | PoC |
|---|---|---|---|---|
| 1 | **High** | SPEC §7.1 and README "What a card is worth": a card from the verifier's own `trustedCards` makes a layer `role-attested`; a card from the passport's `issuers` map caps it at `peer-attested` | **False.** The cap is keyed on whether the *DID* is named in `trustedCards`, while the key is still resolved from the passport's own card. A passport shipping its own forged card for a trusted DID reaches "VALID — strong identity", every layer reporting `issuer-card-source: pass` | 1 |
| 2 | **High** | SPEC §3 "a credential signed before a rotation still verifies after it"; DID-METHOD §3.1 and §3 req. 3; SPEC §12.1 "a party that rotated keys after signing still verifies" | **False.** `findKey` refuses every retired key, so rotating a key invalidates everything it signed. A guild that rotates breaks every C2 it ever attested, and the failure says the key "is not in" an archive that contains it | 2 |
| 3 | **Medium** | SPEC §11 "A retired key authorises nothing, and the document says which keys are retired" | **False.** The check reads `seshat.retired_keys`, which the document's own signer writes. Omit `seshat` and a retired assertion key goes back into `assertionMethod`; the document verifies and resolves | 3 |
| 4 | **Medium** | SPEC §3: the update proof is "a JWS ... over `{prev, next, iat, typ}`" | **False as a contract.** The verifier also requires an `exp` the sentence never mentions, and refuses a spec-shaped proof. A second implementation built from §3 produces passports this verifier marks INVALID | 4 |
| 5 | **Medium** | SPEC §9.1: the list a verifier MUST accept is "a VC ... whose `credentialSubject` is a GZIP-compressed, base64url-encoded bitstring", and the MUST checks are the four numbered ones | **False as a contract.** A list built exactly as described is refused: the code requires a `credentialSubject.serial` that §9.1 never mentions | 5 |
| 6 | **Medium** | SPEC §8 check 8: "if `creator_attestation` is present it MUST verify" | **False both ways.** With no card for the creator the check is `skipped` and the passport is valid; with a card the presenter made for the creator DID it is `pass`, and that card is never signature-checked | 6 |
| 7 | **Medium** | SPEC §13.3: "Revocation of a tier credential is a status list away, and nothing more. Reuse §9.1" | **False.** `verifyTierCredential` has no status-list check and no fetcher parameter, so a tier credential cannot be revoked at all | 7 |
| 8 | **Medium** | README "What the demo prints": Cartographer is "VALID — strong identity" with C2/C3/C4 `role-attested`, and "the verdict tells them apart" | **False.** `npm run demo` prints **weak** for both agents, with C2/C3/C4 `peer-attested` and the reason "its issuer's card came with the passport". The section predates the §7.1 cap | demo |
| 9 | Low | README: exit `2` "only happens when a passport declares no status entry at all" | **False.** A declared list the caller was told to skip (`--allow-unchecked-revocation`) also gives `2` | 8 |
| 10 | Low | SPEC §11: the origin allow-list is seeded by the walk, "and a caller that seeds the set cannot widen it" | **False.** The caller's set *is* the allow-list; seeding it widens it | — |
| 11 | Low | SPEC §8: "Per-layer checks: `format`, ... `credential-type`" | **Incomplete.** The code also reports `status-list` and `issuer-card-source` per layer | — |
| 12 | Low | Five MUSTs nothing enforces: three keys "with distinct roles" (§3, §6), `seshat.home_registry` "MUST be a did:seshat identifier" (DID-METHOD §3.7), "exactly one entry" in `authentication`/`assertionMethod` (§3.4), an attestation signed with the client's verification key (§12.2), and a key record's `role` matching its `key_id` | **False.** Each is accepted when violated | 9 |
| 13 | Low | Four stale sentences: DID-METHOD §9 "no server shipped" and "until the registry exists"; §5.3 "Pinning, or the registry ... neither exists yet"; SPEC §11 "a DID document ... that lists a retired key in `assertionMethod` is still accepted"; README "`seenSerials` is not applied to the registry's own `/verify`" | **Stale.** The registry serves the HTTPS profile, the resolver keeps the newest document, the document check exists, and the registry keeps a `seenSerials` map | — |
| 14 | Low | README: "160 tests" (twice); "`seshat issue` requires one [status entry]"; the CLI banner "Seshat v0.3" on a v0.4 release; the quickstart's sample output | **False/stale.** 268 tests before this review (277 with it); `seshat issue --no-status` exists; the banner says v0.3; the sample output is abridged and omits two of the four "why weak" reasons | — |
| 15 | Low | SPEC §1: "a verification procedure that needs only the passport file ... No network access is required or performed"; README: "the verifier that grades it with no server and no network call" | **Imprecise since v0.4.** A passport that declares a status entry is *invalid* without a fetcher (§9.1), so "the file alone" holds only for passports with no status entry | — |
| 16 | Low | SPEC §11: "A status entry must name a list its issuer or its home registry publishes" | **Narrower in code.** Enforced only for the subject's own credential; a guild's C2 may name any list | — |
| 17 | Low | README: "`seshat verify --registry` is the way to get the registry's own card for the issuer" | **False.** The federated CLI path fetches no issuer card (only the home registry's own card, into the passport's `issuers` map), so every third-party layer stays `peer-attested` and that command can never report a strong identity | — |

---

## 1. High — the trust level of a third-party layer depends on a DID being *named*, not on where the card came from

**The sentence.**

> | Where the verifier got the issuer's card | Highest level that layer can reach |
> | the passport's own `issuers` map | `peer-attested` - somebody signed it, and this verifier cannot say who |
> | a source the verifier trusts: a registry's record for that DID, a list it was configured with, the caller's `trustedCards` | `role-attested` |
>
> "A layer capped this way carries the check `issuer-card-source: skipped`, and the passport cannot be `strong`"
>
> — `docs/SPEC.md:226-231` (§7.1). README repeats it at `README.md:300-302`: "a card from a source
> the verifier trusts — a registry's record, or the `trustedCards` a caller passes — is what makes
> it `role-attested`, and what makes a passport `strong`."

**What the code does.** `verifyPassport` builds `presenterCards` from the passport's `issuers` map
and then deletes every DID the caller listed in `trustedCards` (`src/verify.ts:604`). The key that
actually verifies the layer's signature is resolved from `ctx.issuerCards`, which is
`doc.issuers` and nothing else (`src/verify.ts:609`, `resolveSignerKey`). So the cap is lifted by
*naming* a DID in `trustedCards`, and the signature is then checked against whatever card the
passport shipped for that DID.

**Why it matters.** This is the critical of `SECURITY-REVIEW` §1 ("the issuer card is never
verified, and the presenter's card wins") coming back through the one route the specification
recommends: `trustedCards` is exactly what §7.1 tells an offline verifier to use ("offline means
being given the card out of band"). The registry's own `/verify` happens to be safe, because it
compares the presented card to the record's card before trusting it
(`src/registry.ts:2565-2578`); a library caller following §7.1 is not.

**PoC.** `poc: a passport's own card for a trusted issuer reaches strong identity`. A fresh agent
builds forged cards for three DIDs whose real cards the verifier holds, signs C2, C3 and C4 with
its own key, and ships the forged cards. Offline with no trusted cards the result is `weak`
(correct). With `trustedCards` set to the three *real* cards the result is:

```
valid, strong, "VALID — strong identity"
C2 role-attested, C3 role-attested, C4 role-attested
issuer-card-source: pass (all three)
```

**Fix.** Resolve the signer key from `trustedCards[did]` when it is present, and use
`doc.issuers[did]` only as the presenter's fallback. `verifyTierCredential` already does exactly
this (`src/disclosure.ts:496-512` compares the presented card to the trusted one), which is why the
tier path does not have this defect.

---

## 2. High — a key rotation invalidates every signature that key ever made

**The sentences.**

> "A verifier resolves a signing key from this archive, so a credential signed before a rotation
> still verifies after it." — `docs/SPEC.md:86-87`
>
> "A signature made by `assertion-1` in November must still verify in December, after
> `assertion-2` has replaced it. ... Keeping the archive in the document is what makes 'keys
> rotate, the identity does not' true in practice and not only in the paper."
> — `docs/DID-METHOD-SESHAT.md:129-133` (§3.1)
>
> "3. `authentication`, `assertionMethod` and `keyAgreement` MUST reference only the **current**
> key of each role ... A retired key verifies what it signed and authorises nothing new."
> — `docs/DID-METHOD-SESHAT.md:115-117`
>
> "Each signature verifies against the key its `kid` names in the signer's own C1 archive, so a
> party that rotated keys after signing still verifies." — `docs/SPEC.md:530-532` (§12.1)

**What the code does.** `findKey` returns `null` for any archive entry whose `active_until` has
passed (`src/identity.ts:30-34`), and every key lookup in the library goes through it: layer
signatures (`src/verify.ts:219`), update proofs (`src/verify.ts:798`), work agreements
(`src/work.ts:395`), completion attestations (`src/work.ts:810`), status lists
(`src/statuslist.ts:326`), registry cards (`src/registry-card.ts:62`), vouches (`src/vouch.ts:108`)
and tier credentials (`src/disclosure.ts:475`). So a retired key verifies nothing at all — not even
the bytes it signed while it was current.

**Why it matters.** The archive's entire stated purpose is defeated. An issuer that rotates a
verification key (a guild, a guard, a registry, an agent rotating its own verification key) breaks
every credential it has ever issued: every passport carrying one of them turns `INVALID`. That is a
denial of service any issuer can inflict on its holders by doing the right thing, and it makes the
"rotation keeps old signatures valid" property — the reason the identifier commits to entropy
rather than a key — untrue.

**PoC.** `poc: a layer signed before its issuer rotated the key stops verifying after the rotation`:
a guild signs C2, verifies; the guild rotates its verification key and republishes its card; the
same passport is now `invalid`, with

```
issuer-key: key verification-1 is not in did:seshat:3a4f...'s key archive
```

The key is in the archive, retired — the message says otherwise.

**Why the existing test does not catch it.** `test/passport.test.ts:210` ("after rotating the
verification key, layers signed by the old key still verify") passes only because `findKey` judges
retirement against the wall clock (`options.at ?? new Date()`, `src/identity.ts:32`) rather than the
verifier's `now`: the test rotates at `NOW + 1 day`, which is still in the future when the test
runs, so the retired key is treated as current. The same test with the rotation in the past — as in
the PoC — fails. It also means that test starts failing by itself at `2026-12-15T09:00:00Z`, when
the wall clock passes the rotation timestamp it chose: the suite is time-bombed by the same defect.
This is two defects, then: the lookup ignores the verifier's clock, and the rotation window decides
whether an archived key works.

**Fix.** Resolve a key for *verification* from the whole archive (`includeRetired: true`) and check
`active_from <= signing time <= active_until` against the credential's `iat`; keep
`includeRetired: false` for everything that *authorises* something new (update proofs, possession,
registration). The two questions — "did this key sign this?" and "may this key act now?" — are
different questions, and the specification distinguishes them.

---

## 3. Medium — the retired-key check on a DID document is optional, on the document's own word

**The sentence.**

> "**A retired key authorises nothing, and the document says which keys are retired.** The document
> carries `seshat.retired_keys`, signed like the rest of it, and a verifier refuses a document that
> lists a retired key under `authentication`, `assertionMethod` or `keyAgreement`. Before this, a
> subject could sign a document that put its own retired key back into `assertionMethod` and the
> proof still covered it: the document is the subject's own statement, so only its own list of
> retired keys can contradict it (SECURITY-REVIEW-CRYPTO-STATE 9)." — `docs/SPEC.md:437-445`

**What the code does.** `verifyDidDocument` builds `retired` from `document.seshat.retired_keys` and
`archive` from `document.seshat.key_archive` (`src/didresolver.ts:277-296`). Both are members the
document's own signer writes, and both are optional: `seshat` is `?:` in the `DidDocument` interface.
A document that omits `seshat` has an empty `retired` set and an empty archive, so the loop has
nothing to compare and passes.

**Why it matters.** The sentence's own reasoning — "only its own list of retired keys can contradict
it" — is the defect: the list is written by the party the check is meant to constrain. A thief
holding a retired assertion key (the case the paragraph is about) signs a document with that key
back in `assertionMethod` and no `seshat` block; `verifyDidDocument` accepts it, `SeshatResolver`
resolves it, and a registry accepts it at `POST /register`. That is the DID takeover §11 says was
closed.

**PoC.** `poc: a document that omits seshat.retired_keys puts a retired key back into assertionMethod`.
The same document with `seshat` copied from the honest rotation is refused; without it, `valid: true`
and the resolver returns it with `assertionMethod: ["...#assertion-1"]`.

**Fix.** Make the retired-key list mandatory and consistent with the document's own key set: refuse
a document that lists a key in a purpose when its `active_until` is set in the C1 the document
claims to come from — or, since the document has no archive of its own, refuse a document that omits
`seshat.key_archive`/`seshat.retired_keys` entirely, so "no list" cannot mean "no retired keys".

---

## 4. Medium — the update proof's shape is not the shape the specification defines

**The sentence.**

> "A passport that supersedes another (`previous_version_hash` non-null) MUST carry `update_proof`:
> a JWS by the subject's assertion key over `{prev, next, iat, typ: "seshat-update-proof"}`."
> — `docs/SPEC.md:98-100` (§3)

**What the code does.** `signUpdateProof` writes `exp` as well (`src/issue.ts:340`), and
`verifyPassport` fails a proof without one: "update proof has no exp, so it would authorise this
update for ever" (`src/verify.ts:790-791`). `docs/SPEC.md:255` (check 9) says only that the proof
"MUST verify under an assertion key in the archive", and never mentions an expiry either.

**Why it matters.** This is the failure mode a specification is supposed to prevent: an
implementation that follows §3 exactly — four claims, no `exp` — produces passports the reference
verifier marks `INVALID`, with no way to discover the requirement from the document. The expiry is a
good requirement (it is how `SECURITY-REVIEW` §8.4 was closed); the document was not updated to say
so.

**PoC.** `poc: an update proof shaped exactly as SPEC 3 describes is refused`: `invalid`, with
`update proof has no exp`.

**Fix.** Add `exp` to the payload in §3 and to check 9 in §8, with the window and the reason.

---

## 5. Medium — a status list built as §9.1 describes is refused

**The sentence.**

> "`statusListCredential` names a **status list credential**: a VC signed by whoever maintains the
> list, whose `credentialSubject` is a GZIP-compressed, base64url-encoded bitstring. ... A verifier
> MUST, at verification time: 1. fetch the list ...; 2. verify the list as a credential —
> signature against its issuer's key, `statusPurpose` of `revocation`, a matching `jti`, an `nbf`
> that has passed, an unexpired `exp`, and a bitstring that decodes; 3. read the bit ...; 4. fail
> closed" — `docs/SPEC.md:280-301` (§9.1)

**What the code does.** `verifyStatusListCredential` requires a `credentialSubject.serial` and
refuses a list without one: "the status list has no serial, so a replay of an older list could not
be detected" (`src/statuslist.ts:380-382`). The serial is a good addition (it closes
`SECURITY-REVIEW-CRYPTO-STATE` 3); §9.1's description of the credential and its numbered MUST list
never mention it.

**Why it matters.** Same class as finding 4: an issuer that builds from the specification produces
lists this verifier will not read, and every credential that declares one fails closed. A
specification that requires a field must name it.

**PoC.** `poc: a status list issued as SPEC 9.1 describes, with no serial, is refused` — the only
difference between the refused list and the accepted one is `serial: 1`.

**Fix.** Add `serial` to §9.1's description of `credentialSubject` and to the MUST list, with the
monotonicity rule (which §16.3 states for trust lists and §9.1 does not state for status lists).

---

## 6. Medium — `creator-binding` does not do what check 8 says

**The sentences.**

> "| 8 | `creator-binding` | `creator_did` is a DID; if `creator_attestation` is present it MUST
> verify |" — `docs/SPEC.md:253`
>
> "An optional `creator_attestation` — a JWS by the creator over `{iss: creator, sub: agent, typ:
> "seshat-creator-attestation"}` — is verified when present." — `docs/SPEC.md:94-96`

**What the code does.** With no card for the creator in `passport.issuers`, the check is
`skip("creator-binding", "creator attestation present but no creator card to resolve its key")`
(`src/verify.ts:750`) and the passport stays valid. With a card, the key is resolved by
`findKey(decodeLayerCredential(card).layer, ...)` — the card is *decoded*, never verified
(`src/verify.ts:752-760`), so a card the presenter made for the creator DID, holding the presenter's
key, makes a forged attestation `pass`.

**Why it matters.** "MUST verify" is a check the presenter can turn off by omitting a member, and
turn into a rubber stamp by adding one. The same presenter-card problem as finding 1, in a third
place. The blast radius is small — nothing derives trust from the creator attestation — but the
check reports `pass`, which is what a reader relies on.

**PoC.** `poc: a creator attestation nobody signed is skipped, or passes against a self-made card`.

**Fix.** Verify the card with `verifyRegistryCard` before using it (as `resolveSignerKey` does), and
fail rather than skip when an attestation is present but its key cannot be resolved from a source
the verifier trusts.

---

## 7. Medium — a tier credential cannot be revoked

**The sentence.**

> "**Revocation of a tier credential is a status list away, and nothing more.** Reuse §9.1; a tier
> credential that is not revoked stays good until it expires." — `docs/SPEC.md:727-729` (§13.3)

**What the code does.** `src/disclosure.ts` contains no `credentialStatus` handling at all, and
`verifyTierCredential` takes no fetcher and performs no status check. A tier credential that carries
a `credentialStatus` entry naming a list whose bit is set verifies exactly like one that does not.

**Why it matters.** The sentence describes revocation as available and cheap ("a status list away"),
which is how an operator decides the tier mechanism is safe to use: an authority that issued a wrong
or later-revoked tier has no way to withdraw it. The honest statement is that a tier credential is
good until it expires, full stop.

**PoC.** `poc: a revoked tier credential still verifies, because nothing reads its status entry`: a
gold tier, re-signed with a `credentialStatus` at bit 7 of a list whose bit 7 is set, returns
`valid: true`, `tier: gold`, and no check in the verdict mentions a status list.

**Fix.** Either wire `checkStatusEntry` into `verifyTierCredential` the way `verifyLayerCredential`
does it, or say in §13.3 that a tier credential has no revocation path in v0.4.

**Closed** by `05e9c54` (#59): the second route, the hard one. `checkStatusEntry` is wired in the
way the layer path wires it, the entry checked is the one the credential carries, and a verifier
given no way to reach a declared list refuses instead of passing. §13.3 now describes what the
code does, including the one rule that runs the other way: here the authority may sign the list
about itself, because an authority withdrawing its own statement is the mechanism. The PoC test
asserts the refusal, and `test/tier-revocation.test.ts` holds the six other properties.

---

## 8. Medium — the README's headline demo output is not what the demo prints

**The sentence.**

> "Cartographer's C2, C3 and C4 are signed by three other parties: `VERDICT VALID — strong
> identity` ... `C2_technical_qualifications ... role-attested (guild)` ... `WHY STRONG · C2, C3 and
> C4 are each attested by a party other than the agent.`" and "Two agents, same protocol, same
> verifier — and the verdict tells them apart without being told which is which."
> — `README.md:399-422`

**What the code does.** `npm run demo` on `a4b2a4d` prints, for the same Cartographer passport:

```
VERDICT  VALID — weak identity: nothing outside the agent vouches for it
C2_technical_qualifications  ...  peer-attested (guild)
C3_security_record           ...  peer-attested (guard)
C4_economic_reputation       ...  peer-attested (registry)
WHY WEAK
  · C2_technical_qualifications is peer-attested: its issuer's card came with the passport, so
    nothing ties that card to the DID it names
  ...
Same protocol, same seven layers, same verifier. What differs is who signed:
  Cartographer  VALID — weak identity: nothing outside the agent vouches for it
  Scribe        VALID — weak identity: nothing outside the agent vouches for it
```

**Why it matters.** This is the README's central demonstration — "the verdict tells them apart" —
and the two verdicts are now identical. The section was written before the §7.1 cap landed and was
never revisited. A reader who runs the demo sees the README contradicted on the first page of the
project's own showcase, which is exactly the kind of stale claim that makes the rest of the document
untrustworthy.

**Fix.** Replace the block with the current output, and explain the new ending (offline, both weak,
and the card's source is what a registry would change).

---

## 9. Low — the exit-code sentence

**The sentence.** "Exit `0` means valid with revocation checked, `1` invalid, `2` valid but
revocation was not checked — and `2` only happens when a passport declares no status entry at all,
which this one cannot, because `seshat issue` requires one and the registry refuses to register a
passport without one." — `README.md:105-108`

**What the code does.** `result.status` is `valid-unchecked` whenever the static `revocation` check
was skipped and the `status-lists` check did not pass (`src/verify.ts:1027-1030`), which includes a
declared list the caller explicitly allowed unchecked: `allowUncheckedRevocation` /
`seshat verify --allow-unchecked-revocation` (`src/cli.ts:587`), and
`allowPresenterChosenStatusList`. In both cases the passport declares a status entry and the CLI
exits `2`.

**PoC.** `poc: a declared status list that was explicitly skipped still reports valid-unchecked`.

**Fix.** "`2` also happens when a declared list was explicitly not checked (see `--allow-unchecked-
revocation`)". And `seshat issue` does not *require* a status entry: `--no-status` exists
(`src/cli.ts:367-372`), so the clause "which this one cannot" is doing work the code does not do.

---

## 10. Low — the origin allow-list can be widened by the caller

**The sentence.** "The rule is enforced in `verifyFederatedPassport` itself: the origins the walk
reaches become the HTTP fetcher's allow-list, on every path including `seshat verify --registry`, and a
caller that seeds the set cannot widen it." — `docs/SPEC.md:456-460`

**What the code does.** `const listOrigins = options.statusListOrigins ?? new Set<string>()`
(`src/federation.ts:833`) — the caller's set is used *as* the allow-list, the walk adds to it, and
it is handed to `HttpStatusListFetcher` as `allowOrigins` (`src/federation.ts:1061`). A caller that
seeds `{https://evil.example}` has widened the set; nothing intersects it with what the walk
reached.

**Why it matters.** Little in practice — the caller is the verifier, and seeding its own set is its
own trust decision — but the sentence is a security claim about the library's behaviour and it is
backwards. It also hides the real invariant, which is: the *passport* cannot widen it.

**Fix.** "A caller that seeds the set is choosing its own origins; what a caller cannot do is let a
passport add one."

---

## 11. Low — the per-layer check list is incomplete

**The sentence.** "Per-layer checks: `format`, `layer-match`, `issuer`, `issuer-role`, `issuer-key`,
`signature`, `subject-binding`, `layer-hash`, `derived-from`, `schema`, `validity-window`,
`credential-type`." — `docs/SPEC.md:260-262`

**What the code does.** `verifyLayerCredential` also emits `status-list` (every declared status
entry, `src/verify.ts:397-437`) and `issuer-card-source` (`src/verify.ts:441-460`). The table is
presented as the complete set, and two checks a reader would need to interpret a verdict are missing
from it — including the one §7.1 makes normative.

**Fix.** Add both ids to the list, with the rule each applies.

---

## 12. Low — five MUSTs nothing enforces

Each is a requirement the document states and the code accepts when it is violated. PoC 9 covers
the first four in one test.

1. **"C1 MUST carry three keys with distinct roles"** (`docs/SPEC.md:74`, and §6's "`cryptographic_keys`
   (three keys)"). `checkC1` validates the three field names and their types
   (`src/schema.ts:192-209`) and never compares the key material. One key in all three slots
   validates, so R-033's separation of the assertion key from the verification key is optional.
2. **"`seshat.home_registry`, when present, MUST be a `did:seshat` identifier"**
   (`docs/DID-METHOD-SESHAT.md:123`). `didDocumentFromC1` copies whatever it is given
   (`src/didresolver.ts:195`), and `verifyDidDocument` never looks at `seshat.home_registry`. The
   registry's registration route compares it to the passport's home, which is regex-checked, so the
   practical exposure is a document that resolves with a non-DID home; `issueLayerCredential` does
   validate the same claim when it goes into C1 (`src/issue.ts:76-78`), so the document path is the
   inconsistent one.
3. **"`authentication` and `assertionMethod` MUST each contain exactly one entry"**
   (`docs/DID-METHOD-SESHAT.md:118-119`). `verifyDidDocument` accepts any number of entries.
4. **"The attestation is signed with the client's verification key"** (`docs/SPEC.md:541`).
   `resolveAttestationKey` resolves any key in the client's archive and never checks the role
   (`src/work.ts:795-812`), so an attestation signed with the assertion key verifies.
5. **The `role` field of an archive entry is not tied to its `key_id`.** `checkC1` validates
   `roleOfFragment(entry.key_id)` — the role *derived from the id* — and never compares it to
   `entry.role` (`src/schema.ts:214-218`). The update-proof check trusts `record.role`
   (`src/verify.ts:799`), so a C1 can label `verification-1` as `assertion` and have a
   verification-key signature accepted as an update proof.

**PoC.** `poc: the C1 and DID-document MUSTs that nothing enforces` (items 1-4; item 5 is read from
`src/schema.ts` and `src/verify.ts`).

**Fix.** Compare the three key materials for distinctness, validate `seshat.home_registry` with the same
regex the C1 path uses, enforce one entry per purpose, require `role === "verification"` on an
attestation's key, and compare `entry.role` to `roleOfFragment(entry.key_id)`.

---

## 13. Low — four sentences that are now stale

* **DID-METHOD §9:** "Profile B, HTTPS well-known path (§5.2) | implemented for reading; no server
  shipped" (`docs/DID-METHOD-SESHAT.md:359`). The registry serves `{base}/did/seshat/{id}`
  (`src/registry.ts:1414-1437`) — the exact Profile B path — and the next row of the same table
  calls it Profile C. And "No DID Core conformance is claimed ... this method has none until the
  registry exists" (`:368-370`): the registry exists as of v0.4.
* **DID-METHOD §5.3:** "Pinning, or the registry, is the answer; neither exists yet"
  (`docs/DID-METHOD-SESHAT.md:326-328`). The registry exists, and `SeshatResolver` keeps the newest
  `proof.created` per DID (`src/didresolver.ts:503-509`), which SPEC §11 describes.
* **SPEC §11:** "What it does not yet cover: a DID document presented to a registry that lists a
  retired key in `assertionMethod` is still accepted, because the document verifier has no archive
  to compare against." (`docs/SPEC.md:427-431`). `verifyDidDocument` does check it now
  (`src/didresolver.ts:277-296`) — optionally, per finding 3. The sentence under-claims what the
  code does and hides that the check is opt-in.
* **README:** "`seenSerials` is not applied to the registry's own `/verify`" (`README.md:659-660`).
  The registry keeps a `seenSerials` map and passes it on the federated path
  (`src/registry.ts:2459`, `:2913`). The other half of that sentence — "`seshat verify` has no flag for
  supplying trusted cards offline" — is still true.

---

## 14. Low — counts, flags and banners in the README

* "`npm test` — 160 tests" (`README.md:392`) and "test/ 160 tests" (`README.md:713`): the suite is
  268 tests at `a4b2a4d` (277 with this review's file). `npm test` prints `# tests 268`.
* "`seshat issue` requires one [status entry]" (`README.md:107`): `--no-status` exists and issues a
  passport that declares none (`src/cli.ts:367-372`).
* `seshat --help` prints "seshat — Seshat v0.3" (`src/cli.ts:103` area) on a v0.4 release
  whose `package.json` says `0.4.0`. The passport *document* version is 0.3 (§ "Version 0.4 closes
  ..."), which is presumably where the string came from, but the banner is the CLI's version.
* The quickstart's sample output (`README.md:94-103`) is abridged without saying so: the real run
  prints `SUBJECT`, `CREATOR`, `ISSUED`, `VALID`, `HASH`, an `ABSENT` line, four `WHY WEAK` reasons
  (the README shows two) and twelve check lines (the README shows one). The `registry verify` block
  (`:122-127`) is likewise missing its `issuer` and `home` lines, and the deactivation block
  (`:146-151`) shows `offline INVALID` where the code prints `INVALID (invalid)` plus two failure
  lines.

---

## 15. Low — "needs only the passport file" is no longer true

**The sentences.** "a **verification procedure** that needs only the passport file and, optionally,
a static revocation list. No network access is required or performed" (`docs/SPEC.md:22-24`);
"the verifier that grades it with no server and no network call" (`README.md:3-4`).

**What the code does.** Since v0.4 a passport that declares a status entry is `INVALID` unless the
caller supplies a fetcher (`src/verify.ts:399-410`), and the CLI needs `--status-list-url` or
`--status-lists`. The quickstart demonstrates it: `verify` with no list exits `1` with
"an unchecked credential is not a clean one". So the file alone is enough only for passports with no
status entry — which is the opposite of what v0.4 wants people to issue.

**Fix.** "needs only the passport file, plus the status list it names (fetched, or from a file) —
and a passport that declares none verifies from the file alone, unchecked."

---

## 16. Low — "a list its issuer or its home registry publishes" is enforced for one credential only

**The sentence.** "A status entry must name a list its issuer or its home registry publishes; a list
the subject signed about itself is refused" — `docs/SPEC.md:414-415`.

**What the code does.** `checkStatusEntry` is given `subjectCredential` and `homeRegistry` only when
`payload.iss === subjectDid` (`src/verify.ts:404-410`). For every other layer the verifier checks
the list's signature and the bit, and never asks whether the list's issuer is the credential's
issuer. So a guild's C2 can declare a list published by a third party and the verifier accepts that
third party's answer about the guild's credential.

**Why it matters.** Small: the party who can set the entry is the issuer, so the only victim is the
issuer itself, and a wrong answer in either direction is a self-inflicted one. But the sentence says
"a status entry", not "the subject's status entry".

**Fix.** Say "a subject credential's status entry", or apply the same rule to every layer: the list's
issuer must be the credential's issuer.

## 17. Low — the documented online route to `role-attested` does not exist

**The sentence.** "The honest consequence: offline, with only the passport in hand, no third-party
layer is `role-attested`. `docs/SPEC.md` §7.1 states it, and `seshat verify --registry` is the way to
get the registry's own card for the issuer." — `README.md:304-306`

**What the code does.** `seshat verify --registry` calls `verifyFederatedPassport` with anchors, depth,
serials, proofs, CA and the freshness policy (`src/cli.ts:639-646`) and no `issuerCards` and no
`trustedCards`. The federated verifier adds exactly one card of its own — the *home registry's* C1,
so its status list signature resolves — and adds it to the passport's `issuers` map, which is the
presenter's map (`src/federation.ts:1053-1056`). So a third-party layer reached through
`seshat verify --registry` is capped at `peer-attested` by §7.1's own rule, and the command cannot
report a strong identity.

The registry's own `POST /verify` does it properly: `enrichWithKnownCards` plus the `trustedCards`
map built from the records (`src/registry.ts:2557-2579`). That is the route the README means, and it
is not the one it names.

**Why it matters.** A reader who follows the README to find out how to get `role-attested` online
runs the command, gets `weak identity`, and has no way to tell whether that is the passport's fault
or the command's. It also makes SPEC §7.1's "online means asking a registry that knows the issuer"
true of the library and of the registry service, and false of the shipped command line.

**Fix.** Have `seshat verify --registry` fetch each issuer's card from the home registry's record (or
from `/registry/<did>`) and pass it as `trustedCards`, which is the same rule the registry applies;
or correct the README to name `seshat registry verify` instead.

---

# The sentence table

Every row is one sentence, or one row of a normative table, that makes a claim about the code. The
quote is the load-bearing fragment; the section and line locate the whole sentence. Definitional
rows ("Term | Meaning here") are not claims about the code and are not listed. Rows marked
**previously reported** were checked by an earlier review and are not counted as new findings.

Verdicts: **TRUE** (the code does this), **FALSE** (the code does something else, and it matters),
**IMPRECISE** (the code does something narrower, broader or different), **STALE** (true when
written, false at this commit).

## docs/SPEC.md

| # | § | Sentence | Verdict | Note |
|---|---|---|---|---|
| S1 | 1 | "an identifier — `did:seshat`, derived from agent entropy, fixed for the agent's life, with three keys that rotate independently" | TRUE | `didFromEntropy`, `rotateKey`; the *cost* of rotating is finding 2 |
| S2 | 1 | "a passport — seven layers ... each layer carried in its own credential, signed by the party KRS-006 assigns to that layer" | IMPRECISE | the mandated party is a string the signer writes (§7 says so; §1 does not) |
| S3 | 1 | "a trust level per layer, derived by the verifier from who signed, so a self-asserted claim can never be read as an attested one" | TRUE | for self-assertion; the attested side is finding 1 |
| S4 | 1 | "a verification procedure that needs only the passport file and, optionally, a static revocation list. No network access is required or performed" | IMPRECISE | finding 15: a declared status entry makes the file insufficient |
| S5 | 1 | "a work loop (§12): a two-party work agreement, a completion attestation issued by the client, and the effect that attestation has on the worker's passport" | TRUE | `src/work.ts` |
| S6 | 1 | "Out of scope for v0.3: the on-chain registry, zero-knowledge proofs, BBS+, field-level selective disclosure, reputation calibration, live monitoring feeds, payment or escrow" | TRUE | no such code; §13's tier is the one disclosure mechanism |
| S7 | 3 | "`did:seshat:<sha3-256(agent_entropy)>`, lowercase hex, where the entropy is 32 bytes generated at creation" | TRUE | `src/keys.ts:74-82`, `src/didseshat.ts` |
| S8 | 3 | "The DID MUST NOT change for the life of the agent. It is not derived from a key, so replacing every key leaves the identity intact" | TRUE | `rotateKey` never touches `did` |
| S9 | 3 | "a `did:seshat` identifier commits to entropy and to nothing else, so it is **not self-certifying**" | TRUE | and `verifyRegistryCard` is the only check a card can pass |
| S10 | 3 | "No DID Core conformance is claimed until a resolution path exists that an outside implementation can reach" | IMPRECISE | the registry serves one now (DID-METHOD §9, finding 13) |
| S11 | 3 (74) | "C1 MUST carry three keys with distinct roles" | FALSE | finding 12.1: key material is never compared |
| S12 | 3 | "Keys are addressed as `did:seshat:<hash>#<role>-<n>`" | TRUE | `keyFragment`/`keyIdFor`, `KEY_ID` regex in `src/schema.ts:33` |
| S13 | 3 (84) | "C1 MUST carry `key_archive`: every key the DID has ever had, current ones included, each with `key_id`, `role`, ... `revoked_at`" | IMPRECISE | the fields are validated; "every key" is unverifiable, and `role` is never compared to `key_id` (finding 12.5) |
| S14 | 3 (86) | "A verifier resolves a signing key from this archive, so a credential signed before a rotation still verifies after it" | FALSE | finding 2 |
| S15 | 3 | "`key_rotation_history` records each rotation: which key retired, which replaced it, when, and which assertion key authorised it" | TRUE | `src/identity.ts:150-165` writes all five fields |
| S16 | 3 | "A rotation MUST NOT alter the DID, MUST close the retired key with `active_until`, and MUST leave the retired key in the archive" | TRUE | `src/identity.ts:122-140` |
| S17 | 3 (94) | "C1 MUST carry `creator_did` ... An optional `creator_attestation` ... is verified when present" | FALSE | finding 6 |
| S18 | 3 (98) | "MUST carry `update_proof`: a JWS by the subject's assertion key over `{prev, next, iat, typ}`" | FALSE | finding 4 |
| S19 | 3 | "Renewal is the only way to change C1; it MUST NOT re-sign any other layer" | TRUE | `renewPassport` copies the other credentials byte for byte |
| S20 | 4 | "`credentials` MUST contain `C1_core_identity`. Other layers are optional" | TRUE | `validateEnvelopeShell`, `verifyPassport` |
| S21 | 4 | "Absence is visible to a verifier; whether the agent holds the missing layers is not, and cannot be inferred" | TRUE | `present: false` per layer; no probe exists |
| S22 | 4 | "Each entry is a completion attestation carried byte for byte ... deliberately not part of `passport_hash`" | TRUE | `passportHashFrom` covers layer hashes only |
| S23 | 4 | "A verifier checks each one against the client's own key, so a worker gains nothing by copying one in, and loses by carrying a bad one" | TRUE | `verifyCompletionAttestation`; a bad one fails `work-record` |
| S24 | 4.1 | "Every field is recomputed by the verifier from the layer credentials and compared" | IMPRECISE | `seshat_version`/`schema_did` are compared to constants, `issuing_registry` to C1, `revocation_status` to nothing |
| S25 | 4.1 | "`issued_at` earliest `iat` ... `last_updated` latest `iat` ... `valid_until` earliest `exp`" | TRUE | `src/issue.ts:292-294`, `src/verify.ts:663-690` |
| S26 | 4.1 | "`passport_hash` SHA3-256 over the canonical map of `layer -> layer_hash`" | TRUE | `passportHashFrom` |
| S27 | 4.1 | "`issuing_registry` ... MUST equal the `seshat.home_registry` claim the subject signs in its own C1 ... a mismatch is a failure" | TRUE | check `registry-binding` |
| S28 | 4.1 | "`revocation_status` the issuer's own claim; never a revocation check" | TRUE | read nowhere |
| S29 | 4.1 | "A mismatch in any derived field is a failure" | TRUE | for the fields that are compared (see S24) |
| S30 | 5 | "Each layer is a compact JWS (VC-JWT form ...). Protected header `{alg: EdDSA, typ: JWT, kid: <did>#<role>-<n>}`" | TRUE | `issueLayerCredential`, checked in `verifyLayerCredential` |
| S31 | 5 | "`seshat.layer` ... MUST match where it is stored" | TRUE | check `layer-match` |
| S32 | 5 | "`seshat.layer_hash` SHA3-256 of the canonical layer payload" | TRUE | recomputed, check `layer-hash` |
| S33 | 5 | "`seshat.type`, `seshat.context` — `VerifiableCredential` + `SeshatLayerCredential`; the VC context" | TRUE | check `credential-type` |
| S34 | 5 | "`seshat.derived_from` — null, or `{issuer, vc_id, layer_hash}` when re-issuing content first attested by someone else" | TRUE | check `derived-from` |
| S35 | 5 | "`layer_hash` binds the credential to the exact payload, so a payload cannot be swapped for another of the same shape" | TRUE | re-signing a changed payload fails `layer-hash` |
| S36 | 5 | "`iss` is what the trust level is derived from" | TRUE | `trustLevelFor` |
| S37 | 6 | "Field names and value domains follow KRS-006 §4.1. `src/schema.ts` is the executable form" | IMPRECISE | finding 12.1: not every MUST in §6 is in the schema |
| S38 | 6 | "`C1_core_identity` is required: `did`, `agent_name`, `agent_version`, `created_at`, `creator_did`, `cryptographic_keys` (three keys), `key_archive`, `key_rotation_history`, `last_key_rotation`" | FALSE | finding 12.1 (three keys); the rest are required |
| S39 | 6 | "`C2`..`C7` are optional and each validated against its own shape" | TRUE | `validateLayerPayload` |
| S40 | 6 | "any `*_score`, `*_rate`, `availability`, `load`, `capacity`, ... MUST be in `[0,1]`" | TRUE | every field with those names uses `c.unit` |
| S41 | 6 | "counters MUST be integers `>= 0`" | TRUE | `c.count` |
| S42 | 6 | "every timestamp MUST be RFC 3339 with an offset" | IMPRECISE | true for known fields; a member the schema does not know is not validated at all |
| S43 | 7 | "Every present layer gets a level, derived from the cryptographic relationship between issuer and subject — never from a role string alone" | TRUE | `trustLevelFor`; `iss === sub` wins |
| S44 | 7 | "`self-asserted`: `iss == sub` ... `peer-attested`: `iss != sub` and the role is not the mandated one ... `role-attested`: `iss != sub` and it is" | TRUE | `MANDATED_ROLES` |
| S45 | 7 | "Mandated roles: C1 agent; C2 guild or platform; C3 guard; C4 registry; C5 authorised-entity; C6 science-guild; C7 network-monitor" | TRUE | `src/layers.ts:12-20` |
| S46 | 7 | "`role-attested` means 'a DID other than the subject signed this in the role the paper requires'" | TRUE | and §11 says how little that is |
| S47 | 7 | "**Strength.** `Strong(I(a))` requires C2, C3 and C4 each present and each not `self-asserted`" | TRUE | and stricter: `role-attested`, distinct issuers, attested when supplied (§14.5) — three rules the sentence does not state |
| S48 | 7 | "A passport that verifies but is not strong is reported as **valid but weak**, in words, with the reason per layer" | TRUE | `strengthReasons` |
| S49 | 7 | "Online, `strong` is bound to `attested` (§14.5)" | TRUE | `attestedIssuers` |
| S50 | 7 | "Whether the verifier *accepts* the attesting party is reported separately (`registry.accepted`)" | TRUE | `src/registry.ts:2672-2673` |
| S51 | 7.1 | "`did:seshat` commits to **entropy, not to a key** ... The only thing that binds a DID to a key is a C1 credential the DID signed about itself" | TRUE | `verifyRegistryCard` |
| S52 | 7.1 (226) | "the passport's own `issuers` map → `peer-attested`" | FALSE | finding 1: `trustedCards` lifts it while the key still comes from that map |
| S53 | 7.1 (226) | "a source the verifier trusts: a registry's record ..., a list it was configured with, the caller's `trustedCards` → `role-attested`" | FALSE | finding 1: the trusted card is not what verifies the signature |
| S54 | 7.1 (231) | "A layer capped this way carries the check `issuer-card-source: skipped`, and the passport cannot be `strong`" | FALSE | finding 1: it carries `pass` |
| S55 | 7.1 | "offline, with only the passport in hand, no layer signed by a third party is `role-attested`" | TRUE | the untrusted case works |
| S56 | 8 | "Passport-level checks, each reported `pass`, `fail` or `skipped`" | TRUE | `CheckResult` |
| S57 | 8 #1 | "`envelope-format`: file parses; version is `0.3`; `credentials.C1_core_identity` present; C1 names a `did:seshat`" | TRUE | `validateEnvelopeShell`, `PASSPORT_FILE_VERSION` |
| S58 | 8 #2 | "`passport-meta`: metadata is structurally valid (§4.1)" | TRUE | `validatePassportMeta` |
| S59 | 8 #3 | "`layer-credentials`: every present layer passes the per-layer checks" | TRUE | and `layer-credentials` fails if any did not |
| S60 | 8 #4 | "`passport-hash`: recomputed hash over layer hashes matches" | TRUE | |
| S61 | 8 #5 | "`meta-consistency`: `issued_at`, `last_updated`, `valid_until` match the layer credentials" | TRUE | |
| S62 | 8 #6 | "`registry-binding`: `issuing_registry` equals the `seshat.home_registry` claim; `skipped` when neither names a home" | TRUE | |
| S63 | 8 #7 | "`passport-expiry`: `valid_until` is in the future (60 s skew)" | TRUE | `clockSkewSeconds ?? 60` |
| S64 | 8 (253) | "`creator-binding`: `creator_did` is a DID; if `creator_attestation` is present it MUST verify" | FALSE | finding 6 |
| S65 | 8 #9 | "`update-proof`: if `previous_version_hash` is set, the proof MUST verify under an assertion key in the archive" | IMPRECISE | finding 4: also requires `exp`; "in the archive" means "current in the archive" |
| S66 | 8 #10 | "`revocation`: no layer `jti` and not the subject DID appear in the supplied list; `skipped` when no list is given" | TRUE | `checkRevocation` |
| S67 | 8 #11 | "`live-freshness`: only when requested: C7 timestamp at most 300 s old" | TRUE | `LIVE_FRESHNESS_SECONDS` |
| S68 | 8 #12 | "`work-record`: every carried completion attestation passes the checks in §12.2; `skipped` when none are carried" | TRUE | |
| S69 | 8 #13 | "`status-lists`: every declared status entry checked against a verified list; `skipped` when no layer declares one" | TRUE | |
| S70 | 8 (260) | "Per-layer checks: `format`, `layer-match`, `issuer`, `issuer-role`, `issuer-key`, `signature`, `subject-binding`, `layer-hash`, `derived-from`, `schema`, `validity-window`, `credential-type`" | IMPRECISE | finding 11: `status-list` and `issuer-card-source` are missing |
| S71 | 8 | "A layer fails closed: if its issuer's key cannot be resolved ..., the layer fails rather than being skipped" | TRUE | `issuer-key` fail |
| S72 | 8 | "A check that cannot run is `skipped`, never `pass`" | TRUE | and `creator-binding` skips where §8 #8 says MUST verify (finding 6) |
| S73 | 8 | "Verdict: `invalid` if any check fails; `valid-unchecked` if all pass but revocation was skipped; otherwise `valid`" | TRUE | with the §9.1 addition that a checked status list settles it |
| S74 | 8 | "The CLI maps these to exit codes `1`, `2`, `0`" | TRUE | `src/cli.ts` exit mapping |
| S75 | 9.1 | "A layer credential MAY carry a `credentialStatus` entry" | TRUE | `CredentialStatus` |
| S76 | 9.1 | "Bit `i` lives in byte `floor(i/8)` at position `i % 8`, counted from the least significant bit" | TRUE | `bitAt`/`setBit` |
| S77 | 9.1 | "A list SHOULD hold at least 131072 bits and SHOULD expire within a day" | TRUE | what the registry issues; the verifier imposes no minimum |
| S78 | 9.1 (291) | "A verifier MUST, at verification time: fetch; verify (signature, `statusPurpose`, matching `jti`, `nbf`, `exp`, bitstring); read the bit; fail closed" | IMPRECISE | finding 5: a `serial` is required and unlisted |
| S79 | 9.1 | "**fail closed**: if the list cannot be fetched, does not verify, or the index falls outside it, the credential does not verify" | TRUE | `checkStatusEntry` |
| S80 | 9.1 | "A verifier MAY also impose a **freshness policy** ... a list with no `iat` MUST be refused" | TRUE | `maxAgeSeconds` |
| S81 | 9.1 | "`verifyPassport` takes it as `maxStatusListAgeSeconds`, `verifyStatusListCredential` as `maxAgeSeconds`, and the command line as `seshat verify --max-status-list-age 10m`" | TRUE | all three exist |
| S82 | 9.1 | "`verifyPassport` refuses a passport that declares a status list when the caller supplies no fetcher" | TRUE | observed in the quickstart |
| S83 | 9.1 | "Passing `allowUncheckedRevocation` downgrades that to a skipped check, and is the only way to get the v0.3 behaviour back" | TRUE | plus `allowPresenterChosenStatusList`, which is a different question |
| S84 | 9.1 | "A verified status list also settles the passport's status: a passport whose status lists were checked reports `valid`, not `valid-unchecked`" | TRUE | `src/verify.ts:1027-1030` |
| S85 | 9.2 | "An entry revokes a layer credential when its `id` matches that credential's `jti`, and a subject when its `did` matches. An entry MUST name at least one" | TRUE | `parseRevocationList`, `checkRevocation` |
| S86 | 9.2 | "The list is unsigned and its authority is entirely the verifier's decision to load it" | TRUE | no signature field |
| S87 | 9.2 (330) | "`passport_meta.revocation_status` MUST NOT be treated as a revocation check in either case" | TRUE | read nowhere |
| S88 | 9.3 | "Freshness is a policy a verifier can now enforce ... nothing pushes a new list to anyone, and nothing sets a minimum policy" | TRUE | |
| S89 | 9.3 | "a credential that declares no `credentialStatus` cannot be revoked by anyone" | TRUE | and deactivation then misses it too (§14.6) |
| S90 | 10 | "`passport_signature` as a 3-of-5 threshold signature → one Ed25519 signature per layer credential" | TRUE | |
| S91 | 10 | "The identifier is written `did:kemet:...` → `did:seshat:...`; same derivation, different namespace" | TRUE | |
| S92 | 10 | "A published DID method ... → method specified in `DID-METHOD-SESHAT.md`, documents built and signed, resolver implemented for file and HTTPS sources, and a registry that serves the document at `GET /did/seshat/<id>`" | TRUE | |
| S93 | 10 | "It is not registered with the W3C DID Extensions registry ... it is not self-certifying, and no DID Core conformance is claimed" | TRUE | |
| S94 | 10 | "`did_document_url` published to IPFS (R-005) → field carried, always null" | TRUE | `sampleC1` writes null; a value is accepted and read by nothing |
| S95 | 10 | "`issuing_registry`, on-chain revocation → `seshat.home_registry` in C1 and `passport_meta.issuing_registry` ... revocation by a status list credential" | TRUE | |
| S96 | 10 | "ZK proofs (`zk_security_proof`, `zk_economic_proof`) → fields accepted, never produced or verified" | TRUE | typed, never read |
| S97 | 10 | "Nested VCs per C2 credential with `vc_signature` → carried as data, never verified" | TRUE | typed, never read |
| S98 | 10 | "Field-level selective disclosure (BBS+/SD-JWT) → layer-level disclosure, plus tier credentials ... it does not hide arbitrary fields of a credential" | TRUE | |
| S99 | 10 | "`Fresh(C7) <= 5 min` inside `Valid()` → opt-in check, off by default" | TRUE | `requireFreshLive` |
| S100 | 10 | "Live monitoring feed for C7 (R-027) → There is no feed of live C7 assertions" | TRUE | |
| S101 | 10 | "Registry-anchored issuer identity → offline, issuer identity rests on its own card; online, a verifier can require the issuer to be registered at a registry on its own chain" | TRUE | |
| S102 | 10 | "On-chain revocation → status list credentials checked at verification time" | TRUE | |
| S103 | 10 | "Reputation calibration and transfer → `ported_reputation` carried as data" | TRUE | |
| S104 | 10 | "Cross-layer consistency (R-023) → not implemented" | TRUE | though one cross-layer rule exists (distinct strong issuers, `src/verify.ts:940-958`) and §7 does not state it |
| S105 | 10 | "Merkle version chain (R-035) → `previous_version_hash` chains passports, no Merkle root" | TRUE | |
| S106 | 10 | "Completed work recorded by the registry in C4 → a two-party work agreement and a client-issued completion attestation" | TRUE | |
| S107 | 11 | "A rotation is reported by its successor ... A card that merely lists a different key proves nothing and is refused" | TRUE | `src/registration.ts` succession rule |
| S108 | 11 | "A retired key is not a key ... key resolution refuses an entry whose `active_until` has passed" | TRUE | and it refuses what the key signed while current too: finding 2 |
| S109 | 11 | "This is enforced where keys are resolved, not at each call site" | TRUE | `findKey` |
| S110 | 11 | "What it does not yet cover: a DID document presented to a registry that lists a retired key in `assertionMethod` is still accepted, because the document verifier has no archive to compare against" | STALE | finding 13: the check exists, optionally |
| S111 | 11 | "A role claim is not an accreditation ... a registration is not a vetting" | TRUE | |
| S112 | 11 (392) | "A card is not a credential unless somebody the verifier trusts handed it over" | FALSE | finding 1 |
| S113 | 11 | "a verifier that is handed a card map by its caller is trusting the caller, and no signature check inside the library can tell a forged card from a real one" | TRUE | and it is worse than stated (finding 1) |
| S114 | 11 | "A proof of possession names what it authorises ... a statement dated in the future authorises nothing" | TRUE | `registration.ts`, `POSSESSION_CLOCK_SKEW_SECONDS` |
| S115 | 11 | "A registration is authorised, not merely self-consistent ... replacing a record needs a key in the card that record already holds" | TRUE | `POST /register` |
| S116 | 11 (414) | "A status entry must name a list its issuer or its home registry publishes" | IMPRECISE | finding 16: enforced for the subject's credential only |
| S117 | 11 | "a list the subject signed about itself is refused" | TRUE | `checkStatusEntry` |
| S118 | 11 | "A subject does not choose who may revoke it ... A passport that declares **no** home registry therefore does not verify by default" | TRUE | |
| S119 | 11 | "Two ways out ... `knownRegistries` in the library, `--known-registry <did>` on `seshat verify` ... or `allowPresenterChosenStatusList`" | TRUE | `src/cli.ts:576-580`, `src/verify.ts:119` |
| S120 | 11 | "`agent_name` and `agent_version` must be plain text: control characters, bidi overrides and isolates, zero-width marks and lone surrogates are refused" | TRUE | `isPlainText` |
| S121 | 11 | "Two spellings that render the same are still two different names ... a verifier compares names by bytes" | TRUE | no normalisation anywhere |
| S122 | 11 (437) | "A retired key authorises nothing, and the document says which keys are retired" | FALSE | finding 3 |
| S123 | 11 | "A DID document has no serial, so the resolver keeps the newest it has seen ... memory, not a stored history ... a serial is the complete fix and is not built" | TRUE | `SeshatResolver.newest` |
| S124 | 11 (456) | "The origins the walk reaches become the HTTP fetcher's allow-list ... and a caller that seeds the set cannot widen it" | FALSE | finding 10 |
| S125 | 11 | "Equivocation is provable, not prevented" | TRUE | |
| S126 | 11 | "Self-assertion is not truth. No check in §8 is about accuracy" | TRUE | |
| S127 | 11 | "A passport is a bearer credential. Nothing binds it to the process presenting it" | TRUE | |
| S128 | 11 | "Key compromise ... a stolen verification key forges layers until the passport is renewed with a rotated key" | TRUE | now, because retired keys are refused (at finding 2's cost) |
| S129 | 11 | "The method is not yet a standard" | TRUE | and DID-METHOD says the same |
| S130 | 11 | "Layer omission is silent" | TRUE | |
| S131 | 11 | "Work attestations are one party's word ... nothing stops two colluding DIDs from attesting each other's work in a circle" | TRUE | |
| S132 | 12 | "It is a new Seshat credential type ... no consensus, no escrow, no settlement, no money" | TRUE | |
| S133 | 12.1 | "`seshat_work_version` `"0.1"`" | TRUE | `WORK_VERSION` |
| S134 | 12.1 | "`agreement_id` `urn:seshat:agreement:` + SHA3-256 of the canonical terms, derived, never assigned" | TRUE | `agreementIdFor` |
| S135 | 12.1 | "`terms_hash` SHA3-256 of the canonical `terms`" | TRUE | |
| S136 | 12.1 | "`signatures` one entry per party" | TRUE | signing twice replaces the earlier entry |
| S137 | 12.1 | "`client_did` and `worker_did` MUST be different DIDs" | TRUE | `validateWorkTerms` |
| S138 | 12.1 | "`price.amount` is a decimal string, never a float. `price.currency` is a three-letter uppercase code" | TRUE | `DECIMAL`, `CURRENCY` |
| S139 | 12.1 | "Each party signs with its **assertion** key" | TRUE | refused on signing and on verification |
| S140 | 12.1 | "An agreement is valid only when both signatures verify" | TRUE | `signature:client` / `signature:worker` |
| S141 | 12.1 (530) | "Each signature verifies against the key its `kid` names in the signer's own C1 archive, so a party that rotated keys after signing still verifies" | FALSE | finding 2 |
| S142 | 12.1 | "`agreement_id` MUST equal the id derived from the terms" | TRUE | check `agreement-id` |
| S143 | 12.2 | "`iss` MUST be the DID the terms name as client, and MUST NOT equal `sub`" | TRUE | check `issuer-is-client`, `not-self-issued` |
| S144 | 12.2 | "A worker cannot attest its own completion: issuance refuses, and a forged one fails `not-self-issued`" | TRUE | `issueCompletionAttestation`, `verifyCompletionAttestation` |
| S145 | 12.2 | "`sub` MUST be the DID the terms name as worker" | TRUE | check `subject-is-worker` |
| S146 | 12.2 | "The embedded agreement MUST verify, both signatures included" | TRUE | agreement checks are copied into the verdict |
| S147 | 12.2 | "`agreement_hash` and `agreement_id` MUST match the embedded terms" | TRUE | |
| S148 | 12.2 | "The attestation is signed with the client's **verification** key" | FALSE | finding 12.4 |
| S149 | 12.3 | "A verified attestation from a party other than the subject is `peer-attested`. It is never `role-attested`" | TRUE | `attestationTrust` |
| S150 | 12.3 | "C4's effective trust is the higher of its own credential's trust and the best verified attestation" | TRUE | `effectiveTrust` |
| S151 | 12.3 | "a self-issued attestation changes nothing and makes the passport invalid" | TRUE | `work-record` fail |
| S152 | 12.3 | "C2 and C3 are still judged on their own issuers" | TRUE | |
| S153 | 12.3 | "the passport's `strength` verdict stays a statement about identity layers" | TRUE | |
| S154 | 12.4 | "Two DIDs are not two parties" | TRUE | |
| S155 | 12.4 | "An attestation is **discounted** when it lies inside a cycle ... the report marks it `CIRC` with the reason" | TRUE | Tarjan SCC, `src/report.ts:61` |
| S156 | 12.4 | "`verifyPassport` accepts `counterpartAttestations` ... They are never counted for the passport being verified" | TRUE | `summarizeWorkRecord` |
| S157 | 12.4 | "With them, the check `independence` reports that the reciprocity question was asked and answered" | PREVIOUSLY REPORTED | `SECURITY-REVIEW-ECONOMIC` 7: any non-empty set passes |
| S158 | 12.4 | "Without them, the check is reported `skipped` and the work record says, in words, 'independence not checked: ...'" | TRUE | exact string in `src/work.ts:1026` |
| S159 | 12.4 | "The residual gap ... a passport presented on its own cannot prove that its attestations are independent" | TRUE | |
| S160 | 12.5 | "It does not prove the client is a real organisation" | TRUE | |
| S161 | 12.5 | "It does not prove the work was done, or done well" | TRUE | |
| S162 | 12.5 | "It does not move money, hold funds or settle anything" | TRUE | |
| S163 | 12.5 | "It does not make a loop impossible" | TRUE | |
| S164 | 12.5 | "It does not count work that belongs to another DID ... fails its own check (`about-this-passport`)" | TRUE | |
| S165 | 12.5 | "Attaching it is refused too, but the verifier does not rely on the presenter having used the attaching route" | TRUE | `attachAttestation` + `expectedSubject` |
| S166 | 12.5 | "It does not make an unattested worker look worse" | TRUE | |
| S167 | 13.1 | "A **tier authority** — a party the verifier already trusts ... issues an `SeshatTierCredential`" | TRUE | |
| S168 | 13.1 | "`seshat.client_commitment` `sha3-256("seshat:tier:v2:" + authority_did + ":" + tier + ":" + client_did + ":" + worker_did + ":" + nonce)`" | TRUE | exact template in `src/disclosure.ts:126` |
| S169 | 13.1 | "`seshat.commitment_version` `seshat-tier-v2`. Absent means the deprecated v1" | TRUE | |
| S170 | 13.1 | "`seshat.attestation_commitment` `sha3-256("seshat:tier:attestation:" + attestation_jti + ":" + nonce)` ... Absent when the credential rests on nothing" | TRUE | |
| S171 | 13.1 | "`seshat.tier_scheme` the tier scheme's name, so a verifier can apply its own policy" | IMPRECISE | written on issue, read by no verifier |
| S172 | 13.1 | "The client's DID is an **input to the commitment and never appears in the credential**" | TRUE | `tierCredentialLeaksClient` |
| S173 | 13.1 | "The nonce is generated per (client, worker) pair and given to the client, not to the worker" | PREVIOUSLY REPORTED | `SECURITY-REVIEW-PRIVACY-DOS` 6: per call |
| S174 | 13.1 | "A verifier sees the tier, the worker, the authority and the commitment; it learns nothing about which client" | TRUE | of the credential |
| S175 | 13.1 | "`verifyTierCredential` checks the authority's signature ..., the subject binding, the tier ..., the completion ..., the commitment's shape, the optional attestation binding, and the validity window" | TRUE | |
| S176 | 13.1 | "It has no parameter for a client DID, because it has no use for one" | TRUE | |
| S177 | 13.1 | "the credential's own `ctx.cards` → `peer-attested`; `requiredTier` fails" | TRUE | |
| S178 | 13.1 | "the verifier's `trustedCards`, and it is the card presented → `role-attested`" | TRUE | `src/disclosure.ts:496-512` compares the card itself |
| S179 | 13.1 | "`seshat tier verify` takes the same split: `--authority` ... `--trusted-authority`" | TRUE | `src/cli.ts:1395-1415` |
| S180 | 13.1 | "`publishAttestationId` writes the plain id ... and the verdict then records `attestation-identity: skipped`" | TRUE | |
| S181 | 13.1 | "A verifier that requires a tier also requires, by default, that the credential names an `attestation_id` ... that its `jti` is the id the credential names ... The check is `attestation-required`" | IMPRECISE | since v2 the credential normally carries `attestation_commitment`, and the verifier accepts either |
| S182 | 13.1 | "A verifier that deliberately does not want the completion sets `requireAttestation: false` and the verdict records `attestation-required: skipped`" | TRUE | |
| S183 | 13.2 | "BBS+ ... needs a pairing-friendly curve and a library this repository does not have" | TRUE | one dependency, `jose` |
| S184 | 13.3 | "The authority is trusted absolutely" | TRUE | |
| S185 | 13.3 | "an authority whose card came with the credential is `peer-attested` and satisfies no tier requirement" | TRUE | |
| S186 | 13.3 | "The v1 input was `sha3-256("seshat:tier:" + client + ":" + worker + ":" + nonce)` ... The authority and the tier are now part of the input" | TRUE | |
| S187 | 13.3 | "**cross-authority repeat counting is gone**" | TRUE | |
| S188 | 13.3 | "The v1 derivation stays in the code and in the conformance vectors, marked deprecated" | TRUE | `clientCommitment`, `conformance/vectors/tier-commitment.json` |
| S189 | 13.3 | "The nonce ... must be 32 random bytes, base64url, with at least eight distinct byte values" | TRUE | `isStrongNonce` |
| S190 | 13.3 | "Two attestations from the same client to the same worker share a commitment, deliberately" | PREVIOUSLY REPORTED | `SECURITY-REVIEW-PRIVACY-DOS` 6: they never share one |
| S191 | 13.3 | "The same client across different workers is not linkable" | TRUE | |
| S192 | 13.3 | "Metadata is not hidden ... Nothing here is a mix network" | TRUE | |
| S193 | 13.3 | "A verifier that cannot check the completion does not learn which one it is" | TRUE | salted pointer |
| S194 | 13.3 | "The client has to cooperate" | TRUE | |
| S195 | 13.3 | "The completion behind a tier is checked, not weighed" | TRUE | |
| S196 | 13.3 (727) | "Revocation of a tier credential is a status list away, and nothing more" | NOW TRUE | finding 7, closed by `05e9c54` (#59): the sentence was rewritten to describe the check |
| S197 | 13.3 | "It is one field, not arbitrary disclosure" | TRUE | |
| S198 | 14 | "`src/registry.ts` is a running service: `seshat registry serve --dir <dir> --port 8080`" | TRUE | ran it |
| S199 | 14.1 | "`GET /health` — the registry's DID, its status list id, and how many records it holds" | IMPRECISE | it reports counts by kind, not a total |
| S200 | 14.1 | "`GET /did/seshat/<id>` ... `GET /statuslist` ... `GET /trustlist` ... `GET /card` ... `GET /log` ... `GET /log/head` ... `GET /log/entry/<i>` ... `GET /registry`, `GET /registry/<did>`" | TRUE | all present, `src/registry.ts:1414-1650` |
| S201 | 14.1 | "`POST /register` ... `POST /verify` ... `POST /revoke` (admin token) ... `POST /deactivate` (admin token) ... `POST /status/reserve` (15 minutes by default) ... `POST /status/release` (admin token) ... `POST /vouch` ... `POST /vouch/anchor` (admin token) ... `GET /vouches/<did>`" | TRUE | all present, with the stated gates |
| S202 | 14.1 | "The route table" (completeness) | IMPRECISE | `/ready` and `/metrics` are served and are not in it |
| S203 | 14.1 | "Registration is open, and it requires a passport that declares a status entry naming this registry's list at the bit this registry reserved" | TRUE | 422 for each part |
| S204 | 14.1 | "The bit is reserved first (`POST /status/reserve`), because the passport must declare it when it is issued" | TRUE | |
| S205 | 14.1 | "A record holds the DID, its kind, its claimed issuer role, the passport hash, the hash over the credentials, its C1, its signed DID document, the bit it owns, and the registry that speaks for it" | TRUE | `RegistryRecord` |
| S206 | 14.1 | "Re-registering the same DID replaces the record and keeps its index, so a revoked DID stays revoked until an operator clears it" | TRUE | index preserved; revocation state re-derived from the record's `revoked` |
| S207 | 14.2 | "It means the registry has seen a passport that verifies and a DID document whose proof checks out, and it has stored them" | TRUE | |
| S208 | 14.2 | "It does **not** mean the owner was vetted ... The word to use is 'known', not 'trusted'" | TRUE | |
| S209 | 14.2 | "the registry appends a `contest` entry to its log and reports `contested: true` on the record" | TRUE | `src/registry.ts:1751` |
| S210 | 14.2 | "the online verdict reports `subject_contested`" | TRUE | |
| S211 | 14.2 | "A passport is therefore not invalid because its DID is contested" | TRUE | |
| S212 | 14.3 | "Issuer cards the presenter did not ship ... if the passport carries no card for it and the registry has the issuer's C1, the card is added before verification" | TRUE | `enrichWithKnownCards` |
| S213 | 14.3 | "The subject must be registered, not revoked and not deactivated; every issuer must be registered and not revoked; and the status list must check out" | TRUE | |
| S214 | 14.3 | "The response carries the offline verdict alongside the registry's facts" | TRUE | |
| S215 | 14.3 | "Registration therefore stores a hash over the credential JWTs themselves (`credentials_hash`), and verification recomputes it and reports `credentials_match`" | TRUE | |
| S216 | 14.3 | "A mismatch makes the passport invalid online, and the remedy is to register the passport you intend to present" | TRUE | `valid` includes `credentialsMatch` |
| S217 | 14.3 | "A record written before this existed carries no binding, and is reported as `subject_bound: false`" | TRUE | |
| S218 | 14.4 | "No client identity on the transport ... authorisation is the admin token rather than a caller" | TRUE | |
| S219 | 14.4 | "The admin token is a bearer token in a file with mode 0600; it is not a user system, and there is one of them" | TRUE | `chmodSync(..., 0o600)` |
| S220 | 14.4 | "A reservation expires after fifteen minutes by default" | TRUE | `reservationTtlSeconds ?? 900` |
| S221 | 14.4 | "the JSON store replaces the whole file on every reservation, so filling the list is quadratic in bytes written" | TRUE | `persist()` rewrites the state |
| S222 | 14.4 | "No replication" | TRUE | |
| S223 | 14.4 | "No revocation of registrations by anyone but the operator, and no appeal, no expiry, no re-verification" | TRUE | |
| S224 | 14.4 | "Every write takes the directory lock ... treated as abandoned after 30 seconds ... wait five seconds and then fail" | TRUE | `STALE_LOCK_MS`, 5 s deadline, every mutator locks |
| S225 | 14.4 | "Storage is a JSON file replaced atomically on every write" | TRUE | tmp + rename |
| S226 | 14.4 | "It is not a trust anchor, and it is not the root of anything" | TRUE | |
| S227 | 14.5 | level table (`unknown`, `known`, `attested`, `accepted`; who decides) | TRUE | `levelOf` |
| S228 | 14.5 | "A **vouch**: `seshat-issuer-vouch`: a compact JWS with payload `{typ, iss, sub, role, iat}`, signed by a key the voucher's own C1 card carries at `iat`" | TRUE | `findKey(..., { at: iat })` |
| S229 | 14.5 | "`POST /vouch` takes the JWS and records it; `POST /vouch/anchor` (admin token) has the registry vouch for an issuer itself" | TRUE | |
| S230 | 14.5 | "`GET /vouches/<did>` returns every vouch for a subject, with each voucher's strike count and whether it counts" | TRUE | |
| S231 | 14.5 | "The record is a `vouch` entry in the log, so anyone holding the log recomputes the book without the registry" | TRUE | `vouchBook` reads `logEntries()` |
| S232 | 14.5 | "Refused: not registered (422), self-vouch (422), bad signature or key-at-`iat` (422), subject not a live issuer (422), voucher revoked/deactivated/struck (403)" | TRUE | each code in place |
| S233 | 14.5 | "A vouch does not expire ... a permanent strike ... a struck voucher attests nobody" | TRUE | |
| S234 | 14.5 | "A voucher may vouch for `vouchBudget` issuers, default 3, and the budget does not refill" | TRUE | `options.vouchBudget ?? 3` |
| S235 | 14.5 | "The registry's own DID ... is the anchor of its own verifications and is not budgeted" | TRUE | `standing()` short-circuits; the anchor route skips the budget |
| S236 | 14.5 | "Strong is bound to attested ... Offline ... the check is not made" | TRUE | |
| S237 | 14.5 | "`accepted` is reported beside `strong` as `registry.accepted`, never folded into it" | TRUE | |
| S238 | 14.5 | "a registry's default `acceptedAttesters` is itself" | TRUE | `acceptedFor` defaults to `[store.registryDid]` |
| S239 | 14.5 | threat-model table, six parties | TRUE | matches the route behaviour |
| S240 | 14.5 | "No global trust decision ... No quality floor on a vouch ... No anonymity for the voucher ... No offline acceptance ... No revocation of a vouch" | TRUE | |
| S241 | 14.6 | "Deactivation is terminal, and it is enforced on four surfaces" (record 409, status bit, online verdict, resolution metadata) | TRUE | |
| S242 | 14.6 | "a credential that declares no `credentialStatus` cannot be reached by surface 2, so it stays verifiable offline after deactivation" | TRUE | |
| S243 | 14.7 | flag table (`--tls-cert/--tls-key`, `--ca`, `--require-https`) | TRUE | all present on the stated commands |
| S244 | 14.7 | "`--require-https` ... a trust list naming a plain-http registry fails closed at that entry, with the URL in the message" | TRUE | `requireHttps` in the directory |
| S245 | 14.7 | "`--ca` is not 'skip verification' ... `test/tls.test.ts` proves both halves" | TRUE | `test/tls.test.ts` |
| S246 | 14.7 | "no client certificates ... no rotation, no OCSP, no HSTS" | TRUE | |
| S247 | 14.7 | "Redirects are followed to a bound of five, and a redirect that changes scheme is refused" | TRUE | `DEFAULT_MAX_REDIRECTS = 5`, scheme check |
| S248 | 14.8 | "at most 120 requests in any 60 seconds by default ... Sliding and not fixed" | TRUE | timestamp list per client |
| S249 | 14.8 | "A client over the limit gets `429`, a `retry-after` header, and a body carrying `retry_after_seconds` and `limit`" | TRUE | |
| S250 | 14.8 | "`X-Forwarded-For` is ignored entirely [by default] ... the client is the rightmost hop that is not itself a trusted proxy" | TRUE | `clientKey` |
| S251 | 14.8 | "A list entry that is not an address or a range stops the process at start-up with the bad entry in the message" | TRUE | `parseTrustedProxy` throws |
| S252 | 14.8 | "the counter is in memory and per process ... a guard against a runaway script, not a defence against a distributed client" | TRUE | |
| S253 | 15.1 | "`RegistryBackend` is what the server needs: `get`, `all`, `register`, `revoke`, plus the registry's own identity and admin token" | TRUE | interface at `src/registry.ts:184` |
| S254 | 15.1 | "`RegistryStore` ... one file, replaced atomically ... `SqliteRegistryStore` ... transactional writes" | TRUE | |
| S255 | 15.1 | "It uses `node:sqlite`, which ships with Node 22 and is flagged experimental there" | TRUE | `src/registry-db.ts` |
| S256 | 15.1 | "There is no migration path between the two: pick one when you start. Neither is designed for more than one writer process" | TRUE | |
| S257 | 15.2 | "a list of every registered DID ... a page per agent ... a form that takes a passport and returns the online verdict" | TRUE | `/ui`, `/ui/agent/<did>`, `/ui/verify` |
| S258 | 15.2 | "Everything rendered from user data is HTML-escaped, and a test registers an agent whose name is `<script>alert(1)</script>`" | TRUE | `test/registry-ui.test.ts:145-160` |
| S259 | 15.2 | "What the UI is not: an account system" | TRUE | |
| S260 | 16.1 | "A registry MUST refuse to register a passport that names a different registry as its home (409), and MUST refuse a passport whose metadata and C1 disagree, or whose document names a different home (422)" | TRUE | |
| S261 | 16.1 | "Verification MUST refuse a document, served at the DID's home, that names another home" | TRUE | `home-resolution` |
| S262 | 16.1 | "Every registry publishes a credential at `GET /trustlist` ... A verifier holds a set of **anchors** and walks the lists from them, breadth first, to a configured depth" | TRUE | |
| S263 | 16.1 | "A registry that no list on the chain names is not acceptable, and the refusal names the registry and says why" | TRUE | |
| S264 | 16.1 | "No propagation of revocation ... a verifier checks that it is (`status-home`)" | TRUE | |
| S265 | 16.2 | the six rejected models and the property each fails | TRUE | design rationale; the mechanics it names (max_path_length, serial, Merkle log, monitor) exist |
| S266 | 16.2 | "the walk starts at the verifier's anchors and goes *down*" | TRUE | |
| S267 | 16.3 | surface table (`--home-registry`, `POST /register`, `GET /trustlist`, `registry trustlist`, `seshat verify --registry`, `POST /verify`, `seshat monitor`, `--equivocation-proof`, `--trust`/`--trust-file`) | TRUE | all present |
| S268 | 16.3 | "Federated verification reports seven checks beyond the offline ones" | TRUE | exactly seven ids |
| S269 | 16.3 | "`max_path_length` ... The default is 0" | TRUE | `maxPathLengthFor` |
| S270 | 16.3 | "The `serial` ... monotonic per registry, signed inside the list, and a verifier that remembers the last serial it saw refuses a lower one. `--seen-serials` keeps that memory across runs" | TRUE | |
| S271 | 16.3 | "A repeated identical serial is not a rollback" | TRUE | |
| S272 | 16.4 | log surface table (`/log?from&count`, default 200, maximum 1000, `more`; `/log/head`; `/log/entry/<i>`) | TRUE | `LOG_PAGE_DEFAULT/MAX` |
| S273 | 16.4 | "The tree is RFC 9162's (§2.1.1): a leaf is `SHA3-256(0x00 ‖ canonical(entry))`, an interior node is `SHA3-256(0x01 ‖ left ‖ right)`" | TRUE | `src/log.ts` |
| S274 | 16.4 | "Leaf hashes are cached against the log length ... A monitor walks the pages and refuses a log past its own `maxLogEntries` (default 50 000) by name" | TRUE | |
| S275 | 16.4 | "The head carries no expiry, deliberately" | TRUE | `{iss, tree_size, root, iat}` |
| S276 | 16.4 | "A monitor compares registries ... verifies every proof before writing it" | TRUE | |
| S277 | 16.4 | "`--state <file>` ... refuses an entry it saw before that has since changed or disappeared" | TRUE | |
| S278 | 16.4 | equivocation table (nothing / another DID / this DID / does not verify) | TRUE | |
| S279 | 16.4 | "Both heads are checked against the cards ..., so a forged proof cannot make a verifier refuse an honest passport" | TRUE | `SECURITY-REVIEW-2` 1 closed |
| S280 | 16.4 | "A registry checks the evidence itself on `POST /verify` ... on both the local and the federated path" | TRUE | |
| S281 | 16.4 | "A proof needs standing, and an entry needs a record" | TRUE | |
| S282 | 16.4 | "What the log gives, exactly ... What the log does not give ... no compact consistency proof" | TRUE | |
| S283 | 16.5 | six bullets (policy is each operator's; a malicious home can lie; identity rests on a card; equivocation provable only when somebody looks; nothing cached; TRQP not implemented) | TRUE | |
| S284 | 7.1 | "A verifier that wants more has to hold the card it trusts, which online means asking a registry that knows the issuer, and offline means being given the card out of band" | IMPRECISE | finding 17: the library and the registry's own `/verify` do; `seshat verify --registry` does not |

## docs/DID-METHOD-SESHAT.md

| # | § | Sentence | Verdict | Note |
|---|---|---|---|---|
| D1 | 1 | "The method name is `seshat`, so every identifier begins `did:seshat:`" | TRUE | `DID_METHOD` |
| D2 | 2 | "`<method-specific-id>` is the lowercase hexadecimal SHA3-256 digest of 32 bytes of agent entropy" | TRUE | `didFromEntropy` |
| D3 | 2 | "The identifier MUST be exactly 64 lowercase hex characters ... Uppercase hex is not a valid identifier, and a resolver MUST return `invalidDid` rather than normalise it" | TRUE | `isDidSeshat`, `resolve()` |
| D4 | 2 | "The entropy MUST be 32 bytes from a cryptographically secure random source, generated once by the agent (or its creator) and kept private" | IMPRECISE | `randomBytes(32)`; the key file holds the entropy in plaintext, which the document only warns about in §7 |
| D5 | 2 | "The identifier is **fixed for the agent's life**" | TRUE | |
| D6 | 2.1 | "The identifier commits to entropy only. It does **not** commit to a public key ... and it does not name a host" | TRUE | |
| D7 | 2.1 | "a `did:seshat` identifier is not self-certifying" | TRUE | |
| D8 | 3 | the example document's members (`@context`, `id`, `controller`, `verificationMethod`, `authentication`, `assertionMethod`, `keyAgreement`, `seshat`, `proof`) | TRUE | `didDocumentFromC1` builds this shape |
| D9 | 3.1 | "`id` MUST be the identifier being resolved" | TRUE | the resolver compares `document.id` to the requested DID |
| D10 | 3.2 | "`verificationMethod` MUST contain one entry for **every key in the agent's archive**, current and retired" | IMPRECISE | the builder does; `verifyDidDocument` never compares the two |
| D11 | 3.3 | "`authentication`, `assertionMethod` and `keyAgreement` MUST reference only the **current** key of each role ... A retired key verifies what it signed and authorises nothing new" | FALSE | the second half is finding 2; the first half is enforced only when the document declares its retired keys (finding 3) |
| D12 | 3.4 | "`keyAgreement` MAY be absent ...; `authentication` and `assertionMethod` MUST each contain exactly one entry" | IMPRECISE | the builder emits exactly one; the verifier accepts any number (finding 12.3); the builder emits `keyAgreement: []` rather than omitting it, which the MAY allows |
| D13 | 3.5 | "The document MUST carry a `proof`" | TRUE | |
| D14 | 3.6 | "`seshat` is an extension member. A DID Core consumer that does not understand it MUST ignore it" | TRUE | nothing in the method reads a consumer's interpretation |
| D15 | 3.7 | "`seshat.home_registry`, when present, MUST be a `did:seshat` identifier" | FALSE | finding 12.2 |
| D16 | 3.1 (129) | "A signature made by `assertion-1` in November must still verify in December, after `assertion-2` has replaced it" | FALSE | finding 2 |
| D17 | 3.1 | "Keeping the archive in the document is what makes 'keys rotate, the identity does not' true in practice and not only in the paper" | FALSE | finding 2: the archive keeps the keys and the verifier refuses to use them |
| D18 | 4 | "The document is signed by the agent's **assertion key**, over the RFC 8785 canonical JSON of the document with the `proof` member removed" | TRUE | `didDocumentSigningInput` |
| D19 | 4.1-4.6 | the six verifier steps (proof type; key in the document; controller; key in `assertionMethod`; payload equals the signing input; signature) | TRUE | each present in `verifyDidDocument` |
| D20 | 4 | "The assertion key signs, not the verification key" | TRUE | enforced on build; the verifier only requires membership in `assertionMethod` |
| D21 | 4.1 | "The proof establishes that the document was produced by the holder of the key it lists, and that the key list, the service endpoints and the `seshat` block have not been altered since" | TRUE | the signature covers the whole document |
| D22 | 4.1 | "It does **not** establish that the key belongs to the identifier" | TRUE | |
| D23 | 5.1 | the resolution result shape (`didResolutionMetadata`, `didDocument`, `didDocumentMetadata.created`) | TRUE | |
| D24 | 5.1 | the five error values (`invalidDid`, `methodNotSupported`, `notFound`, `invalidDocument`, `sourceUnavailable`) | TRUE | all five reachable |
| D25 | 5.1 | "A resolver MUST NOT answer `notFound` when a source was unreachable" | TRUE | `lastError` wins over a miss |
| D26 | 5.2 | "**Profile A — local document store.** A directory holding one file per agent, `<dir>/<method-specific-id>.json`" | TRUE | `FileDidSource` |
| D27 | 5.2 | "**Profile B — HTTPS well-known path** ... `{base}/did/seshat/{method-specific-id}` with `Content-Type: application/did+json`. `404` means 'not held here'; any other non-2xx is an error" | TRUE | `HttpDidSource`; the content type is requested, not checked |
| D28 | 5.2 | "**Profile C — the Seshat registry**" | TRUE | `GET /did/seshat/<id>` |
| D29 | 5.2 | "A resolver MUST try its sources in configured order and MUST stop at the first document that passes §4. It MUST NOT skip past a document that failed verification" | TRUE | `resolve()` returns `invalidDocument` |
| D30 | 5.3 | "**No caching rule yet.** `didDocumentMetadata` carries `created` only. There is no `versionId`, no `updated`, and no signed version chain" | IMPRECISE | the registry's resolution result carries `updated` (`src/registry.ts:1427`) |
| D31 | 5.3 | "**No global resolvability.** Two implementations resolve the same DID only if they share a source" | TRUE | |
| D32 | 5.3 | "Deactivation is reported, not signed by the method ... A source that serves a bare document cannot report a deactivation at all" | TRUE | |
| D33 | 6.1 | the six create steps; "Steps 1–5 are implemented ... Step 6 is the operator's job today: the repository publishes to a directory, and the HTTPS profile is implemented for reading" | IMPRECISE | the registry publishes at the Profile B path, so a server is shipped |
| D34 | 6.2 | "Resolution as specified in §5. No network access is required for Profile A" | TRUE | |
| D35 | 6.3 | "An update is a key rotation. It MUST: 1. be authorised by the current assertion key ... 5. re-sign the document with the assertion key that authorises the rotation" | IMPRECISE | `rotateKey` checks only that the key's role is `assertion`; it never checks that key is in the C1's archive or current |
| D36 | 6.3 | "2. add a new key record for the rotated role and set `active_until` on the old one; 3. keep the retired key in `verificationMethod`; 4. move the pointers to the new key" | TRUE | `rotateKey` + `didDocumentFromC1` |
| D37 | 6.4 | "Deactivation is expressed twice, and it is terminal" (document member; status bit; metadata; cannot re-register) | TRUE | |
| D38 | 6.4 | "A deactivated identifier MUST still resolve ... and MUST NOT be re-registered or re-created" | TRUE | 409, and the store throws |
| D39 | 6.5 | "an identifier has **one home registry** ... named in `seshat.home_registry` in the DID document and in the `C1_core_identity` credential" | TRUE | |
| D40 | 6.5 | "A registry that accepts the registration MUST refuse a document whose home differs from the passport's, and verification MUST refuse a document, served at the DID's home, that names another home" | TRUE | |
| D41 | 7 | "A stolen assertion key forges documents and passport updates until a rotation is published" | TRUE | and, per finding 3, a rotation does not stop it while the retired list is optional |
| D42 | 7 | "**A second home.** Nothing in the method stops a subject from signing two documents that name two different home registries" | TRUE | |
| D43 | 7 | "**Replay of old documents.** ... Pinning, or the registry, is the answer; neither exists yet" | STALE | finding 13: the registry exists and the resolver keeps the newest document |
| D44 | 7 | "**Entropy loss.** ... Store the key file, which holds both" | TRUE | the key file holds the entropy and the keys |
| D45 | 7 | "**Correlation.** The identifier is a stable pseudonym" | TRUE | |
| D46 | 8 | the three privacy bullets (256 bits of derived entropy; the document reveals the key history; resolution traffic) | TRUE | |
| D47 | 9 | conformance table: derivation, construction, proof, Profile A, Profile C, error semantics, update/rotation, deactivation, one home, version chain not implemented, W3C entry not submitted | TRUE | |
| D48 | 9 (359) | "Profile B, HTTPS well-known path (§5.2) — implemented for reading; no server shipped" | FALSE | finding 13: the registry serves that exact path |
| D49 | 9 (368) | "No DID Core conformance is claimed ... this method has none until the registry exists" | STALE | the registry exists as of v0.4 |

## README.md

| # | Where | Sentence | Verdict | Note |
|---|---|---|---|---|
| R1 | 1 | "A portable identity credential for autonomous agents, and the verifier that grades it with no server and no network call" | IMPRECISE | finding 15: a declared status entry needs a fetcher |
| R2 | 6-11 | "An agent gets a `did:seshat` identifier derived from entropy ... **each layer is its own credential signed by the party the paper assigns to it**" | TRUE | the party is a role string (§7) |
| R3 | 13-15 | "a reference implementation of KRS-006 ... built to prove the idea runs, not to be deployed. **v0.4 is not production software**" | TRUE | |
| R4 | 21-22 | "One runtime dependency: `jose` ... Node's `node:crypto` does the keys and the hashing" | TRUE | `package.json` |
| R5 | 26 | "Node 20 or newer and npm. Nothing else: one runtime dependency, no services, no accounts" | TRUE | `engines: >=20`; the SQLite backend needs 22, which §15.1 says |
| R6 | 39-52 | the `registry serve` banner (port, DID, list, store, rate limit, trust list, routes) | TRUE | ran it: identical except the trust-list count text |
| R7 | 54-57 | "Add `--tls-cert ...` and it serves HTTPS ...; `--require-https` ...; `--trusted-proxy 10.0.0.0/8` ...; `--rate-limit 60`" | TRUE | |
| R8 | 63-85 | the keygen / status-entry / issue commands and their output | TRUE | ran them; output matches, plus one hint line status-entry prints |
| R9 | 90-103 | "**3. Verify it, against the list it points at**" and the printed verdict | TRUE | ran it: `VALID — weak identity`, exit 0 |
| R10 | 94-103 | the sample output as printed | IMPRECISE | finding 14: abridged, and two of the four "why weak" reasons are missing |
| R11 | 105-109 | "Exit `0` ... `1` ... `2` ... `2` only happens when a passport declares no status entry at all" | FALSE | finding 9 |
| R12 | 105-108 | "`seshat issue` requires one [status entry]" | FALSE | finding 14: `--no-status` exists |
| R13 | 108-109 | "Leave off `--status-list-url` and the same passport exits `1`" | TRUE | ran it: exit 1 |
| R14 | 114-127 | the register / registry-verify commands and their output | TRUE | ran them; two extra lines (`issuer`, `home`) are printed |
| R15 | 129-132 | "you have an agent with an identifier, a passport a stranger can verify, a status bit that can be set, and a registry that knows the DID — and verifies *this* passport" | TRUE | `credentials_match` |
| R16 | 136-160 | the deactivate commands and their output | TRUE | ran them; the block is abridged (finding 14) |
| R17 | 162-163 | "Deactivation is final: registering the same DID again answers 409, and the DID's document still resolves" | TRUE | |
| R18 | 167-178 | "A credential declares one list, and only its issuer can change that, so moving to another registry means reissuing C1 with the new entry" | TRUE | `renew --status` |
| R19 | 182-194 | "A status list carries its own expiry, and a verifier can demand better than that ... `test/freshness.test.ts` proves that with a list published two hours ago" | TRUE | `test/freshness.test.ts` |
| R20 | 196-211 | the two-registry commands | TRUE | federation tests and CLI |
| R21 | 213-229 | the two trust lists as printed | TRUE | `registry trustlist` output shape |
| R22 | 231-233 | "An empty trust list is not a broken one ... `registry status-entry` writes the registry's DID into the status file, so `issue` picks the home up" | TRUE | ran it: `home` line present |
| R23 | 250-266 | "Verified by a stranger who trusts A and has never heard of B" and the six PASS lines | TRUE | the six check ids exist and are reported |
| R24 | 268-274 | "A verifier that trusts a registry which does not accept B gets a refusal that names B" | TRUE | `registry-chain` fail |
| R25 | 276-286 | "a DID cannot be registered twice: the same passport offered to a registry that is not its home is refused" | TRUE | 409 |
| R26 | 288-291 | "`--max-chain-depth` and each listing registry's `max_path_length` bound how far a chain may run ... `--seen-serials <file>` remembers the trust-list serials" | TRUE | |
| R27 | 295-306 | "A layer signed by somebody else is only worth as much as the binding between that DID and the key ... a card from the passport's own `issuers` map caps that layer at `peer-attested`; a card from a source the verifier trusts ... is what makes it `role-attested`" | FALSE | finding 1 |
| R28 | 304-306 | "offline, with only the passport in hand, no third-party layer is `role-attested`" | TRUE | |
| R29 | 308-346 | the equivocation monitor section, the proof and the refusal | TRUE | `test/log.test.ts`, `seshat monitor` |
| R30 | 341-346 | "Without `--equivocation-proof` the same run passes with `SKIP equivocation` ... Pass `--state <file>` back ... catches a registry that rewrote an entry" | TRUE | |
| R31 | 350-352 | "`did:seshat:<sha3-256(entropy)>`: fixed for the agent's life, with separate verification, assertion and key-agreement keys that rotate independently and an archive that keeps old signatures verifiable" | FALSE | the archive part is finding 2 |
| R32 | 353-356 | "A passport of seven layers ... A trust level per layer ... derived from the issuer/subject relationship, and a `strong`/`weak` verdict in words" | TRUE | |
| R33 | 357 | "Updates authenticated with the assertion key, with `previous_version_hash` chaining" | TRUE | |
| R34 | 358-359 | "Offline verification: signature, issuer, key binding, expiry, structure, integrity, creator binding, update proof, and revocation against a static list" | IMPRECISE | creator binding is skippable (finding 6) |
| R35 | 360-361 | "A demo where two agents built through different code paths exchange passports and each verifies the other" | TRUE | ran it |
| R36 | 362-364 | "The work loop: ... A worker cannot attest itself" | TRUE | ran `demo:work` |
| R37 | 365-366 | "Selective disclosure: a tier authority signs 'this worker was vouched for by a gold-tier client' over a commitment, so the verifier learns the tier and never the client" | TRUE | of the credential |
| R38 | 367-369 | "A registry that runs ... registers agents and issuers, serves DID documents at `/did/seshat/<id>`, publishes a status list, and verifies passports online, filling in issuer cards the presenter did not ship" | TRUE | |
| R39 | 370-371 | "A browser surface at `/ui` ... with no framework and no client-side JavaScript" | TRUE | |
| R40 | 372-374 | "A written DID method and a resolver ... refusing any document that does not prove itself" | IMPRECISE | a document signed by a retired key "proves itself" (finding 3) |
| R41 | 375-379 | "Federation between registries ... A passport homed at a registry no list names is refused, with the registry and the reason in the answer" | TRUE | |
| R42 | 380-383 | "A registration log per registry, with a signed tree head ... What it does not do: detect a log that omits an entry, or notice anything without somebody running a monitor" | TRUE | |
| R43 | 384-386 | "TLS between registries when it is configured ... a per-client rate limit on a sliding window that reads `X-Forwarded-For` only from a proxy you named" | TRUE | |
| R44 | 392-396 | "`npm test` — 160 tests: library, resolver, status lists, freshness, deactivation, binding, sliding-window rate limiting, TLS, the log and equivocation proofs, federation, disclosure, registry, UI and CLI" | FALSE | finding 14: 268 tests at this commit |
| R45 | 395-396 | "`npm run demo` — two agents, seven issuers, one offline verdict; `npm run demo:work` — the work loop" | TRUE | both run |
| R46 | 399-422 | "Cartographer's C2, C3 and C4 are signed by three other parties: `VERDICT VALID — strong identity` ... `role-attested` ... `WHY STRONG`" | FALSE | finding 8 |
| R47 | 401-402 | "Two agents, same protocol, same verifier — and the verdict tells them apart without being told which is which" | FALSE | finding 8: both verdicts are now identical |
| R48 | 424-441 | "Scribe signed all seven layers itself, and named the mandated role in each. That changes nothing" and its verdict | TRUE | ran it: identical |
| R49 | 443-445 | "The same run then rotates an assertion key (the DID stays, the old signature still verifies, the new key signs the update), and rejects a tampered layer, a revoked passport, an expired passport, and a guild's layer re-signed by the agent" | IMPRECISE | the demo rotates the assertion key only, so no signature *by a rotated key* is ever re-checked; "the old signature still verifies" is asserted, not demonstrated, and is false for the key that rotated (finding 2) |
| R50 | 449-453 | "That attestation travels in the worker's passport, exactly as the client signed it, and the verifier reads it as `peer-attested`" | TRUE | |
| R51 | 455-471 | the work-loop transcript | TRUE | ran `demo:work`: same steps, same refusals |
| R52 | 473-486 | the work-record block and "C4 economic reputation is self-issued, but 1 verified client completion(s) vouch for the work" | TRUE | the reason is produced by `liftedC4` |
| R53 | 501-504 | "`work agree` signs the file in place ... `work attest` refuses unless the key belongs to the client named in the terms and both parties have signed. `work attach` refuses an attestation about a different DID" | TRUE | |
| R54 | 516-521 | "`verify --registry <did>@<url>` ... exits `1` on a refusal. `issue --home-registry <did>` ... leave it off and the passport is a single-registry passport, verifiable offline and refused by federated verification" | TRUE | |
| R55 | 523-529 | "`monitor --registry ...` ... `verify --equivocation-proof <file>` refuses a passport that proof names ... `--trusted-proxy <ip\|range>` is the only way `X-Forwarded-For` is believed" | TRUE | |
| R56 | 531-539 | "`verify` exits `0` when valid, `2` when valid but revocation was not checked, and `1` when invalid ... `--status-list-url <registry>` fetches the status list named in the credential and the registry's own card to check its signature ... `renew --rotate assertion` re-issues C1 with a new key and leaves every other layer exactly as its issuer signed it ... `inspect` prints the claims without verifying anything. `revoke` appends to a static revocation list" | TRUE | |
| R57 | 552-553 | "Omit `issuer_keys` and the agent signs that layer itself — which the verifier will report as `self-asserted`, whatever role the draft names" | TRUE | |
| R58 | 557-575 | the library snippet and its printed headline | TRUE | ran the equivalent: `VALID — weak identity ...` |
| R59 | 582-587 | "**The registry is single-node and open** ... there are no client certificates, so the transport says nothing about who is calling" | TRUE | |
| R60 | 588-594 | "**Federation is a chain of signed statements, and nothing more** ... a DID's holder can still sign two passports naming two homes, which is now provable ... but only when somebody runs a monitor against both" | TRUE | |
| R61 | 595-603 | "**Revocation is checked, and freshness is the verifier's to demand, but nothing pushes** ... A credential that declares no status entry cannot be revoked by anyone ... The old static, unsigned list still exists as an offline fallback" | TRUE | |
| R62 | 604-607 | "**No zero-knowledge proofs, no BBS+, no SD-JWT** ... That authority is trusted absolutely, and nothing else is hidden" | TRUE | |
| R63 | 608-609 | "**No threshold signature** ... has no envelope signature at all" | TRUE | |
| R64 | 610-611 | "**No money in the work loop**" | TRUE | |
| R65 | 612-614 | "**A completion attestation is one party's word**" | TRUE | |
| R66 | 615-617 | "**An unattested worker is not marked down**" | TRUE | |
| R67 | 618-621 | "**A loop is caught only when the verifier can see it**" | TRUE | |
| R68 | 622 | "**No live monitoring feed.** C7 is a credential like any other, normally self-issued" | TRUE | |
| R69 | 623-627 | "**No global resolvability** ... There is no version chain, so a replayed older document is indistinguishable from the current one. `did_document_url` is still carried and always null" | IMPRECISE | the resolver now keeps the newest `proof.created` per DID (SPEC §11), so a *backwards* replay is refused within one process |
| R70 | 628-632 | "**Deactivation is enforced where it can be seen** ... a passport that never declared a status entry stays verifiable offline after deactivation" | TRUE | |
| R71 | 633-634 | "**No cross-layer consistency check** (R-023) and no Merkle version chain (R-035)" | TRUE | with the §7 note in S104 |
| R72 | 635 | "**No reputation calibration or transfer.** `ported_reputation` is carried as data" | TRUE | |
| R73 | 636-637 | "**No policy layer.** Verification returns facts, not a decision" | TRUE | |
| R74 | 638-660 | "**Reviewed three times, adversarially, and fixed where it broke**" and the three reviews' counts (nine, six, seven) | TRUE | the tests exist and pass |
| R75 | 659-660 | "What is still open after the three ...: `seenSerials` is not applied to the registry's own `/verify`, and `seshat verify` has no flag for supplying trusted cards offline" | STALE | finding 13: the registry now keeps and passes `seenSerials`; the second half is true |
| R76 | 661-665 | "**Not hardened beyond that.** No timing analysis, and no second implementation to check this one against" | TRUE | |
| R77 | 669-675 | "`conformance/vectors` holds twelve small files ... Three of them are negative" | TRUE | 12 files, 3 `negative-*` |
| R78 | 677-682 | "`npm run conformance` writes the vectors, then checks every one" | TRUE | and `SECURITY-REVIEW-2` 4 says why that is weak |
| R79 | 686-718 | the layout table (every file and its one-line role) | TRUE | every file exists and does what the line says |
| R80 | 713-715 | "test/ — 160 tests" | FALSE | finding 14: 268 |
| R81 | 720-722 | "`examples/` is created by the demo and is gitignored ... `quickstart/` is a repository file" | TRUE | `.gitignore` |
| R82 | 726-734 | the provenance paragraph ("Derived from KRS-006 ... sections 3, 4.1, 8.2 and 8.3") | TRUE | |
| R83 | 738-743 | "every source file carries an `SPDX-License-Identifier: Apache-2.0` header" | TRUE | |
| R84 | 745-748 | "`docs/adr/` holds one record per architectural decision" | TRUE | six records plus a README |
| R85 | 304-306 | "`seshat verify --registry` is the way to get the registry's own card for the issuer" | FALSE | finding 17 |

---

# What I checked and could not break

A clean area is a result only with the attacks that were tried, so these are the claims that held,
and what was done to test each:

* **The layer credential's integrity.** A payload edited after signing fails `layer-hash`; a
  credential moved to another layer fails `layer-match`; a `kid` swapped for another key in the same
  archive resolves to a different key and fails `signature`; the signature is over the compact JWS
  itself, so "sign a hash of something else" is not available. SPEC §5's claims about `layer_hash`
  and `iss` are accurate.
* **The derived metadata.** `issued_at`, `last_updated`, `valid_until` and `passport_hash` are
  recomputed and compared (`S25`, `S60`, `S61`), and `passport_meta` tampering fails
  `meta-consistency`, `passport-hash` or `registry-binding` — one of the three, never none.
* **Self-assertion cannot be laundered into attestation.** `iss === sub` wins over any role string
  (`S43`, `S44`); the demo's Scribe, with all seven mandated roles named and all seven signed by
  itself, is weak for exactly that reason.
* **The work loop's two-party rules.** A one-sided agreement is refused, a worker cannot attest
  itself, an attestation about another DID fails `about-this-passport`, and a circular pair is
  discounted with `CIRC` (`S139`-`S148`, `S155`, `S164`).
* **The tier credential's hiding.** The client DID is an input to the commitment and appears nowhere
  in the credential (`S172`); the salted attestation pointer means a verifier without the nonce
  cannot tell which completion the tier rests on (`S193`); the v2 input binds the authority and the
  tier (`S168`, `S186`); `isStrongNonce` enforces the shape §13.3 promises (`S189`). The tier path
  also gets the card-source rule *right* (`S178`), which is how I know finding 1 is a defect in
  `verifyPassport` rather than a design limit.
* **The registry's authorisation and state.** A registration needs a proof of possession naming the
  document, the kind and the role, with a one-directional clock (`S114`, `S115`); a foreign home is
  409 and a disagreeing document 422 (`S260`); deactivation is terminal on four surfaces (`S241`);
  every JSON-store mutator takes the directory lock, with the 30 s stale rule and the 5 s wait
  (`S224`); the admin token is 0600 (`S219`).
* **The vouch book.** Self-vouches, unregistered vouchers, bad key-at-`iat` signatures and
  non-issuer subjects are all 422, a struck or revoked voucher is 403, the budget is spent for good,
  and the book is recomputable from the log alone (`S228`-`S235`).
* **The log and the monitor.** RFC 9162 domain separation, signed heads, paged reads with the
  documented defaults, `maxLogEntries`, the state file, and the four equivocation outcomes
  (`S272`-`S282`). A forged proof no longer refuses an honest passport.
* **The transport and the limiter.** Sliding window at 120/60 s, `X-Forwarded-For` ignored unless
  the peer is a named proxy, rightmost-untrusted-hop selection, start-up failure on a bad range,
  429 with `retry-after` (`S248`-`S251`); redirects bounded at five with a scheme change refused
  (`S247`); `--ca` is verification, not its absence (`S245`).
* **The quickstart.** Run end to end from `dist/`: keygen, `status-entry`, `issue`, `verify` (0),
  `verify` without the list (1), `register` (201), `registry verify` (0), `deactivate`, both
  verifications failing afterwards. The README's commands work; only its sample output is abridged
  (finding 14).
* **Both demos.** `npm run demo` and `npm run demo:work` run to completion, and the work-loop
  transcript matches the README's, refusal for refusal (R51). Only the *identity* demo's headline
  verdict does not (finding 8).
* **The conformance vectors.** Twelve files, three negative, and `npm run conformance` passes. (The
  suite's inability to catch a change in the implementation is `SECURITY-REVIEW-2` 4 and is not
  re-reported.)

# What I did not attempt

* **Nothing outside this repository.** No deployed host, no third-party implementation, no DID
  registry, no network service. Every registry was started on loopback from a throwaway directory.
* **No fuzzing and no timing analysis.** Machine-generated input was `SECURITY-REVIEW-FUZZ`'s lens;
  this review reads sentences and tests them by hand.
* **No new cryptographic analysis.** I did not re-attempt the primitives, the base58btc/multicodec
  encoding, or `jose`.
* **No opinion on KRS-006 itself.** Where SPEC §10 departs from the paper, I checked that the
  departure is implemented and described; I did not judge whether the departure is right.
* **No re-litigation of the earlier reviews' findings.** Where a sentence was already checked, the
  row says so and is not counted as new. Where an earlier finding's *fix* left a sentence stale
  (findings 3, 4, 5, 13), that is new: the code changed and the words did not.
* **The docs outside the three files in scope.** `CHANGELOG.md`, `VERSIONING.md`, `docs/RUNBOOK.md`,
  `docs/DEPLOYMENT.md`, `docs/PERFORMANCE.md`, `docs/ARCHITECTURE-RECONCILIATION.md`, the six ADRs
  and `conformance/README.md` were read only where a sentence in the three in-scope files pointed at
  them.

# The pattern

Four of the eight substantive findings are the same shape: a rule was added to the code after a
review, and the sentence that describes it was left where it was, or the sentence was written to
describe the intent and the code enforces something adjacent.

* Findings 4 and 5 are requirements the code gained (`exp` on an update proof, `serial` on a status
  list) that the specification never learned about. Both make the document unusable as a
  reimplementation target, which is the one job §"Status" says it has.
* Findings 2, 3 and 13 are the reverse: the code changed the meaning of a sentence (a retired key
  now verifies nothing; a document now carries its retired keys) and the sentence still describes
  the old behaviour. Finding 2 is the expensive one, because the sentence it contradicts is the
  reason the identifier commits to entropy rather than a key.
* Finding 1 is the only one where the code and the words disagree in the direction that costs
  security: the words promise a cap the code lifts.

A specification is a contract with the next implementer, not a description of the last commit. The
three documents are unusually careful about what they *do not* claim, and that care is what makes
the over-claims expensive: a reader who has learned to trust the negatives will trust the positives
too.
