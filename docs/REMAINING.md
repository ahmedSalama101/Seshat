# What the second pass found, and where each item stands

The reviewer's second pass over the three security reviews found that some closures closed the test
and not the property. This page is the record of what that pass found and what closes each item, with
the file that carries the fix, so a later pass checks the tree instead of a transcript.

**This page is only useful while it is current.** The pull request that closes an item updates this
file in the same commit. If an entry below disagrees with the tree, the tree is right and the entry is
a defect.

## Closed

| Finding | What was wrong | Where the fix lives | What proves it |
| --- | --- | --- | --- |
| N1 (twice) | A vouch was trusted from `/vouches` names, then from a card fetched from the registry that served it | `src/federation.ts`, the `for (const entry of vouches)` loop - the vouch is verified against `cards[voucher]`, the card the walk fetched and verified, never one fetched from the serving registry; `src/vouch.ts` - the vouch commits to `card_hash` and a vouch naming another card is refused | "a registry on the chain cannot mint a card and a vouch for the anchor's DID", "a vouch counts only from a party whose card the verifier holds" |
| N2 | Every key in the passport became an issuer, then a card and a vouch were fetched per issuer per registry | `src/federation.ts` - issuers come from `LAYER_KEYS`, and every lookup draws from a budget | "a passport with forty junk issuers cannot turn the verifier into an amplifier" - measured at the registries: at most 28 requests for a passport with 40 credential keys, and at most two more than the same passport with the junk removed. The bound covers the issuer-card and vouch lookups the budget governs, not the whole traffic of a verification: the walk and the status list are counted separately, in `requests.walk` and `requests.status` |
| F3 | An issuer homed beside an anchor was never asked about itself, and nothing said so | `src/federation.ts:1285` - `registries_asked`; `docs/SPEC.md` 16.5 - the limit stated | "the registries asked are named once each", and the SPEC sentence |
| F5 | The keys were compared to the backup's own claim, never to the store | `src/backup.ts:241` - the store's DID is read out of its bytes and compared | "a backup whose claim matches its keys but not its store is refused" |
| F6 | `EPERM` from `process.kill(owner, 0)` was read as "not running" | `src/registry.ts:2385` | "a serve lock held by another user's live process is not taken over" |
| F7 | Restore took no lock, then took one that ignored the staleness rule, and a registry could start on a directory being restored | `src/backup.ts` - the lock is taken for the whole write and follows `STALE_LOCK_MS`; `src/registry.ts:2347` - a start refuses while a writer holds the lock | "an abandoned lock does not refuse every restore for ever", "a registry cannot start while a restore holds the directory" |
| N3 | A tier credential's status list could be signed by the worker | `src/disclosure.ts:723` - `homeRegistry: payload.iss` | "a status list signed by the worker does not revoke the authority's credential" |
| N4 | `--public-url http://` was accepted beside `--require-https`, and the banner printed the published URL as the bind address | `src/cli.ts:1088` and the banner lines below it | "a registry that requires TLS does not publish a cleartext URL, and says what it binds" |
| N6 | `README.md` said a tier credential cannot be revoked while the SPEC said it can | `README.md`, the security paragraph | the line itself; no run |
| N7 | The container jobs overrode the image's own `CMD` and probe target, so the defaults were never executed | `.github/workflows/ci.yml` - a step that passes no override; `test/deployment-files.test.ts` - CMD port and default probe port must agree | "the image's own CMD and probe agree, and CI runs the image without overriding them" |
| - | `registries_asked` named the home twice, so every issuer was asked twice | `src/federation.ts` - `reached` deduplicated by DID | "the registries asked are named once each" |
| - | `readStoreDid`'s comment promised a disclosure `RestoreResult` did not carry | `src/backup.ts:119` - `identity_checked_against_store` | "a restore says whether it could compare the store's own DID" |
| Q1 (fourth pass) | The walk verified every reached registry's card and threw it away except the home's, so the anchor's own vouch was skipped | `src/federation.ts`, the `for (const endpoint of reached)` block that fills `cards` and `cardSources` | "the party the verifier chose can vouch, and the verdict says where each card came from" |
| Q2 (fourth pass) | Any registry on the chain could answer for any other's card | `src/federation.ts:1256` - a card the verifier already holds is never replaced by an answer from further down the walk (`if (cards[issuer] !== undefined) continue`); `src/federation.ts`, the `holdsRecord` check before each issuer-card fetch, and `card_sources` in the result | "a card the verifier already holds is not replaced by a registry below it" - drop the skip at `src/federation.ts:1256` and that test fails, with the forged card let in. `holdsRecord` is a registration record, not a guarantee about which card comes back, so it is not what this proves |

## Fifth pass

The reviewer's fifth pass found five more items. Each has a test that fails on the build before it,
and the numbers below are line numbers read out of the tree this landed in.

| Finding | What was wrong | Where the fix lives | What proves it |
| --- | --- | --- | --- |
| R1 | `passport-hash` was computed from a hash map that left out any layer whose `layer-hash` check had not passed - and that check runs after the issuer's card is resolved, so an honest passport naming an issuer the verifier holds no card for was reported as "does not match the layer hashes", an accusation of tampering | `src/verify.ts:715` - the layer's hash is recorded from the credential's own bytes, whatever the key checks say; a layer that cannot be decoded is left to its own verdict | "an honest passport with one unverifiable layer is not accused of tampering" (fails before: `passport-hash` FAIL) |
| R2 | `card_sources` reached `--json` and no human report, so the one line that says which card the verifier chose was invisible to a person reading the verdict | `src/cli.ts:781` - a `CARD <did> from <source>` line per card in the federated report | "the federated report a person reads says where each card came from" (fails before: no `CARD` line) |
| R3 | `requests` was one number from the issuer loop's own budget arithmetic, so it counted the loop and nothing else: a passport with no third-party issuer cost the registries eight requests and reported 0, and a three-issuer passport served 23 and reported 15. The fifth-pass fix charged both of the loop's two requests per registry, which made that number exact and still wrong about the verification | `src/federation.ts:1406` - `requests` is named counters (`walk`, `issuer_cards`, `vouches`, `status`) plus their sum; each is written where the request is sent: `src/federation.ts:1001` in the directory, the status-list fetcher, and the DID resolver, all through the per-hop hook at `src/http.ts:177`. The budget at `src/federation.ts:1252` is no longer the report - but it is not inert either: worst-case demand is 3 x issuers x reached against a ceiling of 2 x (issuers+1) x reached, so a passport with more than two issuers can exhaust it, and exhaustion makes that layer fail closed and the vouches check skipped - both already failure directions, so it can weaken or invalidate the passport that spent it and can never produce a false accept | "the reported request counters are the requests the registries served" - counted at the registries through `/metrics` for a passport with no third-party issuer and for one with an issuer, asserting the total equals what they served and that the total is the sum of the counters. The one path it caught that no counter covered was DID resolution |
| R4 | This page gave Q2's proof as a property that does not hold; see the Q2 row above | the Q2 row, and `src/federation.ts:1256` named in it | "a card the verifier already holds is not replaced by a registry below it" - removing the skip makes it fail |
| R5 | A card out of the passport's own `issuers` map had no `card_sources` entry at all, and `directory.card()` accepted a card with no `did` field while `issuerCard()` checked no DID at all | `src/federation.ts:1282` - a card with no verifier-chosen source is labelled `passport`; `src/federation.ts:674` - a registry card must carry this registry's DID; `src/federation.ts:650` - a card answered for one DID must verify for that DID | "a card the passport shipped is labelled as the passport's, not left without a source"; "a registry's own card without a DID is refused, and so is a card for somebody else" |

## Sixth pass

Two items, both about a claim that was true of one path and written as if it were true of the
verification.

| Finding | What was wrong | Where the fix lives | What proves it |
| --- | --- | --- | --- |
| R3 again | `requests` was documented as "requests this verification made to registries" and counted the issuer loop only: 0 reported against 8 served for a passport with no third-party issuer, 15 against 23 for three issuers | named counters in `src/federation.ts:1387`, written at the three places a request is made - the directory (`src/federation.ts:982`), the status-list fetcher (`src/statuslist.ts`, `HttpStatusListFetcher`'s `onRequest`) and the DID resolver (`src/didresolver.ts`, `HttpDidSource`'s `onRequest`) | "the reported request counters are the requests the registries served", counted at the registries through `/metrics`; it failed on the walk's DID resolution until that path was counted |
| a stale comment | `src/verify.ts` said a trusted card is used "unless the caller supplied a DIFFERENT card", describing a byte comparison that does not exist: the code keys off `trustedCardSource` and never compares bytes | `src/verify.ts:644` and the loop at `:653` - the comments now say the source is the test, and why a byte comparison would be wrong | the comment itself; the behaviour is unchanged and the tests that cover it still pass |

## Seventh pass

| Finding | What was wrong | Where the fix lives | What proves it |
| --- | --- | --- | --- |
| a redirect counted once | `httpRequest` follows redirects inside one call and the ledger was written once per call, so a registry answering with a redirect made two requests read as one | `src/http.ts:177` - the hook fires per hop, inside the redirect loop; the directory (`src/federation.ts:561`), the status-list fetcher and the DID source hand it to `httpRequest` instead of calling it around the call | "a redirect is counted as the second request it is" (unit: two hops, one call) and "a redirect from a registry is counted as the second request it is" (federated: the walk reports one more than the same passport without the redirect). Both fail on the build before: 0 hops for 2, and 4 walk requests against 4 |
| the counters' limits, unstated | The comment on `requests` said "every request", which is not true of a caller-supplied `options.statusLists` (the verifier cannot see inside a fetcher it did not build, so `status` stays 0; the CLI never passes one) or of a request a proxy forwards | `src/federation.ts:1406` - the comment states both limits | the comment itself; no behaviour change |

## Ninth pass

| Finding | What was wrong | Where the fix lives | What proves it |
| --- | --- | --- | --- |
| MEDIUM: concurrent status-list re-signing served a lower serial | The re-sign was not serialised and the cache kept whichever signing finished last, so two concurrent requests took two serials and the lower one could be served after the higher one: a verifier holding the higher serial refused the registry's own list as a replay for the refresh window | `src/registry.ts` - the re-sign runs one caller at a time behind a promise chain, and the serial is taken past the highest already served (the trust list follows the same rule, for the same reason) | "concurrent status-list requests never serve a serial that goes backwards" - 25 rounds of eight concurrent readers: on the previous build one burst was served eight serials and one went backwards, here each burst shares one list and the sequence never decreases |
| LOW: `/vouches/<did>` answered 500 on a malformed escape | `decodeURIComponent` ran outside a `try` (`src/registry.ts`), so `/vouches/%E0%A4%A` answered 500 with the internal message "URI malformed", while `/card/`, `/registry/` and `/ui/agent/` all guarded theirs | `src/registry.ts`, the `/vouches/` route - the decode is guarded and answers 400 "the DID in the path is not valid percent-encoding", the same answer the other DID routes give | "malformed requests answer 4xx" - the new assertion answers 500 on the previous build and 400 here, and checks the internal message is not echoed |
| MEDIUM: `revoked_at` was validated and never read | `findKey` consulted `active_until` only, so a key the DID marked revoked with no replacement and `active_until: null` was still treated as current: a passport signed two hours after the key was marked revoked verified VALID with "signature verifies against the archived key", and SPEC 3 tells verifiers to resolve keys from that archive | `src/identity.ts` - `keyRefusal` reads both `active_until` and `revoked_at`, `findKey` and `currentKey` go through it, and the verdicts name which one refused the key (`src/verify.ts`, `src/registry-card.ts`) | "a key marked revoked in the archive cannot sign a passport after the revocation": VALID on the previous build, INVALID now, with the reason printed; and a credential issued before the revocation still verifies, because revocation is not retroactive |
| CRITICAL: anyone can take over any registered DID with one `POST /register` | The proof of succession was read out of the C1 the caller shipped. A self-issued card for the same DID string can be minted by anyone, so a stranger wrote a card that retired the record's key by id (its public key was never compared), declared its own key the successor at a higher generation, and `store.register` replaced the record. The reviewer reproduced it end to end with only the public DID, the public status index and the registry's DID: 201, then `/did/pangea/<id>` and `/card/<did>` served the attacker's material and the holder's own passport read INVALID | `src/registration.ts` - the successor path is removed: a re-registration is authorised by a key the record holds, so a rotation is reported by the key being replaced, which signs a statement committing to the new card by hash. A card presented with a registration that retires the record's key must carry that key's public key, not one with the same id | "a self-issued card cannot hand a DID's key to a successor the record never named" (fails before: 201, the record replaced) and "poc: after a rotation the rotated key cannot re-register the DID, and the retired key can" (rewritten: the new key alone is refused 409, the retired key reports the rotation 201, and the rotated key then holds the record). `docs/SPEC.md` 11, `docs/SECURITY-REVIEW.md` 2 and `docs/SECURITY-REVIEW-CRYPTO-STATE.md` 2 say the earlier closure was wrong and why |

## Open

**The voucher rule, which is a decision for the owner.** Today a vouch counts only when the verifier
holds the voucher's card from its own walk, and only when the voucher is not struck. On the federated
path that means a registry the walk reached; a guild's or a client's vouch is signed, checkable in
principle, and not counted, because the only card available for it comes from whichever registry
served the vouch. The options are: (a) keep this default and add no flag - no forgery surface, but a
guild can never vouch across a federation, so an issuer's standing rests entirely on its home
registry; (b) let an operator list accepted voucher DIDs, with the verifier fetching those cards from
the vouchers' own home registries on the walk and failing closed when it cannot - real guild
vouching, at the cost of one more fetch per accepted voucher and a trust decision the operator now
has to make explicitly; (c) accept any registered voucher and take the card from the serving registry
- what the code did before N1, and the forgery the reviewer demonstrated, so not a real option. The
default does not change until the owner answers.

## The PoC index

`docs/POC-INDEX.md` names, for each of the 68 PoCs the six review documents quote, the test that holds
it on main and the commit that introduced it. All 68 resolved; none was without a counterpart.
