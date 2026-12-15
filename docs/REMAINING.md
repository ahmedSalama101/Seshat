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
| N2 | Every key in the passport became an issuer, then a card and a vouch were fetched per issuer per registry | `src/federation.ts` - issuers come from `LAYER_KEYS`, and every lookup draws from a budget | "a passport with forty junk issuers cannot turn the verifier into an amplifier" (68 requests before, 28 after) |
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
| Q2 (fourth pass) | Any registry on the chain could answer for any other's card | `src/federation.ts`, the `holdsRecord` check in the issuer-card loop, and `card_sources` in the result | "a registry cannot answer for a card of a DID it holds no record for" |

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
