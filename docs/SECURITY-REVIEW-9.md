# The ninth pass

A review of the registry surface, the status lists and the restore path, run against the tree after
the eighth pass. This page records what it found and what closes each item, with the file and the
test that proves it, so a later pass checks the tree rather than this page.

**Where this page and the tree disagree, the tree is right and this page is a defect.**

## Findings

| # | Severity | Finding | Status |
| --- | --- | --- | --- |
| 1 | Critical | Any registered DID could be taken over with one `POST /register`: the proof of succession was read from the C1 the caller shipped, which anyone can mint, so a stranger retired the record's key by id and named its own as the successor | Closed: `src/registration.ts`, the successor path removed. A re-registration is authorised by a key the record holds, so a rotation is reported by the key being replaced. Tests: "a self-issued card cannot hand a DID's key to a successor the record never named", "poc: after a rotation the rotated key cannot re-register the DID, and the retired key can" |
| 2 | Medium | `revoked_at` in the C1 key archive was validated and never read, so a key the DID had disowned signed for ever | Closed: `src/identity.ts`, `keyRefusal` reads both `active_until` and `revoked_at`. Test: "a key marked revoked in the archive cannot sign a passport after the revocation" |
| 3 | Medium | Concurrent status-list re-signing served a lower serial than one already handed out, so a verifier holding the higher serial refused the registry's own list as a replay | Closed: `src/registry.ts`, the re-sign runs one caller at a time and the serial is taken past the highest already served (the trust list follows the same rule). Test: "concurrent status-list requests never serve a serial that goes backwards" |
| 4 | Medium | One unauthenticated `POST /register` against a registered DID appends a permanent contest entry: no dedupe, no cap, no expiry, and past `maxLogEntries` the registry can no longer be monitored, which is the only equivocation detection there is | Closed: `src/registry.ts`, one contest per DID per window, a cap of `maxContestEntries`, and `contests.recorded` / `deduped` / `suppressed` in `/metrics` so the cap is visible. Test: "five hundred unauthorised registrations against one DID do not fill the log" |
| 5 | Medium | Releasing a reservation on its TTL frees the reservation count but not the index counter, so `--max-registrations` stops bounding after one TTL period, and at the default capacity `next_index` walks past the list's 131072 bits, after which every new registration is refused for good | Closed: `src/registry.ts`, the list is sized to the highest index handed out and grows in whole blocks of `statusListCapacity` (default 131072); indices are never reused; `--max-registrations` is documented in `docs/SPEC.md` 9.1 as a bound on live records, and reaching it answers 507 with a message naming the limit. Test: "a released reservation frees the live slot and never the index, and the list grows to carry it" |
| 6 | Low | `GET /vouches/<did>` answered 500 with the internal message "URI malformed" on a malformed percent-escape | Closed: `src/registry.ts`, the decode is guarded and answers 400. Test: "malformed requests answer 4xx" |
| 7 | Low | A `413` on an oversized body left the keep-alive connection wedged: the refusal was written while the caller was still sending, and the rest of the body was read as the next request on the socket | Closed: `src/registry.ts`, a `413` answers with `connection: close` and destroys the request once the response is out. Test: "a 413 does not wedge the connection it was refused on" - on the build before it, the test hangs rather than failing, which is the wedge |

## A caveat that qualifies earlier results

Finding 1 is about a record being replaceable, and it has a consequence the earlier passes did not
have to state: **any card a verifier cached for a DID may have been replaced at its home by a
re-registration since.** The federated and restore paths earned clean results on records that have
not been re-registered; a card is evidence of what the home held when it was fetched, not of what it
holds now. The fix makes a re-registration require a key the record holds, which is what bounds who
can do it, but it does not make a cached card fresh: a verifier that needs to know the current card
fetches it again, and `card_sources` says which card the verdict used.

## Measured, and arithmetic

Where a number in this page was measured it says so; where it is derived it says that instead.
Finding 5's 131072-request end-to-end run had not finished when this pass reported, so its capacity
claim is arithmetic from the list size rather than a run.
