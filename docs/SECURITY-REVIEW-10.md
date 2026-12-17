# The tenth pass

A review of the key archive, the serve lock, the registration path and the equivocation evidence,
run against the tree after the ninth pass. Fuzzing came back clean in this pass: 75,000 generated
cases across every verifier and 4,480 requests across every route, with no 5xx, no hang and no
verifier throwing where it promises a verdict; disclosure came back clean too.

| # | Severity | Finding | Status |
| --- | --- | --- | --- |
| 1 | Medium | The key archive could disagree with itself: two entries could claim one `key_id`, and `findKey` (first by id) and `currentKey` (first current of the role) answered the same question differently on the same signed bytes | Closed: `src/schema.ts` refuses a duplicate id; `archiveIndex` in `src/identity.ts` is the one index `findKey`, `currentKey` and `didDocumentFromC1` all go through. Test: "an archive that names one key id twice is refused, and both resolvers agree it is unusable" |
| 2 | Medium | A stale serve lock refused the documented way back from a crash: restore refused any lock at all while a registry start tested liveness and took a stale one over | Closed: `readServeLock` in `src/registry.ts` is the one rule for both, and `docs/RUNBOOK.md` says so. Test: "a stale serve lock does not refuse the documented way back from a crash" |
| 3 | Medium | A registration could move the record's card backwards: a possession signed by the record's current key presented with a card from before a rotation was accepted, and the retired key became current again | Closed: `archiveNotAnExtension` in `src/registration.ts` requires the presented archive to extend the record's, key by key, retirement by retirement. Test: "a registration cannot move the record's card backwards to before a rotation" |
| 4 | Medium | The equivocation veto: a listed registry could register any DID with a card of its own and get the passport refused by everyone who trusted it | Closed: a claim counts only when its possession proof verifies against the card the verifier holds for the DID from its home (`src/log.ts`, `possessionAuthorisesDID`), and the record now carries that proof (`src/registry.ts`, `src/registry-db.ts`). Tests: "a registry's fabricated registration of a DID does not refuse that DID's passport", and the two two-home tests still refuse, because both of their registrations are signed by the DID's own key |
| 5 | Low | A `413` on an oversized body left the keep-alive connection wedged | Closed: the refusal answers `connection: close` and destroys the request. Test: "a 413 does not wedge the connection it was refused on" |

## What the prose now says

Three corrections this pass asked for, all in `docs/SPEC.md`: an equivocation proof is a claim by
two registries and only as trustworthy as the least trustworthy registry on the verifier's list
(16.4, 16.5); rotation is a race the honest holder has no advantage in, so the practical response
to a suspected compromise is deactivate and re-register under a new DID, and any future recovery
route must be one the DID's own keys exercise rather than one a registry can exercise (11); and
`seshat.commitment_version` is a report rather than a check, because checking it needs the client's DID
(13).

## The file-level timeout, and what closed it

A file-level timeout in `test/security-fixes.test.ts` on a loaded node 20 runner, twice, with no
failing assertion and no reproduction locally. It was treated as a test waiting on something
unbounded rather than a flake. The walk found two: `server.close()`, which does not settle while a
keep-alive connection is open, and a listener's `listen`/`close` callbacks with no bound at all.

Closed by `9c0ddf8`: `test/security-fixes.test.ts` bounds the registry teardown and both listener
calls through `within`, so a stall fails the test that stalled and names what it waited for instead
of taking the file down silently. The commit does not claim to have proved which of the two waits
hung on CI, only that neither can now. Recorded in `docs/REMAINING.md`, tenth pass.
