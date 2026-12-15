# What is left from the second pass

The reviewer's second pass over the three reviews found that some closures closed the test and not
the property. This is the list of what is still open, with the file and line where each one lives,
so a later pass starts from a list instead of a transcript. Each entry says what is wrong, not what
to do about it.

Closed in this stretch, for reference: **N1** (a vouch counts only when its signature verifies and
the voucher is one the verifier accepts, `src/federation.ts`) and **N2** (only the seven layers a
passport has may cost a request, `src/federation.ts`, with a hard budget).

## Open

Everything below except the docs index was open when this list was written. F5, F6, F7 (restore), F3
(registries asked), N3 (tier list issuer), N4 (public URL), N6 (README) and N7 (image defaults) have
since been fixed and merged; the entries stay as the record of what the second pass found. The docs
index is done: `docs/POC-INDEX.md` names, for each of the 68 PoCs the six review documents quote, the
test that holds it on main and the commit that introduced it. All 68 resolved; none was without a
counterpart.

1. **F5 - restore compares the backup's own claim.** `src/backup.ts:178` checks the keys against
   `backup.registry_did`, which is the backup's word, and never against the DID inside
   `registry.json` or the SQLite store. Setting the claim to match the keys brings the original
   defect back: restore succeeds, serves A, signs as B. Compare against the DID read out of the
   store itself.
2. **F6 - a live lock held by another user reads as dead.** *Closed: EPERM is read as alive now.* `src/backup.ts` (the lock's owner check,
   `process.kill(owner, 0)`) treats `EPERM` as "not running", so a lock held by a live process of
   another user is taken over.
3. **F7 - restore takes no lock.** *Closed in two steps: the restore now takes the lock, and the
   lock follows the RUNBOOK's staleness rule (`STALE_LOCK_MS`), so an abandoned lock no longer
   refuses every restore for ever. The race is tested now: a restore in another process holds the
   lock, and `startRegistryServer` refuses to start on that directory (`src/registry.ts`, the
   writer-lock check before the serve lock). That check was missing until the test asked for it.*
4. **F3 - a sibling registry is never asked.** *Closed: `registries_asked` names the registries
   consulted, the CLI prints ASKED, and SPEC 16.5 states the limit.* `src/federation.ts` (the chain
   walk): an issuer homed
   at an anchor's sibling registry is never consulted, because the walk to the home does not visit
   it. Either ask it, or say in `docs/SPEC.md` that only registries on the walk are consulted, and
   make the verdict name which registries were asked.
5. **N3 - tier revocation accepts a list signed by the worker.** `src/disclosure.ts` (the
   `checkStatusEntry` call in `verifyTierCredential`) passes no `subjectDid` and checks no
   relationship between the list's issuer and the credential's issuer, so a credential naming the
   worker's own list is valid and the worker's bit is the one that counts. The layer path refuses the
   identical shape. One comparison; it does not undo the authority-signs-its-own-list rule.
6. **N4 - `--public-url http://` is accepted beside `--require-https`.** `src/cli.ts`
   (`cmdRegistryServe`), and the banner prints the public URL where a reader expects the bind
   address.
7. **N6 - the README contradicts itself about tier revocation.** `README.md:691` says a tier
   credential cannot be revoked; `README.md:627` and `docs/SPEC.md` 13.3 say it can.
8. **N7 - the container jobs never execute the image's own defaults.** The image job overrides the
   image's `CMD` and `OAP_HEALTHCHECK_URL`, so a tree whose `CMD` said 8081 and whose `ENV` said
   8080, with compose on 9443 and its probe on 8443, still passed all the deployment tests. The
   static comparisons the reviewer names are missing.

## Closed since this list was written

F5, F6, F7 (restore), F3 (registries asked), N3 (tier list issuer), N4 (public URL), N6 (README),
N7 (image defaults), the duplicate home in `registries_asked`, and the `readStoreDid` disclosure that
`RestoreResult` did not carry. The docs index is done as `docs/POC-INDEX.md`. What is still open is
the accepted-voucher rule below.

## The rule a vouch has to satisfy

A vouch counts only when the verifier holds the voucher's card from its own walk, and only when the
voucher is not struck. On the federated path that means a registry the walk reached; a guild's vouch
cannot be checked against anything but the serving registry's word, so it does not count. Whether that
is the right default - what a verifier accepts without being told, what a flag should let an operator
add, and what each choice costs in reachability against forgery - is a protocol decision for the owner
and is not made here.

## Docs index

Every PoC quoted in a review document should name a test that exists on main, with the commit that
closed it. Where a fix renamed the test, keep both names: the original as the defect's name, the
current one as what a reader can run. The six documents' own text stays as written; this is an index
added beside it.

State when this list was written: 68 PoC names are quoted across the six documents; 17 match a
current test name exactly, 26 match a renamed test, and 25 could not be paired by machine and need
resolving by hand. A quoted PoC with no test behind it is a finding, not a formatting problem.
