# The PoC index: every quoted PoC, the test that holds it, and the commit that closed it

The six review documents in this directory each quote the name of the proof of concept that
demonstrates a finding. Those names are the record of what was broken. Some fixes renamed the test to
state the fixed behaviour, so the quoted name no longer matches anything a reader can run. This index
is the bridge: for every quoted PoC, the document it comes from, the test that exists on main, and
the commit that introduced that test.

Nothing in the review documents themselves was edited. The quoted name stays as the defect's name; the
column beside it is what a reader can run today.

How it was produced: every backticked string beginning `poc:` in the six documents was extracted (68
of them), matched against the test names in `test/`, and the ones a machine could not pair were
resolved by hand against the test files. All 68 resolved to a test that exists on main; none is
without a counterpart. Each test's commit comes from `git log -S '<test name>' -- test/`, which is the
commit that introduced it, and every one of those tests passes on main.

| # | Document | PoC as the document quotes it | Test on main | Closed by |
| --- | --- | --- | --- | --- |
| 1 | `SECURITY-REVIEW.md` | poc: POST /verify makes the registry fetch a URL named in the passport | POST /verify does not fetch a status list from an origin the passport chose *(renamed)* | `3165b3e` |
| 2 | `SECURITY-REVIEW.md` | poc: a bit past the list's capacity cannot be published, and nothing bounds reservations | a full registry refuses a reservation instead of publishing a list that throws *(renamed)* | `3165b3e` |
| 3 | `SECURITY-REVIEW.md` | poc: a credential with no iat makes verifyPassport throw a RangeError | a credential with no iat gets INVALID rather than a thrown RangeError *(renamed)* | `3165b3e` |
| 4 | `SECURITY-REVIEW.md` | poc: a deactivated agent reissues C1 against its own status list and verifies offline | a deactivated agent cannot verify against a status list it signed itself *(renamed)* | `3165b3e` |
| 5 | `SECURITY-REVIEW.md` | poc: a forged authority card buys a 'platinum' tier credential | a self-made authority mints a platinum tier, and the verifier does not accept it *(renamed)* | `fbba7bd` |
| 6 | `SECURITY-REVIEW.md` | poc: a forged issuer card makes a self-made passport 'strong identity' | poc: a passport's own card for a trusted issuer reaches strong identity *(renamed)* | `8a367c1` |
| 7 | `SECURITY-REVIEW.md` | poc: a registered passport can be augmented with a forged work record and still match the registry's binding | a forged work record on a registered passport no longer matches the binding *(renamed)* | `3165b3e` |
| 8 | `SECURITY-REVIEW.md` | poc: a registry verifies a forged layer against the presenter's card and still reports the issuer registered | a registry uses its own card for a registered issuer and reports the conflict *(renamed)* | `3165b3e` |
| 9 | `SECURITY-REVIEW.md` | poc: anyone can replace another DID's registration, and resolution follows | a DID document for another DID is refused at registration *(renamed)* | `51f054c` |
| 10 | `SECURITY-REVIEW-2.md` | poc: a captured possession proof re-registers a DID with the attacker's DID document | a captured possession proof cannot re-register a DID with another document *(renamed)* | `b1e402a` |
| 11 | `SECURITY-REVIEW-2.md` | poc: a passport refused at its home for an unknown issuer is accepted through federation | a passport refused at its home for an unknown issuer is refused through a trust list too *(renamed)* | `b1e402a` |
| 12 | `SECURITY-REVIEW-2.md` | poc: a throwaway registry's own log entry manufactures an equivocation proof for any DID | a stranger's log entry cannot manufacture an equivocation proof *(renamed)* | `b1e402a` |
| 13 | `SECURITY-REVIEW-2.md` | poc: malformed requests reach a 500 rather than a 4xx | malformed requests answer 4xx *(renamed)* | `b1e402a` |
| 14 | `SECURITY-REVIEW-2.md` | poc: the conformance trust-list vector is not a trust list this implementation accepts | the conformance runner checks the implementation, not only itself *(renamed)* | `b1e402a` |
| 15 | `SECURITY-REVIEW-2.md` | poc: whoever registers a DID first at a registry keeps it, and the holder can never replace it | a squatted DID is recorded as contested, and the record still verifies *(renamed)* | `b1e402a` |
| 16 | `SECURITY-REVIEW-CRYPTO-STATE.md` | poc: a C1 issued after the rotation, signed by the retired verification key, verifies | a C1 issued after the rotation, signed by the retired verification key, is refused *(renamed)* | `7f969cd` |
| 17 | `SECURITY-REVIEW-CRYPTO-STATE.md` | poc: a DID document that promotes a retired assertion key back to current verifies | poc: a DID document that promotes a retired assertion key back to current verifies | `d4f7520` |
| 18 | `SECURITY-REVIEW-CRYPTO-STATE.md` | poc: a caller-chosen commitment nonce makes the client recoverable by brute force | a weak commitment nonce is refused, so the client is not recoverable by brute force *(renamed)* | `2c2ac30` |
| 19 | `SECURITY-REVIEW-CRYPTO-STATE.md` | poc: a captured retired verification key re-registers the DID and locks the holder out | a captured retired verification key cannot re-register the DID *(renamed)* | `7f969cd` |
| 20 | `SECURITY-REVIEW-CRYPTO-STATE.md` | poc: a lock file left by a crashed process stops every reservation for ever | a lock file left by a crashed process is recovered instead of stopping the registry *(renamed)* | `4d0e62d` |
| 21 | `SECURITY-REVIEW-CRYPTO-STATE.md` | poc: a passport with no home registry picks a status list and verifies after revocation | a passport with no home registry cannot pick its own revocation authority *(renamed)* | `2450457` |
| 22 | `SECURITY-REVIEW-CRYPTO-STATE.md` | poc: a registry counts every registered DID twice and refuses new ones at half its capacity | a registry counts each DID once, and a full one is full at its capacity *(renamed)* | `4d0e62d` |
| 23 | `SECURITY-REVIEW-CRYPTO-STATE.md` | poc: a retired assertion key authorises a new passport version | a retired assertion key does not authorise a new passport version *(renamed)* | `7f969cd` |
| 24 | `SECURITY-REVIEW-CRYPTO-STATE.md` | poc: a second store writing from a stale snapshot deletes another's revocation | a second store writing from a stale snapshot does not delete another's revocation *(renamed)* | `4d0e62d` |
| 25 | `SECURITY-REVIEW-CRYPTO-STATE.md` | poc: a stale write un-revokes a DID, and the registry then verifies it | a stale write does not un-revoke a DID *(renamed)* | `4d0e62d` |
| 26 | `SECURITY-REVIEW-CRYPTO-STATE.md` | poc: after a rotation the rotated key cannot re-register the DID, and the retired key can | poc: after a rotation the rotated key cannot re-register the DID, and the retired key can | `d4f7520` |
| 27 | `SECURITY-REVIEW-CRYPTO-STATE.md` | poc: an old DID document replays a deactivation away | a resolver refuses a DID document older than the one it already accepted *(renamed)* | `4dfaaa4` |
| 28 | `SECURITY-REVIEW-CRYPTO-STATE.md` | poc: an older signed status list replays a revocation away | an older signed status list cannot replay a revocation away *(renamed)* | `8d39bf4` |
| 29 | `SECURITY-REVIEW-CRYPTO-STATE.md` | poc: two registrations racing for one DID both answer 201, and the attacker's record wins | two registrations racing for one DID never both answer 201, and a 201 holder holds the record *(renamed)* | `d6304eb` |
| 30 | `SECURITY-REVIEW-ECONOMIC.md` | poc: a counterfeit client's attestation is indistinguishable from a real one | poc: a counterfeit client's attestation is indistinguishable from a real one | `a0fdfd5` |
| 31 | `SECURITY-REVIEW-ECONOMIC.md` | poc: a platinum tier credential that backs no work at all verifies | poc: the worker is its own tier authority and the credential verifies as platinum *(renamed)* | `8326497` |
| 32 | `SECURITY-REVIEW-ECONOMIC.md` | poc: a ring of five is discounted and a star of five is not, at the same price | poc: a ring of five is discounted and a star of five is not, at the same price | `a0fdfd5` |
| 33 | `SECURITY-REVIEW-ECONOMIC.md` | poc: a self-made authority mints a platinum tier, and the verifier accepts it | a self-made authority mints a platinum tier, and the verifier does not accept it *(renamed)* | `fbba7bd` |
| 34 | `SECURITY-REVIEW-ECONOMIC.md` | poc: an attestation about another DID is counted in this passport's work record | an attestation about another DID is refused, not counted in this passport's work record *(renamed)* | `3b37ac4` |
| 35 | `SECURITY-REVIEW-ECONOMIC.md` | poc: an unauthenticated party can permanently exhaust a registry's registration capacity | an unauthenticated party cannot permanently exhaust a registry's registration capacity *(renamed)* | `b6afb9f` |
| 36 | `SECURITY-REVIEW-ECONOMIC.md` | poc: five purchased attestations for work that never happened verify, and buy nothing | poc: five purchased attestations for work that never happened verify, and buy nothing | `a0fdfd5` |
| 37 | `SECURITY-REVIEW-ECONOMIC.md` | poc: one client's tier is minted for a hundred workers and no verifier can link them | one client's tier cannot be minted for a hundred workers: each credential needs its own completion *(renamed)* | `728034b` |
| 38 | `SECURITY-REVIEW-ECONOMIC.md` | poc: one decoy attestation turns 'independence not checked' into 'independence pass' on a star farm | poc: one decoy attestation turns 'independence not checked' into 'independence pass' on a star farm | `a0fdfd5` |
| 39 | `SECURITY-REVIEW-ECONOMIC.md` | poc: one signed attestation, carried twenty times, is counted twenty times | poc: one signed attestation, carried twenty times, is counted twenty times | `a0fdfd5` |
| 40 | `SECURITY-REVIEW-ECONOMIC.md` | poc: shipping a genuine issuer card makes a passport weaker online than stripping it | shipping a genuine issuer card does not make a passport weaker online than stripping it *(renamed)* | `d1af64f` |
| 41 | `SECURITY-REVIEW-ECONOMIC.md` | poc: squatting a DID costs two POSTs and the victim bears all of it | poc: squatting a DID costs two POSTs and the victim bears all of it | `a0fdfd5` |
| 42 | `SECURITY-REVIEW-ECONOMIC.md` | poc: two free registrations at one open registry buy a strong passport, with no work | registration alone is known, not attested: it claims nothing *(renamed)* | `36c2410` |
| 43 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: a 16-character nonce turns the commitment into a dictionary over the registry's public DID list | a weak commitment nonce is refused, so the commitment cannot be opened from a public DID list *(renamed)* | `2c2ac30` |
| 44 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: a correctly signed 464 KiB status list decodes to 256 MiB, and the verdict says so | a correctly signed status list that decodes to 256 MiB is refused *(renamed)* | `9276185` |
| 45 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: a passport makes a federated verifier fetch a status list from an origin it never named | a passport cannot make a federated verifier fetch a status list from an origin it never named *(renamed)* | `5a2dc1e` |
| 46 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: a stranger reserves every status bit and the registry can never register anyone again | a stranger cannot close the registry to new DIDs by reserving every status bit *(renamed)* | `b6afb9f` |
| 47 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: a tier credential about one worker verifies with no complaint when the caller forgets to bind the subject | poc: a tier credential about one worker verifies with no complaint when the caller forgets to bind the subject | `8326497` |
| 48 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: an unsigned status list is inflated before its signature is looked at | an unsigned status list is not inflated before its signature is looked at *(renamed)* | `9276185` |
| 49 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: every /log, /log/head and /log/entry request rehashes the whole log, so cost grows with log size | the log answers in bounded work and bounded pages, whatever its size *(renamed)* | `0ca682b` |
| 50 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: every reservation rewrites the whole registry file, so filling the list is quadratic work | poc: every reservation rewrites the whole registry file, so filling the list is quadratic work | `8326497` |
| 51 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: malformed input still reaches a 500, and a deeply nested body reports an internal TypeError | malformed input is a 4xx, and a deeply nested body does not report an internal TypeError *(renamed)* | `ce03b26` |
| 52 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: seshat verify --registry fetches the passport's status list from an origin it was not told to trust | `seshat verify --registry` does not fetch the passport's status list from an origin it was not told to trust *(renamed)* | `5a2dc1e` |
| 53 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: the bitstring decoder has no output limit at all | the bitstring decoder refuses anything above its ceiling *(renamed)* | `9276185` |
| 54 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: the monitor buffers a log of any size, because nothing caps a response | the monitor refuses a log response above its cap instead of buffering it *(renamed)* | `6d402b3` |
| 55 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: the origin set the registry fills in bounds where a list comes from, not how big it may be | poc: the origin set the registry fills in bounds where a list comes from, not how big it may be | `8326497` |
| 56 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: the same nonce under two different authorities yields the same commitment, so two authorities can be joined | two authorities that see the same client and worker cannot be joined *(renamed)* | `1e52e4f` |
| 57 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: the tier credential's attestation_id names a public attestation that names the client | a tier credential does not carry a join key to an object that names the client *(renamed)* | `63c8f69` |
| 58 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: the worker is its own tier authority and the credential verifies as platinum | poc: the worker is its own tier authority and the credential verifies as platinum | `8326497` |
| 59 | `SECURITY-REVIEW-PRIVACY-DOS.md` | poc: two tier credentials for the same client and worker never share a commitment, so repeat clients cannot be counted | poc: two tier credentials for the same client and worker never share a commitment, so repeat clients cannot be counted | `8326497` |
| 60 | `SECURITY-REVIEW-DOCS.md` | poc: a creator attestation nobody signed is skipped, or passes against a self-made card | a creator attestation cannot be proved by a card the presenter also supplied *(renamed)* | `848b771` |
| 61 | `SECURITY-REVIEW-DOCS.md` | poc: a declared status list that was explicitly skipped still reports valid-unchecked | poc: a declared status list that was explicitly skipped still reports valid-unchecked | `8a367c1` |
| 62 | `SECURITY-REVIEW-DOCS.md` | poc: a document that omits seshat.retired_keys puts a retired key back into assertionMethod | poc: a document that omits seshat.retired_keys puts a retired key back into assertionMethod | `8a367c1` |
| 63 | `SECURITY-REVIEW-DOCS.md` | poc: a layer signed before its issuer rotated the key stops verifying after the rotation | poc: a layer signed before its issuer rotated the key stops verifying after the rotation | `8a367c1` |
| 64 | `SECURITY-REVIEW-DOCS.md` | poc: a passport's own card for a trusted issuer reaches strong identity | poc: a passport's own card for a trusted issuer reaches strong identity | `8a367c1` |
| 65 | `SECURITY-REVIEW-DOCS.md` | poc: a revoked tier credential still verifies, because nothing reads its status entry | poc: a revoked tier credential is refused, because its status entry is read *(renamed)* | `05e9c54` |
| 66 | `SECURITY-REVIEW-DOCS.md` | poc: a status list issued as SPEC 9.1 describes, with no serial, is refused | a status list with no serial is refused, and SPEC 9.1 now requires one *(renamed)* | `647286d` |
| 67 | `SECURITY-REVIEW-DOCS.md` | poc: an update proof shaped exactly as SPEC 3 describes is refused | an update proof without exp is refused, and SPEC 3 now requires one *(renamed)* | `647286d` |
| 68 | `SECURITY-REVIEW-DOCS.md` | poc: the C1 and DID-document MUSTs that nothing enforces | the C1 and DID-document MUSTs are enforced, not merely stated *(renamed)* | `2617550` |

