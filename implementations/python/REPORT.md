> **Kept as written on 18 December 2026.** This is the audit that came with the implementation, at
> the commit it pinned. The specification gaps it lists in "Gaps against this commit" were the
> reason those sections were rewritten, and the trust-list fixture defect it found was fixed
> upstream: the strict run now passes every vector in the tree. Read the counts below as the state
> on that date, and `README.md` and CI for the current one.

# Seshat signed-wire clean-room recheck

Pinned [main](https://github.com/ahmedSalama101/Seshat) at `d4895f126904b89ce6c17adf10db17a359178a75`. Inputs were `docs/SPEC.md`, `docs/DID-METHOD-SESHAT.md`, `docs/schemas/`, and `conformance/vectors/` only. No upstream implementation, tests, runner or generator were read or run. This verifies the committed artifacts; it does not independently verify the generator's byte stability.

**Unchanged Python rerun: 20/22. Updated Python with quorum support: 21/22 strict.** The only strict failure is a fixture defect, not an implementation failure or ambiguity. At the narrower scope of the fixture notes, all 22 pass, including the trust-list primitive assertions. That is not a claim that the embedded trust-list issuer card is valid under the v1 wire specification.

| Vector | Strict result | Observation |
|---|---|---|
| `canonicalisation.json` | PASS | Exact canonical UTF-8 bytes and SHA3-256. |
| `card-provenance.json` | PASS | Configured independent source yields `self-claimed-role`, which is what a card alone is worth (SPEC 18.3: the role needs the registry's attestation on top); presenter and undeclared source yield peer/weak. |
| `credentials-hash.json` | PASS | Canonical envelope-binding hash. |
| `did-document-post-rotation.json` | PASS | Signed document verifies under the new assertion key, not the retired key. This is not a passport update authorization test. |
| `did-document.json` | PASS | Canonical proof input only. |
| `layer-hash.json` | PASS | Payload bytes and layer hash. |
| `layer-signature.json` | PASS | Ed25519 signature over the fixture payload. |
| `negative-card-wrong-key.json` | PASS | Refuses the wrong self-signing key. |
| `negative-status-list-self-signed.json` | PASS | Refuses the subject as list publisher. |
| `negative-tampered-layer.json` | PASS | Altered layer mismatches the signed hash. |
| `passport-hash.json` | PASS | Canonical layer hash map. |
| `passport-v1.0.json` | PASS | All seven layers, metadata checks, verdict and trust match. The previous diagnostic mismatch is fixed. |
| `passport-v1.1-selective.json` | PASS | One disclosure, matching the corrected fixture count; removing it fails full-passport verification. |
| `quorum-envelope.json` | PASS | Exact statement bytes; independently verified 3-of-3. Also checked that undeclared card provenance counts zero and that replacing a third distinct share with a duplicate leaves the quorum skipped. |
| `registration-possession.json` | PASS | Bound statement, signature and both age limits. No registry-side registration claimed. |
| `sd-disclosure.json` | PASS | Disclosure and digest match. |
| `sdjwt-issuance-and-presentation.json` | PASS | Selective issue and presentation proof, holder binding, one withheld claim, wrong audience and wrong nonce refused. |
| `status-list-encoding.json` | PASS | MSB-first bit numbering and exact encoded fixture. |
| `status-list-valid-and-negative.json` | PASS | Valid signed list, set and clear bits, and expired case refused. |
| `tier-commitment-v2.json` | PASS | Preimage and digest. |
| `tier-commitment.json` | PASS | Legacy preimage and digest. |
| `trust-list.json` | FAIL: fixture defect | The signed list and serial checks pass as primitives. Its embedded C1 card still fails the normative `C1_core_identity.schema.json`: all three current `cryptographic_keys` slots lack `type` and still carry the legacy `key_id` and `active_from` fields. The archive `agreement-1` and distinct verification and assertion keys are now correct. Changing only the decoded slots to current `{type, public_key_multibase}` objects makes schema validation pass. Rebuild the layer hash and re-sign the card to apply that fix. No signature bypass was used in the strict run. |

## Gaps against this commit

1. **Passport update proof (SPEC §§3, 8.1).** The corrected worked step now puts `iat` one second before retirement and makes the former assertion key sign the update proof, with the new key signing the DID document. The final paragraph of the same section still says the new passport's proof uses the new key and a historical proof fails when its key has retired as of `now`. That contradicts both the corrected step and the `iat`/`now` table. §3's payload summary also omits the `iss` in the exact example. Resolve the prose in favor of one rule and add a full signed old-key update proof with cases immediately before and at retirement.
2. **DID freshness (SPEC §§8.1, 11; DID §§3–5.3).** The revised method now calls unsigned `proof.created` a best-effort stale-mirror guard, not authenticated ordering. Treat that earlier gap as a documented limitation. The remaining underspecification is the independently trusted archive check: §8.1 refers to §11 for `trustedKeyArchive`, but §11 still describes the document's internal `seshat.retired_keys` and timestamp memory, not the external archive profile. Define the input shape/lookup, exact key ID plus material match, precedence, and the skip/fail result when no matching independently trusted entry exists. The positive rotation vector does not exercise this.
3. **Status publishers (SPEC §§9.1, 11).** The new DID-form rule explicitly names a publisher and the URL-form rule forbids delegating through a location alone. Scope the URL-form issuer-only rule to third-party credentials or explain its precedence: read literally for self-issued credentials, it rules out the home/known-registry publisher allowed by the preceding table, and the final row already forbids the subject from signing its own list. Keep one set of terms for an unavailable list versus an unbound authority (`allowUncheckedRevocation`, `allowUnboundStatusList`, and §11's `allowUncheckedStatusList`). Add a complete status-bearing passport to exercise authorization; the passing status fixture checks a list, not publisher selection.
4. **Selective freshness (SPEC §§19.1, 19.4–19.5).** Top-level member scope and the informational nature of envelope `created_at` are now clear. §19.5 still requires signed key-binding `iat` to be “inside the window,” and §19.4 says no-challenge compatibility retains age checks, without defining a default window, skew, or whether the challenge supplies that window. Define the signed `iat` rule for both modes. If portability to a generic RFC 9901 verifier is a goal, distinguish generic disclosure validation from Seshat's reconstruction into `layer`.
5. **Quorum key time (SPEC §§8.1, 20.1–20.4).** The envelope, JWS header, exact `valid_until` string and payload bytes are now clear; the positive vector passes. It has no share `iat`, and the specification does not say which instant determines whether a named archive key can count after rotation or revocation. The Python runner uses verification `now` for shares. Specify the normative clock and add retired-key, wrong-statement and shortfall vectors. Same-hash revision is now explicitly legal (§18.1): `prev == next` describes the payload link. It does not bind a particular `credentials_hash`; the separate registry possession proof does. Do not claim the offline link selects one exact credential envelope.

## Judgment

**Yes, for the signed-wire profiles exercised here.** The published specifications and fixtures suffice for an independent implementation to verify complete v1.0 and v1.1 passports, issuer provenance, the post-rotation DID document, signed lists, selective holder binding and quorum. **No, as a blanket claim that all Seshat verifiers will agree at every signed-wire boundary.** The strict trust-list fixture still needs a card fix, and the remaining timing and publisher cases do not have a single tested outcome. Federation and registry mutation are not established by these fixtures.
