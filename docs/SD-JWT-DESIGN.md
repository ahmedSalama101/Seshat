# SD-JWT selective disclosure: design

Status: design for review, before code. Nothing in here is implemented yet.

## 1. What this is for, and what it is not for

A passport is all-or-nothing. A verifier that wants to know an agent's reputation tier also gets its
training data, its client list, its key archive and every dated claim in seven layers. The tier
credential (SPEC §13) hides one fact - which client vouched - and hides it with a commitment plus an
authority that already knows the answer. It cannot hide an arbitrary field.

SD-JWT (RFC 9901, *Selective Disclosure for JSON Web Tokens*) can. The issuer signs a credential whose
claims are committed to as salted digests, and the holder decides at presentation time which claims to
open. The signature stays the issuer's; the verifier sees only the opened values and can prove each one
was in what the issuer signed.

**What it does not do, and the spec must say so in the same breath:** it does not hide the issuer or
the subject. RFC 9901 keeps `iss` and `exp` in the clear, and this design keeps `sub` in the clear
too, because a credential about nobody is not a credential about the agent the verifier is talking to.
So SD-JWT does not replace §13: hiding *which client* still needs the commitment mechanism, because
there the field to hide is the one naming a third party, not a field of the agent's own credential.

What SD-JWT buys is the rest: show the reputation tier and the security record without the client
list, the lifetime revenue, the training data or the key archive.

## 2. Where it sits in the wire format

Selective disclosure has to be decided at signing time: the digests go inside the signed payload, so
a holder cannot convert an existing credential. That means:

* It is a per-layer, issuance-time choice: `seshat issue --sd <layer>:<claim>,<claim>`, or a
  `selective: { disclosable: [...] }` option on `assemblePassport`.
* A layer credential that is an SD-JWT is stored in the passport's existing slot as its compact form:
  `<issuer-jwt>~<disclosure>~<disclosure>~` (trailing tilde, no KB-JWT - the KB-JWT is made per
  presentation).
* The payload carries `seshat.sd_version: "1"` and `seshat.required: [...]`, so a verifier that does not
  implement SD-JWT **refuses the layer by name** instead of verifying it with the disclosable claims
  silently missing. This is a fail-closed rule and it gets a test: a v0.3 verifier reading an SD-JWT
  layer must report a failure, never a pass with fewer fields.

`passport_meta.seshat_version` stays `v0.3` only if that fail-closed rule holds for every v0.3 verifier,
including ones already shipped. It will not: an old verifier sees a payload with `_sd` and no
`credentials`, and nothing in its schema rejects unknown members. So this is a wire change and the
passport schema goes to `urn:seshat:schema:passport:v0.4`, with `seshat.sd_version` present only when a
layer is selective. A v0.3 passport is still read; a passport containing an SD-JWT layer is refused by
a verifier that does not know the schema.

## 3. What is disclosable, and what never is

Always in the clear, because the verifier cannot check the credential without them, or because hiding
them would dodge a check rather than protect the agent:

| Claim | Why it stays visible |
| --- | --- |
| `iss`, `sub`, `jti` | the signature is the issuer's, and the credential is about this subject |
| `iat`, `nbf`, `exp` | RFC 9901 requires `exp` in the clear; a hidden expiry is an unbounded credential |
| `seshat.layer`, `seshat.issuer_role` | the layer and the role are what the trust level is computed from |
| `seshat.sd_version`, `seshat.required` | the verifier has to know it is reading a selective credential, and what it must see |
| `credentialStatus` | **a holder must not be able to hide that it is revocable.** A hidden status entry would be an unreported revocation, so it is disclosed or the credential is refused |

Disclosable: every member of `layer`, plus `seshat.home_registry` and any other `seshat` member that is a
fact about the agent rather than structure. Nesting is one level deep (a member of `layer`, not a path
inside it) in the first stage; deeper paths are a later stage and are additive.

`seshat.layer_hash` is the SHA3-256 of the whole layer payload. In a partial presentation it cannot be
recomputed - the verifier does not have the hidden members - so it is reported, not checked, and the
presentation verdict says `passport-hash: skipped` with that reason. A presentation is a weaker
artifact than a passport, and it must not borrow the passport's integrity claim.

## 4. Required claims

Two lists, and the verifier applies the union:

* `seshat.required` - what the issuer says a verifier must see for this credential to mean anything. An
  issuer that marks nothing required has issued a credential that hides its own point.
* the verifier's per-layer minimum, in code. For C1: `did`, `agent_name`, `cryptographic_keys`. For
  C4: `mizan_reputation_score`, `reputation_tier`. For C2, C3, C5: the layer's own summary fields.

If any required claim is hidden, the layer fails with `sd-required` naming the claim. This is the
"no undisclosed required claims" rule, and it is what stops a holder presenting a reputation layer
with the score hidden and letting a default fill in.

## 5. What the verifier checks

Named checks, in the order they run. The existing per-layer checks are reused unchanged where they
still apply.

| Check | What it holds |
| --- | --- |
| `sd-format` | compact form parses; exactly one issuer JWT; trailing tilde present; disclosures are base64url JSON arrays of 2 or 3 elements |
| `sd-digests` | every disclosure hashes to a digest present in `_sd` (or to the array-element digest); no digest is left unmatched; no two disclosures name the same claim; `_sd_alg` is one the verifier accepts |
| `sd-required` | every claim in `seshat.required` and in the verifier's minimum is disclosed |
| `issuer-signature` | unchanged: the issuer's key resolves through its card, and the card's source sets the trust level |
| `subject-binding` | unchanged: `sub` is the subject the caller expects |
| `sd-status` | `credentialStatus` is present when the credential had one at issuance and is checked as §9.1 describes; a credential that hides it fails |
| `kb-jwt` | `typ` is `kb+jwt`, `aud` is the verifier's identity, `iat` is fresh within the caller's window, `sd_hash` matches the exact bytes presented, and the signature verifies under the `cnf` key in the credential |
| `layer-strength` | unchanged: computed from the issuer card and role, over the layers actually presented |
| `passport-hash` | `skipped`, with the reason above |

Key binding is required by default. Without it a presentation is a bearer token that anyone who
receives it can replay to anyone else; `--no-key-binding` exists for a verifier that only wants to
read a disclosure set offline, and the verdict records `kb-jwt: skipped`.

## 6. Composition with what exists

**Status list (§9.1).** The status entry is disclosed, its index is the credential's own, and the list
is fetched and verified exactly as today. `requireRevocationChecked` and `--require-revocation-checked`
work unchanged, and a presentation that declares no entry is `skipped`, which the policy can refuse.
The new failure mode is a hidden entry, and it fails rather than skipping: hiding is not the same as
not having one.

**Trust levels and strength.** Unchanged, and applied to the layers presented. A presentation that
carries C3 and C4 but not C2 grades on C3 and C4. Hidden layers are absent, not discounted, and the
report lists them as absent so nobody reads a three-layer presentation as a seven-layer passport.

**Policy (§17).** A policy can require a layer, a trust level and a checked revocation for a
presentation the same way it can for a passport. It cannot require that a hidden claim be disclosed:
it can only refuse a presentation that hid a claim the verifier's minimum requires.

**Work records and tier credentials (§12, §13).** Out of scope for the first stage. An SD-JWT
presentation carries layer credentials; a tier credential already hides its one sensitive field.

## 7. What it does not hide

* **The subject and the issuer.** Named in the clear, by design.
* **The layer set.** Which layers are presented, and therefore which are absent.
* **The validity window.** `iat`, `nbf`, `exp` are visible.
* **The revocation index and list.** Visible, so a verifier can check it.
* **How many claims are hidden.** The number of digests in `_sd` is visible. A credential with eleven
  digests and one disclosure says something about what it is not showing.
* **Linkability across presentations.** The issuer JWT and the disclosures are byte-identical every
  time the same credential is presented, so two verifiers comparing notes can tell they saw the same
  credential. Fresh salts per presentation would break that and are impossible: the salt is inside
  the issuer's signature. A verifier-side fix (a per-verifier blinded form) needs a different scheme,
  not SD-JWT.
* **Anything about the hidden values.** Selective disclosure is not zero knowledge. A disclosed value
  is plaintext to every verifier that receives it, and the signature covers the disclosure, so it
  cannot be taken back. Digests are not brute-forceable only because the salt is 128 random bits.
* **The passport's integrity claim.** `passport_hash` covers every layer payload; a partial
  presentation cannot reproduce it, so the presentation verdict cannot say the passport is intact.

## 8. Staging

Four PRs, each merging on green, each with its own tests:

1. **Primitives** (`src/sdjwt.ts`): disclosures, digests, `_sd` construction, compact parse and
   serialize, `sd_hash`, KB-JWT make and verify. No change to issuance or verification. Tests against
   the RFC 9901 examples, plus a test that a disclosure is bound to its digest and a test that a
   tampered disclosure fails.
2. **Issuance**: `selective` option on layer issuance and `seshat issue --sd`, `seshat.sd_version` and
   `seshat.required`, schema `v0.4` and the fail-closed refusal of an SD-JWT layer by a v0.3 reader.
   Tests: a passport with a selective layer verifies with all disclosures; a v0.3-shaped verifier
   refuses it by name.
3. **Presentation and verification**: `seshat present --disclose`, `verifyPresentation`, the check table
   in §5, composition with status list and strength, `--aud` and `--no-key-binding`. Tests per check,
   including the hidden-status failure and the hidden-required-claim failure.
4. **Docs and conformance**: SPEC §19, the departures-table row, CHANGELOG, and conformance vectors
   for a presentation (one accepted, one refused for a hidden required claim, one refused for a bad
   `sd_hash`).

## 9. Decisions I need from him before stage 2

1. **`_sd_alg`.** RFC 9901's default is `sha-256`. Everything else in this repository hashes with
   SHA3-256. My recommendation is `sha-256` for disclosures only, because a presentation is meant to
   be readable by an off-the-shelf SD-JWT verifier and a non-default algorithm is what makes it
   unreadable. The layer and passport hashes stay SHA3-256.
2. **Who decides what is required.** My recommendation is both: the issuer declares `seshat.required`,
   and the verifier applies its own per-layer minimum on top, so an issuer cannot hide its way to a
   pass and a holder cannot either.
3. **Whether a presentation may hide `credentialStatus`.** My recommendation is no, and that it is a
   failure rather than a skip. The alternative - treat a hidden status as "declares nothing" - lets a
   revoked credential present clean.
