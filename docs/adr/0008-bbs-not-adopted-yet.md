# ADR 0008: BBS+ is not adopted yet, and this is what would change that

- **Status:** accepted (a decision not to build)
- **Date:** 2026-12-20
- **Related:** SPEC §13.2, §19, `docs/SD-JWT-DESIGN.md`

## Context

Selective disclosure in this protocol is SD-JWT (SPEC §19): a layer credential can be issued with
claims hashed into `_sd` and disclosed one by one, so a holder shows a verifier the claims it needs
and withholds the rest. What SD-JWT cannot do is hide the **issuer**. The credential names who issued
it, and every presentation of it names that issuer again, so two presentations by the same holder to
two verifiers are linkable by the issuer and by the verifiers if they compare notes.

BBS+ (the CFRG `draft-irtf-cfrg-bbs-signatures` work) would close that: a BBS signature can be turned
into a proof of selected messages that reveals neither the signature nor, in the unlinkable variant,
anything tying one proof to another or to the signature it came from.

The question this ADR answers is whether to add a BBS credential format beside SD-JWT now.

## Decision

**No, not yet.** No implementation available to this project is both current with the CFRG draft and
vetted, and a credential format version is a permanent wire commitment: it cannot be withdrawn once
credentials exist in it.

What was examined, on 2026-12-20:

| Library | State |
| --- | --- |
| `@digitalbazaar/bbs-signatures` 3.1.0 | Maintained (June 2026), ~10k weekly downloads, pure JavaScript on `@noble/curves` and `@noble/hashes`. Implements **draft-06** (its own changelog says so, and its code is written against that revision); its last substantive change was 2024 and its 2026 release was a dependency bump. The current CFRG draft is **-14**. The protocol layer is not audited; the curve and hash layers under it are. |
| `microsoft/bbs-node-reference` | Tracks draft-14, and says of itself: "This is NOT a production-ready implementation; testing is minimal and no effort is made to optimize and protect against specialized attacks (e.g., side-channel resistance)." |
| `@mattrglobal/bbs-signatures` | Earlier WASM implementation of the pre-IETF BBS+ draft; superseded, not current. |
| `@solidus-network/bbs` | Wrapper over the Digital Bazaar library; "testnet-grade. External audit pending." |
| `herculas/bbs-signature` | Rust compiled to WASM, tracks BBS draft 8. Not current, not audited. |

So the only maintained option implements a revision eight drafts behind the current one, and the only
option that tracks the current draft disclaims production use. Defining a new credential format
version against either would put a permanent wire version behind a draft that will change again, and
would make this protocol's selective disclosure depend on code nobody has audited.

The alternative is the boundary, stated rather than implied: **SD-JWT stays the only selective
disclosure format, and the issuer remains visible.** §13.2 says what that costs and §19 says how it
is used.

## What would change this decision

Any one of these:

1. An audited implementation of the current CFRG draft (or of the RFC, once it is one), in JavaScript
   or behind a WASM boundary this repository is willing to take.
2. The draft stabilising as an RFC, at which point "current" stops moving and the cost of a wrong wire
   commitment drops to the cost of a wrong library choice.
3. A use case where issuer-hiding is load-bearing enough to justify pinning a draft, which would then
   be pinned deliberately, with its revision named in the format identifier.

When it changes, the new format lands **beside** SD-JWT as its own credential format version, never
replacing it: credentials issued under SD-JWT have to stay checkable, exactly as the counted quorum
stays checkable beside the threshold one (ADR 0007).

## What unlinkability would and would not cover

Written down now, so that the decision to adopt it later starts from an honest picture rather than a
word.

**Would cover:**

- A proof cannot be tied back to the signature it was derived from, by a verifier or by the issuer,
  provided the presentation header is fresh and unpredictable.
- Two proofs derived from one signature cannot be tied to each other by a verifier, or by two
  verifiers comparing notes, under the same condition.
- Which claims were withheld is not revealed beyond the fact that the disclosed set was signed.

**Would not cover:**

- **The issuer's knowledge at issuance.** BBS hides the issuer from the verifier; it does not hide the
  holder from the issuer, who knows it issued a credential and to whom it handed it.
- **Disclosed claims.** A proof that always discloses the subject DID, or a name, or a unique tier, is
  linkable by exactly that claim. Unlinkability is a property of the proof, not of what the holder
  chooses to say.
- **A reused presentation header.** Reusing a nonce across two verifiers makes the two proofs
  linkable; freshness is the holder's obligation, not the scheme's.
- **Everything around the proof.** Timing, network address, submission patterns, and any metadata the
  transport carries are outside the scheme.
- **Credential-level identifiers carried outside the proof**, such as a status list index, an issuance
  instant, or an agreement id: if they travel in the clear beside the proof, they link it.
- **Predicate proofs.** "Over 18 without revealing the date of birth" is a different construction;
  BBS+ alone does not provide it.
- **The passport as a whole.** A passport names its subject in C1. A selective proof hides claims
  inside a layer; it does not make the assembly anonymous, and a verifier that is shown the subject
  DID has everything it needs to link every presentation.

## Consequences

- No new dependency, no new credential format, no new wire version. The work that would have gone
  into a format built on a superseded draft goes into saying this plainly instead.
- SPEC §13.2 and §19 carry the boundary: SD-JWT hides claims, not the issuer, and that is a stated
  limitation rather than an oversight.
- A reader who wants issuer-hiding now knows what is missing, why, and what would supply it.
