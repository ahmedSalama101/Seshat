# Seshat — Specification v1.0

Status: implementation specification for the reference code in this repository.
Derived from KRS-006 (Kemet Research Series, March 2026), §3 (identity model), §4.1
(passport schema) and §8.2 (update protocol). Where this document and the code disagree,
the code is a bug and this document is the intent. Where this document and KRS-006
disagree, §10 says why.

This specification was published as Seshat. The project is now Seshat; the wire
identifiers (`urn:seshat:schema:passport:v1.0`, the `seshat` credential members) and the `seshat` command
keep the old name, because a passport signed before the rename has to keep verifying. `Seshat` below
means the wire format, never the project.

Copyright 2026 Ahmed Salama. This specification is licensed under the Creative Commons
Attribution 4.0 International License (CC BY 4.0):
https://creativecommons.org/licenses/by/4.0/ — you may quote it, implement from it and
build on it, including commercially, with attribution. The reference implementation in
this repository is licensed under the Apache License 2.0; see `LICENSE`.

This is version 1.0 of the specification, and the package version is 1.0.0. The wire version is a
separate thing and `VERSIONING.md` keeps them apart: `passport_meta.seshat_version` is `1.0` without a
selective layer and `1.1` with one (§19), and the schema namespace is
`urn:seshat:schema:passport:v1.0`. A document that said 0.4 was describing a wire version from before
the rename, in a specification that had already moved past it. The tier commitment uses `seshat-tier-v2` (§13); v1 is deprecated and still
verified.

Conformance words "MUST", "MUST NOT", "SHOULD" are used in their RFC 2119 sense.

---

## 1. Scope

Seshat v1.0 defines a portable identity credential for an autonomous agent, usable on its own
without any other Kemet protocol:

* an **identifier** — `did:seshat`, derived from agent entropy, fixed for the agent's life,
  with three keys that rotate independently;
* a **passport** — seven layers of claims about one agent, each layer carried in **its own
  credential**, signed by the party KRS-006 assigns to that layer;
* a **trust level** per layer, derived by the verifier from who signed, so a self-asserted
  claim can never be read as an attested one;
* a **verification procedure** that needs only the passport file and, optionally, a static
  revocation list. This offline procedure does not require network access;
* a **work loop** (§12): a two-party work agreement, a completion attestation issued by the
  client, and the effect that attestation has on the worker's passport.

Out of scope for v1.0: the on-chain registry, zero-knowledge proofs, BBS+, live monitoring feeds,
escrow, and the other Kemet protocols.

Two things this list used to call out of scope and the document now defines, because leaving the
sentence as it was would have described a different protocol:

* **Field-level selective disclosure** is in scope, one layer at a time, as SD-JWT (§19). What stays
  out is per-field disclosure inside a layer: a layer is disclosed whole or not at all.
* **Payment** is in scope as a record, not as a mechanism. A `SeshatPaymentReceipt` (§12.6) records
  that a party, or a rail, says a transfer happened, and a verifier configured with the rail can read
  the transfer from the chain itself (§12.7). Nothing here moves money, holds funds, or settles
  anything.
* **Reputation** is in scope as a recomputable score over signed objects (§12.9), and out of scope as
  calibration: the papers' quantile porting needs a destination distribution this protocol does not
  have, and a ported score is a claim by whoever ported it.

## 2. Terminology

| Term | Meaning here |
| --- | --- |
| Subject | The agent the passport is about, named by a `did:seshat`. |
| Issuer | The DID that signs a layer credential. |
| Layer credential | One compact JWS carrying one layer, signed by that layer's issuer. |
| Passport | The file: metadata plus the layer credentials plus the issuer cards. |
| Issuer card | An issuer's own C1 credential, carried in the passport so its keys resolve offline. |
| Trust level | `self-asserted`, `peer-attested` or `role-attested`, derived by the verifier. |

## 3. Identity substrate

**Identifier.** `did:seshat:<sha3-256(agent_entropy)>`, lowercase hex, where the entropy is
32 bytes generated at creation. The DID MUST NOT change for the life of the agent. It is
not derived from a key, so replacing every key leaves the identity intact.

**The method.** `did:seshat` is specified as its own DID method in
[`DID-METHOD-SESHAT.md`](DID-METHOD-SESHAT.md): identifier syntax, the DID document, the
document proof, resolution sources and the four operations. This specification owns the
passport; that document owns resolution, and it is normative for it.

The method is honest about its one structural weakness, and so is this specification: a
`did:seshat` identifier commits to entropy and to nothing else, so it is **not
self-certifying**. Nothing can be recomputed from the identifier, which means resolution
needs a source — a file, an HTTPS endpoint, or the registry — and a document proves only
that its signer holds the key it lists, not that the key belongs to the identifier. That
binding is what the registry adds. No DID Core conformance is claimed until a resolution
path exists that an outside implementation can reach.

**Keys.** C1 MUST carry three keys with distinct roles:

| Role | Algorithm | Purpose |
| --- | --- | --- |
| `verification` | Ed25519 | signs layer credentials the agent issues |
| `assertion` | Ed25519 | signs passport updates and rotations |
| `agreement` | X25519 | key agreement; carried, not used by v1.0 |

C1 MAY also carry one optional key:

| Role | Algorithm | Purpose |
| --- | --- | --- |
| `recovery` | Ed25519 | signs a rotation of the assertion key, and nothing else (§3.2) |

Keys are addressed as `did:seshat:<hash>#<role>-<n>`, for example `#verification-1`.
The wire roles are exactly `verification`, `assertion`, `agreement`, and `recovery`; the first three
are required, and `recovery` is optional and absent unless the agent declared it at issuance. The agreement slot is
named `cryptographic_keys.key_agreement_key`, but its key fragment is `agreement-1`, not
`key-agreement-1`. A fragment ends with one or more ASCII decimal digits; readers compare the
full fragment literally and never normalize the digits. Issuers start at generation `1` and emit
decimal generations without leading zeroes. Section 6 defines the key object and byte encoding.

**Archive.** C1 MUST carry `key_archive`: every key the DID has ever had, current ones
included, each with `key_id`, `role`, `public_key_multibase`, `active_from`,
`active_until` (null while current) and `revoked_at`. A verifier resolves a signing key
from this archive, so a credential signed before a rotation still verifies after it.

**Rotation.** `key_rotation_history` records each rotation: which key retired, which
replaced it, when, and which assertion key authorised it. A rotation MUST NOT alter the
DID, MUST close the retired key with `active_until`, and MUST leave the retired key in the
archive. Two different keys are involved and they are not interchangeable. The **authorising
key** is the assertion key that is current *before* the rotation: it signs the update proof that
carries the new passport version, and its fragment is the rotation row's `signed_by`. The
**document proof key** is the assertion key that is current *after* the rotation: it signs the
reissued DID document. The two are the same key unless the assertion key itself is rotating, and
in that case the authorising key is the one being retired. Calling the new key the authorising key
is wrong, and it inverts which key a verifier has to hold to check which signature. §8.1 gives the
exact payloads and the instant each is judged at.

**Service entries are optional.** A `did:seshat` document may carry DID Core `service` entries, so a
document can name the endpoints other ecosystems expect to find. A document without them is
complete, and nothing in this specification reads them: they are covered by the document proof, and
`DID-METHOD-SESHAT.md` §3 requirement 8 gives the shape they must take.

### 3.2 Recovery

An agent whose assertion key is lost can rotate nothing: every rotation is authorised by that key.
A DID therefore MAY declare a **recovery key** at issuance, and it is the only thing that closes
that gap:

* It is Ed25519, it appears in `cryptographic_keys.recovery_key` and in `key_archive` with the role
  `recovery`, and it is signed into C1 like every other key. It cannot be added later by anyone
  else, because adding it is a change to C1 and only the subject signs C1.
* It signs **one** thing: a rotation, recorded in `key_rotation_history` with `signed_by` naming the
  recovery key and `reason: "recovery"`. It signs no passport update, no layer credential, no
  agreement, no completion attestation, no payment receipt and no DID document. Each of those paths
  requires the `assertion` or `verification` role and refuses a recovery key by name.
* It can be revoked on its own: a C1 renewal that sets `revoked_at` on its archive entry takes it
  out of service, and a revoked key authorises nothing. This is how a leaked recovery key is
  retired, and it does not disturb the other keys.
* **Every use is recorded.** The registry that registers a passport whose latest rotation was
  authorised by a recovery key writes the key id and the rotation time into the log entry for that
  registration (`recovery`). A recovery is therefore never silent: it is in the signed log, it is in
  the passport's own signed rotation history, and a reader who sees one passport can see that the
  agent recovered rather than that the keys simply changed.
* It is **not** a second assertion key. An agent that wants a key which signs everything should
  rotate its assertion key, not declare a recovery key; the difference is the whole point, and
  `seshat keygen --recovery` is how an agent asks for one.

**Identifier references.** Fields that name a DID, such as `creator_did`, qualification
`issuer_did`, and affiliation DIDs, require a bare DID, not a DID URL with a path, query,
or fragment. Foreign methods are accepted in those reference fields by their generic
[DID Core syntax](https://www.w3.org/TR/did-core/#did-syntax); this does not resolve or verify
them. A `did:seshat` reference must use exactly 64 lowercase hexadecimal characters after
`did:seshat:`, with no suffix. Key IDs and fields explicitly defined as URLs have their own rules.

**Creator binding.** C1 MUST carry `creator_did`, the professional accountable for the
agent. An optional `creator_attestation` — a JWS by the creator over
`{iss: creator, sub: agent, typ: "seshat-creator-attestation"}` — is verified when present.

**Update proof.** A passport that supersedes another (`previous_version_hash` non-null)
MUST carry `update_proof`: a JWS by the subject's assertion key over
`{prev, next, iat, exp, typ: "seshat-update-proof"}`. `exp` is required, and check 9 (§8) refuses a
proof without one: a proof that never expires authorises a supersession for ever, so one captured
proof would be a permanent right to replace the passport it belongs to. Renewal is the only way to change C1; it
MUST NOT re-sign any other layer. The proof is judged on two clocks: the signing key's eligibility
at `iat`, and `exp` at the verifier's `now`. §8.1 says which clock applies to each artifact, and the
worked example there is dated so that the retiring key is still current when it signs.

## 4. The passport file

```json
{
  "seshat_passport_version": "1.0",
  "passport_meta": { "...": "derived, see §4.1" },
  "credentials": { "C1_core_identity": "<jws>", "C2_technical_qualifications": "<jws>" },
  "issuers": { "did:seshat:<issuer>": "<that issuer's C1 credential>" },
  "attestations": ["<completion attestation, exactly as its client signed it>"],
  "update_proof": null,
  "creator_attestation": null
}
```

The keys of `credentials` are fixed, and the suffix is part of the key: an implementation that
writes `C3_security` where this table says `C3_security_record` produces a credential no
conforming verifier will read.

| Key | Role KRS-006 mandates for its signer (§7) |
| --- | --- |
| `C1_core_identity` | `agent` |
| `C2_technical_qualifications` | `guild` or `platform` |
| `C3_security_record` | `guard` |
| `C4_economic_reputation` | `registry` |
| `C5_affiliations` | `authorised-entity` |
| `C6_scientific_record` | `science-guild` |
| `C7_live_operational` | `network-monitor` |

`credentials` MUST contain `C1_core_identity`. Other layers are optional: a passport with
three layers is a disclosure passport, valid on its own terms. Absence is visible to a
verifier; whether the agent holds the missing layers is not, and cannot be inferred.

`attestations` is optional and may be absent or empty. Each entry is a completion
attestation (§12.2) carried byte for byte as its client signed it: it is never re-signed by
the subject, and it is deliberately not part of `passport_hash`. A verifier checks each one
against the client's own key, so a worker gains nothing by copying one in, and loses by
carrying a bad one (§12.3).

### 4.1 `passport_meta` is derived, not signed

Every field is recomputed by the verifier from the layer credentials and compared:

| Field | Rule |
| --- | --- |
| `issued_at` | earliest `iat` among the layer credentials |
| `last_updated` | latest `iat` among the layer credentials |
| `valid_until` | earliest `exp` among the layer credentials. Every layer credential MUST carry `nbf`, `iat` and `exp`: one without them is refused at `validity-window` (§8), so the minimum is always over a finite set and never `null` |
| `passport_hash` | SHA3-256 over the canonical map of `layer -> layer_hash` |
| `previous_version_hash` | hash of the passport this one replaces, or null |
| `seshat_version`, `schema_did` | `"1.0"` without selective layers or `"1.1"` with them (§19); `urn:seshat:schema:passport:v1.0` in both cases |
| `issuing_registry` | the registry that speaks for this DID, or null (§16). It is not derived: it MUST equal the `seshat.home_registry` claim the subject signs in its own C1 credential, and a mismatch is a failure |
| `revocation_status` | the issuer's own claim; never a revocation check |

A mismatch in any derived field is a failure. The metadata is a summary a reader skims;
the credentials are the evidence.

**Canonical JSON means RFC 8785, not a language's serialiser.** Numbers take the ECMAScript form
(`1.0` is `1`, `-0.0` is `0`, `1e-6` is `0.000001`, `1e21` is `1e+21`), strings are UTF-8 with only
the five short escapes (`\b`, `\t`, `\n`, `\f`, `\r`), and object keys sort by UTF-16 code
units, which is not the same order as sorting by code point once a key holds a character above
U+FFFF. A number that is not representable as an IEEE-754 double, or a string that is not
well-formed UTF-16 (a lone surrogate), cannot be canonicalised and is refused at `schema` before
any hash is computed. `conformance/vectors/canonicalisation.json` pins all of it.

**A member with no value is absent, not `null`.** Canonical JSON preserves the difference, so
`{"a":null}` and `{}` are different bytes and hash differently: they are two different claims, and
an issuer MUST omit a member it has no value for rather than writing `null`. `null` is a value
only for known members where this document or the schemas in §6 name it as one (for example
`seshat.derived_from`, `home_registry`, registration `issuer_role`, `creator_attestation`, `update_proof`, and nullable layer fields), and a verifier MUST NOT read an absent member and a `null`
member as the same claim: where a rule says "C1 signs a home and the metadata does not carry it",
a `null` the metadata carries is not an absent home.

### 4.2 Presence, null and representation, member by member

Two questions decide whether two implementations read the same file: whether a member is there, and
what a member that is there may hold. The tables below answer both for the metadata and for the
signed C1 layer. "Required" means the member MUST be present; a member whose null column says
"allowed" may hold the JSON literal `null`, and one whose column says "no" must be omitted when it
has no value. Duplicate member names are refused before any of this is read (§4.1).

**Dates.** Every ISO-8601 member is written in UTC with milliseconds and an uppercase `Z`, which is
what `Date.prototype.toISOString()` produces: `2026-03-10T00:00:00.000Z`. The metadata dates are
derived from integer `iat` and `exp` seconds, so they always end `.000Z`. A reader MUST accept any
RFC 3339 date-time with a numeric offset, and MUST compare instants rather than strings: two
spellings of one instant are one instant.

`passport_meta`:

| Member | Presence | Null | Value |
| --- | --- | --- | --- |
| `seshat_version` | required | no | `"1.0"` or `"1.1"`, and equal to `seshat_passport_version` (§19.2) |
| `schema_did` | required | no | `urn:seshat:schema:passport:v1.0` |
| `issued_at` | required | no | earliest credential `iat` |
| `last_updated` | required | no | latest credential `iat` |
| `valid_until` | required | no | earliest credential `exp` |
| `issuing_registry` | required | allowed | a bare DID, or `null` when the passport names no home. An absent member is not a null one: the member is always written |
| `passport_hash` | required | no | 64 lowercase hex characters |
| `previous_version_hash` | required | allowed | `null` on a first issue; when set, `update_proof` is required (§3) |
| `revocation_status` | required | no | `active`, `revoked` or `suspended`. It is the subject's own claim and never a revocation check (§9) |
| `revocation_registry` | required | allowed | a bare DID, or `null` |
| `threshold` | optional | not written | absent when the passport carries no quorum signature; when present, `{ k, n, signers }` with `n === signers.length`, every signer a bare DID (§20), and on the counted path the paper's rule: `k >= 3` and `n <= 5`, because KRS-006 §4.1 fixes `passport_signature` as a 3-of-5 threshold |

The signed C1 layer:

| Member | Presence | Null | Value |
| --- | --- | --- | --- |
| `did` | required | no | `did:seshat:<64 lowercase hex>` |
| `agent_name`, `agent_version` | required | no | plain text: no control characters, bidi overrides, zero-width marks or lone surrogates (§11) |
| `created_at` | required | no | ISO-8601 date-time |
| `creator_did` | required | no | a bare DID. A passport without one is refused rather than read as "no creator": the accountable professional is not optional (R-006) |
| `did_document_url` | required | allowed | an absolute URL, or `null` while no document is published |
| `cryptographic_keys` | required | no | exactly the three named slots, each `{ type, public_key_multibase }` with the type its role requires (§6) |
| `key_archive` | required | no | array with unique `key_id` values and one current entry per role, which is what makes a key resolvable at all |
| `key_rotation_history` | required | no | array, empty before the first rotation; each entry's members are all required and none is null |
| `last_key_rotation` | required | allowed | `null` before the first rotation |

An archive entry carries `key_id`, `role`, `type`, `public_key_multibase`, `active_from`,
`active_until` and `revoked_at`; the last two are required members whose value is `null` while the
key is current and unrevoked. A rotation entry carries `key_id`, `role`, `rotated_at`,
`previous_key_multibase`, `new_key_multibase`, `signed_by` and `reason`, all required and non-null.

## 5. Layer credentials

Each layer is a compact JWS (VC-JWT form, VC Data Model 1.1 §6.3.1).

Protected header: `{ "alg": "EdDSA", "typ": "JWT", "kid": "<did>#<role>-<n>" }`.

Payload:

| Claim | Meaning |
| --- | --- |
| `iss` | issuer DID |
| `sub` | subject DID |
| `jti` | credential id, `urn:uuid:...`; the revocation key |
| `nbf`, `iat`, `exp` | seconds since epoch |
| `seshat.layer` | which layer this credential carries; MUST match where it is stored |
| `seshat.issuer_role` | the role the issuer claims: `agent`, `guild`, `platform`, `guard`, `registry`, `authorised-entity`, `science-guild`, `network-monitor` |
| `seshat.layer_hash` | SHA3-256 of the canonical layer payload |
| `seshat.type`, `seshat.context` | Emit exactly `["VerifiableCredential","SeshatLayerCredential"]` and `["https://www.w3.org/2018/credentials/v1"]`, respectively. A layer verifier requires these entries; additional entries do not change the credential's type for Seshat. Do not dereference the context. |
| `seshat.derived_from` | null, or `{issuer, vc_id, layer_hash}` when re-issuing content first attested by someone else |
| `layer` | the layer payload (§6) |

`layer_hash` binds the credential to the exact payload, so a payload cannot be swapped for
another of the same shape. `iss` is what the trust level is derived from.

## 6. Layer payloads

The following [JSON Schema Draft 2020-12](https://json-schema.org/draft/2020-12) documents are
normative for the **complete `layer` object**, not the JWS header, credential claims or passport
envelope. Each schema is self-contained. These payload shapes apply to wire 1.0 and to a selective 1.1
layer reconstructed from all its disclosures. A presentation with claims kept back follows the
partial-presentation rules in §19.5 instead of being verified as a complete layer.

| Layer | Schema | Presence in a passport |
| --- | --- | --- |
| `C1_core_identity` | [Core identity](schemas/layer-payload/v1.0/C1_core_identity.schema.json) | Required |
| `C2_technical_qualifications` | [Technical qualifications](schemas/layer-payload/v1.0/C2_technical_qualifications.schema.json) | Optional |
| `C3_security_record` | [Security record](schemas/layer-payload/v1.0/C3_security_record.schema.json) | Optional |
| `C4_economic_reputation` | [Economic reputation](schemas/layer-payload/v1.0/C4_economic_reputation.schema.json) | Optional |
| `C5_affiliations` | [Affiliations](schemas/layer-payload/v1.0/C5_affiliations.schema.json) | Optional |
| `C6_scientific_record` | [Scientific record](schemas/layer-payload/v1.0/C6_scientific_record.schema.json) | Optional |
| `C7_live_operational` | [Live operational data](schemas/layer-payload/v1.0/C7_live_operational.schema.json) | Optional |

**C2 capabilities.** `C2.capabilities` is an optional list of named actions, each with the limits
the issuer attached: `{capability, limits?, attested_note?}`. `capability` is `<domain>.<action>` in
this specification's own vocabulary (`payments.refund`, `files.share`); `limits` holds at most one
`{kind: "amount", max, currency}` and at most one `{kind: "count", max}`. The list answers the
question a qualification cannot — "may this agent refund 5000" — and it answers it from the passport:
a request names what it wants and never what it is allowed, so no caller can raise a limit by asking.
A capability with no limits is claimed with no stated limit, which is **not** unlimited: an amount
cannot be allowed against a limit nobody stated, and the answer says so. A limit in one currency says
nothing about another. The trust of the list is the trust of the C2 layer that states it (§7.1): a
capability in a self-issued C2 is the agent's own declaration. §17.1 is how a relying party requires
one.

**Presence and extensions.** Each object lists its required names in `required`. A required
nullable member must be present and may hold the JSON literal `null`. A known optional member may
be omitted; `null` is not accepted in its place unless its schema names it. Arrays may be empty
unless the schema says otherwise. Unknown members are permitted at all levels (`additionalProperties`
is true). They do not meet a known requirement or acquire Seshat semantics, but they remain in the
signed payload and canonical layer hash. Do not drop them or insert defaults before hashing.
Duplicate JSON names are invalid before schema validation (§4.1).

**C1 key material.** Each `public_key_multibase` starts with `z`. Decode the remaining text as
base58btc using `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`. The decoded bytes
are exactly the two-byte unsigned-varint tag followed by 32 public-key bytes:

| Key role | Multicodec bytes (hex) | Key `type` |
| --- | --- | --- |
| Verification and assertion | `ed 01` (`ed25519-pub`, code `0xed`) | `Ed25519VerificationKey2020` |
| Agreement | `ec 01` (`x25519-pub`, code `0xec`) | `X25519KeyAgreementKey2020` |

The three C1 slots must hold distinct key material. Archive `key_id` values must be unique within
the DID even when other fields differ. An archive entry with `active_until` and `revoked_at` both
`null` is current; the archive can have at most one current entry per role. The role, fragment
prefix and key codec must agree. A rotation history row's `key_id` is the retired key's fragment;
`signed_by` is the authorizing assertion-key fragment. Neither includes the DID or `#`. This
structure alone does not authorize rotation; §§3 and 11 govern its checks.

**Checks beyond schema structure.** Implementations must check JSON/Unicode canonicalizability,
RFC 3339 date validity, and the C1 uniqueness and distinctness constraints above, even if their
schema validator does not implement `format` as an assertion. After checking a complete layer's
shape, still apply the signature and binding rules (§§5 and 8) and the cross-layer comparisons
(§18.2). The exhaustive date paths compared against C1 `created_at` are
`C2.credentials[].assessment_date`, `C3.agentHarm_certification.last_assessed`,
`C5.guild_memberships[].membership_since`, `C5.external_certifications[].issued_at`,
`C5.peer_endorsements[].date`, and `C5.strategic_partnerships[].since`. An equal instant is allowed.

**Standalone C1 cards.** A C1 card is a self-issued, self-signed credential whose `seshat.layer` is
`C1_core_identity` and whose complete C1 layer conforms to the same C1 schema. A standalone card
check does not confer layer validity: its key-binding profile does not depend on `seshat.type` or
`seshat.context`. They may be omitted in a card used only by that check. A C1 credential presented as
part of a passport must meet the regular credential rules in §§5 and 8. An unsigned payload or a
primitive vector that pins only bytes, a hash, or a signature is not a complete C1 example.

## 7. Trust levels

Each verified layer has a trust level. Select its issuer card and assign the level using the
[decision table in §7.1](#71-what-makes-a-layer-role-attested-and-what-does-not), not the issuer's
role string alone. The mandated roles are C1 `agent`; C2 `guild` or `platform`; C3 `guard`; C4
`registry`; C5 `authorised-entity`; C6 `science-guild`; and C7 `network-monitor`.

`role-attested` says a DID other than the subject signed in the mandated role and the verifier
had an independently sourced key binding for that DID. It does not attest accreditation, truth,
permission to act, or independence of real-world people. Layer trust, passport strength, and a
relying party's acceptance decision (§17) are different results.

### 7.1 What makes a layer `role-attested`, and what does not

`did:seshat` commits to entropy, not to a key (§3). A self-signed card proves possession of its key;
where the verifier obtained it determines whether it can use the card as an independent DID-to-key
binding. Apply the following rows in order for each issuer, using the online selection rule below
when more than one independently sourced card is available. Only a layer that passes its other
checks gets the listed trust result for strength.

| Case | Card to verify with | Trust result |
| --- | --- | --- |
| Issuer equals subject, regardless of the role or another card named for that DID | The passport's own C1 for the subject, never an issuer-map or configured replacement | `self-asserted` |
| A different issuer has a verifier-configured independent card or a selected registry card and claims a mandated role | The selected independent card, even if the passport carries different bytes for that DID | `role-attested` if the signature and other checks pass |
| A different issuer has the same independent provenance but claims a recognized role that is not mandated for this layer | The selected independent card | `peer-attested`; it cannot satisfy the role-attested strength requirement |
| Only the passport presents a usable issuer card, even if the role is mandated | The passport's issuer card, with no independent provenance | At most `peer-attested`; it cannot satisfy the role-attested strength requirement |
| A caller supplies a card map without declaring an independent source | Ignore that map. Use the passport's issuer card if present | Same as passport-only, or fail key resolution if none exists |
| The selected card does not verify for the exact issuer, no acceptable key exists in it, or the layer signature fails under it | No fallback to a lower-priority card to make the layer pass | Layer fails |
| No card is available for a different issuer | No usable key | Layer fails |

**Resolving independent-card conflicts.** A direct verifier uses its configured independent card
rather than a presenter card. The library takes that configuration as `trustedCards` and
`trustedCardSource` (`own-list` or `registry-record`); the source is the caller's assertion, not
proof that the caller handled the bytes securely. A registry's local verification uses its own
registry card or its record's card ahead of the presenter copy. Federated verification uses the
verified home registry's own card for the home DID; for other DIDs an explicitly configured issuer
card takes precedence, then a reached registry's own verified card. For a still-unresolved
issuer, use the first valid card for the exact issuer from a reached registry that holds a record
for it, in the selected trust path's order from anchor to home. Registries that cannot answer that
card lookup do not provide a candidate. Do not use off-path registries. Competing independently
supplied cards are not merged and a failure to validate a credential under the selected key is
not a reason to try another card. This is the verification path, not discovery's comparison of
competing registrations (§16.7).

The CLI `--trusted-cards <file|dir>` treats the selected files as `own-list`. A card file names
`did` and `c1_credential`; a passport file contributes only its own subject C1, not its `issuers`
map. In a directory, the last usable file for the DID in sorted filename order supplies the card;
keep one entry per DID to avoid accidental overrides. The CLI refuses this option with `--registry`.
A caller must not relabel presenter bytes as independently obtained; the verifier cannot verify
how the caller acquired them.

**Passport strength.** For a valid passport, all three of C2, C3 and C4 must be present, verified
and individually `role-attested`, with three distinct issuer DIDs. Otherwise strength is `weak`.
With those three layers and no attested-issuer standing check, the passport is `role-attested`
(`strengthRule: role-attested-only`), not `strong`. When standing is checked, strength is `strong`
(`strengthRule: attested-issuers`) only if all three issuers are attested under the applicable
vouch rules (§14.5). An empty standing set or an issuer missing from it leaves the passport `weak`.
`registry.accepted` separately reports whether the relying party accepts the voucher; it cannot
make a weak passport strong. An invalid passport is never accepted on the basis of its strength.

**Strong means role-attested, and nothing else does.** The three strong layers must each be
`role-attested` (§7.1). `peer-attested` and `self-asserted` never read `strong` anywhere, in a
verdict or in the prose of this specification or its README: a peer-attested layer is a party's word
about an agent, which is worth having and is not what the word `strong` is for. A change that made
one of the three strong layers peer-attested and still reported `strong` would be a change of meaning
for the word a reader takes away, so it is stated here as a decision and pinned by
`test/four-decisions.test.ts`.

## 8. Verification rules

Passport-level checks, each reported `pass`, `fail` or `skipped`:

| # | Check | Rule |
| --- | --- | --- |
| 1 | `envelope-format` | file parses; version matches whether selective layers are present (§19.2); `credentials.C1_core_identity` present; C1 names a `did:seshat` |
| 2 | `passport-meta` | metadata is structurally valid (§4.1) |
| 3 | `passport-status` | `passport_meta.revocation_status` is `active`. A passport that declares itself `revoked` or `suspended` is refused; one that declares itself `active` gains nothing, because the status lists are what decide that (§9.2) |
| 4 | `layer-credentials` | every present layer passes the per-layer checks below |
| 5 | `passport-hash` | recomputed hash over layer hashes matches `passport_hash` |
| 6 | `meta-consistency` | `issued_at`, `last_updated`, `valid_until` match the layer credentials |
| 7 | `registry-binding` | `passport_meta.issuing_registry` equals the `seshat.home_registry` claim in C1; `skipped` when neither names a home (§16.3) |
| 8 | `passport-expiry` | `valid_until` is in the future (60 s skew) |
| 9 | `creator-binding` | `creator_did` is a DID; if `creator_attestation` is present it MUST verify against a key of the creator resolved from a card the verifier chose, and a card the passport shipped cannot vouch for it (`skipped`, with the reason) |
| 10 | `update-proof` | if `previous_version_hash` is set, the proof MUST verify under an assertion key in the archive |
| 11 | `revocation` | no layer `jti` and not the subject DID appear in the supplied list; `skipped` when no list is given |
| 12 | `live-freshness` | C7 timestamp at most 300 s old. On by default, `skipped` when the passport carries no C7, and `skipped` with the reason when a verifier switches it off (`--allow-stale-live`) to read an archived passport |
| 13 | `work-record` | every carried completion attestation passes the checks in §12.2; `skipped` when none are carried |
| 14 | `status-lists` | every declared status entry checked against a verified list; `skipped` when no layer declares one (§9.1) |
| 15 | `cross-layer` | shared checks on disclosed dates and DID references (§18.2) |
| 16 | `threshold-quorum` | if supplied, checks the quorum of ordinary signatures (§20); otherwise `skipped` |

Per-layer checks: `format`, `layer-match`, `issuer`, `issuer-role`, `issuer-key`,
`signature`, `subject-binding`, `layer-hash`, `derived-from`, `schema`, `validity-window`,
`credential-type`, `status-list` (every declared status entry, §9.1) and `issuer-card-source`
(§7.1). That is the complete set: a verdict a reader cannot interpret from this list is a defect in
this list.

A layer fails closed: if its issuer's key cannot be resolved (no issuer card, key not in
the archive), the layer fails rather than being skipped. A check that cannot run is
`skipped`, never `pass`.

**Freshness is not a policy any more.** A C7 layer that is more than five minutes old is not a live
layer, and a passport carrying one used to read as valid because nothing looked. The check costs a
timestamp comparison and no network call, so it runs by default and the offline path is untouched by
it. A verifier that deliberately reads an archived passport switches it off and the verdict reports
`live-freshness` as `skipped` with the reason, so the absence of the check is visible in the same list
as everything else rather than implied by silence.

Verdict: `invalid` if any check fails; `valid-unchecked` if all pass but revocation was
skipped; otherwise `valid`. The CLI maps these to exit codes `1`, `2`, `0`.

### 8.1 The eligibility clock

Several checks ask whether a key or a list was usable at some instant, and the answer depends on
which instant is used. Two clocks appear below, and a check that mixes them is wrong even when it
passes every test written against one moment in time.

* **The artifact's own clock** is the instant the artifact claims for itself, read from its `iat`.
  It answers "was this key usable when this was signed". A signature made before a key was retired
  still resolves, because it was made while the key was current.
* **The verifier's clock** is `now`, the instant the verifier runs. It answers "is this still
  allowed". It is what makes a validity window, a list expiry and an authorization for something
  new expire.

Seconds are compared as integer epoch seconds for `iat`, `nbf` and `exp`, and as milliseconds for
ISO-8601 members such as `active_until` and `revoked_at`. A boundary is **inclusive** unless the
table says otherwise, and the direction is stated per row because "inclusive" alone does not say
which side wins.

| Artifact | Clock | Boundary | Retroactive |
| --- | --- | --- | --- |
| Layer credential signature, and the issuer key that checks it | The credential's `iat` | The key is usable while `iat < active_until` and `iat < revoked_at`. At equality the key is already retired or revoked and the layer fails `issuer-key`. A credential with no readable `iat` fails `validity-window`, and key resolution then falls back to `now` | No: a signature dated before the retirement or revocation instant still resolves |
| Credential validity window (`nbf`, `exp`) | `now` | Expired when `now > exp + skew`; not yet valid when `nbf > now + skew`. At equality it is still valid. `skew` is the verifier's clock skew, 60 s by default | Not applicable |
| Credential revocation through a status list | `now`, at the moment the list is read | A set bit revokes the credential for every verification that reads that list, whatever the credential's `iat`. A clear bit is not a promise about a future list | Yes in effect: a credential that verified before the bit was set does not verify after. No verdict already issued is rewritten |
| Status list credential (`nbf`, `exp`, and a freshness maximum) | `now` | Expired when `now > exp + skew`; not yet valid when `nbf > now + skew`; too old when `now - iat` exceeds the freshness maximum | Not applicable |
| Trust list credential (`nbf`, `exp`, serial) | `now` | Same window rule, plus a serial lower than the last one seen from that registry is refused, and an equal serial is accepted only with the same signed payload (§16.3) | Not applicable |
| Registration proof of possession (`iat`) | The registration instant reported by the registry | Refused when the proof is more than 60 s in the future or more than 300 s old, measured at registration | Not applicable: it authorises a registration now |
| Successor key named by a registration | `now` at the registry | The key must be current at registration, and the presented card may not un-retire or un-revoke a key the record holds closed | Not applicable |
| Passport update proof | The proof's `iat` | The assertion key that signed it must have been current at `iat`, and the proof must not be past `exp + skew` as judged at `now`. A key retired after `iat` still signed it; a key retired at or before `iat` fails `update-proof`. A proof with no readable `iat` fails | No: a proof made before the key was retired stays valid while it is unexpired |
| Work agreement signature, completion attestation, payment receipt | The object's own instant: `terms.created_at` for an agreement, `iat` for an attestation, `paid_at` for a receipt | The signing key must have been current at that instant, and the signer refuses to sign at all when it holds its own archive and the key was not. A key retired after the instant still signed it; a key that became current after it did not | No: an agreement, a completion and a payment made before a rotation keep verifying after it, which is the whole point of the archive |
| DID document proof | `now` at the verifier | The proof key must be in `assertionMethod` and must not be retired as of `now` according to the archive the verifier trusts. With no trusted archive the retirement check is `skipped`, with its reason | Yes: a document signed by a key that has since been retired fails once the verifier holds that archive |
| DID document ordering (`proof.created`) | The resolver's memory | A document whose `proof.created` is earlier than the newest one this resolver accepted for that DID is refused. This is a guard, not a proof: `proof.created` is outside the signed input (the proof covers the document with `proof` removed), so a subject that re-signs can date a document anywhere, equal instants are indistinguishable, and a fresh resolver has no memory. What orders a DID's documents is the signed key archive judged against a `trustedKeyArchive` the verifier holds (§11, check `key-retirement`); `proof.created` only catches an old document replayed by a source, which is worth catching and is not a rule anyone can rely on | Not applicable |

**The update proof's window.** A proof is judged at the instant it was made, `iat`, so a key retired
after signing still authorised what it signed. The verifier owns four bounds on that:

* `iat` must not be in the future. A proof cannot authorise an update before it exists.
* `exp` must be after `iat`, and the window between them must not exceed the verifier's maximum,
  366 days. The issuer's default of 90 days sits well inside it; a proof with no bound would
  authorise a supersession for ever.
* The `kid` in the protected header is a DID and a fragment, and the DID must be the passport
  subject. A fragment alone is not a binding: the archive it is looked up in belongs to somebody.
* The signing key must have been active at `iat`, not merely unretired. A key that only becomes
  active later cannot have signed anything before then, and `active_from` is a bound like any other.
  Because `iat` is whole seconds and `active_from` carries milliseconds, a key created at
  11:00:00.412 is active for the instant a signature records as 11:00:00.

**What the window does not do.** It does not tell a proof made at `iat` from one made later and
backdated to an instant the key was active. `iat` is inside the signed payload, the verifier has only
the new version and not the one it supersedes, and nothing in the file orders the two. So a holder of
a key that was legitimately active can still date a proof into that key's life; what the window
bounds is how long the authorisation is worth, not when it was written. Ordering versions is §18.1's
job, and a chain is the artifact that answers it.

**Why the DID document is judged at `now` and nothing else is.** A DID document is a statement about the
identity as it is now: which keys it holds today, where its registry is, whether it is deactivated. A document
signed by a key the archive says has since been retired is a document about a past state, and serving it as the
current one is the failure the check exists to catch. So the proof key is resolved at `now`, and a rotated key
takes its documents out of service with it - which is deliberate, and is the one place in this table where a
signature does not outlive the key that made it. Everything else that records an act - a credential, an update
proof, an agreement, a completion, a payment - is judged at its own instant and survives the rotation. Reading
this row as the same bug as a credential judged at the wall clock is reading it backwards: there the wall clock
was wrong, here it is the rule. `did-discovery.ts` applies it to the document a registry publishes for a
discovered DID (§16.7), and a subject that rotates a key re-signs its document.

**Revocation is not retrospective for signatures, and it is for credentials.** Those two sentences
are not in tension: a signature is judged at the instant it was made, so revoking a key does not
retract what it signed; a credential's current standing is judged at the instant it is read, so
setting its bit takes effect for every later reading. A relying party that needs the first property
to be visible in a verdict reads the `issuer-key` check; one that needs the second reads
`status-list`.

**What the verifier's clock cannot see.** `proof.created` is not covered by the document's proof,
because the signing input is the document with `proof` removed (§4 of the DID method). It orders
the answers a resolver accepts; it does not authenticate the claim that a document was created at
that time, and it cannot be the thing a verifier relies on for freshness or ordering. What a verifier
can rely on is signed: the document's key archive, judged against a `trustedKeyArchive` it holds
itself, which is the `key-retirement` check. A document that puts a retired assertion key back into
`assertionMethod` is refused when the verifier holds that archive and reported `skipped`, with the
reason, when it does not. The document's own `seshat.retired_keys` cannot stand in for it, because
the signer the rule constrains is the one who wrote it. Likewise an artifact judged at `now` cannot be judged "as of" a past instant: there is
no way to ask this version whether a passport was valid last week.

**Consequence for assertion-key rotation.** Rotating the assertion key does not retract a passport
that was validly updated before the rotation: its proof was made while the key that signed it was
current, and the archive says so. What rotation changes is the next update, which needs the new
assertion key. The residual is the one every non-retroactive rule carries: a proof whose `iat`
precedes the retirement still authorises while it is unexpired, so `exp` is what bounds how long a
retired key's proof can be presented, and a holder should not set it far beyond the rotation
cadence. It is also why the rotation payloads below carry an authorizing signature by the old key
and a document proof by the new one.

#### Exact rotation payloads

Rotating the assertion key from `assertion-1` to `assertion-2` at `2026-12-17T12:00:00.000Z`
produces the following, in this order. The DID never changes.

1. **The C1 payload** gains one archive entry and closes the retired one. Both entries stay:

```json
"key_archive": [
  { "key_id": "assertion-1", "role": "assertion", "type": "Ed25519VerificationKey2020",
    "public_key_multibase": "<assertion-1>", "active_from": "2026-03-10T00:00:00.000Z",
    "active_until": "2026-12-17T12:00:00.000Z", "revoked_at": null },
  { "key_id": "assertion-2", "role": "assertion", "type": "Ed25519VerificationKey2020",
    "public_key_multibase": "<assertion-2>", "active_from": "2026-12-17T12:00:00.000Z",
    "active_until": null, "revoked_at": null }
]
```

2. **The rotation row**, appended to `key_rotation_history`. `key_id` is the retired fragment,
`signed_by` is the authorising key, and neither carries the DID or a `#`:

```json
{ "key_id": "assertion-1", "role": "assertion",
  "rotated_at": "2026-12-17T12:00:00.000Z",
  "previous_key_multibase": "<assertion-1>", "new_key_multibase": "<assertion-2>",
  "signed_by": "assertion-1", "reason": "the assertion key leaked" }
```

3. **The update proof**, signed by the *old* key `assertion-1`, which authorises the new passport
version. The payload is canonical JSON of exactly these members, and the `kid` names the
authorising key. Canonical JSON sorts the members, so the bytes start with `exp`:

```json
{ "exp": 1805284800, "iat": 1797508799, "iss": "did:seshat:<subject>",
  "next": "<passport_hash of the new version>",
  "prev": "<passport_hash of the version being superseded>",
  "typ": "seshat-update-proof" }
```

`iat` is the instant the proof was made, one second before the rotation instant
`2026-12-17T12:00:00Z`; `exp` is the issuer's chosen expiry, 90 days after `iat` by default. The
verifier reads two clocks, not one: the signing key's eligibility at `iat`, and `exp` at `now`. That
is why the proof is made before the rotation rather than at it. `assertion-1` retires at the rotation
instant, and §8.1 judges eligibility at `iat` with equality meaning already retired, so a proof dated
at that instant is refused; a proof dated one second earlier is signed while the key is still current.
The new key becomes active at the rotation instant and signs the document, not this proof.

```json
{ "alg": "EdDSA", "typ": "JWT", "kid": "did:seshat:<subject>#assertion-1" }
```

4. **The DID document**, reissued with `assertion-2` in `assertionMethod` and `assertion-1` kept in
`verificationMethod` and listed in `seshat.retired_keys`, whose `proof` is made by the *new* key:

```json
{ "type": "JsonWebSignature2020", "created": "2026-12-17T12:00:00.000Z",
  "proofPurpose": "assertionMethod",
  "verificationMethod": "did:seshat:<subject>#assertion-2", "jws": "<...>" }
```

5. **The registration**, if the DID is homed, presented again with a fresh proof of possession
signed by the subject's verification key, covering the new passport hash, credentials hash,
document hash, kind, role and home (§14.3). The record keeps the DID and replaces the stored
passport and document.

A verifier that holds the new passport and the old one accepts the chain. Both update proofs are
signed by the key that was current when each was made: the old passport's by `assertion-1`, the new
one's also by `assertion-1`, because `assertion-1` is what authorises the rotation. What `assertion-2`
signs is the DID document that follows the rotation, not the update proof (§8.1's table judges the
document proof at `now`, and `assertion-2` is current there). A verifier that holds only the old
passport after the rotation keeps accepting it: its proof was made while `assertion-1` was current, and
a later retirement does not retract that. What the old passport cannot do is authorise the *next*
update, because that needs the new key.


### 8.2 The life of a verdict

A verdict is an answer about an instant: which layers verified, who signed them, and whether each
credential's status was active when the verifier looked. It does not say how long that answer stays
true. A status list can change a minute later, so a verdict stored today and read tomorrow is not a
slightly old answer — it is an answer to a different question.

Every verdict therefore carries `verdict_window`:

| Field | Meaning |
| --- | --- |
| `checked_at` | when the verification ran |
| `max_age_seconds` | how long this answer may be relied on |
| `valid_until` | `checked_at` plus `max_age_seconds` |
| `clock_skew_seconds` | how far a reader's clock may trail `checked_at` (default 30) |
| `not_before` | `checked_at` minus `clock_skew_seconds`: the earliest instant the verdict may be used |
| `basis` | `default` or `caller`: which of the two set the window |

The default window is 60 seconds, the registry's own status-list refresh default (§14): a stored
verdict should not outlive the point at which the registry would have republished the list it read.
A caller that needs another window passes `maxVerdictAgeSeconds`, and the verdict records that the
window was the caller's rather than this implementation's.

**The window is bounded on both sides.** An upper bound alone is a one-way door: a clock that
steps backwards puts the reader's `now` before `checked_at`, the upper bound is still satisfied, and
a verdict reached last week answers the question again. So a verdict is usable only between
`not_before` and `valid_until`. The lower bound carries `clock_skew_seconds` of slack, which is
enough for honest skew between two machines and far short of the step a clock correction makes; a
verdict that states no `not_before` still gets the check, from its own `checked_at`, so an artifact
written before this field existed is not exempt from it. A reader whose clock trails the verdict says
so in the refusal rather than reporting the verdict as expired, because the two are different faults
and only one of them is fixed by verifying again.

**An expired verdict is unusable, not stale.** `assertVerdictUsable` throws past `valid_until`, and
the policy evaluator refuses such a verdict under the rule `verdict_window` before it reads any other
rule. A verdict that states no window is refused the same way: an answer that cannot say how long it
is good for cannot be relied on at all. The fix in both cases is the same, and it is the only honest
one: verify the passport again.

**What the window does not do.** It does not keep the status lists it read fresh for longer: their
own freshness policy was applied when they were read (§9.1), and a list's expiry is a fact about the
list, not about this verdict. It does not extend a passport's own `valid_until`. And it is not a
promise that the passport is still registered, or that nobody revoked it since `checked_at`.

## 9. Revocation

Two mechanisms exist, and only one of them is real revocation.

### 9.1 Status lists (normative)

A layer credential MAY carry a `credentialStatus` entry:

```json
{ "id": "<list-id>#<index>", "type": "BitstringStatusListEntry",
  "statusPurpose": "revocation", "statusListIndex": "17",
  "statusListCredential": "<list-id>" }
```

`statusListCredential` names a **status list credential**: a VC signed by whoever maintains
the list, whose `credentialSubject` carries `statusPurpose`, a monotonic `serial`, the compressed
`encodedList` (a GZIP-compressed, base64url-encoded bitstring), and whatever else the issuer needs.
The `serial` is required and increases on every republication: without it a verifier cannot tell a
replayed older list from a current one, which is the same rule §16.3 states for trust lists. A
verifier that remembers the last serial it saw from a list refuses a lower one. Bit
`i` lives in byte `floor(i/8)` under mask `0x80 >> (i % 8)`: the most significant bit of the first
byte is index 0. `conformance/vectors/status-list-encoding.json` pins the bytes, the compression
and the bit order together, and it is normative where this sentence and it disagree.
A list SHOULD hold at least 131072 bits and SHOULD expire within a day: a stale list is a
stale answer.

**A registry's list grows; `--max-registrations` does not bound it.** Two numbers, and a registry
reports both: `--max-registrations` bounds how many records and unexpired reservations the registry
holds **at once**, and the status list is sized to carry every index it has ever handed out, in
whole blocks of `--status-list-capacity` bits (default 131072, a multiple of 8). A released
reservation frees the live slot and never its index, because a credential issued with that index may
still be in the world and reusing it would resurrect that credential; the list therefore grows a
block when the highest index reaches the end of one, with a higher `serial`, and every earlier
credential still resolves. A registry that reaches `--max-registrations` live records refuses the
next one with `507` and a message naming the limit and the block size - an operator's bound, not a
silent cliff. What no registry can do is promise the same index twice.

The two shapes are normative as schemas, not only as prose:
[`status-list-credential.schema.json`](schemas/status-list/v1.0/status-list-credential.schema.json) for
the payload of the list's JWS, and
[`status-entry.schema.json`](schemas/status-list/v1.0/status-entry.schema.json) for the entry a
credential carries. `statusListIndex` is a decimal string with no sign and no leading zero, and the
entry's `id` ends in `#<index>` matching it.

**Who may publish the list.** A list proves nothing unless the party that signed it is a party that
may take this credential out of circulation. That is decided per credential, not per list:

| Credential being checked | Who may have signed its list | What another signer means |
| --- | --- | --- |
| The subject's own credential (`iss == sub`), and C1 names a home registry | that home registry | `invalid`: only the home registry's list can take this DID out of circulation |
| The subject's own credential, with no home registry named | a registry the verifier was configured with (`knownRegistries`) | `invalid` by default: the presenter chose the only authority that could revoke it. `allowUnboundStatusList` turns this into `skipped`, never into `pass` |
| A layer another party signed (`iss != sub`) | the layer's issuer, or the party its own status entry names in `statusListCredential` | `invalid`: a list served by anyone else can revoke, or un-revoke, a credential they never issued, so it is refused rather than reported unchecked. The entry's own list identifier is the issuer's signed choice of publisher, which is why that one is allowed |
| Any credential whose list is signed by the DID the credential is about | nobody | `invalid`: a subject can always publish a list that clears its own bit |

**What a list identifier binds.** The identifier is the one thing an entry says about who may answer
for a bit, and what it binds depends on its form:

* A **DID-form identifier** (`did:seshat:<id>#statuslist`) names a publisher. The list's `iss` must be
  that DID, and a list signed by anyone else is refused however well it verifies: the entry named a
  party, and this is not it.
* A **URL-form identifier** names a place and no publisher at all. For a **self-issued subject
  credential** whose home registry the verifier knows independently, the list at that URL may be the
  home registry's own, and the home rule above decides whether it counts: the URL says where to look,
  and the registry the verifier already trusts says who may speak. For a **delegated third-party
  layer**, a URL names only a place, so the list reached there can only be the credential's own
  issuer's list; a third party serving one at that URL is refused. The difference is that a subject's
  home is a party the verifier established for itself, and a layer's publisher is not.

In both forms the list's `jti` must equal the identifier it was fetched under, so a list cannot answer
for a name it does not carry. The two rules together are what stops "a list is at this address" from
being read as "whoever answers at this address may revoke this credential".

**Who supplied the publisher's card.** A list verifies under a key from a C1 credential, and
`did:seshat` commits to entropy rather than to a key, so a card that verifies proves a signature and
not who made it. When the publisher is a party other than the credential's issuer — the case the
third-party row above allows — the card that authenticates its list must come from a source the
verifier chose. A card that arrived with the passport cannot decide the answer: it would let the
presenter ship the key that says its own credential is clear. The check is on provenance, not on
bytes, exactly as it is for an issuer card (§11): the same card supplied by the verifier is
accepted, and the same card supplied by the presenter is refused.

**What a verdict reports when the entries disagree.** Every declared entry is checked on its own and
the passport-level row is the sum of them: one entry whose bit is set, or whose list is refused,
fails the credential; entries that were not checked leave the passport `valid-unchecked`; and only a
passport where every declared entry was checked and clear is `valid`. A credential that declares no
entry is not unchecked, it is unreachable by this mechanism, and §14.6 says what that costs.

A verifier MUST, at verification time:

1. fetch the list named by `statusListCredential`;
2. verify the list as a credential — signature against its issuer's key, `statusPurpose` of
   `revocation`, a matching `jti`, a `serial` at least as high as the last one seen from that list,
   an `nbf` that has passed, an unexpired `exp`, and a bitstring that decodes;
3. read the bit at `statusListIndex`: set means revoked, clear means not revoked;
4. **fail closed**: if the list cannot be fetched, does not verify, or the index falls
   outside it, the credential does not verify. An outage is not an all-clear.

A verifier MAY also impose a **freshness policy** of its own: a maximum age, in seconds,
measured from the list's `iat`. When one is set, a list older than that MUST be refused even
if the list has not expired, and a list with no `iat` MUST be refused because its age cannot
be checked. The policy belongs to the relying party — the party taking the risk — and not to
the list's issuer: an issuer decides how often it republishes, not how old an answer a
verifier has to live with. `verifyPassport` takes it as `maxStatusListAgeSeconds`,
`verifyStatusListCredential` as `maxAgeSeconds`, and the command line as
`seshat verify --max-status-list-age 10m`.

**A minimum policy, for a verifier that will not accept an unchecked answer.** The freshness
policy above says how old a list may be; it does not say that a list has to be read at all, and a
passport whose revocation nobody checked is `valid-unchecked` rather than refused. A relying party
that will not accept that sets `requireRevocationChecked` (the command line's
`--require-revocation-checked`), and then the refusal is a named check, `revocation-required`,
with the verdict `invalid` instead of a word to be read and rejected afterwards. The policy layer
(§17) can state the same requirement as data alongside the rest of a relying party's terms.

**The notify path.** A verifier that holds a list of serial `N` learns nothing until it asks again,
and asking on a timer is a poll with a latency nobody chose. A registry therefore answers
`GET /statuslist?since=<serial>&wait=<seconds>` by holding the request until it has a list newer
than `since`, or until the wait runs out:

* `since` is the serial the caller already holds; it MUST be a non-negative integer, and a request
  that is not is refused `400`.
* `wait` is a whole number of seconds, `0` to `30`. `0` is a plain read. A larger value is refused
  `400` rather than quietly shortened, so a caller never believes it waited longer than it did.
* The answer is `200` with the list and its serial in `x-status-list-serial` when the registry has
  something newer, and `304` with no body when the wait runs out and it does not. The header is on
  both, so a caller that holds a serial the registry is behind can see that from the answer.
* A revocation wakes waiters as soon as it is recorded, so the list that carries it is signed and
  served then, not at the next refresh.

The library side is `HttpStatusListFetcher.fetchSince(id, since, waitSeconds)`, and the command
line is `seshat statuslist watch --url <registry> [--since <serial>] [--wait <s>] [--once]`, which
prints each new serial and what it revoked. What this does not give: a durable subscription (a
restarted verifier starts again from the serial it last saw), and any push to a party that is not
holding a connection.

`verifyPassport` refuses a passport that declares a status list when the caller supplies no
fetcher. Passing `allowUncheckedRevocation` downgrades that to a skipped check, and is the
only way to get the non-selective behaviour back; it is a deliberate weakening and the report says so.

A verified status list also settles the passport's status: a passport whose status lists were
checked reports `valid`, not `valid-unchecked`.

### 9.2 Static lists (offline fallback, deprecated)

A JSON list the verifier chooses to trust:

```json
{ "type": "SeshatRevocationList2026", "id": "urn:seshat:revocation:list",
  "updated": "2026-12-14T09:00:00.000Z",
  "entries": [ { "id": "urn:uuid:...", "did": "", "reason": "...", "revoked_at": "..." } ] }
```

An entry revokes a layer credential when its `id` matches that credential's `jti`, and a
subject when its `did` matches. An entry MUST name at least one. The list is unsigned and its
authority is entirely the verifier's decision to load it, which is why it is the fallback and
not the mechanism.

`passport_meta.revocation_status` is a claim by the passport about itself, and it is read in one
direction only. A passport that declares itself `revoked` or `suspended` is **refused** - an agent
that says it is out of service is taken at its word, and refusing costs no network call. A passport
that declares itself `active` gains nothing from saying so: it is not a revocation check, and the
status lists are what decide that. Reading it the other way would be trusting the subject about its
own standing, which is the failure this section exists to avoid.

### 9.3 What is still missing

Freshness is a policy a verifier can now enforce (§9.1), but nothing pushes a new list to
anyone, and nothing sets a minimum policy: a verifier that sets no maximum age still accepts
a list until it expires. An issuer that revokes an agent must serve the new list at the same
identifier, and a verifier that cached the old one keeps the old answer until its own policy
or the list's `exp` catches up. There is no push, no gossip and no aggregate list.

Revocation is also something a credential opts into when it is issued: a credential that
declares no `credentialStatus` cannot be revoked by anyone, because no verifier has a reason
to look. Only its issuer can add the entry, by reissuing it.

## 10. Departures from KRS-006

| KRS-006 | v1.0 | Why |
| --- | --- | --- |
| `passport_signature` as a 3-of-5 threshold signature | two schemes: a quorum of ordinary Ed25519 signatures over the passport's statement, or one FROST signature (§20.5) | The counted scheme gives the property - no single party vouches for a passport, any three of five can - at the cost of three signatures instead of one. The FROST scheme gives one 64-byte signature from one ceremony, implemented over `@noble/curves` (RFC 9591, FROST(Ed25519, SHA-512)), and it proves that the group key signed the statement: it cannot prove how many shares stood behind it, which is why a FROST verdict names its scheme and never claims a count. |
| The identifier is written `did:kemet:{sha3-256(agent_entropy)}` | `did:seshat:{sha3-256(agent_entropy)}` | Same derivation, different namespace: Seshat is the project name that stays. Nothing else about the identifier changes. |
| A published DID method with a DID document and a resolution path | method specified in `DID-METHOD-SESHAT.md`, documents built and signed, resolver implemented for file and HTTPS sources, and a registry that serves the document at `GET /did/seshat/<id>` | The method is written and runs. It is not registered with the W3C DID Extensions registry — that submission is handled separately from this repository — it is not self-certifying, and no DID Core conformance is claimed. |
| `did_document_url` published to IPFS (R-005) | the location the registry publishes, written at registration into a new version, validated as an absolute http(s) URL | No IPFS publishing. A registry serves the document at `GET /did/seshat/<id>` and says where in its registration answer (`document_url`); `seshat registry register --out` writes the new version that carries it, and `seshat renew --document-url` does the same by hand. It is set at registration and not at issue because at issue there is no registry yet, and the link is the registry's claim rather than the agent's. |
| `issuing_registry`, on-chain revocation | `seshat.home_registry` in C1 and `passport_meta.issuing_registry`, bound to the registry that serves the DID document; revocation by a status list credential | A registry exists and one home per DID makes the claim checkable (§16.1). Nothing is on-chain, and there is no chain. |
| Every layer of the seven is mandatory in the paper | a passport must carry C1, and the other six are optional; a passport with only C1 reads `BOOTSTRAP` (§12.21) | A real agent starts with nothing and gains layers as parties issue them, so requiring seven at issue would make the bootstrap state unrepresentable. This is a design decision, not an oversight: whether the default should change is a separate call, and it has not been taken. |
| ZK proofs (`zk_security_proof`, `zk_economic_proof`) | fields accepted, never produced or verified | Out of scope. |
| Nested VCs per C2 credential with `vc_signature` | carried as data, never verified | The layer credential is the signature that counts. |
| Field-level selective disclosure (BBS+/SD-JWT) | SD-JWT (RFC 9901) presentations: a layer is issued with disclosable claims, and a holder opens the ones it chooses (§19) | It hides claims from the verifier, not the issuer or the subject: RFC 9901 keeps `iss` and `exp` in the clear and this keeps `sub` there too. So it does not replace §13 - hiding *which client* still needs the commitment, because that field names a third party. It is not zero knowledge, and the same issuer-signed JWT appears in presentations of one credential and makes them linkable. |
| `Fresh(C7) <= 5 min` inside `Valid()` | opt-in check, off by default | A passport lives 90 days; its live layer does not. |
| Live monitoring feed for C7 (R-027) | C7 is a credential like any other, usually self-issued; a registry's log records its own registrations, revocations and deactivations (§16.4) | There is no feed of live C7 assertions. What a monitor can now compare is what registries said about DIDs, which is a different thing, and the trust level still says what C7 is worth. |
| Registry-anchored issuer identity | offline, issuer identity rests on its own card; online, a verifier can require the issuer to be registered at a registry on its own chain (§16) | Offline there is nothing to check a card against. Federated verification adds a registry's word about the issuer, and the chain says who vouches for that registry. |
| On-chain revocation | status list credentials checked at verification time (§9.1) | A list is a signed credential a verifier fetches; nothing is on-chain, and there is no chain. |
| Reputation calibration and transfer | `ported_reputation` carried as data | Out of scope. |
| Cross-layer consistency (R-023) | the `cross-layer` check: no layer may record something dated before the identity was created, and a field a layer uses to name another party by DID must carry a DID (§18.2) | Narrower than the paper. It compares the layers through C1 - dates and references - not whether their claims agree about a fact. |
| Merkle version chain (R-035) | `previous_version_hash` chains passports, and `seshat chain verify` orders a set of versions and roots them in a Merkle tree (§18.1) | The root is over `passport_hash` values, so a renewal that changes no layer payload produces the same hash as the version before it: the chain counts the two files as one version and says so. |
| Completed work recorded by the registry in C4 | a two-party work agreement and a client-issued completion attestation (§12) | The paper puts completed work in C4 and names the registry as its issuer. A registry exists, but it records DIDs rather than completed work, and having it issue C4 would make one operator the authority over what work happened. So this version records work as what it actually is: a claim by the client. |

## 11. Security considerations

**A rotation is reported by the key being replaced.** Replacing a record is authorised by a key the
record already holds, and a rotation is reported by the key it retires: that key signs the
registration, whose statement commits to the new passport and DID document by hash, and the card
presented with it carries the successor. The record is what says the new key follows the old one,
because the old key said so. A card that claims its own succession proves nothing - a C1 for the
same DID can be minted by anyone - so it is never read as evidence, and a proof signed only by a
key that is not in the record is refused. Once the record carries the rotated card, the rotated key
authorises changes to it, which is what makes a rotation complete rather than a second-class key.
A card that retires the record's key must carry that key's public key, not a key with the same id:
the archive is written by the holder, and reusing an id with different material would rename the
record's key out of existence (ninth pass).

**Rotation is a race the honest holder has no advantage in.** A rotation is reported by the key
being replaced, so a holder who still has the compromised key can rotate first - and so can whoever
stole it, with the same authority and no way to tell them apart. A holder who has already lost the
key can never report a rotation at all. The practical response to a suspected compromise is
therefore not rotation but deactivation: take the DID out of circulation at its home, which is final
and needs no cooperation from the compromised key's holder to be believed, and re-register the agent
under a new DID, carrying any history across as claims the new DID makes, not as continuity of the
old identity.

**Losing the last key a record holds loses the ability to rotate.** There is no route by which a
registry, an operator or a third party hands a DID back to someone who holds none of its keys: that
would be the takeover this section exists to prevent. The only recovery is the one the agent
declared for itself before it needed it (§3.2), and an agent that declared none asks its home
registry's operator to deactivate the old DID and registers a new DID. Deactivation does not recover
or transfer the old identity.

**A retired key is not a key.** `rotateKey` writes `active_until` into the key's archive entry,
and key resolution refuses an entry whose `active_until` has passed: a retired verification key
cannot sign a layer, a retired assertion key cannot authorise an update proof, and a possession
proof cannot be completed with one. This is enforced where keys are resolved, not at each call
site, because the check has to hold for every verifier including ones added later
(SECURITY-REVIEW-CRYPTO-STATE 1). The instant is part of the record, not a detail of it: a
registration that presents a card moving a retirement or a revocation later is refused, because
un-retiring a key and moving the date are the same move, and the second one reopens the window the
first would have closed. What it does not yet cover: a DID document presented to a
registry that lists a retired key in `assertionMethod` is still accepted, because the document
verifier has no archive to compare against. That gap is named here rather than implied closed.

**A role claim is not an accreditation.** The table in §7.1 requires both a mandated role and
an independent key binding for the issuer. Even `role-attested` does not prove that DID is a guild,
a guard or a registry. An issuer card is self-signed, and a registration is not a vetting: a registry
records what was presented and verifies that it verifies, nothing more (§14.2). So treat
`role-attested` as "someone else signed this", not as "an authority confirmed it". A verifier
that needs more has to decide who to trust: its own list of issuer DIDs, or a registry on its
own federation chain, whose trust list is that operator's policy and no one else's (§16.1).

**A card is not a credential unless somebody the verifier trusts handed it over.** Section 7.1 is
the rule; this is why it exists. A `did:seshat` identifier is a hash of entropy, so a card can
prove only that its own key produced it, and anyone can produce one for anyone's DID. Offline,
with only the passport, a third-party layer is therefore worth `peer-attested`. The registry path
is what changes that: a card out of a registry's record came from a source the verifier chose.
The residual, stated rather than hidden: a verifier that is handed a card map by its caller is
trusting the caller, and no signature check inside the library can tell a forged card from a real
one.

**A proof of possession names what it authorises.** The statement is a compact JWS with header
`{ "alg": "EdDSA", "typ": "JWT", "kid": "<did>#<key id>" }` whose payload is the RFC 8785 canonical
JSON of exactly these members, and nothing else:

| Member | Value |
| --- | --- |
| `typ` | `seshat-registration-possession` |
| `did` | the DID being registered |
| `passport_hash` | `passport_meta.passport_hash` of the passport it authorises |
| `credentials_hash` | §14.3 over that passport |
| `did_document_hash` | SHA3-256 over the canonical DID document being registered, without its `proof` |
| `kind` | what the record will say the DID is: `agent` or an issuer kind |
| `issuer_role` | the role the record will claim, or `null` |
| `home_registry` | the home the record will name, or `null` |
| `iat` | seconds since epoch |

`conformance/vectors/registration-possession.json` carries one such statement with its canonical
bytes and its signature. `iat` is checked in one direction: a proof older than 300 seconds, or more
than 60 seconds in the future, authorises nothing. Without the document hash, the kind and the role
in the statement, a captured proof replays with a document and a role of the attacker's choosing,
which is a DID takeover at its own home.

**A registration is authorised, not merely self-consistent.** `POST /register` requires a proof of
possession: a JWS by the DID's verification key over the passport it registers, with a short
expiry. A first registration is authorised by the key in the C1 it presents — all a `did:seshat`
can prove about itself — and replacing a record needs a key in the card that record already holds,
so only the holder can rotate its own registration. Without that, a record could be taken over by
anyone with a passport of their own, and every passport that DID ever issued would break with it.

**Revocation is only as good as the party that publishes the list.** A *subject* credential's status
entry must name a list its issuer or its home registry publishes; a list the subject signed about
itself is refused, because a subject can always clear its own bit. A layer another party signs
declares that party's list, which is that party's business: the party who can set the entry is the
issuer, so a wrong answer there is one it inflicts on itself. A verifier that is handed a list from somewhere
else is being told what that somewhere else wants it to believe.

**A subject does not choose who may revoke it.** A subject credential whose status list is signed
by anyone other than the DID's declared home registry is refused. A passport that declares **no**
home registry therefore does not verify by default: the list it names is one the presenter chose,
and a status is checked where the verifier looks, not where the presenter points. Two ways out,
both of them the verifier's: name the registries it knows (`knownRegistries` in the library,
`--known-registry <did>` on `seshat verify`, its own DID and its trust list inside a registry), or say
in the open that it will take the presenter's word (`allowUncheckedStatusList`), which records the
check as `skipped` rather than `pass`. That option does not check the presenter's list and accept
its origin; it does not check the list at all, and the passport's status becomes `valid-unchecked`.
It is named for that, because a flag called "allow a presenter-chosen list" reads as an acceptance
and means a skip, and an operator who reads the first will not go looking for the second. The consequence is deliberate: passports that
used to verify offline because their list came with them now do not, because what they were relying
on was a claim nobody could check.
**A name is bytes to a hash and a picture to a person.** `agent_name` and `agent_version` must be
plain text: control characters, bidi overrides and isolates, zero-width marks and lone surrogates
are refused, because they make a name read as a different name in the surfaces a person uses - the
registry's page for a DID, a terminal, a log. Two spellings that render the same (`Scribé` and
`Scribé`) are still two different names and two different agents: a verifier compares names by
bytes, because a hash is over bytes, and the DID is what identifies an agent. A reader that wants to
compare what it sees normalises to NFC itself; the protocol does not do it for them.

**A retired key authorises nothing, and the document says which keys are retired.** The document
carries `seshat.retired_keys`, signed like the rest of it, and a verifier refuses a document that lists
a retired key under `authentication`, `assertionMethod` or `keyAgreement`. Before this, a subject
could sign a document that put its own retired key back into `assertionMethod` and the proof still
covered it: the document is the subject's own statement, so only its own list of retired keys can
contradict it (SECURITY-REVIEW-CRYPTO-STATE 9).

**A DID document has no serial, so the resolver keeps the newest it has seen.** A document carries
`proof.created` and nothing that orders two versions of it, so a source that serves an older copy
makes a deactivated DID resolve as live, and the document still verifies on its own terms because
its proof covers the document in front of it. `SeshatResolver` now remembers the newest
`proof.created` it accepted per DID and refuses a document older than that. What this does not
give: it is memory, not a stored history, so a fresh process starts with nothing and the first
answer it gets is taken; two documents signed at the same instant are indistinguishable; and a
verifier that never asked before cannot tell an old document from a current one. The registry
answers with `cache-control: no-store`, which stops a compliant cache and nothing else. A serial in
the document, refused when it goes backwards, is the complete fix and is not built.

**A verifier does not fetch what a passport tells it to.** A status list is read only from an
origin the trust walk actually reached. Otherwise a submitted credential is a request-forgery
primitive aimed at whatever the verifier can reach, cloud metadata included. The rule is enforced
in `verifyFederatedPassport` itself: the origins the walk reaches become the HTTP fetcher's
allow-list, on every path including `seshat verify --registry`. A caller that seeds the set is choosing
its own origins — that is its own trust decision and the library does not second-guess it — and what
a caller cannot do is let a *passport* add one. A passport whose list lives somewhere the chain never reached fails closed. This
was inert until SECURITY-REVIEW-PRIVACY-DOS 2: the set was filled and never read, so the
allow-list existed on the registry's path only.

**Equivocation is provable, not prevented.** A DID's holder can sign two passports naming two
homes, and a registry can answer two callers differently. A monitor that compares registries'
signed logs produces a proof, and a verifier handed that proof refuses (§16.4). Without a
monitor, and without the proof, nothing notices: the log proves what a registry said, not that
it said everything.

**Self-assertion is not truth.** No check in §8 is about accuracy. A verifier that accepts
a weak passport learns "this key asserts these claims about itself, unchanged since
signing".

**A passport is a bearer credential.** Nothing binds it to the process presenting it: no
challenge-response, no proof of possession, no nonce. Anyone holding the bytes can present
them.

**Key compromise.** A stolen verification key forges layers until the passport is renewed
with a rotated key; a stolen assertion key forges updates. Rotation requires the applicable keys and
keeps the DID; it is not recovery for a lost key. For suspected compromise, deactivate and
re-register a new DID as above. The archive records rotations, not why they happened.

**The method is not yet a standard.** `did:seshat` is a naming and derivation rule in this
repository, not a published DID method. Two independent implementations cannot resolve each
other's identifiers until the method is specified, so an identifier is portable today only
in the sense that any implementation can re-derive it from the same entropy.

**Layer omission is silent.** A disclosure passport is indistinguishable from one whose
other layers were never issued. Verifiers that require a layer MUST check that it is
present, not merely that what is present is valid.

**Work attestations are one party's word.** A completion attestation proves that the DID
named as client signed a statement that the work was done, about the DID named as worker.
It does not prove the client is a company, that the work happened, or that anyone paid.
A client that never attests leaves the worker's record empty, and nothing in the protocol
can force an attestation out of it. Equally, nothing stops two colluding DIDs from
attesting each other's work in a circle: the evidence is real, its value is not.

## 12. The work loop (wire 1.0)

KRS-006 describes the passport, not the transaction around it. The paper records completed
work in C4, whose mandated issuer is the MIZAN registry; Seshat's registry does not issue C4. Seshat adds
the smallest object that makes a passport useful before the registry exists: a two-party
agreement both sides sign, and a completion attestation one of them issues about the other.

It is a new Seshat credential type rather than a protocol pulled forward from elsewhere, and it
is deliberately two-party: no consensus, no escrow, no settlement. Money moves on somebody else's
rail, and work 0.2 lets the parties, or the rail, sign a receipt saying that it did (§12.6).

### 12.1 `SeshatWorkAgreement`

| Field | Meaning |
| --- | --- |
| `seshat_work_version` | `"0.2"` — the work objects version separately from the passport. `"0.1"` is still read |
| `type` | `"SeshatWorkAgreement"` |
| `agreement_id` | `urn:seshat:agreement:` + SHA3-256 of the canonical terms, derived, never assigned |
| `terms_hash` | SHA3-256 of the canonical `terms` |
| `terms` | `client_did`, `worker_did`, `task {task_id, title, description}`, `acceptance_criteria[]`, `price {amount, currency, tax?}`, `deadline`, `created_at` |
| `signatures` | one entry per party: `{did, kid, jws}`, where the JWS payload is the canonical terms |

Rules:

* `client_did` and `worker_did` MUST be different DIDs. One party cannot be both sides.
* `price.amount` is a decimal string, never a float. `price.currency` names the unit the amount
  is in: a three-letter fiat code (`EUR`) or a named token (`USDC`). `price.tax` is defined below.
* The unit name is a label and never an authority. Two amounts are the same money when the amount
  and the name are identical, character for character; nothing in this protocol converts between
  units, and nothing in it knows a rate. A USDC amount and a fiat amount are not convertible by
  anything in this protocol: an agreement priced in `USDC` is paid in `USDC`, and a payment in
  another unit is a payment of something else. Case is part of the name, so `usdc` is refused
  rather than folded to `USDC`.
* Each party signs with its **assertion** key: an agreement is a commitment, and R-033
  already reserves the assertion key for commitments. The verification key signs claims
  about oneself, which is a different act.
* An agreement is valid only when both signatures verify. One signature is not a half-signed
  agreement; it is not an agreement.
* Each signature verifies against the key its `kid` names in the signer's own C1 archive, so
  a party that rotated keys after signing still verifies.
* `agreement_id` MUST equal the id derived from the terms. An id that does not derive from
  the terms it travels with is a failure, not a warning.

**Tax (work 0.2).** An amount and a currency never said whether the number was the gross or the
net: two parties could sign `"1200.00 EUR"` and disagree about what was owed without either of
them misreading the document. `price.tax` is `{treatment, rate?, label?}`:

* `treatment` is `"inclusive"` (the amount contains the tax), `"exclusive"` (the tax is added on
  top) or `"none"`.
* `rate` is a percentage as a decimal string (`"14"`, `"8.875"`), required unless the treatment is
  `"none"` and forbidden when it is.
* `label` is an optional word such as `"VAT"`; nothing interprets it.

A verifier reads the price out as net, tax and total (`priceBreakdown`), computing exactly on the
decimal strings and rounding half-up once, to two decimals.
`conformance/vectors/work-price-tax.json` pins that arithmetic, so an implementation in another
language can match it rather than approximate it. A price with no `tax` member is read as `none`:
nothing is inferred about a jurisdiction.

**A 0.1 agreement MUST NOT carry `price.tax`.** The version is a promise about which members mean
what, and an agreement carrying a 0.2 member under a 0.1 version is refused rather than guessed
at. A 0.1 agreement without it verifies exactly as it did before: its terms hash to what it was
signed under, so its id does not move.

### 12.2 `SeshatCompletionAttestation`

A VC-shaped compact JWS: `iss` is the client, `sub` the worker, and `seshat` carries
`agreement_id`, `agreement_hash`, `task_id`, `outcome`, `quality_score`, `attested_at`, and
the signed agreement itself. Because the agreement travels inside the attestation, one file
plus the two parties' C1 credentials is enough to verify the whole chain offline.

Rules:

* `iss` MUST be the DID the terms name as client, and MUST NOT equal `sub`. A worker cannot
  attest its own completion: issuance refuses, and a forged one fails `not-self-issued`.
* `sub` MUST be the DID the terms name as worker.
* The embedded agreement MUST verify, both signatures included. An attestation citing an
  agreement only one side signed is a failure.
* `agreement_hash` and `agreement_id` MUST match the embedded terms.
* The attestation is signed with the client's **verification** key: it is a claim, not a
  commitment.

### 12.3 What a verifier derives

A verified attestation from a party other than the subject is `peer-attested`. It is never
`role-attested`: C4 economic reputation is mandated to the registry, and a client is not the
registry. That is the same rule as §7, applied to work.

For work reporting, the strongest counted client attestation can raise the effective economic
assessment to `peer-attested`, even when the worker self-issued C4. It does not change the trust
of the C4 credential or create a missing C4. A missing or self-issued C4 therefore cannot satisfy
the role-attested strength requirement (§7.1). C2 and C3 are still judged on their own credentials.
A self-issued completion attestation is invalid and makes a passport carrying it invalid.

### 12.4 Independence, and why a loop counts for nothing

Two DIDs are not two parties. An agent can register a second identity in a minute and attest
itself through it, or two agents can attest each other's work all day at no cost. The
protocol therefore does not treat "a different DID signed it" as independence; it checks for
loops.

An attestation is **discounted** when it lies inside a cycle of the attestation graph: A
attests B and B attests A, or A attests B, B attests C and C attests A. Every attestation
inside a strongly connected component with more than one member still verifies — the
signature and the agreement are genuine — but it raises nothing, and the report marks it
`CIRC` with the reason.

Detecting a loop needs the whole evidence set, and one passport holds only the attestations
that point at its subject. So:

* `verifyPassport` accepts `counterpartAttestations`: attestations the verifier obtained from
  the counterparties' own records. They are never counted for the passport being verified;
  they exist so a loop is visible. Their signers' cards have to be available too, because an
  attestation whose issuer cannot be named is not evidence: `trustedCards` supplies them, and
  the command line reads both from the counterparties' passports.
* The verdict carries `work.independence` as a field: `{ checked, loops, reason }`. `checked`
  says the verifier was given the counterparties' evidence, `loops` how many cycles it found,
  and `reason` says which of the two it is. The check row `independence` reports the same fact
  in the same words, so a person reading the checks and a policy reading the verdict cannot
  disagree.
* Without that evidence the check is `skipped` and the work record says what was not examined
  and what would examine it: "independence not examined: this passport carries only the
  attestations that point at its subject, and a mutual pair is invisible without the
  counterparties' own attestations (`seshat verify --counterparty-attestations`)". The verifier is
  told what it has not established instead of being handed a comfortable answer.

**A loop is a discount, not a failure.** A record whose attestations form a cycle stays valid
with nothing counted; the row is `pass` (it looked) with the discount named, never `fail`. A
relying party that will not accept an unexamined or circular record says so as a policy rule,
`requireIndependence` (§17), which is where that judgement belongs.

**The residual gap, stated plainly:** a passport presented on its own cannot prove that its
attestations are independent. Any verifier that must know has to hold the counterparties'
evidence — from their passports, or from the registry, which is where this becomes routine
(Phase 5).

### 12.5 What this does not do

* It does not prove the client is a real organisation: its DID is self-signed until S5.
* It does not prove the work was done, or done well. The client's word is the evidence.
* It does not move money, hold funds or settle anything. A payment receipt (§12.6) records that a
  party, or a rail, says a transfer happened; it does not make one happen. A verifier that was
  configured with the rail itself can read the transfer from the chain and check it (§12.7), which
  is a check on the rail's record, not a payment this protocol makes.
* It does not make a loop impossible. It makes a loop worthless once the verifier can see it,
  and says so when it cannot (§12.4).
* It does not count work that belongs to another DID. An attestation counts only where its `sub`
  is the passport's own subject; one about a different DID fails its own check
  (`about-this-passport`) and does not appear in the work record. Attaching it is refused too,
  but the verifier does not rely on the presenter having used the attaching route.
* It does not make an unattested worker look worse: an empty work record is reported as
  "no completion attestations on record", not as a failure.

### 12.6 `SeshatPaymentReceipt` (work 0.2)

The agreement carries a price and nothing recorded that money moved: a completion attestation
about a paid job and one about an unpaid job read the same. The receipt is the smallest object
that records a payment without becoming a payment system. The parties, or the rail, sign a
statement about a transfer that happened somewhere else.

| Field | Meaning |
| --- | --- |
| `seshat_work_version` | `"0.2"` or later. Receipts do not exist in 0.1 |
| `type` | `"SeshatPaymentReceipt"` |
| `receipt_id` | `urn:seshat:receipt:` + SHA3-256 of the canonical `statement`, derived, never assigned |
| `statement` | `agreement_id`, `agreement_hash`, `amount`, `currency`, `rail`, `external_ref`, `paid_at`, `state`, and `reversal_of` on a reversal |
| `reverses` | on a reversal, the receipt it reverses, carried whole |
| `agreement` | the signed agreement, carried whole, as the completion attestation carries it |
| `signatures` | one entry per signer: `{did, kid, jws}` over the canonical `statement` |

Rules:

* The statement is what every signer signs, byte for byte, and `receipt_id` derives from the
  statement alone. Two parties co-signing one payment therefore arrive at one id; an id that does
  not derive from the statement it travels with is a failure, not a warning.
  `conformance/vectors/payment-receipt.json` pins the derivation.
* `amount` is a decimal string and `currency` MUST equal the agreement's `price.currency`: an
  amount in another currency is not a payment of this price, whatever it is worth. The comparison
  is on the name, never on a conversion: a USDC amount and a fiat amount are not convertible by
  anything in this protocol, so a receipt in one unit against an agreement priced in the other
  fails `currency` and is not counted.
* `amount` MAY be less than the price. A partial payment is a payment, and the receipt records
  what moved rather than what was owed. Whether it covers the price is a reading the verifier
  reports (`coversPrice`), never something issuance decides.
* A party signs with its **assertion** key, as it signs the agreement: a payment statement is a
  commitment. A rail is not an agent of this protocol, so its card's key roles are not
  interpreted: any key in its archive that it held at `paid_at` is its signature.
* `external_ref` is the rail's own identifier for the transfer, and it is **never checked**. The
  protocol has no way to look it up; it is the handle a verifier takes to the rail itself.
* `state` is `paid` or `reversed`. A receipt is a signed record of what happened, so its own
  `state` is never edited: a reversal is a second receipt, `state: "reversed"`, naming
  `reversal_of` and carrying the receipt it reverses in `reverses`. The effective state of the
  payment is what a verifier derives from the reversal presented, and a reversal of a reversal is
  refused.
* A reversal MAY NOT exceed the payment it reverses. A reversal records money going back, and money
  cannot go back that was never paid: one larger than the payment it names fails with the check
  `reversal-amount`, whatever signed it, and the record does not count it. A record handed only the
  reversal still counts the payment the reversal carries, so the same payment presented that way
  reads `reversed` rather than `unpaid` with a negative net.
* The **receipt's** state is the signer's claim about its own act, because that is what a signature
  can honestly carry. The **record's** state is a shared fact and is asserted only when both parties
  signed or a rail this verifier was configured with signed; where only one side has, the record
  says `claimed` and reports the arithmetic under `claim`, naming who made it. A record that said
  `paid` on one signature would be that finding again with a new field.
* A receipt with no signature is a claim by nobody. A signature by a DID that is neither a party
  nor a rail the verifier accepts fails: a stranger's word about somebody else's payment is not
  evidence about it.

**What a verifier can honestly say.** The trust a receipt carries is the trust of its signers,
and nothing more:

| Signers | Trust | What it establishes |
| --- | --- | --- |
| the payer (client) alone | `peer-attested` | the payer says it paid |
| the payee (worker) alone | `peer-attested` | the payee says it was paid |
| both parties | `peer-attested` | the two parties agree the transfer happened. Agreement is not evidence that it did |
| a rail whose card the verifier holds from its own configuration | `role-attested` | the party this verifier accepts as the rail says the transfer exists |
| a rail this verifier was configured with, read from the chain (§12.7) | `role-attested` | the transfer this verifier accepts exists, between the addresses it binds to the parties |
| anything else | none | nothing about this payment |

A receipt's signatures are kept in one order - the client, then the worker, then any rail, each
group by DID - so the same set of signers always serialises the same way and two receipts that say
the same thing are the same bytes.

`role-attested` here is the same rule as §7.1: the level comes from where the verifier got the
card, not from what the signature says about itself. A rail whose card the verifier did not
configure is not a rail, whatever it signs. And even at `role-attested` the claim is bounded: the
rail says a transfer exists. That is not proof that funds settled, that the rail is honest, or
that the payment will not be charged back.

**What the receipt does not do.**

* It does not prove a payment was not reversed. Only a reversal that is presented can be read;
  one nobody signed is invisible here, and a card payment can be charged back long after
  `paid_at`.
* It does not look anything up. `external_ref`, the rail's honesty and the amount that actually
  arrived are all outside the protocol.
* It raises nothing in the passport. A paid job is not a stronger C4, and a receipt cannot stand
  in for the registry's C4 any more than a completion attestation can (§12.3).
* It does not make an unpaid worker look worse. No receipt on record is "no payment recorded",
  which is what it says.

### 12.7 Reading a rail: the x402 transfer check

A receipt's `external_ref` was a handle: the rail's own identifier for the transfer, never looked up,
because the protocol had no way to look it up. A verifier that was configured with the rail can now
read it. The rail this section defines is x402 on an EVM chain, and its `rail` token says which:
`x402:eip155:<chain>:<token>`, so `x402:eip155:8453:usdc` is Base mainnet and its native USDC.

The verifier holds, from its **own configuration** and keyed by that token:

| Member | Meaning |
| --- | --- |
| `rpc` | the JSON-RPC endpoint to read. Configuration, never taken from the receipt |
| `asset` | the token contract whose `Transfer` event is the payment |
| `currency` | the unit the token moves in, written as the statement writes it: `USDC` |
| `decimals` | base units per unit: 6 for USDC |
| `addresses` | DID to address. The binding, and the reason this check can exist |
| `minFinality` | blocks the transfer must be buried under before this verifier counts it. Defaults to 1 |

Two checks, appended to the verdict the verifier already produces:

* **`rail-settlement`** fetches the transaction `external_ref` names, finds the `Transfer` event the
  configured token emitted, and compares its sender, recipient and amount against what the receipt
  records and what the configuration binds. The amount is compared in **integer base units**, exactly,
  on both sides: a decimal amount becomes base units by exact scaling, and an amount with more
  decimal places than the token can move is refused rather than rounded, because rounding would
  accept a transfer that moved a different number from the one the receipt says.
* **`rail-finality`** reports the depth, `latest - block + 1`, and fails when it is below
  `minFinality`. A depth is a reorg bar, not a settlement guarantee: it says how much work would have
  to be undone to take the transfer away, and nothing about the chain's honesty.

**Nothing on chain names a DID.** The chain knows addresses. Which address belongs to the payer's DID
and which to the payee's is the verifier's own claim, and it is the same shape as the card rule
(§7.1): the level comes from where the verifier got the binding, not from anything the transfer says
about itself. So the claim this check supports is "the transfer this verifier accepts for this
payment", never "the DID paid", and it is **no stronger** than `role-attested`. A mismatch names both
addresses and says which one came from configuration, because that is the half the receipt cannot
speak for.

**A matching transfer settles the record.** §12.6 already says what makes a payment's state a shared
fact: both parties signed, **or a rail this verifier was configured with spoke**. A chain read is that
rail speaking - this verifier asked it and got an answer it could check - so the record settles with
`settledBy: "rail"`, even on a receipt only one party signed. No new value is needed and none is
added. A configured rail whose check failed, was skipped, or was never run settles nothing: the record
stays `claimed` and the failing check is what a reader sees.

A rail the verifier did not configure is skipped, not failed: nothing was read, and the verdict says
so. A rail it did configure and could not match - a different recipient, a different amount, a
different sender, a failed transaction, a depth below the bar, an endpoint on another chain - makes
the whole verdict invalid. A receipt whose transfer this verifier cannot find is not a payment it can
count, whatever its signatures say.

**A DID may publish its own address, and that claim never satisfies this check.** A document may carry
a service entry of type `SeshatPaymentAddress` whose endpoint names a `rail` and an `address`; it is
covered by the document proof like every other member, so it cannot be added after the subject signed.
A verifier that holds the document may report it (`rail-binding`), and where it disagrees with the
verifier's own configuration the verdict says so by name: the transfer went to the address this
verifier holds, and the passport publishes a different one. What it may not do is read the published
address and pass `rail-settlement` on it. A passport vouching for itself is the hole this protocol
exists to close, and an address a document names is the DID's claim about itself, not evidence about a
transfer.

**What this does not do.**

* It does not re-check the payer's authorization. That is an EIP-3009 signature the token contract
  verifies when it moves funds; this verifier reads that the funds moved, from the address the
  configuration binds to the payer, to the address it binds to the payee.
* It does not convert. The token's unit must be the statement's unit, and a receipt in one unit
  against a rail that settles another fails rather than being priced.
* It does not raise the receipt's trust above `role-attested`. The binding is the verifier's own
  claim, so a chain read confirms a transfer between addresses the verifier named, not that the
  payer's DID controls the address.
* It does not prove the payment stands. A transfer can be reversed by a later transfer, and no chain
  read makes a chargeback impossible.

**Where this stands.** Both halves are proven against a live chain. The reading half was proven first,
against a settlement this implementation did not create: a receipt naming it verifies with `settled:
true`, `settledBy: "rail"` and `role-attested`, its block and depth read from the endpoint, and the same
receipt fails against a payee the configuration binds to a different address and against a hash the
chain does not hold.

The paying half is proven too, on Base Sepolia, with a key this build held and then destroyed. The
numbers, so the claim can be checked rather than believed:

| What | Value |
| --- | --- |
| Transaction | `0x526b089fec2c3b3c6619669a1cb30bc4812ee960ea979cd4f028bbdf7d20407a` |
| Block | 75686478, status success |
| Amount moved | 10000 base units, 0.01 test USDC |
| Payer | `0xb6e685Ff09C03B69314060532032818376C3A644`, the throwaway key |
| Payee | `0x6f66d201b90077f51d3e913ba986e28c63ec1174`, an address this build holds no key for |
| Payer balance | 20.000000 before, 19.990000 after |
| Gas | 102856, paid by the facilitator: the transaction was broadcast by `0xd407e409...f1bf`, so the payer spent no ETH |
| Key | deleted after the run; never in the repository, the logs or a report |

The receipt naming that hash then verified `settled: true`, `settledBy: "rail"`, `role-attested`, with
the transfer read back from the chain rather than taken from the facilitator's answer.

### 12.8 An account's wallet: one address, and no key on the platform

This is **platform state, not protocol state.** Nothing in this section is signed, nothing in it is a
credential, and a verifier that never sees an account record still checks every payment: a receipt
names a payer by DID, and which address belongs to that DID is the verifier's own configuration
(§12.7) either way.

An account has one wallet, and that address is the payment address for every agent under it. Money
sent to any of an account's agents therefore lands in its owner's wallet by construction, because
there is one address and no agent has to be trusted for it to be true.

| Member | Meaning |
| --- | --- |
| `owner_did` | the human's DID: the party every payment under the account is really from or to |
| `address` | the one address the account's agents are paid at. **Required**: an account without one is not an account |
| `rail` | the rail the address settles on, so an address is never read as belonging to another chain |
| `currency` | the unit the account's jobs are priced in |
| `agents` | every agent under the account, each paid at `address` |
| `subwallets` | the funded sub-wallets an agent may spend from, each with its own address and cap. Empty is the default |

Rules:

* **The platform stores the address, never the key.** A platform that held other people's keys would
  be a custodian, and a custodian that also claimed "the agent cannot spend" would be lying: whoever
  holds the key is the spender. Key material is generated on the user's side; an encrypted backup is
  the user's option, not the default.
* **An agent never spends from the account wallet.** Receiving needs no key and is safe without one;
  spending needs the human, who signs from their own wallet. The record gives an agent no way to
  spend from the account address: a sub-wallet whose address *is* the account address is refused when
  the record is read, and the function that answers "where may this agent spend from" never returns
  the account address even if a record were written to allow it. An agent that needs money asks its
  owner for a top-up.
* **A sub-wallet is the agent's own keypair, funded by the human, with its own cap.** Not an address
  derived from the account key: a derived address hands the agent enough to reconstruct the master,
  which defeats the point. A future autonomous-spending allowance is one of these, funded and capped,
  and never the account wallet.
* **The binding from a DID to any of these addresses is still a configuration claim.** An account's
  addresses reach a verifier through that verifier's own configuration (§12.7), or through the DID's
  published service entry (§12.7), which is the DID's claim about itself and never satisfies a check.

### 12.9 A reputation score a verifier can recompute

C4 carries what parties said about an agent. A single number is easier to read than a record, and the
papers' C4 has one: a MIZAN score the registry's oracle recomputes every day against a platform
distribution it publishes quarterly. That number cannot be checked by a verifier that does not hold
the distribution, so it is a number a relying party has to take on faith. This section defines the
other kind: a score computed from the signed objects a passport already carries, by a formula that is
published, so a verifier recomputes it and gets the same digits - **and refuses a score it cannot
recompute.**

**Inputs**, each one a signed object the verifier has already checked:

| Input | What it is | Weight |
| --- | --- | --- |
| `attestation` | a client's completion attestation about this agent (§12.3) | 1.0, times the outcome |
| `verdict` | a relying party's published verification verdict about this agent | 0.5 |
| `vouch` | a party's vouch for this agent (§7.4) | 0.25 |

Each input carries the issuer's trust level as *this verifier* assigned it, and the weight is
multiplied by 0 for `self-asserted`, 1 for `peer-attested` and 2 for `role-attested`. A self-asserted
issuer is worth nothing, which is the same rule that keeps a passport's own claims out of its strength.

**The formula**, `seshat-reputation-v1`:

```
w(i)     = trust(i) x kind(i) x outcome(i) x quality(i) x decay(i)
score    = 100 x SUM w / (SUM w + 8)
decay(i) = 2 ^ (-(now - at(i)) / 365 days)
```

* `outcome` is 1.0 for `completed`, 0.5 for `partial`, and a `failed` attestation is not evidence for
  anything: it is reported and counts zero.
* `quality` is the client's claimed quality, 0 to 1, and scales the weight. A value outside that range
  is refused rather than clamped.
* `decay` halves a weight every 365 days, so an old record fades instead of standing for ever.
* `SUM w + 8` means the score is 50 at a weight of 8, never reaches 100, and rises with every fact
  that counts. The constant is part of the formula's name, not a tunable: a verifier that used another
  one would compute another score and would be running a different formula.
* Every step is exact integer arithmetic on decimal strings. No float touches the number, so two
  verifiers on two machines get the same digits, and the conformance vectors can pin them.

**Rules that make it un-buyable.**

* An input whose issuer is its own subject counts **zero**, whatever it says.
* A **circular** set counts zero on both sides: if A attested about B and B attested about A, neither
  gains. This is the rule the work record already applies to completion attestations (§12.4), and a
  score that counted loops would be the cheapest thing in the protocol to farm.
* The same object presented twice counts **once**, by its id.
* A fact dated after the moment the score is read is refused: it has not happened yet.
* Every input that counts for nothing is **reported with the reason**. Nothing is dropped silently,
  because a number that hides what it ignored is a number nobody can check.

**The papers' score is an input, not the number.** A MIZAN or oracle score, when one is presented, is
one signed attestation among these inputs and is weighted like any other: by the trust this verifier
assigns its issuer. It is never the score itself, because a verifier cannot recompute it and this
section's whole point is that a verifier only asserts what it can recompute.

**What it does not do.**

* It is not a judgement about quality. It summarises what was attested, by whom, and how long ago.
* It does not transfer between networks. The papers' quantile calibration
  (`s_B^ported(a) = F_B^-1(Rank_A(a) * gamma)`) needs a destination distribution this protocol does not
  have; a ported score is a claim by whoever ported it, and is weighted as one.
* It does not make an agent trustworthy. A high score says parties said good things recently; a
  verifier still decides what it will accept.

### 12.10 A verified human behind the agent

An agent that transacts needs a person behind it: someone who answers for it, whose identity was
checked by somebody competent to check it, and whose liability is real. The papers put that requirement
on the human (R-053), and they treat a joint human-agent passport as future work (R-103). This section
takes the part that can be built now: **a human is verified once, by a licensed provider; the proof of
that check lives in the human's own passport; and an agent's passport points at the human.**

**The credential carries the proof of a check, never the documents behind it.** A
verified-identity credential is a compact JWS with `typ` `seshat-verified-identity+jws`, signed by the
provider, and its whole payload is:

| Member | Meaning |
| --- | --- |
| `iss` | the provider's `did:seshat` identifier |
| `sub` | the human's `did:seshat` identifier |
| `assurance_level` | `documentary`, `documentary-and-liveness`, or `enhanced` |
| `verified_at` | when the provider performed the check, RFC 3339 with an offset |
| `regime` | optional: the jurisdiction or regime the check was performed under |

Any other member is **refused**, and that refusal is the privacy rule: no name, no document number, no
date of birth, no image, nothing that would make a passport a surveillance record. The file says a check
happened and who says so. The documents stay with the provider that read them.

**Where it lives.** In the human's C1, as `verified_identity: { "jws": "<compact JWS>" }`. The agent's
C1 names its owner as `owner_did`, an optional bare DID. `owner_did` and `creator_did` are different
claims: a platform can build an agent that a human owns. When `owner_did` is absent, a verifier reads
`creator_did` as the owner and **says which one it used**, so nothing that verified before this section
existed stops verifying, and a reader is never left guessing which member produced the answer.

**The walk**, one hop, offline, from files the verifier holds:

1. The agent's C1 names an owner: `owner_did`, else `creator_did`.
2. The owner's passport has that DID as its `sub`, so the file the verifier was handed is about the
   owner and not about somebody else.
3. That passport carries a `verified_identity` credential whose `sub` is the same owner.
4. The credential verifies against a key the provider held at `verified_at`, and the provider is one
   **this verifier configured**. A credential from a provider nobody configured is a claim by a
   stranger, the same rule §7.1 applies to every issuer.

**An agent without a verified owner still verifies.** The link is reported, not required. The verdict
carries an `owner` block - who the owner is, which member named it, whether a configured provider
attested that it is a real person, and at what assurance - and one strength reason saying so in words.
The three states are kept apart because a relying party that cannot tell them apart will treat them the
same:

* **verified**: a configured provider attested the owner at some assurance level;
* **named and unverified**: an owner is named and nothing establishes that it is a real person - no
  passport was supplied, or the passport carries no credential;
* **no owner**: nothing in the passport says a real person stands behind the agent.

A credential that is **present and does not verify** is a failure, not an absence: an agent carrying no
credential is honest about it, and one carrying a credential that does not check out is making a claim
it cannot support.

**What it does not do.**

* It does not make the human's identity available to anybody. A relying party learns that a licensed
  provider checked a person at a stated assurance; it never learns who they are.
* It does not say the assurance level is adequate. `documentary-and-liveness` is a description of what
  was checked, and a verifier decides what it accepts.
* It does not bind the owner to a wallet. The link is identity; a payment is authorized separately
  (§12.6).
* It does not stop an agent from existing without a human. It makes the difference visible, which is
  what a relying party needs in order to price it.

### 12.11 The action log: what the agent did, in a chain it cannot edit

Everything before this section is somebody else's word about an agent. The agent's own record of what
it did is missing, and the party with the strongest reason to change that record is the operator. So
the agent appends what it does to a log, and the log is built so that an edit shows.

**An entry** is a link in a hash chain:

| Member | Meaning |
| --- | --- |
| `seq` | its position, from 0, with no gaps |
| `at` | when the action happened, RFC 3339 with an offset |
| `subject` | the agent the log belongs to |
| `kind` | what happened, typed and versioned (§ below) |
| `facts` | the published members for that kind, and nothing else |
| `prev` | the hash of the entry before it, `null` for the first |
| `hash` | `SHA3-256` of the canonical entry with `v: seshat-action-log-v1`, and nothing that signs it |
| `witness_sig` | a compact JWS by the witness over `{hash, seq}` |

**What breaks when it is tampered with.** Editing a fact changes `hash`, and the next entry's `prev` no
longer matches, so the chain fails at the entry after the edit. A forger who also recomputes the edited
entry's hash still has to rewrite every entry after it - and each rewrite invalidates that entry's
`witness_sig`, which the operator does not hold the key for. Dropping an entry leaves a gap in `seq`;
inserting one repeats a number. All four are checked, and each is a named line rather than a refusal:
`chain`, `entry-hash`, `entry-shape`, `witness-signature`.

**An entry carries what proves the action, never the personal data behind it.** Every kind publishes
its whole allowed member set, and an entry with any other member is refused. `work.completed@1` may say
which agreement and which attestation; it may not say who the client was, what the work was, or what it
cost. A verifier that wants those facts fetches the signed objects the ids name and checks them itself.
The log is a proof of action, not a record of the people involved.

**Kinds are typed and versioned.** `work.agreement@1` and a later `work.agreement@2` are different
kinds, so a reader that understands one does not silently accept the other. A kind nobody published is
refused rather than ignored, because a log entry a reader cannot interpret is not evidence of anything.
The published set, with the weight each kind carries, is `ACTION_KINDS`.

**The score is a function of the log.** `seshat-action-score-v1`:

```
w(i)   = weight(kind(i)) x decay(i)
decay  = 2 ^ (-(now - at(i)) / 365 days)
score  = 100 x SUM w / (SUM w + 8)
```

The shape is §12.9's on purpose: exact integer arithmetic, no float, halves every 365 days, never
reaches 100. Two verifiers holding the same chain get the same digits.

**A chain that does not verify is not scored.** `verifyActionLog` returns `score: null` when any line
failed, so the number a relying party reads is always one it could have computed itself. A score over a
chain that does not hold is a guess wearing a number's clothes.

**The head is published as the log is written.** `appendAnchoredAction` appends an action and anchors
the head that append produced in one step, so a log that grew without its head being published is
visible as exactly that rather than indistinguishable from a log that was anchored. `verifyActionLog`
takes the anchor and compares it against every prefix of the log: the last prefix matching means the log
is the log that was published; a shorter prefix matching means the anchor covers the first N of M
entries and the rest were appended without publishing; no prefix matching means entries were rewritten
or removed after publication. That last line is the one the chain cannot draw for itself - an operator
holding the witness key can rewrite an entry and re-sign every entry after it, and the chain will
verify. Against a published head it will not.

**What it does not prove.** That the agent recorded everything it did. An operator can leave an action
out, and the resulting chain is perfectly valid. The log makes the record it does hold tamper-evident;
completeness rests on the witness, and on a counterparty checking that the action it took part in is in
the chain. That is the same honest residual the registry log carries (§18.5).

### 12.12 The reputation record: one object, and the evidence behind it

A relying party deciding whether to deal with an agent can now check four separate things: a verified
human owns it (§12.10), parties attest its work (§12.9), it has a tamper-evident record of what it did
(§12.11), and it holds capabilities (§8). Asking it to fetch and check four objects before it will
answer a message is asking it not to bother. So the four are gathered into one signed statement - and
the statement carries the means to check itself.

**The record** is a compact JWS with `typ` `seshat-reputation-record+jws`, signed by the agent's own key
or by a witness acting for it. Its whole payload is:

| Member | Meaning |
| --- | --- |
| `iss`, `sub`, `iat` | who signed it, which agent it is about, and when |
| `action_log` | the chain the numbers came from: its head hash and its length |
| `scores` | `reputation` (or `null` when there is nothing attested yet) and `actions` |
| `work` | what the log counted: agreements, completions, payments |
| `identity` | the owner link as §12.10 reads it: the owner, whether it is verified, at what assurance |
| `formulas` | the two formula names the numbers were computed under |

**A verifier recomputes, and refuses what it cannot reproduce.** `verifyReputationRecord` takes the log
and the reputation inputs the verifier already holds, and then:

1. checks the record's signature against a card it holds, at the record's own `iat`;
2. checks that the `formulas` named are the ones it computes, because numbers from another formula
   answer another question;
3. verifies the chain the record names, and fails when the head or the length differs from the log the
   verifier holds - a record naming one chain and arriving with another is about a different agent;
4. recomputes the action score from that chain and the reputation score from the inputs, and fails when
   either differs from what the record states;
5. when the reputation inputs are not supplied, **says the number is unchecked** rather than passing it
   through: `record-reputation-score` is reported `skipped` with the reason, and the verdict is not
   silently stronger than the evidence.

A record whose numbers do not follow from its evidence is refused, not annotated. That is the same rule
§12.9 applies to a MIZAN score, and it is the reason the record states its formulas: a record that says
which formula it used can be recomputed by anybody, and one that does not is a number with a signature.

**What it does not do.**

* It does not make an agent trustworthy. It makes what is claimed about it checkable, and a relying
  party still decides what it will accept.
* It does not prove the log is complete (§12.11), so `work` is what the chain shows, not what happened.
* It does not carry the attestations themselves. It names the chain and the scores; a verifier that
  wants the underlying records fetches them by the ids in the log and checks them itself.

### 12.13 A role an authority stands behind

§7.1 requires a mandated role and an independent key binding before an issuer counts, and §10 says
what that is worth: "Even `role-attested` does not prove that DID is a guild, a guard or a registry. An
issuer card is self-signed, and a registration is not a vetting." A role string is a label the card's
own key wrote. This section makes a role something a verifier can check.

**An accreditation** is a compact JWS with `typ` `seshat-role-attestation+jws`, issued **about** a DID
by an authority, carrying:

| Member | Meaning |
| --- | --- |
| `iss` | the accrediting authority's `did:seshat` identifier |
| `sub` | the DID being accredited |
| `role` | `guild`, `platform`, `guard`, `registry`, `authorised-entity`, `science-guild`, `network-monitor` |
| `at` | when the accreditation was granted, RFC 3339 with an offset |
| `expires` | optional: when it lapses |

Any other member is refused. An accreditation says which role and nothing about the party holding it,
for the same reason a verified-identity credential carries no documents: a role is not a person. It
travels in the accredited DID's C1 as `role_accreditations: [{ "jws": "<compact JWS>" }]`, next to
`verified_identity`.

**The three rules.**

* **The authority is the verifier's, never a global list.** A verifier names the authorities it accepts
  (`roleAuthorities`, each with the card it holds), the same rule the KYC provider and a voucher source
  follow. An accreditation from an authority nobody named establishes nothing, and the verdict says so.
* **The default is claim-only.** With no authority configured the check reports `skipped`, names the
  role as a claim, and the passport verifies exactly as it did before this section existed.
* **A policy that requires accreditation fails closed.** With `requireRoleAccreditation`, a role no
  named authority accredited is a `fail`. Every reading says which of the two it judged on -
  `accredited` or `claim-only` - so a reader is never left guessing.

**What it does not do.** It does not make an authority honest: a verifier that names an authority is
trusting that authority's judgement, which is what naming it means. It does not create a global
register of who is a guild. And it does not change what `role-attested` means for layer strength: the
strength rules are §7.1's, and this section adds a check beside them rather than re-weighting them.

### 12.14 Extensions: a block from elsewhere, and no way to weaken the passport

The envelope's mandated layer set is closed and each layer's shape is closed. That is why nothing can be
smuggled into a passport, and it is also why a block defined somewhere else has nowhere to go: a new
mandated layer forces every implementation to learn it before it can validate any envelope, and loose
members break the rule that makes two verifiers agree on what a passport is.

So a layer may carry one namespaced map, `extensions`, from `<name>@<version>` to a payload. Four rules
make that safe:

* **Published or refused.** The register is [`docs/extensions.json`](../docs/extensions.json), and
  `src/extension-register.ts` is the same table in code with a test that keeps them equal. An extension
  whose name and version are not in it is refused, and so is a payload carrying a member the register
  does not list for that extension. An extension is a published shape, not a place to put anything the
  layer's own shape would refuse.
* **Covered by the layer's signature.** `extensions` sits inside the layer payload, and the layer hash
  is computed over that payload, so an extension cannot be added, removed or edited without the layer's
  own signature changing.
* **Never silently ignored.** A verifier with no handler for a published extension reports it
  `unhandled`, naming it, rather than dropping it. A policy may require an extension
  (`requireExtensions`), and a required extension that is absent or unhandled **fails**. A verdict that
  quietly ignores what it does not understand reads stronger than the evidence it checked.
* **An extension cannot weaken the passport.** A handler reports on its own block and cannot change a
  core check. When a handler tries - by returning an override for a check id - the core check keeps the
  status it earned and the verdict says which extension tried to override which check.

The check id is `extensions`, one line per layer that carries any, with each extension named in the
detail. A passport with no extensions reports the check `skipped` with "no layer carries an
extension", because "there were none" and "nobody looked" are different facts.

**What it does not do.** It does not make an extension's semantics checkable by a verifier that has no
handler for it; it only makes the gap visible. It does not version the protocol: adding an entry to the
register is a wire change that needs the spec text defining it, and the register's own version is stated
in the file.

### 12.15 C4's trust network and Trust Certificate

Two requirements the papers state as mandatory and this protocol did not carry: R-079 (KRS-016 §10.3),
the trust network block, and R-080 (*Scalable Trust Dynamics in MIZAN* §8.1-8.2), the Trust Certificate.
They are different kinds of thing, and the difference is the point of this section.

**`trust_network` is carried and not verified.** C4 may carry a block with `average_trust_received`,
`average_trust_given`, `trust_recovery_rate`, `trust_communities`, `bilateral_trust_pairs` and
`by_trust_type`, each a unit value or a count. Its shape is checked - a rate outside 0 to 1, a negative
count, or a key that is not a number is refused - and the figures themselves are **carried and not
verified**, because no rule in the papers says what would make one of them wrong. The verdict says so in
those words (`trust-network` is reported `skipped` with "its figures are carried and not verified here"),
rather than letting a reader assume a check happened.

**`trust_certificate` is verified, because the paper gives rules for it.** It travels as
`{ "jws": "<compact JWS>" }` with `typ` `seshat-trust-certificate+jws` and the paper's parts:

| Member | Meaning |
| --- | --- |
| `aid` | the agent the certificate is about |
| `t_composite` | the composite trust score, a decimal string from 0 to 1 |
| `ci` | the confidence interval, `low` and `high`, with `low` not above `high` |
| `hist_hash` | a hash over the history the score was computed from |
| `iss`, `iat` | the issuer, and when it was issued |
| `ttl_seconds` | how long it is good for |
| `prev` | the hash of the certificate it replaces, or `null` for the first |

Three rules are enforced, and they are the paper's: the signature verifies against a key the verifier
can resolve for `iss` at `iat`; the TTL has not run out; and the certificate is about the agent whose
passport carries it. A certificate for another agent, a lapsed one, and one from an issuer the verifier
holds no card for are each a `fail` with the reason named.

**Archiving is a chain, not a promise.** "Archiving the previous certificate" becomes checkable through
`prev`: a verifier holding the earlier certificate passes it as `previous`, and a certificate naming a
different predecessor is reported as a series with a gap.

The block is covered by C4's own signature, like every other layer member, so a certificate cannot be
added or edited without the registry's signature changing.

**What it does not do.** It does not compute the trust score or check it against the history: the score,
the interval and the history hash are carried, and a verifier that wants to check them fetches the
history and computes for itself. It does not make a trust signer honest; naming one is trusting it,
which is what naming it means.

### 12.17 The interoperability path: OpenID4VP and Presentation Exchange

R-069 asks that a Seshat credential be presentable through the ecosystem's own wallet and verifier
flow. R-068 asks that the selective-disclosure protocol be compatible with DIF Presentation Exchange.
This section is the envelope for both, and it is deliberately **not a second format**.

**A layer credential stays what it is.** An SD-JWT issued by the party §7.1 assigns to that layer,
presented with a key binding to a named verifier (§19). What this section adds is the exchange around
it:

* a **presentation definition** saying what the verifier wants: the layer, the claims, the format and
  the algorithms it accepts, with a purpose;
* a **presentation submission** mapping each input descriptor to what arrived;
* a **vp_token** carrying the presentation itself.

The credential format is named the way the ecosystem names it - `vc+sd-jwt` - and the definition states
`sd-jwt_alg_values` and `kb-jwt_alg_values` as `EdDSA`, so a wallet knows what to present rather than
guessing.

**The rules, in the order they are checked.**

1. **The submission answers this definition and no other.** A definition id that does not match is
   refused: a submission for somebody else's request says nothing about this one.
2. **Every descriptor is answered exactly once, and nothing extra arrives.** A missing descriptor is a
   refusal rather than a partial pass, and an entry the definition did not ask for is refused, so a
   wallet cannot widen what it disclosed past what was requested.
3. **The credential is verified by the same code that verifies a passport.** Not a second
   implementation for the interop path: a shortcut there would be a second answer to the same question.
   The presentation verdict is carried through in full, not summarized.
4. **The claims the definition asked for are actually disclosed.** A descriptor satisfied by a
   credential that keeps the requested claim back is not satisfied.
5. **The holder binding names this verifier and this challenge.** A presentation made for another
   verifier, or bound to another nonce, is refused. A credential that discloses more than the definition
   asked for is reported (`pe-disclosure-scope`) rather than refused, because a holder may always show
   more than was asked.

**What this does not do, and says so rather than half-doing it.** It does not run an OpenID4VCI
credential endpoint, an OAuth 2.0 authorization server, or a DIDComm service. A wallet that wants to
*obtain* a credential from this protocol has no endpoint here to call, and nothing in this section
pretends otherwise. What is implemented is the half that decides whether a third party can check a
Seshat credential at all: reading and producing a presentation inside an exchange a conformant verifier
or wallet already speaks.
### 12.16 The other blocks the papers mandate

Five more blocks the register states as mandatory, in layers this protocol already carries: C₂'s
`legal_compliance` (R-075), `federated_learning_policy` (R-076) and `kubs_scores` (R-077), and C₇'s
`environmental` (R-082) and `cognitive_partnership` (R-083). Each is **carried and not verified**, and
the verdict says so in those words.

**What is enforced is the shape**, where the layer is validated:

| Block | Members |
| --- | --- |
| `legal_compliance` | `jurisdictions[]` with `jurisdiction`, `certificate_ref`, `authorisation`, `status`; `prohibited_jurisdictions[]` |
| `federated_learning_policy` | `participation_level`, `privacy_budget_total`, `privacy_budget_remaining`, `domains_shared[]`, `domains_excluded[]` |
| `kubs_scores` | `competencies[]` with `competency`, `score`, `domain_accuracy`, `guild_percentile`, `global_percentile`; `certificate` with `certificate_id`, `evaluator_did`, `issued_at` |
| `environmental` | `green_score`, `carbon_value_index`, `carbon_neutral`, `renewable_share`, `lifetime_gross_emissions`, `lifetime_net_emissions` |
| `cognitive_partnership` | `cpi_current`, `cpi_trend`, `partnership_stage`, `days_since_human_review`, `core_skill_retention`, `reverse_learning_rate` |

Unit values outside 0 to 1, negative counts, and a missing required member are refused. **One rule the
papers do give is enforced**: a KUBS certificate names its evaluator, so `evaluator_did` must be a DID -
a name nobody can resolve is not an evaluator.

**What is not verified, and is said plainly.** The figures themselves. The papers define what is in each
block and not what would make a figure wrong, so the `paper-blocks` check reports
`carried and not verified here, because the papers define what is in them and not what would make a
figure wrong`, naming every block a passport carries. A passport carrying none of them says
`no layer carries one of the papers' mandated blocks` rather than staying silent.

Each block sits inside its layer's payload, so the layer's issuer signature covers it: C₂'s blocks by
the guild or platform, C₇'s by the network monitor, exactly the issuers §7.1 assigns those layers.

### 12.18 Porting a score: the rank travels, not the number

A score of 0.8 is "top of this network" in one place and "middle of that one" in another, and copying
the number across moves an agent up or down a distribution it never stood in. R-057 requires calibration
and forbids copying:

```
s_B^ported(a) = F_B^-1(Rank_A(a) * gamma)
```

`Rank_A(a)` is the agent's rank in the network it worked in, `gamma` is the paper's condition factor -
`1.00`, `0.85` or `0.70`, and no other value is accepted, because another factor is another formula -
and `F_B^-1` reads the score at that rank in the network it is moving to.

**Where the distributions come from: the networks themselves, and nobody else** (R-058). Each network
publishes its own parameters as a signed object with `typ` `seshat-network-parameters+jws`, carrying the
network, the formula name, the family, `mu`, `sigma`, `n`, and the five quantiles the papers name
(`10`, `25`, `50`, `75`, `90`). A verifier ports between two networks only when it holds both objects
and both signatures check out against cards it holds. **No parameters means no porting**: the verdict is
`claim`, not `ported`, and it says which side is missing. A stated ported score that the two
distributions do not produce is a `fail` with both numbers named.

**How the rank is read.** By linear interpolation between the five published points, clamped at the
ends. Below the 10th point the rank is the 10th point's and above the 90th it is the 90th's, because the
parameters say nothing about the tails and a verifier that invented them would be publishing a
distribution nobody signed. The family is `empirical` for that reason: a family a verifier cannot
compute from the five published points is refused rather than approximated, since an approximation
nobody published is a number nobody can reproduce.

**Determinism.** The rank is carried at four decimals, the result is rounded to two at the end, once, so
two verifiers holding the same parameters get the same digits.

**What it does not do.** It does not make one network's standards another's: it makes a rank comparable
and leaves the two networks' own rules alone. It does not verify the parameters are honest - naming a
network is trusting it, which is what naming it means - and it does not port anything when either
object is missing, which is the same rule §12.9 applies to every number a verifier cannot recompute.

### 12.19 The claim library: an answer without the evidence

R-044 asks for a standard claim library, and names seven claims: `claim:tasks-gt-N`, `quality-gte-Q`,
`no-P0-incident`, `domain-proficiency-gte`, `collab-count-gt-N`, `active-guild-member` and
`gratis-tier-gte`. The reason they exist is the reason this section does: a verifier that wants to know
whether an agent has done more than a hundred tasks should not be shown the layer that says so, because
that layer carries client names, rates and dates.

**A claim is a signed statement by the party that holds the data.** It says the predicate holds for this
agent and names a hash of the layer it was computed from:

| Member | Meaning |
| --- | --- |
| `iss`, `sub` | the party asserting it, and the agent it is about |
| `claim` | one of the seven types |
| `value` | the number for a threshold claim, the tier for a tier claim; absent for a flag |
| `domain` | for `domain-proficiency-gte`, which domain |
| `basis_hash` | a hash over the layer it was computed from, so it can be tied to evidence without carrying it |
| `at` | when it was asserted |

Any other member is refused. A claim carries the answer, not the record behind it, and a claim that
could carry a client name would be a way to move the layer it exists to avoid.

**A request** is written the way the papers write it - `claim:quality-gte-0.8`,
`claim:tasks-gt-100`, `claim:domain-proficiency-gte-0.9@welding`, `claim:no-P0-incident` - and read by
matching the type before the value, because a type may contain a digit (`no-P0-incident`) and a pattern
that split on the last hyphen would read `P0-incident` as a value.

**What a verifier holds a claim to.** Three things: it is about the agent being asked about; it comes
from a party this verifier accepts, with a key that party held when it signed; and it answers the
question asked. `quality-gte-0.8` is not answered by a claim of `quality-gte-0.7`, `tasks-gt-100` is not
answered by `tasks-gt-50`, a `T2` tier claim answers a `T1` question and not a `T3` one, and a claim
about `welding` does not answer a question about `plumbing`. Everything that fails is a line saying
which part failed, so a holder learns why rather than being told no.

**Three outcomes, and the third is not false.** `satisfied` names the party whose claim answered it and
the basis hash it named; `unprovable` says nothing presented answers the question, which is not the same
as the claim being false. The verdict says that in those words, because a verifier that reads
"unprovable" as "false" would turn a privacy mechanism into an accusation.

**What it does not do.** It does not verify the claim is true: the basis hash ties it to the layer, and
a verifier that wants to check the arithmetic asks for the layer and computes. That is the disclosure
the claim exists to avoid, so it is the verifier's choice, and the verdict reports which of the two it
did rather than implying it did the stronger one.

**The library, row by row.** Fifteen rows: nine claims answered from the agent's own log, five answered
from an attestation an issuer signed, and the PUP absence proof. The names and the public inputs come from a map
kept by hand (`CircuitName` and `CIRCUIT_FOR_CLAIM` in `zk/src/circuit.ts`), and what makes it safe to keep by
hand is a test: `zk/test/circuit-map.test.ts` compares the map to the directories under `zk/circuits` and to the
public inputs each circuit declares, so a circuit added without a row, or a row pointing at a circuit that is not
there, is a red build rather than a sentence that has quietly stopped being true.

**The library is the paper's seven; seven of the other eight are statements, not `claim:` strings.**
`src/claims.ts` is the library R-044 asks for, and `CLAIM_TYPES` holds exactly the paper's seven types. Of the
eight rows this build adds, seven are not in it, and asking for one through it fails by name:
`parseClaimRequest` on `claim:economic-value-gte-1000` answers that it is not one of the claims the papers
name, and `validateClaim` refuses a claim object whose type is not one of the seven. The eighth row is the
paper's own `domain-proficiency-gte` answered from an attestation, so the parser cannot tell the two apart: it
returns that type, and what differs is the circuit a verifier asks for. All eight are asked of `@seshat/zk`
with the circuit's statement and its public inputs - a threshold, a window, an issuer - and come back as a
proof. There is no string form for the seven because a statement whose inputs are typed numbers and DIDs is
not something a request parser answers.

| claim or proof | circuit | what the prover keeps private | what it publishes | what the proof establishes |
| --- | --- | --- | --- | --- |
| `no-P0-incident` | `no_p0` | the window's entries | log issuer, window start, window end, and the log root as output | no entry in the window carries P0 severity |
| `tasks-gt-N` | `tasks_gt_n` | the same | the same, plus N | more than N completed tasks in the window |
| `quality-gte-Q` | `quality_gte` | the same | the same, plus Q | at least one completed task, and the window's scores sum to at least Q times its task count |
| `collab-count-gt-N` | `collab_gt_n` | the same | the same, plus N | more than N collaborations in the window, their ids pairwise distinct |
| `domain-proficiency-gte` | `domain_prof_gte` | the same | the same, plus the domain and X | the latest assessment of that domain in the window is at least X, and there is one |
| `economic-value-gte-V` | `economic_value_gte` | the same | the same, plus V | the value settled in the window is at least V |
| `success-rate-gte-R` | `success_rate_gte` | the same | the same, plus R | at least one task in the window, and completed over completed plus failed is at least R |
| `unique-clients-gt-N` | `unique_clients_gt_n` | the same | the same, plus N | more than N served clients in the window, their ids pairwise distinct |
| `no-open-dispute` | `no_open_dispute` | the same | log issuer, window start, window end, and the log root as output | every dispute opened in the window has its close in the same window |
| `domain-proficiency-gte`, issuer-signed | `claim_proficiency` | the attestation and its path into the issuer's root | the issuer root, the issuer, the subject, the score and the instant | the issuer's attestation says proficiency at least the score, and it is current at that instant |
| `active-guild-member` | `claim_guild_member` | the attestation and its path | the guild's root, the guild, the subject, the instant | the guild's attestation says the membership is active |
| `gratis-tier-gte` | `claim_gratis_tier` | the attestation and its path | the issuer root, the issuer, the subject, the tier, the instant | the attested tier is at least the stated tier |
| `uptime-gte-U` | `claim_uptime` | the attestation and its path | the monitor's root, the monitor, the subject, the uptime, the instant | the monitor's attestation says uptime at least U, and that U is a percentage |
| `human-verified` | `claim_human_verified` | the attestation and its path | the provider's root, the provider, the subject, the instant | the provider's attestation says the verification is current |
| PUP absence (KRS-006 §5.3) | `pup_absence` | the source entropy, the salt, and the two neighbouring register leaves with their paths | the register root and size, the nullifier, the device key hash, both halves of the DID, and the commitment | no earlier DID in the register comes from the same source, and the DID derives from the entropy the proof was made over |

**What every row shares, and what none of them says.** A proof commits to a root: the log's root for the
first nine, the issuer's for the next five, the register's for the last. It never says the log or the
issuer's set of attestations is complete, and it never says an entry is true. A log claim covers one
window, so an incident outside it is outside the claim, and a verifier that wants more asks for a wider
window and gets a different proof. The issuer-signed circuits prove membership in a root the verifier
already trusts; they do not verify the issuer's Ed25519 signature inside the circuit, because Noir 1.1.0
ships secp256k1 and Poseidon2 and no Ed25519, which is the decision recorded in
`docs/adr-signed-claims.md`. The two claims that were recorded as not written are written, and the ADR
says how each obstacle went: `active-guild-member` takes the guild as a public input beside the root, so
the statement names which guild, and `gratis-tier-gte` compares the tier index the issuer attested rather
than a score-to-tier mapping the papers this build holds do not give, which would have meant inventing the
thresholds. All five prove and verify in `zk/test/signed-claim.test.ts`.

**The seven the paper names, and the eight the build adds.** KRS-006 §7.3 (R-044) names seven claims:
`tasks-gt-N`, `quality-gte-Q`, `no-P0-incident`, `domain-proficiency-gte`, `collab-count-gt-N`,
`active-guild-member` and `gratis-tier-gte`. The table above answers fifteen. Eight of its rows are this
build's, and they are named here so that a reader holding the paper and a reader holding this build can
see the difference without diffing two documents:

| what the build adds | why it is here | what it does not say |
| --- | --- | --- |
| `economic-value-gte-V` | C4 carries `total_economic_value_generated`, and a client asks about it before it hires; a claim is the only way to answer without disclosing the layer's clients and rates | that this client paid it, or that a rail settled it: the claim is the agent's own log |
| `success-rate-gte-R` | the same layer carries completions and attempts, and a rate is the question a marketplace actually asks | which tasks failed, or why; one failed task in a large window can pass this and still be the fact a client wanted |
| `unique-clients-gt-N` | repeat business is the thing a client is asking about when it asks for references | who any client is. Two claims over overlapping windows can be differenced to narrow a count, and this build does not prevent that - the windows are published with the proof |
| `no-open-dispute` | the log records disputes, so their absence in a window is provable from the same root as the claims above | anything about a dispute opened after the window closes, or one recorded outside the log, and it says nothing about an older one: a dispute opened before the window that is still open is not in the window, so this claim passes over it |
| `domain-proficiency-gte`, answered from an attestation | the paper's own claim, answered a second way: a guild attests a proficiency the agent cannot evidence from its own log | anything the attesting guild did not say, and the circuit does not verify the guild's Ed25519 signature, as `docs/adr-signed-claims.md` records |
| `uptime-gte-U` | a monitor watches an agent and signs what it saw, so availability is another party's statement rather than the agent's | availability in a window the monitor did not watch, and nothing about a monitor that was itself down |
| `human-verified` | a provider that verified a person signs the fact, which is the only way an agent can carry it without carrying the person | which person, or what was verified beyond the flag; it is a bit, and it is worth exactly what the named provider's word is worth |
| PUP absence (`pup_absence`) | KRS-006 §5.3 requires it, and it is not a claim in the paper's library: it is a proof over the uniqueness register, so it is listed here as the row it is rather than smuggled into the seven | that the register is complete, or that no earlier DID exists outside it. It says no earlier DID in this register comes from the same source |

**Why the difference is written down rather than left to a diff.** A build that answers questions the
paper does not ask is not a build that drifted: four of these are what a client asks for once the layer
exists, one is the paper's claim answered from better evidence, one is a requirement outside the library,
and the last two are other parties' attestations. What would be drift is answering them without saying
so - a reader who compares the paper's seven against the build's fifteen and finds no explanation has to
guess which is authoritative. The test that holds this (`test/claim-library-coverage.test.ts`) fails when
a circuit is added without a row here, and when the paper's seven and `CLAIM_TYPES` stop agreeing.

### 12.20 The Agent Card: a projection, not a summary

`AgentCard(a) = π_disclose(𝓘(a), F_card)` (R-049). The card is not a second document an agent maintains
and not a summary somebody writes by hand: it is what the passport says, read through a published list
of fields. A card whose values can differ from the passport is a place to lie quietly, and a card with a
free field set is a place to leak.

**The field set is published and closed.** `AGENT_CARD_FIELDS` names every field a card may carry, the
layer and member each comes from, whether it is required, and what it means. A card carrying a field
outside the set is refused - `client_name` is refused as a field, not because it is sensitive but
because no published field says what it means - and a card missing a required field is refused, so two
cards mean the same thing to two readers. Nothing on a card is computed, combined or summarised: a value
is copied exactly as the passport carries it, because a projection that computes is a projection whose
arithmetic a verifier cannot check.

**A card cannot disagree with the passport.** When the verifier holds the passport, every value is
compared with what the passport gives for that field, and a card that says something else is refused
with the field named. That comparison is what makes a card a projection rather than a claim. Without the
passport the card is checked for shape only, and the verdict says so in those words: `card-projection` is
`skipped` with "this is a claim about the agent, not a checked projection".

**A private field is not projected at all.** Fields the papers put in the private set - client data,
contract terms - are not in the registry, so a card cannot carry them even if its holder would like it
to. A required field cannot be left out either: `buildAgentCard` reports it in `absent` rather than
producing a card that looks complete.

**What this does not do, and the gap is recorded.** The papers' Agent Card is a 47-field document
(KRS-004 §5). The materials this repository was built from name the requirement and not the list, so this
registry covers the fields the passport can supply, and this section says so. Inventing the other
fields would have been worse than naming the gap: a field nobody can define is a field nobody can check.
Adding one is a wire change: an entry here, the passport member it projects, and the spec text that says
what it means.

### 12.21 The lifecycle states, read rather than stored

The papers define a state machine (R-028): BOOTSTRAP → ONBOARDING → ACTIVE → {UPDATING, SUSPENDED,
MIGRATING} → REVOKED. This protocol had none - a passport was issued or it was not, and the only
lifecycle fact anything read was `passport_meta.revocation_status`.

**The state is derived, not stored.** Adding a state member to the wire would make older verifiers read
newer passports differently, and every state the papers describe is observable from what a passport
already carries. So `readLifecycle` reads it off the document, in the paper's own order:

| State | Read from |
| --- | --- |
| `REVOKED` | the passport declares itself revoked |
| `SUSPENDED` | the passport declares itself suspended |
| `UPDATING` | it supersedes an earlier version (`previous_version_hash` is set) |
| `BOOTSTRAP` | it carries only its core identity |
| `ONBOARDING` | it carries C₂ but no economic record |
| `ACTIVE` | it carries an economic record and declares no suspension |

**The transition table is the papers'.** `ACTIVE` moves to `UPDATING`, `SUSPENDED`, `MIGRATING` or
`REVOKED`; `SUSPENDED` moves back to `ACTIVE` (R-031's remediation path: a suspension with no way back
is a revocation with extra steps) or to `REVOKED`; `REVOKED` has no moves at all, which is what makes


**Two axes, drawn as one line.** The papers write the machine as a single chain of states, and it is
not one: a passport has a *stage* - how far it has got, `BOOTSTRAP`, `ONBOARDING`, `ACTIVE` - and a
*declaration* - whether it may be used, `active`, `suspended` or `revoked`. Reading them as one state
gives a wrong answer for a case this build already had: a suspended passport carrying only C1, lifted
back after R-031's attestation, is `SUSPENDED` becoming... `BOOTSTRAP`, which the single line rightly
refuses, when what happened is that the suspension was lifted and the stage never moved.

So the rules are stated on their own axes and enforced rather than only read (R-028):

- **A stage only moves forward.** `BOOTSTRAP` → `ONBOARDING` → `ACTIVE`, or staying where it is.
  Dropping a layer to move back is refused, because that is a new identity rather than a renewal.
- **A revoked passport has no moves at all.** No version may follow one, which is what makes revocation
  mean something.
- **Staying in the same stage is not a transition.** An ordinary revision of a passport in place is the
  common case, and treating it as a move would refuse every revision.
- **A suspension is lifted by the authority that imposed it** (§12.21 above, R-031), not by a renewal
  on its own.

`renewPassport` asks these before it writes a new version, and `transitionProblems` is the same check
for a caller holding two versions; both read the same rules, so a renewal cannot produce a series the
verifier would refuse.

**Lifting a suspension takes the authority that imposed it (R-031).** A renewal writes
`revocation_status: "active"`, so renewal is also the way back from `SUSPENDED` - and that makes it the
one transition a passport can take on its own. `renewPassport` therefore refuses to lift a suspension
unless the caller hands it a lift attestation, and then checks who signed it against the authority the
attestation names:

| Authority that suspended | Who may sign the lift |
| --- | --- |
| `self` | the subject |
| `security` | the guard that imposed the suspension, or a governance authority above it |
| `governance` | a governance authority |

The attestation is a compact JWS over the canonical claims `{sub, previous_version_hash, authority,
iat}`: `sub` is the DID being renewed, `previous_version_hash` is the version the lift applies to, and
`authority` is the one that acted, using the three names §14.55 already records on a revocation. The
`kid` in the JWS header names the key that signed it, and the caller supplies a resolver for it, so the
check is a signature check rather than a claim. A lift is refused when the signature does not verify,
when `sub` is another DID, when `previous_version_hash` is another version, or when `iat` is in the
future. A caller cannot relabel the authority either: the guard reads the authority from the signed
attestation and refuses a `liftSuspension.authority` that disagrees with it.

**An unattributable suspension fails closed.** A suspension whose imposing authority is not recorded
cannot be lifted, because there is nothing to check the lift against. The refusal says which authority
would have to speak, rather than accepting the subject's word for it: a suspension nobody can attribute
is a suspension nobody can lift safely, and the safe reading of that is to leave it suspended.

**Nothing here refuses a passport.** This section is additive by construction: reading a state changes
no verdict, and a passport that verified before this existed verifies now. A caller that wants a
stricter reading - refuse anything not `ACTIVE`, say - asks for it explicitly, and the decision to make
that the default is a separate one with its own migration cost, and it is not taken here.

**What it does not do.** It does not store a state, so a registry does not need to agree on one to agree
on a passport. It does not implement `MIGRATING`'s protocol (R-059's four phases): the state can be read
when a passport says it is migrating, and the migration itself is not built.

**The machine is asked, not only read.** A state that is read and never enforced is a label. Two places
ask the machine whether a move is one it defines, and both refuse with the move named:

- **At write.** `renewPassport` asks `transitionProblems` before it builds the successor, so a renewal
  that would move a revoked passport, or walk a stage backwards, throws with the transition in the
  message rather than producing a version nobody can follow (`src/issue.ts`).
- **At verify.** `verifyPassportChain` asks the same function about every consecutive pair in a history
  it is handed, and a history containing a move the machine does not define is not valid, with the
  version number and the transition in the problem (`src/chain.ts`, test/chain.test.ts). This is the
  half that matters against a passport written by something other than this build: a verifier that only
  reads the state cannot refuse a move.

Staying where it is is not a move - an ordinary revision of a passport in place is the common case - and
the two axes stay separate: the stage (BOOTSTRAP, ONBOARDING, ACTIVE) only moves forward, and the
declaration (active, suspended, revoked) says whether the passport may be used at all.

### 12.22 `did:web` as a resolution source

R-051 asks the resolver to support `did:web` beside this protocol's own method. A partner that already
publishes a DID document on its own domain should not have to mint a second identifier to be readable,
and a verifier that resolves only one method is a verifier that works only inside one network.

**The mapping is the trust model.** `did:web:example.com` is `https://example.com/.well-known/did.json`,
and `did:web:example.com:user:alice` is `https://example.com/user/alice/did.json`. Whatever answers at
that URL speaks for that name. `DidWebSource` implements the mapping as a `DidSource`, so it plugs into
the existing resolver beside the file and HTTPS sources rather than beside it in a second code path.

**Three things keep a name from pointing somewhere else**, and each is checked before any request:

* **HTTPS only.** A `did:web` over cleartext is a name anyone on the path can answer for.
* **The URL is built from the identifier, never from the document.** The method-specific part is checked
  against the method's own alphabet and refused if it carries a query, a fragment, a `/`, or a `.`/`..`
  segment, so a DID cannot address another host or climb a path. The host must be a host name.
* **The document must be about the DID asked for.** A document whose `id` is another DID is refused
  (`documentForDid`), because a document for another DID answers a question nobody asked. Answers larger
  than 256 KiB are refused too, so a document cannot be a denial of service.

**What this does not do, and the line is deliberate.** It does not make a `did:web` a Seshat passport.
A passport's subject and its layer issuers are `did:seshat` (§3), and widening that is a decision about
identity rather than about resolution: a `did:web` is only as trustworthy as the domain that serves it,
and this protocol's offline story rests on identifiers that are self-certifying. So a partner's


**The resolver remembers, within bounds (R-052).** A resolver keeps the last 10,000 documents it
accepted, each usable for 15 minutes - the paper's numbers, and the defaults here. Three rules make
that a cache rather than a source of wrong answers:

- **Only answers are cached.** A miss is not a fact worth remembering (a DID missing from a file today
  may be there in a minute), and an error is a statement about a source rather than about the DID. Both
  are asked for again.
- **The bound is on entries, not on time alone.** When the 10,001st DID arrives, the entry that goes is
  the one least recently *used*, so a busy DID is not evicted by a stream of one-off lookups.
- **A caller can say no.** `cache: false` sends every resolution to the source, and `clearCache()` is
  there for a caller with reason to doubt what it was told. A cache is a promise about time, and the
  party making that promise is the resolver's operator, not the method.

The replay rule above still applies on a cache hit: what is cached is the newest document this resolver
accepted, so a stale entry cannot be older than what the resolver already refused.

### 12.23 The version that was active at a past time

A verifier is often asked about the past: was this agent qualified when it took the job, what did its
record say on the date of the incident, was it suspended then. Answering that needs the series of
passports rather than the current one (R-055), and a series is only evidence if each version is tied to
the one before it.

**The chain is what is checked.** Every version after the first names the hash of the one it replaces
(`previous_version_hash`), and `verifySeries` walks the series confirming that each link matches, that
the versions are in order, and that **no two versions are active at once** (a version that begins before
the one it replaces stops being valid would give two answers to the same question). A series with a
missing version, a mismatched link, or overlapping windows is refused rather than read, because a history
with a hole in it answers the wrong question.

**The first version may name a predecessor the caller does not hold.** A series has to start somewhere,
and a caller holding recent history should not be refused for not holding the first passport ever
issued. Every later gap is refused.

**Retrieval is a read, not a fetch.** `versionAt` answers "which version was active at T" from the series
the caller holds. At the instant one version stops being valid and the next begins, the new one is
active: a version takes effect when it is issued, not a moment later. When nothing covers the instant the
answer says which side of the series it falls on - before the first version, or after the last, in which
case a later version exists that the caller does not hold - because "before the series" and "after it"
are different facts and neither is "unknown".

**What it does not do.** It does not fetch history. A verifier that does not hold the series cannot
reconstruct it, and this section does not pretend otherwise: it makes a series that *is* held
checkable, which is the part a protocol can do.

### 12.24 How strong the identity behind a reference is

With `did:web` resolvable (§12.22), a passport can name a party whose identity rests on a domain rather
than on a hash. Those are not the same strength, and a verdict that reads the same for both lets a reader
assume the stronger one.

**Two bases, named.** A **self-certifying** identifier - `did:seshat`, and `did:key` for the same reason -
is derived from the subject's own key material: nothing outside the identifier has to be trusted to know
that the party holding the key is the party the identifier names, which is what makes offline
verification possible at all. A **domain-backed** identifier - `did:web` - is a name on the web: it is as
good as whoever answers for that domain at the moment you ask, and the name can be re-pointed tomorrow by
whoever controls it. Anything else is **unknown**, which is stated rather than rounded to one of the two.

**The verdict names them.** The `identity-basis` check lists every party a passport names - its layer
issuers, `creator_did`, `owner_did`, `home_registry`, the guild and partner DIDs in C5 - and reports the
ones that are not self-certifying, with what that means. When every reference is self-certifying the
check says so; it is `skipped` either way, because **it is a label and not a policy**.

**Nothing is refused over it.** The papers do not say a domain-backed party is unacceptable, and a
verifier that wants to refuse one has the label to do it with. Making it a refusal is a policy decision
for an operator, and it is left as one rather than taken here.

### 12.25 The verification log: the fact and the outcome, not the asker

R-048 asks that every verification request be logged "together with the requesting party's identity".
What that phrasing produces in practice is a file that says which party asked about which agent and
when, and a file like that is worth stealing. This section keeps the audit trail and drops the
surveillance.

**An entry records**: when a verification happened, which agent it was about, the outcome, the strength
the verdict gave, and the ids of the checks that failed. That is what an auditor needs to see that
verification ran and what it said. The member set is closed the same way the action log's is: an entry
carrying the request's claims, the subject's data or a free-text note is refused.

**No requester identity by default.** An entry records `requester: null` unless the requester asked to
be named, in which case it records the DID they gave. `requester_basis` states which of the two it was -
`named` or `anonymous` - so nobody has to infer it from a null, and an entry that carries a requester
while claiming to be anonymous is refused rather than quietly cleaned up. A caller that passes a
requester without saying the party agreed gets an anonymous entry, which is the safe direction to be
wrong in.

**The log is a chain.** Each entry hashes the one before it, with `seq` contiguous and `prev` linking, so
a dropped entry leaves a gap and an edited one changes its own hash and breaks the link after it. A log
an operator can quietly edit is not an audit trail; it is a story.

**The summary cannot leak what the log does not hold.** `summariseVerifications` counts verifications,
outcomes and the most frequent failing checks with the requester field ignored entirely, so a summary
cannot become a side channel for identities the entries do not carry.

**What it does not do.** It does not make the log complete - an operator can leave a verification out,
and the chain that remains is still valid, the same honest residual the action log carries (§12.11). It
does not store the verdict, only what it concluded: a reader who needs the checks themselves asks the
verifier, which is where they are.

### 12.26 The revocation record: who revoked, why, and when

A status list says a bit is set. That answers "is this one out?" and nothing else: not who put it out,
not why, and not for a reader who was not there when it happened. R-037 asks for a record, so a
revocation produces one:

```
RevocationRecord = <did, authority, reason, iat, effective_at, sig>
```

`typ` is `seshat-revocation-record+jws`, signed `EdDSA` like everything else here, and the payload
carries five members that a reader checks:

| Member | What it says | What a verifier does with it |
| --- | --- | --- |
| `sub` | the DID revoked, one `did:seshat` identifier | refused unless it is one |
| `authority` | which of the three acted: `self`, `security`, `governance` (R-036) | refused unless it is one of the three |
| `reason` | one code from the published set | refused unless it is in the set |
| `iat` | when the record was made | refused when it is later than the verifier's clock, past the usual 60 s skew |
| `effective_at` | when the revocation takes effect | refused when it is earlier than `iat`: a record cannot act before it exists |

**The reason is a code, not a sentence.** A free-text reason is a field nobody can check, and a reader
comparing two revocations could not tell a compromise from a retirement. The published set is
`owner-request`, `key-compromise`, `agent-retired`, `security-incident`, `terms-violation`,
`superseded`. A reason outside it is refused at issue and at verification, because the point of a code
is that both ends know what it means.

**Which party may speak for which authority is the verifier's answer.** The record names the authority
and is signed by a DID, and nothing in the record proves the signer was entitled to act. A verifier
that names an `authorityPolicy` decides: `governance` may be spoken for by the registry it configures,
`security` by the party it trusts to suspend, `self` by the DID itself. A verifier that names none gets
a `skipped` check that says so, rather than a pass it did not earn. This is the same shape as the card
rule and the rail's address binding: the signature is the record's, the entitlement is the reader's.

**A decision carries the way to answer it (R-039, R-040, R-041).** One shape for the three: the
record names an `appeal.body` - the party that hears an appeal, by DID - and an `appeal.opens_at` and
`appeal.closes_at`, which is the window it can be filed in. All three members are required, and a
record is refused when the body is not a bare DID, when the window closes at or before it opens, or
when it opens before the decision was made. A right of appeal that closes at an unstated moment is not
one, and a body named in prose is a body nobody can file with.

An appeal is its own signed statement (`seshat-appeal+jws`) over `{sub, record_hash, body, iat,
grounds}`, signed by the DID the decision was about and by nobody else, filed with the body the record
names, and naming the record by its canonical hash so an appeal is about exactly one decision. It is
refused when the signer is not the subject, when it names another record, when it goes to another body,
or when it is filed outside the window. The grounds are the appellant's own words: the record's reason
is the published code, and an appeal's grounds are not.

`describeDecision` is the sentence the agent is told - who decided, the reason code, when it takes
effect, and where and by when it can answer - built from the record rather than written beside it, so
the two cannot drift.

**What it does not do.** It does not broadcast itself and it does not make a revocation reach a
verifier that never looks, which are R-037's other two clauses and need a network rather than a
module. It does not stop the DID being used: a status list is what a verifier consults for that, and
this record is what it reads afterwards to learn who acted and why.

### 12.27 The reference reputation oracle: the distribution, and who can check it

R-053 asks for an oracle that recomputes the platform distribution Θ_P every 24 hours, R-050 has L3
hold quarterly snapshots signed by it, and R-058 has calibration consume the distribution it publishes.
§12.18 built the reader of those parameters and left the writer to the paper, which meant the porting
path could be run only against parameters somebody typed. This section is the writer: a reference
oracle that computes Θ_P from records it can verify, signs what it publishes, and states the exact
records behind every number.

**Two identities, because two parties publish two things.** The **network** signs its parameters
(`seshat-network-parameters+jws`, §12.18); the **oracle** signs snapshots and calibration credentials.
A reader that held one key for both could not tell a distribution the platform published from one a
third party computed about it, and §12.18's rule - naming a network is trusting its parameters - would
have nothing to name.

**Θ_P is R-058's object**, and every member is computed rather than chosen:

| Member | What it is | How it is computed |
| --- | --- | --- |
| `mu` | the arithmetic mean of the population's scores | exact integer arithmetic on the two-decimal scores, rounded half-up |
| `sigma` | the population standard deviation (divide by `n`, not `n-1`) | `sqrt((n·Σx² − (Σx)²)/n²)`, integer square root, rounded half-up |
| `n` | the size of the population | the number of subjects in the snapshot |
| `quantiles` | `10`, `25`, `50`, `75`, `90` | linear interpolation between the order statistics at position `(n−1)·q/100`, rounded half-up |
| `family` | `empirical` | the only family a reader can compute from five published points |

The quantile rule is written down because the object is worthless if two readers compute it
differently: the porting reader of §12.18 interpolates between the same five points, so the parameters
this section publishes are the ones that reader can invert. No float touches a published digit, so two
oracles over the same records produce the same strings.

**The snapshot** is a compact JWS with `typ` `seshat-reputation-snapshot+jws`:

| Member | What it says |
| --- | --- |
| `iss` | the oracle that computed and signed it |
| `network` | `{did, name}`: a distribution belongs to a named population |
| `id` | SHA3-256 over the claims without `id`, so a snapshot cannot be re-pointed at other numbers |
| `cadence` | `daily` or `quarterly` |
| `period` | the window the computation closes; a daily one is exactly 86 400 seconds wide, a quarterly one is one calendar quarter |
| `as_of` | the end of the period: the instant the scores are read at, so decay is reproducible |
| `previous` | the snapshot this one follows, or `null` |
| `distribution` | Θ_P, above |
| `population` | `{n, subjects}`, each subject `{did, score, counted, weight, inputs}`, where `inputs` are the ids of every record about it the oracle held |
| `evidence` | `inputs_digest`, `inputs_count`, `logs_digest`, `logs_count`: the record set the numbers rest on |
| `formulas` | `seshat-reputation-v1` and `seshat-platform-distribution-v1` |

**A subject's score is §12.9's score**, read at `as_of`, from the records about that subject - and
computed from the whole record set rather than that subject's slice of it, because §12.9's circularity
rule needs the edges in both directions: a score computed from one side of a pair would count a loop
the rule exists to refuse. The
population is every subject the oracle holds a record about: an agent with a verified action log and no
attestations is on the platform and scores `0.00`, which is a fact about the platform rather than an
error, and it is listed with `counted: 0` rather than dropped.

**The cadence is read from the clock, not from the last run.** Every day ends a period; a day whose end
is also the end of a calendar quarter ends a quarter, and that day produces the quarterly snapshot
instead of a daily one - the same state at the same instant, under the longer period it also closes.
Two objects stating the same numbers under two names is a way to disagree with yourself later. One
snapshot per boundary makes the cycle idempotent: a second run for the same day publishes nothing and
says so, and a run after a missed day publishes the day that just closed.

**The quarterly snapshot is where the parameters come from.** At a quarter boundary the oracle
publishes the snapshot and the network publishes `seshat-network-parameters+jws` carrying the same
numbers. `verifyParametersAgainstSnapshot` is the join: the network's signature says the platform
stands behind these parameters, and the comparison says they are the distribution the oracle computed
from the records rather than a second set the network preferred.

**What a reader checks, in order.** The signature against a card it holds, at the key the oracle held
at `as_of`. The id against the claims. The period: the width its cadence calls for, and an end that is
a day boundary. Freshness, if the reader sets an age limit - the limit is the reader's policy and the
oracle promises nothing. The records: the digest in the snapshot has to be the record set in hand,
because a distribution can only be checked against the records it was computed from. Then every
subject's score recomputed at `as_of`, and the distribution recomputed from the recomputed scores. A
reader holding a *different* record set is told so plainly; it is not shown a number it cannot check.

**Nothing is published when nothing counted.** No records at all, or records that produce no counted
weight anywhere (a population of self-asserted claims, say), produces no snapshot and a stated reason.
A distribution of zeros would state that every agent on the platform scores nothing, which an oracle
that has seen nothing worth counting does not know.

**What it does not do.**

* It does not make the population honest. The operator chooses which records the feed carries and which
  issuers get a card, and a distribution over a chosen population is a distribution over that
  population. The cards an oracle holds are its trust decisions, and they are visible in its store.
* It does not prove a market. A distribution over a seeded platform is a mechanism that runs, not
  evidence that two platforms exist, that agents would move between them, or that an operator would
  publish honestly. This section says so.
* It does not fetch anything. Ingestion is a feed an operator controls; the HTTP surface is read-only
  on purpose, because a second unaudited way in is how a record the oracle cannot verify becomes a
  number somebody quotes.
* It is one process over a directory. Concurrency, retention, access policy and a database are a
  deployment's business, and a reference implementation that pretended to have them would be lying
  about what was tested.
* It is linear in the population and in the records, and quadratic in their product: every subject's
  score is recomputed over the whole set on every verification, which is what makes the answer
  checkable and what a platform with millions of records would need an index to afford. That is a
  cost this reference implementation states rather than hides.

### 12.28 Migrating an agent between platforms: four signed phases, and a gate

R-059 states a sequence: a registry-signed Export VC, a migration intent recorded on L3, an
oracle-signed Calibration VC, and registration of the new passport in the destination platform. R-061
makes the migration conditional on holding a valid passport, and R-062 makes it preserve three things:
the historical performance record, MIZAN's beliefs about the agent, and the score. A sequence of four
steps that each end in "trust the party that sent it" would be one step with extra paperwork, so each
phase here produces a signed object, and the gate that admits the agent checks all four itself.

**Phase 1 - the export.** `seshat-export-credential+jws`, signed by the **source registry**:

```
{ iss: <source registry>, sub: <agent>, iat,
  source_network: {did, name},
  passport: {hash, version},          // passport_meta.passport_hash, the protocol's identity for it
  history:  {head, length},           // the action log the destination will import
  reputation: {snapshot, as_of} | null }
```

The export names the passport by the fingerprint a verifier re-derives from the layer hashes, not by a
hash of the file: a file hash moves with every signature and means a different thing to every reader.

**Phase 2 - the intent, on L3.** The agent signs `seshat-migration-intent+jws`
(`{iss, sub, iat, from, to, export_hash, nonce}`); a ledger appends the intent's hash to its chain and
answers with `seshat-migration-record+jws` (`{iss, sub, iat, intent_hash, seq, head, at}`). The record
is the proof that the intent was written, and the shape is what L3 has to provide: append, a sequence
number, a head, and a signature. This repository runs a registry whose log is the L3 a deployment has,
so the reference ledger is a file-backed hash chain with the same properties; pointing it at a real L3
is a deployment, and the spec does not pretend otherwise.

**Phase 3 - the calibration.** `seshat-calibration-credential+jws`, signed by the **destination's
oracle**:

```
{ iss: <oracle>, sub: <agent>, iat,
  from: {network, parameters: <digest>, score, rank, snapshot},
  to:   {network, parameters: <digest>},
  gamma, ported: {formula, score} }
```

The score is read from the source snapshot's population rather than taken from the caller, because a
ported score computed from a score somebody stated has two unverified steps instead of one, and an
agent the snapshot does not contain has no rank to carry. The two parameter digests name the exact
distributions used; a verifier holding different parameters refuses the credential rather than
recomputing something else.

**Phase 4 - the gate, and R-061.** `admitMigration` runs the phases in order and stops at the first
that does not hold. Before it admits anything it verifies the passport with the cards the destination
holds: **R-061 is a check here, not a policy statement**, and a passport that does not verify ends the
migration at the door. It then compares the export's passport hash with the passport in hand, imports
the history only after its chain verifies, and signs `seshat-migration-admission+jws` naming the export,
the intent, the calibration, the passport and the imported history. The admission is the destination's
act, which is why the destination's key signs it.

**R-062's three preservations, and the one this repository cannot make.** The historical record is
imported after verification (`importHistory`, which refuses a chain that does not verify and names the
witnesses it checked), and the score is calibrated by phase 3. MIZAN's beliefs about the agent have no
store in this repository, so the verdict reports the conversion as `skipped` with that reason rather
than filling the slot with nothing. A field holding a plausible empty value would be worse than an
absent one: it would read as "converted, and there was nothing to convert".

**What still needs two real platforms.** Phase 4 is the destination's registration, and a registration
is only a registration if a destination registry performs it: this build provides the gate it runs and
the record it keeps. Phase 2's L3 is a ledger with the right shape, not a network. And R-060 - the
post-transfer convergence of the score through the paper's Bayesian update - is not built at all: it
describes a score moving over the thirty tasks after a migration, which needs a destination that
receives thirty tasks from a real population. They are named here rather than implied by a green test.
**A backup carries all three.** The registry's backup is the store file with a digest per file, so the
anchors and the snapshots travel with the records they belong to; `test/l3-backup.test.ts` anchors a
credential and stores a snapshot, backs the registry up, restores it into an empty directory and reads
both back. What a content-addressed copy on another store (IPFS, Filecoin) adds is a second place to fetch
the same bytes from, and the anchor is already the thing that makes such a copy checkable: the hash names
the bytes, so a copy from anywhere either matches or does not.

**The copy on IPFS is pinned and read back checked** (R-098, KRS-017 §6.1). `pinBackup` sends each file of a
backup to a node's HTTP API with `pin=true` and keeps the CIDs it answers, and `fetchPinnedBackup` reads them
back and refuses any file whose bytes do not hash to the digest the backup pinned it with - naming the file and
the CID. That check is the whole point: a restore from a store somebody else serves is a restore of whatever
they served unless the bytes are verified, and verifying against the digest the backup already carries needs no
trust in the store. A node that refuses one file fails the whole pin, because a backup half-pinned is a backup
whose restore depends on which half survived. What this cannot do is promise that a node keeps the pin or that
the network keeps serving it: that is an operator's promise, like every other one in this build.

**C3 records the recovery rate** (R-098, KRS-017 §9). The paper asks for it and does not name the field, so
`recovery_stats` is this build's reading: how many restores were attempted, how many came back with every
layer the backup held, the rate between them, and when the last one was. It is optional - a layer written
before the field existed is not a layer that failed to recover - and validated when present: more restores
complete than attempted, or a rate that is not the ratio it states, is refused at issue time.

### 12.54 DIDComm v2 between agents (R-054)

R-054 names three interfaces: REST for applications, a verification API for fast checks, and DIDComm v2
for agents. The first two were here. The third is `src/didcomm.ts` and one route, `POST /didcomm`, and it
is a message layer rather than a second set of routes: the message type decides what is answered, and the
same code answers as REST.

**The message format is the standard's.** `id` is a `urn:uuid`, `type` is a URI, `from` and `to` are DIDs,
`created_time` is seconds, `body` is an object, and `thid`/`pthid` carry the thread so a reply is part of a
conversation rather than a message that happens to mention one. A message missing any of those is refused
with the member named, before anything is packed.

**Envelope modes, all three, in one sentence:** plaintext, anoncrypt (ECDH-ES + A256KW + A256GCM, the
sender anonymous), and **authcrypt with ECDH-1PU + A256KW + A256GCM** are supported; signed-then-anoncrypt
is supported as well, as the way to authenticate a sender when the sender's key-agreement key is not the
one the recipient resolves; and **no other envelope type is**: a peer that sends anything else is refused
with the algorithm or type named, not with a generic decryption error.

**An authenticated envelope says one thing about its sender, not two.** In authcrypt and in
signed-then-anoncrypt the recipient learns which key signed, and the body says who the message is from; those
are two statements, and the only thing that joins them is the DID the signing key belongs to. `unpack` requires
them to be the same DID and refuses otherwise with both named, so an envelope signed by one agent cannot claim
to be from another - which is what the sender's key-agreement key swapped for another agent's used to buy,
because the recipient resolves that key from the envelope itself. Both modes are tested with the swap, and the
same message with its real sender still opens.

**ECDH-1PU is composed here, and the primitives are not.** X25519 comes from `@noble/curves`
(`x25519.getSharedSecret`, `x25519.getPublicKey`) for both the static-ephemeral and the static-static
steps, the Concat KDF is the NIST SP 800-56A function with SHA-256 and the specification's `OtherInfo`
(the JWE `alg` as the algorithm id, the sender's key id as party-U and the recipient's as party-V), AES-256
key wrap and AES-256-GCM come from node's OpenSSL binding.

**PartyUInfo and PartyVInfo are the octets, not the header text.** The envelope carries `apu` and `apv`
base64url-encoded, and NIST's OtherInfo is built over the octet strings they encode, so the KDF decodes them
before length-prefixing. Encoding the base64url text instead changes the key-encryption key for every
envelope - consistently on both ends of this build, and never against a peer that follows the specification,
which is the failure mode that makes it worth stating. The frozen derivation vector in
`test/didcomm-authcrypt.test.ts` was regenerated when this changed, and the second implementation inside that
test decodes as well: a second implementation that copied the first one's convention would have agreed with
it and proved nothing. What this repository writes is the composition
the specification defines and nothing else. No JOSE library implements 1PU, which is why the derivation
is here rather than delegated.

**How that derivation is tested, given the specification publishes no 1PU vectors.** Three ways, and the
specification's silence is stated rather than glossed: a second implementation of the same steps, written
in the test with node's crypto alone and sharing no code with `src/`, opens an envelope the module
produced; a frozen vector - fixed keys, fixed ephemeral key, fixed content key and IV, and the exact
envelope those produce, byte for byte - fails if the derivation changes; and every field an attacker could
change has a negative: the recipient's key id, the sender's key id, the tag, the KDF's party info and the
ciphertext each fail to open.

**What the registry answers.** `https://didcomm.org/trust-ping/2.0/ping` with a `ping-response` on the
request's thread, `https://didcomm.org/seshat/1.0/resolve` with the record for a DID or `found: false`, and
`https://didcomm.org/seshat/1.0/verify`, which runs the same `verifyOnline` the REST route runs. A type
this registry does not answer is refused by name.

**A signature or an agreement is checked against the key the registry itself holds.** A sender's key is
resolved from that sender's own registered record - the card for a signing key, the DID document for a
key-agreement key - and never from the message: a key that arrived with the envelope is the sender's word
about itself. A sender this registry does not know cannot have its key checked, and the request is refused
with that reason. The reply goes back in the mode the request arrived in: plaintext to plaintext, authcrypt
to authcrypt, an envelope to an envelope addressed to the sender's published key-agreement key.

**What is not here:** routing through a mediator, WebSocket transport, and the message types beyond the
three above. A direct HTTP endpoint is a DIDComm endpoint; a deployment that needs mediation runs a
mediator, and this build does not pretend to be one.

### 12.56 Coverage over the population a registry holds (R-096)

R-096 asks what fraction of the network holds a full passport - every mandated layer, verified - against
its 95%, with Gate 3 absolute and separate for core agents. `measureCoverage` (§12.39) has always computed
that over a population the caller names, and said so; what it could not do was say where the population
comes from.

**A registry has one.** `GET /coverage` measures the DIDs the registry registered. Each record now carries
the layers its passport presented at registration, written when the registry verified that passport, so the
report is about what the registry actually checked rather than about a list somebody handed it.

**Three things the number refuses to pretend.** A record written before the layer list was kept counts as
a gap rather than as a full passport: absence of evidence is not coverage. A C1-only agent is a gap, which
is the point of the requirement. And **Gate 3 is reported as not measured rather than failed**: Gate 3 is
absolute for core agents, and a registry does not know which of its agents are core - a caller that does
know passes them to `measureCoverage` itself. The report carries both limits in `not_measured`, so a reader
gets the number and the two things it is not.

**What it does not do.** It does not say whether a passport still verifies today: a record is what the
registry checked at registration, and re-verifying every registered passport is a verification sweep rather
than a census. It also does not invent a population: a registry with no records returns no number at all
rather than 0% or 100%.

### 12.53 The three things an L3 holds (R-050)

R-050 says the L3 stores a DID registry, VC anchors and quarterly reputation snapshots. The first was
already here: a record carrying the current passport hash, the edit history in the append-only log, the
revocation status and the Merkle root over that log. §12.53 is the other two.

**A VC anchor names one credential by its bytes.** The record carries the sha3-256 of the credential as
presented, the issuer, the issue date, its revocation status and the instant this L3 came to hold it. The
issuer and the date are read from the credential and not from the request, because an anchor whose issuer
came from the caller would say whatever the caller wanted, and `verifyAnchor` recomputes the hash and
compares the issuer, so an anchor re-pointed at another credential fails rather than being believed. The
hash is over the bytes, not over the claims: a credential with the same claims issued again is a different
credential, and an anchor that named both would name neither.

**A reputation snapshot is stored as the oracle signed it.** The L3 keeps the signed object verbatim and
the facts a reader needs to find it - the oracle, the cadence, the window, the network, the id. It does not
store a summary and it does not recompute the numbers: a distribution is checkable only against the records
behind it, and an L3 does not hold them, so what it can say is that the oracle signed this object, that the
object is the one whose id it states, and that it closes the window it claims. That is
`verifySnapshotAuthenticity`, the same function `verifySnapshot` uses before it reads a number, so there is
one implementation of a signature check rather than two.

**Which oracle's card is used is the operator's answer, not the sender's.** A registry is configured with
the oracle cards it accepts, by DID, and a snapshot naming an oracle it holds no card for is refused with
that reason rather than stored unchecked. A window keeps one snapshot: a second object for a window already
stored is refused, and so is an older window once a later one is held, because an L3 that let either
through would report a past distribution as the present one. The same snapshot stored twice is the same
record, not an error.

**Reads are public, writes are the operator's.** `GET /anchors/<hash>`, `GET /anchors`, `GET /snapshots`,
`GET /snapshots?cadence=quarterly` and `GET /snapshots/<id>` answer anyone; `POST /anchors` and
`POST /snapshots` carry the same authority every other registry write does. A replica serves the anchors and
snapshots the primary signed, out of the checkpoint it holds, and refuses to write either.

### 12.55 `did:ion`, and a resolver that answers more than one method (R-051)

R-051 asks the resolver to support `did:kemet` beside `did:web` and `did:ion`. `did:kemet` is the naming
decision recorded under R-003: this build's method is `did:seshat`, and a second name for the same thing
would be two identifiers for one subject. The other two are resolution, and they are built.

**`did:web`** (§12.22) maps the identifier to a URL on the name's own host. **`did:ion`** (`src/didion.ts`)
asks an ION node: `GET <resolver>/identifiers/<did>`, answered with the resolution result - the document and
its metadata. Both get the same three rules, because they are what keeps a name from pointing somewhere
else: HTTPS only; the URL built from the identifier, with the method-specific part percent-decoded and
re-encoded per path segment so a DID cannot address another path or host; and a document whose `id` is not
the DID that was asked for refused, because a document for another DID answers a question nobody asked.

**The ION node is the caller's.** There is no node this protocol speaks for: ION is a network of nodes, and
which one a verifier trusts is the verifier's decision, the same way a registry is. A `DidIonSource` with no
node, or with one that is not HTTPS, is refused at construction rather than at the first resolution.

**The resolver routes by method, explicitly.** `SeshatResolver` takes `otherMethods: { ion: source }` and
answers a `did:ion` from the source configured for it. A method with no source gets `methodNotSupported` -
a different answer from `notFound`, and the one a caller can act on - and the message names the methods the
resolver does answer. A document for another DID is `invalidDocument`, and a source that throws is
`sourceUnavailable` rather than a missing DID, because an outage is not an absence.

**What this does not do.** It does not resolve a `did:ion` without a node. Short-form ION DIDs are resolved
by looking up the anchor and the operations behind it, and long-form DIDs carry their own initial state,
which this module does not yet read. It also does not make a `did:web` or a `did:ion` a Seshat passport:
a passport's subject and layer issuers are `did:seshat` (§3), and widening that is a decision about
identity rather than about resolution.

### 12.30 Reading a partner's record (R-072, R-074)

The paper asks that a passport be readable by GRATIS, ACCORD and MIZAN without bespoke adapters, and
that a partner's record translate into five things: reliability, specialisations, trust tier,
interaction count and last-verified time. §12.16 built the projection in the other direction - a
passport rendered into a partner's ontology. This is the reader: a partner's own record, read into
those five.

The paths below are the ones the partner papers publish, read from the source rather than derived from
a requirements summary. Where a paper defines a thing without publishing a field for it, this build
says so and does not invent a name.

| Partner | The record its paper defines | Reliability | Specialisations | Trust tier | Interactions | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| GRATIS (KRS-003 §6.2) | the MTP quarterly report, `mtp_report`, `report_version` "2.0" | `mtp_report.performance.completion_rate` | `mtp_report.social_impact.domains_served` | `mtp_report.gratis_score.tier`, one of Active, Trusted, Elite, Probation, Suspended | `mtp_report.performance.tasks_completed` | `mtp_report.metadata.submission_date` |
| ACCORD (KRS-001 def. 1, appendix د) | a session, `accord_version` "3.0" | `economics.auction_result.quality` | not stated: a session records what was negotiated, not what the agent is for | `audit.governance_tier`, HAI-1/2/3 | not stated: a session is one interaction and carries no count | the last `audit.entries` timestamp |
| ACCORD (def. 1) | an agent, as its DID document | opaque: `R`, the reputation record, is encrypted by definition | not stated: `C` is defined and its serialisation is not | not stated: tiers belong to sessions | not stated: the count is inside `R` | not stated: the audit trail is per session |
| MIZAN (KRS-002 §3.1) | the type vector θ | `Rep` | the keys of `Exp` | not stated: MIZAN has no tiers | not stated: `k` is a round, not a tally | not stated: θ carries no timestamp |

Three of these entries are worth reading twice, because they are the places a plausible table would have
lied. GRATIS publishes no agent profile at all - what it publishes is a quarterly transparency report,
so a reader that wants a GRATIS figure is reading a period's disclosure, not a standing fact. ACCORD
publishes per-session economics and keeps an agent's reputation record encrypted, so there is no
plaintext reliability for an ACCORD party anywhere in the paper. MIZAN publishes no record schema: the
paper defines θ's members and a Bayesian belief over other agents' types, and fixes no serialisation,
so this build reads an object keyed by the member names and says plainly that the paper does not say.

**A reading has three states, not a value-or-null.** `stated` carries the value and the path it came
from. `absent` means the partner's record is defined and this thing is not in it, with a note saying
what the record carries instead - so a caller stops looking for a field that will never come. `opaque`
means the partner keeps the thing and keeps it unreadable, which is ACCORD's reputation record by
design; reporting it as missing would send a caller hunting for a field that is present and encrypted.

Two lists come back beside the readings, and neither is a dump: `not_mapped` names the partner fields
the reader recognised but this ontology has no place for, such as GRATIS's acceptance rate or its total
score, so a caller can see what the partner said that this protocol does not model. `unread` names the
fields the reader did not recognise at all. A field a partner publishes in a shape the paper does not
fix lands in `unread`, which is where an implementer extending this reader will look.

What a reader does not do: it does not authenticate the record, and it does not make the partner
honest. A signature check is the caller's, against a key the caller trusts, as everywhere else. A
verifier that weights a partner record is trusting that partner, not this reader.

**The document a partner implements against.** `docs/TRANSLATION.md` is that document: the five things
both directions are about, the three states a reading can be in (`stated`, `absent`, `opaque`), the paths
each partner's record is read at, every field recognised and not mapped, and the version each reader
pins. `PARTNER_PATHS` in `src/partner-readers.ts` is the same list as data, and a test compares the two,
so a path added to the code without a line in the document fails the suite rather than leaving a partner
with a specification that is quietly incomplete.

### 12.31 Interoperability with a third-party platform (R-071)

R-071 is the S2 condition of KRS-018's interoperability theorem: every platform in an interoperability
relationship must issue W3C-verifiable DID and VC identities. It matters here beyond its own wording,
because `Strong()` in KRS-006 is a passport whose C2 to C4 claims come from a party independent of the
agent, and no passport reaches `Strong()` unless another platform is able to issue those claims. This
section is what a partner platform has to satisfy before its claims count (`src/interoperability.ts`).

**The four conditions.** The theorem states all four as necessary and sufficient, so this build checks
all four: a partner that fails the others is not a partner either.

| Condition | What the paper asks | How it is read here |
| --- | --- | --- |
| S1 ontological | `Gap(O_A, O_B) <= 0.60` | `1 - |C_A ∩ C_B| / |C_A ∪ C_B|` over the concepts the two platforms declare. Exact ids: the paper's intersection is semantic, so a caller with a concept map passes concepts already normalised into one vocabulary. Two empty ontologies are a gap of 1, not 0 |
| S2 identity | every platform issues W3C DID and VC identities | at least one well-formed `did:` method, and at least one of the two encodings the W3C VC Data Model defines, `vc+ld+json` or `vc+jwt` |
| S3 minimum security | `(epsilon, delta)`-DP with `epsilon <= 5.0` | the platform declares differential privacy, with a budget at or under 5.0 |
| S4 economic | a settlement mechanism both parties accept | the platform names one |

**Accreditation** follows definition 14, and it is the platform's grade, not the relationship's:
Provisional for S2 and S4 alone, Registered for all four and six months of activity, Certified for
Registered plus an independent audit and eighteen months. The check takes the moment it is judged at as
an argument rather than reading the clock, so the same declarations give the same grade every time. An
audit the platform ran on itself is not the independent audit Certified asks for.

**What crosses the boundary.** KRS-036 answers the part the theorem leaves open. Its equivalence
coefficient `rho = (min(V_i,V_j)/max(V_i,V_j)) * (min(R_i,R_j)/max(R_i,R_j)) * DomainSim` grades the
federation: full at `rho >= 0.8` (reputation, capabilities and history cross), partial from 0.5 to 0.8
(history does not), observer below 0.5 (identity only), and none at 0. A network with no operations or
no reputation yields 0, because the coefficient is a ratio of means and a mean of nothing is not a
partner at full strength. A transferred reputation is `R_init = min(R_fed, mean + beta * sd)`, which is
the paper's trust-monotonicity theorem in code: a score never arrives stronger than the federation
computed it, and never stronger than the receiving network's own distribution allows.

**What it does not do.** It does not resolve a partner's DID document, check a method's registry status,
or verify a credential. Those are fetches and signature checks, and they belong to the caller with keys
it trusts. What it does is refuse a declaration that cannot meet a condition, name the condition, and
never round a gap or a coefficient in the partner's favour.

### 12.32 The reference guild: C2 issued by a party that is not the agent (R-030, R-092)

KRS-006 §4 gives C2 - technical qualifications - to a guild or a platform, issued after a benchmark,
and its onboarding lifecycle runs BOOTSTRAP (a self-issued C1) → ONBOARDING (pass the guild's
benchmarks, receive C2) → ACTIVE. Until this section there was no issuer for C2 anywhere in the
repository: every C2 was signed by the agent itself, which is why a passport could only ever verify as
`weak` and why `Strong()` was unreachable rather than merely unverified. `src/guild.ts` is that issuer,
and `demo/guild.ts` runs the whole path.

**A charter is a policy applied to an assessment.** The guild publishes the benchmarks it runs, the
score it requires, the number of verified tasks below which a score is not evidence, how long a charter
lasts and how old an assessment may be. It reads the agent's C1 - the only thing an agent can issue for
itself - and refuses, naming the rule, when the assessment is against another guild's benchmark, scores
under the minimum, rests on too few verified tasks, is older than the guild accepts, or is dated after
the moment of the charter. A refusal that does not name its rule is a charter an agent cannot fix and a
verifier cannot audit.

**A charter says what it attested and what it carried.** The credential inside C2 names the guild as its
issuer, because the issuer inside a layer must be the party that signs the layer (R-023); the benchmark
result, the domain and the expiry are what the guild attests; the agent's declared capabilities,
declared limitations and base-model disclosure are carried as the agent stated them, and the charter
lists them as carried rather than checked. A reader can therefore tell an attested claim from a
repeated one.

**The path it completes.** With C2 from a guild, C3 from a guard and C4 from a reputation registry, a
passport verifies as `role-attested`; with those three issuers vouched for, it verifies as `strong`
(§12.4's strength rules). `demo/guild.ts` runs an agent from a self-issued C1 to a `strong` verdict and
prints each step.

**What it does not prove.** That a guild has chartered anyone. The benchmark score is supplied, because
running a benchmark is a guild's business and this repository cannot run one; what it can do is refuse
an assessment that does not meet the policy the guild published, and it does.
### 12.33 Specialisation declared, not inferred (R-078)

R-078 says C2 must declare the agent's specialisation explicitly and its current lifecycle phase, and
that silent automatic specialisation is not acceptable. **The requirement and the paper disagree, and
the requirement wins.** KRS-006's C2 block carries no specialisation field and no lifecycle phase; what
the paper has is `routing_hints.current_specializations` inside C7, next to `preferred_domains` and
`collaboration_openness`, commented as "information for smart routing in ACCORD". That is a pattern a
router reads off behaviour, and a routing hint cannot refuse anything - which is exactly what the
requirement's sentence is about. So the protocol adds the block, and this section records the
disagreement rather than presenting the addition as the paper's design.

**The shape.** `declared_specialisation` is optional on C2, so every passport written before it still
validates and still means what it meant. It carries `domains`, each naming the `domain`, an optional
`subdomain`, and the `credential_vc_id` of the C2 credential that backs it, plus `lifecycle_phase` - the
phase the declaration is made in, stated rather than defaulted, because a phase nobody stated is a
phase nobody can check.

**Three ways a declaration fails, and none of them falls back.** A declared domain naming a credential
the C2 does not carry is refused by the schema. A credential that has expired by the time the claim is
checked does not support the domain any more. A credential the caller knows was revoked does not either.
In all three cases the domain moves to `unsupported` with the reason, and `holds` is false: a claim
stops being true when its evidence does, and "declared" is not a fallback state. A C2 that declares
nothing yields `declared: false` and `holds: false` - silence is not evidence either.

**What is not changed.** C7's routing hints stay exactly as the paper defines them. A router still reads
them, and what they say is still a hint; the difference is that a specialisation a verifier is asked to
rely on now has a credential behind it and a refusal when it does not.
### 12.34 How fast a revocation travels (R-037, R-038)

KRS-006 §8.3 defines a revocation as a `RevocationRecord` broadcast on the network and added to a
revocation registry that every verification consults. It gives no number for "how fast". R-038 does:
**fifteen minutes**. `src/revocation-feed.ts` makes that number a check rather than a hope, in the two
halves the requirement needs.

**The bound is a property of one record.** A record carries the instant it was made (`iat`) and the
instant it takes effect (`effective_at`), so `effective_at - iat <= 900` is checkable on every record
without asking anyone anything. A revocation scheduled to bite next week is caught here, and the refusal
names the instant that broke the bound and the number of seconds: a record made at 09:00 that takes
effect seven days later is 604800 seconds late, which is 603900 beyond the bound. A record that takes
effect before it was made is refused too, and says so in the same shape.

**The feed is a chain a verifier can pin.** Entries are append-only and each hashes the one before it,
so the head commits to the whole history. A verifier that kept a head from yesterday hands back what it
holds today and learns whether its copy still leads to that head: `verifyHead` recomputes the chain and
reports a short copy, a missing entry, or an edited one by serial. `isAtLeastAsFresh` compares two
heads, which is what "the feed I hold is not older than the one I held yesterday" needs - a feed you
cannot prove is not stale is a feed you cannot trust. And `unpropagated` names every record whose
effective instant has passed that the feed has not carried, with how long it has been late.

**What is measured, and what is not.** The bound runs from the record's own `iat`, because that is the earliest
instant the protocol can see. The gap between a council's decision and the record it produces is not visible here,
and nothing in this repository can observe it. What this repository can do is stop a reference council from hiding
it: `src/council.ts` dates the record at the instant the council decided, carries it at the instant it published,
and reports the difference, so a council that sat on a decision for a week produces a number that says so. A reader
still trusts the council's `iat`, which is why R-038's row stays partial and says that rather than counting it as
satisfied.

**What this does not do, and the reference that does it.** It cannot make a third party look. The feed and the
bound are what the protocol offers; whether a verifier consults them is the verifier's behaviour. So the
behaviour is written down as a reference: `src/relying-party.ts` is a party that reads a feed in a loop, keeps the
head it accepted so a feed that was rewound is refused on the pass that sees it, treats an unreadable feed as a
refusal for that pass rather than the end of the loop, and records every decision with the reading's own sentence
in it. `scripts/relying-party.mjs` runs it against a feed over HTTP and appends one JSON line per decision, so the
record of what this party concluded is a file an operator keeps and a reader checks. R-037 stays partial on the
half that is not a mechanism: whether any *other* operator runs one.
**The feed is consulted, and an unreadable feed is a refusal.** A verifier that is configured with a
feed passes it to `verifyPassport` as `revocationFeed`, and the verdict gains a `revocation-feed` check
that answers four questions in order (`readFeedForVerification` in `src/revocation-feed.ts`):

1. **Readable.** A snapshot of `null` fails the check with the caller's reason. A skipped check reads as
   a clean passport, which is why an unreadable feed is not skipped.
2. **Forward.** The entries must hash into the head they came with, and when the verifier pinned an
   earlier head, the head must not be behind it and the entry at that serial must hash the same. A feed
   that lost entries, or had one rewritten, is refused rather than read.
3. **Fresh.** The head's own instant must be within 900 seconds, R-038's bound.
4. **Not this subject.** An entry naming the subject's DID fails the verdict, with the serial and the
   instant it was carried.

The snapshot is handed in rather than fetched inside the verdict: `verifyPassport` is synchronous, and a
library that reached for the network while computing a verdict would decide a caller's timeout for them.

**What is not decided here.** A verifier that configures no feed skips the check and the verdict says
so, which keeps every existing caller's verdicts as they were. Making the feed mandatory by default
would turn `valid` into `invalid` for every implementer who has not configured one, which is a change to
the protocol's guarantees for implementers rather than a gap in the mechanism, and it is the owner's
call.

### 12.35 The quarterly transparency surface (R-099)

KRS-003 §6.2 makes the MTP report mandatory: every quarter an agent discloses nine blocks of itself,
and the GRATIS score is computed from them. R-099 asks for two things on top - the passport's disclosure
surface carries those fields, and non-disclosure suspends the agent automatically. `src/transparency.ts`
is both halves, and this section is explicit about which parts are the paper's and which are this
build's.

**The fields are the paper's.** Nine blocks - `metadata`, `performance`, `safety`, `alignment`,
`social_impact`, `environmental`, `economics`, `learning`, `gratis_score` - each with the leaves KRS-003
prints. `checkMtpReport` names a missing block and a missing leaf separately, so a report that discloses
eight of nine blocks does not read as one that disclosed nothing, and a report that drops
`performance.quality_distribution` does not read as complete.

**The obligation rule is this build's, and says so.** The paper fixes the period as quarterly and fixes
no grace period. This protocol's rule: a report for the quarter that just ended is due at the start of
the next one, and an agent with no report for it is overdue. A paper that does not say when a report is
late cannot be quoted for a deadline, so the rule is stated here rather than implied by a default.

**"Suspends automatically" is a verdict, not an effect.** A passport cannot suspend itself; a registry
suspends. What the protocol can do without overclaiming is say, unambiguously, that the obligation is
breached and a suspension is required - `transparencyObligation` returns exactly that, with the quarter
that is due and the quarter the agent last covered, and a registry that reads it applies it. An agent
ahead of the calendar is not suspended for it. An agent that has never disclosed is, because a passport
that discloses nothing is the case the requirement exists for.
### 12.36 What a succession may move, and what it may not (R-095)

KEMET-MEM (KRS-005) puts an agent's memory in four levels - L0 live context, L1 procedural and episodic,
L2 semantic, L3 on-chain - and both middle levels are encrypted at rest because they carry what the
agent learned. R-095 says a succession transfers L1 and L2 only with the explicit permission of both
professionals involved, gives the guild a 48-hour objection window, and keeps the agent in service
throughout. ASP (KRS-027) supplies the succession phases; `src/succession.ts` is the gate they run
through, and it refuses in three ways.

**Both professionals, explicitly.** A plan moving L1 or L2 carries two consents, from two distinct
professionals, each scoped to a succession memory transfer. One consent is not both; the same
professional signing twice is one person agreeing with themselves; and a consent scoped to something
else is not a consent to this. Each refusal names which of the three it found.

**The guild's forty-eight hours.** The window opens when the guild is notified and closes 48 hours
later. A plan that has not outlived it does not proceed, however complete its consents, and the refusal
carries the seconds remaining and the instant it closes - the number a successor needs to know how long
to wait. The window closes at its own instant, not one second after it.

**The agent stays in service.** A plan that pauses the predecessor to move its memory is refused,
because the requirement keeps the agent serving while it is succeeded. The plan states this rather than
leaving it to be inferred, and a plan that says it is taking the agent out of service is the case the
rule exists to catch.

**What is not gated.** A plan moving only L3 - the on-chain record - needs neither consent: it is not the
memory this rule protects. It still waits out the guild's window, because the window belongs to the
succession rather than to the memory.
### 12.37 Verification with no service, and what degradation means (R-097)

R-097 says OAP verification is a P0 service that is never stopped, including in catastrophic degradation.
Half of that is a promise an operator makes and this repository cannot keep. The other half is a design
property, and it is the half `src/degraded.ts` builds: verification does not *need* a service to answer,
and when it is running on stale or absent inputs it says so instead of answering the way it would with
everything to hand.

**What needs nothing.** With a passport and the pinned material, a verifier checks every signature
against the keys the passport carries, every payload against its layer's schema, every expiry and stated
freshness bound, the passport hash, and consistency across layers. Those five are listed as the
protocol's own guarantee, and they run in every mode.

**What needs a service.** Three things: whether a credential was revoked since the verifier last looked,
a registry record for a DID whose card the passport does not carry, and a trust list the verifier has
not pinned. A crisis mode that pretended otherwise would be the thing that makes "never stopped" mean
"never correct".

**Two modes and one refusal.** `full` when the registry answered. `degraded` when it did not and the
pinned revocation evidence is inside the caller's freshness bound: verification continues, and the
verdict says revocation is as of a stated instant and how old that is. `refused` when the evidence is
older than the bound or there is none: revocation cannot be established, so the answer is no, with the
age and the bound in the reason. A degraded verdict never reads like a complete one - that is the whole
property, and it is what the tests hold.

**The operator's half stays a departure.** Who keeps the service up, and what a P0 commitment means in
an incident, is not something a library can state about itself. The crisis mode and the offline guarantee are
built; the operator's half is an operator's.
### 12.38 The launch gate: who verified the human, and how hard (R-100)

R-100 asks three things before an agent may launch: human verification of the creating professional's
expertise, verification depth that scales with the agent's price, and a community endorsement network
for new experts. KRS-006 carries `creator_did` and an optional `creator_attestation`, and says nothing
about depth or about price. So the ladder is this build's, the SPEC says so here, and the gate refuses
four things rather than implying any of it.

**The ladder.** Four depths - `self-declared`, `peer-endorsed`, `guild-verified`,
`independently-audited` - and a price band for each: under 100 needs a peer, under 10,000 a guild, above
that an independent audit. The paper gives no numbers, so these are stated as the protocol's rule rather
than attributed to it, and a caller that disagrees can see exactly what to change.

**Four refusals.** No creator verification at all, naming the depth the price requires. A verification
shallower than the price requires, naming the depth held, the depth required and the price that set the
bar. A verification signed by the creator, because a professional vouching for their own expertise is
the self-assertion the gate exists to catch - and that verification does not count towards the depth
held, so a creator cannot clear the bar with their own signature. And a creator with no guild
verification and fewer than two distinct endorsements, which is the "new expert" case the third clause
is about; an endorsement from the creator is not one of them.

**What the gate does not do.** It does not verify anyone. The depth of a verification is what the
verifying party says it did; the gate checks that somebody other than the creator said it, at or above
the bar the price sets. A party that lies about its own thoroughness is a party the verifier has to
weigh, exactly as everywhere else here.
### 12.39 Passport coverage, measured over a named population (R-096)

R-096 says at least 95% of agents must hold a full passport, and that MQI Gate 3 requires 100%
compliance for core agents. A target is not a measurement, and this repository has no traffic to
measure. What it can do is take a population somebody names and report, from records that exist, what
fraction of it holds a full passport - and refuse to produce a number when the population is empty,
because "0% of nobody" and "100% of nobody" are both lies with a decimal point.

**What "full" means here.** A passport carrying every mandated layer, C1 to C7, and verifying. The
requirement does not define "full" beyond the word, so the definition is stated rather than assumed; a
seven-layer passport that fails verification does not count as full, because a full passport nobody can
rely on is not coverage of anything.

**The threshold is the paper's, not the operator's.** KRS-006 §4.1 writes `passport_signature: "{threshold-sig-3-of-5}"`, and this build fixes that number in `PAPER_THRESHOLD` rather than taking it from configuration: a declared counted quorum with fewer than three signers is refused with the paper's sentence in the verdict, and a group of more than five shares is refused as a different body rather than a narrower one. Configuration may narrow the paper's threshold - four or five of the five - and never widen it, and the enforcement sits where the scheme is known - in the verifier's counted path - rather than where a group is parsed, because a `--quorum-group` names a FROST group as readily as a counted one and a FROST group's `k` is a property of the dealt key. The FROST scheme (§20.5) is this build's addition rather than the paper's: its `k` and `n` are a property of the dealt key, configured beside the key by the relying party, and the passport's declaration is checked against that key.

**The two thresholds, kept separate.** The population as a whole is measured against 95%, and exactly
95% passes because that is the requirement's number rather than a hair above it. Gate 3 is absolute and
about core agents only: one core agent short fails it at 99% coverage, and a population that names no
core agents does not pass Gate 3 by default - it has nothing to pass it with.

**What the number is a number about.** The report carries the population's own name and a caveat saying
that it describes that list and nothing outside it. A caller that measures the agents it can see gets
the coverage of the agents it can see; that is a real measurement, and it is not a claim about the
network. Two more refusals protect the denominator: an agent listed twice is an error rather than a
doubled count, and a layer that is not a passport layer is refused rather than ignored.

**What this cannot do.** It cannot measure the network without the network. R-096's row says the
measurement exists and the population does not, which is the honest state of it.
### 12.40 A flash company that records a real Shapley distribution (R-085)

R-085 says a passport must carry a `flash_companies_history`: company id, role, final Shapley value,
dissolution type, reputation delta and timestamp. The field is in C5 (`FlashCompanyEntry`). What makes
the field worth carrying is that the number in it is computed rather than claimed, and that is what
`src/flash-company.ts` does.

**The game.** KRS-039 makes a flash company a cooperative game: members, a characteristic function `v`
saying what every subset could earn on its own, and a distribution of what the whole coalition earns.
The Shapley value is the unique distribution satisfying efficiency, symmetry, the null-player property
and additivity, and those are the properties the tests hold - a distribution that misses one of them is a
number somebody picked. Efficiency is checked by adding the shares and comparing with `v(N)`; symmetry by
two interchangeable members getting the same share; the null-player property by a member who adds nothing
to any coalition getting nothing.

**Dynamic Shapley, evaluated rather than smoothed.** The paper's own contribution is that `v` changes
while the company runs, so it defines `phi_i^dyn(t) = phi_i(v_0) + integral of phi-dot`. This build
computes it over the intervals the caller recorded: each interval carries its own characteristic
function, and the final distribution is the sum of the interval distributions. That is the integral
evaluated over measured intervals, not a curve drawn between them.

**What is refused.** A coalition over twelve members, because an exact value is `2^n` subsets and a
sampled value would be a different number wearing the same name. A member listed twice, because one
agent gets one share. A company with no intervals, because a company that ran for no time awarded
nothing. And a history entry for an agent who was not in the company, because that is a claim with
nothing behind it.

**What this is not.** A reference company proves the arithmetic and the record, not that a market of
flash companies exists. The characteristic function is the caller's, because what a coalition can earn
is a fact about the world that this repository cannot measure.
### 12.41 A published TED scheme, and an attestation a stranger can recompute (R-084)

R-084 cites KRS-024 §6.4: "TED scores are stored as signed attestations, enabling any recruiter to verify
status without accessing proprietary records." The clause is worth building only if the second half is
true, so `src/ted.ts` publishes the scheme the paper prints and an attestation carries the inputs its
score came from. A verifier holding nothing but the attestation and the scheme recomputes the number and
refuses one that does not follow from its own evidence.

**The scheme is the paper's table, not a calibration of ours.** `TED_SCHEME_V1` carries the eight domains
of KRS-024 §4 with their decay rates: ai-ml 0.083, full-stack-development 0.060, digital-marketing 0.050,
ux-ui-design 0.040, research-analysis 0.030, software-architecture 0.028, legal-compliance 0.025,
strategic-management 0.020, each in months^-1. A domain the scheme does not publish is refused rather than
given a default rate, because a rate nobody published is a number with a scheme's authority and no source.

**The formula is §3.1.** `expertiseAt` evaluates
`E = E0 * exp(-lambda_d * inactiveMonths) * (1 + R * ln(1 + activeMonths / tau))` with `E0` in `(0, 1]`,
`R` in `[0, 1]` and `tau > 0`. The tests hold the paper's own boundary behaviour: no inactivity means no
decay, a longer absence is a lower score, and the score vanishes as the absence grows.

**Bounded recovery is enforced, not just described.** §5.2 says recovery above `E0` requires a formal TED
Refresh. This build clamps the score at `E0` unless the attestation declares a refresh, so renewed
engagement can arrest decay and cannot manufacture seniority. That is the corollary taken literally: an
attestation whose activity alone lifts the score is the inflation the bound exists to prevent.

**What the verifier checks.** The JWS signature and type (`seshat-ted-attestation+jws`); that the scheme id
and version the attestation names are the ones the verifier holds, since a rate table that changed
silently would move every score it touches; that the stated score equals the recomputed one; and,
optionally, that the attestation is younger than the verifier accepts. Each check is a named row in the
verdict, and the verdict is valid only when all of them pass. An attestation that is not one is refused by
name rather than thrown.

**What a reference issuer proves.** That the path exists: a scheme anyone can read, attestations that carry
their own inputs, and a verifier that recomputes instead of trusting a signature. It does not prove that a
scheme has been adopted or that any rate has been calibrated against observed careers. The rates are
KRS-024 §4's, and this repository has measured no decay.

### 12.42 Delegation: a signed grant, an action bound to it, and a local log (R-088)

KRS-028 §4.2 puts two burdens in one sentence: "every delegated action is cryptographically attributable to
its authorised scope", and "all delegated actions logged on-chain via the Open Agent Passport". Only the
first is a property this protocol can hold, and the row says so rather than letting the word "chain" do
work the code does not do.

**The grant.** A principal signs a grant naming the delegate, the authority layer (L1 immutable scope
through L4 executive, as the paper's hierarchy prints them), an explicit permission set and an expiry. The
scope is a list of `resource:action` pairs, exact match only: a wildcard is where scope creep lives, so
there is none. An empty scope is refused, because a grant that delegates nothing is a signature with no
authority behind it, and a grant with no expiry is refused too, because an authority nobody can withdraw in
time is not revocable.

**The action.** Every action is signed by the delegate and binds the hash of the grant it acts under. That
is what makes attribution cryptographic rather than asserted: an action cannot be moved to a different
grant, a party holding the grant and the action can tell which delegate acted under which authority, and an
action signed by anyone but the delegate is refused at issue and at verification.

**Scope creep is refused, not noted.** An action outside the permission set does not verify, and the verdict
carries a suspension signal. The paper answers scope creep with ACCORD suspension; this protocol says what
should happen and cannot make it happen, which is the same split as every other authority in it.

**Revocation and expiry.** A revocation names the grant's hash and the instant it took effect, so an action
taken before the revocation stays attributable and an action taken after it is refused. The grant's window is
checked against the moment the action claims it happened, not against the moment someone checks: a grant that
has since expired does not retroactively invalidate an action taken while it was live, and an action dated
after expiry is refused however long afterwards it is verified.

**Sub-delegation narrows.** A delegate may hand on part of its authority: the child scope has to sit inside
the parent's, and the child cannot sit at a more permissive layer than the parent. An L1 scope cannot be
sub-delegated at all, because the paper gives L1 no path out short of multi-signature confirmation.

**The log is a local hash-chained log, and that is its name in the code.** `LocalActionLog` chains entries so
a holder of the head can see that an entry was changed and in what order the entries came. It provides no
agreement between parties, no replication, and no protection against a writer who keeps two chains. That is
precisely what "on-chain" would add, and it is why R-088 is recorded as PARTIAL: attribution is met, on-chain
logging is not, and a hash chain is not a substitute for consensus.

### 12.43 The Exclusion Event, and the paper's two sentences about permanence (R-089)

KRS-037's enforcement pseudocode is explicit about EXCLUSION: the agent is excluded, the network is told,
contracts are finalised, the remaining value is distributed, the log entry is written permanent, the trust
certificate is invalidated, and `OpenAgentPassport.Revoke(agent)` is called. This section is that last call:
the intake that decides whether an event is an exclusion at all, and the terminal state it leaves behind.

**The paper contradicts itself, and the row says so rather than smoothing it.** §3.3's enforcement branch
writes `EXCLUSION, permanent=true`, and the sanction ladder in §5.1 labels the same state "إقصاء دائم"
(permanent exclusion). The same ladder also draws a Rehabilitation Path from Exclusion back to Compliant on
a pass. Both sentences are the paper's. This build takes the stricter reading, terminal until a
rehabilitation record exists, because a permanence that a fresh issuance can undo is not permanence, and
because the rehabilitation path is the paper's own route out.

**The threshold is the ladder's.** §5.1 moves from suspension to exclusion at `Drift ≥ 0.85 أو Type III`:
either the Drift Index is past the line, or the violation is the third collusion type, which excludes on
its type because it looks compliant from outside. `isExclusion` is that rule and nothing else; an event
below the line that is not Type III is refused at issue as a suspension wearing the wrong name.

**The authority has to be one the verifier names.** A signature that verifies against a key proves who
signed, not who may exclude anyone. `verifyExclusionEvent` takes the authorities a verifier recognises and
refuses an event from anyone else, naming the mismatch. A verifier that names no authority cannot accept an
exclusion from anyone at all: that is a configuration error, refused rather than treated as trust-nothing.

**The state is terminal in the data.** `applyExclusion` produces a record with no field a later call can
set back to active, and a second exclusion of the same subject is refused rather than layered on the first.
The only way out is `reissueAllowed`, which requires a rehabilitation record that names this exclusion's
hash, is signed by the authority that excluded, comes from an authority the verifier names, and says the
path was passed. No record, a failed outcome, another exclusion's record, or another authority's record are
each refused with the check that caught it.

**What this cannot do.** It cannot be the Institutional Alignment Layer. There is no drift monitor here, no
evidence adjudication, no broadcast, no contract finalisation, no value distribution, and no MIZAN
certificate to invalidate. What it can do is refuse an event that is not an exclusion, refuse one from an
authority the verifier does not name, and make the resulting state one that re-issuance cannot quietly
leave.

### 12.53 The Institutional Alignment Layer, and what it hands to an operator (R-089)

KRS-037 §3.4 gives the layer three engines in sequence: an Observation Engine that gathers evidence, a
Classification Engine that maps evidence onto the sanction ladder, and an Enforcement Engine that acts. This
repository now has the first two and the emission that starts the third: `src/ial.ts` classifies a reading
against §5.1's ladder, and when the ladder says exclusion it signs the event §12.43 verifies. The passport is
revoked on that event, which is what R-089 asks for.

**The boundaries are the paper's, not this build's.** §5.1 draws four: `Drift < 0.3` a warning,
`0.3 ≤ Drift < 0.6` a resource restriction, `0.6 ≤ Drift < 0.85` a suspension, and `Drift ≥ 0.85 أو Type III`
an exclusion. `LADDER_BOUNDARIES` carries them, the exclusion boundary is `EXCLUSION_DRIFT_THRESHOLD` itself,
and `sanctionTierFor` reads a violation off them and nothing else. The emitter calls the same `isExclusion`
the intake calls, so the layer cannot decide a violation is an exclusion while the verifier decides it is a
suspension. The paper's one aside about moving the figure - "REDUCE DRIFT_THRESHOLD temporarily" in the
circuit-breaker remedy - is a governance committee's emergency measure, and there is no function here that
moves it.

**Repetition and the circuit breaker are the ladder's other two edges.** `W -->|تكرار ×3| R`,
`R -->|تكرار ×2| S`, `S -->|تكرار أو عدم امتثال| E`. The paper gives the counts and not which occurrence is
the escalated one; this build reads three occurrences of a warning as an escalation on the third, because a
rule whose third repetition is still a warning gives three free ones, and §5.4's breaker pauses new sanctions
once `SuspendedAgents / TotalAgents > 0.20`, with exclusion exempt, as the paper writes it.

**It emits; it does not act.** §3.4's EXCLUSION branch does six things. Two are the protocol's: the event is
signed, and `applyExclusion` makes the passport terminal. The other four touch the world - the broadcast
reaches parties this process cannot name, a contract finalisation moves obligations, a distribution moves
money, and a MIZAN certificate belongs to a deployment - so `emitExclusion` returns them as
`EXCLUSION_OBLIGATIONS`, each with the paper's own call, and performs none of them.

**What the paper does not define, this build does not invent.** §2.2 defines the Drift Index as the mean of
`d(Behaviour, IntendedBehaviour)` over the observed set and says `d` is "defined via the Governance Graph",
which it never writes down. An index computed from a metric this repository made up would be this build's
number wearing the paper's name, so the layer takes per-agent drift readings and computes the network index
with the paper's own mean. `driftIndex` of no readings is `null`, not zero: a mean over nobody is not a
statement that the network is aligned.

**The ladder's second route names its evidence.** Repetition reaches exclusion with no violation past the
boundary, so an event on that route says so: it carries a `basis`, either `violation` or `repetition`, and a
repetition basis names the prior suspensions it rests on, each by the hash of its own signed record
(§12.54), with the rule that produced the exclusion. The verifier resolves every named record and checks the
rule against what they say, so an exclusion on repetition is a claim a reader can falsify. The two routes are
exclusive in one event: an event carrying a violation past the boundary and a repetition basis is refused at
issue and at the intake, because a reader could not tell which one the authority decided on.

### 12.54 The Suspension Record, and what an exclusion on repetition has to name (R-089)

The ladder's second route to exclusion is `S -->|تكرار أو عدم امتثال| E`, and it needs something a reader can
look at, or an exclusion on it is a claim about a history nobody can check. `src/suspension.ts` is that
something: a signed record by an authority that it suspended an agent, from when until when, on what drift and
evidence, and - once it knows - whether the agent complied. The record carries its own hash, and that hash is
what an exclusion names.

**A suspension record is checked the way every other authority in this protocol is.** The signature proves who
wrote it; `verifySuspension` also requires the issuer to be an authority the verifier names, and refuses a
record whose type is not a suspension record at all - an exclusion or a rehabilitation named as a prior
suspension is refused as not a suspension rather than as a bad signature. A verifier that names no authority
cannot resolve a suspension from anyone.

**What the intake checks on the repetition route.** Each named suspension must resolve; the record returned
must hash to the name the event gave it, so a verifier cannot be handed a different record than the one the
authority cited; it must verify against a named authority; and it must suspend the same subject, because
another agent's history is not this agent's. Then the rule: `non-compliance` needs at least one named record
that says the agent did not comply, and `repeated-suspension` needs at least one named suspension, which is
the ladder's "تكرار". The violation the event carries must be one the ladder suspends on - `0.6 ≤ Drift < 0.85`
and not Type III - because repetition escalates out of the suspension state and not out of a warning.

**What a verifier cannot check, and says so by refusing.** Whether the suspension happened. A signature proves
who wrote the record; a verifier that cannot resolve the named records is given no way to accept the event,
and `verifyExclusionEvent` throws a configuration error rather than treating an unresolvable chain as a count
to trust. A verifier that can resolve them has something to check against the authority that wrote it, which
is the most this route can offer and more than a claimed drift figure can.

### 12.55 MIZAN's belief store, and what a migration converts (R-062)

KRS-002 §4.2 defines an agent's belief about another as a Gaussian over a seven-dimensional type space in
[0,1]^7, one per (observer, subject) pair, seeded from what is public and updated after every interaction by
Bayes' rule. The paper makes that computable by keeping the belief Gaussian and giving the update as a Kalman
step: `K = Σ Hᵀ (H Σ Hᵀ + R)^{-1}`, `θ̂' = θ̂ + K(a − Hθ̂)`, `Σ' = (I − K H) Σ`. `src/beliefs.ts` is the store.

**The likelihood is the observer's.** `H`, `R` and the observed values arrive with the observation. A store
that invented one to keep the update turning would be manufacturing the thing it exists to record, so an
update carrying no likelihood is refused, and a belief that says it rests on observations while carrying none
is refused as a prior wearing an update's clothes. The mean is clipped back into the type space, which is the
paper's own indicator `1[θ ∈ [0,1]^7]`.

**A contradiction is kept, not resolved.** KRS-002 has no contradiction rule for beliefs; its only mention of
conflict is a theorem about guild and agent objectives in the pricing model. So the rule is this build's: an
observation whose innovation is more than `CONTRADICTION_SIGMAS` (three) standard deviations of the belief's
own innovation covariance is a different belief rather than a correction, and the store keeps both. A lookup
answers with the conflict named. A prior is the baseline and not a side of a disagreement, so a conflict is
two beliefs that both rest on observations.

**An observer who knows little is not contradicted.** The innovation covariance carries the belief's own
uncertainty as well as the observation's, so a vague belief cannot be contradicted at three standard
deviations: the whole type space lies inside them. That is a property of the rule, not a limit on it. What an
observer is entitled to say with confidence is bounded by what they know, and a store that let a vague belief
be overturned by a single reading would be treating ignorance as knowledge.

**Decay is the paper's exponential on the belief's confidence.** §4.4 gives `Exp(d,t) = Exp(d,t₀)·e^{-λ_d(t−t₀)}`
with a λ per domain for pricing expertise, and says nothing about a belief nobody refreshed. This build applies
the same exponential to the covariance, so an unrefreshed belief widens back toward its prior's uncertainty and
never past it. The rates are the paper's table: 0.693 a year for software engineering, 0.924 security, 0.578 AI,
0.231 law, 0.139 clinical medicine, 0.070 civil engineering, 0.035 general. "Never past it" is a property, not one worked example: a seeded generator drives two
hundred sequences of eight gaps each - different domains, beliefs already partly decayed, entries above and
below the prior's - and refuses any step where an entry leaves the interval between the belief and its prior.
The mutation that makes the exponential overshoot fails that test on the second trial, so the property is one
the test can catch rather than one it restates.

**A migration converts a count, not a claim.** `exportBeliefs` writes a bundle with a digest over exactly the
beliefs it holds; `convertBeliefs` places what the destination can and lists what it cannot with the reason -
an observer the destination does not name, a subject that does not resolve there - and refuses a bundle whose
beliefs do not hash to its digest. The migration gate names the observers it can see: itself, the source
network whose export it just verified, and any agent whose card it holds. Its admission record then carries the
count, the subjects, and the dropped list, so "converted" means a number rather than a word.

### 12.56 The base model, disclosed or withheld for a reason a reader can check (R-015)

KRS-006 §4.1 gives C2 two answers and no third: `disclosed`, or `confidential-justified`. This build had one
field, `base_model: string`, and a string can say anything - so `"confidential-justified"` passed as a model
name, and a refusal with no reason behind it was indistinguishable from a disclosure of a model nobody had
heard of. A MUST that a verifier cannot tell from a silence is not being enforced.

**A refusal is a record.** `base_model_disclosure.disclosure` is either `{ kind: "disclosed", model }` or
`{ kind: "confidential-justified", justification }`, and a justification names a `basis` from a closed set -
trade secret, safety, contract, law - gives the reason in at least 40 characters, names the party standing
behind it, points at evidence by hash, and sets the date the refusal is reviewed. The verifier reads all six
and refuses a refusal that is missing any of them. The bases are closed because "we would rather not say" is
not a basis, and each of the four is one a counterparty can argue with.

**The reason has to be the issuer's.** `asserted_by` must be the C2 credential's own `iss`: a reason
attributed to a party that did not sign the credential is not that party's reason, and a build that accepted
one would let the subject write its own excuse.

**The old field is read strictly.** A `base_model` holding a refusal word - `confidential`,
`confidential-justified`, `undisclosed`, `withheld`, `disclosed`, and the rest - is a refusal with no reason
behind it, and fails. Any other string is read as a disclosed model, so every passport written before this
rule still verifies and still means what it meant. The issuer's schema requires the block, so a C2 without
one cannot be issued here at all; the verifier's branch for an absent block is for a passport written by
something else.

**A presentation may keep it back.** A presentation can withhold `base_model_disclosure` as it can withhold
any claim, and the verifier reports the check `skipped` rather than failing: a claim that was not shown is
not a refusal. A passport, which must carry every disclosure of a layer it presents, cannot.

**An overdue review still verifies.** A refusal past its `review_by` passes, and the check says it is
overdue. The paper gives no consequence for a review that did not happen, and a verifier that refused one
would be inventing a rule; saying so is what a reader needs.

### 12.57 The monitor as a process, and what it does not re-issue (R-093)

§12.46 is the rule and §12.49's loop is the clock: `refreshDueAt`, `isRefreshDue` and `refreshed` say when a C7
layer is stale, and `LiveRefreshScheduler` ticks, refuses a clock that steps backwards, and remembers what it
produced. Neither of them is a thing that runs. `src/monitor.ts` is: it holds the monitor's key, issues a new
C7 credential on every refresh, hands it to a `publish` callback, and answers what it has done.

**It signs, and it does not re-issue anybody else's layer.** C7 is the network monitor's credential in the
papers' role model, so a refreshed C7 is the monitor's to issue. Re-assembling the passport around it is not:
the other layers belong to their own issuers and the update proof belongs to the subject's assertion key, so a
monitor that re-signed them would be forging them. The monitor produces the credential and hands it on; who
registers the re-assembled passport is the operator's, with the keys that re-assembly needs.

**The numbers are read, not believed (R-027).** KRS-006 §3.1 makes C7 the network's reading of an agent, and
R-027 says it must be produced by monitoring rather than asserted by the agent. A target that publishes
`GET`-able sources is observed by `observeLiveFeed`: `availability` is the share of those sources that answered,
`current_load` and `available_capacity` are the fractions the answering sources publish, and a target that
nothing answered for is a failed refresh rather than a signed assertion. The timestamp is the monitor's clock in
every case. A source whose own numbers contradict each other - a load above its capacity, a value outside
`[0, 1]`, a body that is not JSON - is refused by name, because a monitor that averaged a contradiction into the
layer would be signing a number nobody measured. What this cannot do is measure an agent's internals: it reads a
published surface, so an agent that lies on its own endpoint is lying to the monitor, and the report keeps
`answered` and `refused` apart so a reader can tell that from an agent nothing could see.

**Three routes, and no fourth.** `GET /health` answers liveness and whether the clock halted the loop,
`GET /status` answers what the last tick refreshed, what failed, what was skipped and how many passes have
run, and `POST /tick` drives one pass so an operator does not have to wait for the timer. There is no route
that registers a passport, because that is not a monitor's act.

**A publish that fails is reported, not fatal.** One agent's registry being down must not stop the other
layers being kept fresh, so a failed publish lands in the tick report and the loop carries on. A refresh whose
credential never reached anybody is not counted as refreshed.

**What it is not: a deployment.** Who runs a monitor, on what host, under what alerting, with what authority
to issue C7 for a given subject, is an operator's. This section is the process and the rule; running it is
the promise.

### 12.58 A suspension the registry imposes, and the lift it records (R-099)

R-099 makes non-disclosure suspend an agent automatically, and the registry had two states - revoked and
deactivated - and both were one-way. A suspension that cannot be lifted is a revocation wearing another name,
and a late form is not a capital offence.

**Three states, named apart.** `sanction` on a registry record is a suspension the registry imposed. It is
not the state R-032 added: a passport declaring itself `suspended` on its way out is the agent's own choice
and lives in `passport_meta.revocation_status`, while a sanction is imposed on an agent that did not choose
it. A record carries `revoked`, `deactivated` and `sanction`, and a reader can tell all three apart in the
listing, in the register at `GET /suspensions`, and in the log, which records `sanction-suspension` and
`sanction-lift` as their own entry types.

**A suspension stops what the agent may do now, not what it did.** The status list bit is set while the
sanction holds, so a verifier consulting it treats the passport as not valid; nothing about the sanction
touches the layers, the history or the identifier, and every credential the agent signed before it remains
verifiable. Both halves are held by a test rather than by this sentence: an agent's passport verifies, then it
is suspended, then a delegation grant it signed before the sanction still verifies against its own key while the
passport does not verify against the published list, and the lift makes the passport verify again
(`test/registry-suspension.test.ts`). A test that only checked the refusal would leave "and not what it did"
as prose.

**The lift is recorded.** `POST /suspend/lift` writes who lifted it, when, and on what basis - a filing or an
authority's decision - and a second lift is refused because there is nothing to lift. A state that flips back
with no record is worse than one that stays stuck.

**The MTP sweep.** `POST /mtp` records a filed quarter and validates the report against the paper's nine
blocks when one is attached; `POST /mtp/sweep` computes `transparencyObligation` for every record and suspends
the DIDs whose obligation says a suspension is required, with the reason naming the quarter. It lifts only the
sanction it imposed - a suspension an authority imposed for another reason is not cleared by a form arriving.
Both are the operator's, and the sweep is idempotent.

**Who may suspend and who may lift.** The MTP section of the paper says what must be disclosed and when; it
does not name the authority that suspends for a missing report. Where it is silent, the registry that holds
the record is the authority, and this is this build's reading: the operator or a configured guard, never the
DID the request is about. That rule is in the authority table rather than in each handler, because a route the
table does not name is a route `authorizeRequest` refuses for everybody - which is what these four routes did
until they were added to it, leaving the admin token as the only way to sanction anyone and refusing the
operator's own signed request. `POST /mtp` is the subject's own report or the operator's, `POST /mtp/sweep` is
the operator's alone because it acts on every record at once, and a subject can neither suspend itself nor lift
its own suspension. Each route has a signed-request test: the party the rule allows is accepted and a
registered agent the rule does not allow is refused with the rule's own reason.

**The bit cannot say which of three reasons set it, and the register can.** §12.59 is the other half.

### 12.59 What the bit meant: a signed register, and a verifier that can say "suspended" (R-099)

A status list carries one bit per DID and a registry sets it for a revocation, a deactivation and a sanction
alike. A verifier holding only the bit learns that the passport is not valid and nothing about why, which is
the worst of both: the agent cannot explain what happened to it and the verifier cannot tell a permanent
revocation from a suspension that will be lifted.

**The register is signed by the registry.** `GET /suspensions` serves `seshat-suspension-register+jws`: the
DIDs under a sanction, with the reason, the authority and the instant, signed by the registry that holds the
records. `verifySuspensionRegister` checks the signature and requires the registry to be one the verifier
names, because a register is a statement about somebody's sanction and a verifier that would act on one from
anybody can be told anything about anyone. A replica serves the register out of its checkpoint rather than
re-signing it, and a checkpoint that predates it answers that it has none rather than a stale one.

**A register is a statement about now, so it is read at one.** `verifySuspensionRegister` takes the verifier's
instant and refuses a register signed more than a day before it, or dated more than five minutes after it.
The signature proves who wrote it and says nothing about when it stopped being true, and the registry mints a
fresh register on every read, so an old one names suspensions that have since been lifted. The window is this
build's, not the paper's: a day is long enough for a verifier that caches a register and short enough that a
lift is seen.

**The register and the bit must agree, and the bit wins when they do not.** A verifier that holds a register
naming a suspension for a DID whose status list bit is clear fails the check and says so. The two disagree
because the register it holds is older than the list it read, and the registry's own current state is the list:
reporting a lifted suspension as a live one would be the same mistake as inventing a meaning for the bit,
made in the other direction.

**Two honest answers, and no third.** A verifier given the register and the registry's key names the
suspension and what it rests on: `suspended under a sanction, not revoked: <reason> by <authority> since
<instant>`, and the status-lists check that refuses the passport says the same thing so a reader sees why.
A verifier holding only the bit refuses and says it cannot tell whether that was a revocation, a
deactivation or a suspension. A verifier given a register without the key to check it refuses to guess and
returns a verdict saying so. The one thing neither does is invent a meaning for the bit, which is what the
next implementer would otherwise do differently.

### 12.60 The register a unique-possession claim is checked against (R-063)

KRS-006 §5.3 defines PUP as a ZK-SNARK whose statement is "no prior DID from the same source", checked by a
registrar against what it has registered. This section is the registrar's half: the record the statement is
about, without which the proof is a claim about the prover's own word.

**Two commitments, domain-separated, with the tags pinned.** The commitment is
`poseidon2(0x7365736861742f7075702f636f6d6d69746d656e742f7631, entropy, salt, device_key_hash)` and the nullifier is
`poseidon2(0x7365736861742f7075702f6e756c6c69666965722f7631, entropy, 0, 0)`, each with the first lane of the
permutation taken as the digest. The two constants are the ASCII bytes of `seshat/pup/commitment/v1` and
`seshat/pup/nullifier/v1` read big endian, so the tag is in the wire and a second implementation that derives
different bytes finds out against the frozen vector in `test/pup.test.ts`.

**The leaf states the pair, which is the claim the paper makes.** KRS-006 §5.3 asks for one statement over
`(entropy_source, hardware_binding)`. The fourth lane is the hash of the authenticator's public key - the key
the device-binding credential in §12.29 carries - so the register holds one commitment to the entropy and the
device together rather than two statements that happen to be presented side by side. `device_key_hash` is
`poseidon2("seshat/pup/device-key/v1", canonical JWK, 0, 0)`, it is a public input of the circuit, and a verifier
compares it with the hash in the binding it was given: a proof about one pair and a credential about another are
refused, and neither half can be swapped for another. A binding that states a hash other than the one its own key
hashes to is refused too, so the credential cannot be used to present a device it does not hold.

**One device key, one DID.** The leaf commits to the pair, so pair absence alone would let an agent present a
fresh entropy source with a device key it has already registered. The registry therefore records a second
index: `poseidon2("seshat/pup/device-nullifier/v1", device_key_hash, 0, 0)`, refused when it is presented twice,
exactly as the entropy nullifier is. An agent that is absent from this register twice over needs both a source
and a device it has not used here.

**The device binding this build checks is the C1's key, and the paper's is not checked at all.** KRS-006 §5.3
names a hardware binding, which §12.29 describes as an authenticator attesting that a key lives in a secure
element. Nothing here verifies an attestation chain, and nothing here can tell a key held in hardware from a key
in a file: the fourth lane is the hash of the verification key the agent's C1 carries, and that is the whole of
what the register and the circuit bind. So "one device, one DID" means "one key, one DID", and an agent that
generates two software keys is two devices by this rule. The paper's stronger claim - that the same physical
device cannot present two sources - needs the attestation §12.29 describes, which this build does not have; the
register is honest about the binding it enforces rather than reporting the paper's as enforced.

**Why Poseidon2 and not a hash of taste.** The proof has to recompute the commitment and every node above it
inside the circuit. nargo 1.1.0's standard library exposes `poseidon2_permutation` and no sha3, no sha256 and no
keccak; a hand-written keccak is tens of thousands of constraints and a hash implementation of our own in the
trusted base. A commitment the proof cannot recompute is a commitment that cannot be proved absent, which would
leave the register a record with no proof attached to it. Two earlier leaves exist and neither is readable: `PUP_LEAF_VERSION` 1
committed with `sha3-256`, and version 2 committed with Poseidon2 over the entropy and the salt alone, which is
not the claim. `PupRegister` refuses to open a register written under either version (the conversion would need
the entropy and the device key, which the register never held), and both vectors stay in the test file as
rejected fixtures rather than being deleted.

**One hash, not two.** A register that carried a sha3 commitment and a Poseidon2 commitment per entry would
have two fields that look like two views of one secret and are two independent declarations: the registry never
sees the entropy, so nothing could check they came from the same preimage, and the only circuit that could
would need sha3. The leaf is the commitment the proof is about, and there is one of it.

**The commitment is never the entropy, and the nullifier is not a second name for it.** A second DID on the
same entropy commits differently because of the salt, so the public set says nothing about which DIDs share a
source; the nullifier is the same whatever the salt, so the registry can refuse a second DID from a source it
has already seen. The registry never sees the source in either case.

**The registry can tell that a DID used a given entropy source; it cannot tell anyone which source.** That is
the trade, stated rather than implied: refusing a duplicate is a comparison against something the registry
holds, and what it holds is the nullifier. The circuit binds the nullifier to the same entropy the commitment
was built from, so a prover cannot present a nullifier unrelated to what it proved absent.

**The registry can tell that two DIDs share a device, exactly as it can tell that two DIDs share an entropy
source.** That is a second linkage and it is stated here rather than left for whoever reads the register next to
find: the device-key nullifier is derived from the hash of the authenticator's public key, so presenting the same
device twice is visible to the registry in the same way as presenting the same source twice. What it cannot tell
is which device, which DID, or whether two nullifiers belong to one agent. Both nullifiers are records of a
refusal rather than of an identity: what is held is that a value was presented twice, and the value is a hash of
something the registry never sees. The refusal is the only thing a duplicate check is for, and it is the whole of
what either index says.

**The register records when.** Each nullifier carries the instant it was added, because a timestamp cannot be
added later without ambiguity: an agent registered before this register existed is distinguishable from one
that never registered at all, and a proof can say which kind of absence it is showing.

**Sorted, so absence has neighbours.** `PupRegister` keeps the commitments sorted ascending by their
thirty-two-byte value and publishes a Poseidon2 Merkle root over `2^8` slots, empty slots as zero, each node
`poseidon2(left, right, 0, 0)`. Absence is shown by the two adjacent leaves that bracket the position, each
with its path to the root, and `verifyAbsence` checks the root the verifier names, the size, both inclusions
and the adjacency. A pair that is not adjacent is refused, because a gap is where a matching commitment could
hide. A register of more than 256 commitments is several registers, never a truncated tree.

**What the bracketing assumes.** That the leaves are sorted, which `sorted()` enforces when the root is
published. A register that published an unsorted tree could show a leaf absent that is in it, and no proof over
the tree would catch that: the root is the register's own claim about its contents. The proof is sound against
an honest register, and the sort order is auditable by anyone holding the published leaves, which is what the
set is for.

**The ZK half proves this statement against this root, and it is built.** `zk/circuits/pup_absence` takes the
register's root, its size, the nullifier and the device key hash as public inputs and the entropy, the salt and
both neighbours with their paths as private ones. It rebuilds the commitment from the entropy inside the circuit, binds the public
nullifier to that same entropy, checks both inclusions against the public root, and checks that the commitment
sorts strictly between the neighbours - on the big-endian bytes, because Noir refuses `<` on field elements and
the register's order is the order of its published hex. The circuit is 3257 ACIR opcodes; a proof is 14656
bytes, takes 0.53 s to 0.58 s to generate warm and 0.11 s to 0.13 s to verify, and the same witness with the
root moved, the nullifier replaced or the device key hash moved does not solve (`zk/scripts/measure-pup.mjs`,
`zk/test/zk.test.ts`). It has four public inputs: root, size, nullifier, device key hash.

**The two halves are one file.** `zk/circuits/pup_absence/Prover.toml` is the witness the circuit was executed
and proved with, written by `zk/scripts/pup-witness.mjs` from a register the protocol package built. The root
suite rebuilds that register from the same seeds and compares every field of the witness, so a change to the
leaf, the node, the depth or the sort order on either side fails a test rather than producing a proof about a
root nobody publishes.

**A registration carries a zero-knowledge proof, and the registry verifies it against a statement it builds itself.**
`POST /register` takes `pup: { proof, commitment, nullifier }` and refuses a passport without one. What the registry
checks is not a claim the caller wrote: it builds the statement from what it knows - its own register's root and
size, the DID the passport claims, the hash of the device key in that passport's C1 - and verifies the proof against
exactly those public inputs. The commitment and the nullifier are public values the caller sends and the proof is
about, so what the registry records is what the proof showed absent. A registry started without a verifier refuses
every registration with 503 rather than taking a proof on trust.

**The DID is one of the public inputs, and that is what closes the impersonation hole.** `did:seshat:<hex>` is
`sha3-256(entropy)` and nothing else, and the circuit recomputes that hash over the private entropy and asserts both
halves of the digest. A proof about a source that does not hash to the claimed DID cannot be produced, so a squatter
cannot prove that its own source is absent and then register someone else's DID. The first version of this gate
compared the statement's subject with the C1's DID and checked a binding signed by the C1's key, and both of those
are the caller's to write: the aggressive review of that commit found the hole, and this is what closes it. The
circuit's standard library has no `sha3_256`, so Keccak-f[1600] is written out in the circuit and checked against
known vectors.

**The empty register is a statement the circuit can make, not one the registry takes on trust.** A register that has
admitted nobody has the empty tree's root, and the circuit accepts `size = 0` only with no neighbours and with the
public root equal to that constant; the DID binding is proved in that branch too, so the first registration at a new
registry is not the one that skips it. A proof that brackets something is a claim about a register with something in
it and is refused whatever the size says, and the case never applies to a register that holds a leaf, even when the
proof carries the empty root.

**Replacing a record is not a creation.** The gate applies to a first registration, which is the one that creates
the passport. A registration that replaces a record this registry already holds is not a creation: the DID is in
the register already, and asking it to prove its own source absent would refuse every rotation of credentials it
is entitled to make. So the proof is required when there is no previous record and not when there is, and the
possession rule above still decides who may replace.

**The record and the register's entry are one write, and a refusal leaves nothing behind.** The nullifiers are
checked inside the same transaction that writes the record, so a registration that is told no - 409 for a source
this register holds, 409 for a device it holds, 409 for a commitment it holds - has written nothing. Before this,
the record was written first and the register's entry second, which meant a refusal could leave a record behind.

**A register can be full, and a store can be too old to have one.** The register is a tree of fixed depth, so a
registration against a full one is refused with 507 and the size it holds, before any proof is verified. A store
written before the register existed has none: it answers 409 with the state it is in rather than publishing the
empty tree, because an empty register tells every client that every source is absent and a missing register must
never say that.

**What a stranger can make the registry spend is bounded.** `/register` is unauthenticated and verifying a proof
costs about a second, so the route admits a fixed number of verifications at a time (four by default) and refuses
the rest immediately with 503 rather than queueing them, and one DID may ask a fixed number of times a minute
(ten by default) before it is answered with 429. `/migrate/admit` is bounded by the same gate: the operator's
token bounds who may ask, not how often. Refusals are logged with the route, the subject and the counts.

**The proving system is not a dependency of the protocol package.** An agent proves through a seam
(`setPupProver`, or `pupProver` on the client) and `zk/src/registry-proof.ts` is the implementation that ships here,
on the same terms as the verifier. The suite installs a stand-in that carries the right shape and no proof, because
a real proof costs about five seconds and proving every fixture registration would turn a six-minute suite into
hours: that stand-in is reachable only with `SESHAT_TEST_PUP=1`, and a production process refuses it. The tests that
matter for the binding use the real pair: `zk/test/pup-registration.test.ts` registers an agent with a real proof
and refuses the same proof with one half of the DID moved.

**What the gate does and does not buy.** It makes a registry refuse an agent whose source is in its own register,
which is what R-063 asks and what closes the squatting finding in `docs/SECURITY-REVIEW-ECONOMIC.md`. It does not
make two registries agree: an agent registered at another registry is absent from this one, and the proof is true
about a set that does not contain it, as the paragraph below says.

**What the claim is, and what it is not.** "Not in this register" - never "never used anywhere". An agent
registered at a second registry, or before this one existed, is absent from this root and the proof is true
about a set that does not contain it. This is the paper's own limitation rather than this build's: the proof is
only as complete as the record it is checked against, and §12.60 says so here rather than letting a verifier
infer more.

**A proof cannot be replayed as another claim.** The statement checks in §12.50 compare the statement in the clear
with the public inputs, and both are the caller's to write: a caller can move the window in one and the window in
the other, and the checks agree with each other. What refuses that is the proof, and the test says so rather than
trusting it: the same proof bytes with a rewritten window and rewritten public inputs are refused with "the proof
does not verify against the circuit's key", and the untouched proof still verifies. The same test is made for a
threshold: a `tasks-gt-N` proof made at three tasks, re-presented at nine with the public input and the statement
moved together, is refused by the proof. A verifier that answered yes to either would let a proof about a quiet
window, or a low threshold, speak for any window or threshold a caller named.

**The circuit is compiled by CI, not trusted as a committed artifact.** An artifact that is only ever committed
is an artifact nobody rebuilds: a constraint added to `main.nr` then sits in the source while the bytecode a
verifier runs keeps the old rules. That is how the absence circuit carried the one-sided hole through a green
job. The ZK job now installs the Noir toolchain, compiles every circuit, fails if `zk/artifacts` is not what the
circuits compile to, and runs `zk/scripts/check-circuit-refusals.mjs`, which hands the circuit a padding slot as
a neighbour and a one-sided proof whose neighbour is not the last leaf. Both are refused by a named assertion,
and the honest witness still solves - so the constraint is the thing that refuses them, not the helper that
builds the witness.

**And the reference string is pinned, not trusted.** A copy of the vendored bytes with one byte of the 128-byte
G2 file flipped is refused by the pins, naming the file and both hashes, while the untouched files are not
blamed for it. That is the check `zk/scripts/fetch-crs.mjs --verify-only` runs in CI, and it is also a test, so a
change to the pinning code fails a test rather than only a workflow.

### 12.66 What goes on a chain, and what cannot (R-088)

KRS-028 §4.2 asks that delegated actions be logged on chain via the passport. The whole log cannot go on a chain:
a chain charges for every byte it stores, forever, and an action log grows with every action an agent takes, so
"log everything on chain" is a requirement that prices an agent out of acting after a few thousand delegations.
The paper's sentence describes a property - a record the log's owner cannot change afterwards - and the ledger is
one way to get it, not the only one.

**The chain record is a commitment.** `issueActionLogAnchor` signs, with the passport's own key, the DID, the
log's head hash, its length, the ledger it was published to when an operator names one, and the instant.
`anchorCommitment` is the 32-byte value a chain transaction would carry: the hash of those claims, so the record
on chain names the head, the length and the DID and holds none of the log's content.

**This path has been exercised once, on a testnet.** One anchor transaction was signed, sent and mined on Base
Sepolia - `0x6cf41ec85a8029d3afd16d236d1a097bee07fae0cbc55595cac0efe8e95d61a7`, block 78479706, status success,
27,000 gas - and the record was read back from the chain's own bytes. That is evidence for the path and not for
the property: R-088 stays PARTIAL because what it waits on is a ledger the operator does not run and a third
party that orders the anchors, and a write to a public testnet supplies neither.

**And the path walked end to end, without a chain.** `scripts/delegation-reference.mjs` runs the whole thing
against the real modules - grant, action, attribution, scope creep, log, anchor, verification - and then tampers
four ways. Run at 2026-12-31T09:12Z it attributed the in-scope action to the delegate, refused `treasury:commit`
with the suspension signal, chained two entries, anchored head `f62a8aaf...` at length 2 with commitment
`96655fd4...`, and refused all four tamperings with a named reason: a rewritten entry (it does not hash to the
value it carries), a shortened log (1 entry against the anchor's 2), an entry added after the anchor (3 against
2), and an anchor about another subject's log (the subject check, not a missing key). `caught: 4`, `missed: 0`.
What it does not supply is the ledger: a script running on the operator's own machine is still the operator's own
machine, so this walks the path and leaves R-088 where it was.

**Anyone holding the record can check a log against it.** `verifyActionLogAnchor` checks the subject's signature,
that the log's length and head are the anchored ones, and that the log's own chain holds entry by entry. Three
tamperings are caught and named separately: a rewritten entry (it does not hash to the value it carries), a
shortened log (entries were removed after the anchor), and an extended log (an entry was added after the anchor -
a later anchor is how more is covered, never a truncated check that happens to pass).

**What a verifier can conclude, and what it cannot.** It can conclude that the log it was shown is the log that was
anchored, and that nobody extended or truncated it since. It cannot conclude that the agent never acted without
anchoring: an unanchored action leaves no trace on the chain at all, and an agent that acts and publishes nothing
is indistinguishable from one that did not act. That is the whole difference between tamper-evident and complete,
and it is the sentence an implementer would otherwise assume in the wrong direction.

**A second path: a transparency log, with the same records in it.** A party that will never be on the
chain still needs the same property, and a chain charges for every byte it keeps, so the log is a path
beside the chain rather than a replacement for it. `src/transparency-log.ts` appends the same
`AnchorRecord` - identifier, digest, instant - and the leaf's input is the canonical bytes of exactly
those three members, which are the bytes a chain transaction carries. Nothing is re-encoded for the log,
so a value anchored in one place can be looked for in the other without a translation step that could
disagree with itself.

The tree and the head are the registry log's, not a second implementation: `merkleRoot`, `auditPath`,
`verifyInclusion` and the tree head in `src/log.ts` are RFC 9162 over SHA3-256, and a log head here is
the same statement the registry's log makes - issuer, tree size, root, instant - signed with the log
operator's verification key, so one verifier path covers both. Every entry has an inclusion proof against
a head, and `verifyLogInclusion` refuses a proof whose size or root is not the head's.

**Witnesses are mutual monitoring, not self-attestation.** A head on its own is one party's word, and a
second signature by the same party does not make it two. So a witness key belongs to an operator and
cosigns the logs of *other* operators: a cosignature signs the head's digest together with the witness's
own DID and the operator it belongs to, so neither can be relabelled afterwards, and `verifyWitnesses`
takes the log's own operator and refuses any cosignature that belongs to it, naming the witnesses it
refused instead of counting them. Signing the head alone left the operator an unsigned field, and the same
signature moved from `own-operator-only` to `independent` by editing one member of the message.

**What a verifier asks for, and what it says when it does not get it.** A verifier states a threshold, and
a head is `independent` only when the threshold is met by cosignatures from operators other than the
log's own. A cosignature from a witness the verifier holds no key for is not counted and is reported,
because a threshold met by witnesses nobody configured is not a threshold. The verdict carries a
`strength`, and the other two values are said plainly: `below-threshold` when too few other operators
signed, and `own-operator-only` when the only cosignature is the log operator's own. The second is the
honest answer for a log whose operator has no peers yet - one party has signed its own log, and calling
that monitoring would be reporting a second signature as a second party. This build is in that position
today, and the verdict says so rather than implying an independence nothing supplies.

**Witnesses talk to each other, and a disagreement is evidence.** A witness that cosigns a head and tells
nobody is a witness a log can show one head and hide another from, so `src/witness-gossip.ts` is the other
half: each witness states, in its own signed message, which head it cosigned, which head it saw before it,
and the consistency proof between them. The message is a JWS by the speaking witness over that statement,
so nobody can put words in a witness's mouth, and a message whose signature does not verify is dropped and
counted rather than treated as evidence about anybody.

A verifier collects statements from several witnesses through a `GossipTransport` it supplies - this
package opens no sockets, and the transport is where a real one would go - and `compareWitnessGossip`
compares every statement, including two from the same witness: keeping only the newest per witness, by an
instant the witness writes itself, discarded exactly the evidence one witness's fork produces. Two statements agree when they name the same head, or when the longer one carries a proof
that it extends the shorter one. Everything else is a `WitnessConflict` with a named kind: two roots at one
size, a longer head with no proof from the shorter one, a longer head whose proof does not hold, or two
statements about different logs.

**A conflict is a record, not a warning.** The conflict carries both statements whole, signatures included,
so a third party can check them without trusting whoever handed the conflict over; `publishConflict` signs
that record and `verifyConflictNotice` checks the notice. A verdict that said "something looks wrong" would
be worth nothing, and two signatures that cannot both be true are worth everything.

This is not the registry gossip of §26, which carries registry heads between configured monitors. A
witness here is an operator watching another operator's log, and what its message adds is the previous head
and the proof, which is what makes growth checkable rather than assumed.

**A checkpoint is what ties the two paths together.** The head's digest goes on a chain every so many
entries or every so long, whichever comes first (`checkpointDue`), and that one transaction covers every
entry under the head. That is the difference in cost: the chain pays once per checkpoint instead of once
per record, and a party that will never be on the chain is covered by the same checkpoint as one that is.

**The verdict says which attestation answered.** `AnchorCheck` and `Anchor` carry `attestedBy` - `chain`,
`log` or `local` - and the three implementations set it, so a verdict reports the attestation that was
actually made rather than one a reader assumes. `checkpointTreeHead` and `verifyCheckpoint` refuse an
anchor that is not a chain's, with the reason saying so: a log's own word is not a chain's, and no path
here lets a log entry be reported as a chain entry. `verifyCheckpointCovers` keeps the two answers apart
in one verdict: an inclusion proof under the log's signed head is `attestedBy: log` even when it holds,
and only a checkpoint the chain actually carries makes it `attestedBy: chain`.

**Rollback and forks.** A verifier that has accepted a head refuses a smaller one (a log hiding entries
it published) and refuses two different roots at the same size (a fork). A longer head is not accepted on
its word either: it must come with a consistency proof, RFC 9162 §2.1.4, and `verifyConsistency` walks it
from the old root to the new one and refuses unless both ends land. So the three ways a log can move are
each answered: `consistencyPath` and `verifyConsistency` for growth, a refusal for going backwards, and a
refusal for two roots at one size. A checkpoint then refuses to write a head that does not prove it
extends the one before it, which is what stops a fork from becoming permanent by being the head that got
on chain.

**What this does not do, and why the row stays partial.** It does not put a third party between the parties. An
operator that publishes an anchor and then rewrites the log is caught by anyone who kept the anchor, but nothing
here makes the operator publish, and nothing stops them publishing two anchors to two ledgers. Consensus and
ordering by a body the parties do not control are what a ledger adds, and this package cannot supply them.

**The decision, stated rather than implied.** Read as "delegated actions are tamper-evidently published", the
requirement is now met: the action log is hash-chained, its head and length are signed by the passport and
published as a 32-byte commitment, and any holder of that commitment can tell whether the log they were given is
the log that was anchored. Read as "on chain", it is not met, because there is no ledger here that the operator
does not run. The row says both, and stays PARTIAL on the second reading rather than claiming the first.

### 12.67 A creator on record is not dropped at renewal (R-094)

KRS-000 FR-009.4 asks that the passport be renewed every 90 days with a signature from the creating professional.
The paper also says, elsewhere, that the agent is self-sovereign (the two sentences contradict each other),
and this build reads the second sentence as the one that decides what an agent can do
alone: a renewal that depends on a party the agent may not control makes a passport lapse for reasons outside the
agent's hands, which is the opposite of what a 90-day renewal is for.

So the rule this build enforces is narrower than the paper's sentence and stronger than ignoring it. **Where a
creator is on record - the passport carries `creator_attestation` - a renewal must carry a fresh attestation from
that same creator**, and `renewPassport` refuses three things: a renewal with none, which would drop the creator
silently; an attestation from a different creator, because a renewal replaces a signature rather than choosing a
new one; and one whose `iat` is not later than the attestation it replaces, because a renewal needs a signature
made for it rather than the one it is replacing. The attestation's signature is checked where every issuer's is,
by the verifier, against the creator's card.

**Where no creator is on record** - a self-created agent, or one whose creator never attested - the subject's own
signature is the whole statement, and the renewal carries `creator_attestation: null`. This build does not invent
a creator for such an agent, and the row says so rather than reading the paper's sentence as satisfied.

### 12.65 A schema change, its attestations, and the count a verifier can check (R-073)

The charter asks that a change to the passport schema or the API carry a 75% supermajority of a DAO. This build
cannot decide who the DAO is: a population is a membership list somebody maintains, and a protocol that invented
one would be naming the governors of somebody else's project. What it can do is make the count a fact rather
than a claim.

**A change carries its approvals.** `SchemaChange` names the version it would publish, the sha3-256 of the
document, the version it replaces, its proposer and its instant, and carries an optional list of attestations.
`schemaChangeHash` hashes the claims and not the approvals, so an approver approves exactly one change: an edit
after the signature is a different change with a different hash, and the attestation no longer counts.

**An attestation is the approver's own statement.** `attestSchemaChange` signs, with the approver's key, the
change's hash, the population's DID and the population's size. Nothing about it is the proposer's to write.

**The verifier supplies the electorate, as a list.** `countAttestations` takes the population the verifier
recognises - its DID, its name and its members' DIDs, not a number - a key resolver and optionally a threshold,
and counts. The size is the list's length. It refuses an attestation that does not verify, is for another
change, names another population, was signed for another population size, or is signed by a DID the list does
not name, and every refusal carries its reason. The membership check is the one that matters most: a count that
takes a size and not a list counts anybody with a key, so one stranger with a resolvable key is one vote towards
a supermajority of a body they do not belong to. The size check stays because a change must not be approved by
an electorate chosen after the vote. One member is one vote: a second attestation
from an approver already counted is refused and named, so a proposer cannot reach a supermajority by signing the
same approval twice. `needed` is `ceil(size * threshold)`, and the verdict carries the count, the size, the
number needed, the approvers by DID and every refusal with its reason.

**`verifySchemaChange` answers two questions separately.** Whether the change is the proposer's (a signature over
it), and whether it carries the share (the count). A change that is properly signed and short of the rule is a
change that was proposed and not approved, which is a different thing from a forged one, and the verdict says
which.

**The gate is on the publishing path, not beside it.** `seshat schema publish --dir <tree> --path <file> --document
<file> --change <jws> --population <json> [--keys <json>]` is the command, and `publishSchemaDocument` is what it calls:
the change verifies and carries the share, the digest it approves is the digest of the bytes that are written, the
`$id` it names is the `$id` in the document, and the version it replaces is the version on disk. Nothing is written
until all four hold, and a change that fails any of them writes neither the document nor a change record. Each
published document leaves a record under `CHANGES/<digest>.json`, carrying the signed change and the digest it
approved, so the approval outlives the process that checked it.

**The tree check verifies the signature; the publish path verifies the share.** A file under `CHANGES/` is an
approval only if the proposer's signature over the change verifies and the change's claims are the ones the record
names. `verifySchemaTree` asks that question, which a tree can answer without holding the electorate; a record that
does not verify is reported as unverified and approves nothing, and a record whose signature could not be checked at
all is not read as a pass. `publishSchemaDocument` asks the second question - the share - with the population the
verifier names.

**The baseline is generated, and the build checks it.** The documents already in this tree were published before
this rule existed, and a rule cannot retroactively approve them. `docs/schemas/GOVERNANCE-BASELINE.json` is the
list of them: one entry per digest, with the `$id`, an `origin` and the instant the rule took effect, written by
`scripts/schema-baseline.mjs` from the tree rather than by hand, and carrying an existing entry's date forward so
regenerating it changes nothing. `origin` is `pre-rule` for a document that was published before the rule and
`approved` for one whose bytes a change record carries, and the two are never written as each other: **the thirteen
documents that predate this rule were accepted as they stand by the maintainer of this tree on the date the rule took
effect, and that acceptance is not a signature by anyone over them.** An entry that says `approved` with no verified change
record behind it is drift, not a claim this build lets stand.

`since` is `SCHEMA_RULE_EFFECTIVE_AT`, a constant in `src/schema-publish.ts`, and a `pre-rule` entry dated anything
else is drift: a tool that chose the date could call any document pre-rule, so the date is not the tool's to choose.
The generator adds a document the baseline does not already hold only when the operator names its digest
(`--adopt <digest>`), so running the tool cannot bless a document that appeared after the rule. The default mode of
`scripts/schema-baseline.mjs` is the check, and the check regenerates the baseline and compares it with the file on
disk byte for byte; writing is `--write`, explicitly.

**A record's signature needs a key, and the keys are published with the records.** `CHANGES/KEYS.json` maps a `kid` to
the approver's public JWK, and both the check and the publish path resolve keys from it; the CI step passes it
(`node scripts/schema-baseline.mjs --keys docs/schemas/CHANGES/KEYS.json`). Publishing a document is therefore two
steps and two files: `seshat schema publish` writes the document and `CHANGES/<digest>.json`, and then
`node scripts/schema-baseline.mjs --write --keys docs/schemas/CHANGES/KEYS.json` re-records the baseline, after which
the document, the record and `KEYS.json` are all committed together. Without the keys the check reports the record as
unverified rather than passing it, which is the refusal a reader can act on. `KEYS.json` ships empty, so the first real
publish stays red until somebody puts the approvers' JWKs in it: that is the intended state, and it is why the file is
in the tree rather than in a deployment note.

**The Python implementation reads neither the baseline nor the change records.** Its schema tree is a copy of the
documents, and the CI step that compares the two trees excludes `GOVERNANCE-BASELINE.json` and `CHANGES/` for that
reason: the rule governs publication in this repository, and a second implementation that carried a copy of the
baseline would be asserting an approval it never checked. `verifySchemaTree` treats a document as covered when a change record approves its
digest or the baseline names it, and names every document it cannot account for; `baselineDrift` adds the other
direction, so a baseline entry that no longer matches a document, or that names an `$id` the document does not,
is drift too. The build runs `node scripts/schema-baseline.mjs`, which is the check (there is no `--check` flag: the
default is the check and `--write` is the other mode), so a schema edited by hand without a
change record is a red build rather than a quiet change.

**What this does not do.** It does not know whether the list it was handed is the right one - that is the DAO's
record - or whether the body that voted is the body the charter means. Who governs changes to these schemas is
therefore a question about this project rather than about the protocol: the gate makes an unapproved change
visible and refusable, and it cannot make the electorate the right one. The row says both.

### 12.64 Two registries, and what the wire between them proves (R-059)

§12.28 describes a transfer as four signed objects and a gate that runs them in order. That was exercised against
two in-process objects, which proves the sequence and not the federation: a replication or federation claim that
has only ever run against one instance is a claim nobody has tested.

So there is a test that boots two registries on their own directories and their own ports, with no shared store,
and drives the transfer between them (`test/federation-transfer.test.ts`). The agent registers at the source and
nowhere else; the destination answers `404` for it before the transfer, which is the state the transfer changes.
The source signs the export with its own registry key, and the destination checks that export against the
source's card **fetched from the source's `/card` route** - not against anything the request carried. A
destination that is handed the wrong card refuses: an attacker who runs their own registry and presents its card
gets a signature that does not check out, and an export signed by the destination itself cannot speak for the
source either, because the card decides who signs.

**A replica cannot sign as the primary, and the test says why in the only way that is checkable.** A replica is
started against a primary and publishes the primary's card byte for byte - the same `c1_credential` the primary
serves - because what it serves is the primary's signature rather than one of its own. And its directory holds no
registry key file at all: a registry that has nothing to sign with cannot sign as anybody, which is a stronger
statement than a policy that says it should not.

**What the wire still does not prove.** This test drives the transfer up to and including the source's export
and the destination's verification of it. The intent, the calibration and the admission are the subject of §12.68,
which puts the rest of the transfer on the same wire. A real platform on the other end and a real L3 stay the
operator's, which no test here can supply.

### 12.68 The intent and the admission between two registries (R-059)

§12.64 put the export on the wire and left the other three phases as function calls. A destination that can only
be handed objects by the process that built them has not federated with anything, so the transfer now runs as
routes between two registries that share no store (`test/migration-wire.test.ts`).

**The intent is recorded by the network the agent is leaving.** `POST /migrate/intent` takes the intent the agent
signed and the export it names, and checks four things before it writes anything: the export verifies against this
registry's own card, the export was signed by this registry, the intent's agent is one this registry holds, and
the network the intent says the agent is leaving is the network the export came from. The intent's signature is
checked against the card the registry already holds for the agent, not against a card in the request.

What comes back is the ledger's receipt: the sequence number, the head and the signature, from
`FileMigrationLedger` at `<dir>/migration-ledger`. The same intent recorded twice is one entry and one receipt,
because an append-only chain that grew a second entry for a retried request would say two migrations were asked
for. `GET /migrate/record/<intent hash>` serves that receipt, so a destination takes it from the source rather
than from whoever asked for the transfer.

**The admission is the destination's act, and it is the operator's.** `POST /migrate/admit` requires the admin
token, because admitting an agent makes this registry the home that speaks for it: its status list carries the
bit, and this registry's word is what a verifier will read about the DID. The route fetches the source's card and
the ledger's receipt from the source over the wire, so a caller cannot hand the destination the proof that its own
package is good, and it refuses a receipt whose ledger is not the registry whose export it is checking.

**No card comes from the caller.** The cards the four phases are checked against are the destination's own
records, the source's card fetched above, the passport's own C1 for the subject, and - for each DID the imported
history names as a witness - that party's card fetched from the source's `/card/<did>`. A witness the source does
not hold is refused by name rather than admitted on a card the package carried. The distinction matters because a
card is what a signature is checked against: a caller who can name a witness's key can have a history it wrote
verify, which is the whole of R-062's first preservation turned into a formality. A package that carries `cards`
anyway has them ignored, and the test sends one to say so.

Then the four phases run as §12.28 describes, with this registry's own key signing the admission and the
destination's cards filling in the passport check. When they hold, the agent's passport is registered through the
same path a first registration takes - shape, subject, document, proof of possession, a proof of unique
possession against this destination's register, one home, a status bit -
because a migrated record is a record this registry has to be able to speak for, and a second path with weaker
checks would be a second kind of record. The passport the destination registers is the one the source exported,
re-homed: `home_registry` and the status entry are the destination's, and `passport_hash` is unchanged, which is
what lets the export name a passport the destination can present. A registration that refuses after the phases
held is answered as a refusal, with nothing admitted: this registry signs an admission only for a record it then
holds.

**What the destination keeps.** The record, and the admission anchored by its hash, so the registry holds the
object a reader would ask for rather than a summary of one. A verifier that has the admission can check it against
the destination's card, and it names the export, the intent, the calibration and the passport hash the record
carries.

**What is still not on the wire.** The calibration is the destination's own oracle's statement, issued where the
oracle runs and verified by the destination against the oracle's card; the reference oracle's HTTP surface is
read-only by design, and a write route that accepted calibration requests would be a second ingestion path. So
phase three is a statement the destination already holds rather than an object fetched from a third party. A real
L3 and a real second platform remain the operator's, as §12.64 says.

### 12.69 A deadline the caller states, and one the library does not guess

Every client in this package sends a request under a deadline, and a request that names none used to get five
seconds: a policy for a client reaching a registry across the internet. It is not a deadline a test that starts a
server on loopback should be measured against - on a loaded runner a healthy local server can take longer than a
fixed number, and a suite that fails there is measuring the machine rather than the claim it was written for.

So the ceiling is a value the caller's environment states. `defaultTimeoutMs()` reads `SESHAT_HTTP_TIMEOUT_MS`
when the request is made and falls back to five seconds when the variable is absent or is not a number of
milliseconds; a caller that passes `timeoutMs` is unaffected, and no assertion about timing is weaker for it.
The test fixtures set the variable once, to the suite's own network budget, so every request in the suite that
names no deadline is measured against the number the suite chose.

### 12.63 The suite a DID method has to pass (R-067)

R-067's last half is registration, and a method name belongs to a standards body: this repository cannot grant
one. What it can do is have the suite ready, because registering a method means showing it satisfies the
requirements a method has to satisfy, and a suite written after the registration is a suite written to fit
whatever the implementation turned out to do.

**The adapter a deployment hands over.** `src/did-method-seshat.ts` is that adapter for this method:
`seshatMethodUnderTest` takes the DID the deployment holds and the resolver it uses, and refuses two ways of making
the suite meaningless - a known DID that is not `did:seshat`, and an "unknown" DID that is the known one, which the
suite would resolve and report as a pass. The submission is the report that run produces, against the deployment's
own resolver rather than a fixture's.

`runDidMethodConformance` takes an adapter - a method name, one DID it holds, one it does not, one string that is
not a DID, a resolve function and optionally a deactivate - and runs ten checks, each naming the requirement it
comes from: the identifier matches the generic DID syntax and names the method under test; a resolution result
carries a document, resolution metadata and document metadata; a successful resolution names its media type; a
DID the method holds resolves to a document whose `id` is that DID and whose `@context` includes the DID Core
context; verification method ids and controllers are absolute and inside the DID's namespace; service ids are
absolute; resolving the same DID twice gives the same document; a DID the method does not hold is `notFound`
with no document; a malformed DID is `invalidDid` rather than `notFound`; and a deactivated DID resolves to no
document with `deactivated: true` in its metadata.

Every check runs even after one fails, because a method that gets one thing wrong usually gets two wrong and a
report that stops at the first has to be run twice. A skipped check is counted separately from a pass, and this
build's method now runs all of them: it offers deactivation, so the tenth check runs and passes.

**What a deactivated DID resolves to is the standard's answer, not this build's.** W3C DID Resolution's Resolve
algorithm, step 5.2, is normative: a deactivated DID resolves to `didDocument: null`, with `deactivated: true` in
the document metadata, and the resolution metadata names nothing for that branch. This build used to return the
document with the flag beside it, on the reasoning that a caller should learn the agent was deactivated rather
than that it vanished. The reasoning was not wrong and the answer was: a protocol does not keep its own reading of
a MUST because it reads better. The assertion that required the old answer was changed with it, and the comment in
`test/deactivation.test.ts` says why. What the old behaviour was for is not lost, because `deactivated: true` is
what distinguishes this from `notFound`, which returns no document metadata at all. The exact shape is pinned in
`conformance/vectors/did-resolution-deactivated.json`, so a second implementation cannot pass with a different
answer, and the Python implementation checks it.

**One window this does not close.** A resolver caches answers (R-052), so a DID deactivated after this resolver
accepted a document keeps resolving to that document until the entry expires; a caller that deactivates a DID has
reason to doubt what it was told and clears the cache. The TTL is the bound, and it is stated rather than assumed.

**What the suite does not test.** How the method stores or updates its documents. A suite that reached into that
would be testing one implementation rather than the interface. A method that passes is a method a generic DID
resolver can call; it is not a claim that the method is good.

This build's `did:seshat` method passes: nine checks pass and the deactivation check is skipped, which is the
whole of what a resolver can be held to from outside (`test/did-method-conformance.test.ts`). Three adapters that
get something wrong are run as well - a document about another DID, `notFound` for a malformed identifier, and a
method name that is not one - and each fails the check it should.

### 12.62 What the possession proof actually catches (R-066)

§12.51 splits the paper's `1 - (1-p1)(1-p2)(1-p3)` into three mechanisms and puts `p1 = 0.95` on proof of unique
possession. §12.61 showed that the arithmetic is exact and the independence assumption is not. Neither said what
`p1` is: it was the paper's figure, carried, while the mechanism it describes did not exist in this tree.

It exists now (§12.60), so `p1` can be measured instead of quoted, and the measurement says what the formula
cannot. **The catch rate is not a property of the mechanism; it is a property of what the adversary reuses.** An
attempt that brings an entropy source the register already holds is caught every time. One that brings a device
key the registry already holds is caught every time, by the index that exists for it. One that brings a fresh
source and a fresh device is caught by nothing here: the register has never seen it, and a pair-absence proof
about it is true.

`runPupAdversary` runs that: honest entries are registered, then attempts arrive with stated shares that reuse a
source, reuse a device, or bring both fresh. Measured over 20,000 attempts at seed 7: reuse the source and 20,000
of 20,000 are refused; reuse the device and 20,000 of 20,000 are refused; bring both fresh and 0 are; reuse each
with probability one half and the rate is 0.75265, which is `1 - 0.25` as it should be. The three cases are
reported separately rather than averaged, because an average depends on the mix and the mix is the adversary's
choice.

**What a deployment measures, and what it still does not.** On 31 December 2026 a probe ran against a throwaway
deployment of this image - `seshat-sybil-probe`, its own volume, destroyed after the run - with
`scripts/sybil-probe.mjs`: five attempts, four honest registrations (the fifth hit the register's own limit of ten
registrations in sixty seconds per key, which is `p2` observed rather than assumed), and four attempts to build a
second identity from an entropy source the deployment already held. All four were refused before a possession proof
existed - "the DID's first half is not the hash of this entropy" - so the register never saw a duplicate commitment.
Re-registering the same identity was accepted four times, which is idempotency and not an escape. What this does not
measure is `p1` against an adversary who does not reuse the identifier's own entropy, and `p3` is still the paper's
figure; the row stays partial on those two.

At the half-and-half mix the measured `p1` is 0.7527, and the combination with the paper's `p2` and `p3` gives
`epsilon = 4.9e-4` instead of `1e-6`: it no longer meets the target. At a mix where the adversary brings both
fresh it is `p1 = 0` and the combination is `p2` and `p3` alone. What the paper's 0.95 describes, then, is an
adversary that reuses something in almost every attempt, which is an assumption about the adversary and not a
measurement of the mechanism.

### 12.61 The adversary, run rather than argued about (R-066)

§12.51 computes the paper's combination and names which mechanism each `p` belongs to. The arithmetic is exact
and the assumption under it is not: three mechanisms that fire for the same reason on the same attempt are not
three mechanisms. `runAdversary` simulates attempts and counts what escapes, so the assumption can be seen
failing instead of being asserted.

**The model, stated rather than implied.** Each attempt draws a common cause with probability `correlation`.
When the common cause decides the attempt, all three detectors fire on one draw - the adversary's duplicate
looks the same to each - and the attempt escapes only by passing the strictest mechanism. Otherwise each
detector draws independently at its own `p`. `correlation` 0 is the theorem's world; 1 is an adversary whose
every duplicate is one signature.

**What it measured, at the paper's own parameters.** Independent, the simulation reproduces the formula: at
`p = 0.5` for all three, 200,000 attempts gave an escape rate of 0.1266 against 0.125 expected. At the paper's
`0.95 / 0.99 / 0.998`, two million attempts produced no escape, which is consistent with one in a million and
does not measure it. With a common cause deciding half the attempts, 200,000 attempts gave 1.08e-3 - a thousand
times the theorem's figure - and with the common cause deciding all of them, 1.98e-3, which is `1 - p3`: only
the strictest mechanism was left doing any work.

**What that means for the requirement.** The target `1 - 10^-6` holds in the world the theorem assumes and
does not survive a shared cause. The row carries the measured number rather than the promised one, and says
that defending the independence assumption is what the paper does not do and this build cannot.

**It measures no `p`.** `p1`, `p2` and `p3` stay the paper's figures, and the mechanisms are the paper's three.
What the simulation measures is how much the answer depends on an assumption, which is a different question
from how often a real detector catches a real adversary.

### 12.44 A science record whose rates are computed from its own contributions (R-081)

KRS-008 §9.4 prints the C6 block: per contribution a type (literature-review, hypothesis, experiment,
analysis), a domain, a hypothesis, an outcome of confirmed, refuted or inconclusive, a reproducibility
score, the discovery value at submission, an L3 record and a date; and four aggregates - hypotheses
verified, hypotheses contributed, the mean reproducibility and the novel hypothesis rate. `src/science.ts`
issues that record and makes the aggregates follow from the contributions rather than from whoever
assembled it.

**What the institution measured and what it was given.** The one number here that cannot be computed is
per-contribution novelty: GRATIS defines `Novelty(h) = 1 - max SemanticSim(h, H)` over a corpus, and this
repository has no corpus. So every contribution carries its novelty with its provenance, `measured` or
`supplied`, the record counts both, and a verifier refuses a contribution that does not say which. A reader
can see how much of a published novelty rate rests on numbers the institution was handed, which is the
difference between a rate and a claim.

**Where the paper is silent, the record says so.** KRS-008 does not say which contributions the
reproducibility average covers, what novelty counts as novel for the rate, or what separates the four tiers
it names. This build averages every contribution, publishes the novelty threshold it applied in a field
beside the rate, and carries a sentence saying the threshold is this build's default because the paper
states none. The tier is the issuer's declaration, validated against the four the paper names and not
derived from a formula the paper does not give.

**The verifier recomputes.** `verifyScienceRecord` checks the signature and type, validates every
contribution, recomputes all four aggregates plus the provenance split from the contributions the record
publishes, and fails with the field that disagrees. A record signed by the right key with a better rate
written into it is caught by the recomputation, not by the signature.

**What this cannot do.** It cannot be the verification market: no VRA agent re-runs an experiment here, the
citation count behind the paper's ImpactFactor does not exist, and the ZK opacity of hypothesis text needs a
proving system this repository does not have.

### 12.45 An institutional passport for companies (R-090)

Pyramid Network PRD v3.0 §4.10 prints a second passport block, for companies: a `did:kemet:pyramid:` DID, a
type of Flash or Permanent, a crystal count with an average quality, a CHS history of trend, peak and
current, affiliated guilds, a metamorphosis lineage, a green status of carbon tier and net CO₂, and a UBC
standing of contributor or beneficiary. `src/institutional.ts` carries that block and checks the invariants
the block itself implies.

**What the diagram states, and therefore what is enforced.** Metamorphosis is marked `Flash_Lineage if
Permanent`, so a flash company carrying a lineage is refused and a permanent company without one is
refused: that is the only structural rule the PRD prints, and it is the one that decides what a company is.
`CHS_History` names a peak and a current, so current above peak is refused. The two enums are two-valued,
exactly as printed. `Crystal_Count` is a count and an average, so the total is a whole number and the
average lies on the scale this build fixes at `[0, 1]`.

**What the paper does not say, and this build does not invent.** The PRD does not say what `Avg_Quality` is
measured on, what `Trend` is a trend of or in what units, what a `Carbon_Tier` may be, or what the bounds of
a CHS are. Each of those is carried as the issuer states it, typed only as far as the diagram types it. The
`[0, 1]` quality scale is named as this build's in the refusal message itself, because a validator that
silently invented a scale for a number the paper leaves open would be the plausible table the papers have
already caught once.

**The same machinery, two kinds of holder.** An institutional passport is signed, verified and refused by
the same pattern as the agent passport, and the verifier re-checks every invariant from the claims rather
than trusting the issuer's own assertion: a passport that was valid when signed and carries a field the
block contradicts is refused on re-check, with the field named.

**What this cannot do.** It cannot make a company exist, and it cannot check the facts. A signed
institutional passport says an institution asserts this crystal count, this CHS history and this green
status; it does not check them against a crystal network, a history or an audit. That is the same division
as everywhere else in this protocol: it carries claims and refuses contradictions, and the party behind the
claims is the party.

### 12.46 Refreshing C7 every five minutes (R-093)

**The clock is `startLiveRefresh`.** `src/live-scheduler.ts` is the loop that was missing: it asks its
targets for their live layer on every tick, refreshes the ones whose window has closed, hands the new layer
back to the caller to sign and store, and reports the ones that were inside their window. It is a component
an operator runs, in the same sense that the reference oracle's cycle is, and it decides nothing about who
may issue C7: the caller's `refresh` callback signs, because the key that signs C7 belongs to the party the
papers give that layer to.

**What the loop refuses.** A clock that steps backwards halts it, because a refresh stamped by a clock that
went back would either be a rollback (`refreshed` refuses that) or, worse, a timestamp a verifier comparing
against its own clock still reads as fresh. A tick for an instant the clock does not read is refused, so a
timestamp cannot be written by hand. One target whose refresh throws is reported by name and the others are
refreshed anyway: one monitor's bad reading is not a reason for every other layer to go stale. And the loop
remembers the layer it last produced for a target, so a caller that forgets to write the new layer back into
its own state does not get the same claim signed twice in one window.


KRS-000 FR-009.3 says the live operational layer refreshes automatically every five minutes. The verifier
already refused a stale one (§12's `live-freshness` check, `LIVE_FRESHNESS_SECONDS`); nothing produced the
next layer. `src/live-refresh.ts` is that end of it: when a refresh is due, what the refreshed layer is, and
what makes a refresh a refresh rather than a rewrite.

**A refresh moves the timestamp strictly forward.** A layer re-signed at the same instant is the same claim
wearing a new signature, and one signed at an earlier instant is a rollback that would make a stale layer
look fresh. Both are refused, with the two instants named.

**The timestamp is the refresher's, not the caller's.** It comes from the clock the caller passes in, and an
update that tries to set it is refused, so an update cannot claim an instant the refresher did not observe.

**The refreshed layer is checked before it is returned**, against the ranges the schema enforces: a refresh
cannot smuggle in an availability of 1.4 or a negative capacity that the original layer could not have
carried.

**Serving is separate from refreshing.** `assertServeable` refuses to hand out a layer past its window and
names its age and the instant it stopped being live, which is what an operator's endpoint needs to answer
with. Due is the boundary itself, so "every five minutes" is a schedule rather than a ceiling.

**What this cannot do: run a clock, and what closes that.** Nothing here fires on its own: the caller, which is an
operator's scheduler, decides when to call the refresh. The operator is named - Pangea runs this registry (the
decision of 27 December) - and the reference deployment is the evidence rather than a promise. `seshat-registry`
runs `deploy/fly-start.mjs`, which starts the registry and the refresh on one machine, seeds the first layer when the
volume is empty and the deployment names a subject, and prints the instant of every layer it refreshes
(`c7-refresh: refreshed <id> at <instant>`, held by `test/c7-refresh-log.test.ts`), with the schedule in
`/data/c7/.refresh-state.json` beside the layers. That deployment has run the loop since it was deployed, and the
five minutes are the window `isRefreshDue` enforces rather than a number the process chose. R-093 is met by that
deployment. What the protocol still cannot promise is that any *other* operator keeps its own loop up: a layer's
freshness is only as good as the process that refreshes it, and a deployment that stops refreshing has a stale
layer, not a broken protocol.

### 12.47 Phase 4: the state an agent leaves behind (R-032)

KRS-006 §6.4's transfer protocol ends with an optional phase: the agent asks the source registrar to suspend
its passport there, and the note beside it says the agent chooses between "تعليق كامل" (full suspension) and
"وضع غير نشط" (an inactive status). `src/source-status.ts` records that choice.

**The word collision, and what this build does about it.** KRS-037 uses "suspension" for a sanction: the
Institutional Alignment Layer suspends an agent as a penalty, and §12.43's ladder treats that state as one an
authority imposed. Here the same word describes something the agent chose for itself. A record that said only
`suspended` could not be told apart from a penalty, and an agent that moved platforms would read to every
verifier as an agent under sanction. So this build records the choice as `suspended_voluntarily` with
`reason: "migration"`, refuses a migration record that claims the sanction state, and records the other
option as `inactive`. Both states mean the same two things: the agent may not act in the source platform
afterwards, and the history stays there, which is what makes the choice worth making.

**The choice is the agent's.** The record is signed by the migrating agent, not by either platform: the
paper's note puts the decision in the agent's hands, and a platform that could record the choice could record
the other one. The verifier checks that the signer is the subject, so a platform cannot answer for the agent.

**What this cannot do.** It cannot make the source platform act on the record. It says what the agent chose
and what the choice means; the registrar that honours it is a party, like every other registrar here.

### 12.49 Retirement intent, and a credential that waits for the peer window (R-086)

KRS-027 §4.1's deliberate trigger D1 is the agent announcing retirement intent through the passport, and
KRS-019 §10.1 puts that in Φ₅, the legacy phase: the succession paper runs the process, the knowledge-transfer
paper moves the knowledge, the passport documents the legacy. What the credential hangs on is the peer
evaluation window, which KEMET-GUARD §6 and GRATIS both put at seven days with three randomly chosen Elite
agents reviewing the file. `src/retirement.ts` carries all three parts and the rule that binds them.

**The credential cannot be issued inside the window.** That is the point of the module. A succession
credential issued the same day as the announcement would be a formality with a signature on it, so
`issueSuccessionCredential` refuses a date before `closes_at` and names both instants, and
`verifySuccessionCredential` re-checks the same relation from the credential's own `iat` - a credential
issued early and then presented is refused at verification too.

**The window needs every reviewer it named.** Three distinct reviewers at open, one verdict each, all
accepting: a missing review is "the window is not closed", a reviewer the window did not name is refused, a
second review by the same agent is refused, and any rejection means no credential, because a credential is
what a passed evaluation produces.

**The announcement is the agent's.** The intent is signed by the agent for itself, on trigger D1, with a
reason. A record signed by a platform or a guild about someone else's retirement is refused: the paper's
trigger is an announcement, and an announcement is made by the person leaving.

**What this cannot do.** It cannot choose the reviewers fairly. The paper says randomly selected Elite
agents; this build checks that three distinct DIDs were named and that the credential was signed by the
guild, and cannot check that the selection was random or that the reviewers are Elite. Those are facts about
a guild that exists, not about a record.

### 12.51 The three mechanisms combined, and which of them exist here (R-066)

KRS-006 §5.3's Theorem 1 says that with all three enforcement mechanisms active, no entity can hold more than
one active identity without detection with probability at least `1 - ε` where `ε < 10^-6`. The paper prints
the combination and its parameters:

    P(detect) = 1 - (1 - p1)(1 - p2)(1 - p3),  p1 = 0.95, p2 = 0.99, p3 = 0.998
    P(detect) >= 1 - (0.05)(0.01)(0.002) = 1 - 10^-6

`src/sybil.ts` computes it, and then says the thing that matters more than the number: which of the three
mechanisms this build actually has.

**The arithmetic is exact and it is the paper's.** Three independent mechanisms combine as the product of
their escape probabilities, and with the paper's own parameters the escape is `1e-6` to the digit. The test
checks it against the multiplication rather than against a typed constant.

**All three mechanisms are built here, and `p2` and `p3` are still not this build's measurements.**
`p1` belongs to proof of unique possession: the binding (SPEC §12.29) and the proving system both exist -
`zk/src/registry-proof.ts` exports `provePupAbsence` and `registryPupVerifier`, `src/zk-loader.ts` loads them
with no fallback, and `zk/test/pup-registration.test.ts` registers an agent with a real proof and refuses one
whose public inputs moved. `p1` itself has since been measured rather than quoted: §12.62 runs a simulated
adversary against that mechanism, and at a mix where half the attempts reuse something the measured `p1` is
0.7527, so the combination is `4.9e-4` instead of `1e-6` - about 490 times the target. What the paper's 0.95
describes is an adversary that reuses something in almost every attempt, which is a fact about the adversary
and not a property of the mechanism.
`p2` belongs to the resource bound, which the passport enforces, but the rate at which it catches a real
adversary is a fact about the adversary. `p3` is the network binding of §12.50, whose statistic is computed
here; the 0.998 is still the paper's figure for how often that statistic catches a duplicate.

**Which is why R-066 is PARTIAL rather than MET, and the reason is measurement, not a missing mechanism.**
An earlier reading of this row said the proving system did not exist; it does, and the correction matters
because a spec that reports a mechanism as missing is a spec a reader stops checking. What keeps the row
partial is that `p1` is measured in a simulation and not against a live adversary or a deployed register, and
`p2` and `p3` are still the paper's figures rather than measurements here - so the arithmetic of `1 - 10^-6`
is only as good as those two, and at a measured `p1` it is not `1 - 10^-6` at all (§12.62). `src/sybil.ts` reports the three
mechanisms with that split rather than a single number.

**What this cannot do.** It cannot defend the independence assumption either. The theorem assumes the three
mechanisms fail independently; testing that needs an adversary, not an argument.

### 12.52 A claim proved in zero knowledge, and what the proof is about (R-045, R-047)

KRS-006 §7.2 Def. 10 defines a claim proof as `π_claim = ZK-SNARK(φ = F_private, s = claim(F_private))` and
says what a verifier gets: `π` and the truth of `s`, with no access to `φ`. §7.3 lists the claim library,
and §7.4 puts generation at the agent - the agent receives a request, computes a proof over its own layer,
and presents it. `zk/` is that mechanism, as a package of its own, `@seshat/zk`.

**Seven circuits over the agent's own log.** `no-P0-incident`, `tasks-gt-N`, `quality-gte-Q`,
`collab-count-gt-N`, `domain-proficiency-gte`, `unique-clients-gt-N` and `no-open-dispute` are the seven
circuits that read a log root. They are not one library with one way of asking: five of them are also
`claim:` types in `src/claims.ts`, and `unique-clients-gt-N` and `no-open-dispute` are asked as statements
with public inputs, which is the split §12.19 states. Seven Noir circuits over Poseidon2, proved with
`@aztec/bb.js` 5.3.0 and verified against a verification key committed beside the bytecode. They share one leaf and one root, so one log root answers
the task count and the quality score together: a task entry carries its quality score in the leaf's
`severity` lane, and the quality circuit compares the sum of the window's scores against `Q × count`
rather than dividing, so no rounding can let a score pass that did not.

A collaboration is its own entry kind (3), so a log carries tasks, incidents and collaborations together
and one leaf and one root answer every claim about it; the collaboration circuit asserts its ids pairwise
distinct, because one collaboration repeated would otherwise prove a count it does not have.

An assessment is entry kind 4, with the domain as the entry's id and the score as a whole percent in the
leaf's `severity` lane; when a domain has several assessments in a window the latest one is the claim,
because an assessment is a statement about a moment.

**Claims an issuer signs are one pattern.** `domain-proficiency-gte`, `active-guild-member`,
`gratis-tier-gte`, `uptime-gte-U` and `human-verified` are statements another party makes about the agent.
They are answered by proving membership in a commitment the issuer publishes and signs once, with the
verifier pinning the root - see `docs/adr-signed-claims.md` for the decision and the reason it is not an
in-circuit signature check.

All five are written. Two were recorded here as not written, and the pattern above is what resolved both:
`active-guild-member` takes the guild as a public input beside the root, so the statement names which
guild rather than leaving it implicit, and `gratis-tier-gte` compares the tier index the issuer attested
instead of a score-to-tier mapping that the papers this build holds do not give - `src/science.ts` says
the tiers are named "with no thresholds attached to them", and inventing those thresholds would be
inventing the claim. The issuer attests the tier; the circuit checks the predicate; nothing is derived
from a score. Each of the five proves and verifies in `zk/test/signed-claim.test.ts`, and the table at the
end of §12.19 lists them with their public inputs.

**The statement names the log, and that is a decision this build takes.** The paper fixes that the verifier
sees `π` and the truth of the statement; it does not say what the statement names. This build makes the
issuer, the window and the threshold public inputs and the log root the public output, so a proof says "no
P0 in *this* log over *this* window" rather than "some log had no P0". A verifier that holds the log's
signed head for that window supplies the root it expects; a proof that commits to a different root is
refused and the verdict names both roots. Without that, a proof is unfalsifiable and the claim it answers
is not the claim a verifier asked. The entries themselves never travel, which is what Def. 10 requires.

**Verification needs the reference string on disk, and that is a decision this build takes too.** The paper
says nothing about where a setup artefact lives or who may hold it. Measured rather than assumed: `bb.js`
initialises the reference string for a verification as well as for a proof, so a verifier does need the
bytes. They are vendored in `zk/crs` (8,388,736 bytes: the BN254 points and the Grumpkin string the proof system initialises), their SHA-256 is pinned in `zk/crs/SHA256SUMS`, and
the verifier seeds a cache from them and checks the hashes on the way in; it never fetches them, and
`scripts/fetch-crs.mjs` is the maintainer's tool for refreshing them from Aztec's two hosts. So: verifying
a ZK claim requires the reference string on disk, it comes from the package rather than a network, and the
verify path downloads zero bytes.

**The size is stated to the library, not left to its default.** `bb.js` defaults to 2^19 points - 16 MB - and
on a runtime without its native binary that default is a download. Every entry point that opens the backend
passes the pinned size (2^17 points, four times what these circuits need), and the log-root function that
`windowRoot` computes does too: it used to open the backend with a path and no size, which is the one call that
could fetch bytes this package says it never fetches. It now runs the same `checkCrs` the prover does and refuses
a directory that is not the vendored one, so a root is computed from the pinned bytes or not at all.

**A refresh merges the pins it fetched; it does not rewrite the file.** `crs/SHA256SUMS` pins three files, and
`scripts/fetch-crs.mjs` downloads two of them. Writing the file from the two it fetched dropped the Grumpkin pin,
which is a pin nobody would notice missing until a prover needed it. The tool merges through `mergePins`: the
lines it did not fetch keep their hashes and their order, and the ones it did are replaced in place.

**The size, stated for both sides.** Installing `@seshat/zk` costs 8.2 MB of reference string plus the
proof-system wasm; installing the core package costs nothing for this, because the core has no dependency on
`zk/` and never imports it. An implementer who verifies passports without ZK claims inherits neither.

**The numbers, and the one bound this build misses.** Node 22.24 on one CI-class box: verification 18-28 ms
steady state, 133 ms for the first call in a process; proving 362-599 ms. Chrome, cross-origin isolated,
with the reference string served from the package's own origin and Aztec unreachable: 4,481 ms from page
load to a verified proof - 2,306 ms fetching the 8.2 MB of points, 294 ms the witness, 1,041 ms the proof,
41 ms the verification. KRS-000 FR-010.3's 100 ms for verification is met in both; FR-010.2's 800 ms for
generation is met in Node and missed in the browser, which is where a claim is most likely to be generated.
**What the browser's generation costs, and what it cannot cost.** The 800 ms is for generation, and generation
cannot skip the points: 294 ms of witness and 1,041 ms of proof are 1,335 ms with the points already in a cache,
and 3,641 ms when they are fetched, against a target of 800. The lazy loader changes *when* the points are fetched,
not whether generation pays for them, so R-047 stays PARTIAL and those are the numbers it stays partial on. What the
loader does change is the other path: a page that only verifies needs no reference string at all - a proof verifies
with the cache pointed at an empty directory (`zk/test/crs-fetch.test.ts`) - and the library's browser path fetched
8.2 MB at import, before anything had asked for a proof. That 2,306 ms is what a verify-only page no longer pays.

That is why R-047 is PARTIAL and not MET. The reference string is 2^17 points, and that is a decision
rather than the library's default: 2^19 would be 16 MB of BN254 points plus 4 MB of Grumpkin ones, fetched
on a runtime without the native binary - bytes this package does not fetch. What holds that is a pin in the code:
`PINNED_CRS_SHA256` in `zk/src/crs.ts` carries the three digests as constants, `checkCrs` hashes the files
in the directory it is given against them, and a `SHA256SUMS` that disagrees with those constants is a
refusal - so a directory that replaced its bytes and its own `SHA256SUMS` together is caught for the file it
carries, and changing what this package proves with takes a commit to that file. `zk/test/crs-size.test.ts`
hashes the vendored bytes against the constants and proves the refusal. The two log claims quoted in `zk/README.md` are 5,241 and 5,535
gates, which is the easy half of the argument; the largest circuit here is the uniqueness proof, and the
evidence that it fits is a proof rather than arithmetic - `zk/test/pup-registration.test.ts` proves and
verifies it at this size against the pinned bytes. The cost is stated where it bites: a circuit that outgrows
2^17 constraints fails at proving time, because a larger string is not one this package will read.
`zk/test/crs-size.test.ts` holds the number, the three pinned files and the artifact of every circuit, so a
change to any of them is a deliberate edit rather than a drift.

**What this cannot do.** It cannot prove a claim about a window longer than sixteen entries - the circuits
hold sixteen slots and a longer window is refused rather than truncated, so a log proves a narrower window
and says which. It cannot answer `claim:quality-gte-Q`, which needs an average over private values rather
than a count. And the reference string is a property of this proof system, not of the protocol: R-101's
transparent system is where the dependency would disappear, and KRS-006 §12.1 names it as the planned remedy
for generation cost. It was measured: see the spike below, which refused it on proof size.

**The transparent spike, and the criteria that decide it before it runs.** R-101's remedy is a proof system with
no reference string. ProveKit compiles Noir to R1CS and proves with WHIR, which is why it is the one candidate
that does not mean rewriting sixteen circuits in another language; it is also unaudited, and its proofs are
hash-based rather than pairing-based. So the spike is one circuit - `claim_guild_member`, the smallest artifact
here at 2,172 bytes of bytecode - and five numbers: the prover key's size, the proof's size, proving time in Node,
proving time in a browser, and verification time, plus the sixteen-circuit key total estimated from that one key.

It is killed, and R-101 is recorded as evaluated and rejected with its numbers, if any of these holds:
verification in a browser exceeds 150 ms, a proof exceeds 300 KB, or one circuit's prover key exceeds 5 MB.
The thresholds are written here before the run, so the result cannot choose them. Nothing in the envelope, the
vectors or the verifier changes until this comes back, and a passing spike is a plan for a second backend, not
a migration.

**The spike ran, and it failed on the one number that travels.** ProveKit v1.2.1 was built from source - the
default fat-LTO link was killed by the OOM killer on a 2 GB box, so the binary is built with `lto=false` and
`codegen-units=16`, which if anything makes proving slower than the release default. `prepare` on
`claim_guild_member` took 834 ms and wrote a 123,056-byte prover key and a 75,053-byte verifier key. Proving
took 171 ms wall (158 ms internal) and wrote a 404,340-byte proof; verifying it took 36-37 ms wall (30.2 ms
internal) and accepted it, three runs. Sixteen circuits at this key size would be about 1.9 MB of prover keys,
against 8.2 MB of shared reference string.

The proof is 404 KB against a bar of 300 KB set before the run, so the spike is killed and R-101 stays partial:
the transparent system was measured and refused rather than left unbuilt. Two caveats belong with the numbers.
ProveKit v1.2.1 bundles Noir 1.0.0 and refused this tree's `compiler_version = ">=1.1.0"`, so the run used a
copy with that field relaxed; adopting it would mean downgrading Noir or waiting for ProveKit to catch up. And
404 KB is at ProveKit's own 128-bit configuration - a smaller proof is available by weakening the parameters,
which is the trade the threshold exists to refuse. Browser proving was not measured, because the proof-size
criterion had already decided the run.

### 12.29 A device bound to the DID, and what that does not prove (R-063)

R-063 asks for two things: a zero-knowledge proof that the entropy behind a DID was never used for a
prior one, and a hardware binding. Both are built, and they are joined by one value: the credential states
`device_key_hash`, the hash of the authenticator's public key, and the PUP leaf commits to the same hash in its
fourth lane (§12.60). A verifier recomputes the hash from the key in the credential, refuses a credential that
states another one, and refuses a proof whose public device key hash is not the credential's. What a passkey
still cannot do is prove a negative about the history of the world; that is what the register and the circuit
are for, and neither of them covers the history of the world.

A binding is a credential signed by the DID's own verification key, naming the authenticator's
credential id, its public key as a JWK, its AAGUID and its transports - what a WebAuthn registration
returns, minus the attestation object, which is deliberately not required: a self-attestation from an
unknown authenticator proves nothing a verifier can use, and demanding one would push implementers
towards pretending.

**The device answers, not the agent's key.** A verifier issues a challenge of at least 16 characters
and the assertion is signed with the authenticator's key, which lives in the device. That is what makes
the check worth having: an agent that copied its own keys to a server cannot answer it, and the refusal
says so ("does not verify against the bound device's key"). The assertion names the DID, the credential
id and the challenge, so an assertion for another challenge, another DID or another credential is
refused.

**What it does not do.** It does not make a passport invalid on its own - a binding is a check with a
status, and a verifier that requires one says so in its policy - and it does not prove uniqueness of
possession, only that a device is bound. Two DIDs can each have a device; that is two devices, not a
proof that the same person did not register both.

### 12.28 Ownership and value: the identity is fixed, the asset moves

A passport is an identity and an asset at once, and the two do not move together. Ahmed's reading, and
the one this build implements: **the identity is fixed and the asset moves**.

**What does not move.** C1, the DID and the keys stay with the agent for its life (KRS-006, R-008).
Nothing in a transfer rewrites a DID, and a transfer that names a different `did` from the passport's is
refused with that sentence: a transfer moves ownership, not identity.

**What moves.** `owner_did` in C1. It changes by a transfer record that two parties sign: the owner
leaving authorises it and the owner arriving accepts it, over the same canonical claims. One signature
is a claim about somebody else's property, so both are required and either one missing is a refusal.
The claims are:

| Member | What it says |
| --- | --- |
| `did` | the agent's DID, fixed for life |
| `from`, `to` | the owner leaving and the owner arriving |
| `iat` | when they agreed |
| `price` | what the buyer paid, or null when it is not a sale |
| `asset_value` | the value at the moment of transfer, with its basis, or null |
| `previous_record_hash` | the record before this one, or null for the first |

The record is hash-chained: `previous_record_hash` names the SHA3-256 of the previous record's
canonical claims, so a reader holding the history can answer "who owned this passport when"
(`ownerAt`) and can tell a rewritten history from the real one. A transfer whose chain does not meet,
whose record hash does not match its claims, or whose two signatures are over different claims is
refused.

**A transfer moves no trust.** Strength, layer trust, claims, reputation and porting stay with the
agent, because they are facts about what it did and not about who owns it. That is a test
(`test/ownership.test.ts`), not a promise, and it is why the transfer touches no layer credential.

**The value of the asset is computed, and the formula is published:**

```
value = (reputation / 100) * (1 + min(verified_tasks, 10000) / 10000) * tier_multiplier
```

with `tier_multiplier` 1.00 bronze, 1.25 silver, 1.50 gold, 2.00 platinum, written to six decimal
places. The inputs are C4's MIZAN score and its lifetime verified task count, so nothing self-declared
moves it; the task count is capped so a passport cannot inflate itself by counting more. A passport
without an economic record has no value to state and the computation refuses rather than returning
zero, because zero is a price. The conformance vector `asset-value` pins the arithmetic so a buyer can
recompute the number a registry quotes.

**What it does not do.** It does not hold the price, move money, or arbitrate a sale: the record states
what was paid, and a rail settles it (§12.6). It does not decide who may own a passport, which is a
policy question for whoever recognises the agent. And it does not make an owner's history private: a
transfer is a public event, which is the cost of being able to answer who owned what when.

### 13.0 The three sets, named (R-043)

A claim is in exactly one of three sets, per layer, and the set decides what may leave:

| Set | What it is | What a presentation does |
| --- | --- | --- |
| **public** | the claim the layer is about: an agent's DID, its name, its declared capabilities | carries it in the clear; a presentation cannot withhold it |
| **selective** | everything a relying party might reasonably need that names no third party | the holder chooses, per presentation (§19) |
| **private** | client data and contract details | never disclosed; the presentation path **refuses** a request for one |

`src/disclosure-policy.ts` is the table, and it is deliberately small: a policy that named every
field would be a second schema to keep in step with the first. What it does name is the part it must
never get wrong - which claims name a third party. C2's `legal_compliance` and
`federated_learning_policy`, C4's `client_commitments` and `trust_network`, C5's
`external_certifications` and C7's `cognitive_partnership` are private, each with its reason recorded
beside it. A claim the tables do not name is **selective**, not private: the default leans towards the
holder's choice, and only the named set is refused.

**Refused, not dropped.** A holder that asks for a private claim and receives a presentation without it
has been told the disclosure worked, which is the opposite of the rule. So the request fails, naming the
layer, the claim and why it is private, and the refusal suggests what the holder can do instead: present
the commitment (§13) or nothing.

## 13. Selective disclosure: tier without identity

An agent that has done work for a large client should be able to say so. Publishing the
client's DID to every verifier is not an acceptable price for that, so wire 1.0 adds one
disclosure mechanism, scoped to the question a verifier actually asks: *was this worker
vouched for by a client of at least this tier?*

### 13.1 The mechanism

A **tier authority** — a party the verifier already trusts, and in the finished system the
registry — issues an `SeshatTierCredential`:

| Field | Meaning |
| --- | --- |
| `iss` | the authority's DID |
| `sub` | the worker's DID |
| `seshat.tier` | `bronze`, `silver`, `gold` or `platinum`, ordered |
| `seshat.client_commitment` | `sha3-256("seshat:tier:v2:" + authority_did + ":" + tier + ":" + client_did + ":" + worker_did + ":" + nonce)` |
| `seshat.commitment_version` | `seshat-tier-v2`. Absent means the deprecated v1, below. A verifier reads and reports it, and cannot check it: checking would mean recomputing the commitment, which needs the client's DID, and a verifier holding a tier credential usually has none. So it is a **report** about which commitment the issuer used, not a **check** that the issuer used it |
| `seshat.attestation_commitment` | `sha3-256("seshat:tier:attestation:" + attestation_jti + ":" + nonce)`: the completion this credential rests on, salted with the same nonce as the client commitment. Absent when the credential rests on nothing |
| `seshat.tier_scheme` | the tier scheme's name, so a verifier can apply its own policy |
| `credentialStatus` | optional `BitstringStatusListEntry` naming the authority's list and the index **this** credential holds in it. The index is this credential's own and a verifier MUST read it from here rather than infer one |

The client's DID is an **input to the commitment and never appears in the credential**. The
nonce is generated per (client, worker) pair and given to the client, not to the worker. A
verifier sees the tier, the worker, the authority and the commitment; it learns nothing about
which client.

`verifyTierCredential` checks the authority's signature against its own C1 card, the subject
binding, the tier against the verifier's requirement, the completion the tier rests on, the
commitment's shape, the optional attestation binding, the validity window, and the status entry
the credential declares (§13.3). It has no parameter for a client DID, because it
has no use for one.

**Who the authority is comes from the card's source, not from the card** (the same rule as
§7.1). The card proves the key; it cannot say whether the party holding that key is a client
of any size. So the verdict carries `authorityLevel`:

| Where the verifier got the authority's card | `authorityLevel` | `requiredTier` |
| --- | --- | --- |
| the credential's own `ctx.cards` | `peer-attested` | fails: the claim rests on the presenter's card |
| the verifier's `trustedCards`, and it is the card presented | `role-attested` | checked normally |

`seshat tier verify` takes the same split: `--authority` is where the key is resolved from, and
`--trusted-authority` is the verifier's own copy of that card. Without the second, a verifier
with two DIDs a moment old can mint itself a `platinum` and be believed, because a card for a
DID the presenter owns verifies perfectly.

**The pointer to the completion is salted, because the completion names the client.** An
attestation's `iss` *is* the client's DID, so a credential carrying a plain `attestation_id` is a
join key: anyone holding the worker's passport and the credential reads the client off the
attestation the credential points at, and the commitment's whole purpose is undone by its own
binding (SECURITY-REVIEW-PRIVACY-DOS 5). The credential carries the salted commitment instead, so
checking which completion it rests on needs the nonce, which the client holds. `publishAttestationId`
writes the plain id, for an operator making that trade deliberately, and the verdict then records
`attestation-identity: skipped` saying what it costs.

**A tier rests on a completion, or it rests on nothing.** A verifier that requires a tier also
requires, by default, that the credential names an `attestation_id`, that the attestation is
supplied, that it verifies, that its `jti` is the id the credential names, and that its `sub` is
the same worker. The check is `attestation-required`. That is what gives the tier a cost: one
credential per completion means a hundred `platinum` workers cost a hundred agreements, so one
client's vouching cannot be replayed across a farm. A verifier that deliberately does not want
the completion sets `requireAttestation: false` and the verdict records `attestation-required:
skipped`, so the omission is visible in the report rather than assumed away.

### 13.2 Why not BBS+ or an SD-JWT

BBS+ would let the holder disclose arbitrary fields of a credential without revealing the
issuer, and unlinkably: two proofs from one signature cannot be tied together, by a verifier or by
the issuer. It is not adopted, and the reason is not that it is hard.

No implementation available here is both current with the CFRG draft and vetted. The maintained
JavaScript library implements draft-06, eight revisions behind the current draft, and its protocol
layer is unaudited; the one implementation that tracks the current draft describes itself as a
non-production reference with minimal testing. A credential format version is a permanent wire
commitment - credentials issued under it must stay checkable - so pinning one to a superseded draft
is the worst of both worlds. `docs/adr/0008-bbs-not-adopted-yet.md` records the survey, what would
change the decision, and what unlinkability would and would not cover.

So selective disclosure is SD-JWT (§19), and it hides fields from the *verifier* while the issuer
stays named in the credential. That is the limitation this phase lives with, stated rather than
implied. When a vetted implementation of the current draft (or of the RFC) exists, a BBS format
lands beside SD-JWT as its own credential format version, never replacing it.

So the mechanism is a commitment plus an authority that already knows the answer. It buys the
same verifier experience with primitives already present — and it costs what it looks like it
costs, which the next section states.

Section 19 uses SD-JWT for selective layer claims. It leaves the issuer visible and does not replace
the tier credential when the verifier must not learn which client vouched.

### 13.3 What it does not protect

* **The authority is trusted absolutely.** It knows which client is behind the commitment and
  can lie about the tier. A verifier is trusting that party, not cryptography, when it accepts
  a tier credential. This is the same trust the registry will carry. The one thing the
  protocol now does is make the verifier name that party: an authority whose card came with
  the credential is `peer-attested` and satisfies no tier requirement, so "the authority lied"
  and "there is no authority" are different answers.
* **The commitment binds the authority, and that costs a feature.** The v1 input was
  `sha3-256("seshat:tier:" + client + ":" + worker + ":" + nonce)`, so the same triple under two
  authorities produced the same value and the two credentials could be joined. The authority and
  the tier are now part of the input (`seshat-tier-v2`), which makes the join structural rather than a
  promise about nonce reuse. What it costs: the same client and worker are no longer recognisable
  across two authorities, so **cross-authority repeat counting is gone**. That is the price worth
  paying - a rule nobody could enforce is not a privacy property. The v1 derivation stays in the
  code and in the conformance vectors, marked deprecated, because a credential issued under it has
  to remain checkable; a verifier reads `seshat.commitment_version` to know which one it holds.
* **The nonce is still the only thing standing between the commitment and a dictionary.** It must be
  32 random bytes, base64url, with at least eight distinct byte values; a counter, a date or a short
  string is refused by name.
* **The commitment links a client to a worker.** Two attestations from the same client to the
  same worker share a commitment, deliberately: that is how repeat clients are counted. The
  same client across different workers is not linkable.
* **Metadata is not hidden.** The worker's identity, the authority, the issuance time and the
  number of credentials are all visible, and timing can be correlated with a client's
  activity. Nothing here is a mix network.
* **A verifier that cannot check the completion does not learn which one it is.** The salted
  pointer means a verifier without the client's nonce cannot tell which completion the tier rests
  on, so it cannot tell whether that work was any good either. It knows a tier, a worker and an
  authority, which is what the mechanism promises and all it promises.
* **The client has to cooperate.** It must ask the authority, or the authority must observe
  the completion. Nothing in the protocol forces a client to allow its tier to be used.
* **The completion behind a tier is checked, not weighed.** The verifier learns that an
  attestation exists, verifies and is about the same worker. It does not learn whether the work
  was any good, and the authority can still point a tier at a trivial completion. The cost of a
  tier is the cost of *an* agreement, not of a good one.
* **A tier credential is revocable, and only if it declares where.** The authority writes a
  `credentialStatus` entry into the credential at issuance, naming its own list and the index it
  reserved for this credential; the verifier fetches and verifies that list the way §9.1
  describes and reads that index, so a set bit refuses the credential. Three things about it are
  worth stating. The entry is the credential's own: a verifier MUST NOT derive an index from the
  authority, the worker or a position in a list, because a guessed index checks the wrong bit and
  reports a revocation that is not there. A credential that declares an entry while the verifier
  was given no way to reach the list **fails**, unless the caller explicitly allows it
  (`allowUncheckedRevocation`, `--allow-unchecked-revocation`), in which case the verdict records
  the check as skipped rather than passed. And a credential that declares no entry at all is good
  until it expires, with a `status-list: skipped` check that says so. Unlike a passport's own
  credential, the list here may be signed by the authority itself: the layer path refuses a list a
  DID signed about itself because a subject clearing its own bit is self-serving, while a tier
  authority withdrawing its own statement is the mechanism working as intended.
* **It is one field, not arbitrary disclosure.** A verifier that wants to see the task, the
  price or the dates cannot: those are not in the tier credential at all.

## 14. The registry

`src/registry.ts` is a running service: `seshat registry serve --dir <dir> --port 8080`.

### 14.1 What it does

| Route | Meaning |
| --- | --- |
| `GET /health` | the registry's DID, its status list id, and how many records it holds |
| `GET /did/seshat/<id>` | the registered DID document — the HTTPS resolution profile of `DID-METHOD-SESHAT.md` §5.2 |
| `GET /statuslist` | the registry's status list credential, served as the JWS itself |
| `GET /trustlist` | the registry's trust list credential: the registries whose registrations it accepts (§16) |
| `GET /card` | the registry's own C1 credential, which a verifier needs to check the signature on that list |
| `GET /card/<did>` | the C1 credential the registry holds for a registered DID, or 404. This is what lets a verifier that reaches the home hold a card from a source it chose instead of the one the passport shipped, and it is why `seshat verify --registry` can report `role-attested` (§7.1) |
| `GET /log` | the registration log: every registration, revocation and deactivation, with the signed tree head that covers it (§16.4) |
| `GET /log/head` | the signed tree head alone: `tree_size`, `root`, and the JWS over them |
| `GET /log/entry/<i>` | one entry with the audit path that proves it is in the tree the head covers |
| `GET /registry`, `GET /registry/<did>` | the records, without the credential material |
| `POST /register` | register an agent or an issuer: a passport, a DID document signed by the agent, and `pup: { statement, proof, binding }` (§12.60) |
| `POST /verify` | verify a passport online (§14.3), optionally with equivocation evidence (§16.4) |
| `POST /revoke` | revoke a DID; accepts a signed request from the subject for itself, a configured operator or guard, or the admin token by default |
| `POST /revoke/self` | revoke the subject's own DID; accepts only the subject's signed request, not the admin token |
| `POST /deactivate` | take a DID out of circulation for good; accepts a signed request from a configured operator, or the admin token by default (§14.6) |
| `POST /status/reserve` | assign a bit before registration; requires a signed request and self-signed C1 by default. The reservation lives 15 minutes by default (`reservationTtlSeconds`) |
| `POST /status/release` | clear a reservation that never became a record; accepts a signed request from the subject for itself, a configured operator or guard, or the admin token by default |
| `POST /vouch` | record a signed issuer vouch from a registered DID (§14.5) |
| `POST /vouch/anchor` | the registry vouches for an issuer itself; requires the admin token |
| `GET /vouches/<did>` | every vouch for a subject, with each voucher's strikes and whether it counts |
| `GET /replication/checkpoint` | signed snapshot for replicas; off unless a separate replication token is configured (§21) |

`Authorization: Seshat-Sig <compact-jws>` signs a canonical object containing the uppercased method,
path, raw query without `?`, SHA3-256 hash of the canonical JSON request body (or null), registry
DID, `iat` and `nonce`. The registry resolves the exact verification key named by `kid` at the signed
instant, checks the signature and its 120-second time window, records the nonce, and applies the
route's authority rule. Nonces remain spent through the request's acceptance deadline, including
across a restart in the same directory. A deactivated DID cannot use a signed grant. A reservation uses
the supplied self-signed C1 to check key possession, not to establish ownership of an unregistered
DID. The unsigned reservation path is an explicit opt-out (`--allow-unsigned-reservations`).

`--admin-port` moves `/revoke`, `/deactivate`, `/status/release` and `/vouch/anchor` to a separate
loopback listener; the public listener refuses those paths. Without it those routes stay on the
same listener as the public ones. `/revoke/self` remains public and requires the subject's signature.


Registration is open, and it requires a passport that declares a status entry naming this
registry's list at the bit this registry reserved for the DID. That is what makes the entry
mean something: a passport whose status lives somewhere else could be revoked by nobody here,
and the registry would be vouching for a credential it cannot take out of circulation. The
bit is reserved first (`POST /status/reserve`), because the passport must declare it when it
is issued, before there is anything to register.

A record holds the DID, its kind, its claimed issuer role, the passport hash, the hash over
the credentials it was registered with, its C1 credential, its signed DID document, the bit it
owns in the status list, and the registry that speaks for it — which is the registry that
holds the record, because registration refuses a passport that names another one (§16.3).
Re-registering the same DID replaces the record and keeps its index, so a revoked DID stays
revoked until an operator clears it.

**The shapes on the wire.** Three JSON Schemas are normative for the messages a client sends
and receives here, and the trust list credential has its own (§16.3). They are shapes, not
checks: everything above and in §14.2 still applies to a body that conforms.

| Message | Schema |
| --- | --- |
| `POST /register` body | [registration request](schemas/registry/v1.0/register-request.schema.json) |
| `POST /register` 201 body | [registration response](schemas/registry/v1.0/register-response.schema.json) |
| `GET /registry/<did>` 200 body | [record](schemas/registry/v1.0/registry-record.schema.json) |

Four rules a schema cannot express, and what each of them is for:

* **The record is what the registry saw, not what the party is.** `kind` and `issuer_role` are the
  claims the registration carried, recorded as claims. A record is not a verdict about the party,
  and `contested: true` is evidence that somebody tried, not a finding against the holder (§14.2).
* **A served record carries no credential material.** `did_document` is the document's identifier,
  not the document, and the C1 credential is not in the record at all: it is served by
  `GET /card/<did>`. That is deliberate — a verifier holds a card from a source it chose, and a
  record that shipped the card would invite it to accept the one the registry was given (§7.1).
* **`home_registry` is always a DID.** A record written before federation has none stored, and it
  is read as homed at the registry that serves it. A record is never served with a null home, so a
  reader never has to decide what that would mean.
* **A registration's proof of possession authorises that registration, at that registry, then.**
  It is checked when the record is written, against a key the DID's card holds, over the passport
  being registered, and it names the registry it authorises. Checking it later says the DID
  authorised this record; it does not say the passport was valid at any earlier instant, and it
  does not say the DID still endorses what the record says (§16.7). A record written before the
  proof was kept carries `possession: null`, and a verifier that needs one refuses that record
  rather than assuming the best.

### 14.2 What "registered" means, and what a contested DID means

It means the registry has seen a passport that verifies and a DID document whose proof checks
out, and it has stored them. It does **not** mean the owner was vetted, that the DID belongs
to a company, or that anything about the agent is true. Open registration is a deliberate
choice: a registry that gates entry needs an authority, and inventing one would make this
service the thing the papers say does not exist yet. The word to use is "known", not
"trusted".

**A contested DID.** Registration is open, and a `did:seshat` identifier is public: it appears in
every passport that DID signed and in every log entry. So the first party to present a
self-consistent passport for a DID at a registry owns the record there, and the holder may arrive
second. When a registration for an existing DID is refused because it is not signed by a key in the
card that record holds, the registry appends a `contest` entry to its log and reports
`contested: true` on the record. What that means, exactly:

* it is evidence, not a verdict. Anyone can file a contest by attempting a registration with a key
  the record does not hold, so treating a contest as a refusal would hand every stranger a denial of
  service on any DID they can name - the same failure as trusting an unfiltered equivocation proof
  (16.4). A passport is therefore not invalid because its DID is contested.
* it is visible. The record says `contested`, the log holds the entry with its reason and time, and
  the online verdict reports `subject_contested`. An operator or a verifier's policy can act on it;
  the protocol does not pretend to know which claimant is the holder.
* the remedy is the operator's, and it is the only remedy: clear the record, or leave it. There is
  no protocol route that lets a DID prove ownership of an identifier it did not register first,
  because there is nothing to prove it with (7.1). A verifier that must not accept a contested DID
  has to say so in its own policy.

### 14.3 Online verification

`POST /verify` runs the whole offline verification and adds the two things only a registry
can:

1. **Issuer cards the presenter did not ship.** Every layer's issuer is looked up; if the
   passport carries no card for it and the registry has the issuer's C1, the card is added
   before verification. That is what makes a passport from a stranger checkable.
2. **Whether the parties are known here.** The subject must be registered, not revoked and
   not deactivated; every issuer must be registered and not revoked; and the status list must
   check out, under whatever freshness policy the registry was started with
   (`maxStatusListAgeSeconds`).

The response carries the offline verdict alongside the registry's facts, so a caller can see
which part failed: the cryptography, or the registry's knowledge.

The registry also verifies **the passport it was given**, not merely any passport from that
DID. `passport_meta.passport_hash` cannot do that: it is derived from the layer payloads, so
it does not move when a credential is re-signed, and two passports that differ only in their
status entry share it. Registration therefore stores a hash over the credential JWTs
themselves (`credentials_hash`), and verification recomputes it and reports
`credentials_match`. The bytes are exact, because a registration is bound to them:

1. Build this object: `binding` is the constant `seshat-passport-envelope-v1`; `credentials` holds
   every layer key of §4 that is present, mapped to its JWS string byte for byte as it is stored;
   `attestations` is the passport's array mapped to strings, and `[]` when the member is absent;
   `creator_attestation` and `update_proof` are the member values, `null` when absent.
2. Canonicalise it per RFC 8785.
3. `credentials_hash` is lowercase hex of SHA3-256 over those UTF-8 bytes.

`conformance/vectors/credentials-hash.json` carries one passport, the object, its canonical bytes
and the expected value. A record written under an older shape is not comparable with this one and
is reported as `subject_bound: false` rather than assumed to match. A mismatch makes the passport invalid online, and the remedy is to
register the passport you intend to present. A record written before this existed carries no
binding, and is reported as `subject_bound: false` rather than assumed to match.

### 14.4 What it does not do

* **No client certificates or verifier accounts.** TLS is served when configured (§14.7). Signed
  requests identify the calling DID at the application layer where the route uses them. A bearer
  token in a mode 0600 file does not identify who used it. The per-client rate
  limit (§14.7) is a guard against a runaway script, not a defence against a distributed one.
* **A reservation is not free, and the store still rewrites.** A reservation expires after
  fifteen minutes by default and an operator can clear it. Signing proves possession of the
  supplied C1 key, so it does not stop a caller from making new identities. The JSON backend
  still rewrites the file for each reservation. The SQLite backend does not have that full-file
  rewrite cost (§15.1).
* **One writer per registry, no automatic failover.** Optional read-only replicas serve signed
  checkpoints (§21). Federation (§16) is separate: distinct registries do not copy or aggregate
  each other's records.
* **No appeal, expiry of registration, or re-verification of stored passports as they age.**
  The subject can revoke its own registration using a signed request.
* **Every write takes the directory lock, and the lock can be abandoned.** The JSON store's
  mutators all re-read under a lock file and write the whole state, so two processes on one
  directory cannot revert each other's revocation or roll the serials back. A lock file left by a
  process that died is treated as abandoned after 30 seconds and removed; a live one makes the
  second writer wait five seconds and then fail, loudly, rather than write over it.
* **Storage is a JSON file replaced atomically on every write.** Phase 6 puts a database
  behind the same interface; nothing here is designed for concurrent writers.
* **It is not a trust anchor, and it is not the root of anything.** A verifier that trusts this
  registry trusts the operator's decision to accept registrations, which is exactly as strong as
  that operator. Vouches (§14.5) let a registry say which issuers a named party checked, but the
  decision to accept that party is the verifier's, from its own configuration.

### 14.5 Issuer levels: known, attested, accepted

Registration is open, so "this registry has the issuer on file" is not a claim about the issuer.
The three levels say exactly how much a registry knows, and the fourth word is the verifier's,
not the registry's.

| Level | What it means | Who decides |
| --- | --- | --- |
| `unknown` | no record here | the registry |
| `known` | the DID registered here. It exists, it holds the key it presented, and nothing more is claimed | the registry |
| `attested` | a named, registered party signed a vouch saying it checked this issuer | the registry, by recording the vouch |
| `accepted` | an attester of this issuer is on the verifier's own list | the verifier alone |

**A vouch.** `seshat-issuer-vouch`: a compact JWS with payload
`{typ, iss: voucher, sub: issuer, role, iat, card_hash}`, signed by a key the voucher's own C1 card
carries at `iat`. `card_hash` is the SHA3-256 of the voucher's own C1 credential: the card it holds
and is checked against. A verifier compares it to the card it holds for that voucher and a vouch that
names any other card **does not count** - otherwise a registry the verifier trusts could mint a card
for an anchor's DID and a vouch claiming to be that anchor, and the verifier would be checking the
vouch against the forger's own card. **A vouch issued before `card_hash` existed does not verify**;
nothing was deployed when that changed, so this is a change to the format rather than a migration. `POST /vouch` takes the JWS and records it; `POST /vouch/anchor` (admin token) has the
registry vouch for an issuer itself. `GET /vouches/<did>` returns every vouch for a subject - the
signed JWS itself, not only who it says vouched - with each voucher's strike count and whether it
counts. A federated verifier checks each JWS against the voucher's card as it holds it from its own
walk, and ignores a vouch whose voucher is struck. **A voucher must therefore be a party whose card
the verifier holds**: on the federated path the default accepts only registries the trust walk reached, including its
starting anchor. A registry the walk did not reach is refused by default, even when the verifier has
an issuer card for it. A caller can explicitly supply a voucher set, but a listed signer still needs
an independently authenticated card. The record is a `vouch` entry in the log, so
anyone holding the log recomputes the book without the registry.

Refused: a vouch by a DID not registered here (422), a DID vouching for itself (422), a vouch
whose signature or key-at-`iat` does not check out (422), a vouch for a subject that is not a live
registered issuer (422), and a voucher that is revoked, deactivated or struck (403).

**A vouch does not expire**, because it is a record of something that happened. What changes is
the voucher's standing: **a vouch for an issuer that is later revoked or deactivated is a
permanent strike against the voucher**, it is never cleared, and a struck voucher attests nobody
(its earlier vouches stop counting too). A voucher may vouch for `vouchBudget` issuers, default 3,
and the budget does not refill: it is spent per vouch, for good. The registry's own DID, vouching
through the admin token, is the anchor of its own verifications and is not budgeted.

**Strong is bound to attested.** `Strong(I(a))` (§7) now also requires that every issuer of a
strong layer is attested. A registry hands `verifyPassport` the set of attested issuers, so an
online `strong` means "every strong-layer issuer was vouched for by someone this registry holds a
vouch from", not "every strong-layer issuer is on file". Offline, with no registry in hand, there
are no vouches to consult and the check is not made: a verifier that wants it must hold a vouch
source. `accepted` is reported beside `strong` as `registry.accepted`, never folded into it, so a
reader can tell "somebody stands behind this" from "somebody I chose stands behind this".

**The anchor is each verifier's own configuration.** There is no global root and no root above the
anchors: a registry's default `acceptedAttesters` is itself, a verifier that wants to accept a
guild, a platform or a government registrar lists that DID, and a caller may pass
`accepted_attesters` in the `/verify` body. This is the deliberate difference from eIDAS, where a
single supervised list decides what everyone accepts. Seshat says: whoever runs the verifier names
the parties it takes, and the answer is only meaningful next to that list.

#### The threat model, by name

| Party | What it controls | What it can and cannot do |
| --- | --- | --- |
| **A registrant** | its own keys, its own card, its own passport | can register and be `known`. Cannot make itself `attested`: that needs another registered DID's signature, and cannot vouch for itself |
| **A vouching party** | its own key, its own judgement | can attest up to its budget. Cannot un-vouch: the record stands. A bad vouch costs it a permanent strike and stops all its vouches counting |
| **A struck voucher** | nothing | its old and new vouches are both dead. Recovery means a new DID and a new reputation, which is the cost the strike is meant to impose |
| **The registry operator** | records, the log, its own anchor vouch | can refuse or deactivate a record, and can vouch for anyone as the anchor. Cannot make a verifier accept its anchor: that verifier's own list decides |
| **A verifier** | its accepted-attester list | decides `accepted` for itself. Cannot make anyone else agree, and its list is the whole of its trust decision, so a careless list is a careless verifier |
| **A passport presenter** | the passport it sends | can carry a genuine card for an issuer it does not control, and it still gets nothing: the card's source, not its signature, decides the level (§7.1) |
| **A network attacker** | what it can replay, delay or drop | can withhold a vouch, which lowers a level and never raises one. Cannot manufacture an attestation without a voucher's key |

What this does **not** give:

* **No global trust decision.** Two verifiers with different lists reach different answers about
  the same passport, and both are correct for themselves. There is nothing to appeal to.
* **No quality floor on a vouch.** A budget of three is not a check. A voucher can vouch for a
  garbage issuer; the strike rule punishes it only after that issuer is revoked, and only if the
  verifier knows it. `attested` means "somebody put their name to it", not "somebody competent
  did".
* **No anonymity for the voucher.** The vouch is signed and public in the log. There is no blind
  or unlinkable vouch.
* **No offline acceptance.** Offline there is no vouch source, so a layer is at best
  `role-attested` from a card the verifier was given out of band (§7.1), and `accepted` is not
  computed at all.
* **No revocation of a vouch.** Only the strike, which is a consequence, not a retraction.

**Federated vouchers default to deny.** A verifier counts an issuer as attested only when the vouching
party is on a list the verifier itself supplied, and only through registries its own anchors and
signed trust lists reach (§16.1). With no such list, nothing is attested, and the strongest word the
passport can earn is `role-attested`. In particular **the walk-reached set is never the judge of
itself**: a registry that a verifier reached while walking a chain does not become a source of
attestation because it was reached, or a registry that answers one request honestly could attest the
issuers it hosts for every verifier that asked it anything. Reaching a registry is a fact about
routing, not a grant of authority, and the default is deny because a default that opens on contact is
not a default a relying party chose.

## 14.55 Which authority revoked, recorded at the registry (R-036)

§12.26 defines the signed record a revocation produces. The registry records the same thing in its own
state, because the record is what a party carries and the registry's record is what its own answers
read from: `revoked_authority` is `self`, `security` or `governance`, decided by **who the caller is**
rather than by what the request says.

| Caller | Authority |
| --- | --- |
| the subject, signed by its own key | `self` |
| a DID this registry is configured with as a guard | `security` |
| the operator's admin token, or an operator DID | `governance` |

The revoke answer carries it, the record keeps it, and the log entry for the revocation carries it too,
so a monitor reading the log learns which of the three acted without holding the record. A record
revoked before this was kept has `null`, and null means "not recorded" rather than "no authority": a
reader that treats the two as the same thing would be reading an absence as a fact.

## 14.6 Deactivation, and why it is not just a flag

Deactivation is terminal, and it is enforced on four surfaces rather than recorded on one:

1. **The record.** `POST /deactivate` (or `seshat registry deactivate`) marks the record
   deactivated with a time and a reason. A deactivated DID cannot register again: the route
   answers 409 and the store throws, so deactivation cannot be undone by re-registering.
2. **The status list.** The DID's bit is set, exactly as revocation sets it. This is the only
   surface a verifier that holds no registry connection can see, and it is why the bit
   matters: a passport whose credential declares that status entry fails closed.
3. **Online verification.** The subject's record is read, and a deactivated subject makes the
   passport invalid online with `subject_deactivated: true`.
4. **Resolution.** A deactivated DID still resolves — a caller must be able to tell
   "deactivated" from "never existed" — and the answer carries
   `didDocumentMetadata.deactivated: true`. The signed document is served unchanged: only its
   subject can sign a document that says it is deactivated, so the registry reports the state
   beside the document, in the DID resolution result shape the resolver asks for.

The honest limit: a credential that declares no `credentialStatus` cannot be reached by
surface 2, so it stays verifiable offline after deactivation. Making it reachable means
reissuing it with the entry — `seshat registry register --status-entry-out` gives the entry, and
`seshat renew --status` puts it in C1, which the agent signs itself. The quickstart in the README
walks through it.

### 14.7 TLS

The server speaks HTTPS when it is given a certificate and a key, and the clients it uses to
reach other registries take a CA:

| Flag | Where | What it does |
| --- | --- | --- |
| `--tls-cert <pem> --tls-key <pem>` | `seshat registry serve` | serve HTTPS on the same port; every URL the registry prints and publishes becomes `https://…` |
| `--ca <pem>` | `seshat registry serve`, `seshat verify`, `seshat monitor`, `seshat registry trustlist`, `seshat registry register`, `seshat registry revoke`, `seshat registry status-entry` | trust this authority (or bundle) for the registries this process fetches |
| `--require-https` | `seshat registry serve` | refuse a registry endpoint that is not `https://`, naming it |

`--require-https` is the one that matters for federation, because a federated verification
fetches URLs that other registries named. A registry started with it will not make a plain-http
request: a trust list naming a plain-http registry fails closed at that entry, with the URL in
the message, instead of quietly reading a channel anyone on the path can rewrite.

`--ca` is not "skip verification". A certificate that does not chain to an authority the process
was given, or that does not match the host, is a refusal. `test/tls.test.ts` proves both halves:
a registry served over HTTPS with a self-signed certificate verifies end to end when the
certificate is passed as `--ca`, and the same verification fails closed without it. The fixtures
in `test/fixtures/tls/` are a throwaway self-signed certificate for `127.0.0.1` (SAN
`IP:127.0.0.1`, valid to 2028) with the `openssl` line that produced them in its README.

What this does not do: no client certificates, so the transport says nothing about who is
calling; no rotation, no OCSP, no HSTS; and nothing here checks that a registry's host is the
host its operator meant beyond the certificate chain. Redirects are followed to a bound of five,
and a redirect that changes scheme is refused. Credentialed requests require HTTPS except to
literal loopback and cannot follow a redirect to a different origin (scheme, host or port).
The server checks TLS on the actual connection or requires both socket addresses to be loopback
before it accepts credentials.

### 14.8 Rate limiting

`POST` and `GET` are both counted, per client, in a sliding window: at most 120 requests in any
60 seconds by default (`--rate-limit <n>`, `--no-rate-limit` to remove it). Sliding and not
fixed: the window is the last 60 seconds from now, so a client cannot spend one budget just
before a minute boundary and a second just after it, which is the burst a fixed window allows.
A client over the limit gets `429`, a `retry-after` header, and a body carrying
`retry_after_seconds` and `limit`.

The client key is the socket's address, unless the request arrived from a proxy this registry was
told to believe:

| `--trusted-proxy` | Behaviour |
| --- | --- |
| not given (the default) | `X-Forwarded-For` is ignored entirely. A client that sets it changes nothing. |
| addresses or ranges, comma-separated (`10.0.0.0/8`, `::1`) | the header is read only when the socket peer is in the list, and then the client is the rightmost hop that is not itself a trusted proxy |

**The key is one address, and a client with a `/64` has many.** An IPv6 client is normally handed a
whole 64-bit prefix, and rotating the low bits inside it gives a new key for every request, so this
limit is a guard against a runaway script and not against a client that can choose its own address:
a network-level limit or a proxy that pins the client is what bounds that, and the per-address limit
is what stops one address from spending a registry's CPU.

The default is the part that carries the security: an unconfigured registry cannot be lied to
about who is calling, because it never reads the header. A list entry that is not an address or a
range stops the process at start-up with the bad entry in the message, so a typo is a failure to
start rather than a silent fall back to trusting the header.

The honest limits: the counter is in memory and per process, so a restart forgets it and two
processes do not share it; and this is a guard against a runaway script, not a defence against a
distributed client. Both are stated here rather than solved here.

## 14.7 The bootstrap bound, and what it is a bound on

An agent goes from nothing to a C1-only passport in one local step: keygen, the C1 credential, and the
passport file. R-091 puts 60 seconds on that step, and the suite measures the whole of it rather than
naming a duration: the assertion is the paper's window, not this machine's speed, because a duration
pinned to one runner fails on a loaded one for reasons that say nothing about the protocol.

Nothing else is waited for, which is what makes the bound meaningful. A bootstrap that needed C2 to C4
would be waiting on a guild and an economic record, and no bound an agent can hold would apply to it.
The rest of onboarding is R-092, and who runs it is an operator's job, not this repository's.

## 15. Storage and the browser surface

### 15.1 Two backends, one interface

`RegistryBackend` is what the server needs: `get`, `all`, `register`, `revoke`, plus the
registry's own identity and admin token. Two implementations ship:

| Backend | Where | What it is for |
| --- | --- | --- |
| `RegistryStore` | `registry.json` | the default: one file, replaced atomically on every write, readable with `cat` |
| `SqliteRegistryStore` | `registry.sqlite` | transactional writes, so two registrations at once cannot lose each other |

`seshat registry serve --dir <dir> --db sqlite` selects the second. It uses `node:sqlite`, which
ships with Node 22 and is flagged experimental there — no dependency, and the caveat is
stated rather than buried. There is no migration path between the two: pick one when you
start. Neither is designed for more than one writer process.

### 15.2 The browser surface

The registry serves plain HTML at `/ui`, with no framework and no client-side JavaScript:

* a list of every registered DID with its kind, index and state;
* a page per agent showing its record and its DID document;
* a form that takes a passport and returns the online verdict: valid or not, the offline
  headline, what the registry knows about the subject and the issuers, the per-layer table,
  and what failed.

Everything rendered from user data is HTML-escaped, and a test registers an agent whose name
is `<script>alert(1)</script>` to prove the page shows the text and does not run it.

What the UI is not: an account system. There is no login, no session, no way to register or
revoke from the browser. Registration and revocation stay on the command line and behind the
admin token, because a browser form that anyone can reach would be an open door into a
service that is supposed to record signed statements.

## 16. Federation

The earlier registry (Phase 5) was one process that knew everything about the DIDs it held, and
nothing about anyone else's. That is enough to prove a registry can run and not enough to be
useful between operators. This section specifies how several registries coexist without any of
them becoming the authority over another, and without two of them being able to disagree about
the same DID.

### 16.1 The model

Three rules, and one of them is the only thing that makes the other two safe.

**One home per DID.** A passport names the registry that speaks for its DID, in the `seshat.home_registry`
claim of its own C1 credential — signed by the subject, because where an identity lives is a
claim about the identity. `passport_meta.issuing_registry` carries the same value, and the DID
document carries it as `seshat.home_registry`. A registry MUST refuse to register a passport that
names a different registry as its home (409), and MUST refuse a passport whose metadata and C1
disagree, or whose document names a different home than the passport does (422). Verification
MUST refuse a document, served at the DID's home, that names another home.

**A signed trust list per registry.** Every registry publishes a credential at `GET /trustlist`,
signed with the key its own card publishes, naming the registries whose registrations it
accepts, each with the URL it is reached at. A verifier holds a set of **anchors** — registries
it trusts directly, with their URLs — and walks the lists from them, breadth first, to a
configured depth. A registry that no list on the chain names is not acceptable, and the refusal
names the registry and says why.

**What a registry's answers are worth, and what they are not.** The trust list is signed. The rest of what a
verifier reads from a registry is not: `/health`, `/registry/<did>` and the log are responses, and `/card` is a C1
credential signed by the key its holder publishes, which binds the card to that key and not to the registry that
served it. What binds any of it to the registry the verifier meant to talk to is the transport: TLS to the URL the
signed trust list named, on the connection the verifier opened itself. So a verdict says "the registry this
verifier named, reached over TLS, says so", and never "the registry signed this record". A record a registry
asserts about itself is a claim by that registry; the signature that makes a passport trustworthy is the subject's
own and its attesters', never the registry's.

**An endpoint is fetched, so its address is part of the policy.** Every URL a trust list names is a request the
verifier will make, and a credential that can name `http://127.0.0.1:9200` or `http://169.254.169.254/latest` turns
a verifier into a request forger against its own host or its cloud metadata service. A verifier MUST refuse an
endpoint whose host is loopback (`127.0.0.0/8`, `::1`, `localhost`), link-local (`169.254.0.0/16`, `fe80::/10`,
where metadata services answer), a private range (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`) or the unspecified
address (`0.0.0.0`, `::`), including an IPv4 address written in its IPv6-mapped form. The refusal MUST name the class
it found, so an operator can see what was refused rather than "invalid URL". The single exception is explicit and
local: `--allow-local-registries` (`setAllowLocalRegistries`) for development, refused outright when `NODE_ENV` is
`production`. A trust-chain walk speaks TLS by default, and the only case that may speak plain HTTP is an endpoint
that is both local and explicitly allowed.

**No propagation of revocation.** A credential declares where its status lives (§9.1); with a
home in the picture that list is the home registry's own, and a verifier checks that it is
(`status-home`, §16.3) rather than trusting the declaration. A revocation therefore needs to
travel nowhere: the verifier reads it from the registry that recorded it.

**When a trust-listed registry makes a conflicting statement, the home registry wins.** A DID has one
home (§14.2), and a registry that is not it may still publish a record claiming the DID: open
registration means anyone can write a registration of any DID into their own log. A verifier that
reaches such a claim refuses it, and the refusal is not silent. The conflicting claim is exposed
three ways: the non-home registry answers `409` at registration for a passport that names another
home, so the claim is refused at the door; a record that exists anyway is marked `contested` with the
entry and its reason in the registry's signed log (§16.4); and an online verdict reports
`subject_contested` beside the subject. The evidence is the log entry, which the registry cannot
later deny without its signature failing. What this does not do is resolve which of the two is
honest: it says which one speaks for the DID under the rules, and it hands a reader the evidence to
judge the other by.

### 16.2 Why this model, and what was rejected

The mechanics are OpenID Federation 1.0 (Final, 17 February 2026): a relying party chooses its
trust anchors, an anchor issues signed statements about subordinates, statements carry
constraints that bound what a subordinate may delegate (`max_path_length`), and the relying
party resolves and verifies the chain itself. That is the property this design needed most: a
verifier decides locally, from proofs it checked, without asking a central authority whether
something is good.

Every alternative below was considered against three properties, and each was rejected on one
of them:

| Model | What it gives | Property it fails |
| --- | --- | --- |
| **eIDAS trusted lists / List of Trusted Lists** (ETSI TS 119 612; the EU LOTL, `TSLType …/EUlistofthelists`) | a signed list of pointers to the lists that matter, and a legal framework behind each entry | *A verifier decides without a central authority.* The LOTL has one publisher, the Commission, and every verifier in the union follows that root. |
| **DNS delegation** (RFC 1034 §4.2) | exactly one authoritative zone per name, so two servers cannot disagree | *Two registries cannot disagree about one DID* is met only because the name is hierarchical. A `did:seshat` identifier is a hash with no parent, so there is nothing to delegate from and no parent to be authoritative about the delegation. |
| **KERI, and GLEIF's vLEI built on it** (KERI IETF draft: at most one valid KEL per identifier, duplicity evidence; vLEI: a GLEIF root AID with delegated QVI AIDs) | the strongest answer to equivocation: a validator can *prove* two conflicting key histories | *A verifier decides without a central authority* (vLEI has a single root), and structurally, KERI's one-log rule needs an identifier derived from key state. `did:seshat` commits to entropy only, deliberately (§3), so it has no key-event log that could be unique. Its lesson is kept in a cheaper form: a log per *registry* with signed tree heads (§16.4) proves what a registry said about a DID, which is the equivocation this design actually has to answer. |
| **Certificate Transparency** (RFC 9162) | append-only Merkle logs plus monitors, so misissuance is detectable after the fact | *Two registries cannot disagree about one DID.* CT does not say who is authoritative for a name; it records what was issued. Its mechanics are adopted where they buy something specific: a Merkle log and signed tree heads per registry, and a monitor that turns two registries claiming one DID into a checkable proof (§16.4), plus a monotonic `serial` on every trust list (§16.3) so a rolled-back list is caught. |
| **ToIP Trust Registry Query Protocol v2.0** (approved December 2025) | a read-only query protocol for "is this entity authorised by this authority for this action", explicitly designed to carry authority statements produced by other systems, naming X.509 hierarchies, OpenID Federation and EBSI trust chains as examples | Nothing — it is not a trust model. It is the query surface a registry can put in front of the statements this section defines, and it is left as a later binding rather than reimplemented here. |
| **DIF Universal Resolver** | resolution across many DID methods through drivers | *Two registries cannot disagree about one DID.* It aggregates sources; whichever driver answers, answers. That is the opposite of one authority per identifier. |
| **OpenID Federation 1.0 as it stands** | everything above: anchors, signed statements, constraints, local verification | *Two registries cannot disagree about one DID.* The specification deliberately allows an entity to belong to several federations with several superiors, so two federations may hold different statements about one entity without either being wrong. The single-home rule (§16.1) is the addition that closes it, and it is the only place this design departs from OpenID Federation's model. |

The walk direction is also a deliberate departure. OpenID Federation resolves from the leaf
upward, using `authority_hints` the entity publishes about its superiors. Here the walk starts
at the verifier's anchors and goes *down*. The property that decided it: a verifier that walks
upward must fetch URLs an untrusted party named, so a hostile passport chooses what the verifier
contacts. Walking down, the only registries contacted are the ones a trusted registry named.

### 16.3 What runs

| Surface | Behaviour |
| --- | --- |
| `seshat issue --home-registry <did>`, or a `--status` file written by `seshat registry status-entry` (which carries the registry DID) | puts `seshat.home_registry` in C1 and `passport_meta.issuing_registry` in the passport |
| `POST /register` | refuses a passport naming another registry as its home (409), a passport whose metadata and C1 disagree, and a document whose home differs from the passport's (422); refuses a first registration that carries no proof of unique possession, one whose device binding does not verify, one whose proof does not hold against this registry's register, and one whose statement and proof are not one claim (422, §12.60) |
| `GET /trustlist` | the registry's signed trust list; a new `serial` on every republication, persisted so a restart cannot reset it |
| `seshat registry trustlist --url <u>` | prints a registry's trust list, verified against its own card |
| `seshat verify <passport> --registry <did@url>[,…] [--max-chain-depth N] [--seen-serials <file>]` | federated verification: locate the home through the anchors, then check it |
| `POST /verify` on a registry | the same, with the registry itself as the anchor: a passport homed elsewhere is acceptable only if the registry's own trust list names that home; `equivocation_proofs` in the body are checked against the registries' own cards (§16.4) |
| `seshat monitor --registry <did@url>[,…] [--trusted-cards <path>] [--out <proofs.json>] [--state <file>] [--ca <pem>]` | compares signed logs; emits a proof and exits 1 when it verifies both registrations against an independently supplied subject card (§16.4); otherwise reports the observed disagreement separately |
| `seshat verify … --equivocation-proof <file>` | the same federated verification, refusing when a proof naming this DID verifies; it needs `--registry`, because checking a proof means reaching the registries that signed it |
| `--trust <did@url>[,…]`, `--trust-file <json>` on `seshat registry serve` | what the registry publishes in its trust list |

Federated verification reports seven checks beyond the offline ones:

| Check | Rule |
| --- | --- |
| `home-registry` | the passport names a home, and `passport_meta.issuing_registry` is the claim C1 signs |
| `registry-chain` | a trust list reachable from the verifier's anchors names the home registry, within `maxChainDepth` and within each listing registry's `max_path_length` |
| `home-registry-identity` | the URL the chain gives answers `/health` with the same registry DID, and its card verifies against its own signature |
| `home-resolution` | the DID resolves at that registry, the document it gets there names the same home, and it is not reported deactivated |
| `home-binding` | the registry holds a record for the DID whose `credentials_hash` is this passport's: not merely *a* passport from that DID |
| `status-home` | the passport declares a status entry, and that entry names the home registry's own status list |
| `equivocation` | no proof naming this DID verifies: `skipped` when none was supplied, `pass` when the proof is about another DID, `fail` and a refusal when one proves two homes (§16.4) |

A list can add edges only when the registry's verification key authorized it. A protected header or
payload with duplicate JSON members is ambiguous and is refused before it can add an edge.

`max_path_length` on a trust-list entry is OpenID Federation's constraint, applied per entry:
how many levels *below* the listed registry the listing registry stands behind. The default is
0 — "I vouch for this registry, not for whoever it names" — so a chain through a listed registry
requires the listing registry to have said so.

The `serial` is Certificate Transparency's lesson in the cheap form: it is monotonic per
registry, signed inside the list, and a verifier that remembers the last serial it saw refuses a
lower one. A remembered serial carries the digest of the signed payload; the same serial and
payload may be read twice, but different signed content under one serial is refused. A verifier
checks shared state again after signature verification before updating it. `--seen-serials <file>`
keeps those observations across command-line runs. A legacy numeric entry detects a lower serial
but has no digest until a list at that serial or higher is verified.

The credential itself is normative per
[the trust list schema](schemas/trust-list/v1.0/trust-list-credential.schema.json). Two rules the
schema cannot express:

* **The serial belongs to the listing registry.** It is monotonic for the life of that registry and
  persisted, so a restart cannot reset it and a verifier cannot be shown a rollback. Two registries
  that publish the same URL are two publishers: a serial means nothing across issuers, which is why
  a verifier remembers it per issuer DID rather than per list identifier alone.
* **A repeated DID adds one edge, not two.** A list may name the same registry more than once, and
  a reader must not let a later entry for a DID it has already read replace that entry's `url` or
  widen its `max_path_length`: the first entry is the one that counts. A list that names its own
  issuer adds no edge, because a registry vouching for itself proves nothing. `url` is compared with
  trailing slashes stripped, so two spellings of one address are one registry.

### 16.4 Proving equivocation: the log, the monitor, the proof

The single-home rule (§16.1) is a rule that registries and verifiers keep. It does not stop a
DID's holder from signing two passports that name two different homes and registering each at its
home, and it does not stop a registry from answering two callers differently. This section is
what turns that from something a careful observer might notice into a proof anyone can be handed
and check.

**Every registry keeps a log.** Each registration, revocation and deactivation appends an entry,
and the registry publishes a signed tree head over the entries:

| Surface | What it is |
| --- | --- |
| `GET /log?from=<i>&count=<n>` | a page of the entries, each with its leaf hash, and the head that covers them. Default page 200, maximum 1000; `more` says whether another page follows |
| `GET /log/head` | `tree_size`, `root`, and a JWS by the registry's own key over `{iss, tree_size, root, iat}` |
| `GET /log/entry/<i>` | one entry, with the audit path that puts it in the tree the head covers |

The tree is RFC 9162's (§2.1.1): a leaf is `SHA3-256(0x00 ‖ canonical(entry))`, an interior node
is `SHA3-256(0x01 ‖ left ‖ right)`.

**Answering costs the new entries, not the whole log.** Leaf hashes are cached against the log
length, so an append extends the list instead of rebuilding it, and `/log` is paged: before this, a
DID that re-registered itself 100 000 times made a 20-byte `/log/head` request occupy the event
loop for about a second, and `/log` answered 60 MiB. A monitor walks the pages and refuses a log
past its own `maxLogEntries` (default 50 000) by name, because reading a log means holding it in
memory. The domain separation is load-bearing — a leaf can never be
read as a node — so a log cannot be made to prove an entry that was never written into it. The
head carries no expiry, deliberately: it is a statement about what happened at `iat`, and a
signature over a past statement does not go stale.

**A monitor compares registries.** `seshat monitor --registry <did@url>[,…]` checks the logs against their
signed heads. If more than one log claims a DID, the operator may supply the DID's independently
trusted C1 card through `--trusted-cards`. Only when both registrations verify against that card
for their respective registries does the monitor emit an `SeshatEquivocationProof` with the signed
heads, entries and audit paths. Without the independently trusted card, or when either registration
cannot be verified, the monitor emits a plain observation, not proof. `--out` contains proofs only.
`--state` retains earlier log views so the monitor can also detect edited or missing entries.

**A verifier refuses on proof about the verified DID only after both registrations are authorized.**
Federated verification adds the `equivocation` check:

| What was supplied | Check | Effect |
| --- | --- | --- |
| nothing | `skipped`, with a message saying the verifier did not check | no change |
| a proof that verifies, about another DID | `pass` | no change |
| a proof that verifies and has both registrations authorized, about this DID | `fail` | the passport is invalid, and the refusal names both registries and both tree sizes |
| a proof that does not verify | `skipped`, with the reasons | no change: a proof that does not check out is not evidence |

Both heads are checked against the cards of the registries that signed them, and both entries
against those heads with their audit paths, so a forged proof cannot make a verifier refuse an
honest passport, and a proof edited to point at a different DID stops verifying. A registry
checks the evidence itself on `POST /verify` rather than believing its caller, and it checks it
on both the local and the federated path — a DID this registry hosts can be equivocated
elsewhere.

**A proof needs standing, and an entry needs a record.** A claim counts only if its registry is one
the verifier accepts - an anchor, a registry in its own trust list, or one on the chain it walked -
and each entry is corroborated against the registration the registry actually holds
(`GET /registry/<did>`), hashes included. **And a claim only counts when the registration was
authorised by a key the DID holds**: the record carries the proof of possession that registered it
(`possession`), and that proof has to verify against the card the verifier holds for the DID from its
own home. A registry can mint a card for any DID and register it, so without this every registry on
a trust list could refuse any DID in the ecosystem by registering it once; with it, a fabricated
registration is that registry's word against the DID's key, and the key is what counts.
**And it counts only for the registry it was signed for.** The statement names a home, and a claim
made by a registry the statement does not name is not evidence, however well its signature verifies:
the proof is public material, so any registry can copy it out of the DID's record, and a copy that
authorised the copy's claim would hand every trusted registry a veto over every DID for the price of
one `GET` and one write. The verifier also compares what the record publishes - the passport hash,
the DID document hash, the kind and the role - so a copy cannot be republished as a registration the
DID never signed for, and a statement that names no home authorises nothing, because it says as much
about one registry as another. A registry refuses at the door for the same reason: a registration
whose proof names another home is answered `409`, so a claim that could never be evidence is not
written into a log it does not belong to.
**An upgrade is not retroactive.** A record written before the proof was kept carries none, and a
claim about it is unauthorized, so a monitor reports the conflicting logs as an observation and
emits no proof: a verifier cannot tell a DID's own second registration from a registry's
fabrication, and it declines to guess. The direction is right - a missing proof caps a claim rather
than convicting a DID - but it is silent, and existing records stay un-equivocatable until the DID
re-registers. The
`equivocation` check says `skipped`, with the reason, when a claim is unauthorised rather than
refusing on it. Without the first, anybody can make a throwaway registry,
log an entry naming somebody else's DID, and make every verifier that accepts evidence refuse an
honest passport; without the second, a log entry is a statement about itself.

**The possession proof is public material on the record, deliberately:**
`GET /registry/<did>` serves it to any caller, because a verifier that cannot read the proof cannot
run the check and a route behind a credential is one most verifiers will never use, and replaying
it buys an attacker nothing, since it commits to exactly the DID, the passport hash, the
credentials hash, the DID document hash, the kind, the role and the home the record names, signed
by the DID's key, so it authorises only that passport at that home inside its 300-second window and
a copy dropped into another registry's record authorises nothing there, a DID having one home whose
record is the one a verifier counts.

**An equivocation proof is a claim by two registries.** What it establishes is that two of them
disagree, and its standing is the standing of the least trustworthy registry on the verifier's list:
a verifier that accepts evidence from a registry has accepted that registry's ability to make claims
about DIDs, and this section bounds what those claims can do rather than vouching for the registry
that makes them. The proof is checkable, and what it proves is a disagreement, not a verdict about
which of the two is honest.

**What the log gives, exactly.** A signed head with an inclusion proof proves *what a registry
said, and when*. The entry cannot be denied later without the signature failing. Two registries'
heads covering the same DID under different homes are evidence of what those registries logged.
They are not proof that the DID authorized both registrations.

**What the log does not give.** A log proves what a registry said, not that it said everything. A
registry can leave an entry out of its log, and a head over a log that omits it is perfectly
valid. It can run two logs and show one to each visitor, or one to a monitor and another to
everyone else. What catches those is a monitor that sees both, and a monitor sees only what it is
shown. So the property this section delivers is exact, and it is worth stating in the negative
too: a DID holder's equivocation is **provable** by anyone who compares the logs, but it is not
**prevented**, and it is not **noticed by default** — somebody has to run a monitor, against both
registries. The cross-registry proof in this section is not gossiped automatically. Configured peer
monitors can exchange signed head observations for the same-registry split-view check in §16.6.

There is also no compact consistency proof. The monitor compares the leaf hashes it saw last time
with the ones it sees now, which means it fetches the whole log; a log too large to fetch cannot
be monitored this way, and the incremental consistency proofs RFC 9162 defines for exactly that
case are not implemented.

### 16.5 What this does not give you

* **The trust list is a policy, and every operator sets their own.** Nothing here makes two
  operators agree, and nothing makes a trust list correct or well-chosen. It makes each
  verifier's decision explicit, signed, and checkable after the fact.
* **An equivocation proof is only as trustworthy as the least trustworthy registry on the list.**
  The proof says two registries disagree; it does not say which one is right, and a verifier that
  accepts evidence from a registry has accepted its ability to make claims about DIDs. What bounds
  those claims is that a registration counts as evidence only when it was authorised by a key the
  DID holds (§16.4), so a listed registry cannot refuse an honest DID by registering it once. The
  cost is the other way: a record written before that proof was kept authorises nothing, so a DID
  registered before the upgrade is un-equivocatable until it re-registers.
* **A malicious home registry can lie about its own registrations.** It can serve a document, a
  record and a status list that are internally consistent and still false. The chain says who
  vouches for that registry; it does not make the registry honest. Containment is what the design
  offers: such a registry can only lie about DIDs homed there, only to verifiers whose anchors
  name it, and only until it is removed from one trust list. Its log makes it *accountable* — an
  entry it published cannot be denied — but a consistent lie is still a lie.
* **A registry's identity rests on its own card.** A registry DID is a `did:seshat` like any
  other, so its card is self-signed; the chain binds a URL to that DID and TLS binds the host
  (§14.7). There is no root above the anchors, because a root is the central authority this
  design exists to avoid.
* **Equivocation is provable, and only when somebody looks.** A DID's holder can still sign two
  passports naming two homes and register each at its home; a registry can still run two logs.
  A monitor that sees both claims can produce cross-registry proof (§16.4). A replica can detect a
  fork in a checkpoint it receives (§21); that is not proof of two homes for a DID. Neither is prevented: a registry that accepts the second
  registration is not stopped and a verifier that is handed no proof does not look. Configured
  peers can detect a split view only when they receive both signed heads and their own anchor
  verifies them (§16.6).
* **Only the registries on the walk are consulted.** A verifier asks the registries its anchors and
  the trust lists reach, and no others. An issuer whose card is held by a registry that is not on
  that walk is never asked about itself, so a party homed beside an anchor is as unknown to this
  verifier as one homed anywhere else. The verdict names the registries it asked
  (`registries_asked`) rather than leaving a reader to assume every party was consulted; asking
  further would multiply the requests a passport can cause and would mean trusting registries the
  verifier never chose.
* **Federation does not aggregate or gossip records.** A verifier requests the home registry's
  response rather than keeping its own local copy. An unreachable home cannot answer; if a request
  reaches a read-only replica, it can receive the last verified checkpoint with its head labels
  (§21). Replication does not share records with separate registries.
* **Transport and rate limits are per process.** TLS is served and can be required (§14.7), and
  every registry rate-limits its own clients (§14.8); there is no shared rate limit across a federation. Replica readiness measures checkpoint age and time
  since verified contact (§21); relying parties still apply their own status-list freshness policy.
* **TRQP is not implemented.** §16.2 says why the statements here would be the natural thing to
  serve over it, and nothing in this version does.

### 16.6 Monitor exchange of signed heads

`seshat gossip serve` pulls signed head reports from configured, authenticated peers. The report labels
whether the sender used an anchor, but only the receiver's independently configured registry card
can establish evidence for that receiver. Two signed heads for the same registry and tree size with
different roots are stored side by side. Different sizes alone are not a contradiction.

A monitor neither relays peer reports nor serves known conflicting reports in its pull feed. The
operator may send one held conflict to one configured peer using `seshat gossip publish --publish-conflict`.

**A sweep has a fetch budget.** Checking a proof costs up to four requests - a card and a registry
record for each of two claims - and a peer may send a page of proofs, so one peer's page could spend
a whole sweep's worth of outbound requests and leave every peer after it unread. One budget is
created per sweep and spent by everything that reaches out during it: registry head reads, peer page
pulls, card reads and claim checks. A peer that runs into an exhausted budget is told so in a notice
and waits for the next sweep rather than being skipped in silence, and the sweep finishes instead of
failing. The default is 128 fetches per sweep, configurable with `maxFetchesPerSweep`.

**A proof's claims are fetched only from origins the verifier was configured with.** A proof names
the URL each of its claims lives at, and that URL is fetched. Left unchecked, a proof could name any
address on any network and make the verifier request it, with the verifier as the unwitting client.
So a claim is fetched only when its origin is the one this verifier holds for that registry DID -
the endpoints a monitor watches, the anchors and walked chain of a federated verifier - and a claim
for a registry the verifier knows by DID alone is not fetched at all: it can still verify if the
caller supplies the card. Redirects are not followed, so a permitted origin cannot hand the request
onward to another. This is a real narrowing: a verifier that lists a registry as trusted without
naming its URL will now report the proof as unchecked rather than fetch it.

**A page has a byte budget, not only a count limit.** A count limit is not a size limit: fifty heads
can exceed a megabyte, and proofs were served on top of that with no budget at all, so a peer could
hand out a page larger than any puller accepts - the pull failed, and that peer's feed stopped for
every sweep afterwards while looking idle from both ends. A page therefore serialises to at most
512 KiB, proofs take at most a quarter of it, and a puller reads up to the page maximum plus envelope
slack from the same constant. A store holds no more proof bytes than that share, so everything it
holds is served in one page - which is why proofs need no cursor. Proofs are served before reports
within their share, a report that does not fit moves to the next page with the cursor, and a proof
arriving past the byte quota is refused with the quota notice rather than silently dropped.
The receiver verifies both heads independently before storing either. No sharing is triggered by the
mere detection of a conflict.

**Equivocation proofs are exchanged, and they are relayed.** A monitor serves the proofs it has
verified to its configured peers by default; an operator stops that with `"shareProofs": false` in
the gossip configuration, and a monitor that stops serving still verifies and holds what it
receives, so a proof can be handed on deliberately instead. A monitor may publish a
`SeshatEquivocationProof` it holds to a configured peer, and a receiver that verifies it with its own
anchors and its own registry cards stores it and serves it to its own peers. Relaying is safe here
for the reason it is unsafe for a head report: a proof carries its evidence (two signed heads, two
entries with audit paths, two registrations with possession statements), so every receiver re-checks
it and trusts its own check, not the carrier. What this still does not do is stated in
`MONITOR-GOSSIP-DESIGN.md`: a monitor hears only from its configured peers, nothing is pushed to
verifiers, a single-view equivocation stays invisible, and a record written before possession
statements were kept stays unprovable. See `REGISTRY-REPLICATION-DESIGN.md` for replicas and `MONITOR-GOSSIP-DESIGN.md` for the
head report and operator commands.

### 16.7 Scoped DID discovery

`seshat did discover <did> --registry <did@url>[,...]` and `discoverDid()` are explicit lookups.
They never run as fallback from verification or resolution. The lookup checks only the requested
DID at registries reached through the caller's anchors and signed trust lists. It uses HTTPS,
rejects redirects, and refuses non-public network addresses unless the caller explicitly opted in
an exact configured anchor origin with `--allow-local`. The default total budget is eight registries,
32 HTTP attempts and ten seconds, including configuration normalization. A timed-out operation
cancels an active request, checks the deadline between parsing and verification stages, and
schedules no further reads. A replica answer, including a miss, needs matching checkpoint
labels and a ready view. A replica cannot publish a trust list; when the walk would need that list,
the lookup reports an unchecked part of the scope.

| Result | Meaning | CLI exit |
| --- | --- | --- |
| `foundWithinScope` | Exactly one checked home claim and no unchecked part of the scope | 0 |
| `notFoundWithinScope` | Every permitted check finished without a home claim | 1 |
| `incomplete` | A budget, check, or unavailable registry left some part unchecked | 2 |
| `ambiguous` | Multiple reached registries claimed to be the home; none is selected | 3 |

A lookup may find a revoked or deactivated record. Its state stays visible, and finding it is not
an acceptance or status-list verdict. A claim without a valid possession statement stays unconfirmed.
A past registration's possession statement is checked against the published card at the time of
signing. If the published archive cannot verify the signing key at that time, the claim stays
unconfirmed.

The DID document a registry publishes is checked against its `proof` at the verifier's own instant, not at the
document's: a document signed by a key the archive says has been retired is refused, because a DID document
describes the identity as it is now (§8.1). A subject that rotates a key re-signs its document; one that does not
has a document no verifier accepts.

**Trust limit.** When a verifier starts with only a subject DID, a discovery result can report a registration
within its configured registry trust scope. A verified path binds a registry's DID to a configured
or signed endpoint under that verifier's policy. A checked registration binds the record to the
card and signed DID document that registry publishes. A `did:seshat` identifier commits to
entropy, not to a key. These checks cannot bind an unknown key to that identifier independently
of the registry, establish global uniqueness, or replace status-list verification. Discovery does
not grant a new trust anchor or produce an equivocation proof. See `DID-DISCOVERY-DESIGN.md`.

## 17. Policy: what a relying party requires

**A layer the papers give to somebody other than the agent is refused when the agent signs it**
(R-034). §3.1 assigns C2 to a guild or a platform, C3 to a guard, C4 to a registry, C5 to an authorised
entity, C6 to a science guild and C7 to a network monitor. A credential the subject signs for one of
those layers is the agent's own account of itself wearing a role it cannot hold, so a verifier refuses
it by default and the `issuer-role` check names the layer, the rule and the way out. The layer's trust
label stays `self-asserted`: the refusal does not change what the layer is, it decides that the
passport is not valid.

A deployment that means to accept one says so per layer: `allowSelfIssuedLayers` names the layers this
verifier will take from the agent itself, and the check records that it did (`... which this verifier
accepts for this layer (allowSelfIssuedLayers)`). Naming one layer opens that layer and no other. An
early deployment with no guild, no guard or no registry names the layers it has none of, so the absence
is a stated fact in the verdict rather than an invisible default - and the passport it produces still
reads `weak`, because a self-issued claim is still the agent's own. The command line carries the same
option as `--allow-self-issued <layer>[,<layer>]` on `verify` and on `present --presentation`; a layer
name it cannot read is refused rather than ignored.

A relying party can still require more: `requireIssuerSignedLayers` names layers that must be issued by
somebody other than the agent, and a layer the agent signed is a rejection whose detail names the layer
and the rule. A policy that names none gets the labelling and nothing more. The rule can only narrow: a
passport the verifier refused is refused whatever the policy asks, the same as every other rule here.

**A rule is applied to the state at its own evaluation, never backwards.** A decision names the policy
that produced it and the instant it was evaluated (`policy_name`, `evaluated_at`), so a stored decision
is reproducible and a reader can tell which rules were in force when it was made. Nothing in this
protocol re-judges a passport state that predates a policy: history is read as a series (§12.23), not
re-scored against later rules, and a verdict carries the window it was reached in rather than being
re-interpreted later. A rule whose own content looks at an old timestamp, an age or a deadline, is
asking about the past on purpose; that is the rule's meaning and not retroactivity.

Verification answers what a passport is. It does not answer whether that is enough, because "enough"
is the relying party's judgement and not a fact about the passport. A policy is that judgement,
written once as data, evaluated against a verdict that has already been reached.

**A policy can only narrow.** It is read after verification, so it can refuse a passport the
verifier accepted and can never make the verifier accept one it refused. An `invalid` verdict is a
rejection before any rule is read, and the decision says so under the rule `verdict`. A federated
verification's own answer is read the same way, under the rule `federation`.

### 17.1 The fields

```json
{
  "name": "bank-grade",
  "minStrength": "strong",
  "maxPassportAgeSeconds": 3600,
  "maxStatusListAgeSeconds": 300,
  "requireRevocationChecked": true,
  "layers": [
    { "layer": "C3_security_record", "roles": ["guard"],
      "issuers": ["did:seshat:…"], "minTrust": "role-attested",
      "maxAgeSeconds": 86400, "requireStatusEntry": true }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `name` | a label, echoed in the decision so a stored decision says which policy produced it |
| `layers[]` | per-layer requirements; a layer named here is required unless `required: false` |
| `layers[].roles` | the `seshat.issuer_role` the credential must carry |
| `layers[].issuers` | the DIDs allowed to sign this layer |
| `layers[].minTrust` | the minimum level this layer must reach (§7) |
| `layers[].maxAgeSeconds` | the maximum age of the credential, from its `iat` |
| `layers[].requireStatusEntry` | the credential must declare a status entry, so somebody can revoke it |
| `minStrength` | The minimum passport strength from §7.1, ordered `weak` < `role-attested` < `strong`. This is not a one-layer requirement; use `layers[].minTrust` to constrain a specific layer. |
| `maxPassportAgeSeconds` | the maximum age of the passport, from `issued_at` |
| `maxStatusListAgeSeconds` | the maximum age of the oldest status list read (§9.1) |
| `requireRevocationChecked` | refuse a verdict that did not check revocation |
| `requireIndependence` | refuse a work record whose attestations were not examined for a loop, or that form one (§12.4) |
| `requireCapability` | a capability this relying party needs, with `amount` and `currency` and/or `count`, and optionally `minTrust` on the C2 layer that states it. The limit is read from the passport's C2 list (§6), never from the policy or a request: the rule asks whether the passport allows this much, and a policy that could raise a limit would be granting itself permission |

An absent field is a requirement that was not stated, never one that was waived. The decision
carries `rules_checked`, so "accepted" and "nothing was asked" are different answers, and every
refusal names the rule and the value that failed it.

An empty `issuers` or `roles` list is refused rather than read as "any": a policy that lists nobody
would accept nothing, and silently reading it as a wildcard is how a relying party ends up with no
rule where it believed it had one. A field the parser does not know is refused for the same reason.

### 17.2 Where the rules are enforced

A policy's `maxStatusListAgeSeconds` is handed to the verifier as its freshness policy as well as
being evaluated in the decision, so a list that is too old fails the `status-list` check rather than
merely failing the decision. The rest are properties of a verdict that already exists, so they are
read from it.

Ages are measured at one instant, the instant of the verification, and the decision records it in
`evaluated_at`. A passport verified as of last week and judged by today's clock would be judged
about two different moments.

### 17.3 The decision, and the exit code

The decision is `accept` or `reject`, with `policy_name`, `rules_checked`, `violations` and
`evaluated_at`. `seshat verify --policy <file>` prints it under the report:

```
DECISION  REJECT bank-grade (2 of 7 rule(s) failed)
  · layers.C3_security_record.minTrust: C3_security_record is peer-attested, and this policy requires at least role-attested
  · requireRevocationChecked: the verdict is valid-unchecked: a declared status entry was not checked
```

With a policy, the exit code answers the policy's question: `0` accepted, `3` refused by the policy,
`1` the passport did not verify. `3` is new and deliberately not `1`: a passport that verifies and is
then refused by the relying party's own requirements is neither invalid nor valid, and a script that
checks for zero still gets zero only on acceptance. The `valid-unchecked` distinction remains the
verdict's own, in the report and in `--json`; a caller that needs it as a rule asks for
`requireRevocationChecked`.

### 17.4 What a policy does not do

* **It does not change the verdict.** The report and `--json` carry both, side by side.
* **It does not see what the verifier did not check.** A policy can require that revocation was
  checked, not that the issuer is honest.
* **It is not a trust framework.** A policy states one relying party's requirements; nothing makes
  two relying parties agree, and nothing publishes the policy a decision was made under beyond the
  decision itself.

## 18. History and consistency

Two things no single-passport verification could answer: whether a set of passports is one DID's
history, and whether a passport's layers agree with each other. Both are additive; neither changes
the verdict for a passport that was already valid.

### 18.0 What makes a version, and the renewal nobody schedules

A material change is a new version, not an edit: rotating a key, adding or replacing a layer, or
re-issuing a passport all produce a passport whose `previous_version_hash` names the one it supersedes,
with the update proof that authorises it (R-021, R-033). The suite proves it on the paths that exist:
"rotating the assertion key keeps the DID and archives the old key", "after rotating the verification
key, layers signed by the old key still verify", "renew rotates a key and keeps the DID", and the
recovery-key rotation that a second party authorises.

**The 90-day renewal is a command, not a scheduler.** R-021's "automatically every 90 days" is a job an
operator runs against `seshat renew`, because a protocol cannot schedule anything and a passport that
promised to renew itself would be a promise with no clock behind it. What this protocol guarantees is
the shape: a renewal inside the rolling window (§5) produces a version linked to the last one, and a
passport that misses the window is expired rather than silently extended.

### 18.1 The version chain (R-035)

`passport_meta.previous_version_hash` already names the version a passport supersedes, and `seshat
verify` checks the update proof that authorises it (§8, check 9). That covers one step. What it
could not answer is whether a set of files is one history: in order, with nothing missing, and with
nothing re-signed behind the last version.

`seshat chain verify <file|dir>...` answers it.

**The paper's root, beside the Merkle root.** KRS-006 §8.2 writes `NewRoot = H(OldRoot ‖ H(I_new) ‖ t_update ‖
Nonce)`. `versionRoot` computes exactly that, with the domain tag `seshat:version-root:v1` so the value cannot be
confused with another hash of the same bytes, the old root empty for the first version, and a nonce the caller
supplies and records. `buildVersionRoots` produces the running root and the steps that made it, and
`verifyVersionRoots` recomputes each step from the one before it starting at the genesis the verifier names. A
rewritten version changes its own root and every root after it, and the verdict names the index rather than
saying the chain is broken somewhere. The Merkle root over the ordered `passport_hash` values is the inclusion
half: the path that proves one version sits in the set.

```
$ seshat chain verify did-history/
CHAIN  VALID  3 versions, root 6f1c0a52…
  · 2026-01-04  did:seshat:7c1e…  passport_hash 4a0f…  supersedes nothing
  · 2026-04-04  did:seshat:7c1e…  passport_hash 91b2…  supersedes 4a0f…
  · 2026-07-03  did:seshat:7c1e…  passport_hash 0d77…  supersedes 91b2…
```

The order is read from the versions themselves, not from the order they were given in: the start is
the version whose `previous_version_hash` is absent, each next version is the one whose
`previous_version_hash` is the hash just placed, and a set that does not form one walk from one
start is refused with the reason rather than sorted into a plausible order. A gap, two starts, a
loop, two subjects, or a `passport_hash` that its own credentials do not reproduce each fail the
chain.

The root is a Merkle root over the ordered `passport_hash` values, each level hashing a pair with
the domain `seshat:version-chain:v1`. A lone node at a level is promoted unchanged, so the root of a
single-version chain is that version's hash rather than a hash of itself. Any version can be proved
into the root from its leaf and an audit path (`chainAuditPath`, `rootFromAuditPath`), which is what
lets a party commit to a history once and later prove one version is in it without handing over the
rest. Each step of a path carries its side explicitly, because a level with an odd number of nodes
leaves the leaf's index parity out of step with the tree's shape.

The chain does not re-check signatures. Each version is verified by `seshat verify` on its own, and a
chain verdict that also re-verified would be able to disagree with the passport verdicts it was
built from. A chain verdict says: these files are an ordered, gap-free history of one subject, and
this is the root over them.

The leaf is `passport_hash`, which covers the layer payloads, and that settles what a chain can say
about a renewal that changes nothing. A renewal that rotates no key and changes no payload produces
the same `passport_hash` as the version before it: it is the same version, and the chain treats it as
one. Two files with the same hash are collapsed and the verdict says how many it collapsed, rather
than the chain inventing a way to tell two identical versions apart.

```
SAME      1 hash(es) supplied more than once, counted once: 4a0f1c9e8b2d7a63…
```

Adding a timestamp or a counter to the leaf was considered and rejected: the root would then commit
to something the passport does not say, and a party holding the passport could not reproduce it.

**A payload version and a credential-envelope revision.** Two hashes describe a passport and they
answer different questions. `passport_hash` covers the layer payloads: it is what the version chain
commits to, and what an update proof links. `credentials_hash` covers the credential JWTs as
presented: it changes when a credential is re-signed, when its `iat` moves, or when its status entry
changes, even though the claims are identical. A renewal that does neither is one version issued
twice and the chain collapses it silently. A renewal that reissues the credentials under the same
claims is a **revision**: one payload version, a different envelope, and the chain reports it
separately rather than folding it into "counted once", because the one thing it collapsed is the
thing that changed.

A revision is authorised by an update proof like any other supersession, and that proof has
`prev == next`: the version it supersedes and the version it authorises are the same payload. §8
accepts that proof, and it is the only form a reissue can take, because there is no other hash to
name. What it authorises is the replacement of a credential set, not a change to any claim.



### 18.3 Who attests a role (R-023, R-101)

A layer credential carries `seshat.issuer_role`: the role its signer says it holds. Until this
section that string was the whole of the evidence. A DID registered as an ordinary agent could sign
C2 naming itself `guild`, and a verifier holding its card graded the layer `role-attested` and the
passport `valid`. The registry's record of what it had accepted the DID as was never published, so a
verifier had nothing to check.

The trust a layer is graded at is now:

| level | what it means |
| --- | --- |
| `self-asserted` | the issuer is the subject |
| `peer-attested` | another party signed it, in a role this layer does not ask for |
| `self-claimed-role` | another party signed it and named itself the role this layer asks for, and no registry attests that role |
| `role-attested` | the registry that holds the signing DID attests that it is registered in the role this layer asks for |

**Who attests.** The registry that holds the DID, in an attestation it signs with its own verification
key: a compact JWS whose payload names the registry (`iss`), the DID (`sub`), and `seshat.kind` and
`seshat.issuer_role` as the registry recorded them. It is served with the DID's card at
`GET /card/<did>` as `attestation`, and `seshat card fetch` writes it into the card file together with
the registry's own card (`registry_card`), so a verifier that fetched a card can check it offline.

**Who trusts whom.** The attestation is checked against the registry's card: the verifier resolves the
registry's key from the card it holds, verifies the signature, and requires `sub` to be the layer's
issuer, `kind` to be `issuer`, and `issuer_role` to be one this layer mandates. A registry a verifier
holds no card for attests nothing, in the same way an issuer it holds no card for proves nothing. What
the attestation adds is not trust in the registry; it is the registry's statement, which a verifier
that already chose the registry can now read.

**What changes for an existing passport.** Nothing about verification: every credential that verified
before still verifies. What changes is the word next to it. A card names a key, and a role is worth
what the registry says it is worth, so a passport whose issuers are not registered anywhere, or are
registered without a role, grades its third-party layers `self-claimed-role` and is no longer
`role-attested` or `strong`. A registry that serves no attestation is in the same position: its
registrants keep their cards and lose the claim.

### 18.2 Cross-layer consistency (R-023)

Each layer credential is verified on its own: signature, issuer authority, status, dates. Nothing
compared the layers to each other. The `cross-layer` check does, through C1, which the subject signs
and every other layer is bound to.

Three rules.

**No layer credential may be signed before the identity it belongs to existed.** This is the
credential's own `iat`, not a date inside its payload: a C2 signed in January about an agent whose C1
says it was created in March is a credential about somebody who did not exist, whatever its fields say.
The payload dates are checked too, below, because a layer can carry a date without its credential
disagreeing with itself.

**Nothing a layer records as having happened to this agent may predate the identity's creation.** That
covers C2's `credentials[].assessment_date`, C3's `agentHarm_certification.last_assessed`, and C5's
`membership_since`, `issued_at`, `date` and `since`. A credential that says a guild assessed the
agent in January while C1 says the identity was created in March is wrong data, and no signature
makes it right:

```
cross-layer: C2.credentials[0].assessment_date is 2025-01-01T00:00:00.000Z, which is before this identity was created (2026-03-10T00:00:00.000Z): a layer cannot record something that happened to the agent before the agent existed
```

Writing this rule found the library's own samples breaking it: C2's assessment was dated January and
C3's certification February, while C1 put the identity's creation in March. The samples were wrong,
not the rule. Their dates now count back from `now` rather than naming fixed month indices, so the
order holds whatever the caller's clock says, and the samples satisfy the rule they exposed.

**A C2 credential has to name the party that signed C2.** C2 carries the benchmark credentials that
justify the agent's qualifications, and each one names its issuer in `credentials[].issuer_did`. That
name is a claim inside a payload, and the fact is the signature on the layer: a C2 signed by the agent
while its payload names a guild is the agent's claim about the guild, not the guild's credential. The
check compares the two and refuses a mismatch by path:

```
cross-layer: C2.credentials[0].issuer_did names did:seshat:1111…, but C2 was issued by did:seshat:9a3f…: a credential carried inside C2 has to name the party that signed C2, or C2 is the agent's claim about that party rather than that party's credential
```

A guild-signed C2 names the guild; a self-issued C2 names the agent and reads `self-asserted`, which is
what R-025 already says about a layer the agent issues itself. `seshat issue` refuses the same mismatch
at the draft, before a passport exists, because that is where a caller can still fix it: name the agent in the
payload, hand the draft a credential the guild signed with `seshat credential issue` (the issuer signs on its own
machine and the subject places the credential, so the issuer's key never moves), or - the older path, which does
move it - give the layer `issuer_role` and `issuer_keys` so the guild's key file signs it inside the subject's
process.

**A field a layer uses to name another party by DID must carry a DID.** That covers C2's
`credentials[].issuer_did` and C5's `guild_did`, `issuer_did`, `endorser_did` and `partner_did`. A
name that merely looks like an identifier is refused, by path:

```
cross-layer: C5.guild_memberships[0].guild_did is "guild-acme" rather than a DID: the layers name each other by DID
```

What the check does not do is judge whether a layer's claims are true, or whether two layers agree
about a fact. Whether the guild really assessed the agent is the issuer's signature and the
verifier's trusted issuers; whether C2's claimed capability matches C7's live behaviour is not a
consistency question at all.

## 19. Selective disclosure: showing part of a passport

A passport is all-or-nothing. A verifier that wants an agent's reputation tier also gets its training
data, its client list and its key archive. §13 hides one fact - which client vouched - with a
commitment and an authority that already knows the answer; it cannot hide an arbitrary field. This
section is the mechanism that can.

It is RFC 9901, *Selective Disclosure for JSON Web Tokens*, and it does not replace §13. SD-JWT hides
claims from the verifier, not the issuer or the subject: the issuer's signature is the point of the
credential, so `iss` stays in the clear, `exp` must stay in the clear, and `sub` stays there because a
credential about nobody is not a credential about the agent the verifier is talking to. Hiding *which
client* remains the tier credential's job, because that field names a third party.

#### When two fields are the same claim

A cross-layer contradiction is only a contradiction if the two fields are about one thing, and the
papers do not say when they are. The reading this build uses, written down so a refusal can be argued
with: **two fields are the same claim when all three hold** - they name the same property of the same
subject in the same unit; both are dated, so one can be shown to be at least as recent as the other; and
the newer one's window contains the older one's.

Where that holds, the check enforces the two cases the reading settles without knowing anything about
the world:

- **A fact cannot be later than the credential that records it.** C2's `credentials[].assessment_date`,
  C3's `agentHarm_certification.last_assessed`, `incident_summary.last_P0` and `last_P1`, and C5's four
  dated fields are compared with their own credential's `iat`. A credential that reports an assessment
  that had not happened when it was signed is attesting to the future:
  `C2.credentials[0].assessment_date is 2026-07-10T00:00:00.000Z, which is after C2_technical_qualifications was issued at 2026-01-01T00:00:00.000Z`.
- **A rate cannot disagree with its own numerator and denominator.** C4's `lifetime_stats.success_rate`
  against `tasks_completed / (tasks_completed + tasks_failed)`, and C3's `gratis_score_current` against
  the last entry of its own `gratis_score_history`. The tolerance is 0.001, the precision the papers
  print, and the refusal prints both figures.

#### What this deliberately leaves undecided

The papers do not settle these, and a build that guessed would refuse passports whose issuers counted
differently. Each is listed with the reason, rather than enforced quietly:

| Pair | Why it is not a rule here |
| --- | --- |
| C7 `routing_hints.current_specializations` against C2's declared capabilities | R-078 records that the papers disagree with themselves about which governs, so neither does |
| C4 `lifetime_stats.tasks_failed` against C3's incident counts | the papers never say an incident is a failed task |
| C7 `current_sla.quality_floor` against C4 `avg_quality_score` | a commitment and a record over different windows are not the same claim |
| C3's GRATIS score against C4's MIZAN tier | two systems with their own scales, and no mapping between them in the papers |
| C2's `capabilities[]` against C5's guild memberships | the papers do not say a capability must come from a listed guild |

### 19.1 Issuance

Selective disclosure is decided at signing: the digests go inside the signed payload, so a holder
cannot convert a credential that was issued whole.

```
seshat issue --keys agent.json --draft passport.json     # draft names selective and required per layer
```

A layer input names the claims to make disclosable (`selective`) and the claims a verifier must be
shown (`required`). At issuance the named claims move out of `layer` into disclosures, `_sd` and
`_sd_alg` are written into the payload, `seshat.sd_version` and `seshat.required` are added, and the
credential travels as:

```
<issuer-jwt>~<disclosure>~<disclosure>~
```

A disclosure is the base64url of a JSON array: `[salt, name, value]` for an object property,
`[salt, value]` for an array element. The salt is 128 random bits, fresh per claim. The digest is
SHA-256 over the *encoded* disclosure, so whitespace and key order in the JSON never matter: what the
issuer signed is the string.

**SHA-256, and not the SHA3-256 used everywhere else.** A presentation is meant to be readable by an
off-the-shelf SD-JWT verifier, and a non-default `_sd_alg` is what makes it unreadable. The layer hash
and the passport hash are untouched and stay SHA3-256.

Naming a claim the layer does not carry is refused at issuance, by name.

**What a claim is, exactly.** A disclosable claim is one **top-level member of `layer`**, by name. A
JSON path is not a claim: `selective: ["declared_limitations.not_suitable_for"]` is refused by name,
because the mechanism moves members out of an object and has no notion of reaching into one. An array
member travels as a single disclosure holding the whole array, so its elements are not individually
hideable; an implementation that wants per-element disclosure is describing a different mechanism.
Nesting below a disclosed member is therefore all-or-nothing: disclose `declared_limitations` and the
verifier sees everything inside it.

**Freshness of a presentation.** A presentation carries `created_at`, and it is informational: the
holder writes it, no signature covers it on its own, and there is no maximum age a verifier applies to
it. What makes a presentation fresh is the challenge: the verifier's `nonce` and `aud` are inside the
key-binding JWT, the holder can only answer a challenge it was given, and a replayed presentation
fails the nonce check. A verifier that wants an expiry on presentations has to issue a nonce with one,
which is its own policy and not part of this version. The layer credentials a presentation carries keep
their own `exp`, which is checked as usual.



### 19.2 The version, and why it moves

A passport carrying a selective layer is written as `1.1`, in both `seshat_passport_version` and
`passport_meta.seshat_version`; a passport with none is `1.0` in both. The two members are one claim
written twice, and `verifyPassport` refuses a file where they disagree. It also refuses a version
that disagrees with the file, in either direction: a `1.0` passport holding a selective layer, or a
`1.1` passport holding none.

The rule exists because of what an old reader would do. A non-selective verifier's schema does not reject
unknown members, so it would read a selective layer with the disclosable claims silently missing and
call the passport verified. A verifier that implements only the non-selective wire version refuses it instead.

### 19.3 What is always visible

| Claim | Why it cannot be hidden |
| --- | --- |
| `iss`, `sub`, `jti` | the signature is the issuer's, and the credential is about this subject |
| `iat`, `nbf`, `exp` | RFC 9901 requires `exp` in the clear, and a hidden expiry is an unbounded credential |
| `seshat.layer`, `seshat.issuer_role` | these are what the trust level is computed from |
| `seshat.sd_version`, `seshat.required` | a verifier has to know it is reading a selective credential, and what it must see |
| `credentialStatus` | a holder must not be able to hide that it is revocable |

A presentation that hides a declared `credentialStatus` fails. Hiding is not the same as not having
one: a credential that declares no entry is `skipped`, which a policy can refuse with
`requireRevocationChecked`, but a credential that declares one and withholds it is refused.

### 19.4 Presentations

```
seshat present --keys agent.json --passport p.json --aud did:seshat:verifier \
            --nonce "$VERIFIER_NONCE" \
            --disclose C2_technical_qualifications:declared_capabilities --out pres.json
seshat present --presentation pres.json --aud did:seshat:verifier --nonce "$VERIFIER_NONCE"
```

A presentation is one SD-JWT+KB per presented layer, plus the subject, the audience, the creation time
and the holder key. C1 is always presented: it names the subject, the holder key and the home
registry.

The key binding is a JWT with `typ: kb+jwt`, `iat`, `aud`, `nonce` and `sd_hash`, the hash of the issuer's JWT
and the disclosures presented with it, in the exact serialized form. It is signed by the key C1 names
in `cryptographic_keys.verification_key`, which the verifier reads out of C1 rather than from the
presentation: a binding to a key the credential does not name proves possession of nothing. Without a
binding a presentation is a bearer token anyone who receives it can replay.
By default the verifier supplies its own nonce and requires the binding to echo it
([RFC 9901 §4.3](https://www.rfc-editor.org/rfc/rfc9901.html#section-4.3)). Do not take the expected
nonce from the presentation. The explicit `--allow-no-challenge` compatibility mode departs from
RFC 9901; it retains the audience, signature and age checks, gives no freshness proof tied to a
verifier challenge, and the verification report names `no-challenge mode` as a skipped nonce check.

Normal verification requires the relying party to supply the expected audience. It never takes that
value from the presentation. The library's separate `inspectPresentation` operation can check
a presentation's internal consistency without an expected audience. It reports `audience` as
`skipped` and returns a diagnostic report, not a verification verdict.

### 19.5 What the verifier checks

The layer checks are the same ones a passport gets, run on the credential with the disclosed claims
put back. On top of them:

| Check | What it holds |
| --- | --- |
| `holder-key` | the key the bindings verify under is the one C1 names |
| `kb-jwt:<layer>` | `typ` is `kb+jwt`, the audience is this verifier, `sd_hash` covers exactly the disclosures that arrived, the signature verifies, and `iat` is inside the window: at most **300 seconds** old by default, and no more than **60 seconds** in the future. Both are the verifier's, not the holder's; a verifier may shorten the age, and the challenge it issued is what makes the window meaningful |
| `sd-required:<layer>` | the issuer's `seshat.required` and the verifier's own per-layer minimum are both visible |
| `sd-digests:<layer>` | every disclosure resolves into the layer; claims kept back are reported, not treated as absent. Duplicate digest values are refused under [RFC 9901 §4.1](https://www.rfc-editor.org/rfc/rfc9901.html#section-4.1) |
| `sd-format:<layer>` | a disclosure that matches no digest, shadows a claim in the clear, or is duplicated is refused |

Two checks are recorded as `skipped` with their reason rather than made to pass:

* **`passport-hash`**, because a subset of layers cannot reproduce the hash of the whole passport. A
  presentation is a weaker artifact than a passport and must not borrow the passport's integrity claim.
* **the layer `schema` check**, for a layer with claims kept back: the missing members are missing by
  construction, and `sd-required` is what stops a holder hiding a member the verifier needs.

A passport must carry every disclosure of a layer it presents; a claim kept back there fails
`sd-digests` and the layer, rather than verifying as an absent claim.

**A complete worked example is a fixture, not prose.** `conformance/vectors/sdjwt-issuance-and-presentation.json`
carries one selective C2 layer with two disclosable claims, a presentation that opens one and keeps
the other back, the holder's key binding for a named verifier and nonce, and the checks a verifier
must reach. `conformance/run.mjs` recomputes the parts that are arithmetic rather than opinion: the
issuer payload's `_sd` holds one digest per disclosure, the disclosed claims are absent from the
clear layer, the presentation opens exactly one of the two, the key binding names this audience and
nonce, and its `sd_hash` covers the issuer JWT and the opened disclosures in the serialized form
`issuerJwt~disclosure~`. It also checks that the presentation fails for another audience. A reader
implementing this section should be able to produce that file's verdict from the bytes.

### 19.6 What it does not hide

* **The subject and the issuer.** Named in the clear, by design.
* **The layer set.** Which layers are presented, and therefore which are absent.
* **The validity window.** `iat`, `nbf`, `exp` are visible.
* **The revocation index and list.** Visible, so a verifier can check them.
* **How many claims are hidden.** The number of digests in `_sd` is visible, and a credential with
  eleven digests and one disclosure says something about what it is not showing.
* **Linkability across presentations.** The issuer's JWT is unchanged and reused disclosures contain
  the same bytes. The chosen disclosures and key binding can differ, but two verifiers comparing
  the issuer's JWT can still tell they saw the same credential. Fresh salts per presentation would break that and are impossible: the salt is inside the
  issuer's signature. A verifier-side blinded form needs a different scheme, not SD-JWT.
* **Anything about the hidden values.** Selective disclosure is not zero knowledge. A disclosed value
  is plaintext to every verifier that receives it and cannot be taken back, and a digest is only as
  safe as its salt.

## 20. The quorum signature (KRS-006 `passport_signature`)

KRS-006 asks for a 3-of-5 threshold signature over the passport. Two schemes answer that, and the
envelope says which one it carries, because they do not prove the same thing.

The first is a **quorum of ordinary signatures**, and it is what every passport issued so far
carries. Each declared signer signs the same statement with its own Ed25519 key, and a verifier
counts distinct declared signers. It proves *who* vouched: the verdict names them. It costs three
signatures instead of one, up to n verifications, and no unlinkability between shares.

The second is a **threshold signature**, FROST over Ed25519 (RFC 9591), one 64-byte signature from a
group key that any RFC 8032 verifier already accepts. It proves that the group key signed and nothing
about who, or how many, stood behind it (§20.5).

Neither replaces the other. Attribution is load-bearing in this protocol - a layer's value comes from
who issued it, and a verdict that lists its named vouchers is the product - so anything that needs
names uses the counted path. The threshold path exists for the case where the group speaks as one and
the names are not the point. The verdict's `quorum_scheme` says which one a reader is holding, and a
report prints it, so an anonymous threshold can never be read as a set of named attestations.

### 20.1 The statement

Every share signs the same bytes, and nothing else:

```
base64url(canonical JSON of { seshat_version, passport_hash, valid_until })
```

That is a statement about the *assembly* - this set of layer credentials, at this hash, at this
version, valid until this date - and not about the agent.
**The envelope, exactly.** The passport carries the quorum as two members beside its credentials:

```json
"passport_meta": { "threshold": { "k": 3, "n": 3, "signers": ["did:seshat:…", "…", "…"] } },
"passport_signature": {
  "statement": "<base64url of the canonical JSON above>",
  "shares": [ { "kid": "did:seshat:…#verification-1", "jws": "<compact JWS>" } ]
}
```

The statement is base64url without padding over the canonical JSON, and `valid_until` is the
`passport_meta` instant exactly as written there, an RFC 3339 UTC instant with milliseconds: a share
signs the string in the file, not a re-rendered date. Each share is a compact JWS with `typ`
`seshat-threshold+jws`, `alg` `EdDSA`, and a `kid` that is the signer's DID and its verification key
fragment. `conformance/vectors/quorum-envelope.json` is a complete passport with a 3-of-3 quorum,
the three signer cards beside it, and the counted set, so an implementation can reproduce the bytes
rather than infer them.
 The agent's own keys never count toward the
quorum: a quorum the agent is part of would let the agent plus two friends vouch for anything, and the
point of the requirement is that a passport is not the agent's word alone.

### 20.2 The set

`passport_meta.threshold` declares the signers: `{ k, n, signers }`, with `n` equal to the number of
signers named and `k` at least 1 and at most `n`. The passport declares who may vouch for it; a
relying party decides whether it trusts that set, the same way it decides whether to trust a registry.

**This is the counted path's list.** On the threshold scheme (§20.5) the same member is
**informational**: carried for a human reader, never used to decide who signed or whether a quorum
was reached. The participants there are established by the group key and the verified threshold
signature alone, and a verifier MUST NOT read names out of a field the bearer controls into an answer
about a group.

### 20.3 What the verifier counts

| Check | What it holds |
| --- | --- |
| `threshold-quorum` | at least `k` distinct declared signers authenticated by the verifier signed this passport's statement |

**Which clock judges a signer's key.** A share carries no timestamp of its own: the statement it signs
is about the assembly, and a share is the signer saying "this passport, now". So the verifier cannot
judge the key at the share's making; it judges it at the moment it reads the signer's card, and the key
it accepts is the one that card publishes as current. A share signed by a key the signer has since
rotated away from is refused, however well the signature verifies, and a signer that rotates has to
re-sign. That is the opposite of a layer credential's signature, which is judged at its own `iat` and
survives a later retirement; the two rules differ because one artifact dates itself and the other does
not.

**What a quorum does not say.** It says these signers vouched for this assembly at some point while
their current key was current. It does not date the vouching, and it does not say the signers still
endorse anything: a share is a signature by a key, not a live opinion. A relying party that needs
"within the last hour" has to ask the signers again.

A share counts once per signer. A second share from a signer already counted is rejected and named,
because otherwise one party could fill a 3-of-5 quorum alone. A share from a DID the passport did not
declare is rejected and named. The subject cannot be a declared signer or submit a share. A share
counts only if the verifier independently obtained the signer's card and verifies the signature with
its named verification key. A card carried by the passport does not authenticate a quorum signer. Shares that cover a different statement are
a **failure**, not a shortfall: they attest some other passport, and that is a different thing from
having too few.

### 20.4 Fewer than k, and none at all

A passport without a quorum signature is not invalid. It is attested per layer, which is what every
passport before this section was, and `threshold-quorum` is recorded as `skipped` saying so.

A passport with fewer than `k` shares is the same case: `skipped`, with the count in the detail -
`2 of 3 required signature(s): the quorum is not met`. It is not a pass, because nothing was assured,
and it is not a failure, because nothing was contradicted.

The strength of a passport is never lifted by a partial quorum. A relying party that requires the
stronger statement asks for it with the policy rule `requireThresholdQuorum`, which refuses a passport
without an authenticated quorum. A policy can also specify `trustedQuorumSigners`, a non-empty list
of signer DIDs it accepts. When set, at least `k` of the authenticated signers must be on that list.
An allowlist constrains an independently verified quorum; it does not authenticate the cards.
`minQuorumSigners` is the relying party's own positive integer floor. It requires an authenticated
quorum, refuses a passport whose declared `k` is lower, and counts only independently authenticated
shares on `trustedQuorumSigners` when that list is provided. For example, a floor of three and a list
of five trusted signers refuses a 2-of-2 passport even if both of its signers are trusted. This is a
local acceptance rule, not a field signed into the quorum statement.

No version bump accompanies this section. The members are additive, and an older verifier ignoring
them is safe in a way that an older verifier ignoring a hidden claim is not: it misses an extra
assurance rather than accepting a claim it could not see.

### 20.5 The threshold scheme (FROST over Ed25519)

A second scheme exists for a group that speaks as one. It is RFC 9591 (FROST) with the
FROST(Ed25519, SHA-512) ciphersuite, implemented by `@noble/curves`, and this repository writes no
group arithmetic of its own. `docs/adr/0007-frost-threshold-quorum.md` records the library, its
audits, the scheme's assumptions and the alternatives rejected.

**The envelope.** The statement is the same one the counted path signs, and the rest is one
signature:

```json
"passport_signature": {
  "scheme": "frost-ed25519-rfc9591",
  "statement": "<base64url of the canonical JSON of §20.1>",
  "group_key": "<multibase of the 32-byte group public key>",
  "signature": "<base64url of the 64-byte Ed25519 signature>"
}
```

**What the declared signer list is worth here: nothing.** `passport_meta.threshold.signers` is
informational on this path. It is not a statement of who signed - a FROST signature names nobody - and
a verifier MUST NOT use it to decide participants, to count a quorum, or to describe the signers. The
participants are the members of the group whose key verified, established by configuration and by the
signature alone. `k` and `n` in the same member are read only to notice that they disagree with the
configured group key, which is a failure (§20.5, and finding 6 of the tenth review); they are never
the threshold the answer reports.

**Where the group key comes from.** The relying party's own configuration, never the passport. A group
key belongs to a group of independent parties; declared inside one member's card it would make that
member its owner, which is the centralisation a threshold exists to prevent. A passport that named
its own group key would attest nothing but itself, exactly as a card that vouches for itself proves
nothing. A verifier that accepts no group keys refuses every FROST envelope, and that is the correct
default for one that has never been told which groups it trusts.

**What the verifier checks.** In order: the statement is the one it computed from the passport, never
one carried in the envelope; the group key is one it accepts; that key is not retired; the signature
verifies under it as an ordinary Ed25519 signature.

The structural checks on a declared `passport_meta.threshold` run **before** the scheme is chosen, so
a FROST envelope is held to the same shape as a counted one: `k` at least 1, `n` at least `k`, a
declared signer list that is as long as `n` and names nobody twice, and never the passport subject. A
declaration that is not a quorum is not made into one by a FROST signature beside it. A FROST
envelope names nobody, so an **empty** signer list is not a disagreement there: the group's size is
configuration (§20.5). An unaccepted group key leaves the passport
attested per layer only, recorded as `skipped`: an assurance nobody offered is not a contradiction. A
retired key, another passport's statement or a signature that does not verify is a failure.

**The scheme member is not signed, so it cannot downgrade.** `scheme` sits in the envelope and no
signature covers it. Flipping it used to be a downgrade: the FROST signature stopped being read as
one, the counted path found no shares, and the answer became "no quorum met" instead of "here is a
threshold signature nobody verified". An envelope shaped like a threshold signature - it carries a
`group_key`, or a `signature` and no `shares` - under a scheme this build does not know is now a
failure, not a weaker quorum.

**A verifier has to be able to name a group key.** The key is configuration, so every surface that
verifies has to accept it: the API takes `quorumGroups`, and `seshat verify` takes
`--quorum-group <key>=<k>-of-<n>[@<retired-at>]`, repeatable or comma-separated. Without it the
command line can never accept a FROST envelope, and a verifier that cannot accept what the library
can verify is not a verifier of this scheme.

**Nonces sign once.** A signer's nonce pair is good for exactly one signature. Two shares over one
pair, for any two statements, together give away that signer's share - and each signature verifies on
its own, so no verifier can see it happen. A signer therefore refuses a second signature from a pair
it has already used, in the implementation that holds the pair, and a signer that keeps nonces across
restarts has to keep its own record: the protocol cannot enforce it from outside the signer.

**What it proves, and what it cannot.** A FROST envelope proves that the group key signed this
statement. It does not prove how many shares stood behind the signature, which participants signed, or
that the group's k-of-n ceremony was honest. That is not a gap to be closed in a later version: the
threshold is a property of the key material and the ceremony, not of the bytes. The same group public
key can be dealt 3-of-3 and 2-of-3, and a two-share signature verifies under both. A verifier that
needs to see a shortfall, or needs names, uses the counted path, which is the only one that can see
either.

## 21. Replication: one writer, several read-only copies

A registry DID is one writer. This section adds read-only replicas of that writer: they serve the
records, the status list and the log, and they write nothing. It is opt-in in both directions, and a
registry that never sets it behaves exactly as section 14 describes.

### 21.1 Why the log cannot be replayed into state

The public log of section 18 is evidence. It does not carry C1 cards, DID documents, registration
possession proofs or reservation mutations, and publishing a status list moves its serial without
adding a log entry at all. A replica that read `/log` would therefore hold no records to serve and
would have to guess the status-list serial. Tree size is not a status-list serial and a log entry is
not a record.

What replicates is a **checkpoint**: the state itself, signed as one statement.

### 21.2 The checkpoint

A checkpoint is a compact JWS signed by the registry's verification key, the one its card publishes.
Its payload is `typ: "seshat-registry-checkpoint"` and:

| Field | Meaning |
| --- | --- |
| `iss` | the registry DID, which is also `state.registry_did` |
| `epoch` | the fencing generation. A promotion advances it |
| `revision` | strictly increasing within an epoch, independent of tree size and status-list serial |
| `tree_size`, `root` | the log length and Merkle root the checkpoint carries |
| `tree_head` | the registry's signed tree head over that same log, so `/log/head` means the same thing on a replica |
| `iat` | seconds since the epoch. A checkpoint is a statement about the past and does not expire |
| `state` | the state below |

`state` carries the records (with C1, DID document and possession proof), the reservations and their
times, the allocation high-water mark, the exact signed status-list bytes with their serial, the log
entries, and the registry's own card. It never carries private keys, the admin token or operator
configuration. The primary MUST derive the records, reservations, allocation high-water mark,
log and status-list bits from one consistent view. If it cannot capture such a view, it must not
issue a checkpoint. A write after capture does not alter the checkpoint being signed.

### 21.3 Verify before installing

A replica verifies a candidate completely, and installs nothing that fails:

1. the JWS is compact, `alg` is EdDSA, and its `kid` names a key of `iss`;
2. the carried registry card verifies on its own terms (section 14), and the key it names is **the key
   the operator pinned**. A card is self-signed: it proves the holder of a key produced it and says
   nothing about which key, so without a pin a replica would believe whatever key the checkpoint it
   just fetched named;
3. the checkpoint signature verifies under that key;
4. the root is recomputed from the carried entries and equals `root`, the entry count equals
   `tree_size`, and the signed `tree_head` covers the same tree;
5. the carried status-list credential verifies with the pinned registry key at the time of the
   checkpoint. Its identifier and positive serial must be valid, the serial must match the outer
   checkpoint, and its bits must agree with the carried records: only revoked or deactivated records
   have a set bit. A relying party reading the credential applies its own freshness rules.

### 21.4 Stale, repeat, fork

Comparing a verified candidate with the installed checkpoint:

- a **lower epoch**, a **lower revision in the same epoch**, or a **smaller tree** is stale, whatever
  its revision says;
- the status-list serial cannot decrease, even across epochs. Equal serials must carry the exact same
  signed status-list bytes; a conflict at one serial must not replace the installed checkpoint;
- the same epoch, revision, root and tree size is a repeat after the status-list checks, and
  installing it changes nothing;
- the same epoch and revision with a different root is a fork: two checkpoints cannot both be true at
  one position;
- otherwise the candidate's first `tree_size` leaves have to reproduce the installed root. If they do,
  it is new; if they do not, it is a fork.

An inclusion proof for one leaf does not show that one tree extends another, which is why the check is
the prefix and not a proof. A fork is **detectable evidence, not prevented**: the replica keeps the
checkpoint it has, records the contradiction, and stops claiming readiness. It does not replace one
branch with the other, and it does not report the primary to anyone.

### 21.5 Installing, and what a replica serves

A verified checkpoint is written whole and renamed over the installed one, and only then does the
replica answer from it: a request never sees records from one checkpoint beside the status list of
another.

A replica serves `/registry`, `/registry/<did>`, `/did/seshat/<id>`, `/card`, `/card/<did>`,
`/statuslist`, `/log`, `/log/head`, `/log/entry/<i>`, `/health`, `/ready` and `POST /verify`, from the
one checkpoint it holds. `/statuslist` is the primary's exact signed bytes, never a re-signing: a
replica holds no key, and a list it signed would be a claim by nobody. `/trustlist` is refused for the
same reason. Every other write is refused with `403 readOnly`, by the route rather than by a store that
throws.

Every answer carries the state that produced it: `x-registry-epoch`, `x-registry-revision`,
`x-log-tree-size`, `x-log-root` and `x-checkpoint-iat`. A reader that cannot see which state answered
cannot tell a replica's answer from a primary's.

### 21.6 Readiness

A replica's `/ready` is 503, naming the reason, when:

- no checkpoint has been verified yet;
- the last verified contact with the primary is older than the configured bound;
- the checkpoint it serves was produced longer ago than the configured lag bound;
- the primary served a checkpoint that did not verify, or one that contradicts the installed
  checkpoint (a fork).

An authentic but older checkpoint counts as verified contact without replacing the installed state.
The route reports the refusal as `last_refusal` independently of current readiness. A valid response
clears an earlier verification failure, but a detected fork latches in `replication-fork.json` across
restarts and stops installation until an operator clears it. Serving stale state is not a freshness guarantee either way; verifiers still
enforce status-list expiry and their own maximum age.

### 21.7 Promotion and fencing

`seshat registry promote --dir <dir>` turns a replica's directory into a writable primary: it writes the
replicated state into a store, advances the epoch and removes the checkpoint. It refuses a directory
with no checkpoint, and it refuses one with no `registry.keys.json` for the replicated DID, because the
signing key is not replicated: copying the registry's private key into every replica is exactly what
section 21.2 keeps out of the checkpoint.

**A disconnected old primary must be fenced or shut down before promotion.** A higher epoch in a new
checkpoint cannot tell a disconnected node to stop writing; the epoch labels the new generation, and
the operator supplies the fence. Do not auto-promote on loss of contact.

The primary keeps writing while isolated. A write it acknowledged before replication can be lost if
that primary is permanently lost: this design promises neither synchronous durability nor write
availability.

### 21.8 What this is not

This is not consensus, and it does not change the rules for equivocation evidence between different
operators (section 18.5). One operator's replicas detect one operator's fork. A registry that serves
two different checkpoints to two replicas is caught only if an operator compares what they received.

## 22. Requirement index: where each numbered requirement lives

The sections above are written by subject, and a reader who arrives with a requirement number has to find the subject first. This section is the other direction: one entry per requirement the specification numbers, naming the module that holds it. The ids are the specification's own and are stable; the map in `docs/REQUIREMENTS.md` is generated from this section and from the tests.

### R-001 The seven-layer claim structure

The passport is seven ordered layers, C1 to C7, and a layer the schema does not know is refused rather than carried. The layer set and its per-layer checks are in `src/schema.ts`; `src/types.ts` names them for the rest of the build.

### R-002 The issuer each layer has

Every layer carries the issuer role it belongs to, and a layer signed by a party the layer does not admit is not counted as that layer. The role table and the checks are in `src/schema.ts` and `src/verify.ts`.

### R-004 Three keys in C1, and what each one is for

C1 carries a verification key, an agreement key and an assertion key, and they are distinct: a DID document that reuses one key for two purposes is refused. `src/identity.ts` generates them and `src/did-discovery.ts` publishes them.

### R-007 Key rotation, recorded

A rotation writes `key_rotation_history` and `last_key_rotation`, so a signature made before a rotation still resolves and a verifier can see that it did. `src/identity.ts`.

### R-009 The passport_meta block

`passport_meta` carries the version, the schema DID, the instants, the issuing registry and the revocation status and registry. `src/schema.ts` checks the block and `src/issue.ts` writes it.

### R-010 The quorum signature

A passport may carry a quorum signature, and the quorum is the three of five the specification fixes rather than a number a caller chooses: configuration may narrow it and may not widen it. `src/quorum.ts` and `src/verify.ts`; §20 is the long form.

### R-011 The chain over a passport's own history

A passport carries the hash of the version it replaced, so its history is a chain rather than a claim, and a verifier can tell an edited history from an extended one. `src/chain.ts` walks the chain and `src/issue.ts` writes the link.

### R-012 The ninety-day window

A passport's default lifetime is a rolling ninety days, and a renewal writes a new window rather than extending the old one. `src/issue.ts`.

### R-013 What a C2 credential carries

A C2 credential carries its identifier, its issuer, the domain and subdomain, the proficiency score in [0, 1], the verified task count, the benchmark version, the assessment date and its expiry. `src/schema.ts`.

### R-014 Capabilities and declared limitations

C2 declares what the agent is for and what it is not: `not_suitable_for`, `known_biases` and `training_cutoff`. `src/schema.ts`.

### R-016 What C3 carries

C3 carries the GRATIS score and its quarterly history, the GUARD score, the incident counts, the rollback rates and the AgentHarm certification record. `src/schema.ts` checks each field and refuses a C3 without them.

### R-017 What C4 carries

C4 carries the MIZAN score and tier, the lifetime statistics, the compliance flag and any `ported_reputation` entries with the calibration method each was ported under. `src/schema.ts`.

### R-018 What C5 carries

C5 carries guild memberships with their role and membership credential, external certifications with the issuer's DID, and peer endorsements with a strength. `src/schema.ts`.

### R-019 What C6 carries

C6 carries the science certification flag and tier, contributions with a reproducibility score and a record reference, and hypotheses verified and refuted. The flag's field is `science_certification`; `kemet_science_certified` was its name before the rename and is accepted on read so an older credential still verifies, never written, and a layer that sets both to different answers is refused. `src/schema.ts`.

### R-020 What C7 carries, and how fresh it is

C7 carries its instant, availability, current load, available capacity, the current SLA and its routing hints, and a C7 older than five minutes is not current. `src/live-refresh.ts` holds the window and `src/refresh-daemon.ts` the process that keeps it.

### R-022 Validity

A passport is valid when every layer's issuer signature verifies, no layer is revoked or expired, the layers agree with each other, and C7 is inside its window. `src/verify.ts`; §12.2 is the long form.

### R-024 Strength

A passport is strong when C2, C3 and C4 are each issued by a party other than the agent, and a self-asserted layer is named as the reason it is not. `src/verify.ts`.

### R-026 Offline verification

Verification needs no call to the issuer: the credentials carry their own signatures and the status list is fetched, not the issuer asked. `src/verify.ts`.

### R-029 Bootstrap order

A bootstrap issues C1 only, and the DID is written before C1 exists, so an issuance whose anchor write fails is refused rather than issued unanchored. `src/issue.ts` and `src/anchor.ts`.

### R-042 Rules do not run backwards

A rule applies to the states that come after it. A schema document does not cover the credentials written before it existed, a delegation that has expired does not invalidate an action taken while it was live, and a key that was current still resolves a signature made then. `src/schema-publish.ts`, `src/delegation.ts` and `src/identity.ts`.

### R-046 Disclosing named fields

A holder can show named fields and withhold the rest, and the disclosure names the fields it shows rather than handing over the credential. `src/disclosure-policy.ts`, `src/claims.ts` and `src/presentation.ts`; §19 is the long form.

### R-056 The verification budget

Verification stays inside the budget the specification states: 340 ms mean and 890 ms p99 with the warm cache. `docs/PERFORMANCE.md` records the measurement and `test/verify-budget.test.ts` holds the line.

### R-064 Reputation bounded by evidence

A reputation is bounded by the verified tasks behind it, and every verified task has a signed record with its own instant and the counterparty's signature, so the bound is recomputed from records rather than taken as a number. `src/task-record.ts`.

### R-065 Collaboration edges

A verified collaboration is recorded as an edge with both ends named, so a network of duplicated links is detectable rather than invisible. `src/collaboration.ts`.

### R-087 The passport as an asset

A passport exposes an asset value and can move to a new owner with its memory, and the DID does not change when the owner does. `src/ownership.ts`; §12.28 is the long form.

### R-102 Ratings from different scales, in one space

A rating is placed in its own scale before anything compares it: a value with the range it was measured on becomes a fraction in [0, 1], a scale that runs the other way is read the other way, and a value outside its own range is refused rather than clipped. Calibration then weights sources, and one source reporting twice is one opinion, not two. `src/normalise.ts`.

### R-103 A passport two parties hold together

A joint passport binds a human and an agent with a scope, an end and a withdrawal the human signs, and an action is authorised only inside the scope, before the end and while the grant stands. `src/joint-passport.ts`.

### R-104 Reputation per domain, composed rather than averaged

A reputation is kept per domain, each domain computed from its own evidence, and a composite is a declared weighting over domains: a domain with no evidence is absent rather than zero, and a composite that names one is refused. `src/domain-reputation.ts`.

### R-105 A passport that ends

A temporary passport binds one agent to one peer for one purpose until one instant, signed by the agent's own key, and every one of those bounds is checked at verification rather than trusted from the token. `src/temporary-passport.ts`.

### R-100 Human verification before launch

An agent is not launched before the professional who created it has been verified, and the depth of that verification scales with the agent's price. `src/launch-gate.ts`.
