# Open Agent Passport — Specification v0.2

Status: implementation specification for the reference code in this repository.
Derived from KRS-006 (Kemet Research Series, March 2026), §3 (identity model), §4.1
(passport schema) and §8.2 (update protocol). Where this document and the code disagree,
the code is a bug and this document is the intent. Where this document and KRS-006
disagree, §10 says why.

Copyright 2026 Ahmed Salama. This specification is licensed under the Creative Commons
Attribution 4.0 International License (CC BY 4.0):
https://creativecommons.org/licenses/by/4.0/ — you may quote it, implement from it and
build on it, including commercially, with attribution. The reference implementation in
this repository is licensed under the Apache License 2.0; see `LICENSE`.

Conformance words "MUST", "MUST NOT", "SHOULD" are used in their RFC 2119 sense.

---

## 1. Scope

OAP v0.2 defines a portable identity credential for an autonomous agent, usable on its own
without any other Kemet protocol:

* an **identifier** — `did:pangea`, derived from agent entropy, fixed for the agent's life,
  with three keys that rotate independently;
* a **passport** — seven layers of claims about one agent, each layer carried in **its own
  credential**, signed by the party KRS-006 assigns to that layer;
* a **trust level** per layer, derived by the verifier from who signed, so a self-asserted
  claim can never be read as an attested one;
* a **verification procedure** that needs only the passport file and, optionally, a static
  revocation list. No network access is required or performed.

Out of scope for v0.2: the on-chain registry, zero-knowledge proofs, BBS+, field-level
selective disclosure, reputation calibration, live monitoring feeds, and the other Kemet
protocols.

## 2. Terminology

| Term | Meaning here |
| --- | --- |
| Subject | The agent the passport is about, named by a `did:pangea`. |
| Issuer | The DID that signs a layer credential. |
| Layer credential | One compact JWS carrying one layer, signed by that layer's issuer. |
| Passport | The file: metadata plus the layer credentials plus the issuer cards. |
| Issuer card | An issuer's own C1 credential, carried in the passport so its keys resolve offline. |
| Trust level | `self-asserted`, `peer-attested` or `role-attested`, derived by the verifier. |

## 3. Identity substrate

**Identifier.** `did:pangea:<sha3-256(agent_entropy)>`, lowercase hex, where the entropy is
32 bytes generated at creation. The DID MUST NOT change for the life of the agent. It is
not derived from a key, so replacing every key leaves the identity intact.

**Open item — the method itself.** `did:pangea` is a new DID method, and a method needs a
DID document and a resolution path. Neither is specified here yet. Whether `did:pangea`
becomes a method of its own or layers over one that already implements pre-rotation and a
self-certifying identifier (did:webvh is the obvious candidate) is undecided, and it is a
decision, not an implementation detail: it fixes who owns the resolution rules. Until it
is settled this specification defines identifier *syntax and derivation* only, and claims
no DID Core conformance.

**Keys.** C1 MUST carry three keys with distinct roles:

| Role | Algorithm | Purpose |
| --- | --- | --- |
| `verification` | Ed25519 | signs layer credentials the agent issues |
| `assertion` | Ed25519 | signs passport updates and rotations |
| `agreement` | X25519 | key agreement; carried, not used by v0.2 |

Keys are addressed as `did:pangea:<hash>#<role>-<n>`, for example `#verification-1`.

**Archive.** C1 MUST carry `key_archive`: every key the DID has ever had, current ones
included, each with `key_id`, `role`, `public_key_multibase`, `active_from`,
`active_until` (null while current) and `revoked_at`. A verifier resolves a signing key
from this archive, so a credential signed before a rotation still verifies after it.

**Rotation.** `key_rotation_history` records each rotation: which key retired, which
replaced it, when, and which assertion key authorised it. A rotation MUST NOT alter the
DID, MUST close the retired key with `active_until`, and MUST leave the retired key in the
archive.

**Creator binding.** C1 MUST carry `creator_did`, the professional accountable for the
agent. An optional `creator_attestation` — a JWS by the creator over
`{iss: creator, sub: agent, typ: "oap-creator-attestation"}` — is verified when present.

**Update proof.** A passport that supersedes another (`previous_version_hash` non-null)
MUST carry `update_proof`: a JWS by the subject's assertion key over
`{prev, next, iat, typ: "oap-update-proof"}`. Renewal is the only way to change C1; it
MUST NOT re-sign any other layer.

## 4. The passport file

```json
{
  "oap_passport_version": "0.2",
  "passport_meta": { "...": "derived, see §4.1" },
  "credentials": { "C1_core_identity": "<jws>", "C2_technical_qualifications": "<jws>" },
  "issuers": { "did:pangea:<issuer>": "<that issuer's C1 credential>" },
  "update_proof": null,
  "creator_attestation": null
}
```

`credentials` MUST contain `C1_core_identity`. Other layers are optional: a passport with
three layers is a disclosure passport, valid on its own terms. Absence is visible to a
verifier; whether the agent holds the missing layers is not, and cannot be inferred.

### 4.1 `passport_meta` is derived, not signed

Every field is recomputed by the verifier from the layer credentials and compared:

| Field | Rule |
| --- | --- |
| `issued_at` | earliest `iat` among the layer credentials |
| `last_updated` | latest `iat` among the layer credentials |
| `valid_until` | earliest `exp` among the layer credentials |
| `passport_hash` | SHA3-256 over the canonical map of `layer -> layer_hash` |
| `previous_version_hash` | hash of the passport this one replaces, or null |
| `oap_version`, `schema_did` | `"0.2"` and `urn:oap:schema:passport:v0.2` |
| `issuing_registry` | always null in v0.2: there is no registry |
| `revocation_status` | the issuer's own claim; never a revocation check |

A mismatch in any derived field is a failure. The metadata is a summary a reader skims;
the credentials are the evidence.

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
| `oap.layer` | which layer this credential carries; MUST match where it is stored |
| `oap.issuer_role` | the role the issuer claims: `agent`, `guild`, `platform`, `guard`, `registry`, `authorised-entity`, `science-guild`, `network-monitor` |
| `oap.layer_hash` | SHA3-256 of the canonical layer payload |
| `oap.type`, `oap.context` | `VerifiableCredential` + `OpenAgentPassportLayerCredential`; the VC context |
| `oap.derived_from` | null, or `{issuer, vc_id, layer_hash}` when re-issuing content first attested by someone else |
| `layer` | the layer payload (§6) |

`layer_hash` binds the credential to the exact payload, so a payload cannot be swapped for
another of the same shape. `iss` is what the trust level is derived from.

## 6. Layer payloads

Field names and value domains follow KRS-006 §4.1. `src/schema.ts` is the executable form.

`C1_core_identity` is required: `did`, `agent_name`, `agent_version`, `created_at`,
`creator_did`, `cryptographic_keys` (three keys), `key_archive`, `key_rotation_history`,
`last_key_rotation`. `C2`..`C7` are optional and each validated against its own shape:
C2 credentials, declared capabilities, declared limitations and base-model disclosure;
C3 GRATIS/GUARD scores, AgentHarm record, incident counts and FVB rollback rates;
C4 MIZAN score, lifetime statistics, BNE compliance, ported reputation; C5 memberships,
certifications, endorsements, partnerships; C6 contributions, publications, hypotheses;
C7 timestamp, availability, load, SLA, restrictions, maintenance windows, routing hints.

Value domains: any `*_score`, `*_rate`, `availability`, `load`, `capacity`,
`proficiency_score`, `endorsement_strength`, `reproducibility*`, `collaboration_openness`,
`quality_floor`, `availability_target` MUST be in `[0,1]`; counters MUST be integers
`>= 0`; every timestamp MUST be RFC 3339 with an offset; enumerated fields MUST take one
of their listed values.

## 7. Trust levels

Every present layer gets a level, derived from the cryptographic relationship between
issuer and subject — never from a role string alone:

| Level | Rule |
| --- | --- |
| `self-asserted` | `iss == sub`: the agent is talking about itself, whatever role it names |
| `peer-attested` | `iss != sub`, and `oap.issuer_role` is not the role KRS-006 mandates for that layer |
| `role-attested` | `iss != sub`, and `oap.issuer_role` is the mandated role |

Mandated roles: C1 agent; C2 guild or platform; C3 guard; C4 registry; C5
authorised-entity; C6 science-guild; C7 network-monitor.

`role-attested` means "a DID other than the subject signed this in the role the paper
requires". It does not mean the signer is that organisation: until the registry exists
(§10), an issuer's identity rests on its own card. See §11.

**Strength.** `Strong(I(a))` requires C2, C3 and C4 each present and each not
`self-asserted`. A passport that verifies but is not strong is reported as **valid but
weak**, in words, with the reason per layer.

## 8. Verification rules

Passport-level checks, each reported `pass`, `fail` or `skipped`:

| # | Check | Rule |
| --- | --- | --- |
| 1 | `envelope-format` | file parses; version is `0.2`; `credentials.C1_core_identity` present; C1 names a `did:pangea` |
| 2 | `passport-meta` | metadata is structurally valid (§4.1) |
| 3 | `layer-credentials` | every present layer passes the per-layer checks below |
| 4 | `passport-hash` | recomputed hash over layer hashes matches `passport_hash` |
| 5 | `meta-consistency` | `issued_at`, `last_updated`, `valid_until` match the layer credentials |
| 6 | `passport-expiry` | `valid_until` is in the future (60 s skew) |
| 7 | `creator-binding` | `creator_did` is a DID; if `creator_attestation` is present it MUST verify |
| 8 | `update-proof` | if `previous_version_hash` is set, the proof MUST verify under an assertion key in the archive |
| 9 | `revocation` | no layer `jti` and not the subject DID appear in the supplied list; `skipped` when no list is given |
| 10 | `live-freshness` | only when requested: C7 timestamp at most 300 s old |

Per-layer checks: `format`, `layer-match`, `issuer`, `issuer-role`, `issuer-key`,
`signature`, `subject-binding`, `layer-hash`, `derived-from`, `schema`, `validity-window`,
`credential-type`.

A layer fails closed: if its issuer's key cannot be resolved (no issuer card, key not in
the archive), the layer fails rather than being skipped. A check that cannot run is
`skipped`, never `pass`.

Verdict: `invalid` if any check fails; `valid-unchecked` if all pass but revocation was
skipped; otherwise `valid`. The CLI maps these to exit codes `1`, `2`, `0`.

## 9. Revocation

A static JSON list the verifier chooses to trust:

```json
{ "type": "OAPRevocationList2026", "id": "urn:oap:revocation:list",
  "updated": "2026-12-14T09:00:00.000Z",
  "entries": [ { "id": "urn:uuid:...", "did": "", "reason": "...", "revoked_at": "..." } ] }
```

An entry revokes a layer credential when its `id` matches that credential's `jti`, and a
subject when its `did` matches. An entry MUST name at least one. The list is unsigned in
v0.2 and its authority is entirely the verifier's decision to load it.
`passport_meta.revocation_status` MUST NOT be treated as a revocation check.

## 10. Departures from KRS-006

| KRS-006 | v0.2 | Why |
| --- | --- | --- |
| `passport_signature` as a 3-of-5 threshold signature | one Ed25519 signature per layer credential | No threshold signer implemented; per-layer signatures replace a single envelope signature. |
| The identifier is written `did:kemet:{sha3-256(agent_entropy)}` | `did:pangea:{sha3-256(agent_entropy)}` | Same derivation, different namespace: Pangea is the project name that stays. Nothing else about the identifier changes. |
| A published DID method with a DID document and a resolution path | identifiers are formed, parsed and used; the method is not specified or published | Open item for S5: own method, or layered over did:webvh. No DID Core conformance is claimed until it is settled. |
| `did_document_url` published to IPFS (R-005) | field carried, always null | No IPFS publishing yet. |
| `issuing_registry`, on-chain revocation | null and an informational URL | No registry (S4/S5). |
| ZK proofs (`zk_security_proof`, `zk_economic_proof`) | fields accepted, never produced or verified | Out of scope. |
| Nested VCs per C2 credential with `vc_signature` | carried as data, never verified | The layer credential is the signature that counts. |
| Field-level selective disclosure (BBS+/SD-JWT) | layer-level disclosure only | No ZK library; layer granularity needs no new cryptography. |
| `Fresh(C7) <= 5 min` inside `Valid()` | opt-in check, off by default | A passport lives 90 days; its live layer does not. |
| Live monitoring feed for C7 (R-027) | C7 is a credential like any other, usually self-issued | No monitors exist yet; the trust level says so. |
| Registry-anchored issuer identity | issuer identity rests on its own card | Nothing else is available offline (S5). |
| Reputation calibration and transfer | `ported_reputation` carried as data | Out of scope. |
| Cross-layer consistency (R-023) | not implemented | S3. |
| Merkle version chain (R-035) | `previous_version_hash` chains passports, no Merkle root | S5. |

## 11. Security considerations

**A role claim is not an accreditation.** `role-attested` proves that a DID other than the
subject signed a layer in the mandated role. It does not prove that DID is a guild, a
guard or a registry: the issuer card is self-signed, and there is no registry to check it
against. Until S5, treat `role-attested` as "someone else signed this", not as "an
authority confirmed it". A verifier that needs more must keep its own list of trusted
issuer DIDs — which is exactly the policy layer v0.2 does not have.

**Self-assertion is not truth.** No check in §8 is about accuracy. A verifier that accepts
a weak passport learns "this key asserts these claims about itself, unchanged since
signing".

**A passport is a bearer credential.** Nothing binds it to the process presenting it: no
challenge-response, no proof of possession, no nonce. Anyone holding the bytes can present
them.

**Key compromise.** A stolen verification key forges layers until the passport is renewed
with a rotated key; a stolen assertion key forges updates. Recovery works because the DID
does not move, but nothing announces the compromise: the archive records rotations, not
why, and a verifier that never saw the earlier passport cannot tell a rotation from a
first issue.

**The method is not yet a standard.** `did:pangea` is a naming and derivation rule in this
repository, not a published DID method. Two independent implementations cannot resolve each
other's identifiers until the method is specified, so an identifier is portable today only
in the sense that any implementation can re-derive it from the same entropy.

**Layer omission is silent.** A disclosure passport is indistinguishable from one whose
other layers were never issued. Verifiers that require a layer MUST check that it is
present, not merely that what is present is valid.
