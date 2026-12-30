# The `did:seshat` DID Method

Version 0.2 — 30 December 2026

Change in 0.2: §2.2 is new. The method now says what ties a key to an identifier - the home registry's signed
binding - and what a verifier does without one. An unbound passport verifies as `valid-unchecked`, never as `valid`.

Status: specified and implemented in this repository; submitted for listing in the W3C DID
Extensions registry as https://github.com/w3c/did-extensions/pull/788, not yet merged.
Reference implementation: `src/didresolver.ts`, `src/didseshat.ts`.

This document follows the W3C DID Method specification template. It is normative for this
repository: where the code and this document disagree, the code is a bug.

---

## 1. Method name

The method name is `seshat`, so every identifier begins `did:seshat:`.

## 2. Method-specific identifier

A `did:seshat` identifier is:

```
did:seshat:<method-specific-id>
```

where `<method-specific-id>` is the lowercase hexadecimal SHA3-256 digest of 32 bytes of
agent entropy:

```abnf
seshat-did       = "did:seshat:" method-specific-id
method-specific-id = 64HEXDIGLC      ; sha3-256 of the agent's 32 bytes of entropy
HEXDIGLC         = "0" / "1" / "2" / "3" / "4" / "5" / "6" / "7"
                 / "8" / "9" / "a" / "b" / "c" / "d" / "e" / "f"
```

Rules:

* The identifier MUST be exactly 64 lowercase hex characters after the method prefix.
  Uppercase hex is not a valid `did:seshat` identifier, and a resolver MUST return
  `invalidDid` rather than normalise it.
* The entropy MUST be 32 bytes from a cryptographically secure random source, generated once
  by the agent (or its creator) and kept private.
* The identifier is **fixed for the agent's life**. Keys rotate; the identifier never moves.
* The entropy is never published. Publishing it would let anyone re-derive the identifier,
  which is not itself a secret, and would say nothing about the keys.

### 2.1 What the identifier does and does not commit to

The identifier commits to entropy only. It does **not** commit to a public key, unlike
`did:key`, and it does not name a host, unlike `did:web`. That is deliberate: the keys must
be able to rotate while the identifier stays the same, and an agent has no DNS name.

The consequence is stated plainly because it is the method's main limitation: **a
`did:seshat` identifier is not self-certifying.** Given only the identifier, nobody can
compute the keys that should answer for it, or check that a document is the right one. That
is what resolution sources and the registry are for (§5, §6).

### 2.2 What does commit to the key: the registry's binding

Because the identifier says nothing about the key, "the key in this passport signed this passport" is a
statement the passport makes about itself: anyone can mint a DID and sign a C1 for it, and a revoked DID can
sign a fresh C1 pointing at a status index nobody revoked. The party that says which key belongs to an
identifier is the identifier's home registry, and it says it in a signed object, the **registry binding**:

```json
{
  "typ": "seshat-registry-binding",
  "did": "did:seshat:8f14…c67",
  "verification_key_multibase": "z6Mk…",
  "verification_key_id": "did:seshat:8f14…c67#verification-1",
  "status_index": 0,
  "status_list": "https://registry.example/statuslist",
  "registry_did": "did:seshat:1b2c…",
  "issued_at": "2026-12-30T18:00:00.000Z",
  "expires_at": "2027-03-30T18:00:00.000Z"
}
```

It is served at `GET /did/seshat/<id>/binding` and signed with the registry's own assertion key. A verifier
checks it against the key it accepted and refuses the passport when the identifier, the key, the status index
or the status list disagree with what the passport presents.

**Where the trust in that signature comes from.** The root of trust is a key the verifier holds out of band:
`registryBindingKeys` in the library, `--registry-key <did>=<file>` on the command line. A registry DID
resolved to a URL is an address to fetch from, not evidence of who answers there; the URL is a name, and the
pinned key is the anchor.

A verifier that has no pinned key for the home registry has a second, weaker route: it may fetch the
registry's card from the origin it was told to read and check the binding against the key in that card. That
trust rests on TLS to an address the person verifying chose, and the verdict says so by recording
`registry_binding_key_source: "origin"` rather than `"pinned"`. A key is never taken from the passport itself.

**What an unbound passport is.** Not `valid`. A passport with no binding anywhere - an older passport, or a
home registry that cannot be reached - verifies as `valid-unchecked`, and the verdict names what did not run.
An unchecked verdict is not a pass: the command line exits 2 for it, and a policy that requires a bound key
refuses it. A binding that is present and contradicts the passport is a failure, with the disagreement named,
and it never falls back to trusting the passport's own fields.

## 3. DID document

A `did:seshat` DID document is JSON:

```json
{
  "@context": [
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/security/suites/ed25519-2020/v1",
    "https://w3id.org/security/suites/x25519-2020/v1"
  ],
  "id": "did:seshat:8f14e45fceea167a5a36dedd4bea2543…",
  "controller": ["did:seshat:8f14e45fceea167a5a36dedd4bea2543…"],
  "verificationMethod": [
    {
      "id": "did:seshat:8f14…c67#verification-1",
      "type": "Ed25519VerificationKey2020",
      "controller": "did:seshat:8f14…c67",
      "publicKeyMultibase": "z6Mk…"
    },
    {
      "id": "did:seshat:8f14…c67#assertion-1",
      "type": "Ed25519VerificationKey2020",
      "controller": "did:seshat:8f14…c67",
      "publicKeyMultibase": "z6Mk…"
    },
    {
      "id": "did:seshat:8f14…c67#agreement-1",
      "type": "X25519KeyAgreementKey2020",
      "controller": "did:seshat:8f14…c67",
      "publicKeyMultibase": "z6LS…"
    }
  ],
  "authentication": ["did:seshat:8f14…c67#verification-1"],
  "assertionMethod": ["did:seshat:8f14…c67#assertion-1"],
  "keyAgreement": ["did:seshat:8f14…c67#agreement-1"],
  "seshat": {
    "creator_did": "did:seshat:2b…",
    "agent_name": "Scribe",
    "agent_version": "1.2.0",
    "key_archive": ["verification-1", "assertion-1", "agreement-1"],
    "home_registry": "did:seshat:2b…"
  },
  "proof": {
    "type": "JsonWebSignature2020",
    "created": "2026-12-14T10:00:00.000Z",
    "proofPurpose": "assertionMethod",
    "verificationMethod": "did:seshat:8f14…c67#assertion-1",
    "jws": "eyJhbGciOiJFZERTQSIsInR5cCI6ImRpZC1kb2N1bWVudCIsImtpZCI6…"
  }
}
```

Requirements:

1. `id` MUST be the identifier being resolved.
2. `verificationMethod` MUST contain one entry for **every key in the agent's archive**,
   current and retired, each with `controller` equal to `id`.
3. `authentication`, `assertionMethod` and `keyAgreement` MUST reference only the **current**
   key of each role — the key record with no `active_until`. A retired key verifies what it
   signed and authorises nothing new.
4. `keyAgreement` MAY be absent if the agent published no agreement key; `authentication` and
   `assertionMethod` MUST each contain exactly one entry.
5. The document MUST carry a `proof` (§4).
6. `seshat` is an extension member. A DID Core consumer that does not understand it MUST ignore
   it; nothing in this method depends on a consumer reading it.
7. `seshat.home_registry`, when present, MUST be a `did:seshat` identifier: the registry that speaks
   for this identifier (§6.5). Only its subject can write it, because only its subject can sign
   the document.
8. `service` is **optional**, and a document without it is complete. When present it is an array of
   `{id, type, serviceEndpoint}` entries, following DID Core:
   * `id` MUST be `<this did>#<fragment>`, the fragment MUST be unique within the document, and it
     MUST NOT collide with a `verificationMethod` id: one id must not mean two things.
   * `type` MUST be a non-empty string or a non-empty array of them.
   * `serviceEndpoint` MUST be a non-empty string, an object, or a non-empty array of strings.
   * The entries are covered by the document proof like every other member, so an endpoint cannot be
     added or changed after the subject signed. A verifier that does not understand `service` MUST
     ignore it; nothing in this method depends on a consumer reading it.

### 3.1 Why retired keys stay in the document

A signature made by `assertion-1` in November must still verify in December, after
`assertion-2` has replaced it. If the document dropped retired keys, every signature made
before a rotation would become unverifiable at exactly the moment the agent rotated. Keeping
the archive in the document is what makes "keys rotate, the identity does not" true in
practice and not only in the paper.

## 4. Document proof

The document is signed by the agent's **assertion key**, over the RFC 8785 canonical JSON of
the document with the `proof` member removed:

```
signing input = canonicalize(document \ {proof})
jws           = JWS(EdDSA, key = assertion key, payload = signing input)
kid           = "<did>#<assertion key id>"
```

A verifier MUST:

1. reject the document if `proof.type` is not `JsonWebSignature2020`;
2. reject it if `proof.verificationMethod` is not one of its own `verificationMethod` entries;
3. reject it if that entry's `controller` is not the document `id`;
4. reject it if that entry is not in `assertionMethod`;
5. recompute the signing input and reject the document if the JWS payload differs from it
   (a valid JWS over *other* bytes proves nothing about this document);
6. reject it if the signature does not verify against that key.

The assertion key signs, not the verification key: a document is a statement about the agent,
and the repository already reserves the assertion key for statements the agent makes about
itself or commits to (passport updates, work agreements). The verification key signs
credentials the agent issues to others.

### 4.1 What the proof establishes, and what it does not

The proof establishes that the document was produced by the holder of the key it lists, and
that the key list, the service endpoints and the `seshat` block have not been altered since.

It does **not** establish that the key belongs to the identifier. Nothing in a
`did:seshat` identifier ties it to a key; the binding comes from the source that published
the document, and from the registry once one exists (§6). A resolver that trusts an
unauthenticated source is trusting that source, not the cryptography.

## 5. Resolution

### 5.1 Input and output

Resolution takes a DID and returns a DID document or an error, following the DID Resolution
data model:

```json
{
  "didResolutionMetadata": { "contentType": "application/did+json" },
  "didDocument": { "...": "..." },
  "didDocumentMetadata": { "created": "2026-12-14T10:00:00.000Z" }
}
```

Error values this method uses:

| `error` | Meaning |
| --- | --- |
| `invalidDid` | not a DID, or not 64 lowercase hex characters after `did:seshat:` |
| `methodNotSupported` | a DID of another method |
| `notFound` | every configured source answered "I do not have it" |
| `invalidDocument` | a source returned something, and it failed §4 or named another `id` |
| `sourceUnavailable` | a source could not be reached |

A resolver MUST NOT answer `notFound` when a source was unreachable. An outage is not
evidence that a DID does not exist, and a verifier that conflates the two fails open.

### 5.2 Resolution sources

Because the identifier commits to nothing but entropy, resolution needs a source. This method
defines three source profiles. A resolver is configured with one or more, in priority order.

**Profile A — local document store.** A directory holding one file per agent,
`<dir>/<method-specific-id>.json`. Intended for offline use, tests, and an agent's own
records. Trust: the filesystem.

**Profile B — HTTPS well-known path.** A server publishes documents at

```
{base}/did/seshat/{method-specific-id}
```

with `Content-Type: application/did+json`. `404` means "not held here"; any other non-2xx is
an error, never a miss. Trust: TLS to the host, and the host's own integrity.

**Profile C — the Seshat registry** (§6, Phase 5 of the roadmap). Trust: the registry, which
is expected to check issuer and agent identity at registration.

A resolver MUST try its sources in configured order and MUST stop at the first document that
passes §4. It MUST NOT skip past a document that failed verification to look for a friendlier
one: a tampered answer is an error, not a miss.

### 5.3 What resolution does not give you

* **No caching rule yet.** `didDocumentMetadata` carries `created` only. There is no
  `versionId`, no `updated`, and no signed version chain, so an older document replayed by a
  hostile source is indistinguishable from the current one unless the caller pins a document
  or the registry answers. `proof.created` is not a substitute: the proof covers the document with
  `proof` removed, so `created` is not signed, and a subject that re-signs can date a document
  anywhere. A resolver may remember the newest `created` it accepted per DID as a guard against a
  stale mirror (SPEC §8.1), and a verifier that needs ordering uses the document's signed key
  archive against an archive it holds itself. A cache inherits exactly that limit: it is a source
  like any other, and a document it serves is only as current as the archive the verifier can
  judge it against.
* **No global resolvability.** Two implementations resolve the same DID only if they share a
  source. `did:seshat` is not resolvable "from the identifier alone" the way `did:web` is
  from DNS.
* **Deactivation is reported, not signed by the method.** A document may carry
  `seshat.deactivated: true`, and only its subject can sign that. A registry-side deactivation
  therefore travels beside the document, in `didDocumentMetadata.deactivated` (§6.4), which
  a resolver reads only if the source publishes a resolution result. A source that serves a
  bare document cannot report a deactivation at all.

## 6. Operations

### 6.1 Create

1. Generate 32 bytes of entropy from a CSPRNG.
2. Derive `did = "did:seshat:" + sha3_256(entropy)` in lowercase hex.
3. Generate three key pairs: Ed25519 verification, Ed25519 assertion, X25519 agreement.
4. Build C1 with the keys and the archive, and issue it as a layer credential.
5. Build the DID document from C1 and sign it with the assertion key (§4).
6. Publish it to at least one source (§5.2).

Steps 1–5 are implemented (`generateAgentIdentity`, `assemblePassport`,
`didDocumentFromC1`). Step 6 is the operator's job today: the repository publishes to a
directory, and the HTTPS profile is implemented for reading.

### 6.2 Read

Resolution as specified in §5. No network access is required for Profile A.

### 6.3 Update

An update is a key rotation. It MUST:

1. be authorised by the assertion key that is current **before** the update, which is the same
   rule the passport's update proof follows. That key is the authorising key, and it is recorded
   as the rotation's `signed_by`;
2. add a new key record for the rotated role and set `active_until` on the old one;
3. keep the retired key in `verificationMethod`;
4. move `authentication`, `assertionMethod` or `keyAgreement` to the new key;
5. re-sign the document with the assertion key that is current **after** the update — the new one
   when the assertion key itself is being rotated. This is the document proof key, and it is not
   the authorising key in that case: the old key authorised the rotation, and the new key signs
   the result. A document signed by the retired key fails, because key eligibility is judged at
   the instant the verifier runs (SPEC §8.1).

The identifier does not change. Implemented in `rotateKey` and `didDocumentFromC1`.

### 6.4 Deactivate

Deactivation is expressed twice, and it is terminal.

1. **In the document.** A subject may publish a document carrying `seshat.deactivated: true`,
   signed like any other. Only the subject can write that member, because only the subject
   can sign the document.
2. **In the status list.** The identifier's bit in the revocation status list is set, so any
   verifier that checks a credential declaring that list fails closed.

Because a third party cannot rewrite a signed document, a registry that deactivates an
identifier reports the state beside the document rather than inside it: the resolution result
carries `didDocumentMetadata.deactivated: true`, and the document itself is served unchanged
so its proof still verifies. A resolver that supports the DID resolution HTTP(S) binding asks
for that shape and MUST report `deactivated` when the metadata says so, or when the document
member does.

A deactivated identifier MUST still resolve, and it resolves the way W3C DID Resolution's Resolve
algorithm says a deactivated DID resolves: `didDocument` is `null`, `didDocumentMetadata` carries
`deactivated: true`, and the resolution metadata names nothing — there is no representation to give a
media type to, and the algorithm defines no error for this branch. A caller therefore learns the
identifier was deactivated rather than that it never existed, because `notFound` returns no document
metadata at all. This method used to return the document with the flag beside it; the algorithm is
normative and the answer changed to follow it.

A deactivated identifier MUST NOT be re-registered or re-created: deactivation is final, and a
registry that accepts the identifier again has undone it. A resolver that caches answers keeps
answering with the last one it accepted until the cache entry expires, which is what a caller clears
the cache for when it has reason to doubt what it was told.

### 6.5 One home per identifier

A `did:seshat` identifier has no parent, so nothing in a name hierarchy says who is authoritative
about it. This method says it explicitly instead: an identifier has **one home registry**, the
registry that holds its record, and it is named in two places that its own keys sign —
`seshat.home_registry` in the DID document (§3) and `seshat.home_registry` in the `C1_core_identity`
credential of its passport. A registry that accepts the registration MUST refuse a document
whose home differs from the passport's, and verification MUST refuse a document, served at the
DID's home, that names another home.

The consequence for resolution is what makes federation tractable: a resolver that knows where
the identifier lives has exactly one place to ask, so two registries cannot return two different
documents for one identifier and neither is "the right one". `docs/SPEC.md` §16 specifies how a
verifier finds that registry without a central authority, and what the rule does not cover: an
identifier's holder can sign two documents naming two homes, and nothing here detects that
without a monitor comparing answers.

## 7. Security considerations

**The identifier is not a key.** See §2.1 and §4.1. A verifier that accepts a document
without checking its proof is trusting the transport. A verifier that checks the proof is
trusting the key holder, which is the best this method can do without a registry.

**Key compromise.** A stolen assertion key forges documents and passport updates until a
rotation is published; a stolen verification key forges credentials the agent issues. Neither
is announced: the archive records rotations, not why. A verifier that has never seen an
earlier document cannot tell a rotation from a first issue.

**A second home.** Nothing in the method stops a subject from signing two documents that name
two different home registries, and registering each at its home. Each registry holds a true
record, and the fork is visible only to a verifier that compares the two answers. The single-home
rule binds registries and verifiers; it cannot bind the identifier's own holder.

**Replay of old documents.** With no version chain, a source can serve yesterday's document
and a resolver will accept it if its proof is valid. Pinning, or the registry, is the answer;
neither exists yet.

**Entropy loss.** The identifier cannot be re-derived from the keys, so losing the entropy
means losing the ability to prove the identifier is yours — the keys still sign, but nothing
re-derives the identifier. Store the key file, which holds both.

**Correlation.** The identifier is a stable pseudonym: everything an agent does under one
`did:seshat` is linkable. The method does not support pairwise identifiers. An agent that
needs unlinkability must hold several identifiers, and nothing in this repository manages
that.

## 8. Privacy considerations

* The identifier reveals nothing about the agent beyond 256 bits of derived entropy. It is
  not derived from a name, a host, or a key.
* The document reveals the agent's full key history, which is a linkability surface: two
  documents with an overlapping archive are the same agent, even under a different
  identifier if the archive was copied. It also reveals the creator DID and the agent name,
  which a privacy-sensitive deployment may not want to publish. Nothing here supports
  publishing a partial document; a future version should.
* Resolution traffic tells the source which identifiers a verifier is interested in. Profile
  A avoids that; Profiles B and C do not.

## 9. Conformance of this implementation

| Requirement | Status |
| --- | --- |
| Identifier derivation, parsing, validation (§2) | implemented |
| Document construction from C1 (§3) | implemented |
| Document proof, signing and verification (§4) | implemented |
| Profile A, local document store (§5.2) | implemented |
| Profile B, HTTPS well-known path (§5.2) | implemented for reading; no server shipped |
| Profile C, registry source (§5.2) | implemented: `GET /did/seshat/<id>` on the registry, read by `HttpDidSource` |
| Resolution error semantics (§5.1) | implemented |
| Update and rotation (§6.3) | implemented |
| Deactivation (§6.4) | implemented: document member, status-list bit, resolution metadata, terminal in the registry |
| Version chain, `versionId` (§5.3) | not implemented |
| One home registry per identifier (§6.5) | implemented: signed in the document and in C1, enforced at registration and at verification |
| W3C DID Extensions registry entry | submitted: [w3c/did-extensions#788](https://github.com/w3c/did-extensions/pull/788), not yet merged |

Conformance is tested rather than claimed. The document uses DID Core 1.0 member names, and
`runDidMethodConformance` (SPEC §12.63) holds this method to the ten checks a generic resolver can apply from
outside - identifier syntax, resolution shape and media type, document id and context, absolute verification
method and service ids, determinism, `notFound` against `invalidDid`, and deactivation. This method passes all
ten: it offers deactivation, so the suite's deactivation check runs instead of being skipped, and
`test/did-method-conformance.test.ts` asserts that nothing is skipped and that the count of passing checks is the
count of checks.

What is still missing is not conformance but a resolution path a conforming consumer can reach: the method has
none until the registry entry is merged, which is the world's decision rather than this repository's.
