# Conformance vectors

Files that say exactly what this protocol computes, with the inputs and the expected
output side by side. An implementation of `did:seshat` in any language can be checked against them
without reading this one.

```bash
npm run conformance      # writes the vectors, then checks every one of them
node conformance/run.mjs # checks the vectors that are in the tree
```

`generate.mjs` writes the files; `run.mjs` is the check. `run.mjs` uses nothing but Node's own
`crypto` and `zlib`, so it is a check on the vectors rather than a restatement of the library.

## Regenerating the vectors

`npm run conformance:update` rewrites the files. Five of them - the FROST threshold vectors - are
randomized by construction: a FROST signature depends on nonces, and the dealer's higher coefficients
are random, so regenerating produces different but equally valid bytes every time.

The update keeps the committed bytes for those five when the only differences are the randomized
fields (`signature`, and anything inside `nonces`, `commitments` or `shares`), prints what it kept,
and names any change outside that set before writing it. `--force` rewrites them anyway. So a
regenerated tree stays clean, and a real edit to one of those files still shows up in the output
rather than hiding in the noise.

## A second implementation, in Python

`implementations/python/` is an implementation written from the specification and these vectors
alone, by someone who did not read this repository's code. CI installs it and runs it against the
files in the tree on every push:

```bash
python -m pip install ./implementations/python
python -m seshat.conformance conformance/vectors
```

A vector its runner does not recognise is an error rather than a skip, so a new vector here without
a matching check there turns the build red instead of passing quietly.

## The rules every vector assumes

- **Canonical JSON is RFC 8785**: object keys sorted, no whitespace, strings and numbers in their
  ECMAScript form. Every `signing_input` and `canonical` field is that serialization, printed.
- **Hashes are SHA3-256**, lowercase hex, over the UTF-8 bytes of the canonical JSON — except the
  tier commitment, which is over a plain concatenated string and says so.
- **Signatures are compact EdDSA JWS** (`alg: EdDSA`, `typ: JWT`, `kid: <did>#<key id>`), verified
  against the `public_key_jwk` in the vector. The JWS signs the UTF-8 bytes of `signing_input`.
- The keys in the vectors are throwaway test material, not secrets, and must never be used for
  anything else.

## The vectors

| File | What it pins down |
| --- | --- |
| `layer-hash.json` | `seshat.layer_hash` is SHA3-256 over the canonical JSON of the layer payload |
| `passport-hash.json` | `passport_meta.passport_hash` is SHA3-256 over the canonical JSON of the layer-hash map |
| `layer-signature.json` | a layer credential is a compact EdDSA JWS over the canonical credential payload |
| `did-document.json` | a DID document's proof signs the canonical document with `proof` removed, and a document whose bytes differ is refused whatever its signature says |
| `status-list-encoding.json` | index *n* is bit *n*: byte `n>>3`, mask `0x80>>(n&7)`; `encoded` is base64url(GZIP(bytes)) with no padding |
| `tier-commitment-v2.json` | `sha3-256("seshat:tier:v2:" + authority + ":" + tier + ":" + client + ":" + worker + ":" + nonce)`: the current derivation, which binds the authority so two authorities cannot be joined through one client |
| `tier-commitment.json` | `sha3-256("seshat:tier:" + client + ":" + worker + ":" + nonce)`. **Deprecated**: it does not bind the authority. Kept so a credential issued under it stays checkable |
| `trust-list.json` | a trust list is a signed payload with a `serial` that must increase on every republication |
| `registration-possession.json` | a registration is authorised by a signed statement naming the passport it registers, the document, the kind and the role |
| `capability-limits.json` | the answer to a capability request comes from the passport: an amount above the stated maximum is refused, another currency does not transfer a limit, and a capability with no stated limit cannot answer an amount question |
| `currency-name.json` | the unit a money amount is written in is a three-letter fiat code or a named token: upper case only, and case is part of the name, so `usdc` is refused rather than folded to `USDC` |
| `work-price-tax.json` | a price with a tax treatment is read as net, tax and total, exact on the decimal strings and rounded half-up once |
| `payment-receipt.json` | a payment receipt id derives from its statement, so co-signing does not move it |
| `quorum-envelope.json` | a complete passport whose quorum is three ordinary Ed25519 signatures over one statement: the statement bytes, a share per declared signer, and the counted set (wire-level) |
| `quorum-frost.json` | a passport whose quorum is one FROST signature (RFC 9591, Ed25519) over the same statement, under a group key the verifier accepts from its own configuration. The signature is an ordinary Ed25519 signature, so an outside verifier checks it without knowing FROST (wire-level) |
| `quorum-frost-retired-key.json` | the same envelope under a group key this verifier retired: refused, and named as a retirement rather than a shortfall (wire-level) |
| `quorum-frost-wrong-statement.json` | an envelope whose statement is another passport's: refused, because the verifier computes the statement and never trusts the one carried (wire-level) |
| `quorum-frost-duplicate-share.json` | one participant's commitments presented twice: refused while the signature is assembled, so no verifier ever sees it. Marked `signerOnly`: reusing a nonce pair produces a valid signature that leaks the share, so a verifier has nothing to refuse and this cannot be a verification vector. Both runners skip it by that marker and name the signer's own test that proves it |
| `quorum-frost-shortfall.json` | a verification vector, from the bytes: a signature aggregated from two shares verifies under the group key of a group dealt 3-of-3, so a verifier cannot see a shortfall and a FROST verdict names its scheme without claiming a count. Both implementations verify the signature with plain Ed25519 against the key in the vector; no signing session is re-run and no FROST library is needed |
| `credentials-hash.json` | `credentials_hash`, the value a registration is bound to, byte for byte |
| `canonicalisation.json` | RFC 8785 where a language serialiser differs: `1.0`, `-0.0`, `1e-7`, `1e-6`, `1e+21`, a non-ASCII string, and a key order that only UTF-16 sorting produces |
| `negative-tampered-layer.json` | a payload edited after signing must fail `layer-hash`. The reachable shape is an issuer that signed a credential whose `seshat.layer_hash` was computed over a different object (the `1.0`-versus-`1` failure `canonicalisation.json` pins): presenting the tampered payload with the original JWS fails `signature` first, and the vector carries both payloads and both hashes so a runner can check which failure it reaches |
| `negative-card-wrong-key.json` | a card signed by a key that is not in its own archive must be refused: a card proves only what the key inside it signed |
| `negative-status-list-self-signed.json` | a status list whose issuer is the DID it is about must be refused as a revocation check |
| `passport-v1.0.json` | a complete seven-layer passport: every layer signature against the card that travels with it, the recomputed `passport_hash`, and the verdict field by field |
| `passport-v1.1-selective.json` | the same passport with C2 issued as an SD-JWT: wire version `1.1`, the disclosure count, and the claim absent from the clear layer |
| `did-document-post-rotation.json` | a DID document reissued after an assertion rotation: the proof is made by the new key, the retired key is listed, and the retired key must not verify the document |
| `did-document-service.json` | optional `service` entries in a DID document: each id is this DID with a fragment that is unique in the document, `type` and `serviceEndpoint` follow DID Core, and the entries sit inside the proof, so an endpoint changed after signing does not verify |
| `status-list-valid-and-negative.json` | a signed list whose bit 17 is set at the byte the specification names, and the same list with an expired lifetime, which must be refused |
| `card-provenance.json` | one passport three ways: presenter-carried cards cap third-party layers at `peer-attested`, the verifier's own list lifts them to `role-attested`, and a card map with no declared source is ignored |

## Two levels of vector

Most vectors are **wire-level**: they state what an implementation computes or refuses from bytes that
travel. A few are **protocol-level**: they pin a refusal or a property that belongs to the protocol
running between parties rather than to anything a verifier sees, such as a coordinator refusing to
count one participant twice. Each vector says which it is in a `level` field, so a reader knows
whether failing it means "my verifier disagrees" or "my signing session disagrees".

## The negative vectors, and why they come first

A second implementation is most likely to agree with the positive vectors and disagree about what
to refuse. Three files state a refusal that a signature alone does not produce: an edited payload
whose JWS still verifies, a card signed by a key it does not list, and a status list signed by the
DID it is about. Each one carries `must_refuse`, the check id that has to fail, so a runner can
compare the reason and not only the verdict.

## What is not covered yet

These are the next vectors, in the order they matter:

1. **Revocation and deactivation**: a status list with a bit set, and the three answers a verifier
   must give (revoked, deactivated, unknown).
2. **Federation**: a trust list chain of three registries with `max_path_length`, and the refusal
   for each way it can fail.
3. **The registration log**: leaf hashes, an interior node, a tree head and an audit path, so an
   implementation can prove an entry is in a tree another implementation built.
Nothing here touches the W3C registry: the vectors are a way for somebody else to check this
implementation, not a submission.
