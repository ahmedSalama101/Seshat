# Conformance vectors

Eleven small files that say exactly what this protocol computes, with the inputs and the expected
output side by side. An implementation of `did:pangea` in any language can be checked against them
without reading this one.

```bash
npm run conformance      # writes the vectors, then checks every one of them
node conformance/run.mjs # checks the vectors that are in the tree
```

`generate.mjs` writes the files; `run.mjs` is the check. `run.mjs` uses nothing but Node's own
`crypto` and `zlib`, so it is a check on the vectors rather than a restatement of the library.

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
| `layer-hash.json` | `oap.layer_hash` is SHA3-256 over the canonical JSON of the layer payload |
| `passport-hash.json` | `passport_meta.passport_hash` is SHA3-256 over the canonical JSON of the layer-hash map |
| `layer-signature.json` | a layer credential is a compact EdDSA JWS over the canonical credential payload |
| `did-document.json` | a DID document's proof signs the canonical document with `proof` removed, and a document whose bytes differ is refused whatever its signature says |
| `status-list-encoding.json` | index *n* is bit *n*: byte `n>>3`, mask `0x80>>(n&7)`; `encoded` is base64url(GZIP(bytes)) with no padding |
| `tier-commitment-v2.json` | `sha3-256("oap:tier:v2:" + authority + ":" + tier + ":" + client + ":" + worker + ":" + nonce)`: the current derivation, which binds the authority so two authorities cannot be joined through one client |
| `tier-commitment.json` | `sha3-256("oap:tier:" + client + ":" + worker + ":" + nonce)`. **Deprecated**: it does not bind the authority. Kept so a credential issued under it stays checkable |
| `trust-list.json` | a trust list is a signed payload with a `serial` that must increase on every republication |
| `registration-possession.json` | a registration is authorised by a signed statement naming the passport it registers |
| `negative-tampered-layer.json` | a payload edited after signing must fail `layer-hash`, even though the JWS still verifies |
| `negative-card-wrong-key.json` | a card signed by a key that is not in its own archive must be refused: a card proves only what the key inside it signed |
| `negative-status-list-self-signed.json` | a status list whose issuer is the DID it is about must be refused as a revocation check |

## The negative vectors, and why they come first

A second implementation is most likely to agree with the positive vectors and disagree about what
to refuse. Three files state a refusal that a signature alone does not produce: an edited payload
whose JWS still verifies, a card signed by a key it does not list, and a status list signed by the
DID it is about. Each one carries `must_refuse`, the check id that has to fail, so a runner can
compare the reason and not only the verdict.

## What is not covered yet

These are the next vectors, in the order they matter:

1. **A whole passport**: seven layer credentials assembled into an envelope, with the expected
   verdict and every check id, so an implementation can compare its verdict field by field.
2. **Revocation and deactivation**: a status list with a bit set, and the three answers a verifier
   must give (revoked, deactivated, unknown).
3. **Federation**: a trust list chain of three registries with `max_path_length`, and the refusal
   for each way it can fail.
4. **The registration log**: leaf hashes, an interior node, a tree head and an audit path, so an
   implementation can prove an entry is in a tree another implementation built.
5. **Negative vectors**: a tampered layer, a card that is not signed by the DID it names, a status
   list signed by its subject. These matter more than the positive ones, and they are what a
   second implementation is most likely to get wrong.

Nothing here touches the W3C registry: the vectors are a way for somebody else to check this
implementation, not a submission.
