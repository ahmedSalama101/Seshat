# The reference string

These two files are the BN254 reference string this package proves with. They are vendored, immutable,
and never fetched at runtime by anything in this package.

| file | bytes | what it is |
| --- | --- | --- |
| `bn254_g1_compressed.dat` | 4,194,304 | 32-byte compressed BN254 G1 points, the proving key material |
| `bn254_g2.dat` | 128 | the two G2 points |
| `grumpkin_g1_v2.flat.dat` | 4,194,304 | the Grumpkin points the proof system initialises alongside |

8,388,736 bytes in total.

`SHA256SUMS` holds the hash of each. `src/crs.ts` checks both before a prover uses them and refuses to
prove if either does not match; `scripts/fetch-crs.mjs` is the maintainer's tool for refreshing them,
and it checks the same hashes after downloading.

**Who needs what.** Both sides need these bytes on disk: a prover to build the proof, and a verifier because
the library initialises the reference string for a verification too (measured, not assumed - with an empty
read-only directory the verifier fails with "Failed to open file for writing"). Neither side needs a
network: the bytes come from here, are checked against `SHA256SUMS`, and are copied into a writable cache
because the library caches the decompressed points beside the compressed ones.

The library defaults to 2^19 points, which would be 16 MB of BN254 points plus 4 MB of Grumpkin ones. The
package asks for 2^17 (`SRS_SIZE` in `src/crs.ts`), which is what these files hold and four times what a
5,535-gate circuit needs, so a runtime without the native binary reads the same bytes as one with it.

**Provenance.** Downloaded from `https://crs.aztec-cdn.foundation` (fallback `https://crs.aztec-labs.com`)
on 2026-12-24 for `@aztec/bb.js` 5.3.0. Those two hosts are a bootstrap path for a maintainer, not a
runtime path. Once these bytes are here they are immutable: the hash is pinned, and a prover that finds
different bytes refuses rather than proving with them.

**Why a reference string at all.** This is a property of the proof system, not of the protocol. A
transparent proof system needs no setup and no reference string; that is what R-101 (STARK support,
KRS-006 §12.1) is where the dependency disappears.
