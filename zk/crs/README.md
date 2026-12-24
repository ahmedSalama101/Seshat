# The reference string

These two files are the BN254 reference string this package proves with. They are vendored, immutable,
and never fetched at runtime by anything in this package.

| file | bytes | what it is |
| --- | --- | --- |
| `bn254_g1_compressed.dat` | 4,194,304 | 32-byte compressed BN254 G1 points, the proving key material |
| `bn254_g2.dat` | 128 | the two G2 points |

`SHA256SUMS` holds the hash of each. `src/crs.ts` checks both before a prover uses them and refuses to
prove if either does not match; `scripts/fetch-crs.mjs` is the maintainer's tool for refreshing them,
and it checks the same hashes after downloading.

**Who needs what.** A prover needs the G1 file: 4,194,304 bytes. A verifier needs nothing here - the
verification key in `artifacts/` already holds the points it checks against, so verification works with
this directory absent and with no network.

**Provenance.** Downloaded from `https://crs.aztec-cdn.foundation` (fallback `https://crs.aztec-labs.com`)
on 2026-12-24 for `@aztec/bb.js` 5.3.0. Those two hosts are a bootstrap path for a maintainer, not a
runtime path. Once these bytes are here they are immutable: the hash is pinned, and a prover that finds
different bytes refuses rather than proving with them.

**Why a reference string at all.** This is a property of the proof system, not of the protocol. A
transparent proof system needs no setup and no reference string; that is what R-101 (STARK support,
KRS-006 §12.1) is where the dependency disappears.
