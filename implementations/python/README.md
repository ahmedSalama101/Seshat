# A second implementation, in Python

An independent implementation of the `did:seshat` wire, written from the specification and the
conformance vectors rather than from `src/`. It exists so a drift between the two can be seen: CI
runs it against `conformance/vectors` on every push, and it is a check on the vectors as much as on
this repository's own code.

It is not this repository's verifier, and it is not a product. It is a prototype that covers the
wire profiles the vectors exercise.

## Run it

```bash
python -m pip install ./implementations/python
python -m seshat.conformance conformance/vectors
```

Python 3.10 or newer. The three dependencies are `cryptography` (Ed25519, X25519), `rfc8785`
(canonical JSON) and `jsonschema` (the layer schemas). The runner prints one line per vector and a
count, and exits non-zero if any vector fails.

Every vector in the tree that this implementation covers passes in strict mode, and the ones it does
not cover are named in `seshat/conformance.py`'s `NOT_IMPLEMENTED` map with a reason and printed as
`SKIP` on every run, so a green build never reads as "checked in both implementations". The map is
self-retiring: a kind it lists that this runner then handles, or one whose vector has gone, is an
error rather than a line nobody reads. At the time of writing that is two protocol-level FROST
vectors, and the reason is in the map: FROST signing shares are opaque packages that only the library
that produced them can consume, so this implementation cannot re-run a signing session it did not
perform. There is also a
`--fixture-primitives` flag that relaxes the two checks that used to disagree with their fixtures
before those fixtures were corrected; against the current tree it changes nothing.

## What it covers

Canonical JSON, the layer and passport hashes, layer and card signatures, complete v1.0 and
selective v1.1 passports, card provenance from a declared source, the counted quorum envelope, the
SD-JWT issuance and presentation path with holder binding, status list encoding and evaluation, the
trust list and its serial, registration possession, both tier commitments, DID documents including
a post-rotation document and the optional `service` entries, the work 0.2 price tax breakdown, the
C2 capability limits, the payment receipt id derivation, and the FROST threshold quorum at the
verifier's edge.

That last one is checked the way the scheme intends: an aggregate FROST signature is an ordinary
RFC 8032 Ed25519 signature, so this implementation verifies it with `cryptography` and no FROST code
at all. It is a real cross-implementation check of the bytes, and it is why the retired-key and
wrong-statement cases can be refused here without a threshold library. The FROST vectors are checked
through `verify_passport` - the verifier a relying party actually calls - with the group key passed
as configuration, so what is pinned is the verdict a reader would see and not only the helper's
opinion. Re-running a signing session is a different thing and is not claimed: see the note on the
skip map above.

## What it does not cover

Federation and trust-list walking, registry mutations, the registration log, work records, FROST
signing (the assembly side; verification is covered), BBS+ credentials, HTTP resolution beyond a
plain file source, status list publisher selection, and the independently trusted key archive. A verifier reading this
directory should not conclude more than "these vectors reproduce".

## Where it came from

Written on 17 and 18 December 2026 against commit `d4895f1` by a separate agent whose only inputs
were `docs/SPEC.md`, `docs/DID-METHOD-SESHAT.md`, `docs/schemas/` and `conformance/vectors/`. No
file under `src/`, `test/` or `conformance/*.mjs` was read or run. `REPORT.md` is that agent's
audit at that commit, kept as written; the specification gaps it lists were addressed afterwards.

Four checks were added on 20 December for the vectors that did not exist when the implementation
was written: the price tax breakdown, the capability limits, the payment receipt id and the DID
document service entries. Those were written from the specification text (SPEC §5.1, §6, §12.6 and
`DID-METHOD-SESHAT.md` §3 requirement 8) and from the vectors themselves.

The schemas under `seshat/schemas/` are copies of `docs/schemas/`, refreshed when the specification
changes them. CI diffs the two so they cannot drift apart.

## A vector with no check here fails the build

An unknown vector `kind` is an error, not a skip. Adding a vector upstream without teaching this
implementation what it asserts turns the Python job red on purpose: the alternative is a green
build that silently checks nothing.
