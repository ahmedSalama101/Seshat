# Anchoring: one interface, two implementations (R-029, R-088)

Two requirements were stuck on the same sentence - a DID registered on chain before C1 is issued
(R-029), and a delegated action logged on chain (R-088) - and both were stuck for the same reason: the
papers assume a chain this build does not have.

That is a reason to separate the property from the ledger. The property is small: **a value, bound to an
identifier, that the party who wrote it cannot change afterwards.**

## The interface

```ts
interface Anchor {
  readonly kind: string;
  write(record: { id: string; hash: string; at: string }): Promise<AnchorReceipt>;
  read(id: string): Promise<AnchorReading>;
  verify(id: string, expectedHash: string): Promise<AnchorCheck>;
}
```

`write` holds a sha3-256 digest under an identifier. `read` returns what is held, or a miss. `verify` is
the one that matters: it answers whether what is held is what was written, and names both values when they
differ.

## The two implementations

| kind | what it is | where it runs |
| --- | --- | --- |
| `local` | an append-only hash chain in memory; each entry commits to the one before it, and `root()` is the head | CI, tests, any machine with no network |
| `base-sepolia` | a transaction whose calldata is the record; the read is that transaction fetched by hash and decoded | Base Sepolia (`https://sepolia.base.org`, chain 84532), the endpoint the payment demo already reads |

The local chain proves the logic. The JSON-RPC one proves the adapter. A shared suite runs the same
behavioural tests against both, and one test compares their verdicts on the same inputs, because a test
that only ran against the local one would prove the interface and nothing about the adapter.

## What the interface does not pretend

- **A chain cannot be searched by our identifier.** An adapter keeps an index from identifier to
  transaction. That index is the operator's, not the chain's: losing it loses the pointer, not the value.
- **The chain does not know what a DID is.** It holds bytes; the meaning is ours.
- **A real write needs a funded testnet key.** The adapter takes a `send` callback, and this repository
  holds no such key, so the live leg is skipped unless `SESHAT_ANCHOR_RPC` is set and a signer is wired
  in. A skipped test proves nothing and says so.

## The two requirements, on top of it

- `anchorDidRegistration` / `verifyDidRegistration` (R-029): the digest of the DID's document, written
  before C1 is issued. A chain that stored documents would store the keys it exists to help you trust;
  the digest answers the question - was this DID written down before its first credential, and is the
  document still the one that was written down.
- `anchorActionLogHead` / `verifyActionLogHead` (R-088): the log's head and length, hashed together.
  Either alone is not enough - a head alone lets a log be shortened to a prefix, and a length alone says
  nothing about the entries.

## The third implementation

A chain this build does not have is a new class behind the same interface, and nothing above it changes.
No part of this module states or implies that such a chain exists.

## What was checked against the chain, and what was not

- **Read, against a real transaction.** `test/fixtures/base-sepolia-tx.json` is a real Base Sepolia
  transaction (block `0x49bad8a`) recorded with its calldata. A test puts those bytes through
  `decodeAnchorData` and asserts they are refused as an anchor record: the reader meets real calldata and
  says "not an anchor record" rather than inventing one. A second test, gated on `SESHAT_ANCHOR_RPC`,
  fetches the same transaction from the chain and asserts the calldata still matches the fixture, so the
  reader path itself is exercised against the network.
- **Write, not on the chain.** The calldata the writer builds is checked byte for byte: it round-trips to
  the same record, and a single changed byte stops it verifying. That proves the writer and the reader
  agree. It does not prove a write landed, and no test claims it did.
- **A real write needs a funded testnet address.** This repository holds none. The live test is skipped
  unless `SESHAT_ANCHOR_RPC` is set, and a skipped test proves nothing - which is why the skip message
  says so rather than counting as a pass.

## In the bootstrap

`assemblePassport` takes an optional `anchor` and a document digest. Passed, the DID is written down
**before** anything is signed, and a failed write refuses the issuance: a bootstrap that issues C1 and
anchors afterwards has already lost the ordering R-029 is about. Omitted, the passport is the one this
function always produced, which is why every existing caller keeps working unchanged.
