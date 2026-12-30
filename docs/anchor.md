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

## The implementations

| kind | what it is | where it runs |
| --- | --- | --- |
| `local` | an append-only hash chain in memory; each entry commits to the one before it, and `root()` is the head | CI, tests, any machine with no network |
| `base-sepolia` | a transaction whose calldata is the record; the read is that transaction fetched by hash and decoded | Base Sepolia (`https://sepolia.base.org`, chain 84532), the endpoint the payment demo already reads |
| `base` | the same, against mainnet | Base (`https://mainnet.base.org`, chain 8453) - **prepared, not enabled** |
| `log` | the record appended to a Merkle log, with an inclusion proof and a signed tree head; the reference is the entry's position and leaf hash, never a transaction | `src/transparency-log.ts`, described below |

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

## What the chain has to have said

A transaction that carries the right calldata is not yet an anchor, and a `verify` that stopped at the
calldata compared bytes the writer could have produced without the chain ever accepting them. So the
JSON-RPC adapter asks for the receipt as well, and `verify` refuses unless every one of these holds:

| check | what a failure means |
| --- | --- |
| a receipt exists | the transaction is still waiting, and a waiting transaction holds nothing |
| `status` is `0x1` | the transaction ran and reverted, so nothing was written |
| confirmations are at least `minConfirmations` (default 1) | one block can still be reorged out; the verdict would be about the block being built, not the chain |
| the calldata's `id` is the identifier that was asked for | the transaction carries somebody else's record, and only the hash matched |
| `from`, `to` and `chainId` match what the operator declared in `expect` | the transaction was sent by somebody else, to somewhere else, or on another chain |

The first three are always checked; the last two are checked when the operator declares them, because an
adapter that was never told which address it writes from cannot claim to have checked it. A refusal names
the check that failed rather than returning a bare `false`, and `matches` is false whenever one fails:
a caller that reads only `matches` is not told "the chain holds this" about a reverted transaction.

`LocalAnchor` makes none of these claims and leaves the fields absent, which is different from passing
them.

## The two requirements, on top of it

- `anchorDidRegistration` / `verifyDidRegistration` (R-029): the digest of the DID's document, written
  before C1 is issued. A chain that stored documents would store the keys it exists to help you trust;
  the digest answers the question - was this DID written down before its first credential, and is the
  document still the one that was written down.
- `anchorActionLogHead` / `verifyActionLogHead` (R-088): the log's head and length, hashed together.
  Either alone is not enough - a head alone lets a log be shortened to a prefix, and a length alone says
  nothing about the entries.

### How the log writer uses it

`appendAnchoredAction` appends one action and publishes the head that append produced, in one step. The
two are not separable on purpose: a writer that appends and then anchors as a second, skippable step
leaves a gap nobody can see, because a log that is longer than its anchor looks exactly like a log that
was legitimately appended to. Here an append either lands with its head published, or it throws and the
caller has an entry it was told not to keep - `appendAction` writes nothing, so there is nothing
half-written to clean up.

`verifyActionLog({ ..., anchored: { anchor } })` then answers the question the anchor exists for. The
published value is a commitment to a head and a length, and neither can be read back out of it, so the
check recomputes the commitment of every prefix of the log and looks for the published value among them:

| What the check finds | What it means |
| --- | --- |
| the last prefix matches | the log is the log that was published, entry for entry |
| a shorter prefix matches | the anchor covers the first N of M entries, and the rest were appended without publishing a new head - a gap, reported as one |
| no prefix matches | the published log is not a prefix of this one: entries were rewritten or removed after it was published |
| nothing is published | there is no anchored head to agree with, which is a failure when a caller expected one |

The third row is why this is worth doing. A log's own chain catches an edit by somebody without the
witness key. It does not catch an operator that holds the witness key, rewrites an entry, and re-signs
everything after it: that log verifies. Against a published head it does not - and the test named "a log
rewritten with the witness key still disagrees with the anchor" builds exactly that log and checks both
answers.

### A transparency log behind the same interface

A party that will never be on the chain still needs the same property, and a chain charges for every byte
it keeps, so the log is a path beside the chain rather than a replacement for it. `TransparencyLogAnchor`
appends the same `AnchorRecord` to a Merkle log and returns the entry's position and leaf hash as its
reference, never a transaction. The leaf's input is the record's canonical bytes, the same bytes a chain
transaction carries, so nothing is re-encoded on the way in.

- `MerkleTransparencyLog` keeps the records and the leaves, and its tree arithmetic is `src/log.ts`'s
  RFC 9162 code rather than a second copy: `merkleRoot`, `auditPath`, `verifyInclusion`.
- `log.head({ key })` signs the head with the operator's verification key, in the same shape a registry's
  log head has, so `verifyTreeHead` checks both with the same code.
- `log.inclusion(index)` returns the proof, and `verifyLogInclusion(proof, head)` checks it against a
  head rather than against whatever root the proof names.
- `cosignLogHead` and `verifyWitnesses` are the witness half, and the rule is mutual monitoring rather
  than self-attestation: a cosignature signs the head's digest together with the witness's DID and the
  operator it belongs to, so neither can be relabelled after the fact, `verifyWitnesses` takes the log's
  own operator and refuses cosignatures that belong to it, and a head is `independent` only when the
  verifier's threshold is met by other operators' witnesses. A cosignature from a witness the verifier
  holds no key for is not counted. The verdict's `strength` says `below-threshold` when too few other
  operators signed and `own-operator-only` when the only cosignature is the log operator's own, which is
  the answer for a log whose operator has no peers yet.
- `src/witness-gossip.ts` is the other half of witnessing: `publishWitnessGossip` signs a statement about
  the head a witness cosigned and the head it saw before it, with the consistency proof between them;
  `verifyWitnessGossip` checks it; `compareWitnessGossip` compares every statement, a witness's own two
  included, and returns a `WitnessConflict`
  with both statements whole when they cannot both be true; `collectWitnessGossip` does that over a
  `GossipTransport` the caller supplies, refusing the log's own operator's witnesses and any statement
  whose signature does not verify. `publishConflict` and `verifyConflictNotice` carry a conflict on.
- `checkpointDue`, `checkpointTreeHead` and `verifyCheckpoint` put the head's digest on a chain every so
  many entries or every so long, and read it back. Both checkpoint functions refuse an anchor whose
  `attestedBy` is not `chain`, which is the guard that keeps the two paths from being reported as one.
- `consistencyPath(oldSize)` and `verifyConsistency(old, next, proof)` are RFC 9162 §2.1.4: the proof that
  the tree at a later size is the same tree, grown. `checkTreeHead` refuses a head that goes backwards,
  refuses two roots at one size, and refuses a longer head that arrives without a proof or with one that
  does not walk from the old root to the new one.
- `checkpointTreeHead(chain, head, { extends: { head: previous, proof } })` refuses to write a head that
  does not prove it extends the one before it, and `{ first: true }` is the only way to say there is
  nothing to extend. A fork cannot become permanent by being the head that reached the chain.

## The third implementation

A chain this build does not have is a new class behind the same interface, and nothing above it changes.
No part of this module states or implies that such a chain exists.

## What was checked against the chain, and what was not

- **Read, against our own payment on the testnet.** `test/fixtures/base-sepolia-tx.json` records a real
  transaction of ours on Base Sepolia: `0x526b089fec2c3b3c6619669a1cb30bc4812ee960ea979cd4f028bbdf7d20407a`,
  block `0x482e24e` (75686478), 2026-12-23T20:52:44Z - a `transferWithAuthorization` on USDC
  (`0x036CbD53842c5426634e7929541eC2318f3dCF7e`) from `0xb6e685Ff09C03B69314060532032818376C3A644` to
  `0x6F66D201b90077F51d3E913Ba986E28C63ec1174`, with the gas paid by the facilitator
  `0xd407e409E34E0b9afb99EcCeb609bDbcD5e7f1bf`. The calldata was read from the public endpoint and
  cross-checked against Blockscout, and the two agree byte for byte.

  A test puts those 586 bytes through `decodeAnchorData` and asserts they are refused as an anchor record:
  the reader decodes real calldata and says "not an anchor record" rather than inventing one out of bytes
  it does not understand. That is the proof this file offers for the reader - a real transaction of ours,
  not a mock. A second test, gated on `SESHAT_ANCHOR_RPC`, fetches the same transaction from the chain and
  asserts the calldata still matches the fixture, so the reader path is exercised against the network.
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

## Two networks, and one of them is not switched on

`src/anchor-tx.ts` carries two profiles, and moving between them is configuration rather than code:

| | Base Sepolia | Base |
| --- | --- | --- |
| chain id | 84532 | 8453 |
| endpoint | `https://sepolia.base.org` | `https://mainnet.base.org` |
| USDC | `0x036CbD53842c5426634e7929541eC2318f3dCF7e` | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` |
| explorer | `https://base-sepolia.blockscout.com` | `https://basescan.org` |

The USDC addresses are the ones the chains themselves answer for: `symbol()` returns "USDC" and
`decimals()` returns 6 on both, read from each network rather than copied from a list. The chain ids were
read the same way (`eth_chainId` returns `0x14a34` and `0x2105`).

**Base mainnet is prepared, not enabled.** No transaction has been sent to it from this build. A real write
needs an address with ETH and an explicit decision about the amount, and neither exists here.

### The write that reached a chain

One anchor write has been made, on Base Sepolia, from a clean checkout of `main` with the key supplied through
`SESHAT_ANCHOR_KEY_FILE`:

| | |
| --- | --- |
| network | Base Sepolia, chain id 84532 |
| transaction | `0x6cf41ec85a8029d3afd16d236d1a097bee07fae0cbc55595cac0efe8e95d61a7` |
| block | 78479706 |
| status | success, 27,000 gas |
| from, to | `0x1eeafd8e22063573e4626b037216695893d46725`, itself |
| record | `did-registration:live-1798617809583`, digest `5cce6ece26962e0221581a5be8757d8f63c5482728d7274b1f132229f5632e84` |

The script's own read-back fetched the transaction from the chain, decoded its calldata and printed
`verify MATCH` for that record, so the bytes on chain are the record that was written. `test/anchor-live-record.test.ts`
holds the transaction as `test/fixtures/base-sepolia-anchor-tx.json` and checks it the way a reader of the chain
would: the calldata decodes to the record, the record re-encodes to the same bytes, the transaction went to the
writer's own address with no value, and - when `SESHAT_ANCHOR_RPC` names a chain - the chain still holds those
bytes in that block. An earlier attempt from this build was refused by the node as `failed to decode signed
transaction`; that refusal is what the signer fix in `src/anchor-tx.ts` addressed, and a mined transaction that
decodes is the evidence it is gone.

### The dry run

`node scripts/anchor-dry-run.mjs --network base` builds the exact transaction that would be sent, prices it
against the live chain, prints the nonce, the gas estimate, the worst-case cost, the calldata and the
transaction hash - and then exits without calling `eth_sendRawTransaction`. Nothing leaves the machine but
reads. On Base mainnet at the time of writing that run reported chain id 8453, a gas estimate of 27,464 and
a worst-case cost of 357,032,000,000 wei, which is about 0.00000036 ETH: the anchor write is a single
calldata transaction to the writer's own address, with no contract and no value.

`node scripts/live-anchor.mjs` is the write itself. It needs `SESHAT_ANCHOR_KEY_FILE` and an address with
balance; without both it exits with a message rather than guessing. It signs with the package's own signer
(`signTransaction` in `src/anchor-tx.ts`) rather than with a copy of the signature layout kept in the script:
the copy is what drifted, and it produced a transaction the node refused as undecodable. `@noble/curves` 2.x
returns a recovered signature as `[recovery, r, s]`, so the recovery byte is the first of the 65 and not the
last, and the signed transaction is one RLP list of twelve fields, not the nine-field payload followed by a
three-field list. `test/anchor-tx-sign.test.ts` decodes the raw bytes the way a node does and recovers the
signer's address from `(r, s, yParity)` over the payload hash, so a layout change fails there rather than on a
chain.
