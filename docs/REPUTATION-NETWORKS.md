# A second reputation network

`reputation.ts` computes a score a verifier can recompute from the signed objects it holds. That is one
network: whoever attested those objects. A market where only one network's number exists is a market
where the number is the market.

So this is the other kind of reputation: a statement signed by a network about a subject, which a
verifier checks against that network's key rather than recomputing.

## The statement

| Claim | What it holds |
| --- | --- |
| `iss` | the network that computed and stands behind the number |
| `subject` | the agent the number is about |
| `score` | a decimal string, so no float stands between the number and its reader |
| `scale` | `100` for a percentage, `1` for a 0..1 scale, and so on |
| `evidence_count` | how many attestations went into it |
| `window` | the period the attestations cover |
| `method` | the name of the formula |
| `iat`, `jti` | when, and which statement this is |

## The rule that makes it a second network

**The numbers are not interchangeable.** A score from one network is not a score from another, and
`compareNetworks` reports both numbers and their gap rather than one number. An average of two
disagreeing scores is a third score nobody published, and the disagreement is the fact a reader needs.

A comparison is only a comparison when the scale, the window and the subject match; otherwise the two
are two facts, and the result says which of those differ. The gap is computed on the decimal strings,
so `10.1` against `10.2` is exactly `-0.1`.

## What is not here

- No attestation intake: nothing here collects or weights attestations. That is `reputation.ts`, and
  this file is the signed statement a network publishes after it has.
- No network discovery, no trust in a network's key beyond the resolver the caller passes, and no
  notion of which network is authoritative. A verifier that trusts one network's key is saying so by
  holding that key.
- No combination policy: `compareNetworks` refuses to produce one number, and a caller that wants a
  rule for weighing two networks writes that rule itself, where a reader can find it.
