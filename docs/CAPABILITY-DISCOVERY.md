# Finding agents by what they can do

`discover.ts` answers "where is this DID", which is the question a caller has when it already knows who
it wants. The other question comes first: **who can do this?** Answering that by name, or by whoever
answered last time, is how an agent ends up working with one it happened to know about.

`discoverByCapability` answers it from the candidates a caller has reached, and returns three lists
rather than one:

| Part of the answer | What it holds |
| --- | --- |
| `matches` | candidates that declare the capability **and** could do this request, best first |
| `refused` | candidates that declare it and could not, each with the reason its limits gave |
| `incomplete` | sources that could not be read at all |
| `notDeclared` | how many candidates do not declare it (counted, not listed) |

A caller that got only the first list could not tell "nobody can" from "nobody I could reach can".

## Two rules that keep the answer honest

**Matching is exact.** `documents.write` does not match `documents.write.private`, because a prefix
match is a capability nobody declared.

**Limits are applied, not read.** A candidate that declares the capability and states a limit below
this request is reported as declaring it and not being able to do it - a different fact from not
declaring it at all. A declaration with no stated limit cannot allow an amount, which is the same rule
`evaluateCapability` applies everywhere else.

## What a match is not

A match is not a proof of the capability. It says this candidate declares it, its limits allow this
request, and the layer that declares it carries a given trust (`self-asserted`, `peer-attested`,
`role-attested`). `minTrust` filters on that, and a filtered-out candidate appears in `refused` with
the reason rather than vanishing.

Ordering is by trust, then by DID, so the same query over the same candidates gives the same order.

## What is not here

- No crawling: the caller supplies the candidates it reached. Which registries to ask, and how many, is
  `discover.ts`'s budget question.
- No ranking by reputation, price or history. Those are separate statements (`reputation-network.ts`,
  `payment.ts`) and mixing them into a capability answer would hide what decided the order.
- No caching and no index.
