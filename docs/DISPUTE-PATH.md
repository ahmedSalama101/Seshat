# The dispute path

Every other part of this protocol makes a claim checkable. None of them answers the question a person
asks when a checkable claim turns out to be wrong: *this should not have happened, and here is why.*
Without an answer to that, an agent's word is final because nothing can be filed against it.

A dispute is a signed object, and so is its resolution. Both are bound to the action they are about by
the action's hash, which is what makes them about that action and not a similar one.

## The dispute

| Claim | What it holds |
| --- | --- |
| `iss` | who is complaining, as a DID |
| `respondent` | whose action is disputed |
| `action_hash` | SHA-256 of the action entry, in canonical form |
| `grounds` | one of `outside-authority`, `status-misread`, `consent-not-covering`, `record-mismatch`, `other` |
| `statement` | what happened, in the filer's words |
| `evidence` | references: a hash, a URL, or both - never a body |
| `iat`, `jti` | when it was filed, and which filing this is |

Evidence is carried as references because a dispute record that carried the evidence would be a
second copy of it, and the copy is what gets argued about.

## The resolution

| Claim | What it holds |
| --- | --- |
| `iss` | who decided |
| `dispute_hash` | SHA-256 of the dispute object it resolves |
| `outcome` | `upheld`, `rejected` or `withdrawn` |
| `basis` | why, in the resolver's words |
| `iat`, `jti` | when, and which resolution this is |

## The rule that makes it worth having

**The party that filed a dispute cannot resolve it.** A resolution by the claimant is refused by name
at signing and again at verification, because a dispute path that lets the complainant also judge is a
dispute path that always upholds.

## What is not here

- No queue, no deadlines and no appeal: a dispute and its resolution are objects, and what happens
  between them is a process this file does not run.
- No storage and no index: `objectHash` is how a caller files them and `disputeStatus` says where one
  stands given what it has.
- No penalty and no reputation change. A resolution says what was decided; what it costs the
  respondent is policy, and this is not a policy engine.
- Multiple resolutions of one dispute are not refused here: the first one a caller sees is not
  necessarily the last, and deciding which one counts is the caller's business.
