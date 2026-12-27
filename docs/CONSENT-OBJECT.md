# Consent as an object

Every protocol that asks a person to approve something ends up with a boolean somewhere: a row in a
table, a field on a token, a checkbox. A boolean cannot say what was agreed to. It is reusable for any
other request, it cannot be shown to a third party, and when the question is "did this person agree to
this transfer of this amount to this account" the answer it gives is "someone clicked yes at some
point".

So consent here is a compact JWS signed by the person's own key, and it is bound to the request by the
request's hash.

## The claims

| Claim | What it holds |
| --- | --- |
| `iss` | the person who agreed, as a DID |
| `sub` | the agent that may act on this agreement |
| `request_hash` | SHA-256 over the request in RFC 8785 canonical form |
| `action` | `resource:action`, the same vocabulary delegation uses |
| `shown` | the question the person was asked, and the detail they saw |
| `iat`, `exp`, `jti` | when, until when, and which agreement this is |

The header carries `typ: seshat-consent+jwt` and `kid: <person-did>#<key>`, so a verifier knows both
what it is checking and whose key to check it with, and a consent cannot be passed off as another kind
of token.

## Why the hash, and not a copy of the request

A consent that copied the request would let two readers disagree about which request it means. The
hash is over the canonical form, so key order and whitespace do not matter, and any change to a value
is a different hash. That is the check that matters: a valid signature over a consent for a different
request is not consent to this one.

## Where it is checked

`decideExecution` (`docs/EXECUTION-DECISION.md`) takes the consent, the request it is presented for,
and a key resolver, and holds the action (`require-consent`) unless the consent verifies, is live,
names the agent that is acting, and binds to that request. Nothing else in the protocol decides an
action on a consent, so this is the one place it can be wrong.

## What is not here

- No storage and no single-use bookkeeping: `jti` makes a second presentation identifiable, but
  refusing a replayed consent needs a store, and this is not one.
- No presentation surface: nothing here renders the question to a person. `shown` records what was
  displayed; who displayed it, and how, is the caller's business.
- Consent withdrawal is not modelled: a consent is a window, and withdrawal is expiry.
