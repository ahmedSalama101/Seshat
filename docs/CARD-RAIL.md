# The card rail

The protocol's payment receipts carry a rail token, and the one it has is
`x402:eip155:<chain>:<token>`: a settlement on a chain, checked against the chain. A card payment
settles somewhere else, through an acquirer, and the fact a verifier can check is different - an
authorization from the acquirer for a named merchant, a named amount and a named order.

So the card rail is a second rail with its own object, not a field on the first one.

## The authorization

| Claim | What it holds |
| --- | --- |
| `iss` | the DID paying |
| `merchant`, `order_id` | what is being paid for |
| `amount` | `minor_units` (a whole number in the currency's smallest unit) and `currency` (a three-letter code) |
| `instrument` | a reference to the instrument the acquirer holds, never a number |
| `acquirer_ref` | the acquirer's own reference, when it has one |
| `rail` | `card:<acquirer-or-network>` |
| `iat`, `exp`, `jti` | when, until when, and which authorization this is |

The header says `typ: seshat-card-authorization+jwt`, so it cannot be presented as a payment receipt.

## Two rules that make the separation real

**The rails are told apart.** A rail token names its kind first, and `requireRailKind` refuses an
object of one kind presented for the other, at signing and at verification. An authorization that
somehow carries an `x402:` rail is refused with the reason named, not treated as a card payment on a
chain rail.

**A card number never enters the protocol.** The object carries an instrument *reference*: a vault
item id, an acquirer token. A value that looks like a primary account number - 13 to 19 digits with
the separators people write, passing the Luhn check every real one passes - is refused at signing and
refused again at verification, because a number here would be a number in a log, a backup and a
support ticket.

## Binding

An authorization is bound to its order the way a consent is bound to a request: merchant, order id,
amount and currency are in the signed claims, so the same valid signature fails against a changed
amount, a changed recipient or a changed currency. `cardAuthorizationHash` is how a receipt or a
dispute points at one.

## What is not here

- No acquirer integration: nothing here captures, settles, refunds or voids. It is the object a payer
  signs for one order, and the reference a receipt can carry.
- No storage and no single-use bookkeeping: `jti` identifies an authorization, and refusing a replay
  needs a store this is not.
- No PAN handling of any kind, by design. A deployment that needs the number itself needs a payment
  page the acquirer hosts, not this protocol.
- No partial captures or multiple authorizations per order: one object is one amount.
