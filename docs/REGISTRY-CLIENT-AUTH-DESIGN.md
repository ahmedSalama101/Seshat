# Registry client authentication: design

Status: design for review, before code. Nothing in here is implemented.

## 1. What is wrong today

The registry has one shared secret. Admin routes (`/revoke`, `/deactivate`, `/vouch/anchor`,
`/status/reserve`, `/status/release`) require `Authorization: Bearer <admin.token>`, and everything
else is open. Three consequences:

* **"Who is calling" is not a fact.** A bearer token says someone holds a string. It cannot say which
  DID acted, so the registry cannot answer "may this party revoke this DID" - only "does this party
  know the operator's password".
* **One secret for every authority.** The party allowed to revoke and the party allowed to anchor a
  vouch present the same credential. There is no way to give a guard the first and not the second.
* **The admin routes are on the public socket.** They are protected by a path check on the same
  listener that answers `/card` and `/statuslist`, so the blast radius of a routing mistake is the
  operator's whole registry.

## 2. What "who is calling" should mean

A DID, proved by a signature over the request itself. That is the same move the rest of this codebase
already makes: a credential is worth what the key that signed it is worth, and the registry should not
be the one place where a shared string stands in for a key.

Each state-changing request carries a detached JWS over a canonical description of the request:

```
method, path, query string (sorted), sha3-256 of the body, registry DID, iat, nonce
```

sent as `Authorization: Seshat-Sig <compact-jws>` with the signing key's `kid`. The registry:

1. resolves the key from the caller's registered C1 card (or a card the operator pinned),
2. checks the signature covers these exact bytes,
3. checks `iat` is inside a 120s window and the nonce is unseen (a bounded cache),
4. checks the caller's authority for this route and this target DID,
5. then does what it does today, including the existing possession checks.

The request body is hashed, not embedded, so a signature can be checked before the body is parsed and
a re-serialised body cannot be smuggled past it.

## 3. Authority, per route

The table becomes data, not code: `authority.json` in the registry directory, and published at
`/registry` so a client can read what it must prove.

| Route | Who may call it |
| --- | --- |
| `POST /register` | the subject DID, with the possession proof it already carries |
| `POST /status/reserve` | the subject DID (it reserves its own bit before issuance) |
| `POST /revoke` | the subject (self-revocation), the operator, or a `guard` DID the operator names |
| `POST /deactivate` | the operator only |
| `POST /vouch` | the voucher DID, and only for a tier it holds itself |
| `POST /vouch/anchor`, `POST /log/head/rotate` | the operator |
| `GET /card`, `/statuslist`, `/trustlist`, `/log`, `/log/head`, `/registry`, `/ready`, `/metrics` | anyone |
| `POST /verify` | anyone: it is a read that takes a body |

Two rules make this more than a table. **A subject may always revoke itself**, and never anyone else.
**An operator may never register a DID it does not hold the key for** - registration needs the subject's
possession proof, and the operator's authority adds nothing to it.

## 4. Separating admin from public

Set `seshat registry serve --admin-port 8081` to put `POST /revoke`, `/deactivate`,
`/status/release`, and `/vouch/anchor` on a separate listener bound to `127.0.0.1`. The public
listener refuses these paths regardless of the credentials supplied. The admin listener still
requires authorization and does not serve public endpoints. Point existing operator commands at
the admin URL printed at startup. Both listeners use the same registry state and shut down together.
If `--require-https` is set, configure TLS on the registry itself for the admin listener; it does not
accept a forwarded protocol header as proof of TLS.

**The split is opt-in.** An operator who never sets `--admin-port` keeps the old exposure: the same
socket serves public and admin routes, and authorization is the only barrier on those admin routes.
`POST /revoke/self` stays on the public listener and takes only a request signed by the registered
subject for its own DID. It does not accept the admin bearer token.

Operator keys are DIDs in `operator-keys.json`, each with a role (`operator`, `guard`). The bearer
token stays as a **bootstrap only**: `--allow-admin-token` accepts it for one migration window, logs a
warning on every use, and is off by default in the next minor version. A registry that still needs it
should be visible as such.

## 5. What this does not do

* **No anonymity.** The caller's DID is in the signature, visible to the registry and to anyone who
  sees the request. Authentication and privacy pull in opposite directions and this design chooses
  authentication.
* **No delegation.** A party cannot authorise another to act for it, because there is no capability
  token here. Adding one is a separate design and would need its own revocation story.
* **No protection against a stolen key** beyond the registry's existing revocation: a stolen operator
  key is as bad as a stolen token, and the fix is the same - revoke it and re-issue.
* **mTLS is not the mechanism.** It is available as transport hardening for operators who run a CA
  (`--ca`), and it proves a certificate, not a DID. Two registries operated by different people cannot
  exchange client certificates without one of them running a CA, and that is a federation problem, not
  this one.

## 6. Decisions I need

1. **Signed requests, or mTLS, or both.** My recommendation: signed requests as the mechanism, mTLS
   optional for transport. mTLS alone cannot express "this DID may revoke that DID".
2. **Admin on its own port, bound to loopback.** My recommendation: yes, and the public socket refuses
   those paths by name rather than by accident.
3. **Whether `POST /register` needs an operator.** My recommendation: no. It already carries a
   possession proof, and an operator gate would make the registry a permissioned system, which is a
   different product. The operator keeps the power to revoke and deactivate.

## 7. Reservations: what bounds an open one

A reservation spends a bit of a bounded list, and it used to be an open write - which was a review
finding once, so "open" needs an argument rather than a shrug.

**Signed reservations are on by default.** The request includes a self-signed C1 and is signed by
its verification key. The registry checks both signatures and that the DID labels agree. This proves
possession of the key in the supplied card, not ownership of an unregistered DID. The card can be
made before issuance, when the client needs to reserve the status entry its passport will declare.
`seshat registry reserve` requires `--keys` for that reason. A registry
that must accept bare reservations - a test suite driving the registry over plain HTTP, an old client
not yet updated - turns it off explicitly with `requireSignedReservations: false` or
`--allow-unsigned-reservations`, and that opt-out is visible in the code that made it.

**What bounds it when a registry has opted out**, both enforced by the registry and neither
negotiable by a caller:

* **The reservation cap.** `maxRegistrations` bounds how many bits can be reserved at all; past it
  every reservation is refused with 507. A flood cannot reserve more than the list holds.
* **The per-client rate limit.** A client is bounded by `max` requests per `windowMs`, keyed on the
  socket address (or a trusted `X-Forwarded-For`), and past it the answer is 429 with a `retry-after`.
  A single client cannot make reservations faster than the window allows.

Together they bound the damage to "a client can hold at most the cap, and only as fast as the window
allows", and the bits it holds are released by the TTL path and by `POST /status/release`. What is
*not* bounded is who may hold one: an open reservation means an anonymous party can occupy bits until
the TTL, which is a denial of service against other registrants rather than against the list's
integrity.

`test/registry-reserve-bound.test.ts` holds all three: a signed reservation is accepted and an
unsigned one refused with no flag set; a burst past the cap gets 507 and only the cap
is handed out; a burst inside the cap gets 429 once the window is spent.

**The default flipped once the clients signed.** The CLI requires `--keys` and signs; the library
client signs when given an identity; the fixtures that reserve with a bare DID say so out loud with
`requireSignedReservations: false`. The unsigned path remains an explicit compatibility opt-out.

## Replay protection on restart

After verifying a request, the registry claims its nonce before performing the requested write. A
claim is scoped to the signing DID and remains spent through the request's signed `iat` plus the
acceptance window, inclusive, even if the request was first received early within the permitted clock
skew. Expired entries are pruned on the next accepted claim; a full or unreadable store fails closed
rather than evicting a live nonce. A clock rollback behind the last recorded claim also fails closed.

The claim is written to `signed-request-nonces.json` in the registry directory before the handler can
write. Restarting with the same directory retains unexpired claims. If restoring or moving a registry
without its current nonce file, keep signed routes stopped for a full acceptance window plus the
maximum permitted future skew after stopping the old writer. A restored older copy of the nonce file
cannot account for requests it never saw. The bearer compatibility path does not use signed nonces.

## Signed key identity and deactivation

The protected `kid` must name the exact Ed25519 verification key used to sign the request. For a
registered caller, the registry resolves that key in the registered C1 archive at the signed `iat`,
including activation, retirement and revocation. It does not substitute the current key for an
unknown or inactive key ID. A pre-registration reservation must use the version and DID of the
verification key named by its self-signed C1.

Deactivation is terminal: a deactivated principal cannot authenticate a signed request, including
one dated before deactivation. This ends its configured operator and guard grants. It does not change
who holds the registry's separate legacy admin bearer token.
