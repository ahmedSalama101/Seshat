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

sent as `Authorization: OAP-Sig <compact-jws>` with the signing key's `kid`. The registry:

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

Admin routes move to their own listener: `oap registry serve --admin-port 8081`, bound to loopback by
default, and the public socket refuses those paths outright. The alternative - keeping one socket and
relying on the path check - is what exists today and is what a routing or proxy mistake turns into a
public admin API.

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
