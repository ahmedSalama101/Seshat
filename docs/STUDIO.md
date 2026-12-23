# The studio: one job, six steps, a phone

`npm run studio` starts one process that holds a registry, two agents and the page a person taps
through. It is the first surface in this repository that a person can use without a terminal.

```
npm run studio
# Seshat studio
#   http://127.0.0.1:8787
#   registry: http://127.0.0.1:44091
#   keys and state: ./studio-out/
```

Open that address on the machine, or on a phone that can reach it. Ctrl-C stops it and throws away
everything it made.

## What it is for

The protocol is only worth its words if someone who did not write it can complete a small job with
it. The page is that test: a passport, a spending limit, an agreement two people sign, a completion
the client attests, a payment both settle, and a link a third party opens to check the whole thing.

Every step is one tap, the page is 390px wide first, and there is no JavaScript in it. Forms post,
the server answers, the page comes back. Nothing on the screen is computed in the browser, so what a
person reads is what the library returned.

## The six steps

| Step | What happens | What is real |
| --- | --- | --- |
| 1. A passport | An Ed25519 identity is generated in the process, a revocation bit is reserved, and the passport is assembled and registered | Keys, bit, registration, verdict |
| 2. A spending limit | The guild signs a C2 layer carrying `payments.pay` up to an amount; the passport is rebuilt with it and re-registered under the same DID | The signature, the limit, and `evaluateCapability` answering both a fitting and a failing amount |
| 3. Terms you both sign | Terms become an agreement whose id derives from the terms hash; each party signs with its own assertion key | Both signatures, and the verifier refusing the half-signed agreement |
| 4. The work is done | The client issues a completion attestation; the worker's own attempt is refused | The attestation, its `peer-attested` trust, and the refusal |
| 5. The payment | The page says what to pay and where; the person pays from their own wallet; the page reads the chain and takes the transaction | The transfer, read from the chain against the addresses the page was configured with, and the receipt that records it |
| 6. A link | A token points at the job; the page it opens runs the seven checks again from the files | The verdict, computed on open |

## What is not real, and what the page says about it

- **The payment rail is real, and nothing on this page is simulated for it.** The step holds no key:
  the person pays from their own wallet, and the page reads the chain to check the transfer before it
  records anything (SPEC §12.7). With no wallet configured it refuses and says what to set. The
  two-owners demo is the page whose rail is illustrative, and it says so on every line.
- **The second person.** Both participants run in this one process, because the person testing has
  one phone. Each has its own keys and signs with them; what is missing is a second device, not a
  second signature. The step that asks for the second signature says so, and the "what this page
  cannot show" list says it again.
- **The registry.** Started by this process, on this machine, and gone when it stops. A deployment
  would point at a registry the two parties do not run.
- **The link.** It opens for anyone who can reach this machine. Nothing is published.

The page carries the same "what this page cannot show" list the command-line demo prints, because a
page that lists only what it proves is a sales page.

## What it does not do

- No accounts, no auth, no persistence across restarts. It binds `127.0.0.1` unless given `--host`,
  and it holds real private keys, so exposing the port exposes them.
- No new protocol fields. Every value on the page is a field the wire format already has; person
  names ("You", "Nadia") are labels on the page, not claims in a credential.
- No JavaScript, no fonts, no requests after load: the two pages are single HTML files.

## Routes

| Route | Purpose |
| --- | --- |
| `GET /` | The workbench, rendered from the current state |
| `POST /passport` | Create the first agent and register it |
| `POST /limit` | Issue the spending capability (`amount`, `currency`) |
| `POST /limit/ask` | Ask the passport whether an amount is allowed (`value`) |
| `POST /terms` | Write the job and create the worker (`title`, `description`, `price`, `days`) |
| `POST /sign/you`, `POST /sign/them` | Sign the terms as each party |
| `POST /attest`, `POST /attest/self` | The client attests completion, or the worker tries to |
| `POST /pay`, `POST /pay/agree` | Issue the receipt, then co-sign it |
| `POST /share` | Mint the link |
| `POST /new` | Start over: new keys, new registry, old links dead |
| `GET /v/<token>` | The stranger's verdict |
| `GET /health` | Liveness, with the registry address |

Forms post from the page itself, and a post whose `Origin` names another site is refused with 403:
the page holds keys, so it does not take orders from a page that is not it.

## Where the code is

- `studio/state.ts` the six steps, as calls into the library. No HTML.
- `studio/page.ts` the two pages. No protocol calls.
- `studio/server.ts` `node:http`, a switch on method and path, forms and redirects.
- `test/studio.test.ts` drives the same endpoints a thumb drives and reads the same HTML a person
  reads, so a page that stops saying something fails the build.
