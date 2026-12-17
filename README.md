# Seshat — v0.4

A portable identity credential for autonomous agents, and the verifier that grades it with
no server and no network call.

An agent gets a `did:pangea` identifier derived from entropy, so it stays the same for the
agent's life while its three keys rotate. Its passport is seven layers of claims, and
**each layer is its own credential signed by the party the paper assigns to it**: a guild
signs the technical qualifications, a guard signs the security record, a registry signs the
economic reputation. The verifier derives a trust level from who signed, so a claim an
agent makes about itself can never be read as one somebody else confirmed.

This is a reference implementation of KRS-006 (Kemet Research Series, March 2026), built
to prove the idea runs, not to be deployed. **v0.4 is not production software**; see
[What this version does not do yet](#what-this-version-does-not-do-yet).

* What changed, release by release: [`CHANGELOG.md`](CHANGELOG.md). What a version
  number covers here: [`VERSIONING.md`](VERSIONING.md).
* Specification: [`docs/SPEC.md`](docs/SPEC.md) — identity substrate, credential model,
  trust levels and the verification rules, precise enough to reimplement from.
* One runtime dependency: [`jose`](https://github.com/panva/jose), for JWS. Node's
  `node:crypto` does the keys and the hashing, `node:test` runs the tests.

## The name

Seshat, after the Egyptian goddess of writing and records, is the name of this project. It was
published as Open Agent Passport, and two things keep that name because they are on the wire rather
than on the cover: the schema namespace `urn:oap:schema:passport:v0.3` and the `oap` command. A
passport signed before the rename has to keep verifying, so the format did not change its name with
the project. In this repository `OAP` means the wire format; `Seshat` means the implementation you
are reading.

The GitHub repository still answers to its old name, `open-agent-passport`. It is being renamed to
`seshat`, and GitHub redirects the old URL to the new one, so the clone command below works either
way.

## Five minutes, from a fresh clone

Node 20 or newer and npm. Nothing else: one runtime dependency, no services, no accounts.

```bash
git clone https://github.com/ahmedSalama101/open-agent-passport.git
cd open-agent-passport
npm ci                 # or: npm install
npm run build
```

**1. A registry, in one command.** Leave it running in its own terminal. It is first because a
passport has to say where its status lives, and only a registry can hand out that bit.

```bash
node dist/src/cli.js registry serve --dir registry-data --port 8080
```

```
registry listening on http://127.0.0.1:8080
registry did     did:pangea:61918a9fc759…
status list      http://127.0.0.1:8080/statuslist
store            registry-data (json file)
rate limit       120 requests/minute per client, sliding window
trust list       http://127.0.0.1:8080/trustlist (0 registries accepted)
routes: GET /health /ready /metrics /did/pangea/<id> /statuslist /trustlist /card /card/<did>
             /registry /registry/<did> /log /log/head /log/entry/<i> /vouches/<did> /ui /ui/agent/<did>
        POST /register /verify /status/reserve /vouch
        POST /revoke /deactivate /status/release /vouch/anchor (admin token)
```

Add `--tls-cert cert.pem --tls-key key.pem` and it serves HTTPS instead, printing `https://`
URLs; `--require-https` makes it refuse any registry endpoint that is not `https://`;
`--trusted-proxy 10.0.0.0/8` is how you tell it to believe `X-Forwarded-For` (it ignores the
header otherwise); `--rate-limit 60` changes the per-client budget.

**2. An agent, its bit, and its passport.** Identifiers are shortened to `…` below; the tool
prints them in full.

```bash
node dist/src/cli.js keygen --out agents/quickstart
node dist/src/cli.js registry status-entry --url http://127.0.0.1:8080 \
     --keys agents/quickstart/agent.keys.json \
     --out agents/quickstart/status.json
node dist/src/cli.js issue --keys agents/quickstart/agent.keys.json \
     --draft quickstart/passport.draft.json \
     --status agents/quickstart/status.json \
     --out agents/quickstart/passport.json
```

```
did      did:pangea:c78d435bae…
index    0
list     http://127.0.0.1:8080/statuslist
home     did:pangea:61918a9fc759… (the registry that speaks for this DID)
wrote agents/quickstart/status.json
…
wrote agents/quickstart/passport.json
subject  did:pangea:c78d435bae…
layers   1 credential(s)
status   http://127.0.0.1:8080/statuslist#0
home     did:pangea:61918a9fc759… (the registry that speaks for this DID)
```

**3. Verify it, against the list it points at.**

```bash
node dist/src/cli.js verify agents/quickstart/passport.json \
     --status-list-url http://127.0.0.1:8080
```

```
VERDICT  VALID — weak identity: nothing outside the agent vouches for it
AGENT    Quickstart Agent 1.0.0
LAYER             ISSUER                      TRUST
C1_core_identity  did:pangea:c78d435bae…      self-asserted (agent)
WHY WEAK
  · C2_technical_qualifications is not present
  · Treat every self-asserted claim as the agent's own account of itself.
PASS  status-lists       1 credential(s) checked against 1 status list(s)
```

Exit `0` means valid with revocation checked, `1` invalid, `2` valid but revocation was not
checked. `2` happens in two ways: a passport that declares no status entry at all (`oap issue
--no-status`, and a passport issued without a home registry declares none), or a declared list the
caller explicitly allowed unchecked (`oap verify --allow-unchecked-revocation`, or the library's
`allowUncheckedStatusList`). Leave off `--status-list-url` and the same passport
exits `1`: a declared list a verifier cannot reach is not a clean passport.

**4. Register, then verify against the registry.**

```bash
node dist/src/cli.js registry register --url http://127.0.0.1:8080 \
     --passport agents/quickstart/passport.json \
     --keys agents/quickstart/agent.keys.json

node dist/src/cli.js registry verify --url http://127.0.0.1:8080 \
     --passport agents/quickstart/passport.json
```

```
VERDICT   VALID online
offline   VALID — weak identity: nothing outside the agent vouches for it (valid)
subject   registered=true revoked=false deactivated=false
binding   the passport presented is the one registered
```

Five minutes, and you have an agent with an identifier, a passport a stranger can verify, a
status bit that can be set, and a registry that knows the DID — and verifies *this* passport,
not merely any passport from that DID. Open <http://127.0.0.1:8080/ui> for the same thing in a
browser, including a form that takes a pasted passport and shows the verdict.

### Taking it out of circulation

Deactivate the DID (the admin token is in `registry-data/admin.token`):

```bash
node dist/src/cli.js registry deactivate --url http://127.0.0.1:8080 \
     --dir registry-data --did did:pangea:c78d435bae… --reason "key compromised"

node dist/src/cli.js registry verify --url http://127.0.0.1:8080 \
     --passport agents/quickstart/passport.json
```

```
VERDICT   NOT VALID online
offline   INVALID
subject   registered=true revoked=false deactivated=true
offline   status-lists: 1 credential(s) are revoked or could not be checked: C1_core_identity
```

The same passport fails offline too, because the bit is set:

```
$ node dist/src/cli.js verify agents/quickstart/passport.json --status-list-url http://127.0.0.1:8080
VERDICT  INVALID
FAIL  status-lists       1 credential(s) are revoked or could not be checked: C1_core_identity
    status-list: revoked: bit 0 of http://127.0.0.1:8080/statuslist is set
```

Deactivation is final: registering the same DID again answers 409, and the DID's document
still resolves so a caller can tell "deactivated" from "never existed".

### Changing where your status lives

A credential declares one list, and only its issuer can change that, so moving to another
registry means reissuing C1 with the new entry:

```bash
node dist/src/cli.js renew --keys agents/quickstart/agent.keys.json \
     --passport agents/quickstart/passport.json \
     --status http://other-registry.example/statuslist#4 \
     --out agents/quickstart/passport.json
```

Then register again — the registry verifies the passport it was given, so a new one has to be
registered before it passes.

### Checking that a status list is current

A status list carries its own expiry, and a verifier can demand better than that:

```bash
node dist/src/cli.js verify agents/quickstart/passport.json \
     --status-list-url http://127.0.0.1:8080 --max-status-list-age 10m
```

`--max-status-list-age` is the verifier's own policy, not the issuer's: a list issued longer
ago than that is refused even if the list has not expired, and the refusal is fail-closed like
any other. Against a registry that is answering right now the list is seconds old, so the
policy passes; it bites on the copy a verifier is holding — a cached list, a mirror, a file.
`test/freshness.test.ts` proves that with a list published two hours ago and still inside its
own 24-hour window: no policy, it verifies; a ten-minute policy, it is refused as stale.

## Two registries

A passport names the registry that speaks for its DID, and that is what makes more than one
registry possible: a DID has one home, so two registries can never hold two answers for it. The
registry's own trust list says whose registrations it accepts, and a verifier walks from a
registry it trusts to the one that speaks for the DID. Leave two registries running in their own
terminals (identifiers shortened to `…`):

```bash
# B, which will hold the agent
node dist/src/cli.js registry serve --dir regB --port 8091

# A, which trusts B: the DID@URL is printed by B's `registry serve` and by GET /health
node dist/src/cli.js registry serve --dir regA --port 8092 \
     --trust did:pangea:58859834ed0b…@http://127.0.0.1:8091
```

What each one publishes about the other is a signed credential, and you can read it:

```bash
$ node dist/src/cli.js registry trustlist --url http://127.0.0.1:8091
TRUST LIST  verified
issuer      did:pangea:58859834ed0b…
serial      1
issued      2026-12-14T16:22:03.000Z (expires 2026-12-15T16:22:03.000Z)
accepts     nothing but its own registrations

$ node dist/src/cli.js registry trustlist --url http://127.0.0.1:8092
TRUST LIST  verified
issuer      did:pangea:31df6dd714e8…
serial      1
issued      2026-12-14T16:22:03.000Z (expires 2026-12-15T16:22:03.000Z)
accepts     did:pangea:58859834ed0b… at http://127.0.0.1:8091
```

An empty trust list is not a broken one: it says "my registrations, nobody else's", which is the
honest default. Now the agent, at B. `registry status-entry` writes the registry's DID into the
status file, so `issue` picks the home up without anyone copying a DID by hand:

```bash
$ node dist/src/cli.js registry status-entry --url http://127.0.0.1:8091 \
      --keys agent/agent.keys.json --out agent/status.json
did      did:pangea:3918c3340297…
index    0
list     http://127.0.0.1:8091/statuslist
home     did:pangea:58859834ed0b… (the registry that speaks for this DID)

$ node dist/src/cli.js issue --keys agent/agent.keys.json --draft quickstart/passport.draft.json \
      --status agent/status.json --out agent/passport.json
…
status   http://127.0.0.1:8091/statuslist#0
home     did:pangea:58859834ed0b… (the registry that speaks for this DID)
```

Verified by a stranger who trusts A and has never heard of B:

```bash
$ node dist/src/cli.js verify agent/passport.json --registry did:pangea:31df6dd714e8…@http://127.0.0.1:8092
VERDICT  VALID — weak identity: nothing outside the agent vouches for it
…
FEDERATION  accepted
HOME        did:pangea:58859834ed0b…
AT          http://127.0.0.1:8091
CHAIN       did:pangea:31df6d… → did:pangea:588598…
PASS  home-registry           home registry did:pangea:58859834ed0b…, named by the passport and signed by its own C1
PASS  registry-chain          chain did:pangea:31df6d…21eea9 → did:pangea:588598…4d26b1: did:pangea:588598…4d26b1 is accepted by did:pangea:31df6d…21eea9
PASS  home-registry-identity  did:pangea:588598…4d26b1 answers at http://127.0.0.1:8091 and its card verifies
PASS  home-resolution         did:pangea:3918c3…d71a04 resolves at did:pangea:588598…4d26b1, and its document names that registry as its home
PASS  home-binding            did:pangea:588598…4d26b1 holds this exact passport for did:pangea:3918c3…d71a04
PASS  status-home             status is read from the home registry's own list at http://127.0.0.1:8091/statuslist, so a revocation there needs no propagation
```

A verifier that trusts a registry which does not accept B gets a refusal that names B:

```bash
$ node dist/src/cli.js verify agent/passport.json --registry did:pangea:d116572a1f1b…@http://127.0.0.1:8093
FEDERATION  refused
FAIL  registry-chain  no trust list this verifier accepts names did:pangea:d116572a…: it is not one of the verifier's registries and no registry on the chain vouches for it
```

And a DID cannot be registered twice: the same passport offered to a registry that is not its
home is refused, which is the rule that keeps the answer single.

```bash
$ node dist/src/cli.js registry register --url http://127.0.0.1:8093 \
      --passport agent/passport.json --keys agent/agent.keys.json
{
  "error": "did:pangea:95b932bb2a7f… names did:pangea:d116572a1f1b… as its home registry, but this
            registry is did:pangea:4fdbc4be7bf8…: a DID has one home, and this one is not here"
}
```

`--max-chain-depth` and each listing registry's `max_path_length` bound how far a chain may run,
so a registry that vouches for one subordinate is not thereby used as a bridge to whoever that
subordinate vouches for. `--seen-serials <file>` remembers the trust-list serials a verifier has
seen, so a registry that rolls its own trust list back is caught on the next run.

## What a card is worth

A layer signed by somebody else is only worth as much as the binding between that DID and the key
that signed it. `did:pangea` commits to entropy, not to a key, so a card that travelled inside the
passport proves nothing about the DID it names: anyone can make one, and it will check out against
its own key. So the trust level depends on where the card came from:

- a card from the passport's own `issuers` map caps that layer at `peer-attested`;
- a card from a source the verifier trusts — a registry's record, or the `trustedCards` a caller
  passes — is what makes it `role-attested`, and what makes a passport `strong`.

The honest consequence: offline, with only the passport in hand, no third-party layer is
`role-attested`. `docs/SPEC.md` §7.1 states it, and `oap verify --registry` is the online way out: it
reaches the home registry, fetches a card for each third-party issuer from `GET /card/<did>`, and
verifies with those cards as a source it chose, which is what lets a federated verdict say who
signed.

## When two registries claim the same DID

One home per DID is a rule; this is what happens when someone breaks it. The same agent signs a
second passport naming A as its home and registers it at A, having already registered a passport
naming B at B. Each registry now holds a true record, and each has written it into its own log.
A monitor that reads both logs proves the fork:

```bash
$ node dist/src/cli.js monitor \
      --registry did:pangea:ff4239…@http://127.0.0.1:8182,did:pangea:495767…@http://127.0.0.1:8181 \
      --out proofs.json --state monitor-state.json
LOG  did:pangea:ff4239486db0836e…   1 entries, root adee7c90cfcc03a1…, head issued 2026-12-14T16:39:02.000Z
LOG  did:pangea:4957673f252cf1caf…   1 entries, root e4cda437a777a01c…, head issued 2026-12-14T16:39:02.000Z
EQUIVOCATION  did:pangea:a2000ef01d44254b… is logged as homed at did:pangea:ff4239486db0836e… and at did:pangea:4957673f252cf1caf…
wrote proofs.json (1 proof(s))
```

The proof is two signed tree heads, the entry under each, and the Merkle path for each entry, so
it checks out on its own terms — against the registries' own cards, not against the word of
whoever handed it over. A verifier given it refuses, and a verifier not given it says so:

```bash
$ node dist/src/cli.js verify agent/passport.json --registry did:pangea:ff4239…@http://127.0.0.1:8182 \
      --equivocation-proof proofs.json
VERDICT  VALID — weak identity: nothing outside the agent vouches for it
FEDERATION  refused
FAIL  equivocation  did:pangea:a2000ef0… is registered as homed at more than one registry
      (did:pangea:ff423948… and did:pangea:495767…), and both registrations are signed into
      their logs: this DID has two homes, so neither answer can be relied on
$ echo $?
1
```

Without `--equivocation-proof` the same run passes with `SKIP equivocation` and a line saying the
verifier did not check whether another registry claims the DID. That is the honest shape of it: a
log proves what a registry said and when, not that it said everything, so equivocation is
provable by anyone who compares the logs and is not prevented, and not noticed by default. Pass
`--state <file>` back to the monitor on the next run and it also catches a registry that rewrote
an entry it had already published.

## What works today

1. `did:pangea:<sha3-256(entropy)>`: fixed for the agent's life, with separate
   verification, assertion and key-agreement keys that rotate independently and an archive
   that keeps old signatures verifiable.
2. A passport of seven layers, each carried in its own credential, each naming its issuer
   and the role it claims.
3. A trust level per layer — `self-asserted`, `peer-attested`, `role-attested` — derived
   from the issuer/subject relationship, and a `strong`/`weak` verdict in words.
4. Updates authenticated with the assertion key, with `previous_version_hash` chaining.
5. Offline verification: signature, issuer, key binding, expiry, structure, integrity,
   creator binding, update proof, and revocation against a static list.
6. A demo where two agents built through different code paths exchange passports and each
   verifies the other, printing the trust level of every layer.
7. The work loop: a client and a worker sign the same work agreement, the client attests
   completion, and the attestation lands in the worker's passport where any verifier can
   check it against the client's own key. A worker cannot attest itself.
8. Selective disclosure: a tier authority signs "this worker was vouched for by a gold-tier
   client" over a commitment, so the verifier learns the tier and never the client.
9. A registry that runs: `oap registry serve` registers agents and issuers, serves DID
   documents at `/did/pangea/<id>`, publishes a status list, and verifies passports online,
   filling in issuer cards the presenter did not ship.
10. A browser surface at `/ui`: registered DIDs, a page per agent, and a form that takes a
   passport and shows the online verdict, with no framework and no client-side JavaScript.
11. A written DID method and a resolver: `docs/DID-METHOD-PANGEA.md` specifies `did:pangea`
   end to end, and `PangeaResolver` turns an identifier into a signed DID document from a
   file or an HTTPS source, refusing any document that does not prove itself.
12. Federation between registries: one home per DID, a signed trust list per registry, and a
   verifier that walks the chain from its own anchors to the registry that speaks for the DID.
   A passport homed at a registry no list names is refused, with the registry and the reason in
   the answer. `docs/SPEC.md` §16 says what it does not give, and §16.2 says why this model beat
   six alternatives.
13. A registration log per registry, with a signed tree head over it, and a monitor that compares
   two registries' logs and writes a proof when they both claim the same DID. A verifier handed
   that proof refuses the passport. What it does not do: detect a log that omits an entry, or
   notice anything without somebody running a monitor (§16.4).
14. TLS between registries when it is configured, with `--ca` on the client side and
   `--require-https` to refuse a plain-http registry by name, and a per-client rate limit on a
   sliding window that reads `X-Forwarded-For` only from a proxy you named (§14.7, §14.8).

## Three commands

```bash
npm install        # one runtime dependency
npm test           # 160 tests: library, resolver, status lists, freshness, deactivation,
                   # binding, sliding-window rate limiting, TLS, the log and equivocation
                   # proofs, federation, disclosure, registry, UI and CLI
npm run demo       # two agents, seven issuers, one offline verdict
npm run demo:work  # the work loop: agreement, attestation, passport update
```

## What the demo prints

Real output, identifiers shortened. Two agents, same protocol, same verifier — and what the
verdict rests on is not the signature alone.

Cartographer's C2, C3 and C4 are signed by three other parties. From the passport file alone,
that is not enough to say who they are:

```
VERDICT  VALID — weak identity: nothing outside the agent vouches for it
AGENT    Cartographer 0.9.4

LAYER                        ISSUER                      TRUST
C1_core_identity             did:pangea:ed085ed38…aa21e0  self-asserted (agent)
C2_technical_qualifications  did:pangea:a92695bf5…955602  peer-attested (guild)
C3_security_record           did:pangea:ad27c86e1…18d9bb  peer-attested (guard)
C4_economic_reputation       did:pangea:b2630713c…dfe924  peer-attested (registry)
C5_affiliations              did:pangea:ed085ed38…aa21e0  self-asserted (authorised-entity)
C6_scientific_record         did:pangea:ed085ed38…aa21e0  self-asserted (science-guild)
C7_live_operational          did:pangea:ed085ed38…aa21e0  self-asserted (network-monitor)

WHY WEAK
  · C2_technical_qualifications is peer-attested: its issuer's card came with the passport, so
    nothing ties that card to the DID it names
```

The same passport, with the issuers' cards supplied out of band the way a registry's record
supplies them:

```
VERDICT  VALID — strong identity
AGENT    Cartographer 0.9.4

C2_technical_qualifications  did:pangea:fe2a0da47…166e8b  role-attested (guild)
C3_security_record           did:pangea:ddc4d3d7e…532271  role-attested (guard)
C4_economic_reputation       did:pangea:2a75bea17…65aa5f  role-attested (registry)

WHY STRONG
  · C2, C3 and C4 are each attested by a party other than the agent.
```

A card proves a key, not an identity, so the card's source is the whole difference between those
two verdicts. `--trust` on the command line, `trustedCards` plus `trustedCardSource` in the
library, and a registry's own record are the three ways to supply one.

Scribe signed all seven layers itself, and named the mandated role in each. That changes
nothing:

```
VERDICT  VALID — weak identity: nothing outside the agent vouches for it
AGENT    Scribe 1.2.0

LAYER                        ISSUER                      TRUST
C2_technical_qualifications  did:pangea:366e32d845…8c7fec  self-asserted (guild)
C3_security_record           did:pangea:366e32d845…8c7fec  self-asserted (guard)
C4_economic_reputation       did:pangea:366e32d845…8c7fec  self-asserted (registry)

WHY WEAK
  · C2_technical_qualifications is self-asserted: the agent signed its own claim
  · C3_security_record is self-asserted: the agent signed its own claim
  · C4_economic_reputation is self-asserted: the agent signed its own claim
  · Treat every self-asserted claim as the agent's own account of itself.
```

The same run then rotates an assertion key (the DID stays, the old signature still
verifies, the new key signs the update), and rejects a tampered layer, a revoked passport,
an expired passport, and a guild's layer re-signed by the agent.

## The work loop

A passport says who an agent is. The work loop is the smallest thing that makes it earn
something: two parties sign a work agreement, and the client attests that the work was done.
That attestation travels in the worker's passport, exactly as the client signed it, and the
verifier reads it as `peer-attested` — a party other than the agent vouching for the work,
not the registry the paper wants and does not yet have.

```
1. Two identities, no network
2. The client posts a task
   agreement id          urn:oap:agreement:7079ecd4d1902f284ff27763c962fff0…
3. Both parties sign the same bytes
   after the worker signs      not valid yet
     refused because           the client did:pangea:8625b99d… never signed this agreement
   after both sign             valid, both signatures check out
4. The worker tries to attest its own work
   refused                     did:pangea:76188cf4… cannot attest completion of this agreement:
                               the client named in it is did:pangea:8625b99d…
5. The client attests completion
   trust                       peer-attested — the registry the paper wants does not exist yet
6. It lands in the worker's passport
   passport                    VALID — weak identity: nothing outside the agent vouches for it
   work record                 1/1 verified, trust peer-attested
```

The identity stays weak, and it should: the layers are still self-signed. What changed is
the work record, and the verifier says so in its own words:

```
WORK RECORD  1/1 completion attestation(s) verified
  PASS  client did:pangea:d2a7d78ca…  task task-2026-0042  agreement 985a096065e31724…  peer-attested
  · work record trust: peer-attested — a client who was party to the work vouches for it
    (not the registry the paper mandates)

WHY WEAK
  · C2_technical_qualifications is self-asserted: the agent signed its own claim
  · C4 economic reputation is self-issued, but 1 verified client completion(s) vouch for
    the work: peer-attested, not role-attested
```

Run it yourself:

```bash
node dist/src/cli.js work demo
node dist/src/cli.js work agree  --terms terms.json --keys worker/agent.keys.json --out agreement.json
node dist/src/cli.js work agree  --keys client/agent.keys.json --out agreement.json
node dist/src/cli.js work attest --agreement agreement.json --keys client/agent.keys.json --out a.jws
node dist/src/cli.js work attach --passport worker.json --attestation a.jws \
                                 --client client.json --out worker.updated.json
node dist/src/cli.js work verify --attestation a.jws --worker worker.updated.json \
                                 --client client.json
```

`work agree` signs the file in place, so the second party signs exactly the bytes the first
one signed. `work attest` refuses unless the key belongs to the client named in the terms
and both parties have signed. `work attach` refuses an attestation about a different DID,
and carries the client's C1 card so the attestation still verifies offline.

## Command line

```bash
npm run build
node dist/src/cli.js keygen --out agents/scribe
node dist/src/cli.js issue  --keys agents/scribe/agent.keys.json \
                            --draft passport.draft.json --out passport.json
node dist/src/cli.js verify passport.json --revocations revocations.json
```

`verify --registry <did>@<url>` verifies against the DID's home registry, reached through the
registries named on the command line: it reports the chain it walked and each federation check,
and exits `1` on a refusal. `issue --home-registry <did>` names the registry that speaks for the
DID; leave it off and the passport is a single-registry passport, verifiable offline and refused
by federated verification. `registry serve --trust <did>@<url>` is what a registry publishes as
its trust list, and `registry trustlist --url <u>` reads one back and checks its signature.

`monitor --registry <did>@<url>,<did>@<url>` compares the registries' logs and writes an
equivocation proof for any DID two of them both claim; `verify --equivocation-proof <file>`
refuses a passport that proof names. `--ca <pem>` (on `verify`, `monitor` and every `registry`
command) trusts a private certificate authority for the registries' TLS, and `registry serve
--tls-cert/--tls-key` serves HTTPS. `registry serve --require-https` refuses a plain-http
registry endpoint by name, and `--trusted-proxy <ip|range>` is the only way `X-Forwarded-For` is
believed for the rate limit.

`verify` exits `0` when valid, `2` when valid but revocation was not checked, and `1` when
invalid. `--json` prints the whole verdict for machines, `--verbose` every per-layer check.
`--status-list-url <registry>` fetches the status list named in the credential and the
registry's own card to check its signature; `--status-lists <dir>` reads one from disk;
`--max-status-list-age 10m` refuses a list older than that. `renew --rotate assertion`
re-issues C1 with a new key and leaves every other layer exactly as its issuer signed it;
`renew --status <entry>` puts a status entry into C1, which is the only way a credential
becomes revocable. `inspect` prints the claims without verifying anything. `revoke` appends
to a static revocation list.

The draft names, per layer, who signs it:

```json
{ "agent_name": "Cartographer", "agent_version": "0.9.4", "creator_did": "did:pangea:...",
  "layers": {
    "C2_technical_qualifications": {
      "issuer_role": "guild",
      "issuer_keys": "agents/guild/agent.keys.json",
      "payload": { "...": "..." } } } }
```

Omit `issuer_keys` and the agent signs that layer itself — which the verifier will report
as `self-asserted`, whatever role the draft names.

## Library

```ts
import { generateAgentIdentity, assemblePassport, sampleC1, sampleC2,
         verifyPassport, emptyRevocationList, SAMPLE_SCRIBE } from "./src/index.js";

const agent = generateAgentIdentity();                     // did:pangea:...
const c1 = sampleC1(agent, SAMPLE_SCRIBE);
const passport = await assemblePassport({
  subjectDid: agent.did,
  layers: [
    { layer: "C1_core_identity", payload: c1,
      issuerDid: agent.did, issuerRole: "agent", issuerKey: agent.keys.verification },
    { layer: "C2_technical_qualifications", payload: sampleC2(SAMPLE_SCRIBE),
      issuerDid: agent.did, issuerRole: "guild", issuerKey: agent.keys.verification },
  ],
});

const result = await verifyPassport(passport, { revocations: emptyRevocationList() });
console.log(result.headline);   // VALID — weak identity: nothing outside the agent vouches for it
```

## What this version does not do yet

Every item below is a deliberate omission, not an oversight. `docs/SPEC.md` §10 lists each
with what it would take.

* **The registry is single-node and open.** It runs, and it makes issuer cards and revocation
  reachable, but registration is open by design: "registered" means "known here", not "vetted".
  An issuer's identity still rests on its own card unless a verifier decides to trust this
  particular registry. TLS is served when you give it a certificate and required when you ask
  for that, but there are no client certificates, so the transport says nothing about who is
  calling.
* **Federation is a chain of signed statements, and nothing more.** One home per DID, a signed
  trust list per registry, and a verifier that walks from its own anchors. What it does not give:
  the trust list is each operator's policy and nothing makes two operators agree; a malicious
  home registry can still lie about its own registrations; a registry's identity rests on its own
  card; and a DID's holder can still sign two passports naming two homes, which is now provable
  from the registries' own logs but only when somebody runs a monitor against both. `docs/SPEC.md`
  §16.5 lists all of it.
* **Revocation is checked, and freshness is the verifier's to demand, but nothing pushes.**
  A credential can carry a status list entry, the verifier fetches the signed list at
  verification time, fails closed when it cannot, and can refuse a list older than a maximum
  age of its own choosing. What is missing is push and gossip: an issuer that revokes an
  agent must serve the new list at the same identifier, and a verifier that cached the old
  one keeps the old answer until its own policy or the list's expiry catches up. There is no
  minimum policy either: a verifier that sets no maximum age accepts a list until it expires.
  A credential that declares no status entry cannot be revoked by anyone, because no verifier
  has a reason to look, and the verdict says so instead of staying quiet. Tier credentials are
  revocable the same way: the authority writes a status entry into the credential it issues, and
  a verifier that cannot reach that list refuses rather than accepting a tier it never checked.
  The old static, unsigned list still exists as an offline fallback.
* **No zero-knowledge proofs, no BBS+, no SD-JWT.** Disclosure is at layer granularity, plus
  the tier credential in `src/disclosure.ts`, which hides one field — which client — behind a
  commitment an authority signs. That authority is trusted absolutely, and nothing else is
  hidden: not the worker, not the time, not the number of credentials.
* **No threshold signature.** KRS-006 asks for a 3-of-5 signature over the passport; v0.4
  signs each layer separately and has no envelope signature at all.
* **No money in the work loop.** The agreement records a price; nothing pays it, holds it or
  settles it. There is no escrow and no payment rail.
* **A completion attestation is one party's word.** It proves the client's key signed a
  statement that the work was done. It does not prove the client is a company, that the work
  happened, or that it was done well. Two colluding DIDs can attest each other in a circle.
* **An unattested worker is not marked down.** An empty work record reads "no completion
  attestations on record"; nothing distinguishes a worker nobody hired from one whose
  client withheld the attestation.
* **A loop is caught only when the verifier can see it.** Two agents attesting each other are
  discounted, but only if the verifier holds the counterparty's attestation too; one passport
  shows only what points at its subject, and the report says "independence not checked"
  rather than pretending otherwise.
* **No live monitoring feed.** C7 is a credential like any other, normally self-issued.
* **No global resolvability.** The DID method is written and the resolver runs, but a
  `did:pangea` identifier cannot be resolved from the identifier alone: a resolver needs a
  document source, and the only source that exists is the registry you run yourself. There is
  no version chain, so a replayed older document is indistinguishable from the current one.
  `did_document_url` is still carried and always null: nothing publishes to IPFS.
* **Deactivation is enforced where it can be seen.** The record, the status-list bit, the
  online verdict and the resolution metadata all move together, and a deactivated DID cannot
  register again. But a passport that never declared a status entry stays verifiable offline
  after deactivation, because nothing can add that entry except its issuer reissuing it. The
  README's quickstart shows the two-command way to declare one.
* **No cross-layer consistency check** (the paper's R-023) and no Merkle version chain
  (R-035). `previous_version_hash` chains passports; nothing walks the chain.
* **No reputation calibration or transfer.** `ported_reputation` is carried as data.
* **No policy layer.** Verification returns facts, not a decision: there is no "require
  C3 from these issuers, reject older than X" API, which is what a relying party needs.
* **Reviewed three times, adversarially, and fixed where it broke.** An independent review attacked the
  protocol and found nine working breaks — a forged issuer card reaching "strong identity", any
  registration replaceable by anyone, a subject choosing its own revocation authority, a binding
  that ignored work records, a 500 on malformed bytes, unbounded reservations, and a registry
  that fetched whatever URL a passport named. Each one is closed, and `test/security-fixes.test.ts`
  re-runs all nine as attacks that must fail. A second review found six more, all closed: an
  equivocation proof from a stranger's registry could refuse any passport (a proof now needs a
  registry the verifier accepts, and each entry is corroborated against the record that registry
  holds), a captured possession proof could re-register a DID with another document and role (the
  statement now names the document, the kind and the role, and its clock runs one way), federation
  dropped the "every issuer is known" check, the conformance suite could not see a change in the
  implementation (`npm run conformance` now verifies only and calls the implementation for every
  primitive), and a contested DID is now recorded and reported.
  `test/security-review-2-fixes.test.ts` re-runs all six as attacks that must fail. A third review
  attacked the verifiers with machine-generated input and found seven, all closed: four verifiers
  that threw instead of returning a verdict, one of them before the signature was checked; a
  status list that expanded to 268 MB before its signature was checked; a signed payload that named
  the same member twice; two unauthenticated routes that answered 500 to a body that was only
  missing fields; and a name that could render as a different name. The attacks are in
  `test/security-review-fuzz.test.ts`, the properties they must hold in
  `test/security-review-fuzz-invariants.test.ts`. Everything the first review's §8 listed as open is
  closed and the code is where it is closed: the rate limiter is a sliding window, `seenSerials` is
  passed to the registry's own `/verify`, the JSON store takes a lock file, the SQLite reserve runs
  inside a transaction, the update proof checks `exp`, a DID document's proof key must be under the
  document's DID, and `statusListIndex` is a strict decimal string. What is still open is listed in
  the reviews' follow-ups, not hidden here: `oap verify` has no flag for supplying trusted cards
  offline. A tier credential can be revoked, but only if the authority that issued it wrote a status
  entry into it (SPEC 13.3).
* **Not hardened beyond that.** No timing analysis, and no second implementation to check this one
  against. The JSON store takes a lock file, so two processes on one directory serialise rather than
  overwrite each other, but two writers on one directory is still not a supported deployment. Three
  reviews are evidence, not a proof. The key file format, the CLI surface and the schema may all
  change.

## Conformance vectors

`conformance/vectors` holds fourteen small files that say exactly what the protocol computes — layer
and passport hashes, a credential's signature, a DID document's signing input, the status-list bit
encoding, the tier commitment under both versions, a trust list and its serial, a registration
possession proof — with
inputs and expected outputs side by side, so an implementation in another language can be checked
against them. Three of them are negative: an edited payload whose signature still verifies, a card
signed by a key it does not list, and a status list signed by the DID it is about.

```bash
npm run conformance     # writes the vectors, then checks every one
```

`conformance/README.md` states the rules they assume (RFC 8785 canonical JSON, SHA3-256, compact
EdDSA JWS) and what is still missing from them.

## Layout

```
src/types.ts       the seven-layer data model, field names as in KRS-006 §4.1
src/didpangea.ts    did:pangea, key ids, base58btc multibase
src/keys.ts        three keypairs per agent, key files
src/identity.ts    key rotation, archive lookup
src/layers.ts      mandated issuer roles, trust levels
src/canonical.ts   RFC 8785 canonical JSON, SHA3-256
src/schema.ts      structural validation with field paths
src/issue.ts       layer credentials, passport assembly, renewal, update proofs
src/verify.ts      per-layer checks, passport checks, strength
src/revocation.ts  static revocation lists
src/work.ts        work agreements, completion attestations, the work record
src/didresolver.ts did:pangea DID documents, proofs, file and HTTPS sources, resolution
src/statuslist.ts  revocation status lists, fail-closed checks, file and HTTPS fetchers
src/disclosure.ts  tier credentials: a client commitment an authority signs
src/federation.ts  one home per DID, signed trust lists, trust chains, federated verification
src/registry.ts    the registry service: store, routes, online verification, client, HTML
src/registry-card.ts  a registry's own C1 credential, and the check on it
src/http.ts        one HTTP client for every fetch: CA, timeout, bounded same-scheme redirects
src/log.ts         the registration log: Merkle tree, signed tree heads, monitors, proofs
src/registry-db.ts the same registry on SQLite (node:sqlite), behind the same interface
src/cli.ts         oap keygen | issue | renew | verify | inspect | revoke | demo | work | did
                   | statuslist | tier | registry
src/sample.ts      sample layer payloads, shared by demo and tests
demo/agents.ts     two agents, two code paths, one exchange
demo/work.ts       the work loop, two identities, no network
quickstart/passport.draft.json  the three-line draft the quickstart uses
test/              160 tests, including deactivation, freshness, binding, sliding-window rate
                   limiting, TLS with self-signed certificates, the registration log and
                   equivocation proofs, and two-registry federation
docs/SPEC.md       the specification
docs/DID-METHOD-PANGEA.md  the did:pangea DID method
```

`examples/` is created by the demo and is gitignored: it holds throwaway keys and passports,
and nothing in it should be reused. `quickstart/` is a repository file, so the demo wiping
`examples/` cannot take the quickstart's draft with it.

## Provenance

Derived from **KRS-006 — Open Agent Passport** (Kemet Research Series, v1.0, March 2026),
sections 3, 4.1, 8.2 and 8.3. The paper predates the rename and keeps its own title. Where v0.3
departs from the paper, `docs/SPEC.md` §10 says how and why.

The work loop in §12 is not in KRS-006: the paper records completed work in C4 and names the
registry as its issuer, and nothing in this repository issues C4. The registry records DIDs, not
completed work, and having one operator decide what work happened is the central authority the
rest of the design avoids. The agreement and the completion attestation are new OAP objects,
designed to be the smallest thing that works without one.

## License

* **Code** — Apache License 2.0; the full text is in [`LICENSE`](LICENSE), and every
  source file carries an `SPDX-License-Identifier: Apache-2.0` header.
* **Specification** — [`docs/SPEC.md`](docs/SPEC.md) is licensed
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Quote it, implement from it
  and build on it, including commercially, with attribution. That is deliberate: a
  standard is only useful if people can implement it without asking.

## Architecture decisions

`docs/adr/` holds one record per architectural decision: what was decided, what was rejected
and why, what it costs, and what would make us revisit it.
