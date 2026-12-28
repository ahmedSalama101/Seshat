# Security review 3 of Seshat v0.4: the economics

Reviewed commit: `b8160bf` (main, after the first review's fixes, the conformance suite, and the
two CI commits).
Reviewed by: an independent agent whose only job was to break the protocol, not to improve it.
Date: 2026-12-14.

**Scope.** All of `src/`, all of `test/`, `docs/SPEC.md`, `docs/DID-METHOD-SESHAT.md` and the
README, at the commit above. The first two reviews (`docs/SECURITY-REVIEW.md` on the
`security-review` branch, `docs/SECURITY-REVIEW-2.md` on `security-review-2`) are read as prior
art: every finding below says which earlier finding it is the residual of, and the effort goes
into the surface neither of them priced.

**Lens.** The first two reviews asked "can this be broken". This one asks "what does it cost to
buy". The adversary is rational, has money and time, wants a passport that a stranger will act
on, and does not care about breaking cryptography. It will not forge a signature, because it does
not have to: the protocol has prices, and every price here is either zero or negative.

**Method.** Read the code, then build the cheapest thing that works. Every finding below has a
proof of concept in `test/security-review-economic.test.ts`, written the way the first two reviews
wrote theirs: each test **makes the attack succeed**, so the suite stays green and every claim can
be replayed with `npm test`. The doc comment above each test states what the correct behaviour
would be, i.e. what the assertion becomes after a fix. Every proof of concept runs against
throwaway keys and registries this repository starts on loopback; nothing outside the repository is
touched. Nothing in this review changes `src/`.

`npm test` on this branch: 188 tests, 188 pass (175 existing + 13 proofs of concept).

**Re-checked against the fixes.** While this review was being written, PR #4 merged the fixes for
review 2 (`2c6cca9`, "Close the second review: proofs need standing, and a possession proof has to
name what it registers"). All thirteen proofs of concept were re-run on that commit and every one
still reproduces. The possession statement now covers the DID document and the `kind`, so the one
helper that had to change was the call that signs a registration; nothing in this review's
conclusions moved. That is the useful part of the result: the second review's fixes were about
*who* may write a record, and every finding below is about what a record is worth once it is
written, which is a different question.

---

**The one sentence that explains most of what follows.** The protocol's only scarce resource is a
status-list bit, and it is free to burn; every other input it treats as costly, a DID, a client, an
authority, a tier, is a hash of 32 random bytes. So the price of trust is set by whichever input
the attacker can mint for nothing, and that is all of them.

A second sentence, for the work loop specifically. §12.3 caps a completion attestation at
`peer-attested` and §7 reserves `strong` for `role-attested` layers, so a bought attestation buys
exactly one line in a report. The demand side of the attestation market is empty. The demand side
of the *registration* market is the whole verdict.

---

## Summary

| # | Severity | Finding | PoC |
|---|---|---|---|
| 1 | **High** | A `strong` passport costs two open registrations and no work. One throwaway DID plays guild, guard and registry, all three layers reach `role-attested`, and the registry records it with no role at all. Registration is open, free and unauthenticated, so "attested by a party other than the agent" is a statement about two `POST`s. | 1 |
| 2 | **High** | An attestation about a different DID is counted in this passport's work record, offline and online. `attachAttestation` refuses the resale and that refusal is the only thing standing in the way; `verifyPassport` never compares the attestation's subject to the passport's subject, so a worker that did no work carries somebody else's record and the report reads "1 counted completion attestation(s) from 1 client(s)". | 10 |
| 3 | **High** | A self-made tier authority mints a `platinum` tier and `verifyTierCredential` accepts it. The tier credential is the one mechanism built for a claim a verifier cannot check, and it is the one place in the system where a card the presenter shipped is worth full value. §7.1's card-source rule was never carried across. | 3 |
| 4 | Medium | Disclosing your issuers makes you weaker. A passport that ships a genuine issuer card is capped at `peer-attested` and reported `weak`; the same passport with the card map emptied is `strong`. `cards_added` measures what was missing, not what the registry knows. The two properties are mutually exclusive: the passport that verifies offline is never strong, and the strong one does not verify offline. | 2 |
| 5 | Medium | A tier credential that backs no work at all verifies. `seshat.attestation_id` is nullable, and nothing looks up the attestation when the verifier does not ask. | 4 |
| 6 | Medium | One real client's vouching is minted for as many workers as the authority will issue for. The worker DID is an input to the commitment, so each reuse produces a different, unlinkable commitment; the authority has no per-client budget and no state. One platinum client is worth an unlimited number of platinum tiers. | 5 |
| 7 | Medium | Independence is assumed, and the check that is meant to prove it is satisfiable with one decoy: any non-empty counterparty set turns `skipped` into `pass`. And the shape matters more than the check: a ring of five is discounted, a star of five is not, at the same price, so the cheap Sybil shape is the invisible one. | 6, 7 |
| 8 | Medium | An unauthenticated party can permanently exhaust a registry's registration capacity. Reservations never expire, no route releases one, and `/health` does not report them. Review 1 §6's fix removed the outage and left the exhaustion. | 12 |
| 9 | Low | One signed attestation, carried N times, is counted N times. `attachAttestation` dedupes by `jti`; the verification path does not. | 8 |
| 10 | Low | Squatting a DID costs two `POST`s and the victim bears all of it. Review 2 §5 found the takeover; this is the price, and the public record does not say who registered. | 13 |
| 11 | Informational | A counterfeit client is indistinguishable from a real one. The work loop has no demand side, so no market exists to price an attestation, which is why §1 is where the money goes. | 9, 11 |

---

## 1. High: a `strong` passport costs two open registrations and no work

**What I did.** Generated two throwaway DIDs. Registered the first at a fresh registry as an
issuer; registered the second as an agent. Built a passport whose C2 is signed by the first DID
claiming `issuer_role: guild`, whose C3 is signed by the same DID claiming `guard`, and whose C4 is
signed by the same DID claiming `registry`. Verified it offline, then online at that registry.

**What happened.** Offline: `INVALID`, because the issuer's card is not in the passport and a layer
whose issuer's key cannot be resolved fails closed. Online: `VALID — strong identity`, with
`strengthReasons: ["C2, C3 and C4 are each attested by a party other than the agent."]`. The
registry's own issuer list reports the issuer as `{registered: true, role: null}`: no role was
claimed, and none was needed. Test: `poc: two free registrations at one open registry buy a strong
passport, with no work`.

**Why it works.** Three separate decisions compose.

* `strong` (§7) requires C2, C3 and C4 each present and each `role-attested`.
* `role-attested` (§7.1) requires the issuer's card to come from a source the verifier trusts, and
  online that source is a registry record. `enrichWithKnownCards` adds the record's card for *any*
  DID the registry holds a record for, whatever its `kind` and whatever `issuer_role` says, and
  `verifyOnline` puts every added card into `trustedCards`.
* Registration (§14.2) is open by design: a passport that verifies, a DID document that verifies,
  and a possession proof the registrant signs with its own key. There is no fee, no vetting, no
  role, and no distinction between an agent and an issuer beyond a `kind` string that nothing
  reads.

So the trust level's sentence, "attested by a party other than the agent", is exactly what it says
and no more: a second DID exists. A second DID is one keygen and one `POST /register`. And because
`MANDATED_ROLES` is consulted per layer with no cross-layer consistency check (SPEC §10 lists
R-023 as unimplemented), one DID can hold all three mandated roles in one passport, so the "three
parties" the strength rule imagines can be one party.

**What it lets an attacker do.** Buy the verdict a relying party acts on, for the price of two
requests. Nothing about the passport is false: the signatures verify, the layers are well formed,
the cards are real. What is false is the inference a reader makes from `role-attested`, which §11
is honest about in the abstract ("a role claim is not an accreditation") and which the word
`strong` undoes in practice. The same two registrations also buy a *tier* in the review's sense:
this is the cheapest passport that a verifier will rank above one whose owner did real work.

The price is set by the registry operator, not the protocol, and open registration means the
cheapest operator sets it. A verifier that anchors one registry has made that operator the sole
gatekeeper of `strong` for every passport it will ever see, and has no way to tell a registry that
vets from one that does not.

**Where to fix it.** Pick one:

* make a registration carry a role the operator grants, and make `role-attested` require a role
  that was granted rather than one the credential claims;
* require the three mandated roles in a strong passport to be three distinct DIDs *and* three
  separate registration decisions;
* stop treating a bare registration as a trusted card source in §7.1, and say in §11 that online
  verification adds "known here", which is what §14.2 says the word means.

Whichever is chosen, `issuer_role` should stop being stored and ignored: a field that looks like a
check and is not one is worse than no field.

---

## 2. High: an attestation about another DID is counted in this passport's work record

**What I did.** Had client C attest worker A's completed task, and kept the attestation. Then built
worker B's passport carrying that attestation, plus C's card and A's card (a reseller would ship
both, because the attestation embeds the agreement and both parties' keys have to resolve), and
verified it offline. Then registered B's passport at a registry, carrying the same attestation, and
verified it online.

**What happened.** Offline: `valid: true`, `work-record: pass`, `counted: 1`, `bestTrust:
peer-attested`, and the explanation reads "1 counted completion attestation(s) from 1 client(s)".
`verdict.subject.did` is B, `verdict.work.attestations[0].subject` is A, and nothing in the verdict
mentions the difference. Online, after registering B's passport with the attestation already inside
it: `valid: true`, `credentials_match: true`. Test: `poc: an attestation about another DID is
counted in this passport's work record`.

**Why it works.** `verifyCompletionAttestation` checks the attestation against its own embedded
agreement: the signature, `issuer-is-client`, `subject-is-worker`, the terms hash, the validity
window. Every one of those is about the agreement the attestation carries, so an attestation about
A is internally perfect. `verifyPassport` reads `envelope.attestations` and pushes each verdict into
`summarizeWorkRecord` without ever comparing `attestation.subject` to the passport's subject. The
comparison exists in exactly one place, `attachAttestation`, which is a helper in the *issuing*
path: it throws, and a presenter that is editing a JSON file never calls it.

The registry's binding does not help either, and this is the part worth stating plainly. Review 1
§4's fix put `attestations` inside `credentials_hash`, which stops a work record being *added* to a
registered passport. It does not stop a work record being present at registration. So the resale is
available online as well as offline, provided the reseller registers the passport it intends to
present, which §14.3 says is the normal remedy anyway.

**What it lets an attacker do.** Exactly the attack the work loop was designed to prevent, and the
one §12.5 does not list. The list is "does not prove the client is a real organisation, does not
prove the work was done, does not make a loop impossible, does not mark an unattested worker down".
The missing entry is that an attestation is not bound to the passport it travels in, so a worker
with no work can carry any attestation it can obtain, and obtaining one is not hard: attestations
are handed to workers as files, they are not secret, and they are not addressed to anyone.

**Where to fix it.** One comparison, where the verifier already holds both DIDs: fail `work-record`
when `payload.sub` is not the passport's subject, and never count such an attestation. The issuing
helper's refusal is right; it needs a counterpart on the verifying side.

---

## 3. High: a self-made tier authority mints a platinum tier

**What I did.** Generated two DIDs a moment before the test body: one for the worker, one to be the
"tier authority". Issued a C1 card for each, built a `platinum` tier credential signed by the
authority, and verified it the way `seshat tier verify` does, with the authority's passport supplied
by the caller.

**What happened.** `valid: true`, `tier: "platinum"`, `tier-requirement: pass`, with the check list
`signature, subject-binding, tier, tier-requirement, commitment, validity-window`. No check in that
list asks who the authority is. Test: `poc: a self-made authority mints a platinum tier, and the
verifier accepts it`.

**Why it works.** `verifyTierCredential` takes `ctx.cards` from its caller and runs each card
through `verifyRegistryCard`, which asks one question: does this card carry its own signature. A
card generated by the attacker for a DID the attacker owns answers yes, and the key that signs the
tier credential is in it. There is no `trustedCards` parameter, no registry lookup, no
`issuer-card-source` check, no cap to `peer-attested`, and no equivalent of `enrichWithKnownCards`.
`seshat tier verify --authority <passport>` takes the authority as a file the presenter supplies.

**What this is a residual of, exactly.** Review 1 §1 found that a *forged* authority card bought a
`platinum` tier, and the fix made a card prove itself. That closed forgery and left ownership: a
real card for a DID the attacker owns proves itself perfectly. Review 2's clean-area note ("a
forged issuer card lifting a layer to `role-attested`") covers *layers* online, where
`enrichWithKnownCards` overwrites the presented card with the registry's. No such path exists for
tier credentials, so the tier credential is now the least-protected object in the system, and the
one whose entire purpose is a claim the verifier cannot otherwise check.

**What it lets an attacker do.** Say "a platinum client vouched for me" to any verifier, with two
DIDs and two signatures. §13.3 states that the authority is trusted absolutely and can lie about
the tier; what it does not state is that a verifier has no way to know *which party* the authority
is, so "the authority lied" and "there is no authority" produce the same credential.

**Where to fix it.** Carry §7.1 across unchanged. A tier credential whose authority card came from
the presenter is worth nothing until the verifier supplies that card from a source it chose, and
the report should say so in the same words the layer report uses.

---

## 4. Medium: disclosing your issuers makes you weaker

**What I did.** Built one passport whose C2, C3 and C4 are all signed by one registered issuer, two
ways: shipping that issuer's genuine card in `issuers`, and with `issuers` emptied. `issuers` sits
outside `credentials_hash` on purpose (`src/issue.ts`), so one registration binds both. Registered
the stripped one, then verified both online at the same registry.

**What happened.** Both are accepted, both have `credentials_match: true`. The one that shipped its
issuer's card is `weak`, with the reason "its issuer's card came with the passport, so nothing ties
that card to the DID it names". The one with the card map emptied is `strong`, and
`registry.cards_added` is `[<issuer>]` for it and `[]` for the honest one. Offline the pair
inverts: the honest passport verifies and is `weak`, the stripped one is `INVALID` because its
issuer's key cannot be resolved. Test: `poc: shipping a genuine issuer card makes a passport weaker
online than stripping it`.

**Why it works.** `enrichWithKnownCards` replaces a presented card with the registry's own for any
issuer the registry holds, which is correct. But it records the issuer in `cardsAdded` only when
`presented === undefined`, and `verifyOnline` builds `trustedCards` from `cardsAdded`. An issuer the
presenter already shipped a card for is therefore absent from `trustedCards`, stays in
`presenterCards`, and §7.1 caps the layer at `peer-attested`. `cards_added` is being used as the
signal for "the registry knows this issuer", and it actually measures "the registry had to fill
this in".

**What it lets an attacker do.** Nothing direct, and that is not the problem. It punishes the
honest presenter and rewards the one that withholds evidence, which is the incentive an attacker
already wants: the cheapest strong passport is the one that discloses least. It also means the two
properties a passport is supposed to have are mutually exclusive. A passport that verifies with no
network must ship its issuer cards, so it can never be strong; a passport that is strong online
cannot be verified offline at all. A relying party that wants both has no passport to ask for.

**Where to fix it.** A card the registry confirms should count as a card the registry supplied. Put
`issuer` into `trustedCards` whenever the registry holds a record whose card matches the presented
one (`cardFingerprint` already computes this), and report the confirmation, so
`issuer-card-source: pass, confirmed against the registry's record` replaces the cap.

---

## 5. Medium: a tier credential that backs no work at all

**What I did.** Issued a `platinum` tier credential with `attestationId: null` for a worker that has
no passport layers beyond C1 and no attestations anywhere, then verified it with `requiredTier:
gold`.

**What happened.** `valid: true`, `tier: "platinum"`, `attestationId: null`. Test: `poc: a platinum
tier credential that backs no work at all verifies`.

**Why it works.** `seshat.attestation_id` is nullable by design, `verifyTierCredential` compares it only
when the caller passes `expectedAttestationId`, and nothing anywhere looks the attestation up,
verifies it, or checks that it is about the same worker. §13.1 says the field is "the completion
attestation this credential backs, or null", so the null case is intended; what is missing is a rule
for when a verifier may accept it.

**What it lets an attacker do.** Claim a tier with no relationship behind it, even against an honest
authority, if the authority will issue for a client it likes without a completion to point at. The
attestation is the only object in the scheme that could carry a cost, and it is optional.

**Where to fix it.** A verifier that requires a tier should be able to require that the credential
names an attestation, that the attestation verifies, and that its `sub` is the same worker. That is
the one thing that would make a tier credential cost something to obtain.

---

## 6. Medium: one client's tier, minted for a hundred workers

**What I did.** One authority, one client, one hundred worker DIDs. Issued a `platinum` tier
credential for each worker with a fresh nonce, and verified all hundred with `requiredTier:
platinum`.

**What happened.** A hundred credentials, a hundred valid verdicts, a hundred distinct commitments,
and no field any verifier could group on. Test: `poc: one client's tier is minted for a hundred
workers and no verifier can link them`.

**Why it works.** The commitment is
`sha3-256("seshat:tier:" + client_did + ":" + worker_did + ":" + nonce)`, and the worker is an input.
So reusing one client across workers produces a different commitment every time. §13.3 lists this as
a privacy property ("the same client across different workers is not linkable") and it is also the
economic hole: the same property that stops a verifier linking two credentials from one client stops
it noticing that a hundred platinum credentials came from one client. `issueTierCredential` is a pure
function of its parameters: no state, no per-client budget, no cost, no counter.

The worker DID is also the credential's `sub`, so a verifier can group *by worker*, never by client.

**What it lets an attacker do.** Turn one real platinum relationship into an unlimited number of
platinum credentials, which is the same as saying the tier signal is worth nothing as soon as
anybody can ask for it repeatedly. The value of a real client to the scheme is capped by how many
times the authority will write its name, and the authority has no reason to say no: it is not paying.

**Where to fix it.** Bind the tier credential to something countable, which is what
`attestation_id` is for: one credential per completion attestation, and a verifier that requires a
tier requires the attestation too. Then the cost of a hundred platinum workers is a hundred
agreements, and the price of the signal is the price of the work.

---

## 7. Medium: independence is assumed, and the check that should prove it is one decoy away

**What I did.** Built a star farm: five colluding client DIDs, each attesting one worker's invented
work. Added a decoy, one of the farm's own DIDs attesting another one (not a cycle, not about the
worker). Verified the worker's passport twice, once with no counterparty evidence and once with the
decoy as `counterpartAttestations`. Separately, built a ring of five (A→B→C→D→E→A) and a star of
five (five clients → one worker) and measured both.

**What happened.** Without evidence, `independence: skipped` with the honest message about a mutual
pair not being ruled out. With the decoy, `independence: pass`, "checked against 1 counterparty
attestation(s); no loop found", and the work record unchanged at five counted attestations from five
"clients". For the shapes: the ring is discounted to `counted: 0` the moment the verifier is handed
the other four edges, and the star is `counted: 1` per attestation even when the verifier is handed
every edge that exists. Both farms cost five DIDs and five agreements. Tests:
`poc: one decoy attestation turns 'independence not checked' into 'independence pass' on a star farm`,
`poc: a ring of five is discounted and a star of five is not, at the same price`.

**Why it works.** Two independent things.

* The check's condition is `counterpartVerdicts.length === 0 ? skip : pass`. Any non-empty set of
  valid counterparty attestations that contains no cycle produces `pass`. Nothing about the set is
  examined: not its size, not whether it has anything to do with this record, not whether the
  counterparties exist anywhere.
* `findCircularAttestations` looks for strongly connected components with more than one member, which
  is a rule about cycles. A star has no cycle, so no evidence can ever discount it.

And the ring, which the rule does catch, cannot be caught in practice: a passport carries only the
attestations that point at its subject, nothing publishes the rest, and §12.4 says so. So the ring
is only visible to a verifier that already holds four edges it has no way to obtain, while the star
is invisible to a verifier holding all of them.

**What it lets an attacker do.** Two things, one of which is worse than the attack. The farm gets a
`pass` on the check whose name says the evidence is independent, which is a stronger claim than the
`skipped` it would otherwise get: `skipped` tells a reader not to rely on it, `pass` tells them to.
And the attacker learns the cheapest shape. A ring of five buys nothing and costs five agreements; a
star of five buys five counted attestations from five distinct clients and costs the same. The
protocol's published guidance points at the expensive, ineffective attack.

**Where to fix it.** Rename or remove the `pass`: a check that cannot establish independence should
report `skipped` and say what would establish it. If independence is to be a real property, it needs
positive evidence (a counterparty with its own registration history, an agreement with a settled
payment, a witness), and §12.4 should say that a star is the shape a farm will use, because it is
free.

---

## 8. Medium: an unauthenticated party can permanently exhaust a registry's registration capacity

**What I did.** Started a registry with `maxRegistrations: 3` (the default is the status list's own
131072 bits), reserved three throwaway DIDs, then tried a fourth. Then probed for a release route,
read `/health`, and restarted the registry from the same directory.

**What happened.** The fourth reservation answers `507` "no free status bits left". The victim cannot
reserve either, so it can never register. `POST /status/release`, `DELETE /status/reserve` and
`POST /status/expire` all answer `404`; there is no route that gives a bit back. `/health` reports
`{agents: 0, issuers: 0}` because it counts records, not reservations, so an operator sees a healthy
empty registry. The exhaustion survives a restart, because reservations are in the store. Test:
`poc: an unauthenticated party can permanently exhaust a registry's registration capacity`.

**Why it works.** Review 1 §6 found that reservations were unbounded and that the 131073rd made
`GET /statuslist` throw, taking every registration at that registry down at once. The fix bounded
reservations to the list's capacity and answers `507`, which is the right shape for the failure. The
recommendation was "bound `reserve` to the list's capacity, authenticate it, or expire reservations",
and only the first clause was implemented. So the outage became a clean, permanent, free exhaustion.

The arithmetic at the real size: 131072 reservations, 120 requests a minute from one address, about
18 hours. From a handful of addresses, minutes. Each reservation is one hash of 32 random bytes, so
the attacker has no cost at all, and a registry whose capacity is consumed cannot accept the
registrations that would have paid for it.

**What it lets an attacker do.** End a registry's useful life without touching its operator, its
keys or its host. Not a denial of service in the ordinary sense: the service answers every request
correctly, and the only thing that stops working is the one thing it exists for.

**Where to fix it.** At least one of: expire a reservation that no registration follows (an hour is
generous for the quickstart flow), require the operator's token for `reserve`, or give the operator
a route that reclaims bits with a reason in the log. And report the reserved count in `/health`, so
an operator can see it happening.

---

## 9. Low: one signed attestation, carried N times, is counted N times

**What I did.** Took one signed attestation for one task, put it in a passport twenty times, and
verified.

**What happened.** `present: 20`, `valid: 20`, `counted: 20`, `work-record: pass`, and the
explanation reads "20 counted completion attestation(s) from 1 client(s)". Test: `poc: one signed
attestation, carried twenty times, is counted twenty times`.

**Why it works.** `attachAttestation` filters existing entries by `jti`, so the issuing path dedupes.
`verifyPassport` does not: it verifies each entry and `summarizeWorkRecord` counts each valid,
non-discounted verdict. Nothing keys on `jti`.

**What it lets an attacker do.** Inflate the volume number, which is the one a reader takes from
"20 counted completion attestations". The client count stays honest, so the report is not wrong, it
is just answering a different question than the reader asked. The passport file also grows by about
4.6 KB per copy with no cap, and every verifier verifies every copy, so a 20 MB passport buys a few
thousand signature verifications per verifier; that is a modest amplification, not a denial of
service, and it is the same missing check.

**Where to fix it.** Count distinct `jti` values, and report a duplicate as a duplicate.

---

## 10. Low: squatting a DID costs two `POST`s, and the record does not say who registered

**What I did.** Measured the squatting attack review 2 §5 found. Registered a DID I do not hold at a
fresh registry, with keys I generated a moment before and a C1 I signed myself. Then had the holder
arrive with its own keys, its own passport and its own document. Then read the public record.

**What happened.** The squatter: `201`, for one `POST /status/reserve` and one `POST /register`.
The holder: `409`, "only a key in the card it is registered under can replace that record", and its
own passport is refused at that registry with `credentials_match: false`. The public record at
`GET /registry/<did>` does not contain the squatter's DID anywhere: nothing says who registered it.
Test: `poc: squatting a DID costs two POSTs and the victim bears all of it`.

**Why it works.** Review 2 §5 explains the mechanism: first registration wins, and the possession
proof for a *re*-registration has to come from the card the record already holds. This review adds
the price and where it falls.

**Is it worth it?** As a way to acquire something, no: the squatter cannot sign as the victim, so its
record is worthless to it. As griefing, yes, and cheaply. The attacker spends two requests per DID
and no money; the victim spends its identifier, which is the one thing in this system that cannot be
reissued, because it appears in every passport, credential, agreement and attestation the agent ever
signed. The cost is entirely on the victim and, through storage, on the operator. A griefing attack
whose cost is zero and whose effect is permanent is worth doing to anyone you dislike, which means
it is worth doing to everyone at a registry in a directory, in advance.

Note also that a squat also burns a status bit, so §8 and §10 are the same resource spent twice for
one request, and that the DID does not have to be known in advance: every `iss` and `sub` in every
published attestation, every `did` in every log entry, and every identifier in every passport is a
candidate that has not necessarily registered anywhere yet.

**Where to fix it.** The same fix review 2 asked for (an operator route that clears a record, with a
reason, logged), plus one thing the protocol can do: make the registration record carry something
the holder can answer later, so "who registered this" is a question with an answer rather than a
gap. And say in §14.2 that at an open registry the price of an identity is "be early", which is
worth more to an attacker than to an owner.

---

## 11. Informational: a counterfeit client is indistinguishable from a real one

**What I did.** Compared a completion attestation from a client DID generated a moment before the
test with one from a client DID that had signed and registered everything, by verifying both and
diffing the verdicts.

**What happened.** Same `trust`, same check ids, same statuses, same words. The only difference is
which DID signed. Test: `poc: a counterfeit client's attestation is indistinguishable from a real
one`.

**Why it does not matter, and why that is the finding.** §12.3 caps a completion attestation at
`peer-attested`, and `strong` requires `role-attested`, so a work record can never lift a passport
out of weak. A test that puts five purchased attestations and a self-signed C4 in one passport
confirms it: `valid: true`, `counted: 5`, `bestTrust: peer-attested`, `strength: weak`, and no
field anywhere in the verdict records that money moved or did not
(`poc: five purchased attestations for work that never happened verify, and buy nothing`). So the
attestation market has no demand side: nobody gains anything by buying one, and the attack that pays
is §1, which buys the verdict directly.

That is the economic answer to "can trust be bought", and it has two halves worth keeping apart. An
attestation cannot be bought for anything, because it is worth nothing. A registration can be bought
for nothing, because it is worth everything.

---

## What I attacked and could not break

A clean area is a result only with the attacks that were tried, so these are the ones that failed,
and why:

* **Self-attestation.** `iss === sub` is refused by `issueCompletionAttestation`,
  `verifyCompletionAttestation` fails `not-self-issued`, `signWorkAgreement` refuses a party that is
  not in the terms, and `validateWorkTerms` rejects an agreement whose two parties are the same DID.
  Four separate refusals, and no way through them that I found.
* **Changing the terms after signing.** `agreement_id` is derived from `terms_hash`, both are
  recomputed by `verifyWorkAgreement`, and each signature is checked against the canonical bytes the
  party actually signed. Editing the price, the deadline or the criteria fails `terms-hash` or
  `signature:client`.
* **Re-signing an attestation with a key that is not the client's.** The `kid` must parse to the
  issuer's DID and resolve to a key in that DID's own archive. (Note that
  `resolveAttestationKey` does not check the key's *role*, so an attestation signed with the
  client's agreement key verifies, while an agreement signed with a verification key is refused.
  Harmless, and inconsistent with §12.2's "signed with the client's verification key".)
* **Reusing a layer credential for a different layer or payload.** `layer-match` and `layer-hash`
  both fail.
* **Escaping a revocation by rotating keys.** Rotation rewrites C1 only; C1's status entry is
  re-declared by the agent, and review 1 §3's fix refuses a list the subject signed. The residual is
  review 1's, not a new one.
* **Making a registry accept a passport homed elsewhere.** `409`, with the home in the message.
* **Re-registering a DID that is already registered, without the record's key.** `409`, and the
  existing document and card are untouched. (The first-registration variant is §10, which is review
  2's finding, priced.)
* **Getting a work record into a registered passport after the fact.** `credentials_hash` covers
  `attestations`, so `credentials_match` fails. This is what makes §2 depend on registering the
  reselling passport rather than adding the attestation later.
* **Forging an equivocation proof, a trust list, a status list or a DID document.** Every one of
  these is review 1's or review 2's ground; I re-ran their tests and did not find a cheaper variant.
* **Paying for a *layer* rather than a registration.** I looked for a way to buy a single
  `role-attested` layer without registering the issuer, and there is not one online:
  `enrichWithKnownCards` only supplies cards for DIDs the registry holds a record for, so the
  registry's registration is genuinely the gate. §1 is not a bypass of that gate, it is the price of
  the gate.

## What I did not attempt

* No timing or side-channel analysis, no fuzzing, no review of `jose`, and no attempt to break
  Ed25519/X25519 or the base58btc/multicodec encoding.
* Nothing against a deployed host: every registry here was started in-process on loopback, with
  throwaway keys under a temporary directory, and every server was closed at the end of its test.
* No attempt to model a real market: no exchange rates, no cost of compute, no labour cost for
  attestations. The prices below and above are in requests and hashes, which is the only currency
  the protocol itself uses.
* No cross-implementation conformance work, and no attempt at the W3C submission material.
* I did not attack the rate limiter, the TLS configuration, the browser surface or the log beyond
  what the two earlier reviews already did, and I did not try to combine their findings with mine
  into a single chain. §1 plus review 2 §5 is the obvious chain (squat, then register the squatter's
  own issuers) and I left it as an exercise for whoever fixes either.

## Prose claims, checked one at a time

| Claim | Where | Verdict |
|---|---|---|
| "`role-attested` proves that a DID other than the subject signed a layer in the mandated role" | SPEC §11 | True, and §1 shows how little that is worth: the mandated role is a string the signer writes. |
| "A registration is authorised, not merely self-consistent" | SPEC §11 | True for *who may write a record*, and silent on *what a record is worth*, which is §1. |
| "A verifier that wants more has to decide who to trust: its own list of issuer DIDs, or a registry on its own federation chain" | SPEC §11 | True, and the list is the whole defence: `strong` is exactly as strong as the operator's registration policy, which §14.2 says is none. |
| "Nothing stops two colluding DIDs from attesting each other's work in a circle: the evidence is real, its value is not" | SPEC §11, §12.5 | True, and it is too narrow: nothing stops **one** DID, and a DID costs nothing (§11). |
| "Two DIDs are not two parties" and the loop rule discounts them | SPEC §12.4 | Half true: the rule discounts a cycle, and a star is not a cycle (§7). |
| "`verifyPassport` accepts `counterpartAttestations` … with them, the check `independence` reports that the reciprocity question was asked and answered" | SPEC §12.4 | **False.** It reports `pass` for any non-empty set with no cycle, including a decoy that has nothing to do with the record (§7). |
| "It does not make an unattested worker look worse" | SPEC §12.5 | True, and it does not make an attested one look better in the verdict either, which is the missing half (§11). |
| "The client's DID is an input to the commitment and never appears in the credential" | SPEC §13.1 | True, and the worker is also an input, which is what makes one client's tier unbounded (§6). |
| "The authority is trusted absolutely" | SPEC §13.3 | True, and it understates it: the verifier also has no way to know who the authority is (§3). |
| "`seshat.attestation_id`: the completion attestation this credential backs, or null" | SPEC §13.1 | True, and nothing requires one, so a tier can back nothing (§5). |
| "Registration is open, and it requires a passport that declares a status entry naming this registry's list at the bit this registry reserved for the DID" | SPEC §14.1 | True, and the reservation is unauthenticated, permanent and unreclaimable (§8). |
| "It means the registry has seen a passport that verifies and a DID document whose proof checks out, and it has stored them" | SPEC §14.2 | True, and it is the entire basis of `role-attested` online, so the word "known" and the word "attested" are doing the same work (§1). |
| "A record holds the DID, its kind, its claimed issuer role, …" | SPEC §14.1 | True, and `issuer_role` is stored, never validated and never read (§1). |
| "`cards_added` … the cards the registry added" | `src/registry.ts` | Accurate as a description of the field, and it is being used as a trust signal, which is §4. |

## Reproduction

```
git checkout security-review-economic
npm install
npm test                                        # 188 tests, 188 pass, including the 13 PoCs
SESHAT_TEST_PUP=1 SESHAT_TEST_PUP_ACKNOWLEDGED=yes node --test dist/test/security-review-economic.test.js
```

The proofs of concept are in test order, cheapest first: the price of `strong` (§1, §4), the tier
credential (§3, §5, §6), the work loop (§7, §9, §11), the resale (§2), and the registry's scarcity
(§8, §10). Each test starts the registries it needs and closes them, and every key in the file is
generated inside it.
