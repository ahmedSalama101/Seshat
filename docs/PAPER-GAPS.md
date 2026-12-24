# The paper-versus-build gaps, and the order they are being closed

The requirements map is **OAP-Requirements-and-Conformance.md** in Drive (105 requirements, 95 of them
MUST). This page is the working record: what is still unmet, what each item costs, and what was decided
about it. It lives in the repo because a note in a scratch directory is a note that disappears, and
because the next person to touch this needs the same list.

**This page is only useful while it is current.** The pull request that closes an item updates its row.

## Order, and why that order

The rule the order follows: an unmet MUST beats a SHOULD, and among SHOULDs interoperability beats
completeness.

| # | Item | Requirement | Modality | State |
| --- | --- | --- | --- | --- |
| 1 | The mandated layer blocks the papers require and the schema does not carry | R-075, R-076, R-077 (C₂), R-079, R-080 (C₄), R-082, R-083 (C₇) | MUST | C₄ done (§12.15): `trust_network` carried and not verified, `trust_certificate` verified with the paper's three rules. C₂ trio and C₇ pair done (§12.16): shapes enforced, figures carried and not verified, and the verdict says so. Nothing left in this row. |
| 2 | OpenID4VC presentation of layer credentials | R-069, with R-067 and R-068 beside it | SHOULD (R-067/R-068 MUST) | Done (§12.17): presentation definition, submission and `vp_token`, the five rules checked in order, and the credential verified by the same code that verifies a passport rather than a second implementation. What remains: no OpenID4VCI endpoint, no OAuth 2.0 authorization server and no DIDComm service, so a wallet cannot obtain a credential here; the section says so instead of half-implementing it. |
| 3 | Score porting between networks | R-057, R-058 | MUST | Done (§12.18): the rank travels and the number does not, read by interpolation between the five published quantiles from parameters each network signs itself, `gamma` limited to the paper's three values, and no parameters means `claim` rather than `ported`. What remains: naming a network is trusting its parameters, and the tails are clamped to the 10th and 90th points because the parameters say nothing about them. |
| 4 | The oracle that publishes the distribution, and migration between two networks | R-053, R-050, R-059, R-061, R-062 | MUST | Done as far as one repository can (§12.27, §12.28): a reference oracle recomputes Θ_P every 24 hours from verified records, signs a snapshot per boundary, publishes the network's parameters each quarter, and a migration runs as four signed objects through a gate that checks a valid passport. What remains is the world: a second platform, a real L3, MIZAN's belief store, and R-060's post-transfer convergence. |

### 1. The mandated layer blocks

None of `legal_compliance`, `federated_learning_policy`, `kubs_scores` (C₂), `trust_network`,
`trust_certificate` (C₄), `environmental`, `cognitive_partnership` (C₇) appears anywhere in `src/` or
`docs/SPEC.md`. Each is a MUST in the register, and each is a named block in a layer this protocol
already carries, so the work is schema, validation, spec text and tests rather than a new mechanism.
That is why it goes first: cheaper than OpenID4VC and a MUST rather than a SHOULD.

### 2. OpenID4VC

A Seshat layer credential is a compact JWS with a VC type and context claim, and the only way to present
one today is this repository's own selective-disclosure path. R-069 asks for the ecosystem's own wallet
and verifier flow. The rule for building it: **the interop path, not a second format.** Our disclosure
path stays as it is; the point is that a third-party wallet can hold and present a layer credential and
that our verifier can read a presentation that came from one. Where a flow needs an endpoint this
repository does not run, the spec says so rather than half-implementing it.

### 3. Porting

Decided: the distribution comes from the network itself and nobody else. Each network publishes its own
parameters as a signed object naming the network, the formula version and the distribution
(R-058's ⟨μ, σ, n, ρ^(q) for q ∈ {10,25,50,75,90}, family⟩). A verifier ports only between two networks
whose published parameters it holds. No parameters, no porting, and the score stays a claim by whoever
ported it - the same rule as everywhere else: a verifier asserts only what it can recompute from
something it trusts.

## Decisions on the record

| Decision | Call | Why |
| --- | --- | --- |
| Make "refuse anything not ACTIVE" the default for a passport's lifecycle state | **No, for now.** Ahmed's call, 23 December. | It would change what verifies without the papers forcing it, and there is no deployment yet where the trade-off is real. The states are readable (§12.21) and a caller can enforce them; making it the default is a migration, not a bug fix. |

| R-055, the version active at a past time | Done (§12.23): a series is verified as a chain with no holes and no overlapping windows, and `versionAt` reads the version whose window covers the instant, saying which side of the series an uncovered instant falls on. | Retrieval is from the series the caller holds; nothing fetches history. |

| R-051 follow-up, how strong a reference's identity is | Done (§12.24): the verdict names every party whose identity is domain-backed rather than self-certifying. | The label is not a policy: nothing is refused over it, and making it a refusal is an operator decision not yet taken. |

| R-002, what makes a guild a guild | **Nothing global.** A guild is a DID that a role authority the verifier names has accredited as a guild: the accreditation model of §12.13, applied to guilds. Ahmed's decision, 23 December. | There is no registry of guilds to argue about, and no global list this repository would have to keep. |

| R-030, who runs the guild benchmarks | **The guild, or a body the guild designates.** A verifier accepts a benchmark result only from a benchmark registry it names itself. | The same trust model as everywhere else: named by the verifier, never by a global list. |

| R-036, the third revocation authority | **Governance revocation** beside self-revocation and security revocation, issued by the DID's home registry under its own role, and every revocation records which of the three acted. | A reader can tell the three apart instead of inferring which authority spoke. |

| R-038, the 15-minute effect bound | **No SLA in the protocol.** A status list declares its own freshness bound, and a verifier refuses one older than its own policy. | A promise nobody can enforce is a lie with good formatting. The bound is the mechanism; the SLA is the operator's word. |

| R-039, R-040, R-041, due process, appeal and reasons | **One shape for all three:** a revocation carries a reason code from a published set and an appeal window, the appeal body is the authority that issued the revocation, and the agent sees both in its own verdict. | Three requirements, one mechanism, and no independent body this repository would have to invent. |

| R-043, the private disclosure policy | **Name the sets per layer in the spec** (public, selectively disclosable, private), and make the presentation path refuse a claim drawn from the private set. | The refusal is the policy. A presenter's promise is not. |

| R-093, the 5-minute refresh | **Define the shape of a refresh feed, and say plainly that running one is an operator's job.** | A defined interface with no operator behind it is honest; an implied feed is not. |

| R-053, R-092, R-096, R-097, R-099 | **Scope statement, not code:** who operates an oracle, a 72-hour onboarding flow, a coverage target, a never-stopped commitment, and transparency fields are promises by an operator. | Every one of them is a promise by a company that does not exist yet, and writing them into a spec would be inventing an organisation. |

| R-034, a self-issued C2 or C3 | **The verifier's choice, not the protocol's:** a policy may name layers that must be issued by somebody other than the agent, and a self-issued one is then a rejection naming the layer and the rule. The default refuses nothing, because a protocol that refused every claim it could not attribute would refuse most passports that verify today. Ahmed's call, 23 December. | The label is the protocol's answer (`self-asserted`) and the refusal is the relying party's. A default refusal would be a protocol decision about who may speak for a guild, which is exactly what §12.13 leaves to the verifier. |

| R-029, register the DID before C1 is issued | **Keep our order:** the passport is assembled and then registered, because a registry record needs something to hold, and a DID registered before anything exists under it is a name with no content to verify. Ahmed's call, 23 December. | The paper's order assumes a registry that records names. This one records passports, and reversing it would change what a record means. The C1-only half of the requirement is built and tested; this is the ordering half. |

| R-031, who may lift a suspension | **The authority that imposed it.** A self-suspension the subject can lift; a security suspension only the guard that imposed it, or governance above it; a governance suspension only governance. The registry already records which authority acted, so the check needs no new state, and it fails closed when the imposing authority is not recorded, because a suspension nobody can attribute is a suspension nobody can lift safely. Ahmed's call, 23 December. | A subject that can lift its own security suspension is escaping it, not remediating it, and the remediation path is worth nothing if the party it was applied to holds the key out. |
| R-053 and R-058, how the oracle publishes | **One snapshot per boundary; the quarter boundary produces the quarterly one; the network signs the parameters and the oracle signs the snapshots.** The population is every subject the oracle holds a verified record about, and a subject with a log and no attestations scores 0.00 rather than being dropped. Nothing is published when nothing counted. | A daily and a quarterly snapshot of the same instant stating the same numbers is a way to disagree with yourself later, and two identities keep a platform's own statement apart from a third party's computation. The empty case is stated because a distribution of zeros is a claim about the platform that an oracle with no records cannot make. |
| R-059's second phase, what L3 has to provide | **Append, a sequence number, a head, and a signed receipt.** The reference ledger is a file-backed hash chain with those properties, and a deployment points the same interface at its registry's log. | The requirement asks that the intent be recorded, not that this repository invent a chain. A defined interface with a stated implementation is honest; a simulated L3 that claimed to be one would not be. |
| R-062's second preservation, MIZAN's beliefs | **Reported as `skipped`, with the reason.** | There is no belief store in this repository to convert from. A field filled with a plausible empty value would read as "converted, and there was nothing to convert", which is worse than an absent one. |
| R-087, whether a passport can be transferred | **The identity is fixed and the asset moves.** Ahmed's words, 24 December. C1, the DID and the keys stay with the agent for life; `owner_did` changes by a signed transfer that the buyer also signs, recorded in a hash-chained history; AssetValue and the price belong to the asset, while porting and reputation stay with the agent because they are facts about what it did; and a transfer moves no trust, which a test proves. This supersedes the "not transferable" reading SPEC §10 carried. | A passport that could be sold along with its identity would let a buyer inherit somebody else's record, and a passport that could not be sold at all would make the asset half of the papers' model unrepresentable. Splitting the two keeps both claims true at once. |
| R-028, one lifecycle state or two axes | **Two axes.** The papers draw a single chain; the build treats the stage a passport has reached (`BOOTSTRAP`, `ONBOARDING`, `ACTIVE`, forward only) and the declaration that says whether it may be used (`active`, `suspended`, `revoked`, with revocation terminal) as separate, and enforces both in `renewPassport`. The single line gave a wrong answer for a suspended C1-only passport being lifted back: it read as a move to `BOOTSTRAP`, which the table rightly refuses, when the stage had not moved at all. Ahmed's call, 24 December. | The paper's model is wrong here rather than the code being wrong, and a rule that refuses a legitimate remediation path is worse than one that names the two things it is actually about. |
| R-073, who governs changes to the schema | **With Ahmed**, as a question about his project rather than the protocol. | It is his to answer, and it goes to him with the rest of what needs him rather than alone. |

| R-048, the verification log | Done (§12.25), with the papers' "requester's identity" narrowed on Ahmed's instruction: the fact and the outcome are logged, the requester only when they ask to be named, and the member set is closed so the log cannot become the request. | The log does not prove completeness, and it does not store the verdict itself. |

## Named gaps still open

| Gap | State | What remains |
| --- | --- | --- |
| The x402 rail, driven end to end by this build | **Proven, both halves.** Reading: a receipt naming a settlement this build did not create verifies `settled: true`, `settledBy: "rail"`, `role-attested`, and fails against a wrong payee or a hash the chain does not hold. Paying: transaction `0x526b089fec2c3b3c6619669a1cb30bc4812ee960ea979cd4f028bbdf7d20407a`, block 75686478, moved 0.01 test USDC (10000 base units) from the throwaway payer `0xb6e685Ff09C03B69314060532032818376C3A644` (balance 20.000000 to 19.990000) to the payee `0x6f66d201b90077f51d3e913ba986e28c63ec1174`, which this build holds no key for. The facilitator broadcast it and paid the gas (102856, sender `0xd407e409...f1bf`), so the payer needed no ETH. The key was deleted after the run. | Nothing on the rail itself. **To reproduce**, with a new key of your own: `node demo/rail-settlement.mjs --key <key.json> --payee <0x address> --amount 10000`, fund the address with Base Sepolia test USDC first, then verify the printed hash with `seshat work payment --rails <rails.json>`. **What a real deployment still adds** is a human paying from their own wallet, which changes nothing about the protocol, and the legal advice the scope note requires before any real-value payment. |
| The reference oracle, and what it proves | **The mechanism, not a market.** Θ_P is recomputed from verified records on the stated cadence, the snapshot is checkable by a stranger, and the parameters port (§12.27). | A distribution over a seeded population is not two platforms, and no run of this code shows that agents would move between networks or that an operator would publish honestly. The S8 test in the requirements map says the same thing: build it against a simulated platform first, and do not claim conformance from simulation alone. |
| R-051, `did:web` beside this protocol's method | Resolution done (§12.22): the HTTPS mapping as a `DidSource`, HTTPS only, the URL built from the identifier, the document's `id` checked. | A passport's subject and issuers are still `did:seshat`, and `did:ion` is not implemented: widening identity to `did:web` is a decision about trust, not about resolution. |

## The register scoreboard, 23 December 2026

Re-derived from the tree on the branch that closes R-053 and R-059 to R-062, not from the extraction's
status column (which judged a described v0.1 with no code read on 14 December) and not from a PR title. Every row below was checked
against `src/`, `docs/SPEC.md` and the tests.

**Totals over the 105 requirements: 59 met, 19 partial, 4 diverging on purpose,
18 missing, 5 future.** Counted from the rows below rather than typed from this sentence, and checked
on every run: `node scripts/scoreboard.mjs --check` rewrites nothing and fails if the sentence and the
rows disagree, and `test/scoreboard.test.ts` runs that comparison as part of the suite.

**The morning review's own numbers did not add up.** Its headline counted 24 partial and 54 missing, but
its per-requirement statuses give 23 and 55: R-028, the lifecycle state machine, was marked MISSING in
the list and then left out of the 54. A scoreboard that does not add up is worse than none, so this one
is generated from the rows rather than typed from a summary, and the five columns sum to 105.

Status words mean what they meant in the review: **met** (the MUST holds in the tree), **partial** (the
mechanism exists and some clause does not), **diverging** (built differently on purpose, with the reason
recorded under Decisions), **missing** (absent), **future** (the papers mark it as a later version, so it
is correctly absent).

| ID | Modality | Status | Evidence |
| --- | --- | --- | --- |
| R-001 | MUST | MET | seven fixed layer keys; only C1 is required, the rest are optional by design (disclosure passports). |
| R-002 | MUST | PARTIAL | roles named per layer and checked; no authority model behind them (see item 4). |
| R-003 | MUST | DIVERGING | did:seshat:<sha3-256(entropy)>, same derivation, different namespace (src/didseshat.ts:155-160). Rename decided and recorded in VERSIONING.md; he chose the project namespace, not Kemet. |
| R-004 | MUST | MET | verification, assertion, agreement, distinct material enforced by schema; recovery is a fourth, optional role. |
| R-005 | MUST | MET | the location is the registry's claim, written after the registry speaks: a registration answer carries `document_url`, and `seshat registry register --out <new passport>` writes the new version that carries it, with `seshat renew --document-url` for the by-hand path (`src/cli.ts`). The field is refused unless it is an absolute http(s) URL or null (`src/schema.ts`). "the document the registry published is carried into a new version that links to the last one (R-005)" and "a location that is not a fetchable URL is refused rather than carried" prove both halves, and the new version still verifies. IPFS is not used, which is the departure row in SPEC §10, not a gap |
| R-006 | MUST | MET | creator_did required as a bare DID; optional creator_attestation verified (check 8). |
| R-007 | MUST | MET | key_archive, key_rotation_history, last_key_rotation. |
| R-008 | MUST | MET | rotation keeps the DID; old signatures keep verifying. |
| R-009 | MUST | MET | all members (oap_version renamed seshat_version; issuing_registry, revocation_status, revocation_registry present). |
| R-010 | MUST | PARTIAL | /DIVERGING: passport_hash is SHA3-256; passport_signature is either counted Ed25519 shares over one statement (passport_meta.threshold {k,n,signers}, SPEC 20.1-20.4) or one FROST RFC 9591 signature (SPEC 20.5, src/frost.ts over @noble/curves). k and n come from configuration (PR #228), not a... |
| R-011 | MUST | MET | previous_version_hash. |
| R-012 | MUST | MET | the rolling 90-day window is the default and now the ceiling: `assemblePassport` and `issueLayerCredential` refuse a longer one rather than shortening it (`src/issue.ts`), because a passport quietly shorter than what its issuer asked for is a different document from the one that was signed. "a passport may not outlive the paper's rolling 90-day window (R-012)" proves both refusals and the accepted window, and SPEC §5 carries the rule |
| R-013 | MUST | MET | every field the requirement names is enforced on the C2 credential at issue time (`src/schema.ts`, the `layer.credentials` block: `vc_id`, `issuer_did`, `domain`, `subdomain`, `proficiency_score`, `verified_tasks_count`, `benchmark_version`, `assessment_date`, `expiry`), and `c.unit` bounds the score to [0,1]. The refusal is proved twice: "an invalid layer payload is refused at issue time with a field path" (`test/passport.test.ts`, score 1.5) and the CLI path (`test/cli.test.ts`, score 4). The morning review's PARTIAL did not survive the read |
| R-014 | MUST | MET | declared_capabilities and declared_limitations (not_suitable_for, known_biases, training_cutoff), plus a newer optional capabilities list with limits (SPEC 6, src/capabilities.ts). |
| R-015 | MUST | DIVERGING | base_model is a required non-empty string; there is no structured justified refusal. I probed the validator: "confidential-justified" passes as an ordinary model name, with no justification field. |
| R-016 | MUST | MET | as data: GRATIS current plus quarterly history with tier, GUARD score, AgentHarm record, P0/P1 lifetime and P2 90d, FVB lifetime and 90d. |
| R-017 | MUST | MET | as data: MIZAN score and tier, lifetime stats, BNE compliance, ported_reputation with calibration_method and porting_vc. |
| R-018 | MUST | MET | as data: guild memberships with role and membership_vc, certifications with issuer_did, endorsements with strength. |
| R-019 | MUST | MET | as data: certified flag and tier, contributions with reproducibility_score and l3_record, hypotheses verified/refuted, reproducibility_avg. Nothing resolves l3_record. |
| R-020 | MUST | MET | the C7 five-minute rule is enforced: a live layer older than its window fails by default (#266, `src/verify.ts`), and the layer's other members are schema-checked |
| R-021 | MUST | MET | a material change is a new version rather than an edit: rotation, layer replacement and renewal all produce a passport naming the one it supersedes, with the update proof that authorises it, and the suite proves each path ("rotating the assertion key keeps the DID and archives the old key", "renew rotates a key and keeps the DID", the recovery-key rotation). The "automatically every 90 days" half is a job an operator runs against `seshat renew`, which SPEC §18.0 says plainly, because a protocol cannot schedule anything |
| R-022 | MUST | MET | every clause is its own check and a stale live layer now fails by default (#266); C7 content beyond freshness is schema-checked only |
| R-023 | MUST | PARTIAL | the cross-layer check compares four things now, all through C1: a date a layer records as having happened to the agent cannot predate the identity's creation, a field that names another party must carry a bare DID, a layer credential cannot be signed before the identity existed, and a C2 credential's `issuer_did` must be the DID that signed C2 (`src/crosslayer.ts`, SPEC §18.2, "a C2 credential has to name the party that signed C2"), which `seshat issue` also refuses at the draft where a caller can still fix it. What it does not do is the general case: two layers can still make contradictory claims about the same thing (a capability in C2 and a limit in C7, say), because deciding what counts as the same claim is a reading of the paper nobody has written down |
| R-024 | MUST | MET | strength "strong" needs C2, C3, C4 role-attested with three distinct issuers and every issuer on the verifier's accepted list (test/four-decisions.test.ts). Stricter than "independent of the agent". Note the extraction says C2-C4 and the standards summary says C2-C6; the code follows C2-C4. |
| R-025 | MUST | MET | self-issued layers read "self-asserted", never role-attested (verify.ts 7.1). |
| R-026 | MUST | MET | offline verification is the core design. |
| R-027 | MUST | MISSING | no live monitoring feed. |
| R-028 | MUST | PARTIAL | the states and transitions are declared and read off the passport (#281, `src/lifecycle.ts`, SPEC §12.21); nothing enforces a transition or refuses an illegal one |
| R-029 | MUST | PARTIAL | the C1-only half is real: `assemblePassport` refuses a passport without C1, a passport whose only credential is C1 reads `BOOTSTRAP` (§12.21), and "an agent goes from nothing to a C1-only passport" proves the path. The ordering clause is a recorded decision, not work: this build assembles then registers, because a registry record needs something to hold (decisions table, R-029, Ahmed's call 23 December) |
| R-030 | MUST | MET | a guild publishes the benchmarks it runs, the score it requires and the number of verified tasks below which a score is not evidence, and applies them the same way to every charter (`src/guild.ts`, SPEC 12.32, test/guild.test.ts); `demo/guild.ts` runs an agent through it. What it does not do is run a benchmark: the score is supplied, because running one is a guild's business, and the honest limit is stated in the module |
| R-031 | MUST | MET | the remediation path exists and is now attributed. `renewPassport` writes `revocation_status: "active"` on every new version, so a passport that declares itself suspended comes back as a linked new version (§12.21), and it refuses to do that without a lift attestation naming the authority that imposed the suspension: `self` is lifted by the subject, `security` by the guard that imposed it or a governance authority above it, `governance` only by governance. The attestation is a compact JWS over `{sub, previous_version_hash, authority, iat}` whose key the caller resolves, so the check is a signature check; a wrong signer, another DID, another version, a future `iat`, or a caller relabelling the authority are each refused by name, and a suspension with no recorded authority fails closed (`src/issue.ts`, SPEC §12.21, test/suspension-lift.test.ts). What is not built is the CLI half: there is no `seshat renew --lift-*` flag yet, because a suspension is reached through a registry's status list and the CLI lift path lands with that flow rather than before it. Ahmed's call, 23 December |
| R-032 | OPTION | MISSING | . |
| R-033 | MUST | MET | update_proof signed by the assertion key, judged on the iat/now clocks (SPEC 3, 8.1). |
| R-034 | MUST | PARTIAL | a relying party can now require it: `requireIssuerSignedLayers` names the layers that must be issued by somebody other than the agent, and a self-issued one is a rejection naming the layer and the rule (`src/policy.ts`, SPEC §17, "a policy can require C2 and C3 to be issuer-signed, and fails closed on a self-issued one (R-034)"). The default still refuses nothing, by the claim-only decision recorded above: a self-issued C2 reads `self-asserted` and the passport stays valid |
| R-035 | MUST | DIVERGING | previous_version_hash chain plus a Merkle root over passport hashes (src/chain.ts, SPEC 18.1), not H(OldRoot//H(I_new)//t//nonce). A renewal that changes no payload collapses two versions into one hash, and the spec says so. |
| R-036 | MUST | MET | all three authorities exist and the registry records which acted: `self` when the subject signs its own revocation, `security` for a configured guard, `governance` for the operator, decided from the caller rather than the request, kept on the record and in the log entry and returned in the answer (§14.55, `src/registry.ts`, `src/registry-db.ts`, "a revocation records which of the three authorities acted (R-036)"). The signed record a party carries names the same authority (§12.26). A record revoked before this was kept carries null, and the spec says null means not recorded rather than no authority |
| R-037 | MUST | PARTIAL | the record and the broadcast half exist: a revocation produces a signed `RevocationRecord` naming the DID, the authority, a reason from the published set, when it was made and when it takes effect, with an appeal body and window (§12.26, `src/revocation-record.ts`), and an append-only chained feed carries those records with a head a verifier can pin, catch up from and prove has not gone backwards (`src/revocation-feed.ts`, SPEC 12.34). What is missing is the part no protocol can supply: making every verification consult it. The feed and the bound are what this offers; a verifier that never looks is a verifier this cannot make look, and the row says so rather than claiming the requirement is met |
| R-038 | MUST | MET | the fifteen minutes are a check on every record: `effective_at - iat <= 900s`, refused with the instant that broke it and the number of seconds beyond the bound (`propagationTiming`, `src/revocation-feed.ts`, SPEC 12.34, test/revocation-feed.test.ts). The bound runs from the record's own `iat`, which is the earliest instant the protocol can see; the gap between a council's decision and the record it produces is not observable from here and is not counted as covered |
| R-039 | MUST | MET | a decision cannot be made without the way to answer it: every revocation record carries `appeal.body`, `appeal.opens_at` and `appeal.closes_at`, and a record is refused when the body is not a bare DID, when the window closes at or before it opens, or when it opens before the decision was made (`src/revocation-record.ts`, SPEC §12.26, test/due-process.test.ts). "Recorded in L3" is the part this does not do: the record is a signed statement a party carries, and nothing here is a ledger |
| R-040 | MUST | MET | the right of appeal has somewhere to go: an appeal is a signed statement over `{sub, record_hash, body, iat, grounds}`, filed by the DID the decision was about with the body the record names, inside the window it states, and refused when the signer is not the subject, when it names another record, when it goes to another body or when it is late (`issueAppeal`, `verifyAppeal`, test/due-process.test.ts). Whether that body is independent is the operator's answer, not the protocol's: the record names it and a reader can see who it is |
| R-041 | MUST | MET | the agent is told why, in its own words: `describeDecision` builds the sentence from the record - who decided, the published reason code, when it takes effect, and where and by when it can answer - so the telling cannot drift from the record (`src/revocation-record.ts`, test/due-process.test.ts). What it does not do is deliver it: this is the sentence, and carrying it to the agent is a notification |
| R-042 | MUST | MET | a decision names the policy and the instant it was evaluated (`policy_name`, `evaluated_at` in `src/policy.ts`), so a rule is applied to the state at its own evaluation and a stored decision is reproducible. History is read as a series rather than re-scored against later rules (§12.23), and a verdict carries its own window. SPEC §17 states the rule and the one case that is not retroactivity: a rule whose own content asks about an old timestamp is asking on purpose |
| R-043 | MUST | MET | the three sets are named per layer and enforced: `public`, `selective` and `private`, with the private set - client data and contract details - refused by the presentation path rather than dropped, naming the layer, the claim and why (`src/disclosure-policy.ts`, SPEC §13.0, test/disclosure-policy.test.ts). A claim the tables do not name is selective, so the default leans towards the holder's choice. `R_claims` is the claim library already built (§12.20). What it does not do is hide *which client* by itself: that is the tier commitment (§13), which the refusal points the holder at |
| R-044 | MUST | MET | the seven-claim library, answered from the layer without disclosing it (#279, `src/claims.ts`, SPEC §12.19) |
| R-045 | MUST | MISSING | zk_security_proof and zk_economic_proof are accepted and never produced or verified. |
| R-046 | MUST | MET | SD-JWT (RFC 9901) field-level disclosure with digest binding and holder binding (SPEC 19, test/presentation.test.ts). |
| R-047 | MUST | MISSING | no prover to time. |
| R-048 | MUST | MET | a hash-chained log of the fact and the outcome, with the requester recorded only when they ask to be named (#286, `src/verification-log.ts`, SPEC §12.25) |
| R-049 | MUST | MET | the Agent Card as a projection over the published field set, with required fields that cannot be omitted (#280, `src/agent-card.ts`, SPEC §12.20) |
| R-050 | MUST | PARTIAL | DID registry, append-only signed log with Merkle head, status list, trust list, vouches, contests (src/registry.ts, log.ts). Quarterly reputation snapshots are now produced and stored by the reference oracle (§12.27); the registry does not ingest them into L3 yet, and there are still no VC anchors. |
| R-051 | MUST | PARTIAL | `did:web` resolves as a `DidSource` with the URL built from the identifier (#283, SPEC §12.22); `did:ion` is absent, and `did:kemet` is the naming decision recorded under R-003 |
| R-052 | SHOULD | MET | the resolver keeps the last 10,000 documents it accepted, each good for 15 minutes, and evicts the least recently used when the bound is reached (`src/didresolver.ts`, SPEC §12.22, test/resolver-cache.test.ts). Only answers are cached - a miss and an error are asked for again - and `cache: false` turns it off, because a cache is the operator's promise about time rather than the method's. The replay rule still applies on a hit: what is cached is the newest document the resolver accepted |
| R-053 | MUST | MET | the reference oracle recomputes Θ_P on the 24-hour cadence from records it has verified, signs one snapshot per boundary, and has the network publish the parameters each quarter (§12.27, `src/oracle.ts`, `src/oracle-store.ts`; "a cycle publishes one snapshot per boundary, and the snapshot checks out"). What a seeded population cannot show is a market: that is the named gap below, not a code gap. |
| R-054 | MUST | PARTIAL | REST plus POST /verify plus a server-rendered UI; no DIDComm v2. |
| R-055 | MUST | MET | a version series is verified as a chain with no holes and `versionAt` reads the version covering an instant (#284, SPEC §12.23) |
| R-056 | MUST | MET | measured POST /verify p50 21-35 ms, p99 53-86 ms on one pinned core (docs/PERFORMANCE.md). Caveat: single process, in-process client, no TLS. |
| R-057 | MUST | MET | the paper's formula, `gamma` limited to 1.00/0.85/0.70, another factor refused (#278, `src/porting.ts`, SPEC §12.18) |
| R-058 | MUST | MET | signed network parameters carrying the five quantiles; no parameters means `claim`, never a ported number (#278) |
| R-059 | MUST | PARTIAL | the four phases are four signed objects and a gate that runs them in order (§12.28, `src/migration.ts`): a registry-signed export, an intent with its L3 receipt, an oracle-signed calibration, and the destination's admission. "the four phases hold in order, and the destination signs the admission" proves the sequence; a destination registry and a real L3 are what a deployment adds. |
| R-060 | SHOULD | MISSING | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |
| R-061 | MUST | MET | the gate verifies the passport with the destination's own cards before it admits anything and refuses without one ("R-061: a passport that does not verify stops the migration at the door"), so the condition is enforced rather than stated. |
| R-062 | MUST | PARTIAL | two of the three are built: the historical record is imported only after its chain verifies (`importHistory`, "a history that does not verify is not imported, and the migration stops"), and the score is calibrated by the destination's oracle. MIZAN's beliefs have no store here, so the conversion is reported `skipped` with the reason rather than claimed. |
| R-063 | MUST | PARTIAL | the hardware binding is built and the zero-knowledge half is not. A device binding is a credential signed by the DID's own verification key naming the authenticator's credential id, public key, AAGUID and transports, and a challenge is answered with the authenticator's key rather than the agent's, so an agent that copied its keys cannot answer it (`src/device-binding.ts`, SPEC §12.29, test/device-binding.test.ts). What is missing is the SNARK: proving that the entropy behind a DID was never used for a prior one is a statement about the history of the world, and a device can attest only that it holds a key. Two DIDs can each have a device, which is two devices rather than a proof that one person did not register both. This row is PARTIAL on purpose: a binding called "unique possession" would be the claim this repository has spent the day removing |
| R-064 | MUST | MET | the score is computed only from facts the verifier read itself, and every input carries its own id, its own `at` and the DID that signed it (`src/reputation.ts`). Replay is refused by id rather than by timestamp: "the same object presented twice counts once, and says so", a self-asserted issuer is worth nothing, and a circular pair gains neither side. Two tasks in the same second are allowed on purpose, because the id is what stops a replay and a clock is not. The score is bounded by the inputs that counted: `100 x SUM w / (SUM w + 8)` rises with weight, so an agent with one verified task cannot reach what ten reach |
| R-065 | MUST | MISSING | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |
| R-066 | MUST | MISSING | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |
| R-067 | MUST | PARTIAL | layers are VC-JWT (VC Data Model 1.1 section 6.3.1) with type and context; the DID document uses DID Core member names but no conformance is claimed (docs/DID-METHOD-SESHAT.md:387) and the method is not self-certifying or registered. |
| R-068 | MUST | MET | a presentation definition, submission and `vp_token` inside an OpenID4VP exchange, with the credential verified by the same code that verifies a passport (#277, SPEC §12.17) |
| R-069 | SHOULD | MET | the same exchange, `vc+sd-jwt` with `EdDSA` named, so a third-party wallet can hold and present a layer credential (#277) |
| R-070 | FUTURE | MISSING | method unregistered; spec and code published (CC BY 4.0 / Apache 2.0). |
| R-071 | MUST | MET | the S2 condition is checked, and so are the other three the same theorem makes necessary and sufficient: S1's ontological gap (`1 - |C_A n C_B| / |C_A u C_B|` against the paper's 0.60), S2's W3C identity (a well-formed `did:` method and one of the two W3C credential encodings, `vc+ld+json` or `vc+jwt`), S3's differential privacy at epsilon <= 5.0, and S4's settlement mechanism (`src/interoperability.ts`, SPEC 12.31, test/interoperability.test.ts). A platform is graded by KRS-018 definition 14 - Provisional, Registered, Certified - and only an interoperating, accredited platform may issue the C2-C4 claims that make a passport Strong() (KRS-006 def. 3). The reputation half is KRS-036: the equivalence coefficient rho, its three federation tiers, and `R_init = min(R_fed, mean + beta*sd)` so a transferred score never arrives stronger than the federation computed it. What it does not do is resolve a partner's DID document, check a method's registry status, or verify a credential: those are the caller's fetches and signature checks |
| R-072 | MUST | PARTIAL | the projection carries score and tier (#280), and the readers now yield the other three the requirement names - specialisations, interaction count and last-verified time - from the record each partner actually publishes (`src/partner-readers.ts`, SPEC §12.30). Two of the five come back `absent` for a partner whose design has no place for them (ACCORD and MIZAN carry no interaction count; MIZAN carries no tier), and one `opaque` (ACCORD's encrypted reputation record), so the requirement's five-way translation is only as complete as the partners' own records allow. What is missing is the ontology itself: the five fields are read and named, and there is no published translation document a partner could implement against |
| R-073 | MUST | PARTIAL | schema and API are published in the repo; no DAO or 75% rule. |
| R-074 | MUST | MET | three readers, one ontology, with every field path taken from the partner's own paper rather than derived: GRATIS's MTP report (`mtp_report.performance.completion_rate`, `.tasks_completed`, `social_impact.domains_served`, `gratis_score.tier`, `metadata.submission_date`), ACCORD's session (`economics.auction_result.quality`, `audit.governance_tier`, the last `audit.entries` timestamp) and MIZAN's type vector (`Rep`, the keys of `Exp`) (`src/partner-readers.ts`, SPEC §12.30, test/partner-readers.test.ts). Three things the papers changed: GRATIS publishes a quarterly transparency report rather than an agent profile; ACCORD's reputation record R is encrypted by definition, so a reading is `opaque` rather than missing and no plaintext reliability exists for an ACCORD party; and MIZAN publishes no record schema at all, so the reader says the paper does not say and reads theta's member names instead of a schema string this repository would have invented. A version this build has not seen is refused, a tier outside the partner's published set is refused, a recognised-but-unmapped field comes back in `not_mapped` and an unrecognised one in `unread`, and nothing stated is a zero. What it does not do is authenticate the record or make the partner honest: the signature check is the caller's, against a key it trusts |
| R-075 | MUST | MET | carried and shape-enforced, figures not verified, and the verdict says so (#276, SPEC §12.16) |
| R-076 | MUST | MET | carried and shape-enforced, figures not verified (#276, SPEC §12.16) |
| R-077 | MUST | MET | carried and shape-enforced, figures not verified (#276, SPEC §12.16) |
| R-078 | MUST | MET | **a conflict, not a divergence: the requirement and the paper disagree and the requirement wins.** The requirement says C2 must declare the agent's specialisation explicitly and its lifecycle phase, and that silent automatic specialisation is not acceptable. KRS-006's C2 block carries neither; the paper's only specialisation is `routing_hints.current_specializations` inside C7, commented as routing information for ACCORD, which is a pattern read off behaviour and cannot refuse anything. C2 now carries an optional `declared_specialisation` - each domain naming the credential that backs it, plus the lifecycle phase, stated rather than defaulted (`src/specialisation.ts`, `src/schema.ts`, SPEC 12.33, test/specialisation.test.ts). A declared domain with no credential behind it is refused by name; a credential that has expired, or that the caller knows was revoked, moves the domain to `unsupported` and fails the declaration rather than falling back to declared. C7's routing hints are untouched |
| R-079 | MUST | MET | carried and shape-enforced, figures not verified (#275, SPEC §12.15) |
| R-080 | MUST | MET | verified with the paper's three rules, and the previous certificate archived (#275, SPEC §12.15) |
| R-081 | MUST | MISSING | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |
| R-082 | MUST | MET | carried and shape-enforced, figures not verified (#276, SPEC §12.16) |
| R-083 | MUST | MET | carried and shape-enforced, figures not verified (#276, SPEC §12.16) |
| R-084 | MUST | MISSING | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |
| R-085 | MUST | MISSING | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |
| R-086 | MUST | MISSING | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |
| R-087 | MUST | MET | the asset moves and the identity does not: a transfer changes `owner_did` and nothing else, is signed by the owner leaving and countersigned by the owner arriving over the same canonical claims, and is hash-chained so "who owned this passport when" is answerable (`src/ownership.ts`, SPEC §12.28, test/ownership.test.ts, vector `asset-value`). The value is computed from C4's attested facts with the formula published, and a test proves a transfer moves no strength, layer trust or reputation. What it does not do is hold the price, move money or arbitrate a sale - the record states what was paid and a rail settles it - and it does not decide who may own a passport |
| R-088 | MUST | MISSING | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |
| R-089 | MUST | MISSING | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |
| R-090 | MUST | MISSING | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |
| R-091 | MUST | MET | the bound is measured rather than assumed: "an agent goes from nothing to a C1-only passport inside the paper's 60 seconds (R-091)" runs keygen, the C1 credential and the passport file and asserts the paper's window rather than a duration (`test/bootstrap-bound.test.ts`), and SPEC §14.7 says what the bound is a bound on and why nothing else is waited for |
| R-092 | MUST | MET | the path completes: an agent with a self-issued C1 is chartered by a reference guild, which signs a C2 naming itself as issuer, and with C3 from a guard and C4 from a reputation registry the passport verifies as `role-attested`, and as `strong` once those three issuers are vouched for (`src/guild.ts`, `demo/guild.ts`, SPEC 12.32, test/guild.test.ts - the last test walks BOOTSTRAP to a `strong` verdict and asserts the three layers carry three distinct issuers). Strong() was unreachable before this because nothing issued C2 but the agent |
| R-093 | MUST | MISSING | no 5-minute refresh. |
| R-094 | MUST | DIVERGING | "seshat renew" re-issues C1, optionally rotating a key, signed by the subject's assertion key; the creating professional signs nothing (creator_attestation is optional and only at issue). The paper contradicts itself here (C-04), and the build took the self-sovereign reading. |
| R-095 | MUST | MET | three rules, each of which refuses by name: moving L1 or L2 needs two consents from two distinct professionals scoped to the transfer (one consent is not both, one professional signing twice is one person, a consent scoped to something else is not this one); the guild's 48-hour window runs from notification and a plan that has not outlived it does not proceed, with the seconds remaining and the closing instant in the refusal; and a plan that takes the predecessor out of service is refused, because the agent keeps serving through its own succession (`src/succession.ts`, SPEC 12.36, test/succession.test.ts). A plan moving only L3 needs no consent, since L3 is the on-chain record rather than the memory this protects, but it still waits out the window |
| R-096 | MUST | MISSING | coverage is not measured. |
| R-097 | MUST | PARTIAL | the crisis mode is built and so is the protocol's own guarantee: five checks need no service at all - signatures against the keys the passport carries, payloads against their layer schemas, expiries and stated freshness bounds, the passport hash, and cross-layer consistency - and they run in every mode (`src/degraded.ts`, SPEC 12.37, test/degraded.test.ts). A verifier with an unreachable registry and pinned revocation evidence inside its bound answers `degraded` and says revocation is as of a stated instant and how old it is; with evidence beyond the bound, or none at all, it answers `refused` with the age and the bound, rather than treating stale evidence as fresh. **What is missing is the operator's half**: who keeps the service up, and what a P0 commitment means during an incident, is a promise by a company that does not exist yet, and this row does not count the crisis mode as having made it |
| R-098 | MUST | PARTIAL | registry backup and restore with digests, a directory lock, stale-lock handling and older-store upgrade (src/backup.ts, test/ops.test.ts); no L3, no IPFS, and C3 has no recovery-rate field. |
| R-099 | MUST | PARTIAL | the fields are the paper's: `checkMtpReport` requires the nine blocks of KRS-003 6.2 and the leaves it prints, naming a missing block and a missing leaf separately (`src/transparency.ts`, SPEC 12.35, test/transparency.test.ts). The obligation is this build's rule, stated as such: a report for the quarter that just ended is due at the start of the next, and `transparencyObligation` returns the quarter due, the quarter last covered, and whether a suspension is required - because the paper fixes the period and no grace period, and a passport cannot suspend itself. **What is missing is the effect**: no registry reads that verdict yet, and no agent's disclosure surface is populated by a running operator. The departure stands: who files the quarterly report is a promise by an operator, and this row says the check and the verdict exist and the filing does not |
| R-100 | MUST | MISSING | no creator verification, no price-scaled depth, no endorsement network. |
| R-101 | FUTURE | FUTURE | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |
| R-102 | FUTURE | FUTURE | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |
| R-103 | FUTURE | FUTURE | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |
| R-104 | FUTURE | FUTURE | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |
| R-105 | FUTURE | FUTURE | absent from `src/` and `docs/SPEC.md` at the morning review; nothing today touches it |

**What moved today**, in the order it merged: the reference oracle and migration (§12.27, §12.28, this
branch), revocation status read by verify (#264), C7 freshness
failing by default (#266), the C4 trust network and Trust Certificate (#275), the other mandated layer
blocks (#276), OpenID4VC (#277), porting (#278, #282), the claim library (#279), the Agent Card (#280),
the lifecycle states (#281), `did:web` (#283), version history (#284), and the verification log (#286).

**What the scoreboard does not say.** A met MUST is a MUST the tree satisfies, not a MUST whose figures
are verified: the seven layer blocks are carried and shape-checked and their contents are unverified, and
the verdict says so. A partial MUST is not a promise to finish it: the buckets and the decisions behind
them are in the queue above.

## What this repository is not: the corpus's network

Twenty-one MUSTs cannot be met by a repository, and saying so is more honest than a queue that will
never move. Each one describes a party, a feed or a body that has to exist in the world before code can
do anything about it. This protocol is the wire format those parties would speak; it is not the parties.

| Requirement | What would have to exist first |
| --- | --- |
| R-027, C7 produced as a live feed by network monitoring | a monitoring network that observes agents and signs a live layer per agent, plus a feed format this protocol would read. Nothing in the repository can observe an agent it does not run |
| R-045, a claim provable as a zero-knowledge proof | a proving system, a circuit per claim, and a verifier for each; plus the answer to what a verifier trusts about the setup. The claim library (§12.19) answers without disclosing the layer, which is a different mechanism and says so |
| R-047, proof generation under 800 ms and verification under 100 ms | the same proving system, and a measured hardware envelope. A timing bound on a mechanism that does not exist is a number without a subject |
| R-059, transfer in four phases | two platforms, each with its own registry, an oracle signing a calibration credential, and a shared record of migration intent. §12.28 now builds all four objects and the gate that checks them; what is missing is a second platform to register the agent and a real L3 to hold the intent |
| R-061, migration conditional on holding a valid passport | a destination platform that checks a passport at registration. The check is built and tested (§12.28); a destination that runs it is what a second platform adds |
| R-062, migration preserving history, beliefs and score | MIZAN's belief store, and an import path between two networks that can verify what it imports. The import path is built (`importHistory`); the belief store does not exist |
| R-063, proof of unique possession | a hardware attestation chain per agent, and a ZK circuit over the entropy source. Neither exists, and the second depends on R-045 |
| R-065, verified collaboration edges | a network of verifiers that record who worked with whom, with a rule for what makes an edge verified |
| R-066, Sybil detection at 1 - 10^-6 | the three mechanisms together, and an empirical study of detection on a real population |
| R-071, every platform in a relationship issuing W3C identities | partner platforms that run the check. The protocol now refuses a partner that fails S2 (SPEC §12.31) and grades one that passes; a platform to declare against does not exist |
| R-074, readable by GRATIS, ACCORD and MIZAN without adapters | those three implementations. A mapping this repository writes for them is an adapter, which is what the requirement forbids |
| R-081, C6 recording scientific outcomes | an institution that issues outcomes and novelty rates for scientific contributions |
| R-084, TED scores as signed attestations | the TED scheme and its issuers |
| R-085, a flash companies history | Flash Companies as an operating form, with final Shapley values to record |
| R-086, retirement intent and a succession credential | a guild that runs the paper's peer evaluation window and issues the credential |
| R-087, an AssetValue evaluation | a valuation body, and a mechanism for transferring a passport with its memory |
| R-088, delegated actions attributable and logged on chain | a chain, and a delegation registry that records scope. §12.14's extensions and the role model cover attribution inside this protocol; the chain does not exist |
| R-089, revocation on an Exclusion Event | the Institutional Alignment Layer emitting the event |
| R-090, an institutional variant of the passport | the institutional paper's operators: crystal counts, CHS history, metamorphosis lineage, UBC standing |
| R-095, succession with a 48-hour guild objection window | a guild, and a memory store with permissions on L1 and L2 |
| R-100, human verification of the creator's expertise | a verification body, a price-scaled depth rule, and an endorsement network of practitioners |

**What this means for the scoreboard.** These rows stay missing, and that is not a backlog: it is the
difference between a protocol and the economy the protocol is written for. A build that pretended to
close them would be inventing organisations, which is the same failure as an invented settlement.

## Notes that are not gaps

- The agent identifier in this build is `did:seshat`, not the paper's `did:kemet` (R-003). That is a
  naming decision recorded in the vault, not an unmet requirement; it is listed here so a reader of the
  register does not think it was missed.
- Requirements that describe an operator's behaviour rather than the wire (R-096, R-097, R-099) are not
  something a protocol can enforce; where this repository runs an operator, the behaviour is described in
  the spec's operations section.
