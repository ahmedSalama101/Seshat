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

| R-048, the verification log | Done (§12.25), with the papers' "requester's identity" narrowed on Ahmed's instruction: the fact and the outcome are logged, the requester only when they ask to be named, and the member set is closed so the log cannot become the request. | The log does not prove completeness, and it does not store the verdict itself. |

## Named gaps still open

| Gap | State | What remains |
| --- | --- | --- |
| The x402 rail, driven end to end by this build | Reading is proven on a live chain: a receipt naming Base Sepolia transaction `0x4b96953a89c38ff851eb7072a7162aaea3abd052cdaa40ea3f4110389e8290d8` (39.410965 test USDC, block 75630327) verifies `settled: true`, `settledBy: "rail"`, `role-attested`, 38 blocks deep, and the same receipt fails against a different payee and against a hash that is not on chain. | The paying half, and only the balance of it. The authorization is accepted: the x402.org facilitator verifies the `exact`-scheme EIP-712 signature over the domain the token contract declares (`USDC`, version `2`, chainId 84532), decodes the `transferWithAuthorization` call against the real Base Sepolia USDC contract, and fails with `ERC20: transfer amount exceeds balance`. No settlement signed by a key this build controls exists, because every Base Sepolia faucet reachable from the build environment wants an account, a captcha or an API key, so a throwaway address cannot hold test USDC. Until a funded address settles one, the rail reads other people's settlements; it has not driven one. |
| R-051, `did:web` beside this protocol's method | Resolution done (§12.22): the HTTPS mapping as a `DidSource`, HTTPS only, the URL built from the identifier, the document's `id` checked. | A passport's subject and issuers are still `did:seshat`, and `did:ion` is not implemented: widening identity to `did:web` is a decision about trust, not about resolution. |

## Notes that are not gaps

- The agent identifier in this build is `did:seshat`, not the paper's `did:kemet` (R-003). That is a
  naming decision recorded in the vault, not an unmet requirement; it is listed here so a reader of the
  register does not think it was missed.
- Requirements that describe an operator's behaviour rather than the wire (R-096, R-097, R-099) are not
  something a protocol can enforce; where this repository runs an operator, the behaviour is described in
  the spec's operations section.
