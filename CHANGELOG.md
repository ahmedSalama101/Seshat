# Changelog

The release version is not the wire version. `0.4.0` here is the package version; the passport
schema it writes is still `urn:oap:schema:passport:v0.3`, because the document shape did not
change. `VERSIONING.md` says which version means what.

Releases before 0.4.0 were not tagged. Their record is the repository history and the reviews in
`docs/`.

## 0.4.0 — 2026-12-15

The release that closes what the three reviews found, adds the operations a deployment needs, and
makes the registry measurable. Nothing in the passport document changed shape.

### Security — closed

Every item below is a defect a reviewer demonstrated, closed with a test that fails without the
fix, and named in the review document that found it.

* **A subject chose who could revoke it** (`SECURITY-REVIEW-CRYPTO-STATE` 6). Revocation authority
  now comes from the verifier, not from the credential. A verifier that was told no authority
  refuses rather than accepting a claim nobody can check, and the verdict records the refusal as
  skipped. **This refuses tier credentials that verified before.** That is the intended outcome: a
  tier that named its own authority was passing on an unchecked claim.
* **A retired key could be put back** (crypto 1, route 3): a DID document that re-lists a retired
  key is refused.
* **Writes were not serialised** (crypto 5): every mutation takes the lock, a stale lock is
  recovered after 30 seconds, and a DID is counted once.
* **Nonce reuse was not bounded** (crypto 7): a nonce floor per issuer, and one transaction per
  mutation.
* **A resolver accepted an older DID document** (crypto 9): a document whose serial is lower than
  the one already seen is refused.
* **A tier rested on nothing** (economic 5/6): a tier must point at a completion attestation, and
  the authority of that tier is named by the verifier (economic 3).
* **The status list fetched whatever a credential named** (privacy 2): an origin allow-list is
  enforced before a fetch.
* **Work and the log were unbounded** (privacy 3): the work loop is bounded and the log is paged.
* **Reservations were a way to fill the list** (privacy 4): a reservation expires, and an operator
  can release one.
* **A tier named its completion in the clear** (privacy 5): a tier points at its completion by a
  salted commitment.
* **A malformed credential threw instead of refusing** (fuzz 7): plain-text names are refused, and
  the four verifiers are total — every input produces a verdict.

### Changed — contract

* **The tier commitment is `oap-tier-v2`** (from `oap-tier-v1`). v2 binds the authority and the
  tier as well as the client, the worker and the nonce, so two authorities can no longer join the
  same client and worker. Credentials without `oap.commitment_version` are still read as v1, still
  verified, and reported as v1 in the verdict; v1 is deprecated and its derivation stays documented
  in `docs/SPEC.md` §13. What is lost: the same client and worker are no longer recognisable across
  two authorities, so cross-authority repeat counting is gone. The conformance suite carries a
  vector for each version.
* **Trust levels come from the signer** (issuer levels: known, attested, accepted), derived by the
  verifier from who signed, never from what the credential says about itself.

### Added

* **Structured logging**: one JSON object per request with a request id, echoed as
  `x-request-id`, and a record for every request even when it fails.
* **Counters** as JSON at `GET /metrics`, and as Prometheus text when the request asks for it.
* **Backup and restore** for both stores: one file, a SHA3-256 digest per member, a restore that
  writes nothing if a digest does not match, and a refusal to overwrite a store without `--force`.
  A store written by an older build is upgraded rather than refused.
* **A deployment**: `Dockerfile`, `docker-compose.yml`, `deploy/tls/`, `docs/DEPLOYMENT.md`,
  `docs/RUNBOOK.md`, and `scripts/prove-deployment.sh`, which proves the deployment without a
  container. The container files have never been built or run; there is no docker in the
  environment they were written in, and they say so.
* **Measured performance** (`docs/PERFORMANCE.md`): one CPU, Node 22.24.0, in-process, no TLS,
  rate limit off, 32 concurrent clients. `/health` 7 919 req/s, `/statuslist` 8 749 req/s,
  `/did/pangea/<id>` 8 267 req/s, `/verify` 1 066 req/s (p50 25.3 ms, p99 68.8 ms), 390 216
  requests with no errors.
* **Six architecture decision records** in `docs/adr/`, and `docs/ARCHITECTURE-RECONCILIATION.md`,
  which records where the implementation sits against the platform map and which parts of that map
  came only from a brief rather than from a source in this repository.

### Not in this release

Everything in the README's "What this version does not do yet" and in `docs/SPEC.md` §10 still
applies. The short list: no threshold signature, no zero-knowledge proofs, no money in the work
loop, no push revocation, no replication, no policy layer, and `did:pangea` is still not
resolvable from the identifier alone.

## 0.3.0 — untagged

The implementation as it stood before the third review: two independent adversarial reviews, nine
breaks found and closed in the first, six in the second, each re-run as an attack that must fail in
`test/security-fixes.test.ts` and `test/security-review-2-fixes.test.ts`. Federation with provable
equivocation, status-list revocation checked at verification time, a conformance suite that calls
the implementation for every primitive, a SQLite store, and a browser surface.
