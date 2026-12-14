# Versioning and compatibility

Two things carry a version, and they move separately. Reading them as one is how a compatible
change looks like a breaking one, or the reverse.

## The two axes

**The release version** — `package.json`, git tags, this file. `MAJOR.MINOR.PATCH`.

**Wire versions** — the identifiers written into artifacts that outlive the process:

| Wire version | Where it lives | Changes when |
| --- | --- | --- |
| `urn:oap:schema:passport:v0.3` | `oap_version` in every passport | the passport document's shape changes incompatibly |
| `oap-tier-v1`, `oap-tier-v2` | `oap.commitment_version` in a tier credential | the commitment's derivation changes |
| `oap-tiers-v1` | `oap.tier_scheme` | the tier vocabulary changes |
| conformance vector ids | `conformance/*.json` | a computation changes; the old vector stays |
| `did:pangea` method | `docs/DID-METHOD-PANGEA.md` | the DID document or resolution rules change |

Release 0.4.0 writes schema `v0.3`: the package grew, the document did not change. A verifier
should trust the wire version in the artifact, and only fall back to the package version for
"which build produced this".

## What 0.x means

Pre-1.0, a minor release may break something. The promise below still holds, so a break is never a
surprise: it is announced, it is in the CHANGELOG, and there is a way to keep reading what you
already have.

## What is covered

These do not break in a patch or minor release without a deprecation first:

* **The CLI**: commands, flags and exit codes documented in `README.md` and `docs/`.
* **The verifier API**: everything exported from `src/index.ts` — `verifyPassport`,
  `verifyDidDocument`, `verifyTierCredential`, `verifyStatusList`, `verifyVouch`, and their option
  and verdict types. A verdict may gain fields; it does not lose them, and a check id does not
  change meaning.
* **The registry's HTTP routes** in `docs/SPEC.md` §14 and §16: paths, methods, request shapes and
  status codes.
* **The store**: a directory written by any release is opened by any later release in the same
  major line, without a migration step. Proven by `test/ops.test.ts`, "a store written by an older
  build is upgraded rather than refused".
* **The backup format**: a backup file restores into any later release.

## What is not covered

* Modules not exported from `src/index.ts`. The `demo/`, `quickstart/` and `examples/` directories.
* The text of an error message or of a check's `detail`. Match on `check.id` and `status`.
* Log record fields: additive. A field may appear; an existing one does not change meaning or type
  within a major line.
* Counter names: additive within a minor line, and a name does not change meaning.
* Anything the README lists as not done yet, and every item in `docs/SPEC.md` §10.

## Deprecation

A wire change is a contract change, and it is done in one commit that carries all of:

1. **A new version tag** in the artifact, so a verifier can tell old from new without guessing.
2. **The old derivation kept, documented as deprecated**, in `docs/SPEC.md`, with what it does not
   give and what a caller loses by accepting it.
3. **The old vector kept** in `conformance/`, so the deprecated path stays tested while it is
   supported.
4. **A CHANGELOG entry** naming the release that removes it.

The tier commitment is the worked example. v1 binds the client, the worker and the nonce, so the
same three values under two authorities produce the same commitment and the two credentials can be
joined. v2 adds the authority and the tier. A credential without `oap.commitment_version` is still
read as v1, still verified, and the verdict reports `commitmentVersion: "oap-tier-v1"`, so a
relying party can refuse v1 by itself without this library deciding for it. v1 is deprecated, not
removed, and removal is a major release.

A change that refuses artifacts which used to pass is still allowed, and it is announced as such.
The refusal of a self-named revocation authority in 0.4.0 is the example: those credentials were
passing on a claim nobody could check, and the release refuses them by default rather than
continuing to accept an unverifiable assertion.

## Tagging a release

```bash
# CI green on Node 20, 22 and 24 for main
git tag -a v0.4.0 -m "0.4.0"
git push origin v0.4.0
```

The tag is on the merge commit that main's CI proved, and the CHANGELOG entry for that version is
in the tagged tree.
