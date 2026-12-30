# Versioning and compatibility

Two things carry a version, and they move separately. Reading them as one is how a compatible
change looks like a breaking one, or the reverse.

## The two axes

**The release version** — `package.json`, git tags, this file. `MAJOR.MINOR.PATCH`.

**Wire versions** — the identifiers written into artifacts that outlive the process:

| Wire version | Where it lives | Changes when |
| --- | --- | --- |
| `urn:seshat:schema:passport:v1.0` | `seshat_version` in every passport: `1.0` plain, `1.1` with a selective layer, `1.2` with a registry binding | the passport document's shape changes incompatibly |
| `seshat-tier-v1`, `seshat-tier-v2` | `seshat.commitment_version` in a tier credential | the commitment's derivation changes |
| `seshat_work_version` | a work agreement or a payment receipt | the work objects' shape changes |
| `seshat-tiers-v1` | `seshat.tier_scheme` | the tier vocabulary changes |
| conformance vector ids | `conformance/*.json` | a computation changes; the old vector stays |
| `did:seshat` method | `docs/DID-METHOD-SESHAT.md` | the DID document or resolution rules change |

Release 1.0.0 writes schema `v1.0` and passport wire version `1.0`, `1.1` when a layer is
selective, or `1.2` when the passport carries its home registry's binding. A verifier should trust
the wire version in the artifact, and only fall back to the package version for "which build
produced this".

**A version a verifier does not implement is refused by name, never ignored.** That rule is why the
binding has a version at all: a verifier that skipped an unknown member would read a passport whose
key nobody bound and call it checked, which is a quieter failure than a refusal. The same rule makes
the reverse honest - a `1.0` passport with no binding still verifies on this build, as
`valid-unchecked`, because nothing in it tied the key to the identifier.

## The 1.0 rename

1.0.0 renames the protocol from its earlier `oap` names to Seshat, in the wire as well as the
prose: the schema namespace, the credential member prefix, the CLI command and the DID method
(`did:pangea` to `did:seshat`). The package version went to 1.0.0 and the schema to `v1.0`. The
rename is deliberately incompatible; `CHANGELOG.md` records what moved.

## What 0.x meant

Releases before 1.0.0 were pre-1.0, so a minor release could break something. The promise below
still held, so a break was never a surprise: it is announced, it is in the CHANGELOG, and there is a
way to keep reading what you already have. 1.0.0 is the first release that does not carry that
allowance, and the rename it makes is the one announced break.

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
joined. v2 adds the authority and the tier. A credential without `seshat.commitment_version` is still
read as v1, still verified, and the verdict reports `commitmentVersion: "seshat-tier-v1"`, so a
relying party can refuse v1 by itself without this library deciding for it. v1 is deprecated, not
removed, and removal is a major release.

A change that refuses artifacts which used to pass is still allowed, and it is announced as such.
The refusal of a self-named revocation authority in 0.4.0 was the example: those credentials were
passing on a claim nobody could check, and the release refuses them by default rather than
continuing to accept an unverifiable assertion.

## Tagging a release

```bash
# CI green on Node 20, 22 and 24 for main
git tag -a v1.0.0 -m "1.0.0"
git push origin v1.0.0
```

The tag is on the merge commit that main's CI proved, and the CHANGELOG entry for that version is
in the tagged tree.
