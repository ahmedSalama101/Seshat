# A public address for the revocation list

A status list is only worth what a verifier can find. Today a verifier is told the list's URL by
whatever it is checking - a passport's status entry, a registry's card - so the list is discoverable
exactly as far as the thing being checked is honest. A registry that stops publishing, or publishes a
shorter list than it did, is invisible to anyone with nothing else to compare against.

So the registry publishes a directory at a fixed address on its own host:

```
/.well-known/seshat-revocations.json
```

## The document

A compact JWS, `typ: seshat-revocation-directory+jwt`, signed by the registry's DID key - the same key
its card names - carrying:

| Claim | What it holds |
| --- | --- |
| `iss` | the registry's DID |
| `issuer_url` | the origin the document is served from |
| `lists[]` | each list's `id`, `url`, `purpose` (`revocation` or `suspension`), `size` in bits, `updated_at`, and a SHA-256 `digest` |
| `iat`, `jti` | when, and which publication this is |

## Three properties that make it worth having

**It is signed.** A reader that already resolves DIDs checks it the way it checks everything else
here, and a registry cannot publish a directory in another registry's name.

**Every list is on its own host.** A list URL whose origin is not the directory's origin is refused by
name, so a registry cannot borrow another's revocations. The same check runs on `issuer_url` against
the host the document was actually fetched from: a copy of a real directory served somewhere else is
refused, because a reader would otherwise believe the wrong host's revocations.

**Each list carries a size and a digest.** A list only grows, so a reader that kept the digest it saw
last time can tell a republication from a rollback. That is the failure a discovery document with no
memory cannot see.

## What is not here

- No serving: the registry that hosts the document is the registry's business; this is the document.
- No memory: the digest is what makes a rollback *detectable*, and comparing it with the last one seen
  is the reader's job. Nothing here stores previous publications.
- No federation: a directory lists the lists one registry publishes, not the registries it knows.
- No mirroring or fallback address. One host, one document, signed.
