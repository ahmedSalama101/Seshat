# DID discovery within a verifier's trust scope

Status: proposal for review. No implementation, wire change, or new public endpoint.

## The missing input

A verifier that already knows a registry's DID can locate that registry through its configured
anchors and their signed trust lists (SPEC §16). A resolver that already knows an endpoint can ask
it for a DID document (`DID-METHOD-PANGEA.md` §5). Neither operation starts with just a subject DID
and tells the caller which of its registries holds the subject's home record.

A `did:pangea` identifier commits to entropy, not to a key or an origin. It cannot bootstrap its own
trust. Discovery should answer "where does a registry I already trust say this DID lives?" It
cannot answer "where does this DID live anywhere?" or make a self-signed card proof of ownership.

## Proposal: a separate, bounded lookup

Start with a named command, `oap did discover <did> --registry <did@url>[,…]`, and a corresponding
library call. Make the anchors mandatory. Do not turn discovery on inside normal passport
verification or direct DID resolution. If a signed passport already names its home, use the
existing verification path; searching for a different home on a failure would hide the failure.

1. Validate the exact subject DID before making a request. Start from the caller's configured
   registry anchors. Traverse only registry endpoints reached through verified trust lists, using
   the existing `RegistryDirectory` identity, signature, expiry, serial and `max_path_length`
   rules, with an operation-wide budget. A home or URL named by a passport, result or service
   entry does not add an anchor or a destination.
2. At each reachable registry, ask for that exact DID with `GET /registry/<did>`. Do not download
   `/registry`, scan a whole log, or query any registry not reached by the walk. A 404 means only
   that the registry queried does not hold a record. Failure to reach or validate a registry is
   not a 404.
3. For a registry claiming to be the home, get its record, `/card/<did>` and the DID resolution
   result. Check the exact DID and the registry's DID in the record, the self-signed C1 and its
   signed home, and the signed DID document and its signed home. Check that the document hash
   matches the record. Verify the registration possession statement against the subject key and
   registration fields, including the home, using the existing registration checks. A missing
   possession statement in an older record is an unconfirmed claim, not a verified home. A
   missing or mismatched home is not filled from a URL.
4. Collect matching claims within the permitted scope. Do not return the first positive answer:
   list order, latency, or a later tree size cannot decide which of two registrations is right.
   Retain paths and the local reason for each refusal. A directory statement that binds one
   registry DID to conflicting origins is an error to report, not a tie to resolve by fetching
   both and picking a winner.

The verified path binds a registry's DID to its endpoint under the caller's chosen trust model.
The registration checks bind the claim to the card that registry holds. Neither establishes that
an unknown key is the genuine key for an entropy-derived DID independently of that registry.

### Read consistency

When a response is from a replica, carry the served head metadata and do not join a record, card,
and document from different checkpoint revisions. Require matching labels and a ready replica for a
confirmed result. A replica that cannot supply a consistent ready view is an incomplete check. On a
primary, reject a mismatch between the record and signed document rather than retrying until a
friendlier result appears. Discovery reports what it read; it is not a freshness guarantee for a
subsequent operation. It does not replace status-list verification or relying-party policy.

## Result, not a new source of authority

Return the subject, candidates, path of registry DIDs for each claim, status reported by each home,
number of registries and requests checked, and what was not checked. Make the category explicit:

| Result | Meaning |
| --- | --- |
| `foundWithinScope` | One home claim checked out, with no contradictory claim or unchecked registry inside the configured scope. It is a registry-backed discovery result, not a global assertion. |
| `ambiguous` | More than one reached registry claims to be the home, and discovery cannot select one safely. Show the competing claims and mark which checks verified. |
| `incomplete` | A registry could not be reached, a claim failed verification, or a budget stopped the permitted walk. Return any candidates but do not call a single candidate unique. |
| `notFoundWithinScope` | The permitted walk finished without a candidate or an unchecked registry. This does not establish that the DID is unknown elsewhere. |

A home can report a revoked or deactivated subject. Keep that status visible and never present the
record as usable. Do not choose between competing homes based on which one reports the DID active.
An ambiguous lookup does not revoke anything and never emits an `OAPEquivocationProof` by itself.
That proof still requires evidence from trusted registries and both registrations authorized by
the DID's independently held key, as in SPEC §16.4. Gossip does not change that rule.

## Network and privacy limits

- One explicit lookup reveals the queried DID to the registries it contacts. Do not log or gossip
  the DID being searched for. No background lookup, bulk mode, reverse lookup by name, global
  index, or automatic disclosure of discovery results to other operators.
- Require HTTPS with normal certificate checks by default. Disable redirects for discovery. Do not
  follow URLs found in a searched document or the subject's record. Signed trust lists authorize
  traversal, not arbitrary access to the caller's network: reject private, local and otherwise
  non-public destinations unless the caller explicitly configured that origin for local use. This
  check must apply to the address actually connected to, not just the URL spelling.
- Reuse the trust walk's configured depth and path-length limits. Proposed first-run limits: at
  most eight registries, 32 HTTP requests and ten seconds total, including failed requests and
  document checks. Return `incomplete` at the limit; do not silently widen the graph or use a
  fallback directory. These are proposed defaults, not existing product behavior.
- Do not create a durable DID index or cache negative results in the first version. A caller may
  keep existing trust-list serial memory as it does for federated verification. An unreachable,
  expired or rolled-back list cannot extend the trusted scope.

## First implementation, after review

Add a bounded walk API to `RegistryDirectory`, then the exact-record discovery verifier, then the
CLI. Reuse the existing signed trust list, registration and DID document code before considering
new wire fields. Each stage needs its own tests. In the first usable path, test all of the following:

- one valid home reached through an allowed list, with an unrelated registry never contacted;
- all permitted registries returning 404 versus one being unavailable or over budget;
- a single candidate found before the budget expires but not falsely described as unique;
- two conflicting home claims, including one with different key material and one marked deactivated;
- a document or possession statement signed for another home, an old record without possession,
  and torn replica reads across revisions;
- a trust-list edge that violates path length, changes origin, or points to a disallowed address;
- no normal verify, resolver or gossip route starts discovery implicitly.

The decisions for review are narrow: use this explicit trust-walk lookup rather than a global
index; report ambiguity instead of selecting a home; and accept or adjust the initial network
budget. None of those decisions adds an identity recovery path or changes when federation accepts a
registry.
