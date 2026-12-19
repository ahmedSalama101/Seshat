# Architecture decision records

One file per decision. Each states the decision, the alternatives that were rejected and why, what
the decision costs, and what would make us revisit it. They are written after the fact from the
code and the SPEC, and where a claim here and a claim in `docs/SPEC.md` disagree, the SPEC is what
the implementation is held to.

| ADR | Decision |
| --- | --- |
| [0001](0001-one-home-registry-per-did.md) | One home registry per DID, and the DID's holder names it |
| [0002](0002-card-provenance.md) | A card proves the key; where it came from proves the party |
| [0003](0003-three-levels.md) | Known, attested, accepted; open registration is not a trust source |
| [0004](0004-what-strong-means.md) | What `strong` means, and what it does not |
| [0005](0005-openid-federation-downward-walk.md) | OpenID Federation mechanics, walked downward |
| [0006](0006-conformance-as-contract.md) | The conformance suite is a contract, including its deprecated vectors |
| [0007](0007-frost-threshold-quorum.md) | A threshold quorum is FROST over Ed25519, and the counted path stays |
| [0008](0008-bbs-not-adopted-yet.md) | BBS+ is not adopted yet, and this is what would change that |
