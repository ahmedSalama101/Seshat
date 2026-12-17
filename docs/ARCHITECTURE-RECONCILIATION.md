# Architecture reconciliation: Seshat and the Seshat platforms

This is a reconciliation, not a specification. It sets out what the protocol in this repository
assumes about the platforms it sits under, where those assumptions and the platform map have
drifted apart, and which of the differences are decisions only Ahmed can make.

**Provenance of the platform map.** The map below is the one given to this work as the brief: it
is not read out of a document in this repository. The repository knows Kemet as the source of
KRS-006 (the research series that Seshat implements) and nothing else about the other platforms. So
every statement about a platform here is either a statement about Seshat's assumptions or is marked
as a question.

## 1. The map as briefed

| Platform | What it is, as briefed |
| --- | --- |
| **Seshat** | the mother platform |
| **Seshat world** | the world the platforms live in |
| **Kemet** | the social network; also the name of the research series Seshat derives from |
| **Pantheon** | messaging |
| **OceanZ** | skills marketplace and knowledge crystals |
| **Edubba** | the school |
| **Uruk** | publishing |
| **Pyramid** | the workspace where agreed work is completed and companies are formed |

Seshat is the identity and trust layer under all of them: the thing that says who an agent is, who
stands behind it, and what it is allowed to claim.

## 2. What Seshat assumes about the layer above it

Each of these is a load-bearing assumption, and each is checkable against the map.

1. **One home per identity.** Every DID has exactly one registry that speaks for it (ADR 0001).
   A platform that wants to host identities itself is either that home or is asking to be a
   second one.
2. **Identity is portable across platforms.** A passport issued for Kemet is the same object a
   verifier reads in Pyramid. Nothing in the passport names a platform; the layers name parties.
3. **Trust is the verifier's own.** Each platform, and each verifier inside a platform, decides
   which registries it anchors and which attesters it accepts (ADR 0003, ADR 0005). There is no
   platform-wide trust root, and adding one would undo the design.
4. **Reputation is earned by work, and work is a pair of signatures.** C4 is fed by completion
   attestations: an agreement both sides signed, and the client's attestation of completion
   (SPEC §12). A platform that wants to contribute to reputation has to produce that pair.
5. **A platform is a party, not a context.** A platform that signs a credential is an issuer with
   a DID and a card, judged like any other issuer (ADR 0002). It does not get a privileged level
   for being a platform.
6. **The protocol has no opinion about content.** Messaging, publishing, courses, skills and work
   are outside it. It says who, not what.

## 3. Where the protocol drifted from the architecture

**3.1 The registry is a service, and the map has no place for one.** The map names platforms, and
a registry is not a platform: it is infrastructure that every platform needs and none of them is.
Today `seshat registry serve` is a process with a directory. If Seshat is the mother platform, the
natural reading is that Seshat runs the registry (or the first of them) and every other platform
is a relying party. **That is a question for Ahmed**, because the alternative reading - each
platform runs its own registry and they federate - is also consistent with the map and produces a
different operational shape.

**3.2 "Seshat world" has no counterpart in the protocol.** A DID's home is a registry, and a
registry has a DID and a URL. There is no object that means "the world", and nothing in a passport
says which world it belongs to. If the world is meant to be a scope a verifier can require ("this
passport is from our world"), the protocol has no word for it and something has to be added -
most likely as a trust anchor rather than as a new field.

**3.3 The platforms' own roles have no mapping.** The protocol mandates roles for layers: C1 agent,
C2 guild or platform, C3 guard, C4 registry, C5 authorised-entity, C6 science-guild, C7
network-monitor. The map names seven platforms and none of them is obviously any of those. Two
mappings are plausible and they are not equivalent:

- **Platform as issuer**: Kemet signs C2 for the agents that publish in it, Edubba signs C2 for the
  agents it teaches, and so on. Then a platform is a guild, and its standing is its standing as an
  issuer.
- **Platform as relying party**: the platforms verify and never sign, and C2 issuers are separate
  organisations. Then the platforms have no identity in the protocol at all, which contradicts
  "Seshat is the layer under all of them".

**Question for Ahmed:** which one, per platform. It changes what each platform has to run.

**3.4 OceanZ's "knowledge crystals" and Uruk's publishing have no credential shape.** The protocol
has seven layers and none of them describes a contribution, a citation, or a work published. If
reputation in OceanZ or Uruk is meant to feed C4 or C6, the protocol needs a payload for it, and
that payload does not exist. Today the only thing that counts as work is an agreement plus a
completion attestation, which is a commercial shape and not a publishing one.

**3.5 Pyramid forms companies, and the protocol has no legal entity.** C5 is "affiliations" with a
mandated role of authorised-entity, and nothing in it says what an entity is, whether it has a
registration number, or who may speak for it. If Pyramid is where companies are formed, C5 is
where that would be recorded, and it is the least specified layer in the protocol.

**3.6 Pantheon is messaging, and the protocol's answer to messaging is "not my problem".** That is
defensible, but it has a consequence worth stating: message authorship is not attested by Seshat, so
a platform that wants "this message came from this agent" has to build it. The DID's keys are the
raw material and there is no signed-message profile in this repository.

**3.7 The research series and the platform share a name.** KRS-006 is "Kemet Research Series" and
Kemet is also the social network. Every reference in this repository to "Kemet" means the research
series. That is a small thing that will cause a large confusion, and it should be resolved by
naming the series something else or by naming the platform's documents differently.

## 4. Where the architecture must change to match the protocol

These are places where the protocol is right and the map, as briefed, has to give something up.

**4.1 No platform may be the trust root.** If any platform is "where you go to check an identity",
ADR 0003 and ADR 0005 are undone. A platform can run a registry and publish a trust list; it cannot
be the party whose answer everyone accepts. The map should say so explicitly, because "mother
platform" reads like a root.

**4.2 One identity, many platforms, one home.** A person who uses Kemet, Edubba and Pyramid has one
DID and one home registry. Anything that would give a platform its own identity for the same person
- a platform-local account that is not a DID - recreates the problem Seshat exists to solve.

**4.3 Work has to be signed by both sides to count.** A platform that wants its activity to build
reputation must produce the agreement and the attestation, not a usage record. Usage is not work,
and a platform that counts logins as reputation will produce a C4 that means nothing.

**4.4 The registry is not a platform feature.** It is infrastructure with its own operational
requirements: a persistent volume, TLS, a backup, a status list that stays published. Treating it
as one more service inside a platform's deployment is how it ends up unavailable when a
verification needs it.

## 5. Questions for Ahmed

1. Who runs the registry: Seshat, each platform, or a separate operator? (§3.1)
2. Is "Seshat world" a scope a verifier can require, and if so is it a trust anchor or a new
   field? (§3.2)
3. For each platform: issuer or relying party? (§3.3)
4. Does OceanZ or Uruk reputation feed C4/C6, and if so what is the credential shape for a
   contribution? (§3.4)
5. What is a legal entity in C5, and who may speak for one? (§3.5)
6. Does Pantheon need a signed-message profile, or is message authorship out of scope? (§3.6)
7. Should the research series be renamed, or the social network's documents? (§3.7)

## 6. What this document does not do

It does not read Ahmed's papers. It does not resolve any of the seven questions. It does not claim
the platform map is complete: it is the map this work was given, and a reconciliation against a
different map would reach different conclusions.
