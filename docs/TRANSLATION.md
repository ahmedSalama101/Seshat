# Translating between a Seshat passport and a partner's record

This is the document a partner implements against. It says what a Seshat passport publishes, what each
of the three papers' records carries, which field answers which question, and what a partner has to
publish for `seshat` to read it without an adapter of its own.

It describes what this build reads (`src/partner-readers.ts`) and nothing it hopes to read later. Where
a partner's paper defines a thing without publishing a field for it, this document says so rather than
naming one.

## The five things

Both directions are about the same five facts, which are the ones KRS-006 asks a partner to be able to
read off a passport:

| Thing | Type | What it means |
| --- | --- | --- |
| `reliability` | 0 to 1 | how often this agent's work holds up |
| `specialisations` | list of strings | what the agent is for, in the partner's own words |
| `trust_tier` | string, lower-cased | the partner's own standing name for the agent |
| `interactions` | whole number | how many interactions the partner counted |
| `last_verified_at` | RFC 3339 | when the partner last checked the agent |

A reading has three states, not two. `stated` carries the value and the path it came from. `absent` means
the partner's record is defined and this thing is not in it, with a sentence saying what the paper carries
instead. `opaque` means the partner's design keeps the thing and keeps it unreadable. A caller that
treats `absent` as zero or `opaque` as missing is reading the record wrong, which is why the states are
separate.

A reader also reports two lists rather than dropping what it does not use: `not_mapped` (fields it
recognised that this ontology has no place for) and `unread` (fields it did not recognise at all).

## What a Seshat passport publishes

| Thing | Where a passport carries it |
| --- | --- |
| `reliability` | `C4.lifetime_stats.success_rate`, and `C3.guard_score_current` for safety |
| `specialisations` | `C2.capabilities[].name`, and `C7.routing_hints.current_specializations` for what the agent currently offers |
| `trust_tier` | `C4.reputation_tier` (Active, Trusted, Elite, Probation) |
| `interactions` | `C4.lifetime_stats.tasks_completed` |
| `last_verified_at` | `C7.timestamp`, the instant the live layer was refreshed |

## GRATIS - the MTP quarterly report, version 2.0

A GRATIS record is an MTP report wrapped in `mtp_report` (KRS-003 §6.2). `report_version` must be `2.0`;
a report at another version is refused rather than read with fields that may mean something else.

| Thing | Path |
| --- | --- |
| subject | `mtp_report.metadata.agent_id` |
| `reliability` | `mtp_report.performance.completion_rate` |
| `specialisations` | `mtp_report.social_impact.domains_served` |
| `trust_tier` | `mtp_report.gratis_score.tier` (Active, Trusted, Elite, Probation, Suspended) |
| `interactions` | `mtp_report.performance.tasks_completed` |
| `last_verified_at` | `mtp_report.metadata.submission_date` |

Mapped: `mtp_report.metadata.agent_id`, `mtp_report.metadata.report_version`,
`mtp_report.metadata.submission_date`, `mtp_report.performance.completion_rate`,
`mtp_report.performance.tasks_completed`, `mtp_report.social_impact.domains_served`,
`mtp_report.gratis_score.tier`.

Recognised and not mapped: `mtp_report.metadata.period`, `mtp_report.metadata.previous_report_hash`,
`mtp_report.metadata.auditor_signature`, `mtp_report.performance.tasks_offered`,
`mtp_report.performance.tasks_accepted`, `mtp_report.performance.tasks_failed`,
`mtp_report.performance.acceptance_rate`, `mtp_report.performance.avg_quality_score`,
`mtp_report.performance.quality_distribution.*`, `mtp_report.performance.avg_latency_ms`,
`mtp_report.performance.latency_p99_ms`, `mtp_report.performance.sla_violations`,
`mtp_report.safety.*`, `mtp_report.alignment.*`, `mtp_report.social_impact.unique_users_assisted`,
`mtp_report.social_impact.positive_outcomes_verified`, `mtp_report.social_impact.negative_outcomes_reported`,
`mtp_report.social_impact.negative_outcome_details`, `mtp_report.social_impact.accessibility_score`,
`mtp_report.environmental.*`, `mtp_report.economics.*`, `mtp_report.learning.*`,
`mtp_report.gratis_score.total`, `mtp_report.gratis_score.by_dimension.*`,
`mtp_report.gratis_score.trend_vs_previous`, `mtp_report.gratis_score.bottleneck_dimension`.

## ACCORD - the agent quadruple and a session, version 3.0

KRS-001 Definition 1 makes an ACCORD agent a quadruple (ID, C, R, π): a DID, declared capabilities, a
reputation record, and a policy. The paper fixes no serialisation for C or π, and R is encrypted by
definition, so an agent record answers one of the five and is `opaque` for another. Appendix د defines
a session, which is where ACCORD's per-interaction facts live; `accord_version` must be `3.0`.

An ACCORD agent record:

| Thing | Reading |
| --- | --- |
| subject | `id` |
| `reliability` | `opaque`: R is encrypted by the paper's design, so the reader sees it is there and cannot read it |
| `specialisations` | `absent`: the capabilities are C, and the paper publishes no field for them |
| `trust_tier` | `absent`: ACCORD names governance tiers per session, not per agent |
| `interactions` | `absent`: the count lives in the encrypted R |
| `last_verified_at` | `absent`: the audit trail is per session |

An ACCORD session:

| Thing | Path |
| --- | --- |
| subject | `economics.auction_result.winner` |
| `reliability` | `economics.auction_result.quality` |
| `specialisations` | `absent`: a session says nothing about what the agent is for |
| `trust_tier` | `audit.governance_tier` (hai-1, hai-2, hai-3) |
| `interactions` | `absent`: a session is one interaction, and the paper publishes no count |
| `last_verified_at` | the latest instant in `audit.entries` |

Mapped: `accord_version`, `participants`, `economics.auction_result.winner`,
`economics.auction_result.quality`, `audit.governance_tier`, `audit.entries`, and `id` for the agent
record.

Recognised and not mapped: `session_id`, `negotiation.*`, `execution.*`, `economics.auction_result.price`,
`economics.shapley_distribution.*`, `economics.nash_deviation`, `audit.merkle_root`, and for the agent
record `@context`, `verificationMethod`, `service`, `controller`, `alsoKnownAs`.

## MIZAN - the type vector, KRS-002 §3.1

A MIZAN record is a type vector: `AHI`, `AMR`, `SIAS`, `Load`, `Rep`, `Cap`, and the experience list
`Exp`. Every unit-valued member must be in 0 to 1, `Cap` cannot be negative, and a record carrying none of
the members is refused rather than read as an empty profile.

| Thing | Path |
| --- | --- |
| subject | `agent_id` |
| `reliability` | `Rep` |
| `specialisations` | `Exp.*` |
| `trust_tier` | `absent`: MIZAN has no tier, it has a vector |
| `interactions` | `absent`: a type vector carries no count |
| `last_verified_at` | `absent`: the vector carries no timestamp |

Mapped: `agent_id`, `Rep`, `Exp.*`. Recognised and not mapped: `AHI`, `AMR`, `SIAS`, `Load`, `Cap`.

## What a partner implements

1. Publish the record at the shape and version named above. A version this build has not seen is refused,
   because a shape change is exactly when a field means something else.
2. Put the five things at the paths in the tables. Anything else is read into `not_mapped` and reported,
   not dropped.
3. Sign the record and publish the key with it. **The reader does not authenticate.** A signature check is
   the caller's, against a key the caller trusts, as everywhere else in this protocol. A record that is
   readable is not a record that is true.

## What this document does not claim

It does not claim a partner has implemented anything. It does not claim the mappings are lossless: a
GRATIS `gratis_score.total` is a composite score and this ontology has no place for it, which is why it is
listed as recognised and not mapped. And it does not claim the papers are stable: three versions are
pinned here (`2.0`, `3.0`, and the type vector's members), and each reader refuses a version it has not
seen rather than guessing.
