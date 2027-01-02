// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { inspectBaseModelDisclosure } from "./base-model.js";
import { suspensionOf, verifySuspensionRegister } from "./suspension-register.js";
import { isDateSeconds, isoOrNull, isoText } from "./time.js";
import { compactVerify } from "jose";
import { hashOf } from "./canonical.js";

/**
 * The longest authorisation an update proof may carry. SPEC §8 has the issuer pick `exp`, 90 days
 * after `iat` by default; this is the verifier's ceiling on that choice, because a proof whose window
 * is unbounded authorises a supersession for ever and the key that signed it can be retired long
 * before the passport is read.
 */
const MAX_UPDATE_PROOF_LIFETIME_SECONDS = 366 * 24 * 60 * 60;
import { crossLayerProblems } from "./crosslayer.js";
import { verifyThresholdQuorum, type ThresholdVerdict } from "./threshold.js";
import { layerPayloadForHash, materializeSdLayer } from "./sdjwt-layer.js";
import { isDid, isDidSeshat, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { decodeCredentialHeader, decodeLayerCredential, PassportError, passportHashFrom } from "./issue.js";
import { describeKeyRefusal, findKey, instantOf, keyRefusal } from "./identity.js";
import { verifyRegistryCard } from "./registry-card.js";
import { MANDATED_ROLES, STRONG_LAYERS, TRUST_RANK, trustLevelFor } from "./layers.js";
import { verifyRegistryAttestation } from "./registry-attestation.js";
import { readFeedForVerification, type FeedConsultation } from "./revocation-feed.js";
import { checkRevocation, type RevocationList } from "./revocation.js";
import { checkStatusEntry, type StatusListFetcher, type StatusListVerdict } from "./statuslist.js";
import { verifyRegistryBinding } from "./registry-binding.js";
import { verifyOwnerLink, type OwnerSource } from "./verified-identity.js";
import { verifyRoleAccreditation } from "./role.js";
import { verifyExtensions, type ExtensionHandler } from "./extensions.js";
import { degradationPlan, type DegradationPlan } from "./degraded.js";
import { verifyTrustCertificate } from "./trust.js";
import { distinct, identityBasis } from "./identity-basis.js";
import { EXTENSION_REGISTER } from "./extension-register.js";
import { NO_CAPABILITIES, type CapabilityReading } from "./capabilities.js";
import { formatIssues, validateEnvelopeShell, validateLayerPayload, validatePassportMeta } from "./schema.js";
import {
  summarizeWorkRecord,
  verifyCompletionAttestation,
  type AttestationVerdict,
  type WorkRecordVerdict,
} from "./work.js";
import {
  CREDENTIAL_TYPE,
  ISSUER_ROLES,
  LAYER_KEYS,
  SESHAT_VERSION,
  SESHAT_VERSION_BOUND,
  SESHAT_VERSION_SELECTIVE,
  VC_CONTEXT,
  type C1CoreIdentity,
  type C7LiveOperational,
  type CredentialStatus,
  type IssuerRole,
  type LayerCredentialPayload,
  type LayerKey,
  type PassportEnvelope,
  type TrustLevel,
} from "./types.js";

export type CheckStatus = "pass" | "fail" | "skipped";

export interface CheckResult {
  id: string;
  status: CheckStatus;
  detail: string;
}

export type VerifyStatus = "valid" | "valid-unchecked" | "invalid";

/** What a binding check that already ran was about, sealed so a verdict can tell whether it answers this passport. */
export interface RegistryBindingEvidence {
  did: string;
  verification_key_multibase: string;
  status_index?: number;
  status_list?: string;
  registry_did: string;
  key_source: "pinned" | "origin" | "walk";
  checked_at: string;
  status: "pass" | "fail";
  detail: string;
}
/**
 * What the passport's identity is worth.
 *
 * `role-attested` exists because `strong` was awarded under two different rules: with an
 * attestation list the attesting parties themselves have to be vouched for, and without one nothing
 * about their standing is checked. One word for both meant a library caller's "strong" and a
 * federated "strong" were indistinguishable in the output, so the weaker rule gets its own word
 * rather than the same word and a longer sentence (twelfth pass).
 */
export type Strength = "strong" | "role-attested" | "weak";

export interface LayerVerdict {
  layer: LayerKey;
  present: boolean;
  valid: boolean;
  issuer: string | null;
  issuerRole: IssuerRole | null;
  /** Derived from who signed, never from what the credential says about itself. */
  trust: TrustLevel | null;
  /** Where this credential's revocation state can be checked, if anywhere. */
  credentialStatus: CredentialStatus | null;
  credentialId: string | null;
  issuedAt: string | null;
  expiresAt: string | null;
  /**
   * The age in seconds of the oldest status list this layer was checked against, when one was
   * checked. Reported so a verdict can print it: the verifier measured it either way, and a verdict
   * that hides it cannot be read for freshness (twelfth pass).
   */
  statusListAgeSeconds?: number;
  checks: CheckResult[];
  errors: string[];
}

/**
 * What this verification rested on, as facts rather than adjectives.
 *
 * The verdict says how strong a passport is; this says what the strength was measured against, and
 * every field is a number, a set or a source - never a judgement about whether it is enough. A
 * verdict that cannot say which policy produced it is a verdict about nobody, and a report that
 * says "strong" without this leaves an operator unable to tell a passport checked against four
 * anchors from one checked against a single registry that the passport itself named (twelfth pass).
 *
 * Sources are named where the value came from: `operator` for the registry's own configuration,
 * `caller` for something the caller passed, `walk-reached` for a set the verifier derived from the
 * chain it walked, `none` for a policy that was not set at all. A source that is a claim rather
 * than a measurement says so: `caller-asserted: own-list` is a string the caller wrote, unlike
 * `anchors`, which is what the verifier was given and used.
 */
/** The policy a verification that could not start reports: nothing was used, and it says so. */
function emptyPolicy(options: { maxStatusListAgeSeconds?: number; attestedIssuers?: ReadonlySet<string> }): VerifyPolicy {
  return {
    anchors: [],
    chain_depth_allowed: null,
    accepted_vouchers: null,
    accepted_attesters: { source: "none", set: [] },
    attested_issuers_supplied: options.attestedIssuers !== undefined,
    freshness: { max_age_seconds: options.maxStatusListAgeSeconds ?? null, oldest_list_age_seconds: null },
    rollback_memory: { seen_list_serials: null },
    revocation_paths: { local_list: false, status_lists: false, feed: false },
    trusted_card_source: "caller-asserted: none",
    status_lists_skipped: false,
  };
}

export interface VerifyPolicy {
  /** The registries this verifier chose to trust, by DID. Empty for an offline verification. */
  anchors: string[];
  /** How far the walk was allowed to go, or null when there was no walk. */
  chain_depth_allowed: number | null;
  /**
   * The vouchers whose word counts, and where that set came from. On the federated path the default
   * is the registries the walk reached, which means the set that judges vouchers is derived from the
   * walk it judges; that is reported here rather than left implicit.
   */
  accepted_vouchers: { source: string; set: string[] } | null;
  /** The attesters whose word counts for `accepted`, and who chose that set. */
  accepted_attesters: { source: string; set: string[] };
  /** Whether the caller supplied an attestation list at all. False means `strong` was not available. */
  attested_issuers_supplied: boolean;
  /** The freshness policy applied and the oldest list age measured, in seconds. Null policy means none was set. */
  freshness: { max_age_seconds: number | null; oldest_list_age_seconds: number | null };
  /** How many issuers' list serials this verifier remembers, or null when it remembers none. */
  rollback_memory: { seen_list_serials: number | null };
  /**
   * Which revocation paths ran. A path that did not run is false, not "unclear". The feed is one of
   * them: a verifier configured with a feed and given a readable, forward, fresh one has consulted a
   * revocation source, and the verdict says so here rather than leaving a relying party to read it out
   * of a check id.
   */
  revocation_paths: { local_list: boolean; status_lists: boolean; feed: boolean };
  /** Where the cards came from, as the caller stated it: a claim, printed as one. */
  trusted_card_source: string;
  /** True when a credential declared a status list and the list was not checked. */
  status_lists_skipped: boolean;
}

/**
 * How long a verdict may be used after it was reached (SPEC §8.2).
 *
 * A verdict is an answer about a moment: which layers verified, and whether each credential's
 * status was active at that moment. It says nothing about how long that answer stays true, and a
 * status list can change a minute later. Without a stated window, a stored verdict reads exactly
 * like a fresh one.
 */
export interface VerdictWindow {
  /** When the verification ran. */
  checked_at: string;
  /** How long this answer may be relied on, in seconds. */
  max_age_seconds: number;
  /** `checked_at` plus `max_age_seconds`: the instant after which the verdict is unusable. */
  valid_until: string;
  /** How far this verifier's clock may trail `checked_at` and still call the verdict usable. */
  clock_skew_seconds: number;
  /** `checked_at` minus `clock_skew_seconds`: the earliest instant the verdict may be used. */
  not_before: string;
  /** Where the window came from: the caller's option, or this implementation's default. */
  basis: "default" | "caller";
}

/**
 * The window a verdict gets when the caller states none.
 *
 * Sixty seconds is the registry's own status-list refresh default: a stored verdict should not be
 * relied on past the point where the registry itself would have republished the list it read. A
 * caller who needs a different window says so (`maxVerdictAgeSeconds`), and the verdict records
 * which of the two it got.
 */
export const DEFAULT_VERDICT_MAX_AGE_SECONDS = 60;

/**
 * How far a reader's clock may sit behind `checked_at` before the verdict is refused.
 *
 * A window with only an upper bound is a one-way door: a clock that steps backwards puts `now`
 * before `checked_at`, the upper bound is still satisfied, and a verdict from last week becomes
 * usable again. Thirty seconds is enough for honest skew between two machines and far short of the
 * step a clock correction makes.
 */
export const DEFAULT_VERDICT_CLOCK_SKEW_SECONDS = 30;

/**
 * Whether a verdict may still be used at `now`.
 *
 * A verdict with no window is **not** usable: an artifact that cannot say how long it is good for
 * cannot be relied on at all, and treating a missing window as "assume fresh" is how a verdict from
 * last week answers today's question.
 */
export function verdictUsable(
  verdict: { verdict_window?: VerdictWindow | null } | null | undefined,
  now: Date = new Date(),
): boolean {
  return verdictWindowProblem(verdict, now) === null;
}

/**
 * Why a verdict cannot be used at `now`, or `null` when it can.
 *
 * Two bounds, not one. `valid_until` stops a verdict being used after its moment has passed;
 * `not_before` stops it being used before that moment arrived, which is what a clock that steps
 * backwards would otherwise allow.
 */
export function verdictWindowProblem(
  verdict: { verdict_window?: VerdictWindow | null } | null | undefined,
  now: Date = new Date(),
): string | null {
  const window = verdict?.verdict_window;
  if (!window || typeof window.valid_until !== "string") {
    return "the verdict states no usable-until window, so it cannot be used: verify the passport again rather than trusting an answer of unknown age";
  }
  const until = Date.parse(window.valid_until);
  const checkedAt = Date.parse(window.checked_at);
  const statedNotBefore = typeof window.not_before === "string" ? Date.parse(window.not_before) : NaN;
  const skew = Number.isFinite(window.clock_skew_seconds) && window.clock_skew_seconds >= 0
    ? window.clock_skew_seconds
    : DEFAULT_VERDICT_CLOCK_SKEW_SECONDS;
  // A verdict written before `not_before` existed still gets the lower bound, from its own
  // `checked_at`: the check must not depend on the stored artifact having the new field.
  const notBefore = Number.isFinite(statedNotBefore)
    ? statedNotBefore
    : Number.isFinite(checkedAt) ? checkedAt - skew * 1000 : NaN;

  if (Number.isFinite(notBefore) && now.getTime() < notBefore) {
    return `this verdict was reached at ${window.checked_at} and cannot be used before ${new Date(notBefore).toISOString()}; the clock reading ${now.toISOString()} is behind it, so verify the passport again`;
  }
  if (!Number.isFinite(until) || now.getTime() > until) {
    return `this verdict was reached at ${window.checked_at} and was usable until ${window.valid_until}; it cannot be used at ${now.toISOString()}: verify the passport again`;
  }
  return null;
}

/**
 * Refuse a verdict that is past its window, for callers that store one and use it later.
 *
 * This throws rather than returning a flag because the caller's next step is always to verify
 * again, and a boolean that a caller forgets to check is the bug this exists to prevent.
 */
export function assertVerdictUsable(
  verdict: { verdict_window?: VerdictWindow | null } | null | undefined,
  now: Date = new Date(),
): void {
  const problem = verdictWindowProblem(verdict, now);
  if (problem === null) return;
  throw new PassportError(problem);
}

export interface VerifyResult {
  status: VerifyStatus;
  valid: boolean;
  /**
   * Where the key that checked the registry binding came from: `pinned` when the caller supplied it, `origin` when
   * it was fetched from the registry the caller named, absent when no binding was checked.
   */
  registry_binding_key_source?: "pinned" | "origin";
  strength: Strength;
  /** One line a person can read: what the passport is worth and why. */
  headline: string;
  /** Why the passport is strong or weak, in plain words. */
  strengthReasons: string[];
  /**
   * The human behind the agent (§12.10): who the owner is, which member named it, and whether a
   * configured provider attested that the owner is a real person.
   *
   * Present on every verdict, because "nobody verified this owner" and "no owner was named" are
   * different facts and a relying party that cannot tell them apart will treat the two the same.
   */
  owner?: {
    did: string | null;
    source: OwnerSource;
    verified: boolean;
    provider: string | null;
    assurance: string | null;
  };
  /**
   * Which rule awarded `strong`, when it was awarded. Two rules exist and they are not the same
   * strength: with `attestedIssuers` the attesting parties themselves have to be vouched for by a
   * party the verifier accepts; without it, "attested" is all that was checked. A verdict that says
   * `strong` without saying which rule produced it reads the same for both (twelfth pass).
   */
  strengthRule: "attested-issuers" | "role-attested-only" | null;
  /**
   * The freshness policy this verifier applied and the oldest list age it measured, as numbers.
   *
   * `maxAgeSeconds: null` means no policy was set, which is a fact about the verification, not a
   * judgement about it: the age is printed either way and the operator decides whether it is
   * acceptable (twelfth pass).
   */
  freshness: { maxAgeSeconds: number | null; oldestListAgeSeconds: number | null };
  /**
   * How long this answer may be used, and where that came from.
   *
   * A field rather than a sentence in the report, because a caller that stores a verdict needs a
   * machine-checkable instant to refuse it at (`assertVerdictUsable`), and because "stale" and
   * "unusable" have to be different words: an expired verdict is refused, not annotated.
   */
  verdict_window: VerdictWindow;
  /** What this verification rested on: the counts and sources behind the verdict. */
  policy: VerifyPolicy;
  /**
   * Whether any revocation path ran and passed: a local list, a status list, or the feed.
   *
   * A relying party's minimum policy is a field, not a sentence: `status` says `valid-unchecked` when
   * nothing was consulted, and this says the same thing as a boolean so a caller can refuse a verdict
   * without parsing a word or hunting for a check id. False is not "unknown"; it is "not consulted".
   */
  revocation_consulted: boolean;
  /**
   * How verification ran when the caller said what state its services were in (R-097).
   *
   * Absent when the caller passed no `serviceState`: a verifier that says nothing about the world is
   * not told anything about it either, and the verdict is exactly what it always was. Present, it
   * names the mode - full, degraded or refused - and what was reduced to get there.
   */
  degradation?: {
    mode: DegradationPlan["mode"];
    usable: boolean;
    revocationAgeSeconds: number | null;
    ran: string[];
    skipped: { check: string; why: string }[];
    headline: string;
  };
  /** Authenticated signers, for relying-party policy. A pass label alone carries no signer provenance. */
  quorum?: ThresholdVerdict;
  checks: CheckResult[];
  errors: string[];
  subject: {
    did: string;
    agent_name: string | null;
    agent_version: string | null;
    creator_did: string | null;
  } | null;
  layers: LayerVerdict[];
  /** Derived reading of the completion attestations the passport carries. */
  work: WorkRecordVerdict;
  /**
   * The capability list C2 carries, and the trust of the layer that stated it.
   *
   * A field rather than only a check row, for the same reason the work record is one: a relying
   * party's policy needs to ask "may this agent refund 5000", and that question is answered against
   * the limits the passport states, never against a limit the request brings with it.
   */
  capabilities: CapabilityReading;
  /**
   * The registry this passport names as its DID's home, when its own C1 credential says so.
   * Offline verification only reads the claim; federation is what checks the registry.
   */
  homeRegistry: string | null;
  passportHash: string | null;
  issuedAt: string | null;
  validUntil: string | null;
}

export interface VerifyOptions {
  /**
   * The registry's suspension register, as it serves it (R-099, §12.59).
   *
   * The status list carries one bit per DID and this registry sets it for a revocation, a deactivation and a
   * sanction alike. With the register a verifier names a suspension and what it rests on; without one it
   * refuses and says it cannot tell why, which is the honest answer rather than a guess at the bit.
   */
  suspensionRegister?: string;
  /** The key to check the register against: the registry's card, resolved by the caller. */
  suspensionRegisterKeyJwk?: Record<string, unknown>;
  /** The registries this verifier accepts a register from. */
  suspensionRegistries?: string[];
  /** How long this verdict may be relied on, in seconds. Default: DEFAULT_VERDICT_MAX_AGE_SECONDS. */
  maxVerdictAgeSeconds?: number;
  revocations?: RevocationList | null;
  /**
   * Cards the verifier got from a source it trusts, by DID. What makes them trusted is
   * `trustedCardSource`: a map alone says nothing about where the bytes came from, and a caller
   * that echoes the passport's own cards into this map has not added a source.
   */
  trustedCards?: Record<string, string>;
  /**
   * The registry attestations the verifier holds, by the DID each speaks about, each with the registry
   * card that lets its signature be checked.
   *
   * This is what a role is worth: a credential naming `guild` is the signer's claim about itself, and
   * only the registry that holds that DID can say it is registered in that role. A card file from
   * `card fetch` carries both, so a verifier that fetched the card has what it needs.
   */
  roleAttestations?: Record<string, { attestation: string; registryCard: string }>;
  /**
   * The home registries this verifier holds a key for, by DID, so a registry binding can be checked.
   *
   * A binding is only worth the key it is checked against: a map the caller filled from the passport's own
   * bytes is not a pin, and a registry that is not in this map is one this verifier cannot check, which the
   * verdict says rather than assuming.
   */
  registryBindingKeys?: Record<string, Record<string, unknown>>;
  /**
   * Read the home registry's key from the card served at the origin the caller named, when no key is pinned.
   *
   * A pinned key is the strong form and needs no network. This is the weaker one, and it is only honest when the
   * caller says so: the trust then rests on TLS to an origin the person chose, which is why the verdict records
   * which of the two it used rather than leaving a reader to guess. (SECURITY: F1, F5)
   */
  registryBindingKeysFromCard?: boolean;
  /**
   * Cards this verifier fetched itself from the origin it named, by DID.
   *
   * Separate from `trustedCards` and from `passport.issuers` on purpose: a card that arrived with the passport is
   * the presenter's word, and one the caller fetched over TLS from a registry it chose is the caller's.
   */
  registryCards?: Record<string, string>;
  /**
   * Fetch the home registry's binding for this DID, for a passport that carries none.
   *
   * The registry is the party that accepted the key, so it can be asked. A null answer means the registry holds no
   * binding for this identifier; a throw means it could not be reached, which the verdict reports as its own reason.
   */
  registryBindingFetcher?: (input: { did: string; homeRegistry: string }) => Promise<string | null>;
  /**
   * A binding check another verifier already ran, sealed so this one can tell what it was about.
   *
   * The federated walk checks the home registry's binding while it is out there - it holds the card and it fetched the
   * statement - and this is how that answer reaches the verdict instead of the same question being asked twice. What
   * makes it usable is the seal: it names the identifier, the key, the index and the list it was about, the registry
   * that signed, where that registry's key came from, and when. A result about another DID or another key is refused
   * by name rather than read as if it were about this passport. (SECURITY: F1, F5)
   */
  registryBindingEvidence?: RegistryBindingEvidence;
  /**
   * Whether this verdict is expected to have a checkable registry binding. True by default.
   *
   * It is false in exactly one place: a registry deciding whether to *admit* a passport. The binding is what the
   * registry issues once it holds the record, so requiring one before admission is a closed loop - the DID is not in
   * the register yet, and `GET /did/seshat/<id>/binding` answers 404 for it. Every other caller, including this
   * registry's own `/verify`, leaves it true, and a skipped binding there is not a valid verdict. (SECURITY: F1, F5)
   */
  expectRegistryBinding?: boolean;
  /**
   * Where the cards in `trustedCards` came from. Required for them to count: a card is worth what
   * its source is worth, so a caller must name the source rather than let membership in a map
   * stand in for one (INTEROP report, docs-versus-code lens 1). Absent means the cards are the
   * presenter's word, whatever map they arrived in.
   */
  trustedCardSource?: "registry-record" | "own-list";
  /**
   * Group keys this verifier accepts for a FROST quorum, by multibase, with their threshold and
   * retirement state.
   *
   * Configuration, never the passport: a group key declared by the passport it attests would vouch
   * for itself, and `passport_meta.threshold` is bearer-controlled and outside `passport_hash`, so
   * the k and n a verdict reports come from here. A verifier that accepts no group keys refuses
   * every FROST envelope, which is the right default for one that has never been told which groups
   * it trusts.
   */
  quorumGroups?: Record<string, { k: number; n: number; retired_at?: string | null }>;
  /**
   * Where to fetch status lists from. When a credential declares one and this is absent,
   * verification fails: an unchecked credential is not a clean one.
   */
  statusLists?: StatusListFetcher | null;
  /** Downgrade a missing status list from a failure to a skipped check. Off by default. */
  allowUncheckedRevocation?: boolean;
  /**
   * Layers whose credential this verifier will accept from the agent itself (R-034).
   *
   * The papers give C2 to a guild or a platform, C3 to a guard, C4 to a registry, and so on. A
   * credential the subject signs for one of those layers is the agent's own account of itself in a
   * role it cannot hold, so the default refuses it and names the layer and the rule. Naming a layer
   * here is a deployment saying it knows that and accepts it - an early deployment with no guild
   * yet, or a test of some other rule. The verdict records which layers were accepted this way.
   */
  allowSelfIssuedLayers?: LayerKey[];
  /**
   * The revocation feed this verifier is configured with (R-037).
   *
   * When this is present the feed is consulted on every verification and an unreadable, backwards or
   * stale feed fails the check rather than skipping it: a skipped check reads as a clean passport, and
   * a verifier that cannot be made to look is the same as no revocation at all. Absent means the
   * verifier is not configured for the feed, which is a different statement from having read it.
   */
  revocationFeed?: FeedConsultation;
  /**
   * Read the envelope as a presentation: a subset of layers, each possibly with claims kept back.
   * `passport-hash` and `meta-consistency` are recorded as skipped rather than checked, because a
   * presentation does not carry every layer and cannot reproduce the passport's hash. Used by
   * `verifyPresentation`, not by `seshat verify`.
   */
  presentation?: boolean;
  /** Allow a layer to arrive with claims kept back. Only a presentation may. */
  allowPartialDisclosure?: boolean;
  /**
   * Do not check a credential's status list when it names an authority this verifier did not
   * expect - a passport with no declared home, so the presenter chose the list. Off by default:
   * the subject would be choosing who may revoke it. When set, the check is recorded as `skipped`,
   * not `pass`, and the passport's status becomes `valid-unchecked`.
   *
   * The name says what it does. It was `allowPresenterChosenStatusList`, which read as "accept a
   * list I did not expect" and meant "do not check the list at all", so an operator reading the
   * flag would not go looking for a skip (twelfth pass, restated finding).
   */
  allowUncheckedStatusList?: boolean;
  /**
   * The registries this verifier knows, by DID: its own, and the ones it trusts. A passport that
   * declares no home registry is still checkable when its status list is published by one of
   * these. Empty by default, and then a passport with no declared home does not verify.
   */
  knownRegistries?: string[];
  /**
   * This verifier's freshness policy for status lists, in seconds: a list issued longer ago
   * than this is refused even if the list itself has not expired. Unset by default, which
   * leaves the list's own `exp` as the only limit. This is the policy layer's job, so it is
   * the verifier's choice and never the issuer's.
   */
  maxStatusListAgeSeconds?: number;
  /**
   * What this verifier knows about the services it depends on (R-097).
   *
   * Pass it and the verdict says at what level verification ran: `full` when the registry answered,
   * `degraded` when it did not and the pinned revocation evidence is still inside
   * `maxRevocationAgeSeconds`, and `refused` when it is not. Leave it out and nothing changes: no
   * mode is claimed, no check is added, and the verdict is what it was before this option existed.
   */
  serviceState?: {
    /** Whether the registry answered at all. */
    registryReachable: boolean;
    /** The instant of the revocation evidence this verifier holds, or null when it holds none. */
    revocationAsOf: string | null;
    /** How old that evidence may be before it stops being evidence. */
    maxRevocationAgeSeconds: number;
  };
  /**
   * The highest status-list serial seen from each issuer DID. Keep one map across verifications:
   * a replayed older list is only detectable against what was seen before.
   */
  seenListSerials?: Map<string, number>;
  /**
   * The issuers some registry holds a valid vouch for. When given, `strong` also requires every
   * attesting issuer to be in it: being on file is `known`, and a known issuer is not attested
   * (SPEC 14.5). Left unset, offline behaviour is unchanged: no registry, no vouches to consult.
   */
  attestedIssuers?: ReadonlySet<string>;
  /**
   * Attestations the verifier holds from the counterparties' own records. They are never
   * counted for this passport; they exist so that an attestation loop — A vouches for B and B
   * vouches for A — is visible, which one passport alone cannot show.
   */
  counterpartAttestations?: string[];
  now?: Date;
  clockSkewSeconds?: number;
  /**
   * Whether a C7 live layer must be at most five minutes old. **Default: yes.**
   *
   * A live layer that is stale is not live, and a passport carrying one should not read as valid
   * because nothing looked: the check costs no network call, only a timestamp comparison, so the
   * offline path is untouched by turning it on. A caller that deliberately verifies an archived
   * passport sets this to `false`, and the verdict reports `live-freshness` as `skipped` with the
   * reason, so the absence of the check is visible rather than implied.
   */
  requireFreshLive?: boolean;
  /**
   * The owner's own passport, when the verifier has it, so the owner link can be walked (§12.10).
   *
   * Without it the link is reported and not verified: an agent whose owner nobody supplied still
   * verifies, and the verdict says what it could not check.
   */
  ownerPassport?: PassportEnvelope | null;
  /** The identity providers this verifier accepts, from its own configuration. */
  identityProviders?: Record<string, string>;
  /**
   * The authorities this verifier accepts as able to accredit a role (§12.13), by DID, each with the
   * card it holds. Empty means roles are claims, which is what they were before this existed.
   */
  roleAuthorities?: Record<string, string>;
  /** When true, a role that no named authority accredited fails the passport rather than being reported. */
  requireRoleAccreditation?: boolean;
  /** Handlers for published extensions (§12.14), by `name@version`. Anything unhandled is reported. */
  extensionHandlers?: Record<string, ExtensionHandler>;
  /** Extensions this verifier's policy requires. An unhandled or absent one fails the passport. */
  requireExtensions?: readonly string[];
  /** Cards for the trust signers whose certificates this verifier accepts (§12.15), by DID. */
  trustIssuers?: Record<string, string>;
  /**
   * The caller's minimum policy for revocation: refuse a passport whose revocation was not
   * actually checked, rather than reporting it as `valid-unchecked`.
   *
   * `valid-unchecked` is the honest word for a verdict where nothing was checked, and a relying
   * party that will not accept that has no way to say so at verification time - it could only
   * refuse the word afterwards, which is a policy decision about a verdict it has already been
   * handed. Set this and the `revocation` check fails by name instead, so the verdict is invalid
   * and the report says which requirement was not met.
   */
  requireRevocationChecked?: boolean;
}

export const LIVE_FRESHNESS_SECONDS = 5 * 60;

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function humanDuration(seconds: number): string {
  const abs = Math.abs(seconds);
  if (abs < 90) return `${Math.round(abs)}s`;
  if (abs < 90 * 60) return `${Math.round(abs / 60)}m`;
  if (abs < 48 * 3600) return `${Math.round(abs / 3600)}h`;
  return `${Math.round(abs / 86400)}d`;
}

interface LayerContext {
  subjectC1: C1CoreIdentity | null;
  /** The home registry the passport's own C1 names, if any. */
  homeRegistry: string | null;
  /** Issuers whose card came with the passport rather than from a source this verifier trusts. */
  presenterCards: Set<string>;
  issuerCards: Record<string, string>;
  /** Every DID whose card this verification can see, including the subject's own. */
  cards: Record<string, string>;
  /** Where the caller said its `trustedCards` came from, if it said. */
  trustedCardSource?: "registry-record" | "own-list";
  /**
   * The registry attestations the verifier holds, by the DID each one speaks about: the registry's
   * own signed statement of what it registered that DID as. A card proves a key; this is the only
   * artefact that says the key belongs to a party holding the role a layer requires.
   */
  roleAttestations?: Record<string, { attestation: string; registryCard: string }>;
}

/** Resolve the public key a credential's kid names: the subject's own archive, or an issuer card's. */
/**
 * The key a layer credential names, resolved from a card that has to prove itself.
 *
 * A card is somebody's C1 credential, and the only thing a `did:seshat` card can prove is that
 * the key inside it produced it. So it is verified as a credential — signature against the key
 * its own archive names — before a single byte of it is used to check a layer. Without that,
 * the card is attacker-chosen material: the DID in it, the key in it, and therefore the key the
 * layer signature is checked against (SECURITY-REVIEW §1).
 */
async function resolveSignerKey(
  ctx: LayerContext,
  kid: string,
  issuerDid: string,
  /** The instant the credential was signed. A key retired after that instant still signed it, so
   * judging retirement by the wall clock would refuse every credential a rotated key ever signed
   * (INTEROP report, docs-versus-code lens 2). */
  at?: Date,
): Promise<{ publicKeyMultibase: string; keyId: string } | { error: string }> {
  let did: string;
  let fragment: string;
  try {
    ({ did, fragment } = parseKeyId(kid));
  } catch (error) {
    return { error: error instanceof Error ? error.message : "kid is malformed" };
  }
  if (did !== issuerDid) {
    return { error: `kid names ${did} but iss is ${issuerDid}` };
  }

  let card: C1CoreIdentity | null = null;
  if (did === ctx.subjectC1?.did) {
    card = ctx.subjectC1;
  } else {
    // The card the verifier chose wins over the card the passport shipped. A passport that ships a
    // forged card for a DID the verifier holds a real card for is verified against the real card,
    // so the attacker's signature fails: naming a DID is not what lifts the cap, the card the
    // verifier holds is (SECURITY-REVIEW-DOCS 1).
    const cardCredential = ctx.cards[did] ?? ctx.issuerCards[did];
    if (!cardCredential) {
      // An outsider reading this line is holding a passport with a layer it cannot check, and the fix is not
      // obvious from "no card": the card is the issuer's own C1, a registry serves it at /card/<did>, and
      // --trusted-cards is where a verifier puts it. Naming the next step is the difference between a refusal and
      // a dead end.
      return {
        error: `no issuer card for ${did}, so its key cannot be resolved offline: pass --trusted-cards with that issuer's card, or fetch it from the registry that holds that DID, which serves it at GET /card/<did>`,
      };
    }
    const verified = await verifyRegistryCard(cardCredential, did);
    if (!verified.valid || verified.card === null) {
      return {
        error: `the issuer card for ${did} does not verify, so its key cannot be trusted: ${verified.errors.join("; ")}`,
      };
    }
    card = verified.card.payload;
  }

  const record = findKey(card, fragment, { at: at ?? new Date() });
  if (!record) {
    // Name the reason. "Not in the archive" was printed for a key that was there and revoked, which
    // sends a reader looking for the wrong thing (ninth pass, the revoked-key finding).
    const refusal = keyRefusal(card, fragment, { at: at ?? new Date() });
    return {
      error:
        refusal === null
          ? `key ${fragment} is not usable for ${did}`
          : `${describeKeyRefusal(fragment, refusal, did)}${at ? ` (judged at ${at.toISOString()})` : ""}`,
    };
  }
  return { publicKeyMultibase: record.public_key_multibase, keyId: record.key_id };
}

async function verifyLayerCredential(
  ctx: LayerContext,
  layer: LayerKey,
  credential: string,
  subjectDid: string,
  options: {
    now: Date;
    skew: number;
    statusFetcher?: StatusListFetcher | null;
    statusCache?: Map<string, StatusListVerdict>;
    /**
     * The highest status-list serial this verifier has seen from each issuer DID. Passing a map
     * that outlives one verification is what makes a replayed list detectable; without it a
     * verifier still refuses a list that carries no serial at all.
     */
    seenListSerials?: Map<string, number>;
    allowUncheckedRevocation?: boolean;
    /** A presentation may keep claims back; a passport may not. */
    allowPartialDisclosure?: boolean;
    allowUncheckedStatusList?: boolean;
    /** Layers whose credential this verifier accepts from the subject itself (R-034). */
    allowSelfIssuedLayers?: LayerKey[];
    knownRegistries?: { has(did: string): boolean };
    maxStatusListAgeSeconds?: number;
  },
): Promise<LayerVerdict> {
  const verdict: LayerVerdict = {
    layer,
    present: true,
    valid: false,
    issuer: null,
    issuerRole: null,
    trust: null,
    credentialStatus: null,
    credentialId: null,
    issuedAt: null,
    expiresAt: null,
    checks: [],
    errors: [],
  };
  const pass = (id: string, detail: string) => verdict.checks.push({ id, status: "pass", detail });
  const fail = (id: string, detail: string) => {
    verdict.checks.push({ id, status: "fail", detail });
    verdict.errors.push(`${id}: ${detail}`);
  };
  const skip = (id: string, detail: string) => verdict.checks.push({ id, status: "skipped", detail });

  let header: Record<string, unknown>;
  let payload: LayerCredentialPayload;
  // A selective layer travels as an SD-JWT: the signature is over the issuer's JWT, and the claims
  // the issuer made disclosable live in the disclosures beside it. Materialising puts them back, so
  // every check below reads the layer the issuer signed rather than the part of it that arrived.
  let materialized: ReturnType<typeof materializeSdLayer>;
  try {
    materialized = materializeSdLayer(credential);
    header = decodeCredentialHeader(materialized.signed);
    payload = materialized.payload;
  } catch (error) {
    fail("format", error instanceof PassportError ? error.message : "unreadable credential");
    return verdict;
  }

  if (materialized.selective) {
    if (materialized.problems.length > 0) {
      fail("sd-format", materialized.problems.join("; "));
      return verdict;
    }
    // A passport carries every disclosure of a layer it presents: a claim the holder kept back
    // cannot be checked, and a layer that cannot be checked is not verified. Presentations, where
    // keeping a claim back is the point, are verified by their own path.
    if (materialized.hidden.length > 0) {
      if (options.allowPartialDisclosure) {
        // A presentation is where keeping a claim back is the point. The claims that were shown are
        // still held to `sd-required` and to every check below; what is lost is `layer-hash`, which
        // cannot be recomputed from a subset and is recorded as skipped for that reason.
        skip("sd-digests", `${materialized.hidden.length} claim(s) kept back, as a presentation may`);
      } else {
        fail(
          "sd-digests",
          `${materialized.hidden.length} claim(s) were kept back: a passport must carry every disclosure of a layer it presents`,
        );
        return verdict;
      }
    } else {
      pass("sd-digests", `every disclosure resolves into ${layer}, and none was kept back`);
    }
  }

  verdict.issuer = typeof payload.iss === "string" ? payload.iss : null;
  verdict.credentialId = typeof payload.jti === "string" ? payload.jti : null;
  verdict.issuedAt = isoOrNull(payload.iat);
  verdict.expiresAt = isoOrNull(payload.exp);
  verdict.issuerRole =
    typeof payload.seshat?.issuer_role === "string" && (ISSUER_ROLES as readonly string[]).includes(payload.seshat.issuer_role)
      ? payload.seshat.issuer_role
      : null;

  if (header.alg !== "EdDSA") {
    fail("format", `header alg is ${JSON.stringify(header.alg)}; only EdDSA is accepted`);
    return verdict;
  }
  if (typeof header.kid !== "string") {
    fail("format", "header has no kid");
    return verdict;
  }
  if (payload.seshat?.layer !== layer) {
    fail("layer-match", `credential is for ${JSON.stringify(payload.seshat?.layer)}, stored as ${layer}`);
    return verdict;
  }
  pass("format", "compact JWS, alg=EdDSA");

  if (typeof payload.iss !== "string" || !isDidSeshat(payload.iss)) {
    fail("issuer", "iss must be a did:seshat identifier");
    return verdict;
  }
  // "seshat.home_registry, when present, MUST be a did:seshat identifier" (SPEC 4.1). A string that is
  // not one is a claim nothing can check, and the registry-binding check would read it as a home it
  // could never reach (SECURITY-REVIEW-DOCS 12).
  const declaredHome = (payload.seshat as { home_registry?: unknown } | undefined)?.home_registry;
  if (declaredHome !== undefined && declaredHome !== null && (typeof declaredHome !== "string" || !isDidSeshat(declaredHome))) {
    fail("issuer", `seshat.home_registry must be a did:seshat identifier when it is present, got ${JSON.stringify(declaredHome)}`);
  }
  if (verdict.issuerRole === null) {
    fail("issuer-role", `seshat.issuer_role must be one of ${ISSUER_ROLES.join(", ")}`);
  } else {
    const mandated = MANDATED_ROLES[layer];
    // R-034. The papers give this layer to a party other than the agent, and a credential the
    // subject signs for it is the agent's own account of itself wearing a role it cannot hold: a
    // verifier that accepts one has let the subject choose who speaks for it. Refused by default,
    // naming the layer and the rule. `allowSelfIssuedLayers` is how a deployment that means to
    // accept one says so - an early deployment with no guild, a fixture, a test of another rule.
    const selfIssued = payload.iss === subjectDid && !mandated.includes("agent");
    const accepted = selfIssued && (options.allowSelfIssuedLayers?.includes(layer) ?? false);
    if (selfIssued && !accepted) {
      fail(
        "issuer-role",
        `claims role "${verdict.issuerRole}"; ${layer} is mandated to ${mandated.join(" or ")}, and the subject signed it. A credential the agent issues for this layer is its own account of itself, so this verifier refuses it (R-034). A verifier that means to accept one names ${layer} in allowSelfIssuedLayers`,
      );
    } else if (accepted) {
      pass(
        "issuer-role",
        `claims role "${verdict.issuerRole}"; ${layer} is mandated to ${mandated.join(" or ")} and the subject signed it, which this verifier accepts for this layer (allowSelfIssuedLayers)`,
      );
    } else {
      pass(
        "issuer-role",
        `claims role "${verdict.issuerRole}"; this layer is mandated to ${mandated.join(" or ")}`,
      );
    }
  }

  const resolved = await resolveSignerKey(
    ctx,
    header.kid,
    payload.iss,
    isDateSeconds(payload.iat) ? new Date(payload.iat * 1000) : undefined,
  );
  if ("error" in resolved) {
    fail("issuer-key", resolved.error);
    return verdict;
  }
  pass("issuer-key", `signed by ${payload.iss}#${resolved.keyId}`);

  try {
    await compactVerify(materialized.signed, publicJwkFromMultibase(resolved.publicKeyMultibase), { algorithms: ["EdDSA"] });
    pass("signature", "signature verifies against the archived key");
  } catch {
    fail("signature", "signature does not verify against the key named by kid");
    return verdict;
  }

  if (payload.sub !== subjectDid) {
    fail("subject-binding", `sub is ${JSON.stringify(payload.sub)} but the passport subject is ${subjectDid}`);
  } else {
    pass("subject-binding", "sub matches the passport subject");
  }

  const recomputed = hashOf(payload.layer);
  if (materialized.hidden.length > 0) {
    skip("layer-hash", "claims were kept back, so the layer cannot be recomputed from what arrived");
  } else if (payload.seshat.layer_hash !== recomputed) {
    fail("layer-hash", `layer_hash ${String(payload.seshat.layer_hash)} does not match the payload (${recomputed})`);
  } else {
    pass("layer-hash", `layer_hash ${recomputed.slice(0, 16)}… matches the payload`);
  }

  // R-034: nobody may re-sign someone else's attestation and keep its standing.
  const derived = payload.seshat.derived_from;
  if (derived && derived.issuer !== payload.iss) {
    fail(
      "derived-from",
      `credential re-signs content attested by ${derived.issuer}; only that issuer may carry it`,
    );
  } else if (derived) {
    if (derived.layer_hash !== recomputed) {
      fail("derived-from", "derived_from.layer_hash does not match the payload");
    } else {
      pass("derived-from", `re-issued by its own issuer ${derived.issuer}`);
    }
  }

  if (materialized.hidden.length > 0) {
    // A partial layer cannot match the layer schema: the members the holder kept back are missing
    // by construction. That is not a pass - nothing checked those members - and it is not a failure
    // of the layer either. It is recorded as skipped, and `sd-required` is what stops a presentation
    // from hiding a member the verifier needs.
    skip("schema", `${materialized.hidden.length} claim(s) were kept back, so the layer cannot be checked against its schema`);
  } else {
    const schema = validateLayerPayload(layer, payload.layer);
    if (!schema.ok) {
      fail("schema", `layer does not match the schema:\n${formatIssues(schema.issues)}`);
    } else {
      pass("schema", "matches the layer schema");
    }
  }

  const nowSeconds = Math.floor(options.now.getTime() / 1000);
  if (payload.iat !== undefined && !isDateSeconds(payload.iat)) {
    fail("validity-window", "iat is not a date a verifier can read");
  }
  if (!isDateSeconds(payload.exp) || !isDateSeconds(payload.nbf)) {
    fail("validity-window", "credential has no exp/nbf claims");
  } else if (nowSeconds > payload.exp + options.skew) {
    fail("validity-window", `expired ${humanDuration(nowSeconds - payload.exp)} ago at ${verdict.expiresAt}`);
  } else if (payload.nbf > nowSeconds + options.skew) {
    fail("validity-window", `not valid until ${isoText(payload.nbf)}`);
  } else {
    pass("validity-window", `expires ${verdict.expiresAt}`);
  }

  const types = Array.isArray(payload.seshat.type) ? payload.seshat.type : [];
  const context = Array.isArray(payload.seshat.context) ? payload.seshat.context : [];
  if (!types.includes("VerifiableCredential") || !types.includes(CREDENTIAL_TYPE) || !context.includes(VC_CONTEXT)) {
    fail("credential-type", `seshat.type must include VerifiableCredential and ${CREDENTIAL_TYPE}, and seshat.context the VC context`);
  } else {
    pass("credential-type", types.join(", "));
  }

  // Revocation, checked at verification time rather than remembered from issue time.
  const status = payload.credentialStatus ?? null;
  verdict.credentialStatus = status;
  if (!status) {
    skip("status-list", "credential declares no status list");
  } else if (!options.statusFetcher) {
    if (options.allowUncheckedRevocation) {
      skip(
        "status-list",
        `declares ${status.statusListCredential} but no fetcher was supplied; not checked (explicitly allowed)`,
      );
    } else {
      fail(
        "status-list",
        `credential declares the status list ${status.statusListCredential}, but the verifier has no way to reach it: an unchecked credential is not a clean one`,
      );
    }
  } else {
    const result = await checkStatusEntry({
      entry: status,
      fetcher: options.statusFetcher,
      ctx: { cards: ctx.cards, ...(ctx.presenterCards ? { presenterCards: ctx.presenterCards } : {}) },
      subjectDid,
      // Only the subject's own credential is bound to its home registry's list: a layer a guild
      // signed declares the guild's list, which is the guild's business.
      ...(payload.iss === subjectDid ? { homeRegistry: ctx.homeRegistry, subjectCredential: true } : {}),
      issuerDid: payload.iss,
      now: options.now,
      clockSkewSeconds: options.skew,
      ...(options.maxStatusListAgeSeconds !== undefined
        ? { maxAgeSeconds: options.maxStatusListAgeSeconds }
        : {}),
      ...(options.statusCache ? { cache: options.statusCache } : {}),
      ...(options.seenListSerials ? { seenListSerials: options.seenListSerials } : {}),
      ...(options.allowUncheckedStatusList ? { allowUnboundStatusList: true } : {}),
      ...(options.knownRegistries ? { knownRegistries: options.knownRegistries } : {}),
    });
    if (result.state === "valid") pass("status-list", result.detail);
    else if (result.state === "unchecked") skip("status-list", result.detail);
    else fail("status-list", result.detail);
    // The age the verifier already measured, kept so the verdict can print it: a three-second-old
    // list under a one-hour policy and a ten-hour-old list under no policy used to read the same.
    if (typeof result.ageSeconds === "number" && Number.isFinite(result.ageSeconds)) {
      verdict.statusListAgeSeconds = Math.max(verdict.statusListAgeSeconds ?? 0, result.ageSeconds);
    }
  }

  verdict.trust = trustLevelFor({
    layer,
    issuerDid: payload.iss,
    subjectDid,
    issuerRole: verdict.issuerRole ?? "agent",
  });
  // A role named inside a credential is the signer's claim about itself. The registry that holds the
  // signing DID is the party that can say what it is, and it says it in the attestation served with the
  // DID's card: without one, the layer stays `self-claimed-role` however senior the role sounds.
  if (verdict.trust === "self-claimed-role") {
    const held = ctx.roleAttestations?.[payload.iss];
    const attested = held
      ? await verifyRegistryAttestation(held.attestation, { did: payload.iss, registryCard: held.registryCard, now: options.now })
      : null;
    if (
      attested !== null &&
      attested.valid &&
      attested.kind === "issuer" &&
      attested.issuerRole !== null &&
      MANDATED_ROLES[layer].includes(attested.issuerRole)
    ) {
      verdict.trust = "role-attested";
      pass(
        "role-attestation",
        `${String(attested.registryDid)} attests that ${payload.iss} is registered in the ${attested.issuerRole} role this layer requires`,
      );
    } else if (held === undefined) {
      skip(
        "role-attestation",
        `this layer names ${payload.iss} as a ${String(verdict.issuerRole)}, which is its own claim: no registry attestation for it was supplied, so the layer is self-claimed-role and not role-attested (fetch the card with card fetch, which carries the registry's attestation)`,
      );
    } else {
      skip(
        "role-attestation",
        `the registry attestation for ${payload.iss} does not make it a ${MANDATED_ROLES[layer].join(" or ")}: ${attested === null ? "unreadable" : attested.errors.join("; ") || `it is registered as ${String(attested.kind)}/${String(attested.issuerRole)}`}; the layer is self-claimed-role`,
      );
    }
  }
  // A card that came with the passport is the presenter's word. `did:seshat` commits to entropy
  // and not to a key, so nothing binds a card to the DID it names except a source the verifier
  // trusts - which means a presenter-supplied card can carry a signature that checks out and
  // still be nobody's. Such a layer is worth "peer-attested": somebody signed it, and this
  // verifier cannot say who. A card from a trusted source (a registry's record, a verifier's own
  // list, the caller's `trustedCards`) lifts it back to "role-attested".
  const presenterOnly = ctx.presenterCards.has(payload.iss) && payload.iss !== subjectDid;
  if (presenterOnly && (verdict.trust === "role-attested" || verdict.trust === "self-claimed-role")) {
    skip(
      "issuer-card-source",
      `the card for ${payload.iss} came with the passport, and nothing binds a card to a DID except a source the verifier trusts: this layer is worth "peer-attested", not "${verdict.trust}"`,
    );
    verdict.trust = "peer-attested";
  } else if (presenterOnly) {
    pass(
      "issuer-card-source",
      `the card for ${payload.iss} came with the passport; this layer is ${verdict.trust} whatever the card says`,
    );
  } else {
    pass(
      "issuer-card-source",
      `the card for ${payload.iss} came from a source this verifier named (${String(ctx.trustedCardSource)})`,
    );
  }
  verdict.valid = verdict.checks.every((check) => check.status !== "fail");
  return verdict;
}

/**
 * Verify a passport from the file alone: no network, no registry, no issuer callback.
 * Every layer is checked against its own issuer, and the passport's strength is derived
 * from which layers were attested by someone other than the agent.
 */
/**
 * Verify a passport. Total by contract: every input produces a verdict, never a throw.
 *
 * Each check handles the shapes it expects, and this guard covers the ones nobody thought of: a
 * conversion applied to a claim nobody validated is one defect in many places (SECURITY-REVIEW-FUZZ
 * 1), and the next one should be a failed verdict naming the class of error, not a 500 or an exit
 * code that reads as "invalid" to a script that cannot tell a crash from a verdict.
 */
/**
 * Read the capability list out of the C2 layer.
 *
 * The trust reported beside it is the C2 layer's own: a capability stated by a layer nobody
 * independently signed is a self-declaration, and the reading says so rather than flattening the
 * two into one answer.
 */
function capabilitiesOf(doc: PassportEnvelope, layers: LayerVerdict[]): CapabilityReading {
  const c2 = layers.find((layer) => layer.layer === "C2_technical_qualifications");
  const layerTrust = c2?.present === true && c2.valid ? c2.trust : null;
  const credential = doc.credentials?.C2_technical_qualifications;
  if (typeof credential !== "string") return { present: false, layerTrust, entries: [] };
  try {
    const payload = decodeLayerCredential(credential).layer as { capabilities?: unknown };
    if (!Array.isArray(payload.capabilities)) return { present: false, layerTrust, entries: [] };
    return { present: true, layerTrust, entries: payload.capabilities as CapabilityReading["entries"] };
  } catch {
    return { present: false, layerTrust, entries: [] };
  }
}

/** The window a verdict carries, computed once so every path states the same thing. */
function verdictWindowFor(now: Date, options: VerifyOptions): VerdictWindow {
  const stated = options.maxVerdictAgeSeconds;
  const maxAge = stated !== undefined && Number.isFinite(stated) && stated >= 0 ? stated : DEFAULT_VERDICT_MAX_AGE_SECONDS;
  const checkedAt = new Date(Math.floor(now.getTime() / 1000) * 1000);
  return {
    checked_at: checkedAt.toISOString(),
    max_age_seconds: maxAge,
    valid_until: new Date(checkedAt.getTime() + maxAge * 1000).toISOString(),
    clock_skew_seconds: DEFAULT_VERDICT_CLOCK_SKEW_SECONDS,
    not_before: new Date(checkedAt.getTime() - DEFAULT_VERDICT_CLOCK_SKEW_SECONDS * 1000).toISOString(),
    basis: stated === undefined ? "default" : "caller",
  };
}

export async function verifyPassport(
  envelope: PassportEnvelope | string,
  options: VerifyOptions = {},
): Promise<VerifyResult> {
  try {
    return await verifyPassportUnguarded(envelope, options);
  } catch (error) {
    const kind = error instanceof Error ? error.name : "error";
    const reason = `the verifier could not read this passport (${kind}): a claim in it is not shaped the way a verifier can use`;
    return {
      status: "invalid",
      valid: false,
      strength: "weak",
      headline: "INVALID",
      strengthReasons: [],
      strengthRule: null,
      freshness: { maxAgeSeconds: options.maxStatusListAgeSeconds ?? null, oldestListAgeSeconds: null },
      verdict_window: verdictWindowFor(options.now ?? new Date(), options),
      policy: emptyPolicy(options),
    revocation_consulted: false,
      checks: [{ id: "envelope-format", status: "fail", detail: reason }],
      errors: [`envelope-format: ${reason}`],
      subject: null,
      layers: [],
      work: summarizeWorkRecord([]),
      capabilities: NO_CAPABILITIES,
      homeRegistry: null,
      passportHash: null,
      issuedAt: null,
      validUntil: null,
    };
  }
}

/** The `iat` of a compact JWS payload, or undefined when it cannot be read. */
function creatorAttestationIat(jws: unknown): number | undefined {
  if (typeof jws !== "string") return undefined;
  try {
    const payload = JSON.parse(Buffer.from(jws.split(".")[1] ?? "", "base64url").toString("utf8")) as { iat?: unknown };
    return typeof payload.iat === "number" ? payload.iat : undefined;
  } catch {
    return undefined;
  }
}

async function verifyPassportUnguarded(
  envelope: PassportEnvelope | string,
  options: VerifyOptions = {},
): Promise<VerifyResult> {
  const now = options.now ?? new Date();
  const skew = options.clockSkewSeconds ?? 60;
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const pass = (id: string, detail: string) => checks.push({ id, status: "pass", detail });
  const fail = (id: string, detail: string) => {
    checks.push({ id, status: "fail", detail });
    errors.push(`${id}: ${detail}`);
  };
  const skip = (id: string, detail: string) => checks.push({ id, status: "skipped", detail });

  const result: VerifyResult = {
    status: "invalid",
    valid: false,
    strength: "weak",
    headline: "INVALID",
    strengthReasons: [],
    strengthRule: null,
    freshness: { maxAgeSeconds: options.maxStatusListAgeSeconds ?? null, oldestListAgeSeconds: null },
    verdict_window: verdictWindowFor(now, options),
    policy: emptyPolicy(options),
    revocation_consulted: false,
    checks,
    errors,
    subject: null,
    layers: [],
    work: summarizeWorkRecord([]),
    capabilities: NO_CAPABILITIES,
    homeRegistry: null,
    passportHash: null,
    issuedAt: null,
    validUntil: null,
  };

  let doc: PassportEnvelope;
  if (typeof envelope === "string") {
    try {
      doc = JSON.parse(envelope) as PassportEnvelope;
    } catch {
      fail("envelope-format", "passport is not valid JSON");
      return result;
    }
  } else {
    doc = envelope;
  }

  const shell = validateEnvelopeShell(doc);
  if (!shell.ok) {
    fail("envelope-format", `passport file is malformed:\n${formatIssues(shell.issues)}`);
    return result;
  }
  const metaCheck = validatePassportMeta(doc.passport_meta);
  if (!metaCheck.ok) {
    fail("passport-meta", `passport_meta is malformed:\n${formatIssues(metaCheck.issues)}`);
    return result;
  }
  // A check that only speaks when it fails is invisible in a diagnostics list, and SPEC §8 lists
  // `passport-meta` as check 2: a reader counting checks against the specification saw one missing.
  pass("passport-meta", "passport_meta is structurally valid");
  // `revocation_status` is the passport's own claim about itself, and reading it can only ever refuse.
  // A passport that says it is revoked or suspended is refused whatever the status lists say: an
  // agent that declares itself out of service has said so in its own file. A passport that says
  // `active` gains nothing from it - the lists still decide - so this is a one-way check, which is
  // the only shape in which a claim by the subject is safe to read (SPEC §9.2).
  if (doc.passport_meta.revocation_status === "revoked" || doc.passport_meta.revocation_status === "suspended") {
    fail(
      "passport-status",
      `the passport declares itself ${doc.passport_meta.revocation_status}: a passport that says it is out of service is refused, and nothing here reads that claim the other way`,
    );
    return result;
  }
  pass(
    "passport-status",
    "the passport declares itself active, which is its own claim and not a revocation check: the status lists are what decide that",
  );
  // The version says what the file is, so it has to agree with what the file carries: a passport
  // with a selective layer is v0.4 (a v0.3 reader refuses the version rather than reading the layer
  // with its disclosable claims missing), and a passport with none is v0.3.
  const selectiveLayers = Object.values(doc.credentials ?? {}).filter(
    (credential) => typeof credential === "string" && credential.includes("~"),
  ).length;
  if (doc.passport_meta.seshat_version === SESHAT_VERSION_SELECTIVE && selectiveLayers === 0) {
    fail("envelope-format", `passport is version ${SESHAT_VERSION_SELECTIVE} but carries no selective layer`);
    return result;
  }
  if (doc.passport_meta.seshat_version === SESHAT_VERSION && selectiveLayers > 0) {
    fail(
      "envelope-format",
      `passport is version ${SESHAT_VERSION} but carries ${selectiveLayers} selective layer(s): a selective layer must be presented as ${SESHAT_VERSION_SELECTIVE}`,
    );
    return result;
  }
  pass("envelope-format", `Seshat ${doc.passport_meta.seshat_version} passport file`);

  const c1Credential = doc.credentials.C1_core_identity;
  if (typeof c1Credential !== "string") {
    fail("envelope-format", "passport has no C1_core_identity credential");
    return result;
  }
  let subjectC1: C1CoreIdentity;
  // The subject's own status entry, kept from the credential it came in: the registry binding below has to compare
  // the index and the list the passport presents against the ones the registry signed.
  let subjectStatus: CredentialStatus | null = null;
  try {
    const payload = decodeLayerCredential(c1Credential);
    subjectC1 = payload.layer as C1CoreIdentity;
    subjectStatus = payload.credentialStatus ?? null;
  } catch (error) {
    fail(
      "envelope-format",
      `C1 credential is unreadable${error instanceof PassportError ? `: ${error.message}` : ""}`,
    );
    return result;
  }
  if (!isDidSeshat(subjectC1.did)) {
    fail("envelope-format", "C1 does not name a did:seshat subject");
    return result;
  }

  const subjectDid = subjectC1.did;
  result.subject = {
    did: subjectDid,
    agent_name: subjectC1.agent_name ?? null,
    agent_version: subjectC1.agent_version ?? null,
    creator_did: subjectC1.creator_did ?? null,
  };
  result.passportHash = doc.passport_meta.passport_hash;
  result.issuedAt = doc.passport_meta.issued_at;
  result.validUntil = doc.passport_meta.valid_until;

  // The home registry is a claim the subject signs in C1, read once here: the status check and
  // the registry-binding check both need it, and neither should read it differently.
  const homeRegistry = (() => {
    try {
      const home = (decodeLayerCredential(c1Credential).seshat as { home_registry?: unknown }).home_registry;
      return typeof home === "string" ? home : null;
    } catch {
      return null;
    }
  })();
  // Cards that came with the passport are the presenter's word: a `did:seshat` identifier commits
  // to entropy, so nothing binds a card to a DID except a source the verifier trusts. A layer
  // attested by a presenter-supplied card is therefore capped below `role-attested` unless the
  // caller supplies the card together with a source it names for it (SECURITY-REVIEW 1, spec 11).
  // A card is the presenter's unless the caller named a source for it (`trustedCardSource`). The
  // test is that source, not a byte comparison: there is no comparison here between the trusted
  // card and the one the passport shipped, and an earlier version of this comment said there was.
  // What the caller is asserting, by naming a source, is that it holds the card itself; echoing the
  // passport's own bytes back with no source named changes nothing, which is what keeps a forged
  // card for a trusted DID from lifting the cap (SECURITY-REVIEW 1 finding 1 through the documented
  // offline path).
  const presenterCards = new Set(Object.keys(doc.issuers ?? {}));
  const independentCards: Record<string, string> = {};
  const declaredSource = options.trustedCardSource;
  for (const [did, trusted] of Object.entries(options.trustedCards ?? {})) {
    // No source named, no independent card: the caller has to say where the card came from, and the
    // bytes are not compared against the passport's own because a byte comparison would let the
    // passport's copy pass as the caller's.
    if (declaredSource === undefined) continue;
    presenterCards.delete(did);
    independentCards[did] = trusted;
  }
  const ctx: LayerContext = {
    subjectC1,
    presenterCards,
    homeRegistry,
    issuerCards: doc.issuers ?? {},
    cards: { ...(doc.issuers ?? {}), ...independentCards, [subjectDid]: c1Credential },
    ...(declaredSource !== undefined ? { trustedCardSource: declaredSource } : {}),
    ...(options.roleAttestations !== undefined ? { roleAttestations: options.roleAttestations } : {}),
  };
  const statusCache = new Map<string, StatusListVerdict>();

  // --- per layer -----------------------------------------------------------
  const layerHashes: Partial<Record<LayerKey, string>> = {};
  for (const layer of LAYER_KEYS) {
    const credential = doc.credentials[layer];
    if (typeof credential !== "string") {
      result.layers.push({
        layer,
        present: false,
        valid: false,
        issuer: null,
        issuerRole: null,
        trust: null,
        credentialStatus: null,
        credentialId: null,
        issuedAt: null,
        expiresAt: null,
        checks: [],
        errors: [],
      });
      continue;
    }
    const verdict = await verifyLayerCredential(ctx, layer, credential, subjectDid, {
      now,
      skew,
      statusFetcher: options.statusLists ?? null,
      ...(options.allowUncheckedStatusList ? { allowUncheckedStatusList: true } : {}),
      ...(options.allowSelfIssuedLayers ? { allowSelfIssuedLayers: options.allowSelfIssuedLayers } : {}),
      ...(options.knownRegistries ? { knownRegistries: new Set(options.knownRegistries) } : {}),
      statusCache,
      ...(options.seenListSerials ? { seenListSerials: options.seenListSerials } : {}),
      ...(options.allowUncheckedRevocation ? { allowUncheckedRevocation: true } : {}),
      ...(options.allowPartialDisclosure ? { allowPartialDisclosure: true } : {}),
      ...(options.maxStatusListAgeSeconds !== undefined
        ? { maxStatusListAgeSeconds: options.maxStatusListAgeSeconds }
        : {}),
    });
    result.layers.push(verdict);
    // The layer's hash comes from the credential's bytes, whatever the key checks say. Recording it
    // only when `layer-hash` passed - which runs after the signer key is resolved - meant one layer
    // whose issuer card the verifier does not hold left the passport hash short, and an untouched
    // passport was reported as "does not match the layer hashes": an accusation of tampering against
    // an honest holder, and a check that could never serve as an integrity check (fifth pass, R1).
    try {
      layerHashes[layer] = hashOf(layerPayloadForHash(credential));
    } catch {
      // A credential that cannot be decoded at all is reported by its own verdict, not here.
    }
  }

  const brokenLayers = result.layers.filter((l) => l.present && !l.valid);
  if (brokenLayers.length > 0) {
    fail(
      "layer-credentials",
      `${brokenLayers.length} layer credential(s) failed: ${brokenLayers.map((l) => l.layer).join(", ")}`,
    );
  } else {
    pass("layer-credentials", `${result.layers.filter((l) => l.present).length} layer credential(s) verified`);
  }

  // --- passport-level ------------------------------------------------------
  const recomputedHash = passportHashFrom(layerHashes);
  if (options.presentation) {
    skip(
      "passport-hash",
      "a presentation carries a subset of layers, so the passport hash cannot be reproduced: this verdict says nothing about it",
    );
  } else if (recomputedHash !== doc.passport_meta.passport_hash) {
    fail(
      "passport-hash",
      `passport_hash ${doc.passport_meta.passport_hash} does not match the layer hashes (${recomputedHash})`,
    );
  } else {
    pass("passport-hash", `passport_hash ${recomputedHash.slice(0, 16)}… matches the layer credentials`);
  }

  const issued = result.layers.filter((l) => l.present && l.issuedAt).map((l) => Date.parse(l.issuedAt as string));
  const expiries = result.layers.filter((l) => l.present && l.expiresAt).map((l) => Date.parse(l.expiresAt as string));
  // A passport whose credentials carry no `iat`/`exp` cannot have its dates checked against
  // anything, and `Math.min()` of nothing is `Infinity`, which `toISOString()` throws on: an
  // attacker could turn any verification into an exception with one credential (SECURITY-REVIEW
  // §5). No usable dates is a failed check, not a crash.
  if (options.presentation) {
    skip("meta-consistency", "a presentation's dates are the presented layers' dates, not the passport's");
  } else if (issued.length === 0 || expiries.length === 0) {
    fail(
      "meta-consistency",
      "no layer credential carries a usable iat/exp, so passport_meta cannot be checked against them",
    );
  } else {
    const expectedIssued = new Date(Math.min(...issued)).toISOString();
    const expectedUpdated = new Date(Math.max(...issued)).toISOString();
    const expectedValidUntil = new Date(Math.min(...expiries)).toISOString();
    if (
      doc.passport_meta.issued_at !== expectedIssued ||
      doc.passport_meta.last_updated !== expectedUpdated ||
      doc.passport_meta.valid_until !== expectedValidUntil
    ) {
      fail(
        "meta-consistency",
        `passport_meta dates do not match the layer credentials (expected ${expectedIssued} / ${expectedUpdated} / ${expectedValidUntil})`,
      );
    } else {
      pass("meta-consistency", `valid until ${expectedValidUntil}`);
    }
  }

  // --- cross-layer consistency (R-023) -------------------------------------
  // Each layer is verified on its own above; this is the one place that compares them to each
  // other, through C1, which the subject signs and every other layer is bound to.
  const crossLayer = crossLayerProblems(doc);
  if (crossLayer.length > 0) {
    fail("cross-layer", crossLayer.join("; "));
  } else {
    pass(
      "cross-layer",
      `${result.layers.filter((l) => l.present).length} layer(s) agree with C1 on when this identity existed, and name each other by DID`,
    );
  }

  // --- the quorum signature (KRS-006 passport_signature) --------------------
  // A quorum of ordinary signatures, not a threshold signature (SPEC 20). A passport without one is
  // not invalid: it is attested per layer only, which is what every passport before this was, and a
  // relying party that wants the stronger statement asks for it with `requireThresholdQuorum`.
  if (doc.passport_meta.threshold === undefined && doc.passport_signature === undefined) {
    skip("threshold-quorum", "no quorum signature: this passport is attested per layer only");
  } else {
    const quorum = await verifyThresholdQuorum(doc, { cards: independentCards, quorumGroups: options.quorumGroups });
    result.quorum = quorum;
    if (quorum.met) {
      // The scheme is named here, not only in the verdict object: an anonymous threshold and a set of
      // named attestations must never read the same in a report (SPEC §20).
      pass(
        "threshold-quorum",
        quorum.quorum_scheme === "frost"
          ? "the group key signed the statement (frost: the names, and how many shares stood behind it, are not in the signature)"
          : `${quorum.counted.length} of ${quorum.k} required signature(s), all from declared signers (counted)`,
      );
    } else if (quorum.problems.some(
      (problem) =>
        // An assurance nobody offered is not a failure: no shares, or a group key this verifier was
        // never told to accept, leaves the passport attested per layer only. A contradiction - a
        // retired key, another passport's statement, a signature that does not verify - fails.
        !/quorum is not met|no shares|not a group key this verifier accepts/.test(problem),
    )) {
      fail("threshold-quorum", quorum.problems.join("; "));
    } else {
      // Fewer than k is not a failure of the passport: it is the absence of an assurance, recorded
      // as skipped so a policy can refuse it and a reader can see it was not met.
      // The first thing that went wrong, whether it was a rejected share or a refusal that never got
      // as far as a share: a group key this verifier does not accept has no rejected entry.
      const firstRefusal =
        quorum.rejected[0] ?? quorum.problems.find((problem) => !/quorum is not met|no shares/.test(problem));
      const detail = `${quorum.counted.length} of ${quorum.k} required signature(s): the quorum is not met`;
      skip("threshold-quorum", firstRefusal ? `${detail}; ${firstRefusal}` : detail);
    }
  }

  // --- the home registry claim (federation) --------------------------------
  // Where an identity lives is a claim the subject signs in C1. `passport_meta` is a summary
  // nobody signs, so the two have to agree, or a bearer could point a passport at a friendlier
  // registry without touching a credential.
  // Where an identity lives is a claim the subject signs in C1, and `passport_meta` is a summary nobody signs, so
  // the two have to agree. Agreement is not binding, though: both are the passport's own words about itself. What
  // makes the key belong to the identifier is the home registry's signature over the two, which is why a passport
  // without a checkable binding is `valid-unchecked` and never `valid` (SECURITY: F1, F5).
  const signedHome = homeRegistry;
  const declaredHome = doc.passport_meta.issuing_registry ?? null;
  const carriedBinding = doc.registry_binding;
  // The version and the member have to agree, in both directions. A passport that carries a binding but says 1.0
  // would be read by a verifier that knows only 1.0, which would ignore the member and call it checked; a passport
  // that says 1.2 without the member claims a shape it does not have.
  const declaredVersion = doc.passport_meta.seshat_version;
  const carriesBinding = typeof carriedBinding === "string" && carriedBinding !== "";
  if (carriesBinding && declaredVersion !== SESHAT_VERSION_BOUND) {
    fail(
      "registry-binding",
      `this passport carries a registry binding and is written as ${JSON.stringify(declaredVersion)}: a binding is carried only in a ${SESHAT_VERSION_BOUND} passport, so a verifier that does not implement ${SESHAT_VERSION_BOUND} refuses it instead of ignoring the member`,
    );
  } else if (!carriesBinding && declaredVersion === SESHAT_VERSION_BOUND) {
    fail("registry-binding", `this passport is written as ${SESHAT_VERSION_BOUND} and carries no registry binding`);
  }
  let pinnedRegistryKey = signedHome === null ? undefined : options.registryBindingKeys?.[signedHome];
  let keySource: "pinned" | "origin" | null = pinnedRegistryKey === undefined ? null : "pinned";
  // The registry's card, when the caller allowed it, is the key a binding is checked against in the network case.
  // It comes from the origin the caller named, never from the passport's own issuers, which the presenter wrote.
  if (pinnedRegistryKey === undefined && signedHome !== null && options.registryBindingKeysFromCard === true) {
    const card = options.registryCards?.[signedHome];
    if (typeof card === "string") {
      try {
        const assertion = (decodeLayerCredential(card).layer as C1CoreIdentity).cryptographic_keys.assertion_key
          .public_key_multibase;
        pinnedRegistryKey = publicJwkFromMultibase(assertion) as unknown as Record<string, unknown>;
        keySource = "origin";
      } catch {
        pinnedRegistryKey = undefined;
      }
    }
  }
  if (signedHome === null && declaredHome === null) {
    skip(
      "registry-binding",
      "the passport names no home registry and carries no registry binding: nothing shows that the key it signs with belongs to its identifier",
    );
  } else if (signedHome === null) {
    fail(
      "registry-binding",
      `passport_meta names ${declaredHome} as the home registry, but the passport's own C1 credential names none`,
    );
  } else if (declaredHome !== signedHome) {
    fail(
      "registry-binding",
      `passport_meta names ${declaredHome ?? "no registry"} as the home registry, but C1 names ${signedHome}`,
    );
  } else {
    // Where the binding comes from: the passport's own envelope when it carries one, and otherwise the registry
    // itself, asked at the address the caller named. A registry that cannot be reached is not a pass and not a
    // failure of the passport: it is a check that did not run, and it says so by name.
    let compact = typeof carriedBinding === "string" && carriedBinding !== "" ? carriedBinding : null;
    let unreachable: string | null = null;
    if (compact === null && options.registryBindingFetcher !== undefined) {
      try {
        compact = await options.registryBindingFetcher({ did: subjectDid, homeRegistry: signedHome });
      } catch (error) {
        unreachable = error instanceof Error ? error.message : String(error);
      }
    }
    // A check another verifier already ran, when it is about this passport: same identifier, same key, same registry,
    // and the same index and list when it names them. Anything else is refused by name rather than read as an answer
    // to a question it did not ask. (SECURITY: F1, F5)
    const evidence = options.registryBindingEvidence;
    if (evidence !== undefined) {
      const boundKey = (subjectC1.cryptographic_keys?.verification_key as { public_key_multibase?: string } | undefined)
        ?.public_key_multibase ?? "";
      const presentedIndex = (() => {
        const raw = subjectStatus?.statusListIndex;
        const parsed = typeof raw === "string" && /^\d+$/.test(raw) ? Number(raw) : undefined;
        return parsed !== undefined && Number.isSafeInteger(parsed) ? parsed : undefined;
      })();
      const presentedList = typeof subjectStatus?.statusListCredential === "string" ? subjectStatus.statusListCredential : undefined;
      const mismatch =
        evidence.did !== subjectDid
          ? `a binding check about ${evidence.did} is not about ${subjectDid}`
          : evidence.registry_did !== signedHome
            ? `a binding check against ${evidence.registry_did} is not against ${signedHome}`
            : evidence.verification_key_multibase !== boundKey
              ? "a binding check about another key is not about the key this passport signs with"
              : presentedIndex !== undefined && evidence.status_index !== undefined && evidence.status_index !== presentedIndex
                ? `a binding check about index ${evidence.status_index} is not about the index this passport presents`
                : presentedList !== undefined && evidence.status_list !== undefined && evidence.status_list !== presentedList
                  ? `a binding check about ${evidence.status_list} is not about the list this passport points at`
                  : null;
      if (mismatch !== null) {
        fail("registry-binding", mismatch);
      } else if (evidence.status === "pass") {
        if (result !== null) result.registry_binding_key_source = evidence.key_source === "walk" ? "origin" : evidence.key_source;
        pass("registry-binding", `${evidence.detail} (checked by the federated walk at ${evidence.checked_at})`);
      } else {
        fail("registry-binding", evidence.detail);
      }
    } else if (compact === null) {
      skip(
        "registry-binding",
        unreachable !== null
          ? `the registry ${signedHome} could not be reached, so the binding that would tie this key to the identifier was not checked: ${unreachable}`
          : `neither the passport nor ${signedHome} holds a binding for this identifier: nothing shows that the key it signs with belongs to it`,
      );
    } else if (pinnedRegistryKey === undefined) {
      skip(
        "registry-binding",
        `the binding is signed by ${signedHome}, and this verifier holds no key for it: an uncheckable binding is not a checked one`,
      );
    } else {
    const boundKey =
      (subjectC1.cryptographic_keys?.verification_key as { public_key_multibase?: string } | undefined)?.public_key_multibase ?? "";
    // `statusListIndex` is a decimal string on the wire, so the number a registry signed has to be read out of it
    // rather than compared as a string: "07" and 7 are the same index, and a comparison that never matches is a
    // check that never runs.
    const rawIndex = subjectStatus?.statusListIndex;
    const parsedIndex = typeof rawIndex === "string" && /^\d+$/.test(rawIndex) ? Number(rawIndex) : undefined;
    const presentedIndex = parsedIndex !== undefined && Number.isSafeInteger(parsedIndex) ? parsedIndex : undefined;
    const presentedList = typeof subjectStatus?.statusListCredential === "string" ? subjectStatus.statusListCredential : undefined;
    const binding = await verifyRegistryBinding({
      compact,
      registryPublicJwk: pinnedRegistryKey,
      did: subjectDid,
      verificationKeyMultibase: boundKey,
      ...(presentedIndex === undefined ? {} : { statusIndex: presentedIndex }),
      ...(presentedList === undefined ? {} : { statusList: presentedList }),
      registryDid: signedHome,
      at: now,
      clockSkewSeconds: skew,
    });
    if (keySource !== null) result.registry_binding_key_source = keySource;
    if (binding.valid) {
      pass(
        "registry-binding",
        `key${presentedIndex === undefined ? "" : ` and status index ${presentedIndex}`} bound to ${signedHome} by its own signature`,
      );
    } else {
      fail("registry-binding", binding.reasons.join("; "));
    }
    }
  }

  if (Date.parse(doc.passport_meta.valid_until) + skew * 1000 < now.getTime()) {
    fail("passport-expiry", `passport expired at ${doc.passport_meta.valid_until}`);
  } else {
    pass("passport-expiry", `passport valid until ${doc.passport_meta.valid_until}`);
  }

  // --- creator binding (R-006) ---------------------------------------------
  if (typeof subjectC1.creator_did !== "string" || !isDid(subjectC1.creator_did)) {
    fail("creator-binding", "C1.creator_did must be a bare DID, not a DID URL");
  } else if (doc.creator_attestation) {
    try {
      const payload = decodeLayerCredential(doc.creator_attestation);
      const proof = JSON.parse(
        Buffer.from(doc.creator_attestation.split(".")[1] as string, "base64url").toString("utf8"),
      ) as Record<string, unknown>;
      if (payload.iss !== subjectC1.creator_did || payload.sub !== subjectDid) {
        fail("creator-binding", "creator attestation is not about this agent and creator");
      } else if (proof.typ !== "seshat-creator-attestation") {
        fail("creator-binding", "creator attestation has the wrong type");
      } else {
        const header = decodeCredentialHeader(doc.creator_attestation);
        const kid = typeof header.kid === "string" ? header.kid : "";
        const card = ctx.cards[subjectC1.creator_did];
        if (!card) {
          skip("creator-binding", "creator attestation present but no card for the creator to resolve its key");
        } else if (ctx.presenterCards.has(subjectC1.creator_did)) {
          // A card the passport shipped cannot vouch for an attestation the passport also shipped:
          // the presenter would be proving its own claim with its own key. That is not a failure of
          // the passport, it is a check that could not be made, so it is skipped and named
          // (SECURITY-REVIEW-DOCS 6).
          skip(
            "creator-binding",
            `the only card for ${subjectC1.creator_did} came with the passport, so it cannot vouch for an attestation the same presenter supplied`,
          );
        } else {
          // A card from a source the verifier chose is verified as a credential before a byte of it
          // is used, the same rule every other issuer card gets.
          const verifiedCard = await verifyRegistryCard(card, subjectC1.creator_did);
          if (!verifiedCard.valid || verifiedCard.card === null) {
            fail(
              "creator-binding",
              `the creator's card does not verify, so the attestation's key cannot be trusted: ${verifiedCard.errors.join("; ")}`,
            );
          } else {
            const record = findKey(verifiedCard.card.payload, parseKeyId(kid).fragment, { at: instantOf(creatorAttestationIat(doc.creator_attestation)) });
            if (!record) {
              fail("creator-binding", "creator attestation names a key that is not in the creator's archive");
            } else {
              await compactVerify(doc.creator_attestation, publicJwkFromMultibase(record.public_key_multibase), { algorithms: ["EdDSA"] });
              pass("creator-binding", `creator ${subjectC1.creator_did} attests this agent`);
            }
          }
        }
      }
    } catch (error) {
      fail("creator-binding", `creator attestation does not verify: ${error instanceof Error ? error.message : "?"}`);
    }
  } else {
    pass("creator-binding", `creator DID ${subjectC1.creator_did} recorded, no attestation supplied`);
  }

  // --- the owner link, and the human behind it (§12.10) --------------------
  const ownerVerdict = await verifyOwnerLink({
    agent: doc,
    ownerPassport: options.ownerPassport ?? null,
    ctx: { cards: (doc.issuers ?? {}) as Record<string, string> },
    ...(options.identityProviders ? { identityProviders: options.identityProviders } : {}),
  });
  for (const entry of ownerVerdict.checks) {
    // The link's own lines are reported under one check id, so a reader sees one row per question
    // rather than four rows for one answer.
    if (entry.id === "owner") checks.push({ id: "owner-link", status: entry.status, detail: entry.detail });
  }
  const verified = ownerVerdict.trust === "role-attested";
  const credentialLine = ownerVerdict.checks.find((entry) => entry.id === "verified-identity");
  const providerLine = ownerVerdict.checks.find((entry) => entry.id === "identity-provider");
  if (ownerVerdict.source === "none") {
    skip("owner-identity", "no owner is named, so nothing here says a real person stands behind this agent");
  } else if (verified) {
    pass(
      "owner-identity",
      `${ownerVerdict.owner} owns this agent and ${ownerVerdict.provider} attested that it is a verified human at assurance ${ownerVerdict.assurance}`,
    );
  } else if (providerLine?.status === "fail" || credentialLine?.status === "fail") {
    // A credential that is present and does not verify is a false claim, which is worse than an
    // absence: an agent that carries no credential is honest about it.
    fail("owner-identity", providerLine?.status === "fail" ? providerLine.detail : (credentialLine?.detail ?? "the owner's credential does not verify"));
  } else {
    skip(
      "owner-identity",
      `${ownerVerdict.owner} is named as the owner, and nothing here verifies that it is a real person: ${
        ownerVerdict.checks.find((entry) => entry.id === "owner-passport")?.detail ??
        ownerVerdict.checks.find((entry) => entry.id === "verified-identity")?.detail ??
        "no credential was supplied"
      }`,
    );
  }
  result.owner = {
    did: ownerVerdict.owner,
    source: ownerVerdict.source,
    verified,
    provider: ownerVerdict.provider,
    assurance: ownerVerdict.assurance,
  };

  // --- roles: a claim, or an accreditation (§12.13) ------------------------
  {
    const readings: string[] = [];
    let accredited = 0;
    let failed = 0;
    let skippedRoles = 0;
    for (const credential of Object.values(doc.credentials ?? {})) {
      if (typeof credential !== "string") continue;
      let payload: { iss?: unknown; seshat?: { issuer_role?: unknown } };
      try {
        payload = JSON.parse(Buffer.from(credential.split(".")[1] as string, "base64url").toString("utf8")) as typeof payload;
      } catch {
        continue;
      }
      const role = payload.seshat?.issuer_role;
      const issuer = payload.iss;
      // The agent's own layers are its own claims; the question here is what somebody else's role is worth.
      if (typeof role !== "string" || role === "agent" || typeof issuer !== "string") continue;
      const card = (doc.issuers ?? {})[issuer];
      const accreditations = card ? accreditationsIn(card) : [];
      const reading = await verifyRoleAccreditation({
        subject: issuer,
        role,
        attestations: accreditations,
        authorities: options.roleAuthorities ?? {},
        ...(options.requireRoleAccreditation === true ? { require: true } : {}),
        now: options.now ?? new Date(),
      });
      readings.push(reading.detail);
      if (reading.status === "pass") accredited += 1;
      else if (reading.status === "fail") failed += 1;
      else skippedRoles += 1;
    }
    if (readings.length === 0) {
      skip("role-accreditation", "every layer here is issued by the agent itself, so no other party's role is claimed");
    } else if (failed > 0) {
      fail("role-accreditation", readings.filter((line) => /not accredited|requires an accreditation/.test(line)).join("; ") || readings.join("; "));
    } else if (accredited > 0) {
      pass("role-accreditation", readings.join("; "));
    } else {
      skip(
        "role-accreditation",
        `every role here is a claim and not an accreditation (${skippedRoles}): a card is self-signed, so a role is worth what this verifier's own policy says it is worth`,
      );
    }
  }

  // --- how strong the identities behind the references are (§12.24) ---------
  {
    // Every party this passport names: its issuers, the creator and owner, the registries, the guilds.
    // A did:web among them is domain-backed, and the verdict says so rather than letting a reader read
    // it as the same strength as a hash of entropy.
    const named: string[] = [];
    for (const credential of Object.values(doc.credentials ?? {})) {
      if (typeof credential !== "string") continue;
      try {
        const payload = JSON.parse(Buffer.from(credential.split(".")[1] as string, "base64url").toString("utf8")) as {
          iss?: unknown;
          layer?: Record<string, unknown>;
        };
        if (typeof payload.iss === "string") named.push(payload.iss);
        for (const member of ["creator_did", "owner_did", "guild_did", "issuer_did", "endorser_did", "partner_did"]) {
          const value = payload.layer?.[member];
          if (typeof value === "string") named.push(value);
        }
      } catch {
        continue;
      }
    }
    const home = doc.passport_meta?.issuing_registry;
    if (typeof home === "string") named.push(home);
    // `did:seshat` is registry-backed, not self-certifying: it is not a weaker basis, it is the basis this whole
    // system rests on, and the line above is skipped when every party shares it.
    const weak = distinct(named)
      .map((did) => identityBasis(did))
      .filter((reading) => reading.basis !== "self-certifying" && reading.basis !== "registry-backed");
    if (weak.length === 0) {
      skip(
        "identity-basis",
        "every party this passport names rests on the same basis, and none of them is domain-backed: did:seshat names the party through the registry that accepted its key",
      );
    } else {
      skip(
        "identity-basis",
        `${weak.map((reading) => `${reading.did} is ${reading.basis} (${reading.detail})`).join("; ")}. Nothing here refuses a passport over it: the label is what a verifier's own policy needs`,
      );
    }
  }

  // --- C4's trust network and Trust Certificate (§12.15) -------------------
  {
    let network: Record<string, unknown> | null = null;
    let certificate: unknown = undefined;
    for (const [key, credential] of Object.entries(doc.credentials ?? {})) {
      if (key !== "C4_economic_reputation" || typeof credential !== "string") continue;
      try {
        const payload = JSON.parse(Buffer.from(credential.split(".")[1] as string, "base64url").toString("utf8")) as {
          layer?: Record<string, unknown>;
        };
        network = (payload.layer?.trust_network ?? null) as Record<string, unknown> | null;
        certificate = payload.layer?.trust_certificate;
      } catch {
        // A C4 that cannot be decoded fails its own checks; nothing to add here.
      }
    }
    if (network !== null) {
      // The numbers are the paper's shape and nothing in it says what makes one wrong, so the verdict
      // says what it did: carried, and not verified.
      skip("trust-network", "C4 carries the trust network block: its figures are carried and not verified here");
    }
    const reading = await verifyTrustCertificate({
      certificate,
      subject: subjectC1.did,
      issuerCards: options.trustIssuers ?? {},
      now: options.now ?? new Date(),
    });
    for (const line of reading.checks) checks.push(line);
  }

  // --- the paper's other mandated blocks (§12.16) ---------------------------
  {
    // C2's legal, federated-learning and KUBS blocks, and C7's environmental and cognitive-partnership
    // blocks. Their shapes are enforced where the layer is validated; their figures are carried and not
    // verified, and the verdict says so in those words rather than letting a reader assume otherwise.
    const carried: string[] = [];
    for (const [key, credential] of Object.entries(doc.credentials ?? {})) {
      if (typeof credential !== "string") continue;
      let layer: Record<string, unknown> | null = null;
      try {
        const payload = JSON.parse(Buffer.from(credential.split(".")[1] as string, "base64url").toString("utf8")) as {
          layer?: Record<string, unknown>;
        };
        layer = payload.layer ?? null;
      } catch {
        continue;
      }
      for (const block of ["legal_compliance", "federated_learning_policy", "kubs_scores", "environmental", "cognitive_partnership"]) {
        if (layer && layer[block] !== undefined) carried.push(`${key}.${block}`);
      }
    }
    if (carried.length === 0) {
      skip("paper-blocks", "no layer carries one of the papers' mandated blocks");
    } else {
      skip("paper-blocks", `${carried.join(", ")}: carried and not verified here, because the papers define what is in them and not what would make a figure wrong`);
    }
  }

  // --- C2's base model, disclosed or withheld with a reason (R-015, §12.56) -----------------
  {
    const credential = doc.credentials?.C2_technical_qualifications;
    if (typeof credential !== "string") {
      skip("base-model", "no C2 layer is present, so there is no base model to disclose");
    } else {
      let layer: Record<string, unknown> | null = null;
      let issuer: string | null = null;
      try {
        // The materialized layer, not the raw payload: in an SD-JWT the disclosed claims live in the
        // disclosures beside the token, and reading the payload alone would report every selective layer
        // as carrying nothing.
        const materialized = materializeSdLayer(credential);
        issuer = typeof materialized.payload.iss === "string" ? materialized.payload.iss : null;
        layer = (materialized.payload.layer ?? null) as unknown as Record<string, unknown> | null;
      } catch {
        layer = null;
      }
      const block = layer?.base_model_disclosure;
      if (block === undefined && options.allowPartialDisclosure === true) {
        // A presentation may keep a claim back, and a disclosure that was not shown is not a refusal. The
        // passport path is where the block is required; here the honest answer is that it was not shown.
        skip("base-model", "the C2 layer's base_model_disclosure was not shown in this presentation");
      } else {
        const reading = inspectBaseModelDisclosure(block, issuer, options.now ?? new Date());
        if (reading.status === "pass") pass("base-model", reading.detail);
        else fail("base-model", reading.detail);
      }
    }
  }

  // --- extensions: published, handled or reported (§12.14) -----------------
  {
    const perLayer: string[] = [];
    let anyFail = false;
    let anyUnhandled = false;
    let carried = 0;
    for (const credential of Object.values(doc.credentials ?? {})) {
      if (typeof credential !== "string") continue;
      let layer: Record<string, unknown> | null = null;
      try {
        const payload = JSON.parse(Buffer.from(credential.split(".")[1] as string, "base64url").toString("utf8")) as {
          seshat?: { layer?: unknown };
          layer?: unknown;
        };
        layer = (payload.layer ?? null) as Record<string, unknown> | null;
      } catch {
        continue;
      }
      const extensions = layer?.extensions as Record<string, unknown> | undefined;
      if (extensions === undefined) continue;
      carried += Object.keys(extensions).length;
      const reading = await verifyExtensions({
        extensions,
        register: EXTENSION_REGISTER,
        handlers: options.extensionHandlers ?? {},
        ...(options.requireExtensions ? { required: options.requireExtensions } : {}),
      });
      for (const line of reading.checks) perLayer.push(line.detail);
      if (!reading.valid) anyFail = true;
      if (reading.checks.some((line) => /unhandled/.test(line.detail))) anyUnhandled = true;
    }
    if (perLayer.length === 0) {
      skip("extensions", "no layer carries an extension");
    } else if (anyFail) {
      fail("extensions", perLayer.join("; "));
    } else if (anyUnhandled) {
      // Published and correct, and nobody here can say what it means: reported, never dropped.
      skip("extensions", perLayer.join("; "));
    } else {
      pass("extensions", perLayer.join("; "));
    }
  }

  // --- update proof (R-033) ------------------------------------------------
  if (doc.passport_meta.previous_version_hash === null) {
    skip("update-proof", "first issue: nothing to chain from");
  } else if (!doc.update_proof) {
    fail("update-proof", "passport supersedes an earlier one but carries no assertion-key proof");
  } else {
    try {
      const proof = JSON.parse(
        Buffer.from(doc.update_proof.split(".")[1] as string, "base64url").toString("utf8"),
      ) as Record<string, unknown>;
      const header = decodeCredentialHeader(doc.update_proof);
      const kid = typeof header.kid === "string" ? header.kid : "";
      const { did: kidDid, fragment } = parseKeyId(kid);
      if (proof.typ !== "seshat-update-proof") {
        fail("update-proof", "update proof has the wrong type");
      } else if (kidDid !== subjectDid) {
        // The fragment alone is not a binding: a kid's DID is what says whose key this is, and a
        // proof that names another DID's key id is not this subject's statement about itself.
        fail(
          "update-proof",
          `the update proof's key id names ${kidDid}, not the passport subject ${subjectDid}: a key id is a DID and a fragment, and both have to be this subject's`,
        );
      } else if (proof.iss !== subjectDid) {
        fail("update-proof", "update proof is not issued by the passport subject");
      } else if (proof.prev !== doc.passport_meta.previous_version_hash) {
        fail("update-proof", "update proof does not chain from previous_version_hash");
      } else if (proof.next !== doc.passport_meta.passport_hash) {
        fail("update-proof", "update proof does not name this passport's hash");
      } else if (!isDateSeconds(proof.iat) || !Number.isFinite(proof.iat)) {
        fail("update-proof", "update proof has no iat, so there is no instant its key can be judged against");
      } else if (!isDateSeconds(proof.exp) || !Number.isFinite(proof.exp)) {
        fail("update-proof", "update proof has no exp, so it would authorise this update for ever");
      } else if (proof.iat * 1000 > now.getTime() + skew * 1000) {
        fail(
          "update-proof",
          `the update proof's iat ${isoText(proof.iat)} is in the future: a proof cannot authorise an update before it was made`,
        );
      } else if (proof.exp <= proof.iat) {
        fail("update-proof", "the update proof's exp is not after its iat, so its window is not a window");
      } else if (proof.exp - proof.iat > MAX_UPDATE_PROOF_LIFETIME_SECONDS) {
        fail(
          "update-proof",
          `the update proof's window is ${proof.exp - proof.iat} seconds, and this verifier accepts at most ${MAX_UPDATE_PROOF_LIFETIME_SECONDS}: a proof is a bounded authorisation, not a standing one`,
        );
      } else if (proof.exp * 1000 + skew * 1000 < now.getTime()) {
        fail(
          "update-proof",
          `update proof expired at ${isoText(proof.exp)}: an old proof must not authorise a new update`,
        );
      } else {
        // The proof is a signature, so its key is judged at the instant it was made, exactly as a
        // layer signature is: a key retired after that instant still signed it, and judging the
        // key by the wall clock made every passport that had been validly updated stop verifying
        // once the assertion key rotated. The archive is what answers this, which is what it is for.
        // `exp` is what bounds how long a proof by a since-retired key stays usable.
        const record = findKey(subjectC1, fragment, { at: instantOf(proof.iat) });
        if (!record) {
          // Why it is not usable at that instant, rather than only that it is not: a key that was
          // not yet active and one that had been retired are different mistakes by the issuer.
          const refusal = keyRefusal(subjectC1, fragment, { at: instantOf(proof.iat) });
          fail(
            "update-proof",
            refusal === null
              ? `update proof was signed by ${fragment}, which is not in the subject's archive`
              : describeKeyRefusal(fragment, refusal, subjectDid),
          );
        } else if (record.role !== "assertion") {
          fail("update-proof", `update proof was signed by ${fragment}, which is not an assertion key`);
        } else {
          await compactVerify(doc.update_proof, publicJwkFromMultibase(record.public_key_multibase), { algorithms: ["EdDSA"] });
          pass("update-proof", `authenticated with assertion key ${fragment}`);
        }
      }
    } catch (error) {
      fail("update-proof", `update proof does not verify: ${error instanceof Error ? error.message : "?"}`);
    }
  }

  // --- revocation ----------------------------------------------------------
  const list = options.revocations ?? null;
  if (list === null) {
    skip("revocation", "no revocation list supplied; revocation was not checked");
  } else {
    const ids = result.layers.map((l) => l.credentialId).filter((id): id is string => typeof id === "string");
    const hit = ids
      .map((id) => ({ id, verdict: checkRevocation(list, { credentialId: id, did: "" }) }))
      .find((entry) => entry.verdict.revoked);
    const didVerdict = checkRevocation(list, { credentialId: "", did: subjectDid });
    if (hit) {
      const reason = hit.verdict.entry?.reason ?? "no reason given";
      fail("revocation", `layer credential ${hit.id} is revoked (${reason})`);
    } else if (didVerdict.revoked) {
      fail("revocation", `subject is revoked: ${didVerdict.detail}`);
    } else {
      const n = list.entries.length;
      pass("revocation", `checked ${ids.length} credential id(s) and the subject against ${list.id} (${n} ${n === 1 ? "entry" : "entries"})`);
    }
  }

  // --- status lists, as a passport-level reading ---------------------------
  const declared = result.layers.filter((layer) => layer.present && layer.credentialStatus !== null);
  if (declared.length === 0) {
    skip("status-lists", "no layer credential declares a status list");
  } else {
    const revokedOrBroken = declared.filter((layer) =>
      layer.checks.some((check) => check.id === "status-list" && check.status === "fail"),
    );
    const checked = declared.filter((layer) =>
      layer.checks.some((check) => check.id === "status-list" && check.status === "pass"),
    );
    const lists = new Set(declared.map((layer) => layer.credentialStatus?.statusListCredential ?? ""));
    if (revokedOrBroken.length > 0) {
      fail(
        "status-lists",
        `${revokedOrBroken.length} credential(s) are revoked or could not be checked: ${revokedOrBroken
          .map((layer) => layer.layer)
          .join(", ")}`,
      );
    } else if (checked.length === declared.length) {
      pass("status-lists", `${checked.length} credential(s) checked against ${lists.size} status list(s)`);
    } else {
      skip("status-lists", "status lists declared but not checked");
    }
  }

  // --- what the bit meant, when this verifier can tell (R-099, §12.59) -----
  {
    const listsFailed = result.layers.filter((layer) => layer.checks.some((check) => check.id === "status-list" && check.status === "fail"));
    const bitSet = listsFailed.length > 0;
    if (options.suspensionRegister === undefined) {
      skip(
        "suspension-register",
        bitSet
          ? "a status list bit is set and this verifier holds no suspension register: it refuses the passport and cannot say whether that was a revocation, a deactivation or a suspension"
          : "this verifier holds no suspension register; the status list bit, when set, cannot say which of the three reasons set it",
      );
    } else if (options.suspensionRegisterKeyJwk === undefined || options.suspensionRegistries === undefined) {
      throw new PassportError(
        "a verifier given a suspension register needs the registry's key and the registries it names",
        ["pass suspensionRegisterKeyJwk and suspensionRegistries, or leave the register out and say you cannot tell why"],
      );
    } else {
      const verdict = await verifySuspensionRegister(options.suspensionRegister, {
        registryCardKeyJwk: options.suspensionRegisterKeyJwk,
        trustedRegistries: options.suspensionRegistries,
        now,
      });
      if (!verdict.valid) {
        const failed = verdict.checks.find((check) => check.status === "fail");
        fail("suspension-register", `the suspension register did not verify: ${failed?.detail ?? "no detail"}`);
      } else {
        const entry = suspensionOf(verdict.claims, subjectDid);
        if (entry !== null && !bitSet) {
          // The register names a suspension and the registry's own status list does not: the two disagree, and
          // the register is the older of them, because the registry mints one on every read. A verifier that
          // took the register's word here would report a lifted suspension as a live one.
          fail(
            "suspension-register",
            `the register names a suspension for ${subjectDid} (${entry.reason ?? "no reason given"} by ${entry.authority ?? "an unnamed authority"} since ${entry.since ?? "an unrecorded instant"}) and the status list bit against it is clear: the register is older than the list it is read beside, so a suspension lifted since would still read as live. This verifier will not say the passport is suspended on it`,
          );
        } else if (entry !== null) {
          pass(
            "suspension-register",
            `${subjectDid} is suspended under a sanction, not revoked: ${entry.reason ?? "no reason given"} by ${entry.authority ?? "an unnamed authority"} since ${entry.since ?? "an unrecorded instant"}`,
          );
          // The status-lists check refuses the passport either way; what changes is that it now says why.
          const index = checks.findIndex((check) => check.id === "status-lists");
          if (index >= 0 && checks[index].status === "fail") {
            checks[index] = {
              id: "status-lists",
              status: "fail",
              detail: `${checks[index].detail}. The bit is a suspension, not a revocation: ${entry.reason ?? "no reason given"} by ${entry.authority ?? "an unnamed authority"} since ${entry.since ?? "an unrecorded instant"}`,
            };
          }
        } else if (bitSet) {
          pass(
            "suspension-register",
            `the register names no suspension for ${subjectDid}, so the bit set against it is a revocation or a deactivation rather than a sanction`,
          );
        } else {
          skip("suspension-register", "no status list bit is set, so there is no refusal to explain");
        }
      }
    }
  }

  // --- the revocation feed, when this verifier is configured with one ------
  if (options.revocationFeed === undefined) {
    skip("revocation-feed", "this verifier is configured with no revocation feed; the record and the feed were not consulted");
  } else {
    const reading = readFeedForVerification(options.revocationFeed, subjectDid, now);
    if (reading.status === "pass") pass("revocation-feed", reading.detail);
    else fail("revocation-feed", reading.detail);
  }

  // --- C7 freshness (on by default) ---------------------------------------
  const live = result.layers.find((l) => l.layer === "C7_live_operational");
  if (options.requireFreshLive === false) {
    skip("live-freshness", "C7 freshness was switched off by this verifier: an archived passport reads as valid here without its live layer being current");
  } else if (!live?.present) {
    skip("live-freshness", "passport carries no C7 layer");
  } else {
    const credential = doc.credentials.C7_live_operational as string;
    const live7 = decodeLayerCredential(credential).layer as C7LiveOperational;
    const ts = Date.parse(live7.timestamp ?? "");
    const ageSeconds = (now.getTime() - ts) / 1000;
    if (Number.isNaN(ts)) {
      fail("live-freshness", "C7 timestamp is not a date");
    } else if (ageSeconds > LIVE_FRESHNESS_SECONDS) {
      fail("live-freshness", `C7 data is ${humanDuration(ageSeconds)} old; the paper requires <= 5m`);
    } else {
      pass("live-freshness", `C7 data is ${humanDuration(ageSeconds)} old`);
    }
  }

  // --- work record: completion attestations --------------------------------
  // Carried, never re-signed. Each one is checked against the client's own key and
  // against the agreement both parties signed, so nothing here depends on the worker.
  const attestationVerdicts: AttestationVerdict[] = [];
  const counterpartVerdicts: AttestationVerdict[] = [];
  const attestations = Array.isArray(doc.attestations) ? doc.attestations : [];
  if (attestations.length === 0) {
    skip("work-record", "no completion attestations on record");
  } else {
    // Cards the verifier chose come first in the merge order, and the subject's own C1 last, so a
    // passport cannot displace a card this verifier already holds. The counterparty loop below
    // needs them for the same reason the layer checks do: an attestation whose signer cannot be
    // named proves nothing, and a loop is invisible without it.
    const cards: Record<string, string> = {
      ...(doc.issuers ?? {}),
      ...(options.trustedCards ?? {}),
      [subjectDid]: c1Credential,
    };
    for (const attestation of attestations) {
      attestationVerdicts.push(
        await verifyCompletionAttestation({
          attestation,
          ctx: { cards },
          now,
          clockSkewSeconds: skew,
          expectedSubject: subjectDid,
        }),
      );
    }
    // Counterparty attestations are the other side's, about the other DID: they are here to show
    // a loop, so they are deliberately not held to this passport's subject.
    for (const attestation of options.counterpartAttestations ?? []) {
      counterpartVerdicts.push(
        await verifyCompletionAttestation({
          attestation,
          ctx: { cards },
          now,
          clockSkewSeconds: skew,
        }),
      );
    }
    result.work = summarizeWorkRecord(attestationVerdicts, { context: counterpartVerdicts });
    const broken = attestationVerdicts.filter((verdict) => !verdict.valid);
    if (broken.length > 0) {
      fail(
        "work-record",
        `${broken.length} completion attestation(s) did not verify: ${broken
          .map((verdict) => `${verdict.issuer ?? "?"} → ${verdict.subject ?? "?"}`)
          .join(", ")}`,
      );
    } else {
      const circularCount = result.work.circular.reduce((total, finding) => total + finding.attestations.length, 0);
      pass(
        "work-record",
        circularCount > 0
          ? `${attestationVerdicts.length} completion attestation(s) verified; ${circularCount} discounted as circular`
          : `${attestationVerdicts.length} completion attestation(s) verified against the client's key`,
      );
    }
  }
  if (attestations.length > 0) {
    // The row reports what the work record's `independence` field already says, so a person reading
    // the checks and a policy reading the verdict cannot disagree. A loop discounts evidence; it
    // does not invalidate the passport, so this row is `pass` or `skipped` and never `fail` - a
    // relying party that will not accept an unexamined record says so as a policy rule (§17).
    const independence = result.work.independence;
    if (!independence.checked) {
      skip("independence", independence.reason);
    } else {
      const discounted = result.work.discounted.length;
      pass(
        "independence",
        discounted > 0
          ? `${discounted} attestation(s) discounted as circular after checking ${counterpartVerdicts.length} counterparty attestation(s)`
          : independence.reason,
      );
    }
  }

  // --- strength (R-024, R-025) --------------------------------------------
  // C4 is the one layer where a verified client attestation can lift the level: the paper
  // wants the registry to attest it, no registry exists, and a client who was party to the
  // work is a party other than the agent. It lifts C4 to peer-attested, never higher.
  const workTrust = result.work.bestTrust;
  const effectiveTrust = (verdict: LayerVerdict): TrustLevel | null => {
    if (verdict.layer !== "C4_economic_reputation" || workTrust === null) return verdict.trust;
    if (verdict.trust === null) return workTrust;
    return TRUST_RANK[workTrust] > TRUST_RANK[verdict.trust] ? workTrust : verdict.trust;
  };
  const reasons: string[] = [];
  let strong = true;
  for (const layer of STRONG_LAYERS) {
    const verdict = result.layers.find((l) => l.layer === layer);
    const trust = verdict ? effectiveTrust(verdict) : null;
    if (!verdict?.present) {
      strong = false;
      reasons.push(`${layer} is not present`);
    } else if (trust === "self-asserted") {
      strong = false;
      reasons.push(`${layer} is self-asserted: the agent signed its own claim`);
    } else if (trust !== "role-attested") {
      // Somebody signed it, and this verifier cannot say who: the card came with the passport
      // (spec 7, 11). "Strong" is reserved for a layer attested by a party the verifier can
      // identify from a source other than the presenter.
      strong = false;
      reasons.push(
        `${layer} is ${trust}: its issuer's card came with the passport, so nothing ties that card to the DID it names`,
      );
    } else if (!verdict.valid) {
      strong = false;
      reasons.push(`${layer} is attested but did not verify`);
    }
  }
  // One DID may not hold more than one mandated role for one passport. Roles were only checked
  // per layer, so a single throwaway DID could play guild, guard and registry at once and `strong`
  // meant "one registered party said so three times" (SECURITY-REVIEW-ECONOMIC 2).
  if (strong) {
    const holders = new Map<string, string[]>();
    for (const layer of STRONG_LAYERS) {
      const verdict = result.layers.find((l) => l.layer === layer);
      if (!verdict?.present || typeof verdict.issuer !== "string") continue;
      holders.set(verdict.issuer, [...(holders.get(verdict.issuer) ?? []), layer]);
    }
    for (const [issuer, layers] of holders) {
      if (layers.length > 1) {
        strong = false;
        reasons.push(
          `${issuer} attests ${layers.join(" and ")}: the mandated roles must be held by distinct parties, so one DID cannot be guild, guard and registry for the same passport`,
        );
      }
    }
  }
  if (strong && options.attestedIssuers) {
    for (const layer of STRONG_LAYERS) {
      const verdict = result.layers.find((l) => l.layer === layer);
      if (!verdict?.present || typeof verdict.issuer !== "string") continue;
      if (!options.attestedIssuers.has(verdict.issuer)) {
        strong = false;
        reasons.push(
          `${layer}: ${verdict.issuer} is known to a registry but no party has vouched for it: registration alone claims nothing`,
        );
      }
    }
  }
  const liftedC4 =
    workTrust !== null &&
    (result.layers.find((l) => l.layer === "C4_economic_reputation")?.trust ?? "self-asserted") ===
      "self-asserted";
  if (liftedC4) {
    reasons.push(
      `C4 economic reputation is self-issued, but ${result.work.counted} verified client completion(s) vouch for the work: peer-attested, not role-attested`,
    );
  }
  // "strong" is only ever the rule that checks the attesting parties' own standing. The same layers
  // without an attestation list are `role-attested`, which is a different word on purpose.
  result.strength = strong ? (options.attestedIssuers ? "strong" : "role-attested") : "weak";
  result.strengthRule = strong ? (options.attestedIssuers ? "attested-issuers" : "role-attested-only") : null;
  const ages = result.layers
    .map((layer) => layer.statusListAgeSeconds)
    .filter((age): age is number => typeof age === "number" && Number.isFinite(age));
  result.freshness = {
    maxAgeSeconds: options.maxStatusListAgeSeconds ?? null,
    oldestListAgeSeconds: ages.length > 0 ? Math.max(...ages) : null,
  };
  result.policy = {
    // Offline there is no walk and no anchor: the verifier's trust came from the cards it was
    // handed, which is reported as the claim it is rather than dressed up as a chain.
    anchors: [],
    chain_depth_allowed: null,
    accepted_vouchers: null,
    accepted_attesters: {
      source: options.attestedIssuers ? "caller" : "none",
      set: options.attestedIssuers ? [...options.attestedIssuers] : [],
    },
    attested_issuers_supplied: options.attestedIssuers !== undefined,
    freshness: {
      max_age_seconds: result.freshness.maxAgeSeconds,
      oldest_list_age_seconds: result.freshness.oldestListAgeSeconds,
    },
    rollback_memory: { seen_list_serials: options.seenListSerials ? options.seenListSerials.size : null },
    revocation_paths: {
      local_list: (options.revocations ?? null) !== null,
      status_lists: result.checks.find((check) => check.id === "status-lists")?.status === "pass",
      feed: result.checks.find((check) => check.id === "revocation-feed")?.status === "pass",
    },
    trusted_card_source: `caller-asserted: ${options.trustedCardSource ?? "none"}`,
    status_lists_skipped: result.checks.find((check) => check.id === "status-lists")?.status === "skipped",
  };
  // The owner line, on every verdict: a passport is strong or weak about its claims, and whether a
  // verified human stands behind the agent is a separate fact a reader should not have to infer.
  if (result.owner) {
    reasons.push(
      result.owner.verified
        ? `the owner ${result.owner.did} is a verified human, attested by ${result.owner.provider} at assurance ${result.owner.assurance}`
        : result.owner.did === null
          ? "no owner is named: nothing in this passport says a real person stands behind the agent"
          : `the owner ${result.owner.did} is named and not verified: nothing in this passport says a real person stands behind the agent`,
    );
  }
  result.strengthReasons = strong
    ? [
        options.attestedIssuers
          ? "C2, C3 and C4 are each attested by a party other than the agent, and each of those parties is vouched for by a party this verifier accepts."
          : "C2, C3 and C4 are each attested by a party other than the agent. This verifier supplied no attestation list, so no attesting party's own standing was checked: this is role-attested, and no attesting party was shown to be accepted.",
      ]
    : [...reasons, "Treat every self-asserted claim as the agent's own account of itself."];

  result.homeRegistry = signedHome;
  result.capabilities = capabilitiesOf(doc, result.layers);

  const anyFail = checks.some((c) => c.status === "fail") || brokenLayers.length > 0;
  // The word at the top has to say whether revocation was checked at all. A local list that passed
  // is a revocation check; a status list that passed is a revocation check; anything else leaves the
  // passport `valid-unchecked`, whatever else about it verified. Leaving that to a line three rows
  // further down was the shape this pass set out to remove (twelfth pass).
  // A passport that declares a status entry and never had that entry consulted is `valid-unchecked`,
  // whatever a local revocation list says: the local list answers what this operator has decided to
  // distrust, and it cannot stand in for the issuer's own revocation mechanism being read. A local
  // list that passed counts only when there was no declared entry left unread (twelfth pass).
  const revocationChecked = checks.find((c) => c.id === "revocation")?.status === "pass";
  const statusListsChecked = checks.find((c) => c.id === "status-lists")?.status === "pass";
  const declaresStatusEntry = result.layers.some((layer) => layer.present && layer.credentialStatus !== null);
  const declaredListUnread =
    declaresStatusEntry && checks.find((c) => c.id === "status-lists")?.status === "skipped";
  const feedChecked = checks.find((c) => c.id === "revocation-feed")?.status === "pass";
  // A key that is not shown to belong to its identifier is not a checked identity, whatever else passed: the
  // verdict says `valid-unchecked` rather than `valid` (SECURITY: F1, F5).
  const bindingUnchecked = checks.find((c) => c.id === "registry-binding")?.status === "skipped";
  const unchecked = declaredListUnread || bindingUnchecked || (!revocationChecked && !statusListsChecked && !feedChecked);
  // A caller's minimum policy: unchecked revocation is not a verdict this verifier accepts, so it
  // is a failed check with a name rather than a word on a passport that otherwise passed.
  const refusedUnchecked = options.requireRevocationChecked === true && unchecked;
  if (refusedUnchecked) {
    checks.push({
      id: "revocation-required",
      status: "fail",
      detail: declaredListUnread
        ? "this verifier requires revocation to be checked, and a declared status entry was not consulted"
        : "this verifier requires revocation to be checked, and no revocation path ran",
    });
    result.errors.push("revocation was required to be checked, and it was not");
  }
  result.revocation_consulted = revocationChecked || statusListsChecked || feedChecked;
  // `valid` is the field a caller reads without reading the word next to it, so it may not say true about a passport
  // whose key was never shown to belong to its identifier: the binding check is the one that answers "whose key is
  // this", and without it a forged passport is exactly as well-formed as an honest one. The verdict keeps the word
  // `valid-unchecked` - it is not `invalid`, nothing was found wrong - and `valid` says false so the boolean and the
  // word cannot disagree. This is the only case where the two part company: a revocation path that did not run is a
  // weaker verdict, not a doubtful identity. (SECURITY: F1, F5)
  const checked = !anyFail && !refusedUnchecked;
  result.valid = checked && !(bindingUnchecked && options.expectRegistryBinding !== false);
  result.status = !checked ? "invalid" : unchecked ? "valid-unchecked" : "valid";

  // R-097: what verification is worth when the world is on fire, decided here and not next to the path.
  // A caller that says nothing about its services gets nothing new; a caller that does gets a verdict
  // whose status cannot be stronger than the one the same passport earns with everything reachable.
  if (options.serviceState !== undefined) {
    const plan = degradationPlan({ ...options.serviceState, now });
    result.degradation = {
      mode: plan.mode,
      usable: plan.usable,
      revocationAgeSeconds: plan.revocationAgeSeconds,
      ran: [...plan.ran],
      skipped: plan.skipped.map((entry) => ({ check: entry.check, why: entry.why })),
      headline: plan.headline,
    };
    if (plan.mode === "refused") {
      checks.push({ id: "degradation", status: "fail", detail: plan.headline });
      result.errors.push(`degradation: ${plan.headline}`);
      result.valid = false;
      result.status = "invalid";
    } else if (plan.mode === "degraded") {
      checks.push({
        id: "degradation",
        status: "pass",
        detail: `verification continued without the registry: ${plan.skipped.map((entry) => entry.check).join(", ") || "no check"}`,
      });
      // A degraded run never reads like a complete one: the strongest it can be is the status a
      // verifier already gives when a revocation path did not run.
      if (result.status === "valid") result.status = "valid-unchecked";
    }
  }

  // An unchecked verdict says so in its first word. The strength words follow it, because strength is a claim about
  // what vouches for the identity, and a reader who sees only "VALID" has been told the check passed when part of
  // it did not run. (SECURITY: F1, F5)
  const verdictWord = result.status === "invalid" ? "INVALID" : result.status === "valid-unchecked" ? "VALID (not fully checked)" : "VALID";
  if (result.status === "invalid") {
    result.headline = "INVALID";
  } else if (result.strength === "strong") {
    result.headline = `${verdictWord} — strong identity`;
  } else if (result.strength === "role-attested") {
    result.headline = `${verdictWord} — role-attested identity: the attesting parties' own standing was not checked`;
  } else {
    result.headline = `${verdictWord} — weak identity: nothing outside the agent vouches for it`;
  }
  if (result.degradation !== undefined && result.degradation.mode === "refused") {
    result.headline = `INVALID — refused: ${result.degradation.headline}`;
  } else if (result.degradation !== undefined && result.degradation.mode === "degraded") {
    result.headline = `${result.headline} — degraded: ${result.degradation.headline}`;
  }
  return result;
}

/** The role accreditations carried in a card's C1, as compact JWSs. */
function accreditationsIn(card: string): string[] {
  try {
    const body = JSON.parse(Buffer.from(card.split(".")[1] as string, "base64url").toString("utf8")) as {
      layer?: { role_accreditations?: unknown };
    };
    const carried = body.layer?.role_accreditations;
    if (!Array.isArray(carried)) return [];
    return carried
      .map((entry) => (entry !== null && typeof entry === "object" ? (entry as { jws?: unknown }).jws : undefined))
      .filter((jws): jws is string => typeof jws === "string");
  } catch {
    return [];
  }
}
