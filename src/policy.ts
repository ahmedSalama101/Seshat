// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A relying party's requirements, and the decision they produce.
 *
 * Verification answers what a passport *is*: which layers, who signed them, what level each one
 * reached, whether revocation was checked. It deliberately does not answer whether that is enough,
 * because "enough" is the relying party's judgement and not a fact about the passport. This module
 * is where a relying party states that judgement once, as data, and gets an answer that says which
 * rule failed.
 *
 * Two properties are worth stating because they decide the shape:
 *
 *  - **A policy can only narrow.** It is evaluated against a verdict that was already reached, so it
 *    can refuse a passport the verifier accepted; it cannot make the verifier accept one it refused.
 *    An `invalid` verdict is a rejection before any rule is read.
 *  - **Every rule reports by name.** A decision says which rule failed and with what value, in the
 *    same spirit as the verdict's checks: a decision a reader cannot trace back to a requirement is
 *    a decision nobody can act on.
 */

import { CURRENCY_RULE, isCurrency } from "./currency.js";
import { isDidSeshat } from "./didseshat.js";
import { CAPABILITY_NAME, evaluateCapability } from "./capabilities.js";
import { TRUST_RANK } from "./layers.js";
import { LAYER_KEYS } from "./types.js";
import type { IssuerRole, LayerKey, TrustLevel } from "./types.js";
import { verdictWindowProblem, type VerifyResult } from "./verify.js";

/** What one layer must satisfy. A layer named here is required unless `required: false`. */
export interface LayerRequirement {
  layer: LayerKey;
  /** Default true: naming a layer in a policy asks for it. */
  required?: boolean;
  /** The `seshat.issuer_role` the credential must carry. Defaults to the role the layer mandates. */
  roles?: IssuerRole[];
  /** The issuers allowed to sign this layer. An empty list is refused rather than read as "any". */
  issuers?: string[];
  /** The minimum level this layer must reach. */
  minTrust?: TrustLevel;
  /** The maximum age of this credential, from its `iat`, in seconds. */
  maxAgeSeconds?: number;
  /** Require this credential to declare a status entry, so somebody can revoke it. */
  requireStatusEntry?: boolean;
}

/**
 * What a relying party requires of a passport.
 *
 * Absent fields are requirements that were not stated, never requirements that were waived: a
 * policy that says nothing about freshness accepts a list of any age, and the decision says which
 * rules it checked so that an operator can see the difference between "passed" and "not asked".
 */
export interface AcceptancePolicy {
  /** A label for the decision, so a log line says which policy produced it. */
  name?: string;
  /** Per-layer requirements. A layer not named here is not required by this policy. */
  layers?: LayerRequirement[];
  /** The minimum strength for the passport as a whole. */
  minStrength?: Strength;
  /** The maximum age of the passport itself, from `issued_at`, in seconds. */
  maxPassportAgeSeconds?: number;
  /** The maximum age of the oldest status list the verification read, in seconds. */
  maxStatusListAgeSeconds?: number;
  /** Require that revocation was actually checked, rather than skipped or allowed unchecked. */
  requireRevocationChecked?: boolean;
  /**
   * Require that the passport's key was tied to its identifier by its home registry.
   *
   * Off by default, and deliberately: `valid` is false for a passport whose binding was not checked, so a policy that
   * read only that boolean would refuse every 1.0 passport - and refusing is a decision the relying party makes, not
   * one the verdict imposes. A policy that wants the binding says so here, and the refusal names the rule.
   * (SECURITY: F1, F5)
   */
  requireRegistryBinding?: boolean;
  /**
   * Require that the work record's attestations were examined for a loop, and that none was found.
   *
   * A loop is not a verification failure: the attestations verify and are discounted, so the
   * passport stays valid with nothing counted. Whether an unexamined record is acceptable is the
   * relying party's judgement, which is why this is a policy rule and not a check that fails.
   */
  requireIndependence?: boolean;
  /**
   * Layers this relying party requires to be issued by somebody other than the agent itself (R-034).
   *
   * A layer the agent signed reads `self-asserted`, and that is the right answer for a protocol that
   * refuses nothing by default: the claim is carried and labelled. Whether a self-issued C2 is enough
   * is not the protocol's judgement, it is the relying party's, so it is a policy rule and not a
   * check. A policy that names a layer here fails closed on a self-issued one and the decision says
   * which layer and which rule; a policy that names none gets the labelling and nothing more.
   */
  requireIssuerSignedLayers?: LayerKey[];
  /**
   * Require the passport's quorum signature to be met (SPEC 20). A passport without one, or with
   * fewer than k shares, is refused by this rule rather than by the verdict: lacking a quorum is not
   * invalidity, it is the absence of an assurance this relying party asked for.
   */
  requireThresholdQuorum?: boolean;
  /** If set, at least k independently authenticated signers must be on this relying-party list. */
  trustedQuorumSigners?: string[];
  /** Both declared k and the number of counted signers that this policy accepts must reach this floor. */
  minQuorumSigners?: number;
  /**
   * A capability this relying party requires, and what it wants to do with it.
   *
   * The limit is read from the passport's C2 capability list and never from this policy or from a
   * request: a policy that could raise a limit would be a policy granting itself permission. What a
   * policy states is the action it needs, so the answer is "the passport allows this much" rather
   * than "somebody asked for this much".
   */
  requireCapability?: CapabilityRequirement | CapabilityRequirement[];
}

/** One capability requirement: the action, and optionally what the relying party needs to do. */
export interface CapabilityRequirement {
  capability: string;
  /** The amount this relying party would need to move or commit, with its currency. */
  amount?: string;
  currency?: string;
  /** How many times this relying party would need to do it. */
  count?: number;
  /** The minimum trust the C2 layer that states the capability must have. */
  minTrust?: TrustLevel;
}

/** The three words a verdict can carry, weakest first. */
export type Strength = "weak" | "role-attested" | "strong";

const STRENGTH_RANK: Record<Strength, number> = { weak: 0, "role-attested": 1, strong: 2 };

export interface PolicyViolation {
  /** The rule, as `layers.<layer>.<field>` or the top-level field it came from. */
  rule: string;
  detail: string;
}

export interface PolicyDecision {
  decision: "accept" | "reject";
  /** The policy that produced this decision, echoed so a stored decision is readable alone. */
  policy_name: string | null;
  /** How many rules the policy stated, so "accepted" and "nothing asked" are different answers. */
  rules_checked: number;
  violations: PolicyViolation[];
  /** The instant the ages were measured against, so a stored decision is reproducible. */
  evaluated_at: string;
}

/** Seconds from an ISO timestamp to `now`, or null when the timestamp cannot be read. */
function ageSeconds(timestamp: string | null, now: Date): number | null {
  if (timestamp === null) return null;
  const at = Date.parse(timestamp);
  if (Number.isNaN(at)) return null;
  return Math.floor((now.getTime() - at) / 1000);
}

/**
 * Evaluate a policy against a verdict.
 *
 * `now` is where the ages are measured from and defaults to the clock. Pass the instant the
 * verification used when the two must agree: a passport verified as of last week and judged by
 * today's clock is being judged about two different moments.
 */
export function evaluateAcceptancePolicy(
  verdict: VerifyResult,
  policy: AcceptancePolicy,
  options: {
    now?: Date;
    /**
     * The federated verdict, when the passport was checked against a registry. The offline verdict
     * a federated run carries is what the layer rules read; this is the walk's own answer, and a
     * failed walk is a rejection like any other.
     */
    federated?: { valid: boolean; errors: string[] };
  } = {},
): PolicyDecision {
  const now = options.now ?? new Date();
  const violations: PolicyViolation[] = [];
  let rules = 0;

  const reject = (rule: string, detail: string): void => {
    violations.push({ rule, detail });
  };

  // An invalid passport is not a candidate, whatever the policy asks for. Said as a rule so a
  // decision never reads "accept" next to a failed verdict. What is refused here is `invalid`: a verdict that is
  // `valid-unchecked` found nothing wrong and left a question open - whose key this is, whether revocation was read -
  // and which open questions a relying party accepts is what the rules below are for. Reading `valid` instead would
  // make every 1.0 passport unacceptable without anybody asking for that. (SECURITY: F1, F5)
  rules += 1;
  if (verdict.status === "invalid") {
    const why = verdict.errors.length > 0 ? verdict.errors[0] : "the verification failed";
    reject("verdict", `the passport did not verify: ${why}`);
  }
  if (policy.requireRegistryBinding === true) {
    rules += 1;
    const binding = verdict.checks.find((check) => check.id === "registry-binding");
    if (binding?.status !== "pass") {
      reject(
        "requireRegistryBinding",
        binding?.status === "skipped"
          ? `this policy requires the key to be bound to its identifier, and the check did not run: ${binding.detail}`
          : `this policy requires the key to be bound to its identifier, and ${binding?.status === "fail" ? binding.detail : "no binding check was recorded"}`,
      );
    }
  }

  // A verdict states how long it may be used (SPEC §8.2). Past that instant it is not stale, it is
  // unusable: the status it answered has changed and nobody looked again. This comes before the
  // other rules because every one of them reads an answer that is only as good as its moment.
  rules += 1;
  const windowProblem = verdictWindowProblem(verdict, now);
  if (windowProblem !== null) {
    reject("verdict_window", `${windowProblem}, so the passport has to be verified again`);
  }

  if (options.federated !== undefined) {
    rules += 1;
    if (!options.federated.valid) {
      const why = options.federated.errors.length > 0 ? options.federated.errors[0] : "the federated verification failed";
      reject("federation", `the passport did not verify against its registries: ${why}`);
    }
  }

  if (policy.minStrength !== undefined) {
    rules += 1;
    if (STRENGTH_RANK[verdict.strength] < STRENGTH_RANK[policy.minStrength]) {
      reject(
        "minStrength",
        `the passport is ${verdict.strength}, and this policy requires at least ${policy.minStrength}`,
      );
    }
  }

  if (policy.maxPassportAgeSeconds !== undefined) {
    rules += 1;
    const age = ageSeconds(verdict.issuedAt, now);
    if (age === null) {
      reject("maxPassportAgeSeconds", "the passport carries no readable issued_at, so its age cannot be checked");
    } else if (age > policy.maxPassportAgeSeconds) {
      reject(
        "maxPassportAgeSeconds",
        `the passport was issued ${age}s ago, and this policy allows ${policy.maxPassportAgeSeconds}s`,
      );
    }
  }

  if (policy.maxStatusListAgeSeconds !== undefined) {
    rules += 1;
    const age = verdict.freshness.oldestListAgeSeconds;
    if (age === null) {
      reject(
        "maxStatusListAgeSeconds",
        "no status list was read, so there is no list age to compare against this policy",
      );
    } else if (age > policy.maxStatusListAgeSeconds) {
      reject(
        "maxStatusListAgeSeconds",
        `the oldest status list read was ${age}s old, and this policy allows ${policy.maxStatusListAgeSeconds}s`,
      );
    }
  }

  if (policy.requireRevocationChecked === true) {
    rules += 1;
    // The rule is about revocation, so it reads the revocation fields rather than the verdict word. A verdict can be
    // `valid-unchecked` because nothing tied the key to its identifier, and that is a different question from this
    // one; answering it here would refuse a passport that did check revocation, for a reason this policy never asked
    // about. (SECURITY: F1, F5)
    if (!verdict.revocation_consulted) {
      reject(
        "requireRevocationChecked",
        verdict.status === "valid-unchecked"
          ? "the verdict is valid-unchecked and no revocation path was consulted: a declared status entry was not checked"
          : "no revocation path ran, so this policy's requirement was not met",
      );
    }
  }

  if (policy.requireIssuerSignedLayers !== undefined && policy.requireIssuerSignedLayers.length > 0) {
    rules += 1;
    for (const layer of policy.requireIssuerSignedLayers) {
      const found = verdict.layers.find((entry) => entry.layer === layer);
      if (!found || !found.present) {
        reject("requireIssuerSignedLayers", `${layer} is not in this passport, so it cannot be issuer-signed`);
      } else if (found.trust === "self-asserted") {
        reject(
          "requireIssuerSignedLayers",
          `${layer} is self-asserted: ${found.issuer ?? "the agent"} signed its own claim, and this policy requires an issuer other than the agent (R-034)`,
        );
      }
    }
  }

  const check = verdict.checks.find((entry) => entry.id === "threshold-quorum");
  const quorum = verdict.quorum;
  const allowedSigners = policy.trustedQuorumSigners === undefined ? null : new Set(policy.trustedQuorumSigners);
  const trustedCount = new Set(quorum?.counted.filter((did) => allowedSigners === null || allowedSigners.has(did))).size;
  if (policy.requireThresholdQuorum === true || allowedSigners !== null) {
    rules += 1;
    if (check?.status !== "pass" || quorum?.met !== true) {
      reject("requireThresholdQuorum", `the independently authenticated quorum is not met: ${check?.detail ?? "no quorum was verified"}`);
    } else if (allowedSigners !== null && trustedCount < quorum.k) {
      reject("trustedQuorumSigners", `${trustedCount} of ${quorum.k} required signers are on the relying party's list`);
    }
  }
  if (policy.minQuorumSigners !== undefined) {
    rules += 1;
    const minimum = policy.minQuorumSigners;
    if (!Number.isSafeInteger(minimum) || minimum < 1) {
      reject("minQuorumSigners", "the policy's minimum must be a positive safe integer");
    } else if (check?.status !== "pass" || quorum?.met !== true) {
      reject("minQuorumSigners", `no independently authenticated quorum met the policy's minimum of ${minimum}`);
    } else {
      if (quorum.k < minimum) {
        reject("minQuorumSigners", `the passport declares k=${quorum.k}, below the relying party's minimum of ${minimum}`);
      }
      if (trustedCount < minimum) {
        reject("minQuorumSigners", `${trustedCount} counted signers meet the relying party's criteria; the minimum is ${minimum}`);
      }
    }
  }
  if (policy.requireIndependence === true) {
    rules += 1;
    const independence = verdict.work.independence;
    if (!independence.checked) {
      reject("requireIndependence", `the work record's independence was not examined: ${independence.reason}`);
    } else if (independence.loops > 0) {
      reject("requireIndependence", `the work record's attestations form ${independence.loops} loop(s), so they are not independent`);
    }
  }

  const capabilityRequirements =
    policy.requireCapability === undefined
      ? []
      : Array.isArray(policy.requireCapability)
        ? policy.requireCapability
        : [policy.requireCapability];
  for (const requirement of capabilityRequirements) {
    const prefix = `requireCapability.${requirement.capability}`;
    rules += 1;
    if (!verdict.capabilities.present) {
      reject(prefix, `the passport states no capability list, so ${requirement.capability} cannot be confirmed`);
      continue;
    }
    // A capability list in a self-issued C2 is the agent's own declaration: it can mint whatever
    // limits it likes. So the default is that a self-asserted list does not answer a relying party's
    // requirement at all - a policy that wants to accept one has to say `minTrust: "self-asserted"`
    // explicitly, which is a decision someone made rather than one nobody made.
    const minimum = requirement.minTrust ?? "peer-attested";
    rules += 1;
    const level = verdict.capabilities.layerTrust;
    if (level === null) {
      reject(`${prefix}.minTrust`, `the capability list carries no trust level, so ${minimum} cannot be confirmed`);
      continue;
    }
    if (TRUST_RANK[level] < TRUST_RANK[minimum]) {
      reject(
        `${prefix}.minTrust`,
        requirement.minTrust === undefined
          ? `the capability list is ${level}, and a self-issued list cannot answer this requirement: the agent sets its own limits. A policy that means to accept one says minTrust: "self-asserted"`
          : `the capability list is ${level}, and this policy requires at least ${minimum}`,
      );
      continue;
    }
    const decision = evaluateCapability(verdict.capabilities.entries, {
      capability: requirement.capability,
      ...(requirement.amount !== undefined
        ? { amount: { value: requirement.amount, currency: requirement.currency as string } }
        : {}),
      ...(requirement.count !== undefined ? { count: requirement.count } : {}),
    });
    if (!decision.allowed) reject(prefix, decision.detail);
  }

  for (const requirement of policy.layers ?? []) {
    const prefix = `layers.${requirement.layer}`;
    const required = requirement.required !== false;
    const found = verdict.layers.find((entry) => entry.layer === requirement.layer);

    if (!found || !found.present) {
      rules += 1;
      if (required) reject(prefix, `${requirement.layer} is required by this policy and is not present`);
      continue;
    }

    if (requirement.roles !== undefined) {
      rules += 1;
      if (requirement.roles.length === 0) {
        reject(`${prefix}.roles`, "the policy lists no role for this layer, which would accept nothing; refusing rather than reading it as any role");
      } else if (found.issuerRole === null || !requirement.roles.includes(found.issuerRole)) {
        reject(
          `${prefix}.roles`,
          `${requirement.layer} was issued in role ${JSON.stringify(found.issuerRole)}, and this policy requires one of ${requirement.roles.join(", ")}`,
        );
      }
    }

    if (requirement.issuers !== undefined) {
      rules += 1;
      if (requirement.issuers.length === 0) {
        reject(`${prefix}.issuers`, "the policy lists no issuer for this layer, which would accept nothing; refusing rather than reading it as any issuer");
      } else if (found.issuer === null || !requirement.issuers.includes(found.issuer)) {
        reject(
          `${prefix}.issuers`,
          `${requirement.layer} was issued by ${found.issuer ?? "nobody readable"}, which is not on this policy's list`,
        );
      }
    }

    if (requirement.minTrust !== undefined) {
      rules += 1;
      const level: TrustLevel | null = found.trust;
      if (level === null) {
        reject(`${prefix}.minTrust`, `${requirement.layer} carries no trust level, so ${requirement.minTrust} cannot be confirmed`);
      } else if (TRUST_RANK[level] < TRUST_RANK[requirement.minTrust]) {
        reject(
          `${prefix}.minTrust`,
          `${requirement.layer} is ${level}, and this policy requires at least ${requirement.minTrust}`,
        );
      }
    }

    if (requirement.maxAgeSeconds !== undefined) {
      rules += 1;
      const age = ageSeconds(found.issuedAt, now);
      if (age === null) {
        reject(`${prefix}.maxAgeSeconds`, `${requirement.layer} carries no readable iat, so its age cannot be checked`);
      } else if (age > requirement.maxAgeSeconds) {
        reject(
          `${prefix}.maxAgeSeconds`,
          `${requirement.layer} was issued ${age}s ago, and this policy allows ${requirement.maxAgeSeconds}s`,
        );
      }
    }

    if (requirement.requireStatusEntry === true) {
      rules += 1;
      if (found.credentialStatus === null) {
        reject(
          `${prefix}.requireStatusEntry`,
          `${requirement.layer} declares no status entry, so nobody can revoke it`,
        );
      }
    }
  }

  return {
    decision: violations.length === 0 ? "accept" : "reject",
    policy_name: policy.name ?? null,
    rules_checked: rules,
    violations,
    evaluated_at: now.toISOString(),
  };
}

/**
 * Read a policy from untrusted JSON.
 *
 * Every field is checked by name and type, and an unknown field is refused rather than ignored: a
 * policy with a typo in it is a policy that asks for less than its author thinks, and silently
 * accepting one is how a relying party ends up with no rule where it believed it had one.
 */
export function parseAcceptancePolicy(input: unknown): AcceptancePolicy {
  function fail(message: string): never {
    throw new Error(`policy: ${message}`);
  }
  if (input === null || typeof input !== "object" || Array.isArray(input)) fail("must be a JSON object");
  const raw = input as Record<string, unknown>;
  const allowed = new Set([
    "name",
    "layers",
    "minStrength",
    "maxPassportAgeSeconds",
    "maxStatusListAgeSeconds",
    "requireRevocationChecked",
    "requireIndependence",
    "requireThresholdQuorum",
    "trustedQuorumSigners",
    "minQuorumSigners",
    "requireCapability",
    "requireIssuerSignedLayers",
  ]);
  for (const key of Object.keys(raw)) {
    if (!allowed.has(key)) fail(`unknown field ${JSON.stringify(key)}; known fields are ${[...allowed].join(", ")}`);
  }

  const policy: AcceptancePolicy = {};
  if (raw.name !== undefined) {
    if (typeof raw.name !== "string" || raw.name.trim() === "") fail("name must be a non-empty string");
    policy.name = raw.name;
  }
  if (raw.minStrength !== undefined) {
    if (raw.minStrength !== "weak" && raw.minStrength !== "role-attested" && raw.minStrength !== "strong") {
      fail(`minStrength must be weak, role-attested or strong, got ${JSON.stringify(raw.minStrength)}`);
    }
    policy.minStrength = raw.minStrength;
  }
  for (const field of ["maxPassportAgeSeconds", "maxStatusListAgeSeconds"] as const) {
    const value = raw[field];
    if (value === undefined) continue;
    if (!Number.isInteger(value) || (value as number) < 0) fail(`${field} must be a non-negative integer, got ${JSON.stringify(value)}`);
    policy[field] = value as number;
  }
  if (raw.requireRevocationChecked !== undefined) {
    if (typeof raw.requireRevocationChecked !== "boolean") fail("requireRevocationChecked must be true or false");
    policy.requireRevocationChecked = raw.requireRevocationChecked;
  }
  if (raw.requireIndependence !== undefined) {
    if (typeof raw.requireIndependence !== "boolean") fail("requireIndependence must be true or false");
    policy.requireIndependence = raw.requireIndependence;
  }

  if (raw.requireThresholdQuorum !== undefined) {
    if (typeof raw.requireThresholdQuorum !== "boolean") fail("requireThresholdQuorum must be true or false");
    policy.requireThresholdQuorum = raw.requireThresholdQuorum;
  }
  if (raw.minQuorumSigners !== undefined) {
    const value = raw.minQuorumSigners;
    if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) fail("minQuorumSigners must be a positive safe integer");
    policy.minQuorumSigners = value;
  }
  if (raw.trustedQuorumSigners !== undefined) {
    const signers = raw.trustedQuorumSigners;
    if (!Array.isArray(signers) || signers.length === 0 || signers.some((did) => !isDidSeshat(did))) {
      fail("trustedQuorumSigners must be a non-empty array of did:seshat identifiers");
    }
    const unique = new Set(signers as string[]);
    if (unique.size !== (signers as string[]).length) fail("trustedQuorumSigners cannot name a signer twice");
    policy.trustedQuorumSigners = [...unique];
  }

  if (raw.requireIssuerSignedLayers !== undefined) {
    if (!Array.isArray(raw.requireIssuerSignedLayers)) fail("requireIssuerSignedLayers must be an array of layer keys");
    const layers: LayerKey[] = [];
    for (const entry of raw.requireIssuerSignedLayers) {
      if (typeof entry !== "string" || !(LAYER_KEYS as readonly string[]).includes(entry)) {
        fail(`requireIssuerSignedLayers names ${JSON.stringify(entry)}, which is not one of ${LAYER_KEYS.join(", ")}`);
      }
      if (!layers.includes(entry as LayerKey)) layers.push(entry as LayerKey);
    }
    policy.requireIssuerSignedLayers = layers;
  }

  if (raw.requireCapability !== undefined) {
    const list = Array.isArray(raw.requireCapability) ? raw.requireCapability : [raw.requireCapability];
    if (list.length === 0) fail("requireCapability cannot be an empty array: it would require nothing");
    const requirements: CapabilityRequirement[] = [];
    list.forEach((entry, index) => {
      const where = `requireCapability[${index}]`;
      if (entry === null || typeof entry !== "object" || Array.isArray(entry)) fail(`${where} must be an object`);
      const item = entry as Record<string, unknown>;
      const allowedFields = new Set(["capability", "amount", "currency", "count", "minTrust"]);
      for (const key of Object.keys(item)) {
        if (!allowedFields.has(key)) fail(`${where}: unknown field ${JSON.stringify(key)}`);
      }
      if (typeof item.capability !== "string" || !CAPABILITY_NAME.test(item.capability)) {
        fail(`${where}.capability must be a dotted capability name such as "payments.refund"`);
      }
      const requirement: CapabilityRequirement = { capability: item.capability as string };
      if (item.amount !== undefined) {
        if (typeof item.amount !== "string" || !/^\d+(?:\.\d{1,6})?$/.test(item.amount)) {
          fail(`${where}.amount must be a decimal string such as "5000.00"`);
        }
        if (!isCurrency(item.currency)) {
          fail(`${where}.currency must be ${CURRENCY_RULE}, and is required with amount`);
        }
        requirement.amount = item.amount as string;
        requirement.currency = item.currency as string;
      } else if (item.currency !== undefined) {
        fail(`${where}.currency belongs with amount`);
      }
      if (item.count !== undefined) {
        if (typeof item.count !== "number" || !Number.isSafeInteger(item.count) || item.count < 0) {
          fail(`${where}.count must be a non-negative integer`);
        }
        requirement.count = item.count as number;
      }
      if (item.minTrust !== undefined) {
        if (item.minTrust !== "self-asserted" && item.minTrust !== "peer-attested" && item.minTrust !== "role-attested") {
          fail(`${where}.minTrust must be self-asserted, peer-attested or role-attested`);
        }
        requirement.minTrust = item.minTrust as TrustLevel;
      }
      requirements.push(requirement);
    });
    policy.requireCapability = Array.isArray(raw.requireCapability) ? requirements : (requirements[0] as CapabilityRequirement);
  }

  if (raw.layers !== undefined) {
    if (!Array.isArray(raw.layers)) fail("layers must be an array");
    const layers: LayerRequirement[] = [];
    const seen = new Set<string>();
    (raw.layers as unknown[]).forEach((entry, index) => {
      const where = `layers[${index}]`;
      if (entry === null || typeof entry !== "object" || Array.isArray(entry)) fail(`${where} must be an object`);
      const item = entry as Record<string, unknown>;
      const layerAllowed = new Set(["layer", "required", "roles", "issuers", "minTrust", "maxAgeSeconds", "requireStatusEntry"]);
      for (const key of Object.keys(item)) {
        if (!layerAllowed.has(key)) fail(`${where}: unknown field ${JSON.stringify(key)}`);
      }
      const layerName = item.layer;
      if (typeof layerName !== "string") fail(`${where}.layer must be a layer key`);
      if (!(LAYER_KEYS as readonly string[]).includes(layerName)) {
        fail(`${where}.layer is ${JSON.stringify(layerName)}, which is not one of ${LAYER_KEYS.join(", ")}`);
      }
      if (seen.has(layerName)) fail(`${where}.layer names ${layerName} twice`);
      seen.add(layerName);
      const requirement: LayerRequirement = { layer: layerName as LayerKey };
      const requiredValue = item.required;
      if (requiredValue !== undefined) {
        if (typeof requiredValue !== "boolean") fail(`${where}.required must be true or false`);
        requirement.required = requiredValue;
      }
      if (item.roles !== undefined) {
        if (!Array.isArray(item.roles) || item.roles.some((role) => typeof role !== "string")) {
          fail(`${where}.roles must be an array of role names`);
        }
        requirement.roles = item.roles as IssuerRole[];
      }
      if (item.issuers !== undefined) {
        if (!Array.isArray(item.issuers) || item.issuers.some((did) => typeof did !== "string")) {
          fail(`${where}.issuers must be an array of DIDs`);
        }
        requirement.issuers = item.issuers as string[];
      }
      if (item.minTrust !== undefined) {
        if (item.minTrust !== "self-asserted" && item.minTrust !== "peer-attested" && item.minTrust !== "role-attested") {
          fail(`${where}.minTrust must be self-asserted, peer-attested or role-attested`);
        }
        requirement.minTrust = item.minTrust;
      }
      if (item.maxAgeSeconds !== undefined) {
        if (!Number.isInteger(item.maxAgeSeconds) || (item.maxAgeSeconds as number) < 0) {
          fail(`${where}.maxAgeSeconds must be a non-negative integer`);
        }
        requirement.maxAgeSeconds = item.maxAgeSeconds as number;
      }
      const statusEntryValue = item.requireStatusEntry;
      if (statusEntryValue !== undefined) {
        if (typeof statusEntryValue !== "boolean") fail(`${where}.requireStatusEntry must be true or false`);
        requirement.requireStatusEntry = statusEntryValue;
      }
      layers.push(requirement);
    });
    policy.layers = layers;
  }

  return policy;
}

/** One line and, when refused, the rules that refused it. */
export function formatPolicyDecision(decision: PolicyDecision): string[] {
  const lines: string[] = [];
  const label = decision.policy_name === null ? "" : ` ${decision.policy_name}`;
  lines.push(
    decision.decision === "accept"
      ? `DECISION  ACCEPT${label} (${decision.rules_checked} rule(s) checked)`
      : `DECISION  REJECT${label} (${decision.violations.length} of ${decision.rules_checked} rule(s) failed)`,
  );
  for (const violation of decision.violations) {
    lines.push(`  · ${violation.rule}: ${violation.detail}`);
  }
  return lines;
}
