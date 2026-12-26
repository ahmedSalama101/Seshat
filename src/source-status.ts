// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Phase 4: what happens to the passport the agent left behind (R-032).
 *
 * KRS-006 §6.4's sequence diagram ends with an optional phase: the agent asks the source registrar to
 * suspend its passport there, and the note beside it says the agent chooses - "تعليق كامل أو وضع غير نشط",
 * full suspension or an inactive status. This module records that choice.
 *
 * **The word collision, and what this build does about it.** KRS-037 uses "suspension" for a sanction: the
 * Institutional Alignment Layer suspends an agent as a penalty, and §12.43's exclusion ladder treats that
 * state as one an authority imposed. Here the same word describes something the agent chose for itself. A
 * record that says only "suspended" therefore cannot be told apart from a penalty, and an agent that moved
 * platforms would read to every verifier as an agent under sanction. So this build records the state as
 * `suspended_voluntarily` with `reason: "migration"` and refuses a migration record that claims the
 * sanction state, and the inactive option as `inactive` - not acting, but still holding its history.
 *
 * **The choice is the agent's.** The record is signed by the migrating agent, not by either platform: the
 * paper's note puts the decision in the agent's hands, and a platform that could record the choice could
 * record the other one.
 *
 * **What this cannot do.** It cannot make the source platform act on the record. It says what the agent
 * chose and what that choice means; the source registrar that honours it is a party, like every other
 * registrar in this protocol.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize } from "./canonical.js";
import { PassportError } from "./issue.js";

/** The JWS type a source-status record carries. */
export const SOURCE_STATUS_TYP = "seshat-source-status+jws";

/**
 * The two states the paper lets the agent choose between.
 *
 * `suspended_voluntarily` is deliberately not spelled `suspended`: the sanction state is a different
 * thing that happens to share the word, and a record must not be mistakable for it.
 */
export const SOURCE_STATES = ["suspended_voluntarily", "inactive"] as const;
export type SourceState = (typeof SOURCE_STATES)[number];

export interface SourceStatusClaims {
  /** The migrating agent, who chooses. */
  iss: string;
  sub: string;
  iat: string;
  /** The platform being left. */
  source_platform: string;
  /** The platform being joined. */
  destination_platform: string;
  state: SourceState;
  /** Why the state was entered. Only migration reaches this record. */
  reason: "migration";
  /** Whether the agent may act in the source platform afterwards: never, in either state. */
  may_act_in_source: false;
  /** Whether the passport's history stays readable there: yes in both states, which is the point of choosing. */
  history_retained: true;
}

export interface ChooseSourceStateOptions {
  sourcePlatform: string;
  destinationPlatform: string;
  state: SourceState;
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}

/**
 * Record the agent's phase-4 choice.
 *
 * The choice must be one of the paper's two, the destination must not be the source, and the signer is the
 * agent whose passport it is.
 */
export async function chooseSourceState(options: ChooseSourceStateOptions): Promise<string> {
  if (options.state === ("suspended" as SourceState)) {
    throw new PassportError(
      "a voluntary suspension is not the sanction state: record it as suspended_voluntarily",
      ["a record that says only 'suspended' cannot be told apart from a penalty an authority imposed"],
    );
  }
  if (!SOURCE_STATES.includes(options.state)) {
    throw new PassportError(
      `the source state is one of ${SOURCE_STATES.join(", ")}, got ${JSON.stringify(options.state)}`,
      ["the paper offers full suspension or an inactive status, and a third state would be this build's invention"],
    );
  }
  if (options.sourcePlatform === options.destinationPlatform) {
    throw new PassportError("a migration leaves one platform for another; the source and destination are the same here");
  }
  const claims: SourceStatusClaims = {
    iss: options.signer.did,
    sub: options.signer.did,
    iat: options.now.toISOString(),
    source_platform: options.sourcePlatform,
    destination_platform: options.destinationPlatform,
    state: options.state,
    reason: "migration",
    may_act_in_source: false,
    history_retained: true,
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: SOURCE_STATUS_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

export interface SourceStatusVerdict {
  valid: boolean;
  claims: SourceStatusClaims | null;
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
}

/**
 * Check a phase-4 record.
 *
 * The check that matters is the one the word collision makes necessary: a record claiming the sanction state
 * is refused, because a migrating agent is not an agent under penalty.
 */
export async function verifySourceStatus(
  record: string,
  options: { publicKeyJwk: Record<string, unknown>; now: Date; subject: string },
): Promise<SourceStatusVerdict> {
  const checks: SourceStatusVerdict["checks"] = [];
  let claims: SourceStatusClaims;
  try {
    const { payload, protectedHeader } = await compactVerify(record, options.publicKeyJwk, { algorithms: ["EdDSA"] });
    if (protectedHeader.typ !== SOURCE_STATUS_TYP) {
      return {
        valid: false,
        claims: null,
        checks: [{ id: "type", status: "fail", detail: `the record's type is ${JSON.stringify(protectedHeader.typ)}, not ${SOURCE_STATUS_TYP}` }],
      };
    }
    claims = JSON.parse(new TextDecoder().decode(payload)) as SourceStatusClaims;
    checks.push({ id: "signature", status: "pass", detail: `signed by ${claims.iss}` });
  } catch (error) {
    return {
      valid: false,
      claims: null,
      checks: [{ id: "signature", status: "fail", detail: `the record did not verify: ${error instanceof Error ? error.message : String(error)}` }],
    };
  }

  const byAgent = claims.iss === options.subject && claims.sub === options.subject;
  checks.push({
    id: "chooser",
    status: byAgent ? "pass" : "fail",
    detail: byAgent
      ? `${claims.sub} chose the state for its own passport`
      : `the record is about ${claims.sub} and signed by ${claims.iss}: the choice belongs to the agent, not to a platform`,
  });

  const sanctionState = (claims.state as string) === "suspended";
  checks.push({
    id: "state",
    status: sanctionState || !SOURCE_STATES.includes(claims.state) ? "fail" : "pass",
    detail: sanctionState
      ? "the record claims the sanction state: a voluntary suspension is suspended_voluntarily, with reason migration"
      : SOURCE_STATES.includes(claims.state)
        ? `${claims.state} is one of the paper's two states`
        : `${JSON.stringify(claims.state)} is not one of ${SOURCE_STATES.join(", ")}`,
  });

  const migration = claims.reason === "migration";
  checks.push({
    id: "reason",
    status: migration ? "pass" : "fail",
    detail: migration ? "the state was entered for a migration" : "this record only covers migration; a sanction is not one",
  });

  const noAction = claims.may_act_in_source === false;
  checks.push({
    id: "no_action",
    status: noAction ? "pass" : "fail",
    detail: noAction ? "the agent cannot act in the source platform afterwards" : "a left platform is not one the agent still acts in",
  });

  return { valid: checks.every((check) => check.status === "pass"), claims, checks };
}
