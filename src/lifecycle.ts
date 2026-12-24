// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The passport's lifecycle states, derived from what a passport carries (SPEC §12.21, R-028).
 *
 * The papers define a state machine - BOOTSTRAP → ONBOARDING → ACTIVE → {UPDATING, SUSPENDED,
 * MIGRATING} → REVOKED - and this repository never had one: a passport was issued or it was not, and
 * the only lifecycle fact anything read was `passport_meta.revocation_status`.
 *
 * **The state is derived, not stored.** Adding a state member to the wire would be a change that makes
 * older verifiers read newer passports differently, and the states the papers describe are all
 * *observable* from what a passport already carries: which layers are present, whether it supersedes an
 * earlier one, what it says about its own standing, and whether a revocation is recorded against it. So
 * this module reads the state off the document, and adds nothing to it.
 *
 * **Nothing here refuses a passport.** The transition table says which moves the papers allow, and the
 * verdict reports the state a passport is in and whether the move it implies is one the papers name.
 * That is additive by construction: a passport that verified before this module existed verifies now,
 * and a caller that wants the stricter reading asks for it explicitly.
 */

import type { PassportEnvelope } from "./types.js";

/** The states the papers name, in the order they occur. */
export const LIFECYCLE_STATES = ["BOOTSTRAP", "ONBOARDING", "ACTIVE", "UPDATING", "SUSPENDED", "MIGRATING", "REVOKED"] as const;
export type LifecycleState = (typeof LIFECYCLE_STATES)[number];

/**
 * The transitions the papers define.
 *
 * `SUSPENDED → ACTIVE` is R-031's remediation path: a suspension the agent cannot come back from is a
 * revocation with extra steps, and the papers say so by requiring the way back.
 */
export const LIFECYCLE_TRANSITIONS: Record<LifecycleState, readonly LifecycleState[]> = {
  BOOTSTRAP: ["ONBOARDING"],
  ONBOARDING: ["ACTIVE"],
  ACTIVE: ["UPDATING", "SUSPENDED", "MIGRATING", "REVOKED"],
  UPDATING: ["ACTIVE", "SUSPENDED", "REVOKED"],
  SUSPENDED: ["ACTIVE", "REVOKED"],
  MIGRATING: ["ACTIVE", "REVOKED"],
  REVOKED: [],
};

/** The layers a passport carries, as layer keys. */
function layersOf(passport: PassportEnvelope): string[] {
  return Object.entries(passport.credentials ?? {})
    .filter(([, credential]) => typeof credential === "string")
    .map(([layer]) => layer);
}

export interface LifecycleReading {
  state: LifecycleState;
  /** Why that state, in words a person can read. */
  because: string;
  /** The moves the papers allow from here. */
  may_move_to: readonly LifecycleState[];
}

/**
 * Read the state off a passport.
 *
 * The order matters, and it is the order of the paper's machine: a passport that says it is out of
 * service is out of service whatever else it carries; one that supersedes another is UPDATING; one with
 * only C1 is in BOOTSTRAP; one with C1 and C2 but no economic record is still ONBOARDING; anything with
 * the full set is ACTIVE.
 */
export function readLifecycle(passport: PassportEnvelope): LifecycleReading {
  const declared = passport.passport_meta?.revocation_status;
  if (declared === "revoked") {
    return { state: "REVOKED", because: "the passport declares itself revoked", may_move_to: LIFECYCLE_TRANSITIONS.REVOKED };
  }
  if (declared === "suspended") {
    return {
      state: "SUSPENDED",
      because: "the passport declares itself suspended, and R-031 gives it a path back to ACTIVE",
      may_move_to: LIFECYCLE_TRANSITIONS.SUSPENDED,
    };
  }
  const layers = layersOf(passport);
  if (passport.passport_meta?.previous_version_hash) {
    return {
      state: "UPDATING",
      because: "the passport supersedes an earlier version, which is the paper's UPDATING state until the new one is accepted",
      may_move_to: LIFECYCLE_TRANSITIONS.UPDATING,
    };
  }
  if (layers.length <= 1) {
    return { state: "BOOTSTRAP", because: "the passport carries only its core identity, which is the paper's bootstrap", may_move_to: LIFECYCLE_TRANSITIONS.BOOTSTRAP };
  }
  if (!layers.includes("C4_economic_reputation")) {
    return {
      state: "ONBOARDING",
      because: "the passport has its qualifications but no economic record yet, which is the paper's onboarding",
      may_move_to: LIFECYCLE_TRANSITIONS.ONBOARDING,
    };
  }
  return { state: "ACTIVE", because: "the passport carries an economic record and declares no suspension", may_move_to: LIFECYCLE_TRANSITIONS.ACTIVE };
}

/** The stage a passport has reached, as a number that only moves forward. */
export const LIFECYCLE_STAGES = ["BOOTSTRAP", "ONBOARDING", "ACTIVE"] as const;

/**
 * The stage a passport has reached, ignoring the declaration.
 *
 * The papers draw one line where there are two axes, and this is the first of them: how far an agent
 * has got. A stage only moves forward - an agent does not go back to having no economic record - and
 * dropping a layer to move back is a new identity rather than a renewal.
 */
export function stageOf(passport: PassportEnvelope): (typeof LIFECYCLE_STAGES)[number] {
  const layers = layersOf(passport);
  if (layers.length <= 1) return "BOOTSTRAP";
  return layers.includes("C4_economic_reputation") ? "ACTIVE" : "ONBOARDING";
}

/**
 * The ways one version may not follow another, empty when the move is one the machine defines.
 *
 * Two axes, and the second is the declaration: a revoked passport has no moves at all, and a
 * suspension is lifted by the authority that imposed it rather than by a renewal (R-031). The stage
 * only moves forward. Staying where it is, is not a move: an ordinary revision of a passport in place
 * is the common case, and treating it as a transition would refuse every revision.
 */
export function transitionProblems(previous: PassportEnvelope, next: PassportEnvelope): string[] {
  const problems: string[] = [];
  const declared = previous.passport_meta?.revocation_status ?? "active";
  if (declared === "revoked") {
    problems.push(
      "this passport declares itself revoked, and REVOKED has no moves: a revoked passport is the end of the machine, so no version may follow it",
    );
  }
  const before = LIFECYCLE_STAGES.indexOf(stageOf(previous));
  const after = LIFECYCLE_STAGES.indexOf(stageOf(next));
  if (after < before) {
    problems.push(
      `this version moves the passport back from ${LIFECYCLE_STAGES[before]} to ${LIFECYCLE_STAGES[after]}: a stage only moves forward, and dropping a layer is a new identity rather than a renewal`,
    );
  }
  return problems;
}

/**
 * The state the passport is in, ignoring the version marker.
 *
 * `readLifecycle` answers UPDATING for any passport that supersedes an earlier version, which is the
 * right answer to "what is this file" and the wrong answer to "may this passport be where it says it
 * is": every renewal carries `previous_version_hash`, so comparing two renewals on that reading would
 * compare UPDATING with UPDATING and never see the states underneath. This reads the state the papers
 * mean - BOOTSTRAP, ONBOARDING, ACTIVE, SUSPENDED or REVOKED - and leaves the version marker to the
 * reading that reports it.
 */
export function stateOf(passport: PassportEnvelope): LifecycleState {
  const declared = passport.passport_meta?.revocation_status;
  if (declared === "revoked") return "REVOKED";
  if (declared === "suspended") return "SUSPENDED";
  const layers = layersOf(passport);
  if (layers.length <= 1) return "BOOTSTRAP";
  if (!layers.includes("C4_economic_reputation")) return "ONBOARDING";
  return "ACTIVE";
}

export interface TransitionReading {
  allowed: boolean;
  from: LifecycleState;
  to: LifecycleState;
  detail: string;
}

/**
 * Whether the papers allow one move.
 *
 * `REVOKED` is a one-way door: a revoked passport has no moves, which is what makes revocation mean
 * something. Everything else follows the table, and a move the table does not name is refused with the
 * moves that are allowed, so a caller learns what it can do rather than only that it cannot.
 */
export function checkTransition(from: LifecycleState, to: LifecycleState): TransitionReading {
  const allowed = LIFECYCLE_TRANSITIONS[from] ?? [];
  if (allowed.includes(to)) {
    return { allowed: true, from, to, detail: `${from} → ${to} is a move the papers define` };
  }
  return {
    allowed: false,
    from,
    to,
    detail:
      allowed.length === 0
        ? `${from} has no moves: a revoked passport is the end of the machine`
        : `${from} → ${to} is not a move the papers define; from ${from} the moves are ${allowed.join(", ")}`,
  };
}
