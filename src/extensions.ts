// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Extensions: somewhere for another paper's block to live without weakening the passport (SPEC §12.14).
 *
 * The envelope's mandated layer set is closed and each layer's shape is closed, which is why nothing
 * can be smuggled into a passport. The cost is that a block defined somewhere else - a payment split,
 * a delivery receipt, whatever the next paper needs - has nowhere to go: a new mandated layer forces
 * every implementation to learn it before it can validate an envelope, and loose members break the
 * closed-shape rule that makes two verifiers agree on what a passport is.
 *
 * So a layer may carry one namespaced map, `extensions`, from `<name>@<version>` to a payload. Four
 * rules make that safe, and each is a way the feature could go wrong:
 *
 *   - **Covered by the layer's signature.** `extensions` sits inside the layer payload, and the layer
 *     hash is computed over that payload, so an extension cannot be added or edited without the
 *     layer's own signature changing.
 *   - **Published or refused.** A name and version nobody published is refused, and a payload carrying
 *     a member the register does not list for it is refused with it. `docs/extensions.json` is the
 *     register; `src/extension-register.ts` is the same table in code, and a test keeps them equal.
 *   - **Never silently ignored.** A verifier that has no handler for a published extension reports it
 *     as `unhandled` rather than dropping it, and a policy that requires one fails when it is
 *     unhandled. A verdict that quietly ignores what it does not understand reads stronger than the
 *     evidence it actually checked.
 *   - **An extension cannot weaken the passport.** A handler may report on its own extension; it
 *     cannot turn a failed core check into a pass. When one tries, the core status stands and the
 *     verdict says which extension tried to override which check.
 */

import type { CheckResult } from "./verify.js";

/** What a published extension may carry, as the register states it. */
export interface ExtensionSpec {
  /** The whole set of members a payload of this extension may carry. */
  members: readonly string[];
  /** One line saying what it is for, so a reader of the register knows what they are accepting. */
  about: string;
}

/** What a handler for one extension may report. */
export interface ExtensionReading {
  /** The extension's own verdict: `pass` when its payload is what it claims to be. */
  status: "pass" | "fail" | "skipped";
  detail: string;
  /**
   * Core checks this extension would like to change.
   *
   * Refused, always: a handler that returns one is reported as trying to weaken the passport, and the
   * core check keeps the status it earned. The field exists so the attempt is visible rather than
   * silently discarded.
   */
  overrides?: Record<string, CheckResult["status"]>;
}

export type ExtensionHandler = (payload: Record<string, unknown>) => ExtensionReading | Promise<ExtensionReading>;

export interface VerifyExtensionsOptions {
  /** The layer's `extensions` map, as it appears in the signed payload. */
  extensions: Record<string, unknown> | undefined;
  /** The published register. Defaults are the caller's business; a verifier passes its own copy. */
  register: Record<string, ExtensionSpec>;
  /** Handlers this verifier has, by `name@version`. Anything else is reported as unhandled. */
  handlers?: Record<string, ExtensionHandler>;
  /** Extensions the caller's policy requires. An unhandled or absent one fails. */
  required?: readonly string[];
}

export interface ExtensionsVerdict {
  /** False when anything failed, or when a required extension was unhandled or missing. */
  valid: boolean;
  checks: CheckResult[];
  errors: string[];
}

/**
 * Read a layer's extensions: published or refused, handled or reported unhandled, never weakening.
 *
 * Every extension gets one line, so a reader sees the whole set and what each one is worth. A layer
 * with no extensions gets a single `skipped` line rather than silence, because "there were none" and
 * "nobody looked" are different facts.
 */
export async function verifyExtensions(options: VerifyExtensionsOptions): Promise<ExtensionsVerdict> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const fail = (id: string, detail: string) => {
    checks.push({ id, status: "fail", detail });
    errors.push(`${id}: ${detail}`);
  };
  const extensions = options.extensions;
  const required = options.required ?? [];

  if (extensions === undefined) {
    if (required.length > 0) {
      fail("extensions", `this verifier requires ${required.join(", ")}, and the layer carries no extensions at all`);
    } else {
      checks.push({ id: "extensions", status: "skipped", detail: "the layer carries no extensions" });
    }
    return { valid: errors.length === 0, checks, errors };
  }
  if (extensions === null || typeof extensions !== "object" || Array.isArray(extensions)) {
    fail("extensions", "extensions must be an object keyed by <name>@<version>");
    return { valid: false, checks, errors };
  }

  const seen = new Set<string>();
  for (const [key, payload] of Object.entries(extensions)) {
    seen.add(key);
    const spec = options.register[key];
    if (!spec) {
      fail(
        "extensions",
        `${key} is not in the register: a name and version nobody published is refused, because a reader cannot know what it means`,
      );
      continue;
    }
    if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
      fail("extensions", `${key} must be an object`);
      continue;
    }
    const carried = Object.keys(payload as Record<string, unknown>);
    const unlisted = carried.filter((member) => !spec.members.includes(member));
    if (unlisted.length > 0) {
      fail(
        "extensions",
        `${key} carries ${unlisted.join(", ")}, which the register does not list for it: an extension is not a place to put anything a layer's shape does not allow`,
      );
      continue;
    }
    const handler = options.handlers?.[key];
    if (!handler) {
      // Published, well shaped, and nobody here can interpret it. Reported, not dropped.
      checks.push({
        id: "extensions",
        status: "skipped",
        detail: `${key} is unhandled by this verifier: its shape is published and correct, and what it means is not checked here`,
      });
      if (required.includes(key)) {
        fail("extensions", `${key} is required by this verifier's policy and is unhandled, so the passport cannot be accepted on it`);
      }
      continue;
    }
    const reading = await handler(payload as Record<string, unknown>);
    if (reading.overrides && Object.keys(reading.overrides).length > 0) {
      // The core check keeps the status it earned; the attempt is what gets reported.
      fail(
        "extensions",
        `${key} tried to override ${Object.keys(reading.overrides).join(", ")}: an extension may report on its own block and cannot change a core check, so the core status stands`,
      );
    }
    checks.push({ id: "extensions", status: reading.status, detail: `${key}: ${reading.detail}` });
    if (reading.status === "fail") errors.push(`extensions: ${key}: ${reading.detail}`);
  }

  for (const key of required) {
    if (!seen.has(key)) {
      fail("extensions", `this verifier requires ${key}, and the layer does not carry it`);
    }
  }
  return { valid: errors.length === 0, checks, errors };
}
