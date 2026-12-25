// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The suspension register: what a status list bit cannot say (R-099, SPEC §12.59).
 *
 * A status list carries one bit per DID, and this registry sets it for three different reasons - a
 * revocation, a deactivation, and a sanction. A verifier holding only the bit learns that the passport is not
 * valid and nothing about why, which is the worst of both: the agent cannot explain what happened to it and
 * the verifier cannot tell a permanent revocation from a suspension that will be lifted.
 *
 * The register is the other half: a signed statement by the registry naming the DIDs it has suspended under a
 * sanction, with the reason, the authority and the instant. A verifier that holds it names a suspension; one
 * that does not refuses and says it cannot tell why. Both are honest, and neither invents a meaning for the
 * bit.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize } from "./canonical.js";
import { PassportError } from "./issue.js";
import type { AgentKeyPair } from "./types.js";

/** The JWS type the register carries. */
export const SUSPENSION_REGISTER_TYP = "seshat-suspension-register+jws";

/** One DID the registry has suspended under a sanction. */
export interface SuspensionRegisterEntry {
  did: string;
  since: string | null;
  reason: string | null;
  authority: string | null;
}

export interface SuspensionRegisterClaims {
  iss: string;
  iat: string;
  suspensions: SuspensionRegisterEntry[];
}

export interface IssueSuspensionRegisterOptions {
  registryDid: string;
  suspensions: SuspensionRegisterEntry[];
  signer: { did: string; key: AgentKeyPair };
  now: Date;
}

/** Sign the register. The registry's own identity signs it: a register is the registry's statement. */
export async function issueSuspensionRegister(options: IssueSuspensionRegisterOptions): Promise<string> {
  if (options.signer.did !== options.registryDid) {
    throw new PassportError(
      `the register is signed by the registry that holds the records, ${options.registryDid}, not by ${options.signer.did}`,
    );
  }
  const claims: SuspensionRegisterClaims = {
    iss: options.registryDid,
    iat: options.now.toISOString(),
    suspensions: options.suspensions,
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: SUSPENSION_REGISTER_TYP, kid: options.signer.key.keyId })
    .sign(options.signer.key.privateKeyJwk);
}

export interface SuspensionRegisterVerdict {
  valid: boolean;
  claims: SuspensionRegisterClaims | null;
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
}

/**
 * Check a register against the registries a verifier names.
 *
 * A signature proves who wrote it; naming the registry is what makes it usable. The register is about
 * somebody's sanction, so a verifier that would act on one from anybody is a verifier that can be told
 * anything about anyone.
 */
export async function verifySuspensionRegister(
  register: string,
  options: { registryCardKeyJwk: Record<string, unknown>; trustedRegistries: string[] },
): Promise<SuspensionRegisterVerdict> {
  const checks: SuspensionRegisterVerdict["checks"] = [];
  const refuse = (): SuspensionRegisterVerdict => ({ valid: false, claims: null, checks });
  let claims: SuspensionRegisterClaims;
  try {
    const { payload, protectedHeader } = await compactVerify(register, options.registryCardKeyJwk);
    if (protectedHeader.typ !== SUSPENSION_REGISTER_TYP) {
      checks.push({ id: "type", status: "fail", detail: `the register's type is ${JSON.stringify(protectedHeader.typ)}, not ${SUSPENSION_REGISTER_TYP}` });
      return refuse();
    }
    claims = JSON.parse(new TextDecoder().decode(payload)) as SuspensionRegisterClaims;
    checks.push({ id: "signature", status: "pass", detail: `signed by ${claims.iss}` });
  } catch (error) {
    checks.push({ id: "signature", status: "fail", detail: `the register did not verify: ${error instanceof Error ? error.message : String(error)}` });
    return refuse();
  }
  if (options.trustedRegistries.length === 0) {
    throw new PassportError("a verifier that names no registry cannot read a suspension register from anyone", [
      "pass the registries this verifier recognises",
    ]);
  }
  const named = options.trustedRegistries.includes(claims.iss);
  checks.push({
    id: "registry",
    status: named ? "pass" : "fail",
    detail: named
      ? `${claims.iss} is a registry this verifier names`
      : `${claims.iss} is not a registry this verifier names (${options.trustedRegistries.join(", ")}): an unsigned sanction is a claim about somebody`,
  });
  if (!named) return refuse();
  if (!Array.isArray(claims.suspensions)) {
    checks.push({ id: "shape", status: "fail", detail: "the register carries no suspension list" });
    return refuse();
  }
  return { valid: true, claims, checks };
}

/** The entry this register holds for a DID, or null when it holds none. */
export function suspensionOf(claims: SuspensionRegisterClaims | null, did: string): SuspensionRegisterEntry | null {
  if (claims === null) return null;
  return claims.suspensions.find((entry) => entry.did === did) ?? null;
}
