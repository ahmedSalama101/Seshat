// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The interoperability path: a Seshat presentation inside an OpenID4VP exchange, and a Seshat verifier
 * reading one that came from somewhere else (SPEC §12.17, R-068 and R-069).
 *
 * This is deliberately **not a second format**. A layer credential stays what it already is - an
 * SD-JWT issued by the party §7.1 assigns to that layer, presented with a key binding to a named
 * verifier - and this module is the envelope a wallet and a verifier put around it:
 *
 *   - a **presentation definition** (DIF Presentation Exchange) saying what the verifier wants: which
 *     claims, in which format, with what purpose;
 *   - a **presentation submission** mapping each descriptor to what arrived;
 *   - a **vp_token** carrying the presentation itself.
 *
 * The rules, in the order the code checks them, because each is a way an interop layer goes wrong:
 *
 *   - **The submission answers this definition, and no other.** A definition id that does not match is
 *     refused: a submission for another request says nothing about this one.
 *   - **Every descriptor is answered exactly once, and nothing extra arrives.** A missing descriptor is
 *     a refusal rather than a partial pass, and an entry the definition did not ask for is refused too,
 *     so a wallet cannot widen what it disclosed past what was requested.
 *   - **The credential is verified by the same code that verifies a passport.** Not a second
 *     implementation for the interop path: a shortcut there would be a second answer to the same
 *     question.
 *   - **The claims the definition asked for are actually disclosed.** A descriptor satisfied by a
 *     credential that keeps the requested claim back is not satisfied.
 *   - **The holder binding names this verifier and this nonce.** That is what stops a presentation made
 *     for somebody else from being replayed here, and it is checked by the presentation layer, whose
 *     verdict this carries rather than repeats.
 *
 * What this does not do, and the spec says so in the same words: it does not run an OpenID4VCI
 * credential endpoint, an OAuth 2.0 authorization server, or a DIDComm service. A wallet that wants to
 * obtain a credential from us has no endpoint here to call, and this module does not pretend
 * otherwise - it makes the presentation half interoperable, which is the half that decides whether a
 * third party can check a Seshat credential at all.
 */

import { materializeSdLayer } from "./sdjwt-layer.js";
import { parseSdJwt } from "./sdjwt.js";
import { verifyPresentation, type PresentationDocument, type PresentationResult } from "./presentation.js";
import type { CheckResult, VerifyOptions } from "./verify.js";
import type { LayerKey } from "./types.js";

/** The Presentation Exchange version this speaks. A definition from another version is not read. */
export const PRESENTATION_EXCHANGE_VERSION = "https://identity.foundation/presentation-exchange/spec/v2.0.0";

/** The credential format this speaks. The same credentials, in the ecosystem's name for them. */
export const SD_JWT_VC_FORMAT = "vc+sd-jwt";

export interface PresentationDefinition {
  id: string;
  name?: string;
  purpose?: string;
  input_descriptors: InputDescriptor[];
}

export interface InputDescriptor {
  id: string;
  name?: string;
  purpose?: string;
  constraints: {
    limit_disclosure?: "required" | "preferred";
    fields: { path: string[]; intent_to_retain?: boolean; purpose?: string }[];
    format?: Record<string, { "sd-jwt_alg_values"?: string[]; "kb-jwt_alg_values"?: string[] }>;
  };
}

export interface PresentationSubmission {
  id: string;
  definition_id: string;
  descriptor_map: { id: string; format: string; path: string }[];
}

/**
 * What a verifier asks for: one descriptor, the claims it wants, in the format this protocol speaks.
 *
 * `claims` are the layer's own member names. The paths are written in the shape Presentation Exchange
 * expects, and the descriptor also states the algorithms it will accept, so a wallet knows what to
 * present rather than guessing.
 */
export function buildPresentationDefinition(options: {
  id: string;
  layer: LayerKey;
  claims: readonly string[];
  purpose?: string;
  name?: string;
}): PresentationDefinition {
  if (options.claims.length === 0) throw new Error("a presentation definition that asks for no claims asks for nothing");
  return {
    id: options.id,
    ...(options.name ? { name: options.name } : {}),
    ...(options.purpose ? { purpose: options.purpose } : {}),
    input_descriptors: [
      {
        id: `${options.layer}-descriptor`,
        name: options.name ?? `Seshat ${options.layer}`,
        ...(options.purpose ? { purpose: options.purpose } : {}),
        constraints: {
          limit_disclosure: "required",
          fields: options.claims.map((claim) => ({
            path: [`$.${claim}`, `$.layer.${claim}`],
            intent_to_retain: false,
          })),
          format: {
            [SD_JWT_VC_FORMAT]: {
              "sd-jwt_alg_values": ["EdDSA"],
              "kb-jwt_alg_values": ["EdDSA"],
            },
          },
        },
      },
    ],
  };
}

/** What a wallet answers with: every descriptor mapped to the credential that satisfies it. */
export function buildPresentationSubmission(options: {
  id: string;
  definition: PresentationDefinition;
}): PresentationSubmission {
  return {
    id: options.id,
    definition_id: options.definition.id,
    descriptor_map: options.definition.input_descriptors.map((descriptor) => ({
      id: descriptor.id,
      format: SD_JWT_VC_FORMAT,
      path: "$",
    })),
  };
}

/** A `vp_token` as a wallet sends it: one entry per descriptor id, carrying the presentation. */
export type VpToken = Record<string, unknown>;

export interface EvaluatePresentationOptions {
  vpToken: VpToken;
  submission: PresentationSubmission;
  definition: PresentationDefinition;
  /** This verifier's identifier, which the presentation's key binding must name. */
  aud: string;
  /** The challenge this verifier issued. A presentation bound to another one is refused. */
  nonce?: string;
  /** Passed through to the presentation verifier. */
  verify?: VerifyOptions;
  now?: Date;
}

export interface OpenId4VcVerdict {
  valid: boolean;
  checks: CheckResult[];
  errors: string[];
  /** The presentation verdict this carried, so a reader can see the credential checks themselves. */
  presentation: PresentationResult | null;
}

/**
 * Read a `vp_token` against the definition this verifier issued.
 *
 * Every failure is a named line: a submission for another definition, a missing or extra descriptor, a
 * credential of another format, a presentation that does not verify, and a requested claim that was
 * kept back. The presentation's own checks are carried through rather than summarized, so a relying
 * party sees exactly what was verified.
 */
export async function evaluatePresentation(options: EvaluatePresentationOptions): Promise<OpenId4VcVerdict> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const fail = (id: string, detail: string) => {
    checks.push({ id, status: "fail", detail });
    errors.push(`${id}: ${detail}`);
  };
  const pass = (id: string, detail: string) => checks.push({ id, status: "pass", detail });
  const verdict: OpenId4VcVerdict = { valid: false, checks, errors, presentation: null };

  if (options.submission?.definition_id !== options.definition?.id) {
    fail(
      "pe-definition",
      `the submission answers ${JSON.stringify(options.submission?.definition_id)}, and this verifier asked ${JSON.stringify(options.definition?.id)}`,
    );
    return verdict;
  }
  pass("pe-definition", `the submission answers this verifier's definition ${options.definition.id}`);

  const wanted = options.definition.input_descriptors.map((descriptor) => descriptor.id);
  const mapped = (options.submission.descriptor_map ?? []).map((entry) => entry.id);
  const missing = wanted.filter((id) => !mapped.includes(id));
  const extra = mapped.filter((id) => !wanted.includes(id));
  if (missing.length > 0) {
    fail("pe-descriptor-map", `the submission does not answer ${missing.join(", ")}`);
    return verdict;
  }
  if (extra.length > 0) {
    fail("pe-descriptor-map", `the submission answers ${extra.join(", ")}, which this definition did not ask for`);
    return verdict;
  }
  if (new Set(mapped).size !== mapped.length) {
    fail("pe-descriptor-map", "the submission maps one descriptor more than once");
    return verdict;
  }
  pass("pe-descriptor-map", `every descriptor answered once: ${wanted.join(", ")}`);

  const entry = options.submission.descriptor_map[0];
  const format = entry?.format;
  if (format !== SD_JWT_VC_FORMAT) {
    fail("pe-format", `the submission declares the format ${JSON.stringify(format)}, and this verifier reads ${SD_JWT_VC_FORMAT}`);
    return verdict;
  }
  const carried = options.vpToken?.[entry?.id ?? ""];
  if (carried === null || typeof carried !== "object") {
    fail("pe-format", `the vp_token carries nothing for ${entry?.id}`);
    return verdict;
  }
  const document = carried as PresentationDocument;
  if (document.seshat_presentation_version === undefined) {
    fail("pe-format", "the entry is not a Seshat presentation: it declares no seshat_presentation_version");
    return verdict;
  }
  pass("pe-format", `${SD_JWT_VC_FORMAT}, and the entry is a Seshat presentation`);

  const presentation = await verifyPresentation(document, {
    aud: options.aud,
    ...(options.nonce !== undefined ? { nonce: options.nonce } : {}),
    ...(options.verify ?? {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
  } as Parameters<typeof verifyPresentation>[1]);
  verdict.presentation = presentation;
  const presentationFailed = presentation.presentationChecks.filter((check) => check.status === "fail");
  if (!presentation.valid || presentationFailed.length > 0) {
    fail(
      "presentation",
      `the presentation does not verify: ${presentationFailed.map((check) => `${check.id}: ${check.detail}`).join("; ") || presentation.errors.slice(0, 2).join("; ")}`,
    );
    return verdict;
  }
  pass("presentation", `the presentation verifies for ${options.aud}, and its key bindings are the holder's`);

  // The claims the definition asked for, in the layer the descriptor names, actually disclosed.
  const layer = options.definition.input_descriptors[0]?.id.replace(/-descriptor$/, "") as LayerKey;
  const presented = document.layers?.[layer];
  if (typeof presented !== "string") {
    fail("pe-claims", `the presentation does not carry ${layer}, which the descriptor asks for`);
    return verdict;
  }
  let disclosed: Record<string, unknown> = {};
  try {
    const materialized = materializeSdLayer(presented);
    disclosed = (materialized.payload.layer ?? {}) as Record<string, unknown>;
  } catch {
    fail("pe-claims", `the ${layer} credential could not be materialised`);
    return verdict;
  }
  const requested = (options.definition.input_descriptors[0]?.constraints.fields ?? []).map(
    (field) => field.path[0]?.replace(/^\$\.(?:layer\.)?/, "") ?? "",
  );
  const withheld = requested.filter((claim) => claim !== "" && disclosed[claim] === undefined);
  if (withheld.length > 0) {
    fail("pe-claims", `${layer} keeps back ${withheld.join(", ")}, which this definition asked for`);
    return verdict;
  }
  pass("pe-claims", `${layer} discloses ${requested.join(", ")}`);

  // A credential that arrives with disclosures the definition did not ask for is reported: not a
  // refusal, because the holder may disclose more than asked, but a reader should know it happened.
  const extraClaims = Object.keys(disclosed).filter((claim) => !requested.includes(claim));
  checks.push({
    id: "pe-disclosure-scope",
    status: extraClaims.length === 0 ? "pass" : "skipped",
    detail:
      extraClaims.length === 0
        ? "nothing beyond the requested claims was disclosed"
        : `the credential also discloses ${extraClaims.join(", ")}, which the definition did not ask for`,
  });

  verdict.valid = errors.length === 0;
  return verdict;
}

/** Whether a compact credential is an SD-JWT (with disclosures) rather than a plain JWT. */
export function isSdJwt(credential: string): boolean {
  return credential.includes("~") && parseSdJwtSafely(credential);
}

function parseSdJwtSafely(credential: string): boolean {
  try {
    parseSdJwt(credential);
    return true;
  } catch {
    return false;
  }
}
