// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Presentations: showing some of a passport, and checking what was shown.
 *
 * A presentation is one SD-JWT+KB per layer the holder chose to show. The issuer's signature is
 * untouched - it covers the issuer's JWT, and the disclosures sit outside it - so the verifier reads
 * the same credential with fewer claims opened. The key binding is what makes the presentation the
 * holder's: it is signed by the key C1 names, it names this verifier, and its `sd_hash` covers
 * exactly the disclosures that arrived.
 *
 * What a presentation cannot carry is the passport's integrity. `passport_hash` covers every layer
 * payload; a subset cannot reproduce it. So the verdict records `passport-hash: skipped` with that
 * reason rather than computing something and calling it the passport's hash.
 */

import { publicJwkFromMultibase } from "./didseshat.js";
import { passportHashFrom } from "./issue.js";
import { makeKeyBindingJwt, parseDisclosure, parseSdJwt, serializeSdJwt, verifyKeyBindingJwt } from "./sdjwt.js";
import { refusePrivateDisclosures } from "./disclosure-policy.js";
import { materializeSdLayer } from "./sdjwt-layer.js";
import {
  SESHAT_SCHEMA_ID,
  SESHAT_VERSION_BOUND,
  SESHAT_VERSION_SELECTIVE,
  type AgentKeyPair,
  type Jwk,
  type LayerKey,
  type PassportEnvelope,
} from "./types.js";
import { verifyPassport, type CheckResult, type VerifyOptions, type VerifyResult } from "./verify.js";

export const PRESENTATION_VERSION = "1";

/**
 * What a verifier must be shown for a layer to mean anything, on top of what the issuer marked
 * required. An issuer that marks nothing required, or a holder who opens nothing, still cannot
 * present a reputation layer with the score missing.
 */
export const REQUIRED_CLAIMS: Partial<Record<LayerKey, string[]>> = {
  C1_core_identity: ["did", "agent_name", "cryptographic_keys"],
  C2_technical_qualifications: ["declared_capabilities"],
  C3_security_record: ["gratis_score_current", "guard_score_current"],
  C4_economic_reputation: ["mizan_reputation_score", "reputation_tier"],
};

export interface PresentationDocument {
  seshat_presentation_version: typeof PRESENTATION_VERSION;
  /** The subject the presentation is about, as C1 names it. */
  subject: string;
  /** The verifier this presentation was made for. */
  aud: string;
  created_at: string;
  /** The key the key bindings verify under: the subject's verification key, as C1 carries it. */
  holder_key: Jwk;
  /** One SD-JWT+KB per layer presented. C1 is always one of them. */
  layers: Partial<Record<LayerKey, string>>;
  /**
   * The registry's statement that the holder's key belongs to the subject, when the passport carried one.
   *
   * Not a layer: it says whose key this is, and showing fewer claims does not change that. Without it a presentation
   * of a bound passport is `valid-unchecked`, which is the doubt the binding exists to answer. (SECURITY: F1, F5)
   */
  registry_binding?: string;
}

export interface PresentOptions {
  passport: PassportEnvelope;
  /** Per layer, the claims to open. A layer named here is presented; one left out is not. */
  disclose: Partial<Record<LayerKey, string[]>>;
  /** The subject's verification key pair, which signs the key bindings. */
  holderKey: AgentKeyPair;
  /** The verifier this presentation is for. */
  aud: string;
  nonce?: string;
  allowNoChallenge?: boolean;
  now?: Date;
}

/**
 * Make a presentation.
 *
 * C1 is always presented: it names the subject, the holder key and the home registry, and a
 * presentation without it would be a set of credentials about nobody in particular.
 */
export async function presentPassport(options: PresentOptions): Promise<PresentationDocument> {
  const now = options.now ?? new Date();
  const c1 = options.passport.credentials.C1_core_identity;
  if (typeof c1 !== "string") throw new Error("a passport with no C1 cannot be presented");
  const c1Layer = materializeSdLayer(c1);
  const verificationKey = (
    c1Layer.payload.layer as unknown as { cryptographic_keys?: { verification_key?: { public_key_multibase?: string } } }
  ).cryptographic_keys?.verification_key;
  if (!verificationKey?.public_key_multibase) {
    throw new Error("C1 names no verification key, so no key binding can be made");
  }
  // The holder key is the subject's verification key, read out of C1 rather than taken from the
  // caller: a presentation bound to a key the credential does not name proves nothing.
  const holder = publicJwkFromMultibase(verificationKey.public_key_multibase);

  const layers: Partial<Record<LayerKey, string>> = {};
  const disclose = { ...options.disclose, C1_core_identity: options.disclose.C1_core_identity ?? [] };
  for (const [key, requested] of Object.entries(disclose) as [LayerKey, string[]][]) {
    // The private set is refused here rather than dropped later: a holder that asks for a private
    // claim and receives a presentation without it has been told the disclosure worked (R-043).
    refusePrivateDisclosures(key, requested);
    const credential = options.passport.credentials[key];
    if (typeof credential !== "string") throw new Error(`the passport carries no ${key} to present`);
    const parsed = credential.includes("~") ? parseSdJwt(credential) : null;
    const wanted = new Set(requested);
    const selected = (parsed?.disclosures ?? []).filter((disclosure) => {
      const name = parseDisclosure(disclosure).name;
      return name !== null && wanted.has(name);
    });
    const issuerJwt = parsed?.issuerJwt ?? credential;
    const keyBindingJwt = await makeKeyBindingJwt({
      issuerJwt,
      disclosures: selected,
      holderKey: options.holderKey.privateKeyJwk,
      aud: options.aud,
      ...(options.nonce !== undefined ? { nonce: options.nonce } : {}),
      ...(options.allowNoChallenge === true ? { allowNoChallenge: true } : {}),
      now,
    });
    layers[key] = serializeSdJwt({ issuerJwt, disclosures: selected, keyBindingJwt });
  }

  return {
    seshat_presentation_version: PRESENTATION_VERSION,
    subject: c1Layer.payload.sub,
    aud: options.aud,
    created_at: now.toISOString(),
    holder_key: holder,
    layers,
    ...(typeof options.passport.registry_binding === "string" && options.passport.registry_binding !== ""
      ? { registry_binding: options.passport.registry_binding }
      : {}),
  };
}

export interface PresentationResult extends VerifyResult {
  /** What the presentation added on top of the passport verdict: key bindings and required claims. */
  presentationChecks: CheckResult[];
}

type PresentationCheckOptions = VerifyOptions & { nonce?: string; allowNoChallenge?: boolean };

/** A diagnostic report, not an audience-verified presentation verdict. */
export interface PresentationInspectionResult extends Omit<PresentationResult, "valid" | "status" | "headline"> {
  audience: "unchecked";
  otherChecksPassed: boolean;
}

/**
 * Check a presentation.
 *
 * The layer credentials are checked by the same code that checks a passport, with two differences
 * recorded rather than assumed: a layer may arrive with claims kept back, and the passport hash and
 * meta dates are skipped because a subset cannot reproduce them. On top of that, this checks what
 * only a presentation has: a key binding per layer, for this verifier, over these disclosures, and
 * the required claims each layer must show.
 */
export async function verifyPresentation(
  document: PresentationDocument,
  options: PresentationCheckOptions & { aud: string },
): Promise<PresentationResult> {
  if (typeof options?.aud !== "string" || options.aud.trim() === "") {
    throw new Error("presentation verification requires a non-empty caller-supplied audience");
  }
  return await checkPresentation(document, options, options.aud);
}

/** Inspect signatures, binding and disclosures without claiming the presentation targets this verifier. */
export async function inspectPresentation(
  document: PresentationDocument,
  options: PresentationCheckOptions = {},
): Promise<PresentationInspectionResult> {
  const { valid, status: _status, headline: _headline, ...diagnostics } = await checkPresentation(document, options, null);
  return { ...diagnostics, otherChecksPassed: valid, audience: "unchecked" };
}

async function checkPresentation(
  document: PresentationDocument,
  options: PresentationCheckOptions,
  expectedAudience: string | null,
): Promise<PresentationResult> {
  const now = options.now ?? new Date();
  const presentationChecks: CheckResult[] = [];
  const add = (id: string, ok: boolean, detail: string) => {
    presentationChecks.push({ id, status: ok ? "pass" : "fail", detail });
  };

  if (document?.seshat_presentation_version !== PRESENTATION_VERSION) {
    throw new Error(`not a presentation: seshat_presentation_version is ${JSON.stringify(document?.seshat_presentation_version)}`);
  }
  const c1 = document.layers?.C1_core_identity;
  if (typeof c1 !== "string") throw new Error("a presentation must carry C1: it names the subject and the holder key");
  // The binding has to verify under the key C1 names, not under a key the presentation brought with
  // it: otherwise the holder key is the presenter's word and the binding proves possession of nothing.
  const c1Payload = materializeSdLayer(c1).payload;
  const c1VerificationKey = (
    c1Payload.layer as unknown as { cryptographic_keys?: { verification_key?: { public_key_multibase?: string } } }
  ).cryptographic_keys?.verification_key?.public_key_multibase;
  const namedHolder = c1VerificationKey ? publicJwkFromMultibase(c1VerificationKey) : null;
  const holderMatches = namedHolder !== null && (namedHolder as { x?: string }).x === (document.holder_key as { x?: string }).x;
  add("holder-key", holderMatches, holderMatches ? "the binding key is the one C1 names" : "the presentation's holder key is not the key C1 names");
  if (expectedAudience === null) {
    presentationChecks.push({ id: "audience", status: "skipped", detail: "inspection only: the intended verifier was not checked" });
  } else {
    const audienceMatches = document.aud === expectedAudience;
    add("audience", audienceMatches, audienceMatches ? "the presentation names this verifier" :
      `the presentation was made for ${JSON.stringify(document.aud)}, not for this verifier`);
  }
  if (typeof document.aud !== "string" || document.aud.trim() === "") throw new Error("the presentation declares no audience");

  if (options.nonce === undefined && options.allowNoChallenge === true) {
    presentationChecks.push({ id: "verifier-nonce", status: "skipped", detail: "no-challenge mode: verifier nonce was not checked" });
  }

  // Materialise every layer, keeping the disclosures for the key binding check and dropping the
  // binding itself from what the passport path sees: the binding is not part of the credential.
  const credentials: Partial<Record<LayerKey, string>> = {};
  const layerHashes: Partial<Record<LayerKey, string>> = {};
  const issued: number[] = [];
  const expiries: number[] = [];
  for (const [key, compact] of Object.entries(document.layers ?? {}) as [LayerKey, string][]) {
    const parsed = parseSdJwt(compact);
    const materialized = materializeSdLayer(serializeSdJwt({ issuerJwt: parsed.issuerJwt, disclosures: parsed.disclosures }));
    credentials[key] = serializeSdJwt({ issuerJwt: parsed.issuerJwt, disclosures: parsed.disclosures });
    layerHashes[key] = materialized.payload.seshat.layer_hash;
    issued.push(materialized.payload.iat * 1000);
    expiries.push(materialized.payload.exp * 1000);

    if (parsed.keyBindingJwt === null) {
      add(`kb-jwt:${key}`, false, "the layer carries no key binding, so nothing says the holder made this presentation");
      continue;
    }
    const binding = await verifyKeyBindingJwt({
      keyBindingJwt: parsed.keyBindingJwt,
      issuerJwt: parsed.issuerJwt,
      disclosures: parsed.disclosures,
      holderKey: document.holder_key,
      // Inspection checks that the signed audience agrees with the document, not whom it targets.
      aud: expectedAudience ?? document.aud,
      ...(options.nonce !== undefined ? { nonce: options.nonce } : {}),
      ...(options.allowNoChallenge === true ? { allowNoChallenge: true } : {}),
      now,
    });
    const bindingDetail = expectedAudience === null
      ? "signed by the holder key over these disclosures and the declared audience"
      : "signed by the holder key, for this verifier, over these disclosures";
    add(`kb-jwt:${key}`, binding.ok, binding.ok ? bindingDetail : binding.problems.join("; "));

    // Required claims: the issuer's list and this verifier's own, both of which must be visible.
    const cleartext = materialized.payload.layer as unknown as Record<string, unknown>;
    const disclosed = new Set(
      parsed.disclosures.map((disclosure) => parseDisclosure(disclosure).name).filter((name): name is string => name !== null),
    );
    const required = new Set([...(materialized.payload.seshat.required ?? []), ...(REQUIRED_CLAIMS[key] ?? [])]);
    const missing = [...required].filter((name) => !disclosed.has(name) && !(name in cleartext));
    add(
      `sd-required:${key}`,
      missing.length === 0,
      missing.length === 0
        ? `${required.size} required claim(s) visible`
        : `${key} hides ${missing.map((name) => JSON.stringify(name)).join(", ")}, which this layer cannot be checked without`,
    );
  }

  // A presentation of a bound passport is a bound presentation. The binding is not a layer: it says which key the
  // identifier is bound to, and showing fewer claims does not change whose key it is. Dropping it here made every
  // presentation of a 1.2 passport `valid-unchecked`, which is the same doubt the binding exists to answer - so the
  // member is carried and the envelope says 1.2, and a verifier that holds no key for the registry still reads it as
  // unchecked, by name. (SECURITY: F1, F5)
  const carriedBinding =
    typeof document.registry_binding === "string" && document.registry_binding !== "" ? document.registry_binding : null;
  const envelopeVersion = carriedBinding !== null ? SESHAT_VERSION_BOUND : SESHAT_VERSION_SELECTIVE;
  const envelope: PassportEnvelope = {
    seshat_passport_version: envelopeVersion,
    passport_meta: {
      seshat_version: envelopeVersion,
      schema_did: SESHAT_SCHEMA_ID,
      issued_at: new Date(Math.min(...issued)).toISOString(),
      last_updated: new Date(Math.max(...issued)).toISOString(),
      valid_until: new Date(Math.min(...expiries)).toISOString(),
      issuing_registry: typeof c1Payload.seshat?.home_registry === "string" ? c1Payload.seshat.home_registry : null,
      // Not the passport's hash and never reported as one: the verdict records `passport-hash:
      // skipped`, and this value exists only so the envelope shape validates.
      passport_hash: passportHashFrom(layerHashes),
      previous_version_hash: null,
      revocation_status: "active",
      revocation_registry: null,
    },
    credentials,
    issuers: {},
    update_proof: null,
    creator_attestation: null,
    ...(carriedBinding !== null ? { registry_binding: carriedBinding } : {}),
  };

  const base = await verifyPassport(envelope, { ...options, presentation: true, allowPartialDisclosure: true });
  const failed = presentationChecks.filter((check) => check.status === "fail");
  // A presentation is refused when the passport it carries is invalid or when one of its own checks failed. A
  // passport that is unchecked - nothing found wrong, nothing shown to bind its key - makes the presentation
  // unchecked too: `valid` is false, and the word keeps saying what was not established. Collapsing the two would
  // call an honest 1.1 passport a forgery. (SECURITY: F1, F5)
  const refused = base.status === "invalid" || failed.length > 0;
  const valid = !refused && base.valid;
  return {
    ...base,
    valid,
    status: refused ? "invalid" : base.status,
    headline: refused ? "INVALID" : base.headline,
    strength: refused ? "weak" : base.strength,
    strengthRule: refused ? null : base.strengthRule,
    errors: [...base.errors, ...failed.map((check) => `${check.id}: ${check.detail}`)],
    presentationChecks,
  };
}
