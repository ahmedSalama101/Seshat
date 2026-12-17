// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Reading a layer credential that may be an SD-JWT.
 *
 * A selective layer travels as `<issuer-jwt>~<disclosure>~…~`. The issuer's signature covers the
 * JWT only, and the disclosable claims are inside the disclosures, so anything that needs the whole
 * layer - the passport hash, the layer hash, the checks that read a claim - has to put the claims
 * back first. That is what this does, and it is the only place that knows how.
 */

import { decodeLayerCredential } from "./issue.js";
import { parseSdJwt, resolveDisclosures } from "./sdjwt.js";
import type { LayerCredentialPayload } from "./types.js";

export interface MaterializedLayer {
  /** The compact JWS the signature is over: the issuer's JWT, with no disclosures. */
  signed: string;
  /** The credential payload with every disclosed claim merged back into `layer`. */
  payload: LayerCredentialPayload;
  /** Problems from reading the disclosures. A hidden claim is not one of them. */
  problems: string[];
  /** Digests the holder kept back. A passport must carry none; a presentation may. */
  hidden: string[];
  /** Whether the credential was selective at all. */
  selective: boolean;
}

/** Read a layer credential, merging back every disclosure it carries. */
export function materializeSdLayer(credential: string): MaterializedLayer {
  if (typeof credential !== "string" || !credential.includes("~")) {
    return { signed: credential, payload: decodeLayerCredential(credential), problems: [], hidden: [], selective: false };
  }
  const parsed = parseSdJwt(credential);
  const base = decodeLayerCredential(parsed.issuerJwt);
  const resolved = resolveDisclosures(base as unknown as Record<string, unknown>, parsed.disclosures);
  const merged = { ...(base.layer as unknown as Record<string, unknown>), ...resolved.claims };
  return {
    signed: parsed.issuerJwt,
    payload: { ...base, layer: merged as unknown as LayerCredentialPayload["layer"] },
    problems: resolved.problems,
    hidden: resolved.hidden,
    selective: true,
  };
}

/** The layer payload with its disclosures merged back, for hashing. */
export function layerPayloadForHash(credential: string): unknown {
  return materializeSdLayer(credential).payload.layer;
}
