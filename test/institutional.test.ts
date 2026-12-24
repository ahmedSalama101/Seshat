// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The institutional passport: the block Pyramid PRD v3.0 §4.10 prints, and the invariants it implies
 * (SPEC §12.45, R-090).
 *
 * The diagram is a field list, so the tests hold only what the list itself says: the lineage is
 * conditional on the type, a peak is a maximum, the enums are two-valued, and a count is a count.
 */

import assert from "node:assert/strict";
import test from "node:test";
import type { JWK } from "jose";
import {
  assertInstitutional,
  COMPANY_TYPES,
  generateAgentIdentity,
  INSTITUTIONAL_PASSPORT_TYP,
  issueInstitutionalPassport,
  UBC_STANDINGS,
  verifyInstitutionalPassport,
  type InstitutionalPassportClaims,
} from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");

function publicOf(jwk: JWK): JWK {
  const { d: _d, ...rest } = jwk as JWK & { d?: string };
  return rest as JWK;
}

function party(): { did: string; keyId: string; privateKeyJwk: JWK } {
  const identity = generateAgentIdentity();
  return { did: identity.did, keyId: identity.keys.verification.keyId, privateKeyJwk: identity.keys.verification.privateKeyJwk as JWK };
}

function flash(): InstitutionalPassportClaims {
  return {
    iss: "did:seshat:issuer",
    iat: NOW.toISOString(),
    did: "did:kemet:pyramid:abc123",
    type: "flash",
    name: "Oncology Sprint 7",
    crystal_count: { total: 12, avg_quality: 0.82 },
    chs_history: { trend: "rising", peak: 0.9, current: 0.7 },
    guilds: ["did:kemet:guild:oncology"],
    green_status: { carbon_tier: "B", net_co2: 12.5 },
    ubc_standing: "contributor",
  };
}

function permanent(): InstitutionalPassportClaims {
  return {
    ...flash(),
    type: "permanent",
    metamorphosis: { flash_lineage: ["did:kemet:pyramid:abc123", "did:kemet:pyramid:def456"] },
  };
}

test("the block's two enums are two-valued, as the PRD prints them", () => {
  assert.deepEqual([...COMPANY_TYPES], ["flash", "permanent"]);
  assert.deepEqual([...UBC_STANDINGS], ["contributor", "beneficiary"]);
});

test("a flash company has no lineage and a permanent one must have it", () => {
  assert.doesNotThrow(() => assertInstitutional(flash()));
  assert.doesNotThrow(() => assertInstitutional(permanent()));
  assert.throws(
    () => assertInstitutional({ ...flash(), metamorphosis: { flash_lineage: ["did:kemet:pyramid:zzz"] } }),
    /a flash company has no metamorphosis lineage/,
  );
  assert.throws(
    () => assertInstitutional({ ...permanent(), metamorphosis: { flash_lineage: [] } }),
    /a permanent company carries the flash lineage/,
  );
  assert.throws(() => assertInstitutional({ ...permanent(), metamorphosis: undefined }), /carries the flash lineage/);
});

test("a peak is a maximum, a count is a count, and the average is on the scale this build fixes", () => {
  assert.throws(
    () => assertInstitutional({ ...flash(), chs_history: { trend: "falling", peak: 0.5, current: 0.8 } }),
    /current 0.8 is above the peak 0.5: a peak is a maximum/,
  );
  assert.throws(() => assertInstitutional({ ...flash(), crystal_count: { total: 12.5, avg_quality: 0.8 } }), /whole number of crystals/);
  assert.throws(
    () => assertInstitutional({ ...flash(), crystal_count: { total: 12, avg_quality: 1.2 } }),
    /avg_quality is on this build's \[0, 1\] scale/,
  );
});

test("the DID, the standing and the guild list are checked rather than assumed", () => {
  assert.throws(() => assertInstitutional({ ...flash(), did: "did:seshat:agent:1" }), /did:kemet:pyramid:<id>/);
  assert.throws(() => assertInstitutional({ ...flash(), ubc_standing: "owner" as never }), /ubc_standing must be one of/);
  assert.throws(() => assertInstitutional({ ...flash(), guilds: ["g1", "g1"] }), /names a guild twice/);
});

test("a signed institutional passport verifies, and a tampered one does not", async () => {
  const issuer = party();
  const signed = await issueInstitutionalPassport({
    did: permanent().did,
    name: "Oncology Collective",
    type: "permanent",
    crystalCount: { total: 240, avg_quality: 0.88 },
    chsHistory: { trend: "rising", peak: 0.94, current: 0.91 },
    guilds: ["did:kemet:guild:oncology"],
    metamorphosis: { flash_lineage: ["did:kemet:pyramid:abc123"] },
    greenStatus: { carbon_tier: "A", net_co2: -3.5 },
    ubcStanding: "contributor",
    signer: issuer,
    now: NOW,
  });
  const verdict = await verifyInstitutionalPassport(signed, { publicKeyJwk: publicOf(issuer.privateKeyJwk), now: NOW });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.checks));
  assert.equal(verdict.claims?.type, "permanent");
  assert.equal(verdict.claims?.metamorphosis?.flash_lineage.length, 1);
  assert.equal(INSTITUTIONAL_PASSPORT_TYP, "seshat-institutional-passport+jws");

  const stranger = party();
  const wrongKey = await verifyInstitutionalPassport(signed, { publicKeyJwk: publicOf(stranger.privateKeyJwk), now: NOW });
  assert.equal(wrongKey.valid, false);
  assert.equal(wrongKey.checks[0]?.id, "signature");
});

test("a passport that was valid when signed and has a field the block contradicts is refused on re-check", async () => {
  const issuer = party();
  const signed = await issueInstitutionalPassport({
    did: flash().did,
    name: "Sprint",
    type: "flash",
    crystalCount: { total: 3, avg_quality: 0.5 },
    chsHistory: { trend: "flat", peak: 0.6, current: 0.6 },
    guilds: [],
    greenStatus: { carbon_tier: "C", net_co2: 40 },
    ubcStanding: "beneficiary",
    signer: issuer,
    now: NOW,
  });
  // Re-sign a body that carries a lineage on a flash company: the signature is good and the block is not.
  const claims = JSON.parse(Buffer.from(signed.split(".")[1] as string, "base64url").toString("utf8")) as Record<string, unknown>;
  claims.metamorphosis = { flash_lineage: ["did:kemet:pyramid:zzz"] };
  const { CompactSign } = await import("jose");
  const { canonicalize } = await import("../src/index.js");
  const forged = await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: INSTITUTIONAL_PASSPORT_TYP, kid: issuer.keyId })
    .sign(issuer.privateKeyJwk);

  const verdict = await verifyInstitutionalPassport(forged, { publicKeyJwk: publicOf(issuer.privateKeyJwk), now: NOW });
  assert.equal(verdict.valid, false);
  const fields = verdict.checks.find((entry: { id: string }) => entry.id === "fields");
  assert.equal(fields?.status, "fail");
  assert.match(fields?.detail ?? "", /a flash company has no metamorphosis lineage/);
});
