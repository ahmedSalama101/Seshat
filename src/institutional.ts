// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The institutional passport: a company as a passport-holding party (R-090).
 *
 * Pyramid Network PRD v3.0 §4.10 prints the block:
 *
 *     DID:            did:kemet:pyramid:[hash]
 *     Type:           Flash | Permanent
 *     Crystal_Count:  [Total × Avg_Quality]
 *     CHS_History:    [Trend × Peak × Current]
 *     Guilds:         [Affiliated_Guild_IDs]
 *     Metamorphosis:  [Flash_Lineage if Permanent]
 *     Green_Status:   [Carbon_Tier × Net_CO₂]
 *     UBC_Standing:   [Contributor | Beneficiary]
 *
 * That is a field list, not a specification, so this module adds only the invariants the list itself
 * implies and says plainly where the paper stops:
 *
 * - **Metamorphosis is conditional, and the condition is the paper's own:** the field is `Flash_Lineage if
 *   Permanent`, so a flash company carrying a lineage is refused and a permanent one without a lineage is
 *   refused. That is the one structural rule the diagram states.
 * - **Peak is a maximum.** `CHS_History` names a peak and a current, so current above peak is refused.
 * - **The enums are two-valued**, as printed: Type and UBC_Standing take exactly the words the PRD uses.
 * - **Crystal_Count is a count and an average**, so the total is a whole number and the average lies in the
 *   scale this build fixes at `[0, 1]`.
 *
 * **What the paper does not say, and this build therefore does not pretend to know:** what `Avg_Quality`
 * is measured on, what `Trend` is a trend of or in what units, what a `Carbon_Tier` may be, or what the
 * bounds of a CHS are. Each of those is carried as the issuer states it, with the fields typed only as far
 * as the diagram types them. A row that invented a scale for a number the paper leaves open would be
 * exactly the plausible table the papers have already caught once.
 *
 * **What this cannot do.** It cannot make a company exist. A signed institutional passport says an
 * institution asserts these facts about a company; it does not check the crystal count against a crystal
 * network, the CHS against a history, or the green status against an audit. The same validator, signature
 * and revocation machinery the agent passport uses apply, which is the point: one protocol, two kinds of
 * holder.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize } from "./canonical.js";
import { PassportError } from "./issue.js";

/** The JWS type an institutional passport carries. */
export const INSTITUTIONAL_PASSPORT_TYP = "seshat-institutional-passport+jws";

/** The two company types the PRD prints. */
export const COMPANY_TYPES = ["flash", "permanent"] as const;
export type CompanyType = (typeof COMPANY_TYPES)[number];

/** The two standings the PRD prints. */
export const UBC_STANDINGS = ["contributor", "beneficiary"] as const;
export type UbcStanding = (typeof UBC_STANDINGS)[number];

export interface CrystalCount {
  /** Whole crystals. */
  total: number;
  /** Their average quality, on the scale this build fixes at [0, 1]. */
  avg_quality: number;
}

export interface ChsHistory {
  /** As the issuer states it: the paper does not say what the trend is a trend of. */
  trend: string;
  peak: number;
  current: number;
}

export interface GreenStatus {
  /** As the issuer states it: the paper does not enumerate tiers. */
  carbon_tier: string;
  /** Lifetime net CO₂, in whatever unit the issuer states. May be negative. */
  net_co2: number;
}

export interface Metamorphosis {
  /** The flash companies this permanent company was formed from, by DID. */
  flash_lineage: string[];
}

export interface InstitutionalPassportClaims {
  iss: string;
  iat: string;
  did: string;
  type: CompanyType;
  name: string;
  crystal_count: CrystalCount;
  chs_history: ChsHistory;
  guilds: string[];
  metamorphosis?: Metamorphosis;
  green_status: GreenStatus;
  ubc_standing: UbcStanding;
}

const COMPANY_DID = /^did:kemet:pyramid:[A-Za-z0-9._:-]+$/;

/**
 * The invariants the printed block implies.
 *
 * Each refusal names the field and the reason, so a validator can tell an issuer what to fix rather than
 * only that the record is wrong.
 */
export function assertInstitutional(claims: InstitutionalPassportClaims): void {
  if (!COMPANY_DID.test(claims.did)) {
    throw new PassportError(`an institutional DID is did:kemet:pyramid:<id>, got ${JSON.stringify(claims.did)}`);
  }
  if (!COMPANY_TYPES.includes(claims.type)) {
    throw new PassportError(`type must be one of ${COMPANY_TYPES.join(", ")}, got ${JSON.stringify(claims.type)}`);
  }
  if (!UBC_STANDINGS.includes(claims.ubc_standing)) {
    throw new PassportError(`ubc_standing must be one of ${UBC_STANDINGS.join(", ")}, got ${JSON.stringify(claims.ubc_standing)}`);
  }
  if (typeof claims.name !== "string" || claims.name.trim().length === 0) {
    throw new PassportError("a company has a name");
  }
  if (!Number.isInteger(claims.crystal_count.total) || claims.crystal_count.total < 0) {
    throw new PassportError(`crystal_count.total is a whole number of crystals, got ${JSON.stringify(claims.crystal_count.total)}`);
  }
  if (!(claims.crystal_count.avg_quality >= 0 && claims.crystal_count.avg_quality <= 1)) {
    throw new PassportError(
      `crystal_count.avg_quality is on this build's [0, 1] scale, got ${JSON.stringify(claims.crystal_count.avg_quality)}`,
      ["the PRD prints an average quality without a scale; this build fixes one rather than guessing the paper's"],
    );
  }
  if (!Number.isFinite(claims.chs_history.peak) || !Number.isFinite(claims.chs_history.current)) {
    throw new PassportError("chs_history.peak and chs_history.current are numbers");
  }
  if (claims.chs_history.current > claims.chs_history.peak) {
    throw new PassportError(
      `chs_history.current ${claims.chs_history.current} is above the peak ${claims.chs_history.peak}: a peak is a maximum`,
    );
  }
  if (typeof claims.chs_history.trend !== "string" || claims.chs_history.trend.trim().length === 0) {
    throw new PassportError("chs_history.trend is stated by the issuer; the paper does not say what it measures");
  }
  if (new Set(claims.guilds).size !== claims.guilds.length) {
    throw new PassportError("the guild list names a guild twice");
  }
  if (typeof claims.green_status.carbon_tier !== "string" || claims.green_status.carbon_tier.trim().length === 0) {
    throw new PassportError("green_status.carbon_tier is stated by the issuer; the paper does not enumerate tiers");
  }
  if (!Number.isFinite(claims.green_status.net_co2)) {
    throw new PassportError(`green_status.net_co2 is a number, got ${JSON.stringify(claims.green_status.net_co2)}`);
  }
  if (claims.type === "flash" && claims.metamorphosis !== undefined) {
    throw new PassportError(
      "a flash company has no metamorphosis lineage: the PRD marks the field Flash_Lineage if Permanent",
      ["a flash company that was formed from other flash companies is a permanent company"],
    );
  }
  if (claims.type === "permanent" && (claims.metamorphosis === undefined || claims.metamorphosis.flash_lineage.length === 0)) {
    throw new PassportError(
      "a permanent company carries the flash lineage it was formed from: the PRD marks the field Flash_Lineage if Permanent",
    );
  }
  for (const entry of claims.metamorphosis?.flash_lineage ?? []) {
    if (!COMPANY_DID.test(entry)) {
      throw new PassportError(`a lineage entry is a company DID, got ${JSON.stringify(entry)}`);
    }
  }
}

export interface IssueInstitutionalPassportOptions {
  did: string;
  name: string;
  type: CompanyType;
  crystalCount: CrystalCount;
  chsHistory: ChsHistory;
  guilds: string[];
  metamorphosis?: Metamorphosis;
  greenStatus: GreenStatus;
  ubcStanding: UbcStanding;
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}

/** Build and sign an institutional passport, refusing a block the printed fields contradict. */
export async function issueInstitutionalPassport(options: IssueInstitutionalPassportOptions): Promise<string> {
  const claims: InstitutionalPassportClaims = {
    iss: options.signer.did,
    iat: options.now.toISOString(),
    did: options.did,
    type: options.type,
    name: options.name,
    crystal_count: options.crystalCount,
    chs_history: options.chsHistory,
    guilds: options.guilds,
    ...(options.metamorphosis !== undefined ? { metamorphosis: options.metamorphosis } : {}),
    green_status: options.greenStatus,
    ubc_standing: options.ubcStanding,
  };
  assertInstitutional(claims);
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: INSTITUTIONAL_PASSPORT_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

export interface InstitutionalVerdict {
  valid: boolean;
  claims: InstitutionalPassportClaims | null;
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
}

/**
 * Check an institutional passport: its signature, its type, and every invariant the printed block implies,
 * re-checked from the claims rather than trusted from the issuer.
 */
export async function verifyInstitutionalPassport(
  passport: string,
  options: { publicKeyJwk: Record<string, unknown>; now: Date },
): Promise<InstitutionalVerdict> {
  const checks: InstitutionalVerdict["checks"] = [];
  let claims: InstitutionalPassportClaims;
  try {
    const { payload, protectedHeader } = await compactVerify(passport, options.publicKeyJwk, { algorithms: ["EdDSA"] });
    if (protectedHeader.typ !== INSTITUTIONAL_PASSPORT_TYP) {
      return {
        valid: false,
        claims: null,
        checks: [{ id: "type", status: "fail", detail: `the passport's type is ${JSON.stringify(protectedHeader.typ)}, not ${INSTITUTIONAL_PASSPORT_TYP}` }],
      };
    }
    claims = JSON.parse(new TextDecoder().decode(payload)) as InstitutionalPassportClaims;
    checks.push({ id: "signature", status: "pass", detail: `signed by ${claims.iss}` });
  } catch (error) {
    return {
      valid: false,
      claims: null,
      checks: [{ id: "signature", status: "fail", detail: `the passport did not verify: ${error instanceof Error ? error.message : String(error)}` }],
    };
  }

  try {
    assertInstitutional(claims);
    checks.push({ id: "fields", status: "pass", detail: "every invariant the printed block implies holds" });
  } catch (error) {
    checks.push({ id: "fields", status: "fail", detail: error instanceof Error ? error.message : String(error) });
  }
  return { valid: checks.every((check) => check.status === "pass"), claims, checks };
}
