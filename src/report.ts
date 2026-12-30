// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { describeTrust } from "./layers.js";
import type { LayerVerdict, VerifyPolicy, VerifyResult } from "./verify.js";

const STATUS_LABEL: Record<VerifyResult["status"], string> = {
  valid: "VALID",
  // Not "revocation unchecked": the verdict can be unchecked because revocation was not read, because no
  // status list was reached, or because nothing tied the key to its identifier. The line under it says which.
  "valid-unchecked": "VALID (not fully checked)",
  invalid: "INVALID",
};

function pad(text: string, width: number): string {
  return text.length >= width ? text : text + " ".repeat(width - text.length);
}

function shortDid(did: string | null): string {
  if (!did) return "—";
  if (did.length <= 28) return did;
  return `${did.slice(0, 20)}…${did.slice(-6)}`;
}

/**
 * What the verification rested on, printed as counts and sources.
 *
 * No adjective about adequacy appears: "one anchor" and "no freshness policy" are facts, and an
 * operator reading them decides whether they are enough. A verdict that editorialises about
 * adequacy gets tuned until it stops complaining, and the number goes with it (twelfth pass).
 */
export function formatPolicy(policy: VerifyPolicy): string[] {
  const lines: string[] = [];
  lines.push(
    `ANCHOR      ${policy.anchors.length === 0 ? "none" : `${policy.anchors.length}: ${policy.anchors.join(", ")}`}`,
  );
  const attesters =
    policy.accepted_attesters.set.length === 0
      ? `none (source ${policy.accepted_attesters.source})`
      : `${policy.accepted_attesters.set.length} (source ${policy.accepted_attesters.source}): ${policy.accepted_attesters.set.join(", ")}`;
  lines.push(`ATTESTERS   ${attesters}`);
  lines.push(
    `POLICY      chain depth ${policy.chain_depth_allowed === null ? "none" : String(policy.chain_depth_allowed)}, freshness ${policy.freshness.max_age_seconds === null ? "none" : `${policy.freshness.max_age_seconds} s`}, oldest list ${policy.freshness.oldest_list_age_seconds === null ? "none" : `${policy.freshness.oldest_list_age_seconds} s`}, rollback memory ${policy.rollback_memory.seen_list_serials === null ? "none" : `${policy.rollback_memory.seen_list_serials} issuer(s)`}`,
  );
  lines.push(
    `STATUS      local revocation list ${policy.revocation_paths.local_list ? "checked" : "no"}, status lists ${policy.revocation_paths.status_lists ? "checked" : "no"}, lists skipped ${policy.status_lists_skipped ? "yes" : "no"}`,
  );
  lines.push(`CARDS       ${policy.trusted_card_source}`);
  if (policy.accepted_vouchers !== null) {
    lines.push(
      `VOUCHERS    ${policy.accepted_vouchers.set.length} (source ${policy.accepted_vouchers.source})`,
    );
  }
  return lines;
}

/**
 * Human-readable verification report. The verdict comes first, in words, because the
 * point of the trust model is that a person can tell a self-asserted claim from an
 * attested one without reading the JSON.
 */
export function formatVerifyReport(result: VerifyResult, options: { verbose?: boolean } = {}): string {
  const lines: string[] = [];
  // The word at the top carries the unchecked fact rather than leaving it to the line below: a
  // verdict that says VALID on one line and "lists skipped yes" three rows down reads as a clean
  // passport to anyone skimming (twelfth pass).
  // The verdict word is in the headline already, including the unchecked fact, so it is printed once. Prefixing it
  // again produced "VALID (not fully checked) — VALID (not fully checked) — weak identity".
  const headline = result.status === "invalid" ? STATUS_LABEL.invalid : result.headline;
  lines.push(`VERDICT  ${headline}`);
  if (result.status === "valid-unchecked") {
    // What was not checked, by name: revocation and the registry binding are different gaps, and a reader deciding
    // what to do next needs to know which one this is. (SECURITY: F1, F5)
    const notChecked = result.checks
      .filter((check) => check.status === "skipped" && ["revocation", "status-lists", "registry-binding"].includes(check.id))
      .map((check) => check.id);
    lines.push(`         (not checked: ${notChecked.length > 0 ? notChecked.join(", ") : "no reason recorded"})`);
  }
  if (result.subject) {
    lines.push(`SUBJECT  ${result.subject.did}`);
    lines.push(`AGENT    ${result.subject.agent_name ?? "?"} ${result.subject.agent_version ?? "?"}`);
    lines.push(`CREATOR  ${shortDid(result.subject.creator_did)}`);
  }
  lines.push(`ISSUED   ${result.issuedAt ?? "?"}`);
  lines.push(`VALID    ${result.validUntil ?? "?"}`);
  // The passport's own validity window is not the verdict's: this line says how long the answer
  // below may be used, so a stored verdict cannot be read as a fresh one (SPEC §8.2).
  lines.push(
    `USABLE   until ${result.verdict_window.valid_until} (${result.verdict_window.max_age_seconds} s, ${result.verdict_window.basis})`,
  );
  lines.push(`HASH     ${result.passportHash ?? "?"}`);
  lines.push("");

  const present = result.layers.filter((l) => l.present);
  if (present.length > 0) {
    const layerWidth = Math.max(...present.map((l) => l.layer.length));
    lines.push(`${pad("LAYER", layerWidth)}  ${pad("ISSUER", 26)}  TRUST`);
    for (const layer of present) {
      const trust = layer.trust ?? "unknown";
      const role = layer.issuerRole ? ` (${layer.issuerRole})` : "";
      const mark = layer.valid ? "" : "  [FAILED]";
      lines.push(`${pad(layer.layer, layerWidth)}  ${pad(shortDid(layer.issuer), 26)}  ${trust}${role}${mark}`);
    }
    const absent = result.layers.filter((l) => !l.present).map((l) => l.layer);
    if (absent.length > 0) lines.push(`ABSENT   ${absent.join(", ")}`);
  }

  if (result.work && result.work.present > 0) {
    lines.push("");
    lines.push(`WORK RECORD  ${result.work.valid}/${result.work.present} completion attestation(s) verified`);
    for (const attestation of result.work.attestations) {
      const discounted = result.work.discounted.includes(attestation.credentialId ?? "?");
      const mark = !attestation.valid ? "FAIL" : discounted ? "CIRC" : "PASS";
      const agreement = attestation.agreementId ? attestation.agreementId.replace("urn:seshat:agreement:", "").slice(0, 16) : "?";
      lines.push(
        `  ${mark}  client ${shortDid(attestation.issuer)}  task ${attestation.taskId ?? "?"}  agreement ${agreement}…  ${attestation.trust ?? "unknown"}`,
      );
      if (!attestation.valid) {
        for (const error of attestation.errors) lines.push(`        ${error}`);
      } else if (discounted) {
        lines.push("        verified, but discounted: it is part of an attestation loop");
      }
    }
    for (const line of result.work.explanation) lines.push(`  · ${line}`);
  }

  if (result.quorum && (result.quorum.k > 0 || result.quorum.met)) {
    lines.push("");
    const q = result.quorum;
    lines.push(
      q.quorum_scheme === "frost"
        ? "QUORUM   frost - the group key signed; who signed, and how many shares stood behind it, are not in the signature"
        : `QUORUM   counted - ${q.counted.length} of ${q.k} named signer(s)${q.met ? "" : " (not met)"}`,
    );
  }

  lines.push("");
  for (const line of formatPolicy(result.policy)) lines.push(line);

  lines.push("");
  lines.push(result.strength === "strong" ? "WHY STRONG" : result.strength === "role-attested" ? "WHY ROLE-ATTESTED" : "WHY WEAK");
  for (const reason of result.strengthReasons) lines.push(`  · ${reason}`);

  lines.push("");
  const width = Math.max(...result.checks.map((c) => c.id.length), 4);
  for (const check of result.checks) {
    const mark = check.status === "pass" ? "PASS" : check.status === "fail" ? "FAIL" : "SKIP";
    const [first, ...rest] = check.detail.split("\n");
    lines.push(`${mark}  ${pad(check.id, width)}  ${first ?? ""}`);
    for (const line of rest) lines.push(`${" ".repeat(6 + width + 2)}${line}`);
  }

  const failedLayers = result.layers.filter((l) => l.present && !l.valid);
  if (failedLayers.length > 0) {
    lines.push("");
    lines.push("LAYER FAILURES");
    for (const layer of failedLayers) {
      lines.push(`  ${layer.layer}`);
      for (const check of layer.checks.filter((c) => c.status === "fail")) {
        const [first, ...rest] = check.detail.split("\n");
        lines.push(`    ${check.id}: ${first ?? ""}`);
        for (const line of rest) lines.push(`      ${line}`);
      }
    }
  }

  if (options.verbose) {
    lines.push("");
    lines.push("LAYER CHECKS");
    for (const layer of present) {
      lines.push(`  ${layer.layer}`);
      for (const check of layer.checks) {
        const mark = check.status === "pass" ? "PASS" : check.status === "fail" ? "FAIL" : "SKIP";
        lines.push(`    ${mark}  ${check.id}: ${check.detail.split("\n")[0] ?? ""}`);
      }
    }
  }

  return lines.join("\n");
}

/** One-line summary, for lists of many passports. */
export function summarize(result: VerifyResult): string {
  const who = result.subject?.agent_name ?? "?";
  return `${result.headline} — ${who} ${shortDid(result.subject?.did ?? null)}`;
}

/** Per-layer trust, for callers that want it without the whole report. */
export function trustTable(result: VerifyResult): { layer: string; issuer: string | null; trust: string }[] {
  return result.layers
    .filter((layer: LayerVerdict) => layer.present)
    .map((layer) => ({
      layer: layer.layer,
      issuer: layer.issuer,
      trust: layer.trust ? `${layer.trust} — ${describeTrust(layer.trust)}` : "unknown",
    }));
}
