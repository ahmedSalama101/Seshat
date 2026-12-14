// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { describeTrust } from "./layers.js";
import type { LayerVerdict, VerifyResult } from "./verify.js";

const STATUS_LABEL: Record<VerifyResult["status"], string> = {
  valid: "VALID",
  "valid-unchecked": "VALID (revocation unchecked)",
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
 * Human-readable verification report. The verdict comes first, in words, because the
 * point of the trust model is that a person can tell a self-asserted claim from an
 * attested one without reading the JSON.
 */
export function formatVerifyReport(result: VerifyResult, options: { verbose?: boolean } = {}): string {
  const lines: string[] = [];
  lines.push(`VERDICT  ${result.status === "invalid" ? STATUS_LABEL.invalid : result.headline}`);
  if (result.status === "valid-unchecked") lines.push("         (revocation was not checked: no list supplied)");
  if (result.subject) {
    lines.push(`SUBJECT  ${result.subject.did}`);
    lines.push(`AGENT    ${result.subject.agent_name ?? "?"} ${result.subject.agent_version ?? "?"}`);
    lines.push(`CREATOR  ${shortDid(result.subject.creator_did)}`);
  }
  lines.push(`ISSUED   ${result.issuedAt ?? "?"}`);
  lines.push(`VALID    ${result.validUntil ?? "?"}`);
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
      const agreement = attestation.agreementId ? attestation.agreementId.replace("urn:oap:agreement:", "").slice(0, 16) : "?";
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

  lines.push("");
  lines.push(result.strength === "strong" ? "WHY STRONG" : "WHY WEAK");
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
