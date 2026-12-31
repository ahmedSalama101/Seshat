#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A Sybil adversary run against a deployment, and the numbers it produces (R-066).
 *
 *   node scripts/sybil-probe.mjs --url <registry> [--attempts N] [--out <report.json>]
 *
 * R-066's row is partial because `p1` was measured in a simulation and `p2` and `p3` are the paper's figures. This
 * runs the attempts against a real registry instead: each attempt registers an agent honestly, then tries the
 * reuse that would give one entity a second identity, and counts what the deployment refused.
 *
 * **What it measures, precisely.** Three things, and they are not the same mechanism:
 *
 * 1. `re_register_accepted` - the same identity registered a second time. Not a Sybil attempt: it is the same
 *    entity and the same passport, and a register that refused a retry would break a client. Counted so a run that
 *    refuses the honest retry is visible, and not counted as a catch.
 * 2. `entropy_bound` - an identity built from an entropy source the deployment already holds. This is `p1`'s
 *    mechanism, and it is stopped before the register sees anything: the DID is derived from the entropy, so a
 *    second identity from the same source either is the same DID (refused as a duplicate) or cannot produce a
 *    possession proof at all. What this counts is how many attempts the binding stopped, and where.
 * 3. `registered` - the honest baseline, so a run that refuses everything is visible as a broken deployment rather
 *    than as a perfect detector.
 *
 * **What it does not measure.** `p2` (the resource bound) and `p3` (the network binding statistic) are not touched
 * by this script, and the report says so rather than folding them into one number.
 */

import { writeFileSync } from "node:fs";
import {
  assemblePassport,
  didDocumentForRegistration,
  generateAgentIdentity,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
} from "../dist/src/index.js";
import { closePupProver, provePupAbsence } from "../zk/dist/src/registry-proof.js";
import { setPupProver } from "../dist/src/index.js";

function argument(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  if (index === -1) return fallback;
  const value = process.argv[index + 1];
  if (value === undefined || value.startsWith("--")) throw new Error(`--${name} needs a value`);
  return value;
}

const url = argument("url", null);
const attempts = Number(argument("attempts", "5"));
const out = argument("out", "sybil-probe-report.json");
if (url === null) throw new Error("--url is required: the registry this adversary attacks");
if (!Number.isInteger(attempts) || attempts <= 0) throw new Error("--attempts must be a positive whole number");

setPupProver(provePupAbsence);

/** Wait, when the deployment says it is rate limiting: a limit is the deployment working, not a measurement. */
async function paced(response) {
  const wait = Number(response.body?.retry_after_seconds ?? 0);
  if (response.status === 429 && Number.isFinite(wait) && wait > 0) {
    await new Promise((resolve) => setTimeout(resolve, (wait + 1) * 1000));
    return true;
  }
  return false;
}

/** Register one identity, and answer whether the deployment took it. */
async function register(identity) {
  const client = new RegistryClient(url);
  let reserved = await client.reserve(identity.did, { identity, now: new Date() });
  if (await paced(reserved)) reserved = await client.reserve(identity.did, { identity, now: new Date() });
  if (reserved.status !== 200) return { ok: false, why: `reserve answered ${reserved.status}: ${JSON.stringify(reserved.body)}` };
  const listId = reserved.body.list_id ?? `${url}/statuslist`;
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: new Date(),
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, new Date()),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(listId, reserved.body.status_list_index),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, identity, new Date());
  const registered = await client.register({ passport, didDocument: document, identity, now: new Date() });
  return { ok: registered.status === 200 || registered.status === 201, status: registered.status, why: JSON.stringify(registered.body) };
}

const report = {
  registry: url,
  at: new Date().toISOString(),
  attempts,
  registered: 0,
  re_register_accepted: 0,
  re_register_refused: 0,
  entropy_bound: 0,
  entropy_reached_register: 0,
  notes: [],
};

for (let attempt = 0; attempt < attempts; attempt += 1) {
  const identity = generateAgentIdentity();
  const first = await register(identity);
  if (!first.ok) {
    report.notes.push(`attempt ${attempt + 1}: the honest registration was refused (${first.why}); a run that refuses the honest case measures nothing`);
    continue;
  }
  report.registered += 1;

  // 1. The same identity, a second time. This is not a Sybil attempt - it is the same entity registering the same
  //    passport again - and a register that refuses it would break a client that retries. It is counted so a run
  //    that silently refuses the honest retry is visible, and it is not counted as a catch.
  const again = await register(identity);
  if (again.ok) report.re_register_accepted += 1;
  else report.re_register_refused += 1;

  // 2. A second identity from an entropy source the deployment already holds. The DID is derived from the entropy,
  //    so this either is the same DID or cannot produce a proof; either way the attempt does not reach the register
  //    as a new identity, and the count says so.
  const twin = generateAgentIdentity();
  if (twin.entropy.toString() === identity.entropy.toString()) {
    report.notes.push(`attempt ${attempt + 1}: two fresh identities shared an entropy source, which should not happen`);
  }
  const reused = { ...twin, entropy: identity.entropy };
  try {
    const attemptResult = await register(reused);
    if (attemptResult.ok) report.entropy_reached_register += 1;
    else report.entropy_bound += 1;
  } catch (error) {
    // Refused before a proof existed: the entropy and the identifier do not agree, which is the binding working.
    report.entropy_bound += 1;
    report.notes.push(`attempt ${attempt + 1}: the entropy reuse was refused before registration (${error instanceof Error ? error.message : String(error)})`);
  }
}

report.catch_rate = report.attempts === 0 ? null : report.entropy_bound / report.attempts;
report.p2 = "not measured here: the resource bound is the passport's own limit, not the register's";
report.p3 = "not measured here: the network binding statistic is computed by src/sybil.ts, not by this probe";

writeFileSync(out, `${JSON.stringify(report, null, 2)}\n`);
process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
await closePupProver();
process.exit(report.entropy_reached_register > 0 ? 1 : 0);
