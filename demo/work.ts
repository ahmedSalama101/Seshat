// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The work loop, end to end, offline (Seshat v0.3).
 *
 * Two identities, one task: a client posts it, a worker takes it, both sign the same
 * agreement, the client attests completion, and the attestation lands in the worker's
 * passport as evidence anyone can check without asking either party.
 *
 * Nothing here touches a network, a database or a registry. The point of the run is what a
 * verifier can and cannot conclude: the worker's identity stays weak (it signed its own
 * layers), while the work record becomes peer-attested and says so in words.
 */

import { mkdirSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  assemblePassport,
  attachAttestation,
  cardsFromPassports,
  createWorkAgreement,
  formatVerifyReport,
  generateAgentIdentity,
  issueCompletionAttestation,
  PassportError,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC4,
  signWorkAgreement,
  verifyCompletionAttestation,
  verifyPassport,
  verifyWorkAgreement,
  type AgentIdentity,
  type PassportEnvelope,
  type WorkAgreement,
  type WorkTerms,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const DAY = 86400 * 1000;

function rule(title: string): void {
  process.stdout.write(`\n${"─".repeat(72)}\n${title}\n${"─".repeat(72)}\n`);
}

function say(label: string, value: string): void {
  process.stdout.write(`${label.padEnd(26)}${value}\n`);
}

async function selfIssuedPassport(identity: AgentIdentity, name: "Scribe"): Promise<PassportEnvelope> {
  const profile = SAMPLE_SCRIBE;
  return await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, profile, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2(profile, NOW, identity.did),
        issuerDid: identity.did,
        issuerRole: "guild",
        issuerKey: identity.keys.verification,
      },
      {
        layer: "C4_economic_reputation",
        payload: sampleC4(),
        issuerDid: identity.did,
        issuerRole: "registry",
        issuerKey: identity.keys.verification,
      },
    ],
  });
}

async function clientPassportFor(identity: AgentIdentity): Promise<PassportEnvelope> {
  return await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
}

export async function runWorkDemo(): Promise<number> {
  // What this run has to hold, checked as it goes. A demo that prints and exits 0 whatever happened is a demo
  // nothing can guard: `scripts/verify-readme.mjs` ran it and had only the word "agree" to look for.
  const expectations: [string, boolean][] = [];
  const expect = (label: string, ok: boolean): void => {
    expectations.push([label, ok]);
  };
  const scratch = fileURLToPath(new URL("../../dist/.work-demo/", import.meta.url));
  mkdirSync(scratch, { recursive: true });

  try {
    rule("1. Two identities, no network");
    const client = generateAgentIdentity();
    const worker = generateAgentIdentity();
    say("client", client.did);
    say("worker", worker.did);

    const clientPassport = await clientPassportFor(client);
    const workerPassport = await selfIssuedPassport(worker, "Scribe");
    const cards = cardsFromPassports(clientPassport, workerPassport);

    // The worker signs its own C2 and C4 here, which is what makes this demo a demo: nobody in it is a guild or a
    // registry. A verifier refuses those by default (R-034), so the demo names them and lets the verdict say what
    // they are worth - a weak identity - rather than being refused outright and showing nothing.
    const selfIssued = ["C2_technical_qualifications", "C4_economic_reputation"] as const;
    const before = await verifyPassport(workerPassport, { now: NOW, allowSelfIssuedLayers: [...selfIssued] });
    expect("the worker's passport verifies, with revocation unchecked", before.status === "valid-unchecked");
    expect("its identity is weak, because it signed its own layers", before.strength === "weak");
    expect("it carries no completion yet", before.work.present === 0);
    say("worker passport", `${before.headline} (${before.status})`);
    say("identity strength", `${before.strength}: layers are self-issued`);
    say("why it is weak", "C2 and C4 are the worker's own account of itself, accepted here only because this run names them");

    rule("2. The client posts a task");
    const terms: WorkTerms = {
      client_did: client.did,
      worker_did: worker.did,
      task: {
        task_id: "task-2026-0042",
        title: "Review a 40-page Arabic lease",
        description: "Flag every clause that shifts repair liability to the tenant.",
      },
      acceptance_criteria: [
        "Every clause that shifts repair liability is quoted with its page number",
        "At most 12 findings, ranked by financial exposure",
      ],
      price: { amount: "1200.00", currency: "EUR" },
      deadline: new Date(NOW.getTime() + 7 * DAY).toISOString(),
      created_at: NOW.toISOString(),
    };
    let agreement: WorkAgreement = createWorkAgreement(terms);
    say("agreement id", agreement.agreement_id);
    say("terms hash", agreement.terms_hash);

    rule("3. Both parties sign the same bytes");
    agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
    const halfSigned = await verifyWorkAgreement(agreement, { cards });
    say("after the worker signs", halfSigned.valid ? "valid (wrong)" : "not valid yet");
    expect("one signature is not an agreement", !halfSigned.valid);
    for (const check of halfSigned.checks.filter((c) => c.status === "fail")) {
      say("  refused because", check.detail);
    }

    agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });
    const signed = await verifyWorkAgreement(agreement, { cards });
    say("after both sign", signed.valid ? "valid, both signatures check out" : "INVALID (wrong)");
    expect("both signatures on the agreement verify", signed.valid);
    say("signed by", signed.signedBy.join(", "));

    rule("4. The worker tries to attest its own work");
    try {
      await issueCompletionAttestation({
        agreement,
        clientDid: worker.did,
        clientKey: worker.keys.verification,
        now: NOW,
      });
      say("self-attestation", "ACCEPTED (this is a bug)");
      expect("the worker cannot attest its own work", false);
    } catch (error) {
      say("refused", error instanceof PassportError ? error.message : String(error));
      expect("the worker cannot attest its own work", true);
    }

    rule("5. The client attests completion");
    const attestation = await issueCompletionAttestation({
      agreement,
      clientDid: client.did,
      clientKey: client.keys.verification,
      outcome: "completed",
      qualityScore: 0.9,
      now: new Date(NOW.getTime() + 3 * DAY),
    });
    const attestationVerdict = await verifyCompletionAttestation({
      attestation,
      ctx: { cards },
      now: new Date(NOW.getTime() + 3 * DAY),
    });
    say("attestation", attestationVerdict.valid ? "valid" : "INVALID");
    expect("the client's attestation verifies", attestationVerdict.valid);
    say("issued by", `${attestationVerdict.issuer} (the client)`);
    say("about", `${attestationVerdict.subject} (the worker)`);
    say("trust", `${attestationVerdict.trust} — the registry the paper wants does not exist yet`);

    rule("6. It lands in the worker's passport");
    const updated = attachAttestation(workerPassport, attestation, {
      cards: cardsFromPassports(clientPassport),
    });
    const after = await verifyPassport(updated, {
      now: new Date(NOW.getTime() + 3 * DAY),
      allowSelfIssuedLayers: [...selfIssued],
    });
    say("passport", `${after.headline} (${after.status})`);
    expect("the passport still verifies with the attestation in it", after.status !== "invalid");
    expect("the work record holds one verified completion", after.work.valid === 1 && after.work.present === 1);
    expect("and it is worth peer-attested, not more", after.work.bestTrust === "peer-attested");
    say("identity strength", `${after.strength} (unchanged: the layers are still self-issued)`);
    say("work record", `${after.work.valid}/${after.work.present} verified, trust ${after.work.bestTrust}`);
    for (const line of after.work.explanation) say("", line);

    rule("7. What a verifier now sees");
    process.stdout.write(`${formatVerifyReport(after)}\n`);

    rule("8. What it would have seen without the attestation");
    process.stdout.write(`${formatVerifyReport(before)}\n`);

    rule("Result");
    say("identity", `${after.strength} — unchanged by the work loop, as it should be`);
    say("work record", `${after.work.valid} verified completion(s), ${after.work.bestTrust}`);
    say("offline", "no network call, no registry, no issuer callback");
    say("not proven", "that the client is a real company, or that anyone paid");
    rule("Expectations");
    for (const [label, ok] of expectations) process.stdout.write(`  ${ok ? "ok  " : "FAIL"}  ${label}\n`);
    const allGood = expectations.every(([, ok]) => ok);
    process.stdout.write(allGood ? `\n  all ${expectations.length} expectations held\n` : "\n  DEMO FAILED\n");
    return allGood ? 0 : 1;
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

const isMain = process.argv[1] && process.argv[1].endsWith("work.js");
if (isMain) {
  runWorkDemo()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error: unknown) => {
      process.stderr.write(`demo failed: ${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    });
}
