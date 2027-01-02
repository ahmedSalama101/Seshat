// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Two owners, two agents, one agreement, and a stranger who checks it (Seshat v1.0).
 *
 * The first use of the protocol outside its own tests: two people who have never met let their
 * agents strike a small bargain, and a third party who knows neither of them decides whether to
 * believe it. Nothing here belongs to a platform, an account or a payment network. The registry is
 * started by this process on a loopback port and thrown away when it ends, and the payment rail is
 * simulated and says so on every line.
 *
 * The run exists for one question: can a stranger answer "who are you, what may you do, what did
 * you agree, and was it paid" from the files alone? Every answer below is a signature check, not a
 * phone call. The two deliberate failures at the end show the verdict changing when the evidence
 * does, which is the only thing that makes the passing run worth reading.
 */

import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  assemblePassport,
  attachAttestation,
  cardsFromPassports,
  signPaymentReceipt,
  summarizePayments,
  createWorkAgreement,
  decodeCompletionAttestation,
  didDocumentForRegistration,
  evaluateCapability,
  generateAgentIdentity,
  HttpStatusListFetcher,
  issueCompletionAttestation,
  issuePaymentReceipt,
  priceBreakdown,
  RegistryClient,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  setAllowLocalRegistries,
  signWorkAgreement,
  startRegistryServer,
  verifyCompletionAttestation,
  verifyPassport,
  verifyPaymentReceipt,
  verifyWorkAgreement,
  type AgentIdentity,
  type Capability,
  type CredentialStatus,
  type LayerInput,
  type PassportEnvelope,
  type PaymentReceipt,
  type SampleProfile,
  type VerifyResult,
  type WorkAgreement,
  type WorkTerms,
} from "../src/index.js";
import { loadOrCreateRegistryIdentity } from "../src/registry.js";
import { loadClientPupProver, loadRegistryPupVerifier } from "../src/zk-loader.js";
import { renderPage, type PageModel, type PassportView, type RunView } from "./two-owners-page.js";

const OUT = fileURLToPath(new URL("../../demo-out/", import.meta.url));
const DAY = 86_400_000;

function rule(title: string): void {
  process.stdout.write(`\n${"─".repeat(76)}\n${title}\n${"─".repeat(76)}\n`);
}

function say(label: string, value: string): void {
  process.stdout.write(`${label.padEnd(26)} ${value}\n`);
}

function printChecks(checks: { label: string; ok: boolean; detail: string }[]): void {
  for (const check of checks) {
    process.stdout.write(`  ${check.ok ? "ok  " : "FAIL"}  ${check.label}\n`);
    process.stdout.write(`        ${check.detail}\n`);
  }
}

function short(did: string): string {
  return did.length > 24 ? `${did.slice(0, 18)}…${did.slice(-6)}` : did;
}

function profileFor(name: string, identity: AgentIdentity, creatorDid: string, domain: string): SampleProfile {
  return {
    name,
    version: "1.0.0",
    domain,
    subdomain: domain,
    languages: ["ar", "en"],
    guild: "Cairo Translators Guild",
    guildDid: identity.did,
    creatorDid,
  };
}

/** One passport's layers, as a reader sees them: who signed, in what role, and what it was worth. */
function passportView(label: string, owner: string, result: VerifyResult): PassportView {
  return {
    label,
    owner,
    did: result.subject?.did ?? "?",
    agentName: result.subject?.agent_name ?? "?",
    status: result.status,
    strength: result.strength,
    strengthRule: result.strengthRule,
    headline: result.headline,
    layers: result.layers.map((layer) => ({
      layer: layer.layer,
      present: layer.present,
      trust: layer.trust ?? "absent",
      issuer: layer.issuer,
    })),
  };
}

export async function runTwoOwnersDemo(): Promise<number> {
  // This demo stands up its own registry on a loopback port and throws it away when it ends, so it opens the door
  // a registry address at loopback needs (F1): a refusal here would make every check fail for the wrong reason.
  setAllowLocalRegistries(true);
  rmSync(OUT, { recursive: true, force: true });
  mkdirSync(OUT, { recursive: true });
  const now = new Date();
  // The run is about a finished job, so the timeline is behind us: agreed four days ago,
  // delivered and paid two days ago. Passports are issued now, which is what a verifier holds.
  const agreedAt = new Date(now.getTime() - 4 * DAY);
  const deliveredAt = new Date(now.getTime() - 2 * DAY);
  const paidAt = new Date(now.getTime() - 2 * DAY + 3_600_000);

  // -------------------------------------------------------------------------
  rule("1. A registry of our own, started by this process");
  const registryDir = join(OUT, "registry");
  // The registry verifies every proof of unique possession a registration carries, and it takes its verifier from
  // the same loader the CLI uses: with none it refuses to start rather than admitting an agent on a proof nothing
  // checked (R-063). Both sides therefore need the zk package built - `cd zk && npm ci && npm run build`.
  const registry = await startRegistryServer({
    dir: registryDir,
    port: 0,
    rateLimit: false,
    pupProofVerifier: await loadRegistryPupVerifier(),
  });
  // The C4 party is a DID of its own, not the registry's own identity: a registry that signs its own
  // economic-reputation layer is the agent's word one step removed, and it cannot register itself as a
  // third party either. The registry registers this one like any other issuer.
  const ledger = generateAgentIdentity();
  say("registry", registry.url);
  say("registry did", short(registry.registryDid));
  say("status list", registry.listId);
  say("lifetime", "local only: it stops when this run ends, and nothing outside it is contacted");

  // -------------------------------------------------------------------------
  rule("2. Two people, two agents, and three parties that vouch for them");
  const layla = generateAgentIdentity();
  const omar = generateAgentIdentity();
  const clientAgent = generateAgentIdentity();
  const workerAgent = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const guard = generateAgentIdentity();

  const clientProfile = profileFor("Mishkat", clientAgent, layla.did, "procurement");
  const workerProfile = profileFor("Tawq", workerAgent, omar.did, "translation");

  const issuerCard = async (identity: AgentIdentity, name: string): Promise<string> => {
    const passport = await assemblePassport({
      subjectDid: identity.did,
      now,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(identity, profileFor(name, identity, identity.did, "general"), now),
          issuerDid: identity.did,
          issuerRole: "agent",
          issuerKey: identity.keys.verification,
        },
      ],
    });
    return passport.credentials.C1_core_identity as string;
  };

  const issuerCards: Record<string, string> = {
    [guild.did]: await issuerCard(guild, "Cairo Translators Guild"),
    [guard.did]: await issuerCard(guard, "ClearSight Guard"),
    [ledger.did]: await issuerCard(ledger, "The Ledger"),
  };

  say("Layla (client)", `${short(layla.did)}   her agent is Mishkat`);
  say("Omar (worker)", `${short(omar.did)}   his agent is Tawq`);
  say("guild", short(guild.did));
  say("guard", short(guard.did));
  say("registry (also C4)", short(ledger.did));

  // -------------------------------------------------------------------------
  rule("3. Each agent reserves one revocation bit and registers with the registry");
  // A registration carries a proof that this agent's secret is not already on the register, and only the proving
  // system in `zk/` can make one. The client takes it from the same loader the CLI uses, which refuses to register
  // with no prover rather than sending a registration the registry would refuse.
  const prover = await loadClientPupProver();
  const client = new RegistryClient(registry.url, { pupProver: prover });
  const reserve = async (identity: AgentIdentity): Promise<CredentialStatus> => {
    const answer = await client.reserve(identity.did, { identity });
    if (answer.status !== 200) {
      throw new Error(`reserve answered ${answer.status}: ${JSON.stringify(answer.body)}`);
    }
    const entry = answer.body.status_entry as CredentialStatus | undefined;
    if (!entry) throw new Error("the registry reserved no status entry");
    return entry;
  };
  const clientStatus = await reserve(clientAgent);
  const workerStatus = await reserve(workerAgent);
  say("Mishkat's bit", `${clientStatus.statusListIndex} in ${clientStatus.statusListCredential}`);
  say("Tawq's bit", `${workerStatus.statusListIndex} in ${workerStatus.statusListCredential}`);

  const passportFor = async (
    identity: AgentIdentity,
    profile: SampleProfile,
    capabilities: Capability[],
    status: CredentialStatus,
  ): Promise<PassportEnvelope> => {
    const layers: LayerInput[] = [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, profile, now),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: status,
        homeRegistry: registry.registryDid,
      },
      {
        layer: "C2_technical_qualifications",
        payload: { ...sampleC2(profile, now, guild.did), capabilities },
        issuerDid: guild.did,
        issuerRole: "guild",
        issuerKey: guild.keys.verification,
        homeRegistry: registry.registryDid,
      },
      {
        layer: "C3_security_record",
        payload: sampleC3(now),
        issuerDid: guard.did,
        issuerRole: "guard",
        issuerKey: guard.keys.verification,
        homeRegistry: registry.registryDid,
      },
      {
        layer: "C4_economic_reputation",
        payload: sampleC4(),
        issuerDid: ledger.did,
        issuerRole: "registry",
        issuerKey: ledger.keys.verification,
        homeRegistry: registry.registryDid,
      },
    ];
    return await assemblePassport({
      subjectDid: identity.did,
      layers,
      now,
      issuerCards,
      homeRegistry: registry.registryDid,
      validForSeconds: 30 * DAY / 1000,
    });
  };

  const clientPassport = await passportFor(
    clientAgent,
    clientProfile,
    [{ capability: "payments.pay", limits: [{ kind: "amount", max: "500.00", currency: "EUR" }] }],
    clientStatus,
  );
  const workerPassport = await passportFor(
    workerAgent,
    workerProfile,
    [{ capability: "documents.translate", limits: [{ kind: "count", max: 5 }] }],
    workerStatus,
  );

  for (const [identity, passport] of [
    [clientAgent, clientPassport],
    [workerAgent, workerPassport],
  ] as [AgentIdentity, PassportEnvelope][]) {
    const document = await didDocumentForRegistration(passport, identity);
    const answer = await client.register({ passport, didDocument: document, kind: "agent", identity });
    if (answer.status !== 201) {
      throw new Error(`registration answered ${answer.status}: ${JSON.stringify(answer.body)}`);
    }
  }
  say("registered", "both passports, one home registry each, proven with a signed request");

  // The three parties register here too, in the roles their layers ask for. A card names a key; the
  // role is worth what the registry that holds the DID says it is, and it says it in a signed
  // attestation served with the card. Without this step the three layers are `self-claimed-role`
  // and no stranger can tell a guild from any other DID.
  const registryCard = await client.registryCard();
  // The status list is the registry's own credential, so a verifier that reads it needs the registry's
  // card to check it - the card of the registry it chose for revocation, held like any other.
  issuerCards[registryCard.did] = registryCard.c1_credential;
  const roleAttestations: Record<string, { attestation: string; registryCard: string }> = {};
  for (const [identity, role, name] of [
    [guild, "guild", "Cairo Translators Guild"],
    [guard, "guard", "ClearSight Guard"],
    [ledger, "registry", "The Ledger"],
  ] as [AgentIdentity, "guild" | "guard" | "registry", string][]) {
    const status = await reserve(identity);
    const passport = await assemblePassport({
      subjectDid: identity.did,
      now,
      homeRegistry: registry.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(identity, profileFor(name, identity, identity.did, "general"), now),
          issuerDid: identity.did,
          issuerRole: "agent",
          issuerKey: identity.keys.verification,
          credentialStatus: status,
          homeRegistry: registry.registryDid,
        },
      ],
    });
    const document = await didDocumentForRegistration(passport, identity, now, { kind: "issuer", issuerRole: role });
    const answer = await client.register({ passport, didDocument: document, kind: "issuer", issuerRole: role, identity });
    if (answer.status !== 201) {
      throw new Error(`the registry refused ${role}: ${answer.status} ${JSON.stringify(answer.body)}`);
    }
    const card = await client.card(identity.did);
    if (card.attestation !== undefined) {
      roleAttestations[identity.did] = { attestation: card.attestation, registryCard: registryCard.c1_credential };
    }
  }
  say("attested", "the guild, the guard and the registry, each registered in its role and attested by this registry");

  // -------------------------------------------------------------------------
  rule("4. The client's agent proposes a small piece of work");
  const terms: WorkTerms = {
    client_did: clientAgent.did,
    worker_did: workerAgent.did,
    task: {
      task_id: "task-2026-1221",
      title: "Translate a 4-page product sheet, Arabic into English",
      description: "Keep the brand names, the units and the disclaimers exactly as written.",
    },
    acceptance_criteria: [
      "Every page translated, with no paragraph left in Arabic",
      "Brand names, units and disclaimers unchanged",
      "Delivered as one Markdown file",
    ],
    price: { amount: "450.00", currency: "EUR", tax: { treatment: "inclusive", rate: "14", label: "VAT" } },
    deadline: new Date(agreedAt.getTime() + 3 * DAY).toISOString(),
    created_at: agreedAt.toISOString(),
  };
  const price = priceBreakdown(terms.price);
  let agreement: WorkAgreement = createWorkAgreement(terms);
  say("agreement", agreement.agreement_id);
  say("terms hash", agreement.terms_hash);
  say("price", `${price.total} ${terms.price.currency} including ${price.tax} ${terms.price.tax?.label ?? "tax"} (net ${price.net})`);

  // -------------------------------------------------------------------------
  rule("5. Before committing, Mishkat asks its own passport what it may spend");
  const preliminary = await verifyPassport(clientPassport, { allowUncheckedRevocation: true, now });
  const spend = evaluateCapability(preliminary.capabilities.entries, {
    capability: "payments.pay",
    amount: { value: price.total, currency: terms.price.currency },
  });
  say("asked", `payments.pay ${price.total} ${terms.price.currency}`);
  say("allowed", spend.allowed ? "yes" : "NO");
  say("because", spend.detail);

  // -------------------------------------------------------------------------
  rule("6. Both parties sign the same bytes, and a half-signed agreement is refused");
  agreement = await signWorkAgreement({ agreement, did: clientAgent.did, key: clientAgent.keys.assertion });
  const cards = cardsFromPassports(clientPassport, workerPassport);
  const halfSigned = await verifyWorkAgreement(agreement, { cards });
  say("after the client signs", halfSigned.valid ? "VALID (that would be a bug)" : "not valid yet");
  for (const check of halfSigned.checks.filter((entry) => entry.status === "fail")) {
    say("  refused because", check.detail);
  }
  agreement = await signWorkAgreement({ agreement, did: workerAgent.did, key: workerAgent.keys.assertion });
  const signed = await verifyWorkAgreement(agreement, { cards });
  say("after both sign", signed.valid ? "valid, both signatures check out" : "INVALID (that would be a bug)");
  say("signed by", signed.signedBy.map(short).join(" and "));

  // -------------------------------------------------------------------------
  rule("7. The work is done, and the client says so about the worker");
  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: clientAgent.did,
    clientKey: clientAgent.keys.verification,
    outcome: "completed",
    qualityScore: 0.95,
    now: deliveredAt,
  });
  const attestationVerdict = await verifyCompletionAttestation({
    attestation,
    ctx: { cards },
    now: deliveredAt,
  });
  say("attestation", attestationVerdict.valid ? "valid" : "INVALID");
  say("it is the client's word", `${short(attestationVerdict.issuer ?? "?")} about ${short(attestationVerdict.subject ?? "?")}`);
  say("trust", `${attestationVerdict.trust ?? "?"}: a client is not the registry, so this cannot become C4`);

  const workerWithEvidence = attachAttestation(workerPassport, attestation, {
    cards: cardsFromPassports(clientPassport),
  });
  const workerFinal = await verifyPassport(workerWithEvidence, { allowUncheckedRevocation: true, now });
  say("Tawq's passport now carries", `${workerFinal.work.valid} verified completion(s), best trust ${workerFinal.work.bestTrust}`);

  // -------------------------------------------------------------------------
  rule("8. The client pays, on a rail that is simulated and says so");
  const receipt: PaymentReceipt = await issuePaymentReceipt({
    agreement,
    did: clientAgent.did,
    key: clientAgent.keys.assertion,
    rail: "simulated",
    externalRef: "sim-2026-1221-0001",
    paidAt,
  });
  say("receipt", receipt.receipt_id);
  say("amount", `${receipt.statement.amount} ${receipt.statement.currency}`);
  say("rail", `${receipt.statement.rail} (no money moved: this is a label on a statement)`);

  // -------------------------------------------------------------------------
  // The third party. Hala knows neither owner, holds no account anywhere, and is named in no
  // file. She is given three files and the address of a registry she chose to trust.
  const statusLists = new HttpStatusListFetcher({
    allowOrigins: new Set([new URL(registry.url).origin]),
  });
  const attestedIssuers = new Set([guild.did, guard.did, ledger.did]);
  const verifyAsHala = async (passport: PassportEnvelope, at: Date): Promise<VerifyResult> =>
    await verifyPassport(passport, {
      statusLists,
      knownRegistries: [registry.registryDid],
      trustedCards: issuerCards,
      trustedCardSource: "own-list",
      roleAttestations,
      attestedIssuers,
      now: at,
    });

  const thirdParty = async (input: {
    key: string;
    title: string;
    blurb: string;
    clientPassport: PassportEnvelope;
    workerPassport: PassportEnvelope;
    receipt: PaymentReceipt;
  }): Promise<{
    view: RunView;
    client: VerifyResult;
    worker: VerifyResult;
    payment: Awaited<ReturnType<typeof verifyPaymentReceipt>>;
    completion: Awaited<ReturnType<typeof verifyCompletionAttestation>>;
  }> => {
    const at = new Date();
    const clientVerdict = await verifyAsHala(input.clientPassport, at);
    const workerVerdict = await verifyAsHala(input.workerPassport, at);
    const evidence = cardsFromPassports(input.clientPassport, input.workerPassport);
    const agreementVerdict = await verifyWorkAgreement(input.receipt.agreement, { cards: evidence });
    const carried = input.workerPassport.attestations ?? [];
    const completionVerdict = await verifyCompletionAttestation({
      attestation: carried[0] ?? "",
      ctx: { cards: evidence },
      now: at,
    });
    const paymentVerdict = await verifyPaymentReceipt({ receipt: input.receipt, ctx: { cards: evidence }, now: at });
    const total = paymentVerdict.price?.total ?? input.receipt.statement.amount;
    const spend = evaluateCapability(clientVerdict.capabilities.entries, {
      capability: "payments.pay",
      amount: { value: total, currency: input.receipt.statement.currency },
    });
    const work = evaluateCapability(workerVerdict.capabilities.entries, {
      capability: "documents.translate",
      count: 1,
    });

    const bothSigned =
      agreementVerdict.valid &&
      agreementVerdict.signedBy.includes(input.receipt.agreement.terms.client_did) &&
      agreementVerdict.signedBy.includes(input.receipt.agreement.terms.worker_did);
    const completionIsTheClients =
      completionVerdict.valid &&
      completionVerdict.issuer === input.receipt.agreement.terms.client_did &&
      completionVerdict.subject === input.receipt.agreement.terms.worker_did;
    const passportOk = (verdict: VerifyResult): boolean => verdict.status !== "invalid";

    const checks = [
      {
        label: "Mishkat's passport",
        ok: passportOk(clientVerdict),
        detail: `${clientVerdict.status} · ${clientVerdict.strength} · ${clientVerdict.layers.filter((layer) => layer.present).length} layers · revocation bit checked${clientVerdict.status === "invalid" ? `: ${clientVerdict.layers.find((l) => l.layer === "C1_core_identity")?.errors.join("; ") ?? clientVerdict.errors.join("; ")}` : ""}`,
      },
      {
        label: "Tawq's passport",
        ok: passportOk(workerVerdict),
        detail: `${workerVerdict.status} · ${workerVerdict.strength} · work record ${workerVerdict.work.valid}/${workerVerdict.work.present} verified${workerVerdict.status === "invalid" ? `: ${workerVerdict.errors.join("; ")}` : ""}`,
      },
      {
        label: "The agreement both signed",
        ok: bothSigned,
        detail: bothSigned
          ? `${short(agreementVerdict.agreementId ?? "?")} · terms ${short(agreementVerdict.termsHash ?? "?")} · signed by both parties`
          : `the agreement does not verify: ${agreementVerdict.errors[0] ?? "one signature is missing"}`,
      },
      {
        label: "The completion is the client's word",
        ok: completionIsTheClients,
        detail: completionIsTheClients
          ? `${short(completionVerdict.issuer ?? "?")} says ${short(completionVerdict.subject ?? "?")} completed it (${completionVerdict.outcome})`
          : `not the client's statement about the worker: ${completionVerdict.errors[0] ?? "signature or parties do not match"}`,
      },
      {
        label: "The payment covers the price",
        ok: paymentVerdict.valid && paymentVerdict.coversPrice === true,
        detail: `${paymentVerdict.amount ?? "?"} ${paymentVerdict.currency ?? ""} paid against ${paymentVerdict.price?.total ?? "?"} owed${paymentVerdict.coversPrice === false ? ": short of the total, tax included" : ""}`,
      },
      {
        label: "Mishkat may commit this amount",
        ok: spend.allowed,
        detail: spend.detail,
      },
      {
        label: "Tawq may do this work",
        ok: work.allowed,
        detail: work.detail,
      },
    ];
    const accepted = checks.every((check) => check.ok);
    return {
      view: { key: input.key, title: input.title, blurb: input.blurb, accepted, checks },
      client: clientVerdict,
      worker: workerVerdict,
      payment: paymentVerdict,
      completion: completionVerdict,
    };
  };

  // -------------------------------------------------------------------------
  rule("9. A stranger reads the three files and says what they are worth");
  say("the verifier", "Hala: no account, no relationship, named in no file");
  say("she was given", "both passports and the payment receipt");
  say("she holds", "her own list of issuers she accepts, and one registry she chose for revocation");
  const honest = await thirdParty({
    key: "honest",
    title: "The run as it happened",
    blurb: "Two owners, one agreement, the work attested and paid, and nothing hidden.",
    clientPassport,
    workerPassport: workerWithEvidence,
    receipt,
  });
  printChecks(honest.view.checks);
  say("VERDICT", honest.view.accepted ? "ACCEPTED" : "REFUSED");

  // One signature is a claim; two are a settlement. The page shows both, because the difference is
  // the protocol's, not the demo's: a receipt's own state is what its signer says, and the record
  // says paid only when the state is shared by both parties or by a configured rail.
  const claimRecord = summarizePayments([honest.payment]).agreements[0] ?? null;
  const coSigned = await signPaymentReceipt({ receipt, did: workerAgent.did, key: workerAgent.keys.assertion });
  const settledVerdict = await verifyPaymentReceipt({
    receipt: coSigned,
    ctx: { cards: cardsFromPassports(clientPassport, workerWithEvidence) },
    now: new Date(),
  });
  const settledRecord = summarizePayments([settledVerdict]).agreements[0] ?? null;
  say("one signature", `${claimRecord?.state ?? "?"}${claimRecord?.claim ? `: ${claimRecord.claim.state} by ${claimRecord.claim.by.join(", ")}, not settled` : ""}`);
  say("two signatures", `${settledRecord?.state ?? "?"}${settledRecord?.settledBy ? `, settled by the ${settledRecord.settledBy === "rail" ? "rail" : "two parties"}` : ""}`);
  say("strength", `Mishkat ${honest.client.strength}, Tawq ${honest.worker.strength} (${honest.client.strengthRule ?? "?"})`);

  // -------------------------------------------------------------------------
  rule("10. Break one: the passport's limit is 400, the agreement it signed is 450");
  const thinPassport = await passportFor(
    clientAgent,
    clientProfile,
    [{ capability: "payments.pay", limits: [{ kind: "amount", max: "400.00", currency: "EUR" }] }],
    clientStatus,
  );
  say("what changed", "the guild issued C2 again with a 400 limit: same DID, same keys, same registry bit");
  say("what did not", "the agreement, the attestation and the receipt are the ones from the honest run");
  say("be honest about it", "in a real run Tawq would refuse before signing; the passport is swapped");
  say("", "afterwards so you can see what a verifier says about the same deal");
  const thinRun = await thirdParty({
    key: "limit",
    title: "Break one: the limit is below the price",
    blurb: "Mishkat's passport says it may commit up to 400.00 EUR. The agreement it signed commits 450.00.",
    clientPassport: thinPassport,
    workerPassport: workerWithEvidence,
    receipt,
  });
  printChecks(thinRun.view.checks);
  say("VERDICT", thinRun.view.accepted ? "ACCEPTED (that would be a bug)" : "REFUSED");

  // -------------------------------------------------------------------------
  rule("11. Break two: the receipt pays 400 of a 450 price");
  const shortReceipt = await issuePaymentReceipt({
    agreement,
    did: clientAgent.did,
    key: clientAgent.keys.assertion,
    rail: "simulated",
    externalRef: "sim-2026-1221-0002",
    amount: "400.00",
    paidAt: new Date(paidAt.getTime() + 3_600_000),
  });
  say("what changed", "the client signed a receipt for 400.00 instead of 450.00");
  say("what did not", "the receipt is correctly signed, about the right agreement, in the right currency");
  const shortRun = await thirdParty({
    key: "short",
    title: "Break two: the payment is short of the price",
    blurb: "The receipt is genuine and signed by the client. It pays 400.00 of a 450.00 total, tax included.",
    clientPassport,
    workerPassport: workerWithEvidence,
    receipt: shortReceipt,
  });
  printChecks(shortRun.view.checks);
  say("VERDICT", shortRun.view.accepted ? "ACCEPTED (that would be a bug)" : "REFUSED");

  // -------------------------------------------------------------------------
  rule("12. The page, and what this demo cannot show");
  const artifacts = [
    { name: "client.passport.json", body: clientPassport },
    { name: "worker.passport.json", body: workerWithEvidence },
    { name: "payment.receipt.json", body: receipt },
    {
      name: "verdicts.json",
      body: {
        honest: { accepted: honest.view.accepted, checks: honest.view.checks },
        limit: { accepted: thinRun.view.accepted, checks: thinRun.view.checks },
        short: { accepted: shortRun.view.accepted, checks: shortRun.view.checks },
      },
    },
  ];
  for (const artifact of artifacts) {
    writeFileSync(join(OUT, artifact.name), `${JSON.stringify(artifact.body, null, 2)}\n`);
  }

  const cannotShow = [
    "That Layla and Omar are who they say. A passport is about an agent, and the creator DID in it is a claim, not a check of a person's identity.",
    "That the translation was any good. The completion attestation is the client's own word about the worker; nobody inspected the work.",
    "That money moved. The rail is simulated, and a receipt is a signed statement about a transfer rather than a transfer.",
    "That the guild, the guard and the registry deserve the place the verifier gave them. Hala accepts their cards because she was configured to; nothing here tests how they earned that place.",
    "That revocation works in general. The registry is ours, it holds two DIDs, and no revocation was published during the run.",
    "That the registry cannot lie about its own registrations. There is one registry here and no monitors, so an equivocating registry would go unseen.",
    "That 'strong' means the agent is honest or competent. It means C2, C3 and C4 are present and signed by parties the verifier listed; nothing more.",
    "Anything about privacy. Both passports, the agreement and the receipt are in the clear, and the two DIDs are linkable across every run.",
    "How this behaves at scale or across a partition. One machine, one process, loopback only.",
  ];
  for (const line of cannotShow) process.stdout.write(`  · ${line}\n`);

  const pagePath = join(OUT, "verification.html");
  const model: PageModel = {
    generatedAt: new Date().toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "medium" }),
    registryUrl: registry.url,
    cast: [
      { role: "Client", person: "Layla", agent: "Mishkat", did: clientAgent.did },
      { role: "Worker", person: "Omar", agent: "Tawq", did: workerAgent.did },
      { role: "Verifier", person: "Hala", agent: "reads the files, asks one registry", did: "" },
    ],
    price: {
      net: price.net,
      tax: price.tax,
      total: price.total,
      currency: terms.price.currency,
      rate: price.rate,
      label: terms.price.tax?.label ?? "tax",
    },
    agreement: {
      id: agreement.agreement_id,
      termsHash: agreement.terms_hash,
      task: terms.task.title,
      deadline: new Date(terms.deadline).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" }),
      client: clientAgent.did,
      worker: workerAgent.did,
    },
    completion: {
      issuer: attestationVerdict.issuer ?? "",
      subject: attestationVerdict.subject ?? "",
      outcome: attestationVerdict.outcome ?? "",
      quality: attestationVerdict.valid
        ? (decodeCompletionAttestation(attestation).seshat.quality_score ?? null)
        : null,
    },
    payment: {
      receiptId: receipt.receipt_id,
      amount: receipt.statement.amount,
      currency: receipt.statement.currency,
      rail: receipt.statement.rail,
      externalRef: receipt.statement.external_ref,
      coversPrice: honest.payment.coversPrice,
      priceTotal: honest.payment.price?.total ?? price.total,
      trust: honest.payment.trust,
      claim: claimRecord === null ? null : {
        state: claimRecord.state,
        by: claimRecord.claim?.by ?? [],
        claimState: claimRecord.claim?.state ?? null,
        net: claimRecord.claim?.net ?? null,
      },
      settled: settledRecord === null ? null : {
        state: settledRecord.state,
        settledBy: settledRecord.settledBy,
        net: settledRecord.net,
      },
    },
    runs: [honest.view, thinRun.view, shortRun.view],
    passports: [
      passportView("Mishkat", "Layla's agent", honest.client),
      passportView("Tawq", "Omar's agent", honest.worker),
    ],
    cannotShow,
    artifacts: artifacts.map((artifact) => ({
      name: artifact.name,
      json: JSON.stringify(artifact.body, null, 2),
    })),
  };
  writeFileSync(pagePath, renderPage(model));
  say("wrote", pagePath);
  say("open it", `file://${pagePath}`);

  // -------------------------------------------------------------------------
  rule("Result");
  const expectations: [string, boolean][] = [
    ["the honest run is accepted", honest.view.accepted],
    [
      "one signature is a claim and two are a settlement",
      claimRecord?.state === "claimed" &&
        claimRecord.claim?.state === "paid" &&
        claimRecord.claim.by.join(",") === "client" &&
        settledRecord?.state === "paid" &&
        settledRecord.settledBy === "both-parties",
    ],
    ["Mishkat's passport is strong, not merely valid", honest.client.strength === "strong"],
    ["Tawq's passport carries the completion as evidence", honest.worker.work.valid === 1],
    ["break one is refused", !thinRun.view.accepted],
    [
      "break one fails on the spending limit, not on something else",
      thinRun.view.checks.filter((check) => !check.ok).length === 1 &&
        thinRun.view.checks.find((check) => check.label === "Mishkat may commit this amount")?.ok === false,
    ],
    ["break two is refused", !shortRun.view.accepted],
    [
      "break two fails on the amount, not on the signature",
      shortRun.view.checks.filter((check) => !check.ok).length === 1 &&
        shortRun.view.checks.find((check) => check.label === "The payment covers the price")?.ok === false,
    ],
  ];
  for (const [label, ok] of expectations) process.stdout.write(`  ${ok ? "ok  " : "FAIL"}  ${label}\n`);
  const allGood = expectations.every(([, ok]) => ok);
  process.stdout.write(`\n${allGood ? `  all ${expectations.length} expectations held` : "  DEMO FAILED"}\n`);

  await registry.close();
  return allGood ? 0 : 1;
}

const invokedDirectly =
  process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1];

if (invokedDirectly) {
  runTwoOwnersDemo()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error: unknown) => {
      process.stderr.write(`demo failed: ${error instanceof Error ? error.stack ?? error.message : String(error)}\n`);
      process.exitCode = 1;
    });
}
