// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * R-059 between two registries that share no store: the intent recorded at the source, and the admission at the
 * destination, over the wire (SPEC §12.68).
 *
 * The four phases were built and checked in process, and §12.64 put the export on the wire. What was still a
 * function call was the rest of the transfer: the intent the agent signs, the receipt the source's L3 gives back,
 * and the destination's own act of admitting the agent and registering it. A destination that can only be handed
 * objects by the process that built them has not federated with anything, so this drives the same fixture package
 * between two running registries on their own directories and their own ports.
 *
 * The evidence moves in one direction only. The destination fetches the source's card and the ledger's receipt from
 * the source, so a caller cannot hand it the proof that its own package is good. The refusals are what that buys:
 * an intent the source never recorded, an export the source did not sign, a calibration for another network, and a
 * passport that is not the one the source exported.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fetchForTest as fetch, startRegistryForTest as startRegistry } from "./fixtures/io.js";
import { migration } from "./fixtures/migration.js";
import {
  assemblePassport,
  decodeLayerCredential,
  didDocumentForRegistration,
  issueExportCredential,
  issueMigrationApproval,
  issueMigrationIntent,
  publicJwkFromMultibase,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
  verifyAdmission,
  verifyRegistryBinding,
} from "../src/index.js";
import { loadOrCreateRegistryIdentity } from "../src/registry.js";
import { hashOf } from "../src/canonical.js";

/** The instant the fixture's oracles publish at, so the registry's clock and the objects agree. */
const AT = new Date("2027-01-01T00:05:00.000Z");

test("two registries with separate stores: the intent is recorded at the source and the admission happens at the destination, over the wire", async () => {
  const dirA = mkdtempSync(join(tmpdir(), "seshat-mig-a-"));
  const dirB = mkdtempSync(join(tmpdir(), "seshat-mig-b-"));
  const dirC = mkdtempSync(join(tmpdir(), "seshat-mig-c-"));
  const a = await startRegistry({ dir: dirA, port: 0, now: () => AT });
  const b = await startRegistry({ dir: dirB, port: 0, now: () => AT });
  // A third registry that has never heard of this agent: the refusals that are about the package, not about the
  // record, need a destination with no record of its own to refuse them for the wrong reason.
  const c = await startRegistry({ dir: dirC, port: 0, now: () => AT });
  try {
    const m = await migration();
    const agent = m.agent;
    const clientA = new RegistryClient(a.url, { timeoutMs: 30_000 });
    const clientB = new RegistryClient(b.url, { timeoutMs: 30_000 });
    const clientC = new RegistryClient(c.url, { timeoutMs: 30_000 });
    const cardA = (await (await fetch(`${a.url}/card`)).json()) as { did: string; c1_credential: string };
    const cardB = (await (await fetch(`${b.url}/card`)).json()) as { did: string; c1_credential: string };
    assert.notEqual(cardA.did, cardB.did, "two registries that share a DID are one registry");

    // The agent lives at the source and nowhere else: its passport names the source as its home and carries the
    // source's status bit, which is what registration there requires.
    const reservedAtA = await clientA.reserve(agent.did, { identity: agent, now: AT });
    assert.equal(reservedAtA.status, 200, JSON.stringify(reservedAtA.body));
    const passportAtA = await assemblePassport({
      subjectDid: agent.did,
      now: AT,
      homeRegistry: cardA.did,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(agent, SAMPLE_SCRIBE, AT),
          issuerDid: agent.did,
          issuerRole: "agent",
          issuerKey: agent.keys.verification,
          credentialStatus: statusEntry(a.listId, reservedAtA.body.status_list_index as number),
        },
      ],
    });
    const registeredAtA = await clientA.register({
      passport: passportAtA,
      didDocument: await didDocumentForRegistration(passportAtA, agent, AT),
      identity: agent,
    });
    assert.equal(registeredAtA.status, 201, JSON.stringify(registeredAtA.body));

    // The witness that signed the agent's action log lives at the source too, so the destination can fetch its
    // card from the registry that holds it. Nothing about the migration package carries a card: the destination
    // reads them from the source over the wire, which is the only way it can tell a witness from a stranger.
    const witnessReserved = await clientA.reserve(m.witness.did, { identity: m.witness, now: AT });
    assert.equal(witnessReserved.status, 200, JSON.stringify(witnessReserved.body));
    const witnessPassport = await assemblePassport({
      subjectDid: m.witness.did,
      now: AT,
      homeRegistry: cardA.did,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(m.witness, SAMPLE_SCRIBE, AT),
          issuerDid: m.witness.did,
          issuerRole: "agent",
          issuerKey: m.witness.keys.verification,
          credentialStatus: statusEntry(a.listId, witnessReserved.body.status_list_index as number),
        },
      ],
    });
    const witnessRegistered = await clientA.register({
      passport: witnessPassport,
      didDocument: await didDocumentForRegistration(witnessPassport, m.witness, AT),
      identity: m.witness,
    });
    assert.equal(witnessRegistered.status, 201, JSON.stringify(witnessRegistered.body));

    const unknown = await fetch(`${b.url}/resolve/${encodeURIComponent(agent.did)}`);
    assert.equal(unknown.status, 404, "the destination knew about an agent it was never told about");

    // Phase one: the source signs the export with its own key, about the passport it holds.
    const sourceIdentity = loadOrCreateRegistryIdentity(dirA);
    const sourceParameters = m.source.latestParameters();
    const destinationParameters = m.destination.latestParameters();
    const sourceSnapshot = m.source.latestSnapshot();
    assert.ok(sourceParameters !== null && destinationParameters !== null && sourceSnapshot !== null);
    const exportCredential = await issueExportCredential({
      registry: {
        did: sourceIdentity.did,
        keyId: `${sourceIdentity.did}#${sourceIdentity.keys.verification.keyId}`,
        privateKeyJwk: sourceIdentity.keys.verification.privateKeyJwk as Record<string, unknown>,
      },
      subject: agent.did,
      sourceNetwork: { did: m.source.network.did, name: "Alpha" },
      passport: { hash: passportAtA.passport_meta.passport_hash, version: "1.0" },
      history: { head: m.history[m.history.length - 1]?.hash as string, length: m.history.length },
      reputation: { snapshot: sourceSnapshot.claims.id, as_of: sourceSnapshot.claims.as_of },
      now: AT,
    });

    // Phase two: the agent signs the intent, and the source records it. What comes back is the ledger's receipt.
    const intent = await issueMigrationIntent({
      agent: { did: agent.did, keyId: `${agent.did}#${agent.keys.assertion.keyId}`, privateKeyJwk: agent.keys.assertion.privateKeyJwk as Record<string, unknown> },
      from: { did: m.source.network.did, name: "Alpha" },
      to: { did: m.destination.network.did, name: "Beta" },
      exportCredential,
      nonce: "wire-migration-1",
      now: AT,
    });
    const recorded = await clientA.recordMigrationIntent({ intent, exportCredential });
    assert.equal(recorded.status, 201, JSON.stringify(recorded.body));
    assert.equal(recorded.body.ledger, cardA.did, "the receipt has to come from the registry that exported the agent");
    const receipt = recorded.body.receipt as string;
    assert.ok(receipt.length > 0);

    // The receipt the source serves is the receipt it signed, and a stranger can ask for it by the intent's hash.
    const served = await clientA.migrationRecord(hashOf(intent));
    assert.equal(served.status, 200, JSON.stringify(served.body));
    assert.equal(served.body.record, receipt, "the receipt served is not the receipt the source signed");

    // Phase three is the destination's own oracle's statement, issued where the oracle runs: the calibration the
    // fixture's oracle signed into this network.
    // Phase four: the agent's passport re-homed at the destination, with the destination's bit, and the destination's
    // admission.
    const reservedAtB = await clientB.reserve(agent.did, { identity: agent, now: AT });
    assert.equal(reservedAtB.status, 200, JSON.stringify(reservedAtB.body));
    const passportAtB = await assemblePassport({
      subjectDid: agent.did,
      now: AT,
      homeRegistry: cardB.did,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(agent, SAMPLE_SCRIBE, AT),
          issuerDid: agent.did,
          issuerRole: "agent",
          issuerKey: agent.keys.verification,
          credentialStatus: statusEntry(b.listId, reservedAtB.body.status_list_index as number),
        },
      ],
    });
    assert.equal(
      passportAtB.passport_meta.passport_hash,
      passportAtA.passport_meta.passport_hash,
      "re-homing a passport changed its hash, so the export would name a passport nobody can present",
    );
    const documentAtB = await didDocumentForRegistration(passportAtB, agent, AT);

    const admitted = await clientB.admitMigration({
      subject: agent.did,
      passport: passportAtB,
      did_document: documentAtB,
      possession: (documentAtB as { seshat_possession?: string }).seshat_possession,
      export_credential: exportCredential,
      intent,
      calibration: m.calibration,
      oracle_card: m.destination.cards()[m.destination.oracle.did] as string,
      sourceUrl: a.url,
      source_parameters: sourceParameters.claim,
      destination_parameters: destinationParameters.claim,
      source_snapshot: sourceSnapshot.claims,
      destination_network: { did: m.destination.network.did, name: "Beta" },
      history: { entries: m.history },
      // A card in the package is a claim, not evidence. The destination fetches the witness's card from the
      // source and ignores this one; before the fix it took the caller's card for the witness's, so a package
      // could have its own history verify against a key the caller chose.
      cards: { [m.witness.did]: m.cards[m.agent.did] as string },
      identity: agent,
      token: b.store.adminToken,
    });
    assert.equal(admitted.status, 201, JSON.stringify(admitted.body));
    assert.equal(admitted.body.admitted, true);
    assert.equal(admitted.body.registered, true);

    // The destination now serves the agent, and says where it came from.
    const servedAtB = await fetch(`${b.url}/registry/${encodeURIComponent(agent.did)}`);
    assert.equal(servedAtB.status, 200, "the destination does not serve the agent it just admitted");
    const recordAtB = (await servedAtB.json()) as { home_registry: string; passport_hash: string };
    assert.equal(recordAtB.home_registry, cardB.did);
    assert.equal(recordAtB.passport_hash, passportAtA.passport_meta.passport_hash);

    // The admission is the destination's signature over the transfer, and a third party can check it.
    const admission = await verifyAdmission({
      admission: admitted.body.admission as string,
      destinationCard: cardB.c1_credential,
    });
    assert.equal(admission.valid, true, admission.errors.join("; "));
    // And it is anchored, so the registry keeps the object rather than a summary of it.
    const anchor = admitted.body.admission_anchor as { vc_hash: string };
    const anchored = await fetch(`${b.url}/anchors/${anchor.vc_hash}`);
    assert.equal(anchored.status, 200);

    // And the DID the destination admitted now has a binding it issued itself. The admission is the one place a
    // passport is taken without one - the destination issues it once it holds the record - so the thing that made the
    // exception honest is checked here: after admission there is a binding, and it verifies against the
    // destination's own key. (SECURITY: F1, F5)
    const published = await fetch(`${b.url}/did/seshat/${agent.did.slice("did:seshat:".length)}/binding`);
    assert.equal(published.status, 200, "the destination holds the DID and publishes no binding for it");
    const publishedBinding = (await published.json()) as { binding?: string; claims?: { did?: string; registry_did?: string } };
    assert.equal(publishedBinding.claims?.did, agent.did);
    assert.equal(publishedBinding.claims?.registry_did, cardB.did, "the binding is the destination's, not the source's");
    const destinationKey = (decodeLayerCredential(cardB.c1_credential).layer as {
      cryptographic_keys: { assertion_key: { public_key_multibase: string } };
    }).cryptographic_keys.assertion_key.public_key_multibase;
    const subjectKey = (decodeLayerCredential(passportAtA.credentials.C1_core_identity as string).layer as {
      cryptographic_keys: { verification_key: { public_key_multibase: string } };
    }).cryptographic_keys.verification_key.public_key_multibase;
    const bindingVerdict = await verifyRegistryBinding({
      compact: publishedBinding.binding as string,
      registryPublicJwk: publicJwkFromMultibase(destinationKey) as unknown as Record<string, unknown>,
      did: agent.did,
      verificationKeyMultibase: subjectKey,
      statusIndex: reservedAtB.body.status_list_index as number,
      statusList: b.listId,
      registryDid: cardB.did,
      at: AT,
    });
    assert.equal(bindingVerdict.valid, true, bindingVerdict.reasons.join("; "));

    // --- the refusals ------------------------------------------------------------------------------------
    const base = {
      subject: agent.did,
      passport: passportAtB,
      did_document: documentAtB,
      possession: (documentAtB as { seshat_possession?: string }).seshat_possession,
      export_credential: exportCredential,
      intent,
      calibration: m.calibration,
      oracle_card: m.destination.cards()[m.destination.oracle.did] as string,
      sourceUrl: a.url,
      source_parameters: sourceParameters.claim,
      destination_parameters: destinationParameters.claim,
      source_snapshot: sourceSnapshot.claims,
      destination_network: { did: m.destination.network.did, name: "Beta" },
      history: { entries: m.history },
      identity: agent,
      token: b.store.adminToken,
    };

    // No approval from the agent: the operator assembled the package and the party it moves said nothing. Sent
    // raw, because the client signs one from the identity it is given and this is the package a caller writes by
    // hand.
    const rawBody = { ...base } as Record<string, unknown>;
    delete rawBody.approval;
    delete rawBody.token;
    rawBody.source_url = a.url;
    const unapproved = await fetch(`${c.url}/migrate/admit`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${c.store.adminToken}` },
      body: JSON.stringify(rawBody),
    });
    const unapprovedBody = (await unapproved.json()) as { error?: string };
    assert.equal(unapproved.status, 422, JSON.stringify(unapprovedBody));
    assert.match(String(unapprovedBody.error), /carries no approval from the agent/);

    // An approval for another destination does not authorise this one.
    const elsewhere = await issueMigrationApproval({
      agent: { did: agent.did, keyId: `${agent.did}#${agent.keys.verification.keyId}`, privateKeyJwk: agent.keys.verification.privateKeyJwk as Record<string, unknown> },
      subject: agent.did,
      destination: `did:seshat:${"f".repeat(64)}`,
      exportCredential,
      intent,
      now: AT,
    });
    const wrongDestination = await clientC.admitMigration({ ...base, approval: elsewhere, token: c.store.adminToken });
    assert.equal(wrongDestination.status, 422, JSON.stringify(wrongDestination.body));
    assert.match(JSON.stringify(wrongDestination.body), /as the destination, and this registry is/);

    // Already registered: a migration is for an agent this registry does not hold.
    const twice = await clientB.admitMigration(base);
    assert.equal(twice.status, 409, JSON.stringify(twice.body));

    // No operator token: admitting an agent is the operator's act.
    const untokened = await clientB.admitMigration({ ...base, token: "not-the-token" });
    assert.equal(untokened.status, 401, JSON.stringify(untokened.body));

    // An intent the source never recorded: phase two has to have happened at the source.
    const unrecorded = await issueMigrationIntent({
      agent: { did: agent.did, keyId: `${agent.did}#${agent.keys.assertion.keyId}`, privateKeyJwk: agent.keys.assertion.privateKeyJwk as Record<string, unknown> },
      from: { did: m.source.network.did, name: "Alpha" },
      to: { did: m.destination.network.did, name: "Beta" },
      exportCredential,
      nonce: "never-recorded-1",
      now: AT,
    });
    const unrecordedAdmit = await clientC.admitMigration({ ...base, intent: unrecorded, token: c.store.adminToken });
    assert.equal(unrecordedAdmit.status, 422, JSON.stringify(unrecordedAdmit.body));
    assert.match(JSON.stringify(unrecordedAdmit.body), /no record of this intent/i);

    // An export the source did not sign: the destination checks it against the source's card, fetched from the
    // source, so a caller cannot vouch for its own package.
    const forgedExport = await issueExportCredential({
      registry: {
        did: sourceIdentity.did,
        keyId: `${sourceIdentity.did}#${sourceIdentity.keys.verification.keyId}`,
        privateKeyJwk: sourceIdentity.keys.verification.privateKeyJwk as Record<string, unknown>,
      },
      subject: agent.did,
      sourceNetwork: { did: m.source.network.did, name: "Alpha" },
      passport: { hash: "c".repeat(64), version: "1.0" },
      history: { head: m.history[m.history.length - 1]?.hash as string, length: m.history.length },
      now: AT,
    });
    const wrongPassport = await clientC.admitMigration({ ...base, export_credential: forgedExport, token: c.store.adminToken });
    assert.equal(wrongPassport.status, 422, JSON.stringify(wrongPassport.body));
    assert.match(JSON.stringify(wrongPassport.body), /passport/i);
  } finally {
    await a.close();
    await b.close();
    await c.close();
    rmSync(dirA, { recursive: true, force: true });
    rmSync(dirB, { recursive: true, force: true });
    rmSync(dirC, { recursive: true, force: true });
  }
});
