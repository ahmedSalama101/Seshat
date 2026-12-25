// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The eleventh pass: the possession proof is public, so it has to name the registry it was signed
 * for.
 *
 * The tenth pass made a claim count only when the DID's own key authorised it, checked against the
 * card the verifier holds from the DID's home. The proof that carries that authorisation is served
 * at `GET /registry/<did>`, because a verifier that cannot read it cannot run the check. What the
 * check did not do was read the `home_registry` the statement names, so a registry on a verifier's
 * trust list could read the proof out of the DID's home record, write a record of its own carrying
 * that proof and that credentials hash, serve a log entry, and have the disagreement treated as
 * evidence: one GET and one write, and any DID in the ecosystem is refused by every verifier that
 * trusts the registry. That is the veto the tenth pass closed, reopened through the fix.
 *
 * These tests are the copy, not the forged card: the hostile registry has no key of the victim's
 * and does not need one. It reuses the DID's own signature for a claim the DID never made.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { closeSync, mkdtempSync, openSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  backupRegistryDirectory,
  didDocumentForRegistration,
  registrationPossession,
  renewPassport,
  rotateKey,
  generateAgentIdentity,
  monitorRegistries,
  RegistryClient,
  registryEndpoint,
  sampleC1,
  SAMPLE_SCRIBE,
  statusEntry,
  verifyFederatedPassport,
  type AgentIdentity,
  type EquivocationProof,
  type PassportEnvelope,
  type C1CoreIdentity,
  type IssuerRole,
  type RegistryEndpoint,
  type RegistryKind,
  type RegistryRecord,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

interface Fed {
  start(trust?: RegistryEndpoint[]): Promise<RunningRegistry>;
  close(): Promise<void>;
}

function federation(): Fed {
  const dirs: string[] = [];
  const registries: RunningRegistry[] = [];
  return {
    async start(trust: RegistryEndpoint[] = []): Promise<RunningRegistry> {
      const dir = mkdtempSync(join(tmpdir(), "seshat-review-11-"));
      dirs.push(dir);
      const registry = await startRegistryServer({
        dir,
        port: 0,
        now: () => NOW,
        ...(trust.length > 0 ? { trust } : {}),
      });
      registries.push(registry);
      return registry;
    },
    async close(): Promise<void> {
      for (const registry of registries) await registry.close();
      for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
    },
  };
}

function endpointOf(registry: RunningRegistry): RegistryEndpoint {
  return registryEndpoint(registry.registryDid, registry.url);
}

/** Register a DID at this registry, homed here, and return its passport. */
async function registerHere(home: RunningRegistry, identity?: AgentIdentity): Promise<PassportEnvelope> {
  const who = identity ?? generateAgentIdentity();
  const client = new RegistryClient(home.url);
  const reserved = await client.reserve(who.did, { identity: who, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const index = reserved.body.status_list_index as number;
  const passport = await assemblePassport({
    subjectDid: who.did,
    now: NOW,
    homeRegistry: home.registryDid,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(who, SAMPLE_SCRIBE, NOW),
        issuerDid: who.did,
        issuerRole: "agent",
        issuerKey: who.keys.verification,
        credentialStatus: statusEntry(home.listId, index),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, who, NOW);
  const registered = await client.register({ passport, didDocument: document, identity: who });
  assert.equal(registered.status, 201, JSON.stringify(registered.body));
  return passport;
}

/**
 * Write a record into this registry's own store, the way a hostile operator would: no `/register`,
 * no proof of its own, just the entry and the head it signs over it. The facts it publishes are
 * copied from the DID's genuine record, proof included.
 */
function plantRecord(
  registry: RunningRegistry,
  did: string,
  genuine: RegistryRecord,
  overrides: { kind?: RegistryKind; issuerRole?: IssuerRole | null; passportHash?: string; credentialsHash?: string } = {},
): void {
  registry.store.register({
    did,
    kind: overrides.kind ?? "agent",
    issuerRole: overrides.issuerRole ?? null,
    passportHash: overrides.passportHash ?? genuine.passport_hash,
    credentialsHash: overrides.credentialsHash ?? genuine.credentials_hash,
    c1Credential: genuine.c1_credential,
    didDocument: genuine.did_document,
    possession: genuine.possession,
    now: NOW,
  });
}

test("a registry that copies the DID's public possession proof refuses nothing", async () => {
  // The copy attack, exactly: the hostile registry holds no key of the victim's. It reads the proof
  // the home publishes, plants a record of its own with the same credentials hash and that proof,
  // and its log then disagrees with the home's. Before the home comparison, both claims verified
  // against the DID's card, so the disagreement refused the DID.
  const fed = federation();
  try {
    const home = await fed.start();
    const hostile = await fed.start();
    const victim = generateAgentIdentity();
    const passport = await registerHere(home, victim);

    // The hostile registry copies the genuine record's proof rather than minting anything.
    const genuine = home.store.get(victim.did) as RegistryRecord;
    assert.notEqual(genuine, null);
    const copied = genuine.possession;
    assert.equal(typeof copied, "string", "the home record serves the proof a verifier needs");
    const served = (await (await fetch(`${home.url}/registry/${encodeURIComponent(victim.did)}`)).json()) as {
      possession?: string;
      did_document_hash?: string;
    };
    assert.equal(served.possession, copied, "the proof is public material on the record, by design");

    plantRecord(hostile, victim.did, genuine);

    const monitor = await monitorRegistries({
      registries: [endpointOf(home), endpointOf(hostile)], now: NOW,
      didCards: { [victim.did]: passport.credentials.C1_core_identity! },
    });
    assert.deepEqual(monitor.errors, []);
    assert.deepEqual(monitor.findings, [], "copied authorization cannot produce a monitor proof");
    assert.deepEqual(monitor.observations.map((entry) => entry.did), [victim.did]);
    const verdict = await verifyFederatedPassport(passport, {
      anchors: [endpointOf(home), endpointOf(hostile)], equivocationProofs: monitor.findings, now: NOW,
    });
    assert.equal(verdict.valid, true, verdict.errors.join("; "));
    assert.equal(verdict.checks.find((entry) => entry.id === "equivocation")?.status, "skipped");
    // And the verifier can make that comparison because the record publishes the document hash the
    // statement commits to; without it a claim cannot be tied to the document the record holds.
    assert.equal(typeof served.did_document_hash, "string", "the record publishes the document hash the proof commits to");
  } finally {
    await fed.close();
  }
});

test("a claim that republishes the proof under another kind or role is not authorised", async () => {
  // The statement commits to the kind and the role as well as the document, so a registry that
  // copies it cannot turn an agent's registration into an issuer's, and a verifier comparing the
  // published record to the statement catches it before the home does.
  const fed = federation();
  try {
    const home = await fed.start();
    const hostile = await fed.start();
    const victim = generateAgentIdentity();
    const passport = await registerHere(home, victim);
    const genuine = home.store.get(victim.did) as RegistryRecord;
    plantRecord(hostile, victim.did, genuine, { kind: "issuer", issuerRole: "guild" });

    const monitor = await monitorRegistries({
      registries: [endpointOf(home), endpointOf(hostile)], now: NOW,
      didCards: { [victim.did]: passport.credentials.C1_core_identity! },
    });
    assert.deepEqual(monitor.findings, [], "the changed registration is only an observation");
    assert.deepEqual(monitor.observations.map((entry) => entry.did), [victim.did]);
    const verdict = await verifyFederatedPassport(passport, {
      anchors: [endpointOf(home), endpointOf(hostile)], equivocationProofs: monitor.findings, now: NOW,
    });
    assert.equal(verdict.valid, true, verdict.errors.join("; "));
    assert.equal(verdict.checks.find((entry) => entry.id === "equivocation")?.status, "skipped");
  } finally {
    await fed.close();
  }
});

test("a DID registered twice by its own key is still refused", async () => {
  // The other direction of the same rule: two homes, each registration authorised by the DID for the
  // registry that made it, is still evidence, and the passport is still refused.
  const fed = federation();
  try {
    const first = await fed.start();
    const second = await fed.start();
    const victim = generateAgentIdentity();
    const passport = await registerHere(first, victim);
    await registerHere(second, victim);

    const monitor = await monitorRegistries({
      registries: [endpointOf(first), endpointOf(second)], now: NOW,
      didCards: { [victim.did]: passport.credentials.C1_core_identity! },
    });
    assert.equal(monitor.findings.length, 1);
    const proof = monitor.findings[0] as EquivocationProof;
    const verdict = await verifyFederatedPassport(passport, {
      anchors: [endpointOf(first), endpointOf(second)],
      equivocationProofs: [proof],
      now: NOW,
    });
    assert.equal(verdict.valid, false, "a DID registered at two homes by its own key is refused");
    assert.equal(verdict.checks.find((entry) => entry.id === "equivocation")?.status, "fail");
  } finally {
    await fed.close();
  }
});

test("a card cannot move a retirement later and reopen the window the record closed", async () => {
  // Eleventh pass, finding 3: `archiveNotAnExtension` refused a card that un-retires a key, but not
  // one that moves the instant. The record retires verification-1 at 11:00; a card claiming 13:00
  // was accepted, and a passport signed at 12:00 by the retired key then reported signature pass.
  const dir = mkdtempSync(join(tmpdir(), "seshat-reopen-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    const victim = generateAgentIdentity();
    const reserved = await new RegistryClient(registry.url).reserve(victim.did, { identity: victim, now: NOW });
    const index = reserved.body.status_list_index as number;
    const first = await assemblePassport({
      subjectDid: victim.did,
      now: NOW,
      homeRegistry: registry.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(victim, SAMPLE_SCRIBE, NOW),
          issuerDid: victim.did,
          issuerRole: "agent",
          issuerKey: victim.keys.verification,
          credentialStatus: statusEntry(registry.listId, index),
        },
      ],
    });
    const firstDocument = await didDocumentForRegistration(first, victim, NOW);
    assert.equal(
      (await new RegistryClient(registry.url).register({ passport: first, didDocument: firstDocument, identity: victim }))
        .status,
      201,
    );

    // The holder rotates at NOW and reports it, so the record now retires verification-1 at NOW.
    const rotation = rotateKey({
      c1: sampleC1(victim, SAMPLE_SCRIBE, NOW),
      role: "verification",
      assertionKey: victim.keys.assertion,
      now: NOW,
    });
    // A successor that is active from the rotation instant and a predecessor that retires a second
    // later: the overlap is what lets the key being replaced sign the report while the card it
    // reports already carries an active successor. A document signed by a key before it is active is
    // not a valid document, so the fixture cannot put the successor's activation in the future.
    const retirement = new Date(NOW.getTime() + 1000).toISOString();
    const rotatedC1: C1CoreIdentity = {
      ...rotation.c1,
      key_archive: rotation.c1.key_archive.map((entry) =>
        entry.key_id === "verification-1" ? { ...entry, active_until: retirement } : entry,
      ),
    };
    const rotatedIdentity = { ...victim, keys: { ...victim.keys, verification: rotation.newKey } };
    const justBefore = NOW;
    const rotatedPassport = await renewPassport({
      previous: first,
      c1: rotatedC1,
      identity: rotatedIdentity,
      now: NOW,
      credentialStatus: statusEntry(registry.listId, index),
      homeRegistry: registry.registryDid,
    });
    const rotatedDocument = await didDocumentForRegistration(rotatedPassport, rotatedIdentity, NOW);
    const { seshat_possession: _carried, ...plainRotated } = rotatedDocument as typeof rotatedDocument & {
      seshat_possession?: string;
    };
    const reported = await new RegistryClient(registry.url).register({
      passport: rotatedPassport,
      didDocument: rotatedDocument,
      possession: await registrationPossession({
        passport: rotatedPassport,
        identity: victim,
        didDocument: plainRotated,
        homeRegistry: registry.registryDid,
        now: justBefore,
      }),
    });
    assert.equal(reported.status, 201, JSON.stringify(reported.body));

    // Now the same card, with the retirement pushed minutes later. The record closed the window at
    // NOW + 1s; this card reopens it, and a passport signed after the record's retirement by the
    // retired key would report signature pass.
    const later = new Date(NOW.getTime() + 3 * 60 * 1000).toISOString();
    const reopened: C1CoreIdentity = {
      ...rotatedC1,
      key_archive: rotatedC1.key_archive.map((entry) =>
        entry.key_id === "verification-1" ? { ...entry, active_until: later } : entry,
      ),
    };
    const reopenedPassport = await renewPassport({
      previous: first,
      c1: reopened,
      identity: rotatedIdentity,
      now: NOW,
      credentialStatus: statusEntry(registry.listId, index),
      homeRegistry: registry.registryDid,
    });
    const reopenedDocument = await didDocumentForRegistration(reopenedPassport, rotatedIdentity, NOW);
    const { seshat_possession: _reopenedCarried, ...plainReopened } = reopenedDocument as typeof reopenedDocument & {
      seshat_possession?: string;
    };
    const result = await new RegistryClient(registry.url).register({
      passport: reopenedPassport,
      didDocument: reopenedDocument,
      possession: await registrationPossession({
        passport: reopenedPassport,
        identity: victim,
        didDocument: plainReopened,
        homeRegistry: registry.registryDid,
        now: justBefore,
      }),
    });
    assert.equal(result.status, 409, JSON.stringify(result.body));
    assert.match(
      String((result.body as { error?: string }).error),
      /moves verification-1's retirement from .* to .*: a card cannot reopen a window the record has closed/,
    );

    // And the record still retires verification-1 where the rotation put it.
    const card = (await (await fetch(`${registry.url}/card/${encodeURIComponent(victim.did)}`)).json()) as {
      c1_credential: string;
    };
    assert.equal(card.c1_credential, rotatedPassport.credentials.C1_core_identity);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a registration refuses a proof signed for another registry, and takes the one signed for it", async () => {
  // The verifier refuses a claim signed for another home, so the registry refuses the registration
  // that would put such a claim in its log. Same passport, same document, same key: the only thing
  // that changes is the home the statement names.
  const fed = federation();
  try {
    const home = await fed.start();
    const elsewhere = await fed.start();
    const victim = generateAgentIdentity();
    const reserved = await new RegistryClient(home.url).reserve(victim.did, { identity: victim, now: NOW });
    const index = reserved.body.status_list_index as number;
    const passport = await assemblePassport({
      subjectDid: victim.did,
      now: NOW,
      homeRegistry: home.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(victim, SAMPLE_SCRIBE, NOW),
          issuerDid: victim.did,
          issuerRole: "agent",
          issuerKey: victim.keys.verification,
          credentialStatus: statusEntry(home.listId, index),
        },
      ],
    });
    const document = await didDocumentForRegistration(passport, victim, NOW);
    const { seshat_possession: _carried, ...plainDocument } = document as typeof document & {
      seshat_possession?: string;
    };

    const signedFor = (homeRegistry: string) =>
      registrationPossession({
        passport,
        identity: victim,
        didDocument: plainDocument,
        homeRegistry,
        now: NOW,
      });

    const foreign = await new RegistryClient(home.url).register({
      passport,
      didDocument: document,
      possession: await signedFor(elsewhere.registryDid),
    });
    assert.equal(foreign.status, 409, JSON.stringify(foreign.body));
    assert.match(
      String((foreign.body as { error?: string }).error),
      /signed for .*not for this registry .*: a registration here is authorised by a statement naming this registry as its home/,
    );
    assert.equal(home.store.get(victim.did), null, "nothing was written for the refused registration");

    const accepted = await new RegistryClient(home.url).register({
      passport,
      didDocument: document,
      possession: await signedFor(home.registryDid),
      identity: victim,
    });
    assert.equal(accepted.status, 201, JSON.stringify(accepted.body));
  } finally {
    await fed.close();
  }
});

test("a backup taken while a writer holds the lock refuses instead of copying a moment that never existed", async () => {
  // The question the eleventh pass asked about backups: what happens when one is taken while a
  // writer holds the lock. Before this, nothing: `backupRegistryDirectory` took no lock, copied each
  // file at its own instant and returned. For the JSON store that is one file replaced by rename, so
  // a copy is a whole version; for the SQLite store it is three files (the database, its WAL and its
  // shared memory), and three instants can describe a database that never existed.
  const dir = mkdtempSync(join(tmpdir(), "seshat-backup-lock-"));
  try {
    writeFileSync(join(dir, "registry.keys.json"), "{}");
    writeFileSync(join(dir, "registry.json"), "{}");
    const lock = openSync(join(dir, "registry.lock"), "wx");
    try {
      const started = Date.now();
      await assert.rejects(
        async () => backupRegistryDirectory(dir),
        /registry\.lock has been held for 5s: another process is writing to this registry directory/,
        "a backup does not copy a directory a writer is in the middle of changing",
      );
      assert.ok(Date.now() - started >= 4500, "it waited for the writer before refusing");
    } finally {
      closeSync(lock);
      rmSync(join(dir, "registry.lock"), { force: true });
    }

    // And once the writer is gone the same call takes a whole snapshot, under the lock it now holds.
    const backup = backupRegistryDirectory(dir);
    assert.deepEqual(
      backup.files.map((file) => file.name),
      ["registry.json", "registry.keys.json"],
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
