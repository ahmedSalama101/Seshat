// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Equivocation, made provable.
 *
 * Federation's honest residual was that a DID's holder can sign two passports naming two homes
 * and register each at its home: both registries then hold a true record, and nothing in the
 * protocol could show it. These tests are about turning that "nothing" into two signatures and
 * two Merkle paths.
 *
 * What is proved here:
 *
 *   1. each registry's log hashes to the tree head it signs, and one entry can be proved to be
 *      in it without downloading the log;
 *   2. a monitor that reads two registries produces a proof when both claim the same DID, and the
 *      proof verifies on its own terms — no trust in the monitor required;
 *   3. a verifier handed that proof refuses the passport, while a passport whose DID is only in
 *      one log passes;
 *   4. a registry that rewrites or drops an entry it already published is caught by a monitor
 *      that remembers the earlier log;
 *   5. a registry that serves entries that do not hash to its own head is an error, not a finding;
 *   6. a forged proof does not verify: changing one field of an entry breaks the audit path.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer, listenForTest, closeServerForTest } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  auditPath,
  didDocumentForRegistration,
  EQUIVOCATION_PROOF_TYPE,
  generateAgentIdentity,
  leafHash,
  merkleRoot,
  monitorRegistries,
  RegistryClient,
  registryEndpoint,
  sampleC1,
  SAMPLE_SCRIBE,
  statusEntry,
  verifyEquivocationProof,
  verifyFederatedPassport,
  verifyInclusion,
  type AgentIdentity,
  type EquivocationProof,
  type PassportEnvelope,
  type RegistryEndpoint,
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
      const dir = mkdtempSync(join(tmpdir(), "seshat-log-"));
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

/** Register a DID at this registry, homed here, and return the passport. */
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

test("a registry's log hashes to the tree head it signs, and one entry can be proved to be in it", async () => {
  const fed = federation();
  try {
    const registry = await fed.start();
    await registerHere(registry);
    await registerHere(registry);

    const log = (await (await fetch(`${registry.url}/log`)).json()) as {
      tree_size: number;
      root: string;
      head: string;
      entries: { index: number; entry: { did: string }; leaf: string }[];
    };
    assert.equal(log.tree_size, 2);
    assert.equal(log.entries.length, 2);
    assert.equal(merkleRoot(log.entries.map((entry) => entry.leaf)), log.root);

    const single = (await (await fetch(`${registry.url}/log/entry/1`)).json()) as {
      index: number;
      entry: { did: string };
      leaf: string;
      tree_size: number;
      root: string;
      audit_path: string[];
    };
    assert.equal(single.index, 1);
    assert.equal(
      verifyInclusion({
        index: single.index,
        size: single.tree_size,
        leaf: single.leaf,
        path: single.audit_path,
        root: single.root,
      }),
      true,
    );
    // A leaf that is not in the tree does not pass, which is what makes the proof worth having.
    assert.equal(
      verifyInclusion({
        index: single.index,
        size: single.tree_size,
        leaf: leafHash({ type: "registration", registry: registry.registryDid, did: "did:seshat:" + "0".repeat(64), at: NOW.toISOString() }),
        path: single.audit_path,
        root: single.root,
      }),
      false,
    );

    // The head is a signed statement, and the index of an entry outside the log is a 404.
    const head = (await (await fetch(`${registry.url}/log/head`)).json()) as { head: string; tree_size: number };
    assert.equal(head.tree_size, 2);
    assert.equal(head.head.split(".").length, 3);
    assert.equal((await fetch(`${registry.url}/log/entry/9`)).status, 404);
  } finally {
    await fed.close();
  }
});

test("a DID registered at two registries is caught by a monitor, and the proof verifies on its own", async () => {
  const fed = federation();
  try {
    const a = await fed.start();
    const b = await fed.start([endpointOf(a)]);
    // The same identity, two passports, two homes: exactly the thing the single-home rule cannot
    // stop a DID's own holder from doing.
    const identity = generateAgentIdentity();
    const atA = await registerHere(a, identity);
    const atB = await registerHere(b, identity);
    assert.notEqual(atA.passport_meta.issuing_registry, atB.passport_meta.issuing_registry);
    const unanchored = await monitorRegistries({ registries: [endpointOf(a), endpointOf(b)], now: NOW });
    assert.equal(unanchored.findings.length, 0, "signed logs alone cannot prove subject authorization");
    assert.deepEqual(unanchored.observations.map((entry) => entry.did), [identity.did]);

    const monitor = await monitorRegistries({ registries: [endpointOf(a), endpointOf(b)], now: NOW,
      didCards: { [identity.did]: atA.credentials.C1_core_identity! } });
    assert.deepEqual(monitor.errors, []);
    assert.equal(monitor.findings.length, 1);
    const proof = monitor.findings[0] as EquivocationProof;
    assert.equal(proof.type, EQUIVOCATION_PROOF_TYPE);
    assert.equal(proof.did, identity.did);
    assert.deepEqual(
      proof.claims.map((claim) => claim.registry).sort(),
      [a.registryDid, b.registryDid].sort(),
    );

    // The proof stands on its own: two signed heads and two Merkle paths, checked against the
    // registries' own cards. Nothing here trusts the monitor.
    const verdict = await verifyEquivocationProof(proof);
    assert.equal(verdict.valid, true, verdict.errors.join("; "));
    assert.deepEqual(verdict.registries.sort(), [a.registryDid, b.registryDid].sort());

    // A verifier that knows where each registry lives fetches from there, and still verifies.
    const configured = new Map([[a.registryDid, a.url], [b.registryDid, b.url]]);
    const constrained = await verifyEquivocationProof(proof, { registryOrigins: configured });
    assert.equal(constrained.valid, true, constrained.errors.join("; "));

    // The URL a claim names is not an address the verifier will visit on the proof's word: a proof
    // that points both claims somewhere else is refused before anything is fetched.
    const elsewhere = new Map([
      [a.registryDid, "https://elsewhere.invalid"],
      [b.registryDid, "https://elsewhere.invalid"],
    ]);
    // A sweep's fetch budget is spent by every request verification makes, so one peer's page of
    // proofs cannot spend a whole sweep and leave the peers after it unread.
    const spent = await verifyEquivocationProof(proof, { registryOrigins: configured, budget: { remaining: 0 } });
    assert.equal(spent.valid, false);
    assert.equal(spent.errors.filter((error) => /outbound fetch budget for this sweep is spent/.test(error)).length, 2,
      spent.errors.join("; "));

    const redirected = await verifyEquivocationProof(proof, { registryOrigins: elsewhere });
    assert.equal(redirected.valid, false);
    assert.equal(redirected.errors.filter((error) => /is not the origin configured for/.test(error)).length, 2,
      redirected.errors.join("; "));

    // A verifier holding it refuses the passport, whichever home it presents.
    const refusedA = await verifyFederatedPassport(atA, {
      anchors: [endpointOf(a), endpointOf(b)],
      equivocationProofs: [proof],
      now: NOW,
    });
    assert.equal(refusedA.valid, false);
    assert.equal(refusedA.evidence.refused, true);
    const check = refusedA.checks.find((entry) => entry.id === "equivocation");
    assert.ok(check);
    assert.equal(check.status, "fail");
    assert.match(check.detail, /two homes|more than one registry/);

    const refusedB = await verifyFederatedPassport(atB, {
      anchors: [endpointOf(b), endpointOf(a)],
      equivocationProofs: [proof],
      now: NOW,
    });
    assert.equal(refusedB.valid, false);

    // Without the evidence the same passport passes: the proof is what changes the answer.
    const withoutEvidence = await verifyFederatedPassport(atA, {
      anchors: [endpointOf(a), endpointOf(b)],
      now: NOW,
    });
    assert.equal(withoutEvidence.valid, true, withoutEvidence.errors.join("; "));
    assert.equal(
      withoutEvidence.checks.find((entry) => entry.id === "equivocation")?.status,
      "skipped",
    );
  } finally {
    await fed.close();
  }
});

test("evidence about another DID does not refuse this one, and a forged proof is not evidence", async () => {
  const fed = federation();
  try {
    const a = await fed.start();
    const b = await fed.start();
    const doubled = generateAgentIdentity();
    const atA = await registerHere(a, doubled);
    await registerHere(b, doubled);
    const innocent = await registerHere(a);

    const monitor = await monitorRegistries({ registries: [endpointOf(a), endpointOf(b)], now: NOW,
      didCards: { [doubled.did]: atA.credentials.C1_core_identity! } });
    const proof = monitor.findings[0] as EquivocationProof;

    const other = await verifyFederatedPassport(innocent, {
      // Both registries are anchors, not only trusted DIDs: a verifier fetches a proof's claims only
      // from origins it was configured with, so a registry it knows by DID alone cannot be fetched.
      anchors: [endpointOf(a), endpointOf(b)],
      // Both registries have to be ones this verifier accepts, or the proof is a stranger's word
      // (SECURITY-REVIEW-2 1). Here the verifier watches both, which is what a monitor's client does.
      trustedRegistries: [endpointOf(a).did, endpointOf(b).did],
      equivocationProofs: [proof],
      now: NOW,
    });
    assert.equal(other.valid, true, other.errors.join("; "));
    assert.equal(other.checks.find((entry) => entry.id === "equivocation")?.status, "pass");
    assert.equal(other.evidence.refused, false);

    // Change the entry inside one claim: the audit path no longer reaches the signed root.
    const forged: EquivocationProof = {
      ...proof,
      claims: [
        { ...proof.claims[0], entry: { ...proof.claims[0].entry, at: "2020-01-01T00:00:00.000Z" } },
        proof.claims[1],
      ],
    };
    const forgedVerdict = await verifyEquivocationProof(forged);
    assert.equal(forgedVerdict.valid, false);
    assert.match(forgedVerdict.errors.join(" "), /not in the tree/);

    // And a forged proof does not refuse anything: it is skipped, with the reason.
    const stillFine = await verifyFederatedPassport(innocent, {
      anchors: [endpointOf(a), endpointOf(b)],
      equivocationProofs: [forged],
      now: NOW,
    });
    assert.equal(stillFine.valid, true, stillFine.errors.join("; "));
    assert.equal(stillFine.checks.find((entry) => entry.id === "equivocation")?.status, "skipped");
    assert.match(
      String(stillFine.checks.find((entry) => entry.id === "equivocation")?.detail),
      /did not verify/,
    );
  } finally {
    await fed.close();
  }
});

test("a monitor that remembers the last log catches an entry that was rewritten", async () => {
  const fed = federation();
  try {
    const registry = await fed.start();
    await registerHere(registry);
    await registerHere(registry);

    const first = await monitorRegistries({ registries: [endpointOf(registry)], now: NOW });
    assert.deepEqual(first.errors, []);

    // The registry's store is a file; rewriting one entry is what a registry that wants to hide
    // something would do, and it is what the monitor is for.
    const statePath = join(registry.store.dir, "registry.json");
    const state = JSON.parse(await (await import("node:fs/promises")).readFile(statePath, "utf8")) as {
      log: { did: string }[];
    };
    (state.log[0] as { did: string }).did = `did:seshat:${"1".repeat(64)}`;
    await (await import("node:fs/promises")).writeFile(statePath, JSON.stringify(state, null, 2));
    await registry.close();

    const reopened = await startRegistryServer({ dir: registry.store.dir, port: 0, now: () => NOW });
    try {
      const second = await monitorRegistries({
        registries: [registryEndpoint(reopened.registryDid, reopened.url)],
        previous: first.state,
        now: NOW,
      });
      assert.equal(second.findings.length, 0);
      assert.match(second.errors.join(" "), /entry 0 changed since this monitor last read the log/);
    } finally {
      await reopened.close();
    }
  } finally {
    await fed.close();
  }
});

test("a log that does not hash to its own signed head is an error, not a finding", async () => {
  const fed = federation();
  try {
    const registry = await fed.start();
    await registerHere(registry);

    const clean = await monitorRegistries({ registries: [endpointOf(registry)], now: NOW });
    assert.deepEqual(clean.errors, []);
    assert.equal(clean.checked[0]?.treeSize, 1);

    // A registry showing this monitor a log that does not match the head it signed — one log for
    // the monitor, another for everyone else, which is what the head exists to prevent.
    const log = (await (await fetch(`${registry.url}/log`)).json()) as {
      head: string;
      entries: { index: number; entry: unknown; leaf: string }[];
    };
    const card = (await (await fetch(`${registry.url}/card`)).json()) as { c1_credential: string };
    // Same signed head, different entries: the shape of the attack the head exists to stop.
    const tampered = {
      registry_did: registry.registryDid,
      tree_size: log.entries.length,
      root: "00".repeat(32),
      head: log.head,
      entries: [
        {
          index: 0,
          entry: { type: "registration", registry: registry.registryDid, did: `did:seshat:${"11".repeat(32)}`, at: NOW.toISOString() },
          leaf: "00".repeat(32),
        },
      ],
    };
    const server = (await import("node:http")).createServer((request, response) => {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(request.url?.endsWith("/card") ? JSON.stringify(card) : JSON.stringify(tampered));
    });
    await listenForTest(server);
    const address = server.address();
    const port = typeof address === "object" && address ? address.port : 0;
    try {
      const broken = await monitorRegistries({
        registries: [{ did: registry.registryDid, url: `http://127.0.0.1:${port}` }],
        now: NOW,
      });
      assert.equal(broken.checked.length, 0);
      assert.match(broken.errors.join(" "), /does not hash to its own signed head/);
    } finally {
      await closeServerForTest(server);
    }
  } finally {
    await fed.close();
  }
});

test("the registry itself refuses a passport whose DID has two homes", async () => {
  const fed = federation();
  try {
    // B first, so A can be started with B on its trust list: a proof only counts from a registry
    // the verifier accepts (SECURITY-REVIEW-2 1).
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const identity = generateAgentIdentity();
    const atA = await registerHere(a, identity);
    await registerHere(b, identity);

    const monitor = await monitorRegistries({ registries: [endpointOf(a), endpointOf(b)], now: NOW,
      didCards: { [identity.did]: atA.credentials.C1_core_identity! } });
    const proof = monitor.findings[0] as EquivocationProof;

    // Without the evidence the registry hosting it says yes.
    const plain = (await new RegistryClient(a.url).verify(atA)) as { valid: boolean; evidence: { refused: boolean } };
    assert.equal(plain.valid, true, JSON.stringify(plain));

    // With it, the same registry refuses, and says why.
    const withEvidence = (await new RegistryClient(a.url).verifyWithEvidence(atA, [proof])) as {
      valid: boolean;
      evidence: { refused: boolean; checks: { id: string; status: string; detail: string }[] };
    };
    assert.equal(withEvidence.valid, false, JSON.stringify(withEvidence.evidence.checks));
    assert.equal(withEvidence.evidence.refused, true);
    assert.match(withEvidence.evidence.checks[0]?.detail ?? "", /more than one registry/);
  } finally {
    await fed.close();
  }
});

test("a registry's fabricated registration of a DID does not refuse that DID's passport", async () => {
  // Tenth pass, the equivocation veto: a first registration at any registry is authorised by a key in
  // the card it presents, so a listed registry could register any DID with a card of its own, pair it
  // with the genuine entry at the DID's home, and get the passport refused by everyone who trusts it.
  // A claim only counts as evidence when its possession proof verifies against the card the verifier
  // holds for the DID, which a hostile registry cannot produce.
  const fed = federation();
  try {
    const home = await fed.start();
    const hostile = await fed.start();
    const victim = generateAgentIdentity();
    const genuine = await registerHere(home, victim);

    // The hostile registry registers the same DID with a card of its own, signed by its own key.
    const attacker = generateAgentIdentity();
    const reserved = await new RegistryClient(hostile.url).reserve(victim.did, { identity: victim, now: NOW });
    assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
    const forgedPayload = { ...sampleC1(attacker, SAMPLE_SCRIBE, NOW), did: victim.did };
    const forged = await assemblePassport({
      subjectDid: victim.did,
      now: NOW,
      homeRegistry: hostile.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: forgedPayload,
          issuerDid: victim.did,
          issuerRole: "agent",
          issuerKey: attacker.keys.verification,
          credentialStatus: statusEntry(hostile.listId, reserved.body.status_list_index as number),
        },
      ],
    });
    const forgedDocument = await didDocumentForRegistration(forged, { ...attacker, did: victim.did }, NOW);
    const squatted = await new RegistryClient(hostile.url).register({
      passport: forged,
      didDocument: forgedDocument,
      identity: { ...attacker, did: victim.did },
    });
    assert.equal(squatted.status, 201, JSON.stringify(squatted.body));

    // The monitor still reports the disagreement: two logs, two homes.
    const monitor = await monitorRegistries({ registries: [endpointOf(home), endpointOf(hostile)], now: NOW, didCards: { [victim.did]: genuine.credentials.C1_core_identity! } });
    assert.deepEqual(monitor.errors, []);
    assert.equal(monitor.findings.length, 0, "an unauthorized registration is only an observation");
    assert.deepEqual(monitor.observations.map((entry) => entry.did), [victim.did]);
    assert.match(monitor.observations[0]?.reason ?? "", /could not be verified as authorized/);
    const verdict = await verifyFederatedPassport(genuine, {
      anchors: [endpointOf(home), endpointOf(hostile)], equivocationProofs: monitor.findings, now: NOW,
    });
    assert.equal(verdict.valid, true, verdict.errors.join("; "));

    // And the DID's own two registrations still are evidence: same rule, the other way round.
    const otherHome = await fed.start();
    await registerHere(otherHome, victim);
    const realProof = (await monitorRegistries({
      registries: [endpointOf(home), endpointOf(otherHome)],
      didCards: { [victim.did]: genuine.credentials.C1_core_identity! },
      now: NOW,
    })).findings[0] as EquivocationProof;
    const refused = await verifyFederatedPassport(genuine, {
      anchors: [endpointOf(home), endpointOf(otherHome)],
      equivocationProofs: [realProof],
      now: NOW,
    });
    assert.equal(refused.valid, false, "a DID registered twice by its own key is still refused");
  } finally {
    await fed.close();
  }
});
