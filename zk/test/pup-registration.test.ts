// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The gate with the real prover and the real verifier (R-063, SPEC §12.60).
 *
 * The rest of the suite runs the registration path with a stand-in that carries the right shape and no proof, which
 * keeps the suite fast and tests the plumbing. This file is where the plumbing is not the point: an agent proves
 * against a real register with the circuit's own prover, a real registry verifies it with the committed verification
 * key, and a proof whose public inputs have been moved is refused - which is what makes the green suite mean
 * something about the verification rather than about the stand-in.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
/**
 * The protocol package, loaded from where its compiled output is relative to this test's own output.
 *
 * The type is taken from the source path and the value from the compiled one, because this package's build sits one
 * directory deeper than its source; a static import would resolve to the wrong place at run time.
 */
const core = (await import(new URL("../../../dist/src/index.js", import.meta.url).href)) as typeof import("../../dist/src/index.js");
const {
  assemblePassport,
  didDocumentForRegistration,
  didHalves,
  generateAgentIdentity,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  setPupProver,
  startRegistryServer,
  statusEntry,
} = core;
type AgentIdentity = import("../../dist/src/index.js").AgentIdentity;
type PassportEnvelope = import("../../dist/src/index.js").PassportEnvelope;
import { closePupProver, provePupAbsence, registryPupVerifier } from "../src/registry-proof.js";

const NOW = new Date("2026-12-26T07:00:00.000Z");
setPupProver(provePupAbsence);
after(() => closePupProver());

async function registerable(registry: { url: string; listId: string }, identity: AgentIdentity) {
  const client = new RegistryClient(registry.url);
  const reserved = await client.reserve(identity.did, { identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(registry.listId, reserved.body.status_list_index as number),
      },
    ],
  });
  return { client, passport, document: await didDocumentForRegistration(passport, identity, NOW) };
}

test("a real proof registers an agent, and the registry records the commitment it verified", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-pup-real-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW, pupProofVerifier: registryPupVerifier });
  try {
    const identity = generateAgentIdentity();
    const { client, passport, document } = await registerable(registry, identity);
    const registered = await client.register({ passport, didDocument: document, identity, now: NOW });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));

    const root = (await (await fetch(`${registry.url}/pup/root`)).json()) as { size: number };
    assert.equal(root.size, 1, "the register holds the commitment the proof was about");
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a real proof with one public input moved is refused by the real verifier", async () => {
  const identity = generateAgentIdentity();
  const other = generateAgentIdentity();
  const halves = didHalves(identity.did);
  const entropy = Buffer.from(identity.entropy, "base64url");
  const deviceKey = core.deviceKeyHash(identity.keys.assertion.publicKeyJwk as Record<string, unknown>);
  const commitment = core.entropyCommitment(entropy, new Uint8Array(), deviceKey);
  const nullifier = core.entropyNullifier(entropy);
  // A proof about an empty register: the agent's own source, its own device, and its own DID.
  const built = await provePupAbsence({
    entropy,
    saltField: "0",
    deviceKeyHash: deviceKey,
    did: identity.did,
    commitment,
    nullifier,
    register: { root: core.PUP_EMPTY_ROOT, size: 0, left: null, right: null },
  });
  const proof = new Uint8Array(Buffer.from(built.proof, "base64"));
  const honest = [
    BigInt(`0x${core.PUP_EMPTY_ROOT}`).toString(),
    "0",
    BigInt(`0x${nullifier}`).toString(),
    BigInt(`0x${deviceKey}`).toString(),
    halves.did_hi,
    halves.did_lo,
    BigInt(`0x${commitment}`).toString(),
  ];
  assert.equal(await registryPupVerifier({ proof, publicInputs: honest }), true, "the proof it was made for verifies");

  // The same proof bytes with the DID moved: this is the squatting attempt, and the real verifier refuses it.
  const tampered = [...honest];
  tampered[4] = didHalves(other.did).did_hi;
  assert.equal(await registryPupVerifier({ proof, publicInputs: tampered }), false, "a moved DID half is not this proof's statement");

  // And a proof cannot be moved to another register either.
  const movedRoot = [...honest];
  movedRoot[0] = BigInt(`0x${"01".padStart(64, "0")}`).toString();
  assert.equal(await registryPupVerifier({ proof, publicInputs: movedRoot }), false, "a moved root is not this proof's statement");
});

test("a squatter cannot build a proof for a DID it does not hold, and the registry refuses a stolen one", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-pup-real-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW, pupProofVerifier: registryPupVerifier });
  try {
    const victim = generateAgentIdentity();
    const squatter = generateAgentIdentity();
    const { client } = await registerable(registry, victim);
    const reserved = await client.reserve(victim.did, { identity: victim, now: NOW });
    const squatterPassport: PassportEnvelope = await assemblePassport({
      subjectDid: victim.did,
      now: NOW,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1({ ...squatter, did: victim.did } as AgentIdentity, SAMPLE_SCRIBE, NOW),
          issuerDid: victim.did,
          issuerRole: "agent",
          issuerKey: squatter.keys.verification,
          credentialStatus: statusEntry(registry.listId, reserved.body.status_list_index as number),
        },
      ],
    });
    const squatterDocument = await didDocumentForRegistration(squatterPassport, { ...squatter, did: victim.did } as AgentIdentity, NOW);
    // The proof cannot be made: the circuit recomputes sha3-256 of the entropy and the DID it is given is not it.
    await assert.rejects(
      client.register({
        passport: squatterPassport,
        didDocument: squatterDocument,
        identity: { ...squatter, did: victim.did } as AgentIdentity,
        now: NOW,
      }),
      /the DID's first half is not the hash of this entropy/,
    );
    const record = await fetch(`${registry.url}/registry/${victim.did}`);
    assert.equal(record.status, 404, "nothing was written for the refused registration");
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
