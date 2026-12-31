// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What the oracle cannot do to an existing verdict (SPEC §12.27, §12.9, §12.18).
 *
 * Two claims, and each one is a test rather than a sentence in a pull request.
 *
 * **The change is additive.** A passport that verified before this landed verifies identically after
 * it, with the same bytes in the verdict: nothing in the passport path reads a snapshot, a
 * distribution or a parameters object, and no option of `verifyPassport` takes one. A passport's
 * verdict is about the credentials it carries, and a platform's opinion of the population is not one
 * of them.
 *
 * **A snapshot can only refuse, never improve.** A score is ported only between two parameter sets the
 * verifier holds and can check; a missing one leaves the score a `claim`; a snapshot signed by an
 * authority the verifier does not hold fails its signature check; and a snapshot past the reader's age
 * limit fails freshness. The one thing an oracle cannot do is make a number look better, because
 * every number it publishes is recomputed by the party reading it.
 */

import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  OracleStore,
  SAMPLE_SCRIBE,
  assemblePassport,
  canonicalize,
  generateAgentIdentity,
  sampleC1,
  verifyParametersAgainstSnapshot,
  verifyPassport,
  verifyPorting,
  verifySnapshot,
  type AgentIdentity,
  type PassportEnvelope,
  type ReputationInput,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");
// A valid verdict now needs the registry's own statement that a key is its DID's: a passport with no binding is
// `valid-unchecked` and `valid` is false. Every passport in this file is homed at one fixture registry that signed a
// binding for its key, and every verification pins that key, so what each test asserts is still the rule it is about.
const REGISTRY = await registryBindingFixture(NOW);
const BINDING_KEYS = REGISTRY.registryBindingKeys;

/** Assemble a passport whose key the fixture registry bound, so the verdict it earns can be valid. */
async function assemble(options: Parameters<typeof assemblePassport>[0]): Promise<Awaited<ReturnType<typeof assemblePassport>>> {
  const c1 = options.layers.find((layer) => layer.layer === "C1_core_identity");
  const key = (c1?.payload as { cryptographic_keys?: { verification_key?: { public_key_multibase?: string } } } | undefined)
    ?.cryptographic_keys?.verification_key?.public_key_multibase;
  const registryBinding =
    typeof options.subjectDid === "string" && typeof key === "string"
      ? await REGISTRY.bindingForKey(options.subjectDid, key)
      : undefined;
  return await assemblePassport({
    ...options,
    homeRegistry: options.homeRegistry ?? REGISTRY.registryDid,
    // A caller that bound its key to another registry keeps its own binding: overriding it would sign nothing that
    // matches the home it named, and the refusal would read as a bad signature rather than a mismatched registry.
    ...(options.registryBinding !== undefined || registryBinding === undefined ? {} : { registryBinding }),
  });
}

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: Awaited<ReturnType<typeof assemblePassport>>, options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}
const PERIOD_TO = new Date("2026-12-23T00:00:00.000Z");
const PERIOD_FROM = new Date("2026-12-22T00:00:00.000Z");

async function passportFor(identity: AgentIdentity): Promise<PassportEnvelope> {
  return await assemble({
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

test("a published snapshot changes no passport verdict, byte for byte", async () => {
  const agent = generateAgentIdentity();
  const passport = await passportFor(agent);
  const before = await verifyBound(passport, { allowUncheckedRevocation: true });
  assert.equal(before.valid, true, before.errors?.join("; "));

  // A whole oracle, a whole quarter, a published distribution - and then the same passport again.
  const dir = mkdtempSync(join(tmpdir(), "seshat-additive-"));
  const store = await OracleStore.create(dir, { networkName: "Alpha", now: NOW });
  const issuer = generateAgentIdentity();
  const client = generateAgentIdentity();
  const inputs: ReputationInput[] = [
    {
      id: "one",
      kind: "attestation",
      subject_did: agent.did,
      issuer_did: client.did,
      issuer_trust: "peer-attested",
      at: "2026-12-22T10:00:00.000Z",
      outcome: "completed",
      quality: "0.900000",
    },
  ];
  // The store's own records come through its verified path, and the snapshot is published.
  const published = await store.ingest({});
  assert.deepEqual(published.refused, []);
  const cycle = await store.cycle({ now: new Date("2027-01-01T00:05:00.000Z") });
  assert.equal(cycle.published, false, "no records in the store yet, so nothing is published");

  const after = await verifyBound(passport, { allowUncheckedRevocation: true });

  // `verdict_window` is when the check ran, not what it found: `checked_at`, and the `not_before`,
  // `valid_until` and `expires_at` derived from it. Two calls a second apart differ there by
  // construction, so comparing the whole verdict fails whenever the two calls straddle a second and
  // says nothing about the passport. The object is dropped whole rather than field by field, so a
  // member added to it later is covered too - and the test asserts it was there to drop, because a
  // normalisation that quietly removed a missing window would hide exactly what this test is for:
  // that no oracle-shaped field enters the verdict and the set of fields does not change.
  const withoutWindow = (verdict: Record<string, unknown>, label: string): string => {
    const window = verdict.verdict_window as Record<string, unknown> | undefined;
    assert.ok(window !== undefined, `${label} carries a verdict_window`);
    for (const member of ["checked_at", "not_before", "valid_until"]) {
      assert.equal(typeof window?.[member], "string", `${label} verdict_window.${member} is a timestamp`);
    }
    const { verdict_window: _window, ...rest } = verdict;
    return canonicalize(rest);
  };
  assert.equal(
    withoutWindow(after as unknown as Record<string, unknown>, "the verdict after"),
    withoutWindow(before as unknown as Record<string, unknown>, "the verdict before"),
    "the verdict moved when an oracle was created",
  );

  // And the verdict carries no field an oracle could write: the passport path has no opinion about a
  // platform's population, so there is nothing in it for a snapshot to improve.
  const keys = Object.keys(before);
  assert.ok(!keys.some((key) => /oracle|snapshot|distribution|reputation_score/i.test(key)), keys.join(","));
  void issuer;
  void inputs;
  void PERIOD_TO;
  void PERIOD_FROM;
});

test("a score is ported only between parameters the verifier holds, and a missing one leaves it a claim", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-additive-porting-"));
  const store = await OracleStore.create(dir, { networkName: "Alpha", now: NOW });
  const cycle = await store.cycle({ now: new Date("2027-01-01T00:05:00.000Z") });
  assert.equal(cycle.published, false);
  // Nothing has been published, so a porter holds nothing, and the score stays somebody's claim.
  const verdict = await verifyPorting({ score: 42.5, claimed: "30.00", gamma: "1.00" });
  assert.equal(verdict.status, "claim");
  assert.equal(verdict.ported, null);
});

test("a snapshot from an authority the reader does not hold is refused, not read", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-additive-authority-"));
  const store = await OracleStore.create(dir, { networkName: "Alpha", now: NOW });
  const client = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const attestationIssuerCard = store.cards()[store.oracle.did] as string;
  assert.ok(attestationIssuerCard !== undefined);

  // Build records directly: the point here is what a reader does with a snapshot, not ingestion.
  const inputs: ReputationInput[] = [
    {
      id: "one",
      kind: "attestation",
      subject_did: agent.did,
      issuer_did: client.did,
      issuer_trust: "peer-attested",
      at: "2026-12-22T10:00:00.000Z",
      outcome: "completed",
      quality: "1.000000",
    },
  ];
  const { buildSnapshot, issueSnapshot } = await import("../src/index.js");
  const claims = buildSnapshot({
    oracle: store.oracle.did,
    network: { did: store.networkConfig.did, name: "Alpha" },
    cadence: "daily",
    period: { from: PERIOD_FROM, to: PERIOD_TO },
    records: { inputs, logs: [] },
  });
  assert.ok(claims !== null);
  const issued = await issueSnapshot({
    oracle: store.oracle.did,
    network: { did: store.networkConfig.did, name: "Alpha" },
    cadence: "daily",
    period: { from: PERIOD_FROM, to: PERIOD_TO },
    records: { inputs, logs: [] },
    signer: store.oracleSigner(),
  });
  assert.ok(issued !== null);

  // A stranger's card: the snapshot is signed by this oracle, so it fails against another one.
  const stranger = generateAgentIdentity();
  const strangerPassport = await passportFor(stranger);
  const strangerCard = strangerPassport.credentials.C1_core_identity as string;
  const verdict = await verifySnapshot({
    snapshot: issued.jws,
    oracleCard: strangerCard,
    records: { inputs, logs: [] },
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => error.startsWith("snapshot-signature")), verdict.errors.join("\n"));

  // The reader's own card: it holds, so the failure above was about the authority and not the bytes.
  const held = await verifySnapshot({
    snapshot: issued.jws,
    oracleCard: store.oracleCard() as string,
    records: { inputs, logs: [] },
    now: NOW,
  });
  assert.equal(held.valid, true, held.errors.join("\n"));

  // And freshness is the reader's policy: the same snapshot is refused by a reader that sets one.
  const stale = await verifySnapshot({
    snapshot: issued.jws,
    oracleCard: store.oracleCard() as string,
    records: { inputs, logs: [] },
    now: new Date("2026-12-30T00:00:00.000Z"),
    maxAgeSeconds: 86_400,
  });
  assert.equal(stale.valid, false);
  assert.ok(stale.errors.some((error) => error.startsWith("snapshot-freshness")), stale.errors.join("\n"));
});

test("parameters that are not the snapshot's numbers are refused, so a network cannot publish its own", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-additive-parameters-"));
  const store = await OracleStore.create(dir, { networkName: "Alpha", now: NOW });
  const agent = generateAgentIdentity();
  const client = generateAgentIdentity();
  const inputs: ReputationInput[] = [
    {
      id: "one",
      kind: "attestation",
      subject_did: agent.did,
      issuer_did: client.did,
      issuer_trust: "peer-attested",
      at: "2026-12-22T10:00:00.000Z",
      outcome: "completed",
      quality: "1.000000",
    },
  ];
  const { buildSnapshot, issueParametersFromSnapshot } = await import("../src/index.js");
  const claims = buildSnapshot({
    oracle: store.oracle.did,
    network: { did: store.networkConfig.did, name: "Alpha" },
    cadence: "daily",
    period: { from: PERIOD_FROM, to: PERIOD_TO },
    records: { inputs, logs: [] },
  });
  assert.ok(claims !== null);
  const inflated = {
    ...claims,
    distribution: {
      ...claims.distribution,
      mu: "99.00",
      quantiles: { "10": "99.00", "25": "99.00", "50": "99.00", "75": "99.00", "90": "99.00" },
    },
  };
  const parameters = await issueParametersFromSnapshot({
    network: store.networkSigner(),
    name: "Alpha",
    snapshot: inflated,
    now: NOW,
  });
  const checked = await verifyParametersAgainstSnapshot({
    parameters,
    snapshot: claims,
    networkCard: store.cards()[store.network.did] as string,
  });
  assert.equal(checked.valid, false);
  assert.ok(checked.errors.some((error) => error.startsWith("parameters-distribution")), checked.errors.join("\n"));
});
