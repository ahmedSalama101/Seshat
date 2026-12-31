// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Extensions (SPEC §12.14).
 *
 * A namespaced block a layer may carry, so another paper's shape has somewhere to live without
 * breaking the closed envelope. The tests hold the four rules that make that safe: published or
 * refused, covered by the layer signature, never silently ignored, and never able to weaken a core
 * check.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import {
  EXTENSION_REGISTER,
  assemblePassport,
  generateAgentIdentity,
  sampleC1,
  SAMPLE_SCRIBE,
  verifyExtensions,
  verifyPassport,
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
const register = EXTENSION_REGISTER;

test("the register file and the register in code are the same table", () => {
  const published = JSON.parse(readFileSync("docs/extensions.json", "utf8")) as {
    extensions: { name: string; members: string[] }[];
  };
  const fromFile = Object.fromEntries(published.extensions.map((entry) => [entry.name, entry.members]));
  assert.deepEqual(Object.keys(fromFile).sort(), Object.keys(register).sort());
  for (const [name, members] of Object.entries(fromFile)) {
    assert.deepEqual([...(register[name]?.members ?? [])].sort(), [...members].sort(), name);
  }
});

test("a published extension with the right members is read, and a handler may pass it", async () => {
  const verdict = await verifyExtensions({
    extensions: { "payment-split@1": { agreement_id: "agr-1", shares_hash: "sha3-256:aa" } },
    register,
    handlers: { "payment-split@1": () => ({ status: "pass", detail: "the split names an agreement and its hash" }) },
  });
  assert.equal(verdict.valid, true);
  assert.equal(verdict.checks[0]?.status, "pass");
  assert.match(verdict.checks[0]?.detail ?? "", /payment-split@1: the split names/);
});

test("an extension nobody published is refused, not ignored", async () => {
  const verdict = await verifyExtensions({ extensions: { "invented@1": { anything: "x" } }, register });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors[0] ?? "", /not in the register/);
});

test("a member the register does not list is refused, because an extension is not a hole in the shape", async () => {
  const verdict = await verifyExtensions({
    extensions: { "payment-split@1": { agreement_id: "agr-1", shares_hash: "sha3-256:aa", note: "paid in cash" } },
    register,
  });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors[0] ?? "", /carries note/);
});

test("a published extension nobody here can interpret is reported unhandled", async () => {
  const verdict = await verifyExtensions({ extensions: { "delivery-receipt@1": { receipt_id: "r-1", delivered_at: "2026-12-02T10:00:00.000Z" } }, register });
  assert.equal(verdict.valid, true);
  assert.equal(verdict.checks[0]?.status, "skipped");
  assert.match(verdict.checks[0]?.detail ?? "", /unhandled by this verifier/);
});

test("a policy that requires an extension fails when it is unhandled, or absent", async () => {
  const unhandled = await verifyExtensions({
    extensions: { "delivery-receipt@1": { receipt_id: "r-1", delivered_at: "2026-12-02T10:00:00.000Z" } },
    register,
    required: ["delivery-receipt@1"],
  });
  assert.equal(unhandled.valid, false);
  assert.match(unhandled.errors.join(" "), /required by this verifier's policy and is unhandled/);
  const absent = await verifyExtensions({ extensions: undefined, register, required: ["delivery-receipt@1"] });
  assert.equal(absent.valid, false);
  assert.match(absent.errors.join(" "), /carries no extensions at all/);
});

test("an extension cannot turn a core failure into a pass, and the attempt is what gets reported", async () => {
  const verdict = await verifyExtensions({
    extensions: { "payment-split@1": { agreement_id: "agr-1", shares_hash: "sha3-256:aa" } },
    register,
    handlers: {
      "payment-split@1": () => ({ status: "pass", detail: "fine by me", overrides: { revocation: "pass" } }),
    },
  });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join(" "), /tried to override revocation/);
  assert.match(verdict.errors.join(" "), /the core status stands/);
});

test("an extension lives inside the layer payload, so the layer signature covers it", async () => {
  const agent = generateAgentIdentity();
  const base = sampleC1(agent, SAMPLE_SCRIBE, NOW) as unknown as Record<string, unknown>;
  const build = async (extensions: Record<string, unknown>) =>
    await assemble({
      subjectDid: agent.did,
      now: NOW,
      layers: [
        {
          layer: "C1_core_identity",
          payload: { ...base, extensions } as never,
          issuerDid: agent.did,
          issuerRole: "agent",
          issuerKey: agent.keys.verification,
        },
      ],
    });
  const one = await build({ "payment-split@1": { agreement_id: "agr-1", shares_hash: "sha3-256:aa" } });
  const two = await build({ "payment-split@1": { agreement_id: "agr-1", shares_hash: "sha3-256:bb" } });
  assert.notEqual(one.credentials.C1_core_identity, two.credentials.C1_core_identity, "an edited extension changes the signed bytes");
  const verdict = await verifyBound(one, { now: NOW });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
  const check = verdict.checks.find((entry) => entry.id === "extensions");
  assert.equal(check?.status, "skipped", "published and correct, and unhandled here");
  assert.match(check?.detail ?? "", /unhandled/);
});

test("a passport carrying an unpublished extension is refused at issuance", async () => {
  const agent = generateAgentIdentity();
  await assert.rejects(
    () =>
      assemble({
        subjectDid: agent.did,
        now: NOW,
        layers: [
          {
            layer: "C1_core_identity",
            payload: { ...sampleC1(agent, SAMPLE_SCRIBE, NOW), extensions: { "invented@1": { x: "y" } } } as never,
            issuerDid: agent.did,
            issuerRole: "agent",
            issuerKey: agent.keys.verification,
          },
        ],
      }),
    (error: Error) => /extensions/.test(JSON.stringify(error)),
  );
});
