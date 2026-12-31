// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * One deadline for the whole verification, not one per hop (SECURITY: F8).
 *
 * A registry that accepts the socket and never answers costs a verifier its full per-hop timeout. Five hops is five
 * times that, for one unauthenticated request, and the request that pays it needs no valid passport if the walk runs
 * before the cheap check. These tests hold a socket open on purpose and time what happens.
 */

import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { Socket } from "node:net";
import test from "node:test";
import {
  allowLocalRegistries,
  setAllowLocalRegistries,
  assemblePassport,
  generateAgentIdentity,
  sampleC1,
  sampleC2,
  SAMPLE_SCRIBE,
  verifyFederatedPassport,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-30T12:00:00.000Z");

/** A passport that names a home registry, so the verifier has a walk to do. */
async function passportHomedAt(home: string): Promise<PassportEnvelope> {
  const subject = generateAgentIdentity();
  const c1 = sampleC1(subject, SAMPLE_SCRIBE, NOW);
  return await assemblePassport({
    subjectDid: subject.did,
    // The home registry goes in the credential's wrapper, which is where `signedHomeRegistry` reads it: a layer-level
    // member is not signed by the layer and is not what the verifier looks at.
    homeRegistry: home,
    layers: [
      { layer: "C1_core_identity", payload: c1, issuerDid: subject.did, issuerRole: "agent", issuerKey: subject.keys.verification },
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, NOW, subject.did),
        issuerDid: subject.did,
        issuerRole: "agent",
        issuerKey: subject.keys.verification,
      },
    ],
    now: NOW,
  });
}

test("a registry that accepts and never answers is abandoned at the verification's deadline", async () => {
  // The anchor is loopback, and the verifier refuses a loopback registry unless it is told this is a local test.
  setAllowLocalRegistries(true);
  const sockets = new Set<Socket>();
  const server = createServer(() => {
    // Accept, read nothing, answer nothing: the shape of the finding.
  });
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const port = (server.address() as { port: number }).port;
  const home = generateAgentIdentity().did;
  try {
    const passport = await passportHomedAt(home);
    const started = Date.now();
    // Either shape is a pass: the run gives up at the deadline and throws with that reason, or the hop it capped
    // fails first and the verdict says which registry it could not reach. What must not happen is the run sitting
    // there for a per-hop timeout per hop.
    let verdict: Awaited<ReturnType<typeof verifyFederatedPassport>> | null = null;
    let thrown: unknown = null;
    try {
      verdict = await verifyFederatedPassport(passport, {
        anchors: [{ did: home, url: `http://127.0.0.1:${port}` }],
        deadlineMs: 400,
        requireHttps: false,
      });
    } catch (error) {
      thrown = error;
    }
    const elapsed = Date.now() - started;
    if (thrown !== null) {
      assert.match(String(thrown), /did not finish within 400ms/);
    } else {
      assert.equal(verdict?.valid, false);
      assert.ok(
        verdict?.checks.some((check) => check.status === "fail" && /reach|chain|answer/i.test(check.detail)),
        `the verdict has to say what it could not reach: ${JSON.stringify(verdict?.checks)}`,
      );
    }
    // The default per-hop timeout is five seconds and there is more than one hop. Anything near that is the bug.
    assert.ok(elapsed < 2000, `the verification took ${elapsed}ms: the deadline did not bound the whole run`);
  } finally {
    allowLocalRegistries();
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("the deadline is a ceiling, not a delay: a verification that finishes is not cut short", async () => {
  const home = generateAgentIdentity().did;
  const passport = await passportHomedAt(home);
  const started = Date.now();
  const result = await verifyFederatedPassport(passport, {
    // An anchor for another registry: nothing names this home, so the walk fails locally and nothing is fetched.
    anchors: [{ did: generateAgentIdentity().did, url: "http://127.0.0.1:1" }],
    deadlineMs: 5000,
    requireHttps: false,
  });
  const elapsed = Date.now() - started;
  assert.equal(result.valid, false);
  assert.ok(elapsed < 1000, `an unreachable home should not wait for the deadline: ${elapsed}ms`);
  assert.ok(
    result.checks.some((check) => check.status === "fail" && /chain|home|reach/i.test(check.id + " " + check.detail)),
    `the verdict has to name the check that failed: ${JSON.stringify(result.checks)}`,
  );
});

test("the deadline aborts the work, not only the waiting", async () => {
  // A timer that rejects leaves the fetch running: the slot is freed and the socket is not. The controller is what
  // closes it, and the server can see the connection go.
  let closed = false;
  let hits = 0;
  const server = createServer((request) => {
    hits += 1;
    // The socket going away is what "the work stopped" looks like from the other end.
    request.socket.on("close", () => {
      closed = true;
    });
    request.on("close", () => {
      closed = true;
    });
    request.on("error", () => {
      closed = true;
    });
    // Accept and never answer.
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const port = (server.address() as { port: number }).port;
  const home = generateAgentIdentity().did;
  try {
    const passport = await passportHomedAt(home);
    // Either shape is the same property: the run ends at its deadline (thrown) or the aborted hop fails first and the
    // verdict says so. What this test is about is the socket.
    try {
      await verifyFederatedPassport(passport, {
        anchors: [{ did: home, url: `http://127.0.0.1:${port}` }],
        deadlineMs: 300,
        requireHttps: false,
      });
    } catch {
      // The deadline fired before the hop reported its failure.
    }
    // Give the abort a moment to reach the server's socket.
    for (let i = 0; i < 40 && !closed; i += 1) await new Promise((resolve) => setTimeout(resolve, 25));
    assert.ok(hits > 0, "the verification never reached the anchor, so this test measured nothing");
    assert.equal(closed, true, "the request was left running after the verification gave up");
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("after the deadline the walk sends nothing more: the refusal ends the requests too", async () => {
  setAllowLocalRegistries(true);
  let hits = 0;
  const sockets = new Set<Socket>();
  const server = createServer((request) => {
    // Every request that arrives is counted, and none is answered: the shape of a registry that accepted and stopped.
    hits += 1;
    request.resume();
  });
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const port = (server.address() as { port: number }).port;
  const home = generateAgentIdentity().did;
  try {
    const passport = await passportHomedAt(home);
    try {
      await verifyFederatedPassport(passport, {
        anchors: [{ did: home, url: `http://127.0.0.1:${port}` }],
        deadlineMs: 400,
        requireHttp: false,
        requireHttps: false,
      } as Parameters<typeof verifyFederatedPassport>[1]);
    } catch {
      // The deadline is a refusal; what it must also be is the end of the work.
    }
    const atRefusal = hits;
    await new Promise((resolve) => setTimeout(resolve, 1500));
    assert.equal(hits, atRefusal, `the walk sent ${hits - atRefusal} more request(s) after the verification was refused`);
  } finally {
    allowLocalRegistries();
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
