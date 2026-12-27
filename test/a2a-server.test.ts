// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The A2A JSON-RPC endpoint, held against the shapes the specification defines.
 *
 * A peer that read the signed card should be able to call this agent with nothing but the card and
 * the specification. These tests are written from that side: a real server on a socket, a signed
 * request, and the specification's own field names.
 */

import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { AddressInfo } from "node:net";
import test from "node:test";
import { AGENT_CARD_PATH, signA2aCard, type A2aAgentCard } from "../src/a2a-card.js";
import { createA2aServer, type A2aMessage, type A2aSendResult } from "../src/a2a-server.js";
import { generateAgentIdentity, signRfc9421Request, type AgentIdentity } from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const identity: AgentIdentity = generateAgentIdentity();

const card: A2aAgentCard = signA2aCard(
  {
    name: "Seshat agent",
    description: "Answers a stranger can check.",
    supported_interfaces: [{ url: "https://agent.example/a2a", protocol_binding: "JSONRPC", protocol_version: "1.0" }],
    version: "1.0.0",
    capabilities: { streaming: false },
    default_input_modes: ["text/plain"],
    default_output_modes: ["text/plain"],
    skills: [{ id: "resolve", name: "Resolve", description: "Resolves a DID", tags: ["did"] }],
  },
  {
    signerDid: identity.did,
    fragment: identity.keys.verification.keyId,
    privateKeyJwk: identity.keys.verification.privateKeyJwk as unknown as Record<string, unknown>,
  },
);

const client = generateAgentIdentity();

async function withServer<T>(
  handler: (message: A2aMessage, context: { did: string; now: Date }) => Promise<A2aSendResult>,
  body: (base: string) => Promise<T>,
): Promise<T> {
  const endpoint = createA2aServer({
    card,
    resolveKey: (kid) => (kid.startsWith(`${client.did}#`) ? (client.keys.verification.publicKeyJwk as unknown as Record<string, unknown>) : null),
    handler,
    now: () => NOW,
  });
  const server: Server = createServer((request, response) => {
    void endpoint(request, response);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  try {
    return await body(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

function message(text: string): A2aMessage {
  return { message_id: "m-1", role: "ROLE_USER", parts: [{ text }] };
}

async function send(
  base: string,
  method: string,
  params: Record<string, unknown>,
  options: { signed?: boolean } = {},
): Promise<{ status: number; body: Record<string, unknown>; headers: Headers }> {
  const sent = JSON.stringify({ jsonrpc: "2.0", id: "req-1", method, params });
  const signatureHeaders = options.signed === false
    ? {}
    : await signRfc9421Request({
        method: "POST",
        url: `${base}/a2a`,
        body: new TextEncoder().encode(sent),
        signerDid: client.did,
        fragment: client.keys.verification.keyId,
        key: client.keys.verification,
        now: NOW,
      });
  const response = await fetch(`${base}/a2a`, {
    method: "POST",
    headers: { "content-type": "application/json", ...signatureHeaders },
    body: sent,
  });
  return { status: response.status, body: (await response.json()) as Record<string, unknown>, headers: response.headers };
}

const echo = async (incoming: A2aMessage, context: { did: string }) => ({
  message: {
    message_id: "m-2",
    role: "ROLE_AGENT" as const,
    context_id: incoming.context_id ?? "ctx-1",
    parts: [{ text: `hello from ${context.did}` }],
  },
});

test("the card is served where the specification says, with an ETag a client can revalidate", async () => {
  await withServer(echo, async (base) => {
    const response = await fetch(`${base}${AGENT_CARD_PATH}`);
    assert.equal(response.status, 200);
    assert.match(response.headers.get("content-type") ?? "", /application\/json/);
    const etag = response.headers.get("etag");
    assert.ok(etag !== null, "the card is cacheable and revalidatable");
    const served = (await response.json()) as A2aAgentCard;
    assert.equal(served.name, card.name);
    assert.equal((served.signatures ?? []).length, 1, "the card a client gets is the signed one");

    const again = await fetch(`${base}${AGENT_CARD_PATH}`, { headers: { "if-none-match": etag as string } });
    assert.equal(again.status, 304, "an unchanged card is not downloaded twice");
  });
});

test("SendMessage answers with the agent's message, and the agent knows which DID called", async () => {
  await withServer(echo, async (base) => {
    const answer = await send(base, "SendMessage", { message: message("who are you") });
    assert.equal(answer.status, 200, JSON.stringify(answer.body));
    const result = answer.body.result as { message: A2aMessage };
    assert.equal(result.message.role, "ROLE_AGENT");
    assert.equal(result.message.parts[0]?.text, `hello from ${client.did}`);
  });
});

test("an unsigned SendMessage is refused before the agent is asked to do anything", async () => {
  let called = false;
  await withServer(async (incoming) => {
    called = true;
    return echo(incoming, { did: "nobody" });
  }, async (base) => {
    const answer = await send(base, "SendMessage", { message: message("hi") }, { signed: false });
    assert.equal(answer.status, 401);
    assert.match(answer.headers.get("www-authenticate") ?? "", /Signature/);
    assert.equal(called, false, "the handler never ran");
  });
});

test("a message with the wrong role, or a part with two kinds of content, is invalid params", async () => {
  await withServer(echo, async (base) => {
    const wrongRole = await send(base, "SendMessage", { message: { message_id: "m", role: "ROLE_AGENT", parts: [{ text: "x" }] } });
    assert.equal(wrongRole.status, 400);
    assert.equal((wrongRole.body.error as { code: number }).code, -32602);

    const twoKinds = await send(base, "SendMessage", { message: { message_id: "m", role: "ROLE_USER", parts: [{ text: "x", url: "https://example" }] } });
    assert.equal(twoKinds.status, 400);
    assert.match((twoKinds.body.error as { message: string }).message, /exactly one of text, raw, url or data/);
  });
});

test("GetTask answers with the task a previous message created, and names TaskNotFoundError otherwise", async () => {
  await withServer(async (incoming) => ({
    task: {
      id: "task-1",
      context_id: incoming.context_id ?? "ctx-1",
      status: { state: "TASK_STATE_COMPLETED" as const, timestamp: NOW.toISOString() },
      history: [incoming],
    },
  }), async (base) => {
    const created = await send(base, "SendMessage", { message: message("do the thing") });
    assert.equal(created.status, 200, JSON.stringify(created.body));
    assert.equal((created.body.result as { task: { id: string } }).task.id, "task-1");

    const fetched = await send(base, "GetTask", { id: "task-1" });
    assert.equal(fetched.status, 200);
    assert.equal((fetched.body.result as { status: { state: string } }).status.state, "TASK_STATE_COMPLETED");

    const missing = await send(base, "GetTask", { id: "task-404" });
    assert.equal(missing.status, 404);
    assert.match((missing.body.error as { message: string }).message, /TaskNotFoundError/);
  });
});

test("a method this agent does not implement is method-not-found, not a crash", async () => {
  await withServer(echo, async (base) => {
    const answer = await send(base, "CancelTask", { id: "task-1" });
    assert.equal((answer.body.error as { code: number }).code, -32601);
  });
});

test("the same signed SendMessage twice runs the agent once", async () => {
  // The review's attack: a signed request stays valid for the whole signature window, so the same bytes
  // sent twice used to run the handler twice and create two tasks out of one message.
  let runs = 0;
  await withServer(
    async () => {
      runs += 1;
      return { task: { id: `t-${runs}`, context_id: "c-1", status: { state: "TASK_STATE_SUBMITTED" as const } } };
    },
    async (base) => {
      const first = await send(base, "SendMessage", { message: message("who are you") });
      assert.equal(first.status, 200, JSON.stringify(first.body));
      const replayed = await send(base, "SendMessage", { message: message("who are you") });
      assert.equal(replayed.status, 400, JSON.stringify(replayed.body));
      assert.match(JSON.stringify(replayed.body), /already sent/);
      assert.equal(runs, 1, "the agent's handler ran twice for one message");
    },
  );
});

test("another message id is a different message", async () => {
  let runs = 0;
  await withServer(
    async () => {
      runs += 1;
      return { task: { id: `t-${runs}`, context_id: "c-1", status: { state: "TASK_STATE_SUBMITTED" as const } } };
    },
    async (base) => {
      assert.equal((await send(base, "SendMessage", { message: message("one") })).status, 200);
      const other = { ...message("two"), message_id: "m-2" };
      assert.equal((await send(base, "SendMessage", { message: other })).status, 200);
      assert.equal(runs, 2, "a different message id is a different message");
    },
  );
});
