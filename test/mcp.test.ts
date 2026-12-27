// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The MCP endpoint, held against the specification's own rules.
 *
 * Each test names the rule it checks, because the value of this endpoint is that a client written
 * from the specification - not from this repository - can talk to it. The signature scheme is this
 * protocol's own addition; everything else here is the specification's.
 */

import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { AddressInfo } from "node:net";
import test from "node:test";
import { createMcpServer, MCP_PROTOCOL_VERSION, type McpTool } from "../src/mcp.js";
import { generateAgentIdentity, signRfc9421Request, type AgentIdentity } from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const identity: AgentIdentity = generateAgentIdentity();

const tools: McpTool[] = [
  {
    name: "whoami",
    description: "The DID the signature proved.",
    inputSchema: { type: "object", properties: {}, required: [] },
    run: async (_args, context) => ({ content: [{ type: "text", text: context.did ?? "nobody" }] }),
  },
  {
    name: "explode",
    description: "A tool that fails.",
    inputSchema: { type: "object", properties: {}, required: [] },
    run: async () => {
      throw new Error("the tool could not do the thing");
    },
  },
];

async function withServer<T>(options: Partial<Parameters<typeof createMcpServer>[0]> = {}, body: (base: string) => Promise<T>): Promise<T> {
  const handler = createMcpServer({
    tools,
    resolveKey: () => identity.keys.verification.publicKeyJwk as unknown as Record<string, unknown>,
    now: () => NOW,
    ...options,
  });
  const server: Server = createServer((request, response) => {
    void handler(request, response);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  try {
    return await body(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

/** Sign one JSON-RPC message and POST it, returning the response and its headers. */
async function call(
  base: string,
  message: Record<string, unknown>,
  options: { session?: string; headers?: Record<string, string>; signed?: boolean; now?: Date; as?: AgentIdentity } = {},
): Promise<{ status: number; body: unknown; headers: Headers; sent: string }> {
  const sent = JSON.stringify(message);
  const who = options.as ?? identity;
  const signatureHeaders = options.signed === false
    ? {}
    : await signRfc9421Request({
        method: "POST",
        url: `${base}/mcp`,
        body: new TextEncoder().encode(sent),
        signerDid: who.did,
        fragment: who.keys.verification.keyId,
        key: who.keys.verification,
        now: options.now ?? NOW,
      });
  const response = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      ...(options.session !== undefined ? { "mcp-session-id": options.session } : {}),
      ...signatureHeaders,
      ...(options.headers ?? {}),
    },
    body: sent,
  });
  const text = await response.text();
  return { status: response.status, body: text === "" ? null : JSON.parse(text), headers: response.headers, sent };
}

async function initialize(base: string): Promise<string> {
  const answer = await call(base, {
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: "test", version: "1" } },
  });
  assert.equal(answer.status, 200, JSON.stringify(answer.body));
  const session = answer.headers.get("mcp-session-id");
  assert.ok(session !== null, "initialize issues a session");
  return session as string;
}

test("initialize answers with a version, a session and the tools capability", async () => {
  await withServer({}, async (base) => {
    const answer = await call(base, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: "test", version: "1" } },
    });
    assert.equal(answer.status, 200);
    const result = (answer.body as { result: Record<string, unknown> }).result;
    assert.equal(result.protocolVersion, MCP_PROTOCOL_VERSION, "the server answers the version it was asked for");
    assert.deepEqual(result.capabilities, { tools: { listChanged: false } });
    assert.ok(answer.headers.get("mcp-session-id") !== null);
  });
});

test("a version this build does not speak is answered with its own, and the client decides", async () => {
  await withServer({}, async (base) => {
    const answer = await call(base, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "1999-01-01", capabilities: {}, clientInfo: { name: "test", version: "1" } },
    });
    assert.equal(answer.status, 200);
    assert.equal((answer.body as { result: { protocolVersion: string } }).result.protocolVersion, MCP_PROTOCOL_VERSION);
  });
});

test("a request with no signature is refused, and the refusal names the scheme", async () => {
  await withServer({}, async (base) => {
    const answer = await call(base, { jsonrpc: "2.0", id: 1, method: "tools/list" }, { signed: false });
    assert.equal(answer.status, 401);
    assert.match(answer.headers.get("www-authenticate") ?? "", /Signature/);
  });
});

test("a notification is accepted with 202 and no body", async () => {
  await withServer({}, async (base) => {
    const session = await initialize(base);
    const answer = await call(base, { jsonrpc: "2.0", method: "notifications/initialized" }, { session });
    assert.equal(answer.status, 202);
    assert.equal(answer.body, null);
  });
});

test("tools/list publishes each tool with its schema, and tools/call runs it as the caller", async () => {
  await withServer({}, async (base) => {
    const session = await initialize(base);
    const listed = await call(base, { jsonrpc: "2.0", id: 2, method: "tools/list" }, { session });
    assert.equal(listed.status, 200);
    const published = (listed.body as { result: { tools: Array<{ name: string; inputSchema: unknown }> } }).result.tools;
    assert.deepEqual(published.map((tool) => tool.name), ["whoami", "explode"]);
    assert.deepEqual(published[0]?.inputSchema, { type: "object", properties: {}, required: [] });

    const called = await call(base, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "whoami", arguments: {} } }, { session });
    assert.equal(called.status, 200);
    const result = (called.body as { result: { content: Array<{ text: string }>; isError?: boolean } }).result;
    assert.equal(result.content[0]?.text, identity.did, "the tool sees the DID the signature proved, not a claim in the body");
    assert.equal(result.isError, undefined);
  });
});

test("a tool that throws comes back as an error inside a valid result, not as a broken server", async () => {
  await withServer({}, async (base) => {
    const session = await initialize(base);
    const answer = await call(base, { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "explode", arguments: {} } }, { session });
    assert.equal(answer.status, 200);
    const result = (answer.body as { result: { content: Array<{ text: string }>; isError: boolean } }).result;
    assert.equal(result.isError, true);
    assert.match(result.content[0]?.text ?? "", /could not do the thing/);
  });
});

test("an unknown tool is a JSON-RPC invalid-params error", async () => {
  await withServer({}, async (base) => {
    const session = await initialize(base);
    const answer = await call(base, { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "nope", arguments: {} } }, { session });
    assert.equal(answer.status, 400);
    assert.equal((answer.body as { error: { code: number } }).error.code, -32602);
  });
});

test("after initialize, a request without a session is 400 and an unknown one is 404", async () => {
  await withServer({}, async (base) => {
    await initialize(base);
    const without = await call(base, { jsonrpc: "2.0", id: 6, method: "tools/list" });
    assert.equal(without.status, 400);
    const unknown = await call(base, { jsonrpc: "2.0", id: 7, method: "tools/list" }, { session: "not-a-session" });
    assert.equal(unknown.status, 404);
  });
});

test("an unsupported MCP-Protocol-Version header is 400", async () => {
  await withServer({}, async (base) => {
    const session = await initialize(base);
    const answer = await call(
      base,
      { jsonrpc: "2.0", id: 8, method: "tools/list" },
      { session, headers: { "mcp-protocol-version": "2024-01-01" } },
    );
    assert.equal(answer.status, 400);
  });
});

test("GET is 405, because this server sends no server-initiated messages", async () => {
  await withServer({}, async (base) => {
    const response = await fetch(`${base}/mcp`, { method: "GET", headers: { accept: "text/event-stream" } });
    assert.equal(response.status, 405);
  });
});

test("an origin this server was not told about is refused, and one it was is answered", async () => {
  await withServer({ allowedOrigins: ["https://app.example"] }, async (base) => {
    const refused = await call(base, { jsonrpc: "2.0", id: 9, method: "tools/list" }, { signed: false, headers: { origin: "https://evil.example" } });
    assert.equal(refused.status, 403);
    const allowed = await call(base, { jsonrpc: "2.0", id: 10, method: "tools/list" }, { signed: false, headers: { origin: "https://app.example" } });
    assert.notEqual(allowed.status, 403, "the listed origin gets past the origin check");
  });
});

test("a session belongs to the DID that opened it: another party's key cannot use it", async () => {
  // The review's attack: Alice initializes, Bob calls a tool with Alice's session id, and the tool used to
  // see Alice because it reads `session.did` while the request's own signature was thrown away.
  const alice = generateAgentIdentity();
  const bob = generateAgentIdentity();
  const resolver = (kid: string): Record<string, unknown> | null => {
    if (kid.startsWith(`${alice.did}#`)) return alice.keys.verification.publicKeyJwk as unknown as Record<string, unknown>;
    if (kid.startsWith(`${bob.did}#`)) return bob.keys.verification.publicKeyJwk as unknown as Record<string, unknown>;
    return null;
  };
  await withServer({ resolveKey: resolver }, async (base) => {
    const opened = await call(
      base,
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: "alice", version: "1" } } },
      { as: alice },
    );
    assert.equal(opened.status, 200, JSON.stringify(opened.body));
    const session = opened.headers.get("mcp-session-id") as string;
    assert.ok(session);

    // Alice's own call works and the tool sees her.
    const hers = await call(base, { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "whoami", arguments: {} } }, { session, as: alice });
    assert.equal(hers.status, 200, JSON.stringify(hers.body));
    assert.equal((hers.body as { result: { content: { text: string }[] } }).result.content[0]?.text, alice.did);

    // Bob's signed call inside her session is refused, and the tool never runs.
    const his = await call(base, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "whoami", arguments: {} } }, { session, as: bob });
    assert.equal(his.status, 403, JSON.stringify(his.body));
    assert.match(JSON.stringify(his.body), /this session belongs to/);
    assert.equal(JSON.stringify(his.body).includes(alice.did), true, "the refusal names whose session it is");

    // An unsigned call is refused before the session is even looked at, which is the stronger answer:
    // the session is not a bearer token for the party that opened it either.
    const anonymous = await call(base, { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "whoami", arguments: {} } }, { session, signed: false });
    assert.notEqual(anonymous.status, 200, JSON.stringify(anonymous.body));
    assert.match(JSON.stringify(anonymous.body), /no signature/);
  });
});
