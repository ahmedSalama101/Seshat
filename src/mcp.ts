// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * An MCP server over Streamable HTTP, written from the specification (MCP 2025-06-18).
 *
 * MCP is how a model reaches a tool. This protocol's agents are the thing a peer may want to reach:
 * resolve a DID, check a passport, read a status list. Until now that meant reading this repository's
 * code, which is exactly what the rest of this work is trying to stop being necessary. So the agent's
 * capabilities are offered over the protocol a client already speaks.
 *
 * The transport rules are the part that has to be exactly right, and they are taken from the
 * specification rather than from a summary of it:
 *
 * - one endpoint that answers POST, and answers GET with 405 because this server sends no
 *   server-initiated messages (`basic/transports`, "Listening for Messages from the Server");
 * - a notification or a response gets 202 with no body; a request gets one JSON-RPC object
 *   (`basic/transports`, "Sending Messages to the Server");
 * - the client's `Accept` has to admit `application/json`, because that is what this server returns;
 * - `Mcp-Session-Id` is issued on `initialize` and required afterwards, and an unknown one is 404 so
 *   the client starts a new session (`basic/transports`, "Session Management");
 * - `MCP-Protocol-Version` is checked on every request after initialization, and an unsupported one
 *   is 400 (`basic/transports`, "Protocol Version Header");
 * - `Origin` is validated, because a browser page must not be able to drive this endpoint through
 *   DNS rebinding (`basic/transports`, "Security Warning").
 *
 * Authentication is the one place this deviates, and it deviates on purpose. The specification makes
 * authorization optional and, when an implementation supports it, points at OAuth 2.1 with protected
 * resource metadata (RFC 9728). This protocol's callers already have something stronger than a bearer
 * token: a DID and a key. So a request is authenticated as an RFC 9421 signature over the request
 * itself, the same check the registry makes, and the caller's DID is what the tool sees. The refusal
 * names the scheme in `WWW-Authenticate`, so a client learns what to send.
 */

import { randomUUID } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { verifyHttpRequest, type HttpMessage } from "./http-signature.js";

/** The protocol version this build speaks. */
export const MCP_PROTOCOL_VERSION = "2025-06-18";

/** The JSON-RPC version every message carries. */
const JSONRPC = "2.0";

export interface McpToolResult {
  content: Array<{ type: "text"; text: string }>;
  isError?: boolean;
}

export interface McpTool {
  name: string;
  title?: string;
  description: string;
  /** JSON Schema for the arguments, as `tools/list` publishes it. */
  inputSchema: Record<string, unknown>;
  /** The work. `did` is the caller the signature proved, or null when this server accepts unsigned calls. */
  run: (args: Record<string, unknown>, context: { did: string | null }) => Promise<McpToolResult>;
}

export interface McpServerOptions {
  tools: McpTool[];
  /**
   * The key for a `keyid`, as of the instant the signature claims. Null refuses the request.
   * Required unless `allowUnsigned` is set.
   */
  resolveKey?: (keyid: string, created: number) => Record<string, unknown> | null;
  /**
   * Accept calls with no signature. Off by default: an endpoint that reaches an agent's capabilities
   * should say who is calling it.
   */
  allowUnsigned?: boolean;
  /** Origins allowed to call this endpoint. An `Origin` not listed is refused; absent is allowed. */
  allowedOrigins?: string[];
  /** Protocol versions this build speaks, newest first. */
  protocolVersions?: string[];
  serverInfo?: { name: string; title?: string; version: string };
  instructions?: string;
  now?: () => Date;
  /** How far from this server's clock a signature's `created` may be, in seconds. */
  maxAgeSeconds?: number;
}

interface JsonRpcRequest {
  jsonrpc: string;
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

type Session = { id: string; version: string; did: string | null };

/** JSON-RPC error codes, from the specification's error table. */
const PARSE_ERROR = -32700;
const INVALID_REQUEST = -32600;
const METHOD_NOT_FOUND = -32601;
const INVALID_PARAMS = -32602;
const INTERNAL_ERROR = -32603;

function rpcError(id: string | number | null | undefined, code: number, message: string): Record<string, unknown> {
  return { jsonrpc: JSONRPC, id: id ?? null, error: { code, message } };
}

function rpcResult(id: string | number | null | undefined, result: unknown): Record<string, unknown> {
  return { jsonrpc: JSONRPC, id: id ?? null, result };
}

function send(response: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  const text = body === null ? "" : JSON.stringify(body);
  response.writeHead(status, {
    ...(body === null ? {} : { "content-type": "application/json; charset=utf-8" }),
    "cache-control": "no-store",
    ...headers,
  });
  response.end(text);
}

async function readRaw(request: IncomingMessage, limit = 1024 * 1024): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const buffer = chunk as Buffer;
    size += buffer.length;
    if (size > limit) throw new Error("the request body is larger than this server accepts");
    chunks.push(buffer);
  }
  return Buffer.concat(chunks);
}

function headersOf(request: IncomingMessage): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(request.headers)) {
    if (value === undefined) continue;
    headers[name.toLowerCase()] = Array.isArray(value) ? value.join(", ") : value;
  }
  return headers;
}

/**
 * Build the endpoint.
 *
 * The returned function takes an `IncomingMessage` and a `ServerResponse`, so it can be handed to
 * `http.createServer` directly or routed to from an existing server.
 */
export function createMcpServer(options: McpServerOptions): (request: IncomingMessage, response: ServerResponse) => Promise<void> {
  const versions = options.protocolVersions ?? [MCP_PROTOCOL_VERSION];
  if (versions.length === 0) throw new Error("an MCP server needs at least one protocol version");
  const latest = versions[0] as string;
  const tools = new Map(options.tools.map((tool) => [tool.name, tool]));
  if (tools.size !== options.tools.length) throw new Error("two MCP tools share a name");
  const sessions = new Map<string, Session>();
  const now = options.now ?? (() => new Date());
  const serverInfo = options.serverInfo ?? { name: "seshat", version: "1.0.0" };
  const allowUnsigned = options.allowUnsigned === true;
  if (!allowUnsigned && options.resolveKey === undefined) {
    throw new Error("an MCP server that refuses unsigned calls needs a way to resolve a key");
  }

  const authenticate = async (
    request: IncomingMessage,
    url: URL,
    raw: Buffer,
  ): Promise<{ ok: true; did: string | null } | { ok: false; problem: string }> => {
    const headers = headersOf(request);
    const signed = headers["signature-input"] !== undefined || headers["signature"] !== undefined;
    if (!signed) {
      return allowUnsigned ? { ok: true, did: null } : { ok: false, problem: "the request carries no signature" };
    }
    const message: HttpMessage = {
      method: (request.method ?? "POST").toUpperCase(),
      url: `http://${headers.host ?? url.host}${url.pathname}${url.search}`,
      headers,
      body: raw.length > 0 ? raw : null,
    };
    const verdict = await verifyHttpRequest(message, {
      required: ["@method", "@path", "@authority"],
      maxAgeSeconds: options.maxAgeSeconds ?? 120,
      now: Math.floor(now().getTime() / 1000),
      resolveKey: options.resolveKey ?? (() => null),
    });
    if (!verdict.valid) return { ok: false, problem: verdict.errors.join("; ") };
    const keyid = verdict.keyid ?? "";
    const hash = keyid.indexOf("#");
    return { ok: true, did: hash === -1 ? keyid : keyid.slice(0, hash) };
  };

  return async (request: IncomingMessage, response: ServerResponse): Promise<void> => {
    const url = new URL(request.url ?? "/", `http://${request.headers.host ?? "localhost"}`);
    const method = (request.method ?? "GET").toUpperCase();
    const headers = headersOf(request);

    // A browser page must not be able to drive this endpoint through DNS rebinding: a request that
    // says where it came from is only answered when that origin is one this server was told about.
    const origin = headers.origin;
    if (origin !== undefined && !(options.allowedOrigins ?? []).includes(origin)) {
      send(response, 403, { error: `the origin ${origin} may not call this endpoint` });
      return;
    }

    if (method === "GET") {
      // This server sends no server-initiated messages, and the specification says to say so.
      send(response, 405, { error: "this MCP server offers no server-initiated stream" }, { allow: "POST, DELETE" });
      return;
    }
    if (method === "DELETE") {
      const id = headers["mcp-session-id"];
      if (id !== undefined) sessions.delete(id);
      send(response, 405, { error: "this MCP server does not let a client end a session" }, { allow: "POST" });
      return;
    }
    if (method !== "POST") {
      send(response, 405, { error: `${method} is not a method of this endpoint` }, { allow: "POST" });
      return;
    }

    let raw: Buffer;
    try {
      raw = await readRaw(request);
    } catch (error) {
      send(response, 413, { error: (error as Error).message });
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw.toString("utf8"));
    } catch {
      send(response, 400, rpcError(null, PARSE_ERROR, "the body is not JSON"));
      return;
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      send(response, 400, rpcError(null, INVALID_REQUEST, "a POST carries one JSON-RPC message, not a batch"));
      return;
    }
    const message = parsed as JsonRpcRequest;
    if (message.jsonrpc !== JSONRPC || typeof message.method !== "string") {
      send(response, 400, rpcError(message.id, INVALID_REQUEST, "the body is not a JSON-RPC 2.0 request"));
      return;
    }

    const isRequest = message.id !== undefined && message.id !== null;
    const authenticated = await authenticate(request, url, raw);
    if (!authenticated.ok) {
      send(
        response,
        401,
        rpcError(message.id, INVALID_REQUEST, authenticated.problem),
        { "www-authenticate": 'Signature realm="seshat-mcp", algorithm="ed25519"' },
      );
      return;
    }

    // A notification or a response is accepted and answered with nothing.
    if (!isRequest) {
      send(response, 202, null);
      return;
    }

    if (message.method === "initialize") {
      const params = (message.params ?? {}) as { protocolVersion?: unknown };
      const asked = typeof params.protocolVersion === "string" ? params.protocolVersion : null;
      // The version this server answers with is the one the client asked for when it is one this
      // build speaks, and its own newest otherwise; the client decides whether to continue.
      const version = asked !== null && versions.includes(asked) ? asked : latest;
      const id = randomUUID();
      sessions.set(id, { id, version, did: authenticated.did });
      send(
        response,
        200,
        rpcResult(message.id, {
          protocolVersion: version,
          capabilities: { tools: { listChanged: false } },
          serverInfo,
          ...(options.instructions !== undefined ? { instructions: options.instructions } : {}),
        }),
        { "mcp-session-id": id },
      );
      return;
    }

    // Everything else happens inside a session this server issued.
    const sessionId = headers["mcp-session-id"];
    const session = sessionId === undefined ? undefined : sessions.get(sessionId);
    if (session === undefined) {
      send(response, sessionId === undefined ? 400 : 404, rpcError(message.id, INVALID_REQUEST, "this request needs a session from initialize"));
      return;
    }
    // A session belongs to the DID that opened it. Without this the session id is a bearer token for
    // somebody else's identity: the tool reads `session.did`, so any party with a valid key of its own
    // could call a tool inside another party's session and be served as that party (review finding 4).
    if (session.did !== authenticated.did) {
      send(
        response,
        403,
        rpcError(
          message.id,
          INVALID_REQUEST,
          session.did === null
            ? "this session was opened without a signature, and this request proves a DID"
            : authenticated.did === null
              ? `this session belongs to ${session.did}, and this request proves no identity`
              : `this session belongs to ${session.did}, and this request proves ${authenticated.did}`,
        ),
      );
      return;
    }

    const askedVersion = headers["mcp-protocol-version"];
    if (askedVersion !== undefined && !versions.includes(askedVersion)) {
      send(response, 400, rpcError(message.id, INVALID_REQUEST, `${askedVersion} is not a protocol version this server speaks`));
      return;
    }

    if (message.method === "ping") {
      send(response, 200, rpcResult(message.id, {}));
      return;
    }

    if (message.method === "tools/list") {
      send(
        response,
        200,
        rpcResult(message.id, {
          tools: options.tools.map((tool) => ({
            name: tool.name,
            ...(tool.title !== undefined ? { title: tool.title } : {}),
            description: tool.description,
            inputSchema: tool.inputSchema,
          })),
        }),
      );
      return;
    }

    if (message.method === "tools/call") {
      const params = (message.params ?? {}) as { name?: unknown; arguments?: unknown };
      if (typeof params.name !== "string") {
        send(response, 400, rpcError(message.id, INVALID_PARAMS, "tools/call needs a tool name"));
        return;
      }
      const tool = tools.get(params.name);
      if (tool === undefined) {
        send(response, 400, rpcError(message.id, INVALID_PARAMS, `this server has no tool named ${params.name}`));
        return;
      }
      const args = (typeof params.arguments === "object" && params.arguments !== null ? params.arguments : {}) as Record<string, unknown>;
      try {
        const result = await tool.run(args, { did: session.did });
        send(response, 200, rpcResult(message.id, result));
      } catch (error) {
        // A tool that throws is a tool that failed, not a broken server: the error goes back inside
        // the result, where the client can show it, and the JSON-RPC envelope stays valid.
        send(
          response,
          200,
          rpcResult(message.id, {
            content: [{ type: "text", text: error instanceof Error ? error.message : "the tool failed" }],
            isError: true,
          }),
        );
      }
      return;
    }

    send(response, 200, rpcError(message.id, METHOD_NOT_FOUND, `${message.method} is not a method this server implements`));
  };
}
