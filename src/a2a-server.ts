// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The A2A JSON-RPC binding, written from the specification (A2A 1.0.0).
 *
 * The signed card says who this agent is; this is the endpoint the card points at, so a peer that
 * read the card can act on it. The shapes are the specification's own (`specification/a2a.proto`,
 * the normative source): `SendMessage` takes a `SendMessageRequest` and answers with a `Task` or a
 * `Message`; `GetTask` takes an id and answers with the `Task`.
 *
 * The method names are the specification's operation names as its own SDK sends them over JSON-RPC
 * (`SendMessage`, `GetTask`), not a path-shaped guess.
 *
 * Authentication is the same choice the MCP endpoint makes, for the same reason: a caller here has a
 * DID and a key, so the request is checked as an RFC 9421 HTTP message signature and the DID the
 * signature proves is who the message is from. The card declares it, so a peer reads the requirement
 * before calling rather than after being refused.
 *
 * Error codes are JSON-RPC 2.0's. The specification names A2A-specific errors (`TaskNotFoundError`
 * and the rest); this build returns the standard code for the category and puts the specification's
 * name in the message, rather than inventing a numeric mapping the specification does not state here.
 */

import { createHash } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { AGENT_CARD_PATH, type A2aAgentCard } from "./a2a-card.js";
import { verifyHttpRequest, type HttpMessage } from "./http-signature.js";

export type A2aRole = "ROLE_USER" | "ROLE_AGENT";

export interface A2aPart {
  text?: string;
  raw?: string;
  url?: string;
  data?: unknown;
  media_type?: string;
  filename?: string;
}

export interface A2aMessage {
  message_id: string;
  role: A2aRole;
  parts: A2aPart[];
  context_id?: string;
  task_id?: string;
  reference_task_ids?: string[];
  metadata?: Record<string, unknown>;
}

export type A2aTaskState =
  | "TASK_STATE_SUBMITTED"
  | "TASK_STATE_WORKING"
  | "TASK_STATE_COMPLETED"
  | "TASK_STATE_FAILED"
  | "TASK_STATE_CANCELED"
  | "TASK_STATE_REJECTED"
  | "TASK_STATE_INPUT_REQUIRED"
  | "TASK_STATE_AUTH_REQUIRED";

export interface A2aTask {
  id: string;
  context_id: string;
  status: { state: A2aTaskState; message?: A2aMessage; timestamp?: string };
  artifacts?: Array<{ artifact_id: string; name?: string; parts: A2aPart[] }>;
  history?: A2aMessage[];
  metadata?: Record<string, unknown>;
}

/** What a handler may answer: a direct message, or a task that tracks the work. */
export type A2aSendResult = { message: A2aMessage } | { task: A2aTask };

export interface A2aServerOptions {
  /** Served at `/.well-known/agent-card.json`. */
  card: A2aAgentCard;
  /** Where the JSON-RPC endpoint answers. The card's interface URL should point here. */
  endpointPath?: string;
  /** The key for a `keyid`, as of the instant the signature claims. */
  resolveKey: (keyid: string, created: number) => Record<string, unknown> | null;
  /** The agent's work. `did` is the caller the signature proved. */
  handler: (message: A2aMessage, context: { did: string; now: Date }) => Promise<A2aSendResult>;
  now?: () => Date;
  maxAgeSeconds?: number;
}

const JSONRPC = "2.0";
const PARSE_ERROR = -32700;
const INVALID_REQUEST = -32600;
const METHOD_NOT_FOUND = -32601;
const INVALID_PARAMS = -32602;
const INTERNAL_ERROR = -32603;

function headersOf(request: IncomingMessage): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(request.headers)) {
    if (value === undefined) continue;
    headers[name.toLowerCase()] = Array.isArray(value) ? value.join(", ") : value;
  }
  return headers;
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

function json(response: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  response.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers });
  response.end(JSON.stringify(body));
}

function rpcError(response: ServerResponse, status: number, id: unknown, code: number, message: string): void {
  json(response, status, { jsonrpc: JSONRPC, id: id ?? null, error: { code, message } });
}

/** Whether a value is a message a client may send: the fields the specification marks required. */
function messageProblem(value: unknown): string | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return "message must be an object";
  const message = value as Partial<A2aMessage>;
  if (typeof message.message_id !== "string" || message.message_id === "") return "message.message_id is required";
  if (message.role !== "ROLE_USER") return `a client's message has role ROLE_USER, got ${JSON.stringify(message.role)}`;
  if (!Array.isArray(message.parts) || message.parts.length === 0) return "message.parts is required and non-empty";
  for (const part of message.parts) {
    if (typeof part !== "object" || part === null) return "every part must be an object";
    const keys = ["text", "raw", "url", "data"].filter((key) => (part as Record<string, unknown>)[key] !== undefined);
    if (keys.length !== 1) return "a part carries exactly one of text, raw, url or data";
  }
  return null;
}

/**
 * Build the endpoint.
 *
 * The returned function takes an `IncomingMessage` and a `ServerResponse`, so it can be handed to
 * `http.createServer` or routed to from a server that already exists.
 */
export function createA2aServer(options: A2aServerOptions): (request: IncomingMessage, response: ServerResponse) => Promise<void> {
  const endpointPath = options.endpointPath ?? "/a2a";
  const now = options.now ?? (() => new Date());
  const tasks = new Map<string, A2aTask>();
  // Message ids already handled, by caller. A signed request stays valid for the whole signature window,
  // so without this the same bytes sent twice run the agent's handler twice and make two tasks out of one
  // message (review finding 5). The key carries the caller so one party cannot spend another's id.
  const handled = new Set<string>();
  const cardBody = JSON.stringify(options.card);
  const cardEtag = `"${createHash("sha256").update(cardBody).digest("base64url").slice(0, 32)}"`;

  return async (request: IncomingMessage, response: ServerResponse): Promise<void> => {
    const url = new URL(request.url ?? "/", `http://${request.headers.host ?? "localhost"}`);
    const method = (request.method ?? "GET").toUpperCase();

    if (method === "GET" && url.pathname === AGENT_CARD_PATH) {
      // The specification asks a server to make the card cacheable and to let a client revalidate it
      // rather than download it again, so the ETag is the card's own hash.
      if (request.headers["if-none-match"] === cardEtag) {
        response.writeHead(304, { etag: cardEtag });
        response.end();
        return;
      }
      response.writeHead(200, {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "public, max-age=300",
        etag: cardEtag,
      });
      response.end(cardBody);
      return;
    }

    if (url.pathname !== endpointPath) {
      json(response, 404, { error: `nothing is served at ${url.pathname}` });
      return;
    }
    if (method !== "POST") {
      json(response, 405, { error: `${method} is not a method of this endpoint` }, { allow: "POST" });
      return;
    }

    let raw: Buffer;
    try {
      raw = await readRaw(request);
    } catch (error) {
      json(response, 413, { error: (error as Error).message });
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw.toString("utf8"));
    } catch {
      rpcError(response, 400, null, PARSE_ERROR, "the body is not JSON");
      return;
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      rpcError(response, 400, null, INVALID_REQUEST, "a POST carries one JSON-RPC request");
      return;
    }
    const envelope = parsed as { jsonrpc?: unknown; id?: unknown; method?: unknown; params?: unknown };
    if (envelope.jsonrpc !== JSONRPC || typeof envelope.method !== "string") {
      rpcError(response, 400, envelope.id, INVALID_REQUEST, "the body is not a JSON-RPC 2.0 request");
      return;
    }

    // Who is calling, before what they are asking for.
    const headers = headersOf(request);
    const signed = headers["signature-input"] !== undefined || headers["signature"] !== undefined;
    if (!signed) {
      json(
        response,
        401,
        { jsonrpc: JSONRPC, id: envelope.id ?? null, error: { code: INVALID_REQUEST, message: "this agent answers only signed requests" } },
        { "www-authenticate": 'Signature realm="seshat-a2a", algorithm="ed25519"' },
      );
      return;
    }
    const message: HttpMessage = {
      method,
      url: `http://${headers.host ?? url.host}${url.pathname}${url.search}`,
      headers,
      body: raw.length > 0 ? raw : null,
    };
    const verdict = await verifyHttpRequest(message, {
      required: ["@method", "@path", "@authority"],
      maxAgeSeconds: options.maxAgeSeconds ?? 120,
      now: Math.floor(now().getTime() / 1000),
      resolveKey: options.resolveKey,
    });
    if (!verdict.valid) {
      json(
        response,
        401,
        { jsonrpc: JSONRPC, id: envelope.id ?? null, error: { code: INVALID_REQUEST, message: verdict.errors.join("; ") } },
        { "www-authenticate": 'Signature realm="seshat-a2a", algorithm="ed25519"' },
      );
      return;
    }
    const keyid = verdict.keyid ?? "";
    const hash = keyid.indexOf("#");
    const callerDid = hash === -1 ? keyid : keyid.slice(0, hash);

    if (envelope.method === "SendMessage") {
      const params = (envelope.params ?? {}) as { message?: unknown };
      const problem = messageProblem(params.message);
      if (problem !== null) {
        rpcError(response, 400, envelope.id, INVALID_PARAMS, problem);
        return;
      }
      const incoming = params.message as A2aMessage;
      const replayKey = `${callerDid}\u0000${incoming.message_id}`;
      if (handled.has(replayKey)) {
        rpcError(response, 400, envelope.id, INVALID_REQUEST, `this message was already sent: ${incoming.message_id}`);
        return;
      }
      let result: A2aSendResult;
      try {
        result = await options.handler(incoming, { did: callerDid, now: now() });
      } catch (error) {
        rpcError(response, 500, envelope.id, INTERNAL_ERROR, error instanceof Error ? error.message : "the agent failed");
        return;
      }
      if ("task" in result) tasks.set(result.task.id, result.task);
      // Recorded only after the handler returned: a message that failed changed nothing, and burning its
      // id would stop the caller from trying again.
      handled.add(replayKey);
      json(response, 200, { jsonrpc: JSONRPC, id: envelope.id, result });
      return;
    }

    if (envelope.method === "GetTask") {
      const params = (envelope.params ?? {}) as { id?: unknown };
      if (typeof params.id !== "string" || params.id === "") {
        rpcError(response, 400, envelope.id, INVALID_PARAMS, "GetTask needs the task id");
        return;
      }
      const task = tasks.get(params.id);
      if (task === undefined) {
        // The specification's own name for this is TaskNotFoundError; the code stays JSON-RPC's.
        rpcError(response, 404, envelope.id, INVALID_PARAMS, `TaskNotFoundError: no task with id ${params.id}`);
        return;
      }
      json(response, 200, { jsonrpc: JSONRPC, id: envelope.id, result: task });
      return;
    }

    rpcError(response, 200, envelope.id, METHOD_NOT_FOUND, `${envelope.method} is not a method this agent implements`);
  };
}
