// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * One process: a registry, two agents, and the page a person taps through.
 *
 *   npm run studio            # then open the URL it prints, on the phone or on this machine
 *   npm run studio -- --port 9000 --host 0.0.0.0
 *
 * There is no framework here and no JavaScript in the page. A `node:http` server, a switch on
 * method and path, and forms that post and redirect. That is enough for one person on a phone,
 * and it means the page cannot fail for a reason the server does not also have.
 *
 * It binds 127.0.0.1 unless told otherwise, and it has no accounts and no auth: it is a demo of
 * the protocol, not a deployment of it. Exposing it to a network exposes every key it made.
 */

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { fileURLToPath } from "node:url";
import { renderStudio, renderVerdict } from "./page.js";
import { Studio, StudioRefused, type StudioRailConfig } from "./state.js";
import type { JsonRpcCall } from "../src/index.js";

const DEFAULT_PORT = 8787;
const MAX_BODY_BYTES = 32 * 1024;

export interface StudioServerOptions {
  /** Where the registry's own state goes. One directory per run. */
  dir: string;
  port?: number;
  host?: string;
  /** How this page reaches a chain, when a test supplies a reader instead of an endpoint. */
  rpc?: JsonRpcCall;
  /** The wallet this page may pay from. Null or absent means it has none, and says so. */
  rail?: StudioRailConfig | null;
}

export interface RunningStudio {
  url: string;
  studio: Studio;
  close: () => Promise<void>;
}

function readBody(request: IncomingMessage): Promise<URLSearchParams> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    request.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new StudioRefused("That form was too large to be a form."));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => resolve(new URLSearchParams(Buffer.concat(chunks).toString("utf8"))));
    request.on("error", reject);
  });
}

function send(response: ServerResponse, status: number, body: string, type = "text/html; charset=utf-8"): void {
  response.writeHead(status, {
    "content-type": type,
    "content-length": Buffer.byteLength(body),
    // A local demo that changes on every tap: nothing here is worth caching.
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
  });
  response.end(body);
}

function redirect(response: ServerResponse, location: string): void {
  response.writeHead(303, { location, "cache-control": "no-store" });
  response.end();
}

/** The URL a stranger's link should carry: whatever address this request arrived on. */
function baseUrlFor(request: IncomingMessage, fallbackPort: number): string {
  const host = request.headers.host ?? `127.0.0.1:${fallbackPort}`;
  return `http://${host}`;
}

export async function startStudioServer(options: StudioServerOptions): Promise<RunningStudio> {
  const host = options.host ?? "127.0.0.1";
  let studio = await Studio.open(options.dir, {
    ...(options.rpc ? { rpc: options.rpc } : {}),
    ...(options.rail !== undefined ? { rail: options.rail } : {}),
  });
  let lastError: string | null = null;

  const server = createServer((request, response) => {
    void handle(request, response).catch((error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      process.stderr.write(`studio: ${request.method} ${request.url} failed: ${message}\n`);
      send(response, 500, `<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><body style="font:17px system-ui;padding:24px"><h1>Something broke</h1><p>${message
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")}</p></body>`);
    });
  });

  async function handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const url = new URL(request.url ?? "/", `http://${request.headers.host ?? "127.0.0.1"}`);
    const path = url.pathname;
    const port = (server.address() as { port?: number } | null)?.port ?? options.port ?? DEFAULT_PORT;

    if (request.method === "GET" && path === "/health") {
      send(response, 200, JSON.stringify({ ok: true, registry: studio.registryUrl }), "application/json; charset=utf-8");
      return;
    }

    if (request.method === "GET" && path === "/") {
      const error = lastError;
      lastError = null;
      send(response, 200, renderStudio(await studio.view(baseUrlFor(request, port)), error));
      return;
    }

    if (request.method === "GET" && path.startsWith("/v/")) {
      const token = path.slice(3);
      if (!studio.hasShare(token)) {
        send(response, 404, `<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><body style="font:17px system-ui;padding:24px"><h1>No such link</h1><p>This job was never finished, or the process that made the link has stopped.</p></body>`);
        return;
      }
      send(response, 200, renderVerdict(await studio.verdict()));
      return;
    }

    if (request.method === "POST") {
      // A form on another site could post here while the demo is open. It is a local page with
      // no accounts, but it does hold keys, so a cross-site post is refused rather than trusted.
      const origin = request.headers.origin;
      if (origin && origin !== baseUrlFor(request, port)) {
        send(response, 403, "This form came from another page.");
        return;
      }
      const form = await readBody(request);
      try {
        await act(studio, path, form, baseUrlFor(request, port));
      } catch (error) {
        if (error instanceof StudioRefused) {
          lastError = error.message;
        } else {
          throw error;
        }
      }
      redirect(response, `/#step-${studio.step()}`);
      return;
    }

    send(response, 404, "Not here.");
  }

  async function act(current: Studio, path: string, form: URLSearchParams, baseUrl: string): Promise<void> {
    switch (path) {
      case "/passport":
        await current.createYourPassport();
        return;
      case "/limit":
        await current.issueLimit(form.get("amount") ?? "", (form.get("currency") ?? "EUR").toUpperCase());
        return;
      case "/limit/ask":
        await current.askLimit(form.get("value") ?? "");
        return;
      case "/terms":
        await current.proposeTerms({
          title: form.get("title") ?? "",
          description: form.get("description") ?? "",
          price: form.get("price") ?? "",
          days: form.get("days") ?? "",
        });
        return;
      case "/sign/you":
        await current.signAsYou();
        return;
      case "/sign/them":
        await current.signAsThem();
        return;
      case "/attest":
        await current.attestCompletion();
        return;
      case "/attest/self":
        await current.trySelfAttestation();
        return;
      case "/pay":
        await current.pay();
        return;
      case "/pay/settle":
        await current.settlePayment(form.get("transaction") ?? "");
        return;
      case "/pay/agree":
        await current.countersignPayment();
        return;
      case "/share":
        current.share(baseUrl);
        return;
      case "/new": {
        // A new job is a new registry: the old links stop working, and the page says so.
        await studio.close();
        studio = await Studio.open(options.dir, {
          ...(options.rpc ? { rpc: options.rpc } : {}),
          ...(options.rail !== undefined ? { rail: options.rail } : {}),
        });
        lastError = null;
        return;
      }
      default:
        throw new StudioRefused("There is no such action on this page.");
    }
  }

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? DEFAULT_PORT, host, () => resolve());
  });

  const address = server.address() as { port: number };
  return {
    url: `http://${host}:${address.port}`,
    studio,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await studio.close();
    },
  };
}

const isMain = process.argv[1]?.endsWith("studio/server.js") ?? false;
if (isMain) {
  const argPort = process.argv.indexOf("--port");
  const argHost = process.argv.indexOf("--host");
  const port = argPort > -1 ? Number.parseInt(process.argv[argPort + 1] ?? "", 10) : Number.parseInt(process.env.PORT ?? "", 10) || DEFAULT_PORT;
  const host = argHost > -1 ? process.argv[argHost + 1] : process.env.HOST ?? "127.0.0.1";
  const dir = fileURLToPath(new URL("../../studio-out/", import.meta.url));
  startStudioServer({ dir, port, host })
    .then((running) => {
      process.stdout.write(`\nSeshat studio\n\n  ${running.url}\n\n`);
      process.stdout.write(`  registry: ${running.studio.registryUrl}\n`);
      process.stdout.write(`  keys and state: ${dir}\n`);
      if (host !== "127.0.0.1") {
        process.stdout.write(`  bound to ${host}: anyone who can reach this port can use every key on this page\n`);
      }
      process.stdout.write("\n  Ctrl-C stops it, and everything it made.\n\n");
      const stop = async (): Promise<void> => {
        await running.close();
        process.exit(0);
      };
      process.on("SIGINT", () => void stop());
      process.on("SIGTERM", () => void stop());
    })
    .catch((error: unknown) => {
      process.stderr.write(`studio failed to start: ${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    });
}
