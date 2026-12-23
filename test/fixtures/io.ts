// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { spawn, spawnSync, type ChildProcess, type SpawnOptions, type SpawnSyncOptions } from "node:child_process";
import { once } from "node:events";
import type { Server, Socket } from "node:net";
import { startRegistryServer, type RegistryServerOptions, type RunningRegistry } from "../../src/registry.js";

export const NETWORK_TIMEOUT_MS = 10_000;
const CLI_TIMEOUT_MS = 30_000;

/** Bound the whole fetch, including reading its response body. Keep any caller's shorter signal. */
export async function fetchForTest(input: string | URL | Request, init?: RequestInit, timeoutMs = NETWORK_TIMEOUT_MS): Promise<Response> {
  const controller = new AbortController();
  const caller = init?.signal ?? (input instanceof Request ? input.signal : null);
  if (caller?.aborted) throw caller.reason;
  const relay = () => controller.abort(caller?.reason);
  caller?.addEventListener("abort", relay, { once: true });
  // Keep a strong reference to the controller until the deadline. Under load on Node 20 an
  // unreferenced timeout signal composed through fetch could disappear before firing.
  const timer = setTimeout(() => {
    caller?.removeEventListener("abort", relay);
    controller.abort(new DOMException(`test fetch timed out after ${timeoutMs}ms`, "TimeoutError"));
  }, timeoutMs).unref();
  const aborted = new Promise<never>((_, reject) => {
    controller.signal.addEventListener("abort", () => reject(controller.signal.reason), { once: true });
  });
  try {
    // Do not rely on fetch settling before headers if its abort handling stalls.
    return await Promise.race([fetch(input, { ...init, signal: controller.signal }), aborted]);
  } catch (error) {
    clearTimeout(timer);
    caller?.removeEventListener("abort", relay);
    throw error;
  }
}

/** Give callback and event waits a named deadline, and optionally clean up the work they started. */
export function withinTestDeadline<T>(
  description: string,
  work: Promise<T>,
  options: { timeoutMs?: number; abort?: () => void } = {},
): Promise<T> {
  const timeoutMs = options.timeoutMs ?? NETWORK_TIMEOUT_MS;
  const deadline = AbortSignal.timeout(timeoutMs);
  return new Promise<T>((resolve, reject) => {
    const abort = () => {
      reject(new Error(`${description} timed out after ${timeoutMs}ms`));
      options.abort?.();
    };
    deadline.addEventListener("abort", abort, { once: true });
    void work.then(resolve, reject).finally(() => deadline.removeEventListener("abort", abort));
  });
}

const sockets = new WeakMap<Server, Set<Socket>>();

/**
 * Every server `listenForTest` started and has not seen close.
 *
 * A test file whose last act leaves a listening socket behind finishes its tests and then does not
 * exit, which the runner reports as the whole file timing out - the symptom node 20 showed twice in
 * CI. Tracking them lets a file close what it opened in `after()` and name it if it was still open,
 * rather than leaving the next run to guess.
 */
const openServers = new Set<Server>();

/** Close anything `listenForTest` started that is still listening, and return their descriptions. */
export async function closeLeakedTestServers(): Promise<string[]> {
  const leaked: string[] = [];
  for (const server of [...openServers]) {
    const address = server.address();
    const where = typeof address === "object" && address ? `:${address.port}` : "";
    leaked.push(`a test server${where} was still listening`);
    await closeServerForTest(server).catch(() => undefined);
  }
  return leaked;
}

/**
 * Sockets and servers this process still holds open.
 *
 * A file whose tests all pass and which then does not exit is holding a handle, and the runner
 * reports that as the whole file timing out after two minutes with nothing to point at. Asking the
 * process what it is still holding turns that silence into a named list, which is what a fix needs
 * and what a re-run never gives you. Only network handles are listed: the runner's own timers and
 * streams are not this fixture's business.
 */
export function openNetworkHandles(): string[] {
  return process.getActiveResourcesInfo().filter((type) => /^(TCPServerWrap|TCPSocketWrap|TCPWrap)$/.test(type));
}

type TestServer = Server & { closeIdleConnections?: () => void; closeAllConnections?: () => void };

function disconnect(server: TestServer): void {
  server.closeAllConnections?.();
  for (const socket of sockets.get(server) ?? []) socket.destroy();
}

export async function listenForTest(server: TestServer): Promise<void> {
  const connected = new Set<Socket>();
  sockets.set(server, connected);
  server.on("connection", (socket: Socket) => {
    connected.add(socket);
    socket.once("close", () => connected.delete(socket));
  });
  const controller = new AbortController();
  const listening = once(server, "listening", { signal: controller.signal });
  server.listen({ port: 0, host: "127.0.0.1", signal: controller.signal });
  await withinTestDeadline("test server listen", listening, { abort: () => controller.abort() });
  openServers.add(server);
  server.once("close", () => openServers.delete(server));
}

export function closeServerForTest(server: TestServer): Promise<void> {
  const closing = new Promise<void>((resolve, reject) => {
    server.close((error) => {
      if (error && (error as NodeJS.ErrnoException).code !== "ERR_SERVER_NOT_RUNNING") reject(error);
      else resolve();
    });
    server.closeIdleConnections?.();
    disconnect(server);
  });
  return withinTestDeadline("test server close", closing, { abort: () => disconnect(server) });
}

export async function startRegistryForTest(options: RegistryServerOptions): Promise<RunningRegistry> {
  const starting = startRegistryServer(options);
  let registry: RunningRegistry;
  try {
    registry = await withinTestDeadline("test registry start", starting);
  } catch (error) {
    // If an asynchronous fixture start returns after the deadline, do not leave its sockets open.
    void starting.then((late) => late.close({ timeoutMs: NETWORK_TIMEOUT_MS }), () => undefined).catch(() => undefined);
    throw error;
  }
  const close = registry.close.bind(registry);
  registry.close = (options) => withinTestDeadline("test registry close", close(options));
  return registry;
}

// These fixtures invoke Node directly. Make their timeout terminate a stuck child rather than
// waiting for an unresponsive SIGTERM handler. Preserve stdout and stderr overloads for callers.
export const spawnForTest = ((file: string, args: readonly string[], options?: SpawnOptions) =>
  spawn(file, args, { ...options, timeout: options?.timeout ?? CLI_TIMEOUT_MS, killSignal: "SIGKILL" })) as typeof spawn;

export const spawnSyncForTest = ((file: string, args: readonly string[], options?: SpawnSyncOptions) =>
  spawnSync(file, args, { ...options, timeout: options?.timeout ?? CLI_TIMEOUT_MS, killSignal: "SIGKILL" })) as typeof spawnSync;

/** Unlike an exit-only callback, handle spawn errors and children that exited before the waiter. */
export function waitForChildForTest(child: ChildProcess, event: "close" | "exit" = "exit"): Promise<number | null> {
  if (event === "exit" && (child.exitCode !== null || child.signalCode !== null)) return Promise.resolve(child.exitCode);
  const controller = new AbortController();
  const exit = once(child, event, { signal: controller.signal }).then(([code]) => code as number | null);
  return withinTestDeadline(`test child ${event}`, exit, {
    timeoutMs: CLI_TIMEOUT_MS,
    abort: () => { controller.abort(); child.kill("SIGKILL"); },
  });
}
