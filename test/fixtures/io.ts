// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { execFile, spawn, spawnSync, type ChildProcess, type ExecFileException, type ExecFileOptions, type SpawnOptions, type SpawnSyncOptions } from "node:child_process";
import { once } from "node:events";
import type { Server, Socket } from "node:net";
import { setPupProver, startRegistryServer, type RegistryServerOptions, type RunningRegistry } from "../../src/registry.js";
import { setAllowLocalRegistries } from "../../src/federation.js";

// Every registry the suite starts listens on 127.0.0.1, and a local endpoint is refused by default (F1: a trust list
// must not be able to point a verifier at this machine). The suite opts in once, here, which is the same door the
// command line's --allow-local-registries opens; `test/ssrf.test.ts` holds the refusal itself, with the door shut.
setAllowLocalRegistries(true);
import { PUP_PROOF_PUBLIC_INPUTS, type PupProofVerifier } from "../../src/pup-proof.js";

export const NETWORK_TIMEOUT_MS = 10_000;

/**
 * The prover and the verifier this suite uses unless a test asks for the real ones (R-063).
 *
 * A real proof costs about five seconds of proving and needs the proving system, which is in the `zk` package; a
 * suite that registered every fixture agent that way would run for hours. So the fixture installs a stand-in that
 * carries the right shape - the commitment and the nullifier are computed for real, the proof bytes are not a proof -
 * and a verifier that accepts exactly that shape. What this does not do is test the gate: `test/registry-pup.test.ts`
 * and `zk/test/pup-registration.test.ts` run the real prover and the real verifier against a real register, and they
 * are where the binding is checked. A test that wants the real thing passes `pupProofVerifier` itself.
 */
export const FIXTURE_PUP_PROOF = "fixture-proof";
export const fixturePupProver = async (): Promise<{ proof: string }> => ({
  proof: Buffer.from(FIXTURE_PUP_PROOF).toString("base64"),
});
export const fixturePupVerifier: PupProofVerifier = async ({ proof, publicInputs }) => {
  if (publicInputs.length !== PUP_PROOF_PUBLIC_INPUTS.length) return false;
  return Buffer.from(proof).toString("utf8") === FIXTURE_PUP_PROOF;
};
setPupProver(fixturePupProver, { fixture: true });

/**
 * The ceiling a request in this suite is measured against, stated by the suite rather than inherited.
 *
 * The library's default deadline is five seconds, which is a policy for a client reaching a registry across the
 * internet. A test that starts its own servers on loopback is not that client: on a loaded runner a healthy local
 * server can take longer than a fixed five seconds, and a suite that fails there is measuring the machine. Setting
 * it here, once, means every request in the suite that names no deadline is measured against this number instead.
 */
process.env.SESHAT_HTTP_TIMEOUT_MS ??= String(NETWORK_TIMEOUT_MS);
/**
 * How long a child a test starts may run.
 *
 * The runner's per-test timeout is 45 seconds (`test/runner-timeout.test.ts` holds that number), so a child
 * that never answers has to fail before that or the file is killed with its output still buffered and the log
 * names a file instead of a command. Exported so the wrappers below are the only place the number lives.
 */
export const CLI_TIMEOUT_MS = 30_000;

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
  const starting = startRegistryServer({
    pupProofVerifier: fixturePupVerifier,
    allowFixturePupVerifier: true,
    // The suite drives many registrations through one DID on purpose, and the bound is measured by its own tests
    // (`test/proof-gate.test.ts`), which pass their own numbers and win over this default.
    proofGate: { perKeyMax: 1_000, maxInFlight: 8 },
    ...options,
  });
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
//
// A child that is killed for running past the timeout is a hang, and a hang reported as `null` is the
// thing that made four files fail on three node versions with nothing to point at: the assertion saw
// a null status and said only that null !== 0. Both spawn paths now fail with the command named
// instead, so the next one names what hung rather than leaving a re-run to guess.

/** What a spawn was asked to run, shortened so a failure message stays readable. */
function commandLabel(file: string, args: readonly string[]): string {
  const shown = args
    .map((arg) => (/^[A-Za-z0-9_./:=@-]+$/.test(arg) ? arg : JSON.stringify(arg)))
    .join(" ");
  const line = `${file} ${shown}`.trim();
  return line.length > 200 ? `${line.slice(0, 200)}…` : line;
}

/** The command behind each child, so a timeout can say what hung. */
const childCommands = new WeakMap<ChildProcess, string>();

function killedForTimeout(result: { error?: Error | null; signal?: NodeJS.Signals | null; status?: number | null }): boolean {
  if ((result.error as NodeJS.ErrnoException | null | undefined)?.code === "ETIMEDOUT") return true;
  return result.signal === "SIGKILL" && result.status === null;
}

/** `execFileSync` with the same bound, for the one caller that shells out to git. */
export function execFileSyncForTest(file: string, args: readonly string[], options: SpawnSyncOptions = {}): string {
  const result = spawnSync(file, [...args], { encoding: "utf8", ...options, timeout: options.timeout ?? CLI_TIMEOUT_MS, killSignal: "SIGKILL" });
  if (result.error !== undefined && (result.error as NodeJS.ErrnoException).code === "ETIMEDOUT") {
    throw new Error(`a child did not exit within ${options.timeout ?? CLI_TIMEOUT_MS}ms and was killed: ${commandLabel(file, args)}. A child that outlives its timeout is a hang in the child, not a failed assertion`);
  }
  return String(result.stdout);
}

/**
 * `execFileSyncForTest` for a caller that needs the exit status and stderr as well as stdout.
 *
 * Same bound, same kill signal: a test that asserts a child *refused* something needs the status, and a test that
 * reaches for `spawnSync` itself to get it is a test that starts a child with no ceiling.
 */
export function execFileSyncResultForTest(
  file: string,
  args: readonly string[],
  options: SpawnSyncOptions = {},
): { stdout: string; stderr: string; status: number | null } {
  const result = spawnSync(file, [...args], {
    encoding: "utf8",
    ...options,
    timeout: options.timeout ?? CLI_TIMEOUT_MS,
    killSignal: "SIGKILL",
  });
  if (result.error !== undefined && (result.error as NodeJS.ErrnoException).code === "ETIMEDOUT") {
    throw new Error(
      `a child did not exit within ${options.timeout ?? CLI_TIMEOUT_MS}ms and was killed: ${commandLabel(file, args)}. A child that outlives its timeout is a hang in the child, not a failed assertion`,
    );
  }
  return { stdout: String(result.stdout ?? ""), stderr: String(result.stderr ?? ""), status: result.status };
}

/** `execFile` with the same bound and kill signal, for a caller that needs the asynchronous form. */
export function execFileForTest(
  file: string,
  args: readonly string[],
  options: ExecFileOptions,
  callback: (error: ExecFileException | null, stdout: string, stderr: string) => void,
): void {
  execFile(file, [...args], { ...options, timeout: options?.timeout ?? CLI_TIMEOUT_MS, killSignal: "SIGKILL", encoding: "utf8" }, (error, stdout, stderr) => {
    callback(error, String(stdout), String(stderr));
  });
}

export const spawnForTest = ((file: string, args: readonly string[], options?: SpawnOptions) => {
  const child = spawn(file, args, { ...options, timeout: options?.timeout ?? CLI_TIMEOUT_MS, killSignal: "SIGKILL" });
  childCommands.set(child, commandLabel(file, args));
  return child;
}) as typeof spawn;

export const spawnSyncForTest = ((file: string, args: readonly string[], options?: SpawnSyncOptions) => {
  const result = spawnSync(file, args, { ...options, timeout: options?.timeout ?? CLI_TIMEOUT_MS, killSignal: "SIGKILL" });
  if (killedForTimeout(result)) {
    throw new Error(
      `a spawned child did not exit within ${options?.timeout ?? CLI_TIMEOUT_MS}ms and was killed: ${commandLabel(file, args)}. A child that outlives its timeout is a hang in the child, not a failed assertion - read its stderr above before re-running`,
    );
  }
  return result;
}) as typeof spawnSync;

/** Unlike an exit-only callback, handle spawn errors and children that exited before the waiter. */
export function waitForChildForTest(child: ChildProcess, event: "close" | "exit" = "exit"): Promise<number | null> {
  if (event === "exit" && (child.exitCode !== null || child.signalCode !== null)) return Promise.resolve(child.exitCode);
  const controller = new AbortController();
  const exit = once(child, event, { signal: controller.signal }).then(([code]) => code as number | null);
  const settled = withinTestDeadline(`test child ${event}`, exit, {
    timeoutMs: CLI_TIMEOUT_MS,
    abort: () => { controller.abort(); child.kill("SIGKILL"); },
  });
  return settled.then((code) => {
    if (code === null && child.signalCode === "SIGKILL") {
      throw new Error(
        `a spawned child did not exit within ${CLI_TIMEOUT_MS}ms and was killed: ${childCommands.get(child) ?? "an unnamed command"}. A child that outlives its timeout is a hang in the child, not a failed assertion`,
      );
    }
    return code;
  });
}
