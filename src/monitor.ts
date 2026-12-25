// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The monitor: the process that keeps C7 fresh every five minutes (R-093, SPEC §12.57).
 *
 * `src/live-scheduler.ts` is the loop and `src/live-refresh.ts` is the rule about when a layer is due. What
 * neither of them is, is a thing that runs: a deployment needs a process that holds the monitor's key, ticks
 * on a clock, signs each refreshed layer, hands it on, and can be asked what it is doing. This is that
 * process, in the same shape as the reference oracle's server - a library that starts a listener, so a test
 * can run one and an operator can run one.
 *
 * **It signs, and it does not re-issue.** A refreshed C7 is a new credential, and the monitor is the party
 * that may issue it: C7 belongs to a network monitor in the papers' role model. Re-assembling the passport
 * around it is not the monitor's to do - a passport's other layers belong to their own issuers, and the
 * update proof belongs to the subject's assertion key - so the monitor hands the new credential to a
 * `publish` callback and says what it did. An implementation that quietly re-signed other parties' layers
 * would be forging them.
 *
 * **What it reports.** `GET /health` answers liveness and whether the clock halted the loop. `GET /status`
 * answers what the last tick refreshed, what failed, what was skipped, and when the next one is due.
 * `POST /tick` runs one pass, so an operator can drive the loop without waiting and a test can too.
 *
 * What it is not: a deployment. Nothing here decides who runs a monitor, on what host, under what alerting.
 * That is an operator's, and §12.57 says so.
 */

import { createServer, type Server, type ServerResponse } from "node:http";
import { issueLayerCredential } from "./issue.js";
import { PassportError } from "./issue.js";
import { LiveRefreshScheduler, type TickReport } from "./live-scheduler.js";
import { refreshed as applyUpdate, type C7Update } from "./live-refresh.js";
import { observeLiveFeed, type LiveFeedSource } from "./live-feed.js";
import type { AgentKeyPair, C7LiveOperational } from "./types.js";

/** One live layer the monitor keeps fresh. */
export interface MonitorTarget {
  /** What the caller calls it: a DID, an agent name, anything stable. */
  id: string;
  /** The subject the C7 credential is issued to. */
  subject: string;
  /** The layer as it stands. */
  layer: C7LiveOperational;
  /** What the refresh should change. Omitted means the layer is re-stamped with its own figures. */
  update?: C7Update;
  /** The endpoints a monitor reads this agent's live numbers from (R-027). */
  sources?: readonly LiveFeedSource[];
}

export interface MonitorServiceOptions {
  /** The layers to watch, read on every tick so one can be added or dropped while it runs. */
  targets: () => readonly MonitorTarget[];
  /** The monitor's own verification key pair: C7 is its credential to issue, and it signs each refresh. */
  signer: { did: string; key: AgentKeyPair };
  /** Where the refreshed credential goes. The operator's re-registration, a file, a queue. */
  publish: (credential: string, target: MonitorTarget, report: TickReport) => Promise<void> | void;
  /** The clock. Every timestamp comes from here. */
  now?: () => Date;
  /** How often to look for due layers. The window is five minutes; a minute is fine-grained enough. */
  intervalMs?: number;
  /** How long a refreshed C7 credential is valid for. Defaults to the passport's rolling window. */
  validForSeconds?: number;
  /**
   * The fetch a monitor uses to observe a target's published endpoints. Required for a target that carries
   * `sources`: the layer's numbers are then read from the answers, and a target nothing could be observed for
   * is a failed refresh rather than a signed assertion.
   */
  fetch?: (url: string) => Promise<{ status: number; body: string }>;
}

export interface MonitorStatus {
  started_at: string;
  running: boolean;
  /** Why the loop halted on its own, or null. */
  halted: string | null;
  last_tick: { at: string; refreshed: string[]; failed: { id: string; error: string }[]; skipped: string[] } | null;
  /** The last instant any refresh succeeded, per target. */
  last_refreshed: Record<string, string>;
  ticks: number;
  published: number;
}

/** The monitor's own record of what it has done, which is what its status answers. */
export class MonitorService {
  private readonly options: MonitorServiceOptions;
  private readonly scheduler: LiveRefreshScheduler;
  private readonly startedAt: Date;
  private readonly lastRefreshed = new Map<string, string>();
  private lastReport: TickReport | null = null;
  private tickCount = 0;
  private publishedCount = 0;
  private readonly pending = new Map<string, string>();

  constructor(options: MonitorServiceOptions) {
    this.options = options;
    const clock = options.now ?? (() => new Date());
    this.startedAt = clock();
    this.scheduler = new LiveRefreshScheduler({
      targets: () => this.options.targets(),
      now: clock,
      ...(options.intervalMs !== undefined ? { intervalMs: options.intervalMs } : {}),
      refresh: async (target, next) => {
        const known = this.options.targets().find((entry) => entry.id === target.id);
        if (known === undefined) {
          throw new PassportError(`${target.id} was asked for a refresh and is no longer a target: nothing to issue it to`);
        }
        // A target with published sources is observed rather than believed: the layer this monitor signs is
        // the one its own reading produced, and a target nothing answered for is not signed at all.
        let layer = next;
        if (known.sources !== undefined) {
          if (this.options.fetch === undefined) {
            throw new PassportError(`${known.id} publishes live sources and this monitor has no fetch to read them with`);
          }
          const observation = await observeLiveFeed({
            sources: known.sources,
            fetch: this.options.fetch,
            now: clock(),
          });
          if (observation.update === null) {
            throw new PassportError(`${known.id}: ${observation.reason ?? "nothing was observed"}`, [
              ...observation.refused.map((entry) => `${entry.source}: ${entry.reason}`),
            ]);
          }
          layer = applyUpdate(known.layer, { ...(known.update ?? {}), ...observation.update }, clock());
        }
        const credential = await issueLayerCredential({
          layer: "C7_live_operational",
          payload: layer,
          subjectDid: known.subject,
          issuerDid: this.options.signer.did,
          issuerRole: "network-monitor",
          issuerKey: this.options.signer.key,
          now: clock(),
          ...(this.options.validForSeconds !== undefined ? { validForSeconds: this.options.validForSeconds } : {}),
        });
        this.pending.set(target.id, credential);
        return layer;
      },
    });
  }

  /** One pass. Publishes whatever it refreshed, and reports what it did. */
  async tick(at?: Date): Promise<TickReport> {
    const report = await this.scheduler.tick(at);
    this.lastReport = report;
    this.tickCount += 1;
    for (const refreshed of report.refreshed) {
      const target = this.options.targets().find((entry) => entry.id === refreshed.id);
      const credential = this.pending.get(refreshed.id);
      if (target === undefined || credential === undefined) continue;
      this.pending.delete(refreshed.id);
      try {
        await this.options.publish(credential, target, report);
        this.publishedCount += 1;
        this.lastRefreshed.set(refreshed.id, report.at);
      } catch (error) {
        // A publish that throws is a refresh the world did not receive. It is reported, and the loop
        // carries on: one agent's registry being down must not stop the other layers being kept fresh.
        report.failed.push({ id: refreshed.id, error: error instanceof Error ? error.message : String(error) });
        report.refreshed = report.refreshed.filter((entry) => entry.id !== refreshed.id);
      }
    }
    return report;
  }

  start(): void {
    this.scheduler.start();
  }

  stop(): void {
    this.scheduler.stop();
  }

  get halted(): string | null {
    return this.scheduler.halted;
  }

  status(): MonitorStatus {
    return {
      started_at: this.startedAt.toISOString(),
      running: this.halted === null,
      halted: this.halted,
      last_tick:
        this.lastReport === null
          ? null
          : {
              at: this.lastReport.at,
              refreshed: this.lastReport.refreshed.map((entry) => entry.id),
              failed: this.lastReport.failed,
              skipped: this.lastReport.skipped,
            },
      last_refreshed: Object.fromEntries(this.lastRefreshed),
      ticks: this.tickCount,
      published: this.publishedCount,
    };
  }
}

export interface RunningMonitor {
  /** The port the listener took. Zero asks the operating system, and this is the one it gave. */
  port: number;
  url: string;
  service: MonitorService;
  close: () => Promise<void>;
}

function json(response: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body);
  response.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(text) });
  response.end(text);
}

/**
 * Start the monitor's listener.
 *
 * The three routes are the whole surface: liveness, what it has done, and a way to drive one pass. Nothing
 * here takes an action on somebody else's behalf, which is why there is no route that registers a passport.
 */
export async function startMonitor(options: MonitorServiceOptions & { port?: number; host?: string }): Promise<RunningMonitor> {
  if (options.signer.key.role !== "verification") {
    throw new PassportError(`a C7 layer is signed with a verification key, got a ${options.signer.key.role} key`);
  }
  const service = new MonitorService(options);
  const server: Server = createServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://monitor.local");
    const method = request.method ?? "GET";
    if (method === "GET" && url.pathname === "/health") {
      const halted = service.halted;
      json(response, halted === null ? 200 : 503, { status: halted === null ? "ok" : "halted", halted });
      return;
    }
    if (method === "GET" && url.pathname === "/status") {
      json(response, 200, service.status());
      return;
    }
    if (method === "POST" && url.pathname === "/tick") {
      void service
        .tick()
        .then((report) =>
          json(response, 200, {
            at: report.at,
            refreshed: report.refreshed.map((entry) => entry.id),
            failed: report.failed,
            skipped: report.skipped,
          }),
        )
        .catch((error: unknown) => json(response, 500, { error: error instanceof Error ? error.message : String(error) }));
      return;
    }
    json(response, 404, { error: `${method} ${url.pathname} is not a route this monitor serves` });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 0, options.host ?? "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  service.start();
  return {
    port,
    url: `http://${options.host ?? "127.0.0.1"}:${port}`,
    service,
    close: async () => {
      service.stop();
      await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
    },
  };
}
