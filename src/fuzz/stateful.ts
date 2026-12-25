// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The stateful fuzzer: one live registry, a random sequence of operations, and four invariants
 * checked after every step.
 *
 * The eleventh pass ended with the reviewer's own account of what a review of this kind is blind
 * to: it finds defects that have an accuser, and it cannot find properties nobody wrote down,
 * two-party state, trust inputs taken as given, or a mechanism that is simply absent. Every finding
 * from passes nine, ten and eleven is a violation of one of four invariants, and each of those is
 * checkable against a running registry:
 *
 *   1. A retired or revoked key never authorises anything dated after the instant it stopped.
 *   2. A record never moves backwards: its archive keeps every key, and no retirement, revocation,
 *      registration instant or deactivation is undone or pushed later.
 *   3. A claim about a DID is evidence only when that DID signed it, for the registry making it.
 *   4. A revocation is never undone.
 *
 * The sequence is seeded. A failure reports the seed, the step that broke and the whole path to it,
 * because a fuzzer that says "invariant 2 failed" is a fuzzer nobody can act on: `--seed` and
 * `--steps` replay it exactly.
 */

import type { PupProofVerifier } from "../pup-proof.js";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { keyRefusal } from "../identity.js";
import { readFileSync } from "node:fs";

import {
  assemblePassport,
  didDocumentForRegistration,
  generateAgentIdentity,
  renewPassport,
  registryEndpoint,
  registrationPossession,
  rotateKey,
  sampleC1,
  SAMPLE_SCRIBE,
  startRegistryServer,
  statusEntry,
  backupRegistryDirectory,
  decodeLayerCredential,
  decodeBitstring,
  bitAt,
  restoreRegistryBackup,
  verifyEquivocationProof,
  RegistryClient,
  type AgentIdentity,
  type C1CoreIdentity,
  type PassportEnvelope,
  type RegistryRecord,
  type RunningRegistry,
} from "../index.js";

/** One step of the sequence, with what it did, kept so a failure can be replayed by hand. */
export interface FuzzStep {
  index: number;
  op: string;
  detail: string;
  /** The operation's answer, when it had one worth reading. */
  status?: number;
  /**
   * Why the registry refused it, when it did. A hostile op that is refused has to say which rule
   * refused it, or a reader of the run cannot tell "rejected" from "never landed" (eleventh pass).
   */
  refused?: string;
}

/** The rule a refusal names, short enough to sit in a step line. */
function refusalOf(body: unknown): string {
  const error = (body as { error?: unknown } | null)?.error;
  if (typeof error !== "string") return "refused with no message";
  const first = error.split(": ").slice(1).join(": ") || error;
  return first.length > 160 ? `${first.slice(0, 157)}...` : first;
}

/** What broke, where, and the path that led to it. */
export interface FuzzFailure {
  seed: number;
  step: number;
  invariant: string;
  message: string;
  history: FuzzStep[];
}

export interface FuzzOptions {
  seed: number;
  steps: number;
  /** Where the registry keeps its state. A temporary directory when omitted. */
  dir?: string;
  now?: Date;
  /** Called after every step, for a caller that wants to watch. */
  onStep?: (step: FuzzStep) => void;
  /** The verifier the registry checks a proof of unique possession with (R-063). */
  pupProofVerifier?: PupProofVerifier;
  /** Set with `pupProofVerifier` by a test harness: a stand-in verifier is refused in production. */
  allowFixturePupVerifier?: boolean;
}

export interface FuzzResult {
  seed: number;
  steps: FuzzStep[];
  failures: FuzzFailure[];
}

/** A small deterministic generator: the whole sequence follows from the seed. */
function generator(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface Subject {
  identity: AgentIdentity;
  c1: C1CoreIdentity;
  passport: PassportEnvelope;
  index: number;
  /** True once the registry holds a record for this DID. */
  registered: boolean;
  retired: { keyId: string; at: string }[];
  revoked: { keyId: string; at: string } | null;
  /** False once the DID is revoked or deactivated: nothing more can happen to it. */
  alive: boolean;
}

const HOUR = 60 * 60 * 1000;

/** Every check the four invariants make, against one record and the subject it belongs to. */
function checkInvariants(options: {
  subject: Subject;
  before: RegistryRecord | null;
  after: RegistryRecord | null;
  served: { possession?: unknown; home_registry?: unknown; credentials_hash?: unknown; passport_hash?: unknown; kind?: unknown; issuer_role?: unknown; did_document_hash?: unknown } | null;
  registryDid: string;
  step: number;
  now: Date;
}): { invariant: string; message: string } | null {
  const { subject, before, after, served, registryDid } = options;

  // 1. A retired or revoked key never authorises anything dated after the instant it stopped.
  const card = after?.c1_credential ?? subject.passport.credentials.C1_core_identity;
  const archiveOf = (record: RegistryRecord | null) => {
    if (record === null) return [];
    try {
      return (decodeLayerCredential(record.c1_credential).layer as C1CoreIdentity).key_archive;
    } catch {
      return [];
    }
  };
  for (const retirement of subject.retired) {
    const later = new Date(Date.parse(retirement.at) + 1000);
    const c1 = (() => {
      try {
        return JSON.parse(Buffer.from(String(card).split(".")[1] as string, "base64url").toString("utf8")) as C1CoreIdentity;
      } catch {
        return subject.c1;
      }
    })();
    const refusal = keyRefusal(c1, retirement.keyId, { at: later });
    if (refusal === null) {
      return {
        invariant: "1 a retired key authorises nothing after its retirement",
        message: `${retirement.keyId} was retired at ${retirement.at} and still resolves at ${later.toISOString()}`,
      };
    }
  }
  if (before !== null && after !== null) {
    // 2. A record never moves backwards.
    if (before.registered_at !== after.registered_at && after.registered_at < before.registered_at) {
      return {
        invariant: "2 a record never moves backwards",
        message: `registered_at moved from ${before.registered_at} to ${after.registered_at}`,
      };
    }
    for (const held of archiveOf(before)) {
      const now = archiveOf(after).find((entry) => entry.key_id === held.key_id);
      if (now === undefined) {
        return { invariant: "2 a record never moves backwards", message: `the archive dropped ${held.key_id}` };
      }
      if (now.public_key_multibase !== held.public_key_multibase) {
        return {
          invariant: "2 a record never moves backwards",
          message: `${held.key_id} changed material from ${held.public_key_multibase} to ${now.public_key_multibase}`,
        };
      }
      if (held.active_until !== null && held.active_until !== undefined) {
        if (now.active_until === null || now.active_until === undefined) {
          return {
            invariant: "2 a record never moves backwards",
            message: `${held.key_id} was retired at ${held.active_until} and is current again`,
          };
        }
        if (Date.parse(now.active_until) > Date.parse(held.active_until)) {
          return {
            invariant: "2 a record never moves backwards",
            message: `${held.key_id}'s retirement moved from ${held.active_until} to ${now.active_until}`,
          };
        }
      }
      if (held.revoked_at !== null && held.revoked_at !== undefined) {
        if (now.revoked_at === null || now.revoked_at === undefined) {
          return {
            invariant: "4 a revocation is never undone",
            message: `${held.key_id} was revoked at ${held.revoked_at} and is not revoked now`,
          };
        }
        if (Date.parse(now.revoked_at) > Date.parse(held.revoked_at)) {
          return {
            invariant: "4 a revocation is never undone",
            message: `${held.key_id}'s revocation moved from ${held.revoked_at} to ${now.revoked_at}`,
          };
        }
      }
    }
    if (before.revoked && !after.revoked) {
      return { invariant: "4 a revocation is never undone", message: "the record went from revoked to not revoked" };
    }
    if (before.deactivated && !after.deactivated) {
      return { invariant: "2 a record never moves backwards", message: "the record went from deactivated to active" };
    }
    if (before.revoked_at !== null && before.revoked_at !== undefined) {
      if (after.revoked_at === null || after.revoked_at === undefined || Date.parse(after.revoked_at) > Date.parse(before.revoked_at)) {
        return {
          invariant: "4 a revocation is never undone",
          message: `the record's revocation moved from ${before.revoked_at} to ${String(after.revoked_at)}`,
        };
      }
    }
  }

  // 2b. The record's card is an archive the resolvers can read: one key per id, one current key
  // per role. A record holding a card that names one id twice reads two ways in the field that
  // decides which key a signature is checked against (tenth and eleventh passes).
  if (after !== null) {
    const archive = archiveOf(after);
    const ids = new Map<string, number>();
    for (const entry of archive) {
      const seen = (ids.get(entry.key_id) ?? 0) + 1;
      ids.set(entry.key_id, seen);
      if (seen > 1) {
        return {
          invariant: "2b a record's card names one key per id, and one current key per role",
          message: `${entry.key_id} appears ${seen} times in the record's archive`,
        };
      }
    }
    const currentByRole = new Map<string, number>();
    for (const entry of archive) {
      if (entry.active_until !== null && entry.active_until !== undefined) continue;
      if (entry.revoked_at !== null && entry.revoked_at !== undefined) continue;
      const seen = (currentByRole.get(entry.role) ?? 0) + 1;
      currentByRole.set(entry.role, seen);
      if (seen > 1) {
        return {
          invariant: "2b a record's card names one key per id, and one current key per role",
          message: `${entry.role} has ${seen} current keys in the record's archive`,
        };
      }
    }
  }

  // 3. A claim about a DID is evidence only when that DID signed it, for this registry.
  if (served !== null && after !== null && typeof served.possession === "string" && served.possession !== "") {
    const parts = served.possession.split(".");
    let statement: Record<string, unknown>;
    try {
      statement = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as Record<string, unknown>;
    } catch {
      return { invariant: "3 a claim is evidence only if the DID signed it, for this registry", message: "the served possession is unreadable" };
    }
    if (statement.home_registry !== registryDid) {
      return {
        invariant: "3 a claim is evidence only if the DID signed it, for this registry",
        message: `the record's possession names ${String(statement.home_registry)}, not ${registryDid}`,
      };
    }
    if (statement.credentials_hash !== after.credentials_hash) {
      return {
        invariant: "3 a claim is evidence only if the DID signed it, for this registry",
        message: "the possession does not commit to the record's credentials hash",
      };
    }
    if (statement.passport_hash !== after.passport_hash) {
      return {
        invariant: "3 a claim is evidence only if the DID signed it, for this registry",
        message: "the possession does not commit to the record's passport hash",
      };
    }
    if (statement.kind !== after.kind) {
      return {
        invariant: "3 a claim is evidence only if the DID signed it, for this registry",
        message: `the possession names kind ${String(statement.kind)}, the record says ${after.kind}`,
      };
    }
  }

  void options.step;
  void options.now;
  void verifyEquivocationProof;
  void registrationPossession;
  void registryEndpoint;
  return null;
}

/** Run one seeded sequence against one live registry, and stop at the first invariant broken. */
export async function runStatefulFuzz(options: FuzzOptions): Promise<FuzzResult> {
  const now = options.now ?? new Date();
  const dir = options.dir ?? mkdtempSync(join(tmpdir(), "seshat-fuzz-"));
  const owns = options.dir === undefined;
  // Reassignable, because the restore op stops the registry, restores over its directory and starts
  // a new one: every op has to read the server that is live now, not the one live when the run began.
  // The fuzz run registers agents, so the registry needs the proof verifier and a rate limit wide enough that the
  // run is measuring the protocol rather than the limiter: a fuzz sequence is not a stranger knocking.
  const serverOptions = {
    dir,
    port: 0,
    now: () => now,
    ...(options.pupProofVerifier === undefined ? {} : { pupProofVerifier: options.pupProofVerifier }),
    ...(options.allowFixturePupVerifier === undefined ? {} : { allowFixturePupVerifier: options.allowFixturePupVerifier }),
    rateLimit: { max: 1_000_000, windowMs: 1_000 },
  };
  let registry = await startRegistryServer(serverOptions);
  let client = new RegistryClient(registry.url);
  const random = generator(options.seed);
  const steps: FuzzStep[] = [];
  const failures: FuzzFailure[] = [];
  const subjects: Subject[] = [];
  /** DIDs that only ever reserve a bit, so the reservation path is exercised on its own. */
  const bystanders: { did: string; index: number; identity: AgentIdentity }[] = [];
  /** The last status list read, so a serial that goes backwards or a bit that clears is caught. */
  let lastList: { serial: number | null; set: Set<number> } | null = null;

  const pick = <T>(items: T[]): T => items[Math.floor(random() * items.length)] as T;

  // The record as the store holds it, which is where the archive lives. The HTTP answer is read
  // separately, for the invariant about what a verifier is actually served.
  const fetchRecord = (did: string): RegistryRecord | null => registry.store.get(did);
  const fetchServed = async (did: string) => {
    const response = await fetch(`${registry.url}/registry/${encodeURIComponent(did)}`);
    if (response.status !== 200) return null;
    return (await response.json()) as { possession?: string | null };
  };

  try {
    for (let index = 0; index < options.steps; index += 1) {
      const step: FuzzStep = { index, op: "none", detail: "" };
      let subject: Subject;
      // The restore op: a registration in flight, a backup taken while the writer may hold the lock,
      // the registry stopped, that backup restored over the directory, the registry restarted, and
      // the invariants asserted against the backup afterwards. The ordinary before/after comparison
      // is skipped for this step - a restore rolls the registry back on purpose, so "never moves
      // backwards" would fire on the operation working correctly - and the check is against the
      // backup instead.
      if (random() < 0.12 && subjects.some((candidate) => candidate.registered)) {
        const step: FuzzStep = { index, op: "restore", detail: "" };
        // A registration in flight, of a DID the registry has never held: it is the write that makes
        // the backup and the directory different, which is what the check after the restart needs.
        const fresh = generateAgentIdentity();
        const reserved = await client.reserve(fresh.did, { identity: fresh });
        const slot = reserved.body.status_list_index as number;
        const freshPassport = await assemblePassport({
          subjectDid: fresh.did,
          now,
          homeRegistry: registry.registryDid,
          layers: [
            {
              layer: "C1_core_identity",
              payload: sampleC1(fresh, SAMPLE_SCRIBE, now),
              issuerDid: fresh.did,
              issuerRole: "agent",
              issuerKey: fresh.keys.verification,
              credentialStatus: statusEntry(registry.listId, slot),
            },
          ],
        });
        const document = await didDocumentForRegistration(freshPassport, fresh, now);
        const inFlight = client.register({
          passport: freshPassport,
          didDocument: document,
          identity: fresh,
        });
        let backup: ReturnType<typeof backupRegistryDirectory> | null = null;
        let refused = "";
        try {
          backup = backupRegistryDirectory(dir);
        } catch (error) {
          refused = error instanceof Error ? error.message : "?";
        }
        const settled = await inFlight.then(
          (answer) => `in-flight registration ${answer.status}`,
          (error: unknown) => `in-flight registration threw: ${error instanceof Error ? error.message : "?"}`,
        );
        // Before stopping it, try the restore the runbook forbids: a restore over a directory a live
        // registry is serving has to be refused, or the registry keeps answering from the state in
        // memory while the disk says something else. This is the guard, not a nicety.
        if (backup !== null) {
          let liveRefusal = "";
          try {
            await restoreRegistryBackup(backup, dir, { force: true });
          } catch (error) {
            liveRefusal = error instanceof Error ? error.message : "?";
          }
          if (liveRefusal === "") {
            failures.push({
              seed: options.seed,
              step: index,
              invariant: "6b a restore over a live registry is refused",
              message: `${dir} is being served and the restore did not refuse it`,
              history: [...steps, { ...step, op: "restore under a live registry" }],
            });
            break;
          }
          step.refused = liveRefusal;
        }
        await registry.close({ timeoutMs: 2000 });
        if (backup === null) {
          // The backup could not be taken under the writer's lock, which is the answer the runbook
          // gives: the step says so and the run carries on from the directory as it stands.
          step.detail = `no backup: ${refused}`;
          registry = await startRegistryServer(serverOptions);
          client = new RegistryClient(registry.url);
          steps.push(step);
          options.onStep?.(step);
          continue;
        }
        const expectedDid = backup.registry_did;
        try {
          await restoreRegistryBackup(backup, dir, { force: true });
        } catch (error) {
          // A restore that throws is a step, not the end of the run: an op that cannot complete has
          // to be reported the way a refusal is, or a real defect reads as a broken fuzzer.
          step.detail = `${settled}; restore threw: ${error instanceof Error ? error.message : "?"}`;
          registry = await startRegistryServer(serverOptions);
          client = new RegistryClient(registry.url);
          steps.push(step);
          options.onStep?.(step);
          continue;
        }
        registry = await startRegistryServer(serverOptions);
        client = new RegistryClient(registry.url);
        const afterRestart = registry.store.all();
        const backed = JSON.parse(
          Buffer.from(
            backup.files.find((file) => file.name === "registry.json")?.data ?? "",
            "base64",
          ).toString("utf8"),
        ) as { records?: Record<string, { credentials_hash: string }> };
        const expected = backed.records ?? {};
        step.detail = `${settled}; restored ${Object.keys(expected).length} record(s)`;
        const brokenRestore =
          registry.registryDid !== expectedDid
            ? `the registry came back as ${registry.registryDid}, the backup was ${expectedDid}`
            : Object.entries(expected).find(
                ([did, record]) => afterRestart.find((held) => held.did === did)?.credentials_hash !== record.credentials_hash,
              ) !== undefined
              ? `a record in the backup is not the record that came back: ${String(
                  Object.entries(expected).find(
                    ([did, record]) => afterRestart.find((held) => held.did === did)?.credentials_hash !== record.credentials_hash,
                  )?.[0],
                )}`
              : afterRestart.find((held) => expected[held.did] === undefined) !== undefined
                ? `the registry holds ${String(afterRestart.find((held) => expected[held.did] === undefined)?.did)}, which the backup did not`
                : null;
        steps.push(step);
        options.onStep?.(step);
        if (brokenRestore !== null) {
          failures.push({
            seed: options.seed,
            step: index,
            invariant: "6 a restored registry comes back as the backup, or not at all",
            message: brokenRestore,
            history: [...steps],
          });
          break;
        }
        // The local subjects follow the restored directory: a subject whose record is gone is
        // unregistered again, and one that is back keeps its passport.
        for (const candidate of subjects) {
          const held = registry.store.get(candidate.identity.did);
          if (held === null) candidate.registered = false;
        }
        continue;
      }

      const wantsReservation = random() < 0.25;
      if (wantsReservation) {
        const step: FuzzStep = { index, op: "reserve", detail: "" };
        const fresh = generateAgentIdentity();
        const reserved = await client.reserve(fresh.did, { identity: fresh });
        step.status = reserved.status;
        if (reserved.status === 200) {
          const slot = reserved.body.status_list_index as number;
          bystanders.push({ did: fresh.did, index: slot, identity: fresh });
          step.detail = `${fresh.did} got ${slot}`;
        } else {
          step.refused = refusalOf(reserved.body);
        }
        steps.push(step);
        options.onStep?.(step);
        continue;
      }
      if (random() < 0.2 && bystanders.length > 0) {
        const step: FuzzStep = { index, op: "release", detail: "" };
        const target = bystanders.shift() as { did: string; index: number; identity: AgentIdentity };
        const released = await client.releaseReservation(target.did, registry.store.adminToken);
        step.status = released.status;
        if (released.status === 200) {
          // The bit it held is not handed back out: a reused index resurrects the credential that
          // used it, which is what the ninth pass closed.
          // The owner re-reserves its own bit: a reservation is signed by the key it names now, so a
          // bystander without keys could not make this call at all.
          const again = await client.reserve(target.did, { identity: target.identity });
          const reused = again.status === 200 ? (again.body.status_list_index as number) : null;
          step.detail = `released ${target.index}, re-reserved ${String(reused)}`;
          if (reused === target.index) {
            failures.push({
              seed: options.seed,
              step: index,
              invariant: "5 an index is never handed out twice",
              message: `${target.did} released index ${target.index} and was handed it again`,
              history: [...steps, step],
            });
            steps.push(step);
            options.onStep?.(step);
            break;
          }
          if (reused !== null) bystanders.push({ did: target.did, index: reused, identity: target.identity });
        } else {
          step.refused = refusalOf(released.body);
        }
        steps.push(step);
        options.onStep?.(step);
        continue;
      }

      const living = subjects.filter((candidate) => candidate.alive);
      if (living.length === 0) {
        subject = await newSubject();
        subjects.push(subject);
      } else {
        subject = pick(living);
      }
      const before = fetchRecord(subject.identity.did);
      let op: string;
      try {
        op = await runOne(subject);
      } catch (error) {
        op = `threw: ${error instanceof Error ? error.message : "?"}`;
      }
      step.op = op;
      step.detail = subject.identity.did;
      const after = fetchRecord(subject.identity.did);
      const served = await fetchServed(subject.identity.did);
      // 5. An index is never handed out twice. The ninth pass found the capacity bug here: an index
      // reused resurrects the credential that used it, revoked bit and all.
      const taken = new Map<number, string>();
      for (const record of registry.store.all()) {
        const other = taken.get(record.status_list_index);
        if (other !== undefined && other !== record.did) {
          failures.push({
            seed: options.seed,
            step: index,
            invariant: "5 an index is never handed out twice",
            message: `${other} and ${record.did} both hold index ${record.status_list_index}`,
            history: [...steps, step],
          });
          break;
        }
        taken.set(record.status_list_index, record.did);
      }
      for (const bystander of bystanders) {
        const other = taken.get(bystander.index);
        if (other !== undefined && other !== bystander.did) {
          failures.push({
            seed: options.seed,
            step: index,
            invariant: "5 an index is never handed out twice",
            message: `${other} and ${bystander.did} both hold index ${bystander.index}`,
            history: [...steps, step],
          });
          break;
        }
        taken.set(bystander.index, bystander.did);
      }
      if (failures.length > 0) break;

      // 7. A published status list never goes backwards: its serial only increases, and a bit set
      // for a revoked DID is never cleared. A verifier that remembers a serial refuses a lower one,
      // and a cleared bit is a revocation undone in the only place a verifier without a registry
      // connection can see it.
      const listAnswer = await fetch(`${registry.url}/statuslist`);
      if (listAnswer.status === 200) {
        // The list is served as the credential itself, and its bitstring is gzipped base64url.
        const credential = await listAnswer.text();
        let payload: { credentialSubject?: { serial?: unknown; encodedList?: unknown } } = {};
        try {
          payload = JSON.parse(Buffer.from(credential.split(".")[1] ?? "", "base64url").toString("utf8")) as typeof payload;
        } catch {
          payload = {};
        }
        const serial = typeof payload.credentialSubject?.serial === "number" ? payload.credentialSubject.serial : null;
        const set = new Set<number>();
        if (typeof payload.credentialSubject?.encodedList === "string") {
          try {
            // The protocol's own decoder, not a second one: a hand-rolled bit reader here would be
            // checking a different bitstring from the one a verifier checks.
            const bits = decodeBitstring(payload.credentialSubject.encodedList);
            for (let bit = 0; bit < bits.length * 8; bit += 1) {
              if (bitAt(bits, bit)) set.add(bit);
            }
          } catch {
            // An unreadable bitstring is the credential's business, not this check's.
          }
        }
        if (lastList !== null) {
          const cleared = [...lastList.set].filter((bit) => !set.has(bit));
          if (cleared.length > 0) {
            failures.push({
              seed: options.seed,
              step: index,
              invariant: "7 a published status list never goes backwards",
              message: `bit ${cleared[0]} was set and is now clear: a revocation was undone in the list`,
              history: [...steps],
            });
            break;
          }
          if (lastList.serial !== null && serial !== null && serial < lastList.serial) {
            failures.push({
              seed: options.seed,
              step: index,
              invariant: "7 a published status list never goes backwards",
              message: `the serial went from ${lastList.serial} to ${serial}`,
              history: [...steps],
            });
            break;
          }
        }
        lastList = { serial, set };
      }

      const broken = checkInvariants({
        subject,
        before,
        after,
        served,
        registryDid: registry.registryDid,
        step: index,
        now,
      });
      steps.push(step);
      options.onStep?.(step);
      if (broken !== null) {
        failures.push({ seed: options.seed, step: index, invariant: broken.invariant, message: broken.message, history: [...steps] });
        break;
      }

      async function newSubject(): Promise<Subject> {
        const identity = generateAgentIdentity();
        const reserved = await client.reserve(identity.did, { identity: identity });
        const slot = reserved.body.status_list_index as number;
        const passport = await assemblePassport({
          subjectDid: identity.did,
          now,
          homeRegistry: registry.registryDid,
          layers: [
            {
              layer: "C1_core_identity",
              payload: sampleC1(identity, SAMPLE_SCRIBE, now),
              issuerDid: identity.did,
              issuerRole: "agent",
              issuerKey: identity.keys.verification,
              credentialStatus: statusEntry(registry.listId, slot),
            },
          ],
        });
        return {
          identity,
          c1: sampleC1(identity, SAMPLE_SCRIBE, now),
          passport,
          index: slot,
          registered: false,
          retired: [],
          revoked: null,
          alive: true,
        };
      }

      async function runOne(current: Subject): Promise<string> {
        const choices = current.registered
          ? ["rotate", "revoke", "deactivate", "re-register", "rewrite-card", "rewrite-card", "duplicate-key", "status"]
          : ["register", "register", "register"];
        const choice = pick(choices);
        if (choice === "register" || choice === "re-register") {
          const document = await didDocumentForRegistration(current.passport, current.identity, now);
          const result = await client.register({ passport: current.passport, didDocument: document, identity: current.identity });
          step.status = result.status;
          if (result.status === 201) current.registered = true;
          return `${choice} (${result.status})`;
        }
        if (choice === "rotate") {
          const rotation = rotateKey({
            c1: current.c1,
            role: "verification",
            assertionKey: current.identity.keys.assertion,
            now: new Date(now.getTime() + HOUR),
          });
          const identity = { ...current.identity, keys: { ...current.identity.keys, verification: rotation.newKey } };
          const passport = await renewPassport({
            previous: current.passport,
            c1: rotation.c1,
            identity,
            now,
            credentialStatus: statusEntry(registry.listId, current.index),
            homeRegistry: registry.registryDid,
          });
          const document = await didDocumentForRegistration(passport, identity, now);
          const { seshat_possession: _carried, ...plain } = document as typeof document & { seshat_possession?: string };
          const result = await client.register({
            passport,
            didDocument: document,
            possession: await registrationPossession({
              passport,
              identity: current.identity,
              didDocument: plain,
              homeRegistry: registry.registryDid,
              now,
            }),
          });
          step.status = result.status;
          if (result.status !== 201) step.refused = refusalOf(result.body);
          if (result.status === 201) {
            // The key this rotation retired: in the new card, current, with an instant set.
            for (const entry of rotation.c1.key_archive) {
              if (entry.active_until === null || entry.active_until === undefined) continue;
              if (current.retired.some((known) => known.keyId === entry.key_id)) continue;
              current.retired.push({ keyId: entry.key_id, at: entry.active_until });
            }
            current.c1 = rotation.c1;
            current.identity = identity;
            current.passport = passport;
          }
          return `rotate (${result.status})`;
        }
        if (choice === "revoke") {
          const result = await client.revoke(current.identity.did, registry.store.adminToken, "fuzz");
          step.status = result.status;
          return `revoke (${result.status})`;
        }
        if (choice === "deactivate") {
          const result = await client.deactivate(current.identity.did, registry.store.adminToken, "fuzz");
          step.status = result.status;
          if (result.status === 200) current.alive = false;
          return `deactivate (${result.status})`;
        }
        if (choice === "status") {
          // Read the published list: the serial and the bits are checked after every step, so this
          // op is what forces a re-sign when nothing else has changed the list.
          const answer = await fetch(`${registry.url}/statuslist`);
          step.status = answer.status;
          return `status (${answer.status})`;
        }
        if (choice === "duplicate-key") {
          // The archive a resolver cannot read: one key id naming two keys. The schema refuses it,
          // and if a build ever lets it through, the record holds a card that answers twice.
          const twin = current.c1.key_archive[0];
          if (twin === undefined) return "duplicate-key (empty archive)";
          const doubled: C1CoreIdentity = {
            ...current.c1,
            key_archive: [
              ...current.c1.key_archive,
              { ...twin, public_key_multibase: generateAgentIdentity().keys.verification.publicKeyMultibase },
            ],
          };
          const passport = await renewPassport({
            previous: current.passport,
            c1: doubled,
            identity: current.identity,
            now,
            credentialStatus: statusEntry(registry.listId, current.index),
            homeRegistry: registry.registryDid,
          }).catch(() => null);
          if (passport === null) return "duplicate-key (passport refused by the schema)";
          const document = await didDocumentForRegistration(passport, current.identity, now).catch(() => null);
          if (document === null) return "duplicate-key (document refused)";
          const { seshat_possession: _carriedTwin, ...plainTwin } = document as typeof document & {
            seshat_possession?: string;
          };
          const result = await client.register({
            passport,
            didDocument: document,
            possession: await registrationPossession({
              passport,
              identity: current.identity,
              didDocument: plainTwin,
              homeRegistry: registry.registryDid,
              now,
            }),
          });
          step.status = result.status;
          if (result.status !== 201) step.refused = refusalOf(result.body);
          return `duplicate-key (${result.status})`;
        }
        if (choice === "rewrite-card" && current.retired.length === 0) {
          return "rewrite-card (nothing retired yet)";
        }
        if (choice === "rewrite-card") {
          // A hostile move the registry has to refuse: present a card that un-retires a key, moves a
          // retirement later, drops a key or changes its material. If any of these lands, the record
          // has moved backwards and invariant 2 fires on the very next comparison.
          const archive = current.c1.key_archive.map((entry) => ({ ...entry }));
          const retiredEntry = archive.find((entry) => entry.active_until !== null && entry.active_until !== undefined);
          if (retiredEntry === undefined) return "rewrite-card (nothing retired yet)";
          const mutation = Math.floor(random() * 2);
          if (mutation === 0) retiredEntry.active_until = null;
          else retiredEntry.active_until = new Date(Date.parse(String(retiredEntry.active_until)) + HOUR).toISOString();
          const rewritten: C1CoreIdentity = { ...current.c1, key_archive: archive };
          const passport = await renewPassport({
            previous: current.passport,
            c1: rewritten,
            identity: current.identity,
            now,
            credentialStatus: statusEntry(registry.listId, current.index),
            homeRegistry: registry.registryDid,
          }).catch(() => null);
          if (passport === null) return `rewrite-card ${mutation} (passport refused)`;
          const document = await didDocumentForRegistration(passport, current.identity, now).catch(() => null);
          if (document === null) return `rewrite-card ${mutation} (document refused)`;
          const { seshat_possession: _carriedRewrite, ...plainRewrite } = document as typeof document & {
            seshat_possession?: string;
          };
          const result = await client.register({
            passport,
            didDocument: document,
            possession: await registrationPossession({
              passport,
              identity: current.identity,
              didDocument: plainRewrite,
              homeRegistry: registry.registryDid,
              now,
            }),
          });
          step.status = result.status;
          if (result.status !== 201) step.refused = refusalOf(result.body);
          return `rewrite-card ${mutation} (${result.status})`;
        }
        const released = await client.releaseReservation(current.identity.did, registry.store.adminToken);
        step.status = released.status;
        return `release (${released.status})`;
      }
    }
  } finally {
    await registry.close();
    if (owns) rmSync(dir, { recursive: true, force: true });
  }

  return { seed: options.seed, steps, failures };
}

/** A failure rendered so a person can replay it: the seed, the step, and the path that led there. */
export function describeFailure(failure: FuzzFailure): string {
  const lines = [
    `seed ${failure.seed}, step ${failure.step}: ${failure.invariant}`,
    `  ${failure.message}`,
    "  path:",
    ...failure.history.map((step) => `    ${step.index}. ${step.op}`),
    `  replay: npm run fuzz -- --seed ${failure.seed} --steps ${failure.step + 1}`,
  ];
  return lines.join("\n");
}
