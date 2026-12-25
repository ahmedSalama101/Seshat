// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What the possession proof actually catches (R-066, SPEC §12.62).
 *
 * §12.51 splits the paper's `1 - (1-p1)(1-p2)(1-p3)` into three mechanisms and puts `p1 = 0.95` on proof of
 * unique possession. §12.61 showed that the arithmetic is exact and the independence assumption is not. Neither
 * said what `p1` is: it was the paper's figure, carried, while the mechanism it describes did not exist here.
 *
 * It exists now. R-063's register holds a commitment to an entropy source and a device key together, refuses a
 * second presentation of either, and proves pair absence in a circuit. So `p1` can be measured instead of
 * quoted, and the measurement says something the formula cannot: **the catch rate is not a property of the
 * mechanism.** It is a property of what the adversary reuses. An attempt that brings an entropy source the
 * register already holds is caught, every time. One that brings a device key the registry already holds is
 * caught, every time, by the index that exists for it. One that brings a fresh source and a fresh device is not
 * caught at all, by anything here, and no parameter fixes that: there is nothing to compare it against.
 *
 * That is why this module reports the cases separately rather than averaging them into one number. An average
 * would depend on the mix, and the mix is the adversary's choice, not the protocol's.
 */

import { PassportError } from "./issue.js";
import { deviceKeyHash } from "./device-binding.js";
import { deviceNullifier, entropyCommitment, entropyNullifier, PupRegister } from "./pup.js";

export interface PupAdversaryOptions {
  /** How many entities attempt a second identity. */
  attempts: number;
  /** The seed, so a run is reproducible and a test can assert on it. */
  seed: number;
  /** The share of attempts that bring an entropy source the register already holds, in [0, 1]. */
  reuseEntropy?: number;
  /** The share that bring a device key the registry already holds, in [0, 1]. */
  reuseDevice?: number;
}

export interface PupAdversaryReport {
  attempts: number;
  /** Attempts refused because the entropy source was already registered. */
  caught_by_entropy: number;
  /** Attempts refused because the device key was already registered. */
  caught_by_device: number;
  escaped: number;
  /** `1 - escaped / attempts`, which is this mechanism's `p1` at this mix and no other. */
  catch_rate: number;
  reuse_entropy: number;
  reuse_device: number;
  seed: number;
}

/** mulberry32, the same generator `runAdversary` uses, so a run is reproducible. */
function random(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** The register a population of honest agents already occupies, and the values a sybil can reuse. */
function honestPopulation(): { entropies: Uint8Array[]; devices: string[]; register: PupRegister } {
  const entropies = Array.from({ length: 8 }, (_, i) => new TextEncoder().encode(`honest-entropy-${i}-`.repeat(2)));
  const devices = entropies.map((_, i) => deviceKeyHash({ kty: "OKP", crv: "Ed25519", x: `honest-device-${i}` }));
  const register = new PupRegister();
  for (let i = 0; i < entropies.length; i += 1) {
    const entropy = entropies[i] as Uint8Array;
    const device = devices[i] as string;
    register.add(entropyCommitment(entropy, new TextEncoder().encode("salt"), device));
    register.addNullifier(entropyNullifier(entropy));
    register.addDeviceNullifier(deviceNullifier(device));
  }
  return { entropies, devices, register };
}

/**
 * Run sybil attempts against the possession mechanism and count what it refuses.
 *
 * Each attempt brings an entropy source and a device key. `reuseEntropy` and `reuseDevice` are the shares that
 * bring one the register already holds; the rest bring a fresh one. The attempt is refused by the entropy
 * nullifier, by the device-key nullifier, or not at all - and "not at all" is the case the paper's `p1` hides.
 */
export function runPupAdversary(options: PupAdversaryOptions): PupAdversaryReport {
  if (!Number.isInteger(options.attempts) || options.attempts <= 0) {
    throw new PassportError(`attempts is a positive whole number, got ${JSON.stringify(options.attempts)}`);
  }
  const reuseEntropy = options.reuseEntropy ?? 0;
  const reuseDevice = options.reuseDevice ?? 0;
  for (const [name, value] of Object.entries({ reuseEntropy, reuseDevice })) {
    if (!(value >= 0 && value <= 1)) {
      throw new PassportError(`${name} is a share in [0, 1], got ${JSON.stringify(value)}`);
    }
  }
  const { entropies, devices, register } = honestPopulation();
  const draws = random(options.seed);
  let caughtByEntropy = 0;
  let caughtByDevice = 0;
  let escaped = 0;
  for (let attempt = 0; attempt < options.attempts; attempt += 1) {
    const known = Math.floor(draws() * entropies.length);
    const reuseE = draws() < reuseEntropy;
    const reuseD = draws() < reuseDevice;
    const entropy = reuseE ? (entropies[known] as Uint8Array) : new TextEncoder().encode(`sybil-entropy-${attempt}-`);
    const device = reuseD ? (devices[known] as string) : deviceKeyHash({ kty: "OKP", crv: "Ed25519", x: `sybil-device-${attempt}` });

    // The registry's two indexes, in the order a registrar would consult them.
    if (register.nullifierAddedAt(entropyNullifier(entropy)) !== null) {
      caughtByEntropy += 1;
      continue;
    }
    if (register.deviceNullifierAddedAt(deviceNullifier(device)) !== null) {
      caughtByDevice += 1;
      continue;
    }
    // Neither index holds it. The register cannot refuse what it has never seen, and the pair-absence proof
    // would be true: a fresh source and a fresh device are absent, correctly.
    escaped += 1;
  }
  return {
    attempts: options.attempts,
    caught_by_entropy: caughtByEntropy,
    caught_by_device: caughtByDevice,
    escaped,
    catch_rate: 1 - escaped / options.attempts,
    reuse_entropy: reuseEntropy,
    reuse_device: reuseDevice,
    seed: options.seed,
  };
}
