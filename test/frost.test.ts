// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * FROST over Ed25519: what the group key proves, and what it does not.
 *
 * The point of these tests is not that a library signs. It is that the signature is an ordinary
 * Ed25519 signature an outside verifier already checks, that the assembly refusals a threshold needs
 * actually happen, and that the one thing a FROST signature cannot say - how many shares stood
 * behind it - is pinned here so nobody reads a threshold into it later.
 */

import assert from "node:assert/strict";
import { createPublicKey, verify as nodeVerify } from "node:crypto";
import test from "node:test";
import {
  aggregateQuorumSignature,
  commitQuorumShare,
  dealQuorumGroup,
  QUORUM_SCHEME_FROST,
  quorumStatement,
  signQuorumShare,
  verifyQuorumSignature,
  type QuorumCommitment,
} from "../src/frost.js";

const STATEMENT = Buffer.from("a passport statement", "utf8").toString("base64url");
const ROSTER = ["monitor-a", "monitor-b", "monitor-c"];

/** Assemble a signature from the first `count` participants of a group. */
function signWith(group: ReturnType<typeof dealQuorumGroup>, count: number, statement = STATEMENT) {
  const signers = group.participants.slice(0, count);
  const rounds = signers.map((participant) => commitQuorumShare(group, participant));
  const commitments: QuorumCommitment[] = rounds.map((r) => r.commitment);
  const shares: Record<string, string> = {};
  for (const [index, participant] of signers.entries()) {
    shares[participant] = signQuorumShare({
      group,
      participant,
      nonces: rounds[index].nonces,
      commitments,
      statement,
    });
  }
  return { commitments, shares, signature: aggregateQuorumSignature({ group, commitments, shares, statement }) };
}

test("a nonce pair signs once, and a second signature from it is refused", () => {
  const group = dealQuorumGroup({ k: 2, n: 3, participants: ROSTER });
  const signers = group.participants.slice(0, 2);
  const rounds = signers.map((participant) => commitQuorumShare(group, participant));
  const commitments = rounds.map((round) => round.commitment);
  signQuorumShare({ group, participant: signers[0]!, nonces: rounds[0]!.nonces, commitments, statement: STATEMENT });

  // The same nonces over a different statement is the attack: two shares over one nonce pair give
  // away the signing share, and both signatures verify, so a verifier can never see it.
  assert.throws(
    () => signQuorumShare({ group, participant: signers[0]!, nonces: rounds[0]!.nonces, commitments, statement: `${STATEMENT}x` }),
    /these nonces have already signed once/,
  );
  // Even over the same statement: reuse is reuse, and the guard does not try to be clever about it.
  assert.throws(
    () => signQuorumShare({ group, participant: signers[0]!, nonces: rounds[0]!.nonces, commitments, statement: STATEMENT }),
    /these nonces have already signed once/,
  );
  // The other participant's pair is untouched: the guard is per pair, not per group.
  const share = signQuorumShare({ group, participant: signers[1]!, nonces: rounds[1]!.nonces, commitments, statement: STATEMENT });
  assert.ok(share.length > 0);
});

test("a 2-of-3 group produces one signature that any Ed25519 verifier accepts", () => {
  const group = dealQuorumGroup({ k: 2, n: 3, participants: ROSTER });
  const { signature } = signWith(group, 2);

  assert.equal(group.groupPublicKey.length, 32);
  assert.equal(Buffer.from(signature, "base64url").length, 64);
  assert.equal(QUORUM_SCHEME_FROST, "frost-ed25519-rfc9591");
  assert.equal(verifyQuorumSignature({ statement: STATEMENT, signature, groupPublicKey: group.groupPublicKey }), true);

  // An outside verifier that knows nothing about FROST: DER SPKI header for an Ed25519 key, then the
  // 32 raw bytes. This is the whole interoperability claim, so it is checked rather than asserted.
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(group.groupPublicKey)]);
  const key = createPublicKey({ key: spki, format: "der", type: "spki" });
  const statementBytes = Buffer.from(STATEMENT, "utf8");
  assert.equal(nodeVerify(null, statementBytes, key, Buffer.from(signature, "base64url")), true);
  assert.equal(nodeVerify(null, Buffer.from("another statement", "utf8"), key, Buffer.from(signature, "base64url")), false);
});

test("a signature over one statement does not verify over another", () => {
  const group = dealQuorumGroup({ k: 2, n: 3, participants: ROSTER });
  const { signature } = signWith(group, 2);
  const other = Buffer.from("a different passport statement", "utf8").toString("base64url");
  assert.equal(verifyQuorumSignature({ statement: other, signature, groupPublicKey: group.groupPublicKey }), false);
});

test("the same participant cannot be counted twice while the signature is assembled", () => {
  const group = dealQuorumGroup({ k: 2, n: 3, participants: ROSTER });
  const round = commitQuorumShare(group, "monitor-a");
  const commitments = [round.commitment, round.commitment];
  // The library refuses the duplicate while it prepares the interpolating value, which is before
  // any aggregation happens. Either refusal is the property this test is about: one participant is
  // one share, and two copies of it are not two signers.
  assert.throws(
    () => {
      const share = signQuorumShare({
        group,
        participant: "monitor-a",
        nonces: round.nonces,
        commitments,
        statement: STATEMENT,
      });
      aggregateQuorumSignature({ group, commitments, shares: { "monitor-a": share }, statement: STATEMENT });
    },
    /invalid parameters|aggregation failed|Wrong number of commitments/,
    "two commitments from one participant must not aggregate into a signature",
  );
});

test("fewer than k shares cannot be assembled into a signature", () => {
  const group = dealQuorumGroup({ k: 3, n: 3, participants: ROSTER });
  assert.throws(() => signWith(group, 2), /Wrong number of commitments/);
});

test("a share over a different statement aggregates to nothing that verifies", () => {
  const group = dealQuorumGroup({ k: 2, n: 3, participants: ROSTER });
  const signers = ["monitor-a", "monitor-b"];
  const rounds = signers.map((participant) => commitQuorumShare(group, participant));
  const commitments = rounds.map((r) => r.commitment);
  const shares = {
    "monitor-a": signQuorumShare({ group, participant: "monitor-a", nonces: rounds[0].nonces, commitments, statement: STATEMENT }),
    "monitor-b": signQuorumShare({
      group,
      participant: "monitor-b",
      nonces: rounds[1].nonces,
      commitments,
      statement: Buffer.from("some other passport", "utf8").toString("base64url"),
    }),
  };
  assert.throws(() => aggregateQuorumSignature({ group, commitments, shares, statement: STATEMENT }), /aggregation failed/);
});

test("a participant who is not in the group holds no share", () => {
  const group = dealQuorumGroup({ k: 2, n: 3, participants: ROSTER });
  assert.throws(() => commitQuorumShare(group, "monitor-z"), /not a participant/);
});

test("a policy that is not a threshold is refused before any key exists", () => {
  assert.throws(() => dealQuorumGroup({ k: 1, n: 3, participants: ROSTER }), /not a threshold/);
  assert.throws(() => dealQuorumGroup({ k: 4, n: 3, participants: ROSTER }), /k must not exceed n/);
  assert.throws(() => dealQuorumGroup({ k: 2, n: 3, participants: ["a", "b"] }), /says 3 participants but 2/);
  assert.throws(() => dealQuorumGroup({ k: 2, n: 3, participants: ["a", "a", "b"] }), /same participant twice/);
});

/**
 * The uncomfortable one, pinned on purpose.
 *
 * FROST's threshold is a property of the key material and the ceremony, not of the signature. Deal
 * the same group secret at 2-of-3 and at 3-of-3 and the group public key is identical; a two-share
 * signature verifies under the 3-of-3 key. A verifier therefore cannot tell how many shares stood
 * behind a signature, and nothing in this protocol should imply that it can. `quorum_scheme` says
 * `frost` for exactly this reason.
 */
test("a two-share signature verifies under a group key dealt 3-of-3", () => {
  const secret = new Uint8Array(32).fill(7);
  const threeOfThree = dealQuorumGroup({ k: 3, n: 3, participants: ROSTER, secret });
  const twoOfThree = dealQuorumGroup({ k: 2, n: 3, participants: ROSTER, secret });
  assert.equal(
    Buffer.from(threeOfThree.groupPublicKey).toString("hex"),
    Buffer.from(twoOfThree.groupPublicKey).toString("hex"),
    "the same group secret under two policies is one group public key",
  );

  const { signature } = signWith(twoOfThree, 2);
  assert.equal(verifyQuorumSignature({ statement: STATEMENT, signature, groupPublicKey: twoOfThree.groupPublicKey }), true);
  assert.equal(
    verifyQuorumSignature({ statement: STATEMENT, signature, groupPublicKey: threeOfThree.groupPublicKey }),
    true,
    "a two-share signature verifies under the same key dealt 3-of-3: the threshold is not in the bytes",
  );

  // A different group is a different key, and that is all the signature binds.
  const other = dealQuorumGroup({ k: 2, n: 3, participants: ROSTER });
  assert.equal(verifyQuorumSignature({ statement: STATEMENT, signature, groupPublicKey: other.groupPublicKey }), false);
});

test("the statement is the one the counted path signs", () => {
  const passport = {
    passport_meta: {
      seshat_version: "1.0",
      passport_hash: "a".repeat(64),
      valid_until: "2027-01-01T00:00:00.000Z",
    },
  } as unknown as Parameters<typeof quorumStatement>[0];
  const statement = Buffer.from(quorumStatement(passport), "base64url").toString("utf8");
  assert.equal(
    statement,
    '{"passport_hash":"' + "a".repeat(64) + '","seshat_version":"1.0","valid_until":"2027-01-01T00:00:00.000Z"}',
  );
});
