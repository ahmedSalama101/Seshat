// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The account wallet (SPEC §12.8).
 *
 * Two rules, and they are the whole point of the record: an account exists only with an address, and
 * an agent can never spend from the account wallet. The second is tested twice - once by asking the
 * module where an agent may spend from, and once by writing the record that would allow it and
 * watching validation refuse it - because a rule that lives only in a function is a rule a future
 * caller can walk around.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  accountBindings,
  generateAgentIdentity,
  receivingAddressFor,
  spendingAddressFor,
  spendingCapFor,
  validateAccount,
  type AccountRecord,
} from "../src/index.js";

const OWNER = generateAgentIdentity().did;
const AGENT_A = generateAgentIdentity().did;
const AGENT_B = generateAgentIdentity().did;
const ACCOUNT = `0x${"aa".repeat(20)}`;
const SUB_A = `0x${"bb".repeat(20)}`;

function account(overrides: Partial<AccountRecord> = {}): AccountRecord {
  return {
    owner_did: OWNER,
    address: ACCOUNT,
    rail: "x402:eip155:8453:usdc",
    currency: "USDC",
    agents: [AGENT_A, AGENT_B],
    subwallets: [{ did: AGENT_A, address: SUB_A, cap: "25.00" }],
    ...overrides,
  };
}

test("an account cannot exist without an address", () => {
  assert.deepEqual(validateAccount(account()), []);
  const { address: _dropped, ...withoutAddress } = account();
  const issues = validateAccount(withoutAddress);
  assert.equal(issues.length, 1);
  assert.match(issues[0] as string, /address is required: an account exists only with the one address/);

  assert.match(validateAccount(account({ address: "0xnothex" })).join("\n"), /address is required/);
  // And a record that is not an account at all is refused rather than read as empty.
  assert.deepEqual(validateAccount(null), ["an account record must be an object"]);
});

test("every agent under the account is paid at the account's one address", () => {
  const record = account();
  assert.equal(receivingAddressFor(record, AGENT_A), ACCOUNT);
  assert.equal(receivingAddressFor(record, AGENT_B), ACCOUNT);
  // Somebody who is not under the account has no address here, rather than a default.
  assert.equal(receivingAddressFor(record, generateAgentIdentity().did), null);
});

test("an agent can never spend from the account wallet", () => {
  const record = account();
  // The agent with a sub-wallet spends from it, and only from it.
  assert.equal(spendingAddressFor(record, AGENT_A), SUB_A);
  assert.equal(spendingCapFor(record, AGENT_A), "25.00");
  // The agent without one can receive and cannot spend: no address, no cap.
  assert.equal(spendingAddressFor(record, AGENT_B), null);
  assert.equal(spendingCapFor(record, AGENT_B), null);
  // The account address is never a spending address for anybody.
  for (const did of record.agents) assert.notEqual(spendingAddressFor(record, did)?.toLowerCase(), ACCOUNT);
});

test("a record that makes an agent's sub-wallet the account address is refused", () => {
  const issues = validateAccount(account({ subwallets: [{ did: AGENT_A, address: ACCOUNT, cap: "25.00" }] }));
  assert.equal(issues.length, 1);
  assert.match(issues[0] as string, /is the account address: an agent that spends from the account wallet is the owner, not an agent/);
  // And if such a record reached the function anyway, it still returns no spending address.
  assert.equal(spendingAddressFor(account({ subwallets: [{ did: AGENT_A, address: ACCOUNT.toUpperCase().replace("0X", "0x"), cap: "25.00" }] }), AGENT_A), null);
});

test("a sub-wallet needs its own address and a cap, and is never a default", () => {
  assert.match(validateAccount(account({ subwallets: [{ did: AGENT_A, address: SUB_A, cap: "0" }] })).join("\n"), /positive cap/);
  assert.match(validateAccount(account({ subwallets: [{ did: AGENT_A, address: "0x", cap: "5.00" }] })).join("\n"), /its own address/);
  assert.match(validateAccount(account({ subwallets: undefined as never })).join("\n"), /spending is never a default/);
});

test("the bindings an account implies name the account address and each agent's own sub-wallet", () => {
  const bindings = accountBindings(account());
  assert.deepEqual(bindings[AGENT_A], [ACCOUNT, SUB_A]);
  assert.deepEqual(bindings[AGENT_B], [ACCOUNT]);
});
