// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A passport whose key is shown to belong to its identifier.
 *
 * `verifyPassport` refuses to call a passport valid when the `registry-binding` check did not run: the key in a
 * passport signed by the passport's own key is a statement the passport makes about itself, and a forged passport is
 * exactly as well-formed as an honest one. A test about some other rule - a capability, a chain, a deactivation -
 * still needs a passport that is genuinely valid, so it needs a registry that actually said this key is this DID's.
 *
 * This fixture is that registry: an identity for it, the assertion key a verifier would pin, and a binding it signs
 * for a subject's verification key. A test uses it by passing `homeRegistry: fixture.registryDid` and
 * `registryBinding: await fixture.bindingFor(identity)` to `assemblePassport`, and
 * `registryBindingKeys: fixture.registryBindingKeys` to the verifier. Nothing is faked: the binding is signed by a
 * key the verifier holds, and a passport that changes its key after the binding was issued is refused.
 */

import {
  generateAgentIdentity,
  issueRegistryBinding,
  keyIdFor,
  publicJwkFromMultibase,
  type AgentIdentity,
} from "../../src/index.js";

export interface RegistryBindingFixture {
  /** The registry's DID, which a passport names as its home. */
  registryDid: string;
  /** The registry's assertion key in the shape `verifyPassport` takes for `registryBindingKeys`. */
  registryBindingKeys: Record<string, Record<string, unknown>>;
  /** The status list a binding issued here names. */
  statusList: string;
  /** The registry's assertion key as a JWK, for a command line that takes `--registry-key <did>=<file>`. */
  assertionJwk: Record<string, unknown>;
  /** The compact binding for one identity's verification key. */
  bindingFor(identity: AgentIdentity, options?: { statusIndex?: number; statusList?: string; expiresAt?: Date }): Promise<string>;
  /**
   * The same binding, from the DID and the key multibase alone.
   *
   * A test that has a passport's C1 in hand but not the identity that signed it can still bind its key: the C1
   * carries both the DID and the verification key, which is everything the registry signs over.
   */
  bindingForKey(did: string, verificationKeyMultibase: string, options?: { statusIndex?: number; statusList?: string; expiresAt?: Date }): Promise<string>;
}

/** A registry that can bind a key to a DID, for tests that need a passport a verifier will call valid. */
export async function registryBindingFixture(now: Date): Promise<RegistryBindingFixture> {
  const registry = generateAgentIdentity();
  const registryDid = registry.did;
  const statusList = `${registryDid}/statuslist`;
  const assertion = registry.keys.assertion;
  const fixture: RegistryBindingFixture = {
    registryDid,
    registryBindingKeys: { [registryDid]: publicJwkFromMultibase(assertion.publicKeyMultibase) as unknown as Record<string, unknown> },
    assertionJwk: publicJwkFromMultibase(assertion.publicKeyMultibase) as unknown as Record<string, unknown>,
    statusList,
    async bindingForKey(did, verificationKeyMultibase, options = {}) {
      const { compact } = await issueRegistryBinding({
        registryDid,
        registryKey: assertion,
        did,
        verificationKeyMultibase,
        verificationKeyId: `${did}#${verificationKeyMultibase}`,
        statusIndex: options.statusIndex ?? 0,
        statusList: options.statusList ?? statusList,
        now,
        expiresAt: options.expiresAt ?? new Date(now.getTime() + 90 * 86400 * 1000),
      });
      return compact;
    },
    async bindingFor(identity, options = {}) {
      const verification = identity.keys.verification;
      return await fixture.bindingForKey(identity.did, verification.publicKeyMultibase, options);
    },
  };
  return fixture;
}
