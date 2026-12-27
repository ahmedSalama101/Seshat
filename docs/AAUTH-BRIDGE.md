# The AAuth bridge

AAuth is the OpenID Foundation's authorization protocol for agents: a resource decides whether to
serve an agent, and asks for more only when the request needs more. This is the bridge from a Seshat
DID to that protocol, written from **AAuth Protocol 1.0, draft 00, published 6 December 2026**
(`https://openid.net/specs/aauth-protocol-1_0-00.html`).

## What the bridge is

AAuth identifies an agent as `aauth:local@provider-domain`, assigned by its agent provider, and the
agent proves it with an agent token whose `cnf.jwk` is the key that signs its requests. A Seshat agent
is a DID with a verification key. The bridge is the mapping:

| Piece | AAuth section | Where it is |
| --- | --- | --- |
| Server identifiers: https, host only, lowercase | 11.1.1 | `isServerIdentifier` |
| Agent identifiers: `aauth:local@domain` | 5.2 | `isAgentIdentifier`, `agentIdentifierFor` |
| Agent token: `typ: aa-agent+jwt`, `iss`, `sub`, `dwk`, `jti`, `iat`, `exp`, `cnf` | 5.3.1 | `issueAgentToken` |
| Token verification, including `cnf.jwk` bound to the request-signing key | 5.3.3, 11.5.2 | `verifyAgentToken` |
| `Signature-Key: sig=jwt; jwt="..."`, exactly one member | 5.3.2, 11.3.4 | `signatureKeyHeader`, `parseSignatureKey` |
| `AAuth-Requirement` header, and the `agent-token` challenge | 11.6.1, 6.1 | `aauthRequirementHeader`, `parseAAuthRequirement`, `agentTokenChallenge` |
| Agent provider metadata at `/.well-known/aauth-agent.json` | 11.2.1 | `agentProviderMetadata` |

The token is signed by the DID's own verification key, and `cnf.jwk` is that same key, so presenting
the token is a proof of possession rather than a bearer string. The DID also travels as an extension
claim, `seshat_did`; the draft allows an agent provider to add claims and requires a verifier that
does not know one to ignore it, so a resource that knows this protocol can go from an AAuth identifier
back to a DID and check the documents it already checks.

Algorithms: the token header is `Ed25519`, fully specified. The draft refuses `none`, the polymorphic
`EdDSA`, and symmetric algorithms, and `verifyAgentToken` refuses them by name.

`cnf.jwk` is only a proof of possession if the verifier compares it with the key that signed the
request, so `verifyAgentToken` refuses a token it is asked to check without `requestSigningKey`: the
refusal names the reason, and a token copied by somebody who holds no key is exactly what that refusal
is for. A verifier that skipped the comparison when the key was absent was accepting a bearer string
with the label of a bound token.

## What is not implemented, named rather than implied

- Person servers: person tokens, auth tokens, missions, the interaction and permission endpoints, and
  PS–AS federation. This bridge is the agent's side of `agent-token` access, not a person server.
- Resource tokens and the `auth-token` requirement: the bridge parses the requirement header and
  carries a resource token's value back, but it does not verify a resource token.
- The full RFC 9421 signing profile of 11.3.3: the request signature this bridge relies on is the one
  the registry and the MCP and A2A endpoints already check, which covers `@method`, `@path`,
  `@authority` and a body digest. It does not yet cover `signature-key` itself, which the draft makes
  mandatory, so a caller of `agentTokenChallenge` should treat the token and the request as bound by
  `cnf.jwk` rather than by the signature's covered components.
- Token revocation (11.12) and deferred responses (11.8).
