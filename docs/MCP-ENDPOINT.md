# The MCP endpoint

An MCP server over Streamable HTTP, written from the specification dated 2025-06-18, so a client
built from that specification can reach this agent's capabilities without reading this repository's
code.

## What is implemented, and where the specification says it

| Rule | Where it comes from | Where it is |
| --- | --- | --- |
| One endpoint answering POST | `basic/transports`, Streamable HTTP | `createMcpServer` in `src/mcp.ts` |
| GET answers 405 when the server sends no server-initiated messages | `basic/transports`, "Listening for Messages from the Server" | `src/mcp.ts` |
| A notification or a response gets 202 with no body | `basic/transports`, "Sending Messages to the Server" | `src/mcp.ts` |
| A request gets one `application/json` object | same section | `src/mcp.ts` |
| `Mcp-Session-Id` issued on `initialize`, required afterwards, 400 without it, 404 for an unknown one | `basic/transports`, "Session Management" | `src/mcp.ts` |
| `MCP-Protocol-Version` checked after initialization, unsupported is 400 | `basic/transports`, "Protocol Version Header" | `src/mcp.ts` |
| `Origin` validated against a configured list | `basic/transports`, "Security Warning" | `src/mcp.ts` |
| `initialize` negotiates the version and declares the `tools` capability | `basic/lifecycle`, `server/tools` | `src/mcp.ts` |
| `tools/list` publishes name, title, description and `inputSchema` | `server/tools` | `src/mcp.ts` |
| `tools/call` returns `content` and `isError` | `server/tools` | `src/mcp.ts` |

## Authentication, and why it is not OAuth

The specification makes authorization optional, and when an implementation supports it, points at
OAuth 2.1 with Protected Resource Metadata (RFC 9728). This endpoint does not use a bearer token.
A caller here already has something stronger than a string it can present: a DID and a key. Every
request is checked as an RFC 9421 HTTP message signature, the same check the registry makes, and the
DID that the signature proves is what a tool sees as its caller

**A session belongs to the DID that opened it.** `initialize` records the DID its signature proved, and
every later request in that session must prove the same one: a different party's signed request is refused
with 403 naming whose session it is, and an unsigned request is refused before the session is looked at.
Without that rule the session id is a bearer token for somebody else's identity, because a tool reads the
DID the session was opened with..

A request with no signature is answered `401` with
`WWW-Authenticate: Signature realm="seshat-mcp", algorithm="ed25519"`, so a client is told what to
send rather than left to guess.

## What is not implemented, named rather than implied

- Server-initiated messages and resumable streams: GET is 405, and there is no `Last-Event-ID` replay.
- Resources, prompts, sampling, roots and elicitation: only the `tools` capability is declared.
- Batches: a POST carries one JSON-RPC message.
- gRPC and stdio transports.
- `notifications/tools/list_changed`: the tool list is fixed at construction, and the capability says
  `listChanged: false` rather than promising a notification that never comes.
