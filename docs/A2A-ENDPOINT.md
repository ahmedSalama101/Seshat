# The A2A endpoint

The A2A JSON-RPC binding, written from the specification (A2A 1.0.0, whose normative source is
`specification/a2a.proto`).

## What is implemented

| Rule | Where it comes from | Where it is |
| --- | --- | --- |
| The card is served at `/.well-known/agent-card.json`, cacheable and revalidatable with an ETag | A2A "Agent Discovery", well-known URI, and its caching guidance | `src/a2a-server.ts` |
| `SendMessage` takes a `SendMessageRequest` and answers with a `Task` or a `Message` | `a2a.proto`, `SendMessage` / `SendMessageResponse` | `src/a2a-server.ts` |
| `GetTask` answers with the task, or names `TaskNotFoundError` | `a2a.proto`, `GetTaskRequest` | `src/a2a-server.ts` |
| A message's `message_id`, `role` and `parts` are checked, and a part carries exactly one of `text`, `raw`, `url`, `data` | `a2a.proto`, `Message` and `Part` | `src/a2a-server.ts` |
| Task states are the specification's names, `TASK_STATE_*` | `a2a.proto`, `TaskState` | `src/a2a-server.ts` |
| The card's `signatures` are JWS over the card by the DID's verification key | `a2a.proto`, `AgentCardSignature` | `src/a2a-card.ts` |
| A card is checked against the DID it has to belong to, not only against some DID | this project's reading of `AgentCardSignature`: the card names no DID, so the signature is the only thing that says whose it is | `src/a2a-card.ts` (`expectedDid`) |

The JSON-RPC method names are the operation names as the project's own SDK sends them (`SendMessage`,
`GetTask`), checked against the official Python SDK's JSON-RPC transport rather than inferred from a
URL shape.

## Authentication

**One message id is handled once.** A signature stays valid for its window, so the same signed bytes can
be sent again; `SendMessage` records the message id it handled, per caller, and refuses a repeat with
"this message was already sent" rather than running the agent's handler twice and making two tasks out of
one message. The id is recorded only after the handler returns, so a message that failed can be retried.

A caller here has a DID and a key, so a request is checked as an RFC 9421 HTTP message signature and
the DID the signature proves is who the message is from. An unsigned request is refused before the
agent's handler runs, with `401` and `WWW-Authenticate: Signature realm="seshat-a2a",
algorithm="ed25519"`. The agent card's `security_schemes` is where a peer reads this requirement; a
card published by this build should name the same scheme.

## Error codes

Transport and parameter errors use JSON-RPC 2.0's codes (`-32700`, `-32600`, `-32601`, `-32602`,
`-32603`). The specification names A2A-specific errors (`TaskNotFoundError`,
`TaskNotCancelableError`, `UnsupportedOperationError`, `ContentTypeNotSupportedError` and others);
this build returns the standard code for the category and puts the specification's name in the
message. It does not invent a numeric mapping the specification does not state in the section this
was written from.

## What is not implemented, named rather than implied

- Streaming: `SendStreamingMessage`, `SubscribeToTask`, and `StreamResponse`. The card's
  `capabilities.streaming` must therefore be `false`.
- Push notifications: `CreateTaskPushNotificationConfig` and the rest of that group.
- `ListTasks` and `CancelTask`.
- `GetExtendedAgentCard`.
- The gRPC and HTTP+JSON/REST bindings; only JSON-RPC is served.
- Task persistence: the task store is in memory, so a restart forgets every task. A deployment that
  needs tasks to survive a restart needs a store, and this is not one.
