# The decision point at execution time

Authority in this protocol is checked when it is presented: a passport verifies, a grant verifies, a
token verifies. That is the wrong moment for the last check. Between the grant and the action, the
agent can be suspended, the grant can expire, and the registry's reading of that DID can change. An
action taken on a check made earlier is an action nobody re-authorized.

`decideExecution` is that check, made where the work happens, on readings taken then.

## The three questions, in order

| Question | What it reads | What a no looks like |
| --- | --- | --- |
| Is the actor in circulation now? | the registry's reading, with the time it was taken | `deny`, naming `suspended`, `revoked` or `deactivated` and the basis |
| Is there authority for this exact action now? | the delegation grant: its signature, its window, its scope | `deny`, naming an expired grant, a grant for another actor, or a scope that does not list this `resource:action` |
| Does this action need a person's agreement? | the list of actions that need consent, and any consent presented | `require-consent`, which is neither allow nor deny |

Two rules carry weight:

- **A status reading has an age.** A reading older than the decision accepts (60 seconds by default)
  is a denial, because a reading taken for a previous decision is not a reading for this one.
- **Scope matching is exact.** `documents:read` does not allow `documents:write`, and there are no
  wildcards, because a wildcard is where scope creep lives.

## The record

Each decision returns a record: the decision, every check with what it saw, the reasons, and a
SHA-256 hash over the canonical record. That is what makes the decision checkable afterwards - it can
be appended to the action log and compared, and a record with a changed field is a different record
with a different hash.

## What is not here

- The consent object is a shape, not a signed object: a later item makes consent a signed artefact
  bound to the request, and this file will take it then rather than pretend the current check is that.
- The registry reading is supplied by the caller. Fetching it, and refusing to proceed when the
  registry cannot be reached, belongs to the caller that has the connection.
- Nothing here writes to the action log; it returns the record the log would take.
