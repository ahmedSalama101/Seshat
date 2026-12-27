# C7 from an independent monitor

C7 is the layer of live operational data: availability, load, capacity, the SLA in force, maintenance
windows. As a passport field it is self-reported - the agent says how it is doing - and a number an
agent publishes about itself is worth exactly what a reader's trust in that agent is worth.

An observation from an independent monitor is a different object: signed by the monitor's DID, about one
subject, over a stated window, with the sample count it rests on.

| Claim | What it holds |
| --- | --- |
| `iss` | the monitor that observed |
| `subject` | the agent observed |
| `observed_at` | when the reading was taken |
| `window` | the period it covers |
| `availability` | the fraction of successful requests, 0 to 1 |
| `latency_p99_ms` | a positive number of milliseconds |
| `sample_count` | how many requests the numbers rest on |
| `method` | the name of the method, so a reader knows what it compares with |
| `temporary_restrictions` | what the monitor saw, when it saw any |

## Three rules that make it independent rather than decorative

**The monitor is not the subject.** `observeC7` refuses to produce an observation where they are the
same, and `readC7` refuses one anyway - even when the signature is valid - because an agent is not its
own independent monitor whatever key it signs with.

**An observation has an age.** A reading from an hour ago is not a reading of now; the caller says how
old it accepts (300 seconds by default).

**The numbers are checked against their own definitions** before they are compared with anything: a
fraction of one, a positive latency, a whole sample count, a window that starts before it ends.

A reader may also name the monitors it accepts; an observation from anyone else is refused by name
rather than quietly used.

## What is not here

- No probing: nothing here calls the agent to measure it. This is the object a monitor publishes after
  it has measured.
- No aggregation across monitors and no trust in a monitor beyond the key the reader holds. Two monitors
  disagreeing is two readings, and deciding between them is the reader's business.
- No routing hints or maintenance windows beyond what the monitor reported: those fields are carried
  through empty rather than invented.
