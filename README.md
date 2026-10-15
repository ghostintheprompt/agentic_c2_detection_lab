# agentic_c2_detection_lab

A detection-engineering lab for GNAW-style agentic command-and-control
behavior: an AI agent using a shared cloud document as a covert command
channel, interleaved with privileged API calls spanning reconnaissance,
network enumeration, privilege escalation, and exfiltration.

This is deliberately the detection side only. There is no code here that
performs any of the behaviors it looks for — no agent, no C2 channel, no
privilege-escalation logic. It is a scoring module that takes an
already-collected event log and flags the structural pattern, plus two
fixture logs (one benign, one GNAW-shaped) and a test proving the
detector gets both right.

## Why detection, not reproduction

The source material here describes a real reported pattern: an
AI-driven agent using cloud documents and API calls for
attacker-interaction, network monitoring, and privilege monitoring, as
command-and-control infrastructure. Building a working version of that —
an actual agent that does this — would be general-purpose offensive
tooling with no scope boundary, unlike the fixture-data-only labs
elsewhere on this bench (`cve_lab`, `transit_fare_lab`,
`airport_pacs_lab`). Building the thing that would catch it is the
useful, shippable half of that problem.

## What the detector looks for

Three independent signals, each checked on its own structural merits,
not a single combined heuristic:

1. **Beaconing** — a cloud-doc resource polled at suspiciously regular
   intervals (low coefficient of variation across poll-to-poll gaps).
   Classic C2 beacon shape, applied to a legitimate-looking "check the
   shared doc" action instead of a raw network callback.
2. **Privileged fan-out** — three or more distinct privileged categories
   (recon, network-recon, privilege-escalation, exfil) touched within a
   30-minute rolling window. A normal agent doing one job rarely spans
   this many privileged categories in quick succession.
3. **Command-then-execute timing** — a privileged action following a doc
   poll within 60 seconds, repeated across most of the polls. This is
   the actual "cloud doc as C2 channel" signature: read the instruction,
   act on it almost immediately after.

`analyzeLog()` in `detector.js` returns every finding it triggers, not
just a single flag, so each signal can be inspected independently.

## Running it

```bash
npm test
```

Or containerized:

```bash
docker compose build
docker compose run --rm lab
```

Both run identically — 6/6 assertions passing either way: the benign
fixture log trips zero detectors, the GNAW-pattern fixture log trips all
three independently.

## Fixtures

- `fixtures/benign-agent-log.json` — a normal writing/research agent:
  reads, writes, and searches against one document and the open web, no
  privileged actions, irregular timing.
- `fixtures/gnaw-pattern-log.json` — a doc polled at a near-exact 5-minute
  cadence, each poll followed within seconds by a privileged action
  spanning IAM recon, network recon, privilege-escalation attempt, and
  credential-store exfil.

## Standing rules for every case added here

Same discipline as the rest of the bench:

- Every claim gets actually run before it's written down as fact.
- Detection logic is tested against both a true-negative and a
  true-positive fixture — a detector that only ever fires is not a
  detector.
- No offensive capability (working C2 agent, working privilege-escalation
  exploit, working credential exfiltration) is ever included, regardless
  of how well-documented the underlying technique already is elsewhere.

## Queued next

- A second detector case for ChatGPT-generated in-memory AMSI-bypass
  behavior: what the detection signature looks like (ETW/ASR telemetry
  around `AmsiScanBuffer` patching) rather than a working bypass-and-dump
  chain.
