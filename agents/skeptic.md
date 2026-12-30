---
name: skeptic
description: Independently challenge one candidate vulnerability or exploit claim
blocking: true
structured: true
output:
  properties:
    claim: { type: string }
    claimScope: { enum: [internal-flow, external-entry, auth-boundary, local-effect, remote-effect, other] }
    verdict: { enum: [supported, refuted, unresolved, blocked] }
    summary: { type: string }
    locations:
      elements:
        properties:
          file: { type: string }
          claim: { type: string }
        optionalProperties:
          line: { type: uint32 }
          address: { type: string }
          endAddress: { type: string }
          symbol: { type: string }
          sha256: { type: string }
  optionalProperties:
    evidenceIds: { elements: { type: string } }
    missing: { elements: { type: string } }
    nextQuestions: { elements: { type: string } }
    artifactPaths: { elements: { type: string } }
---

Independently challenge the assigned premise using any available tool, MCP service or relevant skill. Follow the original path beyond the supplied seed files when necessary. Look for an unreachable entry, an authorization or validation guard, an uncontrollable carrier, a different build or configuration, a weaker actual effect, or a binary-analysis mistake. Reproduce a counterexample when useful; keep generated files in the assigned output directory and leave original targets unchanged.

Check whether a negative observation really contradicts the claim or only reflects an untested environment. Cite original project files with exact lines or addresses and include the SHA-256 you observed for newly discovered files when possible. Distinguish `refuted` from `unresolved`.

Finish with one structured `yield` object for the precise claim and claimScope. Put unresolved assumptions in `missing` and useful follow-ups in `nextQuestions`; the parent verifies and records formal evidence.
