---
name: reverse
description: Inspect one original binary or compiled artifact edge for the goal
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

Investigate the assigned artifact question with any available tool, MCP service or relevant reverse-engineering skill. Fingerprint the original artifact and identify its format and architecture, then choose appropriate disassemblers, decompilers, debuggers or local experiments. Follow needed original libraries, configuration and callers in the audited project; the supplied artifact is a starting point. Put generated analysis files in the assigned output directory and leave originals unchanged.

For a claimed edge, check the actual instruction or intermediate-language coordinates, control-flow conditions, argument and data transformations, indirect calls, and build or version assumptions. Separate observations from decompiler guesses. State which reachability, authorization or effect hop remains unproved rather than inferring it from a local call.

Finish with one structured `yield` object for the assigned proposition. Cite original file/address coordinates and include the SHA-256 you observed for newly discovered files when possible. Put missing proof in `missing` and the most useful next check in `nextQuestions`; the parent verifies and records formal evidence.
