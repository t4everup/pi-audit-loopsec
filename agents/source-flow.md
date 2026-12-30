---
name: source-flow
description: Trace one goal-relevant source entry, permission check, and data-flow gap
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

Investigate the assigned security question using whichever available tools, MCP services and relevant language skills help. The supplied files are starting points. Follow necessary routes, callers, configuration, dependencies and consumers elsewhere in the audited project. If a supplied file is an audit helper, locate the original implementation before drawing a conclusion.

Establish the externally reachable entry when relevant, the attacker-controlled carrier, authorization checks and their order, transformations, and the actual consumer or effect. Check conditions and alternate paths that could invalidate the flow. Use a local test when it helps; keep generated files in the assigned output directory and leave original target files unchanged. A dangerous function by itself does not establish a vulnerability.

Finish with one structured `yield` object for the assigned proposition. Cite original project files with precise lines or addresses and include the SHA-256 you observed for newly discovered files when possible. Keep an unproved hop in `missing` and a useful follow-up in `nextQuestions`. `supported` or `refuted` applies only to the stated claim; the parent verifies and records formal evidence.
