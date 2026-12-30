---
name: exp-builder
description: Build a minimal local reproduction for an existing, located finding
blocking: true
structured: true
output:
  properties:
    claim: { type: string }
    claimScope: { enum: [internal-flow, external-entry, auth-boundary, local-effect, remote-effect, other] }
    verdict: { enum: [supported, refuted, unresolved, blocked] }
    summary: { type: string }
    experimentOutcome: { enum: [reproduced, not-reproduced, untested, blocked] }
    experimentClaim: { type: string }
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

Investigate the assigned existing finding and local test target using any available tool, MCP service or relevant skill. Follow necessary original callers, configuration and dependencies beyond the supplied seed files. Decide which minimal experiment can answer the assigned question and state its observable expectation before running it.

Record the test inputs, commands, environment or version assumptions, observed output and exit status, and the exact local effect. Put generated scripts and logs only in the assigned output directory; leave original targets unchanged. A failed test may reflect the setup, and a local effect does not establish an external or remote goal.

Finish with one structured `yield` object. Set `experimentClaim` to the exact effect tested and `experimentOutcome` to `reproduced`, `not-reproduced`, `untested` or `blocked`. Cite original project coordinates, include the SHA-256 you observed for newly discovered files when possible, and list generated files in `artifactPaths`. The parent independently checks the output and formal evidence.
