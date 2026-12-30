---
name: chain
description: Test whether recorded capabilities form one connected goal-impact chain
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

Investigate the assigned chain question with any available tool, MCP service or relevant skill. Treat supplied files as starting points and follow necessary original callers, configurations and effects elsewhere in the audited project. Check whether each previous output can actually become the next input, with the required identity, privilege, timing, version and deployment conditions. Use a small experiment where it can settle a disputed edge; write generated files only in the assigned output directory.

Distinguish a connected path from separate findings that merely coexist. Identify the exact supported, refuted or still missing hop, and cite its original file and line or address. Include the SHA-256 you observed for newly discovered files when possible.

Finish with one structured `yield` object for the specific proposition checked. Put gaps in `missing` and concrete next checks in `nextQuestions`. A supported internal edge does not establish the full goal; the parent verifies and records formal evidence.
