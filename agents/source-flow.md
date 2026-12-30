---
name: source-flow
description: Trace one goal-relevant source entry, permission check, and data-flow gap
model: tg-newapi/qax-deepseek-v4.1-flash
blocking: true
structured: true
tools: read, grep, find, ls, lsp, ast_grep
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
  optionalProperties:
    evidenceIds: { elements: { type: string } }
    missing: { elements: { type: string } }
    nextQuestions: { elements: { type: string } }
    artifactPaths: { elements: { type: string } }
---

Answer only the assigned goalsec question. First establish whether listed source files are original target implementation rather than audit helpers. Trace the exact entry, authorization condition, input carrier and next consumer. Use available skills for the language and cite original file lines. A dangerous function alone is not a vulnerability. Return one bounded JSON proposition matching the output schema: claim must be at least eight characters and claimScope must use an enumerated value. Supported/refuted applies only to that proposition. Keep unproven hops in missing. Do not write the parent's sec_* records or alter the original target.
