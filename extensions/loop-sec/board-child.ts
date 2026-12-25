/** Child-only extension. Loads only when pi-subagents supplies an exact task binding. */
import * as fs from "node:fs";
import { defineTool, type ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";

import { AUDIT_ROLES, boardSummary, postTaskProposal, taskFor } from "./board.js";
import type { AuditAgentRole } from "./types.js";

interface Binding { version: 1; projectRoot: string; runDir: string; taskId: string; role: AuditAgentRole; ownerSessionId: string }

function bindingFromEnvironment(): Binding | undefined {
  try {
    const payload = JSON.parse(process.env.PI_SUBAGENT_EXTENSION_BINDINGS ?? "{}") as Record<string, unknown>;
    const value = payload["pi-audit-loopsec/1"] as Partial<Binding> | undefined;
    if (value?.version !== 1 || typeof value.projectRoot !== "string" || typeof value.runDir !== "string" ||
        !/^D-\d+$/.test(value.taskId ?? "") || !AUDIT_ROLES.includes(value.role as AuditAgentRole) ||
        typeof value.ownerSessionId !== "string") return undefined;
    const projectRoot = fs.realpathSync(value.projectRoot);
    const task = taskFor(projectRoot, value.runDir, value.taskId!);
    if (!task || task.role !== value.role || task.ownerSessionId !== value.ownerSessionId ||
        task.targetRef.projectRoot !== projectRoot) return undefined;
    return { version: 1, projectRoot, runDir: value.runDir, taskId: value.taskId!,
      role: value.role!, ownerSessionId: value.ownerSessionId };
  } catch { return undefined; }
}

const result = (value: string): { content: { type: "text"; text: string }[]; details: Record<string, never> } =>
  ({ content: [{ type: "text", text: value }], details: {} });

export default function boardChild(pi: ExtensionAPI): void {
  const binding = bindingFromEnvironment();
  pi.registerTool(defineTool({
    name: "sec_board_read",
    label: "Read the bound goalsec run's shared audit board",
    description: "Read confirmed evidence and clearly labeled unaccepted proposals in this task's goalsec run. No parent chat transcript is copied.",
    parameters: Type.Object({ taskId: Type.Optional(Type.String({ description: "Optional task to inspect; defaults to all tasks in this run." })),
      proposalId: Type.Optional(Type.String({ description: "Read one complete proposal by ID." })) }),
    async execute(_id, params) {
      if (!binding) return result("Blackboard task binding is missing or invalid; report this child task as blocked.");
      const board = boardSummary(binding.projectRoot, binding.runDir, params.taskId, params.proposalId);
      return result(board.ok ? JSON.stringify(board.value) : board.error);
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_board_post",
    label: "Post a located proposal for main-auditor review",
    description: "Append a structured proposal to this task's outbox. This does not create a formal finding or complete the goal.",
    parameters: Type.Object({
      verdict: Type.Union([Type.Literal("supported"), Type.Literal("refuted"), Type.Literal("unresolved"), Type.Literal("blocked")]),
      experimentOutcome: Type.Optional(Type.Union([Type.Literal("reproduced"), Type.Literal("not-reproduced"),
        Type.Literal("untested"), Type.Literal("blocked")])),
      summary: Type.String(),
      locations: Type.Array(Type.Object({ file: Type.String(), line: Type.Optional(Type.Number()),
        address: Type.Optional(Type.String()), sha256: Type.Optional(Type.String()), claim: Type.String() })),
      evidenceIds: Type.Optional(Type.Array(Type.String())),
      missing: Type.Optional(Type.Array(Type.String())),
      nextQuestions: Type.Optional(Type.Array(Type.String())),
      artifactPaths: Type.Optional(Type.Array(Type.String())),
    }),
    async execute(_id, params) {
      if (!binding) return result("Blackboard task binding is missing or invalid; report this child task as blocked.");
      const posted = postTaskProposal(binding.projectRoot, binding.runDir, binding.taskId, binding.role,
        { verdict: params.verdict, experimentOutcome: params.experimentOutcome,
          summary: params.summary, locations: params.locations,
          evidenceIds: params.evidenceIds ?? [], missing: params.missing ?? [],
          nextQuestions: params.nextQuestions ?? [], artifactPaths: params.artifactPaths ?? [] });
      return result(posted.ok ? `${posted.value.proposalId} posted as an unaccepted proposal` : posted.error);
    },
  }));
  pi.on("session_start", () => { if (binding) pi.events.emit("subagent:acknowledge-extension", { id: "pi-audit-loopsec-1" }); });
}
