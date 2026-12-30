/** OMP native task bridge. Pi's pi-subagents RPC remains in subagentBridge.ts. */
import * as fs from "node:fs";
import * as path from "node:path";

import { postTaskProposal, readTaskProposals, taskFor, taskTargetFresh, updateTask, type ProposalInput } from "./board.js";
import { listRuns, loadSecIn, resolveRunDir } from "./store.js";
import { redactSecrets } from "./redaction.js";
import type { AuditTask, AuditProposal, AuditAgentRole } from "./types.js";

type ToolEvent = { toolName?: string; toolCallId?: string; input?: unknown; details?: unknown;
  structuredContent?: unknown; isError?: boolean; content?: Array<{ type?: string; text?: string }> };
type TaskContext = { cwd: string; agent?: { kind?: string }; sessionManager?: { getSessionId?: () => string } };

function object(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}
function modelName(value: unknown): string | undefined {
  if (typeof value === "string" && value.trim()) {
    return value.trim().replace(/:(?:off|low|medium|high|xhigh|max|auto)$/i, "");
  }
  const v = object(value);
  const provider = typeof v.provider === "string" ? v.provider : typeof v.providerId === "string" ? v.providerId : "";
  const id = typeof v.id === "string" ? v.id : typeof v.model === "string" ? v.model : "";
  return provider && id ? `${provider}/${id}` : id || undefined;
}
function marker(task: AuditTask): string { return `GOALSEC_D_ID=${task.taskId} GOALSEC_REQUEST_ID=${task.requestId}`; }
function taskItems(input: unknown): Record<string, unknown>[] {
  const value = object(input);
  return Array.isArray(value.tasks) ? value.tasks.map(object) : [value];
}
function proposalData(result: Record<string, unknown>): Record<string, unknown> | undefined {
  const structured = object(result.structuredOutput);
  if (structured.status && structured.status !== "valid") return undefined;
  if (Object.keys(object(structured.data)).length > 0) return object(structured.data);
  const output = typeof result.output === "string" ? result.output.trim() : "";
  if (!output || output.length > 30_000) return undefined;
  try { return object(JSON.parse(output.replace(/^```(?:json)?\s*|\s*```$/g, ""))); }
  catch { return undefined; }
}

function proposalInput(proposal: Record<string, unknown>, role: AuditAgentRole): ProposalInput {
  return {
    claim: String(proposal.claim ?? ""), claimScope: proposal.claimScope as ProposalInput["claimScope"],
    verdict: proposal.verdict as AuditProposal["verdict"], phase: "final", summary: String(proposal.summary ?? ""),
    locations: Array.isArray(proposal.locations) ? proposal.locations as ProposalInput["locations"] : [],
    evidenceIds: Array.isArray(proposal.evidenceIds) ? proposal.evidenceIds as string[] : [],
    missing: Array.isArray(proposal.missing) ? proposal.missing as string[] : [],
    nextQuestions: Array.isArray(proposal.nextQuestions) ? proposal.nextQuestions as string[] : [],
    artifactPaths: Array.isArray(proposal.artifactPaths) ? proposal.artifactPaths as string[] : [],
    ...(role === "exp-builder" ? {
      experimentOutcome: proposal.experimentOutcome as ProposalInput["experimentOutcome"],
      experimentClaim: String(proposal.experimentClaim ?? ""),
    } : {}),
  };
}

export class OmpNativeBridge {
  readonly kind = "omp-task";

  async call(method: string): Promise<{ version: 1; requestId: string; success: boolean; data?: unknown }> {
    return { version: 1, requestId: "omp-native-task", success: method === "ping",
      data: { transport: "OMP native task", blocking: true } };
  }

  async spawn(projectRoot: string, _sessionId: string, task: AuditTask): Promise<AuditTask> {
    if (task.outputDir) fs.mkdirSync(task.outputDir, { recursive: true });
    const prompt = [
      marker(task),
      `Goal ${task.goalId}; investigate this ${task.role} question: ${task.question}`,
      `Starting original files: ${task.targetRef.files.map((item) => `${item.file} sha256=${item.sha256}`).join("; ")}.`,
      `Follow other original project files, routes, configuration and dependencies as needed to answer the question. Use any available tools, MCP services and relevant skills.`,
      `Task constraints: ${task.constraints.join("; ") || "none beyond the audited project and assigned question"}.`,
      `Write generated files only under ${task.outputDir ?? projectRoot}; leave original files unchanged.`,
      `Finish with one structured yield object: claim, claimScope, verdict, summary, locations, evidenceIds, missing, nextQuestions, artifactPaths.`,
      `Keep claim 8–1000 characters and summary under 4000; cite at most 20 original locations. A binary location may use one 0x address, a 0xstart-0xend range, or a symbol/section name.`,
      `For a newly discovered original file, include the SHA-256 observed when reading it in its location. The parent checks current hashes again.`,
      `Use only existing formal evidence IDs; omit unknown IDs. Generated scripts/logs belong in artifactPaths, not locations.`,
      `For exp-builder also include experimentOutcome and experimentClaim for the effect actually tested.`,
      `The parent will independently review this proposal; do not claim the whole goal is proven.`,
    ].join("\n");
    const runNo = /sec(\d+)/.exec(task.runDir)?.[1] ?? "0";
    const name = `Goalsec${runNo}${task.taskId.replace(/[^A-Za-z0-9]/g, "")}`.slice(0, 32);
    const native = { context: `Audited goalsec run ${task.runDir} in ${projectRoot}. The assigned files are starting points; follow relevant evidence across the audited project.`,
      tasks: [{ name, agent: task.role, task: prompt,
        solutionSpace: "One specific evidence question; investigation paths and available tools are open" }] };
    const note = `Call OMP's native task tool once with these arguments: ${JSON.stringify(native)}. The configured agent is blocking; inspect sec_tasks after it returns.`;
    // OMP resolves task.agentModelOverrides before agent frontmatter. Its native result
    // is the authority for the actual model; this bridge must not pin a stale default.
    updateTask(projectRoot, task.runDir, task.taskId, { note });
    return taskFor(projectRoot, task.runDir, task.taskId) ?? task;
  }

  async reconcileAll(projectRoot?: string): Promise<void> {
    if (!projectRoot) return;
    for (const run of listRuns(projectRoot)) {
      for (const task of loadSecIn(projectRoot, run.dir)?.snapshot.auditTasks ?? []) {
        if (task.state === "completed" && task.nativeToolCallId &&
            readTaskProposals(projectRoot, run.dir, task.taskId).proposals.length === 0) {
          this.recoverArchivedProposal(projectRoot, run.dir, task.taskId);
        }
      }
    }
  }

  recoverArchivedProposal(projectRoot: string, runDir: string, taskId: string):
    { ok: true; proposalId: string } | { ok: false; error: string } {
    if (!/^D-\d+$/.test(taskId)) return { ok: false, error: "provide one D-id" };
    const task = taskFor(projectRoot, runDir, taskId);
    const runRoot = resolveRunDir(projectRoot, runDir);
    if (!task || !runRoot || task.state !== "completed" || !task.nativeToolCallId ||
        task.childReportedState !== "complete" || !taskTargetFresh(projectRoot, task)) {
      return { ok: false, error: "the completed OMP task or its original target fingerprint is unavailable" };
    }
    let output: string;
    try {
      const realRunRoot = fs.realpathSync(runRoot);
      const file = fs.realpathSync(path.join(runRoot, "blackboard", "sessions", taskId, "omp-task-output.txt"));
      if (!file.startsWith(realRunRoot + path.sep) || fs.statSync(file).size > 30_000) {
        return { ok: false, error: "archived OMP result is outside this run or exceeds the proposal limit" };
      }
      output = fs.readFileSync(file, "utf8");
    } catch { return { ok: false, error: "archived OMP result is missing or unreadable" }; }
    const proposal = proposalData({ output });
    if (!proposal) return { ok: false, error: "archived OMP result is not one structured proposal" };
    const posted = postTaskProposal(projectRoot, runDir, taskId, task.role,
      proposalInput(proposal, task.role), { recoverCompletedOmp: true });
    if (!posted.ok) return { ok: false, error: posted.error };
    updateTask(projectRoot, runDir, taskId, { note: `OMP archived result recovered as ${posted.value.proposalId}; awaits main evidence review` });
    return { ok: true, proposalId: posted.value.proposalId };
  }

  finishUnlaunched(projectRoot: string, sessionId: string): void {
    for (const run of listRuns(projectRoot)) {
      for (const task of loadSecIn(projectRoot, run.dir)?.snapshot.auditTasks ?? []) {
        if (task.ownerSessionId === sessionId && task.state === "queued" && task.note?.startsWith("Call OMP's native task")) {
          updateTask(projectRoot, run.dir, task.taskId,
            { state: "blocked", note: "OMP native task was not invoked in this turn; inspect the D-id and delegate a distinct question if needed" });
        }
      }
    }
  }

  async stopRunTasks(projectRoot: string, sessionId: string, runDir: string): Promise<void> {
    for (const task of loadSecIn(projectRoot, runDir)?.snapshot.auditTasks ?? []) {
      if (task.ownerSessionId === sessionId && ["queued", "running", "launch_unknown"].includes(task.state)) {
        updateTask(projectRoot, runDir, task.taskId, { state: "stopped", terminalProof: "unknown",
          note: "goalsec stop recorded; OMP native task process termination was not independently verified" });
      }
    }
  }

  onToolCall(event: ToolEvent, ctx: TaskContext): void {
    if (ctx.agent?.kind !== "main" || event.toolName !== "task" || !event.toolCallId) return;
    const owner = ctx.sessionManager?.getSessionId?.();
    if (!owner) return;
    for (const item of taskItems(event.input)) {
      const text = typeof item.task === "string" ? item.task : "";
      const match = /GOALSEC_D_ID=(D-\d+) GOALSEC_REQUEST_ID=([a-f0-9-]{36})/.exec(text);
      if (!match) continue;
      for (const run of listRuns(ctx.cwd)) {
        const task = loadSecIn(ctx.cwd, run.dir)?.snapshot.auditTasks.find((row) => row.taskId === match[1]);
        if (!task || task.requestId !== match[2] || task.ownerSessionId !== owner || task.role !== item.agent ||
            task.state !== "queued" || !taskTargetFresh(ctx.cwd, task)) continue;
        updateTask(ctx.cwd, run.dir, task.taskId,
          { state: "running", nativeToolCallId: event.toolCallId, note: "OMP native task is running" });
      }
    }
  }

  onToolResult(event: ToolEvent, ctx: TaskContext): void {
    if (ctx.agent?.kind !== "main" || event.toolName !== "task" || !event.toolCallId) return;
    for (const run of listRuns(ctx.cwd)) {
      for (const task of loadSecIn(ctx.cwd, run.dir)?.snapshot.auditTasks ?? []) {
        if (task.nativeToolCallId !== event.toolCallId || task.state !== "running") continue;
        const details = object(event.details ?? event.structuredContent);
        const results = Array.isArray(details.results) ? details.results.map(object) : [];
        const result = results.find((item) => typeof item.task === "string" && item.task.includes(marker(task))) ??
          (results.length === 1 && results[0]?.agent === task.role ? results[0] : undefined) ?? {};
        let archivedOutput: string | undefined;
        const runRoot = resolveRunDir(ctx.cwd, run.dir);
        if (runRoot && typeof result.output === "string" && result.output.trim()) {
          try {
            const sessionDir = path.join(runRoot, "blackboard", "sessions", task.taskId);
            fs.mkdirSync(sessionDir, { recursive: true });
            archivedOutput = path.join(sessionDir, "omp-task-output.txt");
            fs.writeFileSync(archivedOutput, redactSecrets(result.output.slice(0, 2_000_000)).text, "utf8");
          } catch { archivedOutput = undefined; }
        }
        const childReportedState = event.isError || result.error || result.exitCode !== undefined && result.exitCode !== 0
          ? "failed" : "complete";
        const actualModel = modelName(result.resolvedModelIdentity) ?? modelName(result.resolvedModel);
        const modelAttribution = !actualModel ? "unknown"
          : !task.expectedModel ? "reported" : actualModel === task.expectedModel ? "matched" : "mismatched";
        const actualThinkingLevel = typeof result.resolvedThinkingLevel === "string"
          ? result.resolvedThinkingLevel : undefined;
        let proposalNote = "";
        const proposal = proposalData(result);
        if (proposal && childReportedState === "complete" && taskTargetFresh(ctx.cwd, task)) {
          const posted = postTaskProposal(ctx.cwd, run.dir, task.taskId, task.role as AuditAgentRole,
            proposalInput(proposal, task.role as AuditAgentRole));
          proposalNote = posted.ok ? `P-id ${posted.value.proposalId} awaits main review` : `proposal rejected: ${posted.error}`;
        } else {
          const schemaError = object(result.structuredOutput).error;
          proposalNote = typeof schemaError === "string" && schemaError.trim()
            ? `child output rejected by OMP schema: ${redactSecrets(schemaError.slice(0, 500)).text}`
            : "no structured proposal; inspect native task output and original evidence";
        }
        const state = childReportedState === "failed" ? "failed"
          : modelAttribution === "matched" || modelAttribution === "reported" ? "completed" : "blocked";
        updateTask(ctx.cwd, run.dir, task.taskId, { state, childReportedState, modelAttribution,
          ...(actualModel ? { actualModel } : {}),
          ...(actualThinkingLevel ? { actualThinkingLevel } : {}),
          ...(typeof result.requests === "number" ? { childTurnCount: result.requests } : {}),
          ...(typeof result.tokens === "number" ? { childTokens: result.tokens } : {}),
          note: `OMP native task ${childReportedState}; ${proposalNote}${archivedOutput ? `; output copy ${archivedOutput}` : ""}; model attribution ${modelAttribution}${actualThinkingLevel ? `; thinking ${actualThinkingLevel}` : ""}` });
      }
    }
  }
}
