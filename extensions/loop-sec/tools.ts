/**
 * pi-audit-loopsec — extensions/loop-sec/tools.ts
 *
 * The /goalsec tool surface. Legacy sweep records remain readable, but only
 * goal-oriented tools are exposed to the model.
 *
 * The sec tools cover research records, target/skill discovery and recorded execution.
 * The ONE hard rule lives in validateFinding (sec.ts): a finding carries an
 * artifact, or it is not recorded.
 */

import { defineTool, type ExtensionAPI, type ExtensionContext } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";

import {
  SEVERITIES,
  SEC_SURFACE_KINDS,
  clip,
  reachesTheBar,
  type SecFindingPatch,
  type SecSurfaceKind,
  type Severity,
} from "./types.js";
import { abandonGoal, blockGoal, concludeGoalInconclusive, escalateItem, evidenceCounts, evidenceGrade, examineSurfaceWithFinding, findingGoalFeedback, findingsInState, goalScanTerms, goalSourceInventory, goalStates, goalTally, looksDestructive, recordConstraint, recordGoal, recordResearch, recallRecords, renderEvidenceLedger, renderResearchMemory, sameFileNeighbours, scopeCategoryEvidenceMatches, showRecord, recordObservation, clearSurface, digSurface, recordFinding, recordSurface, reopenSurface, surfaceProgress, updateFinding, updateSurface, verifyFinding } from "./sec.js";
import { loadSec, secStateDir } from "./store.js";
import { noteSecToolCall } from "./activity.js";
import { executionArtifactManifestCurrent, readExecutions, runExecution, uniqueExecution } from "./execution.js";
import { archiveCoverageCurrent, listArchiveCoverage, mappedArchiveSourcesCurrent } from "./archiveCoverage.js";
import { jvmVerificationCurrent, readJvmVerifications, recordJvmVerification } from "./jvmVerifier.js";
import { captureCompiledAnalysis, compiledAnalysisFor, indexCompiledExecution,
  inspectCompiledUnit, nativeCoverageFor, queryCompiledEdges, queryCompiledUnits } from "./compiledIndex.js";
import { compiledHopCurrent, readCompiledHops, recordCompiledHop } from "./compiledHopVerifier.js";
import { compiledCoverageSummary, recordCompiledReview } from "./compiledCoverage.js";
import { discoverTarget, readTargetManifest, saveTargetManifest } from "./targetManifest.js";
import { loadRoutedSkill, piSkillsDir, skillSummary, suggestSkillNames } from "./skillRouter.js";
import { planSourceScans, recordSourceScan } from "./sourceScan.js";
import { artifactIndexPath, artifactIndexStatus, indexExecutionArtifacts, maintainArtifactIndex,
  queryArtifactGraph, queryArtifactIndex, syncVerifiedArtifactEdges } from "./artifactIndex.js";
import { readScopeReviews, recordScopeReview, scopePlan } from "./scopeReview.js";
import { readArtifactDispositions, recordArtifactDisposition } from "./artifactScope.js";
import { readBinaryVerifications, recordBinaryVerification } from "./binaryPathVerifier.js";
import { linkVerificationCurrent, readLinkVerifications, recordLinkVerification, type ArtifactLinkClaim } from "./artifactLinks.js";
import { inspectRuntimeIdentity, readRuntimeIdentities, recordRuntimeIdentity } from "./runtimeIdentity.js";
import { readGoalProofs, runWitnessedGoalProof } from "./goalProof.js";
import { allowDestructiveProbesOf } from "./settings.js";
import { boardSummary, createAuditTask, readTaskProposals, repairTaskOutbox, reviewProposal, taskFor, taskTargetFresh, AUDIT_ROLES } from "./board.js";
import { listRuns, loadSecIn, readActiveRun, readTurnClaim } from "./store.js";
import type { SubagentBridge } from "./subagentBridge.js";
import { loadSettings } from "./settings.js";
import { loadMcpCatalog } from "./mcpCatalog.js";
import { readRunPerformance } from "./runProjection.js";

// The activity counter lives in activity.ts, which imports nothing: a test that needs it must not
// pull in the host SDK through this file. Third time this bit, so the seam is now structural.
export { noteSecToolCall, secToolCallCount } from "./activity.js";

function text(value: string, details: Record<string, unknown> = {}): { content: Array<{ type: "text"; text: string }>; details: Record<string, unknown> } {
  return { content: [{ type: "text", text: value }], details };
}

function toolError(value: string): { content: Array<{ type: "text"; text: string }>; details: Record<string, unknown>; isError: true } {
  return { content: [{ type: "text", text: value }], details: {}, isError: true };
}

function projectRootOf(ctx: ExtensionContext): string {
  return ctx.cwd;
}

function researchRepairHint(root: string, snapshot: ReturnType<typeof loadSec>["snapshot"]): string {
  const round = snapshot.loop?.round ?? 0;
  const current = [
    ...snapshot.observations.filter((item) => item.round === round).map((item) => `${item.id} ${item.location ? `${item.location.file}:${item.location.line}` : (item.files ?? []).join(", ")}`),
    ...snapshot.findings.filter((item) => item.round === round).map((item) => `${item.id} ${item.location ? `${item.location.file}:${item.location.line}` : item.artifactLocation ? `${item.artifactLocation.file}@${item.artifactLocation.address}` : "evidence excerpt"}`),
    ...snapshot.surfaces.filter((item) => item.round === round && (item.status === "examined" || item.status === "cleared"))
      .map((item) => `${item.id} ${item.artifactLocation ? `${item.artifactLocation.file}@${item.artifactLocation.address}` :
        item.location ? `${item.location.file}:${item.location.line}` : "unlocated"}`),
    ...readExecutions(root).filter((item) => item.round === round && item.exitCode === 0 && item.inputHashes.length > 0)
      .map((item) => `${item.id} ${item.inputHashes.map((file) => file.file).join(", ")}`),
    ...readBinaryVerifications(root).filter((item) => item.round === round && item.status !== "unknown")
      .map((item) => `${item.id} ${item.status} ${item.claim.file} ${item.claim.calls.map((hop) => hop.at).join("→")}`),
    ...readCompiledHops(root).filter((item) => item.round === round && item.status !== "unknown")
      .map((item) => `${item.id} ${item.status} ${item.claim.file}@${item.claim.at}`),
    ...readJvmVerifications(root).filter((item) => item.round === round && item.status !== "unknown")
      .map((item) => `${item.id} ${item.status} ${item.claim.file}@${item.observed?.at ?? "?"}`),
  ].slice(0, 12);
  return `Current-round evidence candidates (verify freshness): ${current.length ? current.join("; ") : "none recorded"}. ` +
    "For advanced/refuted handoff cite at least one current-round O/F/examined S, fingerprinted E or matching-status B/H/J; " +
    "for unresolved/blocked name the missing fact. Keep research.next and handoff.nextTask to one action.";
}




export function registerSecTools(pi: ExtensionAPI, subagents?: SubagentBridge): void {
  pi.registerTool(defineTool({
    name: "sec_delegate_suggest",
    label: "Suggest bounded subagent questions from this goalsec run's current gaps",
    description: "Read-only suggestions with existing goal IDs and current target files. The main auditor decides whether to delegate; no child is launched.",
    promptSnippet: "sec_delegate_suggest — inspect optional role/task cards before a long independent investigation",
    parameters: Type.Object({ goalId: Type.Optional(Type.String()) }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      const runDir = (readTurnClaim(root) ?? readActiveRun(root))?.dir;
      if (!runDir) return text("No selected goalsec run");
      const snapshot = loadSecIn(root, runDir)?.snapshot;
      const loop = snapshot?.loop;
      if (!snapshot || !loop || !Array.isArray(loop.goals)) return text("No goal run to inspect");
      if (loadSettings(root, runDir).settings.subagentMode !== "on") return text("Set /goalsec config subagentMode=on to use audited delegation");
      const goal = params.goalId ? loop.goals.find((item) => item.id === params.goalId)
        : loop.goals.find((item) => item.state === "open") ?? loop.goals[0];
      if (!goal) return text("No matching declared goal");
      const inventory = goalSourceInventory(snapshot, root);
      const sourceFiles = inventory.fileFingerprints.map((item) => item.file)
        .filter((file) => !file.startsWith(".pi-loopsec/") && !file.startsWith(".pi-hypothesis/"))
        .sort((a, b) => Number(/(?:entry|auth|route|controller|api)/i.test(b)) -
          Number(/(?:entry|auth|route|controller|api)/i.test(a)) || a.localeCompare(b));
      const manifest = readTargetManifest(root, runDir);
      const artifact = manifest?.artifacts.find((item) => item.priority <= 3 && item.sha256);
      const suggestions: Array<Record<string, unknown>> = [];
      const existingTasks: Array<Record<string, unknown>> = [];
      const propose = (card: { role: "source-flow" | "reverse"; targetFiles: string[]; [key: string]: unknown }): void => {
        const existing = snapshot.auditTasks.find((task) => task.goalId === goal.id && task.role === card.role &&
          taskTargetFresh(root, task) && card.targetFiles.every((file) =>
            task.targetRef.files.some((target) => target.file === file)));
        if (existing) existingTasks.push({ taskId: existing.taskId, role: existing.role, state: existing.state,
          targetFiles: existing.targetRef.files.map((item) => item.file),
          next: `sec_tasks action=show taskId=${existing.taskId}; inspect the result, then delegate only a distinct unanswered question` });
        else suggestions.push(card);
      };
      if (artifact) propose({ role: "reverse", goalId: goal.id,
        question: `Inspect one goal-relevant internal call or data edge in original ${artifact.file} (${artifact.kind}); give its exact coordinate and current hash, or state the missing fact.`,
        targetFiles: [artifact.file], provenance: "original artifact fingerprinted by target manifest",
        suggestedTool: artifact.suggestedTool, toolAvailable: artifact.toolAvailable,
        toolCandidates: (artifact.toolCandidates ?? []).slice(0, 8).map((id) => {
          const tool = manifest?.toolCatalog?.find((item) => item.id === id);
          return { id, available: tool?.available ?? false, capabilities: tool?.capabilities ?? [] };
        }),
        mcpCandidates: (artifact.mcpCandidates ?? []).map((id) => manifest?.mcpAnalyzers?.find((item) => item.id === id)),
        independentVerifier: artifact.kind === "elf"
          ? "sec_binary_verify supports only x86-64 ELF direct calls and straight-line rdi; check the actual architecture first"
          : "no built-in independent path verifier for this format; use available Pi tools and keep unverified hops unknown",
        evidenceIds: [], constraints: ["Keep the original artifact unchanged"],
        why: "An artifact edge can be investigated independently of source entry/auth review" });
      if (sourceFiles.length > 0) propose({ role: "source-flow", goalId: goal.id,
        question: `First confirm whether ${sourceFiles.slice(0, 3).join(", ")} are original target implementation files. If so, trace external input and authentication; otherwise report the missing original files.`,
        targetFiles: sourceFiles.slice(0, 3), provenance: "source scan candidate; original-target role unconfirmed",
        evidenceIds: [], constraints: ["Respect this run's recorded scope and test boundaries"],
        why: "Source candidates need provenance checked before an entry/auth conclusion" });
      return text(JSON.stringify({ runDir, goalId: goal.id, suggestions, existingTasks,
        note: "Suggestions are optional. Inspect existing tasks before repeating a question. Keep the main audit in the parent; edit one question before sec_delegate. Omit threadId unless already recorded and cite only current fingerprinted evidenceIds." }, null, 2));
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_delegate",
    label: "Delegate one goalsec evidence question to a configured subagent",
    description: "Create a run-bound task for one of the five configured Pi subagents. The main session remains the auditor; child output is an unaccepted proposal. This tool never overrides the role's model or blocks native Pi tools.",
    promptSnippet: "sec_delegate — ask one bounded evidence question of source-flow, reverse, chain, skeptic or exp-builder",
    promptGuidelines: [
      "Choose a role from the current evidence gap. Give one answerable question, not a whole-project audit or a fixed five-role pipeline.",
      "For reverse/exp-builder, name one binary routine, call edge, guard, or local effect. The child can post an unresolved checkpoint before deeper work; a final proposal does not need a long prose report.",
      "Task completion and proposal acceptance are separate; confirm original files and formal O/F/S/E/B/J/H evidence in the main run.",
      "threadId is optional and must already exist in sec_research. Do not cite passive bash E-ids without current target inputHashes; rerun sec_exec with inputFiles or omit evidenceIds for a new independent question.",
    ],
    parameters: Type.Object({
      role: Type.Union(AUDIT_ROLES.map((role) => Type.Literal(role))),
      goalId: Type.String(), threadId: Type.Optional(Type.String()), question: Type.String({ description: "One concrete evidence question that a child can answer within its task timeout." }),
      evidenceIds: Type.Optional(Type.Array(Type.String())), targetFiles: Type.Array(Type.String()),
      constraints: Type.Optional(Type.Array(Type.String())), testTarget: Type.Optional(Type.String()),
      outputDir: Type.Optional(Type.String()), worktree: Type.Optional(Type.Boolean()),
    }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      if (!subagents) return text("pi-subagents bridge was not registered in this Pi session");
      const claim = readTurnClaim(ctx.cwd);
      if (!claim) return text("sec_delegate needs an active /goalsec work turn");
      const created = createAuditTask(ctx.cwd, claim.dir, ctx.sessionManager.getSessionId(),
        { role: params.role, goalId: params.goalId, threadId: params.threadId,
          question: params.question, evidenceIds: params.evidenceIds ?? [], targetFiles: params.targetFiles,
          constraints: params.constraints ?? [], testTarget: params.testTarget, outputDir: params.outputDir,
          worktree: params.worktree });
      if (!created.ok) return text(created.error);
      const task = await subagents.spawn(ctx.cwd, ctx.sessionManager.getSessionId(), created.value);
      return text(`${task.taskId} · ${task.role} · ${task.state}${task.subagentRunId ? ` · run ${task.subagentRunId}` : ""}\n${task.note ?? ""}\nUse sec_tasks to inspect the child proposal; only the main run can adopt formal evidence.`,
        { taskId: task.taskId, state: task.state, subagentRunId: task.subagentRunId });
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_tasks",
    label: "Inspect and review goalsec subagent tasks",
    description: "List or inspect run-bound tasks and unaccepted proposals; reconcile status or record a main-session accept/reject/reopen linked to formal evidence.",
    promptSnippet: "sec_tasks — read child proposals and explicitly accept or reject them after checking original evidence",
    parameters: Type.Object({
      action: Type.Optional(Type.Union([Type.Literal("list"), Type.Literal("show"), Type.Literal("reconcile"), Type.Literal("repair"), Type.Literal("recover"),
        Type.Literal("accept"), Type.Literal("reject"), Type.Literal("reopen")])),
      runDir: Type.Optional(Type.String()), taskId: Type.Optional(Type.String()),
      subagentRunId: Type.Optional(Type.String({ description: "Resolve the goalsec run from a pi-subagents completion run ID." })),
      proposalId: Type.Optional(Type.String()),
      formalEvidenceIds: Type.Optional(Type.Array(Type.String())), reason: Type.Optional(Type.String()),
    }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const matches = !params.runDir && (params.subagentRunId || params.taskId)
        ? listRuns(ctx.cwd).filter((run) => (loadSecIn(ctx.cwd, run.dir)?.snapshot.auditTasks ?? [])
          .some((task) => params.subagentRunId ? task.subagentRunId === params.subagentRunId : task.taskId === params.taskId)) : [];
      if (matches.length > 1) return text("task or subagent run ID is ambiguous across goalsec runs; provide runDir");
      if (!params.runDir && (params.subagentRunId || params.taskId) && matches.length === 0) {
        return text("task or subagent run ID is not linked to a goalsec run yet; reconcile its request alias or provide a known runDir");
      }
      const runDir = params.runDir ?? matches[0]?.dir ?? readActiveRun(ctx.cwd)?.dir;
      if (!runDir) return text("Select a /goalsec run or provide runDir");
      const action = params.action ?? "list";
      if (action === "reconcile") {
        if (!subagents) return text("pi-subagents bridge unavailable");
        await subagents.reconcileAll(ctx.cwd, ctx.sessionManager.getSessionId());
      }
      if (action === "recover") {
        if (!params.taskId) return toolError("Recover one completed OMP task with taskId=D-xxxx");
        const recover = (subagents as unknown as { recoverArchivedProposal?:
          (root: string, run: string, taskId: string) => { ok: true; proposalId: string } | { ok: false; error: string } } | undefined)
          ?.recoverArchivedProposal;
        if (!recover) return toolError("Archived proposal recovery is available in OMP native task mode only");
        const result = recover.call(subagents, ctx.cwd, runDir, params.taskId);
        return result.ok ? text(`${params.taskId} recovered as ${result.proposalId}; inspect and review it with sec_tasks`)
          : toolError(`OMP task recovery failed: ${result.error}`);
      }
      if (action === "repair") {
        if (!params.taskId) return text("taskId is required to repair one completed task's torn outbox tail");
        const task = taskFor(ctx.cwd, runDir, params.taskId);
        if (!task) return text("task is not in this run");
        const repaired = repairTaskOutbox(ctx.cwd, runDir, params.taskId);
        return text(repaired.ok ? `Outbox repaired; dropped ${repaired.value} incomplete byte(s)` : repaired.error);
      }
      if (["accept", "reject", "reopen"].includes(action)) {
        if (!params.taskId || !params.proposalId) return text("taskId and proposalId are required for review");
        const task = taskFor(ctx.cwd, runDir, params.taskId);
        if (!task) return text("task is not in this run");
        if (!readTaskProposals(ctx.cwd, runDir, task.taskId).proposals.some((item) => item.proposalId === params.proposalId)) {
          return text("proposalId is not in the specified task");
        }
        if (task.ownerSessionId !== ctx.sessionManager.getSessionId() && ["queued", "launch_unknown", "running"].includes(task.state)) {
          return text(`task is still owned by Pi session ${task.ownerSessionId}; inspect its exact subagent run before reviewing`);
        }
        const reviewed = reviewProposal(ctx.cwd, runDir, params.proposalId,
          action === "accept" ? "accepted" : action === "reject" ? "rejected" : "reopened",
          params.formalEvidenceIds ?? [], params.reason ?? "");
        return text(reviewed.ok ? `${reviewed.value.proposalId} ${reviewed.value.decision}${reviewed.value.partialTask ? ` (partial child task: ${reviewed.value.taskStateAtReview}; child experiment claim is not a main-session reproduction verdict)` : ""}; formal evidence: ${reviewed.value.formalEvidenceIds.join(", ") || "none"}` : reviewed.error);
      }
      const board = boardSummary(ctx.cwd, runDir, params.taskId, params.proposalId);
      if (!board.ok) return text(board.error);
      if (action === "show") return text(JSON.stringify(board.value, null, 2));
      const tasks = (board.value.tasks ?? []) as Array<{ taskId: string; role: string; state: string; subagentRunId?: string; actualModel?: string; ownerSessionId: string; note?: string }>;
      const sessionId = ctx.sessionManager?.getSessionId?.();
      return text(tasks.map((task) => `${task.taskId} ${task.role} ${task.state}${task.subagentRunId ? ` run=${task.subagentRunId}` : ""}${task.actualModel ? ` model=${task.actualModel}` : ""} proposals=${readTaskProposals(ctx.cwd, runDir, task.taskId).proposals.length}${task.ownerSessionId !== sessionId ? ` · original session ${task.ownerSessionId}; inspect exact subagent run, do not relaunch automatically` : ""}${task.note ? ` — ${task.note}` : ""}`).join("\n") || "No delegated tasks in this run");
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_binary_verify",
    label: "Independently verify direct binary call and argument hops",
    description: "Check a proposed x86-64 ELF path against fresh radare2 disassembly and original SHA-256. Supports straight-line rdi forwarding through direct calls to an imported function or internal function address. Indirect calls, rewritten arguments, branches, unsupported architectures and external reachability remain unknown. A B-id is internal-path evidence, never an exploit verdict by itself.",
    promptSnippet: "sec_binary_verify — verify direct x86-64 ELF address-to-address hops",
    parameters: Type.Object({
      id: Type.Optional(Type.String({ description: "Read a previously recorded B-id instead of running analysis." })),
      file: Type.Optional(Type.String({ description: "Project-relative original ELF path from sec_target." })),
      sha256: Type.Optional(Type.String({ description: "Original ELF SHA-256 from sec_target." })),
      source: Type.Optional(Type.Object({ kind: Type.Union([Type.Literal("parameter"), Type.Literal("argv")]),
        at: Type.String({ description: "Function entry for parameter mode, or mov rdi,[rsi+8] for argv mode." }),
        carrier: Type.Literal("rdi") })),
      calls: Type.Optional(Type.Array(Type.Object({ at: Type.String({ description: "Address of a direct call instruction." }),
        target: Type.String({ description: "Exact direct target, including PLT import for final call." }),
        carrier: Type.Literal("rdi") }))),
      terminal: Type.Optional(Type.Union([
        Type.Object({ importedFunction: Type.String({ description: "Exact imported symbol, such as system, strcpy or memcpy." }) }),
        Type.Object({ functionAddress: Type.String({ description: "Hex address of the final internal function entry." }) }),
      ])),
    }),
    async execute(_id, params, signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      if (params.id) {
        const found = readBinaryVerifications(root).find((item) => item.id === params.id);
        return found ? text(JSON.stringify(found, null, 2), { binaryVerificationId: found.id }) : text(`${params.id} not found in this run`);
      }
      if (!params.file || !params.sha256 || !params.source || !params.calls || !params.terminal) {
        return text("file, sha256, source, calls and terminal are required when recording a binary verification.");
      }
      const result = await recordBinaryVerification(root, { file: params.file, sha256: params.sha256,
        source: params.source, calls: params.calls, terminal: params.terminal }, signal);
      if (!result.ok) return text(result.error);
      const proof = result.value;
      return text(`${proof.id} · ${proof.status} · ${proof.entryScope}\n${proof.note}\n` +
        proof.hops.map((hop) => `${hop.from} → ${hop.to}: ${hop.status} — ${hop.reason}`).join("\n") +
        "\nThis does not establish remote reachability, authentication bypass or an exploit effect.",
        { binaryVerificationId: proof.id, status: proof.status });
    },
  }));
  const proofAnchor = Type.Union([
    Type.Object({ kind: Type.Literal("binary"), file: Type.String(), sha256: Type.String(),
      address: Type.String(), symbol: Type.Optional(Type.String({ description: "Required for PYC/.NET H-id anchors to disambiguate code objects or methods." })) }),
    Type.Object({ kind: Type.Literal("source"), file: Type.String(), sha256: Type.String(), line: Type.Number() }),
    Type.Object({ kind: Type.Literal("runtime"), executionId: Type.String() }),
  ]);
  const linkFrom = Type.Union([
    Type.Object({ kind: Type.Literal("binary"), file: Type.String(), sha256: Type.String(), address: Type.String() }),
    Type.Object({ kind: Type.Literal("source"), file: Type.String(), sha256: Type.String(), line: Type.Number() }),
  ]);
  const linkTo = Type.Object({ kind: Type.Literal("binary"), file: Type.String(), sha256: Type.String(), address: Type.String() });
  pi.registerTool(defineTool({
    name: "sec_link_verify",
    label: "Independently check a cross-file or cross-artifact link",
    description: "Re-read current originals and use a bounded analyzer to check one precise source/config-to-bytecode, Python bytecode import/call, or ELF import/relocation/export link. An L-id proves only that static link, not external reachability or a complete exploit path. Unsupported forms remain unknown and native tools stay available.",
    promptSnippet: "sec_link_verify — check a typed link between two current original files",
    parameters: Type.Object({
      id: Type.Optional(Type.String({ description: "Read an existing L-id and its current file status." })),
      kind: Type.Optional(Type.Union([Type.Literal("pyc-config-read"), Type.Literal("pyc-import-call"), Type.Literal("elf-symbol-bind")])),
      from: Type.Optional(linkFrom), to: Type.Optional(linkTo),
      literal: Type.Optional(Type.String({ description: "pyc-config-read: literal config filename loaded by the bytecode." })),
      module: Type.Optional(Type.String({ description: "pyc-import-call: imported module name." })),
      member: Type.Optional(Type.String({ description: "pyc-import-call: directly called member in that module." })),
      symbol: Type.Optional(Type.String({ description: "elf-symbol-bind: exact imported/exported symbol." })),
    }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      if (params.id) {
        const found = readLinkVerifications(root).find((item) => item.id === params.id);
        return found ? text(JSON.stringify({ ...found, current: linkVerificationCurrent(root, found) }, null, 2),
          { linkVerificationId: found.id }) : text(`${params.id} not found in this run`);
      }
      if (!params.kind || !params.from || !params.to) return toolError("kind, from and to are required for a new link check");
      let claim: ArtifactLinkClaim;
      if (params.kind === "pyc-config-read" && params.from.kind === "source") {
        claim = { kind: params.kind, from: params.from, to: params.to, literal: params.literal ?? "" };
      } else if (params.kind === "pyc-import-call" && params.from.kind === "binary") {
        claim = { kind: params.kind, from: params.from, to: params.to,
          module: params.module ?? "", member: params.member ?? "" };
      } else if (params.kind === "elf-symbol-bind" && params.from.kind === "binary") {
        claim = { kind: params.kind, from: params.from, to: params.to, symbol: params.symbol ?? "" };
      } else return toolError("link kind and from anchor are incompatible");
      const verified = recordLinkVerification(root, claim);
      if (!verified.ok) return toolError(verified.error);
      const proof = verified.value;
      return text(`${proof.id} · ${proof.status} · ${proof.reason}\n${proof.checks.join("\n")}\nThis L-id proves a bounded static connection only.`,
        { linkVerificationId: proof.id, status: proof.status });
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_runtime_identity_verify",
    label: "Check the identity of ELF artifacts mapped by a local listener process",
    description: "On Linux, confirm one PID owns the specified IPv4 listening socket and has mapped the declared original ELF bytes. Records an R-id with the process start time, socket inode and module paths. Remote targets and Python bytecode modules remain unknown without another runtime adapter.",
    promptSnippet: "sec_runtime_identity_verify — bind a local ELF listener and mapped original libraries",
    parameters: Type.Object({
      id: Type.Optional(Type.String({ description: "Read a previous R-id." })),
      pid: Type.Optional(Type.Number({ description: "Local listener process PID, not the audit client's PID." })),
      host: Type.Optional(Type.String({ description: "Exact local IPv4 address on which that PID listens." })),
      port: Type.Optional(Type.Number({ description: "Exact TCP listening port." })),
      artifacts: Type.Optional(Type.Array(Type.Object({ file: Type.String(), sha256: Type.String(),
        deployedPath: Type.String({ description: "Absolute path of the mapped executable or shared library." }) }))),
    }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      if (params.id) {
        const record = readRuntimeIdentities(root).find((item) => item.id === params.id);
        return record ? text(JSON.stringify({ ...record, liveNow: inspectRuntimeIdentity(root, record.claim) }, null, 2),
          { runtimeIdentityId: record.id }) : text(`${params.id} not found in this run`);
      }
      if (!params.pid || !params.host || !params.port || !params.artifacts) {
        return toolError("pid, host, port and original ELF artifacts are required");
      }
      const checked = recordRuntimeIdentity(root, { pid: params.pid, host: params.host,
        port: params.port, artifacts: params.artifacts });
      return checked.ok ? text(`${checked.value.id} · ${checked.value.status} · ${checked.value.reason}\n` +
        checked.value.bindings.map((binding) => `${binding.file} → ${binding.mappedPath}`).join("\n"),
        { runtimeIdentityId: checked.value.id, status: checked.value.status }) : toolError(checked.error);
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_dynamic_verify",
    label: "Witness a target effect independently of the trigger program's own output",
    description: "Run an audit client with a fresh nonce and a local proxy to the chosen target. The plugin observes target response bytes or a target-IP callback, checking a fresh effect marker and original artifact hashes. Store a GP-id with typed path hops. PoC stdout alone is not proof. Investigation may use any other available tools.",
    promptSnippet: "sec_dynamic_verify — witness a remote effect with target traffic, original hashes and B/H/E/O path evidence",
    promptGuidelines: [
      "Prepare the client with any available tools. During this verifier run it must connect to GOALSEC_PROXY_HOST:GOALSEC_PROXY_PORT, not directly to the real target; the proxy forwards to targetHost:targetPort and records traffic.",
      "The verifier sets GOALSEC_NONCE, GOALSEC_CALLBACK_HOST and GOALSEC_CALLBACK_PORT. Shell adapters supply GOALSEC_PROOF_COMMAND; custom-command supplies GOALSEC_CHALLENGE_JSON with fresh operands and deployed paths. Have the target compute the result and hashes and return them either through its response on the proxied connection or a callback. A local print cannot satisfy the witness.",
      "First attach artifactLocation to the F-id from sec_target. Give current original artifact hashes and their absolute deployedPath on the target for shell challenges. The target command returns those hashes with the random calculation. Add typed hops covering the finding address with located B/H/E/O evidence; H checks one call site and does not replace ELF B-id argument flow. authEvidenceIds must include an O-id tied to original-artifact E/B analysis of the authentication boundary.",
      "Use one exact 0x address per binary anchor; a range belongs in relation. Cross-artifact hops need a current L-id from sec_link_verify; ELF library links in a live local target also need an R-id from sec_runtime_identity_verify. Source-to-source hops need sourceEdge with the exact carrier and kind. Arbitrary MCP Python output is an analysis lead, not an independent path endpoint proof.",
    ],
    parameters: Type.Object({
      goalId: Type.String({ description: "Existing G-id whose impact this run tests." }),
      findingId: Type.String({ description: "Existing F-id with the same impact as the goal." }),
      authMode: Type.Union([Type.Literal("direct"), Type.Literal("bypass")]),
      artifacts: Type.Array(Type.Object({ file: Type.String({ description: "Project-relative original artifact from sec_target." }),
        sha256: Type.String(), deployedPath: Type.Optional(Type.String({ description: "Absolute path on the target host; required for shell challenges." })) })),
      authEvidenceIds: Type.Array(Type.String({ description: "Current authentication-boundary evidence, including an O-id linked to original-artifact E/B analysis." })),
      hops: Type.Array(Type.Object({ from: proofAnchor, to: proofAnchor, relation: Type.String(),
        evidenceIds: Type.Array(Type.String()), capability: Type.Optional(Type.String()),
        linkVerificationId: Type.Optional(Type.String({ description: "Current L-id for this exact cross-file/artifact hop." })),
        sourceEdge: Type.Optional(Type.Object({ kind: Type.Union([Type.Literal("call"), Type.Literal("flow"),
          Type.Literal("storage"), Type.Literal("trigger")]), carrier: Type.String(),
          transfer: Type.Optional(Type.Object({ product: Type.String(), object: Type.String(),
            consumption: Type.String(), trigger: Type.Optional(Type.Object({ file: Type.String(), line: Type.Number() })) })) })) })),
      targetHost: Type.String({ description: "Actual target endpoint host; the verifier's local proxy connects here." }),
      targetPort: Type.Number(), callbackHost: Type.Optional(Type.String({ description: "IP assigned to this machine that the target can reach for callbacks; optional for inline response proofs." })),
      challengeKind: Type.Union([Type.Literal("posix-shell"), Type.Literal("powershell"),
        Type.Literal("custom-command"), Type.Literal("callback")]),
      program: Type.String({ description: "Client executable; run with a reduced environment and no shell wrapper." }),
      args: Type.Array(Type.String({ description: "Client argv. The client reads GOALSEC_* environment variables." })),
      clientFiles: Type.Optional(Type.Array(Type.String({ description: "Additional project-local client script/dependency files to fingerprint." }))),
      runtimeIdentityId: Type.Optional(Type.String({ description: "R-id that binds a local Linux listener PID to every declared mapped ELF at the actual target endpoint." })),
      expectedOutput: Type.Optional(Type.String({ description: "Predeclared target-side effect marker for callback/SSRF mode." })),
      timeoutMs: Type.Optional(Type.Number()), callbackWaitMs: Type.Optional(Type.Number()),
    }),
    async execute(_id, params, signal, _onUpdate, ctx) {
      noteSecToolCall();
      if (!allowDestructiveProbesOf(ctx.cwd) && looksDestructive([params.program, ...params.args].join(" "))) {
        return toolError("Dynamic verification refused: allowDestructiveProbes=false for this project; preparation tools remain available");
      }
      const result = await runWitnessedGoalProof(projectRootOf(ctx), { ...params, signal });
      if (!result.ok) return toolError(`Dynamic verification refused: ${result.error}`);
      const proof = result.value;
      const goal = loadSec(ctx.cwd).snapshot.loop?.goals?.find((item) => item.id === proof.goalId);
      const state = goal ? goalStates(loadSec(ctx.cwd).snapshot, [goal], ctx.cwd)[0] : undefined;
      return text(`${proof.id} · ${proof.status} · ${proof.reason}\n` +
        `Target traffic: ${proof.witness.proxyConnections} connection(s), ${proof.witness.requestBytes} request byte(s); ` +
        `witness channel: ${proof.witness.channel ?? "none"}; peer: ${proof.witness.callbackPeer ?? "none"}. ` +
        `Goal ${proof.goalId}: ${state?.met ? "met by current evidence" : "not yet met; inspect missing entry/auth/path/identity evidence"}.\n` +
        findingGoalFeedback(ctx.cwd, proof.findingId).join("\n"),
      { goalProofId: proof.id, status: proof.status, goalMet: state?.met ?? false });
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_artifact_scope",
    label: "Review compiled artifact groups without dropping them from the inventory",
    description: "Show compiled artifact roles and priorities, or defer/exclude a complete library/runtime group with a reason, current original hashes and evidence. Services stay individually reviewable. This does not prove a vulnerability path.",
    promptSnippet: "sec_artifact_scope — inspect or disposition grouped compiled artifacts",
    parameters: Type.Object({
      role: Type.Optional(Type.Union([Type.Literal("service"), Type.Literal("application"), Type.Literal("plugin"),
        Type.Literal("library"), Type.Literal("runtime"), Type.Literal("unknown")])),
      status: Type.Optional(Type.Union([Type.Literal("deferred"), Type.Literal("excluded")])),
      reason: Type.Optional(Type.String()),
      evidenceIds: Type.Optional(Type.Array(Type.String())),
    }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      const manifest = readTargetManifest(root);
      if (!manifest) return text("Target manifest missing; call sec_target first.");
      if (params.role && params.status) {
        const snapshot = loadSec(root).snapshot;
        const known = new Set([...snapshot.observations.map((item) => item.id), ...snapshot.findings.map((item) => item.id),
          ...snapshot.surfaces.map((item) => item.id), ...readExecutions(root).map((item) => item.id)]);
        const unknown = (params.evidenceIds ?? []).filter((id) => !known.has(id));
        if (unknown.length > 0) return text(`Unknown evidence IDs: ${unknown.join(", ")}`);
        if (params.status === "excluded") {
          const groupFiles = new Set(manifest.artifacts.filter((item) => item.role === params.role).map((item) => item.file));
          const linked = (params.evidenceIds ?? []).some((id) => uniqueExecution(root, id)?.inputHashes.some((file) => groupFiles.has(file.file)) ||
            snapshot.observations.find((item) => item.id === id)?.files?.some((file) => groupFiles.has(file)));
          if (!linked) return text("Excluding a dependency group needs an E-id or located observation tied to a file in that group.");
        }
        const result = recordArtifactDisposition(root, manifest, { role: params.role, status: params.status,
          reason: params.reason ?? "", evidenceIds: params.evidenceIds });
        return result.ok ? text(`${result.value.role}: ${result.value.status} ${result.value.artifacts.length} original artifacts; full hashes retained.`)
          : toolError(result.error);
      }
      const reviews = readArtifactDispositions(root);
      const roles = [...new Set(manifest.artifacts.map((item) => item.role))];
      return text(roles.map((role) => {
        const group = manifest.artifacts.filter((item) => item.role === role);
        const review = reviews.find((item) => item.role === role);
        return `${role}: ${group.length} artifact(s), priority ${Math.min(...group.map((item) => item.priority))}, ${review?.status ?? "open"}${review ? ` — ${review.reason}` : ""}`;
      }).join("\n") || "No compiled artifacts.");
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_scope",
    label: "Review a broad goal's module and vulnerability-class scope",
    description: "Show the automatically proposed module and vulnerability-class checklist for a broad audit, or record an assessed/excluded item with located evidence. A category needs a matching structured capability on an O/F/examined S record; an unrelated location cannot close it. One goal hit does not close unchecked scope.",
    promptSnippet: "sec_scope — inspect or update the broad-audit scope checklist",
    parameters: Type.Object({
      kind: Type.Optional(Type.Union([Type.Literal("module"), Type.Literal("category")])),
      name: Type.Optional(Type.String()),
      status: Type.Optional(Type.Union([Type.Literal("assessed"), Type.Literal("excluded")])),
      evidenceIds: Type.Optional(Type.Array(Type.String())),
      note: Type.Optional(Type.String()),
    }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      const snapshot = loadSec(root).snapshot;
      const manifest = readTargetManifest(root);
      if (!manifest) return text("Target manifest is missing; run sec_target first.");
      const plan = scopePlan(manifest, snapshot.loop?.objective ?? "");
      if (params.kind && params.name && params.status) {
        const scopeName = params.name;
        const known = new Set([...snapshot.findings.map((item) => item.id), ...snapshot.observations.map((item) => item.id),
          ...snapshot.surfaces.map((item) => item.id), ...readExecutions(root).map((item) => item.id)]);
        const unknown = (params.evidenceIds ?? []).filter((id) => !known.has(id));
        if (unknown.length > 0) return text(`Unknown evidence IDs: ${unknown.join(", ")}`);
        if (params.kind === "category" && !(params.evidenceIds ?? []).some((id) =>
          scopeCategoryEvidenceMatches(snapshot, id, scopeName))) {
          return text(`Category ${scopeName} needs a located O/F/examined S with a matching structured capability; unrelated evidence IDs do not review this category.`);
        }
        const result = recordScopeReview(root, plan, { kind: params.kind, name: params.name, status: params.status,
          evidenceIds: params.evidenceIds ?? [], note: params.note ?? "" });
        return result.ok ? text(`Scope ${result.review.kind}:${result.review.name} ${result.review.status} with ${result.review.evidenceIds.join(", ")}`) : text(result.error);
      }
      if (plan.length === 0) return text("This objective does not request comprehensive scope accounting.");
      const reviews = readScopeReviews(root);
      return text(plan.map((item) => {
        const review = reviews.find((entry) => entry.kind === item.kind && entry.name === item.name);
        return `${item.kind}:${item.name} — ${review ? `${review.status} (${review.evidenceIds.join(", ")})` : "open"}`;
      }).join("\n"), { scopeItems: plan.length, reviewed: reviews.length });
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_source_scan",
    label: "Scan the next source shard or an explicit path",
    description: "With no arguments, derive the current queue and scan its next pending source shard. An optional subPath selects one file or directory. Fresh shard fingerprints and progress are saved under this run; generated .class resources do not consume source coverage. A candidate is a review prompt, not a finding.",
    promptSnippet: "sec_source_scan — automatically scan the next missing source shard",
    parameters: Type.Object({ subPath: Type.Optional(Type.String({ description: "Optional project-relative file or directory; omit to take the next pending shard." })),
      planOnly: Type.Optional(Type.Boolean({ description: "Show and save the current shard queue without scanning." })) }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      const snapshot = loadSec(root).snapshot;
      const terms = goalScanTerms(snapshot);
      const plan = planSourceScans(root, terms.impacts, terms.observed, snapshot.loop?.objective ?? "",
        goalSourceInventory(snapshot, root));
      const pending = plan.shards.filter((item) => item.status === "pending");
      const blocked = plan.shards.filter((item) => item.status === "blocked");
      if (params.planOnly) return text(`Source shards: ${plan.covered}/${plan.eligible} current files; ` +
        `${pending.length} pending shard(s), ${blocked.length} blocked. Next: ${pending[0]?.subPath ?? "none"}.` +
        `${plan.reason ? ` Inventory gap: ${plan.reason}.` : ""}`, { pending: pending.length, covered: plan.covered });
      const selected = params.subPath ?? pending[0]?.subPath;
      if (!selected) return text(`No scannable source shard remains: ${plan.covered}/${plan.eligible} current files; ` +
        `${blocked.length} blocked shard(s)${plan.reason ? `; ${plan.reason}` : ""}.`,
        { pending: 0, covered: plan.covered });
      const result = recordSourceScan(root, selected, terms.impacts, terms.observed,
        snapshot.loop?.round ?? 0);
      if (!result.ok) return text(`Source scan not recorded: ${result.error}`);
      const inventory = result.inventory;
      const refreshed = planSourceScans(root, terms.impacts, terms.observed, snapshot.loop?.objective ?? "",
        goalSourceInventory(loadSec(root).snapshot, root));
      return text(`Scanned ${selected}: ${inventory.scannedFiles} source files, ${inventory.scannedLines} lines, ` +
        `${inventory.candidates.length} candidate sites${inventory.truncated ? `; INCOMPLETE: ${inventory.reason}` : ""}.\n` +
        inventory.candidates.slice(0, 25).map((item) => `${item.kind} ${item.file}:${item.line} ${item.signal}`).join("\n") +
        (inventory.candidates.length > 25 ? `\n… ${inventory.candidates.length - 25} more candidates in source-scans.jsonl` : "") +
        `\nProgress: ${refreshed.covered}/${refreshed.eligible} current files; ` +
        `${refreshed.shards.filter((item) => item.status === "pending").length} pending shard(s).`,
        { scannedFiles: inventory.scannedFiles, candidates: inventory.candidates.length, truncated: inventory.truncated,
          covered: refreshed.covered, eligible: refreshed.eligible });
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_skill",
    label: "Find or load an audit skill for this target",
    description: "With topic, recommend only relevant installed Pi skills. With name, load that SKILL.md and record its SHA-256 and usage in this run. Skills guide investigation; they are not vulnerability evidence.",
    promptSnippet: "sec_skill — route a topic to local skills, then load one by name",
    parameters: Type.Object({
      topic: Type.Optional(Type.String({ description: "Question or vulnerability class to route, such as SQL injection or Java deserialization." })),
      name: Type.Optional(Type.String({ description: "Exact skill directory name to load, such as java-audit-pipeline." })),
    }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      if (params.name) {
        const loaded = loadRoutedSkill(root, params.name);
        return loaded.ok ? text(`Skill ${params.name} · ${loaded.file} · sha256 ${loaded.sha256}\n\n${loaded.content}`,
          { skill: params.name, sha256: loaded.sha256 }) : text(loaded.error);
      }
      const manifest = discoverTarget(root, 100_000, loadSec(root).snapshot.loop?.objective ?? "");
      const names = suggestSkillNames(manifest, params.topic ?? "");
      return text(names.length > 0 ? names.map((name) => `${name} — ${piSkillsDir()}/${name}/SKILL.md${skillSummary(name) ? ` · ${skillSummary(name)}` : ""}`).join("\n") :
        "No matching installed skill. Continue with available tools and record the gap.", { skills: names });
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_target",
    label: "Inventory source languages, compiled targets and relevant skills",
    description: "Inventory original source and compiled deliveries independently of generated decompiler output, record a target manifest and name available reverse-engineering tools and local skills. Decompiled source is scanned separately by the source inventory.",
    promptSnippet: "sec_target — discover source, binary artifacts, tools and skills",
    parameters: Type.Object({}),
    async execute(_id, _params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      const manifest = discoverTarget(root, 100_000, loadSec(root).snapshot.loop?.objective ?? "");
      const mcp = loadMcpCatalog();
      const activeTools = new Set((pi as ExtensionAPI & { getActiveTools?: () => string[] }).getActiveTools?.() ?? []);
      manifest.mcpAnalyzers = mcp.profiles.map((profile) => ({ id: profile.id, label: profile.label,
        capabilities: profile.capabilities, artifactKinds: profile.artifactKinds,
        available: activeTools.has(profile.openTool) &&
          profile.queryTools.every((name) => activeTools.has(name)), toolNames: profile.toolNames }));
      if (mcp.errors.length) manifest.toolProfileErrors = [...(manifest.toolProfileErrors ?? []), ...mcp.errors];
      for (const artifact of manifest.artifacts) artifact.mcpCandidates = manifest.mcpAnalyzers
        .filter((profile) => profile.artifactKinds.includes(artifact.kind)).map((profile) => profile.id);
      let file: string;
      try { file = saveTargetManifest(root, manifest); }
      catch (error) { return text(`Target inventory completed but could not be saved: ${String(error)}`); }
      const lines = [
        `Target manifest: ${file}`,
        `Scanned ${manifest.scannedFiles} original-tree files; source languages outside generated decompiler trees: ${JSON.stringify(manifest.sourceLanguages)}; compiled artifacts: ${manifest.artifactCount}`,
        ...(manifest.excludedDirectories.some((item) => /(?:^|\/)(?:jadx-re|jadx-out|cfr-re|cfr-out|decompile-output)$/.test(item))
          ? [`Generated decompiler directories excluded from original-artifact inventory: ${manifest.excludedDirectories.filter((item) => /(?:^|\/)(?:jadx-re|jadx-out|cfr-re|cfr-out|decompile-output)$/.test(item)).slice(0, 8).join(", ")}. Review their source separately; exclusion does not certify it.`]
          : []),
        `Dependency manifests: ${manifest.dependencyManifests.map((item) => item.file).join(", ") || "none"}; optional scanners: ${JSON.stringify(manifest.optionalScanners)}`,
        `Tool profiles: ${manifest.toolCatalog?.length ?? 0} loaded, ${manifest.toolCatalog?.filter((tool) => tool.available).length ?? 0} available; add JSON under the plugin repository's extensions/loop-sec/tool-profiles/, upgrade/reload the installed plugin, then rerun sec_target. Profiles suggest tools and never restrict native tools.`,
        ...(manifest.toolProfileErrors ?? []).map((error) => `TOOL PROFILE ERROR: ${error}`),
        ...(manifest.truncated ? [`INCOMPLETE: ${manifest.reason ?? "inventory limit"}`] : []),
        ...manifest.artifacts.slice(0, 30).map((item) => {
          const candidates = (item.toolCandidates ?? []).slice(0, 6).map((id) => {
            const tool = manifest.toolCatalog?.find((entry) => entry.id === id);
            return `${id}${tool?.available ? " ✓" : " (not installed)"}`;
          });
          const mcpCandidates = (item.mcpCandidates ?? []).map((id) => {
            const tool = manifest.mcpAnalyzers?.find((entry) => entry.id === id);
            return `${id}${tool?.available ? " ✓" : " (not active)"}`;
          });
          return `${item.file} [${item.kind}/${item.role}, priority ${item.priority}] sha256=${item.sha256 ?? "not hashed"} → ${item.suggestedTool} ${item.toolAvailable ? "available" : "unavailable"}${item.skill ? ` · skill ${item.skill}` : ""}\n  CLI candidates: ${candidates.join(", ") || "none"}${(item.toolCandidates?.length ?? 0) > 6 ? `, +${item.toolCandidates!.length - 6} more in manifest` : ""}; MCP candidates: ${mcpCandidates.join(", ") || "none"}`;
        }),
        ...(manifest.artifacts.length > 30 ? [`… ${manifest.artifacts.length - 30} more artifacts in the manifest`] : []),
        ...(manifest.toolCatalog ?? []).filter((tool) => tool.available && (
          manifest.artifacts.some((artifact) => artifact.toolCandidates?.includes(tool.id)) ||
          tool.sourceLanguages.some((language) => manifest.sourceLanguages[language])))
          .slice(0, 24).map((tool) =>
            `Available tool: ${tool.id} (${tool.command}) — ${tool.mode}; ${tool.capabilities.join(", ")}${tool.usage ? `; ${tool.usage}` : ""}`),
        ...(manifest.mcpAnalyzers ?? []).filter((profile) => profile.available &&
          manifest.artifacts.some((artifact) => artifact.mcpCandidates?.includes(profile.id)))
          .map((profile) => `Available MCP analyzer: ${profile.id} — ${profile.capabilities.join(", ")}; open with ${profile.toolNames[0]}, then use its query tools. MCP results gain run-local E-ids with original hash binding when the database matches this target.`),
        ...manifest.suggestedSkills.map((skill) => `Suggested skill: ${skill}`),
      ];
      return text(lines.join("\n"), { manifestPath: file, artifactCount: manifest.artifactCount, truncated: manifest.truncated });
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_exec",
    label: "Run a local audit tool and retain its evidence",
    description: "Run a local program before or after a finding exists, or retrieve a prior E-id. Records argv, cwd, exit, output, input hashes and generated artifacts. This tool does not restrict Pi's bash or other tools. Build and decompile default to an artifact workspace; an argv element matching a declared project inputFiles path is resolved to its absolute original path.",
    promptSnippet: "sec_exec — inspect, build, decompile, test, verify or show an E-id",
    parameters: Type.Object({
      id: Type.Optional(Type.String({ description: "Read a previously recorded E-id instead of running a program." })),
      program: Type.Optional(Type.String({ description: "Executable name or absolute path. Run without a shell." })),
      args: Type.Optional(Type.Array(Type.String(), { description: "Exact argument vector; do not join it into a shell string." })),
      purpose: Type.Optional(Type.Union([Type.Literal("inspect"), Type.Literal("build"), Type.Literal("decompile"), Type.Literal("test"), Type.Literal("verify")])),
      workspace: Type.Optional(Type.Union([Type.Literal("project"), Type.Literal("artifact")], { description: "Project root or a per-execution artifact directory. Build, decompile and test default to artifact." })),
      inputFiles: Type.Optional(Type.Array(Type.String(), { description: "Original project files to fingerprint before execution. Every declared input must be readable and current; large files are streamed without a 50 MB limit." })),
    }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      if (params.id) {
        const found = uniqueExecution(root, params.id);
        return found ? text(JSON.stringify({ ...found, grade: evidenceGrade(loadSec(root).snapshot, root, found.id) }, null, 2),
          { executionId: found.id }) : text(`${params.id} not found or ambiguous in this run`);
      }
      const result = await runExecution(root, { program: params.program ?? "", args: params.args ?? [],
        purpose: params.purpose ?? "inspect", ...(params.workspace ? { workspace: params.workspace } : {}),
        ...(params.inputFiles ? { inputFiles: params.inputFiles } : {}), signal: _signal });
      if (!result.ok) return text(`Execution failed: ${result.error}`);
      const record = result.value;
      return text(`${record.id} · ${record.purpose} · exit ${record.exitCode ?? "unknown"}${record.timedOut ? " · timeout" : ""}\n` +
        `cwd: ${record.cwd}\noutput file: ${record.outputFile ?? "none"} (${record.retainedOutputBytes ?? 0}/${record.outputBytes ?? 0} bytes kept)\n` +
        `input fingerprints: ${record.inputHashes.map((item) => `${item.file} sha256=${item.sha256}`).join(", ") || "none (cannot support original-artifact analysis scope)"}\n` +
        `generated files: ${record.artifactFileCount ?? record.artifacts.length}; source-like files: ${record.artifactSourceCount ?? 0}; compact sample: ${record.artifacts.map((item) => item.file).join(", ") || "none"}\n` +
        `${record.artifactManifestPath ? `complete generated-file manifest: ${record.artifactManifestPath}${record.artifactManifestSha256 ? ` sha256=${record.artifactManifestSha256}` : " (incomplete)"}\n` : ""}` +
        `${record.archiveCoverage ? `archive classes mapped: ${record.archiveCoverage.mapped}/${record.archiveCoverage.classCount}; unmapped ${record.archiveCoverage.unmapped}; nested archives ${record.archiveCoverage.nestedArchives}; ledger ${record.archiveCoverage.ledgerPath}\n` : ""}` +
        `${record.archiveCoverageError ? `archive coverage unavailable: ${record.archiveCoverageError}\n` : ""}` +
        `${record.artifactManifestSha256 && record.artifactSourceCount ? `index searchable classes and text with sec_artifact_index id=${record.id}\n` : ""}` +
        `${record.artifactManifestSha256 && record.artifacts.some((item) => /\.(?:pycdas|il|afl)$/i.test(item.file))
          ? `index PYC/.NET/ELF/PE units with sec_compiled_map id=${record.id}\n` : ""}` +
        `${record.artifactsTruncated ? "generated-file inventory incomplete; it cannot close archive analysis scope\n" : ""}` +
        `${record.error ? `error: ${record.error}\n` : ""}output:\n${record.output}`, { executionId: record.id });
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_artifact_index",
    label: "Index or search original-bound decompiler output",
    description: "With id=E-xxxx, build or resume a regenerable SQLite index from a complete generated-file manifest and exactly one current original JAR/WAR/APK. Writes progress in batches; cancellation retains a restart checkpoint. With query, search text, symbols or lexical call candidates. mode=verified shows independently supported B/L/J edges separately. Search hits are leads, not independently verified calls.",
    promptSnippet: "sec_artifact_index — index E-id output; query text, symbols, candidate calls or verified B/L/J edges",
    parameters: Type.Object({
      id: Type.Optional(Type.String({ description: "A successful full archive decompilation E-id to index." })),
      query: Type.Optional(Type.String({ description: "Search class, method, string or generated file path." })),
      mode: Type.Optional(Type.Union([Type.Literal("text"), Type.Literal("symbol"),
        Type.Literal("candidate"), Type.Literal("verified")],
      { description: "text (default), declared class/method symbol, heuristic call candidate, or current independently supported B/L/J edge." })),
      limit: Type.Optional(Type.Number({ description: "Maximum current hits, 1–100; default 20." })),
      batchFiles: Type.Optional(Type.Number({ description: "Optional maximum generated files to index in this call; omit to continue until complete or cancelled." })),
      maintenance: Type.Optional(Type.Union([Type.Literal("status"), Type.Literal("prune"), Type.Literal("compact")],
      { description: "Show cache size; remove stale cache rows; or also VACUUM the SQLite cache. Formal logs are untouched." })),
    }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      if (params.maintenance) {
        if (params.id || params.query) return toolError("maintenance cannot be combined with id or query");
        if (params.maintenance === "status") {
          const status = artifactIndexStatus(root);
          return text(`SQLite cache: ${status.bytes} bytes; ${status.analyses} analyses, ` +
            `${status.generatedFiles} generated files, ${status.textChunks} text chunks, ` +
            `${status.symbols} symbols, ${status.candidateEdges} candidate edges, ` +
            `${status.verifiedEdges} verified edges, ${status.incompleteJobs} resumable jobs; ` +
            `${status.compiledAnalyses} compiled maps, ${status.compiledUnits} units, ` +
            `${status.compiledCandidates} unit candidates, ${status.compiledJobs} unfinished unit jobs.`);
        }
        const result = maintainArtifactIndex(root, params.maintenance === "compact");
        return result.ok ? text(`Cache maintenance: removed ${result.removedAnalyses} stale archive analyses, ` +
          `${result.removedCompiled} stale compiled maps and ` +
          `${result.removedEdges} stale verified edges; ${result.before} → ${result.after} bytes. Formal logs untouched.`)
          : toolError(result.error);
      }
      if (params.id && params.query) return toolError("Use either id to build the index or query to search it.");
      if (params.id) {
        if (params.batchFiles !== undefined && (!Number.isSafeInteger(params.batchFiles) ||
            params.batchFiles < 1 || params.batchFiles > 100_000)) {
          return toolError("batchFiles must be an integer from 1 to 100000");
        }
        const built = await indexExecutionArtifacts(root, params.id, loadSec(root).snapshot.loop?.round ?? 0,
          { signal: _signal, ...(params.batchFiles ? { maxFilesPerCall: params.batchFiles } : {}) });
        return built.ok ? text(`Indexed ${built.evidenceId} from ${built.original}: ${built.files} generated files, ` +
          `${built.sourceFiles} source-like files, ${built.chunks} text chunks${built.rebuilt ? " (rebuilt)" : ""}. ` +
          `${built.complete ? "Complete." : `Paused at ${built.files}/${built.totalFiles}; call sec_artifact_index id=${built.evidenceId} to resume.`} ` +
          `SQLite cache: ${artifactIndexPath(root)}. Search with sec_artifact_index query=<term> after completion.`,
          { evidenceId: built.evidenceId, files: built.files, sourceFiles: built.sourceFiles,
            rebuilt: built.rebuilt, complete: built.complete })
          : toolError(built.error);
      }
      if (params.mode === "verified") syncVerifiedArtifactEdges(root);
      if (!params.query?.trim() && params.mode !== "verified") return toolError("Provide id=E-xxxx to index or query=<class/method/text> to search.");
      if (params.mode && params.mode !== "text") {
        const hits = queryArtifactGraph(root, params.query ?? "", params.mode, params.limit ?? 20);
        return text(hits.length ? hits.map((hit) =>
          `${hit.status} ${hit.evidenceId} ${hit.description}` +
          (hit.derivedFile ? `\n  ${hit.derivedFile}:${hit.line}${hit.endLine ? `-${hit.endLine}` : ""}` : "") +
          `\n  original sha256=${hit.originalSha256}`).join("\n") : "No current graph hits.",
        { hits: hits.length, mode: params.mode });
      }
      const hits = queryArtifactIndex(root, params.query ?? "", params.limit ?? 20);
      return text(hits.length ? hits.map((hit) =>
        `${hit.evidenceId} ${hit.derivedFile}:${hit.line} sha256=${hit.derivedSha256}\n` +
        `  original ${hit.originalFile} sha256=${hit.originalSha256}\n` +
        `  ${hit.excerpt.replaceAll("\n", " ").slice(0, 300)}`).join("\n") : "No current indexed hits. Index a full archive decompilation E-id first, or search with native tools.",
      { hits: hits.length });
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_compiled_map",
    label: "Map bounded compiled analysis units",
    description: "For a current PYC/.NET/ELF/PE original, run a matching analyzer and index code objects, IL methods or native functions in resumable batches. Search and inspect units by U-id. Unit discovery and candidate calls are leads, not full-artifact review or verified data flow.",
    promptSnippet: "sec_compiled_map — index or inspect PYC/.NET/ELF/PE units without treating one output as whole coverage",
    parameters: Type.Object({
      file: Type.Optional(Type.String({ description: "Current original from sec_target; starts a format-specific analyzer." })),
      id: Type.Optional(Type.String({ description: "Original-bound E-id to resume, or to inspect one U-id." })),
      unitId: Type.Optional(Type.String({ description: "With id, inspect one exact U-id; native functions create a bounded E-id disassembly." })),
      query: Type.Optional(Type.String({ description: "Search current unit names, addresses or U-ids." })),
      mode: Type.Optional(Type.Union([Type.Literal("unit"), Type.Literal("candidate")])),
      limit: Type.Optional(Type.Number({ description: "Maximum hits, 1–100." })),
      batchUnits: Type.Optional(Type.Number({ description: "Optional positive unit count to process before pausing." })),
    }),
    async execute(_id, params, signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      if (params.batchUnits !== undefined && (!Number.isSafeInteger(params.batchUnits) ||
          params.batchUnits < 1 || params.batchUnits > 100_000)) return toolError("batchUnits must be 1–100000");
      const selected = [params.file, params.id, params.query].filter((item) => item !== undefined);
      if (selected.length !== 1 || params.unitId && !params.id) {
        return toolError("Provide exactly one of file, id or query; unitId requires id");
      }
      if (params.query !== undefined) {
        if (!params.query.trim()) return toolError("query must name a symbol, coordinate or U-id");
        if (params.mode === "candidate") {
          const hits = queryCompiledEdges(root, params.query, params.limit ?? 20);
          return text(hits.length ? hits.map((hit) =>
            `candidate ${hit.evidenceId} ${hit.unitId} ${hit.from}@${hit.at} ${hit.opcode} → ${hit.target}`)
            .join("\n") : "No current candidate calls; inspect exact units or use native tools.",
          { hits: hits.length });
        }
        const hits = queryCompiledUnits(root, params.query, params.limit ?? 20);
        return text(hits.length ? hits.map((hit) =>
          `${hit.unitId} ${hit.kind} ${hit.label} @${hit.coordinate} (${hit.original}, E=${hit.evidenceId}, ` +
          `line ${hit.startLine}-${hit.endLine}, candidate calls ${hit.candidateEdges})`)
          .join("\n") : "No current units; call sec_compiled_map file=<original> first.",
        { hits: hits.length });
      }
      if (params.id && params.unitId) {
        const inspected = await inspectCompiledUnit(root, params.id, params.unitId, signal);
        return inspected.ok ? text(`${params.unitId} from ${params.id}` +
          `${inspected.executionId ? `; bounded disassembly ${inspected.executionId}` : ""}\n${inspected.text}` +
          "\nAfter checking the exact unit, record assessed or unresolved with sec_compiled_review.",
        { unitId: params.unitId, executionId: inspected.executionId }) : toolError(inspected.error);
      }
      let id = params.id;
      if (params.file) {
        const captured = await captureCompiledAnalysis(root, params.file, signal);
        if (!captured.ok) return toolError(captured.error);
        id = captured.id;
      }
      const indexed = await indexCompiledExecution(root, id!,
        { signal, ...(params.batchUnits ? { batchUnits: params.batchUnits } : {}) });
      if (!indexed.ok) return toolError(indexed.error);
      const value = indexed.value;
      const current = compiledAnalysisFor(root, value.evidenceId);
      const native = value.complete ? nativeCoverageFor(root, value.evidenceId) : undefined;
      return text(`${value.evidenceId} ${value.kind} ${value.original}: ${value.indexedUnits} analyzer-discovered units ` +
        `${value.complete ? "indexed" : "checkpointed; resume with sec_compiled_map id=" + value.evidenceId}. ` +
        `These units are not a complete review of the artifact. ` +
        `${native ? `Executable bytes ${native.executableBytes}; mapped function ranges ${native.mappedBytes}; ` +
          `unclassified ${native.unclassifiedBytes} in ${native.gapCount} intervals. ` : ""}` +
        `${current ? `Search with sec_compiled_map query=<name>; state ${current.status}.` : ""}`,
      { evidenceId: value.evidenceId, indexedUnits: value.indexedUnits, complete: value.complete });
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_compiled_review",
    label: "Record and inspect compiled unit review coverage",
    description: "Review one previously inspected U-id as assessed or unresolved with a concrete reason, or show current counts for an E-id. A review covers only the named analyzer-discovered unit; unseen code and runtime behavior stay unknown.",
    promptSnippet: "sec_compiled_review — account for one inspected PYC/.NET/ELF/PE unit and remaining gaps",
    parameters: Type.Object({
      id: Type.String({ description: "Completed sec_compiled_map analysis E-id." }),
      unitId: Type.Optional(Type.String({ description: "Exact U-id previously opened with sec_compiled_map." })),
      status: Type.Optional(Type.Union([Type.Literal("assessed"), Type.Literal("unresolved")])),
      reason: Type.Optional(Type.String({ description: "What was checked or remains unknown; at least 20 characters." })),
      evidenceIds: Type.Optional(Type.Array(Type.String())),
    }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      if (!params.unitId) {
        const summary = compiledCoverageSummary(root, params.id);
        const native = nativeCoverageFor(root, params.id);
        return summary ? text(`${params.id} ${summary.original}: ${summary.discovered} analyzer-discovered units; ` +
          `${summary.assessed} assessed, ${summary.unresolved} unresolved, ${summary.notReviewed} not reviewed. ` +
          "This denominator is tool-discovered code, not proof that all original code was found." +
          (native ? `\nExecutable bytes ${native.executableBytes}; unclassified ${native.unclassifiedBytes} ` +
            `across ${native.gapCount} intervals. Sample gaps:\n` +
            native.gaps.slice(0, 12).map((item) =>
              `${item.section} ${item.start}-${item.end} (${item.bytes} bytes)`).join("\n") : ""),
        { ...summary }) : toolError(`${params.id} has no current completed compiled unit index`);
      }
      if (!params.status || !params.reason) return toolError("unitId requires status and reason");
      const result = recordCompiledReview(root, { analysisId: params.id, unitId: params.unitId,
        status: params.status, reason: params.reason, evidenceIds: params.evidenceIds });
      return result.ok ? text(`${params.unitId} ${params.status}: ${result.value.reason}; ` +
        "only this inspected unit is accounted for", { unitId: params.unitId,
        status: params.status }) : toolError(result.error);
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_compiled_hop_verify",
    label: "Recheck one PYC/.NET/native call site in current original bytes",
    description: "Re-run the format backend on the current original and verify one exact symbolic PYC/.NET or direct ELF/PE call site. H-id proves only that site; dynamic binding, argument flow, authentication and exploit effect are separate.",
    promptSnippet: "sec_compiled_hop_verify — one original-byte PYC/.NET/ELF/PE call site, never a whole path",
    parameters: Type.Object({
      file: Type.String(), sha256: Type.String(),
      from: Type.String({ description: "PYC code object, .NET Type::Method, or native function start." }),
      to: Type.String({ description: "PYC loaded name, .NET Type::Method, or native target address." }),
      at: Type.String({ description: "PYC decimal offset, .NET IL_ offset, or native hexadecimal call address." }),
      opcode: Type.Optional(Type.String()),
    }),
    async execute(_id, params, signal, _onUpdate, ctx) {
      noteSecToolCall();
      const verified = await recordCompiledHop(projectRootOf(ctx), params, signal);
      return verified.ok ? text(`${verified.value.id} ${verified.value.status} ` +
        `${verified.value.scope}: ${verified.value.reason}` +
        (verified.value.observed ? `; observed ${verified.value.observed.opcode} ` +
          `@${verified.value.observed.at} → ${verified.value.observed.target}` : ""),
      { compiledHopId: verified.value.id, status: verified.value.status }) : toolError(verified.error);
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_archive_coverage",
    label: "Inspect original archive class coverage",
    description: "For a full JAR/WAR decompilation E-id, list class entries mapped to generated source and unresolved entries. A missing mapping is an explicit coverage gap; it is not assumed to be a decompiler failure or a vulnerability.",
    promptSnippet: "sec_archive_coverage — inspect mapped and unmapped original classes",
    parameters: Type.Object({ id: Type.String({ description: "Full archive decompilation E-id." }),
      status: Type.Optional(Type.Union([Type.Literal("mapped"), Type.Literal("unmapped"),
        Type.Literal("nested"), Type.Literal("all")])),
      limit: Type.Optional(Type.Number({ description: "Maximum class entries to show, 1–200." })) }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      const run = uniqueExecution(root, params.id);
      if (!run?.archiveCoverage || !archiveCoverageCurrent(root, run.archiveCoverage) ||
          !executionArtifactManifestCurrent(root, run)) return toolError(`${params.id} has no current class coverage ledger`);
      const coverage = run.archiveCoverage;
      if (!mappedArchiveSourcesCurrent(root, coverage, run.cwd)) {
        return toolError(`${params.id} mapped decompiler files changed; regenerate the archive analysis`);
      }
      const rows = await listArchiveCoverage(root, coverage, params.status ?? "unmapped", params.limit ?? 30);
      return text(`${params.id}: ${coverage.mapped}/${coverage.classCount} original class entries mapped; ` +
        `${coverage.unmapped} unresolved; ${coverage.nestedArchives} nested archives need separate review. ` +
        `Ledger: ${coverage.ledgerPath}\n` +
        (rows.length ? rows.map((row) => `${row.status} ${row.classEntry}` +
          (row.derivedFile ? ` → ${row.derivedFile} sha256=${row.derivedSha256}` : "")).join("\n") : "No matching class entries."),
      { classCount: coverage.classCount, mapped: coverage.mapped, unmapped: coverage.unmapped });
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_jvm_verify",
    label: "Check one direct JVM invoke in the original archive",
    description: "Extract one exact class from a current original JAR/WAR and use javap to check a source method descriptor, invoke offset, symbolic owner, method and descriptor. Supports direct invoke instructions only; virtual dispatch, authentication and exploit effect require separate evidence. A supported result gains a J-id.",
    promptSnippet: "sec_jvm_verify — independently check one JAR/WAR invoke edge",
    parameters: Type.Object({
      file: Type.String({ description: "Original project-relative JAR/WAR path." }),
      sha256: Type.String({ description: "Exact original SHA-256 from sec_target." }),
      from: Type.Object({ className: Type.String(), method: Type.String(), descriptor: Type.String() }),
      to: Type.Object({ className: Type.String(), method: Type.String(), descriptor: Type.String() }),
      at: Type.Optional(Type.Number({ description: "Exact bytecode invoke offset when known." })),
      opcode: Type.Optional(Type.Union([Type.Literal("invokevirtual"), Type.Literal("invokespecial"),
        Type.Literal("invokestatic"), Type.Literal("invokeinterface")])),
    }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const result = recordJvmVerification(projectRootOf(ctx), params);
      return result.ok ? text(`${result.value.id} ${result.value.status}: ${result.value.reason}` +
        (result.value.observed ? `; ${result.value.observed.opcode} @${result.value.observed.at} ` +
          `${result.value.observed.owner}.${result.value.observed.method}:${result.value.observed.descriptor}` : ""),
      { jvmVerificationId: result.value.id, status: result.value.status }) : toolError(result.error);
    },
  }));
  pi.registerTool(defineTool({
    name: "sec_metrics",
    label: "Show audit round and analyzer timings",
    description: "Read project-local per-round tool-call counts and measured source inventory, readiness, report, shard-scan, archive-index and compiled-unit-index timings. This diagnoses audit overhead; it is not vulnerability evidence.",
    promptSnippet: "sec_metrics — inspect slow rounds and repeated audit overhead",
    parameters: Type.Object({}),
    async execute(_id, _params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const stats = readRunPerformance(secStateDir(projectRootOf(ctx)));
      if (!stats) return text("No completed round or audit timing samples recorded yet.");
      return text(`Measured rounds: ${stats.sampledRounds}; tool activity count: ${stats.toolCalls}; ` +
        `p95 round: ${Math.round(stats.p95RoundMs)} ms.\n` +
        stats.metrics.map((item) => `${item.name}: ${Math.round(item.milliseconds)} ms in ${item.samples} sample(s)`).join("\n") +
        `\nSlowest: ${stats.slowest.map((item) => `r${item.round} ${item.kind} ${Math.round(item.milliseconds)}ms/${item.toolCalls} calls`).join(", ")}`,
      { rounds: stats.sampledRounds, p95RoundMs: stats.p95RoundMs });
    },
  }));
  // ---------------------------------------------------------------
  pi.registerTool(
    defineTool({
      name: "sec_finding",
      label: "Record a /goalsec finding",
      description:
        "Record a finding in a /goalsec run. A finding must carry checkable evidence: source file+line, a manifest-checked binary artifactLocation, an evidence excerpt, or a chain of recorded findings.",
      promptSnippet: "sec_finding — record what you found (an artifact is required)",
      promptGuidelines: [
        "Pass `file` + `line`, `artifactLocation`, or `evidence`. A compiled artifact address needs the original SHA-256 from sec_target. Attach binaryVerificationId from sec_binary_verify for a machine-checked internal direct-call path; external entry and authentication remain separate proof obligations.",
        "`severity` is your own judgement and nothing checks it here — record what you actually believe, and omit it if you cannot judge.",
        "`preAuth` is tri-state: true (reachable without authentication), false (needs one), or omitted. Omitting it means NOT ASSESSED, which the report prints as such and does NOT count as pre-auth.",
        "Recording nothing for a round is legitimate. Inventing findings to look productive is worse than coming back empty.",
        "Use sec_update to correct a finding you already recorded rather than recording a second one.",
        "Give the CHAIN as `path` — one step per hop with a file:line on each. For a /goalsec result, each step except the last needs `toNext`: kind=call|flow|storage|trigger, status=supported, an exact carrier, an explanation, and independent observation or component-finding IDs located at both ends. For storage/trigger also record `transfer` with product, object, consumption and any later trigger file:line. Only source-checked transitions can close a goal; unrecognized forms remain leads.",
        "Start a goal path at the statement that actually binds attacker-controlled input, then trace that exact value. Record route registration separately as entry evidence when it is not itself a value handoff; a decorator followed by an assignment is not automatically a flow edge.",
        "ASK THE COMBINATION QUESTION EVERY TIME: does what you just found, together with something ALREADY recorded, reach somewhere neither reaches alone? If so, record the chain as its own finding with chainOf=[...] — it is usually the heaviest finding the run produces, and the report cannot state it unless you record it.",
      ],
      parameters: Type.Object({
        title: Type.String({ description: "What the finding is. Free-form: there is no assertion gate in this mode." }),
        category: Type.String({ description: "Vulnerability class, e.g. rce, sqli, ssrf, path-traversal, auth-bypass." }),
        file: Type.Optional(Type.String({ description: "Project-relative path. Give this or `evidence`." })),
        line: Type.Optional(Type.Number({ description: "1-based line, with `file`." })),
        artifactLocation: Type.Optional(Type.Object({ file: Type.String(), sha256: Type.String(),
          address: Type.String({ description: "Binary address or offset, e.g. 0x401000." }),
          symbol: Type.Optional(Type.String()) }, { description: "Compiled artifact coordinate. SHA-256 must match sec_target's original artifact manifest." })),
        binaryVerificationId: Type.Optional(Type.String({ description: "B-id from sec_binary_verify for the same original ELF; an internal path proof is not a remote exploit verdict." })),
        evidence: Type.Optional(Type.String({ description: "The verbatim artifact. Give this or `file`." })),
        severity: Type.Optional(
          Type.Union(SEVERITIES.map((s) => Type.Literal(s)), {
            description: "Your judgement, unchecked by anything in this mode. Omit if you cannot judge.",
          }),
        ),
        preAuth: Type.Optional(
          Type.Boolean({
            description:
              "Can an UNAUTHENTICATED request reach it? Omit when you have not determined it — the report prints that as 'not assessed' and does NOT count it as pre-auth.",
          }),
        ),
        publicReach: Type.Optional(Type.Boolean({ description: "Has an externally reachable entry been established from source or deployment evidence? Omit when unknown." })),
        authPath: Type.Optional(Type.Union([Type.Literal("direct"), Type.Literal("bypass")], { description: "How an unauthenticated attacker reaches the sink." })),
        reasoning: Type.Optional(Type.String({ description: "How it is reached and why it matters." })),
        poc: Type.Optional(Type.String({ description: "A copy-pasteable request, when there is one." })),
        executionIds: Type.Optional(Type.Array(Type.String(), { description: "Recorded E-ids from sec_exec supporting this finding." })),
        surfaceId: Type.Optional(
          Type.String({
            description: "The surface item this came out of, e.g. S-0003. It closes only when the finding cites that exact current file:line and both original fingerprints are fresh; otherwise the finding is recorded without the link.",
          }),
        ),
        path: Type.Optional(
          Type.Array(
            Type.Object({
              detail: Type.String({ description: "What happens at this step." }),
              file: Type.Optional(Type.String({ description: "Project-relative path, when the step is a code location." })),
              line: Type.Optional(Type.Number({ description: "1-based line, with `file`." })),
              toNext: Type.Optional(Type.Object({
                kind: Type.Optional(Type.Union([Type.Literal("call"), Type.Literal("flow"), Type.Literal("storage"), Type.Literal("trigger")], { description: "call: direct function call; flow: same-function assignment/use; storage: data written then read; trigger: a later request or event. Omit only for legacy direct calls." })),
                status: Type.Union([Type.Literal("supported"), Type.Literal("missing"), Type.Literal("refuted")]),
                carrier: Type.String({ description: "The exact argument for a direct call, the variable carried by a local flow, or the handler request parameter for a direct JS/TS route. Prose labels cannot be source-verified." }),
                evidenceIds: Type.Array(Type.String(), { description: "Observation or earlier finding IDs anchored at both ends of this transition." }),
                note: Type.String({ description: "Why the next step consumes this output; name any guard or transformation." }),
                transfer: Type.Optional(Type.Object({
                  product: Type.String({ description: "Produced capability or value, e.g. file-content, response-body, or deserialized-object." }),
                  object: Type.String({ description: "Exact artifact path or assigned result variable, e.g. /tmp/payload or response." }),
                  consumption: Type.String({ description: "How the next step consumes it, e.g. file-read or argument." }),
                  trigger: Type.Optional(Type.Object({ file: Type.String(), line: Type.Number(),
                  }, { description: "Located later-event registration that orders the consumer after the producer." })),
                })),
              })),
            }),
            {
              description:
                "The CHAIN, one step per hop, from an independently checked external input to result. An arbitrary function parameter is not proof of attacker control. Each transition needs independent evidence IDs at both ends. When a capability produces a value for the next hop, record transfer.product, the exact transfer.object variable or artifact, and transfer.consumption. Storage and later-event edges also need a located trigger when required; only recognized source-verified forms close a goal.",
            },
          ),
        ),
        chainOf: Type.Optional(
          Type.Array(Type.String(), {
            description:
              "TWO OR MORE existing finding ids this one COMBINES, e.g. [\"F-0001\", \"F-0007\"]. Use it when what you found, together with something already recorded, reaches somewhere neither reaches alone — an arbitrary file write alone is medium, and the same write into a file that gets executed is root RCE. A chain needs NO artifact of its own: its artifact IS its parts. Every id must already exist.",
          }),
        ),
        deepen: Type.Optional(
          Type.Boolean({
            description:
              "Say there is MORE HERE. Set it when the round produced something worth turning over — a proven primitive nobody exercised, a root cause that probably holds in five more handlers, a piece that only becomes dangerous combined with another finding. The loop can then spend a bounded round deepening THIS finding. Separate from \"blockers\": blockers say why it does not work yet, deepen says there is more to find.",
          }),
        ),
        impact: Type.Optional(
          Type.String({
            description:
              "What the attacker gets. Use a stable lowercase slug such as ssrf, file-read, auth-bypass, or rce-arbitrary. A /goalsec goal checks the exact impact slug.",
          }),
        ),
        assumptions: Type.Optional(
          Type.Array(Type.String(), {
            description:
              "Hops that are [假设] rather than established (the contract discipline). A finding with assumptions cannot be counted as reaching the bar — list them instead of writing them into prose.",
          }),
        ),
        blockers: Type.Optional(
          Type.Array(Type.String(), {
            description:
              "WHAT MUST HOLD for this to be exploitable as recorded — the gates that are not open yet: \"需要一个有效的管理员会话\", \"需要 attacker 控制 X-Forwarded-Host\", \"需要 base_url 带路径前缀\". Record these whenever what you found is REAL but GATED. A high-value blocked finding can receive a bounded pursuit round because resolving the gate may reach the goal.",
          }),
        ),
      }),
      async execute(_id, params, _signal, _onUpdate, ctx) {
          noteSecToolCall();
        const root = projectRootOf(ctx);
        const result = recordFinding(root, {
          title: params.title,
          category: params.category,
          ...(params.file ? { file: params.file } : {}),
          ...(typeof params.line === "number" ? { line: params.line } : {}),
          ...(params.evidence ? { evidence: params.evidence } : {}),
          ...(params.artifactLocation ? { artifactLocation: params.artifactLocation } : {}),
          ...(params.binaryVerificationId ? { binaryVerificationId: params.binaryVerificationId } : {}),
          ...(params.severity ? { severity: params.severity as Severity } : {}),
          ...(typeof params.preAuth === "boolean" ? { preAuth: params.preAuth } : {}),
          ...(typeof params.publicReach === "boolean" ? { publicReach: params.publicReach } : {}),
          ...(params.authPath ? { authPath: params.authPath } : {}),
          ...(params.reasoning ? { reasoning: params.reasoning } : {}),
          ...(params.poc ? { poc: params.poc } : {}),
          ...(params.executionIds ? { executionIds: params.executionIds } : {}),
          ...(params.surfaceId ? { surfaceId: params.surfaceId } : {}),
          ...(params.path && params.path.length > 0 ? { path: params.path } : {}),
          ...(params.chainOf && params.chainOf.length > 0 ? { chainOf: params.chainOf } : {}),
          ...(params.blockers && params.blockers.length > 0 ? { blockers: params.blockers } : {}),
          ...(params.impact ? { impact: params.impact } : {}),
          ...(params.assumptions && params.assumptions.length > 0 ? { assumptions: params.assumptions } : {}),
          ...(params.deepen === true ? { deepen: true } : {}),
        });
        if (!result.ok) {
          return text(`Finding REJECTED — nothing was recorded:\n${result.errors.map((e) => `  - ${e}`).join("\n")}`);
        }
        const f = result.value;
        const where = f.location ? ` ${f.location.file}:${f.location.line}` : "";
        // THE COMBINATION QUESTION, ASKED MECHANICALLY. Nothing in this mode prompts it otherwise, and it
        // is the question that turns two mediums into one critical.
        // ---- THE CONTRACT, APPLIED TO THIS FINDING --------------------------------------
        //
        // A wall of rules the model reads once is wallpaper. This is the part it cannot ignore: the
        // response says whether this finding MEETS the bar, and if not, what the chain still needs.
        const contractLines: string[] = [];
        const goalSnapshot = loadSec(root).snapshot;
        const goals = goalSnapshot.loop?.goals;
        const matchedGoals = Array.isArray(goals)
          ? goalStates(goalSnapshot, goals, root).filter((state) => state.matched.includes(f.id)).map((state) => state.goal.id)
          : [];
        if (Array.isArray(goals)) {
          contractLines.push("", matchedGoals.length > 0
            ? `★ 满足目标 ${matchedGoals.join(", ")} 的发现已记录：${f.id}。仍需评估登记的审计范围。`
            : `发现 ${f.id} 已记录（impact=${f.impact ?? "未定"}）。继续核对它对目标的作用和可连接的下一跳。`);
        } else if (reachesTheBar(f.impact)) {
          contractLines.push(
            "",
            `★ 达到【终点】: ${f.impact}` +
              (f.preAuth === true ? " + 认证前 —— 这就是本次要的结果。" : "，但还不是认证前（preAuth 未定为 true）。"),
          );
        } else if (f.impact) {
          contractLines.push(
            "",
            `未达【终点】: ${f.impact} 不算终点（契约明确排除：仅文件读 / 仅盲注 / 仅固定命令 / 仅 DB 超级用户）。` +
              "把它当作链条**中间能力**，接着问：这个能力能驱动哪一跳？",
          );
        } else {
          contractLines.push(
            "",
            `【终点】未填（impact）—— 报告无法统计这次是否过线。补：\`sec_update ${f.id} impact=...\``,
          );
        }
        if (f.assumptions && f.assumptions.length > 0) {
          contractLines.push(
            `【纪律】：有 ${f.assumptions.length} 跳是 [假设]，所以它**不能被算作达到终点**，直到每跳被验证：`,
            ...f.assumptions.map((a) => `  [假设] ${a}`),
          );
        }
        const near = sameFileNeighbours(loadSec(root).snapshot, f);
        const nearLines: string[] = [];
        if (near.findings.length > 0) {
          nearLines.push(
            "",
            `SAME FILE (${f.location?.file}) — already recorded here:`,
            ...near.findings.slice(0, 5).map((n) => `  ${n.id} [${n.severity ?? "unrated"}] ${n.category} — ${clip(n.title, 90)}`),
            "Do these MEET? If one gives you a value, a write, a position or a token the other needs, record the",
            "combination as its own finding with `chainOf=[...]` — its artifact is its parts, and the report can",
            "only state the chain if you record it.",
          );
        }
        if (near.cleared.length > 0) {
          nearLines.push(
            "",
            `SAME FILE, already RULED OUT:`,
            ...near.cleared.slice(0, 5).map((c) => `  ${c.id} — ${clip(c.clearedReason ?? "", 90)}`),
            "If one of those reasons also covers this finding, it does not hold — `sec_reopen` it rather than",
            "letting the report contradict itself.",
          );
        }
        return text(
          [
            `Recorded ${f.id}: [${f.severity ?? "unrated"}] ${f.category} — ${f.title}${where}`,
            ...result.warnings.map((warning) => `NOTE: ${warning}`),
            "",
            "The finding is recorded with its artifact; goal acceptance is recomputed from current source or witnessed runtime evidence.",
            ...contractLines,
            ...findingGoalFeedback(root, f.id),
            ...nearLines,
          ].join("\n"),
          { findingId: f.id, total: loadSec(root).snapshot.findings.length },
        );
      },
    }),
  );

  // ---------------------------------------------------------------
  pi.registerTool(
    defineTool({
      name: "sec_surface",
      label: "Enumerate the attack surface",
      description:
        "Record one goal-relevant attack-surface coordinate, such as an entrypoint, trust boundary, sink or file. It is a place to review, not a vulnerability claim. /goalsec research rounds choose what to examine next from current evidence; register additional locations as they emerge.",
      promptSnippet: "sec_surface — record one goal-relevant place worth examining",
      promptGuidelines: [
        "These are places, not assertions. Record the exact location and what remains to be checked.",
        "Compiled targets use artifactLocation={file,sha256,address} from sec_target; file:line is only for real source text. Never use line=1 as a placeholder for a binary address.",
        "Prioritize goal-relevant locations as the investigation develops; there is no fixed enumeration phase.",
        "Include the entrypoints, the sinks, the trust boundaries, and any file you cannot yet explain but that looks load-bearing.",
        "An item you end up clearing is not wasted: it is a part of the project somebody looked at and found sound.",
        "Pass `categories` when the class is already obvious so later briefs can surface relevant depth questions.",
      ],
      parameters: Type.Object({
        title: Type.String({ description: "What it is: a route, a function, a boundary, a file. Free-form." }),
        kind: Type.Optional(
          Type.Union(SEC_SURFACE_KINDS.map((k) => Type.Literal(k)), {
            description: "entrypoint | sink | boundary | file | other. Defaults to other.",
          }),
        ),
        file: Type.Optional(
          Type.String({ description: "Project-relative path. Required for entrypoint / sink / boundary." }),
        ),
        line: Type.Optional(
          Type.Number({ description: "1-based line, with `file`. Required for entrypoint / sink / boundary / file." }),
        ),
        artifactLocation: Type.Optional(Type.Object({ file: Type.String(), sha256: Type.String(),
          address: Type.String(), symbol: Type.Optional(Type.String()) },
        { description: "Original compiled artifact and exact binary address; use instead of file+line." })),
        categories: Type.Optional(
          Type.Array(Type.String(), {
            description:
              'Classes worth checking here, e.g. ["rce", "path-traversal"]. These help later research briefs name relevant depth questions.',
          }),
        ),
        requires: Type.Optional(
          Type.Array(Type.String(), {
            description:
              "S-ids that must be CLEARED before this item can be worked. Use it when the question rests on another one's answer — a flat list makes dependent questions parallel, and every round spent on one is spent on a premise nobody checked. Must form a DAG: a cycle is refused.",
          }),
        ),
        priority: Type.Optional(
          Type.Number({
            description:
              "Relative urgency for this surface. Higher values appear earlier in goal research suggestions; the model still decides what to investigate next.",
          }),
        ),
      }),
      async execute(_id, params, _signal, _onUpdate, ctx) {
          noteSecToolCall();
        const root = projectRootOf(ctx);
        const result = recordSurface(root, {
          title: params.title,
          ...(params.kind ? { kind: params.kind as SecSurfaceKind } : {}),
          ...(params.file ? { file: params.file } : {}),
          ...(typeof params.line === "number" ? { line: params.line } : {}),
          ...(params.artifactLocation ? { artifactLocation: params.artifactLocation } : {}),
          ...(params.categories && params.categories.length > 0 ? { categories: params.categories } : {}),
          ...(params.requires && params.requires.length > 0 ? { requires: params.requires } : {}),
          ...(typeof params.priority === "number" ? { priority: params.priority } : {}),
        });
        if (!result.ok) {
          return text(`Surface item REJECTED:\n${result.errors.map((e) => `  - ${e}`).join("\n")}`);
        }
        const s = result.value;
        const p = surfaceProgress(loadSec(root).snapshot);
        const where = s.artifactLocation ? ` ${s.artifactLocation.file}@${s.artifactLocation.address}` :
          s.location ? ` ${s.location.file}:${s.location.line}` : "";
        return text(
          [
            `Added ${s.id} [${s.kind}] ${s.title}${where}`,
            ...(result.warnings.length > 0 ? result.warnings : []),
            "",
            `Surface: ${p.total} item(s), ${p.open} open.`,
            "Choose the next investigation from the goal's current evidence gaps; open items remain pending until assessed.",
          ].join("\n"),
          { surfaceId: s.id, total: p.total },
        );
      },
    }),
  );

  // ---------------------------------------------------------------
  pi.registerTool(
    defineTool({
      name: "sec_clear",
      label: "Clear a surface item",
      description:
        "Mark a surface item examined and NOT exploitable. The reason is required and must NAME THE GUARD you found, and `file`+`line` must point at where it is enforced — 'nothing found' is refused, because it is the absence of a reason rather than one, and a clearance nobody can open is a shrug with good grammar. Clearing an item is a RESULT: it is the only evidence a reader has that a part of the project was looked at and found sound, and it is what stops the next round re-reading the same file.",
      promptSnippet: "sec_clear — I read this item and it is guarded",
      promptGuidelines: [
        "The reason must name the guard, and file+line must point at where it is enforced. \"I looked and found nothing\" is refused.",
        "A framework default, middleware or base class is fine to cite — point at where it is configured or registered, not at the handler it protects.",
        "Clearing an item is a result, not a failure — it is what makes this an analysis rather than a bug hunt.",
        "Clear only what you actually traced. A clearance on an unread item marks an area done on the strength of a shrug.",
      ],
      parameters: Type.Object({
        id: Type.String({ description: "The surface item id, e.g. S-0003." }),
        reason: Type.String({
          description: "WHICH guard you found: \"check_auth() runs before dispatch, and the route is not in the public table\".",
        }),
        file: Type.String({
          description: "Project-relative path of the line that ENFORCES it — the check itself, its config entry, or the middleware registration.",
        }),
        line: Type.Number({ description: "1-based line of that guard." }),
        testedClasses: Type.Optional(
          Type.Array(Type.String(), {
            description:
              "WHICH of this item's `categories` you actually traced. The item stays OPEN until every class is covered, and untested classes remain pending. Omit only if one reason really does cover the whole place; you will be told that every class was closed at once.",
          }),
        ),
      }),
      async execute(_id, params, _signal, _onUpdate, ctx) {
          noteSecToolCall();
        const root = projectRootOf(ctx);
        const result = clearSurface(
          root,
          params.id,
          params.reason,
          { file: params.file, line: params.line },
          params.testedClasses,
        );
        if (!result.ok) {
          return text(`Clear REJECTED:\n${result.errors.map((e) => `  - ${e}`).join("\n")}`);
        }
        const s = result.value;
        const p = surfaceProgress(loadSec(root).snapshot);
        const stillOpen = s.status !== "cleared";
        const remaining = (s.categories ?? []).filter(
          (c) => !(s.clearedClasses ?? []).some((cc) => cc.category === c.trim().toLowerCase()),
        );
        return text(
          [
            stillOpen
              ? `${s.id} classes cleared (${(s.clearedClasses ?? []).length}/${(s.categories ?? []).length}) — still OPEN for: ${remaining.join(", ")}`
              : `${s.id} cleared — ${s.title}`,
            `  guard: ${s.clearedReason}`,
            "",
            `Surface: ${p.examined}/${p.total} examined · ${p.cleared} cleared · ${p.productive} produced a finding · ${p.open} open`,
            p.classesTotal > 0
              ? `Classes: ${p.classesCleared}/${p.classesTotal} checked` +
                (p.partiallyCleared > 0 ? ` · ${p.partiallyCleared} item(s) half-checked` : "")
              : "",
            ...(result.warnings.length > 0 ? ["", ...result.warnings.map((w) => `NOTE: ${w}`)] : []),
            "",
            stillOpen
              ? "The item remains open for the classes nobody traced yet."
              : p.open === 0
                ? "Every item on the list has been examined. The next round enumerates again, with what the analysis revealed."
                : "The next round takes the next open item.",
          ]
            .filter((l) => l !== "")
            .join("\n"),
          { surfaceId: s.id, status: s.status, open: p.open },
        );
      },
    }),
  );

  // ---------------------------------------------------------------
  pi.registerTool(
    defineTool({
      name: "sec_dig",
      label: "Keep digging on a surface item",
      description:
        "Tell the loop you are NOT finished with a surface item: it comes back to you next round. Tracing a path takes more than one round when the path is long, and a depth round counts as PROGRESS — so asking for it costs you nothing. It IS budgeted, because a trace that never ends is the same as never deciding.",
      promptSnippet: "sec_dig — I need another round on this item",
      promptGuidelines: [
        "Use it when you genuinely started tracing something and the next hop needs the next round. Do NOT use it to avoid deciding.",
        "A depth round is product, so it does not burn the plateau — but it is budgeted, and past the budget you must either `sec_finding` or `sec_clear`.",
        "It outranks both the plan and a promoted item: finishing a trace you started beats starting a more promising-looking one.",
      ],
      parameters: Type.Object({
        id: Type.String({ description: "The surface item id, e.g. S-0003." }),
      }),
      async execute(_id, params, _signal, _onUpdate, ctx) {
          noteSecToolCall();
        const root = projectRootOf(ctx);
        const result = digSurface(root, params.id);
        if (!result.ok) {
          return text(`Dig REJECTED:\n${result.errors.map((e) => `  - ${e}`).join("\n")}`);
        }
        const s = result.value;
        const p = surfaceProgress(loadSec(root).snapshot);
        return text(
          [
            `${s.id} will come back NEXT round — depth round ${s.digRounds ?? 0} of the budget.`,
            `  ${s.title}`,
            "",
            `Surface: ${p.examined}/${p.total} examined · ${p.digging} mid-dig · ${p.open} open`,
          ].join("\n"),
          { surfaceId: s.id, status: s.status },
        );
      },
    }),
  );

  // ---------------------------------------------------------------
  pi.registerTool(
    defineTool({
      name: "sec_reopen",
      label: "Reopen a cleared surface item",
      description:
        "Withdraw a clearance: the guard you named does not actually hold, so the item becomes open again. The reason is required, because a clearance asserts that something protects this code and withdrawing that assertion is a claim too.",
      promptSnippet: "sec_reopen — the guard does not hold, put this item back",
      promptGuidelines: [
        "Use it when a guard you recorded turns out not to cover the path you thought it did. Say WHICH part of it fails.",
        "It puts the item back in PLAN order; add `priority=1` as well if it should be looked at next.",
      ],
      parameters: Type.Object({
        id: Type.String({ description: "The surface item id, e.g. S-0003." }),
        reason: Type.String({
          description: "Why the recorded guard does NOT hold: what it actually checks, and what it misses.",
        }),
      }),
      async execute(_id, params, _signal, _onUpdate, ctx) {
          noteSecToolCall();
        const root = projectRootOf(ctx);
        const result = reopenSurface(root, params.id, params.reason);
        if (!result.ok) {
          return text(`Reopen REJECTED:\n${result.errors.map((e) => `  - ${e}`).join("\n")}`);
        }
        const s = result.value;
        const p = surfaceProgress(loadSec(root).snapshot);
        return text(
          [
            `${s.id} is open again — ${s.title}`,
            `  withdrawn clearance: ${params.reason}`,
            "",
            `Surface: ${p.examined}/${p.total} examined · ${p.attempted} attempted · ${p.open} open`,
          ].join("\n"),
          { surfaceId: s.id, status: s.status },
        );
      },
    }),
  );

  // ---------------------------------------------------------------
  pi.registerTool(
    defineTool({
      name: "sec_update",
      label: "Correct a /goalsec finding",
      description:
          "Change a finding or surface. A surface reanchor=true accepts either real source file+line or original binary artifactLocation={file,sha256,address}; it reopens the item. A later findingId closes it only when the finding cites that exact current coordinate. A field omitted is kept.",
      promptSnippet: "sec_update — correct a finding, or close the pursuit of its gate",
      parameters: Type.Object({
        id: Type.String({ description: "Finding or surface id, e.g. F-0003 or S-0002." }),
        findingId: Type.Optional(Type.String({ description: "With id=S-xxxx, link an existing F-xxxx finding at the surface's exact source or binary coordinate." })),
        reanchor: Type.Optional(Type.Boolean({ description: "With id=S-xxxx, replace the coordinate using source file+line or compiled artifactLocation; reopens for review." })),
        title: Type.Optional(Type.String()),
        category: Type.Optional(Type.String()),
        severity: Type.Optional(Type.Union(SEVERITIES.map((s) => Type.Literal(s)))),
        preAuth: Type.Optional(
          Type.Boolean({
            description: "Omit to keep what is there. Tri-state, so 'not assessed' stays 'not assessed'.",
          }),
        ),
        publicReach: Type.Optional(Type.Boolean({ description: "Correct external reachability after checking the entry and deployment evidence." })),
        authPath: Type.Optional(Type.Union([Type.Literal("direct"), Type.Literal("bypass")])),
        impact: Type.Optional(Type.String({ description: "Correct the outcome label when further evidence changes it." })),
        chainOf: Type.Optional(Type.Array(Type.String(), { description: "Finding ids forming this combined chain." })),
        path: Type.Optional(Type.Array(Type.Object({
          detail: Type.String(), file: Type.Optional(Type.String()), line: Type.Optional(Type.Number()),
          toNext: Type.Optional(Type.Object({
            kind: Type.Optional(Type.Union([Type.Literal("call"), Type.Literal("flow"), Type.Literal("storage"), Type.Literal("trigger")])),
            status: Type.Union([Type.Literal("supported"), Type.Literal("missing"), Type.Literal("refuted")]),
            carrier: Type.String({ description: "Exact caller-side argument expression, or request parameter for a simple JS/TS route registration." }),
            evidenceIds: Type.Array(Type.String()), note: Type.String(),
            transfer: Type.Optional(Type.Object({ product: Type.String(), object: Type.String(),
              consumption: Type.String(), trigger: Type.Optional(Type.Object({ file: Type.String(), line: Type.Number() })) })),
          })),
        }), { description: "Replace the located entry-to-sink path and its evidenced transitions." })),
        file: Type.Optional(Type.String()),
        line: Type.Optional(Type.Number()),
        artifactLocation: Type.Optional(Type.Object({ file: Type.String(), sha256: Type.String(), address: Type.String(), symbol: Type.Optional(Type.String()) })),
        binaryVerificationId: Type.Optional(Type.String()),
        evidence: Type.Optional(Type.String()),
        reasoning: Type.Optional(Type.String()),
        poc: Type.Optional(Type.String()),
        executionIds: Type.Optional(Type.Array(Type.String(), { description: "Replace linked sec_exec E-ids." })),
        blockers: Type.Optional(
          Type.Array(Type.String(), {
            description:
              "REPLACE the blocker list. Pass `[]` when the gate OPENED (the precondition now holds — the loop stops pursuing it); pass refined text when your pursuit round established something better than what was recorded (\"需要 admin 会话\" → \"需要 core.change_datasource 权限，它由任意已认证用户持有\"). A refined blocker is PROGRESS — the same text is not.",
          }),
        ),
        requires: Type.Optional(
          Type.Array(Type.String(), {
            description:
              "REPLACE the dependency list of a SURFACE item (id = S-xxxx). Pass [] to clear it — an item that is no longer waiting on anything.",
          }),
        ),
        deepen: Type.Optional(
          Type.Boolean({
            description:
              "Set true when there is MORE HERE and the loop should keep deepening this finding; false when you are done with it. See sec_finding's deepen.",
          }),
        ),
        pursuitClosed: Type.Optional(
          Type.String({
            description:
              "Close the pursuit of this finding's gate, with the reason. Use it when you attacked the blockers and none can be opened (\"试过 a/b/c：均无法在认证前到达\"). Without it, \"we stopped\" and \"we never tried\" look the same in the report.",
          }),
        ),
        priority: Type.Optional(
          Type.Number({
            description:
              "Raise to analyse this item SOONER than the plan says; 0 puts it back in plan order. Use it when what you have read since made an item you already listed more promising than you thought.",
          }),
        ),
      }),
      async execute(_id, params, _signal, _onUpdate, ctx) {
          noteSecToolCall();
        const root = projectRootOf(ctx);
        // ---- A SURFACE ITEM, NOT A FINDING ------------------------------------------------
        //
        // The dependency list has to be CORRECTABLE: the analysis routinely discovers that an item it
        // thought was a prerequisite is not one, and a list that can only be set at record time would
        // leave the run waiting on a question that no longer matters.
        if (/^S-\d+$/i.test(params.id)) {
          if (params.reanchor && params.findingId) {
            return toolError("Reanchor the surface first, then link the finding in a separate sec_update call");
          }
          const surfacePatch: Record<string, unknown> = {};
          if (Array.isArray(params.requires)) surfacePatch.requires = params.requires;
          if (typeof params.priority === "number") surfacePatch.priority = params.priority;
          if (typeof params.title === "string" && params.title.trim()) surfacePatch.title = params.title;
          if (params.reanchor) {
            if (params.artifactLocation && !params.file && params.line === undefined) {
              surfacePatch.artifactLocation = params.artifactLocation;
            } else if (!params.artifactLocation && params.file && Number.isInteger(params.line) && params.line! >= 1) {
              surfacePatch.location = { file: params.file, line: params.line };
            } else return toolError("Surface reanchor needs either source file+line or binary artifactLocation={file,sha256,address}");
          } else if (params.file || params.line !== undefined || params.artifactLocation) {
            return toolError("Surface coordinate changes need reanchor=true; otherwise they are ignored");
          }
          if (Object.keys(surfacePatch).length === 0 && !params.findingId) {
            return toolError(`REJECTED: nothing to change on ${params.id}. Surface items accept: requires, priority, title, reanchor with source file+line or binary artifactLocation, findingId.`);
          }
          const updated = params.findingId
            ? examineSurfaceWithFinding(root, params.id, params.findingId, surfacePatch as never)
            : updateSurface(root, params.id, surfacePatch as never);
          if (!updated.ok) {
            return text(`Update REJECTED — nothing changed:\n${updated.errors.map((e) => `  - ${e}`).join("\n")}`);
          }
          const sv = updated.value;
          return text(
            `${sv.id} ${params.findingId ? `examined by ${params.findingId}` : "updated"}: ${sv.title}` +
              (sv.requires && sv.requires.length > 0
                ? `\n  requires (unanswered): ${sv.requires.join(", ")}`
                : "\n  no dependencies"),
            { surfaceId: sv.id },
          );
        }

        if (params.findingId) return text("REJECTED: findingId is only for a surface id=S-xxxx.");

        const patch: SecFindingPatch = {};
        if (params.title) patch.title = params.title;
        if (params.category) patch.category = params.category;
        if (typeof params.preAuth === "boolean") patch.preAuth = params.preAuth;
        if (typeof params.publicReach === "boolean") patch.publicReach = params.publicReach;
        if (params.authPath) patch.authPath = params.authPath;
        if (params.impact) patch.impact = params.impact;
        if (Array.isArray(params.chainOf)) patch.chainOf = params.chainOf;
        if (Array.isArray(params.path)) patch.path = params.path;
        if (params.severity) patch.severity = params.severity as Severity;
        if (typeof params.preAuth === "boolean") patch.preAuth = params.preAuth;
        if (params.file) patch.location = { file: params.file, line: typeof params.line === "number" ? params.line : 1 };
        if (params.artifactLocation) patch.artifactLocation = params.artifactLocation;
        if (params.binaryVerificationId) patch.binaryVerificationId = params.binaryVerificationId;
        if (params.evidence) patch.evidence = params.evidence;
        if (params.reasoning) patch.reasoning = params.reasoning;
        if (params.poc) patch.poc = params.poc;
        if (Array.isArray(params.executionIds)) patch.executionIds = params.executionIds;
        // AN EMPTY ARRAY IS MEANINGFUL HERE — it is how the model says "the gate opened". The usual
        // "empty means absent" rule would make the gate impossible to clear, and the finding would
        // be pursued until its budget ran out.
        if (Array.isArray(params.blockers)) patch.blockers = params.blockers;
        if (params.pursuitClosed) patch.pursuitClosed = params.pursuitClosed;
        if (typeof params.deepen === "boolean") patch.deepen = params.deepen;
        // priority is a SURFACE field, not a finding one. sec_update corrects a finding, so a
        // priority here means "the surface item this finding came from" — which is what the
        // model has in hand when it decides an item deserves to jump the queue.
        if (typeof params.priority === "number") {
          const owner = loadSec(root).snapshot.findings.find((f) => f.id === params.id)?.surfaceId;
          if (owner) {
            updateSurface(root, owner, { priority: params.priority });
          } else {
            return text(
              `${params.id} is a finding, not a surface item, and it carries no surfaceId — so there is nothing to re-prioritise.`,
            );
          }
        }
        const result = updateFinding(root, params.id, patch);
        if (!result.ok) {
          return text(`Update REJECTED — nothing changed:\n${result.errors.map((e) => `  - ${e}`).join("\n")}`);
        }
        const f = result.value;
        return text([`${f.id} updated: [${f.severity ?? "unrated"}] ${f.category} — ${f.title}`,
          ...result.warnings.map((warning) => `NOTE: ${warning}`),
          ...findingGoalFeedback(root, f.id)].join("\n"), { findingId: f.id });
      },
    }),
  );

  // ---------------------------------------------------------------
  pi.registerTool(
    defineTool({
      name: "sec_verify",
      label: "Run the claim and record what came back",
      description:
        "Run one command against a recorded finding and record its exit code, output, and whether it matched the stated expectation. Available when allowCommandProbes=true; /goalsec does not restrict other Pi tools.",
      promptSnippet: "sec_verify — run it and record what actually came back",
      promptGuidelines: [
        "State `expect` and a checkable `expectOutput` BEFORE you run. An exit code alone never reproduces a vulnerability; without `expectOutput` the run is inconclusive.",
        "Use this when the finding has a pasteable request or command. A finding you cannot run stays a static claim, and the report says so.",
        "A run that does NOT match the expectation is a RESULT: either the finding is wrong or the expectation was. Fix whichever is wrong; do not re-run until it agrees.",
        "Running nothing is also a legitimate outcome — a source-only audit is a valid audit, just a weaker one.",
      ],
      parameters: Type.Object({
        id: Type.String({ description: "The finding id to verify, e.g. F-0001." }),
        precondition: Type.Optional(
          Type.String({
            description:
              "What has to HOLD for this run to mean anything: a valid session cookie, the service is up on 8080, the table exists. Stated before the run.",
          }),
        ),
        preconditionHeld: Type.Optional(
          Type.Boolean({
            description:
              "Did that precondition hold? false makes the run INCONCLUSIVE whatever the command did — the alternative is recording 'the service was down' as evidence the finding is wrong.",
          }),
        ),
        command: Type.Optional(Type.String({
          description: "The exact command line to run. Omit when executionId points to a previously recorded sec_exec run.",
        })),
        executionId: Type.Optional(Type.String({ description: "Existing E-id from sec_exec. Attach its outcome without re-running the command." })),
        expect: Type.String({
          description: "What you predict this run shows, in prose, stated BEFORE running it.",
        }),
        expectOutput: Type.Optional(
          Type.String({
            description: "A predeclared effect marker that must appear in output for reproduction. Without it the command may run, but the finding remains inconclusive.",
          }),
        ),
        expectExit: Type.Optional(
          Type.Union([Type.Literal("zero"), Type.Literal("nonzero")], {
            description: "Exit-code expectation. Defaults to 'zero'.",
          }),
        ),
      }),
      async execute(_id, params, _signal, _onUpdate, ctx) {
          noteSecToolCall();
        const root = projectRootOf(ctx);
        const result = verifyFinding(root, params.id, {
          ...(params.command ? { command: params.command } : {}),
          ...(params.executionId ? { executionId: params.executionId } : {}),
          expect: params.expect,
          ...(params.precondition ? { precondition: params.precondition } : {}),
          ...(typeof params.preconditionHeld === "boolean" ? { preconditionHeld: params.preconditionHeld } : {}),
          ...(params.expectOutput ? { expectOutput: params.expectOutput } : {}),
          ...(params.expectExit ? { expectExit: params.expectExit as "zero" | "nonzero" } : {}),
        });
        if (!result.ok) {
          return text(`Verify REFUSED — nothing was run:\n${result.errors.map((e) => `  - ${e}`).join("\n")}`);
        }
        const v = result.value;
        return text(
          [
            `${params.id}: ${v.confirmed ? "CONFIRMED by running it" : "NOT confirmed by the run"}`,
            `  command: ${v.command}`,
            `  exit: ${v.timedOut ? "KILLED (timeout)" : (v.exitCode ?? "unknown")}`,
            `  expected: ${v.expect}`,
            "",
            "output:",
            ...v.output.split("\n").slice(0, 40).map((l) => `  ${l}`),
            ...(result.warnings.length > 0 ? ["", ...result.warnings.map((w) => `NOTE: ${w}`)] : []),
          ].join("\n"),
          { findingId: params.id, confirmed: v.confirmed, exitCode: v.exitCode },
        );
      },
    }),
  );
    // ---------------------------------------------------------------
    // The READ side. Until these existed the tool surface was write-only: a round could record
    // findings, surfaces, clearances and verifications, but could not ASK the run anything back.
    // Everything it knew had to arrive inside the brief, which is why the brief had to truncate at 30
    // findings and 40 clearances — and a truncated record the model cannot fetch is simply lost.
    // ---------------------------------------------------------------
    pi.registerTool(
      defineTool({
        name: "sec_observe",
        label: "Record something the code showed you",
        description:
          "Write down a FACT about the code that a LATER round will need and that no report will ever print — 'the guard reads the query string', 'this table is seeded with one row', 'the admin build excludes this module'. It is not a finding: it is not a claim about exploitability, so it does not need severity or preAuth. It MUST be locatable (`file`+`line`, or `files` for a module/build/config), because a fact a reader cannot open is a guess with a timestamp. Recording these is what lets the brief stay small: nothing is lost, so nothing has to be carried.",
        promptSnippet: "sec_observe — a fact I saw that a later round will need",
        promptGuidelines: [
          "Record the three or four things the code TAUGHT you, not the one finding it gave you. Those facts are what the next round cannot reconstruct.",
          "It must be locatable: file+line, or files when the fact is about a module/build/config rather than one line.",
          "Before ending a round, land what you learned. A round cut short by context limits loses anything not written down.",
          "Do NOT restate a finding here — findings have their own record and their own bar.",
          "For a source-scan candidate, inspect its context and set candidateKind plus candidateDisposition at the exact file:line. A bridge candidate also needs its candidateCapability. Guarded and irrelevant decisions require candidateBasis with the exact guard, configuration or scope line; explain the reasoning in text. The decision expires when either source file changes.",
        ],
        parameters: Type.Object({
          text: Type.String({
            description: "The fact, in one or two sentences. At least 20 characters. Written for a reader who has not seen the file.",
          }),
          file: Type.Optional(Type.String({ description: "Project-relative path." })),
          line: Type.Optional(Type.Number({ description: "1-based line, when the fact is about one line." })),
          files: Type.Optional(
            Type.Array(Type.String(), { description: "When the fact is about a module/build/config and no single line is the answer." }),
          ),
          how: Type.Optional(Type.String({ description: "How you got it: the command, the read, the query. A later round can reuse it." })),
          executionIds: Type.Optional(Type.Array(Type.String(), { description: "Existing E-ids from sec_exec that support this observation." })),
          surfaceId: Type.Optional(Type.String({ description: "The surface item this came out of, e.g. S-0003." })),
          findingId: Type.Optional(Type.String({ description: "The finding this came out of, e.g. F-0002." })),
          candidateDisposition: Type.Optional(Type.Union([
            Type.Literal("reachable"), Type.Literal("guarded"), Type.Literal("irrelevant"), Type.Literal("unknown"),
          ], { description: "For a source-scan candidate at this exact file:line: reachable, guarded, irrelevant, or unknown. Explain the decision in text; unknown remains open." })),
          candidateKind: Type.Optional(Type.Union([Type.Literal("entry"), Type.Literal("sink"), Type.Literal("bridge")], { description: "The candidate kind shown in the brief; required with candidateDisposition." })),
          candidateCapability: Type.Optional(Type.String({ description: "Exact capability slug shown for a bridge candidate, e.g. file-write." })),
          candidateBasis: Type.Optional(Type.Array(Type.Object({
            file: Type.String({ description: "Project-relative file containing the deciding guard, configuration, or scope fact." }),
            line: Type.Number({ description: "Exact 1-based line of that fact." }),
            role: Type.Union([Type.Literal("guard"), Type.Literal("configuration"), Type.Literal("scope")]),
          }), { description: "Required for guarded and irrelevant candidates. Cite the source fact that supports the decision." })),
        }),
        async execute(_id, params, _signal, _onUpdate, ctx) {
          noteSecToolCall();
          const root = projectRootOf(ctx);
          const result = recordObservation(root, {
            text: params.text ?? "",
            ...(params.file && params.line ? { location: { file: params.file, line: params.line } } : {}),
            ...(params.files && params.files.length > 0 ? { files: params.files } : {}),
            ...(params.how ? { how: params.how } : {}),
            ...(params.executionIds ? { executionIds: params.executionIds } : {}),
            ...(params.surfaceId ? { surfaceId: params.surfaceId } : {}),
            ...(params.findingId ? { findingId: params.findingId } : {}),
            ...(params.candidateDisposition ? { candidateDisposition: params.candidateDisposition } : {}),
            ...(params.candidateKind ? { candidateKind: params.candidateKind } : {}),
            ...(params.candidateCapability ? { candidateCapability: params.candidateCapability } : {}),
            ...(params.candidateBasis ? { candidateBasis: params.candidateBasis } : {}),
          });
          if (!result.ok) {
            return text(`Observation REJECTED — nothing was recorded:\n${result.errors.map((e) => `  - ${e}`).join("\n")}`);
          }
          const o = result.value;
          const where = o.location ? `${o.location.file}:${o.location.line}` : (o.files ?? []).join(", ");
          return text(
            [
              `Recorded ${o.id} (round ${o.round}) at ${where}.`,
              `  ${clip(o.text, 160)}`,
              "",
              "It is searchable from any later round with `sec_recall`, and `sec_show <id>` returns it whole.",
            ].join("\n"),
            { observationId: o.id, round: o.round },
          );
        },
      }),
    );

    pi.registerTool(
      defineTool({
        name: "sec_recall",
        label: "Search what this run has established",
        description:
          "Search EVERYTHING this run has recorded — observations, findings and clearances — by keyword. Use it before re-reading a file: if an earlier round already looked at it, the answer is here and the round is free. Matching is plain case-insensitive substring over text, ids and paths (not semantic), so search for words that literally appear: a symbol, a path fragment, a route, a table name. Results are newest-first and one line each; `sec_show <id>` opens one in full.",
        promptSnippet: "sec_recall — did a previous round already establish this?",
        promptGuidelines: [
          "Search BEFORE reading a file you think somebody may have covered. That is what makes a long run cheaper than a short one instead of more expensive.",
          "Terms are ANDed: `session cookie` finds records containing both. Use one distinctive term if a phrase returns nothing.",
          "It searches observations too, not just findings — the fact you need may never have become a finding.",
        ],
        parameters: Type.Object({
          query: Type.String({ description: "Keywords that literally appear: a symbol, a path fragment, a route, a table name." }),
          limit: Type.Optional(Type.Number({ description: "Max results (default 20)." })),
        }),
        async execute(_id, params, _signal, _onUpdate, ctx) {
          noteSecToolCall();
          const root = projectRootOf(ctx);
          const snapshot = loadSec(root).snapshot;
          const query = (params.query ?? "").trim();
          if (query === "") return text("REJECTED: `query` is required — say what you are looking for.");
          const limit = typeof params.limit === "number" && params.limit > 0 ? Math.floor(params.limit) : 20;
          const hits = recallRecords(snapshot, query, limit);
          if (hits.length === 0) {
            return text(
              [
                `Nothing recorded matches "${query}".`,
                "",
                `  ${snapshot.observations.length} observation(s), ${snapshot.findings.length} finding(s), ${snapshot.surfaces.length} surface item(s) searched.`,
                "That means this run has not written it down — not that it is not there. Read the file, then `sec_observe` what you learn.",
              ].join("\n"),
              { hits: 0 },
            );
          }
          const lines = [`${hits.length} record(s) match "${query}" (newest first):`, ""];
          for (const h of hits) {
            const where = h.location ? ` · ${h.location.file}:${h.location.line}` : "";
            lines.push(`  ${h.id}  [${h.kind} · 第 ${h.round} 轮]${where}`);
            lines.push(`     ${h.line}`);
          }
          lines.push("");
          lines.push("`sec_show <id>` opens one in full.");
          return text(lines.join("\n"), { hits: hits.length, ids: hits.map((h) => h.id) });
        },
      }),
    );

    pi.registerTool(
      defineTool({
        name: "sec_show",
        label: "Open one record in full",
        description:
          "Return a full O/F/S/E/B/L/J/H/R/GP record, including link and runtime identity status. Use it to inspect evidence and state behind a brief.",
        promptSnippet: "sec_show — the full record, not the brief's summary",
        promptGuidelines: [
          "Use it when the brief says '…and N more' or when you need a finding's full reasoning/path/PoC rather than the one-line entry.",
          "Use it on an observation id from `sec_recall` when you need the detail the recall line clipped.",
        ],
        parameters: Type.Object({
          id: Type.String({ description: "O/F/S/E/B/L/J/H/R-0001 or GP-<16hex>." }),
        }),
        async execute(_id, params, _signal, _onUpdate, ctx) {
          noteSecToolCall();
          const root = projectRootOf(ctx);
          if (/^GP-[a-f0-9]{16}$/.test(params.id)) {
            const proof = readGoalProofs(root).find((item) => item.id === params.id);
            return proof ? text(JSON.stringify({ ...proof, grade: evidenceGrade(loadSec(root).snapshot, root, proof.id) }, null, 2), { kind: "goal-proof" })
              : text(`${params.id} not found in this run`, { found: false });
          }
          if (/^E-\d+$/.test(params.id)) {
            const record = uniqueExecution(root, params.id);
            return record ? text(JSON.stringify({ ...record, grade: evidenceGrade(loadSec(root).snapshot, root, record.id) }, null, 2), { kind: "execution" })
              : text(`${params.id} not found or ambiguous in this run`, { found: false });
          }
          if (/^B-\d+$/.test(params.id)) {
            const record = readBinaryVerifications(root).find((item) => item.id === params.id);
            return record ? text(JSON.stringify({ ...record, grade: evidenceGrade(loadSec(root).snapshot, root, record.id!) }, null, 2), { kind: "binary-verification" })
              : text(`${params.id} not found in this run`, { found: false });
          }
          if (/^L-\d+$/.test(params.id)) {
            const record = readLinkVerifications(root).find((item) => item.id === params.id);
            return record ? text(JSON.stringify({ ...record, current: linkVerificationCurrent(root, record),
              grade: evidenceGrade(loadSec(root).snapshot, root, record.id) }, null, 2),
              { kind: "artifact-link" }) : text(`${params.id} not found in this run`, { found: false });
          }
          if (/^J-\d+$/.test(params.id)) {
            const matches = readJvmVerifications(root).filter((item) => item.id === params.id);
            return matches.length === 1 ? text(JSON.stringify({ ...matches[0],
              current: jvmVerificationCurrent(root, matches[0]!),
              grade: evidenceGrade(loadSec(root).snapshot, root, params.id) }, null, 2),
            { kind: "jvm-verification" }) : text(`${params.id} not found or ambiguous in this run`, { found: false });
          }
          if (/^H-\d+$/.test(params.id)) {
            const matches = readCompiledHops(root).filter((item) => item.id === params.id);
            return matches.length === 1 ? text(JSON.stringify({ ...matches[0],
              current: compiledHopCurrent(root, matches[0]!),
              grade: evidenceGrade(loadSec(root).snapshot, root, params.id) }, null, 2),
            { kind: "compiled-hop" }) : text(`${params.id} not found or ambiguous in this run`, { found: false });
          }
          if (/^R-\d+$/.test(params.id)) {
            const record = readRuntimeIdentities(root).find((item) => item.id === params.id);
            return record ? text(JSON.stringify({ ...record, liveNow: inspectRuntimeIdentity(root, record.claim) }, null, 2),
              { kind: "runtime-identity" }) : text(`${params.id} not found in this run`, { found: false });
          }
          const snapshot = loadSec(root).snapshot;
          const shown = showRecord(snapshot, params.id ?? "");
          if (!shown) {
            const counts = `${snapshot.observations.length} O / ${snapshot.findings.length} F / ${snapshot.surfaces.length} S`;
            return text(
              `No record has id "${params.id}". This run has ${counts}. \`sec_recall <query>\` finds one by keyword.`,
              { found: false },
            );
          }
          return text(shown.text, { kind: shown.kind });
        },
      }),
    );

    pi.registerTool(
      defineTool({
        name: "sec_escalate",
        label: "Ask for MORE rounds on one item",
        description:
          "Ask the loop for extra rounds on ONE finding (F-xxxx: its pursuit budget) or ONE surface item (S-xxxx: its dig budget). Every depth budget in this mode is a constant — three pursuit rounds, two dig rounds — and those caps exist so one lead cannot starve the run. They also mean the party that has READ THE CODE could not say this one needs six more rounds: priority changes the order and deepen changes the reason, neither changes the AMOUNT. This does. GRANTED and CLAMPED (12 extra per item), and the response always states the effective budget, because a model that asked for 40 and got 12 must know it got 12. The reason is required: say WHAT IS LEFT.",
        promptSnippet: "sec_escalate — this lead needs more rounds than the cap allows",
        promptGuidelines: [
          "Ask when you can name the missing hop: the guard only reads the query, the handler reads the body — one more round tells me whether that is exploitable.",
          "Do NOT ask to keep a vague direction alive. A reason that does not name what is left is refused, and rightly.",
          "The grant is per ITEM and capped at 12 extra. The response tells you the effective budget; plan against that number, not the one you asked for.",
          "An escalated finding still has to end: sec_finding, sec_clear, or pursuitClosed with the reason.",
        ],
        parameters: Type.Object({
          id: Type.String({ description: "F-0001 (pursuit budget) or S-0003 (dig budget)." }),
          rounds: Type.Number({ description: "How many MORE rounds. Capped at 12 extra per item." }),
          reason: Type.String({
            description:
              "What is LEFT — the specific hop you can close with those rounds. At least 20 characters; it is important is not a reason.",
          }),
        }),
        async execute(_id, params, _signal, _onUpdate, ctx) {
          const root = projectRootOf(ctx);
          const result = escalateItem(root, { id: params.id ?? "", rounds: params.rounds ?? 0, reason: params.reason ?? "" });
          if (!result.ok) {
            return text(
              `Escalation REJECTED — nothing changed:\n${result.errors.map((e) => `  - ${e}`).join("\n")}`,
            );
          }
          const v = result.value;
          return text(
            [
              `${v.id} now has ${v.effective} round(s) total (normal budget + ${v.bonus} granted).`,
              "",
              v.kind === "finding"
                ? "The loop will keep deepening it up to that budget, and it is exempt from the global depth ratio while it has a grant."
                : "That item will keep coming back for depth up to that budget before it falls to the back of the queue.",
              "",
              "The reason was recorded as an observation, so the grant is auditable in the record.",
            ].join("\n"),
            { id: v.id, bonus: v.bonus, effective: v.effective },
          );
        },
      }),
    );
/**
 * The research-memory tool: read it, or update it.
 *
 * One tool rather than two, because a round almost always does both — reads to see what it inherited, writes
 * to say where it got to — and a separate `sec_recall`-style read would be a second name for the same state.
 *
 * `update` is a partial patch, and the semantics are stated in the schema: `direction`/`why`/`next` are
 * statements about now, `open`/`model` REPLACE what is there (they are the current state, so write the whole
 * list), `ruledOut` APPENDS. That asymmetry is deliberate and documented, because guessing wrong about it
 * either loses cognition or grows the prompt without bound.
 */
pi.registerTool(
  defineTool({
    name: "sec_research",
    label: "Read or update the research memory",
    description:
      "THE MEMORY THAT MAKES THE NEXT ROUND A CONTINUATION. Read it without arguments. Update direction, why, next, optional evidence-linked handoff, open questions, project model, goal coverage and candidate chains. Coverage and threads UPSERT by axis or ID; assessed axes cite recorded evidence, and active chains require an explicit disposition before switching. Ruled-out ideas APPEND. Update it at the end of a research round.",
    promptSnippet: "sec_research — read or update the run's research memory",
    promptGuidelines: [
      "READ IT FIRST if you are resuming someone else's work: it holds the project model, the open questions and what has already been ruled out.",
      "At the start of a goal research round, assess the task-card recommendation and alternatives. After reading any needed evidence, record the chosen direction, why it is best now, and the concrete next action; the card is a proposal, not a command.",
      "`open` and `model` REPLACE their lists. Write the whole current state, not a delta.",
      "For /goalsec, maintain `coverage` for entry/auth/flow/sink; deployment and baseline are required only for exposureMode=verified. Source facts use located O/F/examined S records. For binary investigation, a successful E-id bound to the current original artifact hash can support research or relevant coverage, but it cannot independently prove a request-to-sink hop or live deployment.",
      "Maintain `threads` as candidate chains: evidence IDs, missing hops, next step, and a closure or parking reason. Set `activeThread` to the open line you are pursuing.",
      "STAYING ON A LINE: keep `direction` unchanged and update `next`/`open`. An attempt that came back inconclusive refutes ONE hypothesis, not the line.",
      "At round end, use `handoff` to state what happened, cite located evidence for advanced/refuted, name the missing fact, and propose one nextTask. It steers the next brief but never proves a vulnerability or counts as progress by itself.",
      "LEAVING A LINE: change `direction` AND pass `closedThread` saying why it is finished. Only three things finish a line — it holds, it is refuted at the last hop, or it needs something only the operator can give.",
      "`ruledOut` appends — use it for a dead end that is not a finding and not a surface clearance (\"the whole plugin subsystem is disabled in this build\").",
      "A `next` without a `why` is accepted and warned about: the next round can carry out a decision it cannot disagree with.",
      "An update that changes NOTHING is not written and does not count as progress — say what is new, or record the fact with `sec_observe`.",
      "This is not a chain of thought. Record the conclusion, the evidence and the reason for the decision — not the deliberation that produced them.",
    ],
    parameters: Type.Object({
      update: Type.Optional(
        Type.Object(
          {
            direction: Type.Optional(Type.String({ description: "What you are researching now, one sentence." })),
            why: Type.Optional(
              Type.String({
                description: "Why this rather than something else — the decision's justification, not narration.",
              }),
            ),
            next: Type.Optional(
              Type.String({ description: "The concrete next action, small enough to finish in one round." }),
            ),
            handoff: Type.Optional(Type.Object({
              status: Type.Union([Type.Literal("advanced"), Type.Literal("refuted"), Type.Literal("unresolved"), Type.Literal("blocked")],
                { description: "Your judgement about this round, not an independent goal verdict." }),
              summary: Type.String({ description: "Concrete result from this round, not reasoning text." }),
              evidenceIds: Type.Array(Type.String(), { description: "Located O/F/S evidence or a successful current-round binary E-id with original artifact hash. At least one new record for advanced/refuted, at most 8. An E-id is research evidence, not an exploit verdict." }),
              missing: Type.Array(Type.String(), { description: "Facts or hops still missing; at most 8." }),
              nextTask: Type.String({ description: "One concrete task for the next round. If next is also supplied, it must match." }),
            }, { description: "Optional evidence-linked round handoff. The next brief uses it only for the immediately following round; it never proves a goal or resets the progress plateau." })),
            open: Type.Optional(
              Type.Array(Type.String(), {
                description: "Questions still unanswered. REPLACES the list — write the whole current state.",
              }),
            ),
            model: Type.Optional(
              Type.Array(Type.String(), {
                description:
                  "Project cognition: architecture, entrypoints, the auth/authorisation scheme, the data flow that matters, the trust boundaries. One line each. REPLACES the list.",
              }),
            ),
            ruledOut: Type.Optional(
              Type.Array(
                Type.Object({
                  text: Type.String({ description: "The idea or path you disproved." }),
                  reason: Type.String({ description: "Why it does not hold. Without this the next round re-walks it." }),
                }),
                { description: "Ideas you ruled out. APPENDS, deduped by text." },
              ),
            ),
            dropOpen: Type.Optional(
              Type.Array(Type.String(), {
                description: "Questions to remove from `open` (answered, or no longer matter).",
              }),
            ),
            closedThread: Type.Optional(
              Type.String({
                description:
                  "WHEN YOU CHANGE `direction`: why the line you are leaving is finished. \"执行了但没发现\" is not finished — say what the last hop proves, or that it needs something only the operator can give. Without this the change is recorded as a line abandoned at its hardest point, and the report says so.",
              }),
            ),
            coverage: Type.Optional(Type.Array(Type.Object({
              axis: Type.Union([Type.Literal("entry"), Type.Literal("auth"), Type.Literal("flow"), Type.Literal("sink"), Type.Literal("deployment"), Type.Literal("baseline")]),
              status: Type.Union([Type.Literal("open"), Type.Literal("assessed"), Type.Literal("excluded"), Type.Literal("blocked")]),
              evidenceIds: Type.Array(Type.String()),
              note: Type.String(),
            }), { description: "UPSERT coverage by axis. Each assessed axis needs located O/F/examined S evidence or a current fingerprinted binary E-id. Deployment and baseline still need source or deployment evidence; an E-id does not prove a vulnerability path. Changed source or artifacts require fresh review. Review every verifiable source first." })),
            threads: Type.Optional(Type.Array(Type.Object({
              id: Type.String({ description: "Stable T-number, e.g. T-0001." }),
              hypothesis: Type.String(),
              status: Type.Union([Type.Literal("open"), Type.Literal("parked"), Type.Literal("closed")]),
              evidenceIds: Type.Array(Type.String()),
              hops: Type.Optional(Type.Array(Type.Object({
                from: Type.String({ description: "Capability or component producing a value." }),
                to: Type.String({ description: "Capability or component consuming it." }),
                status: Type.Union([Type.Literal("supported"), Type.Literal("missing"), Type.Literal("refuted")]),
                evidenceIds: Type.Array(Type.String()),
                note: Type.String({ description: "How the output reaches the input, or why the edge fails." }),
              }), { description: "Directed transitions. Supported/refuted edges cite recorded evidence IDs." })),
              missing: Type.Array(Type.String()),
              next: Type.Optional(Type.String()),
              closure: Type.Optional(Type.String()),
            }), { description: "UPSERT candidate chains by ID. Park or close an active line with a reason before leaving it." })),
            activeThread: Type.Optional(Type.String({ description: "ID of the currently open candidate chain; empty string clears it." })),
          },
          { description: "The parts of the memory to update. Anything omitted keeps its previous value." },
        ),
      ),
    }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      noteSecToolCall();
      const root = projectRootOf(ctx);
      const cur = loadSec(root).snapshot;
      const loop = cur.loop;
      if (!loop) {
        return text("No run in this project. Start one with `/goalsec \"...\"` first.");
      }
      if (!params.update) {
        const counts = evidenceCounts(cur);
        const lines = [
          `Research memory — ${loop.objective}`,
          `  round ${loop.round} · status ${loop.status}`,
          "",
          ...renderResearchMemory(cur, "full"),
          "",
          counts.total > 0
            ? `Findings by evidence state: ${renderEvidenceLedger(cur).join("")}`
            : "No findings recorded yet.",
        ];
        return text(lines.join("\n"), { research: true, round: loop.round });
      }
      const result = recordResearch(root, params.update);
      if (!result.ok) return text(`Research update REJECTED:\n${result.errors.map((e) => `  - ${e}`).join("\n")}\n${researchRepairHint(root, cur)}`);
      const r = result.value;
      const after = loadSec(root).snapshot;
      // WHETHER ANYTHING WAS ACTUALLY WRITTEN. A no-op update is answered honestly instead of claiming
      // "Research memory updated." — the record did not move, so the round did not either.
      const wrote = result.warnings.every((w) => !w.includes("一个字都没变"));
      return text(
        [
          wrote ? "Research memory updated." : "Research memory NOT written — nothing changed.",
          r.direction ? `  direction: ${r.direction}` : "  direction: (unchanged)",
          r.why ? `  why: ${r.why}` : "",
          r.next ? `  next: ${r.next}` : "  next: (unchanged)",
          r.handoff?.round === loop.round ? `  handoff: ${r.handoff.status} — ${r.handoff.summary}` : "",
          `  open: ${r.open.length} · cognition: ${r.model.length} line(s) · ruled out: ${r.ruledOut.length}`,
          "",
          `Next round starts from this. Findings by evidence state: ${renderEvidenceLedger(after).join("") || "none"}`,
          ...(result.warnings.length > 0 ? ["", ...result.warnings.map((w) => `NOTE: ${w}`)] : []),
        ]
          .filter((l) => l !== "")
          .join("\n"),
        { research: true, open: r.open.length },
      );
    },
  }),
);

    // ---------------------------------------------------------------
    // GOALS — the finish line of a /goalsec run
    // ---------------------------------------------------------------
    //
    // There is no model-selected goal verdict. Findings and current source or witnessed-runtime records
    // are evaluated mechanically; sec_dynamic_verify produces evidence, not a "mark goal met" switch.
    pi.registerTool(
      defineTool({
        name: "sec_goal",
        label: "Declare or settle a goal",
        description:
          "Declare ONE outcome goal for a /goalsec run, or abandon one with a reason. Conditions named by the operator are retained on outcome goals. A required intermediate capability uses via=[impact] and must appear in a connected chain. Matching accepts current source path evidence or original-artifact-backed witnessed runtime evidence, plus the requested impact and no unresolved assumptions or blockers. Goal matching is a milestone; the run also accounts for its registered audit scope before completion.",
        promptSnippet: "sec_goal — what counts as done",
        promptGuidelines: [
          "A goal is the RESULT, not the process. '确认可控请求触达内部服务' or '沿已发现的 SSRF 找到命令执行链' are goals; '侦察入口' is not.",
          "`impact` is the check: pick the one the goal would be satisfied by, not a wish.",
          "Never invent a goal the operator did not ask for, and never add one to look productive.",
          "A goal you cannot reach is ABANDONED with a reason — the report prints it as unmet, which is an honest result.",
          "A goal that needs something ONLY the operator can give is BLOCKED (`block=<id>`), not abandoned: the run pauses and names what is needed, and resume unblocks it. Abandoning it would record a failure the operator never caused.",
          "After actionable source review, if evidence still cannot prove or disprove the goal, use `inconclusive=<id>` with unresolved hops. Unreviewed entry, flow, sink or source candidates cannot be skipped. Known tool blind spots leave the run paused, not complete.",
        ],
        parameters: Type.Object({
          text: Type.Optional(
            Type.String({
              description: "One sentence describing the operator's requested RESULT, e.g. '确认可控请求触达内部服务' or '沿 SSRF 找到命令执行链'.",
            }),
          ),
          impact: Type.Optional(
            Type.String({
              description:
                "Exact impact slug the goal is CHECKED against, e.g. ssrf, file-read, auth-bypass or rce-arbitrary. Custom lowercase slugs are allowed.",
            }),
          ),
          preAuth: Type.Optional(
            Type.Boolean({ description: "Must the finding be reachable without authentication? Omit to accept either." }),
          ),
          publicReach: Type.Optional(Type.Boolean({ description: "Require a located, externally reachable entry. The objective also supplies this automatically when it says 公网可达." })),
          exposureMode: Type.Optional(Type.Union([Type.Literal("assumed"), Type.Literal("verified")], { description: "assumed: audit a public-exposure premise from source without requiring a live host; verified: require deployment and version evidence. Defaults to assumed unless the objective explicitly asks for a real deployment." })),
          authPath: Type.Optional(Type.Union([Type.Literal("direct"), Type.Literal("bypass"), Type.Literal("either")], { description: "Direct unauthenticated path, bypass chain, or either. Inferred from the operator objective when stated." })),
          via: Type.Optional(Type.Array(Type.String(), { description: "Intermediate finding impact slugs that must be linked in the same combined finding via chainOf and a located path, e.g. [\"ssrf\"] for SSRF to RCE." })),
          requireMechanism: Type.Optional(Type.Boolean({ description: "Require independently checked exploit-chain edges in addition to a witnessed effect. Automatically required when the operator asks for a chain or names an intermediate capability." })),
          count: Type.Optional(Type.Number({ description: "How many findings must match. Default 1." })),
          requireReproduced: Type.Optional(
            Type.Boolean({
              description:
                "Require a REPRODUCED verification. Auto-set when the goal's text says 复现 / PoC / 可复现; set it explicitly if you want proof.",
            }),
          ),
          abandon: Type.Optional(Type.String({ description: "The goal id to give up, e.g. G-0001." })),
          inconclusive: Type.Optional(Type.String({ description: "Goal id to conclude as unproven after the recorded source scope is reviewed. Report retains unresolved path gaps." })),
          block: Type.Optional(
            Type.String({
              description:
                "The goal id to BLOCK only after actionable source work is exhausted and an operator-owned input is essential. A static public-exposure premise does not require a live host; park a gated path as a research thread while other source work remains.",
            }),
          ),
          reason: Type.Optional(
            Type.String({
              description:
                "Required with `abandon` (why unreachable), `block` (what operator must provide), or `inconclusive` (the unresolved evidence and scope), 20+ chars.",
            }),
          ),
        }),
        async execute(_id, params, _signal, _onUpdate, ctx) {
          const root = projectRootOf(ctx);
          if (params.inconclusive) {
            const concluded = concludeGoalInconclusive(root, params.inconclusive, params.reason ?? "");
            if (!concluded.ok) return text(`Inconclusive REJECTED:\n${concluded.errors.map((e) => `  - ${e}`).join("\n")}`);
            return text([`${concluded.value.id} INCONCLUSIVE — requested outcome remains unproven.`,
              `  reason: ${concluded.value.inconclusiveReason}`,
              ...concluded.warnings.map((warning) => `NOTE: ${warning}`)].join("\n"),
              { goalId: concluded.value.id, state: "inconclusive" });
          }
          if (params.block) {
            const blocked = blockGoal(root, params.block, params.reason ?? "");
            if (!blocked.ok) {
              return text(`Block REJECTED:\n${blocked.errors.map((e) => `  - ${e}`).join("\n")}`);
            }
            return text(
              [
                `${blocked.value.id} BLOCKED — the run will pause once nothing else can advance.`,
                `  needs: ${blocked.value.blockedReason}`,
                "",
                "This is not a failure: provide it and `/goalsec resume` unblocks the goal.",
                ...(blocked.warnings.length > 0 ? ["", ...blocked.warnings.map((w) => `NOTE: ${w}`)] : []),
              ].join("\n"),
              { goalId: blocked.value.id, state: "blocked" },
            );
          }
          if (params.abandon) {
            const given = abandonGoal(root, params.abandon, params.reason ?? "");
            if (!given.ok) {
              return text(`Abandon REJECTED:\n${given.errors.map((e) => `  - ${e}`).join("\n")}`);
            }
            return text(
              [
                `${given.value.id} abandoned: ${given.value.text}`,
                `  reason: ${given.value.abandonedReason}`,
                "",
                "It is SETTLED — the run may finish — but the report prints this reason as the outcome, not a result.",
                ...(given.warnings.length > 0 ? ["", ...given.warnings.map((w) => `NOTE: ${w}`)] : []),
              ].join("\n"),
              { goalId: given.value.id, state: given.value.state },
            );
          }
          const recorded = recordGoal(root, {
            text: params.text ?? "",
            impact: params.impact ?? "",
            ...(typeof params.preAuth === "boolean" ? { preAuth: params.preAuth } : {}),
            ...(typeof params.publicReach === "boolean" ? { publicReach: params.publicReach } : {}),
            ...(params.exposureMode ? { exposureMode: params.exposureMode } : {}),
            ...(params.authPath ? { authPath: params.authPath } : {}),
            ...(params.via ? { via: params.via } : {}),
            ...(typeof params.requireMechanism === "boolean" ? { requireMechanism: params.requireMechanism } : {}),
            ...(typeof params.count === "number" ? { count: params.count } : {}),
            ...(typeof params.requireReproduced === "boolean" ? { requireReproduced: params.requireReproduced } : {}),
          });
          if (!recorded.ok) {
            return text(`Goal REJECTED — nothing was recorded:\n${recorded.errors.map((e) => `  - ${e}`).join("\n")}`);
          }
          const g = recorded.value;
          const goalSnapshot = loadSec(root).snapshot;
          const states = goalStates(goalSnapshot, goalSnapshot.loop?.goals ?? [], root);
          return text(
            [
              `Declared ${g.id}: ${g.text}`,
              `  达成条件：impact=${g.impact}` +
                (g.preAuth !== undefined ? `、preAuth=${g.preAuth}` : "") +
                (g.publicReach ? (g.exposureMode === "verified" ? "、公网入口逐跳路径及部署/版本证据" : "、静态公网前提下的入口逐跳路径") : "") +
                (g.authPath ? `、认证路径=${g.authPath}` : "") +
                (g.via?.length ? `、经由=${g.via.join(",")}` : "") +
                (g.requireMechanism ? "、逐跳机制已独立核验" : "") +
                "、无 assumptions、无 blockers" +
                (g.requireReproduced ? "、且已复现" : ""),
              `  现在：${goalTally(states)}`,
              "",
              ...recorded.warnings.map((w) => `NOTE: ${w}`),
            ]
              .filter((l) => l !== undefined)
              .join("\n"),
            { goalId: g.id, total: states.length },
          );
        },
      }),
    );

    pi.registerTool(
      defineTool({
        name: "sec_constraint",
        label: "Record an operation constraint",
        description:
          "Record an OPERATION CONSTRAINT the objective declared — what may (allow) or may not (deny) be done. It is not a goal and not an attack step: it is a boundary. It is injected at the TOP of every brief and printed in the report, so a declared boundary can win against the urge to chase one more entry surface. Write it SELF-CONTAINED with the concrete target — '只测 /admin 前缀', never '只测当前目标', because a round later nobody knows what 'current' was.",
        promptSnippet: "sec_constraint — a boundary the objective declared",
        promptGuidelines: [
          "Extract constraints BEFORE goals, as ARTEX does: they bound the whole run.",
          "Self-contained with a concrete path / host / class name. A deictic boundary expires.",
          "Never invent one. If the objective states no boundary, do not call this.",
        ],
        parameters: Type.Object({
          kind: Type.String({ description: '"allow" (explicitly permitted scope) or "deny" (forbidden).' }),
          text: Type.String({
            description: "The boundary, self-contained: '不得对目标数据库执行写操作', '只测 /admin 前缀'.",
          }),
        }),
        async execute(_id, params, _signal, _onUpdate, ctx) {
          const root = projectRootOf(ctx);
          const recorded = recordConstraint(root, { kind: params.kind as never, text: params.text ?? "" });
          if (!recorded.ok) {
            return text(`Constraint REJECTED:\n${recorded.errors.map((e) => `  - ${e}`).join("\n")}`);
          }
          return text(
            [
              `${recorded.value.id} recorded: ${recorded.value.kind === "allow" ? "允许" : "禁止"} ${recorded.value.text}`,
              "",
              "它进入每一轮简报顶部，并印在报告里。",
              ...(recorded.warnings.length > 0 ? ["", ...recorded.warnings.map((w) => `NOTE: ${w}`)] : []),
            ].join("\n"),
            { constraintId: recorded.value.id },
          );
        },
      }),
    );
}

/** The goal-mode tool names used by brief builders. */
export const SEC_TOOL_NAMES = [
  "sec_delegate_suggest",
  "sec_delegate", "sec_tasks",
  "sec_binary_verify",
  "sec_link_verify",
  "sec_runtime_identity_verify",
  "sec_dynamic_verify",
  "sec_artifact_scope",
  "sec_scope",
  "sec_source_scan",
  "sec_artifact_index",
  "sec_compiled_map", "sec_compiled_review", "sec_compiled_hop_verify",
  "sec_archive_coverage",
  "sec_jvm_verify",
  "sec_metrics",
  "sec_skill",
  "sec_target",
  "sec_exec",
  "sec_observe",
  "sec_recall",
  "sec_show",
  "sec_escalate",
  "sec_goal",
  "sec_constraint",
  "sec_surface",
  "sec_finding",
  "sec_clear",
  "sec_dig",
  "sec_reopen",
  "sec_update",
  "sec_verify",
] as const;
