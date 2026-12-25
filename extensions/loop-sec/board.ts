/** Run-bound task ledger and child proposal outboxes. No child writes tree.jsonl. */
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash, randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";

import { appendSecEventIn, loadSecIn, nowIso, readTurnClaim, resolveRunDir, secBaseDir } from "./store.js";
import { readExecutions } from "./execution.js";
import { readBinaryVerifications } from "./binaryPathVerifier.js";
import { artifactHashMatches } from "./targetManifest.js";
import { sourceFileFingerprint } from "./sourceInventory.js";
import { loadSettings } from "./settings.js";
import type { AuditAgentRole, AuditProposal, AuditProposalReview, AuditTask, AuditTaskState, TreeSnapshot } from "./types.js";

export const AUDIT_ROLES: readonly AuditAgentRole[] = ["source-flow", "reverse", "chain", "skeptic", "exp-builder"];
const ACTIVE_STATES: readonly AuditTaskState[] = ["queued", "launch_unknown", "running"];
const MAX_PROPOSAL_BYTES = 32_768;
const MAX_OUTBOX_BYTES = 2_000_000;
const MAX_PROPOSALS = 64;

export interface DelegateInput {
  role: AuditAgentRole;
  goalId: string;
  threadId?: string;
  question: string;
  evidenceIds: string[];
  targetFiles: string[];
  constraints: string[];
  testTarget?: string;
  outputDir?: string;
  worktree?: boolean;
}

export type BoardResult<T> = { ok: true; value: T } | { ok: false; error: string };

function within(root: string, file: string): boolean {
  const relative = path.relative(root, file);
  return relative === "" || (relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

function safeRunDirectory(projectRoot: string, runDir: string): string | undefined {
  const candidate = resolveRunDir(projectRoot, runDir);
  if (!candidate) return undefined;
  try {
    const root = fs.realpathSync(projectRoot);
    const base = fs.realpathSync(secBaseDir(projectRoot));
    const resolved = fs.realpathSync(candidate);
    return within(root, base) && within(base, resolved) ? resolved : undefined;
  } catch { return undefined; }
}

function currentFileHash(projectRoot: string, file: string): string | undefined {
  try {
    if (path.isAbsolute(file) || file.split(/[\\/]/).includes("..")) return undefined;
    const root = fs.realpathSync(projectRoot);
    const absolute = fs.realpathSync(path.resolve(root, file));
    if (!within(root, absolute)) return undefined;
    const stat = fs.statSync(absolute);
    if (!stat.isFile() || stat.size > 50_000_000) return undefined;
    return createHash("sha256").update(fs.readFileSync(absolute)).digest("hex");
  } catch { return undefined; }
}

function evidenceExists(projectRoot: string, runDir: string, snapshot: TreeSnapshot, id: string): boolean {
  const observation = snapshot.observations.find((item) => item.id === id);
  if (observation) return (observation.sourceFingerprints ?? []).every((item) =>
    sourceFileFingerprint(projectRoot, item.file) === item.fingerprint);
  const finding = snapshot.findings.find((item) => item.id === id);
  if (finding) return finding.artifactLocation
    ? artifactHashMatches(projectRoot, finding.artifactLocation.file, finding.artifactLocation.sha256)
    : (finding.sourceFingerprints ?? []).every((item) => sourceFileFingerprint(projectRoot, item.file) === item.fingerprint);
  const surface = snapshot.surfaces.find((item) => item.id === id && ["examined", "cleared"].includes(item.status));
  if (surface) return (surface.sourceFingerprints ?? []).every((item) => sourceFileFingerprint(projectRoot, item.file) === item.fingerprint);
  if (/^E-\d+$/.test(id)) return readExecutions(projectRoot, runDir).some((item) => item.id === id &&
    item.inputHashes.some((input) => artifactHashMatches(projectRoot, input.file, input.sha256)));
  if (/^B-\d+$/.test(id)) return readBinaryVerifications(projectRoot, runDir).some((item) => item.id === id &&
    artifactHashMatches(projectRoot, item.claim.file, item.claim.sha256));
  return false;
}

function evidenceFiles(projectRoot: string, runDir: string, snapshot: TreeSnapshot, id: string): string[] {
  const observation = snapshot.observations.find((item) => item.id === id);
  if (observation) return observation.location ? [observation.location.file] : observation.files ?? [];
  const finding = snapshot.findings.find((item) => item.id === id);
  if (finding) return [finding.location?.file, finding.artifactLocation?.file, ...(finding.path ?? []).map((step) => step.file)]
    .filter((file): file is string => Boolean(file));
  const surface = snapshot.surfaces.find((item) => item.id === id);
  if (surface) return [surface.location?.file].filter((file): file is string => Boolean(file));
  if (/^E-\d+$/.test(id)) return readExecutions(projectRoot, runDir).find((item) => item.id === id)?.inputHashes.map((item) => item.file) ?? [];
  if (/^B-\d+$/.test(id)) {
    const binary = readBinaryVerifications(projectRoot, runDir).find((item) => item.id === id);
    return binary ? [binary.claim.file] : [];
  }
  return [];
}

export function taskOutboxPath(projectRoot: string, runDir: string, taskId: string): string | undefined {
  if (!/^D-\d+$/.test(taskId)) return undefined;
  const dir = safeRunDirectory(projectRoot, runDir);
  return dir ? path.join(dir, "blackboard", "outbox", `${taskId}.jsonl`) : undefined;
}

export function taskFor(projectRoot: string, runDir: string, taskId: string): AuditTask | undefined {
  if (!safeRunDirectory(projectRoot, runDir)) return undefined;
  return loadSecIn(projectRoot, runDir)?.snapshot.auditTasks.find((item) => item.taskId === taskId);
}

export function tasksWaiting(snapshot: TreeSnapshot): AuditTask[] {
  return snapshot.auditTasks.filter((item) => ACTIVE_STATES.includes(item.state));
}

export function taskTargetFresh(projectRoot: string, task: AuditTask): boolean {
  return task.targetRef.files.every((item) => artifactHashMatches(projectRoot, item.file, item.sha256));
}

export function recordTask(projectRoot: string, runDir: string, task: AuditTask): BoardResult<AuditTask> {
  if (task.runDir !== runDir || !safeRunDirectory(projectRoot, runDir)) return { ok: false, error: "task run directory mismatch" };
  return appendSecEventIn(projectRoot, runDir, { type: "audit_task_recorded", at: task.createdAt, task })
    ? { ok: true, value: task } : { ok: false, error: "task event could not be written" };
}

export function updateTask(projectRoot: string, runDir: string, taskId: string,
  patch: Partial<Pick<AuditTask, "state" | "subagentRunId" | "asyncDir" | "requestedModel" | "actualModel" | "childTokens" | "childCostUsd" | "note">>): BoardResult<AuditTask> {
  const prior = taskFor(projectRoot, runDir, taskId);
  if (!prior || !safeRunDirectory(projectRoot, runDir)) return { ok: false, error: "task not found in the specified run" };
  if (patch.state && ["completed", "failed", "stale", "stopped"].includes(prior.state) &&
      patch.state !== prior.state && patch.state !== "stale") {
    return { ok: false, error: "terminal task state cannot return to an active state" };
  }
  if (patch.state && prior.state === "blocked" && ACTIVE_STATES.includes(patch.state)) {
    return { ok: false, error: "blocked task needs explicit recovery before it can run again" };
  }
  const at = nowIso();
  const task: AuditTask = { ...prior, ...patch, updatedAt: at };
  return appendSecEventIn(projectRoot, runDir, { type: "audit_task_updated", at, task })
    ? { ok: true, value: task } : { ok: false, error: "task state could not be written" };
}

export function createAuditTask(projectRoot: string, runDir: string, ownerSessionId: string,
  input: DelegateInput): BoardResult<AuditTask> {
  if (!safeRunDirectory(projectRoot, runDir)) return { ok: false, error: "run directory is missing or escapes this project" };
  const loaded = loadSecIn(projectRoot, runDir);
  const snapshot = loaded?.snapshot;
  const loop = snapshot?.loop;
  const claim = readTurnClaim(projectRoot);
  if (!snapshot || !loop || loop.status !== "running" || !Array.isArray(loop.goals) ||
      claim?.dir !== runDir || loop.awaitingRound !== loop.round ||
      !snapshot.roundRecords.some((record) => record.round === loop.round && record.kind === "research")) {
    return { ok: false, error: "sec_delegate requires this run's active /goalsec research round" };
  }
  if (loadSettings(projectRoot, runDir).settings.subagentMode !== "on") {
    return { ok: false, error: "sec_delegate is off; set /goalsec config subagentMode=on" };
  }
  if (!AUDIT_ROLES.includes(input.role) || !loop.goals.some((goal) => goal.id === input.goalId)) {
    return { ok: false, error: "unknown role or goal in this run" };
  }
  if (input.threadId && !loop.research?.threads?.some((thread) => thread.id === input.threadId)) {
    return { ok: false, error: "threadId is not in this run's research memory" };
  }
  const question = input.question?.trim() ?? "";
  if (question.length < 12 || question.length > 2_000 || !ownerSessionId ||
      !Array.isArray(input.evidenceIds) || !Array.isArray(input.targetFiles) ||
      !Array.isArray(input.constraints) || input.targetFiles.length < 1 || input.targetFiles.length > 12) {
    return { ok: false, error: "provide one concrete question, target files, session and bounded evidence/constraints" };
  }
  if (input.evidenceIds.length > 16 || input.evidenceIds.some((id) => !evidenceExists(projectRoot, runDir, snapshot, id))) {
    return { ok: false, error: "evidenceIds must cite current, located O/F/S/E/B records in this run" };
  }
  const files = [...new Set(input.targetFiles)].map((file) => ({ file, sha256: currentFileHash(projectRoot, file) }));
  if (files.some((item) => !item.sha256)) return { ok: false, error: "targetFiles must be readable files inside this project, at most 50 MB each" };
  if (input.role === "exp-builder" && (!input.evidenceIds.some((id) => /^F-/.test(id)) ||
      !input.testTarget?.trim() || !input.outputDir?.trim())) {
    return { ok: false, error: "exp-builder needs an existing F-id, a specific test target and an output directory" };
  }
  if (input.worktree) {
    if (!fs.existsSync(path.join(projectRoot, ".git"))) return { ok: false, error: "worktree requires a Git target" };
    const git = spawnSync("git", ["status", "--porcelain"], { cwd: projectRoot, encoding: "utf8", timeout: 10_000 });
    if (git.status !== 0 || git.stdout.trim()) return { ok: false, error: "worktree requires a clean Git target" };
  }
  const settings = loadSettings(projectRoot, runDir).settings;
  if (snapshot.auditTasks.length >= settings.maxSubagentTasksPerRun ||
      tasksWaiting(snapshot).length >= settings.maxActiveSubagents) {
    return { ok: false, error: "subagent task or concurrency budget reached for this run" };
  }
  const dedup = JSON.stringify([input.role, input.goalId, input.threadId ?? "", question.toLowerCase(), files]);
  if (snapshot.auditTasks.some((task) => tasksWaiting(snapshot).includes(task) &&
      JSON.stringify([task.role, task.goalId, task.threadId ?? "", task.question.toLowerCase(), task.targetRef.files]) === dedup)) {
    return { ok: false, error: "the same question is already queued or running" };
  }
  const seq = snapshot.auditTasks.reduce((max, item) => Math.max(max, Number(item.taskId.slice(2)) || 0), 0) + 1;
  const at = nowIso();
  const taskId = `D-${String(seq).padStart(4, "0")}`;
  const runBase = safeRunDirectory(projectRoot, runDir)!;
  const outputDir = input.outputDir?.trim()
    ? path.resolve(projectRoot, input.outputDir.trim())
    : path.join(runBase, "blackboard", "artifacts", taskId);
  if (!within(path.resolve("/tmp"), outputDir) && !within(path.join(runBase, "blackboard", "artifacts"), outputDir)) {
    return { ok: false, error: "outputDir must be under /tmp or this run's blackboard artifacts" };
  }
  const task: AuditTask = { version: 1, taskId, runDir, goalId: input.goalId,
    ...(input.threadId ? { threadId: input.threadId } : {}), role: input.role, question,
    evidenceIds: [...new Set(input.evidenceIds)], targetRef: { projectRoot: fs.realpathSync(projectRoot),
      files: files as { file: string; sha256: string }[] }, constraints: input.constraints.map((item) => item.trim()).filter(Boolean),
    ...(input.testTarget ? { testTarget: input.testTarget.trim() } : {}), outputDir,
    ...(input.worktree ? { worktree: true } : {}), state: "queued", createdRound: loop.round,
    requestId: randomUUID(), ownerSessionId, createdAt: at, updatedAt: at };
  return recordTask(projectRoot, runDir, task);
}

function validProposal(value: unknown, task: AuditTask): value is AuditProposal {
  if (!value || typeof value !== "object") return false;
  const proposal = value as Partial<AuditProposal>;
  return proposal.version === 1 && /^P-[0-9a-f-]{36}$/.test(proposal.proposalId ?? "") &&
    proposal.taskId === task.taskId && proposal.role === task.role &&
    ["supported", "refuted", "unresolved", "blocked"].includes(proposal.verdict ?? "") &&
    (proposal.experimentOutcome === undefined || ["reproduced", "not-reproduced", "untested", "blocked"].includes(proposal.experimentOutcome)) &&
    typeof proposal.summary === "string" && proposal.summary.length > 0 &&
    Array.isArray(proposal.locations) && proposal.locations.length <= 20 &&
    proposal.locations.every((item) => item && typeof item.file === "string" &&
      typeof item.claim === "string" && /^[a-f0-9]{64}$/.test(item.sha256) &&
      (item.line === undefined || Number.isInteger(item.line) && item.line > 0) &&
      (item.address === undefined || /^0x[0-9a-f]+$/i.test(item.address))) &&
    Array.isArray(proposal.evidenceIds) && proposal.evidenceIds.every((id) => typeof id === "string") &&
    Array.isArray(proposal.missing) && proposal.missing.every((item) => typeof item === "string") &&
    Array.isArray(proposal.nextQuestions) && proposal.nextQuestions.every((item) => typeof item === "string") &&
    Array.isArray(proposal.artifactPaths) && proposal.artifactPaths.every((item) => typeof item === "string") &&
    typeof proposal.createdAt === "string";
}

export function readTaskProposals(projectRoot: string, runDir: string, taskId: string):
  { proposals: AuditProposal[]; damaged: number } {
  const task = taskFor(projectRoot, runDir, taskId);
  const file = taskOutboxPath(projectRoot, runDir, taskId);
  if (!task || !file) return { proposals: [], damaged: 0 };
  let body: string;
  try {
    const stat = fs.statSync(file);
    if (stat.size > MAX_OUTBOX_BYTES) return { proposals: [], damaged: 1 };
    body = fs.readFileSync(file, "utf8");
  } catch { return { proposals: [], damaged: 0 }; }
  const lines = body.split("\n");
  const complete = lines.slice(0, -1);
  let damaged = body.endsWith("\n") ? 0 : 1;
  const proposals: AuditProposal[] = [];
  const seen = new Set<string>();
  for (const line of complete.slice(0, MAX_PROPOSALS)) {
    if (!line.trim()) continue;
    try {
      const value = JSON.parse(line) as unknown;
      if (!validProposal(value, task) || seen.has(value.proposalId)) { damaged++; continue; }
      seen.add(value.proposalId);
      proposals.push(value);
    } catch { damaged++; }
  }
  if (complete.length > MAX_PROPOSALS) damaged += complete.length - MAX_PROPOSALS;
  return { proposals, damaged };
}

export function repairTaskOutbox(projectRoot: string, runDir: string, taskId: string): BoardResult<number> {
  const task = taskFor(projectRoot, runDir, taskId);
  const file = taskOutboxPath(projectRoot, runDir, taskId);
  if (!task || !file || ACTIVE_STATES.includes(task.state)) {
    return { ok: false, error: "wait for this child to finish before repairing its outbox" };
  }
  try {
    const body = fs.readFileSync(file);
    if (body.length === 0 || body[body.length - 1] === 10) return { ok: true, value: 0 };
    const last = body.lastIndexOf(10);
    const keep = last < 0 ? 0 : last + 1;
    fs.truncateSync(file, keep);
    return { ok: true, value: body.length - keep };
  } catch (error) { return { ok: false, error: `outbox repair failed: ${String(error)}` }; }
}

export interface ProposalInput {
  verdict: AuditProposal["verdict"];
  experimentOutcome?: AuditProposal["experimentOutcome"];
  summary: string;
  locations: { file: string; line?: number; address?: string; sha256?: string; claim: string }[];
  evidenceIds: string[];
  missing: string[];
  nextQuestions: string[];
  artifactPaths: string[];
}

export function postTaskProposal(projectRoot: string, runDir: string, taskId: string, role: AuditAgentRole,
  input: ProposalInput): BoardResult<AuditProposal> {
  const task = taskFor(projectRoot, runDir, taskId);
  const outbox = taskOutboxPath(projectRoot, runDir, taskId);
  const snapshot = loadSecIn(projectRoot, runDir)?.snapshot;
  if (!task || !outbox || !snapshot || task.role !== role || !ACTIVE_STATES.includes(task.state)) {
    return { ok: false, error: "this child does not own an active task in the bound run" };
  }
  if (!taskTargetFresh(projectRoot, task)) return { ok: false, error: "target changed since delegation; task is stale" };
  if (!input.summary?.trim() || input.summary.length > 4_000 ||
      !["supported", "refuted", "unresolved", "blocked"].includes(input.verdict) ||
      !Array.isArray(input.locations) || input.locations.length > 20 ||
      !Array.isArray(input.evidenceIds) || input.evidenceIds.length > 16 ||
      !Array.isArray(input.missing) || !Array.isArray(input.nextQuestions) ||
      !Array.isArray(input.artifactPaths) || input.artifactPaths.length > 20) {
    return { ok: false, error: "proposal fields or bounds are invalid" };
  }
  if (role === "exp-builder" && (!input.experimentOutcome ||
      (input.experimentOutcome === "not-reproduced" && input.verdict === "refuted"))) {
    return { ok: false, error: "exp-builder must state its test outcome; a failed PoC alone cannot refute the source finding" };
  }
  if (input.evidenceIds.some((id) => !evidenceExists(projectRoot, runDir, snapshot, id))) {
    return { ok: false, error: "proposal cites an unknown or stale formal evidence ID" };
  }
  const locations: AuditProposal["locations"] = [];
  for (const item of input.locations) {
    if (!item.file || !item.claim?.trim() || item.claim.length > 1_000 ||
        (item.line !== undefined && (!Number.isInteger(item.line) || item.line < 1)) ||
        (item.address !== undefined && !/^0x[0-9a-f]+$/i.test(item.address))) {
      return { ok: false, error: "proposal contains an invalid location" };
    }
    const sha256 = currentFileHash(projectRoot, item.file);
    if (!sha256 || (item.sha256 && item.sha256 !== sha256)) return { ok: false, error: "proposal location is outside the target or its hash changed" };
    if (item.line !== undefined) {
      try { if (item.line > fs.readFileSync(path.resolve(projectRoot, item.file), "utf8").split("\n").length) return { ok: false, error: "proposal line is outside the file" }; }
      catch { return { ok: false, error: "proposal source line is unreadable" }; }
    }
    locations.push({ ...item, sha256 });
  }
  const outputRoot = task.outputDir ? path.resolve(task.outputDir) : undefined;
  for (const file of input.artifactPaths) {
    try {
      if (!outputRoot || !within(fs.realpathSync(outputRoot), fs.realpathSync(file)) || !fs.statSync(file).isFile()) {
        return { ok: false, error: "proposal artifact is outside the task output directory" };
      }
    } catch { return { ok: false, error: "proposal artifact path does not exist" }; }
  }
  const proposal: AuditProposal = { version: 1, proposalId: `P-${randomUUID()}`, taskId, role,
    verdict: input.verdict, ...(input.experimentOutcome ? { experimentOutcome: input.experimentOutcome } : {}),
    summary: input.summary.trim(), locations,
    evidenceIds: [...new Set(input.evidenceIds)], missing: input.missing.slice(0, 12),
    nextQuestions: input.nextQuestions.slice(0, 12), artifactPaths: input.artifactPaths, createdAt: nowIso() };
  const encoded = JSON.stringify(proposal) + "\n";
  if (Buffer.byteLength(encoded) > MAX_PROPOSAL_BYTES) return { ok: false, error: "proposal exceeds 32 KiB" };
  const existing = readTaskProposals(projectRoot, runDir, taskId);
  if (existing.proposals.length >= MAX_PROPOSALS) return { ok: false, error: "task proposal limit reached" };
  try {
    fs.mkdirSync(path.dirname(outbox), { recursive: true });
    if (fs.existsSync(outbox)) {
      const body = fs.readFileSync(outbox);
      if (body.length > 0 && body[body.length - 1] !== 10) return { ok: false, error: "task outbox has a torn tail; main-session repair is required before another post" };
      if (body.length + Buffer.byteLength(encoded) > MAX_OUTBOX_BYTES) return { ok: false, error: "task outbox byte limit reached" };
    }
    fs.appendFileSync(outbox, encoded, "utf8");
    return { ok: true, value: proposal };
  } catch (error) { return { ok: false, error: `proposal could not be posted: ${String(error)}` }; }
}

export function reviewProposal(projectRoot: string, runDir: string, proposalId: string,
  decision: AuditProposalReview["decision"], formalEvidenceIds: string[], reason: string): BoardResult<AuditProposalReview> {
  if (!safeRunDirectory(projectRoot, runDir)) return { ok: false, error: "run directory is missing or escapes this project" };
  const snapshot = loadSecIn(projectRoot, runDir)?.snapshot;
  const proposal = snapshot?.auditTasks.flatMap((task) => readTaskProposals(projectRoot, runDir, task.taskId).proposals)
    .find((item) => item.proposalId === proposalId);
  if (!snapshot || !proposal || !reason.trim()) return { ok: false, error: "proposal or review reason missing" };
  const task = snapshot.auditTasks.find((item) => item.taskId === proposal.taskId)!;
  if (!taskTargetFresh(projectRoot, task) ||
      proposal.locations.some((item) => !artifactHashMatches(projectRoot, item.file, item.sha256))) {
    return { ok: false, error: "target changed; proposal must be reviewed against fresh evidence" };
  }
  if (proposal.artifactPaths.some((file) => {
    try { return !task.outputDir || !within(fs.realpathSync(task.outputDir), fs.realpathSync(file)); }
    catch { return true; }
  })) return { ok: false, error: "proposal artifact path is missing or outside the task output directory" };
  if (decision === "accepted" && (task.state !== "completed" || formalEvidenceIds.length < 1 ||
      formalEvidenceIds.some((id) => !evidenceExists(projectRoot, runDir, snapshot, id)))) {
    return { ok: false, error: "accept requires a completed task and matching formal O/F/S/E/B evidence in this run" };
  }
  const relevantFiles = new Set([...task.targetRef.files.map((item) => item.file), ...proposal.locations.map((item) => item.file)]);
  if (decision === "accepted" && formalEvidenceIds.some((id) =>
      !evidenceFiles(projectRoot, runDir, snapshot, id).some((file) => relevantFiles.has(file)))) {
    return { ok: false, error: "formal evidence must locate a file in this task's target or proposal" };
  }
  if (decision === "accepted" && formalEvidenceIds.some((id) => /^B-\d+$/.test(id) &&
      readBinaryVerifications(projectRoot, runDir).find((item) => item.id === id)?.status !== proposal.verdict)) {
    return { ok: false, error: "a B-id used for acceptance must have the proposal's verdict" };
  }
  if (decision === "reopened" && !snapshot.proposalReviews.some((item) => item.proposalId === proposalId)) {
    return { ok: false, error: "only a previously reviewed proposal can be reopened" };
  }
  const at = nowIso();
  const review: AuditProposalReview = { version: 1, proposalId, taskId: proposal.taskId, decision,
    formalEvidenceIds: [...new Set(formalEvidenceIds)], reason: reason.trim(), at };
  return appendSecEventIn(projectRoot, runDir, { type: "audit_proposal_reviewed", at, review })
    ? { ok: true, value: review } : { ok: false, error: "review event could not be written" };
}

export function boardSummary(projectRoot: string, runDir: string, focusTaskId?: string,
  focusProposalId?: string): BoardResult<Record<string, unknown>> {
  if (!safeRunDirectory(projectRoot, runDir)) return { ok: false, error: "run directory is missing or escapes this project" };
  const loaded = loadSecIn(projectRoot, runDir);
  const loop = loaded?.snapshot.loop;
  if (!loop || !Array.isArray(loop.goals) || !loaded) return { ok: false, error: "no goal run at this directory" };
  const snapshot = loaded.snapshot;
  const tasksInRun = snapshot.auditTasks.filter((item) => item.runDir === runDir);
  const tasks = focusTaskId ? tasksInRun.filter((item) => item.taskId === focusTaskId) : tasksInRun;
  const outboxes = tasks.map((task) => ({ taskId: task.taskId, ...readTaskProposals(projectRoot, runDir, task.taskId) }));
  const proposals = outboxes.flatMap((item) => item.proposals);
  if (focusProposalId && !proposals.some((item) => item.proposalId === focusProposalId)) {
    return { ok: false, error: "proposalId is not in this run/task" };
  }
  const reviewed = new Map(snapshot.proposalReviews.map((item) => [item.proposalId, item]));
  const dir = safeRunDirectory(projectRoot, runDir)!;
  const treeBytes = fs.existsSync(path.join(dir, "tree.jsonl")) ? fs.statSync(path.join(dir, "tree.jsonl")).size : 0;
  const outboxBytes = tasksInRun.reduce((sum, task) => {
    try { return sum + fs.statSync(taskOutboxPath(projectRoot, runDir, task.taskId)!).size; }
    catch { return sum; }
  }, 0);
  const revision = `${treeBytes}:${outboxBytes}`;
  return { ok: true, value: { version: 1, runDir, revision, objective: loop.objective,
    outboxDamaged: outboxes.reduce((sum, item) => sum + item.damaged, 0),
    goals: loop.goals.map((goal) => ({ id: goal.id, text: goal.text, impact: goal.impact, state: goal.state })),
    constraints: loop.constraints ?? [], threads: loop.research?.threads ?? [],
    evidence: { observations: snapshot.observations.slice(-30).map((item) => ({ id: item.id, location: item.location, files: item.files })),
      findings: snapshot.findings.slice(-30).map((item) => ({ id: item.id, location: item.location, artifactLocation: item.artifactLocation, binaryVerificationId: item.binaryVerificationId })),
      surfaces: snapshot.surfaces.slice(-30).map((item) => ({ id: item.id, status: item.status, location: item.location })),
      executions: readExecutions(projectRoot, runDir).slice(-20).map((item) => ({ id: item.id, inputHashes: item.inputHashes })),
      binaryPaths: readBinaryVerifications(projectRoot, runDir).slice(-20).map((item) => ({ id: item.id, status: item.status, file: item.claim.file, sha256: item.claim.sha256 })) },
    tasks: tasks.map((item) => ({ ...item, requestId: undefined })),
    proposals: (focusProposalId ? proposals.filter((item) => item.proposalId === focusProposalId) : proposals.slice(-40))
      .map((item) => ({ ...(focusProposalId ? item : { proposalId: item.proposalId, taskId: item.taskId,
        role: item.role, verdict: item.verdict, experimentOutcome: item.experimentOutcome,
        summary: item.summary.slice(0, 300),
        locations: item.locations.slice(0, 3), evidenceIds: item.evidenceIds,
        missing: item.missing.slice(0, 3), nextQuestions: item.nextQuestions.slice(0, 3),
        createdAt: item.createdAt }),
        stale: !taskTargetFresh(projectRoot, tasksInRun.find((task) => task.taskId === item.taskId)!) ||
          item.locations.some((loc) => !artifactHashMatches(projectRoot, loc.file, loc.sha256)),
        review: reviewed.get(item.proposalId) ?? null })) } };
}
