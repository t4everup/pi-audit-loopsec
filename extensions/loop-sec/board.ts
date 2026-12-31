/** Run-bound task ledger and child proposal outboxes. No child writes tree.jsonl. */
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash, randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";

import { appendSecEventIn, loadSecIn, nowIso, readTurnClaim, resolveRunDir, secBaseDir } from "./store.js";
import { readExecutions } from "./execution.js";
import { readBinaryVerifications } from "./binaryPathVerifier.js";
import { jvmVerificationBytesCurrent, readJvmVerifications } from "./jvmVerifier.js";
import { compiledHopBytesCurrent, readCompiledHops } from "./compiledHopVerifier.js";
import { artifactHashMatches } from "./targetManifest.js";
import { sourceFileFingerprint, sourceLineFingerprint } from "./sourceInventory.js";
import { loadSettings } from "./settings.js";
import type { AuditAgentRole, AuditClaimScope, AuditProposal, AuditProposalReview, AuditTask, AuditTaskState, TreeSnapshot } from "./types.js";

export const AUDIT_ROLES: readonly AuditAgentRole[] = ["source-flow", "reverse", "chain", "skeptic", "exp-builder"];
export const AUDIT_CLAIM_SCOPES: readonly AuditClaimScope[] = ["internal-flow", "external-entry", "auth-boundary", "local-effect", "remote-effect", "other"];
const ACTIVE_STATES: readonly AuditTaskState[] = ["queued", "launch_unknown", "running"];
const SINGLE_ADDRESS = /^0x[0-9a-f]{1,32}$/i;
const ADDRESS_RANGE = /^(0x[0-9a-f]{1,32})\s*-\s*(0x[0-9a-f]{1,32})$/i;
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

function safeProjectOutputDir(projectRoot: string, requested: string): string | undefined {
  try {
    const root = fs.realpathSync(projectRoot);
    const candidate = path.resolve(root, requested);
    // Compare canonical paths only. On macOS /var is a symlink to /private/var:
    // an absolute outputDir under the same project can look outside a canonical
    // root until its existing ancestor has been resolved. The final check below
    // still rejects symlinks that actually escape the project.
    let existing = candidate;
    while (!fs.existsSync(existing)) {
      const parent = path.dirname(existing);
      if (parent === existing) return undefined;
      existing = parent;
    }
    const ancestor = fs.realpathSync(existing);
    if (!within(root, ancestor)) return undefined;
    const canonical = path.resolve(ancestor, path.relative(existing, candidate));
    return within(root, canonical) ? canonical : undefined;
  } catch { return undefined; }
}

export function taskOutputDirSafe(projectRoot: string, task: AuditTask): string | undefined {
  return task.outputDir ? safeProjectOutputDir(projectRoot, task.outputDir) : undefined;
}

function projectFileStamp(projectRoot: string, file: string): BoardResult<{ file: string; absolute: string; sha256: string }> {
  try {
    if (typeof file !== "string" || !file.trim() || file.split(/[\\/]/).includes("..")) {
      return { ok: false, error: "path is empty or contains a parent traversal" };
    }
    const root = fs.realpathSync(projectRoot);
    const absolute = fs.realpathSync(path.resolve(root, file));
    if (!within(root, absolute)) return { ok: false, error: "resolved path escapes the target project" };
    const relative = path.relative(root, absolute).split(path.sep).join("/");
    if (!relative || [".pi-loopsec", ".pi-hypothesis", ".git"].includes(relative.split("/")[0]!)) {
      return { ok: false, error: "audit state and repository metadata are not original target files" };
    }
    const stat = fs.statSync(absolute);
    if (!stat.isFile()) return { ok: false, error: "file is not a regular file" };
    const sha256 = sourceFileFingerprint(projectRoot, relative);
    if (!sha256) return { ok: false, error: "original file could not be fingerprinted" };
    return { ok: true, value: { file: relative, absolute, sha256 } };
  } catch { return { ok: false, error: "file does not exist or is unreadable" }; }
}

function fileSha256(file: string): string {
  const hash = createHash("sha256");
  const fd = fs.openSync(file, "r");
  const chunk = Buffer.allocUnsafe(65_536);
  try {
    for (;;) {
      const length = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (length === 0) break;
      hash.update(chunk.subarray(0, length));
    }
  } finally { fs.closeSync(fd); }
  return hash.digest("hex");
}

function fingerprintMatches(file: string, sha256: string): boolean {
  try {
    const stat = fs.statSync(file);
    return stat.isFile() && fileSha256(file) === sha256;
  } catch { return false; }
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
  if (/^J-\d+$/.test(id)) {
    const matches = readJvmVerifications(projectRoot, runDir).filter((item) => item.id === id);
    return matches.length === 1 && jvmVerificationBytesCurrent(projectRoot, matches[0]!);
  }
  if (/^H-\d+$/.test(id)) {
    const matches = readCompiledHops(projectRoot, runDir).filter((item) => item.id === id);
    return matches.length === 1 && compiledHopBytesCurrent(projectRoot, matches[0]!);
  }
  return false;
}

function evidenceProblem(projectRoot: string, runDir: string, snapshot: TreeSnapshot, id: string): string {
  if (/^E-\d+$/.test(id)) {
    const execution = readExecutions(projectRoot, runDir).find((item) => item.id === id);
    if (!execution) return `${id} is not in this run`;
    if (execution.inputHashes.length === 0) return `${id} has no original target file hash; rerun sec_exec with inputFiles or omit this evidenceId`;
    return `${id} has no input hash that still matches a current project file`;
  }
  if (/^B-\d+$/.test(id)) return `${id} is missing or its original binary hash changed`;
  if (/^[JH]-\d+$/.test(id)) return `${id} is missing, ambiguous or its original/backend hash changed`;
  if (snapshot.observations.some((item) => item.id === id) || snapshot.findings.some((item) => item.id === id) ||
      snapshot.surfaces.some((item) => item.id === id)) return `${id} has no current located source or artifact`;
  return `${id} is not a known O/F/S/E/B/J/H record in this run`;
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
  if (/^J-\d+$/.test(id)) {
    const proof = readJvmVerifications(projectRoot, runDir).find((item) => item.id === id);
    return proof ? [proof.claim.file] : [];
  }
  if (/^H-\d+$/.test(id)) {
    const proof = readCompiledHops(projectRoot, runDir).find((item) => item.id === id);
    return proof ? [proof.claim.file] : [];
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
  patch: Partial<Pick<AuditTask, "state" | "subagentRunId" | "nativeToolCallId" | "asyncDir" | "expectedModel" | "requestedModel" | "actualModel" | "actualThinkingLevel" |
    "childReportedState" | "modelAttribution" | "childTokens" | "childCostUsd" | "childToolCount" | "childTurnCount" |
    "stopRequestedAt" | "stopAcknowledgedAt" | "stopAttemptCount" | "terminalProof" | "note">>): BoardResult<AuditTask> {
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
      !snapshot.roundRecords.some((record) => record.round === loop.round && record.kind !== "goal")) {
    return { ok: false, error: "sec_delegate requires this run's active /goalsec work round after goal declaration" };
  }
  if (loadSettings(projectRoot, runDir).settings.subagentMode !== "on") {
    return { ok: false, error: "sec_delegate is off; set /goalsec config subagentMode=on" };
  }
  if (!AUDIT_ROLES.includes(input.role) || !loop.goals.some((goal) => goal.id === input.goalId)) {
    return { ok: false, error: "unknown role or goal in this run" };
  }
  if (input.threadId && !loop.research?.threads?.some((thread) => thread.id === input.threadId)) {
    const available = loop.research?.threads?.map((thread) => thread.id) ?? [];
    return { ok: false, error: `threadId ${input.threadId} is not in this run's research memory; ${available.length ? `available: ${available.join(", ")}` : "there are no recorded threads"}. Omit threadId for an independent question.` };
  }
  const question = input.question?.trim() ?? "";
  if (question.length < 12 || question.length > 2_000 || !ownerSessionId ||
      !Array.isArray(input.evidenceIds) || !Array.isArray(input.targetFiles) ||
      !Array.isArray(input.constraints) || input.targetFiles.length < 1 || input.targetFiles.length > 12) {
    return { ok: false, error: "provide one concrete question, target files, session and bounded evidence/constraints" };
  }
  if (input.evidenceIds.length > 16) return { ok: false, error: "sec_delegate accepts at most 16 evidenceIds" };
  const invalidEvidence = input.evidenceIds.filter((id) => !evidenceExists(projectRoot, runDir, snapshot, id));
  if (invalidEvidence.length > 0) {
    return { ok: false, error: `Invalid evidenceIds: ${invalidEvidence.slice(0, 4).map((id) =>
      evidenceProblem(projectRoot, runDir, snapshot, id)).join("; ")}. A task can omit evidenceIds until current located evidence exists.` };
  }
  const stampedFiles = [...new Set(input.targetFiles)].map((file) => projectFileStamp(projectRoot, file));
  const invalidTarget = stampedFiles.find((item) => !item.ok);
  if (invalidTarget && !invalidTarget.ok) return { ok: false, error: `targetFiles: ${invalidTarget.error}` };
  const files = [...new Map(stampedFiles.filter((item): item is { ok: true; value: { file: string; absolute: string; sha256: string } } => item.ok)
    .map((item) => [item.value.file, { file: item.value.file, sha256: item.value.sha256 }])).values()];
  if (input.role === "exp-builder" && (!input.evidenceIds.some((id) => /^F-/.test(id)) ||
      !input.testTarget?.trim())) {
    return { ok: false, error: "exp-builder needs an existing F-id and a specific local test target; outputDir defaults to this run's artifact directory" };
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
  const outputDir = safeProjectOutputDir(projectRoot, input.outputDir?.trim() ||
    path.join(runBase, "blackboard", "artifacts", taskId));
  if (!outputDir) {
    return { ok: false, error: "outputDir must be inside the directory where Pi started; omit it to use this run's blackboard artifacts" };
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
    (proposal.claim === undefined || typeof proposal.claim === "string" && proposal.claim.length > 0) &&
    (proposal.claimScope === undefined || AUDIT_CLAIM_SCOPES.includes(proposal.claimScope)) &&
    ["supported", "refuted", "unresolved", "blocked"].includes(proposal.verdict ?? "") &&
    (proposal.experimentOutcome === undefined || ["reproduced", "not-reproduced", "untested", "blocked"].includes(proposal.experimentOutcome)) &&
    (proposal.experimentClaim === undefined || typeof proposal.experimentClaim === "string" && proposal.experimentClaim.length > 0) &&
    (proposal.phase === undefined || proposal.phase === "checkpoint" || proposal.phase === "final") &&
    typeof proposal.summary === "string" && proposal.summary.length > 0 &&
    Array.isArray(proposal.locations) && proposal.locations.length <= 20 &&
    proposal.locations.every((item) => item && typeof item.file === "string" &&
      typeof item.claim === "string" && /^[a-f0-9]{64}$/.test(item.sha256) &&
      (item.line === undefined || Number.isInteger(item.line) && item.line > 0) &&
      (item.address === undefined || SINGLE_ADDRESS.test(item.address)) &&
      (item.endAddress === undefined || item.address !== undefined && SINGLE_ADDRESS.test(item.endAddress) &&
        BigInt(item.endAddress) >= BigInt(item.address)) &&
      (item.symbol === undefined || typeof item.symbol === "string" && item.symbol.length > 0 &&
        item.symbol.length <= 120 && !/[\r\n\0]/.test(item.symbol))) &&
    Array.isArray(proposal.evidenceIds) && proposal.evidenceIds.every((id) => typeof id === "string") &&
    Array.isArray(proposal.missing) && proposal.missing.every((item) => typeof item === "string") &&
    Array.isArray(proposal.nextQuestions) && proposal.nextQuestions.every((item) => typeof item === "string") &&
    Array.isArray(proposal.artifactPaths) && proposal.artifactPaths.every((item) => typeof item === "string") &&
    (proposal.artifactFingerprints === undefined || Array.isArray(proposal.artifactFingerprints) &&
      proposal.artifactFingerprints.length === proposal.artifactPaths.length &&
      proposal.artifactFingerprints.every((item, index) => item?.path === proposal.artifactPaths![index] &&
        /^[a-f0-9]{64}$/.test(item.sha256))) &&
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
  claim: string;
  claimScope: AuditClaimScope;
  verdict: AuditProposal["verdict"];
  experimentOutcome?: AuditProposal["experimentOutcome"];
  experimentClaim?: string;
  phase?: AuditProposal["phase"];
  summary: string;
  locations: { file: string; line?: number; address?: string; endAddress?: string;
    symbol?: string; sha256?: string; claim: string }[];
  evidenceIds: string[];
  missing: string[];
  nextQuestions: string[];
  artifactPaths: string[];
}

function normalizeProposalCoordinate(item: ProposalInput["locations"][number]):
  { ok: true; address?: string; endAddress?: string; symbol?: string } | { ok: false; error: string } {
  const raw = item.address?.trim();
  const range = raw ? ADDRESS_RANGE.exec(raw) : null;
  let address = range ? range[1]!.toLowerCase() : raw;
  let endAddress = range ? range[2]!.toLowerCase() : item.endAddress?.trim().toLowerCase();
  let symbol = item.symbol?.trim();
  if (address && !SINGLE_ADDRESS.test(address)) {
    if (endAddress || symbol) return { ok: false, error: "address is not a hexadecimal coordinate or range" };
    symbol = address;
    address = undefined;
  }
  if (endAddress && (!address || !SINGLE_ADDRESS.test(endAddress) || BigInt(endAddress) < BigInt(address))) {
    return { ok: false, error: "endAddress must follow its single hexadecimal start address" };
  }
  if (symbol && (symbol.length > 120 || /[\r\n\0]/.test(symbol))) {
    return { ok: false, error: "symbol must be one printable name or section" };
  }
  return { ok: true, ...(address ? { address } : {}), ...(endAddress ? { endAddress } : {}),
    ...(symbol ? { symbol } : {}) };
}

export function postTaskProposal(projectRoot: string, runDir: string, taskId: string, role: AuditAgentRole,
  input: ProposalInput, options: { recoverCompletedOmp?: boolean } = {}): BoardResult<AuditProposal> {
  const task = taskFor(projectRoot, runDir, taskId);
  const outbox = taskOutboxPath(projectRoot, runDir, taskId);
  const snapshot = loadSecIn(projectRoot, runDir)?.snapshot;
  const recoverable = options.recoverCompletedOmp === true && task?.state === "completed" &&
    Boolean(task.nativeToolCallId && task.childReportedState === "complete" &&
      (task.modelAttribution === "matched" || task.modelAttribution === "reported"));
  if (!task || !outbox || !snapshot || task.role !== role ||
      (!ACTIVE_STATES.includes(task.state) && !recoverable)) {
    return { ok: false, error: "this child does not own an active task in the bound run" };
  }
  if (!taskOutputDirSafe(projectRoot, task)) return { ok: false, error: "task output directory escaped the Pi launch project" };
  if (!taskTargetFresh(projectRoot, task)) return { ok: false, error: "target changed since delegation; task is stale" };
  if (!input.summary?.trim() || input.summary.length > 4_000 ||
      !["supported", "refuted", "unresolved", "blocked"].includes(input.verdict) ||
      !Array.isArray(input.locations) || input.locations.length > 20 ||
      !Array.isArray(input.evidenceIds) || input.evidenceIds.length > 16 ||
      !Array.isArray(input.missing) || !Array.isArray(input.nextQuestions) ||
      !Array.isArray(input.artifactPaths) || input.artifactPaths.length > 20) {
    return { ok: false, error: "proposal fields or bounds are invalid" };
  }
  if (!input.claim?.trim() || input.claim.trim().length < 8 || input.claim.length > 1_000 ||
      !AUDIT_CLAIM_SCOPES.includes(input.claimScope)) {
    return { ok: false, error: "claim and claimScope must name one bounded proposition; verdict applies only to that claim" };
  }
  if (input.phase !== undefined && input.phase !== "checkpoint" && input.phase !== "final") {
    return { ok: false, error: "phase must be checkpoint or final" };
  }
  if (input.phase === "checkpoint" && input.verdict !== "unresolved" && input.verdict !== "blocked") {
    return { ok: false, error: "checkpoint proposals must remain unresolved or blocked until the final check" };
  }
  if (role !== "exp-builder" && (input.experimentOutcome !== undefined || input.experimentClaim !== undefined)) {
    return { ok: false, error: "experimentOutcome and experimentClaim are reserved for exp-builder; this role should report only claim/verdict" };
  }
  if (role === "exp-builder" && (!input.experimentOutcome ||
      !input.experimentClaim?.trim() || input.experimentClaim.length > 1_000 ||
      (input.experimentOutcome === "not-reproduced" && input.verdict === "refuted"))) {
    return { ok: false, error: "exp-builder needs experimentOutcome plus the exact experimentClaim; a failed PoC alone cannot refute the source finding" };
  }
  if (input.evidenceIds.some((id) => !evidenceExists(projectRoot, runDir, snapshot, id))) {
    return { ok: false, error: "proposal cites an unknown or stale formal evidence ID" };
  }
  const locations: AuditProposal["locations"] = [];
  for (const [index, item] of input.locations.entries()) {
    const coordinate = normalizeProposalCoordinate(item);
    if (!coordinate.ok) return { ok: false, error: `locations[${index}]: ${coordinate.error}` };
    if (!item.file || !item.claim?.trim() || item.claim.length > 1_000 ||
        (item.line !== undefined && (!Number.isInteger(item.line) || item.line < 1))) {
      return { ok: false, error: `locations[${index}] needs a file, claim and positive line when supplied` };
    }
    const stamped = projectFileStamp(projectRoot, item.file);
    if (!stamped.ok) return { ok: false, error: `locations[${index}].file: ${stamped.error}` };
    const { file, absolute, sha256 } = stamped.value;
    if (task.outputDir) {
      try {
        if (within(fs.realpathSync(task.outputDir), absolute)) {
          return { ok: false, error: `locations[${index}].file is a generated output; cite it in artifactPaths instead` };
        }
      } catch { /* The output directory may not exist yet. */ }
    }
    if (item.sha256 && item.sha256 !== sha256) return { ok: false, error: `locations[${index}].sha256 does not match the current original file` };
    if (item.line !== undefined) {
      if (!sourceLineFingerprint(projectRoot, file, item.line)) {
        return { ok: false, error: `locations[${index}].line is outside the current original file` };
      }
    }
    const { ok: _normalized, ...coordinateFields } = coordinate;
    locations.push({ file, ...(item.line !== undefined ? { line: item.line } : {}),
      ...coordinateFields, sha256, claim: item.claim.trim() });
  }
  const outputRoot = task.outputDir ? path.resolve(task.outputDir) : undefined;
  const artifactPaths: string[] = [];
  const artifactFingerprints: { path: string; sha256: string }[] = [];
  for (const [index, file] of input.artifactPaths.entries()) {
    try {
      const absolute = fs.realpathSync(path.isAbsolute(file) ? file : path.resolve(outputRoot!, file));
      const stat = fs.statSync(absolute);
      if (!outputRoot || !within(fs.realpathSync(outputRoot), absolute) || !stat.isFile()) {
        return { ok: false, error: `artifactPaths[${index}] is outside the task output directory` };
      }
      artifactPaths.push(absolute);
      artifactFingerprints.push({ path: absolute, sha256: fileSha256(absolute) });
    } catch { return { ok: false, error: `artifactPaths[${index}] does not exist or is unreadable` }; }
  }
  const proposal: AuditProposal = { version: 1, proposalId: `P-${randomUUID()}`, taskId, role,
    claim: input.claim.trim(), claimScope: input.claimScope, phase: input.phase ?? "final",
    verdict: input.verdict, ...(input.experimentOutcome ? { experimentOutcome: input.experimentOutcome,
      experimentClaim: input.experimentClaim!.trim() } : {}),
    summary: input.summary.trim(), locations,
    evidenceIds: [...new Set(input.evidenceIds)], missing: input.missing.slice(0, 12),
    nextQuestions: input.nextQuestions.slice(0, 12), artifactPaths,
    ...(artifactFingerprints.length > 0 ? { artifactFingerprints } : {}), createdAt: nowIso() };
  const encoded = JSON.stringify(proposal) + "\n";
  if (Buffer.byteLength(encoded) > MAX_PROPOSAL_BYTES) return { ok: false, error: "proposal exceeds 32 KiB" };
  const existing = readTaskProposals(projectRoot, runDir, taskId);
  const duplicate = existing.proposals.find((item) => item.claim === proposal.claim && item.claimScope === proposal.claimScope &&
    item.verdict === proposal.verdict && item.phase === proposal.phase && item.summary === proposal.summary &&
    item.experimentOutcome === proposal.experimentOutcome && item.experimentClaim === proposal.experimentClaim &&
    JSON.stringify(item.locations) === JSON.stringify(proposal.locations) &&
    JSON.stringify(item.evidenceIds) === JSON.stringify(proposal.evidenceIds) &&
    JSON.stringify(item.missing) === JSON.stringify(proposal.missing) &&
    JSON.stringify(item.nextQuestions) === JSON.stringify(proposal.nextQuestions) &&
    JSON.stringify(item.artifactPaths) === JSON.stringify(proposal.artifactPaths));
  if (duplicate) return { ok: true, value: duplicate };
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
  if (!taskOutputDirSafe(projectRoot, task)) return { ok: false, error: "task output directory escaped the Pi launch project" };
  if (!taskTargetFresh(projectRoot, task) ||
      proposal.locations.some((item) => !artifactHashMatches(projectRoot, item.file, item.sha256))) {
    return { ok: false, error: "target changed; proposal must be reviewed against fresh evidence" };
  }
  if (proposal.artifactPaths.some((file) => {
    try { return !task.outputDir || !within(fs.realpathSync(task.outputDir), fs.realpathSync(file)); }
    catch { return true; }
  })) return { ok: false, error: "proposal artifact path is missing or outside the task output directory" };
  if (proposal.artifactFingerprints?.some((item) => !fingerprintMatches(item.path, item.sha256))) {
    return { ok: false, error: "generated proposal artifact changed since the child posted it" };
  }
  const partialTask = task.state !== "completed";
  if (decision === "accepted" && (!["completed", "failed", "blocked", "stopped"].includes(task.state) ||
      (task.expectedModel && task.modelAttribution !== "matched") || task.note?.startsWith("model mismatch") ||
      formalEvidenceIds.length < 1 ||
      formalEvidenceIds.some((id) => !evidenceExists(projectRoot, runDir, snapshot, id)))) {
    return { ok: false, error: "accept requires a terminal non-stale task and matching formal O/F/S/E/B/J/H evidence in this run" };
  }
  if (decision === "accepted" && partialTask && task.role === "exp-builder" &&
      !formalEvidenceIds.some((id) => {
        if (!/^E-\d+$/.test(id)) return false;
        const execution = readExecutions(projectRoot, runDir).find((item) => item.id === id);
        return Boolean(execution && execution.output.trim() && !execution.outputTruncated && execution.programSha256 &&
          execution.inputHashes.some((input) => task.targetRef.files.some((target) =>
            target.file === input.file && target.sha256 === input.sha256 && artifactHashMatches(projectRoot, input.file, input.sha256))));
      })) {
    return { ok: false, error: "a partial exp-builder proposal needs a main-recorded E-id with complete output and a current original target hash" };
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
  if (decision === "accepted" && formalEvidenceIds.some((id) => /^H-\d+$/.test(id) &&
      readCompiledHops(projectRoot, runDir).find((item) => item.id === id)?.status !== proposal.verdict)) {
    return { ok: false, error: "an H-id used for acceptance must have the proposal's verdict" };
  }
  if (decision === "accepted" && formalEvidenceIds.some((id) => /^J-\d+$/.test(id) &&
      readJvmVerifications(projectRoot, runDir).find((item) => item.id === id)?.status !== proposal.verdict)) {
    return { ok: false, error: "a J-id used for acceptance must have the proposal's verdict" };
  }
  if (decision === "reopened" && !snapshot.proposalReviews.some((item) => item.proposalId === proposalId)) {
    return { ok: false, error: "only a previously reviewed proposal can be reopened" };
  }
  const at = nowIso();
  const review: AuditProposalReview = { version: 1, proposalId, taskId: proposal.taskId, decision,
    formalEvidenceIds: [...new Set(formalEvidenceIds)],
    ...(decision === "accepted" ? { taskStateAtReview: task.state, partialTask } : {}),
    reason: reason.trim(), at };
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
  if (focusProposalId) {
    const proposal = proposals.find((item) => item.proposalId === focusProposalId)!;
    const task = tasksInRun.find((item) => item.taskId === proposal.taskId)!;
    const stale = !taskTargetFresh(projectRoot, task) ||
      proposal.locations.some((item) => !artifactHashMatches(projectRoot, item.file, item.sha256)) ||
      Boolean(proposal.artifactFingerprints?.some((item) => !fingerprintMatches(item.path, item.sha256)));
    return { ok: true, value: { version: 1, runDir, revision,
      task: { taskId: task.taskId, role: task.role, state: task.state, targetRef: task.targetRef,
        childReportedState: task.childReportedState, expectedModel: task.expectedModel,
        actualModel: task.actualModel, actualThinkingLevel: task.actualThinkingLevel,
        modelAttribution: task.modelAttribution, note: task.note },
      proposal: { ...proposal, claim: proposal.claim ?? proposal.summary.slice(0, 200),
        claimScope: proposal.claimScope ?? "legacy-unspecified", stale,
        review: reviewed.get(proposal.proposalId) ?? null },
      note: "This is a child proposal. Re-read the original locations and link current formal evidence before accept/reject; task completion and goal satisfaction are separate." } };
  }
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
        role: item.role, claim: item.claim ?? item.summary.slice(0, 200), claimScope: item.claimScope ?? "legacy-unspecified",
        verdict: item.verdict, phase: item.phase ?? "legacy-final", experimentOutcome: item.experimentOutcome,
        experimentClaim: item.experimentClaim,
        summary: item.summary.slice(0, 300),
        locations: item.locations.slice(0, 3), evidenceIds: item.evidenceIds,
        missing: item.missing.slice(0, 3), nextQuestions: item.nextQuestions.slice(0, 3),
        createdAt: item.createdAt }),
        claim: item.claim ?? item.summary.slice(0, 200), claimScope: item.claimScope ?? "legacy-unspecified",
        stale: !taskTargetFresh(projectRoot, tasksInRun.find((task) => task.taskId === item.taskId)!) ||
          item.locations.some((loc) => !artifactHashMatches(projectRoot, loc.file, loc.sha256)) ||
          Boolean(item.artifactFingerprints?.some((stamp) => !fingerprintMatches(stamp.path, stamp.sha256))),
        review: reviewed.get(item.proposalId) ?? null })) } };
}
