/** Public pi-subagents RPC bridge. Spawn correlation is persisted before the request is emitted. */
import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
import { randomUUID } from "node:crypto";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

import { boardSummary, readTaskProposals, taskFor, taskOutputDirSafe, taskTargetFresh, updateTask } from "./board.js";
import { listRuns, loadSecIn, nowIso, resolveRunDir } from "./store.js";
import { loadSettings } from "./settings.js";
import { redactSecrets } from "./redaction.js";
import type { AuditAgentRole, AuditTask, AuditTaskState } from "./types.js";

type Bus = Pick<ExtensionAPI, "events">["events"];
type RpcReply = { version: number; requestId: string; success: boolean; data?: unknown; error?: { code?: string; message?: string } };

function object(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}
function str(value: unknown): string | undefined { return typeof value === "string" && value.trim() ? value : undefined; }
function modelName(value: unknown): string | undefined {
  if (typeof value === "string") return str(value);
  const row = object(value);
  return str(row.provider) && str(row.id) ? `${row.provider}/${row.id}` : str(row.id);
}
function safeStatusError(value: unknown): string | undefined {
  return typeof value === "string" && value.trim()
    ? redactSecrets(value.replace(/\s+/g, " ")).text.slice(0, 400) : undefined;
}
function terminalProof(value: unknown): AuditTask["terminalProof"] {
  const state = object(value).state;
  return state === "observed" || state === "pending" || state === "unknown" ? state : "unavailable";
}
function details(data: unknown): Record<string, unknown> {
  const top = object(data);
  return { ...top, ...object(top.asyncSnapshot), ...object(top.details) };
}
function statusArtifact(task: AuditTask): Record<string, unknown> {
  if (!task.asyncDir || !task.subagentRunId) return {};
  try {
    const directory = fs.realpathSync(task.asyncDir);
    const temp = fs.realpathSync(os.tmpdir());
    const projectState = fs.realpathSync(path.join(task.targetRef.projectRoot, ".pi-loopsec"));
    if (path.basename(directory) !== task.subagentRunId || path.basename(path.dirname(directory)) !== "async-subagent-runs" ||
        !directory.startsWith(temp + path.sep) && !directory.startsWith(projectState + path.sep)) return {};
    const status = object(JSON.parse(fs.readFileSync(path.join(directory, "status.json"), "utf8")));
    const session = str(status.sessionId);
    const sessionMatches = session === task.ownerSessionId || Boolean(session && path.isAbsolute(session) &&
      (path.basename(session) === `${task.ownerSessionId}.jsonl` ||
        path.basename(session).endsWith(`_${task.ownerSessionId}.jsonl`)));
    const requestAlias = `rpc-spawn-${task.requestId}`;
    const aliasMatches = status.toolCallId === requestAlias ||
      (status.toolCallId === undefined && session === task.ownerSessionId); // Older pi-subagents status.
    return status.runId === task.subagentRunId && sessionMatches && aliasMatches ? status : {};
  } catch { return {}; }
}
function attribution(expected: string | undefined, actual: string | undefined): AuditTask["modelAttribution"] {
  return !expected || !actual ? "unknown" : expected === actual ? "matched" : "mismatched";
}
function expectedRoleModel(projectRoot: string, role: AuditAgentRole): string | undefined {
  try {
    const agentDir = process.env.PI_CODING_AGENT_DIR ?? path.join(process.env.HOME ?? "", ".pi", "agent");
    const userSettings = object(JSON.parse(fs.readFileSync(path.join(agentDir, "settings.json"), "utf8")));
    let projectSettings: Record<string, unknown> = {};
    try { projectSettings = object(JSON.parse(fs.readFileSync(path.join(projectRoot, ".pi", "settings.json"), "utf8"))); }
    catch { /* Project-local overrides are optional. */ }
    const subagents = object(userSettings.subagents);
    const projectSubagents = object(projectSettings.subagents);
    const projectOverride = object(object(projectSubagents.agentOverrides)[role]);
    const projectDirect = str(projectOverride.model);
    if (projectDirect && projectDirect !== "inherit") return projectDirect;
    const override = object(object(subagents.agentOverrides)[role]);
    const direct = str(override.model);
    if (direct && direct !== "inherit") return direct;
    const scopeConfig = Object.keys(object(projectSubagents.modelScope)).length > 0
      ? object(projectSubagents.modelScope) : object(subagents.modelScope);
    const scope = object(object(scopeConfig.agents)[role]);
    const allowed = Array.isArray(scope.allow) ? scope.allow.filter((item): item is string => typeof item === "string") : [];
    return allowed.length === 1 ? allowed[0] : undefined;
  } catch { return undefined; }
}

export class SubagentBridge {
  private readonly roots = new Map<string, string>();
  private refreshTimer: ReturnType<typeof setTimeout> | undefined;
  private readonly reconciliation = new Map<string, Promise<void>>();
  private rpcUnavailableUntil = 0;
  private readonly bus: Bus;
  private readonly expectedModel: (projectRoot: string, role: AuditAgentRole) => string | undefined;
  private readonly spawnReplyTimeoutMs: number;
  constructor(bus: Bus, expectedModel: (projectRoot: string, role: AuditAgentRole) => string | undefined = expectedRoleModel,
    spawnReplyTimeoutMs = 15_000) {
    this.bus = bus;
    this.expectedModel = expectedModel;
    this.spawnReplyTimeoutMs = spawnReplyTimeoutMs;
    for (const channel of ["subagent:async-complete", "subagent:jobs-changed", "subagent:child-status", "subagent:process-terminal"]) {
      bus.on(channel, () => this.scheduleReconcile());
    }
    bus.on("subagents:rpc:v1:ready", () => { this.rpcUnavailableUntil = 0; this.scheduleReconcile(); });
  }

  remember(projectRoot: string, sessionId: string): void {
    this.roots.set(path.resolve(projectRoot), sessionId);
  }

  private scheduleReconcile(): void {
    if (this.refreshTimer) return;
    this.refreshTimer = setTimeout(() => {
      this.refreshTimer = undefined;
      for (const [root, sessionId] of this.roots) void this.reconcileAll(root, sessionId);
    }, 250);
  }

  async call(method: "ping" | "spawn" | "status" | "stop" | "cost", params: Record<string, unknown> = {},
    requestId: string = randomUUID(), timeoutMs = 10_000): Promise<RpcReply> {
    return await new Promise((resolve) => {
      let done = false;
      const channel = `subagents:rpc:v1:reply:${requestId}`;
      const unsubscribe = this.bus.on(channel, (value) => {
        const reply = object(value);
        if (reply.requestId !== requestId || reply.version !== 1) return;
        finish(value as RpcReply);
      });
      const timer = setTimeout(() => finish({ version: 1, requestId, success: false,
        error: { code: "rpc_timeout", message: `${method} reply was not received` } }), timeoutMs);
      const finish = (reply: RpcReply): void => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        unsubscribe();
        resolve(reply);
      };
      try { this.bus.emit("subagents:rpc:v1:request", { version: 1, requestId, method, params }); }
      catch (error) { finish({ version: 1, requestId, success: false, error: { code: "rpc_emit_error", message: String(error) } }); }
    });
  }

  private taskText(projectRoot: string, task: AuditTask): string {
    const loop = loadSecIn(projectRoot, task.runDir)?.snapshot.loop;
    const goal = loop?.goals?.find((item) => item.id === task.goalId);
    const board = boardSummary(projectRoot, task.runDir, task.taskId);
    const timeoutSeconds = Math.round(loadSettings(projectRoot, task.runDir).settings.subagentTimeoutMs / 1_000);
    return [
      `已授权 CTF 审计任务 ${task.taskId}。只回答一个问题：${task.question}`,
      `运行 ${task.runDir}；目标 ${task.goalId}: ${goal?.text ?? loop?.objective ?? "unknown"}；候选链 ${task.threadId ?? "none"}。`,
      `目标原件：${task.targetRef.files.map((item) => `${item.file} sha256=${item.sha256}`).join("; ")}.`,
      `现有证据 ID：${task.evidenceIds.join(", ") || "none"}。具体测试目标：${task.testTarget ?? "none"}。`,
      `边界：${task.constraints.join("; ") || "只分析任务列出的已授权目标"}。输出目录：${task.outputDir ?? "none"}。`,
      `先直接调用 sec_board_read 查看本运行已确认事实；只读取本任务 targetFiles，不浏览 .pi-loopsec 原始日志。完成时直接调用 sec_board_post 发布带文件行号或二进制地址的结构化提议。`,
      `sec_board_post.locations.file 可以是项目内原件的绝对或相对路径，黑板会归一化；PoC 脚本与日志只放 artifactPaths，不要混进 locations。若工具拒绝，按返回的具体字段修正一次。`,
      `sec_board_post 必填 claim（一条可核对的具体命题）和 claimScope；supported/refuted 只评价该命题，不自动评价整个 G-id。只有 exp-builder 填 experimentOutcome 与 experimentClaim，后者必须写清实际测试的局部效果。`,
      `本任务墙钟上限约 ${timeoutSeconds} 秒。逆向或 PoC 若需要多步，先在第一条关键证据后以 phase=checkpoint、verdict=unresolved 发布现状与缺失事实；再只做最关键的一步。回答完问题立即以 phase=final 发布并结束，不必为了写长报告耗尽时间。`,
      `提议不能代替主会话的正式 sec_* 证据。不要写 .pi-loopsec/tree.jsonl，也不要启动完整 loop-sec 扩展。`,
      ...(task.role === "exp-builder" ? ["PoC 的 sec_board_post 必须填写 experimentOutcome；not-reproduced/untested 不能单独证伪源码漏洞。"] : []),
      `黑板可用：${board.ok ? "yes" : "no"}。无法核验时标记 unresolved/blocked 并写明缺失事实。`,
    ].join("\n");
  }

  async spawn(projectRoot: string, sessionId: string, task: AuditTask): Promise<AuditTask> {
    this.remember(projectRoot, sessionId);
    const expectedModel = this.expectedModel(projectRoot, task.role);
    if (expectedModel) updateTask(projectRoot, task.runDir, task.taskId, { expectedModel });
    const ping = await this.call("ping", {}, randomUUID(), 3_000);
    if (!ping.success) return updateTask(projectRoot, task.runDir, task.taskId,
      { state: "blocked", note: `pi-subagents RPC unavailable: ${ping.error?.message ?? "no reply"}` }).ok
      ? taskFor(projectRoot, task.runDir, task.taskId)! : task;
    const methods = object(ping.data).methods;
    const events = object(object(ping.data).events);
    if (!Array.isArray(methods) || !methods.includes("spawn") || !methods.includes("status") ||
        events.asyncComplete !== "subagent:async-complete") {
      updateTask(projectRoot, task.runDir, task.taskId,
        { state: "blocked", note: "pi-subagents RPC lacks spawn/status/async completion capabilities" });
      return taskFor(projectRoot, task.runDir, task.taskId)!;
    }
    const outputDir = taskOutputDirSafe(projectRoot, task);
    if (!outputDir) {
      updateTask(projectRoot, task.runDir, task.taskId, { state: "blocked", note: "task output directory escaped the Pi launch project" });
      return taskFor(projectRoot, task.runDir, task.taskId) ?? task;
    }
    try { fs.mkdirSync(outputDir, { recursive: true }); }
    catch { /* The child may report an output failure. */ }
    const bindings = { "pi-audit-loopsec/1": { version: 1, projectRoot: task.targetRef.projectRoot,
      runDir: task.runDir, taskId: task.taskId, role: task.role, ownerSessionId: task.ownerSessionId } };
    const runRoot = resolveRunDir(projectRoot, task.runDir);
    if (!runRoot) {
      updateTask(projectRoot, task.runDir, task.taskId, { state: "blocked", note: "task run directory is invalid" });
      return taskFor(projectRoot, task.runDir, task.taskId) ?? task;
    }
    const params: Record<string, unknown> = { agent: task.role, task: this.taskText(projectRoot, task),
      cwd: projectRoot, context: "fresh", async: true, timeoutMs: loadSettings(projectRoot, task.runDir).settings.subagentTimeoutMs,
      output: false, sessionDir: path.join(runRoot, "blackboard", "sessions", task.taskId),
      extensionBindings: bindings, ...(task.worktree ? { worktree: true } : {}) };
    const reply = await this.call("spawn", params, task.requestId, this.spawnReplyTimeoutMs);
    if (!reply.success) {
      const unknown = reply.error?.code === "rpc_timeout" || reply.error?.code === "rpc_emit_error";
      updateTask(projectRoot, task.runDir, task.taskId,
        { state: unknown ? "launch_unknown" : "failed", note: reply.error?.message ?? "spawn failed" });
      return taskFor(projectRoot, task.runDir, task.taskId)!;
    }
    const info = details(reply.data);
    const runId = str(info.runId) ?? str(info.id);
    updateTask(projectRoot, task.runDir, task.taskId,
      { state: runId ? "running" : "launch_unknown", ...(runId ? { subagentRunId: runId } : {}),
        ...(str(info.asyncDir) ? { asyncDir: str(info.asyncDir) } : {}),
        note: runId ? "spawn acknowledged; awaiting status and proposals" : "spawn accepted without a run ID; reconcile by request alias" });
    return taskFor(projectRoot, task.runDir, task.taskId)!;
  }

  async reconcileTask(projectRoot: string, sessionId: string, task: AuditTask): Promise<AuditTask> {
    if (!taskTargetFresh(projectRoot, task)) {
      updateTask(projectRoot, task.runDir, task.taskId, { state: "stale", note: "target files changed after delegation" });
      return taskFor(projectRoot, task.runDir, task.taskId) ?? task;
    }
    if (task.ownerSessionId !== sessionId ||
        (!["queued", "launch_unknown", "running"].includes(task.state) &&
          !(task.state === "blocked" && task.subagentRunId) &&
          !(task.state === "stopped" && task.stopRequestedAt && task.terminalProof !== "observed"))) return task;
    const target = task.subagentRunId ?? `rpc-spawn-${task.requestId}`;
    const reply = await this.call("status", { id: target }, randomUUID(), 10_000);
    const data = object(reply.data);
    const runs = Array.isArray(object(data.asyncSnapshot).runs) ? object(data.asyncSnapshot).runs as unknown[] : [];
    const matched = runs.map(object).find((run) => run.id === task.subagentRunId ||
      run.toolCallId === `rpc-spawn-${task.requestId}`) ?? {};
    const artifact = statusArtifact(task);
    if (!reply.success && !str(artifact.state)) {
      if (task.state === "queued") updateTask(projectRoot, task.runDir, task.taskId,
        { state: "launch_unknown", note: `status inconclusive: ${reply.error?.message ?? "unavailable"}` });
      return taskFor(projectRoot, task.runDir, task.taskId) ?? task;
    }
    const info = { ...artifact, ...details(reply.data), ...matched };
    const runId = str(info.runId) ?? str(info.id) ?? task.subagentRunId;
    const state = str(info.state) ?? str(info.status);
    const proof = terminalProof(info.processTerminal);
    const actualModel = modelName(info.model) ?? modelName(Array.isArray(info.results) ? object(info.results[0]).model : undefined) ??
      modelName(Array.isArray(info.steps) ? object(info.steps[0]).model : undefined) ??
      modelName(Array.isArray(artifact.steps) ? object(artifact.steps[0]).model : undefined);
    const requestedModel = modelName(info.requestedModel) ??
      modelName(Array.isArray(info.steps) ? object(info.steps[0]).requestedModel : undefined) ??
      modelName(Array.isArray(artifact.steps) ? object(artifact.steps[0]).requestedModel : undefined);
    const expected = task.expectedModel ?? requestedModel ?? this.expectedModel(projectRoot, task.role);
    let nextState: AuditTaskState = task.state;
    if (["complete", "completed", "done", "success"].includes(state ?? "")) nextState = "completed";
    else if (["failed", "error", "rejected"].includes(state ?? "")) nextState = "failed";
    else if (["stopped", "aborted"].includes(state ?? "")) nextState = "stopped";
    else if (["paused", "partial", "blocked"].includes(state ?? "")) nextState = "blocked";
    else if (["running", "queued", "stopping"].includes(state ?? "")) nextState = "running";
    const modelAttribution = attribution(expected, actualModel);
    if (nextState === "completed" && expected && modelAttribution !== "matched") nextState = "blocked";
    const extensionStatus = object(info.runtimeAcknowledgedExtensions);
    const acknowledged = Array.isArray(extensionStatus.ids) && extensionStatus.ids.includes("pi-audit-loopsec-1");
    const proposals = readTaskProposals(projectRoot, task.runDir, task.taskId).proposals;
    if (nextState === "completed" && !acknowledged && proposals.length === 0) nextState = "blocked";
    if (task.stopRequestedAt && !task.stopAcknowledgedAt && (task.stopAttemptCount ?? 0) < 3 &&
        state === "running" && runId) {
      const stopReply = await this.call("stop", { id: runId });
      updateTask(projectRoot, task.runDir, task.taskId, {
        stopAttemptCount: (task.stopAttemptCount ?? 0) + 1,
        ...(stopReply.success ? { stopAcknowledgedAt: nowIso() } : {}),
        note: stopReply.success ? "stop requested; waiting for terminal status and process proof"
          : `stop retry failed: ${safeStatusError(stopReply.error?.message) ?? "unknown"}`,
      });
    }
    const tokens = typeof info.totalTokens === "number" ? info.totalTokens : object(info.totalTokens).total;
    const cost = typeof info.totalCost === "number" ? info.totalCost : object(info.totalCost).costUsd;
    const failure = safeStatusError(info.error) ?? safeStatusError(artifact.error);
    const latest = taskFor(projectRoot, task.runDir, task.taskId) ?? task;
    if (["completed", "failed", "stale", "stopped"].includes(latest.state) && nextState === "running") return latest;
    const patch: Partial<AuditTask> = { state: nextState,
      ...(state ? { childReportedState: state } : {}), modelAttribution,
      ...(runId ? { subagentRunId: runId } : {}),
      ...(str(info.asyncDir) ? { asyncDir: str(info.asyncDir) } : {}),
      ...(actualModel ? { actualModel } : {}), ...(requestedModel ? { requestedModel } : {}),
      ...(typeof tokens === "number" && Number.isFinite(tokens) ? { childTokens: tokens } : {}),
      ...(typeof cost === "number" && Number.isFinite(cost) ? { childCostUsd: cost } : {}),
      ...(typeof info.toolCount === "number" && Number.isFinite(info.toolCount) ? { childToolCount: info.toolCount } : {}),
      ...(typeof info.turnCount === "number" && Number.isFinite(info.turnCount) ? { childTurnCount: info.turnCount } : {}),
      ...(state === "stopped" || proof !== "unavailable" ? { terminalProof: proof } : {}),
      note: nextState === "blocked" && expected && modelAttribution === "mismatched"
        ? `model mismatch: expected ${expected}, actual ${actualModel}`
        : nextState === "blocked" && expected && modelAttribution === "unknown" && ["complete", "completed"].includes(state ?? "")
          ? `model attribution unknown: expected ${expected}; child reports ${state}; inspect the original status before accepting proposals`
        : nextState === "blocked" && ["complete", "completed"].includes(state ?? "") && !acknowledged && proposals.length === 0
          ? "child completed without a blackboard proposal or runtime extension acknowledgement"
        : state === "stopped" ? `child reports stopped; process terminal proof ${proof}${proof === "observed" ? "" : " (not independently verified)"}`
        : latest.stopRequestedAt && ["running", "queued", "stopping"].includes(state ?? "")
          ? `stop requested; child status ${state}; process terminal proof ${proof}`
        : ["failed", "blocked"].includes(nextState) && failure ? `pi-subagents ${state}: ${failure}`
        : state ? `pi-subagents status: ${state}` : "status returned no lifecycle state" };
    if (Object.entries(patch).every(([key, value]) => (task as unknown as Record<string, unknown>)[key] === value)) return task;
    updateTask(projectRoot, task.runDir, task.taskId, patch);
    return taskFor(projectRoot, task.runDir, task.taskId) ?? task;
  }

  private reconcileOrphanFromArtifact(projectRoot: string, task: AuditTask): void {
    if (!["queued", "launch_unknown", "running", "blocked"].includes(task.state) &&
        !(task.state === "stopped" && task.terminalProof !== "observed")) return;
    const status = statusArtifact(task);
    const state = str(status.state);
    if (!state || !["complete", "completed", "failed", "paused", "stopped", "rejected"].includes(state)) return;
    const actualModel = modelName(status.model) ??
      modelName(Array.isArray(status.steps) ? object(status.steps[0]).model : undefined);
    const requestedModel = modelName(status.requestedModel) ??
      modelName(Array.isArray(status.steps) ? object(status.steps[0]).requestedModel : undefined);
    const expected = task.expectedModel ?? requestedModel ?? this.expectedModel(projectRoot, task.role);
    const modelAttribution = attribution(expected, actualModel);
    const acknowledged = Array.isArray(object(status.runtimeAcknowledgedExtensions).ids) &&
      (object(status.runtimeAcknowledgedExtensions).ids as unknown[]).includes("pi-audit-loopsec-1");
    const proposals = readTaskProposals(projectRoot, task.runDir, task.taskId).proposals;
    let next: AuditTaskState = ["complete", "completed"].includes(state) ? "completed"
      : state === "stopped" ? "stopped" : state === "failed" || state === "rejected" ? "failed" : "blocked";
    if (next === "completed" && (expected && modelAttribution !== "matched" || !acknowledged && proposals.length === 0)) next = "blocked";
    const proof = terminalProof(status.processTerminal);
    const tokens = typeof status.totalTokens === "number" ? status.totalTokens : object(status.totalTokens).total;
    const cost = typeof status.totalCost === "number" ? status.totalCost : object(status.totalCost).costUsd;
    const failure = safeStatusError(status.error);
    updateTask(projectRoot, task.runDir, task.taskId, { state: next, childReportedState: state, modelAttribution,
      ...(state === "stopped" || proof !== "unavailable" ? { terminalProof: proof } : {}),
      ...(actualModel ? { actualModel } : {}),
      ...(requestedModel ? { requestedModel } : {}),
      ...(typeof tokens === "number" ? { childTokens: tokens } : {}),
      ...(typeof cost === "number" ? { childCostUsd: cost } : {}),
      ...(typeof status.toolCount === "number" ? { childToolCount: status.toolCount } : {}),
      ...(typeof status.turnCount === "number" ? { childTurnCount: status.turnCount } : {}),
      note: `child reports ${state}; task ${next}; model attribution ${modelAttribution}; recovered from original Pi session ${task.ownerSessionId}; no child was relaunched${state === "stopped" ? `; process terminal proof ${proof}` : ""}${failure ? `; ${failure}` : ""}` });
  }

  async reconcileAll(projectRoot: string, sessionId: string): Promise<void> {
    this.remember(projectRoot, sessionId);
    const key = `${path.resolve(projectRoot)}\0${sessionId}`;
    const active = this.reconciliation.get(key);
    if (active) return await active;
    const work = (async () => {
      const runs = listRuns(projectRoot);
      const ownedActive = runs.some((run) => (loadSecIn(projectRoot, run.dir)?.snapshot.auditTasks ?? [])
        .some((task) => task.ownerSessionId === sessionId && ["queued", "launch_unknown", "running"].includes(task.state)));
      if (ownedActive && Date.now() >= this.rpcUnavailableUntil) {
        const ping = await this.call("ping", {}, randomUUID(), 1_500);
        if (!ping.success) {
          this.rpcUnavailableUntil = Date.now() + 10_000;
          for (const run of runs) {
            for (const task of loadSecIn(projectRoot, run.dir)?.snapshot.auditTasks ?? []) {
              if (task.ownerSessionId === sessionId && ["queued", "launch_unknown", "running"].includes(task.state) &&
                  !task.note?.startsWith("pi-subagents RPC unavailable")) {
                updateTask(projectRoot, run.dir, task.taskId,
                  { note: "pi-subagents RPC unavailable; child status is unknown and no task was relaunched" });
              }
            }
          }
        }
      }
      for (const run of runs) {
        const snapshot = loadSecIn(projectRoot, run.dir)?.snapshot;
        for (const task of snapshot?.auditTasks ?? []) {
          if (task.state !== "stale" && !taskTargetFresh(projectRoot, task)) {
            updateTask(projectRoot, run.dir, task.taskId, { state: "stale", note: "target files changed after delegation" });
            continue;
          }
          if (task.ownerSessionId === sessionId && (["queued", "launch_unknown", "running"].includes(task.state) ||
              (task.state === "blocked" && Boolean(task.subagentRunId)) ||
              (task.state === "stopped" && Boolean(task.stopRequestedAt) && task.terminalProof !== "observed"))) {
            if (Date.now() >= this.rpcUnavailableUntil) await this.reconcileTask(projectRoot, sessionId, task);
          } else if (task.ownerSessionId !== sessionId) {
            this.reconcileOrphanFromArtifact(projectRoot, task);
          }
        }
      }
    })();
    this.reconciliation.set(key, work);
    try { await work; } finally { this.reconciliation.delete(key); }
  }

  async stopRunTasks(projectRoot: string, sessionId: string, runDir: string): Promise<void> {
    const snapshot = loadSecIn(projectRoot, runDir)?.snapshot;
    for (const task of snapshot?.auditTasks ?? []) {
      if (task.ownerSessionId !== sessionId || !["queued", "launch_unknown", "running"].includes(task.state)) continue;
      const requestedAt = task.stopRequestedAt ?? nowIso();
      if (!task.subagentRunId) {
        updateTask(projectRoot, runDir, task.taskId, { state: "launch_unknown", stopRequestedAt: requestedAt,
          note: "stop requested before spawn identity was known; reconcile the request alias before stopping" });
        continue;
      }
      if (task.stopAcknowledgedAt) continue;
      const reply = await this.call("stop", { id: task.subagentRunId });
      updateTask(projectRoot, runDir, task.taskId, { stopRequestedAt: requestedAt,
        stopAttemptCount: (task.stopAttemptCount ?? 0) + 1,
        ...(reply.success ? { stopAcknowledgedAt: nowIso() } : {}),
        note: reply.success ? "stop requested; waiting for terminal status and process proof"
          : `stop request failed: ${safeStatusError(reply.error?.message) ?? "unknown"}; will reconcile before retry` });
    }
  }
}
