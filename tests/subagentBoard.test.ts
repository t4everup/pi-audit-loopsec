import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { createAuditTask, boardSummary, postTaskProposal, readTaskProposals, repairTaskOutbox, reviewProposal, taskFor, taskOutboxPath, updateTask } from "../extensions/loop-sec/board.ts";
import { SubagentBridge } from "../extensions/loop-sec/subagentBridge.ts";
import boardChild from "../extensions/loop-sec/board-child.ts";
import { advanceRuns, startLoop } from "../extensions/loop-sec/loop.ts";
import { recordGoal, recordObservation, writeSecReport } from "../extensions/loop-sec/sec.ts";
import { loadSec, loadSecIn, readTurnClaim } from "../extensions/loop-sec/store.ts";
import { saveSettings } from "../extensions/loop-sec/settings.ts";
import { registerSecTools } from "../extensions/loop-sec/tools.ts";

class MockBus {
  private handlers = new Map<string, Set<(value: unknown) => void>>();
  state = "running";
  model = "gpt-free/gpt-6.1-sol";
  error?: string;
  spawns = 0;
  dropSpawnReply = false;
  on(channel: string, handler: (value: unknown) => void): () => void {
    const set = this.handlers.get(channel) ?? new Set();
    set.add(handler);
    this.handlers.set(channel, set);
    return () => set.delete(handler);
  }
  emit(channel: string, value: unknown): void {
    if (channel === "subagents:rpc:v1:request") {
      const request = value as { requestId: string; method: string; params: Record<string, unknown> };
      if (request.method === "spawn") {
        this.spawns++;
        assert.equal(request.params.model, undefined);
        assert.equal((request.params.extensionBindings as Record<string, unknown>)["pi-audit-loopsec/1"] !== undefined, true);
        assert.equal(request.params.options, undefined);
        if (this.dropSpawnReply) return;
      }
      const data = request.method === "spawn" ? { details: { runId: "child-1", state: "running" } }
        : request.method === "status" ? { details: { runId: "child-1", state: this.state, model: this.model,
          ...(this.error ? { error: this.error } : {}),
          requestedModel: "gpt-free/gpt-6.1-sol", runtimeAcknowledgedExtensions: { version: 1, ids: ["pi-audit-loopsec-1"] } } }
          : { methods: ["ping", "spawn", "status", "stop"], events: { asyncComplete: "subagent:async-complete" } };
      this.emit(`subagents:rpc:v1:reply:${request.requestId}`, { version: 1, requestId: request.requestId, success: true, data });
      return;
    }
    for (const handler of this.handlers.get(channel) ?? []) handler(value);
  }
}

function fixture(maxRounds = 0): { root: string; goalId: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-board-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-board-home-"));
  fs.writeFileSync(path.join(root, "service.c"), "int handler(char *input) { return input[0]; }\n");
  assert.equal(saveSettings(root, { subagentMode: "on" }).ok, true);
  assert.equal(startLoop(root, loadSec(root).snapshot, { kind: "sec", objective: "Find pre-auth RCE", goals: [], maxRounds }).ok, true);
  assert.ok(advanceRuns(root).sent);
  const goal = recordGoal(root, { text: "Find an unauthenticated code execution path", impact: "rce-arbitrary" });
  if (!goal.ok) throw new Error(goal.errors.join("; "));
  assert.ok(advanceRuns(root).sent);
  assert.equal(loadSec(root).snapshot.roundRecords.at(-1)?.kind, "research");
  return { root, goalId: goal.value.id };
}

test("delegated task waits without spending plateau; child proposal remains unaccepted until main links formal evidence", async () => {
  const { root, goalId } = fixture();
  const bus = new MockBus();
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const created = createAuditTask(root, ".", "parent-session", { role: "source-flow", goalId,
    question: "Does handler receive attacker-controlled input?", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  const task = await bridge.spawn(root, "parent-session", created.value);
  assert.equal(task.state, "running");
  assert.equal(bus.spawns, 1);
  const repeated = createAuditTask(root, ".", "parent-session", { role: "source-flow", goalId,
    question: "Does handler receive attacker-controlled input?", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  assert.equal(repeated.ok, false);
  const posted = postTaskProposal(root, ".", task.taskId, "source-flow", { verdict: "unresolved",
    summary: "The handler reads its parameter but no external entry was shown", locations: [{ file: "service.c", line: 1,
      claim: "handler reads input" }], evidenceIds: [], missing: ["external request binding"], nextQuestions: ["find route"], artifactPaths: [] });
  if (!posted.ok) return assert.fail(posted.error);
  assert.equal(postTaskProposal(root, ".", task.taskId, "reverse", { verdict: "supported", summary: "wrong role",
    locations: [], evidenceIds: [], missing: [], nextQuestions: [], artifactPaths: [] }).ok, false);
  assert.equal(postTaskProposal(root, "runs/other", task.taskId, "source-flow", { verdict: "supported", summary: "wrong run",
    locations: [], evidenceIds: [], missing: [], nextQuestions: [], artifactPaths: [] }).ok, false);
  assert.equal(postTaskProposal(root, ".", task.taskId, "source-flow", { verdict: "supported", summary: "fake evidence",
    locations: [], evidenceIds: ["O-9999"], missing: [], nextQuestions: [], artifactPaths: [] }).ok, false);
  const board = boardSummary(root, ".");
  if (!board.ok) return assert.fail(board.error);
  assert.equal((board.value.proposals as Array<{ review: unknown }>)[0]?.review, null);
  const stallBefore = loadSec(root).snapshot.loop?.stallRounds;
  const settle = advanceRuns(root);
  assert.equal(settle.sent, undefined);
  assert.equal(readTurnClaim(root), null);
  assert.equal(loadSec(root).snapshot.loop?.stallRounds, stallBefore);
  bus.state = "completed";
  await bridge.reconcileAll(root, "parent-session");
  assert.equal(taskFor(root, ".", task.taskId)?.state, "completed");
  assert.ok(advanceRuns(root).sent);
  assert.equal(reviewProposal(root, ".", posted.value.proposalId, "accepted", [], "No formal evidence yet").ok, false);
  const observation = recordObservation(root, { text: "handler reads input[0]", location: { file: "service.c", line: 1 } });
  if (!observation.ok) return assert.fail(observation.errors.join("; "));
  const review = reviewProposal(root, ".", posted.value.proposalId, "accepted", [observation.value.id], "Main session reread service.c:1");
  if (!review.ok) return assert.fail(review.error);
  assert.equal(readTaskProposals(root, ".", task.taskId).proposals.length, 1);
  const after = boardSummary(root, ".");
  if (!after.ok) return assert.fail(after.error);
  assert.equal((after.value.proposals as Array<{ review: { decision: string } }>)[0]?.review.decision, "accepted");
  const snapshot = loadSec(root).snapshot;
  const report = writeSecReport(root, snapshot, snapshot.loop, { runDir: "." });
  if (!report.ok) return assert.fail(report.errors.join("; "));
  assert.match(fs.readFileSync(report.value, "utf8"), new RegExp(posted.value.proposalId));
  const logBytes = fs.statSync(path.join(root, ".pi-loopsec", "tree.jsonl")).size;
  await bridge.reconcileAll(root, "parent-session");
  assert.equal(fs.statSync(path.join(root, ".pi-loopsec", "tree.jsonl")).size, logBytes);
});

test("model mismatch blocks acceptance and changed target makes a proposal stale", async () => {
  const { root, goalId } = fixture();
  const bus = new MockBus();
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const created = createAuditTask(root, ".", "parent-session", { role: "skeptic", goalId,
    question: "Can the alleged route be reached without authentication?", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  const task = await bridge.spawn(root, "parent-session", created.value);
  const posted = postTaskProposal(root, ".", task.taskId, "skeptic", { verdict: "refuted", summary: "The proposed source was not an entry",
    locations: [{ file: "service.c", line: 1, claim: "no route declaration" }], evidenceIds: [], missing: [], nextQuestions: [], artifactPaths: [] });
  if (!posted.ok) return assert.fail(posted.error);
  bus.state = "completed";
  bus.model = "other/model";
  await bridge.reconcileAll(root, "parent-session");
  assert.equal(taskFor(root, ".", task.taskId)?.state, "blocked");
  const outbox = taskOutboxPath(root, ".", task.taskId)!;
  fs.appendFileSync(outbox, '{"partial":');
  assert.equal(readTaskProposals(root, ".", task.taskId).damaged, 1);
  const repaired = repairTaskOutbox(root, ".", task.taskId);
  if (!repaired.ok) return assert.fail(repaired.error);
  assert.equal(repaired.value, Buffer.byteLength('{"partial":'));
  assert.equal(readTaskProposals(root, ".", task.taskId).damaged, 0);
  fs.appendFileSync(outbox, JSON.stringify({ version: 2, taskId: task.taskId, proposalId: "P-fake" }) + "\n");
  assert.equal(readTaskProposals(root, ".", task.taskId).damaged, 1);
  fs.appendFileSync(path.join(root, "service.c"), "// changed\n");
  assert.match((reviewProposal(root, ".", posted.value.proposalId, "accepted", ["O-0001"], "test") as { error: string }).error,
    /changed/);
});

test("a waiting delegated run releases its turn and another run in the project can advance", async () => {
  const { root, goalId } = fixture();
  const secondDir = "runs/sec002-other";
  const second = startLoop(root, loadSecIn(root, secondDir)!.snapshot,
    { kind: "sec", objective: "Inspect a separate service", goals: [], runDir: secondDir });
  assert.equal(second.ok, true);
  const bus = new MockBus();
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const created = createAuditTask(root, ".", "parent-session", { role: "chain", goalId,
    question: "Does the recorded input connect to the sink?", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  await bridge.spawn(root, "parent-session", created.value);
  const next = advanceRuns(root);
  assert.equal(next.settled?.dir, ".");
  assert.equal(next.sent?.dir, secondDir);
  assert.equal(readTurnClaim(root)?.dir, secondDir);
  assert.equal(loadSecIn(root, ".")?.snapshot.loop?.stallRounds, 0);
  const secondGoal = recordGoal(root, { text: "Inspect the separate service's input path", impact: "rce-arbitrary" });
  if (!secondGoal.ok) return assert.fail(secondGoal.errors.join("; "));
  bus.state = "completed";
  await bridge.reconcileAll(root, "parent-session");
  const reviewTurn = advanceRuns(root);
  assert.equal(reviewTurn.sent?.dir, ".");
});

test("lost spawn reply reconciles by request alias without launching a duplicate", async () => {
  const { root, goalId } = fixture();
  const bus = new MockBus();
  bus.dropSpawnReply = true;
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol", 25);
  const created = createAuditTask(root, ".", "parent-session", { role: "reverse", goalId,
    question: "Which binary routine receives the claimed input?", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  const unknown = await bridge.spawn(root, "parent-session", created.value);
  assert.equal(unknown.state, "launch_unknown");
  assert.equal(bus.spawns, 1);
  const reconciled = await bridge.reconcileTask(root, "parent-session", unknown);
  assert.equal(reconciled.state, "running");
  assert.equal(reconciled.subagentRunId, "child-1");
  assert.equal(bus.spawns, 1);
});

test("child-only board tools let B read A's unaccepted proposal without loading formal write tools", async () => {
  const { root, goalId } = fixture();
  const bus = new MockBus();
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const a = createAuditTask(root, ".", "parent-session", { role: "source-flow", goalId,
    question: "Where does the request parameter enter the handler?", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!a.ok) return assert.fail(a.error);
  await bridge.spawn(root, "parent-session", a.value);
  const posted = postTaskProposal(root, ".", a.value.taskId, "source-flow", { verdict: "unresolved",
    summary: "Input is read, external source is unknown", locations: [{ file: "service.c", line: 1, claim: "reads input" }],
    evidenceIds: [], missing: ["route"], nextQuestions: [], artifactPaths: [] });
  if (!posted.ok) return assert.fail(posted.error);
  const b = createAuditTask(root, ".", "parent-session", { role: "skeptic", goalId,
    question: "Can the alleged input route be disproved independently?", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!b.ok) return assert.fail(b.error);
  const previous = process.env.PI_SUBAGENT_EXTENSION_BINDINGS;
  process.env.PI_SUBAGENT_EXTENSION_BINDINGS = JSON.stringify({ "pi-audit-loopsec/1": { version: 1,
    projectRoot: root, runDir: ".", taskId: b.value.taskId, role: "skeptic", ownerSessionId: "parent-session" } });
  const registered = new Map<string, { execute: (...args: any[]) => Promise<any> }>();
  const hooks = new Map<string, () => void>();
  const acknowledgements: unknown[] = [];
  boardChild({ registerTool(tool: any) { registered.set(tool.name, tool); },
    on(name: string, handler: () => void) { hooks.set(name, handler); },
    events: { emit(name: string, value: unknown) { if (name === "subagent:acknowledge-extension") acknowledgements.push(value); },
      on() { return () => {}; } } } as never);
  if (previous === undefined) delete process.env.PI_SUBAGENT_EXTENSION_BINDINGS;
  else process.env.PI_SUBAGENT_EXTENSION_BINDINGS = previous;
  assert.deepEqual([...registered.keys()], ["sec_board_read", "sec_board_post"]);
  hooks.get("session_start")?.();
  assert.deepEqual(acknowledgements, [{ id: "pi-audit-loopsec-1" }]);
  const read = await registered.get("sec_board_read")!.execute("read", {});
  assert.match(read.content[0].text, new RegExp(posted.value.proposalId));
  assert.match(read.content[0].text, /"review":null/);
  delete process.env.PI_SUBAGENT_EXTENSION_BINDINGS;
  const invalid = new Map<string, { execute: (...args: any[]) => Promise<any> }>();
  boardChild({ registerTool(tool: any) { invalid.set(tool.name, tool); }, on() {},
    events: { emit() {}, on() { return () => {}; } } } as never);
  assert.match((await invalid.get("sec_board_read")!.execute("read", {})).content[0].text, /binding is missing/);
  if (previous !== undefined) process.env.PI_SUBAGENT_EXTENSION_BINDINGS = previous;
});

test("a stop RPC acknowledgement does not pretend that the child has terminated", async () => {
  const { root, goalId } = fixture();
  const bus = new MockBus();
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const created = createAuditTask(root, ".", "parent-session", { role: "chain", goalId,
    question: "Does the apparent source reach the final call?", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  await bridge.spawn(root, "parent-session", created.value);
  await bridge.stopRunTasks(root, "parent-session", ".");
  assert.equal(taskFor(root, ".", created.value.taskId)?.state, "running");
  assert.match(taskFor(root, ".", created.value.taskId)?.note ?? "", /stop requested/);
  bus.state = "stopped";
  await bridge.reconcileAll(root, "parent-session");
  assert.equal(taskFor(root, ".", created.value.taskId)?.state, "stopped");
});

test("Pi sec_delegate and sec_tasks tool surface binds a task to the active run", async () => {
  const { root, goalId } = fixture();
  const bus = new MockBus();
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const registered = new Map<string, { execute: (...args: any[]) => Promise<any> }>();
  registerSecTools({ registerTool(tool: any) { registered.set(tool.name, tool); } } as never, bridge);
  const ctx = { cwd: root, sessionManager: { getSessionId: () => "parent-session" } };
  const delegate = await registered.get("sec_delegate")!.execute("delegate", { role: "source-flow", goalId,
    question: "Locate the caller of the synthetic handler", targetFiles: ["service.c"] }, undefined, undefined, ctx);
  assert.match(delegate.content[0].text, /D-0001.*running/);
  const listed = await registered.get("sec_tasks")!.execute("tasks", { action: "list", runDir: "." }, undefined, undefined, ctx);
  assert.match(listed.content[0].text, /D-0001 source-flow running/);
  const byChildRun = await registered.get("sec_tasks")!.execute("tasks", { action: "list", subagentRunId: "child-1" }, undefined, undefined, ctx);
  assert.match(byChildRun.content[0].text, /D-0001 source-flow running/);
  const unknownRun = await registered.get("sec_tasks")!.execute("tasks", { action: "list", subagentRunId: "unknown" }, undefined, undefined, ctx);
  assert.match(unknownRun.content[0].text, /not linked/);
  assert.equal(bus.spawns, 1);
});

test("a last-round delegation waits for its child, then honors the maxRounds pause", async () => {
  const { root, goalId } = fixture(2);
  const bus = new MockBus();
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const created = createAuditTask(root, ".", "parent-session", { role: "skeptic", goalId,
    question: "Independently test the proposed entry premise", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  await bridge.spawn(root, "parent-session", created.value);
  assert.equal(advanceRuns(root).sent, undefined);
  assert.equal(loadSec(root).snapshot.loop?.status, "running");
  bus.state = "completed";
  await bridge.reconcileAll(root, "parent-session");
  const capped = advanceRuns(root);
  assert.equal(loadSec(root).snapshot.loop?.status, "paused");
  assert.equal(capped.settled?.dir, ".");
});

test("a new Pi session can read a terminal artifact without taking over or relaunching the old child", async () => {
  const { root, goalId } = fixture();
  const bus = new MockBus();
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const created = createAuditTask(root, ".", "parent-session", { role: "source-flow", goalId,
    question: "Check whether handler has an external caller", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  await bridge.spawn(root, "parent-session", created.value);
  const posted = postTaskProposal(root, ".", created.value.taskId, "source-flow", { verdict: "unresolved",
    summary: "No external caller found in the assigned file", locations: [{ file: "service.c", line: 1, claim: "only a local function" }],
    evidenceIds: [], missing: ["caller"], nextQuestions: [], artifactPaths: [] });
  if (!posted.ok) return assert.fail(posted.error);
  const statusDir = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "pi-subagents-recovery-")), "async-subagent-runs", "child-1");
  fs.mkdirSync(statusDir, { recursive: true });
  fs.writeFileSync(path.join(statusDir, "status.json"), JSON.stringify({ runId: "child-1", sessionId: "parent-session",
    state: "complete", steps: [{ model: "gpt-free/gpt-6.1-sol" }], totalTokens: { total: 321 }, totalCost: { costUsd: 0 } }));
  assert.equal(updateTask(root, ".", created.value.taskId, { asyncDir: statusDir }).ok, true);
  const replacement = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  await replacement.reconcileAll(root, "new-session");
  assert.equal(taskFor(root, ".", created.value.taskId)?.state, "completed");
  assert.match(taskFor(root, ".", created.value.taskId)?.note ?? "", /no child was relaunched/);
  assert.equal(bus.spawns, 1);
});

test("provider failure is recorded with a diagnostic and never retries the child automatically", async () => {
  const { root, goalId } = fixture();
  const bus = new MockBus();
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const created = createAuditTask(root, ".", "parent-session", { role: "source-flow", goalId,
    question: "Check the synthetic handler's request source", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  await bridge.spawn(root, "parent-session", created.value);
  bus.state = "failed";
  bus.error = '503: {"code":"model_not_found","message":"No available channel"}';
  await bridge.reconcileAll(root, "parent-session");
  const task = taskFor(root, ".", created.value.taskId);
  assert.equal(task?.state, "failed");
  assert.match(task?.note ?? "", /model_not_found/);
  await bridge.reconcileAll(root, "parent-session");
  assert.equal(bus.spawns, 1);
});
