import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { createAuditTask, boardSummary, postTaskProposal as rawPostTaskProposal, readTaskProposals, repairTaskOutbox, reviewProposal, taskFor, taskOutboxPath, updateTask,
  type ProposalInput } from "../extensions/loop-sec/board.ts";
import { SubagentBridge } from "../extensions/loop-sec/subagentBridge.ts";
import boardChild from "../extensions/loop-sec/board-child.ts";
import { advanceRuns, startLoop } from "../extensions/loop-sec/loop.ts";
import { goalStates, recordFinding, recordGoal, recordObservation, renderResearchBrief, renderSecPursuitBrief, writeSecReport } from "../extensions/loop-sec/sec.ts";
import { runExecution } from "../extensions/loop-sec/execution.ts";
import { loadSec, loadSecIn, readTurnClaim } from "../extensions/loop-sec/store.ts";
import { loadSettings, saveSettings } from "../extensions/loop-sec/settings.ts";
import { registerSecTools } from "../extensions/loop-sec/tools.ts";

type TestProposalInput = Omit<ProposalInput, "claim" | "claimScope"> & Partial<Pick<ProposalInput, "claim" | "claimScope">>;
function postTaskProposal(root: string, runDir: string, taskId: string, role: Parameters<typeof rawPostTaskProposal>[3],
  input: TestProposalInput): ReturnType<typeof rawPostTaskProposal> {
  return rawPostTaskProposal(root, runDir, taskId, role, { claim: "Synthetic fixture proposition", claimScope: "other",
    ...(role === "exp-builder" ? { experimentClaim: "Harmless local fixture output" } : {}), ...input });
}

class MockBus {
  private handlers = new Map<string, Set<(value: unknown) => void>>();
  state = "running";
  model = "gpt-free/gpt-6.1-sol";
  error?: string;
  blankStatusDetails = false;
  spawns = 0;
  lastSpawnParams?: Record<string, unknown>;
  stops: string[] = [];
  proofState: "observed" | "pending" | "unknown" = "unknown";
  failNextStop = false;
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
        this.lastSpawnParams = request.params;
        assert.equal(request.params.model, undefined);
        assert.equal((request.params.extensionBindings as Record<string, unknown>)["pi-audit-loopsec/1"] !== undefined, true);
        assert.equal(request.params.options, undefined);
        if (this.dropSpawnReply) return;
      }
      if (request.method === "stop") {
        assert.equal(typeof request.params.id, "string");
        assert.equal(request.params.ids, undefined);
        this.stops.push(request.params.id as string);
        if (this.failNextStop) {
          this.failNextStop = false;
          this.emit(`subagents:rpc:v1:reply:${request.requestId}`, { version: 1, requestId: request.requestId,
            success: false, error: { code: "not_found", message: "async directory not ready" } });
          return;
        }
      }
      const data = request.method === "spawn" ? { details: { runId: "child-1", state: "running" } }
        : request.method === "status" ? { details: { runId: "child-1", state: this.state,
          ...(this.blankStatusDetails ? { model: "", steps: [{}], error: "" } : { model: this.model }),
          toolCount: 4, turnCount: 3, totalTokens: { total: 1234 }, totalCost: { costUsd: 0 },
          ...(this.error ? { error: this.error } : {}),
          ...(this.state === "stopped" ? { processTerminal: { state: this.proofState } } : {}),
          requestedModel: "gpt-free/gpt-6.1-sol", runtimeAcknowledgedExtensions: { version: 1, ids: ["pi-audit-loopsec-1"] } } }
          : request.method === "stop" ? { runId: "child-1", state: "stopping" }
          : { methods: ["ping", "spawn", "status", "stop"], events: { asyncComplete: "subagent:async-complete" } };
      this.emit(`subagents:rpc:v1:reply:${request.requestId}`, { version: 1, requestId: request.requestId, success: true, data });
      return;
    }
    for (const handler of this.handlers.get(channel) ?? []) handler(value);
  }
}

function fixture(maxRounds = 0, configureSubagents = true): { root: string; goalId: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-board-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-board-home-"));
  fs.writeFileSync(path.join(root, "service.c"), "int handler(char *input) { return input[0]; }\n");
  if (configureSubagents) assert.equal(saveSettings(root, { subagentMode: "on" }).ok, true);
  assert.equal(startLoop(root, loadSec(root).snapshot, { kind: "sec", objective: "Find pre-auth RCE", goals: [], maxRounds }).ok, true);
  assert.ok(advanceRuns(root).sent);
  const goal = recordGoal(root, { text: "Find an unauthenticated code execution path", impact: "rce-arbitrary" });
  if (!goal.ok) throw new Error(goal.errors.join("; "));
  assert.ok(advanceRuns(root).sent);
  assert.equal(loadSec(root).snapshot.roundRecords.at(-1)?.kind, "research");
  return { root, goalId: goal.value.id };
}

test("goalsec delegation is available by default and an explicit off still disables it", async () => {
  const { root, goalId } = fixture(0, false);
  assert.equal(loadSettings(root).settings.subagentMode, "on");
  const bus = new MockBus();
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const registered = new Map<string, { execute: (...args: any[]) => Promise<any> }>();
  registerSecTools({ registerTool(tool: any) { registered.set(tool.name, tool); } } as never, bridge);
  const ctx = { cwd: root, sessionManager: { getSessionId: () => "parent-session" } };
  const suggested = await registered.get("sec_delegate_suggest")!.execute("suggest", {}, undefined, undefined, ctx);
  const cards = JSON.parse(suggested.content[0].text) as { suggestions: Array<{ role: string; targetFiles: string[] }> };
  assert.ok(cards.suggestions.some((card) => card.role === "source-flow" && card.targetFiles.includes("service.c")));
  const delegated = await registered.get("sec_delegate")!.execute("delegate", { role: "source-flow", goalId,
    question: "Locate the caller of the synthetic handler", targetFiles: ["service.c"] }, undefined, undefined, ctx);
  assert.match(delegated.content[0].text, /D-0001.*running/);
  assert.equal(bus.spawns, 1);

  assert.equal(saveSettings(root, { subagentMode: "off" }).ok, true);
  const disabled = await registered.get("sec_delegate_suggest")!.execute("suggest", {}, undefined, undefined, ctx);
  assert.match(disabled.content[0].text, /subagentMode=on/);
  const refused = createAuditTask(root, ".", "parent-session", { role: "source-flow", goalId,
    question: "Check another caller", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  assert.equal(refused.ok, false);
  if (!refused.ok) assert.match(refused.error, /subagentMode=on/);
});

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
  assert.equal(bus.lastSpawnParams?.sessionDir, path.join(root, ".pi-loopsec", "blackboard", "sessions", task.taskId));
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
  const focused = boardSummary(root, ".", task.taskId, posted.value.proposalId);
  if (!focused.ok) return assert.fail(focused.error);
  assert.equal((focused.value.proposal as { proposalId: string }).proposalId, posted.value.proposalId);
  assert.equal("evidence" in focused.value, false);
  const stallBefore = loadSec(root).snapshot.loop?.stallRounds;
  const settle = advanceRuns(root);
  assert.equal(settle.sent, undefined);
  assert.equal(readTurnClaim(root), null);
  assert.equal(loadSec(root).snapshot.loop?.stallRounds, stallBefore);
  bus.state = "completed";
  await bridge.reconcileAll(root, "parent-session");
  assert.equal(taskFor(root, ".", task.taskId)?.state, "completed");
  assert.equal(taskFor(root, ".", task.taskId)?.childToolCount, 4);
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
  assert.match(fs.readFileSync(report.value, "utf8"), /first proposal \d+s/);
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
  assert.equal(taskFor(root, ".", task.taskId)?.modelAttribution, "mismatched");
  const located = recordObservation(root, { text: "Main checked the synthetic source", location: { file: "service.c", line: 1 } });
  if (!located.ok) return assert.fail(located.errors.join("; "));
  assert.equal(reviewProposal(root, ".", posted.value.proposalId, "accepted", [located.value.id],
    "The child model did not match the allowed model").ok, false);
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
  assert.equal(Object.hasOwn((registered.get("sec_board_post") as any).parameters.properties, "experimentOutcome"), false);
  const checkpoint = await registered.get("sec_board_post")!.execute("post", {
    claim: "The external caller is still unknown", claimScope: "external-entry", verdict: "unresolved", phase: "checkpoint",
    summary: "One source line is known, but no request entry is located", locations: [{ file: "service.c", line: 1, claim: "local function" }],
    missing: ["external caller"], nextQuestions: ["inspect wrapper"] });
  assert.match(checkpoint.content[0].text, /Progress is saved/);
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
  assert.deepEqual(bus.stops, ["child-1"]);
  assert.equal(taskFor(root, ".", created.value.taskId)?.state, "running");
  assert.match(taskFor(root, ".", created.value.taskId)?.note ?? "", /stop requested/);
  bus.state = "stopped";
  await bridge.reconcileAll(root, "parent-session");
  assert.equal(taskFor(root, ".", created.value.taskId)?.state, "stopped");
  assert.equal(taskFor(root, ".", created.value.taskId)?.terminalProof, "unknown");
  assert.match(taskFor(root, ".", created.value.taskId)?.note ?? "", /not independently verified/);
  bus.proofState = "observed";
  await bridge.reconcileAll(root, "parent-session");
  assert.equal(taskFor(root, ".", created.value.taskId)?.terminalProof, "observed");
});

test("a queued stop request retries with the exact id once the async run becomes live", async () => {
  const { root, goalId } = fixture();
  const bus = new MockBus();
  bus.failNextStop = true;
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const created = createAuditTask(root, ".", "parent-session", { role: "source-flow", goalId,
    question: "Inspect the synthetic handler for a caller", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  await bridge.spawn(root, "parent-session", created.value);
  await bridge.stopRunTasks(root, "parent-session", ".");
  assert.equal(taskFor(root, ".", created.value.taskId)?.stopAttemptCount, 1);
  assert.equal(taskFor(root, ".", created.value.taskId)?.stopAcknowledgedAt, undefined);
  await bridge.reconcileAll(root, "parent-session");
  assert.deepEqual(bus.stops, ["child-1", "child-1"]);
  assert.ok(taskFor(root, ".", created.value.taskId)?.stopAcknowledgedAt);
  bus.state = "completed";
  await bridge.reconcileAll(root, "parent-session");
  await bridge.stopRunTasks(root, "parent-session", ".");
  assert.equal(bus.stops.length, 2);
});

test("Pi sec_delegate and sec_tasks tool surface binds a task to the active run", async () => {
  const { root, goalId } = fixture();
  const bus = new MockBus();
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const registered = new Map<string, { execute: (...args: any[]) => Promise<any> }>();
  registerSecTools({ registerTool(tool: any) { registered.set(tool.name, tool); } } as never, bridge);
  const ctx = { cwd: root, sessionManager: { getSessionId: () => "parent-session" } };
  const suggested = await registered.get("sec_delegate_suggest")!.execute("suggest", {}, undefined, undefined, ctx);
  const taskCard = JSON.parse(suggested.content[0].text) as { goalId: string; suggestions: Array<{ role: string; targetFiles: string[]; evidenceIds: string[]; threadId?: string }> };
  assert.equal(taskCard.goalId, goalId);
  assert.ok(taskCard.suggestions.some((item) => item.role === "source-flow" && item.targetFiles.includes("service.c") &&
    item.evidenceIds.length === 0 && item.threadId === undefined));
  const delegate = await registered.get("sec_delegate")!.execute("delegate", { role: "source-flow", goalId,
    question: "Locate the caller of the synthetic handler", targetFiles: ["service.c"] }, undefined, undefined, ctx);
  assert.match(delegate.content[0].text, /D-0001.*running/);
  const repeatedSuggestion = await registered.get("sec_delegate_suggest")!.execute("suggest-again", {}, undefined, undefined, ctx);
  const repeatedCard = JSON.parse(repeatedSuggestion.content[0].text) as {
    suggestions: Array<{ role: string }>; existingTasks: Array<{ taskId: string; state: string }> };
  assert.equal(repeatedCard.suggestions.some((item) => item.role === "source-flow"), false);
  assert.deepEqual(repeatedCard.existingTasks.map((item) => [item.taskId, item.state]), [["D-0001", "running"]]);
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

test("orphan recovery also reads pi-subagents status from this project's runtime directory", async () => {
  const { root, goalId } = fixture();
  const bus = new MockBus();
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const created = createAuditTask(root, ".", "parent-session", { role: "skeptic", goalId,
    question: "Check a synthetic source premise", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  await bridge.spawn(root, "parent-session", created.value);
  const statusDir = path.join(root, ".pi-loopsec", "runtime", "subagents", "async-subagent-runs", "child-1");
  fs.mkdirSync(statusDir, { recursive: true });
  fs.writeFileSync(path.join(statusDir, "status.json"), JSON.stringify({ runId: "child-1", sessionId: "parent-session",
    state: "complete", steps: [{ model: "gpt-free/gpt-6.1-sol" }],
    runtimeAcknowledgedExtensions: { ids: ["pi-audit-loopsec-1"] } }));
  assert.equal(updateTask(root, ".", created.value.taskId, { asyncDir: statusDir }).ok, true);
  await new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol").reconcileAll(root, "new-session");
  assert.equal(taskFor(root, ".", created.value.taskId)?.state, "completed");
});

test("current-session reconciliation keeps model and failure detail from the project-local status artifact", async () => {
  const { root, goalId } = fixture();
  const bus = new MockBus();
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const created = createAuditTask(root, ".", "parent-session", { role: "source-flow", goalId,
    question: "Inspect the synthetic handler entry", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  await bridge.spawn(root, "parent-session", created.value);
  const statusDir = path.join(root, ".pi-loopsec", "runtime", "subagents", "async-subagent-runs", "child-1");
  fs.mkdirSync(statusDir, { recursive: true });
  fs.writeFileSync(path.join(statusDir, "status.json"), JSON.stringify({ runId: "child-1", sessionId: "parent-session",
    state: "failed", steps: [{ model: "gpt-free/gpt-6.1-sol" }], error: "Subagent timed out after 120000ms." }));
  assert.equal(updateTask(root, ".", created.value.taskId, { asyncDir: statusDir }).ok, true);
  bus.state = "failed";
  bus.blankStatusDetails = true;
  await bridge.reconcileAll(root, "parent-session");
  const task = taskFor(root, ".", created.value.taskId);
  assert.equal(task?.state, "failed");
  assert.equal(task?.actualModel, "gpt-free/gpt-6.1-sol");
  assert.match(task?.note ?? "", /timed out/);
});

test("a path-shaped Pi session ID and exact spawn alias recover the actual child model", async () => {
  const { root, goalId } = fixture();
  const bus = new MockBus();
  bus.state = "completed";
  bus.blankStatusDetails = true;
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const created = createAuditTask(root, ".", "parent-session", { role: "reverse", goalId,
    question: "Locate one synthetic call edge", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  await bridge.spawn(root, "parent-session", created.value);
  const statusDir = path.join(root, ".pi-loopsec", "runtime", "subagents", "async-subagent-runs", "child-1");
  fs.mkdirSync(statusDir, { recursive: true });
  const status = { runId: "child-1", toolCallId: `rpc-spawn-${created.value.requestId}`,
    sessionId: path.join(root, "sessions", "2026-12-28T00-00-00Z_parent-session.jsonl"),
    state: "complete", steps: [{ model: "gpt-free/gpt-6.1-sol" }],
    runtimeAcknowledgedExtensions: { ids: ["pi-audit-loopsec-1"] }, toolCount: 34, turnCount: 21 };
  fs.writeFileSync(path.join(statusDir, "status.json"), JSON.stringify(status));
  assert.equal(updateTask(root, ".", created.value.taskId, { asyncDir: statusDir }).ok, true);
  await bridge.reconcileAll(root, "parent-session");
  const task = taskFor(root, ".", created.value.taskId);
  assert.equal(task?.state, "completed");
  assert.equal(task?.childReportedState, "completed");
  assert.equal(task?.actualModel, "gpt-free/gpt-6.1-sol");
  assert.equal(task?.modelAttribution, "matched");
  assert.equal(task?.childToolCount, 4, "live RPC metrics remain authoritative when present");
  assert.equal(bus.spawns, 1);
});

test("a wrong request alias cannot certify a path session; later valid status recovers without a new spawn", async () => {
  const { root, goalId } = fixture();
  const bus = new MockBus();
  bus.state = "completed";
  bus.blankStatusDetails = true;
  const bridge = new SubagentBridge(bus, () => "gpt-free/gpt-6.1-sol");
  const created = createAuditTask(root, ".", "parent-session", { role: "skeptic", goalId,
    question: "Check the synthetic input premise", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  await bridge.spawn(root, "parent-session", created.value);
  const statusDir = path.join(root, ".pi-loopsec", "runtime", "subagents", "async-subagent-runs", "child-1");
  fs.mkdirSync(statusDir, { recursive: true });
  const status = { runId: "child-1", toolCallId: "rpc-spawn-wrong-request",
    sessionId: path.join(root, "sessions", "2026-12-28T00-00-00Z_parent-session.jsonl"),
    state: "complete", steps: [{ model: "gpt-free/gpt-6.1-sol" }],
    runtimeAcknowledgedExtensions: { ids: ["pi-audit-loopsec-1"] } };
  fs.writeFileSync(path.join(statusDir, "status.json"), JSON.stringify(status));
  assert.equal(updateTask(root, ".", created.value.taskId, { asyncDir: statusDir }).ok, true);
  await bridge.reconcileAll(root, "parent-session");
  assert.equal(taskFor(root, ".", created.value.taskId)?.state, "blocked");
  assert.equal(taskFor(root, ".", created.value.taskId)?.modelAttribution, "unknown");
  assert.match(taskFor(root, ".", created.value.taskId)?.note ?? "", /attribution unknown/);
  fs.writeFileSync(path.join(statusDir, "status.json"), JSON.stringify({ ...status,
    toolCallId: `rpc-spawn-${created.value.requestId}` }));
  await bridge.reconcileAll(root, "parent-session");
  assert.equal(taskFor(root, ".", created.value.taskId)?.state, "completed");
  assert.equal(taskFor(root, ".", created.value.taskId)?.modelAttribution, "matched");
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

test("blackboard normalizes project-local absolute coordinates and separates generated artifacts", () => {
  const { root, goalId } = fixture();
  const outputDir = path.join(root, "poc-output");
  fs.mkdirSync(outputDir);
  fs.writeFileSync(path.join(outputDir, "run.log"), "fixture output\n");
  const created = createAuditTask(root, ".", "parent-session", { role: "source-flow", goalId,
    question: "Check the synthetic source coordinate", evidenceIds: [], targetFiles: [path.join(root, "service.c")],
    constraints: [], outputDir });
  if (!created.ok) return assert.fail(created.error);
  assert.deepEqual(created.value.targetRef.files.map((item) => item.file), ["service.c"]);
  assert.equal(updateTask(root, ".", created.value.taskId, { state: "running" }).ok, true);
  const location = { file: path.join(root, "service.c"), line: 1, claim: "handler reads its parameter" };
  const input = { verdict: "unresolved" as const, summary: "External caller is still unknown", locations: [location],
    evidenceIds: [], missing: ["external caller"], nextQuestions: [], artifactPaths: ["run.log"] };
  const posted = postTaskProposal(root, ".", created.value.taskId, "source-flow", input);
  if (!posted.ok) return assert.fail(posted.error);
  assert.equal(posted.value.locations[0]?.file, "service.c");
  assert.deepEqual(posted.value.artifactPaths, [path.join(fs.realpathSync(outputDir), "run.log")]);
  const derived = postTaskProposal(root, ".", created.value.taskId, "source-flow",
    { ...input, locations: [{ file: path.join(outputDir, "run.log"), line: 1, claim: "generated log" }], artifactPaths: [] });
  assert.equal(derived.ok, false);
  if (!derived.ok) assert.match(derived.error, /locations\[0\].*artifactPaths/);
  const changedHash = postTaskProposal(root, ".", created.value.taskId, "source-flow",
    { ...input, locations: [{ ...location, sha256: "0".repeat(64) }] });
  assert.equal(changedHash.ok, false);
  if (!changedHash.ok) assert.match(changedHash.error, /locations\[0\]\.sha256/);
  const outside = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-outside-")), "outside.c");
  fs.writeFileSync(outside, "int outside;\n");
  fs.symlinkSync(outside, path.join(root, "outside-link.c"));
  const escaped = postTaskProposal(root, ".", created.value.taskId, "source-flow",
    { ...input, locations: [{ file: path.join(root, "outside-link.c"), line: 1, claim: "escape" }] });
  assert.equal(escaped.ok, false);
  if (!escaped.ok) assert.match(escaped.error, /locations\[0\]\.file.*escapes/);
});

test("main can accept a failed exp-builder's intact proposal only with fresh execution evidence", async () => {
  const { root, goalId } = fixture();
  const finding = recordFinding(root, { title: "Synthetic candidate only", category: "test-only", file: "service.c", line: 1,
    evidence: "This fixture is not a remote vulnerability." });
  if (!finding.ok) return assert.fail(finding.errors.join("; "));
  const outputDir = path.join(root, "poc-output");
  fs.mkdirSync(outputDir);
  const script = path.join(outputDir, "test.sh");
  fs.writeFileSync(script, "#!/bin/sh\nprintf 'fixture-output\\n'\n");
  const created = createAuditTask(root, ".", "parent-session", { role: "exp-builder", goalId,
    question: "Check a harmless local fixture output", evidenceIds: [finding.value.id], targetFiles: ["service.c"],
    constraints: ["local fixture only"], testTarget: path.join(root, "service.c"), outputDir });
  if (!created.ok) return assert.fail(created.error);
  assert.equal(updateTask(root, ".", created.value.taskId, { state: "running" }).ok, true);
  const posted = postTaskProposal(root, ".", created.value.taskId, "exp-builder", { verdict: "unresolved",
    experimentOutcome: "reproduced", summary: "Only harmless local output was observed",
    locations: [{ file: "service.c", line: 1, claim: "fixture source" }], evidenceIds: [finding.value.id],
    missing: ["remote entry and execution effect"], nextQuestions: [], artifactPaths: [script] });
  if (!posted.ok) return assert.fail(posted.error);
  assert.equal(posted.value.artifactFingerprints?.length, 1);
  assert.equal(updateTask(root, ".", created.value.taskId, { state: "failed", note: "child timed out after posting" }).ok, true);
  const reviewBrief = renderResearchBrief(loadSec(root).snapshot, "Find pre-auth RCE", 3, { projectRoot: root });
  assert.match(reviewBrief, /1 条提议待主审阅/);
  assert.match(reviewBrief, new RegExp(posted.value.proposalId));
  const observed = recordObservation(root, { text: "Main reread the fixture source", location: { file: "service.c", line: 1 } });
  if (!observed.ok) return assert.fail(observed.errors.join("; "));
  const withoutExecution = reviewProposal(root, ".", posted.value.proposalId, "accepted", [observed.value.id],
    "Main reviewed the partial task and local artifact");
  assert.equal(withoutExecution.ok, false);
  if (!withoutExecution.ok) assert.match(withoutExecution.error, /main-recorded E-id/);
  const run = await runExecution(root, { program: "/bin/echo", args: ["fixture-output"], purpose: "test",
    inputFiles: ["service.c"] });
  if (!run.ok) return assert.fail(run.error);
  const accepted = reviewProposal(root, ".", posted.value.proposalId, "accepted", [observed.value.id, run.value.id],
    "Main independently observed only the local output; the child task had timed out");
  if (!accepted.ok) return assert.fail(accepted.error);
  assert.equal(accepted.value.partialTask, true);
  assert.equal(accepted.value.taskStateAtReview, "failed");
  const snapshot = loadSec(root).snapshot;
  assert.equal(goalStates(snapshot, snapshot.loop!.goals!, root)[0]?.met, false);
  const report = writeSecReport(root, snapshot, snapshot.loop, { runDir: "." });
  if (!report.ok) return assert.fail(report.errors.join("; "));
  assert.match(fs.readFileSync(report.value, "utf8"), /partial task failed/);
  fs.appendFileSync(script, "# altered\n");
  const stale = reviewProposal(root, ".", posted.value.proposalId, "accepted", [observed.value.id, run.value.id],
    "Review after generated script changed");
  assert.equal(stale.ok, false);
  if (!stale.ok) assert.match(stale.error, /artifact changed/);
});

test("only exp-builder may assert an experiment outcome and every new verdict names its claim scope", () => {
  const { root, goalId } = fixture();
  const created = createAuditTask(root, ".", "parent-session", { role: "chain", goalId,
    question: "Check the internal synthetic call edge", evidenceIds: [], targetFiles: ["service.c"], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  assert.equal(updateTask(root, ".", created.value.taskId, { state: "running" }).ok, true);
  const input = { claim: "handler passes its argument to sink", claimScope: "internal-flow" as const,
    verdict: "supported" as const, summary: "This is only an internal source call",
    locations: [{ file: "service.c", line: 1, claim: "handler body" }], evidenceIds: [],
    missing: ["external entry"], nextQuestions: [], artifactPaths: [] };
  const roleViolation = rawPostTaskProposal(root, ".", created.value.taskId, "chain",
    { ...input, experimentOutcome: "reproduced", experimentClaim: "local output" });
  assert.equal(roleViolation.ok, false);
  if (!roleViolation.ok) assert.match(roleViolation.error, /reserved for exp-builder/);
  const premature = rawPostTaskProposal(root, ".", created.value.taskId, "chain", { ...input, phase: "checkpoint" });
  assert.equal(premature.ok, false);
  if (!premature.ok) assert.match(premature.error, /checkpoint proposals must remain unresolved/);
  const checkpoint = rawPostTaskProposal(root, ".", created.value.taskId, "chain",
    { ...input, phase: "checkpoint", verdict: "unresolved" });
  if (!checkpoint.ok) return assert.fail(checkpoint.error);
  assert.equal(checkpoint.value.phase, "checkpoint");
  const posted = rawPostTaskProposal(root, ".", created.value.taskId, "chain", input);
  if (!posted.ok) return assert.fail(posted.error);
  const repeated = rawPostTaskProposal(root, ".", created.value.taskId, "chain", input);
  if (!repeated.ok) return assert.fail(repeated.error);
  assert.equal(repeated.value.proposalId, posted.value.proposalId);
  assert.equal(posted.value.claimScope, "internal-flow");
  assert.equal(posted.value.claim, input.claim);
  const legacy = { ...posted.value, proposalId: "P-00000000-0000-4000-8000-000000000000",
    claim: undefined, claimScope: undefined };
  fs.appendFileSync(taskOutboxPath(root, ".", created.value.taskId)!, JSON.stringify(legacy) + "\n");
  assert.equal(readTaskProposals(root, ".", created.value.taskId).proposals.length, 3);
  const board = boardSummary(root, ".");
  if (!board.ok) return assert.fail(board.error);
  const old = (board.value.proposals as Array<{ proposalId: string; claimScope: string }>)
    .find((item) => item.proposalId === legacy.proposalId);
  assert.equal(old?.claimScope, "legacy-unspecified");
});

test("sec_delegate explains stale thread and unbound bash-style E-id references without weakening the evidence gate", async () => {
  const { root, goalId } = fixture();
  const input = { role: "source-flow" as const, goalId, question: "Locate the synthetic handler entry", targetFiles: ["service.c"],
    evidenceIds: [] as string[], constraints: [] as string[] };
  const thread = createAuditTask(root, ".", "parent-session", { ...input, threadId: "T-0001" });
  assert.equal(thread.ok, false);
  if (!thread.ok) assert.match(thread.error, /Omit threadId/);
  const execution = await runExecution(root, { program: "/bin/echo", args: ["candidate"], purpose: "inspect" });
  if (!execution.ok) return assert.fail(execution.error);
  const evidence = createAuditTask(root, ".", "parent-session", { ...input, evidenceIds: [execution.value.id] });
  assert.equal(evidence.ok, false);
  if (!evidence.ok) {
    assert.match(evidence.error, /inputFiles/);
    assert.match(evidence.error, /omit evidenceIds/);
  }
  const independent = createAuditTask(root, ".", "parent-session", input);
  assert.equal(independent.ok, true);
});

test("delegated output directories stay inside Pi's launch project and exp-builder gets a local default", () => {
  const { root, goalId } = fixture();
  const outside = createAuditTask(root, ".", "parent-session", { role: "source-flow", goalId,
    question: "Check a synthetic source function", evidenceIds: [], targetFiles: ["service.c"], constraints: [],
    outputDir: path.join(os.tmpdir(), "outside-goalsec-output") });
  assert.equal(outside.ok, false);
  if (!outside.ok) assert.match(outside.error, /inside the directory where Pi started/);
  const outsideRoot = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-output-escape-"));
  fs.symlinkSync(outsideRoot, path.join(root, "output-link"));
  const escaped = createAuditTask(root, ".", "parent-session", { role: "source-flow", goalId,
    question: "Check a synthetic source function", evidenceIds: [], targetFiles: ["service.c"], constraints: [],
    outputDir: path.join(root, "output-link", "run") });
  assert.equal(escaped.ok, false);
  if (!escaped.ok) assert.match(escaped.error, /inside the directory where Pi started/);
  const finding = recordFinding(root, { title: "Synthetic test candidate", category: "test-only", file: "service.c", line: 1 });
  if (!finding.ok) return assert.fail(finding.errors.join("; "));
  const exp = createAuditTask(root, ".", "parent-session", { role: "exp-builder", goalId,
    question: "Test only a harmless local fixture output", evidenceIds: [finding.value.id],
    targetFiles: ["service.c"], constraints: [], testTarget: path.join(root, "service.c") });
  if (!exp.ok) return assert.fail(exp.error);
  assert.equal(exp.value.outputDir, path.join(fs.realpathSync(root), ".pi-loopsec", "blackboard", "artifacts", exp.value.taskId));
});

test("an active pursue round may delegate an independent gate check and names pending proposals", () => {
  const { root, goalId } = fixture();
  const finding = recordFinding(root, { title: "Synthetic source lead with a missing entry", category: "rce",
    impact: "rce-arbitrary", severity: "high", file: "service.c", line: 1,
    evidence: "The fixture has a local handler only", blockers: ["external request entry missing"] });
  if (!finding.ok) return assert.fail(finding.errors.join("; "));
  const next = advanceRuns(root);
  assert.equal(next.sent?.round, 3);
  const snapshot = loadSec(root).snapshot;
  assert.equal(snapshot.roundRecords.at(-1)?.kind, "pursue");
  const task = createAuditTask(root, ".", "parent-session", { role: "skeptic", goalId,
    question: "Independently challenge the missing external entry", evidenceIds: [finding.value.id],
    targetFiles: ["service.c"], constraints: [] });
  if (!task.ok) return assert.fail(task.error);
  assert.match(renderSecPursuitBrief(loadSec(root).snapshot, "Find pre-auth RCE", 3, finding.value,
    { projectRoot: root }), /sec_delegate_suggest/);
});
