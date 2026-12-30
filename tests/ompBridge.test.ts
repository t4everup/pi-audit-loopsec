import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import ompLoopsec from "../extensions/loop-sec/omp.ts";
import { OmpNativeBridge } from "../extensions/loop-sec/ompBridge.ts";
import { createAuditTask, readTaskProposals, reviewProposal, taskFor } from "../extensions/loop-sec/board.ts";
import { advanceRuns, startLoop } from "../extensions/loop-sec/loop.ts";
import { recordGoal, recordObservation } from "../extensions/loop-sec/sec.ts";
import { loadSec } from "../extensions/loop-sec/store.ts";

test("packaged OMP roles leave model and effort selection to the operator configuration", () => {
  const agentsDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../agents");
  for (const role of ["source-flow", "reverse", "chain", "skeptic", "exp-builder"]) {
    const frontmatter = fs.readFileSync(path.join(agentsDir, `${role}.md`), "utf8").split("---")[1] ?? "";
    assert.doesNotMatch(frontmatter, /^\s*model\s*:/m, `${role} must not pin a model`);
    assert.doesNotMatch(frontmatter, /^\s*(?:thinkingLevel|thinking-level)\s*:/m, `${role} must not pin thinking`);
    assert.match(frontmatter, /^blocking:\s*true$/m);
  }
});

function fixture(): { root: string; goalId: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-omp-bridge-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-omp-home-"));
  fs.writeFileSync(path.join(root, "service.c"), "int handler(char *input) { return input[0]; }\n");
  assert.equal(startLoop(root, loadSec(root).snapshot, { kind: "sec", objective: "Find a source entry", goals: [] }).ok, true);
  assert.ok(advanceRuns(root).sent);
  const goal = recordGoal(root, { text: "Confirm a reachable input path", impact: "other" });
  if (!goal.ok) return assert.fail(goal.errors.join("; "));
  assert.ok(advanceRuns(root).sent);
  return { root, goalId: goal.value.id };
}

test("OMP native task binds one D-id and stores a proposal without accepting it", async () => {
  const { root, goalId } = fixture();
  const bridge = new OmpNativeBridge();
  const created = createAuditTask(root, ".", "parent-session", { role: "source-flow", goalId,
    question: "Locate the caller of this handler", targetFiles: ["service.c"], evidenceIds: [], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  const queued = await bridge.spawn(root, "parent-session", created.value);
  assert.equal(queued.state, "queued");
  const args = JSON.parse(queued.note!.slice(queued.note!.indexOf("{"), queued.note!.lastIndexOf("}") + 1));
  const ctx = { cwd: root, agent: { kind: "main" }, sessionManager: { getSessionId: () => "parent-session" } };
  bridge.onToolCall({ toolName: "task", toolCallId: "omp-task-call", input: args }, ctx);
  assert.equal(taskFor(root, ".", queued.taskId)?.state, "running");
  bridge.onToolResult({ toolName: "task", toolCallId: "omp-task-call", details: { results: [{ agent: "source-flow",
    exitCode: 0, resolvedModel: "tg-newapi/qax-deepseek-v4.1-flash:high",
    resolvedModelIdentity: { provider: "tg-newapi", id: "qax-deepseek-v4.1-flash" },
    resolvedThinkingLevel: "high", requests: 2, tokens: 500,
    output: "Structured child result without secrets",
    structuredOutput: { data: { claim: "The local handler reads its argument", claimScope: "internal-flow",
      verdict: "unresolved", summary: "The caller outside this file remains unknown",
      locations: [{ file: "service.c", line: 1, claim: "handler reads input" }],
      missing: ["external caller"], nextQuestions: ["find the entry"], artifactPaths: [] } },
  }] } }, ctx);
  const task = taskFor(root, ".", queued.taskId);
  assert.equal(task?.state, "completed");
  assert.equal(task?.actualModel, "tg-newapi/qax-deepseek-v4.1-flash");
  assert.equal(task?.modelAttribution, "reported");
  assert.equal(task?.actualThinkingLevel, "high");
  const proposal = readTaskProposals(root, ".", queued.taskId).proposals[0];
  assert.ok(proposal);
  assert.ok(fs.existsSync(path.join(root, ".pi-loopsec", "blackboard", "sessions", queued.taskId, "omp-task-output.txt")));
  assert.equal(loadSec(root).snapshot.proposalReviews.length, 0);
  const evidence = recordObservation(root, { text: "The main auditor checked the original handler line",
    location: { file: "service.c", line: 1 } });
  if (!evidence.ok) return assert.fail(evidence.errors.join("; "));
  assert.equal(reviewProposal(root, ".", proposal.proposalId, "accepted", [evidence.value.id],
    "The main session checked the exact original line; the external caller remains unresolved").ok, true);
  assert.equal(loadSec(root).snapshot.proposalReviews.length, 1);
});

test("OMP role model overrides remain configurable without a goalsec code edit", async () => {
  const { root, goalId } = fixture();
  const bridge = new OmpNativeBridge();
  const created = createAuditTask(root, ".", "parent-session", { role: "skeptic", goalId,
    question: "Challenge the synthetic external entry", targetFiles: ["service.c"], evidenceIds: [], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  const queued = await bridge.spawn(root, "parent-session", created.value);
  assert.equal(queued.expectedModel, undefined);
  const args = JSON.parse(queued.note!.slice(queued.note!.indexOf("{"), queued.note!.lastIndexOf("}") + 1));
  const ctx = { cwd: root, agent: { kind: "main" }, sessionManager: { getSessionId: () => "parent-session" } };
  bridge.onToolCall({ toolName: "task", toolCallId: "alternate-model", input: args }, ctx);
  bridge.onToolResult({ toolName: "task", toolCallId: "alternate-model", details: { results: [{ agent: "skeptic",
    exitCode: 0, resolvedModel: "free-gpt/gpt-6.2-sol:xhigh",
    resolvedModelIdentity: { provider: "free-gpt", id: "gpt-6.2-sol" }, resolvedThinkingLevel: "xhigh",
    structuredOutput: { data: { claim: "A local handler is not an external entry", claimScope: "external-entry",
      verdict: "unresolved", summary: "No external caller was supplied", locations: [{ file: "service.c", line: 1,
        claim: "local handler only" }], missing: ["external caller"], nextQuestions: [], artifactPaths: [] } },
  }] } }, ctx);
  const task = taskFor(root, ".", queued.taskId);
  assert.equal(task?.state, "completed");
  assert.equal(task?.actualModel, "free-gpt/gpt-6.2-sol");
  assert.equal(task?.actualThinkingLevel, "xhigh");
  assert.equal(task?.modelAttribution, "reported");
  assert.equal(readTaskProposals(root, ".", queued.taskId).proposals.length, 1);
});

test("OMP bridge does not invent a child run when the native task was never called", async () => {
  const { root, goalId } = fixture();
  const bridge = new OmpNativeBridge();
  const created = createAuditTask(root, ".", "parent-session", { role: "skeptic", goalId,
    question: "Challenge the synthetic entry premise", targetFiles: ["service.c"], evidenceIds: [], constraints: [] });
  if (!created.ok) return assert.fail(created.error);
  await bridge.spawn(root, "parent-session", created.value);
  bridge.finishUnlaunched(root, "parent-session");
  assert.equal(taskFor(root, ".", created.value.taskId)?.state, "blocked");
  assert.equal(readTaskProposals(root, ".", created.value.taskId).proposals.length, 0);
});

test("a native task batch binds same-role results by exact D-id marker, not result order", async () => {
  const { root, goalId } = fixture();
  const bridge = new OmpNativeBridge();
  const queued = [];
  for (const question of ["Check caller A for the synthetic handler", "Check caller B for the synthetic handler"]) {
    const created = createAuditTask(root, ".", "parent-session", { role: "source-flow", goalId,
      question, targetFiles: ["service.c"], evidenceIds: [], constraints: [] });
    if (!created.ok) return assert.fail(created.error);
    queued.push(await bridge.spawn(root, "parent-session", created.value));
  }
  const items = queued.map((task) => JSON.parse(task.note!.slice(task.note!.indexOf("{"), task.note!.lastIndexOf("}") + 1)).tasks[0]);
  const ctx = { cwd: root, agent: { kind: "main" }, sessionManager: { getSessionId: () => "parent-session" } };
  bridge.onToolCall({ toolName: "task", toolCallId: "batch-call", input: { context: "fixture", tasks: items } }, ctx);
  assert.equal(taskFor(root, ".", queued[0]!.taskId)?.state, "running");
  assert.equal(taskFor(root, ".", queued[1]!.taskId)?.state, "running");
  const results = items.map((item: { task: string }, index: number) => ({ agent: "source-flow", task: item.task,
    exitCode: 0, resolvedModelIdentity: { provider: "tg-newapi", id: "qax-deepseek-v4.1-flash" },
    structuredOutput: { data: { claim: `The synthetic handler caller ${index + 1} remains unverified`,
      claimScope: "external-entry", verdict: "unresolved", summary: `Caller ${index + 1} lacks external binding`,
      locations: [{ file: "service.c", line: 1, claim: "local handler only" }],
      missing: ["external entry"], nextQuestions: [], artifactPaths: [] } } })).reverse();
  bridge.onToolResult({ toolName: "task", toolCallId: "batch-call", details: { results } }, ctx);
  assert.equal(taskFor(root, ".", queued[0]!.taskId)?.state, "completed");
  assert.equal(taskFor(root, ".", queued[1]!.taskId)?.state, "completed");
  assert.match(readTaskProposals(root, ".", queued[0]!.taskId).proposals[0]?.claim ?? "", /caller 1/);
  assert.match(readTaskProposals(root, ".", queued[1]!.taskId).proposals[0]?.claim ?? "", /caller 2/);
});

test("OMP agent_end advances the main goalsec round without enabling sec tools in child sessions", async () => {
  const { root } = fixture();
  const handlers = new Map<string, (event: any, ctx: any) => unknown>();
  const registered = new Map<string, any>();
  const sent: string[] = [];
  ompLoopsec({ on(name: string, handler: (event: any, ctx: any) => unknown) { handlers.set(name, handler); return () => {}; },
    registerTool(tool: any) { registered.set(tool.name, tool); }, registerCommand() {},
    sendUserMessage(message: string) { sent.push(message); } });
  const ctx = { cwd: root, agent: { kind: "main" }, sessionManager: { getSessionId: () => "parent-session" },
    ui: { notify() {} }, setTimeout(callback: () => void) { setTimeout(callback, 0); } };
  handlers.get("agent_end")!({ type: "agent_end", messages: [] }, ctx);
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.ok(sent.some((message) => message.includes("SEC ROUND 3")));
  const child = await registered.get("sec_goal").execute("child", {}, undefined, undefined,
    { cwd: root, agent: { kind: "sub" } });
  assert.match(child.content[0].text, /unavailable in an OMP child/);
});
