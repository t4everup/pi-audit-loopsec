import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { runExecution } from "../extensions/loop-sec/execution.ts";
import { advanceRuns, startLoop } from "../extensions/loop-sec/loop.ts";
import { goalStates, recordGoal, recordObservation, recordResearch, renderGoalTaskCard } from "../extensions/loop-sec/sec.ts";
import { loadSec } from "../extensions/loop-sec/store.ts";
import { registerSecTools } from "../extensions/loop-sec/tools.ts";

async function startFixture(root: string, impact: string): Promise<void> {
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-cross-target-home-"));
  assert.equal(startLoop(root, loadSec(root).snapshot, { kind: "sec", objective: `Review the ${impact} outcome`, goals: [] }).ok, true);
  assert.ok(advanceRuns(root).sent);
  const goal = recordGoal(root, { text: `Confirm one ${impact} result from the target`, impact });
  if (!goal.ok) return assert.fail(goal.errors.join("; "));
  assert.ok(advanceRuns(root).sent);
  assert.equal(loadSec(root).snapshot.loop?.round, 2);
}

test("source and binary goals use current evidence without turning a handoff into a goal result", async () => {
  const sourceRoot = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-cross-source-"));
  fs.writeFileSync(path.join(sourceRoot, "service.c"), "int handler(char *input) { return input[0]; }\n");
  await startFixture(sourceRoot, "file-read");
  const sourceObs = recordObservation(sourceRoot, { text: "A local handler reads its argument without an external caller",
    location: { file: "service.c", line: 1 } });
  if (!sourceObs.ok) return assert.fail(sourceObs.errors.join("; "));
  const sourceHandoff = recordResearch(sourceRoot, { next: "Identify the external request entry",
    handoff: { status: "advanced", summary: "The local argument read has a source coordinate",
      evidenceIds: [sourceObs.value.id], missing: ["external request binding"], nextTask: "Identify the external request entry" } });
  if (!sourceHandoff.ok) return assert.fail(sourceHandoff.errors.join("; "));
  assert.deepEqual(sourceHandoff.value.handoff?.evidenceFiles.map((item) => item.file), ["service.c"]);
  assert.equal(goalStates(loadSec(sourceRoot).snapshot, loadSec(sourceRoot).snapshot.loop!.goals!, sourceRoot)[0]?.met, false);

  const binaryRoot = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-cross-binary-"));
  fs.mkdirSync(path.join(binaryRoot, "usr", "sbin"), { recursive: true });
  fs.mkdirSync(path.join(binaryRoot, "analysis"));
  fs.writeFileSync(path.join(binaryRoot, "usr", "sbin", "service"), Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
  fs.writeFileSync(path.join(binaryRoot, "analysis", "probe.py"), "print('analysis helper')\n");
  await startFixture(binaryRoot, "info-leak");
  const registered = new Map<string, { execute: (...args: any[]) => Promise<any> }>();
  registerSecTools({ registerTool(tool: any) { registered.set(tool.name, tool); } } as never);
  const ctx = { cwd: binaryRoot, sessionManager: { getSessionId: () => "synthetic-session" } };
  const suggested = await registered.get("sec_delegate_suggest")!.execute("suggest", {}, undefined, undefined, ctx);
  const cards = JSON.parse(suggested.content[0].text) as { suggestions: Array<{ role: string; provenance?: string }> };
  assert.equal(cards.suggestions[0]?.role, "reverse", "the original service artifact precedes unconfirmed helper source");
  assert.match(cards.suggestions.find((item) => item.role === "source-flow")?.provenance ?? "", /unconfirmed/);
  const inspected = await runExecution(binaryRoot, { program: "/bin/echo", args: ["local inspection marker"],
    purpose: "inspect", inputFiles: ["usr/sbin/service"] });
  if (!inspected.ok) return assert.fail(inspected.error);
  const binaryObs = recordObservation(binaryRoot, { text: "The current original binary and helper were inspected",
    files: ["usr/sbin/service", "analysis/probe.py"], executionIds: [inspected.value.id] });
  if (!binaryObs.ok) return assert.fail(binaryObs.errors.join("; "));
  const binaryHandoff = recordResearch(binaryRoot, { next: "Check one original input path",
    handoff: { status: "advanced", summary: "The current original artifact was inspected",
      evidenceIds: [binaryObs.value.id], missing: ["external input path"], nextTask: "Check one original input path" } });
  if (!binaryHandoff.ok) return assert.fail(binaryHandoff.errors.join("; "));
  assert.deepEqual(binaryHandoff.value.handoff?.evidenceArtifacts?.map((item) => item.file), ["usr/sbin/service"]);
  assert.deepEqual(binaryHandoff.value.handoff?.evidenceFiles.map((item) => item.file), ["analysis/probe.py"]);
  assert.doesNotMatch(renderGoalTaskCard(loadSec(binaryRoot).snapshot, 3, binaryRoot), /证据已失效/);
  assert.equal(goalStates(loadSec(binaryRoot).snapshot, loadSec(binaryRoot).snapshot.loop!.goals!, binaryRoot)[0]?.met, false);
});

test("a non-ELF delivery artifact still gets a reverse question without a false built-in proof claim", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-cross-pe-"));
  fs.writeFileSync(path.join(root, "service.exe"), Buffer.from([0x4d, 0x5a, 0x00, 0x00]));
  await startFixture(root, "file-write");
  const registered = new Map<string, { execute: (...args: any[]) => Promise<any> }>();
  registerSecTools({ registerTool(tool: any) { registered.set(tool.name, tool); } } as never);
  const ctx = { cwd: root, sessionManager: { getSessionId: () => "synthetic-session" } };
  const suggested = await registered.get("sec_delegate_suggest")!.execute("suggest", {}, undefined, undefined, ctx);
  const cards = JSON.parse(suggested.content[0].text) as { suggestions: Array<{
    role: string; targetFiles: string[]; independentVerifier?: string }> };
  assert.equal(cards.suggestions[0]?.role, "reverse");
  assert.deepEqual(cards.suggestions[0]?.targetFiles, ["service.exe"]);
  assert.match(cards.suggestions[0]?.independentVerifier ?? "", /no built-in independent path verifier/);
  assert.equal(goalStates(loadSec(root).snapshot, loadSec(root).snapshot.loop!.goals!, root)[0]?.met, false);
});
