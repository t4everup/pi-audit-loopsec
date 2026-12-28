import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { runExecution } from "../extensions/loop-sec/execution.ts";
import { startLoop, tickLoop } from "../extensions/loop-sec/loop.ts";
import { goalAuditReadiness, goalStates, recordFinding, recordGoal, recordObservation, recordResearch, renderGoalTaskCard } from "../extensions/loop-sec/sec.ts";
import { loadSec } from "../extensions/loop-sec/store.ts";
import { readTargetManifest } from "../extensions/loop-sec/targetManifest.ts";

test("a fingerprinted binary E-id can hand off research without proving an RCE goal", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-binary-handoff-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-binary-home-"));
  fs.writeFileSync(path.join(cwd, "service"), Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "Find pre-auth RCE", goals: [] }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  const goal = recordGoal(cwd, { text: "Find a complete unauthenticated code execution path", impact: "rce-arbitrary" });
  if (!goal.ok) return assert.fail(goal.errors.join("; "));
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  assert.equal(loadSec(cwd).snapshot.loop?.round, 2);
  const run = await runExecution(cwd, { program: "/bin/echo", args: ["0x401000"], purpose: "inspect", inputFiles: ["service"] });
  if (!run.ok) return assert.fail(run.error);
  assert.equal(run.value.round, 2);
  const nextTask = "Trace the service request parser at 0x401000";
  const handoff = recordResearch(cwd, { direction: "Inspect the binary request parser", why: "It accepts remote input",
    next: nextTask, handoff: { status: "advanced", summary: "The original binary was inspected at a located address",
      evidenceIds: [run.value.id], missing: ["input-to-sink edge"], nextTask } });
  if (!handoff.ok) return assert.fail(handoff.errors.join("; "));
  assert.deepEqual(handoff.value.handoff?.evidenceArtifacts?.map((item) => item.file), ["service"]);
  const coverage = recordResearch(cwd, { coverage: [{ axis: "sink", status: "assessed", evidenceIds: [run.value.id],
    note: "Binary sink inspected with an original artifact hash" }] });
  if (!coverage.ok) return assert.fail(coverage.errors.join("; "));
  assert.deepEqual(coverage.value.coverage?.find((item) => item.axis === "sink")?.artifactFingerprints?.map((item) => item.file), ["service"]);
  assert.doesNotMatch(goalAuditReadiness(loadSec(cwd).snapshot, cwd).pending.join(" "), /sink 未评估|sink 来源源码/);
  const artifact = readTargetManifest(cwd)!.artifacts[0]!;
  const finding = recordFinding(cwd, { title: "Binary RCE lead without a proven path", category: "rce", impact: "rce-arbitrary",
    artifactLocation: { file: artifact.file, sha256: artifact.sha256!, address: "0x401000" }, executionIds: [run.value.id] });
  if (!finding.ok) return assert.fail(finding.errors.join("; "));
  const withFinding = recordResearch(cwd, { handoff: { status: "advanced", summary: "The binary address is tied to a tool run",
    evidenceIds: [finding.value.id], missing: ["attacker input to sink"], nextTask } });
  if (!withFinding.ok) return assert.fail(withFinding.errors.join("; "));
  assert.equal(goalStates(loadSec(cwd).snapshot, [goal.value], cwd)[0]?.met, false);
  assert.doesNotMatch(renderGoalTaskCard(loadSec(cwd).snapshot, 3, cwd), /证据已失效/);
  fs.appendFileSync(path.join(cwd, "service"), Buffer.from([0]));
  assert.match(renderGoalTaskCard(loadSec(cwd).snapshot, 3, cwd), /证据已失效/);
});

test("an E-id without a current original artifact cannot advance a binary handoff", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-binary-negative-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-binary-home-"));
  fs.writeFileSync(path.join(cwd, "service"), Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "Find pre-auth RCE", goals: [] }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  assert.equal(recordGoal(cwd, { text: "Find a complete unauthenticated code execution path", impact: "rce-arbitrary" }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  const run = await runExecution(cwd, { program: "/bin/echo", args: ["0x401000"], purpose: "inspect" });
  if (!run.ok) return assert.fail(run.error);
  const nextTask = "Trace the service request parser at 0x401000";
  const handoff = recordResearch(cwd, { next: nextTask,
    handoff: { status: "advanced", summary: "A binary was inspected without an input hash",
      evidenceIds: [run.value.id], missing: ["original artifact hash"], nextTask } });
  assert.equal(handoff.ok, false);
});

test("a binary-backed observation can hand off with artifact stamps, while a file name alone cannot", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-binary-observation-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-binary-home-"));
  fs.writeFileSync(path.join(cwd, "service"), Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
  fs.writeFileSync(path.join(cwd, "entry.c"), "int entry(char *input) { return input[0]; }\n");
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "Review input handling", goals: [] }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  assert.equal(recordGoal(cwd, { text: "Confirm an input handling outcome", impact: "other" }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  const run = await runExecution(cwd, { program: "/bin/echo", args: ["binary address checkpoint"],
    purpose: "inspect", inputFiles: ["service"] });
  if (!run.ok) return assert.fail(run.error);
  const unsupported = recordObservation(cwd, { text: "A filename alone does not locate binary analysis", files: ["service"] });
  if (!unsupported.ok) return assert.fail(unsupported.errors.join("; "));
  const withoutRun = recordResearch(cwd, { handoff: { status: "advanced", summary: "The binary was analyzed",
    evidenceIds: [unsupported.value.id], missing: ["next edge"], nextTask: "Check the next binary call" } });
  assert.equal(withoutRun.ok, false);
  if (!withoutRun.ok) assert.match(withoutRun.errors.join(" "), new RegExp(unsupported.value.id));

  const observation = recordObservation(cwd, { text: "The binary observation is tied to a current tool run and source",
    files: ["service", "entry.c"], executionIds: [run.value.id] });
  if (!observation.ok) return assert.fail(observation.errors.join("; "));
  const handoff = recordResearch(cwd, { direction: "Follow one input edge", why: "It has current original evidence",
    next: "Check the next binary call", handoff: { status: "advanced", summary: "The original files were inspected",
      evidenceIds: [observation.value.id], missing: ["next edge"], nextTask: "Check the next binary call" } });
  if (!handoff.ok) return assert.fail(handoff.errors.join("; "));
  assert.deepEqual(handoff.value.handoff?.evidenceFiles.map((item) => item.file), ["entry.c"]);
  assert.deepEqual(handoff.value.handoff?.evidenceArtifacts?.map((item) => item.file), ["service"]);
  assert.doesNotMatch(renderGoalTaskCard(loadSec(cwd).snapshot, 3, cwd), /证据已失效/);
  fs.appendFileSync(path.join(cwd, "service"), Buffer.from([0]));
  assert.match(renderGoalTaskCard(loadSec(cwd).snapshot, 3, cwd), /证据已失效/);
});
