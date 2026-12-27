import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { executionLogPath, readExecutions, recordExternalBashResult, repeatedFailedExecution, runExecution } from "../extensions/loop-sec/execution.ts";
import { goalAuditReadiness, recordFinding, recordObservation, verifyFinding } from "../extensions/loop-sec/sec.ts";
import { loadSec } from "../extensions/loop-sec/store.ts";
import { startLoop } from "../extensions/loop-sec/loop.ts";
import { discoverTarget, saveTargetManifest } from "../extensions/loop-sec/targetManifest.ts";

test("sec_exec records a pre-finding inspection with input provenance", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-exec-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-exec-home-"));
  fs.writeFileSync(path.join(cwd, "target.txt"), "target\n");
  const result = await runExecution(cwd, { program: "/bin/echo", args: ["INSPECTED"],
    purpose: "inspect", inputFiles: ["target.txt"] });
  if (!result.ok) return assert.fail(result.error);
  assert.equal(result.value.id, "E-0001");
  assert.equal(result.value.cwd, cwd);
  assert.equal(result.value.output.trim(), "INSPECTED");
  assert.ok(result.value.resolvedProgram);
  assert.match(result.value.programSha256 ?? "", /^[0-9a-f]{64}$/);
  assert.equal(result.value.inputHashes[0]?.file, "target.txt");
  assert.match(result.value.inputHashes[0]?.sha256 ?? "", /^[0-9a-f]{64}$/);
  assert.equal(readExecutions(cwd)[0]?.id, "E-0001");
  assert.equal(fs.existsSync(executionLogPath(cwd)), true);
  const finding = recordFinding(cwd, { title: "Observed behavior", category: "other", file: "target.txt", line: 1,
    executionIds: ["E-0001"] });
  if (!finding.ok) return assert.fail(finding.errors.join("; "));
  const observation = recordObservation(cwd, { text: "The inspection tool read the target file and returned its marker.",
    files: ["target.txt"], executionIds: ["E-0001"] });
  if (!observation.ok) return assert.fail(observation.errors.join("; "));
  const snap = loadSec(cwd).snapshot;
  assert.deepEqual(snap.findings[0]?.executionIds, ["E-0001"]);
  assert.deepEqual(snap.observations[0]?.executionIds, ["E-0001"]);
  const verified = verifyFinding(cwd, finding.value.id, { executionId: "E-0001", expect: "inspection marker", expectOutput: "INSPECTED" });
  if (!verified.ok) return assert.fail(verified.errors.join("; "));
  assert.equal(verified.value.executionId, "E-0001");
  assert.equal(verified.value.verdict, "reproduced");
  assert.equal(readExecutions(cwd).length, 1, "verifying a recorded run must not execute again");
  assert.equal(recordFinding(cwd, { title: "Bad reference", category: "other", evidence: "excerpt", executionIds: ["E-9999"] }).ok, false);
});

test("sec_exec decompile work stays in a separate artifact directory", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-exec-"));
  const result = await runExecution(cwd, { program: process.execPath,
    args: ["-e", "require('node:fs').writeFileSync('output.java','class Output {}')"], purpose: "decompile" });
  if (!result.ok) return assert.fail(result.error);
  assert.equal(fs.existsSync(path.join(cwd, "output.java")), false);
  assert.equal(result.value.artifacts[0]?.file, "output.java");
  assert.match(result.value.artifacts[0]?.sha256 ?? "", /^[0-9a-f]{64}$/);
  assert.equal(readExecutions(cwd)[0]?.artifacts[0]?.file, "output.java");
});

test("large tool output streams to a file without ENOBUFS or a false command failure", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-large-output-"));
  const result = await runExecution(cwd, { program: "/usr/bin/seq", args: ["1", "100000"], purpose: "inspect" });
  if (!result.ok) return assert.fail(result.error);
  assert.equal(result.value.exitCode, 0);
  assert.equal(result.value.error, undefined);
  assert.ok((result.value.outputBytes ?? 0) > 300_000);
  assert.equal(result.value.outputTruncated, true, "only the model-facing summary is shortened");
  assert.ok(result.value.outputFile);
  assert.equal(fs.statSync(result.value.outputFile).size, result.value.outputBytes);
  assert.match(result.value.output, /omitted from model summary/);
});

test("repeated failed tool commands produce a next-round hint without blocking the tool", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-exec-"));
  assert.equal((await runExecution(cwd, { program: "/bin/false", purpose: "inspect" })).ok, true);
  assert.equal((await runExecution(cwd, { program: "/bin/false", purpose: "inspect" })).ok, true);
  assert.equal(repeatedFailedExecution(cwd), "/bin/false");
  assert.equal((await runExecution(cwd, { program: "/bin/echo", args: ["ok"], purpose: "inspect" })).ok, true);
  assert.equal(repeatedFailedExecution(cwd), undefined);
});

test("an already executed Pi bash result gains an E-id without inventing input provenance", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-bash-evidence-"));
  fs.writeFileSync(path.join(cwd, "target.txt"), "MARKER\n");
  const input = { toolCallId: "bash-1", command: "cat target.txt", round: 2, output: "MARKER\n", exitCode: 0, isError: false };
  const recorded = recordExternalBashResult(cwd, input);
  if (!recorded.ok) return assert.fail(recorded.error);
  assert.equal(recorded.value.source, "pi-bash");
  assert.deepEqual(recorded.value.inputHashes, [], "a command string is not proof the file was consumed");
  assert.equal(recordExternalBashResult(cwd, input).ok, true);
  assert.equal(readExecutions(cwd).length, 1, "a replayed tool result must keep the same E-id");
  const finding = recordFinding(cwd, { title: "Bash-backed observation", category: "other", file: "target.txt", line: 1,
    executionIds: [recorded.value.id] });
  if (!finding.ok) return assert.fail(finding.errors.join("; "));
  const verified = verifyFinding(cwd, finding.value.id, { executionId: recorded.value.id, expect: "target marker", expectOutput: "MARKER" });
  if (!verified.ok) return assert.fail(verified.errors.join("; "));
  assert.equal(verified.value.verdict, "inconclusive");
  assert.equal(verified.value.inconclusiveCause, "provenance");
});

test("passive bash word matches cannot clear compiled artifact scope; explicit sec_exec inputs can", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-bash-artifact-"));
  fs.writeFileSync(path.join(cwd, "service"), Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0, 0]));
  fs.writeFileSync(path.join(cwd, "file"), "#!/bin/sh\nprintf 'inspected service\\n'\n", { mode: 0o755 });
  const started = startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "audit service", goals: [] });
  assert.equal(started.ok, true);
  const manifest = discoverTarget(cwd, 100, "audit service");
  assert.equal(manifest.artifacts.length, 1);
  saveTargetManifest(cwd, { ...manifest, artifacts: manifest.artifacts.map((item) => ({ ...item, toolAvailable: true })) });
  const pending = (): string => goalAuditReadiness(loadSec(cwd).snapshot, cwd).pending.join("; ");
  assert.match(pending(), /编译产物尚无带输入指纹的工具分析记录/);
  const echoed = recordExternalBashResult(cwd, { toolCallId: "bash-echo", command: "echo service",
    output: "service\n", exitCode: 0, isError: false });
  if (!echoed.ok) return assert.fail(echoed.error);
  assert.deepEqual(echoed.value.inputHashes, []);
  assert.match(pending(), /编译产物尚无带输入指纹的工具分析记录/);
  const declaredOnly = await runExecution(cwd, { program: "/bin/echo", args: ["service"],
    purpose: "inspect", inputFiles: ["service"] });
  if (!declaredOnly.ok) return assert.fail(declaredOnly.error);
  assert.equal(declaredOnly.value.inputHashes[0]?.file, "service");
  assert.match(pending(), /编译产物尚无带输入指纹的工具分析记录/,
    "declaring inputFiles is not proof that an arbitrary executable analyzed the artifact");
  const fakeAnalyzer = await runExecution(cwd, { program: "./file", args: ["service"],
    purpose: "inspect", inputFiles: ["service"] });
  if (!fakeAnalyzer.ok) return assert.fail(fakeAnalyzer.error);
  assert.equal(fakeAnalyzer.value.exitCode, 0);
  assert.match(pending(), /编译产物尚无带输入指纹的工具分析记录/,
    "a target-controlled executable named like an analyzer is not independent analysis evidence");
  const inspected = await runExecution(cwd, { program: "/usr/bin/file", args: ["service"],
    purpose: "inspect", inputFiles: ["service"] });
  if (!inspected.ok) return assert.fail(inspected.error);
  assert.equal(inspected.value.inputHashes[0]?.file, "service");
  assert.match(inspected.value.output, /service/);
  assert.doesNotMatch(pending(), /编译产物尚无带输入指纹的工具分析记录/);
});

test("legacy passive bash hashes are ignored without rewriting the append-only log", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-legacy-bash-"));
  fs.writeFileSync(path.join(cwd, "target.txt"), "MARKER\n");
  const recorded = recordExternalBashResult(cwd, { toolCallId: "bash-old", command: "cat target.txt",
    output: "MARKER\n", exitCode: 0, isError: false });
  if (!recorded.ok) return assert.fail(recorded.error);
  const old = { ...recorded.value, inputHashes: [{ file: "target.txt", sha256: "0".repeat(64) }] };
  fs.writeFileSync(executionLogPath(cwd), JSON.stringify(old) + "\n");
  assert.equal(JSON.parse(fs.readFileSync(executionLogPath(cwd), "utf8")).inputHashes.length, 1,
    "historical bytes remain available for audit");
  assert.deepEqual(readExecutions(cwd)[0]?.inputHashes, [], "old inferred hashes cannot become current proof");
  const finding = recordFinding(cwd, { title: "Old bash trace", category: "other", file: "target.txt", line: 1 });
  if (!finding.ok) return assert.fail(finding.errors.join("; "));
  const verified = verifyFinding(cwd, finding.value.id, { executionId: old.id, expect: "marker", expectOutput: "MARKER" });
  if (!verified.ok) return assert.fail(verified.errors.join("; "));
  assert.equal(verified.value.inconclusiveCause, "provenance");
});

test("Pi bash output without a target hash or with truncation remains inconclusive", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-bash-incomplete-"));
  fs.writeFileSync(path.join(cwd, "target.txt"), "MARKER\n");
  const finding = recordFinding(cwd, { title: "Unproven bash result", category: "other", file: "target.txt", line: 1 });
  if (!finding.ok) return assert.fail(finding.errors.join("; "));
  const missing = recordExternalBashResult(cwd, { toolCallId: "bash-1", command: "echo MARKER", output: "MARKER\n",
    exitCode: 0, isError: false });
  if (!missing.ok) return assert.fail(missing.error);
  const first = verifyFinding(cwd, finding.value.id, { executionId: missing.value.id, expect: "marker", expectOutput: "MARKER" });
  if (!first.ok) return assert.fail(first.errors.join("; "));
  assert.equal(first.value.inconclusiveCause, "provenance");
  const clipped = recordExternalBashResult(cwd, { toolCallId: "bash-2", command: "cat target.txt", output: "MARKER\n",
    exitCode: 0, truncated: true, isError: false });
  if (!clipped.ok) return assert.fail(clipped.error);
  const second = verifyFinding(cwd, finding.value.id, { executionId: clipped.value.id, expect: "marker", expectOutput: "MARKER" });
  if (!second.ok) return assert.fail(second.errors.join("; "));
  assert.equal(second.value.inconclusiveCause, "truncated");
});
