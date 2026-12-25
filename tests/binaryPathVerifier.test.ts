import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { spawnSync } from "node:child_process";

import { recordBinaryVerification, verifyBinaryPath, type BinaryPathClaim } from "../extensions/loop-sec/binaryPathVerifier.ts";
import { startLoop, tickLoop } from "../extensions/loop-sec/loop.ts";
import { goalAuditReadiness, goalStates, recordFinding, recordGoal, recordResearch, renderSecReport, showRecord, updateFinding } from "../extensions/loop-sec/sec.ts";
import { loadSec } from "../extensions/loop-sec/store.ts";
import { discoverTarget, saveTargetManifest } from "../extensions/loop-sec/targetManifest.ts";

const fixture = path.resolve("benchmarks/fixtures/binary-path/direct.c");
const available = fs.existsSync("/usr/bin/gcc") && fs.existsSync("/usr/bin/objdump") &&
  fs.existsSync("/usr/bin/strip") && fs.existsSync("/home/ubuntu/a_tools/radare2/bin/r2");

function buildFixture(strippedPie = false): { cwd: string; sha256: string; addresses: Record<string, string> } {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-binary-path-"));
  const binary = path.join(cwd, "service");
  const built = spawnSync("gcc", ["-O1", "-fno-inline", "-fno-optimize-sibling-calls", strippedPie ? "-pie" : "-no-pie", "-g", "-o", binary, fixture], { encoding: "utf8" });
  assert.equal(built.status, 0, built.stderr);
  const disassembly = spawnSync("objdump", ["-d", "-Mintel", binary], { encoding: "utf8" }).stdout;
  const addresses: Record<string, string> = {};
  for (const name of ["main", "handler", "sink", "safe", "swapped", "system@plt"]) {
    const header = new RegExp(`^([0-9a-f]+) <${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}>:$`, "m").exec(disassembly);
    assert.ok(header, `missing ${name}`);
    addresses[name] = `0x${header[1]}`;
    const body = disassembly.slice(header.index + header[0].length).split(/\n\n/)[0]!;
    const call = /\b([0-9a-f]+):[^\n]*\bcall\s+[0-9a-f]+\s+<[^>]+>/.exec(body);
    if (call) addresses[`${name}-call`] = `0x${call[1]}`;
    if (name === "main") {
      const binding = /\b([0-9a-f]+):[^\n]*\bmov\s+rdi,QWORD PTR \[rsi\+0x8\]/.exec(body);
      if (binding) addresses["argv-binding"] = `0x${binding[1]}`;
    }
  }
  if (strippedPie) assert.equal(spawnSync("strip", ["--strip-all", binary]).status, 0);
  const manifest = discoverTarget(cwd);
  saveTargetManifest(cwd, manifest);
  return { cwd, sha256: manifest.artifacts[0]!.sha256!, addresses };
}

test("direct x86-64 rdi call chain is independently checked and recorded", { skip: !available }, async () => {
  const { cwd, sha256, addresses: a } = buildFixture();
  const claim: BinaryPathClaim = { file: "service", sha256,
    source: { kind: "parameter", at: a.handler!, carrier: "rdi" },
    calls: [
      { at: a["handler-call"]!, target: a.sink!, carrier: "rdi" },
      { at: a["sink-call"]!, target: a["system@plt"]!, carrier: "rdi" },
    ], terminal: { importedFunction: "system" } };
  const checked = await verifyBinaryPath(cwd, claim);
  assert.equal(checked.status, "supported", checked.note);
  assert.equal(checked.entryScope, "parameter-only");
  assert.equal(checked.hops.length, 2);
  const internal: BinaryPathClaim = { ...claim, calls: [claim.calls[0]!], terminal: { functionAddress: a.sink! } };
  assert.equal((await verifyBinaryPath(cwd, internal)).status, "supported");
  const recorded = await recordBinaryVerification(cwd, claim);
  if (!recorded.ok) return assert.fail(recorded.error);
  assert.equal(recorded.value.id, "B-0001");
});

test("the same direct path is checkable in a stripped PIE ELF", { skip: !available }, async () => {
  const { cwd, sha256, addresses: a } = buildFixture(true);
  const checked = await verifyBinaryPath(cwd, { file: "service", sha256,
    source: { kind: "parameter", at: a.handler!, carrier: "rdi" },
    calls: [{ at: a["handler-call"]!, target: a.sink!, carrier: "rdi" },
      { at: a["sink-call"]!, target: a["system@plt"]!, carrier: "rdi" }],
    terminal: { importedFunction: "system" } });
  assert.equal(checked.status, "supported", checked.note);
});

test("a wrong direct target is refuted and a constant command is not tainted", { skip: !available }, async () => {
  const { cwd, sha256, addresses: a } = buildFixture();
  const wrong: BinaryPathClaim = { file: "service", sha256,
    source: { kind: "parameter", at: a.handler!, carrier: "rdi" },
    calls: [{ at: a["handler-call"]!, target: a.safe!, carrier: "rdi" }],
    terminal: { importedFunction: "system" } };
  assert.equal((await verifyBinaryPath(cwd, wrong)).status, "refuted");
  const constant: BinaryPathClaim = { ...wrong, source: { kind: "parameter", at: a.safe!, carrier: "rdi" },
    calls: [{ at: a["safe-call"]!, target: a["system@plt"]!, carrier: "rdi" }] };
  const checked = await verifyBinaryPath(cwd, constant);
  assert.equal(checked.status, "unknown");
  assert.match(checked.note, /overwritten/);
  const exchanged: BinaryPathClaim = { ...wrong,
    source: { kind: "parameter", at: a.swapped!, carrier: "rdi" },
    calls: [{ at: a["swapped-call"]!, target: a.sink!, carrier: "rdi" },
      { at: a["sink-call"]!, target: a["system@plt"]!, carrier: "rdi" }] };
  assert.match((await verifyBinaryPath(cwd, exchanged)).note, /overwritten/);
  fs.appendFileSync(path.join(cwd, "service"), Buffer.from([0]));
  assert.match((await verifyBinaryPath(cwd, constant)).note, /SHA-256 changed/);
});

test("argv is only a local entry and a supported B-id cannot by itself close a pre-auth RCE goal", { skip: !available }, async () => {
  const { cwd, sha256, addresses: a } = buildFixture();
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-binary-home-"));
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "Find pre-auth RCE", goals: [] }).ok, true);
  const goal = recordGoal(cwd, { text: "Find an unauthenticated arbitrary command execution path", impact: "rce-arbitrary", preAuth: true });
  if (!goal.ok) return assert.fail(goal.errors.join("; "));
  const claim: BinaryPathClaim = { file: "service", sha256,
    source: { kind: "argv", at: a["argv-binding"]!, carrier: "rdi" },
    calls: [
      { at: a["main-call"]!, target: a.handler!, carrier: "rdi" },
      { at: a["handler-call"]!, target: a.sink!, carrier: "rdi" },
      { at: a["sink-call"]!, target: a["system@plt"]!, carrier: "rdi" },
    ], terminal: { importedFunction: "system" } };
  const proof = await recordBinaryVerification(cwd, claim);
  if (!proof.ok) return assert.fail(proof.error);
  assert.equal(proof.value.status, "supported", proof.value.note);
  assert.equal(proof.value.entryScope, "local-argv");
  const badAddress = recordFinding(cwd, { title: "Unrelated binary address", category: "rce", impact: "rce-arbitrary",
    artifactLocation: { file: "service", sha256, address: "0x777777" }, binaryVerificationId: proof.value.id });
  assert.equal(badAddress.ok, false);
  const finding = recordFinding(cwd, { title: "Local argv to system", category: "rce", impact: "rce-arbitrary", preAuth: true,
    artifactLocation: { file: "service", sha256, address: a["sink-call"]! }, binaryVerificationId: proof.value.id });
  if (!finding.ok) return assert.fail(finding.errors.join("; "));
  assert.equal(recordResearch(cwd, { coverage: [{ axis: "entry", status: "assessed", evidenceIds: [proof.value.id!],
    note: "A local argv binding exists" }] }).ok, false);
  assert.equal(recordResearch(cwd, { coverage: [{ axis: "flow", status: "assessed", evidenceIds: [proof.value.id!],
    note: "Three direct binary call hops were checked" }] }).ok, true);
  assert.match(showRecord(loadSec(cwd).snapshot, finding.value.id)?.text ?? "", /B-0001/);
  assert.equal(updateFinding(cwd, finding.value.id, { artifactLocation: { file: "service", sha256, address: "0x777777" } }).ok, false);
  const snapshot = loadSec(cwd).snapshot;
  assert.equal(goalStates(snapshot, [goal.value], cwd)[0]?.met, false);
  const readiness = goalAuditReadiness(snapshot, cwd);
  assert.match(readiness.blindSpots.join(" "), /外部输入来源/);
  assert.doesNotMatch(readiness.blindSpots.join(" "), /尚无独立地址逐跳核验规则/);
  assert.match(renderSecReport(snapshot, snapshot.loop ?? null, { projectRoot: cwd }), /B-0001/);
});

test("a refuted B-id can close a research branch but cannot support assessed binary flow", { skip: !available }, async () => {
  const { cwd, sha256, addresses: a } = buildFixture();
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-binary-home-"));
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "Find pre-auth RCE", goals: [] }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  assert.equal(recordGoal(cwd, { text: "Find an unauthenticated arbitrary command execution path", impact: "rce-arbitrary" }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  const result = await recordBinaryVerification(cwd, { file: "service", sha256,
    source: { kind: "parameter", at: a.handler!, carrier: "rdi" },
    calls: [{ at: a["handler-call"]!, target: a.safe!, carrier: "rdi" }],
    terminal: { functionAddress: a.safe! } });
  if (!result.ok) return assert.fail(result.error);
  assert.equal(result.value.status, "refuted");
  assert.equal(recordResearch(cwd, { coverage: [{ axis: "flow", status: "assessed", evidenceIds: [result.value.id!],
    note: "The claimed handler target was checked" }] }).ok, false);
  const nextTask = "Inspect the real handler target";
  assert.equal(recordResearch(cwd, { next: nextTask, handoff: { status: "advanced", summary: "The claimed direct call was checked",
    evidenceIds: [result.value.id!], missing: [], nextTask } }).ok, false);
  const handoff = recordResearch(cwd, { next: nextTask, handoff: { status: "refuted", summary: "The claimed call target is wrong",
    evidenceIds: [result.value.id!], missing: [], nextTask } });
  if (!handoff.ok) return assert.fail(handoff.errors.join("; "));
  assert.deepEqual(handoff.value.handoff?.evidenceArtifacts?.map((item) => item.file), ["service"]);
});
