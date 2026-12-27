import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { discoverTarget, readTargetManifest, saveTargetManifest, targetManifestFresh } from "../extensions/loop-sec/targetManifest.ts";
import { goalAuditReadiness, recordFinding } from "../extensions/loop-sec/sec.ts";
import { loadSec } from "../extensions/loop-sec/store.ts";
import { startLoop } from "../extensions/loop-sec/loop.ts";
import { runExecution } from "../extensions/loop-sec/execution.ts";

test("target inventory sees compiled outputs in build directories and records their provenance", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-target-"));
  for (const dir of ["src", "target", "dist", "obj"]) fs.mkdirSync(path.join(cwd, dir));
  fs.writeFileSync(path.join(cwd, "src", "Main.java"), "class Main {}\n");
  fs.writeFileSync(path.join(cwd, "pom.xml"), "<project/>\n");
  fs.writeFileSync(path.join(cwd, "target", "app.jar"), Buffer.from([0x50, 0x4b, 0x03, 0x04]));
  fs.writeFileSync(path.join(cwd, "dist", "service"), Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
  fs.writeFileSync(path.join(cwd, "obj", "app.dll"), Buffer.concat([Buffer.from("MZ"), Buffer.from("BSJB")]));
  const manifest = discoverTarget(cwd);
  assert.equal(manifest.sourceLanguages.java, 1);
  assert.deepEqual(manifest.dependencyManifests.map((item) => item.file), ["pom.xml"]);
  assert.deepEqual(manifest.artifacts.map((item) => [item.file, item.kind]).sort(), [
    ["dist/service", "elf"], ["obj/app.dll", "dotnet"], ["target/app.jar", "jar"],
  ]);
  assert.ok(manifest.artifacts.every((item) => /^[0-9a-f]{64}$/.test(item.sha256 ?? "")));
  assert.equal(manifest.truncated, false);
  const saved = saveTargetManifest(cwd, manifest);
  assert.equal(JSON.parse(fs.readFileSync(saved, "utf8")).artifactCount, 3);
  assert.equal(targetManifestFresh(cwd, readTargetManifest(cwd)!).fresh, true);
  const elf = manifest.artifacts.find((item) => item.kind === "elf")!;
  const finding = recordFinding(cwd, { title: "Binary lead", category: "memory-corruption",
    artifactLocation: { file: elf.file, sha256: elf.sha256!, address: "0x401000", symbol: "parse" } });
  if (!finding.ok) return assert.fail(finding.errors.join("; "));
  assert.equal(loadSec(cwd).snapshot.findings[0]?.artifactLocation?.address, "0x401000");
  assert.equal(recordFinding(cwd, { title: "Wrong hash", category: "memory-corruption",
    artifactLocation: { file: elf.file, sha256: "0".repeat(64), address: "0x401001" } }).ok, false);
  fs.appendFileSync(path.join(cwd, elf.file), Buffer.from([0x00]));
  assert.equal(targetManifestFresh(cwd, readTargetManifest(cwd)!).fresh, false);
});

test("a compiled target remains in scope until a recorded analysis and binary verifier exist", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-target-"));
  fs.writeFileSync(path.join(cwd, "service"), Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "audit", goals: [] }).ok, true);
  // The test is about analysis provenance, not which reverse tools happen to be
  // installed on the host. Keep the artifact in the pending lane on every OS.
  const manifest = readTargetManifest(cwd);
  assert.ok(manifest);
  saveTargetManifest(cwd, { ...manifest, artifacts: manifest.artifacts.map((item) => ({ ...item, toolAvailable: true })) });
  const before = goalAuditReadiness(loadSec(cwd).snapshot, cwd);
  assert.match(before.pending.join(" "), /编译产物尚无/);
  const run = await runExecution(cwd, { program: "/usr/bin/file", args: ["service"], purpose: "inspect", inputFiles: ["service"] });
  if (!run.ok) return assert.fail(run.error);
  const after = goalAuditReadiness(loadSec(cwd).snapshot, cwd);
  assert.doesNotMatch(after.pending.join(" "), /编译产物尚无/);
  assert.match(after.blindSpots.join(" "), /独立地址逐跳结果/);
});

test("report-time target lookup stays with the specified run", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-target-runs-"));
  fs.mkdirSync(path.join(cwd, ".pi-loopsec", "runs", "one"), { recursive: true });
  fs.mkdirSync(path.join(cwd, ".pi-loopsec", "runs", "two"), { recursive: true });
  const one = discoverTarget(cwd);
  const two = { ...one, artifactCount: 7 };
  saveTargetManifest(cwd, one, "runs/one");
  saveTargetManifest(cwd, two, "runs/two");
  assert.equal(readTargetManifest(cwd, "runs/one")?.artifactCount, 0);
  assert.equal(readTargetManifest(cwd, "runs/two")?.artifactCount, 7);
});
