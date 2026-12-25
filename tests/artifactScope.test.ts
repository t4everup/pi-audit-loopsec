import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { dispositionCurrent, readArtifactDispositions, recordArtifactDisposition } from "../extensions/loop-sec/artifactScope.ts";
import { runExecution } from "../extensions/loop-sec/execution.ts";
import { startLoop } from "../extensions/loop-sec/loop.ts";
import { goalAuditReadiness } from "../extensions/loop-sec/sec.ts";
import { loadSec } from "../extensions/loop-sec/store.ts";
import { readTargetManifest } from "../extensions/loop-sec/targetManifest.ts";

test("targeted binary scope prioritizes the named service and reports deferred libraries", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-artifact-scope-"));
  for (const dir of ["rootfs/usr/sbin", "rootfs/lib", "rootfs/lib64"]) fs.mkdirSync(path.join(cwd, dir), { recursive: true });
  const elf = Buffer.from([0x7f, 0x45, 0x4c, 0x46]);
  fs.writeFileSync(path.join(cwd, "rootfs/usr/sbin/agentd"), elf);
  fs.writeFileSync(path.join(cwd, "rootfs/lib/libatomic.so.1"), elf);
  fs.writeFileSync(path.join(cwd, "rootfs/lib64/ld-linux-x86-64.so.2"), elf);
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "Find pre-auth RCE in agentd", goals: [] }).ok, true);
  const manifest = readTargetManifest(cwd)!;
  assert.equal(manifest.artifacts[0]?.file, "rootfs/usr/sbin/agentd");
  assert.equal(manifest.artifacts[0]?.priority, 0);
  assert.deepEqual(manifest.artifacts.map((item) => item.role).sort(), ["library", "runtime", "service"]);
  const audit = goalAuditReadiness(loadSec(cwd).snapshot, cwd);
  assert.match(audit.deferred.join(" "), /2 个依赖/);
  assert.doesNotMatch(audit.pending.join(" "), /libatomic|ld-linux/);
  const evidence = await runExecution(cwd, { program: "/bin/echo", args: ["inspected library"], purpose: "inspect",
    inputFiles: ["rootfs/lib/libatomic.so.1"] });
  if (!evidence.ok) return assert.fail(evidence.error);
  assert.equal(recordArtifactDisposition(cwd, manifest, { role: "library", status: "excluded",
    reason: "This runtime dependency is outside the named service entry objective.", evidenceIds: [evidence.value.id] }).ok, true);
  const disposition = readArtifactDispositions(cwd)[0]!;
  assert.equal(dispositionCurrent(cwd, manifest, disposition), true);
  fs.appendFileSync(path.join(cwd, "rootfs/lib/libatomic.so.1"), Buffer.from([0]));
  assert.equal(dispositionCurrent(cwd, manifest, disposition), false);
});

test("a dependency named in the objective cannot be excluded as a whole group", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-artifact-named-"));
  fs.mkdirSync(path.join(cwd, "lib"));
  fs.writeFileSync(path.join(cwd, "lib/libcrypto.so.1"), Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "Audit libcrypto for RCE", goals: [] }).ok, true);
  const manifest = readTargetManifest(cwd)!;
  const result = recordArtifactDisposition(cwd, manifest, { role: "library", status: "excluded",
    reason: "This library is outside the audit despite being named explicitly.", evidenceIds: ["E-0001"] });
  assert.equal(result.ok, false);
});
