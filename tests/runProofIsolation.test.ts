import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { executionLogPath } from "../extensions/loop-sec/execution.ts";
import { startLoop } from "../extensions/loop-sec/loop.ts";
import { goalSatisfiedBy } from "../extensions/loop-sec/sec.ts";
import { sourceFileFingerprint } from "../extensions/loop-sec/sourceInventory.ts";
import { loadSecIn, setActiveRun } from "../extensions/loop-sec/store.ts";
import type { SecFinding, SecGoal } from "../extensions/loop-sec/types.ts";

test("a goal reads verification E-ids from its own run instead of the selected run", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-run-proof-"));
  fs.writeFileSync(path.join(root, "target.php"), "<?php echo 1;\n");
  const one = "runs/one";
  const two = "runs/two";
  for (const dir of [one, two]) fs.mkdirSync(path.join(root, ".pi-loopsec", dir), { recursive: true });
  assert.equal(startLoop(root, loadSecIn(root, one)!.snapshot, { kind: "sec", objective: "audit one",
    goals: [], runDir: one, at: "2026-01-01T00:00:00.000Z" }).ok, true);
  assert.equal(startLoop(root, loadSecIn(root, two)!.snapshot, { kind: "sec", objective: "audit two",
    goals: [], runDir: two, at: "2026-01-02T00:00:00.000Z" }).ok, true);
  const stamp = sourceFileFingerprint(root, "target.php")!;
  const execution = { id: "E-0001", purpose: "verify", program: "bash", args: [], cwd: root,
    programSha256: "a".repeat(64), inputHashes: [{ file: "target.php", sha256: stamp }],
    artifacts: [], artifactsTruncated: false, output: "MARKER", outputTruncated: false,
    redacted: false, exitCode: 0, timedOut: false };
  fs.writeFileSync(executionLogPath(root, one), JSON.stringify({ ...execution, source: "pi-bash" }) + "\n");
  fs.writeFileSync(executionLogPath(root, two), JSON.stringify({ ...execution, source: "sec_exec" }) + "\n");
  assert.equal(setActiveRun(root, { dir: two, run: "two" }).ok, true);
  const goal: SecGoal = { id: "G-0001", at: "2026-01-01T00:00:00Z", text: "reproduce execution",
    impact: "rce-arbitrary", count: 1, state: "open", requireReproduced: true };
  const finding = { id: "F-0001", at: "2026-01-01T00:00:00Z", round: 1, title: "effect",
    category: "rce", impact: "rce-arbitrary", location: { file: "target.php", line: 1 },
    verification: { at: "2026-01-01T00:00:00Z", command: "bash test", executionId: "E-0001",
      output: "MARKER", exitCode: 0, timedOut: false, expect: "marker", expectOutput: "MARKER",
      expectExit: "zero", proofEligible: true, targetFingerprint: stamp, verdict: "reproduced", confirmed: true } } as SecFinding;
  const first = loadSecIn(root, one)!.snapshot;
  const second = loadSecIn(root, two)!.snapshot;
  assert.equal(goalSatisfiedBy(goal, finding, true, first, root), false,
    "the first run's old passive bash record is not replaced by E-0001 from the selected second run");
  assert.equal(goalSatisfiedBy(goal, finding, true, second, root), true,
    "the same id resolves to the second run only when its own snapshot is evaluated");
});
