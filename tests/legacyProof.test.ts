import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { executionLogPath, readExecutions, recordExternalBashResult, runExecution } from "../extensions/loop-sec/execution.ts";
import { goalSatisfiedBy, recordFinding, updateFinding, verifyFinding } from "../extensions/loop-sec/sec.ts";
import { sourceFileFingerprint } from "../extensions/loop-sec/sourceInventory.ts";
import { loadSec } from "../extensions/loop-sec/store.ts";
import type { SecGoal } from "../extensions/loop-sec/types.ts";

test("a legacy passive bash verdict cannot satisfy a reproduced goal after provenance is withdrawn", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-legacy-proof-"));
  fs.writeFileSync(path.join(root, "target.php"), "MARKER\n");
  const finding = recordFinding(root, { title: "located effect", category: "rce", impact: "rce-arbitrary",
    file: "target.php", line: 1 });
  assert.equal(finding.ok, true);
  if (!finding.ok) return;
  const goal: SecGoal = { id: "G-0001", at: new Date().toISOString(), text: "A reproduced command executes",
    impact: "rce-arbitrary", count: 1, state: "open", requireReproduced: true };
  const passive = recordExternalBashResult(root, { toolCallId: "old-bash", command: "cat target.php",
    output: "MARKER\n", exitCode: 0, isError: false });
  assert.equal(passive.ok, true);
  if (!passive.ok) return;
  fs.writeFileSync(executionLogPath(root), JSON.stringify({ ...passive.value,
    inputHashes: [{ file: "target.php", sha256: sourceFileFingerprint(root, "target.php") }] }) + "\n");
  assert.deepEqual(readExecutions(root)[0]?.inputHashes, []);
  assert.equal(updateFinding(root, finding.value.id, { verification: {
    at: new Date().toISOString(), command: "cat target.php", executionId: passive.value.id,
    output: "MARKER\n", exitCode: 0, timedOut: false, expect: "target returns marker",
    expectExit: "zero", expectOutput: "MARKER", proofVersion: 2, proofEligible: true,
    targetFingerprint: sourceFileFingerprint(root, "target.php"), verdict: "reproduced", confirmed: true,
  } }).ok, true);
  let snapshot = loadSec(root).snapshot;
  assert.equal(snapshot.findings[0]?.verification?.verdict, "reproduced", "old log bytes are preserved");
  assert.equal(goalSatisfiedBy(goal, snapshot.findings[0]!, true, snapshot, root), false,
    "the legacy passive command cannot keep a goal met after its inferred input hash is invalidated");
  const explicit = await runExecution(root, { program: "/bin/cat", args: ["target.php"],
    purpose: "verify", inputFiles: ["target.php"] });
  assert.equal(explicit.ok, true);
  if (!explicit.ok) return;
  const checked = verifyFinding(root, finding.value.id, { executionId: explicit.value.id,
    expect: "target returns marker", expectOutput: "MARKER" });
  assert.equal(checked.ok, true);
  snapshot = loadSec(root).snapshot;
  assert.equal(goalSatisfiedBy(goal, snapshot.findings[0]!, true, snapshot, root), true);
});
