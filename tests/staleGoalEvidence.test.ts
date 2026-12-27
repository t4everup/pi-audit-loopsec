import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { startLoop } from "../extensions/loop-sec/loop.ts";
import { goalStates, recordFinding, recordGoal, recordObservation, updateFinding } from "../extensions/loop-sec/sec.ts";
import { loadSec } from "../extensions/loop-sec/store.ts";

test("stale observations cannot keep a goal path supported after source changes", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-stale-hop-"));
  const file = path.join(root, "app.py");
  fs.writeFileSync(file, ["from flask import Flask, request", "import subprocess",
    "app = Flask(__name__)", '@app.get("/run")', "def run():",
    '    cmd = request.args.get("cmd", "")', "    subprocess.run(cmd, shell=True)", '    return "done"'].join("\n") + "\n");
  assert.equal(startLoop(root, loadSec(root).snapshot, { kind: "sec", objective: "find code execution", goals: [] }).ok, true);
  const goal = recordGoal(root, { text: "Find command execution", impact: "rce-arbitrary" });
  assert.equal(goal.ok, true);
  if (!goal.ok) return;
  const source = recordObservation(root, { text: "Request field assigns cmd", location: { file: "app.py", line: 6 } });
  const sink = recordObservation(root, { text: "Shell operation executes cmd", location: { file: "app.py", line: 7 } });
  assert.equal(source.ok && sink.ok, true, [
    ...(source.ok ? [] : source.errors), ...(sink.ok ? [] : sink.errors)].join("; "));
  if (!source.ok || !sink.ok) return;
  const pathSteps = (left: string, right: string) => [
    { file: "app.py", line: 6, detail: "request input", toNext: { kind: "flow" as const,
      status: "supported" as const, carrier: "cmd", note: "same variable reaches the call",
      evidenceIds: [left, right] } },
    { file: "app.py", line: 7, detail: "executed shell operation" },
  ];
  const finding = recordFinding(root, { title: "shell execution", category: "rce", impact: "rce-arbitrary",
    file: "app.py", line: 7, path: pathSteps(source.value.id, sink.value.id) });
  assert.equal(finding.ok, true);
  if (!finding.ok) return;
  const met = () => goalStates(loadSec(root).snapshot, [goal.value], root)[0]!.met;
  assert.equal(met(), true);
  fs.appendFileSync(file, "# guard configuration changed; recheck cited facts\n");
  assert.equal(met(), false, "same line numbers and syntax do not make stale observations current");
  assert.equal(updateFinding(root, finding.value.id, { path: pathSteps(source.value.id, sink.value.id) }).ok, true);
  assert.equal(met(), false, "restamping only the finding cannot renew its old observation IDs");
  const freshSource = recordObservation(root, { text: "Request field assignment was rechecked", location: { file: "app.py", line: 6 } });
  const freshSink = recordObservation(root, { text: "Shell operation was independently rechecked", location: { file: "app.py", line: 7 } });
  assert.equal(freshSource.ok && freshSink.ok, true);
  if (!freshSource.ok || !freshSink.ok) return;
  assert.equal(updateFinding(root, finding.value.id, { path: pathSteps(freshSource.value.id, freshSink.value.id) }).ok, true);
  assert.equal(met(), true);
});
