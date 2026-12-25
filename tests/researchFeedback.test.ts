import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { registerSecTools } from "../extensions/loop-sec/tools.ts";
import { startLoop, tickLoop } from "../extensions/loop-sec/loop.ts";
import { recordGoal, recordObservation } from "../extensions/loop-sec/sec.ts";
import { loadSec } from "../extensions/loop-sec/store.ts";

test("research rejection shows current-round evidence that can repair the call", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-feedback-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-feedback-home-"));
  fs.writeFileSync(path.join(cwd, "entry.py"), "def route(value): return value\n");
  let researchTool: any;
  registerSecTools({ registerTool(tool: any) { if (tool.name === "sec_research") researchTool = tool; } } as never);
  assert.ok(researchTool);
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "Find RCE", goals: [] }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  assert.equal(recordGoal(cwd, { text: "Find a complete command execution path", impact: "rce-arbitrary" }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  const observed = recordObservation(cwd, { text: "The route function receives a value from the caller.",
    location: { file: "entry.py", line: 1 } });
  if (!observed.ok) return assert.fail(observed.errors.join("; "));
  const result = await researchTool.execute("call", { update: { handoff: {
    status: "advanced", summary: "The route is already located in project source", evidenceIds: ["O-9999"],
    missing: ["sink relation"], nextTask: "Trace the request into its eventual sink" } } },
  new AbortController().signal, () => {}, { cwd });
  const output = result.content[0].text;
  assert.match(output, /Research update REJECTED/);
  assert.match(output, /Current-round evidence candidates/);
  assert.match(output, new RegExp(`${observed.value.id} entry\\.py:1`));
});
