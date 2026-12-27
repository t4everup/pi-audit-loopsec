import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { startLoop } from "../extensions/loop-sec/loop.ts";
import { findingGoalFeedback, goalAuditReadiness, nextPursuit, recordFinding, recordGoal,
  renderSecPursuitBrief } from "../extensions/loop-sec/sec.ts";
import { loadSec } from "../extensions/loop-sec/store.ts";
import type { SecFinding, SecGoal, TreeSnapshot } from "../extensions/loop-sec/types.ts";

const goal: SecGoal = { id: "G-0001", at: "2026-01-01T00:00:00Z", text: "RCE outcome",
  impact: "rce-arbitrary", count: 1, state: "open" };
const lead = (id: string, impact: string, blockers: string[] = []): SecFinding => ({
  id, at: "2026-01-01T00:00:00Z", round: 2, title: id, category: impact,
  impact, severity: "high", blockers,
});
const snapshot = (findings: SecFinding[], goals: SecGoal[] | null = [goal]): TreeSnapshot => ({
  findings, loop: { objective: "find RCE", ...(goals ? { goals } : {}) }, observations: [],
} as unknown as TreeSnapshot);

test("goal pursuit waits for an outcome sink or an explicitly requested intermediate", () => {
  const auth = lead("F-0001", "auth-bypass", ["requires a special account state"]);
  assert.equal(nextPursuit(snapshot([auth]), 3, false), null,
    "an isolated high intermediate cannot steal a round from the RCE sink search");
  const rce = { ...lead("F-0002", "rce-arbitrary", ["authentication guard"]), preAuth: false };
  assert.equal(nextPursuit(snapshot([auth, rce]), 3, false)?.id, rce.id);
  assert.equal(nextPursuit(snapshot([{ ...auth, deepen: true }]), 3, false)?.id, auth.id,
    "the auditor may deliberately request depth on an intermediate capability");
  assert.equal(nextPursuit(snapshot([auth], null), 3, false)?.id, auth.id,
    "the general /loopsec sweep retains its existing pursue policy");
});

test("goal pursuit asks one evidence question while the sweep retains its full playbook", () => {
  const rce = { ...lead("F-0002", "rce-arbitrary", ["authentication guard"]), preAuth: false };
  const goalBrief = renderSecPursuitBrief(snapshot([rce]), "find RCE", 3, rce, { pursuitBudget: 3 });
  assert.match(goalBrief, /本轮唯一问题/);
  assert.match(goalBrief, /authentication guard/);
  assert.doesNotMatch(goalBrief, /MOVE 0|MOVE 1|MOVE 2|MOVE 3|MOVE 4/);
  const sweepBrief = renderSecPursuitBrief(snapshot([rce], null), "find RCE", 3, rce, { pursuitBudget: 3 });
  assert.match(sweepBrief, /MOVE 0 — VERIFY THE GATE/);
});

test("a finding receives its own gaps and pending pursuit appears in scope status", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-goal-schedule-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-goal-schedule-home-"));
  fs.writeFileSync(path.join(root, "first.py"), "def first(value):\n    return value\n");
  fs.writeFileSync(path.join(root, "second.py"), "def second(value):\n    return value\n");
  assert.equal(startLoop(root, loadSec(root).snapshot, { kind: "sec", objective: "find RCE", goals: [] }).ok, true);
  assert.equal(recordGoal(root, { text: "Find code execution", impact: "rce-arbitrary" }).ok, true);
  const first = recordFinding(root, { title: "first lead", category: "rce", impact: "rce-arbitrary",
    file: "first.py", line: 1, severity: "critical" });
  const second = recordFinding(root, { title: "second lead", category: "rce", impact: "rce-arbitrary",
    file: "second.py", line: 1, severity: "high" });
  assert.equal(first.ok && second.ok, true);
  if (!first.ok || !second.ok) return;
  assert.match(findingGoalFeedback(root, second.value.id).join(" "), /尚未达成目标/,
    "a second same-impact finding must not be hidden by the globally closest finding");
  assert.match(goalAuditReadiness(loadSec(root).snapshot, root).pending.join("; "), /高价值线索仍未结案：.*F-0001/,
    "a completion-blocking unverified high finding must be visible in the scope status");
});
