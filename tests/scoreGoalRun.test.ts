import { test } from "node:test";
import * as assert from "node:assert/strict";

import { scoreGoalRun } from "../benchmarks/scoreGoalRun.ts";
import type { TreeSnapshot } from "../extensions/loop-sec/types.ts";

test("labeled run scoring keeps unfinished misses unknown and catches wrong matched paths", () => {
  const snapshot = { findings: [{ id: "f1", location: { file: "app.py", line: 9 },
    path: [{ file: "app.py", line: 8 }, { file: "app.py", line: 9 }] }] } as TreeSnapshot;
  const label = { id: "case", scope: "app.py", expectedSites: [{ file: "app.py", line: 9 }],
    forbiddenEdges: [{ from: { file: "app.py", line: 8 }, to: { file: "app.py", line: 9 } }] };
  assert.equal(scoreGoalRun(snapshot, [], "paused", label).falseNegatives, null);
  const complete = scoreGoalRun(snapshot, ["f1"], "complete", label);
  assert.deepEqual(complete.falseNegatives, []);
  assert.deepEqual(complete.falsePositiveFindingIds, []);
  assert.equal(complete.labeledChainMisconnections.length, 1);
  assert.equal(scoreGoalRun(snapshot, [], "complete", label).falseNegatives?.length, 1);
  assert.deepEqual(scoreGoalRun(snapshot, ["f1"], "complete", { ...label, expectedSites: [] }).falsePositiveFindingIds, ["f1"]);
});
