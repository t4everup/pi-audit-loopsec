import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { closestToGoal } from "../extensions/loop-sec/sec.ts";
import type { SecFinding, SecGoal, TreeSnapshot } from "../extensions/loop-sec/types.ts";

test("a PHP session store edge alone cannot close a multi-request goal chain", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-php-goal-hop-"));
  fs.writeFileSync(path.join(root, "writer.php"),
    "<?php\nsession_start();\nfunction save($payload) {\n $_SESSION['payload'] = $payload;\n}\n");
  fs.writeFileSync(path.join(root, "reader.php"),
    "<?php\nsession_start();\nfunction consume() {\n $code = $_SESSION['payload'];\n eval($code);\n}\n");
  const goal: SecGoal = { id: "G-0001", at: "2026-01-01T00:00:00Z", text: "Find command execution",
    impact: "rce-arbitrary", state: "open", count: 1 };
  const finding = { id: "F-0001", at: "2026-01-01T00:00:00Z", round: 1,
    title: "claimed multi-request execution", category: "rce", impact: "rce-arbitrary",
    path: [{ file: "writer.php", line: 4, detail: "write session value", toNext: {
      kind: "storage", status: "supported", carrier: "$payload", note: "same session key",
      evidenceIds: [], transfer: { product: "php-session-value", object: "payload", consumption: "session-read",
        trigger: { file: "reader.php", line: 2 } } } },
    { file: "reader.php", line: 4, detail: "read session value" }] } as SecFinding;
  const snapshot = { findings: [finding], observations: [], surfaces: [], loop: { objective: "Find command execution",
    goals: [goal] } } as unknown as TreeSnapshot;
  const gaps = closestToGoal(snapshot, goal, root)?.gaps.join("; ") ?? "";
  assert.match(gaps, /后续 HTTP 入口可达且复用同一 session ID/);
});
