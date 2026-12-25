import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { startLoop } from "../extensions/loop-sec/loop.ts";
import { goalAuditReadiness, recordObservation } from "../extensions/loop-sec/sec.ts";
import { loadSec } from "../extensions/loop-sec/store.ts";
import { readTargetManifest } from "../extensions/loop-sec/targetManifest.ts";
import { broadAuditObjective, readScopeReviews, recordScopeReview, scopePlan } from "../extensions/loop-sec/scopeReview.ts";

test("a comprehensive objective keeps uncovered modules and categories open", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-scope-"));
  fs.mkdirSync(path.join(cwd, "app"));
  fs.writeFileSync(path.join(cwd, "app", "main.php"), "<?php echo 'ok';\n");
  const objective = "全面审计本地项目的漏洞";
  assert.equal(broadAuditObjective(objective), true);
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective, goals: [] }).ok, true);
  const manifest = readTargetManifest(cwd)!;
  const plan = scopePlan(manifest, objective);
  assert.ok(plan.some((item) => item.kind === "module" && item.name === "app"));
  assert.ok(plan.some((item) => item.kind === "category" && item.name === "auth"));
  assert.match(goalAuditReadiness(loadSec(cwd).snapshot, cwd).pending.join(" "), /全面审计范围/);
  const observed = recordObservation(cwd, { text: "The application module contains a PHP entry file at this exact path.",
    location: { file: "app/main.php", line: 1 } });
  if (!observed.ok) return assert.fail(observed.errors.join("; "));
  const reviewed = recordScopeReview(cwd, plan, { kind: "module", name: "app", status: "assessed",
    evidenceIds: [observed.value.id], note: "Reviewed this module's PHP entry and recorded its location." });
  assert.equal(reviewed.ok, true);
  assert.equal(readScopeReviews(cwd).length, 1);
  const after = goalAuditReadiness(loadSec(cwd).snapshot, cwd);
  assert.doesNotMatch(after.pending.join(" "), /module:app/);
  assert.match(after.pending.join(" "), /category:auth/);
});
