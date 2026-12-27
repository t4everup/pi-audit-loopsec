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

test("pure Kotlin and Rust broad audits each retain vulnerability-class scope", () => {
  const objective = "全面审计本地项目的漏洞";
  for (const sample of [{ language: "kotlin", file: "Main.kt", code: "fun main() {}\n" },
    { language: "rust", file: "main.rs", code: "fn main() {}\n" }]) {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), `goalsec-scope-${sample.language}-`));
    fs.mkdirSync(path.join(cwd, "src"));
    fs.writeFileSync(path.join(cwd, "src", sample.file), sample.code);
    assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective, goals: [] }).ok, true);
    const manifest = readTargetManifest(cwd)!;
    assert.equal(manifest.sourceLanguages[sample.language], 1);
    const plan = scopePlan(manifest, objective);
    assert.ok(plan.some((item) => item.kind === "module" && item.name === "src"));
    for (const name of ["auth", "injection", "file", "serialization", "configuration", "business-logic"]) {
      assert.ok(plan.some((item) => item.kind === "category" && item.name === name),
        `${sample.language} broad audit omitted ${name}`);
    }
    assert.match(goalAuditReadiness(loadSec(cwd).snapshot, cwd).pending.join(" "), /category:auth/);
  }
});

test("an unrelated located observation cannot settle auth scope, but an auth review signal can", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-scope-auth-evidence-"));
  fs.mkdirSync(path.join(cwd, "app"));
  fs.writeFileSync(path.join(cwd, "app", "main.php"),
    "<?php\nfunction auth() {\n if (isset($_SESSION['is_admin'])) return true;\n return false;\n}\n");
  const objective = "全面审计本地项目的漏洞";
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective, goals: [] }).ok, true);
  const plan = scopePlan(readTargetManifest(cwd)!, objective);
  const unrelated = recordObservation(cwd, { text: "The PHP entry file exists in the application module.",
    location: { file: "app/main.php", line: 1 } });
  if (!unrelated.ok) return assert.fail(unrelated.errors.join("; "));
  assert.equal(recordScopeReview(cwd, plan, { kind: "module", name: "app", status: "assessed",
    evidenceIds: [unrelated.value.id], note: "Reviewed the PHP module entry file." }).ok, true);
  assert.equal(recordScopeReview(cwd, plan, { kind: "category", name: "auth", status: "assessed",
    evidenceIds: [unrelated.value.id], note: "The same file exists; no auth fact cited." }).ok, true);
  assert.match(goalAuditReadiness(loadSec(cwd).snapshot, cwd).pending.join(" "), /category:auth/);
  assert.equal(recordScopeReview(cwd, plan, { kind: "category", name: "auth", status: "excluded",
    evidenceIds: [unrelated.value.id], note: "This unrelated file observation does not support excluding auth." }).ok, true);
  assert.match(goalAuditReadiness(loadSec(cwd).snapshot, cwd).pending.join(" "), /category:auth/);
  const auth = recordObservation(cwd, { text: "Reviewed the session-backed admin guard in auth().",
    location: { file: "app/main.php", line: 3 }, candidateKind: "bridge", candidateCapability: "auth-bypass",
    candidateDisposition: "guarded", candidateBasis: [{ file: "app/main.php", line: 3, role: "guard" }] });
  if (!auth.ok) return assert.fail(auth.errors.join("; "));
  assert.equal(recordScopeReview(cwd, plan, { kind: "category", name: "auth", status: "assessed",
    evidenceIds: [auth.value.id], note: "Reviewed the located session-backed auth guard." }).ok, true);
  assert.doesNotMatch(goalAuditReadiness(loadSec(cwd).snapshot, cwd).pending.join(" "), /category:auth/);
});
