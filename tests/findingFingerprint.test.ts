import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { recordFinding, updateFinding } from "../extensions/loop-sec/sec.ts";
import { loadSec } from "../extensions/loop-sec/store.ts";
import { sourceFileFingerprint } from "../extensions/loop-sec/sourceInventory.ts";

test("updating a finding path replaces and refreshes its complete source stamp set", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-finding-stamps-"));
  for (const file of ["entry.php", "old.php", "next.php"]) {
    fs.writeFileSync(path.join(root, file), "<?php function run() { return 1; }\n");
  }
  const finding = recordFinding(root, { title: "located lead", category: "rce", impact: "rce-arbitrary",
    file: "entry.php", line: 1 });
  assert.equal(finding.ok, true);
  if (!finding.ok) return;
  const entry = { file: "entry.php", line: 1, detail: "entry" };
  const old = { file: "old.php", line: 1, detail: "old consumer" };
  const next = { file: "next.php", line: 1, detail: "new consumer" };
  assert.equal(updateFinding(root, finding.value.id, { path: [entry, old] }).ok, true);
  let stamps = loadSec(root).snapshot.findings[0]!.sourceFingerprints!;
  assert.deepEqual(stamps.map((item) => item.file), ["entry.php", "old.php"]);
  fs.writeFileSync(path.join(root, "old.php"), "<?php function run() { return 2; }\n");
  assert.equal(updateFinding(root, finding.value.id, { title: "renamed lead" }).ok, true);
  stamps = loadSec(root).snapshot.findings[0]!.sourceFingerprints!;
  assert.notEqual(stamps.find((item) => item.file === "old.php")?.fingerprint,
    sourceFileFingerprint(root, "old.php"), "a prose edit must not silently refresh stale evidence");
  assert.equal(updateFinding(root, finding.value.id, { path: [entry, old] }).ok, true);
  stamps = loadSec(root).snapshot.findings[0]!.sourceFingerprints!;
  assert.equal(stamps.find((item) => item.file === "old.php")?.fingerprint,
    sourceFileFingerprint(root, "old.php"));
  assert.equal(updateFinding(root, finding.value.id, { path: [entry, next] }).ok, true);
  stamps = loadSec(root).snapshot.findings[0]!.sourceFingerprints!;
  assert.deepEqual(stamps.map((item) => item.file), ["entry.php", "next.php"],
    "removed path files must stop contributing stamps");
  const unresolved = updateFinding(root, finding.value.id, { path: [entry,
    { file: "missing.php", line: 1, detail: "missing" }] });
  assert.equal(unresolved.ok, true, "an unfinished lead remains recordable");
  if (unresolved.ok) assert.match(unresolved.warnings.join("; "), /unfingerprinted path files remain unverified/);
  assert.deepEqual(loadSec(root).snapshot.findings[0]!.sourceFingerprints?.map((item) => item.file),
    ["entry.php"], "an unreadable path file cannot borrow a stale stamp from an earlier path");
});
