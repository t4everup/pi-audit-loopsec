import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { saveSettings } from "../extensions/loop-sec/settings.ts";
import { sourceCandidateInventory } from "../extensions/loop-sec/sourceInventory.ts";
import { mergeSourceScans, recordSourceScan } from "../extensions/loop-sec/sourceScan.ts";

test("fresh directory shards resume a file-budget scan without losing candidate sites", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-shards-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-shards-home-"));
  assert.equal(saveSettings(cwd, { maxFilesScanned: 3 }).ok, true);
  for (const dir of ["alpha", "beta"]) {
    fs.mkdirSync(path.join(cwd, dir));
    for (let index = 0; index < 2; index++) {
      fs.writeFileSync(path.join(cwd, dir, `${index}.js`), `app.get('/${dir}${index}', handler);\n`);
    }
  }
  const impacts = ["rce-arbitrary"];
  const initial = sourceCandidateInventory(cwd, impacts);
  assert.equal(initial.truncated, true);
  assert.equal(recordSourceScan(cwd, "alpha", impacts, []).ok, true);
  assert.equal(recordSourceScan(cwd, "beta", impacts, []).ok, true);
  const merged = mergeSourceScans(cwd, sourceCandidateInventory(cwd, impacts), impacts, []);
  assert.equal(merged.truncated, false, merged.reason);
  assert.equal(merged.scannedFiles, 4);
  assert.equal(merged.candidates.filter((candidate) => candidate.kind === "entry").length, 4);
  const baseFiles = new Set(sourceCandidateInventory(cwd, impacts).fileFingerprints.map((item) => item.file));
  const onlyInShard = ["alpha/0.js", "alpha/1.js", "beta/0.js", "beta/1.js"].find((file) => !baseFiles.has(file))!;
  fs.writeFileSync(path.join(cwd, onlyInShard), "app.get('/changed', handler);\n");
  const stale = mergeSourceScans(cwd, sourceCandidateInventory(cwd, impacts), impacts, []);
  assert.equal(stale.truncated, true, "a changed shard must be rescanned before scope is complete");
  assert.equal(recordSourceScan(cwd, "../", impacts, []).ok, false);
});
