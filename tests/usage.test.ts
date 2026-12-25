import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { readUsage, recordUsage, usageTotalUsd } from "../extensions/loop-sec/usage.ts";

test("model usage records are deduplicated by message id", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-usage-"));
  const item = { messageEntryId: "message-1", model: "example/model", tokens: 150, costUsd: 1.25, billed: false };
  assert.equal(recordUsage(cwd, item), true);
  assert.equal(recordUsage(cwd, item), true);
  assert.equal(readUsage(cwd).length, 1);
  assert.equal(usageTotalUsd(cwd), 1.25);
});
