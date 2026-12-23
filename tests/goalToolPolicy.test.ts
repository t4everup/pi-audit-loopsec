import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { GOAL_AUDIT_TOOL_NAMES, goalToolBlockReason, goalToolNeedsFence } from "../extensions/loop-sec/goalToolPolicy.ts";

test("the goal tool fence tracks every registered sec tool", () => {
  const source = fs.readFileSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)),
    "../extensions/loop-sec/tools.ts"), "utf8");
  const registered = [...source.matchAll(/name: "(sec_[A-Za-z_]+)"/g)].map((match) => match[1]);
  assert.deepEqual([...GOAL_AUDIT_TOOL_NAMES].sort(), registered.sort());
});

test("goal rounds allow source inspection and audit records, but fence executable tools", () => {
  for (const tool of ["read", "grep", "find", "ls", "sec_goal", "sec_observe", "sec_constraint"]) {
    assert.equal(goalToolBlockReason(tool, "static"), undefined, tool);
    assert.equal(goalToolNeedsFence(tool), false, tool);
  }
  for (const tool of ["bash", "powershell", "write", "edit", "apply_patch", "custom_shell"]) {
    assert.equal(goalToolNeedsFence(tool), true, tool);
    assert.match(goalToolBlockReason(tool, "static") ?? "", /只允许读取工具/);
    assert.match(goalToolBlockReason(tool, "local") ?? "", /只允许读取工具/);
  }
  assert.match(goalToolBlockReason("sec_verify", "static") ?? "", /静态核验禁止命令探测/);
  assert.equal(goalToolNeedsFence("sec_verify"), true);
  assert.equal(goalToolBlockReason("sec_verify", "local"), undefined);
});
