import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import loopsecExtension from "../extensions/loop-sec/index.ts";
import { startLoop, tickLoop } from "../extensions/loop-sec/loop.ts";
import { claimTurn, listRuns, loadSec } from "../extensions/loop-sec/store.ts";
import { secToolCallCount } from "../extensions/loop-sec/activity.ts";

test("an active goal turn allows every Pi tool and counts external tool calls", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-tool-hook-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-tool-hook-home-"));
  let hook: ((event: any, ctx: any) => unknown) | undefined;
  loopsecExtension({ registerTool() {}, registerCommand() {}, on(name: string, handler: typeof hook) {
    if (name === "tool_call") hook = handler;
    return () => {};
  } } as never);
  assert.ok(hook);
  const bash = { type: "tool_call", toolCallId: "1", toolName: "bash", input: { command: "pwd" } };
  assert.equal(hook!(bash, { cwd }), undefined, "outside a goal turn the extension leaves other work alone");
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "static RCE audit",
    plateauWindow: 4, goals: [] }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  const run = listRuns(cwd).at(-1)!;
  assert.equal(claimTurn(cwd, { dir: run.dir, run: run.run }, 1).ok, true);
  const before = secToolCallCount();
  for (const toolName of ["bash", "read", "write", "edit", "mcp", "subagent", "ida_query", "sec_verify"]) {
    assert.equal(hook!({ ...bash, toolName }, { cwd }), undefined, `${toolName} must not be fenced`);
  }
  assert.equal(secToolCallCount() - before, 7, "external tool calls must count as round activity");
});
