import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import loopsecExtension from "../extensions/loop-sec/index.ts";
import { startLoop, tickLoop } from "../extensions/loop-sec/loop.ts";
import { claimTurn, listRuns, loadSec } from "../extensions/loop-sec/store.ts";
import { secToolCallCount } from "../extensions/loop-sec/activity.ts";
import { readExecutions } from "../extensions/loop-sec/execution.ts";

test("an active goal turn allows every Pi tool and counts external tool calls", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-tool-hook-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-tool-hook-home-"));
  let hook: ((event: any, ctx: any) => unknown) | undefined;
  let resultHook: ((event: any, ctx: any) => unknown) | undefined;
  loopsecExtension({ registerTool() {}, registerCommand() {}, on(name: string, handler: typeof hook) {
    if (name === "tool_call") hook = handler;
    if (name === "tool_result") resultHook = handler;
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
  fs.writeFileSync(path.join(cwd, "fixture.txt"), "PROOF\n");
  const result = resultHook!({ type: "tool_result", toolName: "bash", toolCallId: "bash-123",
    input: { command: "cat fixture.txt" }, content: [{ type: "text", text: "PROOF\n" }],
    structuredContent: { output: "PROOF\n", exit_code: 0, truncated: false }, isError: false }, { cwd });
  assert.match(JSON.stringify(result), /E-0001/);
  assert.equal(readExecutions(cwd)[0]?.source, "pi-bash");
  fs.mkdirSync(path.join(cwd, "app"));
  fs.writeFileSync(path.join(cwd, "app", "Module.php"), "<?php\n");
  const failedRead = resultHook!({ type: "tool_result", toolName: "read", toolCallId: "read-missing",
    input: { path: "app2/Module.php" }, content: [{ type: "text", text: "ENOENT: no such file" }], isError: true }, { cwd });
  assert.match(JSON.stringify(failedRead), /app\/Module\.php/);
});
